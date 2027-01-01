use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{Duration, SecondsFormat, Utc};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, crypto::hash_password, init_app, totp};
use linasd_priv::{PrivConfig, serve};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

static NEXT_UID: AtomicI64 = AtomicI64::new(15000);

struct PrivateBus {
    address: String,
    pid: i32,
}

impl PrivateBus {
    fn start() -> Self {
        let output = Command::new("dbus-daemon")
            .args(["--session", "--fork", "--print-address=1", "--print-pid=1"])
            .output()
            .expect("dbus-daemon should be installed");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines();
        let address = lines.next().expect("address line").trim().to_string();
        let pid = lines.next().expect("pid line").trim().parse::<i32>().expect("pid");
        Self { address, pid }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.pid, libc::SIGTERM);
        }
    }
}

struct TestApp {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

struct Resp {
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
    etag: Option<String>,
}

fn write_executable(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn setup_stub_bins(dir: &Path) {
    write_executable(
        &dir.join("chronyc"),
        r#"#!/bin/sh
DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >> "$DIR/chronyc.log"
exitcode() { if [ -f "$DIR/$1.exit" ]; then cat "$DIR/$1.exit"; else echo 0; fi; }
case "$*" in
  *tracking*) cat "$DIR/tracking.out"; exit "$(exitcode tracking)" ;;
  *sources*) cat "$DIR/sources.out"; exit "$(exitcode sources)" ;;
  *makestep*) cat "$DIR/makestep.out"; exit "$(exitcode makestep)" ;;
  *) echo "unexpected chronyc args: $*" >&2; exit 2 ;;
esac
"#,
    );
    write_executable(
        &dir.join("systemctl"),
        r#"#!/bin/sh
DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >> "$DIR/systemctl.log"
if [ -f "$DIR/systemctl.exit" ]; then exit "$(cat "$DIR/systemctl.exit")"; fi
exit 0
"#,
    );
    write_executable(
        &dir.join("date"),
        r#"#!/bin/sh
DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >> "$DIR/date.log"
if [ -f "$DIR/date.exit" ]; then exit "$(cat "$DIR/date.exit")"; fi
exit 0
"#,
    );
    write_executable(
        &dir.join("hwclock"),
        r#"#!/bin/sh
DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >> "$DIR/hwclock.log"
if [ -f "$DIR/hwclock.exit" ]; then exit "$(cat "$DIR/hwclock.exit")"; fi
exit 0
"#,
    );
    fs::write(
        dir.join("tracking.out"),
        "Reference ID    : 7F7F0101 (time.example)\nStratum         : 2\nRef time (UTC)  : Mon Dec 21 08:00:00 2026\nSystem time     : 0.001500000 seconds fast of NTP time\nLeap status     : Normal\n",
    )
    .unwrap();
    fs::write(
        dir.join("sources.out"),
        "MS Name/IP address         Stratum Poll Reach LastRx Last sample\n===============================================================================\n^* 192.0.2.1  2 6 377 10 +1ms\n^- 192.0.2.2  2 6 377 20 +2ms\n",
    )
    .unwrap();
    fs::write(dir.join("makestep.out"), "200 OK\n").unwrap();
}

struct StubPaths {
    chronyc: PathBuf,
    systemctl: PathBuf,
    date: PathBuf,
    hwclock: PathBuf,
    dir: PathBuf,
}

impl StubPaths {
    fn new(dir: &Path) -> Self {
        setup_stub_bins(dir);
        Self {
            chronyc: dir.join("chronyc"),
            systemctl: dir.join("systemctl"),
            date: dir.join("date"),
            hwclock: dir.join("hwclock"),
            dir: dir.to_path_buf(),
        }
    }
    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join(format!("{name}.log"))).unwrap_or_default()
    }
}

async fn boot_with_priv(address: String) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_dir: PathBuf = dir.path().join("data");
    let mut config = Config::for_test(data_dir);
    config.priv_bus_address = Some(address);
    let (app, state) = init_app(config).await.unwrap();
    TestApp { _dir: dir, app, state }
}

async fn request(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, format!("linas_session={cookie}"));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let request = if let Some(body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("linas_session="))
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let etag = headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    Resp { status, body, cookie, etag }
}

async fn send(app: &Router, method: Method, uri: &str, cookie: Option<&str>, body: Option<Value>) -> Resp {
    request(app, method, uri, cookie, &[], body).await
}

async fn login_as(t: &TestApp, username: &str, password: &str) -> Resp {
    send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": username, "password": password, "client_type": "web"})),
    )
    .await
}

async fn enroll_totp(t: &TestApp, cookie: &str) {
    let setup = send(&t.app, Method::POST, "/api/v1/auth/mfa/totp/setup", Some(cookie), None).await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.body);
    let secret = setup.body["secret"].as_str().unwrap().to_string();
    let step = (Utc::now().timestamp() as u64) / 30;
    let code = totp::code_at(&secret, step).unwrap();
    let enable = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(cookie),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(enable.status, StatusCode::OK, "{}", enable.body);
}

async fn setup_owner(t: &TestApp) -> String {
    let resp = send(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "alice", "display_name": "Alice Owner", "password": "Owner-Strong-Pass-2026"})),
    )
    .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let login = login_as(t, "alice", "Owner-Strong-Pass-2026").await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    let cookie = login.cookie.unwrap();
    enroll_totp(t, &cookie).await;
    cookie
}

async fn insert_user(t: &TestApp, username: &str, role: &str, password: &str) -> String {
    let id = uuid::Uuid::now_v7().to_string();
    let uid = NEXT_UID.fetch_add(1, Ordering::SeqCst);
    let hash = hash_password(password).unwrap();
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query(
        "INSERT INTO users (id, username, display_name, role, auth_source, status, uid, gid, quota_bytes, used_bytes, \
         mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, failed_login_count, \
         version, created_at, updated_at) VALUES (?, ?, ?, ?, 'local', 'active', ?, 20003, 0, 0, 0, '[]', ?, ?, 0, 0, 1, ?, ?)",
    )
    .bind(&id)
    .bind(username)
    .bind(format!("{username} display"))
    .bind(role)
    .bind(uid)
    .bind(&hash)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(&t.state.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO group_members (group_id, user_id, created_at) VALUES ('019a0000-0000-7000-8000-000000000004', ?, ?)")
        .bind(&id)
        .bind(&now)
        .execute(&t.state.pool)
        .await
        .unwrap();
    id
}

async fn clear_ntp_attempt(t: &TestApp) {
    let raw: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'system.ntp.runtime'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    let mut value: Value = serde_json::from_str(&raw).unwrap();
    value["last_attempt_at"] = Value::Null;
    value["last_result"] = Value::Null;
    value["last_error"] = Value::Null;
    sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'system.ntp.runtime'")
        .bind(value.to_string())
        .execute(&t.state.pool)
        .await
        .unwrap();
}

struct NtpTestBed {
    t: TestApp,
    owner: String,
    bob: String,
    dave: String,
    conf_dir: PathBuf,
    priv_root_path: PathBuf,
    stubs: StubPaths,
    _priv_connection: zbus::Connection,
    _priv_root: TempDir,
    _stubs_dir: TempDir,
    _bus: PrivateBus,
}

async fn setup_ntp_bed() -> NtpTestBed {
    let bus = PrivateBus::start();
    let priv_root = tempfile::tempdir().unwrap();
    let priv_root_path = priv_root.path().to_path_buf();
    let stubs_dir = tempfile::tempdir().unwrap();
    let stubs = StubPaths::new(stubs_dir.path());
    let conf_dir = priv_root_path.join("etc/chrony/conf.d");
    let priv_connection = serve(
        PrivConfig {
            root: priv_root_path.clone(),
            zoneinfo_dir: PathBuf::from("/usr/share/zoneinfo"),
            allowed_uid: unsafe { libc::getuid() },
            chrony_conf_dir: conf_dir.clone(),
            chronyc_path: stubs.chronyc.clone(),
            systemctl_path: stubs.systemctl.clone(),
            date_path: stubs.date.clone(),
            hwclock_path: stubs.hwclock.clone(),
            zfs_arc_max_path: priv_root_path.join("sys/module/zfs/parameters/zfs_arc_max"),
            meminfo_path: priv_root_path.join("proc/meminfo"),
        },
        Some(&bus.address),
    )
    .await
    .expect("linasd-priv should connect to private bus");

    let t = boot_with_priv(bus.address.clone()).await;
    let owner = setup_owner(&t).await;
    insert_user(&t, "bob", "user", "Bob-Strong-Pass-2026").await;
    insert_user(&t, "dave", "operator", "Dave-Strong-Pass-2026").await;
    let bob = login_as(&t, "bob", "Bob-Strong-Pass-2026")
        .await
        .cookie
        .unwrap();
    let dave = login_as(&t, "dave", "Dave-Strong-Pass-2026")
        .await
        .cookie
        .unwrap();

    NtpTestBed {
        t,
        owner,
        bob,
        dave,
        conf_dir,
        priv_root_path,
        stubs,
        _priv_connection: priv_connection,
        _priv_root: priv_root,
        _stubs_dir: stubs_dir,
        _bus: bus,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ntp_defaults_validation_and_optimistic_lock() {
    let bed = setup_ntp_bed().await;
    let t = &bed.t;
    let owner = bed.owner.clone();
    let bob = bed.bob.clone();
    let dave = bed.dave.clone();
    // 默认 NTP 配置与同步状态
    let initial = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/ntp",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.body);
    assert_eq!(initial.body["enabled"], true);
    assert_eq!(initial.body["servers"], json!(["pool.ntp.org"]));
    assert_eq!(initial.body["version"], 1);
    assert_eq!(initial.etag.as_deref(), Some("\"1\""));
    assert_eq!(initial.body["status"], "synchronized");
    assert_eq!(initial.body["offset_seconds"], 0.0015);
    assert_eq!(initial.body["last_sync_at"], "2026-12-21T08:00:00.000Z");
    let bob_ntp = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/ntp",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_ntp.status, StatusCode::FORBIDDEN);
    let time = send(
        &t.app,
        Method::GET,
        "/api/v1/system/time",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(time.status, StatusCode::OK, "{}", time.body);
    assert_eq!(time.body["ntp"]["status"], "synchronized");
    assert_eq!(time.body["ntp"]["servers"], json!(["pool.ntp.org"]));

    // 配置校验与乐观锁
    for bad_servers in [
        json!([]),
        json!([
            "pool.ntp.org",
            "a.example.com",
            "b.example.com",
            "c.example.com",
            "d.example.com"
        ]),
        json!(["http://pool.ntp.org"]),
        json!(["pool.ntp.org:123"]),
        json!(["localhost", "127.0.0.1"]),
        json!(["bad host"]),
    ] {
        let bad = request(
            &t.app,
            Method::PUT,
            "/api/v1/settings/ntp",
            Some(&owner),
            &[("if-match", "\"1\"")],
            Some(json!({"enabled": true, "servers": bad_servers})),
        )
        .await;
        assert_eq!(
            bad.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{} {}",
            bad_servers,
            bad.body
        );
        assert_eq!(bad.body["code"], "LINAS-VALID-001");
    }
    let stale = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/ntp",
        Some(&owner),
        &[("if-match", "\"9\"")],
        Some(json!({"enabled": true, "servers": ["time.example.com"]})),
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["code"], "LINAS-VERSION-001");
    assert_eq!(stale.body["current"]["servers"], json!(["pool.ntp.org"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ntp_config_save_sync_disable_and_rollback() {
    let bed = setup_ntp_bed().await;
    let conf_dir = &bed.conf_dir;
    let stubs = &bed.stubs;
    let t = &bed.t;
    let owner = bed.owner.clone();
    let bob = bed.bob.clone();
    let dave = bed.dave.clone();
    // 保存 NTP 配置：写 chrony drop-in、启用/重启服务、立即触发同步、写审计
    let saved = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/ntp",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"enabled": true, "servers": ["time.example.com", "192.0.2.10"]})),
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["version"], 2);
    assert_eq!(
        saved.body["servers"],
        json!(["time.example.com", "192.0.2.10"])
    );
    assert_eq!(saved.etag.as_deref(), Some("\"2\""));
    let conf = fs::read_to_string(conf_dir.join("linas.sources")).unwrap();
    assert!(conf.contains("server time.example.com iburst\n"));
    assert!(conf.contains("server 192.0.2.10 iburst\n"));
    let systemctl_log = stubs.log("systemctl");
    assert!(systemctl_log.contains("enable chrony"), "{systemctl_log}");
    assert!(systemctl_log.contains("restart chrony"), "{systemctl_log}");
    let chronyc_log = stubs.log("chronyc");
    assert!(chronyc_log.contains("-n makestep"), "{chronyc_log}");
    let ntp_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'system.ntp.updated' AND outcome = 'success'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(ntp_audits, 1);

    // 立即同步：5 秒内防抖，Operator 可操作，User 无权限
    let bob_sync = send(
        &t.app,
        Method::POST,
        "/api/v1/system/ntp/sync",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_sync.status, StatusCode::FORBIDDEN);
    let busy = send(
        &t.app,
        Method::POST,
        "/api/v1/system/ntp/sync",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(busy.status, StatusCode::CONFLICT, "{}", busy.body);
    assert_eq!(busy.body["code"], "LINAS-BUSY");
    clear_ntp_attempt(&t).await;
    let synced = send(
        &t.app,
        Method::POST,
        "/api/v1/system/ntp/sync",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(synced.status, StatusCode::OK, "{}", synced.body);
    assert_eq!(synced.body["result"], "success");
    assert_eq!(synced.body["offset_seconds"], 0.0015);
    let busy_again = send(
        &t.app,
        Method::POST,
        "/api/v1/system/ntp/sync",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(busy_again.status, StatusCode::CONFLICT);
    assert_eq!(busy_again.body["code"], "LINAS-BUSY");
    let sync_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'system.ntp.synced' AND outcome = 'success'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(sync_audits, 1);

    // NTP 启用时禁止手动调时（状态校验优先于密码）
    let target = Utc::now() + Duration::days(1);
    let state_conflict = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({"utc_time": target.to_rfc3339_opts(SecondsFormat::Millis, true), "current_password": "wrong", "confirm": true})),
    )
    .await;
    assert_eq!(
        state_conflict.status,
        StatusCode::CONFLICT,
        "{}",
        state_conflict.body
    );
    assert_eq!(state_conflict.body["code"], "LINAS-STATE-001");

    // 同步失败：返回 E-15，运行态标记 failed，状态在 30 秒内反映为 error
    fs::write(stubs.dir.join("makestep.out"), "501 Not synchronised\n").unwrap();
    fs::write(
        stubs.dir.join("tracking.out"),
        "Reference ID    : 7F7F0101 (time.example)\nStratum         : 0\nRef time (UTC)  : Mon Dec 21 08:00:00 2026\nSystem time     : 0.000000000 seconds fast of NTP time\nLeap status     : Not synchronised\n",
    )
    .unwrap();
    fs::write(
        stubs.dir.join("sources.out"),
        "MS Name/IP address         Stratum Poll Reach LastRx Last sample\n===============================================================================\n^? 192.0.2.1  0 6 0 - +0ns\n^? 192.0.2.2  0 6 0 - +0ns\n",
    )
    .unwrap();
    clear_ntp_attempt(&t).await;
    let failed_sync = send(
        &t.app,
        Method::POST,
        "/api/v1/system/ntp/sync",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(
        failed_sync.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        failed_sync.body
    );
    assert_eq!(failed_sync.body["code"], "LINAS-DEPENDENCY");
    assert!(failed_sync.body["detail"].as_str().unwrap().contains("501"));
    let failed_view = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/ntp",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(failed_view.status, StatusCode::OK, "{}", failed_view.body);
    assert_eq!(failed_view.body["status"], "error");
    assert_eq!(failed_view.body["last_result"], "failed");
    assert!(
        failed_view.body["last_error"]
            .as_str()
            .unwrap()
            .contains("501")
    );
    let (alert_state, alert_severity, alert_summary): (String, String, String) = sqlx::query_as(
        "SELECT state, severity, summary FROM alerts WHERE rule_id = '019a0000-0000-7000-8000-000000000020' AND resource_id = 'ntp'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(alert_state, "active");
    assert_eq!(alert_severity, "warning");
    assert!(alert_summary.contains("NTP"));

    // 关闭 NTP：停止并禁用服务，状态 unsynchronized
    let disabled = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/ntp",
        Some(&owner),
        &[("if-match", "\"2\"")],
        Some(json!({"enabled": false, "servers": ["pool.ntp.org"]})),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(disabled.body["enabled"], false);
    assert_eq!(disabled.body["version"], 3);
    assert_eq!(disabled.body["status"], "unsynchronized");
    let systemctl_log = stubs.log("systemctl");
    assert!(
        systemctl_log.contains("disable --now chrony"),
        "{systemctl_log}"
    );
    let alert_state: String = sqlx::query_scalar(
        "SELECT state FROM alerts WHERE rule_id = '019a0000-0000-7000-8000-000000000020' AND resource_id = 'ntp'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(alert_state, "resolved");

    // 失败回滚：systemctl 失败时返回 503，配置文件和数据库均保持旧值
    let before_conf = fs::read_to_string(conf_dir.join("linas.sources")).unwrap();
    fs::write(stubs.dir.join("systemctl.exit"), "1").unwrap();
    let priv_failed = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/ntp",
        Some(&owner),
        &[("if-match", "\"3\"")],
        Some(json!({"enabled": true, "servers": ["time2.example.com"]})),
    )
    .await;
    assert_eq!(
        priv_failed.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        priv_failed.body
    );
    assert_eq!(priv_failed.body["code"], "LINAS-DEPENDENCY");
    let after_conf = fs::read_to_string(conf_dir.join("linas.sources")).unwrap();
    assert_eq!(before_conf, after_conf);
    let unchanged = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/ntp",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(unchanged.body["version"], 3);
    assert_eq!(unchanged.body["enabled"], false);
    assert_eq!(unchanged.body["servers"], json!(["pool.ntp.org"]));
    fs::remove_file(stubs.dir.join("systemctl.exit")).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_time_permissions_rtc_and_failure_paths() {
    let bed = setup_ntp_bed().await;
    let priv_root_path = &bed.priv_root_path;
    let stubs = &bed.stubs;
    let t = &bed.t;
    let owner = bed.owner.clone();
    let bob = bed.bob.clone();
    let disabled = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/ntp",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"enabled": false, "servers": ["pool.ntp.org"]})),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(disabled.body["enabled"], false);
    let target = Utc::now() + Duration::days(1);

    // 手动调时：权限、字段、密码、二次确认
    let bob_set = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&bob),
        Some(json!({
            "utc_time": target.to_rfc3339_opts(SecondsFormat::Millis, true),
            "current_password": "Owner-Strong-Pass-2026",
            "confirm": true
        })),
    )
    .await;
    assert_eq!(bob_set.status, StatusCode::FORBIDDEN);
    let invalid_time = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({
            "utc_time": "not-a-time",
            "current_password": "Owner-Strong-Pass-2026",
            "confirm": true
        })),
    )
    .await;
    assert_eq!(invalid_time.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(invalid_time.body["code"], "LINAS-VALID-001");
    let wrong_password = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({
            "utc_time": target.to_rfc3339_opts(SecondsFormat::Millis, true),
            "current_password": "Wrong-Password-2026",
            "confirm": true
        })),
    )
    .await;
    assert_eq!(wrong_password.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong_password.body["code"], "LINAS-AUTH-001");
    let denied_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'system.time.manual_set' AND outcome = 'denied'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(denied_audits, 1);
    let no_confirm = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({
            "utc_time": target.to_rfc3339_opts(SecondsFormat::Millis, true),
            "current_password": "Owner-Strong-Pass-2026",
            "confirm": false
        })),
    )
    .await;
    assert_eq!(
        no_confirm.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        no_confirm.body
    );
    assert_eq!(no_confirm.body["code"], "LINAS-VALID-001");
    assert_eq!(no_confirm.body["field_errors"][0]["field"], "confirm");

    // 合法手动调时：有 RTC 时写 RTC，写 critical 审计
    fs::create_dir_all(priv_root_path.join("dev")).unwrap();
    fs::write(priv_root_path.join("dev/rtc0"), b"").unwrap();
    let target_text = target.to_rfc3339_opts(SecondsFormat::Millis, true);
    let applied = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({
            "utc_time": target_text,
            "current_password": "Owner-Strong-Pass-2026",
            "confirm": true
        })),
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    assert_eq!(applied.body["utc_time"], target_text);
    assert_eq!(applied.body["rtc_updated"], true);
    assert_eq!(applied.body["warnings"], json!([]));
    assert!(applied.body["delta_seconds"].as_i64().unwrap() > 86_000);
    let date_log = stubs.log("date");
    assert!(date_log.contains("-u --set=@"), "{date_log}");
    assert!(stubs.log("hwclock").contains("--systohc"));
    let (metadata_raw,): (String,) = sqlx::query_as(
        "SELECT metadata FROM audit_events WHERE action = 'system.time.manual_set' AND outcome = 'success' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    let metadata: Value = serde_json::from_str(&metadata_raw).unwrap();
    assert_eq!(metadata["severity"], "critical");
    assert_eq!(metadata["rtc_updated"], true);

    // RTC 写入失败仅警告，不阻断系统时钟更新
    fs::write(stubs.dir.join("hwclock.exit"), "1").unwrap();
    let small_target =
        (Utc::now() + Duration::seconds(60)).to_rfc3339_opts(SecondsFormat::Millis, true);
    let rtc_warn = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({
            "utc_time": small_target,
            "current_password": "Owner-Strong-Pass-2026",
            "confirm": false
        })),
    )
    .await;
    assert_eq!(rtc_warn.status, StatusCode::OK, "{}", rtc_warn.body);
    assert_eq!(rtc_warn.body["rtc_updated"], false);
    assert_eq!(rtc_warn.body["warnings"].as_array().unwrap().len(), 1);
    fs::remove_file(stubs.dir.join("hwclock.exit")).unwrap();

    // 系统时钟写入失败返回 E-15 并记录失败审计
    fs::write(stubs.dir.join("date.exit"), "1").unwrap();
    let clock_failed = send(
        &t.app,
        Method::PUT,
        "/api/v1/system/time",
        Some(&owner),
        Some(json!({
            "utc_time": small_target,
            "current_password": "Owner-Strong-Pass-2026",
            "confirm": false
        })),
    )
    .await;
    assert_eq!(
        clock_failed.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        clock_failed.body
    );
    assert_eq!(clock_failed.body["code"], "LINAS-DEPENDENCY");
    let failure_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'system.time.manual_set' AND outcome = 'failure'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(failure_audits, 1);
}
