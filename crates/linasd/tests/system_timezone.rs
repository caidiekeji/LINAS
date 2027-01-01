use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, SecondsFormat, Utc};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, crypto::hash_password, init_app, totp};
use linasd_priv::{PrivConfig, serve};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

static NEXT_UID: AtomicI64 = AtomicI64::new(14000);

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
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines();
        let address = lines.next().expect("address line").trim().to_string();
        let pid = lines
            .next()
            .expect("pid line")
            .trim()
            .parse::<i32>()
            .expect("pid");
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

async fn boot_with_priv(address: Option<String>) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_dir: PathBuf = dir.path().join("data");
    let mut config = Config::for_test(data_dir);
    config.priv_bus_address = address;
    let (app, state) = init_app(config).await.unwrap();
    TestApp {
        _dir: dir,
        app,
        state,
    }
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
    Resp {
        status,
        body,
        cookie,
        etag,
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> Resp {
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
    let setup = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(cookie),
        None,
    )
    .await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timezone_apply_time_query_and_dependency_failure() {
    let bus = PrivateBus::start();
    let priv_root = tempfile::tempdir().unwrap();
    let priv_root_path = priv_root.path().to_path_buf();
    let _priv_connection = serve(
        PrivConfig {
            chrony_conf_dir: priv_root_path.join("etc/chrony/conf.d"),
            root: priv_root_path.clone(),
            zoneinfo_dir: PathBuf::from("/usr/share/zoneinfo"),
            allowed_uid: unsafe { libc::getuid() },
            chronyc_path: PathBuf::from("/usr/bin/chronyc"),
            systemctl_path: PathBuf::from("/usr/bin/systemctl"),
            date_path: PathBuf::from("/usr/bin/date"),
            hwclock_path: PathBuf::from("/usr/sbin/hwclock"),
            zfs_arc_max_path: priv_root_path.join("sys/module/zfs/parameters/zfs_arc_max"),
            meminfo_path: priv_root_path.join("proc/meminfo"),
        },
        Some(&bus.address),
    )
    .await
    .expect("linasd-priv should connect to private bus");

    let t = boot_with_priv(Some(bus.address.clone())).await;
    let owner = setup_owner(&t).await;
    let _bob_id = insert_user(&t, "bob", "user", "Bob-Strong-Pass-2026").await;
    let _dave_id = insert_user(&t, "dave", "operator", "Dave-Strong-Pass-2026").await;
    let bob = login_as(&t, "bob", "Bob-Strong-Pass-2026")
        .await
        .cookie
        .unwrap();
    let dave = login_as(&t, "dave", "Dave-Strong-Pass-2026")
        .await
        .cookie
        .unwrap();

    let setting = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/timezone",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(setting.status, StatusCode::OK, "{}", setting.body);
    assert_eq!(setting.body["timezone"], "Asia/Shanghai");
    assert_eq!(setting.body["version"], 1);
    assert_eq!(setting.etag.as_deref(), Some("\"1\""));
    let bob_setting = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/timezone",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_setting.status, StatusCode::FORBIDDEN);
    let bob_time = send(&t.app, Method::GET, "/api/v1/system/time", Some(&bob), None).await;
    assert_eq!(bob_time.status, StatusCode::FORBIDDEN);

    let time = send(
        &t.app,
        Method::GET,
        "/api/v1/system/time",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(time.status, StatusCode::OK, "{}", time.body);
    assert_eq!(time.body["timezone"], "Asia/Shanghai");
    assert_eq!(time.body["timezone_version"], 1);
    assert_eq!(time.body["utc_offset_seconds"], 28800);
    assert_eq!(time.body["timezone_abbreviation"], "CST");
    let utc_time = DateTime::parse_from_rfc3339(time.body["utc_time"].as_str().unwrap()).unwrap();
    let local_time =
        DateTime::parse_from_rfc3339(time.body["local_time"].as_str().unwrap()).unwrap();
    assert_eq!(utc_time.offset().local_minus_utc(), 0);
    assert_eq!(local_time.offset().local_minus_utc(), 28800);
    assert_eq!((local_time - utc_time).num_seconds().abs() < 1, true);

    let invalid = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"timezone": "Mars/Olympus"})),
    )
    .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(invalid.body["code"], "LINAS-VALID-001");
    let traversal = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"timezone": "../etc/passwd"})),
    )
    .await;
    assert_eq!(traversal.status, StatusCode::UNPROCESSABLE_ENTITY);
    let op_write = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&dave),
        &[("if-match", "\"1\"")],
        Some(json!({"timezone": "UTC"})),
    )
    .await;
    assert_eq!(op_write.status, StatusCode::FORBIDDEN);
    let no_if_match = send(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&owner),
        Some(json!({"timezone": "UTC"})),
    )
    .await;
    assert_eq!(no_if_match.status, StatusCode::BAD_REQUEST);

    let changed = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"timezone": "America/New_York"})),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["timezone"], "America/New_York");
    assert_eq!(changed.body["version"], 2);
    assert_eq!(changed.etag.as_deref(), Some("\"2\""));
    assert_eq!(changed.body["preview"]["utc_offset_seconds"], -18000);
    assert_eq!(changed.body["preview"]["affected_scheduled_tasks"], 0);
    let link = std::fs::read_link(priv_root_path.join("etc/localtime")).unwrap();
    assert!(link.ends_with("America/New_York"));
    assert_eq!(
        std::fs::read_to_string(priv_root_path.join("etc/timezone")).unwrap(),
        "America/New_York\n"
    );
    let time2 = send(
        &t.app,
        Method::GET,
        "/api/v1/system/time",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(time2.body["timezone"], "America/New_York");
    assert_eq!(time2.body["timezone_version"], 2);
    assert_eq!(time2.body["utc_offset_seconds"], -18000);

    let stale = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"timezone": "UTC"})),
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["code"], "LINAS-VERSION-001");
    assert_eq!(stale.body["current"]["value"], "America/New_York");
    assert!(
        std::fs::read_link(priv_root_path.join("etc/localtime"))
            .unwrap()
            .ends_with("America/New_York")
    );

    let utc = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&owner),
        &[("if-match", "\"2\"")],
        Some(json!({"timezone": "Etc/GMT"})),
    )
    .await;
    assert_eq!(utc.status, StatusCode::OK, "{}", utc.body);
    assert_eq!(utc.body["preview"]["utc_offset_seconds"], 0);
    assert_eq!(utc.body["version"], 3);
    assert_eq!(
        std::fs::read_to_string(priv_root_path.join("etc/timezone")).unwrap(),
        "Etc/GMT\n"
    );

    let locale_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'system.timezone.updated'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(locale_audit, 2);

    // Missing privileged agent must fail closed without changing stored timezone.
    let broken_root = tempfile::tempdir().unwrap();
    let broken = boot_with_priv(Some("unix:path=/nonexistent/linas-priv-bus".into())).await;
    let broken_owner = setup_owner(&broken).await;
    let dep_failure = request(
        &broken.app,
        Method::PUT,
        "/api/v1/settings/timezone",
        Some(&broken_owner),
        &[("if-match", "\"1\"")],
        Some(json!({"timezone": "UTC"})),
    )
    .await;
    assert_eq!(
        dep_failure.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        dep_failure.body
    );
    assert_eq!(dep_failure.body["code"], "LINAS-DEPENDENCY");
    let after_failure = send(
        &broken.app,
        Method::GET,
        "/api/v1/settings/timezone",
        Some(&broken_owner),
        None,
    )
    .await;
    assert_eq!(after_failure.status, StatusCode::OK);
    assert_eq!(after_failure.body["timezone"], "Asia/Shanghai");
    assert_eq!(after_failure.body["version"], 1);
    assert!(!broken_root.path().join("etc/localtime").exists());
}
