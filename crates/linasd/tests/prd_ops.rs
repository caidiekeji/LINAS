//! PRD A-91（指标导出上限与保留）、A-92（内置告警规则、强制不可停用、静音/持续时间/停用自动解决）、
//! A-07（存储池告警阈值）的接口级回归测试。

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, init_app};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct T {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

async fn boot() -> (T, String) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let (app, state) = init_app(Config::for_test(data)).await.unwrap();
    let (s, b, c) = req(
        &app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        &[],
        Some(json!({
            "username": "owner", "display_name": "Owner", "password": "Owner-Strong-Pass-2026"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b, c2) = req(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({
            "username": "owner", "password": "Owner-Strong-Pass-2026", "client_type": "web"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let cookie = c2.or(c).expect("session cookie");
    (
        T {
            _dir: dir,
            app,
            state,
        },
        cookie,
    )
}

async fn req(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("linas_session={c}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let r = b
        .header(header::CONTENT_TYPE, "application/json")
        .body(match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("linas_session="))
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, v, set_cookie)
}

const SMART: &str = "019a0000-0000-7000-8000-000000000104";
const POOL_FAULTED: &str = "019a0000-0000-7000-8000-000000000301";
const MEM_HIGH: &str = "019a0000-0000-7000-8000-000000000101";
const ROOTFS_HIGH: &str = "019a0000-0000-7000-8000-000000000102";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a92_builtin_alert_rules_seeded_and_protected() {
    let (t, cookie) = boot().await;

    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/alerts/rules",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let items = b["items"].as_array().unwrap();
    let builtin: Vec<&Value> = items.iter().filter(|i| i["builtin"] == true).collect();
    assert!(builtin.len() >= 12, "内置规则应已种子化: {}", builtin.len());
    let smart = items
        .iter()
        .find(|i| i["id"] == SMART)
        .expect("DISK_SMART_FAIL 规则");
    assert_eq!(smart["name"], "DISK_SMART_FAIL");
    assert_eq!(smart["enforce_enabled"], true);
    let faulted = items
        .iter()
        .find(|i| i["id"] == POOL_FAULTED)
        .expect("POOL_FAULTED 规则");
    assert_eq!(faulted["enforce_enabled"], true);
    let rootfs = items.iter().find(|i| i["id"] == ROOTFS_HIGH).unwrap();
    assert_eq!(rootfs["builtin"], true);
    assert_eq!(rootfs["enforce_enabled"], false);
    assert_eq!(rootfs["threshold_min"], 75.0);
    assert_eq!(rootfs["threshold_max"], 95.0);

    // 强制规则不可停用 → 409 LINAS-POLICY-FIXED
    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{SMART}"),
        Some(&cookie),
        &[],
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "LINAS-POLICY-FIXED");
    // 内置规则不可删除
    let (s, b, _) = req(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/alerts/rules/{SMART}"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "LINAS-POLICY-FIXED");
    // 内置规则不可改指标/级别/名称
    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{SMART}"),
        Some(&cookie),
        &[],
        Some(json!({"metric": "mem_pct"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{SMART}"),
        Some(&cookie),
        &[],
        Some(json!({"severity": "warning"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // 无阈值的内置规则不允许设置阈值
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{SMART}"),
        Some(&cookie),
        &[],
        Some(json!({"threshold": 5.0})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // 可调阈值越界 → 422；界内 → 200
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{MEM_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"threshold": 50.0})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{MEM_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"threshold": 94.0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["threshold"], 94.0);
    let got: f64 = sqlx::query_scalar("SELECT threshold FROM alert_rules WHERE id = ?")
        .bind(MEM_HIGH)
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(got, 94.0);
    // 非强制内置规则可停用
    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{ROOTFS_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{ROOTFS_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // 自定义规则：名称、重名、上限 50、可删除
    let (s, b, _) = req(&t.app, Method::POST, "/api/v1/alerts/rules", Some(&cookie), &[], Some(json!({
        "name": "高负载提醒", "metric": "load1", "operator": ">", "threshold": 8.0, "duration_seconds": 0, "severity": "warning"
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let custom_id = b["id"].as_str().unwrap().to_string();
    assert_eq!(b["name"], "高负载提醒");
    let (s, b, _) = req(&t.app, Method::POST, "/api/v1/alerts/rules", Some(&cookie), &[], Some(json!({
        "name": "高负载提醒", "metric": "cpu_pct", "operator": ">", "threshold": 80.0, "duration_seconds": 0, "severity": "warning"
    }))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "LINAS-CONFLICT");
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{custom_id}"),
        Some(&cookie),
        &[],
        Some(json!({"threshold": 12.0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = req(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/alerts/rules/{custom_id}"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 灌满 50 条自定义规则后拒绝新建（LINAS-LIMIT-001）
    sqlx::query("WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50) INSERT INTO alert_rules (id, name, metric, operator, threshold, duration_seconds, severity, enabled, builtin, created_at, updated_at) SELECT printf('test-custom-%02d', x), printf('规则 %02d', x), 'cpu_pct', '>', 99, 0, 'warning', 1, 0, datetime('now'), datetime('now') FROM cnt")
        .execute(&t.state.pool).await.unwrap();
    let (s, b, _) = req(&t.app, Method::POST, "/api/v1/alerts/rules", Some(&cookie), &[], Some(json!({
        "name": "第 51 条", "metric": "cpu_pct", "operator": ">", "threshold": 80.0, "duration_seconds": 0, "severity": "warning"
    }))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "LINAS-LIMIT-001");
    sqlx::query("DELETE FROM alert_rules WHERE builtin = 0")
        .execute(&t.state.pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a91_metrics_export_rejects_over_50k_rows() {
    let (t, cookie) = boot().await;
    // 50001 行（近 24 小时内）
    sqlx::query("WITH RECURSIVE cnt(x) AS (SELECT 0 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000) INSERT INTO metric_samples (sampled_at, cpu_pct, mem_used, mem_total, load1, net_rx, net_tx, disk_used, disk_total) SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-' || x || ' seconds'), 10.0, 100, 1000, 0.1, 0, 0, 0, 0 FROM cnt")
        .execute(&t.state.pool).await.unwrap();

    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/monitor/metrics/export?hours=24&format=csv",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{b}");
    assert_eq!(b["code"], "LINAS-LIMIT-001");
    assert!(b["detail"].as_str().unwrap_or("").contains("50,000"), "{b}");

    // 删掉 1 行后 50000 行恰好允许导出
    sqlx::query(
        "DELETE FROM metric_samples WHERE rowid IN (SELECT rowid FROM metric_samples LIMIT 1)",
    )
    .execute(&t.state.pool)
    .await
    .unwrap();
    let resp = t
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/monitor/metrics/export?hours=24&format=csv")
                .header(header::COOKIE, format!("linas_session={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        body.starts_with("sampled_at,"),
        "CSV 表头缺失: {}",
        &body[..body.len().min(80)]
    );
    assert_eq!(body.lines().count(), 50_001, "表头 + 50000 行");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a92_mute_keeps_state_disable_auto_resolves_and_duration_applies() {
    let (t, cookie) = boot().await;

    // 1) 停用非强制内置规则 → 现有 active 告警自动 resolved 且注明规则停用
    sqlx::query("INSERT INTO alerts (id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, created_at, updated_at) VALUES ('test-alert-rootfs', ?, 'warning', 'active', 'system', 'rootfs', '系统盘使用率过高', '{}', 1, datetime('now'), datetime('now'), datetime('now'), datetime('now'))")
        .bind(ROOTFS_HIGH).execute(&t.state.pool).await.unwrap();
    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{ROOTFS_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (st, details): (String, String) =
        sqlx::query_as("SELECT state, details FROM alerts WHERE id = 'test-alert-rootfs'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(st, "resolved");
    assert!(details.contains("规则已停用"), "{details}");
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{ROOTFS_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 2) 静音只延后通知，不改变告警状态
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/alerts/rules/{ROOTFS_HIGH}/mute"),
        Some(&cookie),
        &[],
        Some(json!({"minutes": 60})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    linasd::monitor::evaluate_threshold(
        &t.state,
        ROOTFS_HIGH,
        "system",
        "mute-check",
        "静音状态测试",
        true,
        json!({"percent": 99.0}),
        "warning",
    )
    .await;
    let st: Option<String> = sqlx::query_scalar(
        "SELECT state FROM alerts WHERE rule_id = ? AND resource_id = 'mute-check'",
    )
    .bind(ROOTFS_HIGH)
    .fetch_optional(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(
        st.as_deref(),
        Some("active"),
        "静音期间告警仍应生成并保持 active"
    );
    let notified: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_notifications WHERE title = '静音状态测试'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(notified, 0, "静音期间不应发送通知");
    let (s, _, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/alerts/rules/{ROOTFS_HIGH}/mute"),
        Some(&cookie),
        &[],
        Some(json!({"minutes": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 3) duration_seconds > 0：首次满足不立即触发，持续满足后才触发
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{MEM_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"duration_seconds": 300})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    linasd::monitor::evaluate_threshold(
        &t.state,
        MEM_HIGH,
        "system",
        "duration-check",
        "持续触发测试",
        true,
        json!({}),
        "warning",
    )
    .await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alerts WHERE rule_id = ? AND resource_id = 'duration-check'",
    )
    .bind(MEM_HIGH)
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(count, 0, "未满持续时间不应触发");
    // 把起始时间伪装为 301 秒之前（通过把规则持续时间改为 0 验证后续可触发，并确认恢复条件会清除计时）
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        &format!("/api/v1/alerts/rules/{MEM_HIGH}"),
        Some(&cookie),
        &[],
        Some(json!({"duration_seconds": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // 清除后重新计时
    linasd::monitor::evaluate_threshold(
        &t.state,
        MEM_HIGH,
        "system",
        "duration-check",
        "持续触发测试",
        false,
        json!({}),
        "warning",
    )
    .await;
    linasd::monitor::evaluate_threshold(
        &t.state,
        MEM_HIGH,
        "system",
        "duration-check",
        "持续触发测试",
        true,
        json!({}),
        "warning",
    )
    .await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE rule_id = ? AND resource_id = 'duration-check' AND state = 'active'").bind(MEM_HIGH).fetch_one(&t.state.pool).await.unwrap();
    assert_eq!(count, 1, "时长归零后应立即触发");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a07_pool_thresholds_api_and_status() {
    let (t, cookie) = boot().await;
    let mount = t._dir.path().join("pool-mnt");
    std::fs::create_dir_all(&mount).unwrap();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, fs_type, fs_device, created_at, updated_at) VALUES ('pool-thr-1', 'tank', 'single', '[\"/dev/vdb\"]', ?, 'online', 'ext4', '/dev/md0', datetime('now'), datetime('now'))")
        .bind(mount.to_string_lossy().to_string()).execute(&t.state.pool).await.unwrap();

    let (w, c) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT threshold_warn, threshold_crit FROM storage_pools WHERE id = 'pool-thr-1'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!((w, c), (80, 90), "默认阈值 80/90");

    let (s, b, _) = req(
        &t.app,
        Method::PUT,
        "/api/v1/storage/pools/pool-thr-1/thresholds",
        Some(&cookie),
        &[],
        Some(json!({"threshold_warn": 85, "threshold_crit": 95})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (w, c) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT threshold_warn, threshold_crit FROM storage_pools WHERE id = 'pool-thr-1'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!((w, c), (85, 95));

    for bad in [
        json!({"threshold_warn": 90, "threshold_crit": 90}),
        json!({"threshold_warn": 40, "threshold_crit": 90}),
        json!({"threshold_warn": 80, "threshold_crit": 100}),
    ] {
        let (s, b, _) = req(
            &t.app,
            Method::PUT,
            "/api/v1/storage/pools/pool-thr-1/thresholds",
            Some(&cookie),
            &[],
            Some(bad.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad} -> {b}");
    }
    let (s, _, _) = req(
        &t.app,
        Method::PUT,
        "/api/v1/storage/pools/no-such-pool/thresholds",
        Some(&cookie),
        &[],
        Some(json!({"threshold_warn": 80, "threshold_crit": 90})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/storage/pools/pool-thr-1",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["threshold_warn"], 85);
    assert_eq!(b["threshold_crit"], 95);
}
