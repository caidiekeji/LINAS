//! P1-3 / audit_lock 治理回归测试：并发哈希链、保留清理链接续、锚点绝对位置校验、
//! 会话 last_seen_at 节流与写失败不拒绝请求、时钟 D-Bus 调用不持有 audit_lock。

use std::time::Duration;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{SecondsFormat, Utc};
use http_body_util::BodyExt;
use linasd::{AppState, audit, config::Config, init_app};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

struct T {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

async fn boot() -> T {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let (app, state) = init_app(Config::for_test(data)).await.unwrap();
    T {
        _dir: dir,
        app,
        state,
    }
}

async fn req_full(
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
    let new_cookie = resp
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
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, v, new_cookie)
}

async fn req(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (s, v, _) = req_full(app, method, uri, cookie, extra, body).await;
    (s, v)
}

async fn setup_and_login(t: &T) -> String {
    let (s, b, c) = req_full(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        &[],
        Some(json!({
            "username": "alice", "display_name": "Alice Owner", "password": "Owner-Strong-Pass-2026"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    if let Some(c) = c {
        return c;
    }
    let (s, b, c) = req_full(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({
            "username": "alice", "password": "Owner-Strong-Pass-2026", "client_type": "web"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    c.expect("login must return linas_session cookie")
}

fn entry<'a>(actor: &'a str, action: &'a str) -> audit::AuditEntry<'a> {
    audit::AuditEntry {
        actor_type: "user",
        actor_id: Some("u-test"),
        source_ip: Some("127.0.0.1"),
        user_agent: Some("audit-test"),
        action,
        resource_type: "test",
        resource_id: Some("r1"),
        outcome: "success",
        reason: None,
        metadata: json!({"actor": actor}),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_audit_appends_keep_hash_chain_and_hmac_valid() {
    let t = boot().await;
    let cookie = setup_and_login(&t).await;

    let mut handles = Vec::new();
    for i in 0..12 {
        let state = t.state.clone();
        handles.push(tokio::spawn(async move {
            for j in 0..4 {
                if (i + j) % 2 == 0 {
                    audit::record(&state.pool, &state.audit_lock, entry("mixed", "test.concurrent.record")).await.unwrap();
                } else {
                    let guard = audit::AuditLockGuard::acquire(&state.audit_lock).await;
                    let mut tx = state.pool.begin().await.unwrap();
                    // 同一事务内混写业务设置与审计，模拟真实业务事务持锁追加。
                    sqlx::query("INSERT INTO system_settings (id, key, value, updated_at, version) VALUES (?, ?, '1', datetime('now'), 1)")
                        .bind(format!("s-{i}-{j}")).bind(format!("test.concurrent.{i}.{j}"))
                        .execute(&mut *tx).await.unwrap();
                    audit::append_tx(&guard, &mut tx, entry("mixed", "test.concurrent.tx")).await.unwrap();
                    tx.commit().await.unwrap();
                    drop(guard);
                }
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let (s, v) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["valid"], json!(true), "{v}");
    assert!(v["checked"].as_u64().unwrap() >= 48);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retention_purge_and_anchor_keep_chain_valid_and_detect_tamper() {
    let t = boot().await;
    let cookie = setup_and_login(&t).await;

    // 在线保留按 ts 清理前缀，因此测试数据必须满足 ts 与 rowid 同序：
    // 清空登录阶段产生的当前事件，从创世哈希开始写入 3 条 200 天前的历史事件，
    // 再写当前事件（ts 参与哈希，故用规范拼接预计算链哈希，hmac 留空走历史兼容分支）。
    sqlx::query("DELETE FROM audit_events")
        .execute(&t.state.pool)
        .await
        .unwrap();
    let mut prev: String = "0".repeat(64);
    let old_ts =
        (Utc::now() - chrono::Duration::days(200)).to_rfc3339_opts(SecondsFormat::Millis, true);
    for i in 0..3 {
        let id = format!("019b0000-0000-7000-8000-{i:012x}");
        let action = "test.old.seed";
        let metadata = "{\"seed\":true}";
        let canonical = [
            prev.as_str(),
            id.as_str(),
            old_ts.as_str(),
            "system",
            "",
            "",
            "retention-test",
            action,
            "audit",
            "",
            "success",
            "",
            metadata,
        ]
        .join("\u{1f}");
        let hash = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        sqlx::query("INSERT INTO audit_events (id, ts, actor_type, user_agent, action, resource_type, outcome, metadata, prev_hash, hash, hmac) VALUES (?, ?, 'system', 'retention-test', ?, 'audit', 'success', ?, ?, ?, '')")
            .bind(&id).bind(&old_ts).bind(action).bind(metadata).bind(&prev).bind(&hash)
            .execute(&t.state.pool).await.unwrap();
        prev = hash;
    }
    audit::record(
        &t.state.pool,
        &t.state.audit_lock,
        entry("post-seed", "test.fresh"),
    )
    .await
    .unwrap();
    audit::record(
        &t.state.pool,
        &t.state.audit_lock,
        entry("post-seed-2", "test.fresh"),
    )
    .await
    .unwrap();

    linasd::security::audit_anchor_tick(&t.state).await;
    let (s, before) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        before["valid"],
        json!(true),
        "pre-purge anchor verification failed: {before}"
    );
    assert_eq!(before["anchor"]["matches"], json!(true), "{before}");

    sqlx::query("INSERT INTO system_settings (id, key, value, updated_at, version) VALUES (?, 'audit.retention_days', '30', datetime('now'), 1) ON CONFLICT(key) DO UPDATE SET value='30'")
        .bind(uuid::Uuid::new_v4().to_string()).execute(&t.state.pool).await.unwrap();
    linasd::security_ext::audit_retention_tick(&t.state).await;

    let floor: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'security.audit_chain_floor'",
    )
    .fetch_optional(&t.state.pool)
    .await
    .unwrap()
    .flatten();
    let floor_decoded = floor.and_then(|v| serde_json::from_str::<String>(&v).ok());
    assert_eq!(floor_decoded, Some(prev));

    let (s, after) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        after["valid"],
        json!(true),
        "post-purge chain/anchor must remain valid: {after}"
    );
    assert_eq!(after["purged_count"], json!(3));
    assert_eq!(
        after["anchor"]["matches"],
        json!(true),
        "pre-purge anchor must match exact absolute position: {after}"
    );

    // 篡改剩余链中间一行，校验器必须检出。
    let victim: String =
        sqlx::query_scalar("SELECT id FROM audit_events ORDER BY rowid ASC LIMIT 1 OFFSET 1")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    sqlx::query("DELETE FROM audit_events WHERE id = ?")
        .bind(&victim)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let (_, tampered) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(
        tampered["valid"],
        json!(false),
        "deleting middle row must fail verification: {tampered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_last_seen_is_throttled_and_write_failure_does_not_reject_request() {
    let t = boot().await;
    let cookie = setup_and_login(&t).await;
    let (s, _, cookie2) = req_full(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({
            "username": "alice", "password": "Owner-Strong-Pass-2026", "client_type": "web"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "second login failed");
    let cookie2 = cookie2.expect("second session cookie");

    // 会话 1：在首次节流窗口前把 DB last_seen_at 拨到 2 分钟前，首次请求应刷新它；窗口内再改旧值不应被覆盖。
    let s1: String =
        sqlx::query_scalar("SELECT id FROM sessions ORDER BY created_at DESC LIMIT 1 OFFSET 1")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
        .bind(
            (Utc::now() - chrono::Duration::minutes(2))
                .to_rfc3339_opts(SecondsFormat::Millis, true),
        )
        .bind(&s1)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let (s, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let after_first: String = sqlx::query_scalar("SELECT last_seen_at FROM sessions WHERE id = ?")
        .bind(&s1)
        .fetch_one(&t.state.pool)
        .await
        .unwrap();

    let backdated =
        (Utc::now() - chrono::Duration::seconds(90)).to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
        .bind(&backdated)
        .bind(&s1)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let (s, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let after_second: String = sqlx::query_scalar("SELECT last_seen_at FROM sessions WHERE id = ?")
        .bind(&s1)
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(
        after_second, backdated,
        "within 60s window last_seen_at must not be rewritten (was {after_first})"
    );

    // 会话 2：通过 SQLite 触发器让 last_seen_at UPDATE 必然失败，验证已认证请求仍返回 200 而非 500。
    // cookie2 对应最近创建的会话，且不同于上面的 s1。
    let second_id: String =
        sqlx::query_scalar("SELECT id FROM sessions WHERE id != ? ORDER BY rowid DESC LIMIT 1")
            .bind(&s1)
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
        .bind(
            (Utc::now() - chrono::Duration::minutes(3))
                .to_rfc3339_opts(SecondsFormat::Millis, true),
        )
        .bind(&second_id)
        .execute(&t.state.pool)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER test_fail_session_touch BEFORE UPDATE ON sessions WHEN NEW.last_seen_at != OLD.last_seen_at BEGIN SELECT RAISE(FAIL, 'touch blocked'); END")
        .execute(&t.state.pool).await.unwrap();
    let (s, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&cookie2),
        &[],
        None,
    )
    .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "session touch DB failure must not reject authenticated request"
    );
    sqlx::query("DROP TRIGGER test_fail_session_touch")
        .execute(&t.state.pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timezone_dbus_failure_does_not_hold_audit_lock() {
    let t = boot().await;
    let cookie = setup_and_login(&t).await;
    let (s, tz_body) = req(
        &t.app,
        Method::GET,
        "/api/v1/settings/timezone",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let version = tz_body["version"].as_i64().unwrap_or(1).to_string();

    let app2 = t.app.clone();
    let cookie2 = cookie.clone();
    let put_future = async move {
        req(
            &app2,
            Method::PUT,
            "/api/v1/settings/timezone",
            Some(&cookie2),
            &[("If-Match", &version)],
            Some(json!({"timezone": "UTC"})),
        )
        .await
    };
    let audit_future = async {
        // 即便外部 D-Bus 挂起或失败回滚，审计写入也必须在 2s 内独立完成。
        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..5 {
            tokio::time::timeout(
                Duration::from_secs(2),
                audit::record(
                    &t.state.pool,
                    &t.state.audit_lock,
                    entry("lock-test", "test.concurrent_with_dbus"),
                ),
            )
            .await
            .expect("audit write timed out waiting for audit_lock across D-Bus")
            .expect("audit record failed");
        }
    };
    let (_, _) = tokio::join!(put_future, audit_future);

    let (s, v) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["valid"], json!(true));
}
