use std::path::PathBuf;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, init_app, totp};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct TestApp {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    cookie: Option<String>,
}

async fn boot() -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_dir: PathBuf = dir.path().join("data");
    let (app, state) = init_app(Config::for_test(data_dir)).await.unwrap();
    TestApp {
        _dir: dir,
        app,
        state,
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, format!("linas_session={cookie}"));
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
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    Resp {
        status,
        headers,
        body,
        cookie,
    }
}

const OWNER_USER: &str = "alice";
const OWNER_NAME: &str = "Alice Owner";
const OWNER_PASS: &str = "Owner-Strong-Pass-2026";

async fn setup_owner(t: &TestApp) -> Resp {
    send(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": OWNER_USER, "display_name": OWNER_NAME, "password": OWNER_PASS})),
    )
    .await
}

async fn login(t: &TestApp, password: &str, remember: bool) -> Resp {
    send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": OWNER_USER, "password": password, "client_type": "web", "remember_device": remember})),
    )
    .await
}

async fn enroll_totp(t: &TestApp, cookie: &str) -> (String, Vec<String>, u64) {
    let setup = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK, "totp setup: {}", setup.body);
    let secret = setup.body["secret"].as_str().unwrap().to_string();
    // 用当前时间步的前一步完成注册：服务端允许 ±1 窗口，但会把 last_step 记为注册步；这样后续两次验证都能在同一窗口内使用更大时间步，不会因测试耗时跨 30 秒边界而偶发失败。
    let step = ((chrono::Utc::now().timestamp() as u64) / 30).saturating_sub(1);
    let code = totp::code_at(&secret, step).unwrap();
    let enable = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(cookie),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(
        enable.status,
        StatusCode::OK,
        "totp enable: {}",
        enable.body
    );
    let codes: Vec<String> = enable.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    (secret, codes, step)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_enrollment_and_problem_json() {
    let t = boot().await;

    let health = send(&t.app, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.body["status"], "ok");
    assert!(health.headers.get("x-request-id").is_some());

    let status = send(&t.app, Method::GET, "/api/v1/setup/status", None, None).await;
    assert_eq!(status.body["owner_exists"], false);
    assert_eq!(status.body["storage_ready"], false);
    assert_eq!(status.body["hostname"], "linas-test");

    let weak = send(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "root", "display_name": "Alice", "password": "password"})),
    )
    .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(weak.body["code"], "LINAS-VALID-001");
    assert_eq!(
        weak.headers.get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json; charset=utf-8"
    );
    let fields: Vec<&str> = weak.body["field_errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert!(fields.contains(&"username"));
    assert!(fields.contains(&"password"));
    assert!(!weak.body["trace_id"].as_str().unwrap().is_empty());

    let malformed = send(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "alice", "display_name": "Alice", "password": OWNER_PASS, "extra": true})),
    )
    .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.body["code"], "LINAS-VALID-001");
    assert_eq!(
        malformed.body["trace_id"].as_str().unwrap(),
        malformed
            .headers
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap()
    );

    let created = setup_owner(&t).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["role"], "owner");
    let again = setup_owner(&t).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    let after_setup = send(&t.app, Method::GET, "/api/v1/setup/status", None, None).await;
    assert_eq!(after_setup.body["owner_exists"], true);
    assert_eq!(after_setup.body["storage_ready"], false);

    let first_login = login(&t, OWNER_PASS, false).await;
    assert_eq!(first_login.status, StatusCode::OK, "{}", first_login.body);
    assert_eq!(first_login.body["status"], "active");
    // 默认双因素认证可选：Owner 首次登录即可使用业务接口，不强制注册 MFA。
    assert_eq!(first_login.body["mfa_enrollment_required"], false);
    let default_cookie = first_login.cookie.clone().expect("cookie");
    assert_eq!(
        first_login.body["capabilities"].as_array().unwrap().len(),
        16
    );
    let default_sessions = send(
        &t.app,
        Method::GET,
        "/api/v1/account/sessions",
        Some(&default_cookie),
        None,
    )
    .await;
    assert_eq!(
        default_sessions.status,
        StatusCode::OK,
        "{}",
        default_sessions.body
    );

    // 管理员显式开启 admin_mfa_required 后，才强制未绑定用户注册 MFA。
    let enable_admin_mfa = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&default_cookie),
        &[("if-match", "\"1\"")],
        Some(policy_body()),
    )
    .await;
    assert_eq!(
        enable_admin_mfa.status,
        StatusCode::OK,
        "{}",
        enable_admin_mfa.body
    );

    let forced_login = login(&t, OWNER_PASS, false).await;
    assert_eq!(forced_login.status, StatusCode::OK, "{}", forced_login.body);
    assert_eq!(forced_login.body["mfa_enrollment_required"], true);
    let cookie = forced_login.cookie.expect("cookie");

    let allowed = send(
        &t.app,
        Method::GET,
        "/api/v1/account/sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(allowed.status, StatusCode::FORBIDDEN);
    assert_eq!(allowed.body["code"], "LINAS-MFA-ENROLL-REQUIRED");

    let setup = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK);
    let bad = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(&cookie),
        Some(json!({"code": "000000"})),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.body["code"], "LINAS-AUTH-002");

    let (_, codes, _) = enroll_totp(&t, &cookie).await;
    assert_eq!(codes.len(), 10);
    assert!(codes[0].contains('-'));

    let me = send(&t.app, Method::GET, "/api/v1/auth/me", Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    assert_eq!(me.body["mfa_enrollment_required"], false);
    assert_eq!(me.body["recovery_codes_remaining"], 10);
    assert_eq!(me.body["effective_role"], "owner");
    assert!(me.body["user"].get("password_hash").is_none());

    let sessions = send(
        &t.app,
        Method::GET,
        "/api/v1/account/sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(sessions.status, StatusCode::OK);
    assert!(sessions.body["items"].as_array().unwrap().len() >= 1);
    assert!(
        sessions.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["current"] == true)
    );

    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let me_after = send(&t.app, Method::GET, "/api/v1/auth/me", Some(&cookie), None).await;
    assert_eq!(me_after.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me_after.body["code"], "LINAS-AUTH-001");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lockout_idle_timeout_and_audit_chain() {
    let t = boot().await;
    assert_eq!(setup_owner(&t).await.status, StatusCode::CREATED);

    for attempt in 1..=4 {
        let resp = login(&t, "wrong-password-123", false).await;
        assert_eq!(
            resp.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {}",
            resp.body
        );
        assert_eq!(resp.body["code"], "LINAS-AUTH-001");
        assert_eq!(resp.body["detail"], "用户名或密码错误");
    }
    let fifth = login(&t, "wrong-password-123", false).await;
    assert_eq!(fifth.status, StatusCode::LOCKED);
    assert_eq!(fifth.body["code"], "LINAS-AUTH-003");
    assert!(fifth.body["locked_until"].as_str().is_some());
    let sixth = login(&t, OWNER_PASS, false).await;
    assert_eq!(sixth.status, StatusCode::LOCKED);

    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(OWNER_USER)
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET locked_until = NULL, failed_login_count = 0 WHERE id = ?")
        .bind(&user_id)
        .execute(&t.state.pool)
        .await
        .unwrap();

    let active = login(&t, OWNER_PASS, false).await;
    assert_eq!(active.status, StatusCode::OK);
    let cookie = active.cookie.unwrap();
    let past = (chrono::Utc::now() - chrono::Duration::hours(2))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE user_id = ? AND state = 'active'")
        .bind(&past)
        .bind(&user_id)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let expired = send(&t.app, Method::GET, "/api/v1/auth/me", Some(&cookie), None).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.body["code"], "LINAS-AUTH-001");

    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT prev_hash, hash FROM audit_events ORDER BY rowid ASC")
            .fetch_all(&t.state.pool)
            .await
            .unwrap();
    assert!(rows.len() >= 6, "audit rows: {}", rows.len());
    assert_eq!(rows[0].0, "0".repeat(64));
    for pair in rows.windows(2) {
        assert_eq!(pair[1].0, pair[0].1, "audit hash chain must be continuous");
        assert_ne!(pair[0].1, pair[1].1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mfa_login_replay_recovery_and_password_change() {
    let t = boot().await;
    assert_eq!(setup_owner(&t).await.status, StatusCode::CREATED);
    let first = login(&t, OWNER_PASS, false).await;
    let session_a = first.cookie.clone().unwrap();
    let (secret, codes, enroll_step) = enroll_totp(&t, &session_a).await;

    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&session_a),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let pending = login(&t, OWNER_PASS, true).await;
    assert_eq!(pending.status, StatusCode::OK, "{}", pending.body);
    assert_eq!(pending.body["status"], "mfa_required");
    assert_eq!(pending.body["mfa_methods"], json!(["totp"]));
    let pending_cookie = pending.cookie.clone().unwrap();
    let blocked = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&pending_cookie),
        None,
    )
    .await;
    assert_eq!(blocked.status, StatusCode::UNAUTHORIZED);

    // TOTP 校验窗口为当前时间步 ±1；测试耗时可能跨过 30 秒边界，按当前时间步生成下一个可用验证码。
    let now_step = (chrono::Utc::now().timestamp() as u64) / 30;
    let next_step = now_step.max(enroll_step + 1);
    let code = totp::code_at(&secret, next_step).unwrap();
    let verify = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&pending_cookie),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.body);
    assert_eq!(verify.body["status"], "active");
    let session_a = verify.cookie.clone().unwrap();

    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&session_a),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let pending_replay = login(&t, OWNER_PASS, false).await;
    let pending_replay_cookie = pending_replay.cookie.clone().unwrap();
    let replay = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&pending_replay_cookie),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay.body["code"], "LINAS-AUTH-002");
    assert!(
        replay.body["detail"]
            .as_str()
            .unwrap()
            .contains("还可尝试 4 次")
    );

    let recovery = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/recovery",
        Some(&pending_replay_cookie),
        Some(json!({"code": codes[0]})),
    )
    .await;
    assert_eq!(recovery.status, StatusCode::OK, "{}", recovery.body);
    assert_eq!(recovery.body["status"], "active");
    assert_eq!(recovery.body["recovery_codes_remaining"], 9);
    let session_b = recovery.cookie.clone().unwrap();

    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&session_a),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let pending = login(&t, OWNER_PASS, false).await;
    let pending_cookie = pending.cookie.clone().unwrap();
    let now_step_b = (chrono::Utc::now().timestamp() as u64) / 30;
    let next_step_b = now_step_b.max(next_step + 1);
    let verify = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&pending_cookie),
        Some(json!({"code": totp::code_at(&secret, next_step_b).unwrap()})),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.body);
    let session_a = verify.cookie.clone().unwrap();

    let pending_b = login(&t, OWNER_PASS, false).await;
    let pending_b_cookie = pending_b.cookie.clone().unwrap();
    let recovery_b = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/recovery",
        Some(&pending_b_cookie),
        Some(json!({"code": codes[1]})),
    )
    .await;
    assert_eq!(recovery_b.status, StatusCode::OK, "{}", recovery_b.body);
    let session_b2 = recovery_b.cookie.clone().unwrap();

    let reused = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/recovery",
        Some(&pending_b_cookie),
        Some(json!({"code": codes[1]})),
    )
    .await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);

    let bad_current = send(
        &t.app,
        Method::POST,
        "/api/v1/account/password",
        Some(&session_a),
        Some(json!({"current_password": "not-current-password", "new_password": "New-Owner-Pass-2026!"})),
    )
    .await;
    assert_eq!(bad_current.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_current.body["code"], "LINAS-AUTH-001");

    let changed = send(
        &t.app,
        Method::POST,
        "/api/v1/account/password",
        Some(&session_a),
        Some(json!({"current_password": OWNER_PASS, "new_password": "New-Owner-Pass-2026!", "revoke_other_sessions": true})),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert!(changed.body["revoked_other_sessions"].as_u64().unwrap() >= 2);
    let me_a = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&session_a),
        None,
    )
    .await;
    assert_eq!(me_a.status, StatusCode::OK);
    let me_b = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&session_b2),
        None,
    )
    .await;
    assert_eq!(me_b.status, StatusCode::UNAUTHORIZED);
    let _ = session_b;

    let old_pass = login(&t, OWNER_PASS, false).await;
    assert_eq!(old_pass.status, StatusCode::UNAUTHORIZED);
    let new_pass = login(&t, "New-Owner-Pass-2026!", false).await;
    assert_eq!(new_pass.status, StatusCode::OK);
    assert_eq!(new_pass.body["status"], "mfa_required");
}

fn policy_body() -> Value {
    json!({
        "login_failure_threshold": 5,
        "lock_minutes": 15,
        "owner_local_unlock": true,
        "admin_mfa_required": true,
        "operator_mfa_required": false,
        "user_mfa_required": false,
        "passkey_enabled": true,
        "web_idle_minutes": 30,
        "desktop_idle_minutes": 10,
        "session_absolute_hours": 12,
        "remember_device_days": 30,
        "max_concurrent_sessions": 32,
        "api_token_enabled": true,
        "api_token_max_validity_days": 365,
        "api_token_allow_never_expire": false
    })
}

async fn send_with_headers(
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
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    Resp {
        status,
        headers,
        body,
        cookie,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_policy_is_optional_and_editable_without_mfa() {
    let t = boot().await;
    assert_eq!(setup_owner(&t).await.status, StatusCode::CREATED);
    let first = login(&t, OWNER_PASS, false).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body["mfa_enrollment_required"], false);
    let cookie = first.cookie.expect("cookie");

    let get = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    assert_eq!(get.body["policy"]["admin_mfa_required"], false);

    let enabled = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "\"1\"")],
        Some(policy_body()),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    assert_eq!(enabled.body["version"], 2);
    assert_eq!(enabled.body["policy"]["admin_mfa_required"], true);

    // 策略开启后，未绑定 MFA 的当前会话立即被限制到绑定流程；完成自愿绑定后可正常关闭策略。
    let blocked_after_enable = send(
        &t.app,
        Method::GET,
        "/api/v1/account/sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(blocked_after_enable.status, StatusCode::FORBIDDEN);
    assert_eq!(
        blocked_after_enable.body["code"],
        "LINAS-MFA-ENROLL-REQUIRED"
    );
    let _ = enroll_totp(&t, &cookie).await;

    let mut disable = policy_body();
    disable["admin_mfa_required"] = json!(false);
    let updated = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "\"2\"")],
        Some(disable),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["version"], 3);
    assert_eq!(updated.body["policy"]["admin_mfa_required"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mfa_optional_migration_0041_clears_legacy_admin_force_flags() {
    let t = boot().await;
    assert_eq!(setup_owner(&t).await.status, StatusCode::CREATED);
    let first = login(&t, OWNER_PASS, false).await;
    assert_eq!(first.body["mfa_enrollment_required"], false);
    let cookie = first.cookie.expect("cookie");

    // 新建管理员账户不再默认写入 mfa_required=1。
    let created_admin = send(
        &t.app,
        Method::POST,
        "/api/v1/users",
        Some(&cookie),
        Some(json!({
            "username": "bob_admin",
            "display_name": "Bob Admin",
            "role": "admin",
            "password": "Bob-Admin-Pass-2026!"
        })),
    )
    .await;
    assert_eq!(
        created_admin.status,
        StatusCode::CREATED,
        "{}",
        created_admin.body
    );
    let admin_mfa_flag: i64 =
        sqlx::query_scalar("SELECT mfa_required FROM users WHERE username = 'bob_admin'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(admin_mfa_flag, 0);
    let admin_login = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": "bob_admin", "password": "Bob-Admin-Pass-2026!", "client_type": "web"})),
    )
    .await;
    assert_eq!(admin_login.status, StatusCode::OK, "{}", admin_login.body);
    assert_eq!(admin_login.body["status"], "active");
    assert_eq!(admin_login.body["mfa_enrollment_required"], false);

    // 模拟 0026 遗留的 auth.policy 强制 true 与账户级 mfa_required=1。
    sqlx::query("UPDATE system_settings SET value = json_set(value, '$.admin_mfa_required', json('true')) WHERE key = 'auth.policy'")
        .execute(&t.state.pool).await.unwrap();
    sqlx::query("UPDATE users SET mfa_required = 1 WHERE username = 'bob_admin'")
        .execute(&t.state.pool)
        .await
        .unwrap();

    let migration_sql = include_str!("../migrations/0041_optional_mfa_default.sql");
    let clean_sql = migration_sql
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for stmt in clean_sql
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sqlx::query(stmt).execute(&t.state.pool).await.unwrap();
    }

    let policy_json: String =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'auth.policy'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    let stored_policy: serde_json::Value = serde_json::from_str(&policy_json).unwrap();
    assert_eq!(stored_policy["admin_mfa_required"], false);
    let flag_after: i64 =
        sqlx::query_scalar("SELECT mfa_required FROM users WHERE username = 'bob_admin'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(flag_after, 0);

    // 已绑定 TOTP 且被显式要求保持 MFA 的用户不被迁移清除；重复执行迁移幂等。
    sqlx::query("UPDATE users SET mfa_required = 1, mfa_methods = '[\"totp\"]' WHERE username = 'bob_admin'")
        .execute(&t.state.pool).await.unwrap();
    let clean_sql = migration_sql
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for stmt in clean_sql
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sqlx::query(stmt).execute(&t.state.pool).await.unwrap();
    }
    let bound_flag: i64 =
        sqlx::query_scalar("SELECT mfa_required FROM users WHERE username = 'bob_admin'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(bound_flag, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_policy_fixed_fields_version_reverify_and_recent_mfa() {
    let t = boot().await;
    assert_eq!(setup_owner(&t).await.status, StatusCode::CREATED);
    let first = login(&t, OWNER_PASS, false).await;
    let cookie = first.cookie.clone().unwrap();
    let (secret, _codes, step) = enroll_totp(&t, &cookie).await;

    let get = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    assert_eq!(get.body["version"], 1);
    assert_eq!(get.body["policy"]["login_failure_threshold"], 5);
    assert_eq!(get.body["policy"]["admin_mfa_required"], false);
    assert_eq!(get.body["policy"]["owner_local_unlock"], true);
    assert_eq!(get.headers.get(header::ETAG).unwrap(), "\"1\"");

    // 账户已启用 MFA 后，修改认证策略属于敏感操作：实现要求 15 分钟内完成二次验证，
    // 否则返回 403 LINAS-POLICY-DENIED（reverify_required）。这里先完成一次密码二次验证，
    // 后面的用例再单独验证“验证过期后会被拒绝”的路径。
    let verified_now = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/reverify",
        Some(&cookie),
        Some(json!({"password": OWNER_PASS})),
    )
    .await;
    assert_eq!(verified_now.status, StatusCode::OK, "{}", verified_now.body);
    assert_eq!(verified_now.body["verified"], true);

    let mut fixed = policy_body();
    fixed["owner_local_unlock"] = json!(false);
    let denied = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "\"1\"")],
        Some(fixed),
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.body["code"], "LINAS-POLICY-FIXED");
    let after_denied = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(after_denied.body["version"], 1);
    assert_eq!(after_denied.body["policy"]["owner_local_unlock"], true);
    assert_eq!(after_denied.body["policy"]["admin_mfa_required"], false);
    let denied_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'settings.auth_policy.update' AND outcome = 'denied'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(denied_audits, 1);

    let missing_version = send(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        Some(policy_body()),
    )
    .await;
    assert_eq!(missing_version.status, StatusCode::BAD_REQUEST);
    assert_eq!(missing_version.body["code"], "LINAS-VALID-001");

    let stale = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "99")],
        Some(policy_body()),
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["code"], "LINAS-VERSION-001");
    assert_eq!(stale.body["version"], 1);
    assert_eq!(stale.body["current"]["version"], 1);
    assert_eq!(
        stale.body["current"]["policy"]["login_failure_threshold"],
        5
    );

    let mut invalid = policy_body();
    invalid["login_failure_threshold"] = json!(2);
    let invalid_resp = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "1")],
        Some(invalid),
    )
    .await;
    assert_eq!(invalid_resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        invalid_resp.body["field_errors"][0]["field"],
        "login_failure_threshold"
    );

    let mut changed = policy_body();
    changed["login_failure_threshold"] = json!(7);
    changed["lock_minutes"] = json!(20);
    changed["operator_mfa_required"] = json!(true);
    changed["remember_device_days"] = json!(7);
    let updated = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "1")],
        Some(changed),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["version"], 2);
    assert_eq!(updated.body["policy"]["login_failure_threshold"], 7);
    assert_eq!(updated.headers.get(header::ETAG).unwrap(), "\"2\"");
    let stored: String =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'auth.policy'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&stored).unwrap()["operator_mfa_required"],
        true
    );

    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(OWNER_USER)
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    let old = (chrono::Utc::now() - chrono::Duration::minutes(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("UPDATE sessions SET mfa_verified_at = ? WHERE user_id = ?")
        .bind(&old)
        .bind(&user_id)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let reverify_required = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "2")],
        Some(policy_body()),
    )
    .await;
    assert_eq!(reverify_required.status, StatusCode::FORBIDDEN);
    assert_eq!(reverify_required.body["code"], "LINAS-POLICY-DENIED");
    assert_eq!(reverify_required.body["reverify_required"], true);

    let neither = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/reverify",
        Some(&cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(neither.status, StatusCode::UNPROCESSABLE_ENTITY);
    let wrong_pw = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/reverify",
        Some(&cookie),
        Some(json!({"password": "wrong-password-xyz"})),
    )
    .await;
    assert_eq!(wrong_pw.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong_pw.body["code"], "LINAS-AUTH-001");
    let reverified = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/reverify",
        Some(&cookie),
        Some(json!({"password": OWNER_PASS})),
    )
    .await;
    assert_eq!(reverified.status, StatusCode::OK, "{}", reverified.body);
    assert_eq!(reverified.body["verified"], true);
    assert_eq!(reverified.body["method"], "password");
    let updated3 = send_with_headers(
        &t.app,
        Method::PUT,
        "/api/v1/settings/auth-policy",
        Some(&cookie),
        &[("if-match", "2")],
        Some(policy_body()),
    )
    .await;
    assert_eq!(updated3.status, StatusCode::OK, "{}", updated3.body);
    assert_eq!(updated3.body["version"], 3);

    let old_again = (chrono::Utc::now() - chrono::Duration::minutes(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("UPDATE sessions SET mfa_verified_at = ?, failed_mfa_count = 0 WHERE user_id = ?")
        .bind(&old_again)
        .bind(&user_id)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let totp_code = totp::code_at(&secret, step + 1).unwrap();
    let totp_reverify = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/reverify",
        Some(&cookie),
        Some(json!({"code": totp_code})),
    )
    .await;
    assert_eq!(
        totp_reverify.status,
        StatusCode::OK,
        "{}",
        totp_reverify.body
    );
    assert_eq!(totp_reverify.body["method"], "totp");
    let replay = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/reverify",
        Some(&cookie),
        Some(json!({"code": totp_code})),
    )
    .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay.body["code"], "LINAS-AUTH-002");
    let invalid_code = totp::code_at(&secret, step + 10).unwrap();
    for _ in 0..2 {
        let failed = send(
            &t.app,
            Method::POST,
            "/api/v1/auth/reverify",
            Some(&cookie),
            Some(json!({"code": invalid_code})),
        )
        .await;
        assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    }
    let revoked = send(&t.app, Method::GET, "/api/v1/auth/me", Some(&cookie), None).await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
}
