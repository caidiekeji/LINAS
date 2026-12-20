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
    let step = (chrono::Utc::now().timestamp() as u64) / 30;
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

#[tokio::test]
async fn bootstrap_enrollment_and_problem_json() {
    let t = boot().await;

    let health = send(&t.app, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.body["status"], "ok");
    assert!(health.headers.get("x-request-id").is_some());

    let status = send(&t.app, Method::GET, "/api/v1/setup/status", None, None).await;
    assert_eq!(status.body["owner_exists"], false);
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

    let first_login = login(&t, OWNER_PASS, false).await;
    assert_eq!(first_login.status, StatusCode::OK, "{}", first_login.body);
    assert_eq!(first_login.body["status"], "active");
    assert_eq!(first_login.body["mfa_enrollment_required"], true);
    let cookie = first_login.cookie.expect("cookie");
    assert_eq!(
        first_login.body["capabilities"].as_array().unwrap().len(),
        16
    );

    let blocked = send(
        &t.app,
        Method::GET,
        "/api/v1/account/sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert_eq!(blocked.body["code"], "LINAS-MFA-ENROLL-REQUIRED");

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
    assert_eq!(sessions.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(sessions.body["items"][0]["current"], true);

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

#[tokio::test]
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
        assert_eq!(resp.body["detail"], "用户名或口令错误");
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

#[tokio::test]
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

    let next_step = enroll_step + 1;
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
    let verify = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&pending_cookie),
        Some(json!({"code": totp::code_at(&secret, enroll_step + 2).unwrap()})),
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
