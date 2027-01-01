use std::path::PathBuf;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, crypto::hash_password, init_app, totp};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_authenticator_rs::{AuthenticatorBackend, prelude::Url, softpasskey::SoftPasskey};
use webauthn_rs::prelude::CreationChallengeResponse;

struct TestApp {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

struct Resp {
    status: StatusCode,
    #[allow(dead_code)]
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
const BOB_PASS: &str = "Bob-Strong-Pass-2026";
const CAROL_PASS: &str = "Carol-Strong-Pass-2026";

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

async fn login(t: &TestApp, username: &str, password: &str) -> Resp {
    send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({
            "username": username,
            "password": password,
            "client_type": "web",
            "remember_device": false
        })),
    )
    .await
}

async fn enroll_totp(t: &TestApp, cookie: &str) -> (String, u64) {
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
    (secret, step)
}

async fn insert_user(t: &TestApp, username: &str, role: &str, password: &str) -> String {
    let id = Uuid::now_v7().to_string();
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let hash = hash_password(password).unwrap();
    sqlx::query(
        "INSERT INTO users \
         (id, username, display_name, role, auth_source, status, uid, gid, mfa_required, mfa_methods, \
          password_hash, password_changed_at, must_change_password, failed_login_count, version, created_at, updated_at) \
         VALUES (?, ?, ?, ?, 'local', 'active', ?, ?, 0, '[]', ?, ?, 0, 0, 1, ?, ?)",
    )
    .bind(&id)
    .bind(username)
    .bind(format!("{username} Test"))
    .bind(role)
    .bind(if username == "bob" { 10001 } else { 10002 })
    .bind(if username == "bob" { 20001 } else { 20002 })
    .bind(&hash)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(self_pool(t))
    .await
    .unwrap();
    id
}

fn self_pool(t: &TestApp) -> &sqlx::SqlitePool {
    &t.state.pool
}

async fn set_policy(t: &TestApp, field: &str, value: Value) {
    let raw: String =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'auth.policy'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    let mut policy: Value = serde_json::from_str(&raw).unwrap();
    policy[field] = value;
    sqlx::query("UPDATE system_settings SET value = ?, updated_at = ? WHERE key = 'auth.policy'")
        .bind(policy.to_string())
        .bind(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .execute(&t.state.pool)
        .await
        .unwrap();
}

async fn register_passkey(t: &TestApp, cookie: &str, token: &mut SoftPasskey, name: &str) -> Resp {
    let start = send(
        &t.app,
        Method::POST,
        "/api/v1/account/passkeys/registration/start",
        Some(cookie),
        Some(json!({"name": name})),
    )
    .await;
    if start.status != StatusCode::OK {
        return start;
    }
    let challenge_id = start.body["challenge_id"].as_str().unwrap().to_string();
    let options: CreationChallengeResponse =
        serde_json::from_value(start.body["options"].clone()).unwrap();
    let origin = Url::parse("https://linas.test").unwrap();
    let credential = token
        .perform_register(origin, options.public_key, 30_000)
        .unwrap();
    send(
        &t.app,
        Method::POST,
        "/api/v1/account/passkeys/registration/finish",
        Some(cookie),
        Some(json!({
            "challenge_id": challenge_id,
            "credential": serde_json::to_value(credential).unwrap()
        })),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_registration_login_and_totp_disable_flow() {
    let t = boot().await;
    // 默认策略已改为 MFA 可选；该用例验证强制 MFA 下最后一个因子不可移除，需显式开启管理员强制 MFA。
    set_policy(&t, "admin_mfa_required", json!(true)).await;
    let owner = setup_owner(&t).await;
    assert_eq!(owner.status, StatusCode::CREATED);
    let owner_login = login(&t, OWNER_USER, OWNER_PASS).await;
    assert_eq!(owner_login.status, StatusCode::OK, "{}", owner_login.body);
    let owner_cookie = owner_login.cookie.unwrap();
    let (owner_secret, owner_step) = enroll_totp(&t, &owner_cookie).await;

    // Owner has TOTP + passkey; disabling TOTP keeps passkey so forced MFA is still satisfied.
    let mut owner_token = SoftPasskey::new(true);
    let owner_reg = register_passkey(&t, &owner_cookie, &mut owner_token, "Owner Key").await;
    assert_eq!(owner_reg.status, StatusCode::CREATED, "{}", owner_reg.body);
    let owner_passkey_id = owner_reg.body["passkey"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(me.body["user"]["mfa_methods"], json!(["totp", "passkey"]));
    let list = send(
        &t.app,
        Method::GET,
        "/api/v1/account/passkeys",
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body["passkeys"].as_array().unwrap().len(), 1);
    assert_eq!(list.body["passkeys"][0]["name"], "Owner Key");
    assert!(list.body["passkeys"][0]["last_used_at"].is_null());

    let wrong = send(
        &t.app,
        Method::POST,
        "/api/v1/account/mfa/totp/disable",
        Some(&owner_cookie),
        Some(json!({"current_password": "Wrong-Password-2026"})),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong.body["code"], "LINAS-AUTH-001");

    let disable = send(
        &t.app,
        Method::POST,
        "/api/v1/account/mfa/totp/disable",
        Some(&owner_cookie),
        Some(json!({"current_password": OWNER_PASS})),
    )
    .await;
    assert_eq!(disable.status, StatusCode::OK, "{}", disable.body);
    assert_eq!(disable.body["totp_enabled"], false);
    assert_eq!(disable.body["mfa_methods"], json!(["passkey"]));

    let me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(me.body["user"]["mfa_methods"], json!(["passkey"]));
    assert_eq!(me.body["recovery_codes_remaining"], 0);

    // Last passkey is protected by forced MFA for Owner.
    let remove_blocked = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/account/passkeys/{owner_passkey_id}/remove"),
        Some(&owner_cookie),
        Some(json!({"current_password": OWNER_PASS})),
    )
    .await;
    assert_eq!(
        remove_blocked.status,
        StatusCode::CONFLICT,
        "{}",
        remove_blocked.body
    );
    assert_eq!(remove_blocked.body["code"], "LINAS-AUTHZ-001");
    assert!(
        remove_blocked.body["detail"]
            .as_str()
            .unwrap()
            .contains("强制 MFA")
    );

    // Logout, then login through passkey only (TOTP is gone).
    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&owner_cookie),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let pending = login(&t, OWNER_USER, OWNER_PASS).await;
    assert_eq!(pending.status, StatusCode::OK);
    assert_eq!(pending.body["status"], "mfa_required");
    assert_eq!(pending.body["mfa_methods"], json!(["passkey"]));
    let pending_cookie = pending.cookie.unwrap();

    let start = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/start",
        Some(&pending_cookie),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let challenge_id = start.body["challenge_id"].as_str().unwrap().to_string();
    let options: webauthn_rs::prelude::RequestChallengeResponse =
        serde_json::from_value(start.body["options"].clone()).unwrap();
    let credential = owner_token
        .perform_auth(
            Url::parse("https://linas.test").unwrap(),
            options.public_key,
            30_000,
        )
        .unwrap();
    let finish = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/finish",
        Some(&pending_cookie),
        Some(json!({
            "challenge_id": challenge_id,
            "credential": serde_json::to_value(&credential).unwrap()
        })),
    )
    .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    assert_eq!(finish.body["status"], "active");
    let active_cookie = finish.cookie.unwrap();

    // Replaying the consumed challenge must fail.
    let replay = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/finish",
        Some(&pending_cookie),
        Some(json!({
            "challenge_id": challenge_id,
            "credential": credential
        })),
    )
    .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay.body["code"], "LINAS-AUTH-002");

    let list = send(
        &t.app,
        Method::GET,
        "/api/v1/account/passkeys",
        Some(&active_cookie),
        None,
    )
    .await;
    assert!(!list.body["passkeys"][0]["last_used_at"].is_null());
    let _ = (owner_secret, owner_step);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_max_one_remove_policy_and_disabled_policy() {
    let t = boot().await;
    let owner = setup_owner(&t).await;
    assert_eq!(owner.status, StatusCode::CREATED);
    let owner_login = login(&t, OWNER_USER, OWNER_PASS).await;
    assert_eq!(owner_login.status, StatusCode::OK, "{}", owner_login.body);
    let owner_cookie = owner_login.cookie.unwrap();

    // Disabled passkey switch blocks registration and login.
    set_policy(&t, "passkey_enabled", json!(false)).await;
    let mut owner_token = SoftPasskey::new(true);
    let denied = register_passkey(&t, &owner_cookie, &mut owner_token, "Blocked Key").await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.body["code"], "LINAS-AUTHZ-001");
    set_policy(&t, "passkey_enabled", json!(true)).await;

    // A regular user can enroll TOTP and passkeys, up to the 8-key limit.
    let bob_id = insert_user(&t, "bob", "user", BOB_PASS).await;
    let login_bob = login(&t, "bob", BOB_PASS).await;
    assert_eq!(login_bob.status, StatusCode::OK, "{}", login_bob.body);
    let bob_cookie = login_bob.cookie.unwrap();
    let (bob_secret, bob_step) = enroll_totp(&t, &bob_cookie).await;
    let me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(me.body["user"]["mfa_methods"], json!(["totp"]));

    let mut bob_tokens: Vec<SoftPasskey> = Vec::new();
    let mut first_token = SoftPasskey::new(true);
    let first = register_passkey(&t, &bob_cookie, &mut first_token, "Laptop").await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let first_passkey_id = first.body["passkey"]["id"].as_str().unwrap().to_string();
    bob_tokens.push(first_token);
    for i in 1..8 {
        let mut token = SoftPasskey::new(true);
        let reg = register_passkey(&t, &bob_cookie, &mut token, &format!("Key {i}")).await;
        assert_eq!(reg.status, StatusCode::CREATED, "key {i}: {}", reg.body);
        bob_tokens.push(token);
    }
    let mut extra = SoftPasskey::new(true);
    let ninth = register_passkey(&t, &bob_cookie, &mut extra, "Ninth").await;
    assert_eq!(ninth.status, StatusCode::CONFLICT, "{}", ninth.body);
    assert!(ninth.body["detail"].as_str().unwrap().contains("8"));

    // TOTP can be disabled with a current TOTP code as the alternate factor; passkeys survive.
    let code = totp::code_at(&bob_secret, bob_step + 1).unwrap();
    let disable = send(
        &t.app,
        Method::POST,
        "/api/v1/account/mfa/totp/disable",
        Some(&bob_cookie),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(disable.status, StatusCode::OK, "{}", disable.body);
    assert_eq!(disable.body["totp_enabled"], false);
    assert_eq!(disable.body["mfa_methods"], json!(["passkey"]));
    let me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(me.body["user"]["mfa_methods"], json!(["passkey"]));

    // Reusing the same TOTP step must fail.
    let again = send(
        &t.app,
        Method::POST,
        "/api/v1/account/mfa/totp/disable",
        Some(&bob_cookie),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "LINAS-STATE-001");

    // With user_mfa_required=true, removing non-last passkeys is allowed.
    set_policy(&t, "user_mfa_required", json!(true)).await;
    let list = send(
        &t.app,
        Method::GET,
        "/api/v1/account/passkeys",
        Some(&bob_cookie),
        None,
    )
    .await;
    for item in list.body["passkeys"].as_array().unwrap().iter().skip(1) {
        let id = item["id"].as_str().unwrap();
        let removed = send(
            &t.app,
            Method::POST,
            &format!("/api/v1/account/passkeys/{id}/remove"),
            Some(&bob_cookie),
            Some(json!({"current_password": BOB_PASS})),
        )
        .await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    }
    // Still one remains and policy still requires MFA, so the last one is protected.
    let last = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/account/passkeys/{first_passkey_id}/remove"),
        Some(&bob_cookie),
        Some(json!({"current_password": BOB_PASS})),
    )
    .await;
    assert_eq!(last.status, StatusCode::CONFLICT);

    // Policy allows no MFA: removing the final passkey succeeds and login no longer needs MFA.
    set_policy(&t, "user_mfa_required", json!(false)).await;
    let removed = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/account/passkeys/{first_passkey_id}/remove"),
        Some(&bob_cookie),
        Some(json!({"current_password": BOB_PASS})),
    )
    .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(removed.body["mfa_methods"], json!([]));
    let me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(me.body["user"]["mfa_methods"], json!([]));

    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let direct = login(&t, "bob", BOB_PASS).await;
    assert_eq!(direct.status, StatusCode::OK, "{}", direct.body);
    assert_eq!(direct.body["status"], "active");
    assert!(direct.cookie.is_some());

    // Audit records exist for registration, login, disable, removal.
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE actor_id = ? ORDER BY rowid ASC")
            .bind(&bob_id)
            .fetch_all(&t.state.pool)
            .await
            .unwrap();
    assert!(actions.iter().any(|a| a == "auth.mfa.passkey.registered"));
    assert!(actions.iter().any(|a| a == "auth.mfa.totp.disabled"));
    assert!(actions.iter().any(|a| a == "auth.mfa.passkey.removed"));
    let _ = bob_step;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_disable_blocked_when_policy_requires_mfa_without_other_factor() {
    let t = boot().await;
    let _owner = setup_owner(&t).await;
    insert_user(&t, "carol", "user", CAROL_PASS).await;
    let carol_login = login(&t, "carol", CAROL_PASS).await;
    assert_eq!(carol_login.status, StatusCode::OK);
    let carol_cookie = carol_login.cookie.unwrap();
    let (_secret, _step) = enroll_totp(&t, &carol_cookie).await;
    set_policy(&t, "user_mfa_required", json!(true)).await;

    let blocked = send(
        &t.app,
        Method::POST,
        "/api/v1/account/mfa/totp/disable",
        Some(&carol_cookie),
        Some(json!({"current_password": CAROL_PASS})),
    )
    .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT, "{}", blocked.body);
    assert_eq!(blocked.body["code"], "LINAS-AUTHZ-001");
    assert!(
        blocked.body["detail"]
            .as_str()
            .unwrap()
            .contains("强制 MFA")
    );
    let me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(me.body["user"]["mfa_methods"], json!(["totp"]));

    // Passkey disabled blocks pending login passkey start as well.
    let logout = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let pending = login(&t, "carol", CAROL_PASS).await;
    assert_eq!(pending.body["status"], "mfa_required");
    let pending_cookie = pending.cookie.unwrap();
    set_policy(&t, "passkey_enabled", json!(false)).await;
    let start = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/start",
        Some(&pending_cookie),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::FORBIDDEN);
    assert_eq!(start.body["code"], "LINAS-AUTHZ-001");
}
