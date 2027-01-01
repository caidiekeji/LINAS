use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{SecondsFormat, Utc};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, crypto::hash_password, init_app, totp};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

static NEXT_UID: AtomicI64 = AtomicI64::new(12000);

struct TestApp {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

struct Resp {
    status: StatusCode,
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

async fn enroll_totp(t: &TestApp, cookie: &str) -> (String, u64) {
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
    (secret, step)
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

async fn insert_user(
    t: &TestApp,
    username: &str,
    display_name: &str,
    role: &str,
    password: &str,
) -> String {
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
    .bind(display_name)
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

async fn login_with_enrollment(
    t: &TestApp,
    username: &str,
    password: &str,
) -> (String, String, u64) {
    let login = login_as(t, username, password).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    let cookie = login.cookie.unwrap();
    let (secret, step) = enroll_totp(t, &cookie).await;
    (cookie, secret, step)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_management_permissions_lifecycle_and_audit() {
    let t = boot().await;
    let owner = setup_owner(&t).await;
    let carol_id = insert_user(
        &t,
        "carol",
        "Carol Admin",
        "admin",
        "Carol-Strong-Pass-2026",
    )
    .await;
    let dave_id = insert_user(
        &t,
        "dave",
        "Dave Operator",
        "operator",
        "Dave-Strong-Pass-2026",
    )
    .await;
    let bob_id = insert_user(&t, "bob", "Bob User", "user", "Bob-Strong-Pass-2026").await;
    let (carol, _, _) = login_with_enrollment(&t, "carol", "Carol-Strong-Pass-2026").await;
    let (dave, dave_secret, dave_enroll_step) =
        login_with_enrollment(&t, "dave", "Dave-Strong-Pass-2026").await;
    let bob = login_as(&t, "bob", "Bob-Strong-Pass-2026")
        .await
        .cookie
        .unwrap();

    // List filters, cursor pagination, and read permission boundaries.
    let list = send(
        &t.app,
        Method::GET,
        "/api/v1/users?role=admin,bogus",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(list.body["code"], "LINAS-VALID-001");
    let admins = send(
        &t.app,
        Method::GET,
        "/api/v1/users?role=admin",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(admins.status, StatusCode::OK, "{}", admins.body);
    assert_eq!(admins.body["total"], 1);
    assert_eq!(admins.body["items"][0]["username"], "carol");
    let page1 = send(
        &t.app,
        Method::GET,
        "/api/v1/users?page_size=2&sort=username:asc&status=active",
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(page1.status, StatusCode::OK, "{}", page1.body);
    assert_eq!(page1.body["total"], 4);
    assert_eq!(page1.body["items"].as_array().unwrap().len(), 2);
    assert_eq!(page1.body["items"][0]["username"], "alice");
    let cursor = page1.body["next_cursor"].as_str().unwrap().to_string();
    let page2 = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/users?page_size=2&sort=username:asc&status=active&cursor={cursor}"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(page2.status, StatusCode::OK, "{}", page2.body);
    assert_eq!(page2.body["items"].as_array().unwrap().len(), 2);
    assert_eq!(page2.body["items"][0]["username"], "carol");
    assert!(page2.body["next_cursor"].is_null());
    let bad_cursor = send(
        &t.app,
        Method::GET,
        "/api/v1/users?sort=username:asc&cursor=not-a-cursor",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(bad_cursor.status, StatusCode::BAD_REQUEST);

    let bob_read = send(&t.app, Method::GET, "/api/v1/users", Some(&bob), None).await;
    assert_eq!(bob_read.status, StatusCode::FORBIDDEN);
    let op_read = send(&t.app, Method::GET, "/api/v1/users", Some(&dave), None).await;
    assert_eq!(op_read.status, StatusCode::OK, "{}", op_read.body);
    let op_write = send(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{bob_id}"),
        Some(&dave),
        Some(json!({"display_name": "Nope"})),
    )
    .await;
    assert_eq!(op_write.status, StatusCode::FORBIDDEN);

    // Detail exposes effective role, capabilities, groups and version.
    let detail = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/users/{bob_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);
    assert_eq!(detail.body["effective_role"], "user");
    assert_eq!(detail.body["version"], 1);
    assert!(
        detail.body["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "files.use")
    );
    assert!(
        detail.body["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "users")
    );
    assert_eq!(detail.body["role_sources"]["direct"], "user");

    // Admin can edit plain operator/user profile with If-Match, but not Admin/Owner.
    let patched = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{bob_id}"),
        Some(&carol),
        &[("if-match", "\"1\"")],
        Some(json!({"display_name": "Bob Updated"})),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK, "{}", patched.body);
    assert_eq!(patched.body["display_name"], "Bob Updated");
    assert_eq!(patched.body["version"], 2);
    let stale = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{bob_id}"),
        Some(&carol),
        &[("if-match", "\"1\"")],
        Some(json!({"display_name": "Stale"})),
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["code"], "LINAS-VERSION-001");
    let admin_edit_admin = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{carol_id}"),
        Some(&carol),
        &[("if-match", "\"1\"")],
        Some(json!({"display_name": "Self Edit Should Fail"})),
    )
    .await;
    assert_eq!(admin_edit_admin.status, StatusCode::FORBIDDEN);
    assert_eq!(admin_edit_admin.body["code"], "LINAS-OWNER-REQUIRED");
    let owner_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    let admin_edit_owner = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{owner_id}"),
        Some(&carol),
        &[("if-match", "\"1\"")],
        Some(json!({"display_name": "Owner Edit Should Fail"})),
    )
    .await;
    assert_eq!(admin_edit_owner.status, StatusCode::FORBIDDEN);

    // A direct user elevated to admin by group membership is protected from Admin management.
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("INSERT INTO group_members (group_id, user_id, created_at) VALUES ('019a0000-0000-7000-8000-000000000002', ?, ?)")
        .bind(&bob_id)
        .bind(&now)
        .execute(&t.state.pool)
        .await
        .unwrap();
    let elevated = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/users/{bob_id}"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(elevated.status, StatusCode::OK);
    assert_eq!(elevated.body["effective_role"], "admin");
    let admin_edit_elevated = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{bob_id}"),
        Some(&carol),
        &[("if-match", "\"2\"")],
        Some(json!({"display_name": "Blocked By Effective Admin"})),
    )
    .await;
    assert_eq!(admin_edit_elevated.status, StatusCode::FORBIDDEN);
    assert_eq!(admin_edit_elevated.body["code"], "LINAS-OWNER-REQUIRED");
    sqlx::query("DELETE FROM group_members WHERE group_id = '019a0000-0000-7000-8000-000000000002' AND user_id = ?")
        .bind(&bob_id)
        .execute(&t.state.pool)
        .await
        .unwrap();

    // Role changes: Admin cannot grant admin; Owner can; invalid roles rejected.
    let admin_grant = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/users/{bob_id}/role"),
        Some(&carol),
        &[("if-match", "\"2\"")],
        Some(json!({"role": "admin"})),
    )
    .await;
    assert_eq!(admin_grant.status, StatusCode::FORBIDDEN);
    assert_eq!(admin_grant.body["code"], "LINAS-OWNER-REQUIRED");
    let bad_role = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/users/{bob_id}/role"),
        Some(&owner),
        &[("if-match", "\"2\"")],
        Some(json!({"role": "owner"})),
    )
    .await;
    assert_eq!(bad_role.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(bad_role.body["code"], "LINAS-VALID-001");
    let owner_grant = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/users/{bob_id}/role"),
        Some(&owner),
        &[("if-match", "\"2\"")],
        Some(json!({"role": "admin"})),
    )
    .await;
    assert_eq!(owner_grant.status, StatusCode::OK, "{}", owner_grant.body);
    assert_eq!(owner_grant.body["role"], "admin");
    assert_eq!(owner_grant.body["version"], 3);
    let owner_role_edit = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/users/{owner_id}/role"),
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"role": "user"})),
    )
    .await;
    assert_eq!(owner_role_edit.status, StatusCode::FORBIDDEN);
    assert_eq!(owner_role_edit.body["code"], "LINAS-OWNER-REQUIRED");

    // Password reset generates a one-time temporary password and revokes active sessions.
    let reset_dave = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{dave_id}/reset-password"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(reset_dave.status, StatusCode::OK, "{}", reset_dave.body);
    let temp = reset_dave.body["temporary_password"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(temp.chars().count(), 20);
    assert_eq!(reset_dave.body["must_change_password"], true);
    assert!(reset_dave.body["revoked_sessions"].as_i64().unwrap() >= 1);
    let old_session = send(&t.app, Method::GET, "/api/v1/auth/me", Some(&dave), None).await;
    assert_eq!(old_session.status, StatusCode::UNAUTHORIZED);
    let old_password_login = login_as(&t, "dave", "Dave-Strong-Pass-2026").await;
    assert_eq!(old_password_login.status, StatusCode::UNAUTHORIZED);
    let temp_login = login_as(&t, "dave", &temp).await;
    assert_eq!(temp_login.status, StatusCode::OK, "{}", temp_login.body);
    assert_eq!(temp_login.body["status"], "mfa_required");
    let pending_cookie = temp_login.cookie.unwrap();
    let now_step = (Utc::now().timestamp() as u64) / 30;
    let verify_step = now_step.max(dave_enroll_step + 1);
    let verify_code = totp::code_at(&dave_secret, verify_step).unwrap();
    let temp_verify = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&pending_cookie),
        Some(json!({"code": verify_code})),
    )
    .await;
    assert_eq!(temp_verify.status, StatusCode::OK, "{}", temp_verify.body);
    assert_eq!(temp_verify.body["user"]["must_change_password"], true);
    let temp_cookie = temp_verify.cookie.unwrap();
    let blocked_read = send(
        &t.app,
        Method::GET,
        "/api/v1/users",
        Some(&temp_cookie),
        None,
    )
    .await;
    assert_eq!(blocked_read.status, StatusCode::FORBIDDEN);
    assert_eq!(blocked_read.body["code"], "LINAS-AUTHZ-001");
    let changed = send(
        &t.app,
        Method::POST,
        "/api/v1/account/password",
        Some(&temp_cookie),
        Some(json!({"current_password": temp, "new_password": "Dave-New-Strong-Pass-2026"})),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let reset_owner_attempt = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{owner_id}/reset-password"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(reset_owner_attempt.status, StatusCode::FORBIDDEN);
    assert_eq!(reset_owner_attempt.body["code"], "LINAS-OWNER-REQUIRED");

    // Disable revokes sessions; disabled accounts cannot log in; enable restores login.
    let dave2 = temp_cookie.clone();
    let disabled = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{dave_id}/disable"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(disabled.body["status"], "disabled");
    let disabled_session = send(&t.app, Method::GET, "/api/v1/auth/me", Some(&dave2), None).await;
    assert_eq!(disabled_session.status, StatusCode::UNAUTHORIZED);
    let disabled_login = login_as(&t, "dave", "Dave-New-Strong-Pass-2026").await;
    assert_eq!(
        disabled_login.status,
        StatusCode::FORBIDDEN,
        "{}",
        disabled_login.body
    );
    assert_eq!(disabled_login.body["code"], "LINAS-AUTH-DISABLED");
    let disable_again = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{dave_id}/disable"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(disable_again.status, StatusCode::CONFLICT);
    assert_eq!(disable_again.body["code"], "LINAS-STATE-001");
    let owner_disable = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{owner_id}/disable"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(owner_disable.status, StatusCode::FORBIDDEN);
    let enabled = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{dave_id}/enable"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    assert_eq!(enabled.body["status"], "active");
    let enable_again = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{dave_id}/enable"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(enable_again.status, StatusCode::CONFLICT);

    // Force logout: Admin cannot log out Owner; Owner can log out Admin.
    let force_owner = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{owner_id}/revoke-sessions"),
        Some(&carol),
        None,
    )
    .await;
    assert_eq!(force_owner.status, StatusCode::FORBIDDEN);
    let carol_cookie = carol.clone();
    let force_admin = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/users/{carol_id}/revoke-sessions"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(force_admin.status, StatusCode::OK, "{}", force_admin.body);
    assert!(force_admin.body["revoked"].as_i64().unwrap() >= 1);
    let carol_after = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&carol_cookie),
        None,
    )
    .await;
    assert_eq!(carol_after.status, StatusCode::UNAUTHORIZED);

    // Removing a user's primary group is rejected by the group membership endpoint.
    let users_group_remove = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/019a0000-0000-7000-8000-000000000004/members/{bob_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(
        users_group_remove.status,
        StatusCode::CONFLICT,
        "{}",
        users_group_remove.body
    );
    assert_eq!(users_group_remove.body["code"], "LINAS-STATE-001");

    // Audit chain records each user-management action.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE action LIKE 'user.%' ORDER BY rowid ASC",
    )
    .fetch_all(&t.state.pool)
    .await
    .unwrap();
    for expected in [
        "user.profile.updated",
        "user.role.updated",
        "user.password.reset",
        "user.disabled",
        "user.enabled",
        "user.sessions.revoked",
    ] {
        assert!(
            actions.iter().any(|a| a == expected),
            "missing audit action {expected}: {actions:?}"
        );
    }
    let reset_metadata: String = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE action = 'user.password.reset' LIMIT 1",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert!(
        !reset_metadata.contains(&temp),
        "temporary password must never be written to audit"
    );
}
