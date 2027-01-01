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

static NEXT_UID: AtomicI64 = AtomicI64::new(11000);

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
    let _ = headers;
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

async fn enroll_totp(t: &TestApp, cookie: &str) -> (String, Vec<String>, u64) {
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
    let codes = enable.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    (secret, codes, step)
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

async fn login_with_enrollment(t: &TestApp, username: &str, password: &str) -> String {
    let login = login_as(t, username, password).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    let cookie = login.cookie.unwrap();
    enroll_totp(t, &cookie).await;
    cookie
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_lifecycle_role_binding_effective_role_and_pagination() {
    let t = boot().await;
    let owner = setup_owner(&t).await;
    let bob_id = insert_user(&t, "bob", "Bob Member", "user", "Bob-Strong-Pass-2026").await;

    let list = send(&t.app, Method::GET, "/api/v1/groups", Some(&owner), None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.body["total"], 4);
    let items = list.body["items"].as_array().unwrap();
    let admins = items
        .iter()
        .find(|g| g["name"] == "administrators")
        .unwrap();
    assert_eq!(admins["kind"], "builtin");
    assert_eq!(admins["role_binding"]["role"], "admin");
    let operators = items.iter().find(|g| g["name"] == "operators").unwrap();
    assert_eq!(operators["role_binding"]["role"], "operator");
    let owner_group = items.iter().find(|g| g["name"] == "owner").unwrap();
    assert_eq!(owner_group["gid"], 20000);
    assert!(owner_group["role_binding"].is_null());

    let page1 = send(
        &t.app,
        Method::GET,
        "/api/v1/groups?page_size=2&sort=gid:asc&kind=builtin",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(page1.status, StatusCode::OK);
    assert_eq!(page1.body["total"], 4);
    assert_eq!(page1.body["items"].as_array().unwrap().len(), 2);
    assert_eq!(page1.body["items"][0]["name"], "owner");
    let cursor = page1.body["next_cursor"].as_str().unwrap().to_string();
    let page2 = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/groups?page_size=2&sort=gid:asc&kind=builtin&cursor={cursor}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(page2.status, StatusCode::OK, "{}", page2.body);
    assert_eq!(page2.body["items"].as_array().unwrap().len(), 2);
    assert_eq!(page2.body["items"][0]["name"], "operators");
    assert!(page2.body["next_cursor"].is_null());
    let bad_query = send(
        &t.app,
        Method::GET,
        "/api/v1/groups?bogus=1",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(bad_query.status, StatusCode::BAD_REQUEST);
    let bad_sort = send(
        &t.app,
        Method::GET,
        "/api/v1/groups?sort=password:asc",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(bad_sort.status, StatusCode::BAD_REQUEST);

    let invalid = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&owner),
        Some(json!({"name": "1bad", "description": "x"})),
    )
    .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(invalid.body["field_errors"][0]["field"], "name");

    let created = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&owner),
        Some(json!({"name": "Ops", "description": "运维小组", "member_user_ids": [bob_id]})),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["kind"], "custom");
    assert_eq!(created.body["gid"], 20004);
    assert_eq!(created.body["version"], 1);
    assert_eq!(created.body["member_count"], 1);
    assert_eq!(created.body["members"][0]["username"], "bob");
    assert_eq!(created.body["members"][0]["effective_role"], "user");
    assert!(created.body["role_binding"].is_null());
    let group_id = created.body["id"].as_str().unwrap().to_string();

    let duplicate = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&owner),
        Some(json!({"name": "ops"})),
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.body["code"], "LINAS-CONFLICT");
    assert_eq!(duplicate.body["field_errors"][0]["field"], "name");

    let stale = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/groups/{group_id}"),
        Some(&owner),
        &[("if-match", "99")],
        Some(json!({"description": "冲突"})),
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["code"], "LINAS-VERSION-001");
    assert_eq!(stale.body["current"]["version"], 1);

    let renamed = request(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/groups/{group_id}"),
        Some(&owner),
        &[("if-match", "1")],
        Some(json!({"name": "OpsTeam", "description": "运维团队"})),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["name"], "OpsTeam");
    assert_eq!(renamed.body["version"], 2);

    let bind = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/groups/{group_id}/role"),
        Some(&owner),
        &[("if-match", "2")],
        Some(json!({"role": "operator"})),
    )
    .await;
    assert_eq!(bind.status, StatusCode::OK, "{}", bind.body);
    assert_eq!(bind.body["version"], 3);
    assert_eq!(bind.body["role_binding"]["role"], "operator");
    assert_eq!(bind.body["members"][0]["effective_role"], "operator");

    let bob_login = login_as(&t, "bob", "Bob-Strong-Pass-2026").await;
    assert_eq!(bob_login.status, StatusCode::OK, "{}", bob_login.body);
    assert_eq!(bob_login.body["status"], "active");
    assert_eq!(bob_login.body["effective_role"], "operator");
    let bob_cookie = bob_login.cookie.clone().unwrap();
    let bob_caps = bob_login.body["capabilities"].as_array().unwrap();
    assert!(bob_caps.contains(&json!("storage.operate")));
    assert!(!bob_caps.contains(&json!("system.manage")));
    let bob_read = send(
        &t.app,
        Method::GET,
        "/api/v1/groups",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(bob_read.status, StatusCode::OK);
    let bob_write = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&bob_cookie),
        Some(json!({"name": "Nope"})),
    )
    .await;
    assert_eq!(bob_write.status, StatusCode::FORBIDDEN);
    assert_eq!(bob_write.body["code"], "LINAS-AUTHZ-001");

    let second_bind = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/groups/{group_id}/role"),
        Some(&owner),
        &[("if-match", "3")],
        Some(json!({"role": "admin"})),
    )
    .await;
    assert_eq!(second_bind.status, StatusCode::CONFLICT);

    let delete_bound = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}"),
        Some(&owner),
        Some(json!({"confirm_name": "OpsTeam"})),
    )
    .await;
    assert_eq!(delete_bound.status, StatusCode::CONFLICT);

    let unbind = request(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}/role"),
        Some(&owner),
        &[("if-match", "3")],
        None,
    )
    .await;
    assert_eq!(unbind.status, StatusCode::OK, "{}", unbind.body);
    assert_eq!(unbind.body["version"], 4);
    assert!(unbind.body["role_binding"].is_null());
    let bob_me = send(
        &t.app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(bob_me.status, StatusCode::OK);
    assert_eq!(bob_me.body["effective_role"], "user");
    assert!(
        !bob_me.body["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("storage.operate"))
    );

    let carol_id = insert_user(
        &t,
        "carol",
        "Carol Member",
        "user",
        "Carol-Strong-Pass-2026",
    )
    .await;
    let added = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&owner),
        Some(json!({"user_id": carol_id})),
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.body);
    assert_eq!(added.body["member_count"], 2);
    let added_again = send(
        &t.app,
        Method::POST,
        &format!("/api/v1/groups/{group_id}/members"),
        Some(&owner),
        Some(json!({"user_id": carol_id})),
    )
    .await;
    assert_eq!(added_again.status, StatusCode::CONFLICT);
    let removed = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}/members/{carol_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(removed.body["member_count"], 1);

    let bad_confirm = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}"),
        Some(&owner),
        Some(json!({"confirm_name": "wrong"})),
    )
    .await;
    assert_eq!(bad_confirm.status, StatusCode::UNPROCESSABLE_ENTITY);
    let deleted = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}"),
        Some(&owner),
        Some(json!({"confirm_name": "OpsTeam"})),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/groups/{group_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);

    let builtin_delete = send(
        &t.app,
        Method::DELETE,
        "/api/v1/groups/019a0000-0000-7000-8000-000000000004",
        Some(&owner),
        Some(json!({"confirm_name": "users"})),
    )
    .await;
    assert_eq!(builtin_delete.status, StatusCode::FORBIDDEN);
    assert_eq!(builtin_delete.body["code"], "LINAS-POLICY-FIXED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_cannot_bind_admin_or_manage_admin_groups() {
    let t = boot().await;
    let owner = setup_owner(&t).await;
    insert_user(&t, "admina", "Admin A", "admin", "Admin-Strong-Pass-2026").await;
    let admin_cookie = login_with_enrollment(&t, "admina", "Admin-Strong-Pass-2026").await;

    let created = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&admin_cookie),
        Some(json!({"name": "TeamOps", "description": "custom"})),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let gid = created.body["id"].as_str().unwrap().to_string();

    let bind_admin = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/groups/{gid}/role"),
        Some(&admin_cookie),
        &[("if-match", "1")],
        Some(json!({"role": "admin"})),
    )
    .await;
    assert_eq!(bind_admin.status, StatusCode::FORBIDDEN);
    assert_eq!(bind_admin.body["code"], "LINAS-OWNER-REQUIRED");
    let still_unbound = send(
        &t.app,
        Method::GET,
        &format!("/api/v1/groups/{gid}"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert!(still_unbound.body["role_binding"].is_null());

    let bind_operator = request(
        &t.app,
        Method::PUT,
        &format!("/api/v1/groups/{gid}/role"),
        Some(&admin_cookie),
        &[("if-match", "1")],
        Some(json!({"role": "operator"})),
    )
    .await;
    assert_eq!(
        bind_operator.status,
        StatusCode::OK,
        "{}",
        bind_operator.body
    );

    let admin_add = send(
        &t.app,
        Method::POST,
        "/api/v1/groups/019a0000-0000-7000-8000-000000000002/members",
        Some(&admin_cookie),
        Some(json!({"user_id": "019a0000-0000-7000-8000-000000000099"})),
    )
    .await;
    assert_eq!(admin_add.status, StatusCode::FORBIDDEN);
    assert_eq!(admin_add.body["code"], "LINAS-OWNER-REQUIRED");

    let builtin_rename = request(
        &t.app,
        Method::PATCH,
        "/api/v1/groups/019a0000-0000-7000-8000-000000000004",
        Some(&owner),
        &[("if-match", "1")],
        Some(json!({"name": "renamed"})),
    )
    .await;
    assert_eq!(builtin_rename.status, StatusCode::FORBIDDEN);
    assert_eq!(builtin_rename.body["code"], "LINAS-POLICY-FIXED");

    let builtin_bind = request(
        &t.app,
        Method::PUT,
        "/api/v1/groups/019a0000-0000-7000-8000-000000000004/role",
        Some(&owner),
        &[("if-match", "1")],
        Some(json!({"role": "operator"})),
    )
    .await;
    assert_eq!(builtin_bind.status, StatusCode::FORBIDDEN);
    assert_eq!(builtin_bind.body["code"], "LINAS-POLICY-FIXED");

    let admin_unbind_operator = request(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{gid}/role"),
        Some(&admin_cookie),
        &[("if-match", "2")],
        None,
    )
    .await;
    assert_eq!(
        admin_unbind_operator.status,
        StatusCode::OK,
        "{}",
        admin_unbind_operator.body
    );
}
