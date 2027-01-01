use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{SecondsFormat, Utc};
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
    body: Value,
    cookie: Option<String>,
}

async fn boot() -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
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
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, format!("linas_session={c}"));
    }
    for (k, v) in extra {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("linas_session="))
        .map(str::to_string);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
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

async fn setup_owner(t: &TestApp) -> String {
    let r = send(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        &[],
        Some(json!({"username": "alice", "display_name": "Alice Owner", "password": "Owner-Strong-Pass-2026"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let login = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({"username": "alice", "password": "Owner-Strong-Pass-2026", "client_type": "web"})),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    let cookie = login.cookie.unwrap();
    let setup = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.body);
    let secret = setup.body["secret"].as_str().unwrap().to_string();
    let code = totp::code_at(&secret, (Utc::now().timestamp() as u64) / 30).unwrap();
    let enable = send(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(&cookie),
        &[],
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(enable.status, StatusCode::OK, "{}", enable.body);
    cookie
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_0049_backfills_nobody_gid_to_unique_private_gids() {
    let t = boot().await;
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    for (id, uname, uid) in [
        ("019a0000-0000-7000-8000-00000000b001", "legacy1", 10001),
        ("019a0000-0000-7000-8000-00000000b002", "legacy2", 10002),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, display_name, role, auth_source, status, uid, gid, mfa_required, mfa_methods, password_changed_at, must_change_password, version, created_at, updated_at) \
             VALUES (?, ?, ?, 'user', 'local', 'active', ?, 65534, 0, '[]', ?, 0, 1, ?, ?)",
        )
        .bind(id)
        .bind(uname)
        .bind(uname)
        .bind(uid)
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .execute(&t.state.pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO users (id, username, display_name, role, auth_source, status, uid, gid, mfa_required, mfa_methods, password_changed_at, must_change_password, version, created_at, updated_at) VALUES ('019a0000-0000-7000-8000-00000000b000', 'ownerx', 'ownerx', 'owner', 'local', 'active', 10000, 20000, 0, '[]', ?, 0, 1, ?, ?)")
        .bind(&now).bind(&now).bind(&now).execute(&t.state.pool).await.unwrap();

    let sql = include_str!("../migrations/0049_posix_private_groups.sql");
    sqlx::raw_sql(sql).execute(&t.state.pool).await.unwrap();

    let gids: Vec<i64> = sqlx::query_scalar(
        "SELECT gid FROM users WHERE username IN ('legacy1', 'legacy2') ORDER BY uid",
    )
    .fetch_all(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(gids.len(), 2);
    assert!(gids.iter().all(|g| (61000..=64999).contains(g)));
    assert_ne!(gids[0], gids[1]);
    let owner_gid: i64 = sqlx::query_scalar("SELECT gid FROM users WHERE username = 'ownerx'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(owner_gid, 20000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_assigns_private_gids_and_blocks_reserved_group_names() {
    let t = boot().await;
    let owner = setup_owner(&t).await;

    let mut seen_gids = Vec::new();
    for name in ["userone", "usertwo"] {
        let r = send(
            &t.app,
            Method::POST,
            "/api/v1/users",
            Some(&owner),
            &[],
            Some(json!({"username": name, "display_name": name, "role": "user", "create_home": false})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        let gid: i64 = sqlx::query_scalar("SELECT gid FROM users WHERE username = ?")
            .bind(name)
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
        assert!(
            (61000..=64999).contains(&gid),
            "unexpected private gid {gid}"
        );
        seen_gids.push(gid);
    }
    assert_ne!(seen_gids[0], seen_gids[1]);

    for bad in ["linas-users", "ug-hijack"] {
        let r = send(
            &t.app,
            Method::POST,
            "/api/v1/groups",
            Some(&owner),
            &[],
            Some(json!({"name": bad})),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
        assert_eq!(r.body["code"], json!("LINAS-VALID-001"));
        assert_eq!(r.body["field_errors"][0]["field"], json!("name"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_primary_group_user_can_leave_last_db_group() {
    let t = boot().await;
    let owner = setup_owner(&t).await;
    let r = send(
        &t.app,
        Method::POST,
        "/api/v1/users",
        Some(&owner),
        &[],
        Some(json!({"username": "leafer", "display_name": "Leafer", "role": "user", "create_home": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let user_id = r.body["id"].as_str().unwrap().to_string();

    let g = send(
        &t.app,
        Method::POST,
        "/api/v1/groups",
        Some(&owner),
        &[],
        Some(json!({"name": "TempTeam", "member_user_ids": [user_id]})),
    )
    .await;
    assert_eq!(g.status, StatusCode::CREATED, "{}", g.body);
    let group_id = g.body["id"].as_str().unwrap().to_string();

    let removed = send(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/groups/{group_id}/members/{user_id}"),
        Some(&owner),
        &[],
        None,
    )
    .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
}
