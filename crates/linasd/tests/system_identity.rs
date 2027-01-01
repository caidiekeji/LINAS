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
use uuid::Uuid;

static NEXT_UID: AtomicI64 = AtomicI64::new(13000);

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
    let id = Uuid::now_v7().to_string();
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
async fn system_locale_device_name_and_identity() {
    let t = boot().await;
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

    // Locale: Operator read-only, Owner/Admin write, optimistic concurrency and validation.
    let locale = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/locale",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(locale.status, StatusCode::OK, "{}", locale.body);
    assert_eq!(locale.body["locale"], "zh-CN");
    assert_eq!(locale.body["version"], 1);
    assert_eq!(locale.etag.as_deref(), Some("\"1\""));
    let bob_locale = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/locale",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_locale.status, StatusCode::FORBIDDEN);
    let op_write = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/locale",
        Some(&dave),
        &[("if-match", "\"1\"")],
        Some(json!({"locale": "en-US"})),
    )
    .await;
    assert_eq!(op_write.status, StatusCode::FORBIDDEN);
    let no_if_match = send(
        &t.app,
        Method::PUT,
        "/api/v1/settings/locale",
        Some(&owner),
        Some(json!({"locale": "en-US"})),
    )
    .await;
    assert_eq!(no_if_match.status, StatusCode::BAD_REQUEST);
    let invalid = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/locale",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"locale": "fr-FR"})),
    )
    .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(invalid.body["code"], "LINAS-VALID-001");
    let changed = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/locale",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"locale": "en-US"})),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["locale"], "en-US");
    assert_eq!(changed.body["version"], 2);
    assert_eq!(changed.etag.as_deref(), Some("\"2\""));
    let conflict = request(
        &t.app,
        Method::PUT,
        "/api/v1/settings/locale",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"locale": "zh-CN"})),
    )
    .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.body["code"], "LINAS-VERSION-001");
    assert_eq!(conflict.body["current"]["value"], "en-US");

    // Users without an explicit personal locale follow the updated system default.
    let bob_profile = send(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_profile.status, StatusCode::OK, "{}", bob_profile.body);
    assert_eq!(bob_profile.body["preferences"]["locale"], "en-US");
    let explicit = send(
        &t.app,
        Method::PUT,
        "/api/v1/account/preferences",
        Some(&bob),
        Some(json!({"locale": "zh-CN", "timezone": null, "theme": "system", "reduce_motion": false, "page_size": 50})),
    )
    .await;
    assert_eq!(explicit.status, StatusCode::OK, "{}", explicit.body);
    let bob_override = send(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_override.body["preferences"]["locale"], "zh-CN");
    let dave_follow = send(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(dave_follow.status, StatusCode::OK, "{}", dave_follow.body);
    assert_eq!(dave_follow.body["preferences"]["locale"], "en-US");

    // Device name: validation, permission, optimistic lock and audit.
    let device = send(
        &t.app,
        Method::GET,
        "/api/v1/settings/device-name",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(device.status, StatusCode::OK, "{}", device.body);
    assert_eq!(device.body["device_name"], "LINAS");
    assert_eq!(device.body["version"], 1);
    for bad in [json!(""), json!("Bad\u{0007}Name"), json!("x".repeat(65))] {
        let resp = request(
            &t.app,
            Method::PATCH,
            "/api/v1/settings/device-name",
            Some(&owner),
            &[("if-match", "\"1\"")],
            Some(json!({"device_name": bad})),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            resp.body
        );
    }
    let op_device_write = request(
        &t.app,
        Method::PATCH,
        "/api/v1/settings/device-name",
        Some(&dave),
        &[("if-match", "\"1\"")],
        Some(json!({"device_name": "Nope"})),
    )
    .await;
    assert_eq!(op_device_write.status, StatusCode::FORBIDDEN);
    let device_changed = request(
        &t.app,
        Method::PATCH,
        "/api/v1/settings/device-name",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"device_name": "Living Room NAS"})),
    )
    .await;
    assert_eq!(
        device_changed.status,
        StatusCode::OK,
        "{}",
        device_changed.body
    );
    assert_eq!(device_changed.body["device_name"], "Living Room NAS");
    assert_eq!(device_changed.body["version"], 2);
    let stale_device = request(
        &t.app,
        Method::PATCH,
        "/api/v1/settings/device-name",
        Some(&owner),
        &[("if-match", "\"1\"")],
        Some(json!({"device_name": "Stale Name"})),
    )
    .await;
    assert_eq!(stale_device.status, StatusCode::CONFLICT);
    assert_eq!(stale_device.body["code"], "LINAS-VERSION-001");
    assert_eq!(stale_device.body["current"]["value"], "Living Room NAS");

    // System identity is real read-only OS/build data plus a persisted installation UUID.
    let bob_identity = send(
        &t.app,
        Method::GET,
        "/api/v1/system/identity",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(bob_identity.status, StatusCode::FORBIDDEN);
    let identity = send(
        &t.app,
        Method::GET,
        "/api/v1/system/identity",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(identity.status, StatusCode::OK, "{}", identity.body);
    assert_eq!(identity.body["product_name"], "LINAS");
    assert_eq!(identity.body["version"], env!("CARGO_PKG_VERSION"));
    let build_id = identity.body["build_id"].as_str().unwrap();
    assert_eq!(
        build_id.len(),
        12,
        "build id should be a 12-char binary digest prefix"
    );
    assert!(build_id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(identity.body["device_name"], "Living Room NAS");
    assert_eq!(identity.body["hostname"], "linas-test");
    assert_eq!(identity.body["default_locale"], "en-US");

    let dmi_path = std::path::Path::new("/sys/class/dmi/id/product_uuid");
    let serial = identity.body["serial_number"].as_str();
    let available = identity.body["serial_available"].as_bool().unwrap();
    if dmi_path.exists() {
        if let Some(serial) = serial {
            assert!(available);
            assert_eq!(serial.len(), 12);
            assert!(serial.chars().all(|c| c.is_ascii_hexdigit()));
        } else {
            assert!(!available);
        }
    } else {
        assert!(!available);
        assert!(identity.body["serial_number"].is_null());
    }
    let expected_machine = std::fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    assert_eq!(
        identity.body["machine_id"].as_str().map(str::to_string),
        expected_machine
    );
    assert_eq!(
        identity.body["machine_id_available"].as_bool().unwrap(),
        expected_machine.is_some()
    );
    let installation = identity.body["installation_uuid"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(Uuid::parse_str(&installation).is_ok());
    let identity_again = send(
        &t.app,
        Method::GET,
        "/api/v1/system/identity",
        Some(&dave),
        None,
    )
    .await;
    assert_eq!(identity_again.status, StatusCode::OK);
    assert_eq!(identity_again.body["installation_uuid"], installation);
    let installation_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM system_settings WHERE key = 'system.installation_id'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(installation_rows, 1);

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE action IN ('system.locale.updated', 'system.device_name.updated') ORDER BY rowid ASC",
    )
    .fetch_all(&t.state.pool)
    .await
    .unwrap();
    assert!(actions.iter().any(|a| a == "system.locale.updated"));
    assert!(actions.iter().any(|a| a == "system.device_name.updated"));
}
