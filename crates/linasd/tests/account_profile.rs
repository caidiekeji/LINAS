use std::io::Cursor;
use std::path::PathBuf;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::Utc;
use http_body_util::BodyExt;
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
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
    body: Vec<u8>,
    cookie: Option<String>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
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

async fn request_raw(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    content_type: Option<&str>,
    extra: &[(&str, &str)],
    body: Vec<u8>,
) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, format!("linas_session={cookie}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("linas_session="))
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Resp {
        status,
        headers,
        body,
        cookie,
    }
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let bytes = body.map(|v| v.to_string().into_bytes()).unwrap_or_default();
    request_raw(
        app,
        method,
        uri,
        cookie,
        if bytes.is_empty() {
            None
        } else {
            Some("application/json")
        },
        extra,
        bytes,
    )
    .await
}

async fn setup_owner_cookie(t: &TestApp) -> String {
    let create = send_json(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        &[],
        Some(json!({"username": "alice", "display_name": "Alice Owner", "password": "Owner-Strong-Pass-2026"})),
    )
    .await;
    assert_eq!(create.status, StatusCode::CREATED, "{}", create.json());
    let login = send_json(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({"username": "alice", "password": "Owner-Strong-Pass-2026", "client_type": "web"})),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.json());
    let cookie = login.cookie.unwrap();
    let setup = send_json(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.json());
    let secret = setup.json()["secret"].as_str().unwrap().to_string();
    let step = (Utc::now().timestamp() as u64) / 30;
    let code = totp::code_at(&secret, step).unwrap();
    let enable = send_json(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(&cookie),
        &[],
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(enable.status, StatusCode::OK, "{}", enable.json());
    cookie
}

fn sample_png(width: u32, height: u32) -> Vec<u8> {
    let mut image = RgbaImage::new(width, height);
    for (x, y, pixel) in image.enumerate_pixels_mut() {
        *pixel = Rgba([(x % 256) as u8, (y % 256) as u8, ((x + y) % 256) as u8, 255]);
    }
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(image)
        .write_to(&mut out, ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_display_name_preferences_and_avatar() {
    let t = boot().await;
    let cookie = setup_owner_cookie(&t).await;
    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();

    let profile = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(profile.status, StatusCode::OK, "{}", profile.json());
    let p = profile.json();
    assert_eq!(p["user"]["username"], "alice");
    assert_eq!(p["user"]["display_name"], "Alice Owner");
    assert_eq!(p["user"]["role"], "owner");
    assert_eq!(p["effective_role"], "owner");
    assert_eq!(p["version"], 1);
    assert_eq!(p["role_sources"]["direct"], "owner");
    assert_eq!(p["groups"][0]["name"], "owner");
    assert_eq!(p["groups"][0]["kind"], "builtin");
    assert_eq!(p["home"]["quota_bytes"], 0);
    assert_eq!(p["preferences"]["locale"], "zh-CN");
    assert!(p["preferences"]["timezone"].is_null());
    assert_eq!(p["preferences"]["theme"], "system");
    assert_eq!(p["preferences"]["reduce_motion"], false);
    assert_eq!(p["preferences"]["page_size"], 50);
    assert_eq!(p["preferences"]["storage_setup_skipped"], false);
    assert!(p["avatar_url"].is_null());

    let no_version = send_json(
        &t.app,
        Method::PATCH,
        "/api/v1/account/profile",
        Some(&cookie),
        &[],
        Some(json!({"display_name": "张三"})),
    )
    .await;
    assert_eq!(no_version.status, StatusCode::BAD_REQUEST);
    let stale = send_json(
        &t.app,
        Method::PATCH,
        "/api/v1/account/profile",
        Some(&cookie),
        &[("if-match", "99")],
        Some(json!({"display_name": "张三"})),
    )
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.json()["code"], "LINAS-VERSION-001");
    assert_eq!(stale.json()["current"]["version"], 1);
    let blank = send_json(
        &t.app,
        Method::PATCH,
        "/api/v1/account/profile",
        Some(&cookie),
        &[("if-match", "1")],
        Some(json!({"display_name": "   "})),
    )
    .await;
    assert_eq!(blank.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(blank.json()["field_errors"][0]["field"], "display_name");
    let renamed = send_json(
        &t.app,
        Method::PATCH,
        "/api/v1/account/profile",
        Some(&cookie),
        &[("if-match", "\"1\"")],
        Some(json!({"display_name": "张三"})),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.json());
    assert_eq!(renamed.json()["user"]["display_name"], "张三");
    assert_eq!(renamed.json()["version"], 2);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'account.profile.updated' AND outcome = 'success'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    for bad in [
        json!({"locale": "fr-FR", "timezone": null, "theme": "system", "reduce_motion": false, "page_size": 50}),
        json!({"locale": "zh-CN", "timezone": "Mars/Olympus", "theme": "system", "reduce_motion": false, "page_size": 50}),
        json!({"locale": "zh-CN", "timezone": "../etc/passwd", "theme": "system", "reduce_motion": false, "page_size": 50}),
        json!({"locale": "zh-CN", "timezone": null, "theme": "system", "reduce_motion": false, "page_size": 30}),
    ] {
        let resp = send_json(
            &t.app,
            Method::PUT,
            "/api/v1/account/preferences",
            Some(&cookie),
            &[],
            Some(bad),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            resp.json()
        );
        assert_eq!(resp.json()["code"], "LINAS-VALID-001");
    }

    let prefs = send_json(
        &t.app,
        Method::PUT,
        "/api/v1/account/preferences",
        Some(&cookie),
        &[],
        Some(json!({"locale": "en-US", "timezone": "America/New_York", "theme": "dark", "reduce_motion": true, "page_size": 100, "storage_setup_skipped": true})),
    )
    .await;
    assert_eq!(prefs.status, StatusCode::OK, "{}", prefs.json());
    assert_eq!(prefs.json()["preferences"]["timezone"], "America/New_York");
    assert_eq!(prefs.json()["preferences"]["storage_setup_skipped"], true);
    let after_prefs = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(after_prefs.json()["preferences"]["locale"], "en-US");
    assert_eq!(after_prefs.json()["preferences"]["theme"], "dark");
    assert_eq!(after_prefs.json()["preferences"]["reduce_motion"], true);
    assert_eq!(after_prefs.json()["preferences"]["page_size"], 100);
    assert_eq!(
        after_prefs.json()["preferences"]["storage_setup_skipped"],
        true
    );
    let locale_raw: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(format!("user.{user_id}.locale"))
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(locale_raw, "\"en-US\"");
    let tz_raw: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(format!("user.{user_id}.tz"))
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(tz_raw, "\"America/New_York\"");
    let follow_system = send_json(
        &t.app,
        Method::PUT,
        "/api/v1/account/preferences",
        Some(&cookie),
        &[],
        Some(json!({"locale": "zh-CN", "timezone": null, "theme": "light", "reduce_motion": false, "page_size": 20})),
    )
    .await;
    assert_eq!(
        follow_system.status,
        StatusCode::OK,
        "{}",
        follow_system.json()
    );
    // 旧客户端提交完整偏好但未带 storage_setup_skipped 时，不应重置用户已持久化的跳过状态。
    assert_eq!(
        follow_system.json()["preferences"]["storage_setup_skipped"],
        true
    );
    let tz_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_settings WHERE key = ?")
        .bind(format!("user.{user_id}.tz"))
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(tz_rows, 0);

    let bad_type = request_raw(
        &t.app,
        Method::PUT,
        "/api/v1/account/avatar",
        Some(&cookie),
        Some("text/plain"),
        &[],
        b"not an image".to_vec(),
    )
    .await;
    assert_eq!(bad_type.status, StatusCode::UNPROCESSABLE_ENTITY);
    let fake_image = request_raw(
        &t.app,
        Method::PUT,
        "/api/v1/account/avatar",
        Some(&cookie),
        Some("image/png"),
        &[],
        b"not really a png".to_vec(),
    )
    .await;
    assert_eq!(fake_image.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(fake_image.json()["field_errors"][0]["field"], "avatar");
    let too_big = request_raw(
        &t.app,
        Method::PUT,
        "/api/v1/account/avatar",
        Some(&cookie),
        Some("image/png"),
        &[],
        vec![0_u8; 2 * 1024 * 1024 + 10],
    )
    .await;
    assert_eq!(too_big.status, StatusCode::UNPROCESSABLE_ENTITY);
    let missing = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/avatar",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let png = sample_png(512, 256);
    let uploaded = request_raw(
        &t.app,
        Method::PUT,
        "/api/v1/account/avatar",
        Some(&cookie),
        Some("image/png"),
        &[],
        png,
    )
    .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{}", uploaded.json());
    assert!(
        uploaded.json()["avatar_url"]
            .as_str()
            .unwrap()
            .starts_with("/api/v1/account/avatar?v=")
    );
    let avatar = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/avatar",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(avatar.status, StatusCode::OK);
    assert_eq!(
        avatar.headers.get(header::CONTENT_TYPE).unwrap(),
        "image/webp"
    );
    let decoded = image::load_from_memory_with_format(&avatar.body, ImageFormat::WebP).unwrap();
    assert_eq!(decoded.width(), 256);
    assert_eq!(decoded.height(), 256);
    let profile_with_avatar = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert!(
        profile_with_avatar.json()["avatar_url"]
            .as_str()
            .unwrap()
            .starts_with("/api/v1/account/avatar?v=")
    );

    let deleted = send_json(
        &t.app,
        Method::DELETE,
        "/api/v1/account/avatar",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let after_delete = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/avatar",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(after_delete.status, StatusCode::NOT_FOUND);
    let profile_after = send_json(
        &t.app,
        Method::GET,
        "/api/v1/account/profile",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert!(profile_after.json()["avatar_url"].is_null());
}
