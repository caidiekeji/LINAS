use std::{
    path::{Path, PathBuf},
    sync::{Once, OnceLock},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use chrono::{SecondsFormat, Utc};
use http_body_util::BodyExt;
use linasd::{
    AppState,
    config::Config,
    crypto::hash_password,
    media_app::{AppConfig, AppKind, AppState as MediaAppState, init_app as init_media_app, media},
    media_bridge::INTERNAL_TOKEN_HEADER,
};
use serde_json::{Value, json};
use sqlx::Row;
use tower::ServiceExt;

static TOKEN_FILE_INIT: Once = Once::new();

fn shared_token_file() -> PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let p = std::env::temp_dir().join(format!(
            "linas-media-test-internal-{}.token",
            std::process::id()
        ));
        TOKEN_FILE_INIT.call_once(|| unsafe { std::env::set_var("LINAS_INTERNAL_TOKEN_FILE", &p) });
        p
    })
    .clone()
}

struct NasHarness {
    router: Router,
    state: AppState,
    base_url: String,
    _temp: tempfile::TempDir,
}

async fn call_raw(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Vec<(String, String)>, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let resp_headers: Vec<(String, String)> = res
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, resp_headers, body)
}

struct Resp {
    status: StatusCode,
    body: Value,
    set_cookies: Vec<String>,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> Resp {
    let mut hdrs = Vec::new();
    if let Some(c) = cookie {
        hdrs.push(("cookie", c));
    }
    let (status, headers, body) = call_raw(app, method, uri, &hdrs, body).await;
    let set_cookies = headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.clone())
        .collect();
    Resp {
        status,
        body,
        set_cookies,
    }
}

fn cookie_pair(resp: &Resp) -> String {
    let raw = resp.set_cookies.first().unwrap_or_else(|| {
        panic!(
            "expected Set-Cookie in response: status={} body={}",
            resp.status, resp.body
        )
    });
    raw.split(';').next().unwrap_or("").to_string()
}

async fn get(app: &Router, uri: &str, cookie: &str) -> Resp {
    call(app, Method::GET, uri, Some(cookie), None).await
}
async fn post(app: &Router, uri: &str, cookie: Option<&str>, body: Value) -> Resp {
    call(app, Method::POST, uri, cookie, Some(body)).await
}

async fn boot_nas() -> NasHarness {
    // 必须在 Config::for_test 读取 LINAS_INTERNAL_TOKEN_FILE 之前初始化共享令牌文件，
    // 否则主 NAS 使用默认路径、影音子应用使用临时路径，内部桥会因令牌不一致返回 401。
    let _ = shared_token_file();
    let dir = tempfile::tempdir().unwrap();
    let (router, state) = linasd::init_app(Config::for_test(dir.path().join("nas")))
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve_router = router.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, serve_router).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    NasHarness {
        router,
        state,
        base_url: format!("http://127.0.0.1:{port}"),
        _temp: dir,
    }
}

async fn boot_app(kind: AppKind, root: &Path, base_url: &str) -> (Router, MediaAppState) {
    let data_dir = root.join(format!("apps/{}", kind.key()));
    let cfg = AppConfig::for_test(kind, data_dir, base_url.to_string(), shared_token_file());
    init_media_app(cfg).await.unwrap()
}

fn write_sample_media(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let img = image::RgbImage::from_fn(24, 16, |x, y| {
        image::Rgb([(x * 9) as u8, (y * 13) as u8, ((x + y) * 5) as u8])
    });
    img.save(dir.join("holiday.png")).unwrap();
    img.save(dir.join("sub/family.png")).unwrap();
    std::fs::write(dir.join("movie.mp4"), b"linas test video placeholder").unwrap();
    std::fs::write(dir.join("song.mp3"), b"linas test audio placeholder").unwrap();
    std::fs::write(dir.join("notes.txt"), b"not media").unwrap();
}

async fn seed_dataset(state: &AppState, dataset_id: &str, mount: &Path) {
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("INSERT OR IGNORE INTO storage_pools (id, name, status, created_at, updated_at) VALUES ('pool-1', 'tank', 'online', ?, ?)")
        .bind(&now).bind(&now).execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, created_at, updated_at) VALUES (?, 'pool-1', 'media', ?, ?, ?)")
        .bind(dataset_id).bind(mount.to_string_lossy().to_string()).bind(&now).bind(&now).execute(&state.pool).await.unwrap();
}

async fn insert_nas_user(state: &AppState, username: &str, role: &str, password: &str) -> String {
    static NEXT_UID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(31000);
    let id = uuid::Uuid::now_v7().to_string();
    let uid = NEXT_UID.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let hash = hash_password(password).unwrap();
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query(
        "INSERT INTO users (id, username, display_name, role, auth_source, status, uid, gid, quota_bytes, used_bytes, \
         mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, failed_login_count, \
         version, created_at, updated_at) VALUES (?, ?, ?, ?, 'local', 'active', ?, 20003, 0, 0, 0, '[]', ?, ?, 0, 0, 1, ?, ?)",
    )
    .bind(&id).bind(username).bind(format!("{username} Name")).bind(role).bind(uid).bind(&hash).bind(&now).bind(&now).bind(&now)
    .execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO group_members (group_id, user_id, created_at) VALUES ('019a0000-0000-7000-8000-000000000004', ?, ?)")
        .bind(&id).bind(&now).execute(&state.pool).await.unwrap();
    id
}

async fn setup_nas_owner(nas: &NasHarness, username: &str, password: &str) -> String {
    let (status, _, body) = call_raw(
        &nas.router,
        Method::POST,
        "/api/v1/setup/owner",
        &[],
        Some(json!({"username": username, "display_name": "Owner", "password": password})),
    )
    .await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "setup owner failed: {status} {body}"
    );
    let login = post(
        &nas.router,
        "/api/v1/auth/login",
        None,
        json!({"username": username, "password": password}),
    )
    .await;
    assert_eq!(
        login.status,
        StatusCode::OK,
        "nas login failed: {}",
        login.body
    );
    cookie_pair(&login)
}

async fn login_app(app: &Router, username: &str, password: &str) -> String {
    let login = post(
        app,
        "/api/v1/auth/login",
        None,
        json!({"username": username, "password": password}),
    )
    .await;
    assert_eq!(
        login.status,
        StatusCode::OK,
        "app login failed: {}",
        login.body
    );
    cookie_pair(&login)
}

async fn drain_scans(state: &MediaAppState) {
    for _ in 0..8 {
        let claimed = media::claim_scan_job(&state.pool, "test-worker")
            .await
            .unwrap();
        let Some((job_id, library_id, _kind)) = claimed else {
            break;
        };
        let result = media::run_scan(state.clone(), &library_id).await;
        let (ok, payload, error) = match result {
            Ok(value) => (true, value, String::new()),
            Err(error) => (false, json!({}), error),
        };
        let row = sqlx::query("SELECT attempts, max_attempts FROM media_scan_jobs WHERE id = ?")
            .bind(&job_id)
            .fetch_optional(&state.pool)
            .await
            .unwrap();
        let (attempts, max_attempts) = match row {
            Some(r) => (
                r.try_get::<i64, _>("attempts").unwrap_or(1),
                r.try_get::<i64, _>("max_attempts").unwrap_or(1),
            ),
            None => (1, 1),
        };
        media::finish_scan_job(
            &state.pool,
            &job_id,
            ok,
            attempts,
            max_attempts,
            &payload,
            &error,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn apps_share_nas_identity_sessions_and_keep_media_indexes_separate() {
    let root_dir = tempfile::tempdir().unwrap();
    let root = root_dir.path();
    let media_dir = root.join("media");
    write_sample_media(&media_dir);
    let nas = boot_nas().await;
    seed_dataset(&nas.state, "ds-media", &media_dir).await;

    let cinema = boot_app(AppKind::Cinema, root, &nas.base_url).await;
    let photos = boot_app(AppKind::Photos, root, &nas.base_url).await;
    let music = boot_app(AppKind::Music, root, &nas.base_url).await;

    let st = call(&cinema.0, Method::GET, "/api/v1/setup/status", None, None).await;
    assert_eq!(st.status, StatusCode::OK);
    assert_eq!(
        st.body["owner_exists"],
        json!(false),
        "setup status proxy: {}",
        st.body
    );
    assert_eq!(post(&cinema.0, "/api/v1/setup/owner", None, json!({"username": "local_owner", "display_name": "x", "password": "Local-Only-Pass-123"})).await.status, StatusCode::CONFLICT);

    let _owner_nas_cookie = setup_nas_owner(&nas, "owner", "Nas-Owner-Pass-2026").await;

    let shared_cookie = login_app(&cinema.0, "owner", "Nas-Owner-Pass-2026").await;
    assert!(
        shared_cookie.starts_with("linas_session="),
        "must issue NAS session cookie, got {shared_cookie}"
    );
    for app in [&cinema.0, &photos.0, &music.0, &nas.router] {
        let me = get(app, "/api/v1/auth/me", &shared_cookie).await;
        assert_eq!(
            me.status,
            StatusCode::OK,
            "shared session rejected: {}",
            me.body
        );
        assert_eq!(me.body["user"]["username"], json!("owner"));
    }

    let legacy_name = shared_cookie.replace("linas_session=", "linas_cinema_session=");
    assert_eq!(
        get(&cinema.0, "/api/v1/auth/me", &legacy_name).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &cinema.0,
            "/api/v1/users",
            Some(&shared_cookie),
            json!({"username": "x", "password": "x"})
        )
        .await
        .status,
        StatusCode::METHOD_NOT_ALLOWED
    );

    let no_tok = call_raw(
        &nas.router,
        Method::GET,
        "/api/v1/internal/media/directory",
        &[],
        None,
    )
    .await;
    assert_eq!(no_tok.0, StatusCode::UNAUTHORIZED);
    let wrong = call_raw(
        &nas.router,
        Method::GET,
        "/api/v1/internal/media/directory",
        &[(INTERNAL_TOKEN_HEADER, "wrong-token-0000000000000000000000")],
        None,
    )
    .await;
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    let token_str = std::fs::read_to_string(shared_token_file())
        .unwrap()
        .trim()
        .to_string();
    let ok_dir = call_raw(
        &nas.router,
        Method::GET,
        "/api/v1/internal/media/directory",
        &[(INTERNAL_TOKEN_HEADER, &token_str)],
        None,
    )
    .await;
    assert_eq!(
        ok_dir.0,
        StatusCode::OK,
        "internal token should authorize: {}",
        ok_dir.2
    );
    assert_eq!(ok_dir.2["datasets"][0]["id"], json!("ds-media"));

    for (app, state, label, expected) in [
        (&cinema.0, &cinema.1, "cinema", 1),
        (&photos.0, &photos.1, "photos", 2),
        (&music.0, &music.1, "music", 1),
    ] {
        let ds = get(app, "/api/v1/files/datasets", &shared_cookie).await;
        assert_eq!(ds.status, StatusCode::OK, "{}", ds.body);
        assert_eq!(ds.body["items"][0]["id"], json!("ds-media"));
        let created = post(
            app,
            "/api/v1/media/libraries",
            Some(&shared_cookie),
            json!({"name": format!("{label} lib"), "dataset_id": "ds-media", "subpath": ""}),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let lib_id = created.body["id"].as_str().unwrap().to_string();
        assert_eq!(
            post(
                app,
                &format!("/api/v1/media/libraries/{lib_id}/scan"),
                Some(&shared_cookie),
                json!({})
            )
            .await
            .status,
            StatusCode::OK
        );
        drain_scans(state).await;
        let libs = get(app, "/api/v1/media/libraries", &shared_cookie).await;
        assert_eq!(
            libs.body["items"][0]["photo_count"],
            json!(expected),
            "{}",
            libs.body
        );
    }

    let c_items = get(&cinema.0, "/api/v1/media/photos", &shared_cookie).await;
    let p_items = get(&photos.0, "/api/v1/media/photos", &shared_cookie).await;
    let m_items = get(&music.0, "/api/v1/media/photos", &shared_cookie).await;
    assert_eq!(c_items.body["items"][0]["filename"], json!("movie.mp4"));
    assert_eq!(p_items.body["total"], json!(2));
    assert_eq!(m_items.body["items"][0]["filename"], json!("song.mp3"));

    for key in ["cinema", "photos", "music"] {
        let pool = sqlx::SqlitePool::connect(&format!(
            "sqlite://{}?mode=ro",
            root.join(format!("apps/{key}/app.db")).display()
        ))
        .await
        .unwrap();
        let account_tables: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name IN ('users', 'sessions')").fetch_one(&pool).await.unwrap();
        assert_eq!(
            account_tables, 0,
            "{key} must not have local account tables"
        );
        pool.close().await;
    }

    assert_eq!(
        post(
            &music.0,
            "/api/v1/auth/logout",
            Some(&shared_cookie),
            json!({})
        )
        .await
        .status,
        // 主 NAS 登出返回 204 No Content 并清除会话 Cookie（无响应体）。
        StatusCode::NO_CONTENT
    );
    for app in [&cinema.0, &photos.0, &music.0, &nas.router] {
        assert_eq!(
            get(app, "/api/v1/auth/me", &shared_cookie).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn apps_enforce_nas_account_lifecycle_and_fail_closed_without_linasd() {
    let root_dir = tempfile::tempdir().unwrap();
    let root = root_dir.path();
    let nas = boot_nas().await;
    let owner_cookie = setup_nas_owner(&nas, "owner", "Owner-Strong-Pass-2026").await;
    let member_id = insert_nas_user(&nas.state, "viewer", "user", "Viewer-Strong-Pass-2026").await;

    let photos = boot_app(AppKind::Photos, root, &nas.base_url).await;
    let cinema = boot_app(AppKind::Cinema, root, &nas.base_url).await;

    let member_cookie = login_app(&photos.0, "viewer", "Viewer-Strong-Pass-2026").await;
    let me = get(&photos.0, "/api/v1/auth/me", &member_cookie).await;
    assert_eq!(me.body["effective_role"], json!("user"), "{}", me.body);

    let users = get(&photos.0, "/api/v1/users?page_size=200", &member_cookie).await;
    assert_eq!(users.status, StatusCode::OK);
    assert!(
        users.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["id"] == json!(member_id))
    );
    let groups = get(&photos.0, "/api/v1/groups", &member_cookie).await;
    assert_eq!(groups.status, StatusCode::OK);
    assert!(
        groups.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "users")
    );
    assert!(
        groups.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["id"] != json!("all"))
    );
    assert_eq!(
        call(
            &photos.0,
            Method::DELETE,
            &format!("/api/v1/users/{member_id}"),
            Some(&owner_cookie),
            None
        )
        .await
        .status,
        // 影音子应用不暴露用户删除路由：用户生命周期统一由主 NAS 管理，
        // 未注册的 DELETE 路径返回 404（不泄露用户是否存在）。
        StatusCode::NOT_FOUND
    );

    let dlna_put = call(
        &cinema.0,
        Method::PUT,
        "/api/v1/media/dlna",
        Some(&member_cookie),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(dlna_put.status, StatusCode::FORBIDDEN, "{}", dlna_put.body);
    let dlna_get = get(&cinema.0, "/api/v1/media/dlna", &member_cookie).await;
    assert_eq!(dlna_get.status, StatusCode::OK, "{}", dlna_get.body);

    let other_cookie = login_app(&cinema.0, "viewer", "Viewer-Strong-Pass-2026").await;
    let nas_direct = post(
        &nas.router,
        "/api/v1/auth/login",
        None,
        json!({"username": "viewer", "password": "Viewer-Strong-Pass-2026"}),
    )
    .await;
    let nas_other_cookie = cookie_pair(&nas_direct);
    let changed = post(&photos.0, "/api/v1/account/password", Some(&member_cookie), json!({"current_password": "Viewer-Strong-Pass-2026", "new_password": "Viewer-New-Pass-2026", "revoke_other_sessions": true})).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        get(&photos.0, "/api/v1/auth/me", &member_cookie)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&cinema.0, "/api/v1/auth/me", &other_cookie)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&nas.router, "/api/v1/auth/me", &nas_other_cookie)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = ?")
        .bind(&member_id)
        .execute(&nas.state.pool)
        .await
        .unwrap();
    let disabled_me = get(&photos.0, "/api/v1/auth/me", &member_cookie).await;
    assert!(
        disabled_me.status == StatusCode::FORBIDDEN
            || disabled_me.status == StatusCode::UNAUTHORIZED,
        "disabled NAS user must be rejected by bridge: {}",
        disabled_me.status
    );
    assert_ne!(
        post(
            &photos.0,
            "/api/v1/auth/login",
            None,
            json!({"username": "viewer", "password": "Viewer-New-Pass-2026"})
        )
        .await
        .status,
        StatusCode::OK
    );

    let isolated_root = tempfile::tempdir().unwrap();
    let dead_cfg = AppConfig::for_test(
        AppKind::Photos,
        isolated_root.path().join("p"),
        "http://127.0.0.1:1".into(),
        shared_token_file(),
    );
    let (dead_app, _) = init_media_app(dead_cfg).await.unwrap();
    let login_direct = post(
        &dead_app,
        "/api/v1/auth/login",
        None,
        json!({"username": "viewer", "password": "x"}),
    )
    .await;
    assert_eq!(
        login_direct.status,
        StatusCode::BAD_GATEWAY,
        "login with unreachable linasd must be 502: {}",
        login_direct.body
    );
    let orphan_me = get(&dead_app, "/api/v1/auth/me", &owner_cookie).await;
    assert_eq!(orphan_me.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn photos_album_shares_use_real_nas_users_and_groups_and_music_playlists_work() {
    let root_dir = tempfile::tempdir().unwrap();
    let root = root_dir.path();
    let media_dir = root.join("media");
    write_sample_media(&media_dir);
    let nas = boot_nas().await;
    seed_dataset(&nas.state, "ds-media", &media_dir).await;

    let alice_id = insert_nas_user(&nas.state, "alice", "user", "Alice-Strong-Pass-2026").await;
    let bob_id = insert_nas_user(&nas.state, "bob", "user", "Bob-Strong-Pass-2026").await;
    insert_nas_user(&nas.state, "carol", "user", "Carol-Strong-Pass-2026").await;
    assert!(!alice_id.is_empty());

    let group_id = uuid::Uuid::now_v7().to_string();
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("INSERT INTO groups (id, name, description, kind, gid, created_at, updated_at) VALUES (?, 'family-album', '家庭相册组', 'custom', 29001, ?, ?)")
        .bind(&group_id).bind(&now).bind(&now).execute(&nas.state.pool).await.unwrap();
    sqlx::query("INSERT INTO group_members (group_id, user_id, created_at) VALUES (?, ?, ?)")
        .bind(&group_id)
        .bind(&bob_id)
        .bind(&now)
        .execute(&nas.state.pool)
        .await
        .unwrap();

    let photos = boot_app(AppKind::Photos, root, &nas.base_url).await;
    let music = boot_app(AppKind::Music, root, &nas.base_url).await;
    let alice_cookie = login_app(&photos.0, "alice", "Alice-Strong-Pass-2026").await;
    let bob_cookie = login_app(&photos.0, "bob", "Bob-Strong-Pass-2026").await;
    let carol_cookie = login_app(&photos.0, "carol", "Carol-Strong-Pass-2026").await;

    let lib = post(
        &photos.0,
        "/api/v1/media/libraries",
        Some(&alice_cookie),
        json!({"name": "photos", "dataset_id": "ds-media", "subpath": ""}),
    )
    .await;
    let lib_id = lib.body["id"].as_str().unwrap().to_string();
    assert_eq!(
        post(
            &photos.0,
            &format!("/api/v1/media/libraries/{lib_id}/scan"),
            Some(&alice_cookie),
            json!({})
        )
        .await
        .status,
        StatusCode::OK
    );
    drain_scans(&photos.1).await;
    let items = get(&photos.0, "/api/v1/media/photos", &alice_cookie).await;
    let photo_id = items.body["items"][0]["id"].as_str().unwrap().to_string();

    let album = post(
        &photos.0,
        "/api/v1/media/albums",
        Some(&alice_cookie),
        json!({"name": "Family", "description": "测试相册"}),
    )
    .await;
    let album_id = album.body["id"].as_str().unwrap().to_string();
    assert_eq!(
        post(
            &photos.0,
            &format!("/api/v1/media/albums/{album_id}/items"),
            Some(&alice_cookie),
            json!({"photo_id": photo_id})
        )
        .await
        .status,
        StatusCode::OK
    );

    assert_eq!(
        get(&photos.0, "/api/v1/media/albums", &bob_cookie)
            .await
            .body["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        get(
            &photos.0,
            &format!("/api/v1/media/photos?album_id={album_id}"),
            &bob_cookie
        )
        .await
        .body["total"],
        json!(0)
    );

    assert_eq!(post(&photos.0, &format!("/api/v1/media/albums/{album_id}/shares"), Some(&alice_cookie), json!({"subject_type": "group", "subject_id": "nonexistent-group", "permission": "view"})).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        post(
            &photos.0,
            &format!("/api/v1/media/albums/{album_id}/shares"),
            Some(&alice_cookie),
            json!({"subject_type": "user", "subject_id": bob_id, "permission": "edit"})
        )
        .await
        .status,
        StatusCode::CREATED
    );
    let bob_albums = get(&photos.0, "/api/v1/media/albums", &bob_cookie).await;
    // 诊断用：直接读取影音子应用库中的相册与共享行，定位可见性偏差来源。
    let db_pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}?mode=ro",
        root.join("apps/photos/app.db").display()
    ))
    .await
    .unwrap();
    let share_rows: Vec<String> = sqlx::query(
        "SELECT album_id || '|' || subject_type || '|' || subject_id || '|' || permission FROM media_album_shares",
    )
    .fetch_all(&db_pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.get::<String, _>(0))
    .collect();
    let album_rows: Vec<String> = sqlx::query("SELECT id || '|' || owner_id FROM media_albums")
        .fetch_all(&db_pool)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<String, _>(0))
        .collect();
    db_pool.close().await;
    assert_eq!(
        bob_albums.body["items"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "bob must see the album shared to him: bob_id={} albums={} shares={} me={} db_albums={:?} db_shares={:?}",
        bob_id,
        bob_albums.body,
        get(
            &photos.0,
            &format!("/api/v1/media/albums/{album_id}/shares"),
            &alice_cookie
        )
        .await
        .body,
        get(&photos.0, "/api/v1/auth/me", &bob_cookie).await.body,
        album_rows,
        share_rows
    );
    assert_eq!(
        get(
            &photos.0,
            &format!("/api/v1/media/photos?album_id={album_id}"),
            &bob_cookie
        )
        .await
        .body["total"],
        json!(1)
    );
    assert_eq!(
        post(
            &photos.0,
            &format!("/api/v1/media/albums/{album_id}/items"),
            Some(&bob_cookie),
            json!({"photo_id": photo_id})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&photos.0, "/api/v1/media/albums", &carol_cookie)
            .await
            .body["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    assert_eq!(
        post(
            &photos.0,
            &format!("/api/v1/media/albums/{album_id}/shares"),
            Some(&alice_cookie),
            json!({"subject_type": "group", "subject_id": group_id, "permission": "view"})
        )
        .await
        .status,
        StatusCode::CREATED
    );
    let shares = get(
        &photos.0,
        &format!("/api/v1/media/albums/{album_id}/shares"),
        &alice_cookie,
    )
    .await;
    assert!(
        shares.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["subject_type"] == "group" && s["subject_id"] == group_id),
        "shares: {}",
        shares.body
    );
    assert!(
        shares.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["subject_id"] != json!("all"))
    );

    let fav = post(
        &photos.0,
        &format!("/api/v1/media/photos/{photo_id}/favorite"),
        Some(&alice_cookie),
        json!({"favorite": true}),
    )
    .await;
    assert_eq!(fav.status, StatusCode::OK);
    assert_eq!(
        get(&photos.0, "/api/v1/media/photos?favorite=1", &alice_cookie)
            .await
            .body["total"],
        json!(1)
    );

    let music_cookie = login_app(&music.0, "alice", "Alice-Strong-Pass-2026").await;
    let mlib = post(
        &music.0,
        "/api/v1/media/libraries",
        Some(&music_cookie),
        json!({"name": "music", "dataset_id": "ds-media", "subpath": ""}),
    )
    .await;
    let mlib_id = mlib.body["id"].as_str().unwrap().to_string();
    assert_eq!(
        post(
            &music.0,
            &format!("/api/v1/media/libraries/{mlib_id}/scan"),
            Some(&music_cookie),
            json!({})
        )
        .await
        .status,
        StatusCode::OK
    );
    drain_scans(&music.1).await;
    let tracks = get(&music.0, "/api/v1/media/photos", &music_cookie).await;
    let track_id = tracks.body["items"][0]["id"].as_str().unwrap().to_string();
    let playlist = post(
        &music.0,
        "/api/v1/media/playlists",
        Some(&music_cookie),
        json!({"name": "Evening", "is_public": true}),
    )
    .await;
    assert_eq!(playlist.status, StatusCode::CREATED);
    let playlist_id = playlist.body["id"].as_str().unwrap().to_string();
    assert_eq!(
        post(
            &music.0,
            &format!("/api/v1/media/playlists/{playlist_id}/items"),
            Some(&music_cookie),
            json!({"photo_id": track_id})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        get(
            &music.0,
            &format!("/api/v1/media/playlists/{playlist_id}"),
            &music_cookie
        )
        .await
        .body["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        call(
            &music.0,
            Method::PUT,
            &format!("/api/v1/media/photos/{track_id}/progress"),
            Some(&music_cookie),
            Some(json!({"position_seconds": 12, "duration_seconds": 240}))
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&music.0, "/api/v1/media/progress?continue=1", &music_cookie)
            .await
            .body["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        post(
            &music.0,
            "/api/v1/media/progress",
            Some(&music_cookie),
            json!({"confirm": "no"})
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        post(
            &music.0,
            "/api/v1/media/progress",
            Some(&music_cookie),
            json!({"confirm": "CLEAR"})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&music.0, "/api/v1/media/progress?continue=1", &music_cookie)
            .await
            .body["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}
