use std::path::{Path, PathBuf};

use axum::{Router, body::Body, http::{Method, Request, StatusCode, header}};
use http_body_util::BodyExt;
use linasd::media_app::{init_app, AppConfig, AppKind, AppState};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Resp { status: StatusCode, body: Value, set_cookie: Option<String> }

async fn call(app: &Router, method: Method, uri: &str, cookie: Option<&str>, body: Option<Value>) -> Resp {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie { builder = builder.header(header::COOKIE, cookie); }
    let req = match body {
        Some(body) => builder.header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let set_cookie = res.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap_or("").to_string());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    Resp { status, body, set_cookie }
}

async fn get(app: &Router, uri: &str, cookie: &str) -> Resp { call(app, Method::GET, uri, Some(cookie), None).await }
async fn post(app: &Router, uri: &str, cookie: Option<&str>, body: Value) -> Resp { call(app, Method::POST, uri, cookie, Some(body)).await }

async fn write_host_db(path: &Path, dataset_id: &str, mount: &Path) {
    {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rwc", path.display())).await.unwrap();
        sqlx::query("CREATE TABLE storage_pools (id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'online', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)").execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE storage_datasets (id TEXT PRIMARY KEY, pool_id TEXT NOT NULL, name TEXT NOT NULL, mount_path TEXT NOT NULL, quota_bytes INTEGER, compression TEXT NOT NULL DEFAULT 'lz4', recordsize TEXT NOT NULL DEFAULT '128K', sync_mode TEXT NOT NULL DEFAULT 'standard', atime INTEGER NOT NULL DEFAULT 0, readonly INTEGER NOT NULL DEFAULT 0, comment TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO storage_pools (id, name, created_at, updated_at) VALUES ('pool-1', 'tank', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, created_at, updated_at) VALUES (?, 'pool-1', 'media', ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
            .bind(dataset_id).bind(mount.to_string_lossy().to_string()).execute(&pool).await.unwrap();
        pool.close().await;
    }
}

fn write_sample_media(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    // Real PNG so the app indexer can read dimensions and compute a perceptual hash.
    let img = image::RgbImage::from_fn(24, 16, |x, y| image::Rgb([(x * 9) as u8, (y * 13) as u8, ((x + y) * 5) as u8]));
    img.save(dir.join("holiday.png")).unwrap();
    img.save(dir.join("sub/family.png")).unwrap();
    std::fs::write(dir.join("movie.mp4"), b"linas test video placeholder").unwrap();
    std::fs::write(dir.join("song.mp3"), b"linas test audio placeholder").unwrap();
    std::fs::write(dir.join("notes.txt"), b"not media").unwrap();
}

async fn boot(kind: AppKind, root: &Path, host_db: Option<PathBuf>) -> (Router, AppState) {
    let data_dir = root.join(format!("apps/{}", kind.key()));
    init_app(AppConfig::for_test(kind, data_dir, host_db)).await.unwrap()
}

async fn setup_owner(app: &Router, username: &str, password: &str) -> String {
    let st = call(app, Method::GET, "/api/v1/setup/status", None, None).await;
    assert_eq!(st.status, StatusCode::OK, "{}", st.body);
    assert_eq!(st.body["owner_exists"], json!(false), "{}", st.body);
    let created = post(app, "/api/v1/setup/owner", None, json!({"username": username, "display_name": format!("{username} Owner"), "password": password})).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let login = post(app, "/api/v1/auth/login", None, json!({"username": username, "password": password})).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    let cookie = login.set_cookie.expect("login must set an app cookie");
    assert!(cookie.starts_with("linas_"), "unexpected cookie name: {cookie}");
    cookie
}

#[tokio::test]
async fn independent_apps_separate_accounts_sessions_and_media_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let media = root.join("media");
    write_sample_media(&media);
    let host_db = root.join("linas.db");
    write_host_db(&host_db, "ds-media", &media).await;

    let (cinema_app, _) = boot(AppKind::Cinema, root, Some(host_db.clone())).await;
    let (photos_app, _) = boot(AppKind::Photos, root, Some(host_db.clone())).await;
    let (music_app, _) = boot(AppKind::Music, root, Some(host_db.clone())).await;

    // Same dataset/directory, but each app owns its database file.
    for (i, app) in [&cinema_app, &photos_app, &music_app].iter().enumerate() {
        let st = call(app, Method::GET, "/api/v1/setup/status", None, None).await;
        assert_eq!(st.body["app_mode"], json!(true));
        assert_eq!(st.body["app"], json!(["cinema", "photos", "music"][i]));
        assert_eq!(st.body["owner_exists"], json!(false));
    }

    let cinema_cookie = setup_owner(&cinema_app, "cinema_owner", "Cinema-Owner-Pass-2026").await;
    let photos_cookie = setup_owner(&photos_app, "photos_owner", "Photos-Owner-Pass-2026").await;
    let music_cookie = setup_owner(&music_app, "music_owner", "Music-Owner-Pass-2026").await;
    assert!(cinema_cookie.starts_with("linas_cinema_session="), "{cinema_cookie}");
    assert!(photos_cookie.starts_with("linas_photos_session="), "{photos_cookie}");
    assert!(music_cookie.starts_with("linas_music_session="), "{music_cookie}");

    // Sessions are not accepted across apps and accounts are not shared.
    let cross = get(&photos_app, "/api/v1/auth/me", &cinema_cookie).await;
    assert_eq!(cross.status, StatusCode::UNAUTHORIZED, "{}", cross.body);
    let cross_login = post(&photos_app, "/api/v1/auth/login", None, json!({"username": "cinema_owner", "password": "Cinema-Owner-Pass-2026"})).await;
    assert_eq!(cross_login.status, StatusCode::UNAUTHORIZED, "{}", cross_login.body);
    let wrong_app_owner = post(&cinema_app, "/api/v1/auth/login", None, json!({"username": "photos_owner", "password": "Photos-Owner-Pass-2026"})).await;
    assert_eq!(wrong_app_owner.status, StatusCode::UNAUTHORIZED, "{}", wrong_app_owner.body);

    // Each app sees the same host dataset but creates and scans its own library index.
    for (app, cookie, label, expected_count) in [(&cinema_app, &cinema_cookie, "cinema", 1), (&photos_app, &photos_cookie, "photos", 2), (&music_app, &music_cookie, "music", 1)] {
        let ds = get(app, "/api/v1/files/datasets", cookie).await;
        assert_eq!(ds.status, StatusCode::OK, "{}", ds.body);
        assert_eq!(ds.body["items"][0]["id"], json!("ds-media"));
        let created = post(app, "/api/v1/media/libraries", Some(cookie), json!({"name": format!("{label} library"), "dataset_id": "ds-media", "subpath": ""})).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let lib_id = created.body["id"].as_str().unwrap().to_string();
        let scan = post(app, &format!("/api/v1/media/libraries/{lib_id}/scan"), Some(cookie), json!({})).await;
        assert_eq!(scan.status, StatusCode::OK, "{}", scan.body);
        let libs = get(app, "/api/v1/media/libraries", cookie).await;
        assert_eq!(libs.body["items"][0]["photo_count"], json!(expected_count), "unexpected {label} library count: {}", libs.body);
    }

    let cinema_items = get(&cinema_app, "/api/v1/media/photos", &cinema_cookie).await;
    let photos_items = get(&photos_app, "/api/v1/media/photos", &photos_cookie).await;
    let music_items = get(&music_app, "/api/v1/media/photos", &music_cookie).await;
    assert_eq!(cinema_items.body["total"], json!(1), "{}", cinema_items.body);
    assert_eq!(cinema_items.body["items"][0]["filename"], json!("movie.mp4"));
    assert_eq!(cinema_items.body["items"][0]["media_type"], json!("video"));
    assert_eq!(photos_items.body["total"], json!(2), "{}", photos_items.body);
    let photo_names: Vec<&str> = photos_items.body["items"].as_array().unwrap().iter().map(|x| x["filename"].as_str().unwrap()).collect();
    assert!(photo_names.contains(&"holiday.png") && photo_names.contains(&"family.png"), "{photo_names:?}");
    assert!(photos_items.body["items"].as_array().unwrap().iter().all(|x| x["media_type"] == json!("photo")));
    assert_eq!(music_items.body["total"], json!(1), "{}", music_items.body);
    assert_eq!(music_items.body["items"][0]["filename"], json!("song.mp3"));
    assert_eq!(music_items.body["items"][0]["media_type"], json!("audio"));

    // A video ID in cinema cannot be streamed or favorited through photos.
    let video_id = cinema_items.body["items"][0]["id"].as_str().unwrap();
    let cross_stream = get(&photos_app, &format!("/api/v1/media/photos/{video_id}/stream"), &photos_cookie).await;
    assert_eq!(cross_stream.status, StatusCode::NOT_FOUND, "{}", cross_stream.body);
    let own_stream = get(&cinema_app, &format!("/api/v1/media/photos/{video_id}/stream"), &cinema_cookie).await;
    assert_eq!(own_stream.status, StatusCode::OK);
    let query_other_type = get(&photos_app, "/api/v1/media/photos?media_type=video", &photos_cookie).await;
    assert_eq!(query_other_type.body["total"], json!(0), "{}", query_other_type.body);

    // Separate SQLite files on disk, each with its own owner row.
    for (key, expected_owner) in [("cinema", "cinema_owner"), ("photos", "photos_owner"), ("music", "music_owner")] {
        let db = root.join(format!("apps/{key}/app.db"));
        assert!(db.is_file(), "missing app db for {key}");
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db.display())).await.unwrap();
        let owners: Vec<String> = sqlx::query_scalar("SELECT username FROM users ORDER BY username").fetch_all(&pool).await.unwrap();
        assert_eq!(owners, vec![expected_owner.to_string()], "app {key} must own its account database");
        let libs: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_libraries").fetch_one(&pool).await.unwrap();
        assert_eq!(libs, 1, "app {key} must own its library index");
        pool.close().await;
    }
    let cinema_me = get(&cinema_app, "/api/v1/auth/me", &cinema_cookie).await;
    let photos_me = get(&photos_app, "/api/v1/auth/me", &photos_cookie).await;
    assert_eq!(cinema_me.body["user"]["username"], json!("cinema_owner"));
    assert_eq!(photos_me.body["user"]["username"], json!("photos_owner"));
    let cinema_login_photos_user = post(&cinema_app, "/api/v1/auth/login", None, json!({"username": "photos_owner", "password": "Photos-Owner-Pass-2026"})).await;
    assert_eq!(cinema_login_photos_user.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn app_accounts_lifecycle_and_host_dependency() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (app, _state) = boot(AppKind::Photos, root, None).await;

    let owner_cookie = setup_owner(&app, "owner", "Owner-Strong-Pass-2026").await;
    // Missing host DB must be a visible 503 dependency error, not an empty fake list.
    let ds = get(&app, "/api/v1/files/datasets", &owner_cookie).await;
    assert_eq!(ds.status, StatusCode::SERVICE_UNAVAILABLE, "{}", ds.body);

    // Owner creates a member inside this app only.
    let created = post(&app, "/api/v1/users", Some(&owner_cookie), json!({"username": "member1", "display_name": "Member One", "password": "Member-Strong-Pass-2026"})).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let member_id = created.body["id"].as_str().unwrap().to_string();
    let member_login = post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-Strong-Pass-2026"})).await;
    assert_eq!(member_login.status, StatusCode::OK, "{}", member_login.body);
    let member_cookie = member_login.set_cookie.unwrap();
    let me = get(&app, "/api/v1/auth/me", &member_cookie).await;
    assert_eq!(me.body["effective_role"], json!("member"), "{}", me.body);
    assert!(!me.body["capabilities"].as_array().unwrap().iter().any(|x| x == "app.users.manage"));
    let denied = post(&app, "/api/v1/users", Some(&member_cookie), json!({"username": "member2", "display_name": "Member Two", "password": "Member-Strong-Pass-2026"})).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
    let groups = get(&app, "/api/v1/groups", &member_cookie).await;
    assert_eq!(groups.body["items"][0]["id"], json!("all"));

    // Password change revokes the member's other session.
    let second = post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-Strong-Pass-2026"})).await;
    let second_cookie = second.set_cookie.unwrap();
    let changed = post(&app, "/api/v1/account/password", Some(&member_cookie), json!({"current_password": "Member-Strong-Pass-2026", "new_password": "Member-New-Pass-2026"})).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let second_me = get(&app, "/api/v1/auth/me", &second_cookie).await;
    assert_eq!(second_me.status, StatusCode::UNAUTHORIZED, "{}", second_me.body);
    let current_me = get(&app, "/api/v1/auth/me", &member_cookie).await;
    assert_eq!(current_me.status, StatusCode::OK, "{}", current_me.body);

    // Logout invalidates the current token.
    let logged_out = post(&app, "/api/v1/auth/logout", Some(&member_cookie), json!({})).await;
    assert_eq!(logged_out.status, StatusCode::OK, "{}", logged_out.body);
    assert_eq!(get(&app, "/api/v1/auth/me", &member_cookie).await.status, StatusCode::UNAUTHORIZED);

    // Owner disables member: disabled accounts cannot login.
    let disabled = post(&app, &format!("/api/v1/users/{member_id}/disable"), Some(&owner_cookie), json!({})).await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    let login_disabled = post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-New-Pass-2026"})).await;
    assert_eq!(login_disabled.status, StatusCode::FORBIDDEN, "{}", login_disabled.body);
    let enabled = post(&app, &format!("/api/v1/users/{member_id}/enable"), Some(&owner_cookie), json!({})).await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    let login_again = post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-New-Pass-2026"})).await;
    assert_eq!(login_again.status, StatusCode::OK, "{}", login_again.body);

    // Owner resets member password and can delete the member.
    let reset = post(&app, &format!("/api/v1/users/{member_id}/password"), Some(&owner_cookie), json!({"new_password": "Member-Reset-Pass-2026"})).await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.body);
    assert_eq!(post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-New-Pass-2026"})).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-Reset-Pass-2026"})).await.status, StatusCode::OK);
    let deleted = call(&app, Method::DELETE, &format!("/api/v1/users/{member_id}"), Some(&owner_cookie), None).await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert_eq!(post(&app, "/api/v1/auth/login", None, json!({"username": "member1", "password": "Member-Reset-Pass-2026"})).await.status, StatusCode::UNAUTHORIZED);

    // Second owner creation must be rejected, and wrong app cookie names are not accepted.
    assert_eq!(post(&app, "/api/v1/setup/owner", None, json!({"username": "another", "display_name": "Another", "password": "Another-Strong-Pass-2026"})).await.status, StatusCode::CONFLICT);
    let wrong_cookie = owner_cookie.replace("linas_photos_session=", "linas_cinema_session=");
    assert_eq!(get(&app, "/api/v1/auth/me", &wrong_cookie).await.status, StatusCode::UNAUTHORIZED);
    let sso = get(&app, "/api/v1/auth/sso/providers", "linas_photos_session=none").await;
    assert_eq!(sso.status, StatusCode::OK);
    assert_eq!(sso.body["items"], json!([]));
}

#[tokio::test]
async fn photos_albums_and_music_playlists_progress() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let media = root.join("media");
    write_sample_media(&media);
    let host_db = root.join("linas.db");
    write_host_db(&host_db, "ds-media", &media).await;

    let (photos_app, _) = boot(AppKind::Photos, root, Some(host_db.clone())).await;
    let (music_app, _) = boot(AppKind::Music, root, Some(host_db)).await;
    let photos_owner = setup_owner(&photos_app, "owner", "Photos-Owner-Pass-2026").await;
    let music_owner = setup_owner(&music_app, "owner", "Music-Owner-Pass-2026").await;

    // Photos: library, album, share to app member, progress on photo.
    let lib = post(&photos_app, "/api/v1/media/libraries", Some(&photos_owner), json!({"name": "photos", "dataset_id": "ds-media", "subpath": ""})).await;
    let lib_id = lib.body["id"].as_str().unwrap().to_string();
    assert_eq!(post(&photos_app, &format!("/api/v1/media/libraries/{lib_id}/scan"), Some(&photos_owner), json!({})).await.status, StatusCode::OK);
    let items = get(&photos_app, "/api/v1/media/photos", &photos_owner).await;
    let photo_id = items.body["items"][0]["id"].as_str().unwrap().to_string();

    let album = post(&photos_app, "/api/v1/media/albums", Some(&photos_owner), json!({"name": "Family", "description": "测试相册"})).await;
    assert_eq!(album.status, StatusCode::CREATED, "{}", album.body);
    let album_id = album.body["id"].as_str().unwrap().to_string();
    assert_eq!(post(&photos_app, &format!("/api/v1/media/albums/{album_id}/items"), Some(&photos_owner), json!({"photo_id": photo_id})).await.status, StatusCode::OK);

    let member = post(&photos_app, "/api/v1/users", Some(&photos_owner), json!({"username": "viewer", "display_name": "Viewer", "password": "Viewer-Strong-Pass-2026"})).await;
    let member_id = member.body["id"].as_str().unwrap().to_string();
    assert_eq!(post(&photos_app, &format!("/api/v1/media/albums/{album_id}/shares"), Some(&photos_owner), json!({"subject_type": "user", "subject_id": member_id, "permission": "view"})).await.status, StatusCode::CREATED);
    let member_login = post(&photos_app, "/api/v1/auth/login", None, json!({"username": "viewer", "password": "Viewer-Strong-Pass-2026"})).await;
    let member_cookie = member_login.set_cookie.unwrap();
    let albums = get(&photos_app, "/api/v1/media/albums", &member_cookie).await;
    assert_eq!(albums.body["items"].as_array().unwrap().len(), 1, "{}", albums.body);
    let album_photos = get(&photos_app, &format!("/api/v1/media/photos?album_id={album_id}"), &member_cookie).await;
    assert_eq!(album_photos.body["total"], json!(1), "{}", album_photos.body);
    assert_eq!(post(&photos_app, &format!("/api/v1/media/albums/{album_id}/items"), Some(&member_cookie), json!({"photo_id": photo_id})).await.status, StatusCode::FORBIDDEN);

    let fav = post(&photos_app, &format!("/api/v1/media/photos/{photo_id}/favorite"), Some(&photos_owner), json!({"favorite": true})).await;
    assert_eq!(fav.status, StatusCode::OK, "{}", fav.body);
    let favs = get(&photos_app, "/api/v1/media/photos?favorite=1", &photos_owner).await;
    assert_eq!(favs.body["total"], json!(1), "{}", favs.body);
    let progress = call(&photos_app, Method::PUT, &format!("/api/v1/media/photos/{photo_id}/progress"), Some(&photos_owner), Some(json!({"position_seconds": 5, "duration_seconds": 100}))).await;
    assert_eq!(progress.status, StatusCode::OK, "{}", progress.body);

    // Music: library, playlist, progress continue.
    let lib = post(&music_app, "/api/v1/media/libraries", Some(&music_owner), json!({"name": "music", "dataset_id": "ds-media", "subpath": ""})).await;
    let lib_id = lib.body["id"].as_str().unwrap().to_string();
    assert_eq!(post(&music_app, &format!("/api/v1/media/libraries/{lib_id}/scan"), Some(&music_owner), json!({})).await.status, StatusCode::OK);
    let tracks = get(&music_app, "/api/v1/media/photos", &music_owner).await;
    let track_id = tracks.body["items"][0]["id"].as_str().unwrap().to_string();
    let playlist = post(&music_app, "/api/v1/media/playlists", Some(&music_owner), json!({"name": "Evening", "is_public": true})).await;
    assert_eq!(playlist.status, StatusCode::CREATED, "{}", playlist.body);
    let playlist_id = playlist.body["id"].as_str().unwrap().to_string();
    assert_eq!(post(&music_app, &format!("/api/v1/media/playlists/{playlist_id}/items"), Some(&music_owner), json!({"photo_id": track_id})).await.status, StatusCode::OK);
    let playlist_items = get(&music_app, &format!("/api/v1/media/playlists/{playlist_id}"), &music_owner).await;
    assert_eq!(playlist_items.body["items"].as_array().unwrap().len(), 1, "{}", playlist_items.body);
    let saved = call(&music_app, Method::PUT, &format!("/api/v1/media/photos/{track_id}/progress"), Some(&music_owner), Some(json!({"position_seconds": 12, "duration_seconds": 240}))).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let cont = get(&music_app, "/api/v1/media/progress?continue=1", &music_owner).await;
    assert_eq!(cont.body["items"].as_array().unwrap().len(), 1, "{}", cont.body);
    let cleared_wrong = post(&music_app, "/api/v1/media/progress", Some(&music_owner), json!({"confirm": "no"})).await;
    assert_eq!(cleared_wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    let cleared = post(&music_app, "/api/v1/media/progress", Some(&music_owner), json!({"confirm": "CLEAR"})).await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.body);
    assert_eq!(get(&music_app, "/api/v1/media/progress?continue=1", &music_owner).await.body["items"].as_array().unwrap().len(), 0);
}
