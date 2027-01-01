use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, init_app};
use serde_json::{Value, json};
use std::io::Write;
use tempfile::TempDir;
use tower::ServiceExt;

struct T {
    _dir: TempDir,
    app: Router,
    state: AppState,
    base: std::path::PathBuf,
}

async fn boot() -> T {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().to_path_buf();
    let (app, state) = init_app(Config::for_test(base.join("data"))).await.unwrap();
    T {
        _dir: dir,
        app,
        state,
        base,
    }
}

async fn req(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("linas_session={c}"));
    }
    let r = b
        .header(header::CONTENT_TYPE, "application/json")
        .body(match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("linas_session="))
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, v, cookie)
}

async fn raw(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: &str,
    content_type: &str,
    body: &[u8],
) -> StatusCode {
    let r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("linas_session={cookie}"))
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body.to_vec()))
        .unwrap();
    app.clone().oneshot(r).await.unwrap().status()
}

async fn login(app: &Router, username: &str, password: &str) -> String {
    let (s, b, c) = req(
        app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": username, "password": password, "client_type": "web"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "login {username}: {b}");
    c.unwrap()
}

async fn insert_ds(
    state: &AppState,
    base: &std::path::Path,
    pool_name: &str,
    pool_id: &str,
    ds_id: &str,
    ds_name: &str,
) -> std::path::PathBuf {
    std::fs::create_dir_all(base).unwrap();
    sqlx::query("INSERT OR IGNORE INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES (?, ?, 'single', '[\"/dev/vdb\"]', ?, 'online', datetime('now'), datetime('now'))")
        .bind(pool_id).bind(pool_name).bind(base.to_string_lossy().to_string()).execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, compression, recordsize, sync_mode, atime, readonly, created_at, updated_at) VALUES (?, ?, ?, ?, 'lz4', '128K', 'standard', 0, 0, datetime('now'), datetime('now'))")
        .bind(ds_id).bind(pool_name).bind(ds_name).bind(base.to_string_lossy().to_string()).execute(&state.pool).await.unwrap();
    base.to_path_buf()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_user_dataset_and_upload_isolation() {
    let t = boot().await;
    let owner_pass = "Owner-Strong-Pass-2026";
    let (s, _, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "owner", "display_name": "Owner", "password": owner_pass})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let owner = login(&t.app, "owner", owner_pass).await;

    let bob_pass = "Bob-Strong-Pass-2026";
    let eve_pass = "Eve-Strong-Pass-2026";
    for (u, p) in [("bob", bob_pass), ("eve", eve_pass)] {
        let (s, b, _) = req(&t.app, Method::POST, "/api/v1/users", Some(&owner), Some(json!({"username": u, "display_name": u, "role": "user", "password": p, "create_home": false}))).await;
        assert!(
            s == StatusCode::CREATED || s == StatusCode::OK,
            "create {u}: {s} {b}"
        );
    }
    let bob_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'bob'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    let eve_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'eve'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    let bob = login(&t.app, "bob", bob_pass).await;
    let eve = login(&t.app, "eve", eve_pass).await;

    let mount_a = t.base.join("ds_a");
    std::fs::create_dir_all(&mount_a).unwrap();
    let mount_b = t.base.join("ds_b");
    std::fs::create_dir_all(&mount_b).unwrap();
    let pool_sql = "INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES ('pool-1', 'tank', 'single', '[]', '/mnt/tank', 'online', datetime('now'), datetime('now'))";
    sqlx::query(pool_sql).execute(&t.state.pool).await.unwrap();
    for (id, name, path) in [("ds-a", "alpha", &mount_a), ("ds-b", "beta", &mount_b)] {
        sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, compression, recordsize, sync_mode, atime, readonly, created_at, updated_at) VALUES (?, 'tank', ?, ?, 'lz4', '128K', 'standard', 0, 0, datetime('now'), datetime('now'))")
            .bind(id).bind(name).bind(path.to_string_lossy().to_string()).execute(&t.state.pool).await.unwrap();
    }
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("INSERT INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, worm, enabled, created_at, updated_at) VALUES ('sh-a', 'alpha', 'webdav', 'ds-a', '', '', 0, 0, 0, 1, ?, ?)").bind(&now).bind(&now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, worm, enabled, created_at, updated_at) VALUES ('sh-b', 'beta', 'webdav', 'ds-b', '', '', 0, 0, 0, 1, ?, ?)").bind(&now).bind(&now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO share_acls (id, share_id, subject_type, subject_id, permission, created_at, updated_at) VALUES ('acl-a', 'sh-a', 'user', ?, 'rw', ?, ?)").bind(&bob_id).bind(&now).bind(&now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO share_acls (id, share_id, subject_type, subject_id, permission, created_at, updated_at) VALUES ('acl-b', 'sh-b', 'user', ?, 'rw', ?, ?)").bind(&eve_id).bind(&now).bind(&now).execute(&t.state.pool).await.unwrap();

    // Bob can access alpha, but cannot read/list/write beta.
    let (s, _, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/files?dataset_id=ds-a&path=",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/files?dataset_id=ds-b&path=",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "bob must not read ds-b");
    assert_eq!(
        raw(
            &t.app,
            Method::PUT,
            "/api/v1/files/content?dataset_id=ds-b&path=hack.txt",
            &bob,
            "application/octet-stream",
            b"evil"
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert!(!mount_b.join("hack.txt").exists());
    let (s, _, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/mkdir",
        Some(&bob),
        Some(json!({"dataset_id": "ds-b", "path": "", "name": "evil"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(!mount_b.join("evil").exists());
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/files/datasets",
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let ids: Vec<&str> = b["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"ds-a") && !ids.contains(&"ds-b"),
        "dataset listing leaked: {ids:?}"
    );

    // Bob creates an upload session; Eve must not touch it (IDOR).
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/uploads",
        Some(&bob),
        Some(json!({"dataset_id": "ds-a", "path": "up.bin", "size_bytes": 16})),
    )
    .await;
    assert!(
        s == StatusCode::OK || s == StatusCode::CREATED,
        "create upload: {s} {b}"
    );
    let up_id = b["upload_id"]
        .as_str()
        .or_else(|| b["id"].as_str())
        .unwrap()
        .to_string();
    let (s, _, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/files/uploads/{up_id}"),
        Some(&eve),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "eve read others upload");
    assert_eq!(
        raw(
            &t.app,
            Method::PUT,
            &format!("/api/v1/files/uploads/{up_id}/parts/1"),
            &eve,
            "application/octet-stream",
            &[0u8; 16]
        )
        .await,
        StatusCode::NOT_FOUND
    );
    let (s, _, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/files/uploads/{up_id}/complete"),
        Some(&eve),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = req(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/files/uploads/{up_id}"),
        Some(&eve),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Legitimate owner of upload completes it and file lands.
    assert_eq!(
        raw(
            &t.app,
            Method::PUT,
            &format!("/api/v1/files/uploads/{up_id}/parts/1"),
            &bob,
            "application/octet-stream",
            b"0123456789abcdef"
        )
        .await,
        StatusCode::OK
    );
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/files/uploads/{up_id}/complete"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "complete upload: {b}");
    assert_eq!(
        std::fs::read(mount_a.join("up.bin")).unwrap(),
        b"0123456789abcdef"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worm_blocks_dataset_and_pool_deletion() {
    let t = boot().await;
    let pass = "Owner-Strong-Pass-2026";
    req(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "owner", "display_name": "Owner", "password": pass})),
    )
    .await;
    let owner = login(&t.app, "owner", pass).await;
    let mount = t.base.join("worm_ds");
    std::fs::create_dir_all(&mount).unwrap();
    insert_ds(
        &t.state,
        &mount,
        "tankworm",
        "pool-worm",
        "ds-worm",
        "wormdocs",
    )
    .await;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("INSERT INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, worm, enabled, created_at, updated_at) VALUES ('sh-worm', 'wormshare', 'webdav', 'ds-worm', '', '', 0, 0, 1, 1, ?, ?)").bind(&now).bind(&now).execute(&t.state.pool).await.unwrap();

    let (s, b, _) = req(
        &t.app,
        Method::DELETE,
        "/api/v1/storage/datasets/ds-worm",
        Some(&owner),
        Some(json!({"confirm": "wormdocs"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "delete worm dataset: {s} {b}");
    assert_eq!(
        b["code"], "LINAS-WORM-IMMUTABLE-CONFIG",
        "unexpected code: {b}"
    );
    assert!(mount.exists(), "worm dataset mount dir must survive");

    let (s, b, _) = req(
        &t.app,
        Method::DELETE,
        "/api/v1/storage/pools/pool-worm",
        Some(&owner),
        Some(json!({"confirm": "tankworm"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "delete worm pool: {s} {b}");
    assert_eq!(b["code"], "LINAS-WORM-IMMUTABLE-CONFIG");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compress_job_writes_real_output_and_is_owner_scoped() {
    let t = boot().await;
    let pass = "Owner-Strong-Pass-2026";
    req(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "owner", "display_name": "Owner", "password": pass})),
    )
    .await;
    let owner = login(&t.app, "owner", pass).await;
    let mount = t.base.join("ds_c");
    std::fs::create_dir_all(mount.join("docs")).unwrap();
    std::fs::create_dir_all(mount.join("out")).unwrap();
    std::fs::write(mount.join("docs/a.txt"), b"hello compress payload").unwrap();
    std::fs::write(mount.join("-dash.txt"), b"dash-leading-file").unwrap();
    insert_ds(&t.state, &mount, "tankc", "pool-c", "ds-c", "cdata").await;

    let (s, b, _) = req(&t.app, Method::POST, "/api/v1/files/archives/compress", Some(&owner), Some(json!({
        "dataset_id": "ds-c", "paths": ["docs/a.txt", "-dash.txt"], "dest_path": "out/result.tar.gz", "format": "tar.gz"
    }))).await;
    assert!(
        s == StatusCode::OK || s == StatusCode::CREATED || s == StatusCode::ACCEPTED,
        "compress start: {s} {b}"
    );
    let job_id = b["id"].as_str().unwrap().to_string();
    // 任务已入持久化队列，由独立 linas-worker 消费；测试环境没有常驻 worker，这里模拟 worker 领取执行。
    let claimed = linasd::task_queue::claim_next(&t.state, "test-worker", None)
        .await
        .expect("claim durable task")
        .expect("compress task should be queued");
    assert_eq!(claimed.kind, "compress");
    let payload = claimed.payload.clone();
    linasd::transfer::run_compress_public(t.state.clone(), &payload)
        .await
        .expect("compress worker run");
    linasd::task_queue::finish(&t.state, &claimed.id, "completed", None)
        .await
        .unwrap();
    let mut state_str = String::new();
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let (s, b, _) = req(
            &t.app,
            Method::GET,
            &format!("/api/v1/files/archives/{job_id}"),
            Some(&owner),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let item = if b.get("item").is_some() {
            &b["item"]
        } else {
            &b
        };
        state_str = item["state"].as_str().unwrap_or("").to_string();
        if state_str == "completed" || state_str == "failed" || state_str == "cancelled" {
            break;
        }
    }
    assert_eq!(state_str, "completed", "compress job did not complete");
    let out_file = mount.join("out/result.tar.gz");
    assert!(
        out_file.is_file() && std::fs::metadata(&out_file).unwrap().len() > 0,
        "compress reported success but file missing at {}",
        out_file.display()
    );

    // Another non-privileged user must not see/cancel/get this job.
    let epass = "Eve-Strong-Pass-2026";
    req(
        &t.app,
        Method::POST,
        "/api/v1/users",
        Some(&owner),
        Some(json!({"username": "eve", "display_name": "eve", "role": "user", "password": epass})),
    )
    .await;
    let eve = login(&t.app, "eve", epass).await;
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/files/archives",
        Some(&eve),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        b["items"].as_array().unwrap().len(),
        0,
        "archive list leaked other user's jobs"
    );
    let (s, _, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/files/archives/{job_id}"),
        Some(&eve),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extract_rejects_preexisting_symlink_escape() {
    let t = boot().await;
    let pass = "Owner-Strong-Pass-2026";
    req(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        Some(json!({"username": "owner", "display_name": "Owner", "password": pass})),
    )
    .await;
    let owner = login(&t.app, "owner", pass).await;
    let mount = t.base.join("ds_z");
    std::fs::create_dir_all(&mount).unwrap();
    let outside = t.base.join("outside_secret");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, mount.join("escape")).unwrap();
    insert_ds(&t.state, &mount, "tankz", "pool-z", "ds-z", "zdata").await;

    {
        let f = std::fs::File::create(mount.join("bad.zip")).unwrap();
        let mut z = zip::ZipWriter::new(f);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        z.start_file("escape/pwn.txt", opt).unwrap();
        z.write_all(b"escaped-payload").unwrap();
        z.finish().unwrap();
    }
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/extract",
        Some(&owner),
        Some(json!({"dataset_id": "ds-z", "path": "bad.zip", "dest": ""})),
    )
    .await;
    assert!(
        s == StatusCode::BAD_REQUEST
            || s == StatusCode::CONFLICT
            || s == StatusCode::UNPROCESSABLE_ENTITY,
        "expected symlink rejection, got {s} {b}"
    );
    assert!(
        !outside.join("pwn.txt").exists(),
        "extraction wrote through pre-existing symlink outside dataset!"
    );
}
