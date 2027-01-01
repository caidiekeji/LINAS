use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use base64::Engine as _;
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, init_app};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct T {
    _dir: TempDir,
    app: Router,
    state: AppState,
}

async fn boot() -> T {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let (app, state) = init_app(Config::for_test(data)).await.unwrap();
    T {
        _dir: dir,
        app,
        state,
    }
}

async fn req(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("linas_session={c}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, v)
}

async fn owner_cookie(t: &T) -> (String, String, u64) {
    let (s, b) = req(&t.app, Method::POST, "/api/v1/setup/owner", None, &[], Some(json!({"username":"alice","display_name":"Alice Owner","password":"Owner-Strong-Pass-2026"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username":"alice","password":"Owner-Strong-Pass-2026","client_type":"web"})
                .to_string(),
        ))
        .unwrap();
    let resp = t.app.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("linas_session=")
        .unwrap()
        .to_string();
    let (s, b) = req(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let secret = b["secret"].as_str().unwrap().to_string();
    let step = ((chrono::Utc::now().timestamp() as u64) / 30).saturating_sub(1);
    let code = linasd::totp::code_at(&secret, step).unwrap();
    let (s, b) = req(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(&cookie),
        &[],
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    (cookie, secret, step)
}

async fn seed_webdav(t: &T) -> (String, String) {
    let now = "2026-12-25T00:00:00Z";
    let mount = t._dir.path().join("dataset");
    std::fs::create_dir_all(&mount).unwrap();
    let uid: String = sqlx::query_scalar("SELECT id FROM users WHERE username = 'alice'")
        .fetch_one(&t.state.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, fs_type, created_at, updated_at) VALUES ('pool-1','tank','single','[\"/dev/vdb\"]','/mnt/tank','online','zfs',?,?)").bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, compression, recordsize, sync_mode, atime, readonly, created_at, updated_at) VALUES ('ds-1','pool-1','docs',?, 'lz4','128K','standard',0,0,?,?)").bind(mount.to_string_lossy().to_string()).bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, enabled, worm, created_at, updated_at) VALUES ('share-1','docs','webdav','ds-1','','',0,0,1,0,?,?)").bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO share_acls (id, share_id, subject_type, subject_id, permission, created_at, updated_at) VALUES ('acl-1','share-1','user','alice','rw',?,?)").bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    let token = "linas_webdav_test_token_0123456789";
    let hash = linasd::crypto::sha256(token.as_bytes());
    sqlx::query("INSERT INTO api_tokens (id, user_id, name, token_hash, scopes_json, created_at, updated_at) VALUES ('tok-1', ?, 'webdav', ?, '[\"files.use\"]', ?, ?)").bind(&uid).bind(hash.as_slice()).bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    (uid, token.to_string())
}

fn auth_header(user: &str, token: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"))
    )
}

async fn webdav_auth(
    app: &Router,
    user: &str,
    token: &str,
    uri: &str,
    method: &str,
) -> (StatusCode, HeaderMap, String) {
    let r = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/webdav/auth")
        .header(header::AUTHORIZATION, auth_header(user, token))
        .header("x-original-uri", uri)
        .header("x-original-method", method)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    (status, headers, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webdav_api_token_and_restore_protection() {
    let t = boot().await;
    let _ = owner_cookie(&t).await;
    let (uid, token) = seed_webdav(&t).await;
    let _ = uid;
    let (s, h, _) = webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "GET").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(h.get("x-linas-user").unwrap(), "alice");
    let (s, _, b) = webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "PUT").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    // 错误 token 或账户密码都不能通过
    assert_eq!(
        webdav_auth(&t.app, "alice", "wrong-token", "/webdav/docs/a.txt", "GET")
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        webdav_auth(
            &t.app,
            "alice",
            "Owner-Strong-Pass-2026",
            "/webdav/docs/a.txt",
            "GET"
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    // 恢复期间写方法拒绝，读方法仍允许
    let now = "2026-12-25T00:00:00Z";
    sqlx::query("INSERT INTO backup_restore_jobs (id, job_id, target_id, snapshot_id, dataset_id, status, created_at, updated_at) VALUES ('job-1','bj-1','bt-1','snap-1','ds-1','running',?,?)").bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    let (s, _, b) = webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "PUT").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(b.contains("恢复"));
    assert_eq!(
        webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "GET")
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    sqlx::query("UPDATE backup_restore_jobs SET status = 'success' WHERE id = 'job-1'")
        .execute(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(
        webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "PUT")
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    // WORM 共享与全局只读必须拒绝写方法
    sqlx::query("UPDATE shares SET worm = 1 WHERE id = 'share-1'")
        .execute(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(
        webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "PUT")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "GET")
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    sqlx::query("UPDATE shares SET worm = 0 WHERE id = 'share-1'")
        .execute(&t.state.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO protocol_settings (key, value_json, updated_at) VALUES ('webdav','{\"read_only\":true}',?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json").bind(now).execute(&t.state.pool).await.unwrap();
    assert_eq!(
        webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "PUT")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // API Token 缺 files.use 权限返回 403
    sqlx::query("UPDATE api_tokens SET scopes_json = '[\"account.self\"]' WHERE id = 'tok-1'")
        .execute(&t.state.pool)
        .await
        .unwrap();
    assert_eq!(
        webdav_auth(&t.app, "alice", &token, "/webdav/docs/a.txt", "GET")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn immutable_audit_and_onboarding_and_snapshot_hold() {
    let t = boot().await;
    let (cookie, secret, step) = owner_cookie(&t).await;
    let (s, b) = req(
        &t.app,
        Method::DELETE,
        "/api/v1/audit/events",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(b["code"], "LINAS-AUDIT-IMMUTABLE");
    let (s, b) = req(
        &t.app,
        Method::POST,
        "/api/v1/setup/owner",
        None,
        &[],
        Some(json!({"username":"bob","display_name":"Bob","password":"Another-Strong-Pass-2026"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b) = req(
        &t.app,
        Method::POST,
        "/api/v1/onboarding/complete",
        None,
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::GONE);
    assert_eq!(b["code"], "LINAS-ONBOARDING-DONE");

    // 保护快照：hold 后禁止删除，解除需 RELEASE + 原因 + 密码
    let now = "2026-12-25T00:00:00Z";
    let mount = t._dir.path().join("dataset");
    std::fs::create_dir_all(&mount).unwrap();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES ('pool-1','tank','single','[\"/dev/vdb\"]','/mnt/tank','online',?,?)").bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, compression, recordsize, sync_mode, atime, readonly, created_at, updated_at) VALUES ('ds-1','pool-1','docs',?,'lz4','128K','standard',0,0,?,?)").bind(mount.to_string_lossy().to_string()).bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO storage_snapshots (id, dataset_id, name, created_at, updated_at) VALUES ('snap-1','ds-1','base',?,?)").bind(now).bind(now).execute(&t.state.pool).await.unwrap();
    let (s, b) = req(
        &t.app,
        Method::POST,
        "/api/v1/storage/snapshots/snap-1/hold",
        Some(&cookie),
        &[],
        Some(json!({"days":30,"reason":"法规留存","confirm":"base"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["held"], true);
    let (s, b) = req(
        &t.app,
        Method::DELETE,
        "/api/v1/storage/snapshots/snap-1",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "LINAS-SNAPSHOT-PROTECTED");
    let mfa = linasd::totp::code_at(&secret, step + 1).unwrap();
    let (s, b) = req(&t.app, Method::POST, "/api/v1/storage/snapshots/snap-1/release", Some(&cookie), &[], Some(json!({"confirm":"WRONG","reason":"提前解除","current_password":"Owner-Strong-Pass-2026","mfa_code":mfa}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = req(&t.app, Method::POST, "/api/v1/storage/snapshots/snap-1/release", Some(&cookie), &[], Some(json!({"confirm":"RELEASE","reason":"提前解除","current_password":"Owner-Strong-Pass-2026","mfa_code":mfa}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // 该环境无 ZFS/priv 命令，解除保护后删除请求不应再被快照保护逻辑拦截
    let (s, b) = req(
        &t.app,
        Method::DELETE,
        "/api/v1/storage/snapshots/snap-1",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_ne!(b["code"], "LINAS-SNAPSHOT-PROTECTED", "{s} {b}");
}
