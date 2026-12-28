use axum::{Router, body::Body, http::{Method, Request, StatusCode, header}};
use http_body_util::BodyExt;
use linasd::{config::Config, init_app};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct TestRig { _dir: TempDir, app: Router, owner: String, admin: String }

async fn req(app: &Router, method: Method, uri: &str, cookie: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie { b = b.header(header::COOKIE, format!("linas_session={c}")); }
    let r = b.header(header::CONTENT_TYPE, "application/json")
        .body(match body { Some(v) => Body::from(v.to_string()), None => Body::empty() }).unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn login(app: &Router, username: &str, password: &str) -> String {
    let b = Request::builder().method(Method::POST).uri("/api/v1/auth/login").header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"username": username, "password": password, "client_type": "web"}).to_string())).unwrap();
    let resp = app.clone().oneshot(b).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "login {username} failed");
    resp.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next()).and_then(|v| v.strip_prefix("linas_session=")).unwrap().to_string()
}

async fn rig() -> TestRig {
    let dir = tempfile::tempdir().unwrap();
    let (app, _state) = init_app(Config::for_test(dir.path().join("data"))).await.unwrap();
    let (s, _) = req(&app, Method::POST, "/api/v1/setup/owner", None, Some(json!({"username":"owner","display_name":"Owner","password":"Owner-Strong-Pass-2026"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let owner = login(&app, "owner", "Owner-Strong-Pass-2026").await;
    let (s, b) = req(&app, Method::POST, "/api/v1/users", Some(&owner), Some(json!({"username":"admin1","display_name":"Admin","role":"admin","password":"Admin-Strong-Pass-2026","create_home":false}))).await;
    assert!(s == StatusCode::CREATED || s == StatusCode::OK, "create admin failed: {b}");
    let admin = login(&app, "admin1", "Admin-Strong-Pass-2026").await;
    TestRig { _dir: dir, app, owner, admin }
}

#[tokio::test]
async fn admin_cannot_manage_or_run_shell_tasks_and_root_run_requires_reauth() {
    let r = rig().await;
    let payload = |run_as: &str, env: Value| json!({"name": format!("sh-{}-{}", run_as, uuid_like()), "command":"echo hello", "schedule":"0 3 * * *", "run_as": run_as, "timeout_seconds": 30, "env": env, "keep_runs": 5, "enabled": true});

    // Admin 虽然拥有 system.manage，也不得创建 shell 任务。
    let (s, _) = req(&r.app, Method::POST, "/api/v1/system/tasks/shell", Some(&r.admin), Some(payload("owner", json!({})))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "admin shell create must be forbidden");

    // 危险加载器/解释器环境变量必须拒绝。
    for bad_key in ["LD_PRELOAD", "PATH", "BASH_ENV", "PYTHONPATH", "ld_library_path"] {
        let (s, b) = req(&r.app, Method::POST, "/api/v1/system/tasks/shell", Some(&r.owner), Some(payload("owner", json!({ (bad_key): "evil" })))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "dangerous env {bad_key} must be rejected: {b}");
    }

    let (s, b) = req(&r.app, Method::POST, "/api/v1/system/tasks/shell", Some(&r.owner), Some(payload("root", json!({"MY_VAR": "1"})))).await;
    assert_eq!(s, StatusCode::CREATED, "owner create shell failed: {b}");
    let id = b["id"].as_str().unwrap().to_string();
    let item_uri = format!("/api/v1/system/tasks/{id}");

    // Admin 改、复制、运行、查看输出、删除 shell 任务均被 403 拦截。
    let (s, _) = req(&r.app, Method::PUT, &item_uri, Some(&r.admin), Some(json!({"enabled": false}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = req(&r.app, Method::POST, &format!("{item_uri}/copy"), Some(&r.admin), Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = req(&r.app, Method::POST, &format!("{item_uri}/shell-run"), Some(&r.admin), Some(json!({"current_password": "Admin-Strong-Pass-2026"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = req(&r.app, Method::GET, &format!("{item_uri}/runs"), Some(&r.admin), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = req(&r.app, Method::DELETE, &item_uri, Some(&r.admin), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = req(&r.app, Method::POST, &format!("/api/v1/system/tasks/{id}/run"), Some(&r.owner), Some(json!({}))).await;
    assert!(s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY || s == StatusCode::NOT_FOUND, "generic /run must reject shell tasks: {s}");

    // Owner 列表可见完整命令，Admin 列表不得泄露命令正文。
    let (s, b) = req(&r.app, Method::GET, "/api/v1/system/tasks", Some(&r.admin), None).await;
    assert_eq!(s, StatusCode::OK);
    let leaked = b["items"].as_array().into_iter().flatten().any(|t| t["action"] == "shell" && (t["payload"].get("command").is_some() || t["payload"].get("env").is_some()));
    assert!(!leaked, "admin task listing leaked shell command payload");

    // Root 手动执行：无密码与错密码一律 403 再认证失败；正确密码通过密码门禁（不因缺密码失败）。
    let run_uri = format!("{item_uri}/shell-run");
    let (s, b) = req(&r.app, Method::POST, &run_uri, Some(&r.owner), Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "missing password on root shell run: {b}");
    assert_eq!(b["code"], "LINAS-REAUTH-FAILED");
    let (s, _) = req(&r.app, Method::POST, &run_uri, Some(&r.owner), Some(json!({"current_password":"wrong-pass"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, b) = req(&r.app, Method::POST, &run_uri, Some(&r.owner), Some(json!({"current_password":"Owner-Strong-Pass-2026"}))).await;
    assert!(b["code"] != "LINAS-REAUTH-FAILED", "correct password rejected at reauth gate: {s} {b}");

    // Owner 自己可删除与清理。
    let (s, _) = req(&r.app, Method::DELETE, &item_uri, Some(&r.owner), None).await;
    assert_eq!(s, StatusCode::OK);
}

fn uuid_like() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}
