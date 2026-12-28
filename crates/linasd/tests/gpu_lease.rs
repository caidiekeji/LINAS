//! 主控内部 API 的转码租约仲裁与 DLNA 端口同步测试。
//! 通过真实 Unix 套接字验证 SO_PEERCRED 身份提取与跨进程共享的 CPU/GPU 配额。

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::internal_api::{self, InternalAuth, PeerUid};
use linasd::{AppState, config::Config, init_app, network};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Resp {
    status: StatusCode,
    body: Value,
}

async fn call_as(app: &Router, uid: u32, method: Method, uri: &str, body: Option<Value>) -> Resp {
    let builder = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(PeerUid(uid)));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    Resp { status, body }
}

async fn boot() -> (tempfile::TempDir, AppState, Router) {
    let dir = tempfile::tempdir().unwrap();
    let (api, state) = init_app(Config::for_test(dir.path().join("data"))).await.unwrap();
    drop(api);
    let auth = InternalAuth::for_test(&[("cinema", 1001), ("photos", 1002)]);
    let internal = internal_api::router(state.clone(), auth);
    (dir, state, internal)
}

#[tokio::test]
async fn leases_share_global_cpu_quota_and_are_app_scoped() {
    let (_dir, state, app) = boot().await;
    let uri = "/internal/v1/transcode/leases";

    // 未授权 UID（如 WWW 或任意本地用户）不得调用内部接口。
    let denied = call_as(&app, 65534, Method::POST, uri, Some(json!({"media_id": "movie-1", "cpu_only": true}))).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.body["code"], json!("LINAS-INTERNAL-AUTH"));

    // 影视与相册两个不同媒体进程共享同一个主控 CPU 并发上限（默认 2 路）。
    let first = call_as(&app, 1001, Method::POST, uri, Some(json!({"media_id": "movie-1", "cpu_only": true}))).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body["kind"], json!("cpu"));
    let second = call_as(&app, 1002, Method::POST, uri, Some(json!({"media_id": "photo-1", "cpu_only": true}))).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    let third = call_as(&app, 1001, Method::POST, uri, Some(json!({"media_id": "movie-2", "cpu_only": true}))).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS, "{}", third.body);
    assert_eq!(third.body["code"], json!("LINAS-MEDIA-002"));

    let first_id = first.body["lease_id"].as_str().unwrap().to_string();
    let second_id = second.body["lease_id"].as_str().unwrap().to_string();

    // 跨应用不能续期或释放他人租约。
    let cross_renew = call_as(&app, 1002, Method::POST, &format!("{uri}/{first_id}/renew"), None).await;
    assert_eq!(cross_renew.status, StatusCode::OK);
    assert_eq!(cross_renew.body["renewed"], json!(false));
    let cross_release = call_as(&app, 1002, Method::DELETE, &format!("{uri}/{first_id}"), None).await;
    assert_eq!(cross_release.body["released"], json!(false));

    let own_renew = call_as(&app, 1001, Method::POST, &format!("{uri}/{first_id}/renew"), None).await;
    assert_eq!(own_renew.body["renewed"], json!(true));

    // 释放一个 CPU 槽位后第三个会话可以继续。
    let own_release = call_as(&app, 1001, Method::DELETE, &format!("{uri}/{first_id}"), None).await;
    assert_eq!(own_release.body["released"], json!(true));
    let fourth = call_as(&app, 1001, Method::POST, uri, Some(json!({"media_id": "movie-2", "cpu_only": true}))).await;
    assert_eq!(fourth.status, StatusCode::OK, "{}", fourth.body);
    // 重复释放幂等成功，且不再重复记释放事件。
    let again = call_as(&app, 1001, Method::DELETE, &format!("{uri}/{first_id}"), None).await;
    assert_eq!(again.body["released"], json!(true));

    // 模拟媒体进程崩溃后未续期：过期租约由 sweep 回收，槽位恢复。
    sqlx::query("UPDATE transcode_leases SET expires_at = '2000-01-01T00:00:00.000Z' WHERE id = ?")
        .bind(&second_id)
        .execute(&state.pool)
        .await
        .unwrap();
    let swept = linasd::gpu::lease_sweep(&state).await;
    assert!(swept >= 1);
    let status: String = sqlx::query_scalar("SELECT status FROM transcode_leases WHERE id = ?")
        .bind(&second_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(status, "expired");
    let renewed = call_as(&app, 1002, Method::POST, &format!("{uri}/{second_id}/renew"), None).await;
    assert_eq!(renewed.body["renewed"], json!(false));
    let fifth = call_as(&app, 1002, Method::POST, uri, Some(json!({"media_id": "photo-2", "cpu_only": true}))).await;
    assert_eq!(fifth.status, StatusCode::OK, "{}", fifth.body);
}

#[tokio::test]
async fn dlna_port_sync_rejects_conflicts_and_renders_multi_instance_firewall() {
    let (_dir, state, app) = boot().await;
    linasd::nas_common::put_setting(&state.pool, "media.dlna", &json!({"enabled": true, "port": 8200}), "test")
        .await
        .unwrap();
    let sync = "/internal/v1/media/dlna-state";
    let conflict_global = call_as(&app, 1001, Method::POST, sync, Some(json!({"enabled": true, "port": 8200}))).await;
    assert_eq!(conflict_global.status, StatusCode::CONFLICT, "{}", conflict_global.body);
    assert_eq!(conflict_global.body["code"], json!("LINAS-DLNA-PORT-CONFLICT"));

    linasd::nas_common::put_setting(&state.pool, "media.dlna.apps", &json!({"photos": {"enabled": true, "port": 8202}}), "test")
        .await
        .unwrap();
    let conflict_app = call_as(&app, 1001, Method::POST, sync, Some(json!({"enabled": true, "port": 8202}))).await;
    assert_eq!(conflict_app.status, StatusCode::CONFLICT, "{}", conflict_app.body);
    assert_eq!(conflict_app.body["code"], json!("LINAS-DLNA-PORT-CONFLICT"));
    let zero = call_as(&app, 1001, Method::POST, sync, Some(json!({"enabled": true, "port": 0}))).await;
    assert_eq!(zero.status, StatusCode::BAD_REQUEST);
    let denied = call_as(&app, 65534, Method::POST, sync, Some(json!({"enabled": true, "port": 8201}))).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);

    // 渲染防火墙：全局 8200 与相册 8202 同时放行各自端口，且只允许私网来源。
    let conf = network::render_firewall(&state, "dlna-multi").await.unwrap();
    assert!(conf.contains("udp dport { 1900, 8200 } accept"), "{conf}");
    assert!(conf.contains("tcp dport 8200 accept"), "{conf}");
    assert!(conf.contains("udp dport { 1900, 8202 } accept"), "{conf}");
    assert!(conf.contains("tcp dport 8202 accept"), "{conf}");
    assert!(!conf.contains("tcp dport 8201 accept"), "{conf}");
}

#[tokio::test]
async fn real_unix_socket_uses_kernel_peer_uid() {
    let (dir, state, _app) = boot().await;
    let socket = dir.path().join("internal.sock");
    let uid = std::fs::metadata(dir.path()).unwrap().uid();
    let auth = InternalAuth::for_test(&[("cinema", uid)]);
    let serve_path = socket.clone();
    let server = tokio::spawn(async move { internal_api::serve_at(state.clone(), &serve_path, auth).await });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let meta = std::fs::metadata(&socket).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o660, "内部套接字必须仅对属主与 linas 组可读写");

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let body = r#"{"media_id":"e2e-movie","cpu_only":true}"#;
    let req = format!(
        "POST /internal/v1/transcode/leases HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("\"kind\":\"cpu\""), "{text}");
    server.abort();
}
