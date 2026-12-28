//! 媒体进程访问主控内部 Unix socket 的客户端：申请/续期/释放转码租约。
//! 媒体进程以独立 UID 运行，主控通过 SO_PEERCRED 校验调用方身份，请求体不携带身份声明。

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::gpu::{HwKind, TranscodeLease};

use super::AppState;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE: usize = 256 * 1024;

async fn request(state: &AppState, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value), String> {
    let socket = state.config.internal_socket.clone();
    let call = async move {
        let mut stream = UnixStream::connect(&socket).await.map_err(|e| format!("连接主控内部接口失败: {e}"))?;
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        );
        stream.write_all(req.as_bytes()).await.map_err(|e| format!("发送内部请求失败: {e}"))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.map_err(|e| format!("读取内部响应失败: {e}"))?;
            if n == 0 { break; }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_RESPONSE { return Err("内部响应超过大小上限".into()); }
        }
        parse_http(&buf)
    };
    tokio::time::timeout(REQUEST_TIMEOUT, call).await.map_err(|_| "主控内部接口响应超时".to_string())?
}

fn parse_http(buf: &[u8]) -> Result<(u16, Value), String> {
    let text = String::from_utf8_lossy(buf);
    let (head, raw_body) = text.split_once("\r\n\r\n").ok_or_else(|| "内部响应格式不合法".to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "内部响应状态行不合法".to_string())?;
    let lower_head = head.to_ascii_lowercase();
    let body_text = if lower_head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked")) {
        decode_chunked(raw_body)?
    } else {
        raw_body.to_string()
    };
    let value = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or_else(|_| json!({"raw": body_text}))
    };
    Ok((status, value))
}

fn decode_chunked(input: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = input;
    loop {
        let (line, after) = rest.split_once("\r\n").ok_or_else(|| "分块响应不完整".to_string())?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| "分块大小不合法".to_string())?;
        if size == 0 { break; }
        if after.len() < size + 2 { return Err("分块响应不完整".into()); }
        out.push_str(&after[..size]);
        rest = &after[size + 2..];
    }
    Ok(out)
}

fn valid_lease_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// 向主控申请转码租约。返回的 `TranscodeLease.lease_id` 必为 `Some`，`cpu_slot` 标识 CPU 槽位。
pub async fn acquire(state: &AppState, media_id: &str, cpu_only: bool) -> Result<TranscodeLease, (StatusCode, String, String, String)> {
    match request(state, "POST", "/internal/v1/transcode/leases", Some(json!({"media_id": media_id, "cpu_only": cpu_only}))).await {
        Ok((200, v)) => {
            let lease_id = v["lease_id"].as_str().unwrap_or_default().to_string();
            if lease_id.is_empty() {
                return Err((StatusCode::BAD_GATEWAY, "LINAS-MEDIA-006".into(), "转码租约服务返回异常".into(), "主控未返回租约标识".into()));
            }
            let hw = match v["hw"]["type"].as_str() {
                Some("nvenc") => Some(HwKind::Nvenc),
                Some("vaapi") => v["hw"]["node"].as_str().filter(|n| !n.is_empty()).map(|n| HwKind::Vaapi { node: n.to_string() }),
                _ => None,
            };
            Ok(TranscodeLease {
                lease_id: Some(lease_id),
                pci: v["pci"].as_str().unwrap_or("").to_string(),
                hw,
                cpu_slot: v["kind"].as_str() == Some("cpu"),
            })
        }
        Ok((status, v)) => {
            let code = v["code"].as_str().unwrap_or("LINAS-MEDIA-007").to_string();
            let title = v["title"].as_str().unwrap_or("转码租约申请失败").to_string();
            let detail = v["detail"].as_str().unwrap_or("主控转码租约服务拒绝了请求").to_string();
            Err((StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE), code, title, detail))
        }
        Err(detail) => Err((StatusCode::SERVICE_UNAVAILABLE, "LINAS-MEDIA-007".into(), "转码租约服务不可用".into(), detail)),
    }
}

/// 心跳续期。`Ok(false)` 表示租约已在主控过期或被释放，本会话必须终止。
pub async fn renew(state: &AppState, lease_id: &str) -> Result<bool, String> {
    if !valid_lease_id(lease_id) { return Err("租约标识不合法".into()); }
    let path = format!("/internal/v1/transcode/leases/{lease_id}/renew");
    match request(state, "POST", &path, None).await {
        Ok((200, v)) => Ok(v["renewed"].as_bool().unwrap_or(false)),
        Ok((status, v)) => Err(format!("续期失败 HTTP {status}: {}", v["detail"].as_str().unwrap_or("未知错误"))),
        Err(error) => Err(error),
    }
}

/// 释放租约；失败只记录告警，主控过期回收会兜底。
pub async fn release(state: &AppState, lease_id: &str) {
    if !valid_lease_id(lease_id) { return; }
    let path = format!("/internal/v1/transcode/leases/{lease_id}");
    match request(state, "DELETE", &path, None).await {
        Ok((200, _)) => {}
        Ok((status, v)) => tracing::warn!(%status, detail = %v["detail"].as_str().unwrap_or(""), %lease_id, "释放转码租约被拒绝"),
        Err(error) => tracing::warn!(%error, %lease_id, "释放转码租约请求失败，等待主控过期回收"),
    }
}
/// 把本应用 DLNA 实例的启用状态与端口同步给主控，由主控统一写入受控端口清单并重渲染防火墙。
pub async fn sync_dlna_state(state: &AppState, enabled: bool, port: u16) -> Result<(), (StatusCode, String, String, String)> {
    match request(state, "POST", "/internal/v1/media/dlna-state", Some(json!({"enabled": enabled, "port": port}))).await {
        Ok((200, _)) => Ok(()),
        Ok((status, v)) => {
            let code = v["code"].as_str().unwrap_or("LINAS-DLNA-SYNC").to_string();
            let title = v["title"].as_str().unwrap_or("DLNA 防火墙同步失败").to_string();
            let detail = v["detail"].as_str().unwrap_or("主控未能应用该 DLNA 端口规则").to_string();
            Err((StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE), code, title, detail))
        }
        Err(detail) => Err((StatusCode::SERVICE_UNAVAILABLE, "LINAS-DLNA-SYNC".into(), "DLNA 防火墙同步失败".into(), detail)),
    }
}
