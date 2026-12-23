use std::time::Duration;

use axum::{Extension, Json, extract::State};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::io::AsyncWriteExt;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, get_setting, put_setting, require_cap},
    request_id::RequestId,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogReq {
    pub enabled: bool,
    pub host: String,
    #[serde(default = "default_port")] pub port: u16,
    #[serde(default = "default_protocol")] pub protocol: String,
    #[serde(default = "default_facility")] pub facility: String,
    #[serde(default = "default_format")] pub format: String,
}
fn default_port() -> u16 { 514 }
fn default_protocol() -> String { "udp".into() }
fn default_facility() -> String { "local0".into() }
fn default_format() -> String { "rfc5424".into() }

fn default_config() -> Value { json!({"enabled": false, "host": "", "port": 514, "protocol": "udp", "facility": "local0", "format": "rfc5424"}) }

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.contains(char::is_whitespace) || host.contains('/') { return false; }
    host.parse::<std::net::IpAddr>().is_ok() || host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn facility_code(name: &str) -> Option<u32> {
    match name { "user" => Some(8), "daemon" => Some(24), "auth" => Some(32), "authpriv" => Some(40), "local0" => Some(128), "local1" => Some(136), "local2" => Some(144), "local3" => Some(152), "local4" => Some(160), "local5" => Some(168), "local6" => Some(176), "local7" => Some(184), _ => None }
}

fn build_message(cfg: &Value, action: &str, actor_id: Option<&str>, source_ip: Option<&str>, outcome: &str, resource_type: &str, resource_id: Option<&str>, metadata: &Value) -> String {
    let facility = facility_code(cfg["facility"].as_str().unwrap_or("local0")).unwrap_or(128);
    let pri = facility + 6; // informational
    let hostname = std::fs::read_to_string("/etc/hostname").unwrap_or_else(|_| "linas".into()).trim().to_string();
    let hostname = if hostname.is_empty() { "linas".to_string() } else { hostname };
    let now = Utc::now();
    let body = format!("action={action} actor={} src={} outcome={outcome} resource={resource_type}:{} metadata={}",
        actor_id.unwrap_or("-"), source_ip.unwrap_or("-"), resource_id.unwrap_or("-"), metadata.to_string().chars().take(1200).collect::<String>());
    if cfg["format"].as_str() == Some("rfc3164") {
        format!("<{pri}>{hostname} linasd: {}", body)
    } else {
        format!("<{pri}>1 {} {hostname} linasd - {action} - {body}", now.format("%Y-%m-%dT%H:%M:%S%.3fZ"))
    }
}

async fn send_with_config(cfg: &Value, payload: &str) -> Result<(), String> {
    let host = cfg["host"].as_str().unwrap_or("").trim();
    if host.is_empty() { return Err("Syslog 主机为空".into()); }
    let port = cfg["port"].as_u64().unwrap_or(514) as u16;
    let addr = tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host, port)))
        .await.map_err(|_| "DNS 解析超时".to_string())?.map_err(|e| e.to_string())?.next().ok_or_else(|| "无法解析 Syslog 主机".to_string())?;
    let line = if payload.len() > 1800 { format!("{}…\n", &payload[..1800]) } else { format!("{payload}\n") };
    if cfg["protocol"].as_str() == Some("tcp") {
        let mut stream = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr)).await.map_err(|_| "TCP 连接超时".to_string())?.map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(3), stream.write_all(line.as_bytes())).await.map_err(|_| "TCP 发送超时".to_string())?.map_err(|e| e.to_string())?;
    } else {
        let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = tokio::net::UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
        sock.connect(addr).await.map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(3), sock.send(line.as_bytes())).await.map_err(|_| "UDP 发送超时".to_string())?.map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn forward_event(pool: &SqlitePool, action: &str, actor_id: Option<&str>, source_ip: Option<&str>, outcome: &str, resource_type: &str, resource_id: Option<&str>, metadata: &Value) {
    let cfg = get_setting(pool, "security.syslog").await.unwrap_or_else(default_config);
    if !cfg["enabled"].as_bool().unwrap_or(false) || cfg["host"].as_str().unwrap_or("").is_empty() { return; }
    let message = build_message(&cfg, action, actor_id, source_ip, outcome, resource_type, resource_id, metadata);
    if let Err(error) = send_with_config(&cfg, &message).await { tracing::warn!(%error, host = %cfg["host"], "remote syslog forward failed"); }
}

pub async fn get_syslog(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "security.manage")?;
    Ok(Json(json!({"settings": get_setting(&state.pool, "security.syslog").await.unwrap_or_else(default_config)})))
}

pub async fn put_syslog(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: axum::http::HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<SyslogReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "security.manage")?;
    if body.enabled && !valid_host(body.host.trim()) { return Err(ApiError::field(trace, "host", "Syslog 主机名或 IP 不合法")); }
    if body.port == 0 { return Err(ApiError::field(trace, "port", "端口范围 1–65535")); }
    if !matches!(body.protocol.as_str(), "udp" | "tcp") { return Err(ApiError::field(trace, "protocol", "protocol 允许 udp、tcp")); }
    if facility_code(&body.facility).is_none() { return Err(ApiError::field(trace, "facility", "不支持的 facility")); }
    if !matches!(body.format.as_str(), "rfc3164" | "rfc5424") { return Err(ApiError::field(trace, "format", "format 允许 rfc3164、rfc5424")); }
    let value = json!({"enabled": body.enabled, "host": body.host.trim(), "port": body.port, "protocol": body.protocol, "facility": body.facility, "format": body.format});
    put_setting(&state.pool, "security.syslog", &value, &ctx.user.id).await.map_err(|_| ApiError::internal(trace))?;
    let mut test_result = Value::Null;
    if body.enabled {
        let msg = build_message(&value, "security.syslog.test", Some(&ctx.user.id), None, "success", "security", Some("syslog"), &json!({"message": "LINAS remote syslog connectivity test"}));
        match send_with_config(&value, &msg).await { Ok(()) => test_result = json!({"ok": true}), Err(e) => test_result = json!({"ok": false, "error": e}), }
    }
    audit_action(&state, &headers, &ctx, "security.syslog.update", "security", Some("syslog"), json!({"enabled": body.enabled, "host": value["host"], "port": body.port, "protocol": value["protocol"], "test": test_result})).await;
    Ok(Json(json!({"saved": true, "settings": value, "test": test_result})))
}

pub async fn test_syslog(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: axum::http::HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "security.manage")?;
    let cfg = get_setting(&state.pool, "security.syslog").await.unwrap_or_else(default_config);
    if cfg["host"].as_str().unwrap_or("").is_empty() { return Err(ApiError::field(trace, "host", "尚未配置 Syslog 主机")); }
    let msg = build_message(&cfg, "security.syslog.test", Some(&ctx.user.id), None, "success", "security", Some("syslog"), &json!({"message": "LINAS remote syslog connectivity test"}));
    let result = send_with_config(&cfg, &msg).await;
    audit_action(&state, &headers, &ctx, "security.syslog.test", "security", Some("syslog"), json!({"ok": result.is_ok()})).await;
    match result { Ok(()) => Ok(Json(json!({"ok": true}))), Err(e) => Err(ApiError::new(trace, axum::http::StatusCode::BAD_GATEWAY, "LINAS-SYSLOG-SEND-FAILED", "Syslog 测试发送失败", e)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_formats_and_facility() {
        let cfg = json!({"enabled": true, "host": "127.0.0.1", "port": 514, "protocol": "udp", "facility": "local0", "format": "rfc5424"});
        let msg = build_message(&cfg, "files.download", Some("u1"), Some("192.168.1.2"), "success", "file", Some("a.txt"), &json!({"dataset_id": "d1"}));
        assert!(msg.starts_with("<134>1 "));
        assert!(msg.contains("action=files.download"));
        let cfg2 = json!({"facility": "authpriv", "format": "rfc3164"});
        let msg2 = build_message(&cfg2, "auth.login", None, None, "failure", "session", None, &json!({}));
        assert!(msg2.starts_with("<46>"));
        assert!(valid_host("syslog.example.com"));
        assert!(valid_host("10.0.0.5"));
        assert!(!valid_host("bad host/x"));
    }
}