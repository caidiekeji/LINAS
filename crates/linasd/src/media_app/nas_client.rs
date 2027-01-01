//! 影音子进程（appsd）到主进程（linasd）的 loopback HTTP/1.1 客户端。
//! 仅连接本机 loopback 明文端口（TLS 由 nginx 终止），零新增第三方依赖（保持 --locked 离线构建）。
//! 支持 Content-Length / chunked / EOF 响应体与多个 Set-Cookie 透传，避免丢失登录或 MFA Cookie。

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::{
    error::{ApiError, ApiResult},
    media_bridge::{MediaLeaseDto, load_or_create_token, valid_token},
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const DIRECTORY_CACHE_SECS: u64 = 10;

#[derive(Debug)]
pub struct HttpReply {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpReply {
    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("linasd 返回非合法 JSON: {e}"))
    }

    pub fn into_response(self) -> Response {
        let mut builder = Response::builder().status(self.status);
        for (name, value) in &self.headers {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "content-type" | "location" | "cache-control" | "www-authenticate"
            ) {
                builder = builder.header(name.as_str(), value.as_str());
            } else if lower == "set-cookie" {
                builder = builder.header(header::SET_COOKIE, value.as_str());
            }
        }
        builder
            .body(Body::from(self.body))
            .unwrap_or_else(|_| Response::new(Body::from("invalid upstream response headers")))
    }
}

/// 将 RFC 7807 problem+json 或非结构化错误体还原为 ApiError，保留原始状态码与中文 detail。
pub fn reply_error(reply: &HttpReply, trace: &str) -> ApiError {
    let v: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
    let code = v["code"].as_str().unwrap_or("LINAS-APP-DEP-002");
    let title = v["title"].as_str().unwrap_or("主 NAS 服务调用失败");
    let detail = v["detail"]
        .as_str()
        .or_else(|| v["error"]["message"].as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            String::from_utf8_lossy(&reply.body)
                .chars()
                .take(300)
                .collect::<String>()
                .trim()
                .to_string()
        });
    let detail = if detail.is_empty() {
        format!("linasd 返回 HTTP {}", reply.status.as_u16())
    } else {
        detail
    };
    ApiError::new(trace, reply.status, code, title, detail)
}

/// 去掉协议前缀与尾部斜杠，规范化 `host:port` 形式的 loopback 地址。
pub fn normalize_base_addr(raw: &str) -> Result<String, String> {
    let s = raw
        .trim()
        .strip_prefix("http://")
        .unwrap_or(raw.trim())
        .trim_end_matches('/')
        .to_string();
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("linasd API 地址必须是 host:port: {raw}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("linasd API 端口无效: {port_str}"))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
    {
        Ok(format!("{bare}:{port}"))
    } else {
        Err(format!("linasd API 内部桥地址仅允许 loopback IP: {host}"))
    }
}

pub struct NasClient {
    pub base_addr: String,
    pub token_path: PathBuf,
    directory_cache: tokio::sync::Mutex<Option<(Instant, Value)>>,
}

impl NasClient {
    pub fn new(base_addr: &str, token_path: PathBuf) -> Result<Self, String> {
        Ok(Self {
            base_addr: normalize_base_addr(base_addr)?,
            token_path,
            directory_cache: tokio::sync::Mutex::new(None),
        })
    }

    fn read_token(&self) -> Result<String, String> {
        if let Ok(raw) = std::fs::read_to_string(&self.token_path) {
            let t = raw.trim();
            if let Some(token) = valid_token(t) {
                return Ok(token);
            }
        }
        load_or_create_token(&self.token_path).map_err(|e| format!("读取内部桥 token 失败: {e}"))
    }

    pub async fn send(
        &self,
        method: &Method,
        path: &str,
        headers: &[(String, String)],
        body: Option<Vec<u8>>,
    ) -> Result<HttpReply, String> {
        let timeout = if path.contains("/internal/") {
            Duration::from_secs(20)
        } else {
            Duration::from_secs(60)
        };
        let fut = exchange(&self.base_addr, method, path, headers, body);
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| format!("请求主 NAS {path} 超时"))?
    }

    pub async fn internal(
        &self,
        method: &Method,
        path: &str,
        body: Option<&Value>,
        caller_headers: Option<&HeaderMap>,
    ) -> Result<HttpReply, String> {
        let token = self.read_token()?;
        let mut headers = vec![(
            crate::media_bridge::INTERNAL_TOKEN_HEADER.to_string(),
            token,
        )];
        if let Some(h) = caller_headers {
            for key in [header::COOKIE, header::AUTHORIZATION, header::USER_AGENT] {
                if let Some(v) = h.get(&key).and_then(|v| v.to_str().ok()) {
                    headers.push((key.as_str().to_string(), v.to_string()));
                }
            }
        }
        let payload = body
            .map(|b| serde_json::to_vec(b).map_err(|e| e.to_string()))
            .transpose()?;
        if payload.is_some() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        self.send(method, path, &headers, payload).await
    }

    pub async fn context(&self, caller: &HeaderMap) -> Result<Value, String> {
        let reply = self
            .internal(
                &Method::GET,
                "/api/v1/internal/media/context",
                None,
                Some(caller),
            )
            .await?;
        if reply.status != StatusCode::OK {
            let v: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
            let msg = v["detail"]
                .as_str()
                .or_else(|| v["error"]["message"].as_str())
                .or_else(|| v["title"].as_str())
                .map(|s| s.chars().take(200).collect())
                .unwrap_or_else(|| {
                    format!(
                        "主 NAS 内部接口返回 HTTP {}: {}",
                        reply.status.as_u16(),
                        String::from_utf8_lossy(&reply.body)
                            .chars()
                            .take(160)
                            .collect::<String>()
                    )
                });
            return Err(msg);
        }
        reply.json()
    }

    pub async fn directory(&self, trace: &str, force_refresh: bool) -> ApiResult<Value> {
        {
            let cache = self.directory_cache.lock().await;
            if !force_refresh
                && let Some((at, v)) = cache.as_ref()
                && at.elapsed() < Duration::from_secs(DIRECTORY_CACHE_SECS)
            {
                return Ok(v.clone());
            }
        }
        let fetched = async {
            let reply = self
                .internal(&Method::GET, "/api/v1/internal/media/directory", None, None)
                .await
                .map_err(|e| {
                    ApiError::new(
                        trace,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "LINAS-APP-DEP-002",
                        "主 NAS 存储目录不可用",
                        e,
                    )
                })?;
            if reply.status != StatusCode::OK {
                return Err(reply_error(&reply, trace));
            }
            reply.json().map_err(|e| {
                tracing::error!(error = %e, "decode bridge directory failed");
                ApiError::internal(trace)
            })
        }
        .await;
        match fetched {
            Ok(v) => {
                *self.directory_cache.lock().await = Some((Instant::now(), v.clone()));
                Ok(v)
            }
            Err(e) => {
                // 缓存未过期但强制刷新失败时仍拒绝，不拿旧目录冒充最新授权；过期缓存仅用于 AI 暂停判断的 fail-safe。
                tracing::warn!(trace, error = %e.detail, "fetch media directory from linasd failed");
                Err(e)
            }
        }
    }

    pub async fn acquire_lease(
        &self,
        media_id: &str,
        cpu_only: bool,
        trace: &str,
    ) -> ApiResult<MediaLeaseDto> {
        let body = json!({"action": if cpu_only { "acquire_cpu" } else { "acquire" }, "media_id": media_id});
        let reply = self
            .internal(
                &Method::POST,
                "/api/v1/internal/media/transcode-lease",
                Some(&body),
                None,
            )
            .await
            .map_err(|e| {
                ApiError::new(
                    trace,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "LINAS-APP-DEP-002",
                    "GPU 转码租约服务不可用",
                    e,
                )
            })?;
        if reply.status != StatusCode::OK {
            return Err(reply_error(&reply, trace));
        }
        let v = reply.json().map_err(|e| {
            tracing::error!(error = %e, "decode lease reply failed");
            ApiError::internal(trace)
        })?;
        serde_json::from_value::<MediaLeaseDto>(v["lease"].clone()).map_err(|e| {
            tracing::error!(error = %e, "invalid lease dto");
            ApiError::internal(trace)
        })
    }

    pub async fn release_lease(&self, lease: &MediaLeaseDto) {
        let body = json!({"action": "release", "lease": lease});
        if let Err(e) = self
            .internal(
                &Method::POST,
                "/api/v1/internal/media/transcode-lease",
                Some(&body),
                None,
            )
            .await
        {
            tracing::warn!(error = %e, "release transcode lease via bridge failed");
        }
    }
}

fn is_token_line(s: &str) -> bool {
    // 调用方传入的原始行带 CRLF；必须先去掉行尾再校验控制字符，
    // 否则 Set-Cookie / Content-Type 等响应头会被全部丢弃。
    let s = s.trim_end_matches(['\r', '\n']);
    s.len() >= 3
        && s.contains(':')
        && s.chars()
            .all(|c| c.is_ascii() && (!c.is_control() || c == ' ' || c == '\t'))
}

fn forward_client_headers(out: &mut Vec<(String, String)>, caller: &HeaderMap, trust_proxy: bool) {
    for name in [
        "cookie",
        "authorization",
        "user-agent",
        "accept-language",
        "x-linas-client",
    ] {
        if let Some(v) = caller.get(name).and_then(|v| v.to_str().ok()) {
            out.push((name.to_string(), v.to_string()));
        }
    }
    // 仅当上层 nginx 可信代理时才透传其 X-Real-IP / X-Forwarded-For；否则以本机对端 IP 为准由调用方覆盖。
    if trust_proxy {
        for name in [
            "x-real-ip",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "host",
        ] {
            if let Some(v) = caller.get(name).and_then(|v| v.to_str().ok()) {
                out.push((name.to_string(), v.to_string()));
            }
        }
    }
}

pub fn build_proxy_headers(caller: &HeaderMap, trust_proxy: bool) -> Vec<(String, String)> {
    let mut out = Vec::new();
    forward_client_headers(&mut out, caller, trust_proxy);
    out
}

async fn exchange(
    base_addr: &str,
    method: &Method,
    path: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
) -> Result<HttpReply, String> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
        return Err("非法上游路径".into());
    }
    let mut stream = tokio::net::TcpStream::connect(base_addr)
        .await
        .map_err(|e| format!("连接主 NAS {base_addr} 失败: {e}"))?;
    stream.set_nodelay(true).ok();
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method.as_str(),
        path,
        base_addr
    );
    let mut has_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        if v.contains('\r') || v.contains('\n') {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = &body {
        has_len = true;
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    let _ = has_len;
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送请求到 linasd 失败: {e}"))?;
    if let Some(b) = body {
        stream
            .write_all(&b)
            .await
            .map_err(|e| format!("发送请求体到 linasd 失败: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("flush 到 linasd 失败: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|e| format!("读取 linasd 状态行失败: {e}"))?;
    if n == 0 {
        return Err("linasd 连接被提前关闭（无状态行）".into());
    }
    let mut parts = line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
    let _http_ver = parts.next().ok_or_else(|| "状态行格式错误".to_string())?;
    let status_code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "状态码格式错误".to_string())?;
    let status =
        StatusCode::from_u16(status_code).map_err(|_| format!("非法 HTTP 状态码 {status_code}"))?;

    let mut headers_out = Vec::new();
    let mut total_header = line.len();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("读取 linasd 响应头失败: {e}"))?;
        if n == 0 {
            return Err("linasd 响应头未结束即断开".into());
        }
        total_header += n;
        if total_header > MAX_HEADER_BYTES {
            return Err("linasd 响应头超过大小限制".into());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if !is_token_line(&line) {
            continue;
        }
        let (name, val) = line.split_once(':').unwrap();
        let val = val.trim().to_string();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = val.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
        headers_out.push((name.to_string(), val));
    }

    let mut raw = Vec::new();
    if chunked {
        loop {
            line.clear();
            reader
                .read_line(&mut line)
                .await
                .map_err(|e| format!("读取 chunk 长度失败: {e}"))?;
            let hex = line.trim().split(';').next().unwrap_or("");
            let size = usize::from_str_radix(hex, 16).map_err(|_| "非法 chunk 长度".to_string())?;
            if size == 0 {
                loop {
                    line.clear();
                    reader
                        .read_line(&mut line)
                        .await
                        .map_err(|e| format!("读取 trailer 失败: {e}"))?;
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                }
                break;
            }
            if raw.len() + size > MAX_BODY_BYTES {
                return Err("linasd 响应体超过大小限制".into());
            }
            let start = raw.len();
            raw.resize(start + size, 0);
            reader
                .read_exact(&mut raw[start..])
                .await
                .map_err(|e| format!("读取 chunk 数据失败: {e}"))?;
            line.clear();
            reader
                .read_line(&mut line)
                .await
                .map_err(|e| format!("读取 chunk CRLF 失败: {e}"))?;
        }
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err("linasd Content-Length 超过大小限制".into());
        }
        raw.resize(len, 0);
        if len > 0 {
            reader
                .read_exact(&mut raw)
                .await
                .map_err(|e| format!("读取响应体失败: {e}"))?;
        }
    } else if status != StatusCode::NO_CONTENT && status != StatusCode::CONTINUE {
        let mut limited = reader.take(MAX_BODY_BYTES as u64 + 1);
        limited
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("读取响应体（EOF）失败: {e}"))?;
        if raw.len() > MAX_BODY_BYTES {
            return Err("linasd 响应体超过大小限制".into());
        }
    }
    Ok(HttpReply {
        status,
        headers: headers_out,
        body: raw,
    })
}

pub fn header_value(raw: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_addr_validation_enforces_loopback_and_port() {
        assert_eq!(
            normalize_base_addr("http://127.0.0.1:8443/").unwrap(),
            "127.0.0.1:8443"
        );
        assert_eq!(
            normalize_base_addr("127.0.0.1:8443").unwrap(),
            "127.0.0.1:8443"
        );
        assert!(normalize_base_addr("http://example.com:8443").is_err());
        assert!(normalize_base_addr("http://192.168.1.10:8443").is_err());
        assert!(normalize_base_addr("127.0.0.1:notaport").is_err());
    }

    #[test]
    fn response_header_lines_with_crlf_are_accepted() {
        assert!(is_token_line("set-cookie: linas_session=abc; Path=/; HttpOnly\r\n"));
        assert!(is_token_line("Content-Type: application/json\r\n"));
        assert!(!is_token_line("set-cookie linas_session=abc\r\n"));
        assert!(!is_token_line("set-cookie: bad\x00value\r\n"));
    }
}
