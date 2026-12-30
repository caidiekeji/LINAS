use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::Row;
use std::collections::HashMap;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    monitor::Metrics,
    nas_common::{
        CmdOutput, NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec,
        priv_write_file, require_cap, row_opt_str, row_str, valid_name,
    },
    request_id::RequestId,
};

type HmacSha256 = Hmac<Sha256>;
fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn nf(trace: &str, what: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}
const NOTIFICATION_KINDS: &[&str] = &[
    "webhook",
    "email",
    "wecom",
    "dingtalk",
    "feishu",
    "bark",
    "serverchan",
];
pub fn notification_kind_supported(kind: &str) -> bool {
    NOTIFICATION_KINDS.contains(&kind)
}
pub fn notification_requires_secret(kind: &str) -> bool {
    matches!(kind, "bark" | "serverchan")
}

/// A-93 引用 A-86：通知 Webhook URL 仅允许 HTTPS；LAN http 需显式允许且目标为 RFC1918。
/// 拒绝 169.254.169.254 元数据地址、回环系统管理端口 443/8443、凭据信息与超长 URL。
pub fn validate_webhook_url(url: &str, allow_lan_http: bool, t: &str) -> Result<(), ApiError> {
    let url = url.trim();
    if url.is_empty()
        || url.len() > 1024
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ApiError::field(t, "config.url", "Webhook URL 非法"));
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(ApiError::field(
            t,
            "config.url",
            "Webhook URL 必须使用 HTTPS（或在显式允许时使用局域网 HTTP）",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ApiError::field(
            t,
            "config.url",
            "Webhook URL 不允许包含凭据信息",
        ));
    }
    let (host, port): (String, u16) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(end) = stripped.find(']') else {
            return Err(ApiError::field(t, "config.url", "IPv6 地址非法"));
        };
        let h = stripped[..end].to_ascii_lowercase();
        let p = stripped[end + 1..]
            .strip_prefix(':')
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        (h, p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let p = p
            .parse::<u16>()
            .map_err(|_| ApiError::field(t, "config.url", "端口非法"))?;
        (h.to_ascii_lowercase(), p)
    } else {
        (
            authority.to_ascii_lowercase(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    if host.is_empty() {
        return Err(ApiError::field(t, "config.url", "Webhook 主机为空"));
    }
    if host == "169.254.169.254"
        || host.starts_with("169.254.")
        || host == "0.0.0.0"
        || host == "::"
        || host == "::1"
        || host == "localhost"
        || host.starts_with("127.")
    {
        if (host == "localhost" || host.starts_with("127.") || host == "::1")
            && matches!(port, 443 | 8443)
        {
            return Err(ApiError::field(
                t,
                "config.url",
                "Webhook 不得指向本机系统管理端口（443/8443）",
            ));
        }
        if host != "localhost" && !host.starts_with("127.") && host != "::1" {
            return Err(ApiError::field(
                t,
                "config.url",
                "Webhook 不得指向元数据或未指定地址（防 SSRF）",
            ));
        }
    }
    let is_private = host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("172.16.")
        || host.starts_with("172.17.")
        || host.starts_with("172.18.")
        || host.starts_with("172.19.")
        || (host.starts_with("172.")
            && host
                .split('.')
                .nth(1)
                .and_then(|v| v.parse::<u8>().ok())
                .is_some_and(|v| (16..=31).contains(&v)))
        || host.starts_with("fc")
        || host.starts_with("fd");
    if scheme == "http"
        && !(host == "localhost" || host.starts_with("127.") || (allow_lan_http && is_private))
    {
        return Err(ApiError::field(
            t,
            "config.url",
            "Webhook 明文 HTTP 仅允许本机或经 Admin 显式允许的 RFC1918 局域网地址",
        ));
    }
    Ok(())
}

/// 投递日志中的邮箱地址脱敏（Operator 只读视图）：保留首字符与域名，如 t***@example.com。
pub fn mask_emails(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in input.split_inclusive(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>')
    }) {
        let trimmed = token.trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>')
        });
        if let Some(at) = trimmed.find('@') {
            if at > 0 && trimmed[at..].contains('.') && !trimmed.contains('/') {
                let prefix = &trimmed[..at];
                let domain = &trimmed[at..];
                let first = prefix.chars().next().unwrap_or('*');
                let masked = format!("{first}***{domain}");
                out.push_str(&masked);
                out.push_str(&token[trimmed.len()..]);
                continue;
            }
        }
        out.push_str(token);
    }
    out
}

// ---------------- Notifications ----------------

fn classify_network_error(stderr: &str) -> &'static str {
    let low = stderr.to_ascii_lowercase();
    if low.contains("ssl") || low.contains("tls") || low.contains("certificate") {
        "TLS 阶段"
    } else if low.contains("could not resolve")
        || low.contains("connection refused")
        || low.contains("connect")
        || low.contains("timed out")
        || low.contains("timeout")
    {
        "连接阶段"
    } else {
        "请求阶段"
    }
}

fn classify_smtp_error(stderr: &str, status: Option<i32>) -> String {
    let low = stderr.to_ascii_lowercase();
    let stage = if low.contains("certificate")
        || low.contains("ssl")
        || low.contains("tls")
        || low.contains("ssl connect")
    {
        "TLS 阶段"
    } else if low.contains("could not resolve")
        || low.contains("connection refused")
        || low.contains("connect")
        || low.contains("timed out")
        || low.contains("timeout")
    {
        "连接阶段"
    } else if low.contains("535")
        || low.contains("530")
        || low.contains("authentication")
        || low.contains("auth login")
        || low.contains("login failed")
    {
        "认证阶段"
    } else {
        "发送阶段"
    };
    let code = status
        .map(|c| c.to_string())
        .unwrap_or_else(|| "—".to_string());
    format!(
        "{stage}失败（curl 退出码 {code}）：{}",
        stderr.chars().take(400).collect::<String>()
    )
}

async fn post_json_via_file(
    state: &AppState,
    url: &str,
    content_type: &str,
    body: &str,
    event_id: &str,
) -> Result<(u16, String, String), String> {
    let path = format!("/run/linas/notify-{event_id}.body");
    priv_write_file(state, &path, body, 0o600, "notification")
        .await
        .map_err(|_| "无法写入通知临时文件".to_string())?;
    let args = vec![
        "-sS".into(),
        "--max-time".into(),
        "8".into(),
        "-w".into(),
        "\n%{http_code}".into(),
        "-X".into(),
        "POST".into(),
        "-H".into(),
        format!("Content-Type: {content_type}"),
        "--data-binary".into(),
        format!("@{path}"),
        "--url".into(),
        url.to_string(),
    ];
    let out = priv_exec(state, "curl", &args, None, "notification").await;
    let _ = priv_exec(state, "rm", &["-f".into(), path], None, "notification").await;
    let out = out.map_err(|_| "执行通知发送失败".to_string())?;
    let mut parts = out.stdout.rsplitn(2, '\n');
    let code: u16 = parts.next().unwrap_or("").trim().parse().unwrap_or(0);
    let resp_body = parts.next().unwrap_or("").to_string();
    if code == 0 || !(200..300).contains(&code) {
        let stage = if code == 0 {
            classify_network_error(out.stderr.trim())
        } else {
            "响应阶段"
        };
        return Err(format!(
            "{stage}：通知端点返回 HTTP {code} {}",
            out.stderr.trim().chars().take(200).collect::<String>()
        ));
    }
    Ok((code, resp_body, out.stderr))
}

async fn deliver_external(
    state: &AppState,
    kind: &str,
    name: &str,
    config: &Value,
    secret: &str,
    severity: &str,
    title: &str,
    body: &str,
    event_id: &str,
) -> Result<Value, String> {
    let now = iso_now();
    let payload = json!({"event": "linas.alert", "severity": severity, "title": title, "message": body, "notification": name, "timestamp": now}).to_string();
    let text = format!(
        "【{}】{}：{}",
        severity,
        title,
        body.chars().take(1800).collect::<String>()
    );
    match kind {
        "webhook" => {
            let url = config["url"].as_str().unwrap_or("").to_string();
            if !url.starts_with("http://") && !url.starts_with("https://") {
                Err("Webhook URL 必须以 http:// 或 https:// 开头".into())
            } else {
                let mut headers = vec![
                    "-H".to_string(),
                    "Content-Type: application/json".to_string(),
                ];
                if !secret.is_empty() {
                    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                        .map_err(|_| "HMAC 初始化失败")?;
                    mac.update(payload.as_bytes());
                    let sig = format!("sha256={}", hex(&mac.finalize().into_bytes()));
                    headers.push("-H".into());
                    headers.push(format!("X-Linas-Signature: {sig}"));
                }
                let payload_path = format!("/run/linas/notify-{event_id}.json");
                priv_write_file(state, &payload_path, &payload, 0o600, "notification")
                    .await
                    .map_err(|_| "无法写入通知临时文件".to_string())?;
                // G-12：Webhook 超时 5 秒。
                let mut args = vec![
                    "-sS".to_string(),
                    "-o".to_string(),
                    "/dev/null".to_string(),
                    "-w".to_string(),
                    "%{http_code}".to_string(),
                    "--max-time".to_string(),
                    "5".to_string(),
                    "-X".to_string(),
                    "POST".to_string(),
                ];
                args.extend(headers);
                args.extend([
                    "--data-binary".into(),
                    format!("@{payload_path}"),
                    "--url".into(),
                    url,
                ]);
                let out = priv_exec(state, "curl", &args, None, "notification")
                    .await
                    .map_err(|_| "执行 curl 失败".to_string())?;
                let _ = tokio::fs::remove_file(&payload_path).await;
                let code: u16 = out.stdout.trim().parse().unwrap_or(0);
                if out.ok && (200..300).contains(&code) {
                    Ok(json!({"http_status": code}))
                } else {
                    let stage = if code == 0 {
                        classify_network_error(out.stderr.trim())
                    } else {
                        "响应阶段"
                    };
                    Err(format!(
                        "{stage}：Webhook 返回 HTTP {code} {}",
                        out.stderr.trim()
                    ))
                }
            }
        }
        "email" => {
            let host = config["smtp_host"]
                .as_str()
                .or_else(|| config["smtp"].as_str())
                .unwrap_or("")
                .to_string();
            let port = config["smtp_port"]
                .as_u64()
                .or_else(|| config["port"].as_u64())
                .unwrap_or(465);
            let from = config["from"].as_str().unwrap_or("").to_string();
            let recipients: Vec<String> = config["to"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let username = config["username"].as_str().unwrap_or("").to_string();
            let prefix = config["subject_prefix"].as_str().unwrap_or("[LINAS]");
            if host.is_empty() || from.is_empty() || recipients.is_empty() {
                Err("SMTP 配置缺少 smtp_host、from 或 to".into())
            } else {
                let enc = config["encryption"].as_str().unwrap_or("starttls");
                let implicit_tls =
                    matches!(enc, "tls" | "tlsx") || (enc != "starttls" && port == 465);
                let scheme = if implicit_tls { "smtps" } else { "smtp" };
                // 所有 SMTP 参数直接以 argv 传入 curl，避免配置文件注入。
                if [&host, &from, &username]
                    .iter()
                    .any(|v| v.chars().any(|c| c.is_control() || c.is_whitespace()))
                    || recipients.iter().any(|r| {
                        r.chars().any(|c| c.is_control() || c.is_whitespace()) || !r.contains('@')
                    })
                {
                    return Err("SMTP 配置包含非法字符".into());
                }
                let mut args: Vec<String> = vec![
                    "-sS".into(),
                    "--max-time".into(),
                    "20".into(),
                    "--url".into(),
                    format!("{scheme}://{host}:{port}"),
                    "--mail-from".into(),
                    from.clone(),
                ];
                for r in &recipients {
                    args.push("--mail-rcpt".into());
                    args.push(r.clone());
                }
                // STARTTLS 必须成功升级后才允许发送；implicit TLS 由 smtps:// 强制。
                if !implicit_tls {
                    args.push("--ssl-reqd".into());
                }
                if !username.is_empty() {
                    args.push("--user".into());
                    args.push(format!("{username}:{secret}"));
                }
                let body_path = format!("/run/linas/mail-{event_id}.txt");
                priv_write_file(state, &body_path, &format!("Subject: {prefix} [{severity}] {title}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"), 0o600, "notification").await.map_err(|_| "无法写入邮件正文".to_string())?;
                args.push("--upload-file".into());
                args.push(body_path.clone());
                let out = priv_exec(state, "curl", &args, None, "notification")
                    .await
                    .map_err(|_| "执行 SMTP 发送失败".to_string())?;
                let _ = tokio::fs::remove_file(&body_path).await;
                if out.ok {
                    Ok(json!({"smtp": host}))
                } else {
                    Err(format!(
                        "{}（SMTP 服务器 {}:{}）",
                        classify_smtp_error(out.stderr.trim(), out.status),
                        host,
                        port
                    ))
                }
            }
        }
        "wecom" => {
            let url = config["webhook_url"].as_str().unwrap_or("").trim();
            let allow_lan = config["allow_lan_http"].as_bool().unwrap_or(false);
            if !url.starts_with("https://") && !(allow_lan && url.starts_with("http://")) {
                return Err(
                    "企业微信机器人需要 HTTPS Webhook 地址（局域网 HTTP 需显式允许）".into(),
                );
            }
            let data = json!({"msgtype": "text", "text": {"content": text}}).to_string();
            let (code, resp, _) =
                post_json_via_file(state, url, "application/json", &data, event_id).await?;
            let j: Value = serde_json::from_str(&resp).map_err(|_| {
                format!(
                    "企业微信返回非 JSON 响应（HTTP {code}）：{}",
                    resp.chars().take(160).collect::<String>()
                )
            })?;
            if j["errcode"].as_i64().unwrap_or(-1) == 0 {
                Ok(json!({"http_status": code}))
            } else {
                Err(format!(
                    "企业微信返回 errcode={} {}",
                    j["errcode"],
                    j["errmsg"].as_str().unwrap_or("")
                ))
            }
        }
        "dingtalk" => {
            let base = config["webhook_url"].as_str().unwrap_or("").trim();
            let allow_lan = config["allow_lan_http"].as_bool().unwrap_or(false);
            if !base.starts_with("https://") && !(allow_lan && base.starts_with("http://")) {
                return Err("钉钉机器人需要 HTTPS Webhook 地址（局域网 HTTP 需显式允许）".into());
            }
            let mut url = base.to_string();
            if !secret.is_empty() {
                let ts = chrono::Utc::now().timestamp_millis();
                let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                    .map_err(|_| "钉钉签名初始化失败")?;
                mac.update(format!("{ts}\n{secret}").as_bytes());
                let sign =
                    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
                url.push_str(if url.contains('?') { "&" } else { "?" });
                url.push_str(&format!("timestamp={ts}&sign={}", url_encode(&sign)));
            }
            let data = json!({"msgtype": "text", "text": {"content": text}}).to_string();
            let (code, resp, _) =
                post_json_via_file(state, &url, "application/json", &data, event_id).await?;
            let j: Value = serde_json::from_str(&resp).map_err(|_| {
                format!(
                    "钉钉返回非 JSON 响应（HTTP {code}）：{}",
                    resp.chars().take(160).collect::<String>()
                )
            })?;
            if j["errcode"].as_i64().unwrap_or(-1) == 0 {
                Ok(json!({"http_status": code}))
            } else {
                Err(format!(
                    "钉钉返回 errcode={} {}",
                    j["errcode"],
                    j["errmsg"].as_str().unwrap_or("")
                ))
            }
        }
        "feishu" => {
            let url = config["webhook_url"].as_str().unwrap_or("").trim();
            let allow_lan = config["allow_lan_http"].as_bool().unwrap_or(false);
            if !url.starts_with("https://") && !(allow_lan && url.starts_with("http://")) {
                return Err("飞书机器人需要 HTTPS Webhook 地址（局域网 HTTP 需显式允许）".into());
            }
            let data = json!({"msg_type": "text", "content": {"text": text}}).to_string();
            let (code, resp, _) =
                post_json_via_file(state, url, "application/json", &data, event_id).await?;
            let j: Value = serde_json::from_str(&resp).map_err(|_| {
                format!(
                    "飞书返回非 JSON 响应（HTTP {code}）：{}",
                    resp.chars().take(160).collect::<String>()
                )
            })?;
            let err_ok = j["code"].as_i64().map(|v| v == 0).unwrap_or(true)
                && j["StatusCode"].as_i64().map(|v| v == 0).unwrap_or(true);
            if err_ok {
                Ok(json!({"http_status": code}))
            } else {
                Err(format!(
                    "飞书返回 code={} {}",
                    j["code"],
                    j["msg"].as_str().unwrap_or("")
                ))
            }
        }
        "bark" => {
            let server = config["server_url"]
                .as_str()
                .filter(|v| !v.is_empty())
                .unwrap_or("https://api.day.app")
                .trim_end_matches('/');
            let allow_lan = config["allow_lan_http"].as_bool().unwrap_or(false);
            let valid_scheme =
                server.starts_with("https://") || (allow_lan && server.starts_with("http://"));
            if !valid_scheme {
                return Err("Bark 服务器地址必须以 https:// 开头（局域网 HTTP 需显式允许）".into());
            }
            if secret.is_empty() {
                return Err("Bark 需要设备 Key".into());
            }
            let url = format!("{server}/push");
            let data =
                json!({"device_key": secret, "title": title, "body": body, "group": "LINAS"})
                    .to_string();
            let (code, resp, _) =
                post_json_via_file(state, &url, "application/json", &data, event_id).await?;
            let j: Value = serde_json::from_str(&resp).map_err(|_| {
                format!(
                    "Bark 返回非 JSON 响应（HTTP {code}）：{}",
                    resp.chars().take(160).collect::<String>()
                )
            })?;
            if j["code"].as_i64().map(|v| v == 200).unwrap_or(false) {
                Ok(json!({"http_status": code}))
            } else {
                Err(format!(
                    "Bark 返回 code={} {}",
                    j["code"],
                    j["message"].as_str().unwrap_or("")
                ))
            }
        }
        "serverchan" => {
            if secret.is_empty()
                || !secret
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err("Server 酱 SendKey 不合法".into());
            }
            let url = format!("https://sctapi.ftqq.com/{secret}.send");
            let data = format!(
                "title={}&desp={}",
                url_encode(&format!("[LINAS] {title}")),
                url_encode(&format!("**级别**：{severity}\n\n{body}"))
            );
            let (code, resp, _) = post_json_via_file(
                state,
                &url,
                "application/x-www-form-urlencoded",
                &data,
                event_id,
            )
            .await?;
            let j: Value = serde_json::from_str(&resp).map_err(|_| {
                format!(
                    "Server 酱返回非 JSON 响应（HTTP {code}）：{}",
                    resp.chars().take(160).collect::<String>()
                )
            })?;
            if j["code"].as_i64().unwrap_or(-1) == 0 {
                Ok(json!({"http_status": code}))
            } else {
                Err(format!(
                    "Server 酱返回 code={} {}",
                    j["code"],
                    j["message"].as_str().unwrap_or("")
                ))
            }
        }
        _ => Ok(json!({"in_app": true})),
    }
}

async fn notify_channel_failure_desktop(
    state: &AppState,
    notification_id: &str,
    name: &str,
    severity: &str,
    error: &str,
) {
    let now = chrono::Utc::now();
    let cutoff =
        (now - chrono::Duration::minutes(15)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let key = format!("channel-failure-{notification_id}-{severity}");
    let exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM user_notifications WHERE dedupe_key = ? AND created_at >= ?",
    )
    .bind(&key)
    .bind(&cutoff)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if exists > 0 {
        return;
    }
    // 仅通知启用中的系统固定桌面渠道对应的站内通知；critical 投递失败必须让管理员在本地看到“通知渠道故障”。
    let desktop_off: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM notifications WHERE kind = 'inapp' AND enabled = 0",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if desktop_off > 0 {
        return;
    }
    let users: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM users WHERE status = 'active' AND role IN ('owner','admin')",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let now_s = iso_now();
    for uid in users {
        let _ = sqlx::query("INSERT INTO user_notifications (id, user_id, severity, category, title, body, resource_type, resource_id, dedupe_key, state, created_at) VALUES (?, ?, 'critical', 'system', ?, ?, 'notification', ?, ?, 'unread', ?)")
            .bind(new_id()).bind(&uid).bind("通知渠道故障").bind(format!("关键通知（{severity}）通过渠道「{name}」投递失败（已重试 2 次）：{}", error.chars().take(300).collect::<String>())).bind(notification_id).bind(&key).bind(&now_s)
            .execute(&state.pool).await;
    }
}

/// 发送一条通知到渠道并记录投递事件；外部渠道首次失败后按 1 秒、4 秒指数退避重试 2 次（G-12），critical 最终失败写入本地桌面通知。
async fn send_notification_row(
    state: &AppState,
    row: &sqlx::sqlite::SqliteRow,
    severity: &str,
    title: &str,
    body: &str,
) -> Result<(), String> {
    let id = row_str(row, "id");
    let kind = row_str(row, "kind");
    let name = row_str(row, "name");
    let config: Value =
        serde_json::from_str(&row_str(row, "config_json")).unwrap_or_else(|_| json!({}));
    let secret = row_opt_str(row, "secret_enc")
        .and_then(|s| state.master_key.open(&s).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let event_id = new_id();
    let now = iso_now();
    let result = deliver_external(
        state, &kind, &name, &config, &secret, severity, title, body, &event_id,
    )
    .await;
    let (status, error, sent_at) = match &result {
        Ok(_) => ("sent", None, Some(iso_now())),
        Err(e) => ("failed", Some(e.clone()), None),
    };
    let _ = sqlx::query("INSERT INTO notification_events (id, notification_id, severity, title, body, status, error, created_at, sent_at, retry_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)")
        .bind(&event_id).bind(&id).bind(severity).bind(title).bind(body).bind(status).bind(&error).bind(&now).bind(&sent_at).execute(&state.pool).await;
    if let Err(first_err) = result {
        if kind != "inapp" {
            let st = state.clone();
            let eid = event_id.clone();
            let nid = id.clone();
            let nm = name.clone();
            let sv = severity.to_string();
            let tt = title.to_string();
            let bb = body.to_string();
            let fe = first_err.clone();
            tokio::spawn(async move {
                let mut last_err = fe.clone();
                for (attempt, delay_secs) in [(1i64, 1u64), (2i64, 4u64)] {
                    tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                    match deliver_external(&st, &kind, &nm, &config, &secret, &sv, &tt, &bb, &eid)
                        .await
                    {
                        Ok(_) => {
                            let sent = iso_now();
                            let _ = sqlx::query("UPDATE notification_events SET status = 'sent', error = NULL, sent_at = ?, retry_count = ? WHERE id = ?").bind(&sent).bind(attempt).bind(&eid).execute(&st.pool).await;
                            return;
                        }
                        Err(e2) => {
                            last_err = e2;
                            let _ = sqlx::query("UPDATE notification_events SET status = 'failed', error = ?, retry_count = ? WHERE id = ?").bind(last_err.chars().take(500).collect::<String>()).bind(attempt).bind(&eid).execute(&st.pool).await;
                        }
                    }
                }
                tracing::error!(channel = %nid, error = %last_err, first_error = %fe, "notification delivery failed after retries");
                if sv == "critical" {
                    notify_channel_failure_desktop(&st, &nid, &nm, &sv, &last_err).await;
                }
            });
        }
        return Err(first_err);
    }
    Ok(())
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 3,
        "warning" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn maintenance_scope_matches(win: &Value, category: &str) -> bool {
    if win["suppress_alerts"].as_bool() == Some(false) {
        return false;
    }
    let scope = win["scope"].as_str().unwrap_or("all");
    scope == "all" || scope == category
}

fn window_is_active(win: &Value) -> bool {
    let s = win["start_at"]
        .as_str()
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
    let e = win["end_at"]
        .as_str()
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
    match (s, e) {
        (Some(s), Some(e)) => {
            let now = chrono::Utc::now();
            now >= s && now <= e
        }
        _ => false,
    }
}

/// 返回当前对某类告警生效的维护窗口（支持新数组 `maintenance_windows` 与旧单窗口 `maintenance_window`）。
pub async fn active_maintenance_for(state: &AppState, category: &str) -> Option<Value> {
    if let Some(raw) = get_setting(state, "maintenance_windows").await {
        if let Ok(Value::Array(list)) = serde_json::from_str::<Value>(&raw) {
            for w in list {
                if w["cancelled_at"].is_null()
                    && window_is_active(&w)
                    && maintenance_scope_matches(&w, category)
                {
                    return Some(w);
                }
            }
        }
    }
    let raw = get_setting(state, "maintenance_window").await?;
    let w: Value = serde_json::from_str(&raw).ok()?;
    if window_is_active(&w) && maintenance_scope_matches(&w, category) {
        Some(w)
    } else {
        None
    }
}

/// A-93/D-21：统一通知入口：写入每用户站内通知（维护窗口内标记 muted 仍落库），再按维护/豁免规则投递外部渠道。
pub async fn notify_event_categorized(
    state: &AppState,
    severity: &str,
    category: &str,
    dedupe_key: Option<&str>,
    resource_type: Option<&str>,
    resource_id: Option<&str>,
    title: &str,
    body: &str,
) {
    // critical 安全事件与 UPS 低电量必须穿透维护窗口。
    let exempt = severity == "critical" && matches!(category, "security" | "ups");
    let muted_window = if exempt {
        None
    } else {
        active_maintenance_for(state, category).await
    };
    let muted_id = muted_window
        .as_ref()
        .map(|w| w["id"].as_str().unwrap_or("legacy").to_string());
    let now = chrono::Utc::now();
    if let Some(key) = dedupe_key {
        let cutoff = (now - chrono::Duration::minutes(15))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let dup: i64 = sqlx::query_scalar(
            "SELECT COUNT(1) FROM user_notifications WHERE dedupe_key = ? AND created_at >= ?",
        )
        .bind(key)
        .bind(&cutoff)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
        if dup > 0 {
            return;
        }
    }
    let now_s = iso_now();
    let users: Vec<String> = sqlx::query_scalar("SELECT id FROM users WHERE status = 'active'")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    for uid in users {
        let _ = sqlx::query("INSERT INTO user_notifications (id, user_id, severity, category, title, body, resource_type, resource_id, dedupe_key, state, muted_by_maintenance, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'unread', ?, ?)")
            .bind(new_id()).bind(&uid).bind(severity).bind(category).bind(title).bind(body).bind(resource_type).bind(resource_id).bind(dedupe_key).bind(&muted_id).bind(&now_s)
            .execute(&state.pool).await;
    }
    if muted_id.is_some() {
        // 维护窗口内仅保留站内记录，不发送邮件/Webhook 等外部渠道。
        return;
    }
    let rows = sqlx::query("SELECT id, kind, name, config_json, secret_enc, min_severity FROM notifications WHERE enabled = 1 AND kind <> 'inapp'").fetch_all(&state.pool).await.unwrap_or_default();
    for row in rows {
        if severity_rank(severity) < severity_rank(&row_str(&row, "min_severity")) {
            continue;
        }
        let cid = row_str(&row, "id");
        if severity != "critical" {
            let cutoff = (chrono::Utc::now() - chrono::Duration::hours(1))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let sent_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM notification_events WHERE notification_id = ? AND severity = ? AND created_at >= ? AND status IN ('sent','failed')")
                .bind(&cid).bind(severity).bind(&cutoff).fetch_one(&state.pool).await.unwrap_or(0);
            if sent_count >= 30 {
                // 同渠道同级别每小时 30 条上限，超出进入合并队列，由通知 tick 在额度释放后发送摘要。
                let _ = sqlx::query("INSERT INTO notification_rate_queue (id, notification_id, severity, title, body, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                    .bind(new_id()).bind(&cid).bind(severity).bind(title).bind(body).bind(iso_now()).execute(&state.pool).await;
                continue;
            }
        }
        let _ = send_notification_row(state, &row, severity, title, body).await;
    }
}

pub async fn notify_event(state: &AppState, severity: &str, title: &str, body: &str) {
    notify_event_categorized(state, severity, "system", None, None, None, title, body).await;
}

pub async fn list_user_notifications(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let unread = matches!(q.get("unread").map(String::as_str), Some("1" | "true"));
    let severity = q
        .get("severity")
        .map(String::as_str)
        .filter(|s| matches!(*s, "info" | "warning" | "critical"));
    let rows = sqlx::query("SELECT id, severity, category, title, body, resource_type, resource_id, state, muted_by_maintenance, created_at, read_at FROM user_notifications WHERE user_id = ? AND (? = 0 OR state = 'unread') AND (? IS NULL OR severity = ?) ORDER BY created_at DESC LIMIT ?")
        .bind(&ctx.user.id).bind(if unread { 1 } else { 0 }).bind(severity).bind(severity).bind(limit).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let unread_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM user_notifications WHERE user_id = ? AND state = 'unread'",
    )
    .bind(&ctx.user.id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let items: Vec<Value> = rows.iter().map(|r| json!({"id":row_str(r,"id"),"severity":row_str(r,"severity"),"category":row_str(r,"category"),"title":row_str(r,"title"),"body":row_str(r,"body"),"resource_type":row_opt_str(r,"resource_type"),"resource_id":row_opt_str(r,"resource_id"),"state":row_str(r,"state"),"muted_by_maintenance":row_opt_str(r,"muted_by_maintenance"),"created_at":row_str(r,"created_at"),"read_at":row_opt_str(r,"read_at")})).collect();
    Ok(Json(json!({"items": items, "unread_count": unread_count})))
}

pub async fn mark_user_notification_read(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let now = iso_now();
    let res = sqlx::query("UPDATE user_notifications SET state = 'read', read_at = ? WHERE id = ? AND user_id = ? AND state = 'unread'").bind(&now).bind(&id).bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(1) FROM user_notifications WHERE id = ? AND user_id = ?",
        )
        .bind(&id)
        .bind(&ctx.user.id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
        if exists == 0 {
            return Err(nf(trace, "通知"));
        }
    }
    Ok(Json(json!({"id": id, "state": "read", "read_at": now})))
}

pub async fn mark_all_user_notifications_read(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let now = iso_now();
    let res = sqlx::query("UPDATE user_notifications SET state = 'read', read_at = ? WHERE user_id = ? AND state = 'unread'").bind(&now).bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"marked": res.rows_affected(), "read_at": now})))
}

pub async fn list_notifications(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let rows = sqlx::query("SELECT id, kind, name, config_json, min_severity, enabled, created_at, last_test_at, last_test_ok, last_test_error, last_test_ms FROM notifications ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "kind": row_str(&r,"kind"), "name": row_str(&r,"name"), "config": serde_json::from_str::<Value>(&row_str(&r,"config_json")).unwrap_or(json!({})), "min_severity": row_str(&r,"min_severity"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "created_at": row_str(&r,"created_at"), "last_test_at": row_opt_str(&r,"last_test_at"), "last_test_ok": r.try_get::<i64,_>("last_test_ok").ok().map(|v| v != 0), "last_test_error": row_opt_str(&r,"last_test_error"), "last_test_ms": r.try_get::<i64,_>("last_test_ms").ok(), "deletable": row_str(&r,"kind") != "inapp"})).collect();
    let events = sqlx::query("SELECT id, notification_id, severity, title, body, status, error, created_at, sent_at, retry_count FROM notification_events ORDER BY created_at DESC LIMIT 200").fetch_all(&state.pool).await.unwrap_or_default();
    let operator_view = matches!(ctx.effective_role, crate::auth::Role::Operator);
    let events: Vec<Value> = events.into_iter().map(|r| { let body = row_str(&r,"body"); let error = row_opt_str(&r,"error"); json!({"id": row_str(&r,"id"), "notification_id": row_opt_str(&r,"notification_id"), "severity": row_str(&r,"severity"), "title": row_str(&r,"title"), "body": if operator_view { mask_emails(&body) } else { body }, "status": row_str(&r,"status"), "error": error.map(|e| if operator_view { mask_emails(&e) } else { e }), "created_at": row_str(&r,"created_at"), "sent_at": row_opt_str(&r,"sent_at"), "retry_count": r.try_get::<i64,_>("retry_count").unwrap_or(0)}) }).collect();
    Ok(Json(json!({"items": items, "events": events})))
}

/// 通知渠道配置白名单校验；创建与编辑共用，避免两处规则漂移。
pub fn validate_notification_config(kind: &str, config: &Value, t: &str) -> Result<(), ApiError> {
    match kind {
        "webhook" => {
            let url = config["url"].as_str().unwrap_or("").trim();
            if url.is_empty() {
                return Err(ApiError::field(t, "config.url", "Webhook URL 必填"));
            }
            validate_webhook_url(url, config["allow_lan_http"].as_bool().unwrap_or(false), t)?;
        }
        "wecom" | "dingtalk" | "feishu" => {
            let url = config["webhook_url"].as_str().unwrap_or("").trim();
            if url.is_empty() {
                return Err(ApiError::field(
                    t,
                    "config.webhook_url",
                    "机器人 Webhook 地址必填",
                ));
            }
            let allow_lan = config["allow_lan_http"].as_bool().unwrap_or(false);
            validate_webhook_url(url, allow_lan, t).map_err(|_| {
                ApiError::field(
                    t,
                    "config.webhook_url",
                    "机器人 Webhook 必须是 HTTPS 地址，且不能包含凭据或指向本机管理端口",
                )
            })?;
        }
        "bark" => {
            let server = config["server_url"].as_str().unwrap_or("").trim();
            if !server.is_empty() {
                validate_webhook_url(
                    server,
                    config["allow_lan_http"].as_bool().unwrap_or(false),
                    t,
                )
                .map_err(|_| {
                    ApiError::field(
                        t,
                        "config.server_url",
                        "Bark 服务器地址不合法（自建 HTTP 仅允许显式允许的局域网地址）",
                    )
                })?;
            }
        }
        "serverchan" => {}
        "email" => {
            let host = config["smtp_host"]
                .as_str()
                .or_else(|| config["smtp"].as_str())
                .unwrap_or("");
            if host.is_empty()
                || host.len() > 253
                || host.contains(char::is_whitespace)
                || host.contains('/')
            {
                return Err(ApiError::field(
                    t,
                    "config.smtp_host",
                    "SMTP 主机必填且必须合法",
                ));
            }
            let port = config["smtp_port"]
                .as_i64()
                .or_else(|| config["port"].as_i64())
                .unwrap_or(587);
            if !(1..=65535).contains(&port) {
                return Err(ApiError::field(t, "config.port", "端口允许 1–65535"));
            }
            let enc = config["encryption"].as_str().unwrap_or("starttls");
            if !matches!(enc, "tlsx" | "tls" | "starttls") {
                return Err(ApiError::field(
                    t,
                    "config.encryption",
                    "邮件加密必须为 STARTTLS 或 TLS",
                ));
            }
            let from = config["from"].as_str().unwrap_or("");
            if !from.contains('@') || from.len() > 320 {
                return Err(ApiError::field(t, "config.from", "发件地址不合法"));
            }
            let to = config["to"]
                .as_array()
                .ok_or_else(|| ApiError::field(t, "config.to", "收件人列表必填"))?;
            if to.is_empty() || to.len() > 10 {
                return Err(ApiError::field(t, "config.to", "收件人数量允许 1–10 个"));
            }
            for x in to {
                let s = x.as_str().unwrap_or("");
                if !s.contains('@') || s.len() > 320 {
                    return Err(ApiError::field(t, "config.to", "收件地址不合法"));
                }
            }
        }
        "inapp" => {}
        _ => return Err(ApiError::field(t, "kind", "不支持的通知渠道类型")),
    }
    Ok(())
}

pub fn validate_notification_secret(kind: &str, has_secret: bool, t: &str) -> Result<(), ApiError> {
    if notification_requires_secret(kind) && !has_secret {
        return Err(ApiError::field(
            t,
            "secret",
            if kind == "bark" {
                "Bark 需要设备 Key"
            } else {
                "Server 酱需要 SendKey"
            },
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationReq {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub config: Value,
    pub secret: Option<String>,
    #[serde(default = "default_min_sev")]
    pub min_severity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_min_sev() -> String {
    "warning".into()
}
fn default_true() -> bool {
    true
}

pub async fn create_notification(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<NotificationReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    if body.kind == "inapp" {
        return Err(ApiError::field(
            trace,
            "kind",
            "桌面与站内通知为系统固定渠道，不可新增",
        ));
    }
    if !notification_kind_supported(&body.kind) {
        return Err(ApiError::field(
            trace,
            "kind",
            "kind 允许 webhook、email、wecom、dingtalk、feishu、bark、serverchan",
        ));
    }
    if !valid_name(&body.name, 80) || body.name.trim().is_empty() {
        return Err(ApiError::field(trace, "name", "通知名称不合法"));
    }
    if !matches!(body.min_severity.as_str(), "info" | "warning" | "critical") {
        return Err(ApiError::field(
            trace,
            "min_severity",
            "min_severity 允许 info、warning、critical",
        ));
    }
    if !body.config.is_object() {
        return Err(ApiError::field(trace, "config", "config 必须是 JSON 对象"));
    }
    validate_notification_config(&body.kind, &body.config, trace)?;
    if notification_requires_secret(&body.kind) && body.secret.as_deref().unwrap_or("").is_empty() {
        return Err(ApiError::field(
            trace,
            "secret",
            if body.kind == "bark" {
                "Bark 需要设备 Key"
            } else {
                "Server 酱需要 SendKey"
            },
        ));
    }
    // Webhook 首次创建自动生成签名密钥 whsec_*，仅响应中显示一次，加密落库用于 HMAC-SHA256。
    let generated_secret: Option<String> =
        if body.kind == "webhook" && body.secret.as_deref().unwrap_or("").is_empty() {
            use rand::RngCore;
            let mut b = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut b);
            Some(format!("whsec_{}", hex(&b)))
        } else {
            None
        };
    let plain_secret = body
        .secret
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| generated_secret.clone());
    let secret_enc = match &plain_secret {
        Some(s) if !s.is_empty() => Some(
            state
                .master_key
                .seal(s.as_bytes())
                .map_err(|_| internal(trace))?,
        ),
        _ => None,
    };
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO notifications (id, kind, name, config_json, secret_enc, min_severity, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)")
        .bind(&id).bind(&body.kind).bind(&body.name).bind(body.config.to_string()).bind(&secret_enc).bind(&body.min_severity).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let row = sqlx::query("SELECT id, kind, name, config_json, secret_enc, min_severity FROM notifications WHERE id = ?").bind(&id).fetch_one(&state.pool).await.map_err(|_| internal(trace))?;
    let started = std::time::Instant::now();
    let res = send_notification_row(
        &state,
        &row,
        "info",
        "LINAS 通知测试",
        "这是一条来自 LINAS 的渠道配置测试通知",
    )
    .await;
    let ms = started.elapsed().as_millis() as i64;
    let tested_at = iso_now();
    let _ = sqlx::query("UPDATE notifications SET last_test_at = ?, last_test_ok = ?, last_test_error = ?, last_test_ms = ? WHERE id = ?")
        .bind(&tested_at).bind(if res.is_ok() {1} else {0}).bind(res.as_ref().err().map(|e| e.chars().take(500).collect::<String>())).bind(ms).bind(&id).execute(&state.pool).await;
    let enabled = body.enabled && res.is_ok();
    if enabled {
        let _ = sqlx::query("UPDATE notifications SET enabled = 1, updated_at = ? WHERE id = ?")
            .bind(&now)
            .bind(&id)
            .execute(&state.pool)
            .await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "notification.create",
        "notification",
        Some(&id),
        json!({"kind": body.kind, "name": body.name, "test_ok": res.is_ok(), "enabled": enabled}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "kind": body.kind, "enabled": enabled, "test_ok": res.is_ok(), "test_error": res.as_ref().err().cloned(), "test_ms": ms, "webhook_secret_once": generated_secret}),
        ),
    ))
}

pub async fn delete_notification(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM notifications WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if kind.as_deref() == Some("inapp") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-NOT-DELETE",
            "桌面渠道不可删除",
            "桌面与站内通知为系统固定渠道，不可删除",
        ));
    }
    let res = sqlx::query("DELETE FROM notifications WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "通知渠道"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "notification.delete",
        "notification",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

/// 编辑渠道后自动探测：发送测试通知并记录 last_test_*，返回测试是否成功（供 p5::update_notification 在失败时自动停用）。
pub async fn probe_notification_channel(state: &AppState, id: &str) -> Option<Result<i64, String>> {
    let row = sqlx::query("SELECT id, kind, name, config_json, secret_enc, min_severity FROM notifications WHERE id = ?").bind(id).fetch_optional(&state.pool).await.ok()??;
    if row_str(&row, "kind") == "inapp" {
        return Some(Ok(0));
    }
    let started = std::time::Instant::now();
    let res = send_notification_row(
        state,
        &row,
        "info",
        "LINAS 通知测试",
        "这是一条来自 LINAS 的渠道配置测试通知",
    )
    .await;
    let ms = started.elapsed().as_millis() as i64;
    let now = iso_now();
    let _ = sqlx::query("UPDATE notifications SET last_test_at = ?, last_test_ok = ?, last_test_error = ?, last_test_ms = ? WHERE id = ?")
        .bind(&now).bind(if res.is_ok() {1} else {0}).bind(res.as_ref().err().map(|e| e.chars().take(500).collect::<String>())).bind(ms).bind(id).execute(&state.pool).await;
    Some(res.map(|_| ms).map_err(|e| e))
}

pub async fn test_notification(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let row = sqlx::query("SELECT id, kind, name, config_json, secret_enc, min_severity, last_test_at FROM notifications WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "通知渠道"))?;
    if let Some(last) = row_opt_str(&row, "last_test_at") {
        if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&last) {
            if (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds() < 60 {
                return Err(ApiError::new(
                    trace,
                    StatusCode::TOO_MANY_REQUESTS,
                    "LINAS-NOTIFY-TEST-RATE",
                    "测试过于频繁",
                    "同一渠道 1 分钟内只能测试一次",
                ));
            }
        }
    }
    let started = std::time::Instant::now();
    let res = send_notification_row(
        &state,
        &row,
        "info",
        "LINAS 通知测试",
        "这是一条来自 LINAS 的测试通知",
    )
    .await;
    let ms = started.elapsed().as_millis() as i64;
    let now = iso_now();
    let _ = sqlx::query("UPDATE notifications SET last_test_at = ?, last_test_ok = ?, last_test_error = ?, last_test_ms = ? WHERE id = ?")
        .bind(&now).bind(if res.is_ok() {1} else {0}).bind(res.as_ref().err().map(|e| e.chars().take(500).collect::<String>())).bind(ms).bind(&id).execute(&state.pool).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "notification.test",
        "notification",
        Some(&id),
        json!({"ok": res.is_ok(), "test_ms": ms}),
    )
    .await;
    match res {
        Ok(_) => Ok(Json(json!({"ok": true, "test_ms": ms, "tested_at": now}))),
        Err(e) => Ok(Json(
            json!({"ok": false, "error": e, "test_ms": ms, "tested_at": now}),
        )),
    }
}

// ---------------- Alert rules ----------------

pub async fn list_alert_rules(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, metric, operator, threshold, duration_seconds, severity, enabled, builtin, enforce_enabled, threshold_min, threshold_max, description, muted_until, created_at, updated_at FROM alert_rules ORDER BY builtin DESC, created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "metric": row_str(&r,"metric"), "operator": row_str(&r,"operator"), "threshold": r.try_get::<f64,_>("threshold").unwrap_or(0.0), "duration_seconds": r.try_get::<i64,_>("duration_seconds").unwrap_or(60), "severity": row_str(&r,"severity"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "builtin": r.try_get::<i64,_>("builtin").unwrap_or(0) != 0, "enforce_enabled": r.try_get::<i64,_>("enforce_enabled").unwrap_or(0) != 0, "threshold_min": r.try_get::<Option<f64>,_>("threshold_min").unwrap_or(None), "threshold_max": r.try_get::<Option<f64>,_>("threshold_max").unwrap_or(None), "description": row_str(&r,"description"), "muted_until": row_opt_str(&r,"muted_until"), "created_at": row_str(&r,"created_at"), "updated_at": row_str(&r,"updated_at")})).collect();
    Ok(Json(
        json!({"items": items, "metrics": ["cpu_pct", "mem_pct", "disk_pct", "load1", "temperature_c", "uptime_secs"]}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRuleReq {
    #[serde(default)]
    pub name: String,
    pub metric: String,
    #[serde(default = "default_op")]
    pub operator: String,
    pub threshold: f64,
    #[serde(default = "default_dur")]
    pub duration_seconds: i64,
    #[serde(default = "default_sev")]
    pub severity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_op() -> String {
    ">".into()
}
fn default_dur() -> i64 {
    60
}
fn default_sev() -> String {
    "warning".into()
}

pub async fn create_alert_rule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<AlertRuleReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    if !matches!(
        body.metric.as_str(),
        "cpu_pct" | "mem_pct" | "disk_pct" | "load1" | "temperature_c" | "uptime_secs"
    ) {
        return Err(ApiError::field(trace, "metric", "不支持的指标"));
    }
    if !matches!(body.operator.as_str(), ">" | ">=" | "<" | "<=") {
        return Err(ApiError::field(
            trace,
            "operator",
            "operator 允许 >、>=、<、<=",
        ));
    }
    if !body.threshold.is_finite() {
        return Err(ApiError::field(trace, "threshold", "阈值必须是有限数字"));
    }
    if !(0..=86400).contains(&body.duration_seconds) {
        return Err(ApiError::field(
            trace,
            "duration_seconds",
            "持续时间允许 0–86400 秒",
        ));
    }
    if !matches!(body.severity.as_str(), "warning" | "critical") {
        return Err(ApiError::field(
            trace,
            "severity",
            "severity 允许 warning、critical",
        ));
    }
    // A-92：自定义告警规则最多 50 条，名称 1–64 字符且不可重名。
    let custom_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alert_rules WHERE builtin = 0")
            .fetch_one(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if custom_count >= 50 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-LIMIT-001",
            "自定义告警规则已达上限",
            "自定义规则最多 50 条，请先删除不再使用的规则",
        ));
    }
    let name = body.name.trim().to_string();
    let name = if name.is_empty() {
        format!("{} {} {}", body.metric, body.operator, body.threshold)
    } else {
        name
    };
    if name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "名称最多 64 字符"));
    }
    let dup: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alert_rules WHERE name = ? AND builtin = 0")
            .bind(&name)
            .fetch_one(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if dup > 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-CONFLICT",
            "规则名称已存在",
            format!("已存在同名告警规则：{name}"),
        ));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO alert_rules (id, name, metric, operator, threshold, duration_seconds, severity, enabled, builtin, enforce_enabled, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, '', ?, ?)")
        .bind(&id).bind(&name).bind(&body.metric).bind(&body.operator).bind(body.threshold).bind(body.duration_seconds).bind(&body.severity).bind(if body.enabled {1} else {0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "alert_rule.create",
        "alert_rule",
        Some(&id),
        json!({"name": name, "metric": body.metric, "threshold": body.threshold}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": name}))))
}

pub async fn delete_alert_rule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let builtin: Option<i64> = sqlx::query_scalar("SELECT builtin FROM alert_rules WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let Some(builtin) = builtin else {
        return Err(nf(trace, "告警规则"));
    };
    if builtin != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-POLICY-FIXED",
            "内置告警规则不可删除",
            "内置规则仅允许在阈值范围内调整或静音",
        ));
    }
    let res = sqlx::query("DELETE FROM alert_rules WHERE id = ? AND builtin = 0")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "告警规则"));
    }
    let now = iso_now();
    let _ = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ?, details = json_set(COALESCE(NULLIF(details, ''), '{}'), '$.resolution_note', '规则已删除') WHERE rule_id = ? AND state IN ('active', 'acknowledged')").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "alert_rule.delete",
        "alert_rule",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

fn compare(value: f64, op: &str, threshold: f64) -> bool {
    match op {
        ">" => value > threshold,
        ">=" => value >= threshold,
        "<" => value < threshold,
        "<=" => value <= threshold,
        _ => false,
    }
}

pub async fn evaluate_custom_rules(state: &AppState, m: &Metrics) {
    let mem_pct = if m.mem_total > 0 {
        m.mem_used as f64 / m.mem_total as f64 * 100.0
    } else {
        0.0
    };
    let disk_pct = if m.disk_total > 0 {
        m.disk_used as f64 / m.disk_total as f64 * 100.0
    } else {
        0.0
    };
    let metric_value = |metric: &str| -> Option<f64> {
        match metric {
            "cpu_pct" => Some(m.cpu_pct),
            "mem_pct" => Some(mem_pct),
            "disk_pct" => Some(disk_pct),
            "load1" => Some(m.load1),
            "temperature_c" => m.temperature_c,
            "uptime_secs" => Some(m.uptime_secs as f64),
            _ => None,
        }
    };
    // 仅评估自定义规则；内置规则由各采集器按自身指标/阈值评估（A-92）。静音、持续时间与通知去重统一在 evaluate_threshold 内处理。
    let rows = sqlx::query("SELECT id, metric, operator, threshold, severity FROM alert_rules WHERE enabled = 1 AND builtin = 0").fetch_all(&state.pool).await.unwrap_or_default();
    if rows.is_empty() {
        return;
    }
    for r in rows {
        let id = row_str(&r, "id");
        let metric = row_str(&r, "metric");
        let op = row_str(&r, "operator");
        let threshold = r.try_get::<f64, _>("threshold").unwrap_or(0.0);
        let severity = row_str(&r, "severity");
        let Some(value) = metric_value(&metric) else {
            continue;
        };
        let active = compare(value, &op, threshold);
        let summary = format!("自定义告警规则 {metric} {op} {threshold}（当前 {value:.2}）");
        crate::monitor::evaluate_threshold(
            state,
            &id,
            "custom",
            &metric,
            &summary,
            active,
            json!({"metric": metric, "value": value, "threshold": threshold, "operator": op}),
            &severity,
        )
        .await;
    }
}

// ---------------- ClamAV scan & quarantine ----------------

async fn scan_binary(state: &AppState, trace: &str) -> String {
    // clamdscan 更快且复用病毒库；daemon 未就绪时回退到 clamscan。
    let probe = priv_exec(state, "clamdscan", &["--version".into()], None, trace).await;
    if probe.as_ref().map(|o| o.ok).unwrap_or(false)
        && tokio::fs::metadata("/run/clamav/clamd.ctl").await.is_ok()
    {
        "clamdscan".into()
    } else {
        "clamscan".into()
    }
}

pub async fn clamav_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let bin = scan_binary(&state, trace).await;
    let ver = priv_exec(&state, "clamscan", &["--version".into()], None, trace).await;
    let db = match tokio::fs::metadata("/var/lib/clamav/daily.cvd").await {
        Ok(m) => Some(m),
        Err(_) => tokio::fs::metadata("/var/lib/clamav/daily.cld").await.ok(),
    };
    let active = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "clamav-daemon".into()],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_default();
    Ok(Json(json!({
        "available": ver.as_ref().map(|o| o.ok).unwrap_or(false),
        "engine": ver.as_ref().map(|o| o.stdout.trim().to_string()).unwrap_or_default(),
        "scan_command": bin, "daemon_state": active,
        "signature_db": db.as_ref().map(|m| json!({"present": true, "size_bytes": m.len(), "modified_at": m.modified().ok().map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())})).unwrap_or(json!({"present": false})),
        "quarantine_dir": "/system-data/quarantine"
    })))
}

pub async fn update_clamav(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let out = priv_exec(&state, "freshclam", &["--stdout".into()], None, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.clamav.update",
        "clamav",
        None,
        json!({"ok": out.ok}),
    )
    .await;
    if !out.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-CLAMAV-UPDATE",
            "病毒库更新失败",
            out.stderr.trim().chars().take(400).collect::<String>(),
        ));
    }
    Ok(Json(
        json!({"updated": true, "output": out.stdout.lines().rev().take(10).collect::<Vec<_>>().join("\n")}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReq {
    pub path: String,
}

pub async fn start_scan(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ScanReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let path = body.path.trim().to_string();
    if !path.starts_with("/mnt/") && !path.starts_with("/system-data/") {
        return Err(ApiError::field(
            trace,
            "path",
            "扫描路径必须位于 /mnt/ 或 /system-data/ 下",
        ));
    }
    if path.contains("..") || !std::path::Path::new(&path).exists() {
        return Err(ApiError::field(trace, "path", "扫描路径不存在或不合法"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO security_scans (id, path, status, created_at, updated_at) VALUES (?, ?, 'queued', ?, ?)").bind(&id).bind(&path).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    // 病毒扫描可能长时间占用 IO/CPU，放入持久化队列由独立 worker（linas-backup.slice）执行。
    if let Err(error) = crate::task_queue::enqueue_owned(
        &state,
        "security_scan",
        json!({"scan_id": id, "path": path}),
        0,
        false,
        Some(&ctx.user.id),
    )
    .await
    {
        let now = iso_now();
        let _ = sqlx::query("UPDATE security_scans SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?").bind(error.chars().take(400).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        return Err(ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-TASK-ENQUEUE",
            "任务入队失败",
            error,
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.scan.start",
        "scan",
        Some(&id),
        json!({"path": path}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "path": path, "status": "queued"})),
    ))
}

pub async fn run_scan_public(state: AppState, id: String, path: String) {
    run_scan(state, id, path).await;
}

async fn run_scan(state: AppState, id: String, path: String) {
    let _ = sqlx::query(
        "UPDATE security_scans SET status = 'running', started_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(iso_now())
    .bind(iso_now())
    .bind(&id)
    .execute(&state.pool)
    .await;
    let _ = priv_exec(
        &state,
        "mkdir",
        &["-p".into(), "/system-data/quarantine".into()],
        None,
        "scan",
    )
    .await;
    let bin = scan_binary(&state, "scan").await;
    let out = priv_exec(
        &state,
        &bin,
        &[
            "-r".into(),
            "--infected".into(),
            "--no-summary".into(),
            path.clone(),
        ],
        None,
        "scan",
    )
    .await;
    match out {
        Ok(o) if o.ok || o.stdout.contains("FOUND") => {
            let mut threats = Vec::new();
            let mut moved = 0i64;
            let scan_dir = format!("/system-data/quarantine/{id}");
            for line in o.stdout.lines() {
                let line = line.trim();
                let Some((file_part, rest)) = line.rsplit_once(": ") else {
                    continue;
                };
                if !rest.trim_end().ends_with("FOUND") {
                    continue;
                }
                let signature = rest.trim().trim_end_matches("FOUND").trim().to_string();
                let file_path = file_part.trim().to_string();
                if !file_path.starts_with('/') || !std::path::Path::new(&file_path).is_file() {
                    continue;
                }
                let _ = priv_exec(
                    &state,
                    "mkdir",
                    &["-p".into(), scan_dir.clone()],
                    None,
                    "scan",
                )
                .await;
                let base = std::path::Path::new(&file_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");
                let qpath = format!("{scan_dir}/{moved}-{base}");
                let mv = priv_exec(
                    &state,
                    "mv",
                    &[file_path.clone(), qpath.clone()],
                    None,
                    "scan",
                )
                .await;
                if mv.as_ref().map(|m| m.ok).unwrap_or(false) {
                    moved += 1;
                    let size = std::fs::metadata(&qpath)
                        .map(|m| m.len() as i64)
                        .unwrap_or(0);
                    let now = iso_now();
                    let qid = new_id();
                    let _ = sqlx::query("INSERT INTO quarantine_items (id, scan_id, original_path, quarantine_path, signature, size_bytes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
                        .bind(&qid).bind(&id).bind(&file_path).bind(&qpath).bind(&signature).bind(size).bind(&now).bind(&now).execute(&state.pool).await;
                }
                threats.push(json!({"path": file_path, "signature": signature}));
            }
            let now = iso_now();
            let _ = sqlx::query("UPDATE security_scans SET status = 'completed', infected = ?, threats_json = ?, finished_at = ?, updated_at = ? WHERE id = ?")
                .bind(moved).bind(Value::Array(threats.clone()).to_string()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
            if !threats.is_empty() {
                notify_event_categorized(
                    &state,
                    "critical",
                    "security",
                    Some(&format!("clamav:{id}")),
                    Some("security_scan"),
                    Some(&id),
                    "ClamAV 发现威胁",
                    &format!(
                        "扫描 {path} 发现 {} 个威胁，已隔离 {moved} 个文件",
                        threats.len()
                    ),
                )
                .await;
            }
        }
        Ok(o) => {
            let now = iso_now();
            let _ = sqlx::query("UPDATE security_scans SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?").bind(o.stderr.trim().chars().take(400).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Err(_) => {
            let now = iso_now();
            let _ = sqlx::query("UPDATE security_scans SET status = 'failed', error = '无法启动扫描进程', finished_at = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
    }
}

pub async fn list_scans(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, path, status, files_scanned, infected, threats_json, error, started_at, finished_at, created_at, updated_at FROM security_scans ORDER BY created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "path": row_str(&r,"path"), "status": row_str(&r,"status"), "files_scanned": r.try_get::<i64,_>("files_scanned").unwrap_or(0), "infected": r.try_get::<i64,_>("infected").unwrap_or(0), "threats": serde_json::from_str::<Value>(&row_str(&r,"threats_json")).unwrap_or(json!([])), "error": row_opt_str(&r,"error"), "started_at": row_opt_str(&r,"started_at"), "finished_at": row_opt_str(&r,"finished_at"), "created_at": row_str(&r,"created_at")})).collect();
    let qrows = sqlx::query("SELECT id, scan_id, original_path, quarantine_path, signature, size_bytes, created_at FROM quarantine_items ORDER BY created_at DESC LIMIT 200").fetch_all(&state.pool).await.unwrap_or_default();
    let quarantine: Vec<Value> = qrows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "scan_id": row_str(&r,"scan_id"), "original_path": row_str(&r,"original_path"), "quarantine_path": row_str(&r,"quarantine_path"), "signature": row_str(&r,"signature"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0), "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items, "quarantine": quarantine})))
}

pub async fn restore_quarantine(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let r = sqlx::query("SELECT original_path, quarantine_path FROM quarantine_items WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "隔离项"))?;
    let original = row_str(&r, "original_path");
    let qpath = row_str(&r, "quarantine_path");
    if !qpath.starts_with("/system-data/quarantine/") {
        return Err(ApiError::field(trace, "id", "隔离文件路径异常"));
    }
    if let Some(parent) = std::path::Path::new(&original).parent() {
        priv_exec(
            &state,
            "mkdir",
            &["-p".into(), parent.to_string_lossy().to_string()],
            None,
            trace,
        )
        .await?;
    }
    let out = priv_exec(&state, "mv", &[qpath, original.clone()], None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "恢复隔离文件", &out));
    }
    sqlx::query("DELETE FROM quarantine_items WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.quarantine.restore",
        "quarantine_item",
        Some(&id),
        json!({"original_path": original}),
    )
    .await;
    Ok(Json(json!({"restored": true, "original_path": original})))
}

pub async fn delete_quarantine(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let qpath: Option<String> =
        sqlx::query_scalar("SELECT quarantine_path FROM quarantine_items WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let qpath = qpath.ok_or_else(|| nf(trace, "隔离项"))?;
    if !qpath.starts_with("/system-data/quarantine/") {
        return Err(ApiError::field(trace, "id", "隔离文件路径异常"));
    }
    let _ = priv_exec(&state, "rm", &["-f".into(), qpath], None, trace).await;
    sqlx::query("DELETE FROM quarantine_items WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.quarantine.delete",
        "quarantine_item",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

// ---------------- Security baseline ----------------

pub async fn baseline(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let mut checks = Vec::new();
    let nft = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "nftables".into()],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_default();
    checks.push(json!({"id": "firewall", "title": "主机防火墙已启用", "status": nft == "active", "detail": format!("nftables: {nft}")}));
    let sshd = tokio::fs::read_to_string("/etc/ssh/sshd_config.d/linas.conf")
        .await
        .unwrap_or_default();
    let pass_auth = !sshd.contains("PasswordAuthentication no");
    checks.push(json!({"id": "ssh_password", "title": "SSH 已禁用密码登录", "status": !pass_auth, "detail": if pass_auth { "PasswordAuthentication 未设为 no" } else { "PasswordAuthentication no" }}));
    let owner_mfa: Option<i64> = sqlx::query_scalar("SELECT CASE WHEN totp_secret_enc IS NOT NULL AND totp_secret_enc != '' THEN 1 ELSE 0 END FROM users WHERE role = 'owner' LIMIT 1").fetch_optional(&state.pool).await.ok().flatten();
    checks.push(json!({"id": "owner_mfa", "title": "所有者已启用 MFA", "status": owner_mfa == Some(1), "detail": format!("mfa_enabled={owner_mfa:?}")}));
    let tls_cert = tokio::fs::read("/etc/nginx/tls/linas.crt").await.ok();
    checks.push(json!({"id": "tls_cert", "title": "HTTPS 证书存在", "status": tls_cert.is_some(), "detail": "/etc/nginx/tls/linas.crt"}));
    let active_tokens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)").bind(iso_now()).fetch_one(&state.pool).await.unwrap_or(0);
    checks.push(json!({"id": "api_tokens", "title": "无未撤销的有效 API Token", "status": active_tokens == 0, "detail": format!("{} 个未撤销且未过期的 API Token", active_tokens)}));
    let update_pub = tokio::fs::metadata("/etc/linas/update.pub").await.is_ok();
    checks.push(json!({"id": "update_signing", "title": "更新签名公钥已配置", "status": update_pub, "detail": "/etc/linas/update.pub"}));
    let auto_updates: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'auto_update_enabled'")
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    checks.push(json!({"id": "auto_update", "title": "已启用安全自动更新（建议项）", "status": auto_updates.as_deref() == Some("true"), "detail": "自动更新建议开启并仅在签名校验通过后应用", "recommendation": true}));
    let smb_conf = tokio::fs::read_to_string("/etc/samba/linas/linas.conf")
        .await
        .unwrap_or_default();
    checks.push(json!({"id": "ssh_root_login", "title": "SSH 禁止 root 直接登录", "status": sshd.contains("PermitRootLogin no"), "detail": if sshd.contains("PermitRootLogin no") { "PermitRootLogin no" } else { "sshd 配置未显式禁止 root 登录" }}));
    let smb_min = smb_conf.contains("server min protocol = SMB2_10")
        || smb_conf.contains("server min protocol = SMB3");
    checks.push(json!({"id": "smb_min_protocol", "title": "SMB 最低协议版本为 SMB2.1 以上", "status": smb_min, "detail": if smb_min { "server min protocol 已限制" } else { "未在 Samba 配置中找到最低协议限制" }}));
    let smb_multi = smb_conf.contains("server multi channel support = yes");
    checks.push(json!({"id": "smb_multichannel", "title": "Samba 多通道已启用", "status": smb_multi, "detail": if smb_multi { "server multi channel support = yes" } else { "Samba 多通道未启用" }}));
    let ntp_synced = priv_exec(
        &state,
        "timedatectl",
        &[
            "show".into(),
            "-p".into(),
            "NTPSynchronized".into(),
            "--value".into(),
        ],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_default();
    checks.push(json!({"id": "ntp_synced", "title": "系统时间已通过 NTP 同步", "status": ntp_synced == "yes", "detail": format!("NTPSynchronized={ntp_synced}")}));
    let nft_rules = priv_exec(
        &state,
        "nft",
        &["list".into(), "ruleset".into()],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout)
    .unwrap_or_default();
    checks.push(json!({"id": "firewall_default_drop", "title": "防火墙默认策略为丢弃", "status": nft_rules.contains("policy drop"), "detail": if nft_rules.contains("policy drop") { "存在 policy drop 链" } else { "未检测到默认丢弃策略" }}));
    let auditd = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "auditd".into()],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_default();
    checks.push(json!({"id": "auditd", "title": "审计服务 auditd 已运行", "status": auditd == "active", "detail": format!("auditd: {auditd}")}));
    let apparmor = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "apparmor".into()],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_default();
    checks.push(json!({"id": "apparmor", "title": "AppArmor 强制访问控制已启用", "status": apparmor == "active", "detail": format!("apparmor: {apparmor}")}));
    let backup_jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_jobs WHERE enabled = 1")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    checks.push(json!({"id": "backup_jobs", "title": "至少配置一个启用的备份任务", "status": backup_jobs > 0, "detail": format!("{backup_jobs} 个启用备份任务")}));
    let snap_policies: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM snapshot_policies WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    checks.push(json!({"id": "snapshot_policies", "title": "至少配置一个启用的快照策略", "status": snap_policies > 0, "detail": format!("{snap_policies} 个启用快照策略")}));
    let docker_conf = tokio::fs::read_to_string("/etc/docker/daemon.json")
        .await
        .unwrap_or_default();
    let live_restore = docker_conf.contains("live-restore")
        && !docker_conf.contains("\"live-restore\": false")
        && !docker_conf.contains("\"live-restore\":false");
    checks.push(json!({"id": "docker_live_restore", "title": "容器后台服务启用 live-restore", "status": live_restore, "detail": if live_restore { "live-restore 已启用" } else { "未检测到 live-restore 配置" }}));
    let redirect = tokio::fs::read_to_string("/etc/nginx/linas/https-redirect.inc")
        .await
        .unwrap_or_default();
    checks.push(json!({"id": "https_redirect", "title": "HTTP 自动跳转 HTTPS 已启用", "status": !redirect.trim().is_empty(), "detail": "/etc/nginx/linas/https-redirect.inc"}));
    let tls_key_ok = tokio::fs::metadata("/etc/nginx/tls/linas.key")
        .await
        .is_ok();
    checks.push(json!({"id": "tls_key_permissions", "title": "HTTPS 私钥文件就位", "status": tls_key_ok, "detail": "/etc/nginx/tls/linas.key"}));
    let journal = tokio::fs::metadata("/var/log/journal").await.is_ok();
    checks.push(json!({"id": "journal_persistent", "title": "系统日志已启用持久化存储", "status": journal, "detail": "/var/log/journal"}));
    let failed = checks
        .iter()
        .filter(|c| {
            c["status"].as_bool() != Some(true) && c["recommendation"].as_bool() != Some(true)
        })
        .count();
    let passed = checks
        .iter()
        .filter(|c| c["status"].as_bool() == Some(true))
        .count();
    let now = iso_now();
    let id = new_id();
    let _ = sqlx::query(
        "INSERT INTO baseline_runs (id, passed, checks_json, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(failed == 0)
    .bind(Value::Array(checks.clone()).to_string())
    .bind(&now)
    .execute(&state.pool)
    .await;
    Ok(Json(
        json!({"id": id, "passed": failed == 0, "passed_count": passed, "total": checks.len(), "checks": checks, "checked_at": now}),
    ))
}

// ---------------- Maintenance, offline, reset ----------------

async fn get_setting(state: &AppState, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
}
async fn set_setting(state: &AppState, key: &str, value: &str) -> ApiResult<()> {
    let now = iso_now();
    sqlx::query("INSERT INTO system_settings (id, key, value, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").bind(new_id()).bind(key).bind(value).bind(&now).execute(&state.pool).await.map_err(|_| ApiError::internal("settings"))?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceReq {
    pub start_at: String,
    pub end_at: String,
    pub reason: String,
    #[serde(default = "default_true")]
    pub suppress_alerts: bool,
}

pub async fn get_system_modes(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let windows = load_maintenance_windows(&state, trace).await?;
    let any_active = windows
        .iter()
        .find(|w| w["cancelled_at"].is_null() && window_is_active(w))
        .cloned();
    let upcoming = windows
        .iter()
        .find(|w| {
            w["cancelled_at"].is_null()
                && !window_is_active(w)
                && w["end_at"]
                    .as_str()
                    .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                    .is_some_and(|e| e > chrono::Utc::now())
        })
        .cloned();
    let offline = get_setting(&state, "offline_mode").await.as_deref() == Some("true");
    let auto_update = get_setting(&state, "auto_update_enabled").await.as_deref() == Some("true");
    let legacy = any_active.clone().or(upcoming);
    Ok(Json(
        json!({"maintenance_window": legacy, "maintenance_windows": windows, "active_maintenance": any_active, "offline_mode": offline, "auto_update_enabled": auto_update}),
    ))
}

async fn load_maintenance_windows(state: &AppState, trace: &str) -> ApiResult<Vec<Value>> {
    let mut windows: Vec<Value> = get_setting(state, "maintenance_windows")
        .await
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    if let Some(raw) = get_setting(state, "maintenance_window").await {
        if let Ok(legacy) = serde_json::from_str::<Value>(&raw) {
            if legacy["start_at"].is_string() && !windows.iter().any(|w| w["id"] == "legacy") {
                let mut w = legacy.clone();
                if let Some(obj) = w.as_object_mut() {
                    obj.insert("id".into(), json!("legacy"));
                    obj.insert("name".into(), json!("维护窗口"));
                    obj.insert(
                        "scope".into(),
                        json!(obj.get("scope").and_then(|s| s.as_str()).unwrap_or("all")),
                    );
                }
                windows.push(w);
            }
        }
    }
    windows.sort_by(|a, b| {
        a["start_at"]
            .as_str()
            .unwrap_or("")
            .cmp(b["start_at"].as_str().unwrap_or(""))
    });
    if windows.len() > 200 {
        windows.truncate(200);
    }
    let now = chrono::Utc::now();
    for w in windows.iter_mut() {
        let cancelled = !w["cancelled_at"].is_null();
        let end = w["end_at"]
            .as_str()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
        let state_label = if cancelled {
            "cancelled"
        } else if window_is_active(w) {
            "active"
        } else if end.is_some_and(|e| e > now) {
            "upcoming"
        } else {
            "ended"
        };
        if let Some(obj) = w.as_object_mut() {
            obj.insert("state".into(), json!(state_label));
        }
    }
    let _ = trace;
    Ok(windows)
}

async fn save_maintenance_windows(state: &AppState, windows: &[Value]) -> ApiResult<()> {
    set_setting(
        state,
        "maintenance_windows",
        &Value::Array(windows.to_vec()).to_string(),
    )
    .await?;
    let _ = set_setting(state, "maintenance_window", "").await;
    Ok(())
}

pub async fn active_maintenance_status(
    State(state): State<AppState>,
    Extension(_req): Extension<RequestId>,
    _ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let active = active_maintenance_for(&state, "all").await;
    Ok(Json(json!({"active": active})))
}

pub async fn list_maintenance_windows(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let windows = load_maintenance_windows(&state, trace).await?;
    let active = active_maintenance_for(&state, "all").await;
    Ok(Json(json!({"items": windows, "active": active})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceWindowReq {
    pub name: String,
    pub start_at: String,
    pub end_at: String,
    #[serde(default = "default_mw_scope")]
    pub scope: String,
    #[serde(default)]
    pub reason: String,
}
fn default_mw_scope() -> String {
    "all".into()
}

pub async fn create_maintenance_window(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<MaintenanceWindowReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可管理维护窗口",
        ));
    }
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "名称长度必须 1–64 字符"));
    }
    if !matches!(body.scope.as_str(), "all" | "storage" | "backup") {
        return Err(ApiError::field(
            trace,
            "scope",
            "免打扰范围允许 all、storage、backup",
        ));
    }
    if body.reason.chars().count() > 500 {
        return Err(ApiError::field(trace, "reason", "维护原因过长"));
    }
    let start = chrono::DateTime::parse_from_rfc3339(&body.start_at)
        .map_err(|_| ApiError::field(trace, "start_at", "start_at 必须是 RFC3339 时间"))?;
    let end = chrono::DateTime::parse_from_rfc3339(&body.end_at)
        .map_err(|_| ApiError::field(trace, "end_at", "end_at 必须是 RFC3339 时间"))?;
    let dur = end.signed_duration_since(start).num_minutes();
    if end <= start {
        return Err(ApiError::field(trace, "end_at", "结束时间必须晚于开始时间"));
    }
    if !(30..=1440).contains(&dur) {
        return Err(ApiError::field(
            trace,
            "end_at",
            "维护窗口持续时长必须为 30 分钟–24 小时",
        ));
    }
    if start > chrono::Utc::now() + chrono::Duration::days(30) {
        return Err(ApiError::field(
            trace,
            "start_at",
            "开始时间不能晚于 30 天后",
        ));
    }
    let mut windows = load_maintenance_windows(&state, trace).await?;
    let mut warnings = Vec::new();
    for w in &windows {
        if !w["cancelled_at"].is_null() {
            continue;
        }
        let ws = w["start_at"]
            .as_str()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
        let we = w["end_at"]
            .as_str()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
        if let (Some(ws), Some(we)) = (ws, we) {
            if ws < end && we > start {
                warnings.push(format!(
                    "与维护窗口「{}」时间重叠",
                    w["name"].as_str().unwrap_or("未命名")
                ));
            }
        }
    }
    let id = new_id();
    let now = iso_now();
    let window = json!({"id": id, "name": name, "start_at": start.with_timezone(&chrono::Utc).to_rfc3339(), "end_at": end.with_timezone(&chrono::Utc).to_rfc3339(), "scope": body.scope, "reason": body.reason, "created_by": ctx.user.id, "created_at": now, "cancelled_at": Value::Null});
    windows.push(window.clone());
    save_maintenance_windows(&state, &windows).await?;
    audit_action(&state, &headers, &ctx, "system.maintenance.create", "maintenance_window", Some(&id), json!({"name": name, "scope": body.scope, "start_at": window["start_at"], "end_at": window["end_at"], "overlap_warnings": warnings})).await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "window": window, "warnings": warnings})),
    ))
}

pub async fn cancel_maintenance_window(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可取消维护窗口",
        ));
    }
    let mut windows = load_maintenance_windows(&state, trace).await?;
    let now = iso_now();
    let Some(w) = windows
        .iter_mut()
        .find(|w| w["id"].as_str() == Some(id.as_str()))
    else {
        return Err(nf(trace, "维护窗口"));
    };
    if !w["cancelled_at"].is_null() {
        return Err(ApiError::conflict(trace, "维护窗口已取消"));
    }
    let end = w["end_at"]
        .as_str()
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok());
    if end.is_some_and(|e| e <= chrono::Utc::now()) {
        return Err(ApiError::conflict(trace, "维护窗口已结束，无法取消"));
    }
    w["cancelled_at"] = json!(now);
    let win_name = w["name"].as_str().unwrap_or("").to_string();
    save_maintenance_windows(&state, &windows).await?;
    mark_window_summarized(&state, &id).await;
    notify_event_categorized(
        &state,
        "info",
        "system",
        None,
        Some("maintenance_window"),
        Some(&id),
        &format!("维护窗口已取消：{win_name}"),
        "维护窗口已取消，外部通知已立即恢复；被静音的旧告警不补发。",
    )
    .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.maintenance.cancel",
        "maintenance_window",
        Some(&id),
        json!({"name": win_name}),
    )
    .await;
    Ok(Json(
        json!({"cancelled": true, "id": id, "cancelled_at": now}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyMuteReq {
    pub reason: String,
}
pub async fn emergency_mute(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<EmergencyMuteReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 128 {
        return Err(ApiError::field(
            trace,
            "reason",
            "紧急静音原因长度必须 1–128 字符",
        ));
    }
    let mut windows = load_maintenance_windows(&state, trace).await?;
    if windows.iter().any(|w| {
        w["cancelled_at"].is_null()
            && w["scope"].as_str().unwrap_or("all") == "all"
            && window_is_active(w)
    }) {
        return Err(ApiError::conflict(trace, "已存在生效中的全范围静音窗口"));
    }
    let start = chrono::Utc::now();
    let end = start + chrono::Duration::hours(1);
    let id = new_id();
    let now = iso_now();
    let display = if ctx.user.display_name.trim().is_empty() {
        ctx.user.username.as_str()
    } else {
        ctx.user.display_name.trim()
    };
    let name = format!("紧急静音 {display}");
    let window = json!({"id": id, "name": name, "start_at": start.to_rfc3339(), "end_at": end.to_rfc3339(), "scope": "all", "reason": reason, "emergency": true, "created_by": ctx.user.id, "created_at": now, "cancelled_at": Value::Null});
    windows.push(window.clone());
    save_maintenance_windows(&state, &windows).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.maintenance.emergency_mute",
        "maintenance_window",
        Some(&id),
        json!({"reason": reason, "end_at": window["end_at"]}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "window": window})),
    ))
}

pub async fn set_maintenance(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<MaintenanceReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可管理维护窗口",
        ));
    }
    let start = chrono::DateTime::parse_from_rfc3339(&body.start_at)
        .map_err(|_| ApiError::field(trace, "start_at", "start_at 必须是 RFC3339 时间"))?;
    let end = chrono::DateTime::parse_from_rfc3339(&body.end_at)
        .map_err(|_| ApiError::field(trace, "end_at", "end_at 必须是 RFC3339 时间"))?;
    if end <= start {
        return Err(ApiError::field(trace, "end_at", "结束时间必须晚于开始时间"));
    }
    if body.reason.chars().count() > 500 {
        return Err(ApiError::field(trace, "reason", "维护原因过长"));
    }
    let mut windows = load_maintenance_windows(&state, trace).await?;
    let id = new_id();
    let now = iso_now();
    let value = json!({"id": id, "name": "维护窗口", "start_at": start.with_timezone(&chrono::Utc).to_rfc3339(), "end_at": end.with_timezone(&chrono::Utc).to_rfc3339(), "scope": "all", "reason": body.reason, "suppress_alerts": body.suppress_alerts, "created_by": ctx.user.id, "created_at": now, "cancelled_at": Value::Null});
    windows.push(value.clone());
    save_maintenance_windows(&state, &windows).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.maintenance.update",
        "maintenance_window",
        Some(&id),
        value.clone(),
    )
    .await;
    Ok(Json(
        json!({"maintenance_window": value, "maintenance_windows": windows}),
    ))
}

pub async fn clear_maintenance(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可清除维护窗口",
        ));
    }
    let mut windows = load_maintenance_windows(&state, trace).await?;
    let now = iso_now();
    let mut cleared = 0;
    let mut cancelled_names: Vec<(String, String)> = Vec::new();
    for w in windows.iter_mut() {
        if w["cancelled_at"].is_null() {
            if let Some(e) = w["end_at"]
                .as_str()
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            {
                if e > chrono::Utc::now() {
                    w["cancelled_at"] = json!(now);
                    cleared += 1;
                    cancelled_names.push((
                        w["id"].as_str().unwrap_or("").to_string(),
                        w["name"].as_str().unwrap_or("维护窗口").to_string(),
                    ));
                }
            }
        }
    }
    save_maintenance_windows(&state, &windows).await?;
    let _ = set_setting(&state, "maintenance_window", "").await;
    for (id, name) in cancelled_names {
        mark_window_summarized(&state, &id).await;
        notify_event_categorized(
            &state,
            "info",
            "system",
            None,
            Some("maintenance_window"),
            Some(&id),
            &format!("维护窗口已取消：{name}"),
            "维护窗口已取消，外部通知已立即恢复；被静音的旧告警不补发。",
        )
        .await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.maintenance.clear",
        "system_settings",
        None,
        json!({"cleared": cleared}),
    )
    .await;
    Ok(Json(json!({"cleared": true, "count": cleared})))
}

pub fn maintenance_active(mw: &Option<Value>) -> bool {
    if let Some(v) = mw {
        let start = v["start_at"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
        let end = v["end_at"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
        let now = chrono::Utc::now();
        if let (Some(s), Some(e)) = (start, end) {
            if now >= s && now <= e {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineReq {
    pub offline_mode: bool,
}

pub async fn set_offline_mode(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<OfflineReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可切换离线模式",
        ));
    }
    set_setting(
        &state,
        "offline_mode",
        if body.offline_mode { "true" } else { "false" },
    )
    .await?;
    if let Err(error) = crate::p5::apply_offline_firewall(&state, body.offline_mode).await {
        let _ = set_setting(
            &state,
            "offline_mode",
            if body.offline_mode { "false" } else { "true" },
        )
        .await;
        return Err(error);
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.offline_mode.update",
        "system_settings",
        None,
        json!({"offline_mode": body.offline_mode}),
    )
    .await;
    Ok(Json(json!({"offline_mode": body.offline_mode})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetReq {
    pub confirm: String,
    pub password: String,
}

pub async fn reset_configuration(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ResetReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可重置系统配置",
        ));
    }
    require_local_console(&headers, trace).await.map_err(|_| {
        ApiError::forbidden(
            trace,
            "LINAS-LOCAL-ONLY",
            "重置系统设置仅允许在本地图形控制台执行",
        )
    })?;
    if body.confirm != "RESET SETTINGS KEEP DATA" {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须为 RESET SETTINGS KEEP DATA",
        ));
    }
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let hash = hash.ok_or_else(|| ApiError::unauthorized(trace, "无法验证当前用户"))?;
    if !crate::crypto::verify_password(&body.password, &hash) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-AUTH-001",
            "密码错误",
            "重置配置前必须验证当前所有者密码",
        ));
    }
    // 仅重置控制面配置与凭据，不删除用户数据卷。
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    for table in [
        "shares",
        "share_acls",
        "share_links",
        "apps",
        "backup_jobs",
        "backup_targets",
        "scheduled_tasks",
        "webhooks",
        "remote_mounts",
        "external_mounts",
        "iscsi_targets",
        "ddns_configs",
        "compose_projects",
        "notifications",
        "alert_rules",
        "media_libraries",
    ] {
        let _ = sqlx::query(&format!("DELETE FROM {table}"))
            .execute(&mut *tx)
            .await;
    }
    tx.commit().await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.config.reset",
        "system",
        None,
        json!({"kept_user_data": true}),
    )
    .await;
    Ok(Json(
        json!({"reset": true, "kept_user_data": true, "message": "控制面配置已重置，用户数据卷未删除"}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoUpdateReq {
    pub enabled: bool,
}
pub async fn set_auto_update(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<AutoUpdateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    set_setting(
        &state,
        "auto_update_enabled",
        if body.enabled { "true" } else { "false" },
    )
    .await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.auto_update.update",
        "system_settings",
        None,
        json!({"enabled": body.enabled}),
    )
    .await;
    Ok(Json(json!({"auto_update_enabled": body.enabled})))
}

// ---------------- DDNS & ACME ----------------

fn ddns_provider_meta() -> Value {
    json!([
        {"id":"cloudflare","name":"Cloudflare","username_label":"Zone ID","username_placeholder":"32 位 Zone ID","secret_label":"API Token","domain_placeholder":"nas.example.com"},
        {"id":"alidns","name":"阿里云 DNS","username_label":"AccessKey ID","username_placeholder":"LTAI...","secret_label":"AccessKey Secret","domain_placeholder":"nas.example.com"},
        {"id":"dnspod","name":"腾讯云 DNSPod","username_label":"SecretId","username_placeholder":"AKID...","secret_label":"SecretKey","domain_placeholder":"nas.example.com"},
        {"id":"duckdns","name":"DuckDNS","username_label":"无需填写","username_placeholder":"","secret_label":"Token","domain_placeholder":"mynas 或 mynas.duckdns.org","username_required":false},
        {"id":"dynv6","name":"dynv6","username_label":"无需填写","username_placeholder":"","secret_label":"Token","domain_placeholder":"mynas.dynv6.net","username_required":false},
        {"id":"noip","name":"No-IP","username_label":"用户名 / 邮箱","username_placeholder":"user@example.com","secret_label":"密码","domain_placeholder":"nas.ddns.net"},
        {"id":"custom","name":"自定义更新 URL","username_label":"用户名（可选）","username_placeholder":"","secret_label":"密码 / 令牌","domain_placeholder":"nas.example.com"}
    ])
}

fn valid_ddns_domain(provider: &str, domain: &str) -> Result<(), String> {
    let d = domain.trim();
    if d.is_empty()
        || d.len() > 253
        || d.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '?' | '&' | '/' | '\\' | '*' | '#')
        })
    {
        return Err("域名不合法".into());
    }
    if provider == "duckdns" {
        if d.contains('.') && (!d.ends_with(".duckdns.org") || d == ".duckdns.org") {
            return Err("DuckDNS 请填写子域名（如 mynas）或 mynas.duckdns.org".into());
        }
        return Ok(());
    }
    if !d.contains('.') || d.starts_with('.') || d.ends_with('.') || d.contains("..") {
        return Err("请输入完整域名，如 nas.example.com".into());
    }
    Ok(())
}

fn valid_ddns_username(provider: &str, username: &str) -> Result<(), String> {
    let u = username.trim();
    if u.len() > 200 || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("用户名或 ID 不合法".into());
    }
    let required = matches!(provider, "cloudflare" | "alidns" | "dnspod" | "noip");
    if required && u.is_empty() {
        return Err(match provider {
            "cloudflare" => "Cloudflare 必须填写 Zone ID（32 位十六进制）".into(),
            "alidns" => "阿里云 DNS 必须填写 AccessKey ID".into(),
            "dnspod" => "腾讯云 DNSPod 必须填写 SecretId".into(),
            _ => "No-IP 必须填写用户名".into(),
        });
    }
    if provider == "cloudflare" && (u.len() != 32 || !u.chars().all(|c| c.is_ascii_hexdigit())) {
        return Err("Cloudflare Zone ID 应为 32 位十六进制字符串（在域名概览页获取）".into());
    }
    Ok(())
}

pub async fn list_ddns(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let rows = sqlx::query("SELECT id, provider, domain, username, update_url, enabled, last_ip, last_status, last_run_at, failure_count, next_retry_at, created_at FROM ddns_configs ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r,"id"), "provider": row_str(&r,"provider"), "domain": row_str(&r,"domain"),
        "username": row_str(&r,"username"), "update_url": row_str(&r,"update_url"),
        "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "last_ip": row_opt_str(&r,"last_ip"),
        "last_status": row_opt_str(&r,"last_status"), "last_run_at": row_opt_str(&r,"last_run_at"),
        "failure_count": r.try_get::<i64,_>("failure_count").unwrap_or(0), "next_retry_at": row_opt_str(&r,"next_retry_at"),
        "created_at": row_str(&r,"created_at")
    })).collect();
    Ok(Json(
        json!({"items": items, "providers": ["duckdns", "dynv6", "noip", "cloudflare", "alidns", "dnspod", "custom"], "provider_meta": ddns_provider_meta()}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DdnsReq {
    pub provider: String,
    pub domain: String,
    #[serde(default)]
    pub username: String,
    pub password: Option<String>,
    #[serde(default)]
    pub update_url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn create_ddns(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DdnsReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !matches!(
        body.provider.as_str(),
        "duckdns" | "dynv6" | "noip" | "cloudflare" | "alidns" | "dnspod" | "custom"
    ) {
        return Err(ApiError::field(trace, "provider", "不支持的服务商"));
    }
    let domain = body.domain.trim().to_string();
    valid_ddns_domain(&body.provider, &domain).map_err(|e| ApiError::field(trace, "domain", e))?;
    let username = body.username.trim().to_string();
    valid_ddns_username(&body.provider, &username)
        .map_err(|e| ApiError::field(trace, "username", e))?;
    if body.provider == "custom" {
        let u = body.update_url.trim();
        if u.is_empty() {
            return Err(ApiError::field(
                trace,
                "update_url",
                "custom 服务商必须提供 update_url",
            ));
        }
        if u.len() > 1024
            || !u.starts_with("http://") && !u.starts_with("https://")
            || u.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ApiError::field(
                trace,
                "update_url",
                "update_url 必须是不含空白/控制字符的 http:// 或 https:// 地址，最长 1024",
            ));
        }
    }
    if body.update_url.len() > 1024
        || body
            .update_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ApiError::field(
            trace,
            "update_url",
            "update_url 不得包含空白或控制字符",
        ));
    }
    let pass = body.password.unwrap_or_default();
    if pass.is_empty() {
        return Err(ApiError::field(
            trace,
            "password",
            "DDNS 需要鉴权令牌或密码",
        ));
    }
    if pass.chars().any(char::is_control) || pass.len() > 2048 {
        return Err(ApiError::field(
            trace,
            "password",
            "令牌或密码不得包含换行/控制字符或过长",
        ));
    }
    let enc = state
        .master_key
        .seal(pass.as_bytes())
        .map_err(|_| internal(trace))?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO ddns_configs (id, provider, domain, username, password_enc, update_url, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.provider).bind(&domain).bind(&username).bind(&enc).bind(body.update_url.trim()).bind(if body.enabled {1} else {0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "ddns.create",
        "ddns",
        Some(&id),
        json!({"provider": body.provider, "domain": domain}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "domain": domain, "provider": body.provider})),
    ))
}

pub async fn delete_ddns(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("DELETE FROM ddns_configs WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "DDNS 配置"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "ddns.delete",
        "ddns",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

fn extract_public_ipv4(text: &str) -> Option<String> {
    for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if let Ok(ip) = token.parse::<std::net::Ipv4Addr>() {
            if !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && !ip.is_unspecified()
            {
                return Some(ip.to_string());
            }
        }
    }
    None
}

async fn public_ip(state: &AppState, trace: &str) -> Result<String, String> {
    // 优先使用国内可达的纯文本回显服务，同时保留国际服务作为兜底。
    for url in [
        "https://4.ipw.cn",
        "https://ip.3322.net",
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
    ] {
        if let Ok(out) = priv_exec(
            state,
            "curl",
            &[
                "-4".into(),
                "-fsS".into(),
                "--max-time".into(),
                "8".into(),
                url.into(),
            ],
            None,
            trace,
        )
        .await
        {
            if out.ok {
                if let Some(ip) = extract_public_ipv4(&out.stdout) {
                    return Ok(ip);
                }
            }
        }
    }
    Err(
        "无法从公网探测 IPv4 地址（已尝试 api.ipify.org、4.ipw.cn、ip.3322.net、ifconfig.me）"
            .into(),
    )
}

struct DdnsOutcome {
    ip: Option<String>,
    ok: bool,
    message: String,
}

async fn mark_ddns_failure(state: &AppState, id: &str, ip: Option<&str>, message: &str) {
    let prev: i64 = sqlx::query_scalar("SELECT failure_count FROM ddns_configs WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    let count = prev.saturating_add(1);
    let delays = [1i64, 5, 15, 30];
    let mins = delays[(count as usize).saturating_sub(1).min(delays.len() - 1)];
    let now = chrono::Utc::now();
    let next = (now + chrono::Duration::minutes(mins))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let now_s = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let status: String = message.chars().take(500).collect();
    let _ = sqlx::query("UPDATE ddns_configs SET last_ip = COALESCE(?, last_ip), last_status = ?, last_run_at = ?, failure_count = ?, next_retry_at = ?, updated_at = ? WHERE id = ?")
        .bind(ip).bind(status).bind(&now_s).bind(count).bind(&next).bind(&now_s).bind(id).execute(&state.pool).await;
}

async fn execute_ddns_update(
    state: &AppState,
    id: &str,
    trace: &str,
) -> Result<DdnsOutcome, ApiError> {
    if get_setting(state, "offline_mode").await.as_deref() == Some("true") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-OFFLINE",
            "离线模式已启用",
            "离线模式下禁止访问外部 DDNS 服务",
        ));
    }
    let r = sqlx::query("SELECT provider, domain, username, password_enc, update_url FROM ddns_configs WHERE id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "DDNS 配置"))?;
    let provider = row_str(&r, "provider");
    let domain = row_str(&r, "domain");
    let username = row_str(&r, "username");
    let update_url = row_str(&r, "update_url");
    let password = row_opt_str(&r, "password_enc")
        .and_then(|s| state.master_key.open(&s).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    if password.is_empty() {
        let msg = "DDNS 凭据无法解密或为空，请重新填写后保存";
        mark_ddns_failure(state, id, None, msg).await;
        return Ok(DdnsOutcome {
            ip: None,
            ok: false,
            message: msg.into(),
        });
    }
    let ip = match public_ip(state, trace).await {
        Ok(ip) => ip,
        Err(msg) => {
            mark_ddns_failure(state, id, None, &msg).await;
            return Err(ApiError::new(
                trace,
                StatusCode::BAD_GATEWAY,
                "LINAS-DDNS-IP",
                "公网 IP 探测失败",
                msg,
            ));
        }
    };
    let cfg_path = format!("/run/linas/ddns-{}.json", new_id());
    let cfg = json!({"provider": provider, "domain": domain, "username": username, "secret": password, "update_url": update_url, "ip": ip}).to_string();
    priv_write_file(state, &cfg_path, &cfg, 0o600, trace).await?;
    let exec = priv_exec(
        state,
        "linas-dns-update",
        &["update-a".into(), cfg_path.clone()],
        None,
        "ddns",
    )
    .await;
    let _ = priv_exec(state, "rm", &["-f".into(), cfg_path], None, "ddns").await;
    match exec {
        Ok(o) if o.ok => {
            let raw = o.stdout.trim();
            let msg: String = if raw.is_empty() {
                format!("ok ip={ip}")
            } else {
                raw.chars().take(500).collect()
            };
            let now = iso_now();
            let _ = sqlx::query("UPDATE ddns_configs SET last_ip = ?, last_status = ?, last_run_at = ?, failure_count = 0, next_retry_at = NULL, updated_at = ? WHERE id = ?")
                .bind(&ip).bind(&msg).bind(&now).bind(&now).bind(id).execute(&state.pool).await;
            Ok(DdnsOutcome {
                ip: Some(ip),
                ok: true,
                message: msg,
            })
        }
        Ok(o) => {
            let err = if o.stderr.trim().is_empty() {
                format!("DNS 更新助手返回失败（退出码 {:?}）", o.status)
            } else {
                o.stderr.trim().chars().take(500).collect::<String>()
            };
            mark_ddns_failure(state, id, Some(&ip), &err).await;
            Ok(DdnsOutcome {
                ip: Some(ip),
                ok: false,
                message: err,
            })
        }
        Err(e) => {
            let err = format!(
                "无法调用 DNS 更新助手：{}",
                e.detail.chars().take(300).collect::<String>()
            );
            mark_ddns_failure(state, id, Some(&ip), &err).await;
            Ok(DdnsOutcome {
                ip: Some(ip),
                ok: false,
                message: err,
            })
        }
    }
}

pub async fn run_ddns(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let outcome = execute_ddns_update(&state, &id, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "ddns.run",
        "ddns",
        Some(&id),
        json!({"ok": outcome.ok, "ip": outcome.ip}),
    )
    .await;
    if outcome.ok {
        Ok(Json(
            json!({"ok": true, "ip": outcome.ip, "status": outcome.message}),
        ))
    } else {
        Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-DDNS-UPDATE",
            "DDNS 更新失败",
            outcome.message,
        ))
    }
}

pub async fn tick_ddns(state: &AppState) {
    if get_setting(state, "offline_mode").await.as_deref() == Some("true") {
        return;
    }
    let now = chrono::Utc::now();
    let stale =
        (now - chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let due = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let rows = sqlx::query("SELECT id FROM ddns_configs WHERE enabled = 1 AND (next_retry_at IS NULL OR next_retry_at <= ?) AND (last_run_at IS NULL OR last_run_at < ?) ORDER BY created_at ASC LIMIT 20")
        .bind(&due).bind(&stale).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        match execute_ddns_update(state, &id, "ddns-tick").await {
            Ok(o) if o.ok => tracing::info!(ddns = %id, ip = ?o.ip, "DDNS 更新成功"),
            Ok(o) => {
                tracing::warn!(ddns = %id, error = %o.message, "DDNS 更新失败，已按指数退避安排重试")
            }
            Err(e) => tracing::warn!(ddns = %id, code = %e.code, "DDNS 更新未能执行"),
        }
    }
}

fn acme_provider_meta() -> Value {
    json!([
        {"id":"cloudflare","name":"Cloudflare","username_label":"Zone ID","username_placeholder":"32 位 Zone ID","secret_label":"API Token","username_required":true},
        {"id":"alidns","name":"阿里云 DNS","username_label":"AccessKey ID","username_placeholder":"LTAI...","secret_label":"AccessKey Secret","username_required":true},
        {"id":"dnspod","name":"腾讯云 DNSPod","username_label":"SecretId","username_placeholder":"AKID...","secret_label":"SecretKey","username_required":true},
        {"id":"duckdns","name":"DuckDNS","username_label":"无需填写","username_placeholder":"","secret_label":"Token","username_required":false}
    ])
}

pub async fn list_acme(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let rows = sqlx::query("SELECT id, domain, email, provider, challenge, dns_provider, auto_renew, status, cert_path, key_path, expires_at, last_error, created_at FROM dns_acme ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r,"id"), "domain": row_str(&r,"domain"), "email": row_str(&r,"email"),
        "provider": row_str(&r,"provider"), "challenge": row_str(&r,"challenge"), "dns_provider": row_str(&r,"dns_provider"),
        "auto_renew": r.try_get::<i64,_>("auto_renew").unwrap_or(1) != 0, "status": row_str(&r,"status"),
        "cert_path": row_str(&r,"cert_path"), "key_path": row_str(&r,"key_path"),
        "expires_at": row_opt_str(&r,"expires_at"), "last_error": row_opt_str(&r,"last_error"), "created_at": row_str(&r,"created_at")
    })).collect();
    Ok(Json(
        json!({"items": items, "provider": "letsencrypt-http01-webroot", "webroot": "/var/www/linas-acme", "dns_providers": acme_provider_meta()}),
    ))
}

fn default_acme_challenge() -> String {
    "http01".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeReq {
    pub domain: String,
    pub email: String,
    #[serde(default = "default_acme_challenge")]
    pub challenge: String,
    #[serde(default)]
    pub dns_provider: String,
    #[serde(default)]
    pub dns_username: String,
    #[serde(default)]
    pub dns_secret: Option<String>,
    #[serde(default = "default_true")]
    pub auto_renew: bool,
}

pub async fn request_acme(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<AcmeReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.domain.len() > 253
        || !body.domain.contains('.')
        || !body
            .domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(ApiError::field(trace, "domain", "域名不合法"));
    }
    if !body.email.contains('@') || body.email.len() > 254 || body.email.contains([' ', '\n', '\r'])
    {
        return Err(ApiError::field(trace, "email", "邮箱不合法"));
    }
    if !matches!(body.challenge.as_str(), "http01" | "dns01") {
        return Err(ApiError::field(
            trace,
            "challenge",
            "challenge 允许 http01 或 dns01",
        ));
    }
    let mut dns_provider = String::new();
    let mut credentials_enc: Option<String> = None;
    if body.challenge == "dns01" {
        if !matches!(
            body.dns_provider.as_str(),
            "cloudflare" | "alidns" | "dnspod" | "duckdns"
        ) {
            return Err(ApiError::field(
                trace,
                "dns_provider",
                "DNS-01 服务商允许 cloudflare、alidns、dnspod、duckdns",
            ));
        }
        dns_provider = body.dns_provider.clone();
        let username = body.dns_username.trim().to_string();
        valid_ddns_username(&dns_provider, &username)
            .map_err(|e| ApiError::field(trace, "dns_username", e))?;
        let secret = body.dns_secret.unwrap_or_default();
        if secret.is_empty() || secret.len() > 2048 || secret.chars().any(char::is_control) {
            return Err(ApiError::field(
                trace,
                "dns_secret",
                "DNS-01 必须提供有效的 API 密钥/令牌",
            ));
        }
        let cred_json =
            json!({"provider": dns_provider, "username": username, "secret": secret}).to_string();
        credentials_enc = Some(
            state
                .master_key
                .seal(cred_json.as_bytes())
                .map_err(|_| internal(trace))?,
        );
    }
    if get_setting(&state, "offline_mode").await.as_deref() == Some("true") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-OFFLINE",
            "离线模式已启用",
            "离线模式下无法向 ACME 服务申请证书",
        ));
    }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM dns_acme WHERE domain = ?")
        .bind(&body.domain)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "该域名已有证书申请记录"));
    }
    let provider_label = if body.challenge == "http01" {
        "letsencrypt-http01".to_string()
    } else {
        format!("letsencrypt-dns01-{dns_provider}")
    };
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO dns_acme (id, domain, email, provider, credentials_enc, challenge, dns_provider, auto_renew, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'requesting', ?, ?)")
        .bind(&id).bind(&body.domain).bind(&body.email).bind(&provider_label).bind(&credentials_enc).bind(&body.challenge).bind(&dns_provider).bind(if body.auto_renew {1} else {0}).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    let state2 = state.clone();
    let id2 = id.clone();
    tokio::spawn(async move {
        let _ = run_acme_cert(&state2, &id2).await;
    });
    audit_action(
        &state,
        &headers,
        &ctx,
        "acme.request",
        "acme_certificate",
        Some(&id),
        json!({"domain": body.domain, "challenge": body.challenge, "dns_provider": dns_provider}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(
            json!({"id": id, "domain": body.domain, "challenge": body.challenge, "dns_provider": dns_provider, "status": "requesting"}),
        ),
    ))
}

async fn extract_cert_expiry(state: &AppState, cert: &str) -> Option<String> {
    let out = priv_exec(
        state,
        "openssl",
        &[
            "x509".into(),
            "-enddate".into(),
            "-noout".into(),
            "-in".into(),
            cert.into(),
        ],
        None,
        "acme",
    )
    .await
    .ok()?;
    if !out.ok {
        return None;
    }
    let raw = out.stdout.trim().strip_prefix("notAfter=")?.to_string();
    chrono::DateTime::parse_from_str(&raw, "%b %d %H:%M:%S %Y %Z")
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc).to_rfc3339())
}

async fn run_acme_cert(state: &AppState, id: &str) -> Result<(), String> {
    let r = sqlx::query(
        "SELECT domain, email, challenge, dns_provider, credentials_enc FROM dns_acme WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| "读取证书申请失败".to_string())?
    .ok_or_else(|| "证书申请不存在".to_string())?;
    let domain = row_str(&r, "domain");
    let email = row_str(&r, "email");
    let challenge = row_str(&r, "challenge");
    let dns_provider = row_str(&r, "dns_provider");
    let now = iso_now();
    let config_path = format!("/run/linas/acme-{}.json", id);
    let mut args: Vec<String> = vec![
        "certonly".into(),
        "--non-interactive".into(),
        "--agree-tos".into(),
        "--email".into(),
        email.clone(),
        "--cert-name".into(),
        domain.clone(),
        "-d".into(),
        domain.clone(),
        "--keep-until-expiring".into(),
    ];
    let mut wrote_config = false;
    let out = if challenge == "dns01" {
        let creds = row_opt_str(&r, "credentials_enc")
            .and_then(|s| state.master_key.open(&s).ok())
            .and_then(|b| String::from_utf8(b).ok());
        let Some(creds) = creds else {
            let _ = sqlx::query("UPDATE dns_acme SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?").bind("DNS-01 凭据缺失或无法解密").bind(&now).bind(id).execute(&state.pool).await;
            return Err("DNS-01 凭据缺失".into());
        };
        if let Err(e) = priv_write_file(state, &config_path, &creds, 0o600, "acme").await {
            tracing::error!(error = ?e, "写入 ACME DNS 凭据失败");
            let _ = sqlx::query("UPDATE dns_acme SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?").bind("写入 ACME DNS 凭据失败").bind(&now).bind(id).execute(&state.pool).await;
            return Err("写入 ACME DNS 凭据失败".into());
        }
        wrote_config = true;
        args.extend([
            "--manual".into(),
            "--preferred-challenges".into(),
            "dns".into(),
            "--manual-auth-hook".into(),
            format!("/usr/bin/linas-dns-update acme-auth {config_path}"),
            "--manual-cleanup-hook".into(),
            format!("/usr/bin/linas-dns-update acme-cleanup {config_path}"),
        ]);
        let _ = priv_exec(
            state,
            "mkdir",
            &[
                "-p".into(),
                "/var/www/linas-acme/.well-known/acme-challenge".into(),
            ],
            None,
            "acme",
        )
        .await;
        priv_exec(state, "certbot", &args, None, "acme").await
    } else {
        let _ = priv_exec(
            state,
            "mkdir",
            &[
                "-p".into(),
                "/var/www/linas-acme/.well-known/acme-challenge".into(),
            ],
            None,
            "acme",
        )
        .await;
        args.extend([
            "--webroot".into(),
            "-w".into(),
            "/var/www/linas-acme".into(),
        ]);
        priv_exec(state, "certbot", &args, None, "acme").await
    };
    if wrote_config {
        let _ = priv_exec(state, "rm", &["-f".into(), config_path], None, "acme").await;
    }
    let now = iso_now();
    match out {
        Ok(o) if o.ok => {
            let cert = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
            let key = format!("/etc/letsencrypt/live/{domain}/privkey.pem");
            let cp1 = priv_exec(
                state,
                "cp",
                &[cert.clone(), "/etc/nginx/tls/linas.crt".into()],
                None,
                "acme",
            )
            .await;
            let cp2 = priv_exec(
                state,
                "cp",
                &[key.clone(), "/etc/nginx/tls/linas.key".into()],
                None,
                "acme",
            )
            .await;
            if cp1.as_ref().map(|o| o.ok).unwrap_or(false)
                && cp2.as_ref().map(|o| o.ok).unwrap_or(false)
            {
                let _ = priv_exec(
                    state,
                    "chmod",
                    &["0600".into(), "/etc/nginx/tls/linas.key".into()],
                    None,
                    "acme",
                )
                .await;
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["reload".into(), "nginx".into()],
                    None,
                    "acme",
                )
                .await;
                let expires = extract_cert_expiry(state, &cert).await;
                let _ = sqlx::query("UPDATE dns_acme SET status = 'issued', cert_path = ?, key_path = ?, expires_at = ?, last_error = NULL, last_renew_at = ?, updated_at = ? WHERE id = ?")
                    .bind(&cert).bind(&key).bind(&expires).bind(&now).bind(&now).bind(id).execute(&state.pool).await;
                Ok(())
            } else {
                let _ = sqlx::query("UPDATE dns_acme SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?").bind("无法安装证书到 nginx TLS 目录").bind(&now).bind(id).execute(&state.pool).await;
                Err("无法安装证书到 nginx TLS 目录".into())
            }
        }
        Ok(o) => {
            let err: String = if o.stderr.trim().is_empty() {
                o.stdout.trim().chars().take(500).collect()
            } else {
                o.stderr.trim().chars().take(500).collect()
            };
            let _ = sqlx::query("UPDATE dns_acme SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?").bind(&err).bind(&now).bind(id).execute(&state.pool).await;
            Err(err)
        }
        Err(e) => {
            let err = format!(
                "无法启动 certbot：{}",
                e.detail.chars().take(300).collect::<String>()
            );
            let _ = sqlx::query("UPDATE dns_acme SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?").bind(&err).bind(&now).bind(id).execute(&state.pool).await;
            Err(err)
        }
    }
}

pub async fn renew_acme(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let r = sqlx::query("SELECT domain, status FROM dns_acme WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "证书申请"))?;
    let domain = row_str(&r, "domain");
    if matches!(row_str(&r, "status").as_str(), "requesting" | "renewing") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ACME-BUSY",
            "证书正在申请或续期",
            "请等待当前任务结束后再操作",
        ));
    }
    if get_setting(&state, "offline_mode").await.as_deref() == Some("true") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-OFFLINE",
            "离线模式已启用",
            "离线模式下无法续期证书",
        ));
    }
    let now = iso_now();
    let claimed = sqlx::query("UPDATE dns_acme SET status = 'renewing', updated_at = ? WHERE id = ? AND status NOT IN ('requesting', 'renewing')").bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?.rows_affected();
    if claimed == 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ACME-BUSY",
            "证书正在申请或续期",
            "请等待当前任务结束后再操作",
        ));
    }
    let state2 = state.clone();
    let id2 = id.clone();
    tokio::spawn(async move {
        let _ = run_acme_cert(&state2, &id2).await;
    });
    audit_action(
        &state,
        &headers,
        &ctx,
        "acme.renew",
        "acme_certificate",
        Some(&id),
        json!({"domain": domain}),
    )
    .await;
    Ok(Json(json!({"id": id, "status": "renewing"})))
}

/// 自动续期：仅处理开启 auto_renew 且到期时间落在 30 天内的已签发证书，避免并发重复续期。
pub async fn tick_acme(state: &AppState) {
    if get_setting(state, "offline_mode").await.as_deref() == Some("true") {
        return;
    }
    let cutoff = (chrono::Utc::now() + chrono::Duration::days(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let rows = sqlx::query("SELECT id FROM dns_acme WHERE auto_renew = 1 AND status = 'issued' AND expires_at IS NOT NULL AND datetime(expires_at) <= datetime(?) LIMIT 10")
        .bind(&cutoff).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        let claimed = sqlx::query("UPDATE dns_acme SET status = 'renewing', updated_at = ? WHERE id = ? AND status = 'issued'").bind(iso_now()).bind(&id).execute(&state.pool).await.map(|x| x.rows_affected()).unwrap_or(0);
        if claimed == 0 {
            continue;
        }
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(err) = run_acme_cert(&st, &id).await {
                tracing::warn!(acme = %id, error = %err, "ACME 自动续期失败");
            }
        });
    }
}

async fn require_local_console(headers: &HeaderMap, trace: &str) -> ApiResult<()> {
    let expected_token = tokio::fs::read_to_string("/run/linas-desktop/console-token")
        .await
        .unwrap_or_default();
    let supplied_token = headers
        .get("x-linas-console")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Constant-time comparison for the per-boot local console secret.
    let expected = expected_token.trim().as_bytes();
    let supplied = supplied_token.as_bytes();
    let mut diff = expected.len() ^ supplied.len();
    for i in 0..expected.len().max(supplied.len()) {
        diff |= *expected.get(i).unwrap_or(&0) as usize ^ *supplied.get(i).unwrap_or(&0) as usize;
    }
    if expected.is_empty() || diff != 0 {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-LOCAL-ONLY",
            "该操作仅允许在本地图形控制台执行",
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireReq {
    pub password: String,
    pub disk: String,
    pub method: String,
    pub confirm: String,
}

/// F-39: irreversible whole-disk retirement is deliberately local-console-only and never exposed to remote API callers.
pub async fn retire_disk(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<RetireReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅 Owner 可在本地控制台执行介质退役",
        ));
    }
    require_local_console(&headers, trace).await?;
    let disk = body.disk.trim();
    let prefix = ["sd", "vd", "hd", "xvd"]
        .iter()
        .find(|p| disk.starts_with(**p))
        .copied();
    let valid_name = if let Some(p) = prefix {
        disk.len() > p.len() && disk[p.len()..].chars().all(|c| c.is_ascii_lowercase())
    } else if disk.starts_with("nvme") || disk.starts_with("mmcblk") {
        disk.chars().all(|c| c.is_ascii_alphanumeric()) && disk.contains('n')
    } else {
        false
    };
    if !valid_name {
        return Err(ApiError::field(
            trace,
            "disk",
            "disk 必须是整块磁盘名（如 sdb、nvme0n1），不能是分区或任意路径",
        ));
    }
    if !matches!(body.method.as_str(), "overwrite" | "sed-crypto") {
        return Err(ApiError::field(
            trace,
            "method",
            "擦除方式只允许 overwrite 或 sed-crypto",
        ));
    }
    if body.confirm != format!("RETIRE {disk}") {
        return Err(ApiError::field(
            trace,
            "confirm",
            format!("确认文本必须为 RETIRE {disk}"),
        ));
    }
    let owner = sqlx::query("SELECT auth_source, status, password_hash FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| ApiError::internal(trace))?
        .ok_or_else(|| ApiError::auth_error(trace, "LINAS-AUTH-001", "当前用户不存在"))?;
    if row_str(&owner, "auth_source") != "local"
        || row_str(&owner, "status") != "active"
        || row_str(&owner, "password_hash").is_empty()
    {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-RETIRE-PASSWORD",
            "需要本地 Owner 密码确认",
            "目录账户或未设置密码的账户不能执行介质退役",
        ));
    }
    if !crate::crypto::verify_password(&body.password, &row_str(&owner, "password_hash")) {
        return Err(ApiError::auth_error(
            trace,
            "LINAS-AUTH-001",
            "Owner 密码错误",
        ));
    }
    if !tokio::fs::metadata(format!("/sys/block/{disk}"))
        .await
        .is_ok()
    {
        return Err(ApiError::field(trace, "disk", "目标磁盘不存在"));
    }
    let serial = tokio::fs::read_to_string(format!("/sys/block/{disk}/device/serial"))
        .await
        .or_else(|_| std::fs::read_to_string(format!("/sys/block/{disk}/serial")))
        .unwrap_or_default()
        .trim()
        .chars()
        .take(128)
        .collect::<String>();
    let lsblk = crate::nas_common::priv_exec(
        &state,
        "lsblk",
        &[
            "-J".into(),
            "-b".into(),
            "-o".into(),
            "NAME,SIZE,TYPE,MOUNTPOINTS,FSTYPE".into(),
            "--".into(),
            format!("/dev/{disk}"),
        ],
        None,
        trace,
    )
    .await?;
    if !lsblk.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-RETIRE-DISK",
            "无法查询磁盘占用状态",
            "lsblk 校验失败，未执行擦除",
        ));
    }
    let tree: Value = serde_json::from_str(&lsblk.stdout).unwrap_or_else(|_| json!({}));
    let node = &tree["blockdevices"][0];
    let mut in_use = false;
    fn scan(node: &Value, in_use: &mut bool) {
        if node["mountpoints"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| !m.is_null() && m.as_str() != Some("")))
        {
            *in_use = true;
        }
        if matches!(
            node["fstype"].as_str(),
            Some("zfs_member" | "LVM2_member" | "linux_raid_member" | "crypto_LUKS" | "swap")
        ) {
            *in_use = true;
        }
        if let Some(children) = node["children"].as_array() {
            for child in children {
                scan(child, in_use);
            }
        }
    }
    scan(node, &mut in_use);
    if in_use {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-RETIRE-IN-USE",
            "磁盘仍被挂载或包含存储池/RAID/LUKS，未执行擦除",
            "请先导出存储池、卸载文件系统并移除高级分区后再退役",
        ));
    }
    let size_bytes = node["size"].as_u64().unwrap_or(0) as i64;
    let now = iso_now();
    let id = new_id();
    sqlx::query("INSERT INTO retire_records (id, disk, serial, method, state, started_by, started_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?)")
        .bind(&id).bind(disk).bind(&serial).bind(&body.method).bind(&ctx.user.id).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| ApiError::internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.retire.start",
        "retire_record",
        Some(&id),
        json!({"disk": disk, "serial": serial, "method": body.method}),
    )
    .await;
    let device = format!("/dev/{disk}");
    let (program, args): (&str, Vec<String>) = if body.method == "sed-crypto" {
        ("blkdiscard", vec!["--secure".into(), device])
    } else {
        (
            "dd",
            vec![
                "if=/dev/zero".into(),
                format!("of={device}"),
                "bs=4M".into(),
                "conv=fsync".into(),
                "status=none".into(),
            ],
        )
    };
    let outcome = crate::nas_common::priv_wipe(&state, program, &args, trace).await;
    let finished = iso_now();
    match outcome {
        Ok(out) if out.ok => {
            sqlx::query("UPDATE retire_records SET state = 'completed', bytes_written = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(size_bytes).bind(&finished).bind(&finished).bind(&id).execute(&state.pool).await.map_err(|_| ApiError::internal(trace))?;
            audit_action(
                &state,
                &headers,
                &ctx,
                "system.retire.complete",
                "retire_record",
                Some(&id),
                json!({"disk": disk, "bytes_written": size_bytes, "method": body.method}),
            )
            .await;
            Ok((
                StatusCode::OK,
                Json(
                    json!({"id": id, "disk": disk, "method": body.method, "state": "completed", "bytes_written": size_bytes, "completed_at": finished}),
                ),
            ))
        }
        Ok(out) => {
            let error = format!(
                "擦除命令失败（退出码 {:?}）：{}",
                out.status,
                out.stderr.chars().take(500).collect::<String>()
            );
            sqlx::query("UPDATE retire_records SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(&error).bind(&finished).bind(&finished).bind(&id).execute(&state.pool).await.ok();
            audit_action(
                &state,
                &headers,
                &ctx,
                "system.retire.failed",
                "retire_record",
                Some(&id),
                json!({"disk": disk, "error": error}),
            )
            .await;
            Err(ApiError::new(
                trace,
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-RETIRE-FAILED",
                "介质擦除失败",
                "擦除命令未成功完成，请检查磁盘状态；不要将未完成擦除的磁盘当作已清理介质",
            ))
        }
        Err(e) => {
            let error = e.detail.chars().take(500).collect::<String>();
            sqlx::query("UPDATE retire_records SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(&error).bind(&finished).bind(&finished).bind(&id).execute(&state.pool).await.ok();
            audit_action(
                &state,
                &headers,
                &ctx,
                "system.retire.failed",
                "retire_record",
                Some(&id),
                json!({"disk": disk, "error": error}),
            )
            .await;
            Err(e)
        }
    }
}

pub async fn list_retire_records(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let rows = sqlx::query("SELECT id, disk, serial, method, state, bytes_written, error, started_by, started_at, completed_at FROM retire_records ORDER BY started_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| ApiError::internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "disk": row_str(&r,"disk"), "serial": row_str(&r,"serial"), "method": row_str(&r,"method"), "state": row_str(&r,"state"), "bytes_written": r.try_get::<i64,_>("bytes_written").unwrap_or(0), "error": row_opt_str(&r,"error"), "started_by": row_str(&r,"started_by"), "started_at": row_str(&r,"started_at"), "completed_at": row_opt_str(&r,"completed_at")})).collect();
    Ok(Json(json!({"items": items})))
}

// ---------------- A-93 通知限频摘要 / 维护窗口结束汇总 / 清理 ----------------

async fn summarized_windows(state: &AppState) -> Vec<String> {
    get_setting(state, "maintenance_summarized")
        .await
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
}
async fn mark_window_summarized(state: &AppState, id: &str) {
    let mut list = summarized_windows(state).await;
    if !list.iter().any(|x| x == id) {
        list.push(id.to_string());
    }
    if list.len() > 500 {
        let extra = list.len() - 500;
        list.drain(0..extra);
    }
    let _ = set_setting(
        state,
        "maintenance_summarized",
        &serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
    )
    .await;
}

async fn notification_cleanup_counts(state: &AppState) -> (u64, u64, u64) {
    let now = chrono::Utc::now();
    let cutoff30 =
        (now - chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let cutoff180 =
        (now - chrono::Duration::days(180)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let n1 = sqlx::query("DELETE FROM user_notifications WHERE (state = 'read' AND read_at IS NOT NULL AND read_at < ?) OR created_at < ?")
        .bind(&cutoff30).bind(&cutoff180).execute(&state.pool).await.map(|r| r.rows_affected()).unwrap_or(0);
    let n2 = sqlx::query("DELETE FROM notification_events WHERE created_at < ?")
        .bind(&cutoff30)
        .execute(&state.pool)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0);
    let n3 = sqlx::query("DELETE FROM notification_rate_queue WHERE created_at < ?")
        .bind(&cutoff180)
        .execute(&state.pool)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0);
    (n1, n2, n3)
}

pub async fn cleanup_notifications_now(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可清理通知",
        ));
    }
    let (notifs, events, queued) = notification_cleanup_counts(&state).await;
    let now = iso_now();
    audit_action(
        &state,
        &headers,
        &ctx,
        "notification.cleanup",
        "user_notification",
        None,
        json!({"deleted_notifications": notifs, "deleted_events": events, "deleted_queue": queued}),
    )
    .await;
    Ok(Json(
        json!({"deleted_notifications": notifs, "deleted_events": events, "deleted_queue": queued, "cleaned_at": now, "policy": "已读>30天或任意>180天；投递日志保留30天"}),
    ))
}

/// 通知定时任务（每 30 秒）：限频合并摘要、维护窗口结束汇总、每日 04:10（UTC+8）清理。
pub async fn notification_tick(state: &AppState) {
    let now = chrono::Utc::now();
    // 1) 渠道限频队列汇总：额度恢复（滚动 1 小时 <30 条且距上次摘要 ≥1 小时）后发送一条摘要（最多列出 50 条）。
    let channel_ids: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT notification_id FROM notification_rate_queue")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    for cid in channel_ids {
        let Some(ch) = sqlx::query("SELECT id, kind, name, config_json, secret_enc, min_severity FROM notifications WHERE id = ? AND enabled = 1 AND kind <> 'inapp'").bind(&cid).fetch_optional(&state.pool).await.ok().flatten() else { continue; };
        let cutoff =
            (now - chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let sent_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM notification_events WHERE notification_id = ? AND created_at >= ? AND status IN ('sent','failed')").bind(&cid).bind(&cutoff).fetch_one(&state.pool).await.unwrap_or(0);
        if sent_count >= 30 {
            continue;
        }
        let recent_digest: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM notification_events WHERE notification_id = ? AND title = '通知限频合并摘要' AND created_at >= ?").bind(&cid).bind(&cutoff).fetch_one(&state.pool).await.unwrap_or(0);
        if recent_digest > 0 {
            continue;
        }
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(1) FROM notification_rate_queue WHERE notification_id = ?",
        )
        .bind(&cid)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
        if total == 0 {
            continue;
        }
        let rows = sqlx::query("SELECT severity, title FROM notification_rate_queue WHERE notification_id = ? ORDER BY created_at ASC LIMIT 50").bind(&cid).fetch_all(&state.pool).await.unwrap_or_default();
        let mut body = format!(
            "过去 1 小时渠道「{}」同级别通知超过每小时 30 条上限，共合并 {total} 条，以下列出前 {} 条：\n",
            row_str(&ch, "name"),
            rows.len()
        );
        for (i, r) in rows.iter().enumerate() {
            body.push_str(&format!(
                "{}. [{}] {}\n",
                i + 1,
                row_str(r, "severity"),
                row_str(r, "title")
            ));
        }
        if let Ok(_) = send_notification_row(state, &ch, "warning", "通知限频合并摘要", &body).await
        {
            let _ = sqlx::query("DELETE FROM notification_rate_queue WHERE notification_id = ?")
                .bind(&cid)
                .execute(&state.pool)
                .await;
        }
    }
    // 2) 维护窗口结束汇总：列出被静音告警（最多 50 条）并发送汇总通知（站内 + 外部渠道）。
    if let Ok(windows) = load_maintenance_windows(state, "notification-tick").await {
        let summarized = summarized_windows(state).await;
        for w in windows {
            let id = w["id"].as_str().unwrap_or("").to_string();
            if id.is_empty() || !w["cancelled_at"].is_null() || summarized.iter().any(|x| x == &id)
            {
                continue;
            }
            let Some(end) = w["end_at"]
                .as_str()
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            else {
                continue;
            };
            if end.with_timezone(&chrono::Utc) > now {
                continue;
            }
            let win_name = w["name"].as_str().unwrap_or("维护窗口").to_string();
            let total: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM (SELECT 1 FROM user_notifications WHERE muted_by_maintenance = ? GROUP BY severity, category, title, body)").bind(&id).fetch_one(&state.pool).await.unwrap_or(0);
            if total > 0 {
                let rows = sqlx::query("SELECT severity, category, title, MIN(created_at) AS first_at FROM user_notifications WHERE muted_by_maintenance = ? GROUP BY severity, category, title ORDER BY first_at DESC LIMIT 50").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
                let mut detail = format!(
                    "维护窗口「{win_name}」已结束，静音期间共抑制 {total} 条告警通知（以下列出前 {} 条）：\n",
                    rows.len()
                );
                for (i, r) in rows.iter().enumerate() {
                    detail.push_str(&format!(
                        "{}. [{}][{}] {}\n",
                        i + 1,
                        row_str(r, "severity"),
                        row_str(r, "category"),
                        row_str(r, "title")
                    ));
                }
                let title = format!("维护窗口已结束：{win_name}（静音告警汇总）");
                let now_s = iso_now();
                let users: Vec<String> =
                    sqlx::query_scalar("SELECT id FROM users WHERE status = 'active'")
                        .fetch_all(&state.pool)
                        .await
                        .unwrap_or_default();
                for uid in users {
                    let _ = sqlx::query("INSERT INTO user_notifications (id, user_id, severity, category, title, body, resource_type, resource_id, state, created_at) VALUES (?, ?, 'info', 'system', ?, ?, 'maintenance_window', ?, 'unread', ?)")
                        .bind(new_id()).bind(&uid).bind(&title).bind(&detail).bind(&id).bind(&now_s).execute(&state.pool).await;
                }
                let channels = sqlx::query("SELECT id, kind, name, config_json, secret_enc, min_severity FROM notifications WHERE enabled = 1 AND kind <> 'inapp'").fetch_all(&state.pool).await.unwrap_or_default();
                for ch in channels {
                    if severity_rank("warning") < severity_rank(&row_str(&ch, "min_severity")) {
                        continue;
                    }
                    let cid = row_str(&ch, "id");
                    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(1))
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                    let sent_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM notification_events WHERE notification_id = ? AND created_at >= ? AND status IN ('sent','failed')").bind(&cid).bind(&cutoff).fetch_one(&state.pool).await.unwrap_or(0);
                    if sent_count >= 30 {
                        continue;
                    }
                    let _ = send_notification_row(state, &ch, "info", &title, &detail).await;
                }
            }
            mark_window_summarized(state, &id).await;
        }
    }
    // 3) 每日 04:10（Asia/Shanghai）自动清理；按日期记录避免重复执行。
    let local = now.with_timezone(&chrono::FixedOffset::east_opt(8 * 3600).unwrap());
    let (hour, minute) = (
        chrono::Timelike::hour(&local),
        chrono::Timelike::minute(&local),
    );
    if hour == 4 && minute >= 10 {
        let today = local.format("%Y-%m-%d").to_string();
        if get_setting(state, "notifications_cleanup_date")
            .await
            .as_deref()
            != Some(today.as_str())
        {
            let (n1, n2, n3) = notification_cleanup_counts(state).await;
            let _ = set_setting(state, "notifications_cleanup_date", &today).await;
            tracing::info!(
                notifications = n1,
                events = n2,
                queued = n3,
                "daily notification cleanup finished"
            );
        }
    }
}
