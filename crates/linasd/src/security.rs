use std::{
    collections::HashMap,
    io::Write as _,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    crypto::{random_token, sha256},
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson,
        audit_action,
        bad_cmd_error,
        iso_now,
        new_id,
        priv_docker_exec,
        priv_exec,
        priv_virsh_exec,
        priv_write_file,
        require_cap,
        row_opt_str,
        row_str,
        valid_name,
    },
    request_id::RequestId,
};

type HmacSha256 = Hmac<Sha256>;

static DIAG_BUSY: AtomicBool = AtomicBool::new(false);
pub static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
pub fn is_shutting_down() -> bool {
    SHUTTING_DOWN.load(Ordering::SeqCst)
}
struct DiagBusyGuard;
impl Drop for DiagBusyGuard {
    fn drop(&mut self) {
        DIAG_BUSY.store(false, Ordering::SeqCst);
    }
}

fn diag_redact_checked(text: &str, trace: &str) -> ApiResult<String> {
    let redacted = redact_diagnostic_text(text);
    if redacted.contains("PRIVATE KEY-----")
        || redacted.to_ascii_lowercase().contains("password=secret")
    {
        return Err(ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-DIAG-SANITIZE",
            "敏感内容清洗失败",
            "诊断包检测到未脱敏的密钥或密码，已中止生成",
        ));
    }
    Ok(redacted)
}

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

// ---------- API tokens ----------

pub async fn list_tokens(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "account.self")?;
    let rows = sqlx::query("SELECT id, user_id, name, scopes_json, expires_at, last_used_at, revoked_at, created_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let now = Utc::now();
    let items: Vec<Value> = rows.into_iter().map(|r| {
        let revoked = row_opt_str(&r, "revoked_at").is_some();
        let expired = row_opt_str(&r, "expires_at").and_then(|e| DateTime::parse_from_rfc3339(&e).ok()).is_some_and(|d| d.with_timezone(&Utc) <= now);
        json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "scopes": serde_json::from_str::<Value>(&row_str(&r, "scopes_json")).unwrap_or(json!([])),
            "expires_at": row_opt_str(&r, "expires_at"), "last_used_at": row_opt_str(&r, "last_used_at"), "revoked_at": row_opt_str(&r, "revoked_at"),
            "created_at": row_str(&r, "created_at"), "active": !revoked && !expired})
    }).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenReq {
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

pub async fn create_token(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<TokenReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "account.self")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "令牌名称不合法"));
    }
    let allowed: Vec<&str> = ctx.capabilities.clone();
    let scopes: Vec<String> = if body.scopes.is_empty() {
        allowed.iter().map(|s| s.to_string()).collect()
    } else {
        body.scopes.clone()
    };
    for s in &scopes {
        if !allowed.contains(&s.as_str()) {
            return Err(ApiError::field(
                trace,
                "scopes",
                format!("作用域 {s} 超出当前账户权限"),
            ));
        }
    }
    // 认证策略中的 API 令牌开关、最大有效期与永不过期开关必须真实生效。
    let policy = crate::policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        internal(trace)
    })?;
    if !policy.api_token_enabled {
        return Err(ApiError::new(
            trace,
            StatusCode::FORBIDDEN,
            "LINAS-TOKEN-DISABLED",
            "API 令牌已禁用",
            "管理员已在认证策略中关闭 API 令牌",
        ));
    }
    match &body.expires_at {
        None => {
            if !policy.api_token_allow_never_expire {
                return Err(ApiError::field(
                    trace,
                    "expires_at",
                    "当前安全策略要求 API 令牌设置过期时间",
                ));
            }
        }
        Some(exp) => {
            let at = DateTime::parse_from_rfc3339(exp)
                .map_err(|_| {
                    ApiError::field(trace, "expires_at", "expires_at 必须是 RFC3339 时间")
                })?
                .with_timezone(&Utc);
            if at <= Utc::now() {
                return Err(ApiError::field(
                    trace,
                    "expires_at",
                    "expires_at 必须是未来时间",
                ));
            }
            let max_days = policy.api_token_max_validity_days.max(1);
            if at > Utc::now() + ChronoDuration::days(max_days) {
                return Err(ApiError::field(
                    trace,
                    "expires_at",
                    format!("令牌有效期不能超过 {max_days} 天"),
                ));
            }
        }
    }
    let raw = format!("linas_pat_{}", random_token(32));
    let hash = sha256(raw.as_bytes());
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO api_tokens (id, user_id, name, token_hash, scopes_json, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&ctx.user.id).bind(&body.name).bind(&hash[..]).bind(json!(scopes).to_string()).bind(&body.expires_at).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.token.create",
        "api_token",
        Some(&id),
        json!({"name": body.name, "scopes": scopes}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "token": raw, "scopes": scopes, "expires_at": body.expires_at, "note": "令牌仅显示一次，请立即保存"}),
        ),
    ))
}

pub async fn revoke_token(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "account.self")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE api_tokens SET revoked_at = ?, updated_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL").bind(&now).bind(&now).bind(&id).bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "API 令牌"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.token.revoke",
        "api_token",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"revoked": true, "id": id})))
}

// ---------- SSH ----------

async fn sshd_state(state: &AppState, trace: &str) -> Value {
    let active = priv_exec(
        state,
        "systemctl",
        &["is-active".into(), "ssh".into()],
        None,
        trace,
    )
    .await
    .ok()
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|| "unknown".into());
    let conf = std::fs::read_to_string("/etc/ssh/sshd_config.d/linas.conf").unwrap_or_default();
    let mut port = 22u16;
    let mut password_authentication = false;
    for line in conf.lines() {
        if let Some(v) = line.strip_prefix("Port ") {
            if let Ok(p) = v.trim().parse::<u16>() {
                port = p;
            }
        }
        if let Some(v) = line.strip_prefix("PasswordAuthentication ") {
            password_authentication = v.trim().eq_ignore_ascii_case("yes");
        }
    }
    json!({"enabled": active == "active", "service_state": active, "port": port, "password_authentication": password_authentication, "config_path": "/etc/ssh/sshd_config.d/linas.conf"})
}

pub async fn ssh_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    Ok(Json(sshd_state(&state, trace).await))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshReq {
    pub enabled: bool,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub password_authentication: bool,
}
fn default_port() -> u16 {
    22
}

pub async fn ssh_configure(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SshReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    if body.port == 0 {
        return Err(ApiError::field(trace, "port", "端口必须为 1–65535"));
    }
    let (http_port, https_port) = crate::network::management_ports();
    if body.port == 8443
        || body.port == http_port
        || body.port == https_port
        || crate::network::MEDIA_APP_PORTS.contains(&body.port)
    {
        return Err(ApiError::field(trace, "port", "端口与系统服务冲突"));
    }
    let previous = std::fs::read_to_string("/etc/ssh/sshd_config.d/linas.conf").ok();
    let content = format!(
        "# Managed by LINAS. Do not edit.\nPort {}\nPermitRootLogin no\nPubkeyAuthentication yes\nPasswordAuthentication {}\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding no\nMaxAuthTries 5\n",
        body.port,
        if body.password_authentication {
            "yes"
        } else {
            "no"
        }
    );
    priv_write_file(
        &state,
        "/etc/ssh/sshd_config.d/linas.conf",
        &content,
        0o644,
        trace,
    )
    .await?;
    crate::nas_common::ensure_sshd_runtime(&state, trace).await?;
    let check = priv_exec(&state, "sshd", &["-t".into()], None, trace).await?;
    if !check.ok {
        if let Some(old) = previous {
            let _ = priv_write_file(
                &state,
                "/etc/ssh/sshd_config.d/linas.conf",
                &old,
                0o644,
                trace,
            )
            .await;
        }
        return Err(bad_cmd_error(trace, "校验 SSH 配置", &check));
    }
    let action = if body.enabled { "enable" } else { "disable" };
    let out = priv_exec(
        &state,
        "systemctl",
        &[action.into(), "--now".into(), "ssh".into()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "应用 SSH 服务状态", &out));
    }
    if body.enabled {
        let _ = priv_exec(
            &state,
            "systemctl",
            &["restart".into(), "ssh".into()],
            None,
            trace,
        )
        .await;
    }
    audit_action(&state, &headers, &ctx, "security.ssh.configure", "security", Some("ssh"), json!({"enabled": body.enabled, "port": body.port, "password_authentication": body.password_authentication})).await;
    Ok(Json(sshd_state(&state, trace).await))
}

// ---------- Audit ----------

pub async fn list_audit(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let mut sql = String::from(
        "SELECT e.id, e.ts, e.actor_type, e.actor_id, u.username AS actor_username, e.source_ip, e.user_agent, e.action, e.resource_type, e.resource_id, e.outcome, e.reason, e.metadata FROM audit_events e LEFT JOIN users u ON u.id = e.actor_id WHERE 1=1",
    );
    let mut binds: Vec<String> = Vec::new();
    if let Some(a) = q.get("action").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.action LIKE ?");
        binds.push(format!("%{a}%"));
    }
    if let Some(o) = q.get("outcome").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.outcome = ?");
        binds.push(o.clone());
    }
    if let Some(rt) = q.get("resource_type").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.resource_type = ?");
        binds.push(rt.clone());
    }
    sql.push_str(" ORDER BY e.rowid DESC LIMIT ?");
    let mut query = sqlx::query(&sql);
    for b in &binds {
        query = query.bind(b);
    }
    let rows = query
        .bind(limit)
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "ts": row_str(&r, "ts"), "actor_type": row_str(&r, "actor_type"), "actor_id": row_opt_str(&r, "actor_id"), "actor_username": row_opt_str(&r, "actor_username"), "source_ip": row_opt_str(&r, "source_ip"), "user_agent": row_opt_str(&r, "user_agent"), "action": row_str(&r, "action"), "resource_type": row_str(&r, "resource_type"), "resource_id": row_opt_str(&r, "resource_id"), "outcome": row_str(&r, "outcome"), "reason": row_opt_str(&r, "reason"), "metadata": serde_json::from_str::<Value>(&row_str(&r, "metadata")).unwrap_or(Value::Null)})).collect();
    Ok(Json(json!({"items": items, "limit": limit})))
}

pub async fn verify_audit(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let key: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'security.audit_hmac_key'",
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let hmac_key = key
        .and_then(|raw| serde_json::from_str::<String>(&raw).ok())
        .unwrap_or_default();
    let rows = sqlx::query("SELECT id, ts, actor_type, COALESCE(actor_id, '') AS actor_id, COALESCE(source_ip, '') AS source_ip, COALESCE(user_agent, '') AS user_agent, action, resource_type, COALESCE(resource_id, '') AS resource_id, outcome, COALESCE(reason, '') AS reason, metadata, prev_hash, hash, hmac FROM audit_events ORDER BY rowid ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let chain_floor: Option<String> = sqlx::query_scalar::<_, String>(
        "SELECT value FROM system_settings WHERE key = 'security.audit_chain_floor'",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .and_then(|raw| serde_json::from_str::<String>(&raw).ok())
    .filter(|v| !v.is_empty());
    let chain_floor_active = chain_floor.is_some();
    let purged_rows_raw: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'security.audit_chain_floor_rows'",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let purged_count: i64 = purged_rows_raw
        .and_then(|raw| {
            serde_json::from_str::<i64>(&raw)
                .ok()
                .or_else(|| raw.parse().ok())
        })
        .unwrap_or(0)
        .max(0);
    let mut prev = chain_floor.unwrap_or_else(|| "0".repeat(64));
    let mut checked = 0usize;
    let mut first_bad: Option<String> = None;
    let mut bad_kind = "none".to_string();
    for r in &rows {
        let id = row_str(r, "id");
        let ts = row_str(r, "ts");
        let metadata = row_str(r, "metadata");
        let canonical = [
            prev.clone(),
            id.clone(),
            ts.clone(),
            row_str(r, "actor_type"),
            row_str(r, "actor_id"),
            row_str(r, "source_ip"),
            row_str(r, "user_agent"),
            row_str(r, "action"),
            row_str(r, "resource_type"),
            row_str(r, "resource_id"),
            row_str(r, "outcome"),
            row_str(r, "reason"),
            metadata.clone(),
        ]
        .join("\u{1f}");
        let computed = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        if row_str(r, "prev_hash") != prev || row_str(r, "hash") != computed {
            first_bad = Some(id);
            bad_kind = "chain".into();
            break;
        }
        let stored_hmac = row_str(r, "hmac");
        // 迁移前的历史事件 hmac 为空，仅做哈希链校验；迁移后事件必须带 HMAC 且密钥存在。
        if !stored_hmac.is_empty() {
            if hmac_key.is_empty() {
                first_bad = Some(id);
                bad_kind = "missing_key".into();
                break;
            }
            let mut mac =
                HmacSha256::new_from_slice(hmac_key.as_bytes()).map_err(|_| internal(trace))?;
            mac.update(computed.as_bytes());
            let expect = format!("{:x}", mac.finalize().into_bytes());
            if stored_hmac != expect {
                first_bad = Some(id);
                bad_kind = "hmac".into();
                break;
            }
        }
        prev = row_str(r, "hash");
        checked += 1;
    }
    let anchor = sqlx::query("SELECT head_hash, row_count, ts, anchor_path FROM audit_anchors ORDER BY rowid DESC LIMIT 1").fetch_optional(&state.pool).await.ok().flatten();
    // row_count 为逻辑链累计绝对序号（含已清理前缀）；按绝对位置核对锚点哈希，能同时发现尾部截断与前缀篡改。
    let anchor_matches = anchor.as_ref().map(|a| {
        let n: i64 = a.try_get("row_count").unwrap_or(0);
        let head = row_str(a, "head_hash");
        if n <= 0 || head.is_empty() {
            return false;
        }
        if n <= purged_count {
            return chain_floor_active;
        }
        let rel = (n - purged_count) as usize;
        if rel == 0 || rel > rows.len() {
            return false;
        }
        row_str(&rows[rel - 1], "hash") == head
    });
    if first_bad.is_none() && anchor_matches == Some(false) {
        first_bad = anchor
            .as_ref()
            .map(|a| row_str(a, "head_hash"))
            .filter(|v| !v.is_empty());
        bad_kind = "anchor".into();
    }
    Ok(Json(
        json!({"valid": first_bad.is_none(), "checked": checked, "total": rows.len(), "purged_count": purged_count, "first_bad_id": first_bad, "first_bad_kind": bad_kind, "head_hash": prev, "hmac_enabled": !hmac_key.is_empty(), "anchor": anchor.as_ref().map(|a| json!({"head_hash": row_str(a, "head_hash"), "row_count": a.try_get::<i64,_>("row_count").unwrap_or(0), "ts": row_str(a,"ts"), "path": row_str(a,"anchor_path"), "matches": anchor_matches.unwrap_or(false)}))}),
    ))
}

fn parse_cert_not_after(raw: &str) -> Option<DateTime<Utc>> {
    let raw = raw.trim();
    if let Ok(v) = DateTime::parse_from_rfc3339(raw) {
        return Some(v.with_timezone(&Utc));
    }
    // OpenSSL `-enddate` 输出形如 `Dec 23 12:00:00 2026 GMT`，日期为个位数时存在额外空格，先归一化。
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() >= 4 {
        let normalized = format!("{} {:0>2} {} {}", parts[0], parts[1], parts[2], parts[3]);
        if let Ok(v) = chrono::NaiveDateTime::parse_from_str(&normalized, "%b %d %H:%M:%S %Y") {
            return Some(v.and_utc());
        }
    }
    None
}

// ---------- Security overview ----------

pub async fn security_overview(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let ssh = sshd_state(&state, trace).await;
    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM sessions WHERE state = 'active' AND expires_at > ?",
    )
    .bind(iso_now())
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let active_tokens: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)").bind(iso_now()).fetch_one(&state.pool).await.unwrap_or(0);
    let users_total: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE status = 'active'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let users_mfa: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM users WHERE status = 'active' AND mfa_methods != '[]'",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let failed_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM audit_events WHERE outcome = 'failure' AND ts > ?",
    )
    .bind(
        (Utc::now() - ChronoDuration::hours(24))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let firewall_on = std::path::Path::new("/etc/nftables.conf").exists();
    let nft_active = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "nftables.service".into()],
        None,
        trace,
    )
    .await
    .ok()
    .map(|o| o.stdout.trim() == "active")
    .unwrap_or(false);
    let cert = priv_exec(
        &state,
        "openssl",
        &[
            "x509".into(),
            "-in".into(),
            "/etc/nginx/tls/linas.crt".into(),
            "-noout".into(),
            "-enddate".into(),
            "-subject".into(),
        ],
        None,
        trace,
    )
    .await
    .ok()
    .filter(|o| o.ok);
    let cert_end = cert.as_ref().and_then(|o| {
        o.stdout
            .lines()
            .find_map(|l| l.strip_prefix("notAfter=").map(str::to_string))
    });
    let cert_days = cert_end
        .as_deref()
        .and_then(parse_cert_not_after)
        .map(|d| (d - Utc::now()).num_days());
    let mut checks = Vec::new();
    checks.push(json!({"id": "ssh", "title": "SSH 服务配置", "status": if ssh["enabled"].as_bool() == Some(true) && ssh["password_authentication"].as_bool() == Some(false) { "pass" } else if ssh["enabled"].as_bool() == Some(true) { "warn" } else { "info" }, "detail": if ssh["enabled"].as_bool() == Some(true) { format!("SSH 运行在端口 {}", ssh["port"]) } else { "SSH 未启用".to_string() }}));
    checks.push(json!({"id": "firewall", "title": "防火墙", "status": if nft_active { "pass" } else { "warn" }, "detail": if nft_active { "nftables 已启用" } else if firewall_on { "已生成规则但服务未运行" } else { "尚未应用防火墙规则" }}));
    checks.push(json!({"id": "mfa", "title": "MFA 覆盖率", "status": if users_total > 0 && users_mfa == users_total { "pass" } else { "warn" }, "detail": format!("{users_mfa}/{users_total} 个启用账户已配置 MFA")}));
    checks.push(json!({"id": "tls", "title": "TLS 证书", "status": match cert_days { Some(d) if d > 30 => "pass", Some(d) if d > 0 => "warn", Some(_) => "fail", None => "info" }, "detail": match cert_days { Some(d) => format!("证书剩余 {d} 天"), None => "无法读取证书有效期".into() }}));
    Ok(Json(
        json!({"summary": {"active_sessions": active_sessions, "active_api_tokens": active_tokens, "users_total": users_total, "users_mfa": users_mfa, "failed_24h": failed_24h},
        "ssh": ssh, "firewall": {"configured": firewall_on, "active": nft_active}, "certificate": {"not_after": cert_end, "days_remaining": cert_days}, "checks": checks}),
    ))
}

// ---------- Webhooks ----------

pub async fn list_webhooks(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let rows = sqlx::query("SELECT id, name, url, events_json, enabled, created_at FROM webhooks ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "url": row_str(&r, "url"), "events": serde_json::from_str::<Value>(&row_str(&r, "events_json")).unwrap_or(json!([])), "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0, "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

fn valid_webhook_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return false;
    };
    if url.len() > 2048 || rest.is_empty() || url.contains(['\n', '\r', ' ', '\t']) {
        return false;
    }
    let host = rest
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    host == "localhost"
        || host == "127.0.0.1"
        || (!host.starts_with("169.254.") && host != "metadata.google.internal" && !host.is_empty())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookReq {
    pub name: String,
    pub url: String,
    pub secret: String,
    #[serde(default = "default_events")]
    pub events: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_events() -> Vec<String> {
    vec![
        "alert.created".into(),
        "backup.failed".into(),
        "security.login_failed".into(),
    ]
}
fn default_true() -> bool {
    true
}

pub async fn create_webhook(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<WebhookReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "Webhook 名称不合法"));
    }
    if !valid_webhook_url(&body.url) {
        return Err(ApiError::field(
            trace,
            "url",
            "URL 必须是 http/https 且不能指向云元数据地址",
        ));
    }
    if body.secret.len() < 8 || body.secret.len() > 256 {
        return Err(ApiError::field(trace, "secret", "签名密钥长度必须为 8–256"));
    }
    let enc = state
        .master_key
        .seal(body.secret.as_bytes())
        .map_err(|_| internal(trace))?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO webhooks (id, name, url, secret_enc, events_json, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.url).bind(&enc).bind(json!(body.events).to_string()).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.webhook.create",
        "webhook",
        Some(&id),
        json!({"name": body.name, "url": body.url}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "url": body.url, "events": body.events, "enabled": body.enabled}),
        ),
    ))
}

pub async fn delete_webhook(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let res = sqlx::query("DELETE FROM webhooks WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "Webhook"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.webhook.delete",
        "webhook",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn test_webhook(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let row = sqlx::query("SELECT url, secret_enc FROM webhooks WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "Webhook"))?;
    let url = row_str(&row, "url");
    let secret = state
        .master_key
        .open(&row_str(&row, "secret_enc"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| internal(trace))?;
    let payload = json!({"event": "test", "timestamp": iso_now(), "message": "LINAS webhook test"})
        .to_string();
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| internal(trace))?;
    mac.update(payload.as_bytes());
    let signature = format!("sha256={}", hex(&mac.finalize().into_bytes()));
    let out = priv_exec(
        &state,
        "curl",
        &[
            "-sS".into(),
            "-o".into(),
            "/dev/null".into(),
            "-w".into(),
            "%{http_code}".into(),
            "--max-time".into(),
            "10".into(),
            "-X".into(),
            "POST".into(),
            "-H".into(),
            "Content-Type: application/json".into(),
            "-H".into(),
            format!("X-Linas-Signature: {signature}"),
            "-d".into(),
            payload,
            url.clone(),
        ],
        None,
        trace,
    )
    .await?;
    let status: u16 = out.stdout.trim().parse().unwrap_or(0);
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.webhook.test",
        "webhook",
        Some(&id),
        json!({"http_status": status}),
    )
    .await;
    Ok(Json(
        json!({"ok": out.ok && (200..300).contains(&status), "http_status": status, "stderr": out.stderr.trim()}),
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- Scheduled tasks ----------

pub(crate) fn valid_cron(expr: &str) -> bool {
    crate::cron::valid_cron(expr)
}

pub(crate) fn cron_matches(expr: &str, now: DateTime<Utc>) -> bool {
    crate::cron::cron_matches(expr, now)
}

pub async fn list_tasks(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, schedule, action, payload_json, enabled, last_run_at, last_status, created_at FROM scheduled_tasks ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "schedule": row_str(&r, "schedule"), "action": row_str(&r, "action"), "payload": serde_json::from_str::<Value>(&row_str(&r, "payload_json")).unwrap_or(json!({})), "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0, "last_run_at": row_opt_str(&r, "last_run_at"), "last_status": row_opt_str(&r, "last_status"), "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReq {
    pub name: String,
    pub schedule: String,
    pub action: String,
    #[serde(default)]
    pub payload: Value,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn create_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<TaskReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "任务名称不合法"));
    }
    if !valid_cron(&body.schedule) {
        return Err(ApiError::field(
            trace,
            "schedule",
            "Cron 表达式必须为 5 段（分 时 日 月 周）",
        ));
    }
    if !matches!(body.action.as_str(), "backup_job" | "snapshot" | "scrub") {
        return Err(ApiError::field(
            trace,
            "action",
            "action 允许 backup_job、snapshot、scrub",
        ));
    }
    match body.action.as_str() {
        "backup_job" => {
            let id = body.payload["job_id"].as_str().unwrap_or("");
            let exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM backup_jobs WHERE id = ?")
                    .bind(id)
                    .fetch_optional(&state.pool)
                    .await
                    .unwrap_or(None);
            if exists.is_none() {
                return Err(ApiError::field(
                    trace,
                    "payload",
                    "job_id 对应的备份任务不存在",
                ));
            }
        }
        "snapshot" => {
            let ds = body.payload["dataset_id"].as_str().unwrap_or("");
            let name = body.payload["name"].as_str().unwrap_or("");
            let exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM storage_datasets WHERE id = ?")
                    .bind(ds)
                    .fetch_optional(&state.pool)
                    .await
                    .unwrap_or(None);
            if exists.is_none() {
                return Err(ApiError::field(
                    trace,
                    "payload",
                    "dataset_id 对应的数据集不存在",
                ));
            }
            if !valid_name(name, 80) {
                return Err(ApiError::field(trace, "payload", "快照名称不合法"));
            }
        }
        "scrub" => {
            let pool = body.payload["pool"].as_str().unwrap_or("");
            if !pool.is_empty() {
                let exists: Option<String> =
                    sqlx::query_scalar("SELECT id FROM storage_pools WHERE name = ? OR id = ?")
                        .bind(pool)
                        .bind(pool)
                        .fetch_optional(&state.pool)
                        .await
                        .unwrap_or(None);
                if exists.is_none() {
                    return Err(ApiError::field(trace, "payload", "存储池不存在"));
                }
            }
        }
        _ => {}
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO scheduled_tasks (id, name, schedule, action, payload_json, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(body.schedule.split_whitespace().collect::<Vec<_>>().join(" ")).bind(&body.action).bind(if body.payload.is_null() { "{}".to_string() } else { body.payload.to_string() }).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.create",
        "scheduled_task",
        Some(&id),
        json!({"name": body.name, "schedule": body.schedule, "action": body.action}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name})),
    ))
}

pub async fn delete_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let res = sqlx::query("DELETE FROM scheduled_tasks WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "定时任务"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.delete",
        "scheduled_task",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn run_manual_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let row = sqlx::query("SELECT action, payload_json FROM scheduled_tasks WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "定时任务"))?;
    let result = execute_task(
        &state,
        &row_str(&row, "action"),
        &serde_json::from_str::<Value>(&row_str(&row, "payload_json"))
            .unwrap_or_else(|_| json!({})),
    )
    .await;
    let now = iso_now();
    let _ = sqlx::query(
        "UPDATE scheduled_tasks SET last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&now)
    .bind(if result.is_ok() { "success" } else { "failed" })
    .bind(&now)
    .bind(&id)
    .execute(&state.pool)
    .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.run",
        "scheduled_task",
        Some(&id),
        json!({}),
    )
    .await;
    match result {
        Ok(v) => Ok(Json(json!({"run": true, "result": v}))),
        Err(e) => Err(e),
    }
}

async fn execute_task(state: &AppState, action: &str, payload: &Value) -> ApiResult<Value> {
    let trace = "scheduler";
    match action {
        "backup_job" => {
            let job_id = payload["job_id"].as_str().unwrap_or("");
            let running: i64 = sqlx::query_scalar(
                "SELECT COUNT(1) FROM backup_runs WHERE job_id = ? AND status = 'running'",
            )
            .bind(job_id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
            if running > 0 {
                return Err(ApiError::conflict(trace, "备份任务正在运行"));
            }
            let now = iso_now();
            let run_id = new_id();
            sqlx::query("INSERT INTO backup_runs (id, job_id, status, started_at, created_at, updated_at) VALUES (?, ?, 'running', ?, ?, ?)").bind(&run_id).bind(job_id).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
            crate::task_queue::enqueue(
                state,
                "backup_run",
                json!({"job_id": job_id, "run_id": run_id}),
                1,
                false,
            )
            .await
            .map_err(|error| {
                ApiError::new(
                    trace,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "LINAS-TASK-ENQUEUE",
                    "任务入队失败",
                    error,
                )
            })?;
            Ok(json!({"run_id": run_id}))
        }
        "snapshot" => {
            let ds = payload["dataset_id"].as_str().unwrap_or("");
            let name = payload["name"].as_str().unwrap_or("");
            if name.is_empty()
                || name.len() > 128
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return Err(ApiError::field(
                    trace,
                    "name",
                    "快照名称只能包含字母、数字、点、下划线和连字符",
                ));
            }
            let row = sqlx::query("SELECT d.pool_id, d.name, p.fs_type FROM storage_datasets d LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?").bind(ds).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "数据集"))?;
            if !row_opt_str(&row, "fs_type")
                .map(|f| f == "zfs")
                .unwrap_or(true)
            {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-DS-UNSUPPORTED",
                    "该数据集不支持快照",
                    "仅 ZFS 数据集支持原生快照",
                ));
            }
            let full = format!(
                "{}/{}@{name}",
                row_str(&row, "pool_id"),
                row_str(&row, "name")
            );
            let out = priv_exec(
                state,
                "zfs",
                &["snapshot".into(), full.clone()],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "创建快照", &out));
            }
            let now = iso_now();
            let _ = sqlx::query("INSERT OR IGNORE INTO storage_snapshots (id, dataset_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)").bind(new_id()).bind(ds).bind(name).bind(&now).bind(&now).execute(&state.pool).await;
            Ok(json!({"snapshot": full}))
        }
        "scrub" => {
            let pool = payload["pool"].as_str().unwrap_or("");
            if pool.is_empty() {
                let pools: Vec<String> = sqlx::query_scalar(
                    "SELECT name FROM storage_pools WHERE COALESCE(fs_type, 'zfs') = 'zfs'",
                )
                .fetch_all(&state.pool)
                .await
                .map_err(|_| internal(trace))?;
                let mut started = Vec::new();
                let mut failed = Vec::new();
                for name in pools {
                    match priv_exec(state, "zpool", &["scrub".into(), name.clone()], None, trace).await {
                        Ok(out) if out.ok => started.push(name),
                        Ok(out) => failed.push(format!("{name}: {}", out.stderr.trim())),
                        Err(e) => failed.push(format!("{name}: {}", e.detail)),
                    }
                }
                if started.is_empty() && !failed.is_empty() {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "LINAS-TASK-SCRUB",
                        "全池 scrub 均失败",
                        failed.join("; ").chars().take(500).collect::<String>(),
                    ));
                }
                return Ok(json!({"pools": started, "failed": failed, "scrub": "started"}));
            }
            let name: Option<String> =
                sqlx::query_scalar("SELECT name FROM storage_pools WHERE name = ? OR id = ?")
                    .bind(pool)
                    .bind(pool)
                    .fetch_optional(&state.pool)
                    .await
                    .map_err(|_| internal(trace))?;
            let name = name.ok_or_else(|| nf(trace, "存储池"))?;
            let out =
                priv_exec(state, "zpool", &["scrub".into(), name.clone()], None, trace).await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "启动 scrub", &out));
            }
            Ok(json!({"pool": name, "scrub": "started"}))
        }
        _ => Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-TASK-001",
            "未知任务动作",
            "不支持的任务 action",
        )),
    }
}

pub async fn scheduler_tick(state: &AppState) {
    let now = Utc::now();
    let minute_key = now.format("%Y-%m-%dT%H:%M").to_string();
    let rows = sqlx::query("SELECT id, schedule, action, payload_json, last_run_at FROM scheduled_tasks WHERE enabled = 1").fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        let schedule = row_str(&r, "schedule");
        if row_opt_str(&r, "last_run_at").is_some_and(|t| t.starts_with(&minute_key)) {
            continue;
        }
        if !cron_matches(&schedule, now) {
            continue;
        }
        let payload: Value =
            serde_json::from_str(&row_str(&r, "payload_json")).unwrap_or_else(|_| json!({}));
        let result = execute_task(state, &row_str(&r, "action"), &payload).await;
        let ts = iso_now();
        let _ = sqlx::query("UPDATE scheduled_tasks SET last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?").bind(&ts).bind(if result.is_ok() { "success" } else { "failed" }).bind(&ts).bind(&id).execute(&state.pool).await;
    }
    let jobs = sqlx::query("SELECT j.id, j.schedule FROM backup_jobs j WHERE j.enabled = 1 AND j.schedule != '' AND NOT EXISTS (SELECT 1 FROM backup_runs r WHERE r.job_id = j.id AND r.status = 'running')").fetch_all(&state.pool).await.unwrap_or_default();
    for j in jobs {
        if cron_matches(&row_str(&j, "schedule"), now) {
            let job_id = row_str(&j, "id");
            let now_iso = iso_now();
            let run_id = new_id();
            if sqlx::query("INSERT INTO backup_runs (id, job_id, status, started_at, created_at, updated_at) VALUES (?, ?, 'running', ?, ?, ?)").bind(&run_id).bind(&job_id).bind(&now_iso).bind(&now_iso).bind(&now_iso).execute(&state.pool).await.is_ok() {
                if let Err(error) = crate::task_queue::enqueue(state, "backup_run", json!({"job_id": job_id, "run_id": run_id}), 0, false).await {
                    tracing::error!(job_id = %job_id, run_id = %run_id, error = %error, "enqueue scheduled backup failed");
                    let now = iso_now();
                    let _ = sqlx::query("UPDATE backup_runs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?").bind(error.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&run_id).execute(&state.pool).await;
                }
            }
        }
    }
}

pub async fn audit_anchor_tick(state: &AppState) {
    let head: Option<(String, i64)> = sqlx::query_as("SELECT hash, (SELECT COUNT(1) FROM audit_events) FROM audit_events ORDER BY rowid DESC LIMIT 1").fetch_optional(&state.pool).await.ok().flatten();
    let purged_raw: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'security.audit_chain_floor_rows'",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let purged: i64 = purged_raw
        .and_then(|raw| {
            serde_json::from_str::<i64>(&raw)
                .ok()
                .or_else(|| raw.parse().ok())
        })
        .unwrap_or(0)
        .max(0);
    let (head_hash, remaining) = match head {
        Some((h, c)) => (h, c),
        None => {
            let floor: Option<String> = sqlx::query_scalar(
                "SELECT value FROM system_settings WHERE key = 'security.audit_chain_floor'",
            )
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
            let Some(floor_hash) = floor
                .and_then(|raw| serde_json::from_str::<String>(&raw).ok())
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            (floor_hash, 0)
        }
    };
    let count = purged + remaining;
    let last: Option<(String, i64)> = sqlx::query_as(
        "SELECT head_hash, row_count FROM audit_anchors ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    if last
        .as_ref()
        .is_some_and(|(h, n)| h == &head_hash && *n == count)
    {
        return;
    }
    let now = iso_now();
    let path = state.config.data_dir.join("audit-head.anchor");
    let body = format!(
        "{{\"head_hash\":\"{head_hash}\",\"row_count\":{count},\"purged_count\":{purged},\"ts\":\"{now}\"}}\n"
    );
    // 临时文件 + rename 原子替换外部锚点文件，避免外部审计进程读到半写 JSON。
    let tmp_path = state.config.data_dir.join("audit-head.anchor.tmp");
    let written = std::fs::create_dir_all(state.config.data_dir.as_path())
        .and_then(|_| std::fs::write(&tmp_path, body))
        .and_then(|_| std::fs::rename(&tmp_path, &path))
        .is_ok();
    let id = new_id();
    if let Err(error) = sqlx::query("INSERT INTO audit_anchors (id, ts, row_count, head_hash, anchor_path, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&now).bind(count).bind(&head_hash).bind(if written { path.to_string_lossy().to_string() } else { String::new() }).bind(&now)
        .execute(&state.pool).await
    {
        tracing::warn!(%error, "写入审计锚点记录失败");
    }
}

/// 独立周期任务：MissedTickBehavior::Delay 防止追补风暴，超时取消本任务而不阻塞其他域。
fn spawn_periodic<F, Fut>(
    state: &AppState,
    name: &'static str,
    interval_secs: u64,
    tick_timeout_secs: u64,
    f: F,
) where
    F: Fn(AppState) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let st = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if tokio::time::timeout(
                std::time::Duration::from_secs(tick_timeout_secs),
                f(st.clone()),
            )
            .await
            .is_err()
            {
                tracing::warn!(
                    task = name,
                    timeout_secs = tick_timeout_secs,
                    "background periodic task timed out"
                );
            }
        }
    });
}

pub async fn spawn_background(state: AppState) {
    // UPS/SMART 硬件保护交由独立系统守护承载；控制面只保留状态同步与配置下发。
    tokio::spawn({
        let st = state.clone();
        async move {
            if let Err(e) = crate::smart::ensure_smartd_daemon(&st).await {
                tracing::warn!(error = %e.detail, "smartd independent daemon setup failed");
            }
            crate::advanced::reconcile_nut_at_boot(&st).await;
        }
    });

    tokio::spawn({
        let st = state.clone();
        async move {
            crate::posix_sync::reconcile_all_posix(&st).await;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                crate::posix_sync::reconcile_all_posix(&st).await;
            }
        }
    });

    tokio::spawn(crate::apps::ensure_default_docker_data_root_loop(state.clone()));

    // 启动 15 秒后对明确标记为 auto 的加密数据集执行无人值守解锁；默认 prompt 仍需管理员手动输入恢复密码。
    tokio::spawn({
        let st = state.clone();
        async move {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            crate::storage_ext::auto_unlock_datasets(&st).await;
        }
    });

    spawn_periodic(&state, "cast", 2, 15, |st| async move {
        crate::p4::dlna_cast_tick(&st).await
    });
    spawn_periodic(&state, "fan", 5, 15, |st| async move {
        crate::p5::fans_policy_tick(&st).await
    });
    spawn_periodic(&state, "ups", 5, 30, |st| async move {
        crate::advanced::ups_tick(&st).await
    });
    spawn_periodic(&state, "smart-non-waking", 300, 180, |st| async move {
        crate::smart::smart_tick(&st).await
    });
    spawn_periodic(&state, "net-safety", 5, 20, |st| async move {
        crate::network::network_trial_tick(&st).await;
        crate::network_ext::network_change_tick(&st).await;
    });
    spawn_periodic(&state, "monitor-metrics", 30, 25, |st| async move {
        crate::monitor::collect_and_store(&st).await;
        crate::monitor::evaluate_edac_state(&st).await;
        crate::p5::metrics_retention_tick(&st).await;
    });
    spawn_periodic(&state, "incidents-notify", 15, 30, |st| async move {
        crate::incidents::incident_tick(&st).await;
        crate::ops_ext::notification_tick(&st).await;
    });
    spawn_periodic(&state, "scheduler", 30, 60, |st| async move {
        scheduler_tick(&st).await
    });
    spawn_periodic(&state, "ddns-acme", 30, 90, |st| async move {
        crate::ops_ext::tick_ddns(&st).await;
        crate::ops_ext::tick_acme(&st).await;
    });
    spawn_periodic(&state, "updates", 30, 120, |st| async move {
        crate::updates::tick(&st).await
    });
    spawn_periodic(&state, "cloud-sync", 30, 90, |st| async move {
        crate::advanced::sync_tick(&st).await;
        crate::client_sync::cloud_tick(&st).await;
        crate::client_sync::cleanup_pairings(&st).await;
    });
    spawn_periodic(&state, "snapshot-policy", 30, 90, |st| async move {
        crate::completion::snapshot_policy_tick(&st).await;
    });
    spawn_periodic(&state, "file-tasks", 30, 90, |st| async move {
        crate::completion::file_request_tick(&st).await;
        crate::p5::shell_tasks_tick(&st).await;
        crate::p5::install_schedules_tick(&st).await;
        crate::p5::offline_sync_tick(&st).await;
    });
    spawn_periodic(&state, "replication-verify", 30, 180, |st| async move {
        crate::replication::replication_tick(&st).await;
        crate::config_backup::verify_plans_tick(&st).await;
    });
    spawn_periodic(&state, "restore-safety", 15, 60, |st| async move {
        crate::config_backup::restore_guard_tick(&st).await;
        crate::backup::reconcile_interrupted_restores(&st).await;
        crate::storage::cleanup_expired_restore_snapshots(&st).await;
    });
    spawn_periodic(&state, "directory-sso", 30, 60, |st| async move {
        crate::directory::directory_tick(&st).await;
        crate::sso::cleanup_expired(&st).await;
    });
    spawn_periodic(&state, "storage-disks", 30, 90, |st| async move {
        crate::storage_ext::external_tick(&st).await;
        crate::storage::fs_pool_tick(&st).await;
        crate::advanced::disk_power_tick(&st).await;
    });
    spawn_periodic(&state, "fshealth", 30, 120, |st| async move {
        crate::fshealth::tick(&st).await
    });
    spawn_periodic(&state, "audit-maintenance", 60, 60, |st| async move {
        audit_anchor_tick(&st).await;
        crate::security_ext::audit_retention_tick(&st).await;
    });
    spawn_periodic(&state, "gpu", 15, 20, |st| async move {
        crate::gpu::gpu_tick(&st).await
    });
    spawn_periodic(&state, "resource-arc", 30, 30, |st| async move {
        crate::resource::arc_tick(&st).await;
        crate::bandwidth::ensure_applied(&st).await;
    });
    spawn_periodic(&state, "housekeeping", 60, 30, |st| async move {
        diagnostics_cleanup(&st).await;
        purge_old_tmp(&st);
    });
}

fn purge_old_tmp(state: &AppState) {
    let dir = state.config.data_dir.join("tmp");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file()
                && meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age.as_secs() > 3600)
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

// ---------- Logs, diagnostics, updates, power ----------

fn allowed_unit(unit: &str) -> bool {
    matches!(
        unit,
        "linasd"
            | "linasd-priv"
            | "nginx"
            | "chrony"
            | "smbd"
            | "nfs-server"
            | "docker"
            | "libvirtd"
            | "ssh"
            | "systemd-networkd"
            | "linas-tls-init"
            | "nftables"
            | "wg-quick@wg0"
            | "linas-webdav"
            | "smartmontools"
            | "nut-monitor"
            | "nut-server"
    )
}

pub async fn system_logs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let unit = q.get("unit").map(String::as_str).unwrap_or("linasd");
    if !allowed_unit(unit) {
        return Err(ApiError::field(trace, "unit", "不支持的日志来源"));
    }
    let lines = q
        .get("lines")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(200)
        .clamp(1, 2000);
    let out = priv_exec(
        &state,
        "journalctl",
        &[
            "-u".into(),
            unit.to_string(),
            "-n".into(),
            lines.to_string(),
            "--no-pager".into(),
            "-o".into(),
            "short-iso".into(),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "读取系统日志", &out));
    }
    Ok(Json(
        json!({"unit": unit, "lines": lines, "text": out.stdout.chars().take(500_000).collect::<String>()}),
    ))
}

/// Mask secrets and personal identifiers before logs leave the appliance.
pub fn redact_diagnostic_text(input: &str) -> String {
    input
        .lines()
        .map(redact_line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_line(line: &str) -> String {
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "access_token",
        "refresh_token",
        "token",
        "secret",
        "api_key",
        "apikey",
        "cookie",
        "set-cookie",
        "authorization",
        "private_key",
    ];
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < line.len() {
        let mut matched = None;
        for kw in KEYS {
            if lower[i..].starts_with(kw) {
                let prev_ok = i == 0 || !line.as_bytes()[i - 1].is_ascii_alphanumeric();
                if prev_ok {
                    matched = Some(*kw);
                    break;
                }
            }
        }
        let Some(kw) = matched else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        };
        let mut j = i + kw.len();
        while j < line.len() && (line.as_bytes()[j] == b' ' || line.as_bytes()[j] == b'\t') {
            j += 1;
        }
        if j >= line.len() || (line.as_bytes()[j] != b'=' && line.as_bytes()[j] != b':') {
            out.push_str(&line[i..i + kw.len()]);
            i += kw.len();
            continue;
        }
        j += 1;
        while j < line.len() && (line.as_bytes()[j] == b' ' || line.as_bytes()[j] == b'\t') {
            j += 1;
        }
        if j >= line.len() {
            out.push_str(&line[i..]);
            break;
        }
        let quote = matches!(line.as_bytes()[j], b'"' | b'\'');
        let value_start = if quote { j + 1 } else { j };
        let mut value_end = value_start;
        if matches!(kw, "authorization" | "cookie" | "set-cookie") && !quote {
            value_end = line.len();
        } else {
            while value_end < line.len() {
                let b = line.as_bytes()[value_end];
                if quote {
                    if b == line.as_bytes()[j] {
                        break;
                    }
                } else if b == b' '
                    || b == b'\t'
                    || b == b','
                    || b == b';'
                    || b == b'&'
                    || b == b'"'
                    || b == b'\''
                {
                    break;
                }
                value_end += 1;
            }
        }
        out.push_str(&line[i..value_start]);
        let vlen = value_end.saturating_sub(value_start);
        out.push_str(&"*".repeat(vlen.clamp(3, 24)));
        if quote && value_end < line.len() {
            out.push(line.as_bytes()[j] as char);
            value_end += 1;
        }
        i = value_end;
    }
    mask_identifiers(&out)
}

fn mask_identifiers(text: &str) -> String {
    let mut res = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let seg = &text[start..i];
            let len = i - start;
            if len == 11 && seg.starts_with('1') && (b'3'..=b'9').contains(&seg.as_bytes()[1]) {
                res.push_str(&seg[..3]);
                res.push_str("****");
                res.push_str(&seg[7..]);
            } else if len == 18
                && seg[..17].bytes().all(|b| b.is_ascii_digit())
                && (seg.as_bytes()[17].is_ascii_digit() || seg.ends_with('X') || seg.ends_with('x'))
            {
                res.push_str(&seg[..6]);
                res.push_str("********");
                res.push_str(&seg[14..]);
            } else {
                res.push_str(seg);
            }
        } else if bytes[i].is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'.'
                    || bytes[i] == b'_'
                    || bytes[i] == b'+'
                    || bytes[i] == b'-')
            {
                i += 1;
            }
            let tok = &text[start..i];
            if let Some(at) = tok.find('@') {
                if at > 0 && tok[at + 1..].contains('.') {
                    let local = &tok[..at];
                    let domain = &tok[at + 1..];
                    let first = local.chars().next().unwrap_or('*');
                    res.push(first);
                    res.push_str("***@");
                    res.push_str(domain);
                    continue;
                }
            }
            res.push_str(tok);
        } else {
            let ch = text[i..].chars().next().unwrap();
            res.push(ch);
            i += ch.len_utf8();
        }
    }
    res
}

pub async fn diagnostics_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    if DIAG_BUSY
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DIAG-BUSY",
            "诊断包正在生成",
            "已有诊断包生成任务运行中，请等待完成",
        ));
    }
    let _busy = DiagBusyGuard;
    diagnostics_cleanup(&state).await;
    let diag_dir = state.config.data_dir.join("diagnostics");
    std::fs::create_dir_all(&diag_dir).ok();
    let pkg_id = new_id();
    let path: PathBuf = diag_dir.join(format!("diagnostics-{pkg_id}.zip"));
    let metrics = tokio::task::spawn_blocking(crate::monitor::sample_metrics)
        .await
        .map_err(|_| internal(trace))?
        .to_json();
    let journal_raw = priv_exec(
        &state,
        "journalctl",
        &[
            "-p".into(),
            "err".into(),
            "--since".into(),
            "-7 days".into(),
            "-n".into(),
            "5000".into(),
            "--no-pager".into(),
            "-o".into(),
            "short-iso".into(),
        ],
        None,
        trace,
    )
    .await
    .map(|o| o.stdout)
    .unwrap_or_else(|_| "journal unavailable".into());
    let journal = diag_redact_checked(&journal_raw, trace)?;
    let cmd_text = |out: crate::nas_common::CmdOutput| format!("{}\n{}", out.stdout, out.stderr);
    let uname = priv_exec(&state, "uname", &["-a".into()], None, trace)
        .await
        .map(cmd_text)
        .unwrap_or_else(|_| "uname unavailable".into());
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("model name") || l.starts_with("processor"))
        .take(64)
        .collect::<Vec<_>>()
        .join("\n");
    let meminfo = std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .filter(|l| {
            l.starts_with("MemTotal") || l.starts_with("MemAvailable") || l.starts_with("SwapTotal")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let block = priv_exec(
        &state,
        "lsblk",
        &["-dno".into(), "NAME,MODEL,SIZE,ROTA,HOTPLUG,TRAN".into()],
        None,
        trace,
    )
    .await
    .map(cmd_text)
    .unwrap_or_default();
    let hardware = diag_redact_checked(&format!("{uname}\n{cpuinfo}\n{meminfo}\n{block}"), trace)?;
    let zpool_status = priv_exec(
        &state,
        "zpool",
        &["status".into(), "-P".into()],
        None,
        trace,
    )
    .await
    .map(cmd_text)
    .unwrap_or_default();
    let zpool_list = priv_exec(&state, "zpool", &["list".into(), "-Hp".into()], None, trace)
        .await
        .map(cmd_text)
        .unwrap_or_default();
    let zfs_list = sqlx::query("SELECT pool_id, name, readonly, encrypted, locked FROM storage_datasets ORDER BY pool_id, name").fetch_all(&state.pool).await.unwrap_or_default();
    let datasets = zfs_list
        .iter()
        .map(|r| {
            format!(
                "{}/{} readonly={} encrypted={} locked={}",
                row_str(r, "pool_id"),
                row_str(r, "name"),
                r.try_get::<i64, _>("readonly").unwrap_or(0),
                r.try_get::<i64, _>("encrypted").unwrap_or(0),
                r.try_get::<i64, _>("locked").unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let storage = diag_redact_checked(&format!("{zpool_status}\n{zpool_list}\n{datasets}"), trace)?;
    let ip_addr = priv_exec(&state, "ip", &["-br".into(), "addr".into()], None, trace)
        .await
        .map(cmd_text)
        .unwrap_or_default();
    let ip_route = priv_exec(&state, "ip", &["route".into(), "show".into()], None, trace)
        .await
        .map(cmd_text)
        .unwrap_or_default();
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let fw_count = priv_exec(
        &state,
        "nft",
        &["list".into(), "ruleset".into()],
        None,
        trace,
    )
    .await
    .map(|o| {
        format!(
            "nftables rules: {}",
            o.stdout.lines().filter(|l| l.contains("rule ")).count()
        )
    })
    .unwrap_or_else(|_| "nftables unavailable".into());
    let network = diag_redact_checked(
        &format!("{ip_addr}\n{ip_route}\n{resolv}\n{fw_count}"),
        trace,
    )?;
    let failed_units = priv_exec(
        &state,
        "systemctl",
        &[
            "list-units".into(),
            "--type=service".into(),
            "--state=failed".into(),
            "--no-pager".into(),
            "--no-legend".into(),
        ],
        None,
        trace,
    )
    .await
    .map(cmd_text)
    .unwrap_or_default();
    let docker_ps = priv_docker_exec(
        &state,
        &[
            "ps".into(),
            "-a".into(),
            "--format".into(),
            "{{.Names}} {{.Status}} {{.Image}}".into(),
        ],
        None,
        trace,
    )
    .await
    .map(cmd_text)
    .unwrap_or_default();
    let docker_logs = priv_docker_exec(
        &state,
        &["ps".into(), "-aq".into()],
        None,
        trace,
    )
        .await
        .map(|o| o.stdout)
        .unwrap_or_default()
        .lines()
        .take(20)
        .filter_map(|id| id.split_whitespace().next())
        .map(|id| (id.to_string()))
        .collect::<Vec<_>>();
    let mut docker_tail = String::new();
    for id in docker_logs {
        if let Ok(o) = priv_docker_exec(
        &state,
        &["logs".into(), "--tail".into(), "100".into(), id.clone()],
        None,
        trace,
    )
        .await
        {
            docker_tail.push_str(&format!("== {id} ==\n{}{}\n", o.stdout, o.stderr));
        }
    }
    let virsh = priv_virsh_exec(
        &state,
        &["list".into(), "--all".into()],
        trace,
    )
    .await
    .map(cmd_text)
    .unwrap_or_default();
    let services = diag_redact_checked(
        &format!("{failed_units}\n{docker_ps}\n{docker_tail}\n{virsh}"),
        trace,
    )?;
    let alerts_rows = sqlx::query("SELECT severity, state, resource_type, resource_id, summary, occurrence_count, last_seen_at FROM alerts ORDER BY last_seen_at DESC LIMIT 100").fetch_all(&state.pool).await.unwrap_or_default();
    let alerts: Vec<Value> = alerts_rows.iter().map(|r| json!({"severity":row_str(r,"severity"),"state":row_str(r,"state"),"resource_type":row_str(r,"resource_type"),"summary":row_str(r,"summary"),"occurrence_count":r.try_get::<i64,_>("occurrence_count").unwrap_or(1),"last_seen_at":row_str(r,"last_seen_at")})).collect();
    let failed_restores = sqlx::query("SELECT id, dataset_id, status, error, created_at FROM backup_restore_jobs WHERE status = 'failed' ORDER BY created_at DESC LIMIT 50").fetch_all(&state.pool).await.unwrap_or_default();
    let failed_jobs: Vec<Value> = failed_restores.iter().map(|r| json!({"kind":"restore","id":row_str(r,"id"),"error":row_str(r,"error"),"created_at":row_str(r,"created_at")})).collect();
    let settings_rows = sqlx::query("SELECT key, value FROM system_settings WHERE key NOT LIKE '%secret%' AND key NOT LIKE '%token%' AND key NOT LIKE '%password%'").fetch_all(&state.pool).await.unwrap_or_default();
    let mut settings = serde_json::Map::new();
    for r in settings_rows {
        let val: Value = serde_json::from_str(&row_str(&r, "value")).unwrap_or(Value::Null);
        settings.insert(row_str(&r, "key"), val);
    }
    let summary = json!({"generated_at": iso_now(), "package_id": pkg_id, "metrics": metrics, "failed_units": redact_diagnostic_text(&failed_units), "settings": settings, "alerts": alerts, "failed_jobs": failed_jobs, "hostname": std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim(), "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim(), "redaction": "secrets, WireGuard/ACME/certificate private keys, passwords, tokens and personal identifiers masked"});
    let path2 = path.clone();
    let package_id = pkg_id.clone();
    let extra = vec![
        ("hardware.txt".to_string(), hardware),
        ("storage.txt".to_string(), storage),
        ("network.txt".to_string(), network),
        ("services.txt".to_string(), services),
        (
            "alerts.json".to_string(),
            serde_json::to_string_pretty(&summary["alerts"]).unwrap_or_default(),
        ),
        (
            "failed-jobs.json".to_string(),
            serde_json::to_string_pretty(&summary["failed_jobs"]).unwrap_or_default(),
        ),
    ];
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let file = std::fs::File::create(&path2).map_err(|e| e.to_string())?;
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("summary.json", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(
            serde_json::to_string_pretty(&summary)
                .unwrap_or_default()
                .as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        zip.start_file("journal.txt", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(journal.as_bytes())
            .map_err(|e| e.to_string())?;
        zip.start_file("linasd-logs.txt", options)
            .map_err(|e| e.to_string())?;
        let app_logs = std::fs::read_to_string("/var/log/linasd.log")
            .unwrap_or_default()
            .lines()
            .rev()
            .take(5000)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        zip.write_all(app_logs.as_bytes())
            .map_err(|e| e.to_string())?;
        for (name, content) in extra {
            zip.start_file(name, options).map_err(|e| e.to_string())?;
            zip.write_all(content.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        zip.finish().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|_| internal(trace))?
    .map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-DIAG-001",
            "生成诊断包失败",
            e,
        )
    })?;
    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|_| internal(trace))?;
    if meta.len() > 100 * 1024 * 1024 {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(ApiError::new(
            trace,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-LIMIT-001",
            "诊断包超过 100 MiB 上限",
            "请缩小日志时间范围后重试",
        ));
    }
    let bytes = tokio::fs::read(&path).await.map_err(|_| internal(trace))?;
    let size = bytes.len() as i64;
    let digest: String = sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    let now = iso_now();
    let expires = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
    let _ = sqlx::query("INSERT INTO diagnostics_packages (id, filename, path, size_bytes, sha256, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&pkg_id).bind(format!("linas-diagnostics-{pkg_id}.zip")).bind(path.to_string_lossy().to_string()).bind(size).bind(&digest).bind(&ctx.user.id).bind(&now).bind(&expires)
        .execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "system.diagnostics.create", "diagnostics_package", Some(&pkg_id), json!({"size_bytes": size, "sha256": digest, "expires_at": expires, "link_ttl_hours": 24, "retention_hours": 72})).await;
    let stream = ReaderStream::with_capacity(std::io::Cursor::new(bytes), 64 * 1024);
    let filename = format!("linas-diagnostics-{pkg_id}.zip");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header("x-linas-package-id", &pkg_id)
        .header("x-linas-link-expires-at", &expires)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .map_err(|_| internal(trace))
}

pub async fn diagnostics_cleanup(state: &AppState) {
    let cutoff = (Utc::now() - ChronoDuration::hours(72)).to_rfc3339();
    let rows = sqlx::query("SELECT id, path FROM diagnostics_packages WHERE created_at <= ? OR id NOT IN (SELECT id FROM diagnostics_packages ORDER BY created_at DESC LIMIT 10)").bind(&cutoff).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        let path = row_str(&r, "path");
        if path.contains("/diagnostics/") {
            let _ = tokio::fs::remove_file(&path).await;
        }
        let _ = sqlx::query("DELETE FROM diagnostics_packages WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await;
    }
}

pub async fn list_diagnostics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    diagnostics_cleanup(&state).await;
    let now = Utc::now();
    let rows = sqlx::query("SELECT id, filename, size_bytes, sha256, created_by, created_at, expires_at FROM diagnostics_packages ORDER BY created_at DESC LIMIT 10").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| {
        let exp = row_str(r, "expires_at");
        let link_expired = DateTime::parse_from_rfc3339(&exp).map(|d| d.with_timezone(&Utc) <= now).unwrap_or(true);
        json!({"id": row_str(r,"id"), "filename": row_str(r,"filename"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0), "sha256": row_str(r,"sha256"), "created_by": row_opt_str(r,"created_by"), "created_at": row_str(r,"created_at"), "expires_at": exp, "link_expired": link_expired, "download_url": if link_expired { Value::Null } else { json!(format!("/api/v1/system/diagnostics/packages/{}/download", row_str(r,"id"))) }})
    }).collect();
    Ok(Json(
        json!({"items": items, "link_ttl_hours": 24, "retention_hours": 72, "max_packages": 10}),
    ))
}

pub async fn refresh_diagnostics_link(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    if ctx.effective_role != crate::auth::Role::Admin
        && ctx.effective_role != crate::auth::Role::Owner
    {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员可重新生成诊断包下载链接",
        ));
    }
    diagnostics_cleanup(&state).await;
    let row =
        sqlx::query("SELECT filename, path, created_at FROM diagnostics_packages WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "诊断包"))?;
    let path = row_str(&row, "path");
    if !path.contains("/diagnostics/") || tokio::fs::metadata(&path).await.is_err() {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-GONE",
            "诊断包文件已清理",
            "请重新生成诊断包",
        ));
    }
    let expires = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
    sqlx::query("UPDATE diagnostics_packages SET expires_at = ? WHERE id = ?")
        .bind(&expires)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.diagnostics.link_refresh",
        "diagnostics_package",
        Some(&id),
        json!({"expires_at": expires}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "expires_at": expires, "link_ttl_hours": 24, "download_url": format!("/api/v1/system/diagnostics/packages/{id}/download")}),
    ))
}

pub async fn download_diagnostics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    if ctx.effective_role != crate::auth::Role::Admin
        && ctx.effective_role != crate::auth::Role::Owner
    {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员可下载诊断包",
        ));
    }
    diagnostics_cleanup(&state).await;
    let row =
        sqlx::query("SELECT filename, path, expires_at FROM diagnostics_packages WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| {
                ApiError::new(
                    trace,
                    StatusCode::GONE,
                    "LINAS-GONE",
                    "诊断包不存在或已过期",
                    "请由管理员重新生成诊断包",
                )
            })?;
    let exp = row_str(&row, "expires_at");
    if DateTime::parse_from_rfc3339(&exp)
        .map(|d| d.with_timezone(&Utc) <= Utc::now())
        .unwrap_or(true)
    {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-GONE",
            "诊断包下载链接已过期",
            "下载链接 24 小时有效；管理员可在 3 天保留期内重新生成链接",
        ));
    }
    let filename = row_str(&row, "filename");
    let path = row_str(&row, "path");
    if !path.contains("/diagnostics/") {
        return Err(internal(trace));
    }
    let bytes = tokio::fs::read(&path).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-GONE",
            "诊断包文件已清理",
            "请重新生成诊断包",
        )
    })?;
    let stream = ReaderStream::with_capacity(std::io::Cursor::new(bytes), 64 * 1024);
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.diagnostics.downloaded",
        "diagnostics_package",
        Some(&id),
        json!({}),
    )
    .await;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .map_err(|_| internal(trace))
}

pub async fn delete_diagnostics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let row = sqlx::query("SELECT path FROM diagnostics_packages WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "诊断包"))?;
    let path = row_str(&row, "path");
    if path.contains("/diagnostics/") {
        let _ = tokio::fs::remove_file(&path).await;
    }
    sqlx::query("DELETE FROM diagnostics_packages WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.diagnostics.delete",
        "diagnostics_package",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn updates_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let mut active_slot = "A";
    for token in cmdline.split_whitespace() {
        if let Some(slot) = token.strip_prefix("linas.slot=") {
            if slot == "B" {
                active_slot = "B";
            }
        }
    }
    let root = std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .find(|l| l.contains(" / "))
        .and_then(|l| l.split_whitespace().nth(2).map(str::to_string))
        .unwrap_or_default();
    let version = std::fs::read_to_string("/etc/linas-release")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
    Ok(Json(
        json!({"version": version, "active_slot": active_slot, "slots": {"A": {"present": std::path::Path::new("/dev/disk/by-partlabel/LINAS_ROOT_A").exists()}, "B": {"present": std::path::Path::new("/dev/disk/by-partlabel/LINAS_ROOT_B").exists()}},
        "root_device": root, "update_channel": {"configured": false, "signed": false, "note": "此构建未配置签名更新通道；仅支持离线介质重装当前槽位"}}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerReq {
    pub action: String,
    pub confirm: String,
    #[serde(default)]
    pub force: bool,
}

pub async fn shutdown_guard(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if SHUTTING_DOWN.load(Ordering::SeqCst) {
        let m = req.method();
        let path = req.uri().path();
        let is_read = m == axum::http::Method::GET
            || m == axum::http::Method::HEAD
            || m == axum::http::Method::OPTIONS;
        let allowed = path == "/api/v1/system/power" || path.starts_with("/api/v1/emergency/");
        if !is_read && !allowed {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"code":"LINAS-SHUTTING-DOWN","message":"系统正在关机或重启，写操作已暂停","data":null,"requestId":null}))).into_response();
        }
    }
    next.run(req).await
}

/// 统一安全响应头（治理：所有响应默认 hardened，缺一不可）。
/// 说明：前端大量内联 onclick/style，CSP 的 script-src/style-src 暂需 'unsafe-inline'，
/// 其余维度（object-src/base-uri/frame-ancestors/connect-src/img-src）已收紧。
/// 若响应已自带 CSP（如 files.rs 的内联预览 sandbox），则尊重其更严格策略，不覆盖。
pub async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut resp = next.run(req).await;
    let is_html = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().starts_with("text/html"))
        .unwrap_or(false);
    let h = resp.headers_mut();
    // 防嗅探：一律禁止 MIME 类型猜测
    h.entry(header::X_CONTENT_TYPE_OPTIONS).or_insert(HeaderValue::from_static("nosniff"));
    // 防点击劫持：禁止被任何站点 iframe 嵌入
    h.entry(header::X_FRAME_OPTIONS).or_insert(HeaderValue::from_static("DENY"));
    // 不泄露来源路径
    h.entry(header::REFERRER_POLICY).or_insert(HeaderValue::from_static("same-origin"));
    // 关闭不需要的浏览器能力
    h.entry(axum::http::HeaderName::from_static("permissions-policy")).or_insert(HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"));
    // 仅 HTML 文档给完整 CSP；若响应已自带 CSP（如 files.rs 内联预览 sandbox），不覆盖
    if is_html && !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' ws: wss:; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            ),
        );
    }
    resp
}

pub async fn power_action(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<PowerReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可执行电源操作",
        ));
    }
    let expected = match body.action.as_str() {
        "reboot" => "REBOOT",
        "poweroff" => "POWEROFF",
        _ => {
            return Err(ApiError::field(
                trace,
                "action",
                "action 允许 reboot、poweroff",
            ));
        }
    };
    if body.confirm != expected {
        return Err(ApiError::field(
            trace,
            "confirm",
            format!("确认文本必须为 {expected}"),
        ));
    }
    if !body.force {
        let mut blockers: Vec<Value> = Vec::new();
        if let Ok(rows) = sqlx::query(
            "SELECT id, dataset_id FROM backup_restore_jobs WHERE status = 'running' LIMIT 20",
        )
        .fetch_all(&state.pool)
        .await
        {
            for r in rows {
                blockers.push(json!({"kind":"restore","id":row_str(&r,"id"),"resource_id":row_str(&r,"dataset_id")}));
            }
        }
        if let Ok(rows) =
            sqlx::query("SELECT id, disk FROM disk_erase_jobs WHERE state = 'running' LIMIT 20")
                .fetch_all(&state.pool)
                .await
        {
            for r in rows {
                blockers.push(json!({"kind":"disk_erase","id":row_str(&r,"id"),"resource_id":row_str(&r,"disk")}));
            }
        }
        if let Ok(rows) =
            sqlx::query("SELECT id, app_id FROM app_upgrade_jobs WHERE state = 'running' LIMIT 20")
                .fetch_all(&state.pool)
                .await
        {
            for r in rows {
                blockers.push(json!({"kind":"app_upgrade","id":row_str(&r,"id"),"resource_id":row_str(&r,"app_id")}));
            }
        }
        if !blockers.is_empty() {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-SHUTTING-DOWN",
                "有关键任务正在运行，阻止关机/重启",
                "请等待任务结束，或携带 force=true 仍然关机并强制结束",
            )
            .with_extra("blockers", json!(blockers))
            .with_extra("can_force", json!(true)));
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.power",
        "system",
        Some(&body.action),
        json!({"force": body.force}),
    )
    .await;
    let out = priv_exec(
        &state,
        "systemctl",
        &[body.action.clone(), "--no-block".into()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "执行电源操作", &out));
    }
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
    Ok(Json(
        json!({"scheduled": true, "action": body.action, "shutting_down": true}),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_cert_not_after;
    #[test]
    fn parses_openssl_and_rfc3339_certificate_dates() {
        assert_eq!(
            parse_cert_not_after("Dec 23 12:34:56 2026 GMT")
                .unwrap()
                .to_rfc3339(),
            "2026-12-23T12:34:56+00:00"
        );
        assert_eq!(
            parse_cert_not_after("Jan  5 00:00:00 2027 GMT")
                .unwrap()
                .to_rfc3339(),
            "2027-01-05T00:00:00+00:00"
        );
        assert_eq!(
            parse_cert_not_after("2026-12-23T12:34:56Z")
                .unwrap()
                .to_rfc3339(),
            "2026-12-23T12:34:56+00:00"
        );
        assert!(parse_cert_not_after("not-a-date").is_none());
    }

    #[tokio::test]
    async fn security_headers_harden_html_and_json_responses() {
        use axum::{
            Json, Router,
            body::Body,
            http::{Request, header},
            middleware,
            routing::get,
        };
        use serde_json::json;
        use tower::ServiceExt;

        let app = Router::new()
            .route(
                "/html",
                get(|| async {
                    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], "<h1>ok</h1>")
                }),
            )
            .route("/api", get(|| async { Json(json!({"ok": true})) }))
            .layer(middleware::from_fn(super::security_headers));

        let html = app
            .clone()
            .oneshot(Request::get("/html").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(html.headers()[header::X_CONTENT_TYPE_OPTIONS].to_str().unwrap(), "nosniff");
        assert_eq!(html.headers()[header::X_FRAME_OPTIONS].to_str().unwrap(), "DENY");
        assert_eq!(html.headers()[header::REFERRER_POLICY].to_str().unwrap(), "same-origin");
        assert!(html
            .headers()
            .contains_key(axum::http::HeaderName::from_static("permissions-policy")));
        let csp = html.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("object-src 'none'") && csp.contains("frame-ancestors 'none'"));

        let json_resp = app
            .oneshot(Request::get("/api").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(json_resp.headers()[header::X_CONTENT_TYPE_OPTIONS].to_str().unwrap(), "nosniff");
        assert!(!json_resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    }
}
