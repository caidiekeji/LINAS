use std::{path::{Path, PathBuf}, time::Duration};

use axum::{extract::{FromRequest, Request, rejection::JsonRejection}, http::{HeaderMap, StatusCode}};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::{
    AppState, audit::{self, AuditEntry},
    auth::{AuthContext, ensure_enrolled},
    error::{ApiError, ApiResult},
};

pub fn iso_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn new_id() -> String {
    Uuid::now_v7().to_string()
}

pub fn require_cap(ctx: &AuthContext, trace_id: &str, cap: &str) -> ApiResult<()> {
    ensure_enrolled(ctx, trace_id)?;
    if !ctx.capabilities.contains(&cap) {
        return Err(ApiError::forbidden(trace_id, "LINAS-AUTHZ-001", format!("缺少 {cap} 能力")));
    }
    Ok(())
}

pub fn valid_name(name: &str, max: usize) -> bool {
    let len = name.chars().count();
    len >= 1 && len <= max && !name.trim().is_empty()
        && !name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '\0'))
        && !name.starts_with('.')
}

pub fn clean_relative(path: &str) -> Result<String, &'static str> {
    let path = path.trim().trim_matches('/');
    if path.is_empty() { return Ok(String::new()); }
    if path.len() > 1024 || path.contains('\0') || path.contains('\\') { return Err("路径非法"); }
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("路径包含非法片段");
        }
    }
    Ok(path.to_string())
}

pub fn data_dir(state: &AppState) -> PathBuf {
    state.config.data_dir.clone()
}

pub fn ensure_data_subdir(state: &AppState, sub: &str) -> PathBuf {
    let path = data_dir(state).join(sub);
    if let Err(error) = std::fs::create_dir_all(&path) {
        tracing::error!(%error, path = %path.display(), "创建数据目录失败");
    }
    path
}

#[derive(Debug)]
pub enum PrivCallError {
    Unavailable(String),
    Timeout,
    Dbus(String),
    Decode(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct CmdOutput {
    pub ok: bool,
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl From<serde_json::Value> for CmdOutput {
    fn from(value: Value) -> Self {
        Self {
            ok: value["ok"].as_bool().unwrap_or(false),
            status: value["status"].as_i64().map(|v| v as i32),
            stdout: value["stdout"].as_str().unwrap_or("").to_string(),
            stderr: value["stderr"].as_str().unwrap_or("").to_string(),
        }
    }
}

pub async fn priv_raw(state: &AppState, method: &'static str, body: impl Serialize + zbus::zvariant::DynamicType + Send) -> Result<String, PrivCallError> {
    let address = state.config.priv_bus_address.clone();
    // zbus requires a concrete serializable body type per method; callers use tuples.
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivCallError::Unavailable(e.to_string()))?;
        let reply = connection.call_method(
            Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), method, &body,
        ).await.map_err(|e| PrivCallError::Dbus(e.to_string()))?;
        reply.body().deserialize::<String>().map_err(|e| PrivCallError::Decode(e.to_string()))
    };
    match tokio::time::timeout(Duration::from_secs(310), call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(PrivCallError::Timeout),
    }
}

pub(crate) async fn priv_call_void(state: &AppState, method: &'static str, body: impl Serialize + zbus::zvariant::DynamicType + Send) -> Result<(), PrivCallError> {
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivCallError::Unavailable(e.to_string()))?;
        connection.call_method(Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), method, &body)
            .await.map_err(|e| PrivCallError::Dbus(e.to_string()))?;
        Ok(())
    };
    match tokio::time::timeout(Duration::from_secs(310), call).await {
        Ok(result) => result,
        Err(_) => Err(PrivCallError::Timeout),
    }
}

pub async fn priv_exec(state: &AppState, program: &str, args: &[String], stdin: Option<&str>, trace_id: &str) -> ApiResult<CmdOutput> {
    let body = (program.to_string(), args.to_vec(), stdin.unwrap_or("").to_string());
    let raw = priv_raw(state, "Execute", body).await.map_err(|error| priv_error(trace_id, program, error))?;
    serde_json::from_str::<Value>(&raw).map(CmdOutput::from).map_err(|e| {
        tracing::error!(error = %e, program, "decode priv execute result failed");
        ApiError::internal(trace_id)
    })
}

/// Execute a privileged, strictly allow-listed pipeline (used for ZFS send/receive streams).
pub async fn priv_pipeline(state: &AppState, spec: Value, trace_id: &str) -> ApiResult<CmdOutput> {
    let body = (spec.to_string(),);
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivCallError::Unavailable(e.to_string()))?;
        let reply = connection.call_method(Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), "ExecutePipeline", &body).await.map_err(|e| PrivCallError::Dbus(e.to_string()))?;
        reply.body().deserialize::<String>().map_err(|e| PrivCallError::Decode(e.to_string()))
    };
    let raw = match tokio::time::timeout(Duration::from_secs(6 * 3600 + 60), call).await {
        Ok(Ok(value)) => value, Ok(Err(error)) => return Err(priv_error(trace_id, "pipeline", error)), Err(_) => return Err(priv_error(trace_id, "pipeline", PrivCallError::Timeout)),
    };
    serde_json::from_str::<Value>(&raw).map(CmdOutput::from).map_err(|e| { tracing::error!(error=%e, "decode pipeline result failed"); ApiError::internal(trace_id) })
}

pub async fn sync_samba_password(state: &AppState, username: &str, password: &str, trace_id: &str) -> bool {
    let input = format!("{password}\n{password}\n");
    let args = vec!["-s".to_string(), "-a".to_string(), username.to_string()];
    match priv_exec(state, "smbpasswd", &args, Some(&input), trace_id).await {
        Ok(out) if out.ok => true,
        Ok(out) => {
            tracing::warn!(username, stderr = %out.stderr, "sync samba password failed");
            false
        }
        Err(error) => {
            tracing::warn!(username, error = %error.detail, "sync samba password unavailable");
            false
        }
    }
}

pub async fn publish_service_password(state: &AppState, username: &str, password: &str, trace_id: &str) -> bool {
    let sealed = match state.master_key.seal(password.as_bytes()) { Ok(v) => v, Err(_) => return false };
    let now = iso_now();
    let _ = sqlx::query("INSERT INTO service_passwords (username, secret_enc, created_at, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET secret_enc = excluded.secret_enc, updated_at = excluded.updated_at")
        .bind(username).bind(&sealed).bind(&now).bind(&now).execute(&state.pool).await;
    let samba = sync_samba_password(state, username, password, trace_id).await;
    crate::shares::refresh_protocol_files(state, trace_id).await;
    samba
}

pub async fn ensure_os_user(state: &AppState, username: &str, uid: i64, display_name: &str, password: Option<&str>, trace_id: &str) -> bool {
    //  Defense in depth: the DB username maps to an OS account, so reject invalid or
    //  privileged names even if an upstream validation is bypassed.
    if crate::crypto::validate_username(username).is_err() || username == "root" {
        tracing::error!(username, "refusing to create OS account for invalid or reserved username");
        return false;
    }
    let useradd = priv_exec(state, "useradd", &[
        "-M".into(), "-N".into(), "-u".into(), uid.to_string(), "-g".into(), "65534".into(),
        "-s".into(), "/usr/sbin/nologin".into(), "-c".into(), display_name.to_string(), username.to_string(),
    ], None, trace_id).await;
    let useradd_ok = matches!(&useradd, Ok(o) if o.ok);
    if let Ok(o) = &useradd {
        if !o.ok && !o.stderr.contains("already exists") {
            tracing::warn!(stderr = %o.stderr, "useradd failed");
        }
    }
    if let Some(password) = password {
        sync_os_password(state, username, password, trace_id).await;
    }
    useradd_ok
}

/// Synchronize an existing OS/Samba account password. Returns true when the OS
/// password was applied; passwords containing control characters are rejected to
/// prevent chpasswd stdin injection, and reserved names such as root are refused.
pub async fn sync_os_password(state: &AppState, username: &str, password: &str, trace_id: &str) -> bool {
    if crate::crypto::validate_username(username).is_err() || password.chars().any(char::is_control) {
        tracing::error!(username, "refusing to synchronize OS password for invalid input");
        return false;
    }
    let os_ok = match priv_exec(state, "chpasswd", &[], Some(format!("{username}:{password}\n").as_str()), trace_id).await {
        Ok(out) if out.ok => true,
        Ok(out) => { tracing::warn!(username, stderr = %out.stderr, "chpasswd failed"); false }
        Err(error) => { tracing::warn!(username, error = %error.detail, "chpasswd unavailable"); false }
    };
    publish_service_password(state, username, password, trace_id).await;
    os_ok
}

pub async fn priv_write_file(state: &AppState, path: &str, content: &str, mode: u32, trace_id: &str) -> ApiResult<()> {
    let body = (path.to_string(), content.to_string(), mode);
    priv_call_void(state, "WriteFile", body).await.map_err(|error| priv_error(trace_id, path, error))
}

pub(crate) fn priv_error(trace_id: &str, target: &str, error: PrivCallError) -> ApiError {
    tracing::error!(%target, ?error, "privileged helper call failed");
    let message = match error {
        PrivCallError::Unavailable(_) => "特权代理 linasd-priv 不可用".to_string(),
        PrivCallError::Timeout => "特权代理 linasd-priv 响应超时".to_string(),
        PrivCallError::Dbus(e) | PrivCallError::Decode(e) => format!("特权代理调用失败: {}", e.chars().take(200).collect::<String>()),
    };
    ApiError::new(trace_id, StatusCode::SERVICE_UNAVAILABLE, "LINAS-DEP-001", "系统依赖不可用", message)
        .with_extra("dependency", "linasd-priv").retryable()
}

pub async fn priv_write_and_exec(
    state: &AppState, path: &str, content: &str, mode: u32,
    program: &str, args: &[String], trace_id: &str,
) -> ApiResult<CmdOutput> {
    priv_write_file(state, path, content, mode, trace_id).await?;
    priv_exec(state, program, args, None, trace_id).await
}

/// Resolve the real client IP. Behind the local nginx reverse proxy, nginx sets
/// X-Real-IP from $remote_addr; X-Forwarded-For is only consulted as a fallback and
/// its right-most valid entry is used so a client-supplied header cannot spoof the IP.
pub(crate) fn trusted_client_ip(headers: &HeaderMap, config: &crate::config::Config) -> String {
    if !config.trust_proxy { return "127.0.0.1".into(); }
    if let Some(raw) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let candidate = raw.trim();
        if candidate.parse::<std::net::IpAddr>().is_ok() { return candidate.to_string(); }
    }
    if let Some(raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(candidate) = raw.split(',').rev().map(str::trim).find(|c| c.parse::<std::net::IpAddr>().is_ok()) {
            return candidate.to_string();
        }
    }
    "127.0.0.1".into()
}

pub async fn audit_action(state: &AppState, headers: &HeaderMap, ctx: &AuthContext, action: &str, resource_type: &str, resource_id: Option<&str>, metadata: Value) {
    let ip = trusted_client_ip(headers, &state.config);
    let ua: String = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(512).collect();
    let meta_clone = metadata.clone();
    let _guard = state.audit_lock.lock().await;
    let result = async {
        let mut tx = state.pool.begin().await?;
        audit::append_tx(&mut tx, AuditEntry {
            actor_type: "user", actor_id: Some(&ctx.user.id), source_ip: Some(&ip), user_agent: Some(&ua),
            action, resource_type, resource_id, outcome: "success", reason: None, metadata,
        }).await?;
        tx.commit().await
    }.await;
    if let Err(error) = result {
        tracing::error!(%error, action, "write audit event failed");
    } else {
        drop(_guard);
        crate::syslog::forward_event(&state.pool, action, Some(&ctx.user.id), Some(&ip), "success", resource_type, resource_id, &meta_clone).await;
        let _ = state.event_tx.send(json!({
            "type": "audit", "ts": iso_now(), "actor_id": &ctx.user.id, "action": action,
            "resource_type": resource_type, "resource_id": resource_id, "outcome": "success"
        }));
    }
}

pub async fn append_audit_with_tx(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, ctx: &AuthContext, action: &str, resource_type: &str, resource_id: Option<&str>, metadata: Value) -> Result<(), sqlx::Error> {
    audit::append_tx(tx, AuditEntry {
        actor_type: "user", actor_id: Some(&ctx.user.id), source_ip: None, user_agent: None,
        action, resource_type, resource_id, outcome: "success", reason: None, metadata,
    }).await
}

/// 确保 sshd 的权限分离运行目录存在。部分最小化镜像启动后 /run 为 tmpfs，
/// 缺少 /run/sshd 会让 `sshd -t` 直接以 "Missing privilege separation directory" 失败。
pub async fn ensure_sshd_runtime(state: &AppState, trace: &str) -> ApiResult<()> {
    if tokio::fs::metadata("/run/sshd").await.map(|m| m.is_dir()).unwrap_or(false) { return Ok(()); }
    let out = priv_exec(state, "mkdir", &["-p".into(), "-m".into(), "0755".into(), "/run/sshd".into()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "准备 SSH 运行目录", &out)); }
    Ok(())
}

pub fn bad_cmd_error(trace_id: &str, what: &str, output: &CmdOutput) -> ApiError {
    let detail = output.stderr.trim();
    let detail = if detail.is_empty() { output.stdout.trim() } else { detail };
    let detail: String = detail.chars().take(400).collect();
    ApiError::new(trace_id, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-SYS-OP-001", "系统操作失败",
        if detail.is_empty() { format!("{what}失败") } else { format!("{what}失败: {detail}") })
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<Value> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key).fetch_optional(pool).await.ok().flatten();
    raw.and_then(|v| serde_json::from_str(&v).ok())
}

pub async fn put_setting(pool: &SqlitePool, key: &str, value: &Value, user_id: &str) -> Result<(), sqlx::Error> {
    let now = iso_now();
    sqlx::query("INSERT INTO system_settings (key, value, version, updated_by, updated_at) VALUES (?, ?, 1, ?, ?) \
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at, version = version + 1")
        .bind(key).bind(value.to_string()).bind(user_id).bind(&now)
        .execute(pool).await.map(|_| ())
}

pub fn row_str(row: &sqlx::sqlite::SqliteRow, col: &str) -> String {
    row.try_get::<String, _>(col).unwrap_or_default()
}

pub fn row_opt_str(row: &sqlx::sqlite::SqliteRow, col: &str) -> Option<String> {
    row.try_get::<Option<String>, _>(col).unwrap_or(None)
}

pub fn parse_json<T: serde::de::DeserializeOwned + Default>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap_or_default()
}

pub fn resolve_under(root: &Path, relative: &str) -> Result<PathBuf, &'static str> {
    let clean = clean_relative(relative)?;
    let mut path = root.to_path_buf();
    for part in clean.split('/') { if !part.is_empty() { path.push(part); } }
    Ok(path)
}

pub fn format_timestamp(value: Option<String>) -> Option<String> {
    value.and_then(|v| DateTime::parse_from_rfc3339(&v).ok().map(|d| d.to_rfc3339_opts(SecondsFormat::Millis, true)))
}

pub struct NasJson<T>(pub T);

impl<S, T> FromRequest<S> for NasJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let trace_id = req.extensions().get::<crate::request_id::RequestId>()
            .map(|id| id.0.clone()).unwrap_or_default();
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection(&trace_id, rejection)),
        }
    }
}

fn json_rejection(trace_id: &str, rejection: JsonRejection) -> ApiError {
    ApiError::bad_request(trace_id, format!("请求体不是合法 JSON、缺少必填字段或包含未知字段: {}", rejection.body_text().chars().take(160).collect::<String>()))
}

/// Execute a local-console-only whole-disk erase through the privileged helper with a 12h timeout.
pub async fn priv_wipe(state: &AppState, program: &str, args: &[String], trace_id: &str) -> ApiResult<CmdOutput> {
    let body = (program.to_string(), args.to_vec());
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivCallError::Unavailable(e.to_string()))?;
        let reply = connection.call_method(Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), "WipeDevice", &body).await.map_err(|e| PrivCallError::Dbus(e.to_string()))?;
        reply.body().deserialize::<String>().map_err(|e| PrivCallError::Decode(e.to_string()))
    };
    let raw = match tokio::time::timeout(Duration::from_secs(12 * 3600 + 60), call).await {
        Ok(Ok(value)) => value, Ok(Err(error)) => return Err(priv_error(trace_id, program, error)), Err(_) => return Err(priv_error(trace_id, program, PrivCallError::Timeout)),
    };
    serde_json::from_str::<Value>(&raw).map(CmdOutput::from).map_err(|e| { tracing::error!(error=%e, "decode wipe result failed"); ApiError::internal(trace_id) })
}

