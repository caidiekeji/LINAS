use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

use axum::{
    extract::{FromRequest, Request, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::{
    AppState,
    audit::{self, AuditEntry},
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
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            format!("缺少 {cap} 能力"),
        ));
    }
    Ok(())
}

pub fn valid_name(name: &str, max: usize) -> bool {
    let len = name.chars().count();
    len >= 1
        && len <= max
        && !name.trim().is_empty()
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '\0'))
        && !name.starts_with('.')
}

pub fn clean_relative(path: &str) -> Result<String, &'static str> {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.len() > 1024 || path.contains('\0') || path.contains('\\') {
        return Err("路径非法");
    }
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

static PRIV_CONNECTIONS: OnceLock<tokio::sync::Mutex<HashMap<Option<String>, zbus::Connection>>> =
    OnceLock::new();

fn priv_conn_cache() -> &'static tokio::sync::Mutex<HashMap<Option<String>, zbus::Connection>> {
    PRIV_CONNECTIONS.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

/// 特权代理不可用后的快速失败窗口。
///
/// `linasd-priv` 缺席或卡死时，每一次 D-Bus 调用都要等满自身超时（POSIX 同步是 90s）。
/// 而调用方普遍是"连续多次调用"——创建用户要同步身份、改密码、收敛组，各一次，
/// 三段串行就是 270s；宿主未部署特权代理时，单个 HTTP 请求会被外部依赖的缺失
/// 放大成分钟级阻塞，测试更是直接超时。
///
/// 因此：一旦调用因"代理不可用/超时"失败，进入冷却窗口；窗口内的后续调用立即
/// 返回不可用，不再重复等待。任一次调用成功即立刻解除冷却。
static PRIV_UNAVAILABLE_UNTIL: OnceLock<tokio::sync::Mutex<Option<std::time::Instant>>> =
    OnceLock::new();

fn priv_unavailable_gate() -> &'static tokio::sync::Mutex<Option<std::time::Instant>> {
    PRIV_UNAVAILABLE_UNTIL.get_or_init(|| tokio::sync::Mutex::new(None))
}

/// 冷却窗口长度：足够覆盖一次"创建用户"这类多段串行调用（乃至整条用例），
/// 又不至于让恢复后的特权代理长期不可用。
const PRIV_UNAVAILABLE_COOLDOWN: Duration = Duration::from_secs(300);

async fn priv_agent_cooling_down() -> bool {
    let guard = priv_unavailable_gate().lock().await;
    matches!(*guard, Some(until) if until.elapsed() < PRIV_UNAVAILABLE_COOLDOWN)
}

async fn mark_priv_agent_unavailable() {
    *priv_unavailable_gate().lock().await = Some(std::time::Instant::now());
}

async fn clear_priv_agent_unavailable() {
    *priv_unavailable_gate().lock().await = None;
}

async fn evict_priv_connection(address: &Option<String>) {
    priv_conn_cache().lock().await.remove(address);
}

/// 复用长连接访问 `linasd-priv`，避免每次命令重新建立 D-Bus socket 与会话握手。
/// 测试环境可能传入不同的私有总线地址，因此缓存以地址为键隔离。
async fn priv_connection(address: &Option<String>) -> Result<zbus::Connection, PrivCallError> {
    if let Some(conn) = priv_conn_cache().lock().await.get(address).cloned() {
        return Ok(conn);
    }
    let addr = address.clone();
    let built = tokio::time::timeout(Duration::from_secs(15), async {
        let builder = match addr.as_deref() {
            Some(a) => zbus::connection::Builder::address(a)
                .map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system()
                .map_err(|e| PrivCallError::Unavailable(e.to_string()))?,
        };
        builder
            .build()
            .await
            .map_err(|e| PrivCallError::Unavailable(e.to_string()))
    })
    .await
    .map_err(|_| PrivCallError::Unavailable("连接特权代理 D-Bus 超时".into()))??;
    let mut map = priv_conn_cache().lock().await;
    if let Some(existing) = map.get(address) {
        return Ok(existing.clone());
    }
    map.insert(address.clone(), built.clone());
    Ok(built)
}

pub(crate) async fn priv_call_reply_at<R, B>(
    bus_address: &Option<String>,
    method: &'static str,
    body: &B,
    timeout_secs: u64,
) -> Result<R, PrivCallError>
where
    R: DeserializeOwned + for<'s> zbus::zvariant::DynamicDeserialize<'s>,
    B: Serialize + zbus::zvariant::DynamicType + Send + Sync,
{
    let address = bus_address.clone();
    if priv_agent_cooling_down().await {
        return Err(PrivCallError::Unavailable(
            "特权代理近期不可用，已跳过重复等待".into(),
        ));
    }
    let fut = async {
        let connection = priv_connection(&address).await?;
        let reply = connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                method,
                body,
            )
            .await
            .map_err(|e| {
                if matches!(e, zbus::Error::InputOutput(_)) {
                    let addr = address.clone();
                    tokio::spawn(async move {
                        evict_priv_connection(&addr).await;
                    });
                }
                PrivCallError::Dbus(e.to_string())
            })?;
        reply
            .body()
            .deserialize::<R>()
            .map_err(|e| PrivCallError::Decode(e.to_string()))
    };
    match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(value)) => {
            clear_priv_agent_unavailable().await;
            Ok(value)
        }
        Ok(Err(error)) => {
            // 解码失败说明回复已经回来了，不是代理不可用，不应打开冷却窗口。
            if !matches!(&error, PrivCallError::Decode(_)) {
                mark_priv_agent_unavailable().await;
            }
            Err(error)
        }
        Err(_) => {
            mark_priv_agent_unavailable().await;
            Err(PrivCallError::Timeout)
        }
    }
}

async fn priv_call_void_at<B>(
    bus_address: &Option<String>,
    method: &'static str,
    body: &B,
) -> Result<(), PrivCallError>
where
    B: Serialize + zbus::zvariant::DynamicType + Send + Sync,
{
    let address = bus_address.clone();
    if priv_agent_cooling_down().await {
        return Err(PrivCallError::Unavailable(
            "特权代理近期不可用，已跳过重复等待".into(),
        ));
    }
    let fut = async {
        let connection = priv_connection(&address).await?;
        connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                method,
                body,
            )
            .await
            .map_err(|e| PrivCallError::Dbus(e.to_string()))?;
        Ok(())
    };
    match tokio::time::timeout(Duration::from_secs(45), fut).await {
        Ok(Ok(())) => {
            clear_priv_agent_unavailable().await;
            Ok(())
        }
        Ok(Err(error)) => {
            mark_priv_agent_unavailable().await;
            Err(error)
        }
        Err(_) => {
            mark_priv_agent_unavailable().await;
            Err(PrivCallError::Timeout)
        }
    }
}

async fn priv_call_void(
    state: &AppState,
    method: &'static str,
    body: impl Serialize + zbus::zvariant::DynamicType + Send + Sync,
) -> Result<(), PrivCallError> {
    priv_call_void_at(&state.config.priv_bus_address, method, &body).await
}

/// 通知服务端杀死指定操作对应的整个进程组（尽力而为，5s 超时）。
pub async fn priv_cancel_operation(state: &AppState, operation_id: &str) {
    priv_cancel_operation_at(&state.config.priv_bus_address, operation_id).await;
}

pub async fn priv_cancel_operation_at(bus_address: &Option<String>, operation_id: &str) {
    let address = bus_address.clone();
    let body = (operation_id.to_string(),);
    let fut = async {
        if let Ok(connection) = priv_connection(&address).await {
            let _ = connection
                .call_method(
                    Some("org.linas.Priv1"),
                    "/org/linas/Priv1",
                    Some("org.linas.Priv1"),
                    "CancelOperation",
                    &body,
                )
                .await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), fut).await;
}

fn spawn_cancel_on_timeout(bus_address: &Option<String>, op_id: &str) {
    let address = bus_address.clone();
    let id = op_id.to_string();
    tokio::spawn(async move {
        priv_cancel_operation_at(&address, &id).await;
    });
}

pub async fn priv_raw(
    state: &AppState,
    method: &'static str,
    body: impl Serialize + zbus::zvariant::DynamicType + Send + Sync,
) -> Result<String, PrivCallError> {
    priv_call_reply_at(&state.config.priv_bus_address, method, &body, 45).await
}

pub async fn priv_exec_at(
    bus_address: &Option<String>,
    program: &str,
    args: &[String],
    stdin: Option<&str>,
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    let op_id = new_id();
    let body = (
        op_id.clone(),
        program.to_string(),
        args.to_vec(),
        stdin.unwrap_or("").to_string(),
    );
    let budget = linasd_priv::policy::exec_timeout_secs(program)
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String =
        match priv_call_reply_at(bus_address, "ExecuteCancelable", &body, budget).await {
            Ok(v) => v,
            Err(PrivCallError::Timeout) => {
                spawn_cancel_on_timeout(bus_address, &op_id);
                return Err(priv_error(trace_id, program, PrivCallError::Timeout));
            }
            Err(e) => return Err(priv_error(trace_id, program, e)),
        };
    serde_json::from_str::<Value>(&raw)
        .map(CmdOutput::from)
        .map_err(|e| {
            tracing::error!(error = %e, program, "decode priv execute result failed");
            ApiError::internal(trace_id)
        })
}

pub async fn priv_exec(
    state: &AppState,
    program: &str,
    args: &[String],
    stdin: Option<&str>,
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    priv_exec_at(
        &state.config.priv_bus_address,
        program,
        args,
        stdin,
        trace_id,
    )
    .await
}

/// Execute a privileged, strictly allow-listed pipeline (used for ZFS send/receive streams).
pub async fn priv_pipeline(state: &AppState, spec: Value, trace_id: &str) -> ApiResult<CmdOutput> {
    let op_id = new_id();
    let body = (op_id.clone(), spec.to_string());
    let budget = linasd_priv::policy::PIPELINE_TIMEOUT_SECS
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "ExecutePipelineCancelable",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            spawn_cancel_on_timeout(&state.config.priv_bus_address, &op_id);
            return Err(priv_error(trace_id, "pipeline", PrivCallError::Timeout));
        }
        Err(e) => return Err(priv_error(trace_id, "pipeline", e)),
    };
    serde_json::from_str::<Value>(&raw)
        .map(CmdOutput::from)
        .map_err(|e| {
            tracing::error!(error=%e, "decode pipeline result failed");
            ApiError::internal(trace_id)
        })
}

pub async fn sync_samba_password(
    state: &AppState,
    username: &str,
    password: &str,
    trace_id: &str,
) -> bool {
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

pub async fn publish_service_password(
    state: &AppState,
    username: &str,
    password: &str,
    trace_id: &str,
) -> bool {
    let sealed = match state.master_key.seal(password.as_bytes()) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let now = iso_now();
    let _ = sqlx::query("INSERT INTO service_passwords (username, secret_enc, created_at, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET secret_enc = excluded.secret_enc, updated_at = excluded.updated_at")
        .bind(username).bind(&sealed).bind(&now).bind(&now).execute(&state.pool).await;
    let samba = sync_samba_password(state, username, password, trace_id).await;
    crate::shares::refresh_protocol_files(state, trace_id).await;
    samba
}

/// Synchronize an existing OS/Samba account password. Returns true when the OS
/// password was applied; passwords containing control characters are rejected to
/// prevent chpasswd stdin injection, and reserved names such as root are refused.
pub async fn sync_os_password(
    state: &AppState,
    username: &str,
    password: &str,
    trace_id: &str,
) -> bool {
    if crate::crypto::validate_username(username).is_err() || password.chars().any(char::is_control)
    {
        tracing::error!(
            username,
            "refusing to synchronize OS password for invalid input"
        );
        return false;
    }
    let os_ok = match priv_exec(
        state,
        "chpasswd",
        &[],
        Some(format!("{username}:{password}\n").as_str()),
        trace_id,
    )
    .await
    {
        Ok(out) if out.ok => true,
        Ok(out) => {
            tracing::warn!(username, stderr = %out.stderr, "chpasswd failed");
            false
        }
        Err(error) => {
            tracing::warn!(username, error = %error.detail, "chpasswd unavailable");
            false
        }
    };
    publish_service_password(state, username, password, trace_id).await;
    os_ok
}

pub async fn priv_write_file_at(
    bus_address: &Option<String>,
    path: &str,
    content: &str,
    mode: u32,
    trace_id: &str,
) -> ApiResult<()> {
    let body = (path.to_string(), content.to_string(), mode);
    priv_call_void_at(bus_address, "WriteFile", &body)
        .await
        .map_err(|error| priv_error(trace_id, path, error))
}

pub async fn priv_write_file(
    state: &AppState,
    path: &str,
    content: &str,
    mode: u32,
    trace_id: &str,
) -> ApiResult<()> {
    priv_write_file_at(
        &state.config.priv_bus_address,
        path,
        content,
        mode,
        trace_id,
    )
    .await
}

fn priv_error(trace_id: &str, target: &str, error: PrivCallError) -> ApiError {
    tracing::error!(%target, ?error, "privileged helper call failed");
    let message = match error {
        PrivCallError::Unavailable(_) => "特权代理 linasd-priv 不可用".to_string(),
        PrivCallError::Timeout => "特权代理 linasd-priv 响应超时".to_string(),
        PrivCallError::Dbus(e) | PrivCallError::Decode(e) => format!(
            "特权代理调用失败: {}",
            e.chars().take(200).collect::<String>()
        ),
    };
    ApiError::new(
        trace_id,
        StatusCode::SERVICE_UNAVAILABLE,
        "LINAS-DEP-001",
        "系统依赖不可用",
        message,
    )
    .with_extra("dependency", "linasd-priv")
    .retryable()
}

pub async fn priv_write_and_exec(
    state: &AppState,
    path: &str,
    content: &str,
    mode: u32,
    program: &str,
    args: &[String],
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    priv_write_file(state, path, content, mode, trace_id).await?;
    priv_exec(state, program, args, None, trace_id).await
}

/// Resolve the real client IP. Behind the local nginx reverse proxy, nginx sets
/// X-Real-IP from $remote_addr; X-Forwarded-For is only consulted as a fallback and
/// its right-most valid entry is used so a client-supplied header cannot spoof the IP.
pub(crate) fn trusted_client_ip(headers: &HeaderMap, config: &crate::config::Config) -> String {
    if !config.trust_proxy {
        return "127.0.0.1".into();
    }
    if let Some(raw) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let candidate = raw.trim();
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            return candidate.to_string();
        }
    }
    if let Some(raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(candidate) = raw
            .split(',')
            .rev()
            .map(str::trim)
            .find(|c| c.parse::<std::net::IpAddr>().is_ok())
        {
            return candidate.to_string();
        }
    }
    "127.0.0.1".into()
}

pub async fn audit_action(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &AuthContext,
    action: &str,
    resource_type: &str,
    resource_id: Option<&str>,
    metadata: Value,
) {
    let ip = trusted_client_ip(headers, &state.config);
    let ua: String = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(512)
        .collect();
    let meta_clone = metadata.clone();
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let result = async {
        let mut tx = state.pool.begin().await?;
        audit::append_tx(
            &_guard,
            &mut tx,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&ctx.user.id),
                source_ip: Some(&ip),
                user_agent: Some(&ua),
                action,
                resource_type,
                resource_id,
                outcome: "success",
                reason: None,
                metadata,
            },
        )
        .await?;
        tx.commit().await
    }
    .await;
    if let Err(error) = result {
        tracing::error!(%error, action, "write audit event failed");
    } else {
        drop(_guard);
        crate::syslog::forward_event(
            &state.pool,
            action,
            Some(&ctx.user.id),
            Some(&ip),
            "success",
            resource_type,
            resource_id,
            &meta_clone,
        )
        .await;
        let _ = state.event_tx.send(json!({
            "type": "audit", "ts": iso_now(), "actor_id": &ctx.user.id, "action": action,
            "resource_type": resource_type, "resource_id": resource_id, "outcome": "success"
        }));
    }
}

/// 确保 sshd 的权限分离运行目录存在。部分最小化镜像启动后 /run 为 tmpfs，
/// 缺少 /run/sshd 会让 `sshd -t` 直接以 "Missing privilege separation directory" 失败。
pub async fn ensure_sshd_runtime(state: &AppState, trace: &str) -> ApiResult<()> {
    if tokio::fs::metadata("/run/sshd")
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Ok(());
    }
    let out = priv_exec(
        state,
        "mkdir",
        &["-p".into(), "-m".into(), "0755".into(), "/run/sshd".into()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "准备 SSH 运行目录", &out));
    }
    Ok(())
}

pub fn bad_cmd_error(trace_id: &str, what: &str, output: &CmdOutput) -> ApiError {
    let detail = output.stderr.trim();
    let detail = if detail.is_empty() {
        output.stdout.trim()
    } else {
        detail
    };
    let detail: String = detail.chars().take(400).collect();
    ApiError::new(
        trace_id,
        StatusCode::UNPROCESSABLE_ENTITY,
        "LINAS-SYS-OP-001",
        "系统操作失败",
        if detail.is_empty() {
            format!("{what}失败")
        } else {
            format!("{what}失败: {detail}")
        },
    )
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<Value> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    raw.and_then(|v| serde_json::from_str(&v).ok())
}

pub async fn put_setting(
    pool: &SqlitePool,
    key: &str,
    value: &Value,
    user_id: &str,
) -> Result<(), sqlx::Error> {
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
    for part in clean.split('/') {
        if !part.is_empty() {
            path.push(part);
        }
    }
    Ok(path)
}

pub fn format_timestamp(value: Option<String>) -> Option<String> {
    value.and_then(|v| {
        DateTime::parse_from_rfc3339(&v)
            .ok()
            .map(|d| d.to_rfc3339_opts(SecondsFormat::Millis, true))
    })
}

pub struct NasJson<T>(pub T);

impl<S, T> FromRequest<S> for NasJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let trace_id = req
            .extensions()
            .get::<crate::request_id::RequestId>()
            .map(|id| id.0.clone())
            .unwrap_or_default();
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection(&trace_id, rejection)),
        }
    }
}

fn json_rejection(trace_id: &str, rejection: JsonRejection) -> ApiError {
    ApiError::bad_request(
        trace_id,
        format!(
            "请求体不是合法 JSON、缺少必填字段或包含未知字段: {}",
            rejection.body_text().chars().take(160).collect::<String>()
        ),
    )
}

/// Execute a local-console-only whole-disk erase through the privileged helper with a 12h timeout.
pub async fn priv_wipe(
    state: &AppState,
    program: &str,
    args: &[String],
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    let op_id = new_id();
    let body = (op_id.clone(), program.to_string(), args.to_vec());
    let budget =
        linasd_priv::policy::WIPE_TIMEOUT_SECS + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "WipeDeviceCancelable",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            spawn_cancel_on_timeout(&state.config.priv_bus_address, &op_id);
            return Err(priv_error(trace_id, program, PrivCallError::Timeout));
        }
        Err(e) => return Err(priv_error(trace_id, program, e)),
    };
    serde_json::from_str::<Value>(&raw)
        .map(CmdOutput::from)
        .map_err(|e| {
            tracing::error!(error=%e, "decode wipe result failed");
            ApiError::internal(trace_id)
        })
}

/// 语义化设置 ZFS ARC 上限：服务端返回 u64，必须按 u64 解码（修复旧代码按 String 解码导致永远 Decode 失败的问题）。
pub async fn priv_set_zfs_arc_max(state: &AppState, bytes: u64, trace_id: &str) -> ApiResult<u64> {
    priv_call_reply_at(
        &state.config.priv_bus_address,
        "SetZfsArcMax",
        &(bytes,),
        45,
    )
    .await
    .map_err(|e| priv_error(trace_id, "zfs_arc_max", e))
}

pub async fn priv_configure_docker_data_root(
    state: &AppState,
    data_root: &str,
    trace_id: &str,
) -> ApiResult<Value> {
    let raw: String = priv_call_reply_at(
        &state.config.priv_bus_address,
        "ConfigureDockerDataRoot",
        &(data_root.to_string(),),
        700,
    )
    .await
    .map_err(|e| priv_error(trace_id, "docker_data_root", e))?;
    serde_json::from_str(&raw).map_err(|_| ApiError::internal(trace_id))
}

pub async fn priv_configure_docker_mirrors(
    state: &AppState,
    mirrors: &[String],
    live_restore: bool,
    trace_id: &str,
) -> ApiResult<bool> {
    let raw: String = priv_call_reply_at(
        &state.config.priv_bus_address,
        "ConfigureDockerMirrors",
        &(mirrors.to_vec(), live_restore),
        45,
    )
    .await
    .map_err(|e| priv_error(trace_id, "docker_mirrors", e))?;
    let v: Value = serde_json::from_str(&raw).map_err(|_| ApiError::internal(trace_id))?;
    Ok(v["reloaded"].as_bool().unwrap_or(false))
}

/// 通过 linasd-priv 语义接口同步 `/run/linas/webdav/<name>` bind 挂载视图（只读绑定强制 MS_RDONLY）。
pub async fn priv_sync_webdav_bindings(
    state: &AppState,
    bindings: &[(String, String, bool)],
    trace_id: &str,
) -> ApiResult<Value> {
    let budget = 120 + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let body = bindings.to_vec();
    let raw: String = priv_call_reply_at(
        &state.config.priv_bus_address,
        "SyncWebdavBindings",
        &(body,),
        budget,
    )
    .await
    .map_err(|e| priv_error(trace_id, "webdav-bindings", e))?;
    serde_json::from_str::<Value>(&raw).map_err(|e| {
        tracing::error!(error = %e, "decode SyncWebdavBindings failed");
        ApiError::internal(trace_id)
    })
}

/// 流式写入非活动 A/B 根槽位并做读回 SHA-256 校验；返回 `(operation_id, result_json)`。
/// 调用方可通过 `priv_cancel_operation` 传入的 operation_id 主动取消写入。
pub async fn priv_write_slot_image(
    state: &AppState,
    operation_id: &str,
    source_path: &str,
    target_partlabel: &str,
    expected_sha256: &str,
    expected_size: u64,
    trace_id: &str,
) -> ApiResult<Value> {
    let body = (
        operation_id.to_string(),
        source_path.to_string(),
        target_partlabel.to_string(),
        expected_sha256.to_string(),
        expected_size,
    );
    let budget = linasd_priv::policy::SLOT_WRITE_TIMEOUT_SECS
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "WriteSlotImage",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            priv_cancel_operation(state, operation_id).await;
            return Err(priv_error(
                trace_id,
                target_partlabel,
                PrivCallError::Timeout,
            ));
        }
        Err(e) => return Err(priv_error(trace_id, target_partlabel, e)),
    };
    serde_json::from_str::<Value>(&raw).map_err(|e| {
        tracing::error!(error=%e, "decode WriteSlotImage failed");
        ApiError::internal(trace_id)
    })
}

pub async fn priv_reset_inactive_slot(
    state: &AppState,
    target_partlabel: &str,
    trace_id: &str,
) -> ApiResult<Value> {
    let raw: String = priv_call_reply_at(
        &state.config.priv_bus_address,
        "ResetInactiveSlot",
        &(target_partlabel.to_string(),),
        90,
    )
    .await
    .map_err(|e| priv_error(trace_id, target_partlabel, e))?;
    serde_json::from_str::<Value>(&raw).map_err(|_| ApiError::internal(trace_id))
}

pub async fn priv_preserve_identity_files(state: &AppState, trace_id: &str) -> ApiResult<Value> {
    let raw: String = priv_call_reply_at(
        &state.config.priv_bus_address,
        "PreserveIdentityFiles",
        &(),
        120,
    )
    .await
    .map_err(|e| priv_error(trace_id, "preserve-identity", e))?;
    serde_json::from_str::<Value>(&raw).map_err(|_| ApiError::internal(trace_id))
}

// ---------- Docker / Virsh / Replication 领域 D-Bus 封装（替代通用 Execute 直通） ----------

fn decode_cmd_output(raw: &str, target: &str, trace_id: &str) -> ApiResult<CmdOutput> {
    serde_json::from_str::<Value>(raw)
        .map(CmdOutput::from)
        .map_err(|e| {
            tracing::error!(error = %e, target, "decode domain priv result failed");
            ApiError::internal(trace_id)
        })
}

pub async fn priv_docker_exec(
    state: &AppState,
    args: &[String],
    stdin: Option<&str>,
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    let op_id = new_id();
    let body = (
        args.to_vec(),
        stdin.unwrap_or("").to_string(),
        op_id.clone(),
    );
    let budget = linasd_priv::policy::docker_domain_timeout_secs(args)
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "DockerDomainExec",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            spawn_cancel_on_timeout(&state.config.priv_bus_address, &op_id);
            return Err(priv_error(trace_id, "docker", PrivCallError::Timeout));
        }
        Err(e) => return Err(priv_error(trace_id, "docker", e)),
    };
    decode_cmd_output(&raw, "docker", trace_id)
}

pub async fn priv_virsh_exec(
    state: &AppState,
    args: &[String],
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    let mut sub_args = args;
    if sub_args.first().map(String::as_str) == Some("-c") {
        if sub_args.get(1).map(String::as_str) != Some("qemu:///system") {
            return Err(ApiError::field(trace_id, "virsh", "禁止指定非本地 qemu:///system 的连接 URI"));
        }
        sub_args = &sub_args[2..];
    }
    if sub_args.first().map(|a| a.as_str()) == Some("--connect")
        || sub_args.first().map(|a| a.starts_with("--connect=")).unwrap_or(false)
    {
        return Err(ApiError::field(trace_id, "virsh", "禁止指定 --connect 远端连接"));
    }
    let op_id = new_id();
    let body = (sub_args.to_vec(), op_id.clone());
    let budget = linasd_priv::policy::VIRSH_DOMAIN_TIMEOUT_SECS
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "VirshDomainExec",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            spawn_cancel_on_timeout(&state.config.priv_bus_address, &op_id);
            return Err(priv_error(trace_id, "virsh", PrivCallError::Timeout));
        }
        Err(e) => return Err(priv_error(trace_id, "virsh", e)),
    };
    decode_cmd_output(&raw, "virsh", trace_id)
}

fn replication_site_json(site: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "host": row_str(site, "host"),
        "port": site.try_get::<i64, _>("port").unwrap_or(22),
        "username": row_str(site, "username"),
        "key_path": row_str(site, "key_path"),
        "known_hosts_path": row_str(site, "known_hosts_path"),
    })
}

pub async fn priv_replication_ssh(
    state: &AppState,
    site: &sqlx::sqlite::SqliteRow,
    remote_zfs_args: &[&str],
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    let site_json = replication_site_json(site).to_string();
    let zfs_args: Vec<String> = remote_zfs_args.iter().map(|s| (*s).to_string()).collect();
    let op_id = new_id();
    let body = (site_json, zfs_args, op_id.clone());
    let budget = linasd_priv::policy::REPLICATION_SSH_TIMEOUT_SECS
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "ReplicationSshRun",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            spawn_cancel_on_timeout(&state.config.priv_bus_address, &op_id);
            return Err(priv_error(trace_id, "ssh", PrivCallError::Timeout));
        }
        Err(e) => return Err(priv_error(trace_id, "ssh", e)),
    };
    decode_cmd_output(&raw, "ssh", trace_id)
}

pub async fn priv_replication_transfer(
    state: &AppState,
    direction: &str,
    site: &sqlx::sqlite::SqliteRow,
    send_args: Vec<String>,
    recv_dataset: &str,
    limit_kibps: i64,
    resume: bool,
    trace_id: &str,
) -> ApiResult<CmdOutput> {
    let site_json = replication_site_json(site).to_string();
    let op_id = new_id();
    let body = (
        direction.to_string(),
        site_json,
        send_args,
        recv_dataset.to_string(),
        limit_kibps,
        resume,
        op_id.clone(),
    );
    let budget = linasd_priv::policy::PIPELINE_TIMEOUT_SECS
        + linasd_priv::policy::CLIENT_TIMEOUT_MARGIN_SECS;
    let raw: String = match priv_call_reply_at(
        &state.config.priv_bus_address,
        "ReplicationTransfer",
        &body,
        budget,
    )
    .await
    {
        Ok(v) => v,
        Err(PrivCallError::Timeout) => {
            spawn_cancel_on_timeout(&state.config.priv_bus_address, &op_id);
            return Err(priv_error(trace_id, "replication-transfer", PrivCallError::Timeout));
        }
        Err(e) => return Err(priv_error(trace_id, "replication-transfer", e)),
    };
    decode_cmd_output(&raw, "replication-transfer", trace_id)
}
