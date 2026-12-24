use std::{ffi::{CStr, CString}, fs, sync::{Mutex, OnceLock}, time::Duration};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    AppState, audit,
    audit::AuditEntry,
    auth::{AuthContext, Role, ensure_enrolled},
    crypto::verify_password,
    error::{ApiError, ApiResult, FieldError},
    request_id::RequestId,
};

const LOCALE_KEY: &str = "system.locale";
const DEVICE_NAME_KEY: &str = "system.device_name";
const TIMEZONE_KEY: &str = "system.timezone";
const NTP_KEY: &str = "system.ntp";
const NTP_RUNTIME_KEY: &str = "system.ntp.runtime";
const NTP_UNSYNCED_RULE_ID: &str = "019a0000-0000-7000-8000-000000000020";
const NTP_ALERT_RESOURCE_ID: &str = "ntp";
const INSTALLATION_UUID_KEY: &str = "system.installation_id";

fn iso(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn client_ip(headers: &HeaderMap, state: &AppState) -> String {
    if state.config.trust_proxy
        && let Some(raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = raw.split(',').next()
    {
        let candidate = first.trim();
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            return candidate.to_string();
        }
    }
    "127.0.0.1".into()
}

fn user_agent(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(512)
        .collect()
}

fn parse_if_match(headers: &HeaderMap, trace_id: &str) -> ApiResult<i64> {
    let raw = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| ApiError::bad_request(trace_id, "缺少 If-Match 版本号"))?;
    raw.trim_start_matches("W/")
        .trim_matches('"')
        .parse::<i64>()
        .map_err(|_| ApiError::bad_request(trace_id, "If-Match 版本号格式不正确"))
}

fn with_etag(status: StatusCode, body: &Value, version: i64) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("\"{version}\"")) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

fn require_read(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    ensure_enrolled(ctx, trace_id)?;
    if ctx.effective_role.rank() < Role::Operator.rank() {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "缺少查看系统设置的权限",
        ));
    }
    Ok(())
}

fn require_write(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    ensure_enrolled(ctx, trace_id)?;
    if !ctx.capabilities.contains(&"system.manage") {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "缺少 system.manage 能力",
        ));
    }
    Ok(())
}

fn valid_locale(locale: &str) -> bool {
    matches!(locale, "zh-CN" | "en-US")
}

fn validate_device_name(name: &str) -> Result<(), &'static str> {
    let count = name.chars().count();
    if !(1..=64).contains(&count) || name.trim().is_empty() {
        return Err("长度必须为 1–64 个字符且不能全为空白");
    }
    if name.chars().any(char::is_control) {
        return Err("不能包含控制字符");
    }
    Ok(())
}

struct SettingRow {
    value: String,
    version: i64,
    updated_at: String,
    updated_by: Option<String>,
}

async fn load_setting(state: &AppState, key: &str, trace_id: &str) -> ApiResult<SettingRow> {
    let row = sqlx::query(
        "SELECT value, version, updated_at, updated_by FROM system_settings WHERE key = ?",
    )
    .bind(key)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, key, "load system setting failed");
        ApiError::internal(trace_id)
    })?
    .ok_or_else(|| ApiError::internal(trace_id))?;
    Ok(SettingRow {
        value: row.try_get("value").map_err(|e| {
            tracing::error!(error = %e, key, "decode system setting value failed");
            ApiError::internal(trace_id)
        })?,
        version: row.try_get("version").unwrap_or_default(),
        updated_at: row.try_get("updated_at").unwrap_or_default(),
        updated_by: row.try_get("updated_by").unwrap_or(None),
    })
}

fn parse_setting_string(raw: &str, trace_id: &str) -> ApiResult<String> {
    serde_json::from_str::<String>(raw).map_err(|e| {
        tracing::error!(error = %e, "decode system setting json failed");
        ApiError::internal(trace_id)
    })
}

async fn update_setting(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &AuthContext,
    key: &str,
    action: &str,
    new_value: &str,
    expected_version: i64,
    trace_id: &str,
) -> ApiResult<Value> {
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin system setting update failed");
        ApiError::internal(trace_id)
    })?;
    let row = sqlx::query("SELECT value, version, updated_at, updated_by FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load setting for update failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    let current_version: i64 = row.try_get("version").unwrap_or_default();
    let old_raw: String = row.try_get("value").unwrap_or_default();
    if current_version != expected_version {
        let old_value: Value = serde_json::from_str(&old_raw).unwrap_or(Value::Null);
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "系统设置已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", current_version)
        .with_extra("current", json!({
            "value": old_value,
            "version": current_version,
            "updated_at": row.try_get::<String, _>("updated_at").unwrap_or_default(),
            "updated_by": row.try_get::<Option<String>, _>("updated_by").unwrap_or(None)
        })));
    }
    let old_value: Value = serde_json::from_str(&old_raw).unwrap_or(Value::Null);
    let new_json = serde_json::to_string(new_value).map_err(|e| {
        tracing::error!(error = %e, "encode setting value failed");
        ApiError::internal(trace_id)
    })?;
    let current = iso(Utc::now());
    let updated = sqlx::query(
        "UPDATE system_settings SET value = ?, updated_by = ?, updated_at = ?, version = version + 1 \
         WHERE key = ? AND version = ?",
    )
    .bind(&new_json)
    .bind(&ctx.user.id)
    .bind(&current)
    .bind(key)
    .bind(expected_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update system setting failed");
        ApiError::internal(trace_id)
    })?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::internal(trace_id));
    }
    let new_value_json: Value = serde_json::from_str(&new_json).unwrap_or(Value::Null);
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(headers, state)),
            user_agent: Some(&user_agent(headers)),
            action,
            resource_type: "system_setting",
            resource_id: Some(key),
            outcome: "success",
            reason: None,
            metadata: json!({"from": old_value, "to": new_value_json}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write system setting audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit system setting update failed");
        ApiError::internal(trace_id)
    })?;
    Ok(json!({
        "version": expected_version + 1,
        "updated_at": current,
        "updated_by": ctx.user.id
    }))
}

fn setting_body(field: &str, value: &str, row: &SettingRow) -> Value {
    json!({
        field: value,
        "version": row.version,
        "updated_at": row.updated_at,
        "updated_by": row.updated_by
    })
}

pub async fn get_locale(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let row = load_setting(&state, LOCALE_KEY, trace_id).await?;
    let locale = parse_setting_string(&row.value, trace_id)?;
    Ok(with_etag(
        StatusCode::OK,
        &setting_body("locale", &locale, &row),
        row.version,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleReq {
    pub locale: String,
}

pub async fn put_locale(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<LocaleReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_write(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段"))?;
    if !valid_locale(&body.locale) {
        return Err(ApiError::validation(
            trace_id,
            "系统默认语言不符合约束",
            vec![FieldError::new("locale", "允许值为 zh-CN、en-US")],
        ));
    }
    let expected_version = parse_if_match(&headers, trace_id)?;
    let updated = update_setting(
        &state,
        &headers,
        &ctx,
        LOCALE_KEY,
        "system.locale.updated",
        &body.locale,
        expected_version,
        trace_id,
    )
    .await?;
    let version = updated["version"].as_i64().unwrap_or(expected_version + 1);
    let mut response = json!({"locale": body.locale});
    if let (Some(target), Some(source)) = (response.as_object_mut(), updated.as_object()) {
        for (k, v) in source {
            target.insert(k.clone(), v.clone());
        }
    }
    Ok(with_etag(StatusCode::OK, &response, version))
}

pub async fn get_device_name(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let row = load_setting(&state, DEVICE_NAME_KEY, trace_id).await?;
    let name = parse_setting_string(&row.value, trace_id)?;
    Ok(with_etag(
        StatusCode::OK,
        &setting_body("device_name", &name, &row),
        row.version,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceNameReq {
    pub device_name: String,
}

pub async fn patch_device_name(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<DeviceNameReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_write(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段"))?;
    validate_device_name(&body.device_name).map_err(|reason| {
        ApiError::validation(
            trace_id,
            "设备名称不符合约束",
            vec![FieldError::new("device_name", reason)],
        )
    })?;
    let expected_version = parse_if_match(&headers, trace_id)?;
    let updated = update_setting(
        &state,
        &headers,
        &ctx,
        DEVICE_NAME_KEY,
        "system.device_name.updated",
        &body.device_name,
        expected_version,
        trace_id,
    )
    .await?;
    let version = updated["version"].as_i64().unwrap_or(expected_version + 1);
    let mut response = json!({"device_name": body.device_name});
    if let (Some(target), Some(source)) = (response.as_object_mut(), updated.as_object()) {
        for (k, v) in source {
            target.insert(k.clone(), v.clone());
        }
    }
    Ok(with_etag(StatusCode::OK, &response, version))
}

fn build_id() -> &'static str {
    static BUILD_ID: OnceLock<String> = OnceLock::new();
    BUILD_ID.get_or_init(|| {
        let Ok(exe) = std::env::current_exe() else {
            return "unavailable".into();
        };
        let Ok(mut file) = fs::File::open(exe) else {
            return "unavailable".into();
        };
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            match std::io::Read::read(&mut file, &mut buffer) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buffer[..n]),
                Err(_) => return "unavailable".into(),
            }
        }
        let digest = hasher.finalize();
        digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
    })
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn serial_number() -> Option<String> {
    let uuid = read_trimmed("/sys/class/dmi/id/product_uuid")?;
    let lower = uuid.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "none"
            | "not specified"
            | "not applicable"
            | "unknown"
            | "00000000-0000-0000-0000-000000000000"
            | "ffffffff-ffff-ffff-ffff-ffffffffffff"
    ) {
        return None;
    }
    let digest = Sha256::digest(uuid.as_bytes());
    Some(digest.iter().take(6).map(|b| format!("{b:02X}")).collect())
}

fn machine_id() -> Option<String> {
    let id = read_trimmed("/etc/machine-id")
        .or_else(|| read_trimmed("/var/lib/dbus/machine-id"))?;
    if id.len() > 64 || id.chars().any(char::is_control) {
        return None;
    }
    Some(id)
}

async fn installation_uuid(state: &AppState, trace_id: &str) -> ApiResult<String> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
            .bind(INSTALLATION_UUID_KEY)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load installation uuid failed");
                ApiError::internal(trace_id)
            })?;
    if let Some(raw) = existing
        && let Ok(value) = serde_json::from_str::<String>(&raw)
        && Uuid::parse_str(&value).is_ok()
    {
        return Ok(value);
    }
    let generated = Uuid::now_v7().to_string();
    let value = serde_json::to_string(&generated).map_err(|e| {
        tracing::error!(error = %e, "encode installation uuid failed");
        ApiError::internal(trace_id)
    })?;
    let current = iso(Utc::now());
    sqlx::query(
        "INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version) \
         VALUES (?, ?, ?, 0, NULL, ?, 1)",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(INSTALLATION_UUID_KEY)
    .bind(&value)
    .bind(&current)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "create installation uuid failed");
        ApiError::internal(trace_id)
    })?;
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(INSTALLATION_UUID_KEY)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload installation uuid failed");
            ApiError::internal(trace_id)
        })?;
    serde_json::from_str::<String>(&stored).map_err(|e| {
        tracing::error!(error = %e, "decode installation uuid failed");
        ApiError::internal(trace_id)
    })
}

pub async fn get_system_identity(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let locale_row = load_setting(&state, LOCALE_KEY, trace_id).await?;
    let default_locale = parse_setting_string(&locale_row.value, trace_id)?;
    let device_row = load_setting(&state, DEVICE_NAME_KEY, trace_id).await?;
    let device_name = parse_setting_string(&device_row.value, trace_id)?;
    let installation_uuid = installation_uuid(&state, trace_id).await?;
    let serial = serial_number();
    let machine = machine_id();
    Ok(Json(json!({
        "product_name": "LINAS",
        "version": env!("CARGO_PKG_VERSION"),
        "build_id": build_id(),
        "device_name": device_name,
        "hostname": state.config.hostname,
        "serial_number": serial,
        "serial_available": serial.is_some(),
        "machine_id": machine,
        "machine_id_available": machine.is_some(),
        "installation_uuid": installation_uuid,
        "default_locale": default_locale
    })))
}


async fn priv_set_timezone(state: &AppState, timezone: &str, trace_id: &str) -> ApiResult<()> {
    let address = state.config.priv_bus_address.clone();
    let timezone = timezone.to_string();
    let call = async move {
        let builder = match address.as_deref() {
            Some(address) => zbus::connection::Builder::address(address)?,
            None => zbus::connection::Builder::system()?,
        };
        let connection = builder.build().await?;
        let reply = connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                "SetTimezone",
                &(timezone,),
            )
            .await?;
        let _: () = reply.body().deserialize()?;
        Ok::<(), zbus::Error>(())
    };
    match tokio::time::timeout(Duration::from_secs(10), call).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            tracing::error!(%error, "call linasd-priv SetTimezone failed");
            Err(ApiError::new(
                trace_id,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-DEPENDENCY",
                "外部依赖不可用",
                "特权代理 linasd-priv 调用失败，系统时区未修改",
            )
            .with_extra("dependency", "linasd-priv"))
        }
        Err(_) => {
            tracing::error!("call linasd-priv SetTimezone timed out");
            Err(ApiError::new(
                trace_id,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-DEPENDENCY",
                "外部依赖不可用",
                "特权代理 linasd-priv 响应超时，系统时区未修改",
            )
            .with_extra("dependency", "linasd-priv"))
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NtpConfig {
    enabled: bool,
    servers: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct NtpRuntime {
    last_attempt_at: Option<String>,
    last_sync_at: Option<String>,
    last_sync_offset_seconds: Option<f64>,
    last_result: Option<String>,
    last_error: Option<String>,
}

fn valid_ntp_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || !value.contains('.') {
        return false;
    }
    if value.bytes().any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.')) {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
    }) {
        return false;
    }
    labels.last().is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn validate_ntp_servers(servers: &[String]) -> Result<(), &'static str> {
    if servers.is_empty() || servers.len() > 4 {
        return Err("NTP 服务器数量必须为 1–4 个");
    }
    let mut all_loopback = true;
    for server in servers {
        let ip = server.parse::<std::net::IpAddr>().ok();
        if ip.is_none() && !valid_ntp_hostname(server) {
            return Err("每项必须是合法域名或纯 IP 地址，不接受协议前缀、端口或空白");
        }
        if let Some(ip) = ip {
            if !ip.is_loopback() {
                all_loopback = false;
            }
        } else if !matches!(
            server.to_ascii_lowercase().as_str(),
            "localhost" | "localhost.localdomain"
        ) {
            all_loopback = false;
        }
    }
    if all_loopback {
        return Err("NTP 服务器不能全部为本机地址");
    }
    Ok(())
}

fn parse_ntp_config(raw: &str, trace_id: &str) -> ApiResult<NtpConfig> {
    serde_json::from_str::<NtpConfig>(raw).map_err(|e| {
        tracing::error!(error = %e, "decode system.ntp setting failed");
        ApiError::internal(trace_id)
    })
}

fn parse_ntp_runtime(raw: &str, trace_id: &str) -> ApiResult<NtpRuntime> {
    serde_json::from_str::<NtpRuntime>(raw).map_err(|e| {
        tracing::error!(error = %e, "decode system.ntp.runtime setting failed");
        ApiError::internal(trace_id)
    })
}

fn parse_chrony_ref_time(raw: &str) -> Option<String> {
    let raw = raw.trim();
    NaiveDateTime::parse_from_str(raw, "%a %b %e %H:%M:%S %Y")
        .or_else(|_| NaiveDateTime::parse_from_str(raw, "%a %b %d %H:%M:%S %Y"))
        .ok()
        .map(|dt| iso(dt.and_utc()))
}

async fn priv_get_ntp_snapshot(state: &AppState, trace_id: &str) -> Value {
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address.as_deref() {
            Some(address) => zbus::connection::Builder::address(address)?,
            None => zbus::connection::Builder::system()?,
        };
        let connection = builder.build().await?;
        let reply = connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                "GetNtpStatus",
                &(),
            )
            .await?;
        let raw: String = reply.body().deserialize()?;
        Ok::<String, zbus::Error>(raw)
    };
    let result = tokio::time::timeout(Duration::from_secs(8), call).await;
    let parsed = match result {
        Ok(Ok(raw)) => serde_json::from_str::<Value>(&raw).ok(),
        Ok(Err(error)) => {
            tracing::warn!(%error, trace_id, "query linasd-priv NTP status failed");
            None
        }
        Err(_) => {
            tracing::warn!(trace_id, "query linasd-priv NTP status timed out");
            None
        }
    };
    parsed.unwrap_or_else(|| {
        json!({
            "tracking_ok": false,
            "leap_status": null,
            "offset_seconds": null,
            "ref_time": null,
            "sources_total": 0,
            "sources_reachable": 0,
            "error": "linasd-priv 不可用或响应超时"
        })
    })
}

fn ntp_view(
    config: &NtpConfig,
    row: &SettingRow,
    runtime: &NtpRuntime,
    snapshot: &Value,
) -> Value {
    let tracking_ok = snapshot["tracking_ok"].as_bool().unwrap_or(false);
    let leap_status = snapshot["leap_status"].as_str();
    let reachable = snapshot["sources_reachable"].as_i64().unwrap_or(0);
    let now = Utc::now();
    let config_age = DateTime::parse_from_rfc3339(&row.updated_at)
        .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds())
        .unwrap_or(i64::MAX);
    let failed_recently = runtime.last_result.as_deref() == Some("failed")
        && runtime
            .last_attempt_at
            .as_deref()
            .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
            .is_some_and(|dt| (now - dt.with_timezone(&Utc)).num_seconds().abs() <= 30);
    let status = if !config.enabled {
        "unsynchronized"
    } else if tracking_ok && leap_status == Some("Normal") {
        "synchronized"
    } else if !tracking_ok {
        "error"
    } else if reachable > 0 {
        "syncing"
    } else if failed_recently {
        "error"
    } else if config_age <= 30 {
        "syncing"
    } else {
        "error"
    };
    let last_sync_at = runtime
        .last_sync_at
        .clone()
        .or_else(|| snapshot["ref_time"].as_str().and_then(parse_chrony_ref_time));
    let last_error = if status == "error" {
        runtime
            .last_error
            .clone()
            .or_else(|| snapshot["error"].as_str().map(str::to_string))
            .or_else(|| Some("NTP 服务器全部不可达或时钟尚未同步".to_string()))
    } else {
        None
    };
    json!({
        "enabled": config.enabled,
        "servers": config.servers,
        "status": status,
        "offset_seconds": snapshot["offset_seconds"],
        "last_sync_at": last_sync_at,
        "last_sync_offset_seconds": runtime.last_sync_offset_seconds,
        "last_attempt_at": runtime.last_attempt_at,
        "last_result": runtime.last_result,
        "last_error": last_error,
        "sources_total": snapshot["sources_total"],
        "sources_reachable": snapshot["sources_reachable"],
        "version": row.version,
        "updated_at": row.updated_at,
        "updated_by": row.updated_by
    })
}

async fn evaluate_ntp_alert(state: &AppState, view: &Value, trace_id: &str) {
    let status = view["status"].as_str().unwrap_or("error");
    let now = iso(Utc::now());
    if status == "error" {
        let servers = view["servers"].clone();
        let last_error = view["last_error"].clone();
        let summary = "NTP 时间同步异常";
        let result = sqlx::query(
            "INSERT OR IGNORE INTO alerts \
             (id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, \
              first_seen_at, last_seen_at, created_at, updated_at) \
             VALUES (?, ?, 'warning', 'active', 'system', ?, ?, ?, 1, ?, ?, ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(NTP_UNSYNCED_RULE_ID)
        .bind(NTP_ALERT_RESOURCE_ID)
        .bind(summary)
        .bind(json!({"last_error": last_error, "servers": servers}).to_string())
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .execute(&state.pool)
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, trace_id, code = "NTP_UNSYNCED", "record NTP unsynced alert failed");
        } else {
            tracing::warn!(trace_id, code = "NTP_UNSYNCED", "NTP 未同步，已触发 warning 告警");
        }
    } else if let Err(error) = sqlx::query(
        "UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ? \
         WHERE rule_id = ? AND resource_type = 'system' AND resource_id = ? AND state IN ('active', 'acknowledged')",
    )
    .bind(&now)
    .bind(&now)
    .bind(NTP_UNSYNCED_RULE_ID)
    .bind(NTP_ALERT_RESOURCE_ID)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(%error, trace_id, "resolve NTP unsynced alert failed");
    }
}

async fn load_ntp_state(
    state: &AppState,
    trace_id: &str,
) -> ApiResult<(NtpConfig, SettingRow, NtpRuntime)> {
    let config_row = load_setting(state, NTP_KEY, trace_id).await?;
    let config = parse_ntp_config(&config_row.value, trace_id)?;
    let runtime_row = load_setting(state, NTP_RUNTIME_KEY, trace_id).await?;
    let runtime = parse_ntp_runtime(&runtime_row.value, trace_id)?;
    Ok((config, config_row, runtime))
}

pub async fn get_ntp(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let (config, row, runtime) = load_ntp_state(&state, trace_id).await?;
    let snapshot = priv_get_ntp_snapshot(&state, trace_id).await;
    let view = ntp_view(&config, &row, &runtime, &snapshot);
    evaluate_ntp_alert(&state, &view, trace_id).await;
    Ok(with_etag(StatusCode::OK, &view, row.version))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtpConfigReq {
    pub enabled: bool,
    pub servers: Vec<String>,
}

async fn priv_set_ntp(
    state: &AppState,
    enabled: bool,
    servers: &[String],
    trace_id: &str,
) -> ApiResult<()> {
    let address = state.config.priv_bus_address.clone();
    let servers = servers.to_vec();
    let call = async move {
        let builder = match address.as_deref() {
            Some(address) => zbus::connection::Builder::address(address)?,
            None => zbus::connection::Builder::system()?,
        };
        let connection = builder.build().await?;
        let reply = connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                "SetNtp",
                &(enabled, servers),
            )
            .await?;
        let _: () = reply.body().deserialize()?;
        Ok::<(), zbus::Error>(())
    };
    let outcome = tokio::time::timeout(Duration::from_secs(15), call).await;
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            tracing::error!(%error, trace_id, "call linasd-priv SetNtp failed");
            Err(ntp_dependency_error(trace_id, "特权代理 linasd-priv 配置 NTP 失败，系统时间配置未修改"))
        }
        Err(_) => {
            tracing::error!(trace_id, "call linasd-priv SetNtp timed out");
            Err(ntp_dependency_error(trace_id, "特权代理 linasd-priv 响应超时，系统时间配置未修改"))
        }
    }
}

fn ntp_dependency_error(trace_id: &str, detail: &str) -> ApiError {
    ApiError::new(
        trace_id,
        StatusCode::SERVICE_UNAVAILABLE,
        "LINAS-DEPENDENCY",
        "外部依赖不可用",
        detail,
    )
    .with_extra("dependency", "chrony")
    .retryable()
}

pub async fn put_ntp(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<NtpConfigReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_write(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    if let Err(reason) = validate_ntp_servers(&body.servers) {
        return Err(ApiError::field(trace_id, "servers", reason));
    }
    let expected_version = parse_if_match(&headers, trace_id)?;
    let _guard = state.audit_lock.lock().await;
    let old_row = load_setting(&state, NTP_KEY, trace_id).await?;
    let old_config = parse_ntp_config(&old_row.value, trace_id)?;
    if old_row.version != expected_version {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "NTP 配置已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", old_row.version)
        .with_extra("current", json!({
            "enabled": old_config.enabled,
            "servers": old_config.servers,
            "version": old_row.version,
            "updated_at": old_row.updated_at,
            "updated_by": old_row.updated_by
        })));
    }
    priv_set_ntp(&state, body.enabled, &body.servers, trace_id).await?;
    let current_dt = Utc::now();
    let current = iso(current_dt);
    let new_config = NtpConfig {
        enabled: body.enabled,
        servers: body.servers,
    };
    let new_json = serde_json::to_string(&new_config).map_err(|e| {
        tracing::error!(error = %e, "encode ntp setting failed");
        ApiError::internal(trace_id)
    })?;
    let runtime_row = load_setting(&state, NTP_RUNTIME_KEY, trace_id).await?;
    let mut runtime = parse_ntp_runtime(&runtime_row.value, trace_id)?;
    if body.enabled {
        runtime.last_attempt_at = Some(current.clone());
        runtime.last_result = Some("pending".into());
        runtime.last_error = None;
    } else {
        runtime.last_result = Some("disabled".into());
        runtime.last_error = None;
    }
    let runtime_json = serde_json::to_string(&runtime).map_err(|e| {
        tracing::error!(error = %e, "encode ntp runtime failed");
        ApiError::internal(trace_id)
    })?;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin ntp update failed");
        ApiError::internal(trace_id)
    })?;
    let updated = sqlx::query(
        "UPDATE system_settings SET value = ?, updated_by = ?, updated_at = ?, version = version + 1 \
         WHERE key = ? AND version = ?",
    )
    .bind(&new_json)
    .bind(&ctx.user.id)
    .bind(&current)
    .bind(NTP_KEY)
    .bind(expected_version)
    .execute(&mut *tx)
    .await;
    let updated = match updated {
        Ok(result) if result.rows_affected() == 1 => result,
        Ok(_) => {
            drop(tx);
            let _ = priv_set_ntp(&state, old_config.enabled, &old_config.servers, trace_id).await;
            return Err(ApiError::internal(trace_id));
        }
        Err(e) => {
            tracing::error!(error = %e, "update ntp setting failed");
            drop(tx);
            let _ = priv_set_ntp(&state, old_config.enabled, &old_config.servers, trace_id).await;
            return Err(ApiError::internal(trace_id));
        }
    };
    let _ = updated;
    let runtime_updated = sqlx::query(
        "UPDATE system_settings SET value = ?, updated_at = ?, version = version + 1 WHERE key = ?",
    )
    .bind(&runtime_json)
    .bind(&current)
    .bind(NTP_RUNTIME_KEY)
    .execute(&mut *tx)
    .await;
    if let Err(e) = runtime_updated {
        tracing::error!(error = %e, "update ntp runtime failed");
        drop(tx);
        let _ = priv_set_ntp(&state, old_config.enabled, &old_config.servers, trace_id).await;
        return Err(ApiError::internal(trace_id));
    }
    let audit_result = audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "system.ntp.updated",
            resource_type: "system_setting",
            resource_id: Some(NTP_KEY),
            outcome: "success",
            reason: None,
            metadata: json!({
                "from": {"enabled": old_config.enabled, "servers": old_config.servers},
                "to": {"enabled": new_config.enabled, "servers": new_config.servers}
            }),
        },
    )
    .await;
    if let Err(e) = audit_result {
        tracing::error!(error = %e, "write ntp audit failed");
        drop(tx);
        let _ = priv_set_ntp(&state, old_config.enabled, &old_config.servers, trace_id).await;
        return Err(ApiError::internal(trace_id));
    }
    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "commit ntp update failed");
        let _ = priv_set_ntp(&state, old_config.enabled, &old_config.servers, trace_id).await;
        return Err(ApiError::internal(trace_id));
    }
    let new_row = SettingRow {
        value: new_json,
        version: expected_version + 1,
        updated_at: current.clone(),
        updated_by: Some(ctx.user.id.clone()),
    };
    let snapshot = priv_get_ntp_snapshot(&state, trace_id).await;
    let view = ntp_view(&new_config, &new_row, &runtime, &snapshot);
    evaluate_ntp_alert(&state, &view, trace_id).await;
    Ok(with_etag(StatusCode::OK, &view, new_row.version))
}

pub async fn sync_ntp_now(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let _guard = state.audit_lock.lock().await;
    let (config, _config_row, runtime) = load_ntp_state(&state, trace_id).await?;
    if !config.enabled {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-STATE-001",
            "当前状态不允许",
            "NTP 未启用，无法立即同步",
        ));
    }
    let now = Utc::now();
    if let Some(raw) = runtime.last_attempt_at.as_deref()
        && let Ok(previous) = DateTime::parse_from_rfc3339(raw)
    {
        let elapsed = (now - previous.with_timezone(&Utc)).num_seconds();
        if elapsed < 5 {
            let wait = 5 - elapsed;
            return Err(ApiError::new(
                trace_id,
                StatusCode::CONFLICT,
                "LINAS-BUSY",
                "对象忙",
                "距上次同步不足 5 秒，请稍后重试",
            )
            .with_extra("retry_after_seconds", wait));
        }
    }
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address.as_deref() {
            Some(address) => zbus::connection::Builder::address(address)?,
            None => zbus::connection::Builder::system()?,
        };
        let connection = builder.build().await?;
        let reply = connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                "SyncNtp",
                &(),
            )
            .await?;
        let raw: String = reply.body().deserialize()?;
        Ok::<String, zbus::Error>(raw)
    };
    let outcome = tokio::time::timeout(Duration::from_secs(15), call).await;
    let (ok, offset, message) = match outcome {
        Ok(Ok(raw)) => match serde_json::from_str::<Value>(&raw) {
            Ok(value) => (
                value["ok"].as_bool().unwrap_or(false),
                value["offset_seconds"].as_f64(),
                value["message"].as_str().unwrap_or("").to_string(),
            ),
            Err(error) => {
                tracing::error!(%error, trace_id, "decode linasd-priv SyncNtp response failed");
                (false, None, "特权代理返回结果无法解析".to_string())
            }
        },
        Ok(Err(error)) => {
            tracing::error!(%error, trace_id, "call linasd-priv SyncNtp failed");
            (false, None, "特权代理 linasd-priv 调用失败".to_string())
        }
        Err(_) => {
            tracing::error!(trace_id, "call linasd-priv SyncNtp timed out");
            (false, None, "特权代理 linasd-priv 响应超时".to_string())
        }
    };
    let current = iso(now);
    let mut updated_runtime = runtime;
    updated_runtime.last_attempt_at = Some(current.clone());
    if ok {
        updated_runtime.last_sync_at = Some(current.clone());
        updated_runtime.last_sync_offset_seconds = offset;
        updated_runtime.last_result = Some("success".into());
        updated_runtime.last_error = None;
    } else {
        updated_runtime.last_result = Some("failed".into());
        updated_runtime.last_error = Some(if message.is_empty() {
            "NTP 同步失败".into()
        } else {
            message.clone()
        });
    }
    let runtime_json = serde_json::to_string(&updated_runtime).map_err(|e| {
        tracing::error!(error = %e, "encode ntp runtime failed");
        ApiError::internal(trace_id)
    })?;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin ntp sync update failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query("UPDATE system_settings SET value = ?, updated_at = ?, version = version + 1 WHERE key = ?")
        .bind(&runtime_json)
        .bind(&current)
        .bind(NTP_RUNTIME_KEY)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update ntp runtime failed");
            ApiError::internal(trace_id)
        })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "system.ntp.synced",
            resource_type: "system_setting",
            resource_id: Some(NTP_KEY),
            outcome: if ok { "success" } else { "failure" },
            reason: if ok { None } else { Some("sync_failed") },
            metadata: json!({
                "offset_seconds": offset,
                "result": if ok { "success" } else { "failed" },
                "message": if message.is_empty() { None } else { Some(&message) }
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write ntp sync audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit ntp sync update failed");
        ApiError::internal(trace_id)
    })?;
    if !ok {
        let reason = if message.is_empty() { "NTP 同步失败".to_string() } else { message };
        return Err(ApiError::new(
            trace_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-DEPENDENCY",
            "外部依赖不可用",
            format!("NTP 同步失败：{reason}"),
        )
        .with_extra("dependency", "ntp")
        .with_extra("result", "failed")
        .retryable());
    }
    Ok(Json(json!({
        "result": "success",
        "offset_seconds": offset,
        "synced_at": current,
        "status": "synchronized"
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSystemTimeReq {
    pub utc_time: String,
    pub current_password: String,
    #[serde(default)]
    pub confirm: bool,
}

async fn record_manual_time_failure(
    state: &AppState,
    ctx: &AuthContext,
    source_ip: &str,
    user_agent: &str,
    trace_id: &str,
    requested: DateTime<Utc>,
    delta_seconds: i64,
    reason: &str,
) -> ApiResult<()> {
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, trace_id, "begin manual time failure audit failed");
        ApiError::internal(trace_id)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(source_ip),
            user_agent: Some(user_agent),
            action: "system.time.manual_set",
            resource_type: "system_setting",
            resource_id: Some("system.clock"),
            outcome: "failure",
            reason: Some(reason),
            metadata: json!({
                "severity": "critical",
                "requested_utc_time": iso(requested),
                "delta_seconds": delta_seconds
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, trace_id, "write manual time failure audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, trace_id, "commit manual time failure audit failed");
        ApiError::internal(trace_id)
    })
}

pub async fn set_system_time(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<SetSystemTimeReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_write(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    let parsed = DateTime::parse_from_rfc3339(body.utc_time.trim()).map_err(|_| {
        ApiError::field(trace_id, "utc_time", "必须是带时区的 RFC 3339 时间")
    })?;
    let requested = parsed.with_timezone(&Utc);
    let year = chrono::Datelike::year(&requested);
    if !(2000..=2100).contains(&year) {
        return Err(ApiError::field(trace_id, "utc_time", "年份必须在 2000–2100 之间"));
    }
    let previous = Utc::now();
    let delta_seconds = requested.timestamp() - previous.timestamp();
    if delta_seconds.abs() > 300 && !body.confirm {
        return Err(ApiError::field(
            trace_id,
            "confirm",
            "新时间与当前时间相差超过 5 分钟，需要二次确认",
        ));
    }
    let source_ip = client_ip(&headers, &state);
    let user_agent = user_agent(&headers);
    let _guard = state.audit_lock.lock().await;
    let (ntp_config, _config_row, _runtime) = load_ntp_state(&state, trace_id).await?;
    if ntp_config.enabled {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-STATE-001",
            "当前状态不允许",
            "NTP 已启用，请先关闭 NTP 再手动设置时间",
        ));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    if hash.is_empty() || !verify_password(&body.current_password, hash) {
        let mut tx = state.pool.begin().await.map_err(|e| {
            tracing::error!(error = %e, trace_id, "begin manual time denied audit failed");
            ApiError::internal(trace_id)
        })?;
        audit::append_tx(
            &mut tx,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&ctx.user.id),
                source_ip: Some(&source_ip),
                user_agent: Some(&user_agent),
                action: "system.time.manual_set",
                resource_type: "system_setting",
                resource_id: Some("system.clock"),
                outcome: "denied",
                reason: Some("bad_password"),
                metadata: json!({"requested_utc_time": iso(requested)}),
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, trace_id, "write manual time denied audit failed");
            ApiError::internal(trace_id)
        })?;
        tx.commit().await.map_err(|e| {
            tracing::error!(error = %e, trace_id, "commit manual time denied audit failed");
            ApiError::internal(trace_id)
        })?;
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-001",
            "当前密码不正确",
        ));
    }
    let address = state.config.priv_bus_address.clone();
    let unix_millis = requested.timestamp_millis();
    let call = async move {
        let builder = match address.as_deref() {
            Some(address) => zbus::connection::Builder::address(address)?,
            None => zbus::connection::Builder::system()?,
        };
        let connection = builder.build().await?;
        let reply = connection
            .call_method(
                Some("org.linas.Priv1"),
                "/org/linas/Priv1",
                Some("org.linas.Priv1"),
                "SetSystemTime",
                &(unix_millis,),
            )
            .await?;
        let warning: String = reply.body().deserialize()?;
        Ok::<String, zbus::Error>(warning)
    };
    let warning = match tokio::time::timeout(Duration::from_secs(15), call).await {
        Ok(Ok(warning)) => warning,
        Ok(Err(error)) => {
            tracing::error!(%error, trace_id, "call linasd-priv SetSystemTime failed");
            record_manual_time_failure(
                &state,
                &ctx,
                &source_ip,
                &user_agent,
                trace_id,
                requested,
                delta_seconds,
                "privileged_agent_failed",
            )
            .await?;
            return Err(ntp_dependency_error(
                trace_id,
                "特权代理 linasd-priv 设置系统时间失败，系统时钟未修改",
            ));
        }
        Err(_) => {
            tracing::error!(trace_id, "call linasd-priv SetSystemTime timed out");
            record_manual_time_failure(
                &state,
                &ctx,
                &source_ip,
                &user_agent,
                trace_id,
                requested,
                delta_seconds,
                "privileged_agent_timeout",
            )
            .await?;
            return Err(ntp_dependency_error(
                trace_id,
                "特权代理 linasd-priv 响应超时，系统时钟未修改",
            ));
        }
    };
    let rtc_updated = warning.is_empty();
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, trace_id, "begin manual time audit failed");
        ApiError::internal(trace_id)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&source_ip),
            user_agent: Some(&user_agent),
            action: "system.time.manual_set",
            resource_type: "system_setting",
            resource_id: Some("system.clock"),
            outcome: "success",
            reason: None,
            metadata: json!({
                "severity": "critical",
                "previous_utc_time": iso(previous),
                "new_utc_time": iso(requested),
                "delta_seconds": delta_seconds,
                "rtc_updated": rtc_updated,
                "warning": if warning.is_empty() { None } else { Some(&warning) }
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, trace_id, "write manual time audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, trace_id, "commit manual time audit failed");
        ApiError::internal(trace_id)
    })?;
    let resolve_now = iso(Utc::now());
    if let Err(error) = sqlx::query(
        "UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ? \
         WHERE rule_id = ? AND resource_type = 'system' AND resource_id = ? AND state IN ('active', 'acknowledged')",
    )
    .bind(&resolve_now)
    .bind(&resolve_now)
    .bind(NTP_UNSYNCED_RULE_ID)
    .bind(NTP_ALERT_RESOURCE_ID)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(%error, trace_id, "resolve NTP unsynced alert after manual time failed");
    }
    Ok(Json(json!({
        "utc_time": iso(requested),
        "unix_timestamp": requested.timestamp(),
        "delta_seconds": delta_seconds,
        "rtc_updated": rtc_updated,
        "warnings": if warning.is_empty() { Vec::<String>::new() } else { vec![warning] }
    })))
}

static TZ_LOCK: Mutex<()> = Mutex::new(());

fn restore_tz(previous: Option<std::ffi::OsString>) {
    unsafe {
        if let Some(previous) = previous
            && let Ok(value) = CString::new(std::os::unix::ffi::OsStrExt::as_bytes(previous.as_os_str()))
        {
            libc::setenv(c"TZ".as_ptr(), value.as_ptr(), 1);
        } else {
            libc::unsetenv(c"TZ".as_ptr());
        }
        libc::tzset();
    }
}

fn local_time_preview(
    timezone: &str,
    utc: DateTime<Utc>,
    trace_id: &str,
) -> ApiResult<(String, i32, String)> {
    // glibc does not expose a thread-local IANA timezone API; serialize TZ mutation and restore it.
    let _tz_guard = TZ_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let c_tz = CString::new(timezone).map_err(|_| ApiError::internal(trace_id))?;
    let previous_tz = std::env::var_os("TZ");
    let seconds = utc.timestamp() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let result = unsafe {
        if libc::setenv(c"TZ".as_ptr(), c_tz.as_ptr(), 1) != 0 {
            None
        } else {
            libc::tzset();
            let pointer = libc::localtime_r(&seconds, &mut tm);
            if pointer.is_null() {
                None
            } else {
                let offset = tm.tm_gmtoff as i32;
                let abbreviation = if tm.tm_zone.is_null() {
                    String::new()
                } else {
                    CStr::from_ptr(tm.tm_zone).to_string_lossy().into_owned()
                };
                Some((offset, abbreviation))
            }
        }
    };
    restore_tz(previous_tz);
    let (offset_seconds, abbreviation) = result.ok_or_else(|| {
        tracing::error!(timezone, "localtime_r failed for configured timezone");
        ApiError::internal(trace_id)
    })?;
    let fixed = chrono::FixedOffset::east_opt(offset_seconds).ok_or_else(|| {
        tracing::error!(offset_seconds, "invalid utc offset from tzdata");
        ApiError::internal(trace_id)
    })?;
    let local_time = utc
        .with_timezone(&fixed)
        .to_rfc3339_opts(SecondsFormat::Millis, false);
    Ok((local_time, offset_seconds, abbreviation))
}

fn preview_json(utc: DateTime<Utc>, timezone: &str, trace_id: &str) -> ApiResult<Value> {
    let (local_time, utc_offset_seconds, timezone_abbreviation) =
        local_time_preview(timezone, utc, trace_id)?;
    Ok(json!({
        "utc_time": iso(utc),
        "local_time": local_time,
        "utc_offset_seconds": utc_offset_seconds,
        "timezone_abbreviation": timezone_abbreviation,
        "affected_scheduled_tasks": 0
    }))
}

pub async fn get_timezone(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let row = load_setting(&state, TIMEZONE_KEY, trace_id).await?;
    let timezone = parse_setting_string(&row.value, trace_id)?;
    Ok(with_etag(
        StatusCode::OK,
        &setting_body("timezone", &timezone, &row),
        row.version,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimezoneReq {
    pub timezone: String,
}

pub async fn put_timezone(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<TimezoneReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_write(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段"))?;
    if !crate::account::valid_timezone(&body.timezone) {
        return Err(ApiError::validation(
            trace_id,
            "系统时区不符合约束",
            vec![FieldError::new("timezone", "必须是系统 tzdata 中存在的 IANA 时区")],
        ));
    }
    let expected_version = parse_if_match(&headers, trace_id)?;
    let _guard = state.audit_lock.lock().await;
    let row = sqlx::query("SELECT value, version, updated_at, updated_by FROM system_settings WHERE key = ?")
        .bind(TIMEZONE_KEY)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load timezone setting failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    let current_version: i64 = row.try_get("version").unwrap_or_default();
    let old_raw: String = row.try_get("value").unwrap_or_default();
    let old_timezone = parse_setting_string(&old_raw, trace_id)?;
    if current_version != expected_version {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "系统时区已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", current_version)
        .with_extra("current", json!({
            "value": old_timezone,
            "version": current_version,
            "updated_at": row.try_get::<String, _>("updated_at").unwrap_or_default(),
            "updated_by": row.try_get::<Option<String>, _>("updated_by").unwrap_or(None)
        })));
    }

    priv_set_timezone(&state, &body.timezone, trace_id).await?;
    let current_dt = Utc::now();
    let current = iso(current_dt);
    let preview = preview_json(current_dt, &body.timezone, trace_id)?;
    let new_json = serde_json::to_string(&body.timezone).map_err(|e| {
        tracing::error!(error = %e, "encode timezone setting failed");
        ApiError::internal(trace_id)
    })?;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin timezone update failed");
        ApiError::internal(trace_id)
    })?;
    let updated = sqlx::query(
        "UPDATE system_settings SET value = ?, updated_by = ?, updated_at = ?, version = version + 1 \
         WHERE key = ? AND version = ?",
    )
    .bind(&new_json)
    .bind(&ctx.user.id)
    .bind(&current)
    .bind(TIMEZONE_KEY)
    .bind(expected_version)
    .execute(&mut *tx)
    .await;
    let updated = match updated {
        Ok(result) if result.rows_affected() == 1 => result,
        Ok(_) => {
            drop(tx);
            let _ = priv_set_timezone(&state, &old_timezone, trace_id).await;
            return Err(ApiError::internal(trace_id));
        }
        Err(e) => {
            tracing::error!(error = %e, "update timezone setting failed");
            drop(tx);
            let _ = priv_set_timezone(&state, &old_timezone, trace_id).await;
            return Err(ApiError::internal(trace_id));
        }
    };
    let audit_result = audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "system.timezone.updated",
            resource_type: "system_setting",
            resource_id: Some(TIMEZONE_KEY),
            outcome: "success",
            reason: None,
            metadata: json!({"from": old_timezone, "to": body.timezone, "preview": preview}),
        },
    )
    .await;
    if let Err(e) = audit_result {
        tracing::error!(error = %e, "write timezone audit failed");
        drop(tx);
        let _ = priv_set_timezone(&state, &old_timezone, trace_id).await;
        return Err(ApiError::internal(trace_id));
    }
    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "commit timezone update failed");
        let _ = priv_set_timezone(&state, &old_timezone, trace_id).await;
        return Err(ApiError::internal(trace_id));
    }
    let _ = updated;
    let version = expected_version + 1;
    let response = json!({
        "timezone": body.timezone,
        "version": version,
        "updated_at": current,
        "updated_by": ctx.user.id,
        "preview": preview
    });
    Ok(with_etag(StatusCode::OK, &response, version))
}

pub async fn get_system_time(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let row = load_setting(&state, TIMEZONE_KEY, trace_id).await?;
    let timezone = parse_setting_string(&row.value, trace_id)?;
    let utc = Utc::now();
    let preview = preview_json(utc, &timezone, trace_id)?;
    let (ntp_config, ntp_row, ntp_runtime) = load_ntp_state(&state, trace_id).await?;
    let snapshot = priv_get_ntp_snapshot(&state, trace_id).await;
    let ntp = ntp_view(&ntp_config, &ntp_row, &ntp_runtime, &snapshot);
    evaluate_ntp_alert(&state, &ntp, trace_id).await;
    Ok(Json(json!({
        "utc_time": iso(utc),
        "unix_timestamp": utc.timestamp(),
        "timezone": timezone,
        "timezone_version": row.version,
        "local_time": preview["local_time"],
        "utc_offset_seconds": preview["utc_offset_seconds"],
        "timezone_abbreviation": preview["timezone_abbreviation"],
        "ntp": ntp
    })))
}
