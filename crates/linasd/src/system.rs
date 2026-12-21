use std::{fs, sync::OnceLock};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    AppState, audit,
    audit::AuditEntry,
    auth::{AuthContext, Role, ensure_enrolled},
    error::{ApiError, ApiResult, FieldError},
    request_id::RequestId,
};

const LOCALE_KEY: &str = "system.locale";
const DEVICE_NAME_KEY: &str = "system.device_name";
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
