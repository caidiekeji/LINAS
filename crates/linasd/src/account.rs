use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Query, State, rejection::BytesRejection, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{SecondsFormat, Utc};
use image::codecs::webp::WebPEncoder;
use image::{ImageReader, Limits};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::{
    AppState, audit,
    audit::AuditEntry,
    auth::{AuthContext, Role, effective_role, ensure_enrolled},
    crypto::validate_display_name,
    error::{ApiError, ApiResult, FieldError},
    request_id::RequestId,
};

const AVATAR_MAX_BYTES: usize = 2 * 1024 * 1024;
const AVATAR_SIZE: u32 = 256;

fn iso(dt: chrono::DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn client_ip(headers: &HeaderMap, state: &AppState) -> String {
    crate::nas_common::trusted_client_ip(headers, &state.config)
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Preferences {
    pub locale: String,
    pub timezone: Option<String>,
    pub theme: String,
    pub reduce_motion: bool,
    pub page_size: i64,
    /// 用户已明确跳过首次存储池向导；服务器持久化，避免不同浏览器重复弹出。
    #[serde(default)]
    pub storage_setup_skipped: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            locale: "zh-CN".into(),
            timezone: None,
            theme: "system".into(),
            reduce_motion: false,
            page_size: 50,
            storage_setup_skipped: false,
        }
    }
}

pub(crate) fn valid_timezone(tz: &str) -> bool {
    if tz.is_empty()
        || tz.len() > 64
        || tz.starts_with('/')
        || tz.contains("..")
        || tz.contains('\\')
    {
        return false;
    }
    if !tz
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
    {
        return false;
    }
    let path = Path::new("/usr/share/zoneinfo").join(tz);
    path.is_file()
}

fn validate_preferences(prefs: &Preferences, trace_id: &str) -> ApiResult<()> {
    let mut errors = Vec::new();
    if !matches!(prefs.locale.as_str(), "zh-CN" | "en-US") {
        errors.push(FieldError::new("locale", "允许值为 zh-CN、en-US"));
    }
    if let Some(tz) = &prefs.timezone
        && !valid_timezone(tz)
    {
        errors.push(FieldError::new(
            "timezone",
            "必须是系统 tzdata 中存在的 IANA 时区",
        ));
    }
    if !matches!(prefs.theme.as_str(), "light" | "dark" | "system") {
        errors.push(FieldError::new("theme", "允许值为 light、dark、system"));
    }
    if !matches!(prefs.page_size, 20 | 50 | 100) {
        errors.push(FieldError::new("page_size", "允许值为 20、50、100"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(trace_id, "偏好字段不符合约束", errors))
    }
}

async fn load_preferences(pool: &SqlitePool, user_id: &str) -> Result<Preferences, sqlx::Error> {
    let locale_key = format!("user.{user_id}.locale");
    let tz_key = format!("user.{user_id}.tz");
    let prefs_key = format!("user.{user_id}.prefs");
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM system_settings WHERE key IN (?, ?, ?, 'system.locale')",
    )
    .bind(&locale_key)
    .bind(&tz_key)
    .bind(&prefs_key)
    .fetch_all(pool)
    .await?;
    let mut prefs = Preferences::default();
    for (key, value) in rows {
        if key == "system.locale" {
            if let Ok(locale) = serde_json::from_str::<String>(&value)
                && matches!(locale.as_str(), "zh-CN" | "en-US")
            {
                prefs.locale = locale;
            }
        } else if key == locale_key {
            if let Ok(locale) = serde_json::from_str::<String>(&value)
                && matches!(locale.as_str(), "zh-CN" | "en-US")
            {
                prefs.locale = locale;
            }
        } else if key == tz_key {
            prefs.timezone = serde_json::from_str::<String>(&value)
                .ok()
                .filter(|tz| valid_timezone(tz));
        } else if key == prefs_key
            && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&value)
        {
            if let Some(theme) = map.get("theme").and_then(Value::as_str)
                && matches!(theme, "light" | "dark" | "system")
            {
                prefs.theme = theme.to_string();
            }
            if let Some(reduce_motion) = map.get("reduce_motion").and_then(Value::as_bool) {
                prefs.reduce_motion = reduce_motion;
            }
            if let Some(page_size) = map.get("page_size").and_then(Value::as_i64)
                && matches!(page_size, 20 | 50 | 100)
            {
                prefs.page_size = page_size;
            }
            if let Some(skipped) = map.get("storage_setup_skipped").and_then(Value::as_bool) {
                prefs.storage_setup_skipped = skipped;
            }
        }
    }
    Ok(prefs)
}

fn avatars_dir(state: &AppState) -> PathBuf {
    state.config.data_dir.join("avatars")
}

fn avatar_path(state: &AppState, user_id: &str) -> PathBuf {
    avatars_dir(state).join(format!("{user_id}.webp"))
}

fn avatar_url(state: &AppState, user_id: &str) -> Option<String> {
    let path = avatar_path(state, user_id);
    let meta = std::fs::metadata(&path).ok()?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis())
        .unwrap_or(0);
    Some(format!("/api/v1/account/avatar?v={modified}"))
}

async fn build_profile(state: &AppState, user_id: &str, trace_id: &str) -> ApiResult<Value> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, auth_source, status, uid, gid, home_dataset_id, \
         quota_bytes, used_bytes, mfa_required, mfa_methods, must_change_password, last_login_at, version, created_at \
         FROM users WHERE id = ?",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load profile user failed");
        ApiError::internal(trace_id)
    })?
    .ok_or_else(|| ApiError::not_found(trace_id))?;
    let direct = Role::parse(&row.try_get::<String, _>("role").map_err(|e| {
        tracing::error!(error = %e, "decode profile role failed");
        ApiError::internal(trace_id)
    })?);
    let effective = effective_role(&state.pool, user_id, direct)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "compute profile effective role failed");
            ApiError::internal(trace_id)
        })?;
    let group_rows = sqlx::query(
        "SELECT g.id, g.name, g.description, g.kind, g.gid, g.system_role, g.version, rb.role AS role_binding_role \
         FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         LEFT JOIN role_bindings rb ON rb.subject_type = 'group' AND rb.subject_id = g.id \
         WHERE gm.user_id = ? ORDER BY g.kind DESC, g.name COLLATE NOCASE ASC",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load profile groups failed");
        ApiError::internal(trace_id)
    })?;
    let mut groups = Vec::with_capacity(group_rows.len());
    let mut group_bindings = Vec::new();
    for group in &group_rows {
        let binding_role: Option<String> = group.try_get("role_binding_role").map_err(|e| {
            tracing::error!(error = %e, "decode group binding role failed");
            ApiError::internal(trace_id)
        })?;
        let group_value = json!({
            "id": group.try_get::<String, _>("id").unwrap_or_default(),
            "name": group.try_get::<String, _>("name").unwrap_or_default(),
            "description": group.try_get::<String, _>("description").unwrap_or_default(),
            "kind": group.try_get::<String, _>("kind").unwrap_or_default(),
            "gid": group.try_get::<i64, _>("gid").unwrap_or_default(),
            "system_role": group.try_get::<Option<String>, _>("system_role").ok().flatten(),
            "role_binding_role": binding_role,
            "version": group.try_get::<i64, _>("version").unwrap_or_default()
        });
        if let Some(role) = binding_role {
            group_bindings.push(json!({
                "group_id": group.try_get::<String, _>("id").unwrap_or_default(),
                "group_name": group.try_get::<String, _>("name").unwrap_or_default(),
                "role": role
            }));
        }
        groups.push(group_value);
    }
    let mfa_methods: Vec<String> =
        serde_json::from_str(&row.try_get::<String, _>("mfa_methods").map_err(|e| {
            tracing::error!(error = %e, "decode mfa methods failed");
            ApiError::internal(trace_id)
        })?)
        .unwrap_or_default();
    let preferences = load_preferences(&state.pool, user_id).await.map_err(|e| {
        tracing::error!(error = %e, "load preferences failed");
        ApiError::internal(trace_id)
    })?;
    Ok(json!({
        "user": {
            "id": user_id,
            "username": row.try_get::<String, _>("username").unwrap_or_default(),
            "display_name": row.try_get::<String, _>("display_name").unwrap_or_default(),
            "role": direct,
            "effective_role": effective,
            "auth_source": row.try_get::<String, _>("auth_source").unwrap_or_default(),
            "status": row.try_get::<String, _>("status").unwrap_or_default(),
            "uid": row.try_get::<i64, _>("uid").unwrap_or_default(),
            "gid": row.try_get::<i64, _>("gid").unwrap_or_default(),
            "mfa_required": row.try_get::<i64, _>("mfa_required").unwrap_or(0) != 0,
            "mfa_methods": mfa_methods,
            "must_change_password": row.try_get::<i64, _>("must_change_password").unwrap_or(0) != 0,
            "last_login_at": row.try_get::<Option<String>, _>("last_login_at").ok().flatten(),
            "created_at": row.try_get::<String, _>("created_at").unwrap_or_default()
        },
        "effective_role": effective,
        "capabilities": effective.capabilities(),
        "groups": groups,
        "role_sources": {
            "direct": direct,
            "group_bindings": group_bindings
        },
        "home": {
            "dataset_id": row.try_get::<Option<String>, _>("home_dataset_id").ok().flatten(),
            "used_bytes": row.try_get::<i64, _>("used_bytes").unwrap_or_default(),
            "quota_bytes": row.try_get::<i64, _>("quota_bytes").unwrap_or_default()
        },
        "avatar_url": avatar_url(state, user_id),
        "preferences": preferences,
        "version": row.try_get::<i64, _>("version").unwrap_or_default()
    }))
}

pub async fn get_profile(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let profile = build_profile(&state, &ctx.user.id, trace_id).await?;
    Ok(Json(profile))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileReq {
    pub display_name: String,
}

pub async fn update_profile(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<UpdateProfileReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    validate_display_name(&body.display_name)
        .map_err(|reason| ApiError::field(trace_id, "display_name", reason))?;
    let expected_version = parse_if_match(&headers, trace_id)?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin profile update failed");
        ApiError::internal(trace_id)
    })?;
    let current: Option<(i64, String)> =
        sqlx::query_as("SELECT version, display_name FROM users WHERE id = ?")
            .bind(&ctx.user.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load profile version failed");
                ApiError::internal(trace_id)
            })?;
    let Some((current_version, old_name)) = current else {
        return Err(ApiError::not_found(trace_id));
    };
    if current_version != expected_version {
        drop(tx);
        let current = build_profile(&state, &ctx.user.id, trace_id).await?;
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "个人资料已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", current_version)
        .with_extra("current", current));
    }
    let current_time = iso(Utc::now());
    let updated = sqlx::query(
        "UPDATE users SET display_name = ?, version = version + 1, updated_at = ? \
         WHERE id = ? AND version = ?",
    )
    .bind(&body.display_name)
    .bind(&current_time)
    .bind(&ctx.user.id)
    .bind(expected_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update display name failed");
        ApiError::internal(trace_id)
    })?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::conflict(trace_id, "个人资料已被其他操作修改"));
    }
    audit::append_tx(
        &_guard,
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.profile.updated",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({
                "field": "display_name",
                "from": old_name,
                "to": body.display_name,
                "from_version": expected_version,
                "to_version": expected_version + 1
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write profile audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit profile update failed");
        ApiError::internal(trace_id)
    })?;
    let profile = build_profile(&state, &ctx.user.id, trace_id).await?;
    Ok(Json(profile))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePreferencesReq {
    pub locale: String,
    pub timezone: Option<String>,
    pub theme: String,
    pub reduce_motion: bool,
    pub page_size: i64,
    #[serde(default)]
    pub storage_setup_skipped: Option<bool>,
}

async fn upsert_setting_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    key: &str,
    value: &str,
    updated_by: &str,
    now: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version) \
         VALUES (?, ?, ?, 0, ?, ?, 1) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, \
         updated_at = excluded.updated_at, version = system_settings.version + 1",
    )
    .bind(Uuid::now_v7().to_string())
    .bind(key)
    .bind(value)
    .bind(updated_by)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn get_preferences(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let preferences = load_preferences(&state.pool, &ctx.user.id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load preferences failed");
            ApiError::internal(trace_id)
        })?;
    Ok(Json(json!({"preferences": preferences})))
}

pub async fn update_preferences(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<UpdatePreferencesReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    let old_prefs = load_preferences(&state.pool, &ctx.user.id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load old preferences failed");
            ApiError::internal(trace_id)
        })?;
    let new_prefs = Preferences {
        locale: body.locale,
        timezone: body.timezone,
        theme: body.theme,
        reduce_motion: body.reduce_motion,
        page_size: body.page_size,
        storage_setup_skipped: body
            .storage_setup_skipped
            .unwrap_or(old_prefs.storage_setup_skipped),
    };
    validate_preferences(&new_prefs, trace_id)?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin preferences update failed");
        ApiError::internal(trace_id)
    })?;
    let current = iso(Utc::now());
    let locale_key = format!("user.{}.locale", ctx.user.id);
    let tz_key = format!("user.{}.tz", ctx.user.id);
    let prefs_key = format!("user.{}.prefs", ctx.user.id);
    let locale_json = serde_json::to_string(&new_prefs.locale).map_err(|e| {
        tracing::error!(error = %e, "serialize locale failed");
        ApiError::internal(trace_id)
    })?;
    upsert_setting_tx(&mut tx, &locale_key, &locale_json, &ctx.user.id, &current)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "upsert locale failed");
            ApiError::internal(trace_id)
        })?;
    match &new_prefs.timezone {
        Some(tz) => {
            let tz_json = serde_json::to_string(tz).map_err(|e| {
                tracing::error!(error = %e, "serialize timezone failed");
                ApiError::internal(trace_id)
            })?;
            upsert_setting_tx(&mut tx, &tz_key, &tz_json, &ctx.user.id, &current)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "upsert timezone failed");
                    ApiError::internal(trace_id)
                })?;
        }
        None => {
            sqlx::query("DELETE FROM system_settings WHERE key = ? AND key LIKE 'user.%.tz'")
                .bind(&tz_key)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "delete timezone preference failed");
                    ApiError::internal(trace_id)
                })?;
        }
    }
    let prefs_json = serde_json::to_string(&json!({
        "theme": new_prefs.theme,
        "reduce_motion": new_prefs.reduce_motion,
        "page_size": new_prefs.page_size,
        "storage_setup_skipped": new_prefs.storage_setup_skipped
    }))
    .map_err(|e| {
        tracing::error!(error = %e, "serialize preferences failed");
        ApiError::internal(trace_id)
    })?;
    upsert_setting_tx(&mut tx, &prefs_key, &prefs_json, &ctx.user.id, &current)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "upsert preferences failed");
            ApiError::internal(trace_id)
        })?;
    audit::append_tx(
        &_guard,
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.prefs.updated",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"before": old_prefs, "after": new_prefs}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write prefs audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit preferences update failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(json!({"preferences": new_prefs})))
}

fn process_avatar(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let format = image::guess_format(bytes).map_err(|_| "无法识别图片格式".to_string())?;
    if !matches!(
        format,
        image::ImageFormat::Png | image::ImageFormat::Jpeg | image::ImageFormat::WebP
    ) {
        return Err("仅支持 PNG、JPEG、WebP 图片".into());
    }
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| "无法读取图片".to_string())?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| "图片解码失败或尺寸过大".to_string())?;
    let resized = image.resize_to_fill(
        AVATAR_SIZE,
        AVATAR_SIZE,
        image::imageops::FilterType::Lanczos3,
    );
    let mut output = Vec::new();
    resized
        .write_with_encoder(WebPEncoder::new_lossless(&mut output))
        .map_err(|_| "头像编码失败".to_string())?;
    Ok(output)
}

pub async fn upload_avatar(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Bytes, BytesRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        content_type.as_str(),
        "image/png" | "image/jpeg" | "image/webp"
    ) {
        return Err(ApiError::field(
            trace_id,
            "avatar",
            "仅支持 PNG、JPEG、WebP 图片",
        ));
    }
    let bytes = payload.map_err(|_| {
        ApiError::validation(
            trace_id,
            "头像上传失败",
            vec![FieldError::new("avatar", "头像不得超过 2 MiB")],
        )
    })?;
    if bytes.is_empty() || bytes.len() > AVATAR_MAX_BYTES {
        return Err(ApiError::validation(
            trace_id,
            "头像大小必须在 1 字节到 2 MiB 之间",
            vec![FieldError::new("avatar", "头像不得超过 2 MiB")],
        ));
    }
    let encoded = tokio::task::spawn_blocking(move || process_avatar(&bytes))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "avatar worker join failed");
            ApiError::internal(trace_id)
        })?
        .map_err(|reason| ApiError::field(trace_id, "avatar", reason))?;
    let dir = avatars_dir(&state);
    let user_id = ctx.user.id.clone();
    let target = avatar_path(&state, &user_id);
    let encoded_len = encoded.len();
    let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let temp = dir.join(format!("{user_id}.webp.tmp-{}", Uuid::now_v7()));
        std::fs::write(&temp, &encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&temp, &target)?;
        Ok(())
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "avatar write join failed");
        ApiError::internal(trace_id)
    })?;
    if let Err(e) = write_result {
        tracing::error!(error = %e, "write avatar failed");
        return Err(ApiError::internal(trace_id));
    }
    audit::record(
        &state.pool,
        &state.audit_lock,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.avatar.updated",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"bytes": encoded_len, "dimensions": "256x256", "format": "webp"}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write avatar audit failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(
        json!({"avatar_url": avatar_url(&state, &ctx.user.id)}),
    ))
}

pub async fn delete_avatar(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<StatusCode> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let path = avatar_path(&state, &ctx.user.id);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(error = %e, "remove avatar failed");
            return Err(ApiError::internal(trace_id));
        }
    }
    audit::record(
        &state.pool,
        &state.audit_lock,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.avatar.removed",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write avatar removal audit failed");
        ApiError::internal(trace_id)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_avatar(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let path = avatar_path(&state, &ctx.user.id);
    let bytes = std::fs::read(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::not_found(trace_id)
        } else {
            tracing::error!(error = %e, "read avatar failed");
            ApiError::internal(trace_id)
        }
    })?;
    let mut response = (StatusCode::OK, bytes).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/webp"));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(response)
}

// ---------- 个人用量、共享与活动 (F-83) ----------

async fn zfs_usage(state: &AppState) -> Vec<(String, i64, i64)> {
    let Ok(out) = crate::nas_common::priv_exec(
        state,
        "zfs",
        &[
            "list".into(),
            "-Hp".into(),
            "-t".into(),
            "filesystem".into(),
            "-o".into(),
            "name,used,avail".into(),
        ],
        None,
        "account-usage",
    )
    .await
    else {
        return Vec::new();
    };
    if !out.ok {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter_map(|line| {
            let mut p = line.split('\t');
            let name = p.next()?.trim().to_string();
            let used = p.next()?.trim().parse::<i64>().ok()?;
            let avail = p.next()?.trim().parse::<i64>().unwrap_or(0);
            Some((name, used, avail))
        })
        .collect()
}

pub async fn get_usage(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let user =
        sqlx::query("SELECT quota_bytes, used_bytes, home_dataset_id FROM users WHERE id = ?")
            .bind(&ctx.user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| ApiError::internal(trace_id))?
            .ok_or_else(|| ApiError::not_found(trace_id))?;
    let quota = user.try_get::<i64, _>("quota_bytes").unwrap_or(0);
    let used_reported = user.try_get::<i64, _>("used_bytes").unwrap_or(0);
    let home_dataset: Option<String> = user.try_get("home_dataset_id").ok().flatten();
    let datasets = sqlx::query("SELECT id, pool_id, name, mount_path, quota_bytes, encrypted FROM storage_datasets ORDER BY name COLLATE NOCASE")
        .fetch_all(&state.pool).await.map_err(|_| ApiError::internal(trace_id))?;
    let live: HashMap<String, (i64, i64)> = zfs_usage(&state)
        .await
        .into_iter()
        .map(|(n, u, a)| (n, (u, a)))
        .collect();
    let mut rows = Vec::new();
    let mut total_used = 0i64;
    let mut share_count = 0i64;
    for d in &datasets {
        let id: String = d.try_get("id").unwrap_or_default();
        let pool: String = d.try_get("pool_id").unwrap_or_default();
        let name: String = d.try_get("name").unwrap_or_default();
        let zfs_name = format!("{pool}/{name}");
        let (du, avail) = live.get(&zfs_name).copied().unwrap_or((0, 0));
        let dquota: Option<i64> = d.try_get("quota_bytes").ok().flatten();
        // 可见性：主目录、共享 ACL（用户直接或经用户组授予）、已授予共享链接/文件请求的所属数据集
        let acl_visible: i64 = sqlx::query_scalar(
            "SELECT COUNT(1) FROM shares s JOIN share_acls sa ON sa.share_id = s.id \
             WHERE s.dataset_id = ? AND ((sa.subject_type = 'user' AND sa.subject_id = ?) \
             OR (sa.subject_type = 'group' AND sa.subject_id IN (SELECT group_id FROM group_members WHERE user_id = ?)))"
        ).bind(&id).bind(&ctx.user.id).bind(&ctx.user.id).fetch_one(&state.pool).await.unwrap_or(0);
        let link_visible: i64 = sqlx::query_scalar(
            "SELECT COUNT(1) FROM share_links WHERE dataset_id = ? AND created_by = ?",
        )
        .bind(&id)
        .bind(&ctx.user.id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
        let req_visible: i64 = sqlx::query_scalar(
            "SELECT COUNT(1) FROM file_requests WHERE dataset_id = ? AND created_by = ?",
        )
        .bind(&id)
        .bind(&ctx.user.id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
        let is_home = home_dataset.as_deref() == Some(id.as_str());
        if !is_home && acl_visible == 0 && link_visible == 0 && req_visible == 0 {
            continue;
        }
        if is_home {
            total_used += du;
        }
        if is_home || acl_visible > 0 {
            share_count += 1;
        }
        rows.push(json!({
            "id": id, "name": format!("{pool}/{name}"), "mount_path": d.try_get::<String, _>("mount_path").unwrap_or_default(),
            "home": is_home, "shared": acl_visible > 0, "encrypted": d.try_get::<i64, _>("encrypted").unwrap_or(0) != 0,
            "quota_bytes": dquota, "used_bytes": du, "avail_bytes": avail,
            "available": live.contains_key(&zfs_name)
        }));
    }
    if total_used == 0 {
        total_used = used_reported;
    }
    // 共享文件夹授权（含来源 user/group 与权限级别）
    let acl_rows = sqlx::query(
        "SELECT s.id, s.name, s.protocol, s.subpath, s.dataset_id, sd.name AS dataset_name, sa.subject_type, sa.subject_id, sa.permission, g.name AS group_name \
         FROM shares s JOIN storage_datasets sd ON sd.id = s.dataset_id JOIN share_acls sa ON sa.share_id = s.id \
         LEFT JOIN groups g ON g.id = sa.subject_id \
         WHERE (sa.subject_type = 'user' AND sa.subject_id = ?) OR (sa.subject_type = 'group' AND sa.subject_id IN (SELECT group_id FROM group_members WHERE user_id = ?)) \
         ORDER BY s.name COLLATE NOCASE"
    ).bind(&ctx.user.id).bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| ApiError::internal(trace_id))?;
    let shared_folders: Vec<Value> = acl_rows.into_iter().map(|r| {
        let subject_type: String = r.try_get("subject_type").unwrap_or_default();
        json!({
            "share_id": r.try_get::<String, _>("id").unwrap_or_default(), "name": r.try_get::<String, _>("name").unwrap_or_default(),
            "protocol": r.try_get::<String, _>("protocol").unwrap_or_default(), "subpath": r.try_get::<String, _>("subpath").unwrap_or_default(),
            "dataset_id": r.try_get::<String, _>("dataset_id").unwrap_or_default(), "dataset_name": r.try_get::<String, _>("dataset_name").unwrap_or_default(),
            "permission": r.try_get::<String, _>("permission").unwrap_or_default(),
            "source": if subject_type == "group" { "group" } else { "user" },
            "source_name": if subject_type == "group" { r.try_get::<Option<String>, _>("group_name").ok().flatten().unwrap_or_default() } else { ctx.user.username.clone() }
        })
    }).collect();
    let links = sqlx::query("SELECT l.id, l.dataset_id, sd.name AS dataset_name, l.subpath, l.expires_at, l.max_downloads, l.download_count, l.created_at FROM share_links l LEFT JOIN storage_datasets sd ON sd.id = l.dataset_id WHERE l.created_by = ? ORDER BY l.created_at DESC LIMIT 100")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| ApiError::internal(trace_id))?;
    let links_out: Vec<Value> = links.into_iter().map(|r| json!({
        "id": r.try_get::<String, _>("id").unwrap_or_default(), "title": format!("{}/{}", r.try_get::<Option<String>, _>("dataset_name").ok().flatten().unwrap_or_default(), r.try_get::<String, _>("subpath").unwrap_or_default()),
        "expires_at": r.try_get::<Option<String>, _>("expires_at").ok().flatten(), "download_count": r.try_get::<i64, _>("download_count").unwrap_or(0),
        "max_downloads": r.try_get::<Option<i64>, _>("max_downloads").ok().flatten(), "created_at": r.try_get::<String, _>("created_at").unwrap_or_default()
    })).collect();
    let reqs = sqlx::query("SELECT id, title, state, expires_at, received_files, max_files, received_bytes, max_total_bytes FROM file_requests WHERE created_by = ? ORDER BY created_at DESC LIMIT 100")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| ApiError::internal(trace_id))?;
    let reqs_out: Vec<Value> = reqs.into_iter().map(|r| json!({
        "id": r.try_get::<String, _>("id").unwrap_or_default(), "title": r.try_get::<String, _>("title").unwrap_or_default(),
        "state": r.try_get::<String, _>("state").unwrap_or_default(), "expires_at": r.try_get::<String, _>("expires_at").unwrap_or_default(),
        "received_files": r.try_get::<i64, _>("received_files").unwrap_or(0), "max_files": r.try_get::<i64, _>("max_files").unwrap_or(0),
        "received_bytes": r.try_get::<i64, _>("received_bytes").unwrap_or(0), "max_total_bytes": r.try_get::<i64, _>("max_total_bytes").unwrap_or(0)
    })).collect();
    let available = if quota > 0 {
        (quota - total_used).max(0)
    } else {
        0
    };
    Ok(Json(json!({
        "quota_bytes": quota, "used_bytes": total_used, "available_bytes": available,
        "home_dataset_id": home_dataset, "share_count": share_count,
        "datasets": rows, "shared_folders": shared_folders, "links": links_out, "file_requests": reqs_out,
        "updated_at": iso(Utc::now())
    })))
}

#[derive(Debug, Default)]
struct ActivityFilter {
    from: String,
    to: String,
    outcome: Option<String>,
    limit: i64,
    offset: i64,
}

fn parse_activity_filter(q: &HashMap<String, String>, trace_id: &str) -> ApiResult<ActivityFilter> {
    let now = Utc::now();
    let to = match q.get("to").filter(|s| !s.is_empty()) {
        Some(raw) => chrono::DateTime::parse_from_rfc3339(raw)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| ApiError::field(trace_id, "to", "to 必须是 RFC3339 时间"))?,
        None => now,
    };
    let from = match q.get("from").filter(|s| !s.is_empty()) {
        Some(raw) => chrono::DateTime::parse_from_rfc3339(raw)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| ApiError::field(trace_id, "from", "from 必须是 RFC3339 时间"))?,
        None => to - chrono::Duration::days(30),
    };
    if from >= to {
        return Err(ApiError::field(
            trace_id,
            "from",
            "开始时间必须早于结束时间",
        ));
    }
    if to - from > chrono::Duration::days(90) {
        return Err(ApiError::field(
            trace_id,
            "from",
            "活动查询最长 90 天，请缩小日期范围",
        ));
    }
    let outcome = q.get("outcome").filter(|s| !s.is_empty()).cloned();
    if let Some(o) = &outcome {
        if !matches!(o.as_str(), "success" | "denied" | "failure") {
            return Err(ApiError::field(
                trace_id,
                "outcome",
                "outcome 允许 success、denied、failure",
            ));
        }
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(40)
        .clamp(1, 200);
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);
    Ok(ActivityFilter {
        from: iso(from),
        to: iso(to),
        outcome,
        limit,
        offset,
    })
}

fn csv_escape(v: &str) -> String {
    if v.contains(',') || v.contains('"') || v.contains('\n') || v.contains('\r') {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}

pub async fn get_activity(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let f = parse_activity_filter(&q, trace_id)?;
    let export = q.get("format").map(String::as_str) == Some("csv")
        || q.get("export").map(String::as_str) == Some("1");
    let mut sql = String::from(
        "SELECT id, ts, action, resource_type, resource_id, outcome, source_ip, reason FROM audit_events WHERE actor_id = ? AND ts >= ? AND ts <= ?",
    );
    if f.outcome.is_some() {
        sql.push_str(" AND outcome = ?");
    }
    sql.push_str(" ORDER BY rowid DESC");
    if !export {
        sql.push_str(" LIMIT ? OFFSET ?");
    }
    let mut query = sqlx::query(&sql)
        .bind(&ctx.user.id)
        .bind(&f.from)
        .bind(&f.to);
    if let Some(o) = &f.outcome {
        query = query.bind(o);
    }
    if !export {
        query = query
            .bind(if export { 10000 } else { f.limit })
            .bind(f.offset);
    }
    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({
        "id": r.try_get::<String, _>("id").unwrap_or_default(), "ts": r.try_get::<String, _>("ts").unwrap_or_default(),
        "action": r.try_get::<String, _>("action").unwrap_or_default(), "resource_type": r.try_get::<String, _>("resource_type").unwrap_or_default(),
        "resource_id": r.try_get::<Option<String>, _>("resource_id").ok().flatten(), "outcome": r.try_get::<String, _>("outcome").unwrap_or_default(),
        "source_ip": r.try_get::<Option<String>, _>("source_ip").ok().flatten(), "reason": r.try_get::<Option<String>, _>("reason").ok().flatten()
    })).collect();
    if export {
        if items.len() > 10_000 {
            return Err(ApiError::new(
                trace_id,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-VALID-001",
                "导出数据过多",
                "单次导出上限 10000 条，请缩小日期范围",
            ));
        }
        let mut out = String::from("\u{feff}时间,动作,对象类型,对象 ID,结果,来源 IP,原因\n");
        for r in &items {
            let cols = [
                r["ts"].as_str().unwrap_or(""),
                r["action"].as_str().unwrap_or(""),
                r["resource_type"].as_str().unwrap_or(""),
                r["resource_id"].as_str().unwrap_or(""),
                r["outcome"].as_str().unwrap_or(""),
                r["source_ip"].as_str().unwrap_or(""),
                r["reason"].as_str().unwrap_or(""),
            ];
            out.push_str(
                &cols
                    .iter()
                    .map(|c| csv_escape(c))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            out.push('\n');
        }
        let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(|_| ApiError::internal(trace_id))?;
        audit::append_tx(&_guard, &mut tx, AuditEntry {
            actor_type: "user", actor_id: Some(&ctx.user.id), source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)), action: "account.activity.export", resource_type: "audit",
            resource_id: Some(&ctx.user.id), outcome: "success", reason: None,
            metadata: json!({"from": f.from, "to": f.to, "outcome": f.outcome, "count": items.len()})
        }).await.map_err(|_| ApiError::internal(trace_id))?;
        tx.commit()
            .await
            .map_err(|_| ApiError::internal(trace_id))?;
        let mut resp = out.into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"linas-activity.csv\""),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    }
    let next_offset = if items.len() as i64 == f.limit {
        Some(f.offset + f.limit)
    } else {
        None
    };
    Ok(Json(json!({"items": items, "from": f.from, "to": f.to, "limit": f.limit, "offset": f.offset, "next_offset": next_offset})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegenerateRecoveryReq {
    pub current_password: String,
}

pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<RegenerateRecoveryReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    if hash.is_empty() || !crate::crypto::verify_password(&body.current_password, hash) {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-001",
            "当前密码不正确",
        ));
    }
    let mut codes = Vec::with_capacity(10);
    let mut hashes = Vec::with_capacity(10);
    for _ in 0..10 {
        let code = crate::crypto::generate_recovery_code();
        let normalized = crate::crypto::normalize_recovery_code(&code);
        let code_hash = crate::crypto::hash_password(&normalized).map_err(|e| {
            tracing::error!(error = %e, "hash recovery code failed");
            ApiError::internal(trace_id)
        })?;
        codes.push(code);
        hashes.push(code_hash);
    }
    let now = iso(Utc::now());
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    for h in &hashes {
        sqlx::query(
            "INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(&ctx.user.id)
        .bind(h)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    }
    audit::append_tx(
        &_guard,
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.recovery_codes.regenerated",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"count": 10}),
        },
    )
    .await
    .map_err(|_| ApiError::internal(trace_id))?;
    tx.commit()
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    Ok(Json(
        json!({"recovery_codes": codes, "remaining": 10, "note": "旧恢复码已全部失效，新恢复码仅显示一次"}),
    ))
}
