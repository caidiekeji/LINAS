use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Extension, Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    AppState, audit,
    audit::AuditEntry,
    config::Config,
    crypto::{
        MasterKey, hash_password, normalize_recovery_code, random_token, sha256,
        validate_display_name, validate_password, validate_username, verify_password,
    },
    db,
    error::{ApiError, ApiResult, FieldError},
    policy::{self, AuthPolicy},
    request_id::RequestId,
    totp,
};

const USER_COLUMNS: &str = "id, username, display_name, role, auth_source, status, uid, gid, \
    mfa_required, mfa_methods, password_hash, must_change_password, temp_password_expires_at, \
    failed_login_count, locked_until, last_login_at, totp_secret_enc, totp_pending_secret_enc, \
    totp_pending_expires_at, totp_last_step, version";

const SESSION_COOKIE: &str = "linas_session";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Admin,
    Operator,
    User,
}

impl Role {
    pub fn parse(value: &str) -> Self {
        match value {
            "owner" => Self::Owner,
            "admin" => Self::Admin,
            "operator" => Self::Operator,
            _ => Self::User,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::User => "user",
        }
    }

    pub fn rank(self) -> i64 {
        match self {
            Self::Owner => 4,
            Self::Admin => 3,
            Self::Operator => 2,
            Self::User => 1,
        }
    }

    pub fn capabilities(self) -> Vec<&'static str> {
        match self {
            Self::Owner | Self::Admin => vec![
                "system.manage",
                "storage.manage",
                "storage.operate",
                "shares.manage",
                "network.manage",
                "apps.manage",
                "apps.operate",
                "vms.manage",
                "vms.operate",
                "backup.manage",
                "security.manage",
                "updates.manage",
                "monitor.read",
                "files.use",
                "media.use",
                "account.self",
            ],
            Self::Operator => vec![
                "storage.operate",
                "apps.operate",
                "vms.operate",
                "backup.manage",
                "updates.manage",
                "monitor.read",
                "files.use",
                "media.use",
                "account.self",
            ],
            Self::User => vec!["monitor.read", "files.use", "media.use", "account.self"],
        }
    }
}

#[derive(Clone, Debug)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: Role,
    pub auth_source: String,
    pub status: String,
    pub uid: i64,
    pub gid: i64,
    pub mfa_required: bool,
    pub mfa_methods: Vec<String>,
    pub password_hash: Option<String>,
    pub must_change_password: bool,
    pub temp_password_expires_at: Option<String>,
    pub failed_login_count: i64,
    pub locked_until: Option<String>,
    pub last_login_at: Option<String>,
    pub totp_secret_enc: Option<String>,
    pub totp_pending_secret_enc: Option<String>,
    pub totp_pending_expires_at: Option<String>,
    pub totp_last_step: Option<i64>,
    pub version: i64,
}

fn user_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<UserRow, sqlx::Error> {
    let methods_raw: String = row.try_get("mfa_methods")?;
    let mfa_methods: Vec<String> = serde_json::from_str(&methods_raw).unwrap_or_default();
    Ok(UserRow {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        role: Role::parse(row.try_get::<String, _>("role")?.as_str()),
        auth_source: row.try_get("auth_source")?,
        status: row.try_get("status")?,
        uid: row.try_get("uid")?,
        gid: row.try_get("gid")?,
        mfa_required: row.try_get::<i64, _>("mfa_required")? != 0,
        mfa_methods,
        password_hash: row.try_get("password_hash")?,
        must_change_password: row.try_get::<i64, _>("must_change_password")? != 0,
        temp_password_expires_at: row.try_get("temp_password_expires_at")?,
        failed_login_count: row.try_get("failed_login_count")?,
        locked_until: row.try_get("locked_until")?,
        last_login_at: row.try_get("last_login_at")?,
        totp_secret_enc: row.try_get("totp_secret_enc")?,
        totp_pending_secret_enc: row.try_get("totp_pending_secret_enc")?,
        totp_pending_expires_at: row.try_get("totp_pending_expires_at")?,
        totp_last_step: row.try_get("totp_last_step")?,
        version: row.try_get("version")?,
    })
}

fn user_select(where_clause: &str) -> String {
    format!("SELECT {USER_COLUMNS} FROM users WHERE {where_clause}")
}

pub(crate) async fn load_user_by_id(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<UserRow>, sqlx::Error> {
    let row = sqlx::query(&user_select("id = ?"))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(user_from_row).transpose()
}

pub async fn load_user_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<UserRow>, sqlx::Error> {
    let row = sqlx::query(&user_select("username = ?"))
        .bind(username)
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(user_from_row).transpose()
}

#[derive(Clone, Debug)]
pub struct SessionRow {
    pub id: String,
    pub user_id: String,
    pub client_type: String,
    pub device_name: String,
    pub ip: String,
    pub user_agent: String,
    pub mfa_state: String,
    pub state: String,
    pub failed_mfa_count: i64,
    pub remember_device: bool,
    pub mfa_expires_at: Option<String>,
    pub mfa_verified_at: Option<String>,
    pub created_at: String,
    pub last_seen_at: String,
    pub expires_at: String,
}

const SESSION_COLUMNS: &str = "id, user_id, client_type, device_name, ip, user_agent, mfa_state, \
    state, failed_mfa_count, remember_device, mfa_expires_at, mfa_verified_at, created_at, \
    last_seen_at, expires_at";

fn session_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<SessionRow, sqlx::Error> {
    Ok(SessionRow {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        client_type: row.try_get("client_type")?,
        device_name: row.try_get("device_name")?,
        ip: row.try_get("ip")?,
        user_agent: row.try_get("user_agent")?,
        mfa_state: row.try_get("mfa_state")?,
        state: row.try_get("state")?,
        failed_mfa_count: row.try_get("failed_mfa_count")?,
        remember_device: row.try_get::<i64, _>("remember_device")? != 0,
        mfa_expires_at: row.try_get("mfa_expires_at")?,
        mfa_verified_at: row.try_get("mfa_verified_at")?,
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

fn now() -> DateTime<Utc> {
    Utc::now()
}

fn iso(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(crate) fn parse_iso(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn is_past(value: &str) -> bool {
    parse_iso(value).is_none_or(|dt| dt <= now())
}

pub async fn effective_role(
    pool: &SqlitePool,
    user_id: &str,
    direct: Role,
) -> Result<Role, sqlx::Error> {
    if direct == Role::Owner {
        return Ok(Role::Owner);
    }
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT role FROM role_bindings WHERE subject_type = 'user' AND subject_id = ? \
         UNION \
         SELECT rb.role FROM role_bindings rb \
         JOIN group_members gm ON gm.group_id = rb.subject_id \
         WHERE rb.subject_type = 'group' AND gm.user_id = ?",
    )
    .bind(user_id)
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let mut role = direct;
    for (value,) in rows {
        let candidate = Role::parse(&value);
        if candidate.rank() > role.rank() {
            role = candidate;
        }
    }
    Ok(role)
}

fn requires_mfa(role: Role, user: &UserRow, policy: &AuthPolicy) -> bool {
    user.mfa_required
        || (role.rank() >= Role::Admin.rank() && policy.admin_mfa_required)
        || (role == Role::Operator && policy.operator_mfa_required)
        || (role == Role::User && policy.user_mfa_required)
}

fn extraction_failure(trace_id: &str) -> ApiError {
    ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
}

fn client_type_from_request(value: Option<&str>, trace_id: &str) -> Result<String, ApiError> {
    match value.unwrap_or("web") {
        "web" | "desktop" | "pwa" => Ok(value.unwrap_or("web").to_string()),
        _ => Err(ApiError::field(
            trace_id,
            "client_type",
            "允许值为 web、desktop、pwa",
        )),
    }
}

pub(crate) fn client_ip(headers: &HeaderMap, config: &Config) -> String {
    crate::nas_common::trusted_client_ip(headers, config)
}

pub(crate) fn user_agent(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(512)
        .collect()
}

pub(crate) fn session_token_from_headers(headers: &HeaderMap) -> Option<String> {
    if let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = raw.strip_prefix("Bearer ")
        && !token.is_empty()
    {
        return Some(token.trim().to_string());
    }
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookies.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{secure_flag}"
    )
}

fn clear_cookie(secure: bool) -> String {
    session_cookie("", 0, secure)
}

fn with_cookie<T: Serialize>(status: StatusCode, body: &T, cookie: Option<String>) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Some(cookie) = cookie
        && let Ok(value) = HeaderValue::from_str(&cookie)
    {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[derive(Debug, Serialize)]
pub struct UserPublic {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: Role,
    pub auth_source: String,
    pub status: String,
    pub mfa_required: bool,
    pub mfa_methods: Vec<String>,
    pub must_change_password: bool,
    pub last_login_at: Option<String>,
}

impl From<&UserRow> for UserPublic {
    fn from(user: &UserRow) -> Self {
        Self {
            id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            role: user.role,
            auth_source: user.auth_source.clone(),
            status: user.status.clone(),
            mfa_required: user.mfa_required,
            mfa_methods: user.mfa_methods.clone(),
            must_change_password: user.must_change_password,
            last_login_at: user.last_login_at.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SessionPublic {
    pub id: String,
    pub client_type: String,
    pub device_name: String,
    pub ip: String,
    pub user_agent: String,
    pub mfa_state: String,
    pub state: String,
    pub created_at: String,
    pub last_seen_at: String,
    pub expires_at: String,
    pub current: bool,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub status: &'static str,
    pub user: Option<UserPublic>,
    pub effective_role: Option<Role>,
    pub capabilities: Vec<&'static str>,
    pub mfa_methods: Vec<String>,
    pub mfa_enrollment_required: bool,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_codes_remaining: Option<i64>,
}

#[derive(Clone)]
pub struct AuthContext {
    pub session: SessionRow,
    pub user: UserRow,
    pub effective_role: Role,
    pub capabilities: Vec<&'static str>,
    pub mfa_enroll_required: bool,
    pub policy: AuthPolicy,
}

impl axum::extract::FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let trace_id = parts
            .extensions
            .get::<RequestId>()
            .map(|id| id.0.clone())
            .unwrap_or_default();
        let token = session_token_from_headers(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized(&trace_id, "未登录或会话不存在，请重新登录"))?;
        let token_hash = sha256(token.as_bytes());
        let row = sqlx::query(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE token_hash = ?"
        ))
        .bind(token_hash.as_slice())
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load session failed");
            ApiError::internal(&trace_id)
        })?;
        let session = match row
            .as_ref()
            .map(session_from_row)
            .transpose()
            .map_err(|e| {
                tracing::error!(error = %e, "decode session failed");
                ApiError::internal(&trace_id)
            })?
        {
            Some(session) => session,
            None => {
                if let Some(token_ctx) = auth_from_api_token(&state, &token, &token_hash, &trace_id).await? {
                    return Ok(token_ctx);
                }
                return Err(ApiError::unauthorized(&trace_id, "会话不存在或已失效，请重新登录"));
            }
        };

        if session.state != "active" {
            return Err(ApiError::unauthorized(
                &trace_id,
                if session.state == "pending" {
                    "MFA 认证尚未完成"
                } else {
                    "会话已失效，请重新登录"
                },
            ));
        }

        let current = now();
        if is_past(&session.expires_at) {
            sqlx::query("UPDATE sessions SET state = 'expired', updated_at = ? WHERE id = ? AND state = 'active'")
                .bind(iso(current))
                .bind(&session.id)
                .execute(&state.pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "expire session failed");
                    ApiError::internal(&trace_id)
                })?;
            return Err(ApiError::unauthorized(&trace_id, "会话已过期，请重新登录"));
        }

        let policy = policy::load(&state.pool).await.map_err(|e| {
            tracing::error!(error = %e, "load auth policy failed");
            ApiError::internal(&trace_id)
        })?;
        let idle_minutes = if session.client_type == "desktop" {
            policy.desktop_idle_minutes
        } else {
            policy.web_idle_minutes
        };
        let idle_deadline = parse_iso(&session.last_seen_at).unwrap_or(DateTime::<Utc>::MIN_UTC)
            + Duration::minutes(idle_minutes);
        if current > idle_deadline {
            sqlx::query("UPDATE sessions SET state = 'expired', revoked_reason = 'idle_timeout', updated_at = ? WHERE id = ? AND state = 'active'")
                .bind(iso(current))
                .bind(&session.id)
                .execute(&state.pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "expire idle session failed");
                    ApiError::internal(&trace_id)
                })?;
            return Err(ApiError::unauthorized(
                &trace_id,
                "会话因空闲已过期，请重新登录",
            ));
        }

        let user = load_user_by_id(&state.pool, &session.user_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load session user failed");
                ApiError::internal(&trace_id)
            })?
            .ok_or_else(|| ApiError::unauthorized(&trace_id, "账户不存在"))?;

        if user.status != "active" {
            return Err(ApiError::forbidden(
                &trace_id,
                "LINAS-AUTH-DISABLED",
                "账户已停用，请联系管理员",
            ));
        }

        let role = effective_role(&state.pool, &user.id, user.role)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "compute effective role failed");
                ApiError::internal(&trace_id)
            })?;
        let mfa_enroll_required = requires_mfa(role, &user, &policy) && user.mfa_methods.is_empty();

        sqlx::query("UPDATE sessions SET last_seen_at = ?, updated_at = ? WHERE id = ?")
            .bind(iso(current))
            .bind(iso(current))
            .bind(&session.id)
            .execute(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "touch session failed");
                ApiError::internal(&trace_id)
            })?;

        let capabilities = role.capabilities();
        Ok(Self {
            session,
            user,
            effective_role: role,
            capabilities,
            mfa_enroll_required,
            policy,
        })
    }
}

async fn auth_from_api_token(
    state: &AppState,
    _raw_token: &str,
    token_hash: &[u8; 32],
    trace_id: &str,
) -> ApiResult<Option<AuthContext>> {
    let row = sqlx::query("SELECT id, user_id, scopes_json, expires_at FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL")
        .bind(token_hash.as_slice())
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| { tracing::error!(error = %e, "load api token failed"); ApiError::internal(trace_id) })?;
    let Some(row) = row else { return Ok(None); };
    let token_id: String = row.try_get("id").map_err(|_| ApiError::internal(trace_id))?;
    let user_id: String = row.try_get("user_id").map_err(|_| ApiError::internal(trace_id))?;
    let scopes_raw: String = row.try_get("scopes_json").unwrap_or_else(|_| "[]".into());
    let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
    let expires_at: Option<String> = row.try_get("expires_at").unwrap_or(None);
    let current = now();
    if expires_at.as_deref().is_some_and(is_past) {
        return Err(ApiError::auth_error(trace_id, "LINAS-TOKEN-EXPIRED", "API 令牌已过期"));
    }
    let user = load_user_by_id(&state.pool, &user_id).await
        .map_err(|e| { tracing::error!(error = %e, "load token user failed"); ApiError::internal(trace_id) })?
        .ok_or_else(|| ApiError::unauthorized(trace_id, "令牌所属账户不存在"))?;
    if user.status != "active" {
        return Err(ApiError::forbidden(trace_id, "LINAS-AUTH-DISABLED", "账户已停用，请联系管理员"));
    }
    let role = effective_role(&state.pool, &user.id, user.role).await
        .map_err(|e| { tracing::error!(error = %e, "compute token effective role failed"); ApiError::internal(trace_id) })?;
    let policy = policy::load(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load auth policy failed"); ApiError::internal(trace_id) })?;
    if !policy.api_token_enabled {
        return Err(ApiError::forbidden(trace_id, "LINAS-TOKEN-DISABLED", "管理员已禁用 API 令牌"));
    }
    if requires_mfa(role, &user, &policy) && user.mfa_methods.is_empty() {
        return Err(ApiError::forbidden(trace_id, "LINAS-MFA-ENROLL-REQUIRED", "账户必须先完成 MFA 设置才能使用 API 令牌"));
    }
    let now_iso = iso(current);
    let _ = sqlx::query("UPDATE api_tokens SET last_used_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now_iso).bind(&now_iso).bind(&token_id).execute(&state.pool).await;
    let capabilities: Vec<&'static str> = role.capabilities().into_iter().filter(|cap| scopes.iter().any(|s| s == cap)).collect();
    let session = SessionRow {
        id: format!("token:{token_id}"), user_id: user.id.clone(), client_type: "api".into(), device_name: "API Token".into(),
        ip: "127.0.0.1".into(), user_agent: "api-token".into(), mfa_state: "verified".into(), state: "active".into(),
        failed_mfa_count: 0, remember_device: false, mfa_expires_at: None, mfa_verified_at: Some(now_iso.clone()),
        created_at: now_iso.clone(), last_seen_at: now_iso.clone(),
        expires_at: expires_at.unwrap_or_else(|| iso(current + Duration::days(3650))),
    };
    Ok(Some(AuthContext { session, user, effective_role: role, capabilities, mfa_enroll_required: false, policy }))
}

pub fn ensure_enrolled(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    if ctx.user.must_change_password {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "需先修改临时密码",
        ));
    }
    if ctx.mfa_enroll_required {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-MFA-ENROLL-REQUIRED",
            "当前安全策略要求先完成双因素认证绑定",
        ));
    }
    Ok(())
}

pub(crate) async fn load_pending_session(
    state: &AppState,
    headers: &HeaderMap,
    trace_id: &str,
) -> Result<(SessionRow, UserRow), ApiError> {
    let token = session_token_from_headers(headers).ok_or_else(|| {
        ApiError::auth_error(trace_id, "LINAS-AUTH-002", "MFA 挑战不存在，请重新登录")
    })?;
    let token_hash = sha256(token.as_bytes());
    let row = sqlx::query(&format!(
        "SELECT {SESSION_COLUMNS} FROM sessions WHERE token_hash = ?"
    ))
    .bind(token_hash.as_slice())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load pending session failed");
        ApiError::internal(trace_id)
    })?;
    let session = row
        .as_ref()
        .map(session_from_row)
        .transpose()
        .map_err(|e| {
            tracing::error!(error = %e, "decode pending session failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| {
            ApiError::auth_error(trace_id, "LINAS-AUTH-002", "MFA 挑战不存在，请重新登录")
        })?;
    if session.state != "pending" {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "MFA 挑战已失效，请重新登录",
        ));
    }
    if session
        .mfa_expires_at
        .as_deref()
        .map(is_past)
        .unwrap_or(true)
    {
        sqlx::query("UPDATE sessions SET state = 'expired', revoked_reason = 'mfa_timeout', updated_at = ? WHERE id = ? AND state = 'pending'")
            .bind(iso(now()))
            .bind(&session.id)
            .execute(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "expire mfa session failed");
                ApiError::internal(trace_id)
            })?;
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "MFA 挑战已过期，请重新登录",
        ));
    }
    let user = load_user_by_id(&state.pool, &session.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load pending session user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::auth_error(trace_id, "LINAS-AUTH-002", "账户不存在"))?;
    if user.status != "active" {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-DISABLED",
            "账户已停用，请联系管理员",
        ));
    }
    Ok((session, user))
}

/// G-03：同一来源 IP 10 分钟内登录失败达到 20 次后暂时拒绝请求。
fn login_ip_rate_check(ip: &str, record_failure: bool) -> bool {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};
    static FAILS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Vec<Instant>>>> = std::sync::OnceLock::new();
    let map = FAILS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if guard.len() > 10_000 { guard.retain(|_, v| v.iter().any(|t| now.duration_since(*t) < Duration::from_secs(600))); }
    let entry = guard.entry(ip.to_string()).or_default();
    entry.retain(|t| now.duration_since(*t) < Duration::from_secs(600));
    if !record_failure { return entry.len() < 20; }
    if entry.len() >= 20 { return false; }
    entry.push(now);
    true
}

async fn record_login_failure(
    state: &AppState,
    user: Option<&UserRow>,
    headers: &HeaderMap,
    reason: &str,
    trace_id: &str,
) -> ApiResult<()> {
    let config = &state.config;
    let ip_for_detection = client_ip(headers, config);
    if reason != "locked" { login_ip_rate_check(&ip_for_detection, true); }
    audit::record(
        &state.pool,
        &state.audit_lock,
        AuditEntry {
            actor_type: if user.is_some() { "user" } else { "system" },
            actor_id: user.map(|u| u.id.as_str()),
            source_ip: Some(&ip_for_detection),
            user_agent: Some(&user_agent(headers)),
            action: "auth.login.failure",
            resource_type: "auth",
            resource_id: None,
            outcome: "failure",
            reason: Some(reason),
            metadata: json!({"reason": reason}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    crate::incidents::detect_auth_failure(state, user.map(|u| u.id.as_str()), &ip_for_detection).await;
    Ok(())
}

struct SessionExpiry {
    expires_at: String,
    max_age_secs: i64,
}

fn active_expiry(remember_device: bool, policy: &AuthPolicy) -> SessionExpiry {
    let current = now();
    let duration = if remember_device {
        Duration::days(policy.remember_device_days)
    } else {
        Duration::hours(policy.session_absolute_hours)
    };
    SessionExpiry {
        expires_at: iso(current + duration),
        max_age_secs: duration.num_seconds(),
    }
}

async fn evict_old_sessions(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    max_sessions: i64,
    current: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let active_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = ? AND state = 'active'")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await?;
    let overflow = active_count - max_sessions + 1;
    if overflow > 0 {
        sqlx::query(
            "UPDATE sessions SET state = 'revoked', revoked_reason = 'evicted', updated_at = ? \
             WHERE id IN (SELECT id FROM sessions WHERE user_id = ? AND state = 'active' \
             ORDER BY last_seen_at ASC, id ASC LIMIT ?)",
        )
        .bind(iso(current))
        .bind(user_id)
        .bind(overflow)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub(crate) async fn create_active_session(
    state: &AppState,
    user: &UserRow,
    role: Role,
    client_type: &str,
    device_name: &str,
    ip: &str,
    ua: &str,
    remember_device: bool,
    policy: &AuthPolicy,
    trace_id: &str,
) -> ApiResult<Response> {
    let current = now();
    let expiry = active_expiry(remember_device, policy);
    let token = random_token(32);
    let token_hash = sha256(token.as_bytes());
    let session_id = Uuid::now_v7().to_string();
    let enrollment_required = requires_mfa(role, user, policy) && user.mfa_methods.is_empty();
    let mfa_verified_at = if user.mfa_methods.is_empty() {
        None
    } else if requires_mfa(role, user, policy) {
        Some(iso(current))
    } else {
        None
    };

    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin session transaction failed");
        ApiError::internal(trace_id)
    })?;
    evict_old_sessions(&mut tx, &user.id, policy.max_concurrent_sessions, current)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "evict sessions failed");
            ApiError::internal(trace_id)
        })?;
    sqlx::query(
        "INSERT INTO sessions \
         (id, user_id, token_hash, client_type, device_name, ip, user_agent, mfa_state, state, remember_device, mfa_verified_at, created_at, last_seen_at, expires_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 'passed', 'active', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&session_id)
    .bind(&user.id)
    .bind(token_hash.as_slice())
    .bind(client_type)
    .bind(device_name)
    .bind(ip)
    .bind(ua)
    .bind(i64::from(remember_device))
    .bind(&mfa_verified_at)
    .bind(iso(current))
    .bind(iso(current))
    .bind(&expiry.expires_at)
    .bind(iso(current))
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "insert session failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query(
        "UPDATE users SET last_login_at = ?, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(iso(current))
    .bind(iso(current))
    .bind(&user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update login timestamp failed");
        ApiError::internal(trace_id)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&user.id),
            source_ip: Some(ip),
            user_agent: Some(ua),
            action: "auth.login.success",
            resource_type: "session",
            resource_id: Some(&session_id),
            outcome: "success",
            reason: None,
            metadata: json!({
                "client_type": client_type,
                "mfa_enrollment_required": enrollment_required,
                "mfa_verified": mfa_verified_at.is_some()
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit session failed");
        ApiError::internal(trace_id)
    })?;

    let mut updated_user = user.clone();
    updated_user.last_login_at = Some(iso(current));
    let body = LoginResponse {
        status: "active",
        user: Some(UserPublic::from(&updated_user)),
        effective_role: Some(role),
        capabilities: role.capabilities(),
        mfa_methods: user.mfa_methods.clone(),
        mfa_enrollment_required: enrollment_required,
        expires_at: expiry.expires_at.clone(),
        recovery_codes_remaining: None,
    };
    Ok(with_cookie(
        StatusCode::OK,
        &body,
        Some(session_cookie(
            &token,
            expiry.max_age_secs,
            state.config.cookie_secure,
        )),
    ))
}

pub(crate) async fn finish_pending_session(
    state: &AppState,
    session: &SessionRow,
    user: &UserRow,
    headers: &HeaderMap,
    token: &str,
    trace_id: &str,
    totp_step: Option<i64>,
    recovery_code_id: Option<&str>,
    passkey_update: Option<(&str, &str)>,
) -> ApiResult<Response> {
    let policy = policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        ApiError::internal(trace_id)
    })?;
    let role = effective_role(&state.pool, &user.id, user.role)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "compute effective role failed");
            ApiError::internal(trace_id)
        })?;
    let current = now();
    let expiry = active_expiry(session.remember_device, &policy);
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin mfa completion failed");
        ApiError::internal(trace_id)
    })?;
    if let Some(step) = totp_step {
        let updated = sqlx::query(
            "UPDATE users SET totp_last_step = ?, updated_at = ?              WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        )
        .bind(step)
        .bind(iso(current))
        .bind(&user.id)
        .bind(step)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update totp step failed");
            ApiError::internal(trace_id)
        })?;
        if updated.rows_affected() == 0 {
            return Err(ApiError::auth_error(
                trace_id,
                "LINAS-AUTH-002",
                "验证码已使用，请等待下一个新的验证码",
            ));
        }
    }
    let mut recovery_remaining = None;
    if let Some(code_id) = recovery_code_id {
        let consumed = sqlx::query(
            "UPDATE recovery_codes SET used_at = ? WHERE id = ? AND user_id = ? AND used_at IS NULL",
        )
        .bind(iso(current))
        .bind(code_id)
        .bind(&user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "consume recovery code failed");
            ApiError::internal(trace_id)
        })?;
        if consumed.rows_affected() == 0 {
            return Err(ApiError::auth_error(
                trace_id,
                "LINAS-AUTH-002",
                "恢复码已使用或无效",
            ));
        }
        recovery_remaining = Some(
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
            )
            .bind(&user.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "count recovery codes failed");
                ApiError::internal(trace_id)
            })?,
        );
    }
    if let Some((passkey_id, passkey_json)) = passkey_update {
        let updated_passkey = sqlx::query(
            "UPDATE passkeys SET passkey_json = ?, last_used_at = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        )
        .bind(passkey_json)
        .bind(iso(current))
        .bind(iso(current))
        .bind(passkey_id)
        .bind(&user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update passkey counter failed");
            ApiError::internal(trace_id)
        })?;
        if updated_passkey.rows_affected() == 0 {
            return Err(ApiError::auth_error(
                trace_id,
                "LINAS-AUTH-002",
                "通行密钥已失效，请重新登录",
            ));
        }
    }
    let activated = sqlx::query(
        "UPDATE sessions SET state = 'active', mfa_state = 'passed', mfa_expires_at = NULL,          mfa_verified_at = ?, failed_mfa_count = 0, last_seen_at = ?, expires_at = ?, updated_at = ?          WHERE id = ? AND state = 'pending'",
    )
    .bind(iso(current))
    .bind(iso(current))
    .bind(&expiry.expires_at)
    .bind(iso(current))
    .bind(&session.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "activate session failed");
        ApiError::internal(trace_id)
    })?;
    if activated.rows_affected() == 0 {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "MFA 挑战已失效，请重新登录",
        ));
    }
    sqlx::query(
        "UPDATE users SET last_login_at = ?, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(iso(current))
    .bind(iso(current))
    .bind(&user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update login timestamp failed");
        ApiError::internal(trace_id)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&user.id),
            source_ip: Some(&client_ip(headers, &state.config)),
            user_agent: Some(&user_agent(headers)),
            action: "auth.login.success",
            resource_type: "session",
            resource_id: Some(&session.id),
            outcome: "success",
            reason: None,
            metadata: json!({
                "client_type": session.client_type,
                "mfa_verified": true,
                "mfa_method": if passkey_update.is_some() {
                    "passkey"
                } else if recovery_remaining.is_some() {
                    "recovery_code"
                } else {
                    "totp"
                },
                "recovery_code_used": recovery_remaining.is_some()
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit mfa completion failed");
        ApiError::internal(trace_id)
    })?;

    let mut updated_user = user.clone();
    updated_user.last_login_at = Some(iso(current));
    let body = LoginResponse {
        status: "active",
        user: Some(UserPublic::from(&updated_user)),
        effective_role: Some(role),
        capabilities: role.capabilities(),
        mfa_methods: user.mfa_methods.clone(),
        mfa_enrollment_required: false,
        expires_at: expiry.expires_at.clone(),
        recovery_codes_remaining: recovery_remaining,
    };
    Ok(with_cookie(
        StatusCode::OK,
        &body,
        Some(session_cookie(
            token,
            expiry.max_age_secs,
            state.config.cookie_secure,
        )),
    ))
}

fn dummy_password_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| hash_password("linas-dummy-password-never-valid").expect("dummy hash"))
}

pub async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "linasd",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

pub async fn onboarding_permanently_done(State(state): State<AppState>, Extension(req): Extension<RequestId>) -> ApiResult<Json<Value>> {
    let owner_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'owner'").fetch_one(&state.pool).await.unwrap_or(0);
    if owner_exists > 0 {
        return Err(ApiError::new(&req.0, StatusCode::GONE, "LINAS-ONBOARDING-DONE", "首次初始化已完成", "首启接口在完成后永久不可用，仅恢复出厂设置后可重新进入"));
    }
    Err(ApiError::new(&req.0, StatusCode::CONFLICT, "LINAS-ONBOARDING-PENDING", "首次初始化尚未完成", "请先完成 Owner 创建后再提交首启完成"))
}

pub async fn setup_status(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
) -> ApiResult<Json<Value>> {
    let owner_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE role = 'owner')")
            .fetch_one(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "query setup status failed");
                ApiError::internal(&req_id.0)
            })?;
    let storage_ready: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM storage_pools)")
            .fetch_one(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "query setup storage state failed");
                ApiError::internal(&req_id.0)
            })?;
    Ok(Json(json!({
        "owner_exists": owner_exists,
        "storage_ready": storage_ready,
        "hostname": state.config.hostname,
        "version": env!("CARGO_PKG_VERSION")
    })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupOwnerReq {
    pub username: String,
    pub display_name: String,
    pub password: String,
}

pub async fn setup_owner(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<SetupOwnerReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    let existing_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&state.pool).await.unwrap_or(0);
    if existing_users > 0 {
        return Err(ApiError::conflict(trace_id, "设备已完成首次初始化，不能重复创建 Owner"));
    }

    let mut field_errors = Vec::new();
    if let Err(reason) = validate_username(&body.username) {
        field_errors.push(FieldError::new("username", reason));
    }
    if let Err(reason) = validate_display_name(&body.display_name) {
        field_errors.push(FieldError::new("display_name", reason));
    }
    if let Err(reason) = validate_password(
        &body.password,
        &body.username,
        &body.display_name,
        &state.config.hostname,
    ) {
        field_errors.push(FieldError::new("password", reason));
    }
    if !field_errors.is_empty() {
        return Err(ApiError::validation(
            trace_id,
            "创建 Owner 的字段不符合约束",
            field_errors,
        ));
    }

    let password_hash = hash_password(&body.password).map_err(|e| {
        tracing::error!(error = %e, "hash password failed");
        ApiError::internal(trace_id)
    })?;
    let current = now();
    let user_id = Uuid::now_v7().to_string();

    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin setup transaction failed");
        ApiError::internal(trace_id)
    })?;
    let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "count users failed");
            ApiError::internal(trace_id)
        })?;
    if user_count > 0 {
        return Err(ApiError::conflict(trace_id, "设备已完成首次初始化，不能重复创建 Owner"));
    }
    let result = sqlx::query(
        "INSERT INTO users \
         (id, username, display_name, role, auth_source, status, uid, gid, mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, version, created_at, updated_at) \
         VALUES (?, ?, ?, 'owner', 'local', 'active', 10000, 20000, 0, '[]', ?, ?, 0, 1, ?, ?)",
    )
    .bind(&user_id)
    .bind(&body.username)
    .bind(&body.display_name)
    .bind(&password_hash)
    .bind(iso(current))
    .bind(iso(current))
    .bind(iso(current))
    .execute(&mut *tx)
    .await;
    if let Err(e) = result {
        tracing::error!(error = %e, "insert owner failed");
        return Err(ApiError::conflict(
            trace_id,
            "Owner 用户名已被占用或初始化冲突",
        ));
    }
    sqlx::query(
        "INSERT INTO group_members (group_id, user_id, created_at) \
         SELECT id, ?, ? FROM groups WHERE name = 'owner'",
    )
    .bind(&user_id)
    .bind(iso(current))
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "add owner group membership failed");
        ApiError::internal(trace_id)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&user_id),
            source_ip: Some(&client_ip(&headers, &state.config)),
            user_agent: Some(&user_agent(&headers)),
            action: "system.owner.created",
            resource_type: "user",
            resource_id: Some(&user_id),
            outcome: "success",
            reason: None,
            metadata: json!({"username": body.username}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit setup failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    crate::nas_common::ensure_os_user(&state, &body.username, 10000, &body.display_name, Some(&body.password), trace_id).await;

    Ok(with_cookie(
        StatusCode::CREATED,
        &json!({
            "user_id": user_id,
            "username": body.username,
            "display_name": body.display_name,
            "role": "owner"
        }),
        None,
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub client_type: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub remember_device: Option<bool>,
}

pub async fn login(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<LoginReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    let client_type = client_type_from_request(body.client_type.as_deref(), trace_id)?;
    if body.username.is_empty() || body.username.chars().count() > 32 {
        return Err(ApiError::field(
            trace_id,
            "username",
            "用户名不能为空且长度不超过 32",
        ));
    }
    if body.password.is_empty() || body.password.chars().count() > 128 {
        return Err(ApiError::field(
            trace_id,
            "password",
            "密码不能为空且长度不超过 128",
        ));
    }
    let device_name: String = body
        .device_name
        .as_deref()
        .unwrap_or("")
        .chars()
        .take(64)
        .collect();
    let remember = body.remember_device.unwrap_or(false);
    let ip = client_ip(&headers, &state.config);
    if !login_ip_rate_check(&ip, false) {
        return Err(ApiError::new(trace_id, StatusCode::TOO_MANY_REQUESTS, "LINAS-RATE-001", "登录尝试过于频繁", "该来源地址登录失败次数过多，请 10 分钟后再试").retryable());
    }
    let ua = user_agent(&headers);

    let policy = policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        ApiError::internal(trace_id)
    })?;
    let existing_user = load_user_by_username(&state.pool, &body.username).await.map_err(|e| { tracing::error!(error = %e, "load user failed"); ApiError::internal(trace_id) })?;
    let dir_binding_enabled: bool = sqlx::query_scalar::<_, i64>("SELECT enabled FROM directory_bindings LIMIT 1").fetch_optional(&state.pool).await.ok().flatten().unwrap_or(0) != 0;
    let local_fallback = existing_user.as_ref().filter(|u| u.auth_source == "local").cloned();
    let should_try_directory = dir_binding_enabled && local_fallback.is_none() && body.username.to_ascii_lowercase() != "owner";
    let user = if should_try_directory {
        match crate::directory::authenticate_directory(&state, &body.username, &body.password, trace_id).await {
            Ok(Some(u)) => Some(u),
            Ok(None) => existing_user.clone(),
            Err(e) => {
                if let Some(local) = local_fallback { Some(local) } else { return Err(e); }
            }
        }
    } else { existing_user };
    let Some(user) = user else {
        let _ = verify_password(&body.password, dummy_password_hash());
        record_login_failure(&state, None, &headers, "unknown_user", trace_id).await?;
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-001",
            "用户名或密码错误",
        ));
    };
    if user.status != "active" {
        record_login_failure(&state, Some(&user), &headers, "account_disabled", trace_id).await?;
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-DISABLED",
            "账户已停用，请联系管理员",
        ));
    }

    let current = now();
    if let Some(locked_until) = &user.locked_until
        && !is_past(locked_until)
    {
        return Err(ApiError::new(
            trace_id,
            StatusCode::LOCKED,
            "LINAS-AUTH-003",
            "账户已锁定",
            "账户已锁定，请在锁定结束后重试",
        )
        .with_extra("locked_until", locked_until.clone()));
    }

    let hash = user.password_hash.as_deref().unwrap_or("");
    let password_ok = if user.auth_source == "directory" { true } else if hash.is_empty() { false } else {
        // Argon2 校验属于 CPU 密集操作，放到阻塞线程池，避免拖慢异步运行时。
        let pw = body.password.clone(); let h = hash.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &h)).await.unwrap_or(false)
    };
    if !password_ok {
        let base_count = if user.locked_until.is_some() {
            0
        } else {
            user.failed_login_count
        };
        let new_count = base_count + 1;
        let mut locked_until: Option<String> = None;
        if new_count >= policy.login_failure_threshold {
            locked_until = Some(iso(current + Duration::minutes(policy.lock_minutes)));
        }
        sqlx::query("UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?")
            .bind(new_count)
            .bind(&locked_until)
            .bind(iso(current))
            .bind(&user.id)
            .execute(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "update failed login counter failed");
                ApiError::internal(trace_id)
            })?;
        record_login_failure(
            &state,
            Some(&user),
            &headers,
            if locked_until.is_some() {
                "locked"
            } else {
                "bad_password"
            },
            trace_id,
        )
        .await?;
        if let Some(until) = locked_until {
            return Err(ApiError::new(
                trace_id,
                StatusCode::LOCKED,
                "LINAS-AUTH-003",
                "账户已锁定",
                format!(
                    "连续登录失败达到上限，账户锁定 {} 分钟",
                    policy.lock_minutes
                ),
            )
            .with_extra("locked_until", until));
        }
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-001",
            "用户名或密码错误",
        ));
    }

    if user.must_change_password
        && user
            .temp_password_expires_at
            .as_deref()
            .is_some_and(is_past)
    {
        record_login_failure(
            &state,
            Some(&user),
            &headers,
            "temp_password_expired",
            trace_id,
        )
        .await?;
        return Err(ApiError::new(
            trace_id,
            StatusCode::GONE,
            "LINAS-EXPIRED",
            "临时密码已过期",
            "临时密码已超过 24 小时有效期，请联系管理员重置密码",
        ));
    }

    let role = effective_role(&state.pool, &user.id, user.role)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "compute effective role failed");
            ApiError::internal(trace_id)
        })?;

    if !user.mfa_methods.is_empty() {
        let token = random_token(32);
        let token_hash = sha256(token.as_bytes());
        let session_id = Uuid::now_v7().to_string();
        let challenge_expiry = iso(current + Duration::minutes(5));
        let _guard = state.audit_lock.lock().await;
        let mut tx = state.pool.begin().await.map_err(|e| {
            tracing::error!(error = %e, "begin mfa challenge failed");
            ApiError::internal(trace_id)
        })?;
        sqlx::query(
            "INSERT INTO sessions \
             (id, user_id, token_hash, client_type, device_name, ip, user_agent, mfa_state, state, remember_device, mfa_expires_at, created_at, last_seen_at, expires_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 'pending', ?, ?, ?, ?, ?, ?)",
        )
        .bind(&session_id)
        .bind(&user.id)
        .bind(token_hash.as_slice())
        .bind(&client_type)
        .bind(&device_name)
        .bind(&ip)
        .bind(&ua)
        .bind(i64::from(remember))
        .bind(&challenge_expiry)
        .bind(iso(current))
        .bind(iso(current))
        .bind(&challenge_expiry)
        .bind(iso(current))
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "insert mfa challenge failed");
            ApiError::internal(trace_id)
        })?;
        audit::append_tx(
            &mut tx,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&user.id),
                source_ip: Some(&ip),
                user_agent: Some(&ua),
                action: "auth.mfa.challenge",
                resource_type: "session",
                resource_id: Some(&session_id),
                outcome: "success",
                reason: None,
                metadata: json!({"methods": user.mfa_methods}),
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "write audit failed");
            ApiError::internal(trace_id)
        })?;
        tx.commit().await.map_err(|e| {
            tracing::error!(error = %e, "commit mfa challenge failed");
            ApiError::internal(trace_id)
        })?;

        let body = LoginResponse {
            status: "mfa_required",
            user: None,
            effective_role: None,
            capabilities: Vec::new(),
            mfa_methods: user.mfa_methods.clone(),
            mfa_enrollment_required: false,
            expires_at: challenge_expiry,
            recovery_codes_remaining: None,
        };
        return Ok(with_cookie(
            StatusCode::OK,
            &body,
            Some(session_cookie(&token, 300, state.config.cookie_secure)),
        ));
    }

    create_active_session(
        &state,
        &user,
        role,
        &client_type,
        &device_name,
        &ip,
        &ua,
        remember,
        &policy,
        trace_id,
    )
    .await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfaCodeReq {
    pub code: String,
}

pub(crate) async fn fail_mfa_attempt(
    state: &AppState,
    session: &SessionRow,
    user: &UserRow,
    headers: &HeaderMap,
    trace_id: &str,
) -> ApiError {
    let attempts = session.failed_mfa_count + 1;
    let expired = attempts >= 5;
    let current = iso(now());
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(error = %e, "begin mfa failure transaction failed");
            return ApiError::internal(trace_id);
        }
    };
    let sql = if expired {
        "UPDATE sessions SET failed_mfa_count = ?, state = 'expired', revoked_reason = 'mfa_failed_limit', updated_at = ? WHERE id = ?"
    } else {
        "UPDATE sessions SET failed_mfa_count = ?, updated_at = ? WHERE id = ?"
    };
    if let Err(e) = sqlx::query(sql)
        .bind(attempts)
        .bind(&current)
        .bind(&session.id)
        .execute(&mut *tx)
        .await
    {
        tracing::error!(error = %e, "update mfa failure counter failed");
        return ApiError::internal(trace_id);
    }
    if let Err(e) = audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&user.id),
            source_ip: Some(&client_ip(headers, &state.config)),
            user_agent: Some(&user_agent(headers)),
            action: "auth.mfa.failure",
            resource_type: "session",
            resource_id: Some(&session.id),
            outcome: "failure",
            reason: if expired {
                Some("attempt_limit")
            } else {
                Some("invalid_code")
            },
            metadata: json!({"attempt": attempts, "expired": expired}),
        },
    )
    .await
    {
        tracing::error!(error = %e, "write audit failed");
        return ApiError::internal(trace_id);
    }
    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "commit mfa failure failed");
        return ApiError::internal(trace_id);
    }
    if expired {
        ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "MFA 验证失败次数过多，请重新登录",
        )
    } else {
        ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            format!("验证码错误或已使用，还可尝试 {} 次", 5 - attempts),
        )
    }
}

pub async fn mfa_verify(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<MfaCodeReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    let (session, _) = load_pending_session(&state, &headers, trace_id).await?;
    let _guard = state.audit_lock.lock().await;
    let user = load_user_by_id(&state.pool, &session.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload pending user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::auth_error(trace_id, "LINAS-AUTH-002", "账户不存在"))?;
    let Some(sealed) = user.totp_secret_enc.as_deref() else {
        return Err(fail_mfa_attempt(&state, &session, &user, &headers, trace_id).await);
    };
    let secret = state.master_key.open(sealed).map_err(|e| {
        tracing::error!(error = %e, "decrypt totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let secret = String::from_utf8(secret).map_err(|e| {
        tracing::error!(error = %e, "decode totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let matched_step = totp::verify(
        &secret,
        body.code.trim(),
        user.totp_last_step.map(|v| v as u64),
        now().timestamp() as u64,
    );
    let Some(step) = matched_step else {
        return Err(fail_mfa_attempt(&state, &session, &user, &headers, trace_id).await);
    };
    let token = session_token_from_headers(&headers).unwrap_or_default();
    finish_pending_session(
        &state,
        &session,
        &user,
        &headers,
        &token,
        trace_id,
        Some(step as i64),
        None,
        None,
    )
    .await
}

pub async fn mfa_recovery(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<MfaCodeReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    let (session, _) = load_pending_session(&state, &headers, trace_id).await?;
    let _guard = state.audit_lock.lock().await;
    let user = load_user_by_id(&state.pool, &session.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload pending user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::auth_error(trace_id, "LINAS-AUTH-002", "账户不存在"))?;
    let normalized = normalize_recovery_code(&body.code);
    if normalized.len() != 10 {
        return Err(fail_mfa_attempt(&state, &session, &user, &headers, trace_id).await);
    }
    let rows = sqlx::query(
        "SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
    )
    .bind(&user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load recovery codes failed");
        ApiError::internal(trace_id)
    })?;
    let mut matched_id: Option<String> = None;
    for row in &rows {
        let id: String = row.try_get("id").unwrap_or_default();
        let hash: String = row.try_get("code_hash").unwrap_or_default();
        if verify_password(&normalized, &hash) {
            matched_id = Some(id);
            break;
        }
    }
    let Some(code_id) = matched_id else {
        return Err(fail_mfa_attempt(&state, &session, &user, &headers, trace_id).await);
    };
    let token = session_token_from_headers(&headers).unwrap_or_default();
    finish_pending_session(
        &state,
        &session,
        &user,
        &headers,
        &token,
        trace_id,
        None,
        Some(&code_id),
        None,
    )
    .await
}

pub async fn logout(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    if let Some(token) = session_token_from_headers(&headers) {
        let token_hash = sha256(token.as_bytes());
        let row = sqlx::query("SELECT id, user_id, state FROM sessions WHERE token_hash = ?")
            .bind(token_hash.as_slice())
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load logout session failed");
                ApiError::internal(trace_id)
            })?;
        if let Some(row) = row {
            let session_id: String = row.try_get("id").unwrap_or_default();
            let user_id: String = row.try_get("user_id").unwrap_or_default();
            let prior_state: String = row.try_get("state").unwrap_or_default();
            if prior_state == "pending" || prior_state == "active" {
                let _guard = state.audit_lock.lock().await;
                let mut tx = state.pool.begin().await.map_err(|e| {
                    tracing::error!(error = %e, "begin logout transaction failed");
                    ApiError::internal(trace_id)
                })?;
                sqlx::query("UPDATE sessions SET state = 'revoked', revoked_reason = 'logout', updated_at = ? WHERE id = ?")
                    .bind(iso(now()))
                    .bind(&session_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "revoke logout session failed");
                        ApiError::internal(trace_id)
                    })?;
                audit::append_tx(
                    &mut tx,
                    AuditEntry {
                        actor_type: "user",
                        actor_id: Some(&user_id),
                        source_ip: Some(&client_ip(&headers, &state.config)),
                        user_agent: Some(&user_agent(&headers)),
                        action: "auth.logout",
                        resource_type: "session",
                        resource_id: Some(&session_id),
                        outcome: "success",
                        reason: None,
                        metadata: json!({}),
                    },
                )
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "write audit failed");
                    ApiError::internal(trace_id)
                })?;
                tx.commit().await.map_err(|e| {
                    tracing::error!(error = %e, "commit logout failed");
                    ApiError::internal(trace_id)
                })?;
            }
        }
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(value) = HeaderValue::from_str(&clear_cookie(state.config.cookie_secure)) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

pub async fn me(
    State(_state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let session = SessionPublic {
        id: ctx.session.id.clone(),
        client_type: ctx.session.client_type.clone(),
        device_name: ctx.session.device_name.clone(),
        ip: ctx.session.ip.clone(),
        user_agent: ctx.session.user_agent.clone(),
        mfa_state: ctx.session.mfa_state.clone(),
        state: ctx.session.state.clone(),
        created_at: ctx.session.created_at.clone(),
        last_seen_at: ctx.session.last_seen_at.clone(),
        expires_at: ctx.session.expires_at.clone(),
        current: true,
    };
    Ok(Json(json!({
        "user": UserPublic::from(&ctx.user),
        "session": session,
        "effective_role": ctx.effective_role,
        "capabilities": ctx.capabilities,
        "mfa_enrollment_required": ctx.mfa_enroll_required,
        "must_change_password": ctx.user.must_change_password,
        "recovery_codes_remaining": sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL"
        ).bind(&ctx.user.id).fetch_one(&_state.pool).await.map_err(|e| {
            tracing::error!(error = %e, "count recovery codes failed");
            ApiError::internal(&req_id.0)
        })?,
    })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordReq {
    pub current_password: String,
    pub new_password: String,
    #[serde(default)]
    pub revoke_other_sessions: Option<bool>,
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<ChangePasswordReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    if ctx.user.auth_source == "directory" {
        return Err(ApiError::new(trace_id, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-DIRECTORY-PASSWORD", "目录账户不能在本机修改密码", "请在目录服务器修改密码；MFA 仍可在本机管理"));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    let current_ok = if hash.is_empty() { false } else {
        let pw = body.current_password.clone(); let h = hash.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &h)).await.unwrap_or(false)
    };
    if !current_ok {
        let _ = record_login_failure(&state, Some(&ctx.user), &headers, "reauth_failed", trace_id)
            .await;
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-001",
            "当前密码不正确",
        ));
    }
    if body.new_password == body.current_password {
        return Err(ApiError::field(
            trace_id,
            "new_password",
            "新密码不得与当前密码相同",
        ));
    }
    if let Err(reason) = validate_password(
        &body.new_password,
        &ctx.user.username,
        &ctx.user.display_name,
        &state.config.hostname,
    ) {
        return Err(ApiError::field(trace_id, "new_password", reason));
    }
    let new_hash = hash_password(&body.new_password).map_err(|e| {
        tracing::error!(error = %e, "hash new password failed");
        ApiError::internal(trace_id)
    })?;
    let revoke_others = body.revoke_other_sessions.unwrap_or(true);
    let current = now();

    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin password change failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, must_change_password = 0, \
         temp_password_expires_at = NULL, version = version + 1, updated_at = ? WHERE id = ?",
    )
    .bind(&new_hash)
    .bind(iso(current))
    .bind(iso(current))
    .bind(&ctx.user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update password failed");
        ApiError::internal(trace_id)
    })?;
    let mut revoked: u64 = 0;
    if revoke_others {
        let result = sqlx::query(
            "UPDATE sessions SET state = 'revoked', revoked_reason = 'password_changed', updated_at = ? \
             WHERE user_id = ? AND id <> ? AND state IN ('pending', 'active')",
        )
        .bind(iso(current))
        .bind(&ctx.user.id)
        .bind(&ctx.session.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "revoke sessions failed");
            ApiError::internal(trace_id)
        })?;
        revoked = result.rows_affected();
    }
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state.config)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.password.changed",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"revoked_other_sessions": revoked}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit password change failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    crate::nas_common::sync_os_password(&state, &ctx.user.username, &body.new_password, trace_id).await;

    Ok(with_cookie(
        StatusCode::OK,
        &json!({"changed": true, "revoked_other_sessions": revoked}),
        None,
    ))
}

pub async fn list_sessions(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    ensure_enrolled(&ctx, &req_id.0)?;
    let rows = sqlx::query(&format!(
        "SELECT {SESSION_COLUMNS} FROM sessions WHERE user_id = ? ORDER BY created_at DESC, id DESC"
    ))
    .bind(&ctx.user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "list sessions failed");
        ApiError::internal(&req_id.0)
    })?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let session = session_from_row(&row).map_err(|e| {
            tracing::error!(error = %e, "decode session failed");
            ApiError::internal(&req_id.0)
        })?;
        items.push(SessionPublic {
            id: session.id.clone(),
            client_type: session.client_type,
            device_name: session.device_name,
            ip: session.ip,
            user_agent: session.user_agent,
            mfa_state: session.mfa_state,
            state: session.state,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            current: session.id == ctx.session.id,
        });
    }
    Ok(Json(json!({"items": items})))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Response> {
    ensure_enrolled(&ctx, &req_id.0)?;
    let current = now();
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin revoke session failed");
        ApiError::internal(&req_id.0)
    })?;
    let result = sqlx::query(
        "UPDATE sessions SET state = 'revoked', revoked_reason = 'user_revoked', updated_at = ? \
         WHERE id = ? AND user_id = ? AND state IN ('pending', 'active')",
    )
    .bind(iso(current))
    .bind(&session_id)
    .bind(&ctx.user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "revoke session failed");
        ApiError::internal(&req_id.0)
    })?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ? AND user_id = ?)")
            .bind(&session_id)
            .bind(&ctx.user.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "check session existence failed");
                ApiError::internal(&req_id.0)
            })?;
    if !exists {
        return Err(ApiError::not_found(&req_id.0));
    }
    if result.rows_affected() > 0 {
        audit::append_tx(
            &mut tx,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&ctx.user.id),
                source_ip: Some(&client_ip(&headers, &state.config)),
                user_agent: Some(&user_agent(&headers)),
                action: "account.session.revoked",
                resource_type: "session",
                resource_id: Some(&session_id),
                outcome: "success",
                reason: None,
                metadata: json!({}),
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "write audit failed");
            ApiError::internal(&req_id.0)
        })?;
    }
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit revoke session failed");
        ApiError::internal(&req_id.0)
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    ensure_enrolled(&ctx, &req_id.0)?;
    let current = now();
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin revoke others failed");
        ApiError::internal(&req_id.0)
    })?;
    let result = sqlx::query(
        "UPDATE sessions SET state = 'revoked', revoked_reason = 'user_revoked', updated_at = ? \
         WHERE user_id = ? AND id <> ? AND state IN ('pending', 'active')",
    )
    .bind(iso(current))
    .bind(&ctx.user.id)
    .bind(&ctx.session.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "revoke other sessions failed");
        ApiError::internal(&req_id.0)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state.config)),
            user_agent: Some(&user_agent(&headers)),
            action: "account.sessions.revoked_others",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"revoked": result.rows_affected()}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(&req_id.0)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit revoke others failed");
        ApiError::internal(&req_id.0)
    })?;
    Ok(Json(json!({"revoked": result.rows_affected()})))
}

pub async fn totp_setup(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    if ctx.user.must_change_password {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "需先修改临时密码",
        ));
    }
    if !ctx.user.mfa_methods.is_empty() && ctx.user.totp_secret_enc.is_some() {
        return Err(ApiError::conflict(
            trace_id,
            "TOTP 已启用，如需重置请先移除现有认证方式",
        ));
    }
    let secret = totp::generate_secret();
    let sealed = state.master_key.seal(secret.as_bytes()).map_err(|e| {
        tracing::error!(error = %e, "encrypt totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let expires = iso(now() + Duration::minutes(10));
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin totp setup failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query(
        "UPDATE users SET totp_pending_secret_enc = ?, totp_pending_expires_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&sealed)
    .bind(&expires)
    .bind(iso(now()))
    .bind(&ctx.user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "store pending totp failed");
        ApiError::internal(trace_id)
    })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state.config)),
            user_agent: Some(&user_agent(&headers)),
            action: "auth.mfa.totp.setup_started",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit totp setup failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(json!({
        "secret": secret,
        "otpauth_uri": totp::otpauth_uri(&ctx.user.username, &secret),
        "expires_at": expires
    })))
}

pub async fn totp_enable(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<MfaCodeReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    if ctx.user.must_change_password {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "需先修改临时密码",
        ));
    }
    let (Some(pending_sealed), Some(pending_expiry)) = (
        ctx.user.totp_pending_secret_enc.as_deref(),
        ctx.user.totp_pending_expires_at.as_deref(),
    ) else {
        return Err(ApiError::conflict(trace_id, "尚未开始 TOTP 设置"));
    };
    if is_past(pending_expiry) {
        return Err(ApiError::new(
            trace_id,
            StatusCode::UNAUTHORIZED,
            "LINAS-AUTH-002",
            "MFA 设置超时",
            "TOTP 设置已超过 10 分钟，请重新开始设置",
        ));
    }
    let secret_bytes = state.master_key.open(pending_sealed).map_err(|e| {
        tracing::error!(error = %e, "decrypt pending totp failed");
        ApiError::internal(trace_id)
    })?;
    let secret = String::from_utf8(secret_bytes).map_err(|e| {
        tracing::error!(error = %e, "decode pending totp failed");
        ApiError::internal(trace_id)
    })?;
    let Some(step) = totp::verify(&secret, body.code.trim(), None, now().timestamp() as u64) else {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "验证码错误，请检查后重试",
        ));
    };
    let sealed = state.master_key.seal(secret.as_bytes()).map_err(|e| {
        tracing::error!(error = %e, "encrypt totp failed");
        ApiError::internal(trace_id)
    })?;
    let mut recovery_codes = Vec::with_capacity(10);
    let mut code_hashes = Vec::with_capacity(10);
    for _ in 0..10 {
        let code = crate::crypto::generate_recovery_code();
        let normalized = normalize_recovery_code(&code);
        let hash = hash_password(&normalized).map_err(|e| {
            tracing::error!(error = %e, "hash recovery code failed");
            ApiError::internal(trace_id)
        })?;
        recovery_codes.push(code);
        code_hashes.push(hash);
    }
    let current = now();
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin totp enable failed");
        ApiError::internal(trace_id)
    })?;
    let methods_raw: String = sqlx::query_scalar("SELECT mfa_methods FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load mfa methods failed");
            ApiError::internal(trace_id)
        })?;
    let prior_methods: Vec<String> = serde_json::from_str(&methods_raw).unwrap_or_default();
    let mut methods = vec!["totp".to_string()];
    if prior_methods.iter().any(|m| m == "passkey") {
        methods.push("passkey".to_string());
    }
    let methods_json = serde_json::to_string(&methods).unwrap_or_else(|_| "[\"totp\"]".into());
    sqlx::query(
        "UPDATE users SET totp_secret_enc = ?, totp_pending_secret_enc = NULL, totp_pending_expires_at = NULL, \
         totp_last_step = ?, mfa_methods = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&sealed)
    .bind(step as i64)
    .bind(&methods_json)
    .bind(iso(current))
    .bind(&ctx.user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "save totp failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete old recovery codes failed");
            ApiError::internal(trace_id)
        })?;
    for hash in &code_hashes {
        sqlx::query(
            "INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(&ctx.user.id)
        .bind(hash)
        .bind(iso(current))
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "insert recovery code failed");
            ApiError::internal(trace_id)
        })?;
    }
    sqlx::query("UPDATE sessions SET mfa_state = 'passed', mfa_verified_at = ?, updated_at = ? WHERE id = ?")
        .bind(iso(current))
        .bind(iso(current))
        .bind(&ctx.session.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "mark session mfa passed failed");
            ApiError::internal(trace_id)
        })?;
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state.config)),
            user_agent: Some(&user_agent(&headers)),
            action: "auth.mfa.totp.enabled",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"recovery_codes": 10}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit totp enable failed");
        ApiError::internal(trace_id)
    })?;

    Ok(with_cookie(
        StatusCode::OK,
        &json!({
            "mfa_methods": ["totp"],
            "recovery_codes": recovery_codes,
            "recovery_codes_remaining": 10
        }),
        None,
    ))
}

#[derive(serde::Deserialize)]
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
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    if ctx.user.auth_source == "directory" {
        return Err(ApiError::new(trace_id, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-DIRECTORY-PASSWORD", "目录账户不能在本机修改密码", "请在目录服务器修改密码；MFA 仍可在本机管理"));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    let current_ok = if hash.is_empty() { false } else {
        let pw = body.current_password.clone(); let h = hash.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &h)).await.unwrap_or(false)
    };
    if !current_ok {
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
        let hash = hash_password(&normalize_recovery_code(&code)).map_err(|e| {
            tracing::error!(error = %e, "hash recovery code failed");
            ApiError::internal(trace_id)
        })?;
        codes.push(code);
        hashes.push(hash);
    }
    let current = now();
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin regenerate recovery failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete recovery codes failed");
            ApiError::internal(trace_id)
        })?;
    for hash in &hashes {
        sqlx::query(
            "INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(&ctx.user.id)
        .bind(hash)
        .bind(iso(current))
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "insert recovery code failed");
            ApiError::internal(trace_id)
        })?;
    }
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state.config)),
            user_agent: Some(&user_agent(&headers)),
            action: "auth.mfa.recovery_codes.regenerated",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({"count": 10}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit regenerate recovery failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(json!({
        "recovery_codes": codes,
        "recovery_codes_remaining": 10
    })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverifyReq {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

async fn record_reverify_failure(
    state: &AppState,
    ctx: &AuthContext,
    headers: &HeaderMap,
    trace_id: &str,
    method: &str,
    password_error: bool,
) -> ApiError {
    let ip = client_ip(headers, &state.config);
    let ua = user_agent(headers);
    let _guard = state.audit_lock.lock().await;
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(error = %e, "begin reverify failure failed");
            return ApiError::internal(trace_id);
        }
    };
    let attempts: i64 = match sqlx::query_scalar::<_, i64>(
        "SELECT failed_mfa_count FROM sessions WHERE id = ? AND state = 'active'",
    )
    .bind(&ctx.session.id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(v)) => v + 1,
        Ok(None) => {
            return ApiError::unauthorized(trace_id, "会话已失效，请重新登录");
        }
        Err(e) => {
            tracing::error!(error = %e, "load reverify failure counter failed");
            return ApiError::internal(trace_id);
        }
    };
    let locked = attempts >= 3;
    let current = iso(now());
    let update_sql = if locked {
        "UPDATE sessions SET failed_mfa_count = ?, state = 'revoked', revoked_reason = 'reverify_failed_limit', updated_at = ? WHERE id = ? AND state = 'active'"
    } else {
        "UPDATE sessions SET failed_mfa_count = ?, updated_at = ? WHERE id = ? AND state = 'active'"
    };
    if let Err(e) = sqlx::query(update_sql)
        .bind(attempts)
        .bind(&current)
        .bind(&ctx.session.id)
        .execute(&mut *tx)
        .await
    {
        tracing::error!(error = %e, "update reverify failure counter failed");
        return ApiError::internal(trace_id);
    }
    if let Err(e) = audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&ip),
            user_agent: Some(&ua),
            action: "auth.reverify.failure",
            resource_type: "session",
            resource_id: Some(&ctx.session.id),
            outcome: "failure",
            reason: Some(if locked {
                "attempt_limit"
            } else if password_error {
                "invalid_password"
            } else {
                "invalid_code"
            }),
            metadata: json!({"method": method, "attempt": attempts, "revoked": locked}),
        },
    )
    .await
    {
        tracing::error!(error = %e, "write reverify failure audit failed");
        return ApiError::internal(trace_id);
    }
    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "commit reverify failure failed");
        return ApiError::internal(trace_id);
    }
    if locked {
        return ApiError::new(
            trace_id,
            StatusCode::UNAUTHORIZED,
            "LINAS-AUTH-002",
            "认证失败",
            "二次验证失败次数过多，请重新登录",
        );
    }
    if password_error {
        ApiError::new(
            trace_id,
            StatusCode::FORBIDDEN,
            "LINAS-AUTH-001",
            "认证失败",
            format!("当前密码错误，还可尝试 {} 次", 3 - attempts),
        )
    } else {
        ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            format!("验证码错误或已使用，还可尝试 {} 次", 3 - attempts),
        )
    }
}

async fn complete_reverify(
    state: &AppState,
    ctx: &AuthContext,
    headers: &HeaderMap,
    trace_id: &str,
    method: &str,
    totp_step: Option<i64>,
) -> ApiResult<Json<Value>> {
    let ip = client_ip(headers, &state.config);
    let ua = user_agent(headers);
    let current_dt = now();
    let current = iso(current_dt);
    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin reverify failed");
        ApiError::internal(trace_id)
    })?;
    if let Some(step) = totp_step {
        let updated = sqlx::query(
            "UPDATE users SET totp_last_step = ?, updated_at = ? \
             WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        )
        .bind(step)
        .bind(&current)
        .bind(&ctx.user.id)
        .bind(step)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update reverify totp step failed");
            ApiError::internal(trace_id)
        })?;
        if updated.rows_affected() == 0 {
            return Err(ApiError::auth_error(
                trace_id,
                "LINAS-AUTH-002",
                "验证码已使用，请等待下一个新的验证码",
            ));
        }
    }
    let session_update = sqlx::query(
        "UPDATE sessions SET mfa_state = 'passed', mfa_verified_at = ?, failed_mfa_count = 0, updated_at = ? \
         WHERE id = ? AND state = 'active'",
    )
    .bind(&current)
    .bind(&current)
    .bind(&ctx.session.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update reverify session failed");
        ApiError::internal(trace_id)
    })?;
    if session_update.rows_affected() == 0 {
        return Err(ApiError::unauthorized(trace_id, "会话已失效，请重新登录"));
    }
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&ip),
            user_agent: Some(&ua),
            action: "auth.reverify.success",
            resource_type: "session",
            resource_id: Some(&ctx.session.id),
            outcome: "success",
            reason: None,
            metadata: json!({"method": method}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write reverify audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit reverify failed");
        ApiError::internal(trace_id)
    })?;
    let expires_at = iso(current_dt + Duration::minutes(15));
    Ok(Json(json!({
        "verified": true,
        "method": method,
        "verified_at": current,
        "valid_until": expires_at
    })))
}

pub async fn reverify(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<ReverifyReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    let password = body.password.as_deref().filter(|v| !v.is_empty());
    let code = body
        .code
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if password.is_some() == code.is_some() {
        return Err(ApiError::validation(
            trace_id,
            "必须且只能提供 password 或 code 之一",
            vec![FieldError::new("password", "与 code 必须二选一")],
        ));
    }
    let user = load_user_by_id(&state.pool, &ctx.user.id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load reverify user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::unauthorized(trace_id, "账户不存在"))?;

    if let Some(password) = password {
        let Some(hash) = user.password_hash.as_deref() else {
            return Err(record_reverify_failure(
                &state, &ctx, &headers, trace_id, "password", true,
            )
            .await);
        };
        if !verify_password(password, hash) {
            return Err(record_reverify_failure(
                &state, &ctx, &headers, trace_id, "password", true,
            )
            .await);
        }
        return complete_reverify(&state, &ctx, &headers, trace_id, "password", None).await;
    }

    let code = code.unwrap_or_default();
    let Some(sealed) = user.totp_secret_enc.as_deref() else {
        return Err(record_reverify_failure(&state, &ctx, &headers, trace_id, "totp", false).await);
    };
    let secret = state.master_key.open(sealed).map_err(|e| {
        tracing::error!(error = %e, "decrypt reverify totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let secret = String::from_utf8(secret).map_err(|e| {
        tracing::error!(error = %e, "decode reverify totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let matched = totp::verify(
        &secret,
        code,
        user.totp_last_step.map(|v| v as u64),
        now().timestamp() as u64,
    );
    let Some(step) = matched else {
        return Err(record_reverify_failure(&state, &ctx, &headers, trace_id, "totp", false).await);
    };
    complete_reverify(&state, &ctx, &headers, trace_id, "totp", Some(step as i64)).await
}

async fn fallback_not_found(Extension(req_id): Extension<RequestId>) -> ApiError {
    ApiError::not_found(&req_id.0)
}

pub async fn init_app(
    config: Config,
) -> Result<(Router, AppState), Box<dyn std::error::Error + Send + Sync>> {
    let pool = db::connect(&config).await?;
    let master_key = MasterKey::load_or_create(&config.master_key_path())?;
    let webauthn = crate::passkeys::build_webauthn(&config)?;
    let (event_tx, _) = tokio::sync::broadcast::channel::<serde_json::Value>(512);
    let state = AppState {
        pool,
        config: Arc::new(config),
        master_key: Arc::new(master_key),
        audit_lock: Arc::new(Mutex::new(())),
        event_tx,
        webauthn: Arc::new(webauthn),
    };
    let router = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/setup/status", get(setup_status))
        .route("/api/v1/setup/owner", post(setup_owner))
        .route("/api/v1/onboarding/{*path}", post(onboarding_permanently_done))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/mfa/verify", post(mfa_verify))
        .route("/api/v1/auth/mfa/recovery", post(mfa_recovery))
        .route("/api/v1/auth/sso/providers", get(crate::sso::public_providers))
        .route("/api/v1/auth/sso/callback", get(crate::sso::callback))
        .route("/api/v1/auth/sso/{id}/start", get(crate::sso::start))
        .route("/api/v1/client-sync/pair", post(crate::client_sync::pair_device))
        .route("/api/v1/client-sync/device/manifest", get(crate::client_sync::device_manifest))
        .route("/api/v1/client-sync/device/file", get(crate::client_sync::device_download).put(crate::client_sync::device_upload).delete(crate::client_sync::device_delete))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/events", get(crate::events::stream))
        .route("/api/v1/events/recent", get(crate::events::recent))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/auth/mfa/totp/setup", post(totp_setup))
        .route("/api/v1/auth/mfa/totp/enable", post(totp_enable))
        .route(
            "/api/v1/account/mfa/totp/disable",
            post(crate::passkeys::totp_disable),
        )
        .route(
            "/api/v1/auth/mfa/passkey/start",
            post(crate::passkeys::login_passkey_start),
        )
        .route(
            "/api/v1/auth/mfa/passkey/finish",
            post(crate::passkeys::login_passkey_finish),
        )
        .route(
            "/api/v1/account/passkeys",
            get(crate::passkeys::list_passkeys),
        )
        .route(
            "/api/v1/account/passkeys/registration/start",
            post(crate::passkeys::register_passkey_start),
        )
        .route(
            "/api/v1/account/passkeys/registration/finish",
            post(crate::passkeys::register_passkey_finish),
        )
        .route(
            "/api/v1/account/passkeys/{id}/remove",
            post(crate::passkeys::remove_passkey),
        )
        .route(
            "/api/v1/auth/mfa/recovery-codes/regenerate",
            post(regenerate_recovery_codes),
        )
        .route("/api/v1/auth/reverify", post(reverify))
        .route(
            "/api/v1/groups",
            get(crate::groups::list_groups).post(crate::groups::create_group),
        )
        .route(
            "/api/v1/groups/{id}",
            get(crate::groups::get_group)
                .patch(crate::groups::update_group)
                .delete(crate::groups::delete_group),
        )
        .route(
            "/api/v1/groups/{id}/role",
            axum::routing::put(crate::groups::bind_group_role)
                .delete(crate::groups::unbind_group_role),
        )
        .route(
            "/api/v1/groups/{id}/members",
            post(crate::groups::add_group_member),
        )
        .route(
            "/api/v1/groups/{id}/members/{user_id}",
            axum::routing::delete(crate::groups::remove_group_member),
        )
        .route(
            "/api/v1/settings/auth-policy",
            get(crate::admin::get_auth_policy).put(crate::admin::update_auth_policy),
        )
        .route(
            "/api/v1/account/profile",
            get(crate::account::get_profile).patch(crate::account::update_profile),
        )
        .route(
            "/api/v1/account/preferences",
            get(crate::account::get_preferences).put(crate::account::update_preferences),
        )
        .route("/api/v1/account/recovery-codes/regenerate", post(crate::account::regenerate_recovery_codes))
        .route("/api/v1/account/usage", get(crate::account::get_usage))
        .route("/api/v1/account/activity", get(crate::account::get_activity))
        .route(
            "/api/v1/account/avatar",
            get(crate::account::get_avatar)
                .put(crate::account::upload_avatar)
                .delete(crate::account::delete_avatar)
                .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024 + 1)),
        )
        .route(
            "/api/v1/settings/locale",
            get(crate::system::get_locale).put(crate::system::put_locale),
        )
        .route(
            "/api/v1/settings/device-name",
            get(crate::system::get_device_name).patch(crate::system::patch_device_name),
        )
        .route(
            "/api/v1/settings/timezone",
            get(crate::system::get_timezone).put(crate::system::put_timezone),
        )
        .route(
            "/api/v1/system/time",
            get(crate::system::get_system_time).put(crate::system::set_system_time),
        )
        .route(
            "/api/v1/settings/ntp",
            get(crate::system::get_ntp).put(crate::system::put_ntp),
        )
        .route("/api/v1/system/ntp/sync", post(crate::system::sync_ntp_now))
        .route(
            "/api/v1/system/identity",
            get(crate::system::get_system_identity),
        )
        .route("/api/v1/users", get(crate::users::list_users).post(crate::users::create_user))
        .route(
            "/api/v1/users/{id}",
            get(crate::users::get_user).patch(crate::users::update_user).delete(crate::users::delete_user),
        )
        .route(
            "/api/v1/users/{id}/role",
            axum::routing::put(crate::users::update_user_role),
        )
        .route(
            "/api/v1/users/{id}/reset-password",
            post(crate::users::reset_user_password),
        )
        .route(
            "/api/v1/users/{id}/disable",
            post(crate::users::disable_user),
        )
        .route("/api/v1/users/{id}/enable", post(crate::users::enable_user))
        .route(
            "/api/v1/users/{id}/revoke-sessions",
            post(crate::users::force_logout_user),
        )
        .route("/api/v1/account/password", post(change_password))
        .route("/api/v1/account/sessions", get(list_sessions))
        .route(
            "/api/v1/account/sessions/revoke-others",
            post(revoke_other_sessions),
        )
        .route(
            "/api/v1/account/sessions/{id}",
            axum::routing::delete(revoke_session),
        )
        // ---- NAS control plane routes ----
        .route("/api/v1/dashboard/overview", get(crate::monitor::dashboard_overview))
        .route("/api/v1/monitor/metrics", get(crate::monitor::metrics_history))
        .route("/api/v1/alerts", get(crate::monitor::list_alerts))
        .route("/api/v1/alerts/{id}/ack", post(crate::monitor::ack_alert))
        .route("/api/v1/alerts/{id}/resolve", post(crate::monitor::resolve_alert))
        .route("/api/v1/system/packages", get(crate::runtime_packages::list_packages))
        .route("/api/v1/system/packages/refresh", post(crate::runtime_packages::refresh_packages))
        .route("/api/v1/system/packages/{id}/install", post(crate::runtime_packages::install_package))
        .route("/api/v1/system/packages/{id}/uninstall", post(crate::runtime_packages::uninstall_package))
        .route("/api/v1/system/packages/{id}/service", post(crate::runtime_packages::package_service))
        .route("/api/v1/storage/overview", get(crate::storage::overview))
        .route("/api/v1/storage/disks", get(crate::disk_ops::list_disks))
        .route("/api/v1/storage/disks/{disk}/locate", post(crate::disk_ops::locate_disk))
        .route("/api/v1/storage/disks/{disk}/erase", post(crate::disk_ops::start_erase))
        .route("/api/v1/storage/disk-erases", get(crate::disk_ops::list_erases))
        .route("/api/v1/storage/disk-erases/{id}", get(crate::disk_ops::get_erase))
        .route("/api/v1/storage/disk-erases/{id}/cancel", post(crate::disk_ops::cancel_erase))
        .route("/api/v1/storage/pools/{id}/members/{disk}/retire", post(crate::disk_ops::retire_pool_member))
        .route("/api/v1/storage/external/format", post(crate::disk_ops::format_external))
        .route("/api/v1/storage/disks/health", get(crate::smart::list_health))
        .route("/api/v1/storage/disks/{dev}/smart", get(crate::storage::disk_smart))
        .route("/api/v1/storage/disks/{dev}/smart/check", post(crate::smart::check_disk))
        .route("/api/v1/storage/pools", post(crate::storage::create_pool))
        .route("/api/v1/storage/pools/{id}", get(crate::storage::pool_status).delete(crate::storage::delete_pool))
        .route("/api/v1/storage/pools/{id}/export", post(crate::storage::export_pool))
        .route("/api/v1/storage/pools/{id}/import", post(crate::storage::import_pool))
        .route("/api/v1/storage/pools/{id}/thresholds", axum::routing::put(crate::storage::update_pool_thresholds))
        .route("/api/v1/storage/pools/{id}/expand", post(crate::storage::expand_pool))
        .route("/api/v1/storage/pools/{id}/replace", post(crate::storage::replace_pool_device))
        .route("/api/v1/storage/pools/{id}/scrub", get(crate::storage::scrub_status).post(crate::storage::scrub_pool))
        .route("/api/v1/storage/pools/{id}/scrub/stop", post(crate::storage::stop_scrub))
        .route("/api/v1/storage/datasets", post(crate::storage::create_dataset))
        .route("/api/v1/storage/datasets/{id}", axum::routing::patch(crate::storage::update_dataset).delete(crate::storage::delete_dataset))
        .route("/api/v1/storage/datasets/{id}/dedup", get(crate::storage::list_dedup_jobs).post(crate::storage::start_dataset_dedup))
        .route("/api/v1/storage/dedup-jobs/{id}", get(crate::storage::get_dedup_job))
        .route("/api/v1/backup/jobs/{id}/restore/precheck", post(crate::backup::precheck_restore_job))
        .route("/api/v1/backup/restore-jobs/{id}/failed-items", get(crate::backup::download_restore_failures))
        .route("/api/v1/storage/datasets/{id}/snapshots", get(crate::storage::list_snapshots).post(crate::storage::create_snapshot))
        .route("/api/v1/storage/snapshots/{id}", axum::routing::delete(crate::storage::delete_snapshot))
        .route("/api/v1/storage/snapshots/{id}/rollback", post(crate::storage::rollback_snapshot))
        .route("/api/v1/storage/snapshots/{id}/hold", post(crate::storage::hold_snapshot))
        .route("/api/v1/storage/snapshots/{id}/release", post(crate::storage::release_snapshot))
        .route("/api/v1/files/datasets", get(crate::files::list_datasets))
        .route("/api/v1/files", get(crate::files::list_dir))
        .route("/api/v1/files/stat", get(crate::files::stat_path))
        .route("/api/v1/files/mkdir", post(crate::files::mkdir))
        .route("/api/v1/files/content", get(crate::files::download_file).put(crate::files::upload_file))
        .route("/api/v1/files/delete", post(crate::files::delete_path))
        .route("/api/v1/files/move", post(crate::files::move_path))
        .route("/api/v1/files/copy", post(crate::files::copy_path))
        .route("/api/v1/files/trash", get(crate::files::list_trash))
        .route("/api/v1/files/trash/restore", post(crate::files::restore_trash))
        .route("/api/v1/files/trash/purge", post(crate::files::purge_trash))
        .route("/api/v1/files/search", get(crate::search_ext::search_files))
        .route("/api/v1/files/search/saved", get(crate::search_ext::list_saved_searches).post(crate::search_ext::create_saved_search))
        .route("/api/v1/files/search/saved/{id}", axum::routing::delete(crate::search_ext::delete_saved_search))
        .route("/api/v1/files/search/index/rebuild", post(crate::search_ext::rebuild_index))
        .route("/api/v1/files/search/index/jobs", get(crate::search_ext::list_index_jobs))
        .route("/api/v1/files/search/index/stats", get(crate::search_ext::index_stats))
        .route("/api/v1/files/uploads", post(crate::transfer::create_upload))
        .route("/api/v1/files/uploads/{id}", get(crate::transfer::get_upload).delete(crate::transfer::cancel_upload))
        .route("/api/v1/files/uploads/{id}/parts/{part_no}", put(crate::transfer::upload_part))
        .route("/api/v1/files/uploads/{id}/complete", post(crate::transfer::complete_upload))
        .route("/api/v1/files/archives", get(crate::transfer::list_archives))
        .route("/api/v1/files/archives/compress", post(crate::transfer::compress))
        .route("/api/v1/files/archives/preview", post(crate::transfer::preview_archive))
        .route("/api/v1/files/archives/estimate", post(crate::transfer::estimate_archive))
        .route("/api/v1/files/archives/extract", post(crate::transfer::extract_job))
        .route("/api/v1/files/archives/{id}", get(crate::transfer::get_archive))
        .route("/api/v1/files/archives/{id}/cancel", post(crate::transfer::cancel_archive))
        .route("/api/v1/files/archive", get(crate::files::download_archive))
        .route("/api/v1/files/extract", post(crate::files::extract_archive))
        .route("/api/v1/files/usage", get(crate::files::storage_usage))
        .route("/api/v1/shares/links", get(crate::files::list_links).post(crate::files::create_link))
        .route("/api/v1/shares/links/{id}", axum::routing::patch(crate::files::update_link).delete(crate::files::delete_link))
        .route("/api/v1/file-requests", get(crate::completion::list_file_requests).post(crate::completion::create_file_request))
        .route("/api/v1/file-requests/{id}", axum::routing::put(crate::completion::update_file_request))
        .route("/api/v1/file-requests/{id}/revoke", post(crate::completion::revoke_file_request))
        .route("/api/v1/public/file-requests/{slug}", get(crate::completion::public_file_request_info))
        .route("/api/v1/public/file-requests/{slug}/files", post(crate::completion::public_file_request_upload))
        .route("/api/v1/public/links/{token}", get(crate::files::public_link_info))
        .route("/api/v1/public/links/{token}/download", get(crate::files::public_link_download))
        .route("/api/v1/public/links/{token}/upload", post(crate::files::public_link_upload))
        .route("/api/v1/shares", get(crate::shares::list_shares).post(crate::shares::create_share))
        .route("/api/v1/shares/{id}", axum::routing::patch(crate::shares::update_share).delete(crate::shares::delete_share))
        .route("/api/v1/shares/{id}/acls", post(crate::shares::add_acl))
        .route("/api/v1/shares/{id}/acls/{acl_id}", axum::routing::delete(crate::shares::delete_acl))
        .route("/api/v1/shares/protocol/status", get(crate::shares::protocol_status))
        .route("/api/v1/shares/protocol/settings", get(crate::shares::get_protocol_settings))
        .route("/api/v1/shares/protocol/{protocol}/settings", put(crate::shares::put_protocol_settings))
        .route("/api/v1/shares/protocol/{protocol}/service", post(crate::shares::protocol_service_action))
        .route("/api/v1/shares/protocol/sessions", get(crate::shares::list_protocol_sessions))
        .route("/api/v1/shares/protocol/sessions/{session_id}/disconnect", post(crate::shares::disconnect_protocol_session))
        .route("/api/v1/network/overview", get(crate::network::overview))
        .route("/api/v1/network/management-ports", get(crate::network::get_management_ports).put(crate::network::set_management_ports))
        .route("/api/v1/network/upnp", get(crate::advanced::upnp_status).post(crate::advanced::upnp_add))
        .route("/api/v1/network/upnp/{id}", axum::routing::delete(crate::advanced::upnp_delete))
        .route("/api/v1/network/interfaces", get(crate::network::list_physical_interfaces))
        .route("/api/v1/network/interfaces/{name}", axum::routing::put(crate::network::update_interface).delete(crate::network::delete_logical_interface))
        .route("/api/v1/network/interfaces/logical", get(crate::network::list_logical_interfaces).post(crate::network::create_logical_interface))
        .route("/api/v1/network/trials/active", get(crate::network::active_network_trial))
        .route("/api/v1/network/trials/{id}/commit", post(crate::network::commit_network_trial))
        .route("/api/v1/network/trials/{id}/rollback", post(crate::network::rollback_network_trial))
        .route("/api/v1/network/wifi/scan", get(crate::network::wifi_scan))
        .route("/api/v1/network/wifi/connect", post(crate::network::wifi_connect))
        .route("/api/v1/network/reload", post(crate::network::reload_network))
        .route("/api/v1/network/routing", get(crate::network_ext::get_routing))
        .route("/api/v1/network/hostname", put(crate::network_ext::set_hostname))
        .route("/api/v1/network/dns", put(crate::network_ext::set_dns))
        .route("/api/v1/network/dns/test", post(crate::network_ext::test_dns))
        .route("/api/v1/network/gateways/{iface}", put(crate::network_ext::set_gateway))
        .route("/api/v1/network/static-routes", post(crate::network_ext::create_static_route))
        .route("/api/v1/network/static-routes/{id}", axum::routing::patch(crate::network_ext::update_static_route).delete(crate::network_ext::delete_static_route))
        .route("/api/v1/network/changes/{id}/commit", post(crate::network_ext::commit_change))
        .route("/api/v1/network/changes/{id}/rollback", post(crate::network_ext::rollback_change))
        .route("/api/v1/emergency/status", get(crate::emergency::status))
        .route("/api/v1/emergency/restart-network", post(crate::emergency::restart_network))
        .route("/api/v1/emergency/shutdown", post(crate::emergency::shutdown))
        .route("/api/v1/emergency/recovery", post(crate::emergency::recovery_mode))
        .route("/api/v1/network/firewall", get(crate::network::list_firewall).post(crate::network::create_firewall_rule))
        .route("/api/v1/network/firewall/{id}", axum::routing::delete(crate::network::delete_firewall_rule).put(crate::network::update_firewall_rule).patch(crate::network::update_firewall_rule))
        .route("/api/v1/network/firewall/reorder", post(crate::network::reorder_firewall))
        .route("/api/v1/network/firewall/test", post(crate::network::test_firewall))
        .route("/api/v1/network/management-access", get(crate::network::get_management_access).put(crate::network::set_management_access))
        .route("/api/v1/network/port-forwards", get(crate::network::list_forwards).post(crate::network::create_forward))
        .route("/api/v1/network/port-forwards/{id}", axum::routing::delete(crate::network::delete_forward))
        .route("/api/v1/network/proxies", get(crate::network::list_proxies).post(crate::network::create_proxy))
        .route("/api/v1/network/proxies/{id}", axum::routing::delete(crate::network::delete_proxy).put(crate::network::update_proxy).patch(crate::network::update_proxy))
        .route("/api/v1/network/proxies/{id}/test", post(crate::network::test_proxy))
        .route("/api/v1/network/proxies/{id}/activate", post(crate::network::activate_proxy))
        .route("/api/v1/network/proxies/{id}/deactivate", post(crate::network::deactivate_proxy))
        .route("/api/v1/network/wireguard", get(crate::network::wireguard_status).put(crate::network::wireguard_save))
        .route("/api/v1/network/wireguard/keygen", post(crate::network::wireguard_keygen))
        .route("/api/v1/network/diagnostics", post(crate::network::diagnostics))
        .route("/api/v1/network/certificates", get(crate::network::certificate_info).post(crate::network::install_certificate))
        .route("/api/v1/internal/webdav-auth", get(crate::network::webdav_auth))
        .route("/api/v1/webdav/auth", get(crate::network::webdav_auth))
        .route("/api/v1/apps", get(crate::apps::list_apps).post(crate::apps::create_app))
        .route("/api/v1/apps/{id}", axum::routing::delete(crate::apps::delete_app))
        .route("/api/v1/apps/{id}/start", post(crate::apps::start_app))
        .route("/api/v1/apps/{id}/stop", post(crate::apps::stop_app))
        .route("/api/v1/apps/{id}/restart", post(crate::apps::restart_app))
        .route("/api/v1/apps/{id}/logs", get(crate::apps::app_logs))
        .route("/api/v1/apps/images", get(crate::apps::list_images))
        .route("/api/v1/apps/images/pull", post(crate::apps::pull_image))
        .route("/api/v1/apps/images/{image_id}", axum::routing::delete(crate::apps::remove_image))
        .route("/api/v1/vms", get(crate::apps::list_vms).post(crate::apps::create_vm))
        .route("/api/v1/vms/{id}", axum::routing::delete(crate::apps::delete_vm))
        .route("/api/v1/vms/{id}/action", post(crate::apps::vm_action))
        .route("/api/v1/vms/{id}/snapshots", get(crate::apps::list_vm_snapshots).post(crate::apps::create_vm_snapshot))
        .route("/api/v1/vms/{id}/snapshots/{snap}", axum::routing::delete(crate::apps::delete_vm_snapshot))
        .route("/api/v1/vms/{id}/snapshots/{snap}/rollback", post(crate::apps::rollback_vm_snapshot))
        .route("/api/v1/vms/isos", get(crate::apps::list_isos))
        .route("/api/v1/downloads", get(crate::apps::list_downloads).post(crate::apps::create_download))
        .route("/api/v1/downloads/action", post(crate::apps::download_action))
        .route("/api/v1/backup/overview", get(crate::backup::backup_overview))
        .route("/api/v1/backup/targets", get(crate::backup::list_targets).post(crate::backup::create_target))
        .route("/api/v1/backup/targets/{id}", axum::routing::patch(crate::backup::update_target).delete(crate::backup::delete_target))
        .route("/api/v1/backup/targets/{id}/test", post(crate::backup::test_target))
        .route("/api/v1/backup/targets/{id}/snapshots", get(crate::backup::target_snapshots))
        .route("/api/v1/backup/jobs", get(crate::backup::list_jobs).post(crate::backup::create_job))
        .route("/api/v1/backup/jobs/{id}", axum::routing::patch(crate::backup::update_job).delete(crate::backup::delete_job))
        .route("/api/v1/backup/jobs/{id}/runs", get(crate::backup::list_runs))
        .route("/api/v1/backup/jobs/{id}/run", post(crate::backup::run_job))
        .route("/api/v1/backup/runs/{id}/cancel", post(crate::backup::cancel_run))
        .route("/api/v1/backup/jobs/{id}/restore", post(crate::backup::restore_job))
        .route("/api/v1/backup/jobs/{id}/restore-jobs", post(crate::backup::create_restore_job))
        .route("/api/v1/backup/jobs/{id}/snapshots/{snap}/browse", get(crate::backup::browse_snapshot))
        .route("/api/v1/backup/jobs/{id}/verify", post(crate::backup::create_verify_report))
        .route("/api/v1/backup/jobs/{id}/verify-reports", get(crate::backup::list_verify_reports))
        .route("/api/v1/backup/restore-jobs", get(crate::backup::list_restore_jobs))
        .route("/api/v1/backup/restore-jobs/{id}", get(crate::backup::get_restore_job))
        .route("/api/v1/backup/restore-jobs/{id}/cancel", post(crate::backup::cancel_restore_job))
        .route("/api/v1/backup/restore-jobs/{id}/retry", post(crate::backup::retry_restore_job))
        .route("/api/v1/backup/verify-reports", get(crate::backup::list_verify_reports))
        .route("/api/v1/security/incidents", get(crate::incidents::list_incidents))
        .route("/api/v1/security/incidents/{id}/ack", post(crate::incidents::ack_incident))
        .route("/api/v1/security/incidents/{id}/resolve", post(crate::incidents::resolve_incident))
        .route("/api/v1/security/incidents/{id}/ban", post(crate::incidents::ban_ip))
        .route("/api/v1/security/bans/{id}", axum::routing::delete(crate::incidents::unban_ip))
        .route("/api/v1/security/incidents/{id}/revoke-user", post(crate::incidents::revoke_user_sessions))
        .route("/api/v1/security/overview", get(crate::security::security_overview))
        .route("/api/v1/security/syslog", get(crate::syslog::get_syslog).put(crate::syslog::put_syslog))
        .route("/api/v1/security/syslog/test", post(crate::syslog::test_syslog))
        .route("/api/v1/security/tokens", get(crate::security::list_tokens).post(crate::security::create_token))
        .route("/api/v1/security/tokens/{id}", axum::routing::delete(crate::security::revoke_token))
        .route("/api/v1/security/ssh", get(crate::security::ssh_status).put(crate::security::ssh_configure))
        .route("/api/v1/security/webhooks", get(crate::security::list_webhooks).post(crate::security::create_webhook))
        .route("/api/v1/security/webhooks/{id}", axum::routing::delete(crate::security::delete_webhook))
        .route("/api/v1/security/webhooks/{id}/test", post(crate::security::test_webhook))
        .route("/api/v1/audit/events", get(crate::security::list_audit).delete(crate::security_ext::audit_delete_immutable))
        .route("/api/v1/audit/events/{id}", axum::routing::delete(crate::security_ext::audit_delete_immutable))
        .route("/api/v1/audit/verify", get(crate::security::verify_audit))
        .route("/api/v1/storage/filesystem-health", get(crate::fshealth::list_health))
        .route("/api/v1/storage/filesystem-health/check", post(crate::fshealth::run_check))
        .route("/api/v1/system/logs", get(crate::security::system_logs))
        .route("/api/v1/directory", get(crate::directory::get_directory).put(crate::directory::save_directory).delete(crate::directory::delete_directory))
        .route("/api/v1/directory/test", post(crate::directory::test_directory))
        .route("/api/v1/directory/sync", post(crate::directory::sync_directory))
        .route("/api/v1/directory/disable", post(crate::directory::disable_directory))
        .route("/api/v1/replication/sites", get(crate::replication::list_sites).post(crate::replication::create_site))
        .route("/api/v1/replication/sites/scan", post(crate::replication::scan_site_keys))
        .route("/api/v1/replication/sites/{id}", axum::routing::delete(crate::replication::delete_site))
        .route("/api/v1/replication/sites/{id}/test", post(crate::replication::test_site))
        .route("/api/v1/replication/jobs", get(crate::replication::list_jobs).post(crate::replication::create_job))
        .route("/api/v1/replication/jobs/{id}", axum::routing::patch(crate::replication::update_job).delete(crate::replication::delete_job))
        .route("/api/v1/replication/jobs/{id}/run", post(crate::replication::run_job))
        .route("/api/v1/replication/jobs/{id}/runs", get(crate::replication::list_runs))
        .route("/api/v1/storage/snapshot-policies", get(crate::completion::list_snapshot_policies).post(crate::completion::create_snapshot_policy))
        .route("/api/v1/storage/snapshot-policies/{id}", axum::routing::put(crate::completion::update_snapshot_policy).delete(crate::completion::delete_snapshot_policy))
        .route("/api/v1/storage/snapshot-policies/{id}/run", post(crate::completion::run_snapshot_policy))
        .route("/api/v1/files/versions", get(crate::advanced::list_versions).post(crate::advanced::create_version))
        .route("/api/v1/files/versions/{id}/restore", post(crate::advanced::restore_version))
        .route("/api/v1/files/versions/{id}", axum::routing::delete(crate::advanced::delete_version))
        .route("/api/v1/sync/jobs", get(crate::advanced::list_sync_jobs).post(crate::advanced::create_sync_job))
        .route("/api/v1/sync/jobs/{id}", axum::routing::delete(crate::advanced::delete_sync_job))
        .route("/api/v1/sync/jobs/{id}/run", post(crate::advanced::run_sync_job))
        .route("/api/v1/seek/projects", get(crate::advanced::list_seek_projects).post(crate::advanced::create_seek_project))
        .route("/api/v1/seek/projects/{id}", axum::routing::put(crate::advanced::update_seek_project).delete(crate::advanced::delete_seek_project))
        .route("/api/v1/seek/projects/{id}/members", get(crate::advanced::list_seek_members).post(crate::advanced::add_seek_member))
        .route("/api/v1/seek/projects/{id}/members/{user_id}", axum::routing::delete(crate::advanced::remove_seek_member))
        .route("/api/v1/seek/projects/{id}/browse", get(crate::advanced::browse_seek_project))
        .route("/api/v1/storage/disk-power", get(crate::advanced::list_disk_power))
        .route("/api/v1/storage/disk-power/{disk}", axum::routing::put(crate::advanced::set_disk_power))
        .route("/api/v1/storage/disk-power/{disk}/sleep", post(crate::advanced::sleep_disk))
        .route("/api/v1/storage/disk-power/{disk}/wake", post(crate::advanced::wake_disk))
        .route("/api/v1/storage/ssd-cache", get(crate::advanced::list_ssd_cache))
        .route("/api/v1/storage/ssd-cache/{pool}", post(crate::advanced::add_ssd_cache))
        .route("/api/v1/storage/ssd-cache/{pool}/{disk}", axum::routing::delete(crate::advanced::remove_ssd_cache))
        .route("/api/v1/system/sensors", get(crate::advanced::hardware_sensors))
        .route("/api/v1/system/fan-pwm/{chip}/{fan}", axum::routing::put(crate::advanced::set_fan_pwm))
        .route("/api/v1/system/ups", get(crate::advanced::list_ups))
        .route("/api/v1/system/ups/{id}", axum::routing::put(crate::advanced::configure_ups))
        .route("/api/v1/system/ups/{id}/test", post(crate::advanced::test_ups))
        .route("/api/v1/system/diagnostics", get(crate::security::diagnostics_archive))
        .route("/api/v1/system/diagnostics/packages", get(crate::security::list_diagnostics))
        .route("/api/v1/system/diagnostics/packages/{id}/download", get(crate::security::download_diagnostics))
        .route("/api/v1/system/diagnostics/packages/{id}/link", post(crate::security::refresh_diagnostics_link))
        .route("/api/v1/system/diagnostics/packages/{id}", axum::routing::delete(crate::security::delete_diagnostics))
        .route("/api/v1/system/power", post(crate::security::power_action))
        .route("/api/v1/system/tasks", get(crate::security::list_tasks).post(crate::security::create_task))
        .route("/api/v1/system/tasks/{id}", axum::routing::delete(crate::security::delete_task).put(crate::p5::edit_task))
        .route("/api/v1/system/tasks/{id}/run", post(crate::security::run_manual_task))
        .route("/api/v1/storage/datasets/{id}/unlock", post(crate::storage_ext::unlock_dataset))
        .route("/api/v1/storage/datasets/{id}/lock", post(crate::storage_ext::lock_dataset))
        .route("/api/v1/storage/datasets/{id}/recovery-key", get(crate::storage_ext::export_recovery_key))
        .route("/api/v1/storage/external", get(crate::storage_ext::list_external))
        .route("/api/v1/storage/external/mount", post(crate::storage_ext::mount_external))
        .route("/api/v1/storage/external/unmount", post(crate::storage_ext::unmount_external))
        .route("/api/v1/storage/external/auto-mount", axum::routing::put(crate::storage_ext::set_external_auto_mount))
        .route("/api/v1/storage/remote-mounts", get(crate::storage_ext::list_remote_mounts).post(crate::storage_ext::create_remote_mount))
        .route("/api/v1/storage/remote-mounts/{id}", axum::routing::delete(crate::storage_ext::delete_remote_mount))
        .route("/api/v1/storage/remote-mounts/{id}/mount", post(crate::storage_ext::mount_remote))
        .route("/api/v1/storage/remote-mounts/{id}/unmount", post(crate::storage_ext::unmount_remote))
        .route("/api/v1/media/libraries", get(crate::media::list_libraries).post(crate::media::create_library))
        .route("/api/v1/media/libraries/{id}", axum::routing::delete(crate::media::delete_library))
        .route("/api/v1/media/libraries/{id}/scan", post(crate::media::scan_library))
        .route("/api/v1/media/photos", get(crate::media::list_photos))
        .route("/api/v1/media/photos/ai-index", post(crate::media::ai_index))
        .route("/api/v1/media/photos/{id}", axum::routing::patch(crate::media::update_photo).delete(crate::media::delete_photo))
        .route("/api/v1/media/photos/{id}/stream", get(crate::media::stream_photo))
        .route("/api/v1/media/photos/{id}/transcode-info", get(crate::media::transcode_info))
        .route("/api/v1/media/photos/{id}/transcode", get(crate::media::transcode_photo))
        .route("/api/v1/media/albums", get(crate::media::list_albums).post(crate::media::create_album))
        .route("/api/v1/media/albums/{id}", axum::routing::delete(crate::media::delete_album))
        .route("/api/v1/media/albums/{id}/items", post(crate::media::add_album_item))
        .route("/api/v1/media/albums/{id}/items/{photo_id}", axum::routing::delete(crate::media::remove_album_item))
        .route("/api/v1/media/photos/{id}/favorite", post(crate::media_ext::set_favorite))
        .route("/api/v1/media/photos/{id}/progress", put(crate::media_ext::save_progress))
        .route("/api/v1/media/photos/{id}/share", post(crate::media_ext::create_media_share))
        .route("/api/v1/media/progress", get(crate::media_ext::list_progress).post(crate::media_ext::clear_progress))
        .route("/api/v1/media/playlists", get(crate::media_ext::list_playlists).post(crate::media_ext::create_playlist))
        .route("/api/v1/media/playlists/{id}", get(crate::media_ext::list_playlist_items).delete(crate::media_ext::delete_playlist))
        .route("/api/v1/media/playlists/{id}/items", post(crate::media_ext::add_playlist_item))
        .route("/api/v1/media/playlists/{id}/items/{photo_id}", axum::routing::delete(crate::media_ext::remove_playlist_item))
        .route("/api/v1/media/albums/{id}/shares", get(crate::media_ext::list_album_shares).post(crate::media_ext::share_album))
        .route("/api/v1/media/albums/{id}/shares/{share_id}", axum::routing::delete(crate::media_ext::remove_album_share))
        .route("/api/v1/media/duplicates", get(crate::media_ext::duplicate_groups))
        .route("/api/v1/media/people", get(crate::media_ext::list_people))
        .route("/api/v1/media/people/merge", post(crate::media_ext::merge_people))
        .route("/api/v1/media/people/{id}/rename", post(crate::media_ext::rename_person))
        .route("/api/v1/media/people/{id}/hide", post(crate::media_ext::hide_person))
        .route("/api/v1/media/dlna", get(crate::media::get_dlna).put(crate::media::save_dlna))
        .route("/api/v1/iscsi/summary", get(crate::iscsi::summary))
        .route("/api/v1/iscsi/targets", get(crate::iscsi::list_targets).post(crate::iscsi::create_target))
        .route("/api/v1/iscsi/targets/{id}", axum::routing::delete(crate::iscsi::delete_target).patch(crate::iscsi::update_target))
        .route("/api/v1/iscsi/service", get(crate::iscsi::get_service).put(crate::iscsi::set_service))
        .route("/api/v1/iscsi/targets/{id}/luns/{lun_id}/expand", post(crate::iscsi::expand_lun))
        .route("/api/v1/iscsi/targets/{id}/sessions", get(crate::iscsi::list_sessions))
        .route("/api/v1/iscsi/targets/{id}/sessions/{session_id}/disconnect", post(crate::iscsi::disconnect_session))
        .route("/api/v1/iscsi/targets/{id}/initiators/{init_id}", axum::routing::delete(crate::iscsi::delete_initiator).patch(crate::iscsi::update_initiator))
        .route("/api/v1/iscsi/targets/{id}/luns", post(crate::iscsi::create_lun))
        .route("/api/v1/iscsi/targets/{id}/luns/{lun_id}", axum::routing::delete(crate::iscsi::delete_lun))
        .route("/api/v1/iscsi/targets/{id}/initiators", post(crate::iscsi::create_initiator))
        .route("/api/v1/notifications", get(crate::ops_ext::list_notifications).post(crate::ops_ext::create_notification))
        .route("/api/v1/notifications/{id}", axum::routing::delete(crate::ops_ext::delete_notification).put(crate::p5::update_notification))
        .route("/api/v1/notifications/deliveries", get(crate::p5::notification_delivery_log))
        .route("/api/v1/notifications/{id}/test", post(crate::ops_ext::test_notification))
        .route("/api/v1/notifications/messages", get(crate::ops_ext::list_user_notifications))
        .route("/api/v1/notifications/messages/read-all", post(crate::ops_ext::mark_all_user_notifications_read))
        .route("/api/v1/notifications/messages/{id}/read", post(crate::ops_ext::mark_user_notification_read))
        .route("/api/v1/notifications/cleanup", post(crate::ops_ext::cleanup_notifications_now))
        .route("/api/v1/alerts/rules", get(crate::ops_ext::list_alert_rules).post(crate::ops_ext::create_alert_rule))
        .route("/api/v1/alerts/rules/{id}", axum::routing::delete(crate::ops_ext::delete_alert_rule).put(crate::p5::update_alert_rule))
        .route("/api/v1/alerts/rules/{id}/mute", post(crate::p5::mute_alert_rule))
        .route("/api/v1/security/clamav", get(crate::ops_ext::clamav_status))
        .route("/api/v1/security/clamav/update", post(crate::ops_ext::update_clamav))
        .route("/api/v1/security/scans", get(crate::ops_ext::list_scans).post(crate::ops_ext::start_scan))
        .route("/api/v1/security/quarantine/{id}/restore", post(crate::ops_ext::restore_quarantine))
        .route("/api/v1/security/quarantine/{id}", axum::routing::delete(crate::ops_ext::delete_quarantine))
        .route("/api/v1/security/baseline", get(crate::ops_ext::baseline))
        .route("/api/v1/system/modes", get(crate::ops_ext::get_system_modes))
        .route("/api/v1/system/maintenance", put(crate::ops_ext::set_maintenance).delete(crate::ops_ext::clear_maintenance))
        .route("/api/v1/system/maintenance/active", get(crate::ops_ext::active_maintenance_status))
        .route("/api/v1/system/maintenance/windows", get(crate::ops_ext::list_maintenance_windows).post(crate::ops_ext::create_maintenance_window))
        .route("/api/v1/system/maintenance/windows/{id}", axum::routing::delete(crate::ops_ext::cancel_maintenance_window))
        .route("/api/v1/system/maintenance/emergency-mute", post(crate::ops_ext::emergency_mute))
        .route("/api/v1/system/offline-mode", put(crate::ops_ext::set_offline_mode))
        .route("/api/v1/system/auto-update", put(crate::ops_ext::set_auto_update))
        .route("/api/v1/system/reset", post(crate::ops_ext::reset_configuration))
        .route("/api/v1/system/retire", post(crate::ops_ext::retire_disk))
        .route("/api/v1/system/retire/records", get(crate::ops_ext::list_retire_records))
        .route("/api/v1/ddns", get(crate::ops_ext::list_ddns).post(crate::ops_ext::create_ddns))
        .route("/api/v1/ddns/{id}", axum::routing::delete(crate::ops_ext::delete_ddns))
        .route("/api/v1/ddns/{id}/run", post(crate::ops_ext::run_ddns))
        .route("/api/v1/acme", get(crate::ops_ext::list_acme).post(crate::ops_ext::request_acme))
        .route("/api/v1/acme/{id}/renew", post(crate::ops_ext::renew_acme))
        .route("/api/v1/apps/repositories", get(crate::app_repos::list_repositories).post(crate::app_repos::create_repository))
        .route("/api/v1/apps/repositories/{id}", axum::routing::delete(crate::app_repos::delete_repository))
        .route("/api/v1/apps/repositories/{id}/refresh", post(crate::app_repos::refresh_repository))
        .route("/api/v1/apps/catalog", get(crate::app_repos::list_catalog))
        .route("/api/v1/apps/catalog/{id}/install", post(crate::app_repos::install_catalog_app))
        .route("/api/v1/apps/templates", get(crate::apps_ext::list_templates))
        .route("/api/v1/apps/templates/{id}/deploy", post(crate::apps_ext::deploy_template))
        .route("/api/v1/apps/compose", get(crate::apps_ext::list_compose).post(crate::apps_ext::create_compose))
        .route("/api/v1/apps/compose/{id}", axum::routing::delete(crate::apps_ext::delete_compose))
        .route("/api/v1/apps/compose/{id}/logs", get(crate::apps_ext::compose_logs))
        .route("/api/v1/apps/compose/{id}/{action}", post(crate::apps_ext::compose_action))
        .route("/api/v1/vms/isos/upload/{filename}", post(crate::apps_ext::upload_iso))
        .route("/api/v1/vms/isos/delete", post(crate::apps_ext::delete_iso))
        .route("/api/v1/system/gpus", get(crate::apps_ext::list_gpus))
        .route("/api/v1/hardware/accelerators", get(crate::gpu::list_accelerators))
        .route("/api/v1/hardware/accelerators/probe", post(crate::gpu::probe_accelerators))
        .route("/api/v1/hardware/accelerators/assign", post(crate::gpu::assign_accelerator))
        .route("/api/v1/hardware/accelerators/release", post(crate::gpu::release_accelerator))
        .route("/api/v1/hardware/accelerators/selftest", post(crate::gpu::selftest_accelerator))
        .route("/api/v1/hardware/accelerators/policy", put(crate::gpu::set_policy))
        .route("/api/v1/apps/{id}/manifest", put(crate::gpu::set_app_manifest))
        .route("/api/v1/vms/{id}/gpu", post(crate::apps_ext::assign_gpu).delete(crate::apps_ext::release_gpu))
        .route("/api/v1/vms/console/session", post(crate::apps_ext::create_console_session))
        .route("/api/v1/vms/{id}/console/ws", get(crate::apps_ext::console_ws))
        .route("/api/v1/sso/providers", get(crate::sso::list_providers).post(crate::sso::create_provider))
        .route("/api/v1/sso/providers/{id}", axum::routing::put(crate::sso::update_provider).delete(crate::sso::delete_provider))
        .route("/api/v1/sso/providers/{id}/test", post(crate::sso::test_provider))
        .route("/api/v1/cloud/remotes", get(crate::client_sync::list_remotes).post(crate::client_sync::create_remote))
        .route("/api/v1/cloud/remotes/{id}", axum::routing::delete(crate::client_sync::delete_remote))
        .route("/api/v1/cloud/remotes/{id}/test", post(crate::client_sync::test_remote))
        .route("/api/v1/cloud/jobs", get(crate::client_sync::list_cloud_jobs).post(crate::client_sync::create_cloud_job))
        .route("/api/v1/cloud/jobs/{id}", axum::routing::delete(crate::client_sync::delete_cloud_job))
        .route("/api/v1/cloud/jobs/{id}/run", post(crate::client_sync::run_cloud_job))
        .route("/api/v1/client-sync", get(crate::client_sync::list_client_sync))
        .route("/api/v1/client-sync/folders", post(crate::client_sync::create_sync_folder))
        .route("/api/v1/client-sync/folders/{id}", axum::routing::delete(crate::client_sync::delete_sync_folder))
        .route("/api/v1/client-sync/folders/{id}/pairings", post(crate::client_sync::create_pairing))
        .route("/api/v1/client-sync/devices/{id}", axum::routing::delete(crate::client_sync::revoke_device))
        .route("/api/v1/client-sync/agent", get(crate::client_sync::client_agent))
        .route("/api/v1/client-backup/mobile", get(crate::client_sync::list_mobile_backups).post(crate::client_sync::upload_mobile_photo))
        .route("/api/v1/client-backup/mobile/{id}", axum::routing::delete(crate::client_sync::delete_mobile_backup))
        .route("/api/v1/client-backup/pc/plans", get(crate::client_sync::list_pc_plans).post(crate::client_sync::create_pc_plan))
        .route("/api/v1/client-backup/pc/plans/{id}", axum::routing::delete(crate::client_sync::delete_pc_plan))
        .route("/api/v1/client-backup/pc/plans/{id}/script/{os}", get(crate::client_sync::pc_script))
        .route("/api/v1/backup/compliance", get(crate::client_sync::compliance))
        .route("/api/v1/ai/ocr", get(crate::ai::list_ocr).post(crate::ai::run_ocr))
        .route("/api/v1/ai/ocr/search", get(crate::ai::search_ocr))
        .route("/api/v1/ai/vectors", get(crate::ai::stats_vectors))
        .route("/api/v1/ai/vectors/index", post(crate::ai::index_vectors))
        .route("/api/v1/ai/vectors/search", get(crate::ai::search_vectors))
        .route("/api/v1/ai/vectors/clear", post(crate::ai::clear_vectors))
        .route("/api/v1/ai/assistant", get(crate::ai::assistant_history).post(crate::ai::assistant_ask))
        .route("/api/v1/ai/assistant/clear", post(crate::ai::assistant_clear))
        .route("/api/v1/apps/{id}/sandbox", axum::routing::put(crate::apps::update_app_sandbox))
        .route("/api/v1/vms/{id}/backups", get(crate::backup::list_vm_backups).post(crate::backup::create_vm_backup))
        .route("/api/v1/vms/{id}/backups/{backup_id}", axum::routing::delete(crate::backup::delete_vm_backup))
        .route("/api/v1/vms/{id}/backups/{backup_id}/restore", post(crate::backup::restore_vm_backup))
        .route("/api/v1/network/bandwidth", get(crate::bandwidth::list_bandwidth))
        .route("/api/v1/network/bandwidth/{iface}", axum::routing::put(crate::bandwidth::set_bandwidth).delete(crate::bandwidth::reset_bandwidth))
        .route("/api/v1/k8s/status", get(crate::k8s::status))
        .route("/api/v1/k8s/service", post(crate::k8s::service_action))
        .route("/api/v1/k8s/deployments", post(crate::k8s::create_deployment))
        .route("/api/v1/k8s/deployments/{namespace}/{name}", axum::routing::delete(crate::k8s::delete_deployment))
        .route("/api/v1/k8s/deployments/{namespace}/{name}/scale", post(crate::k8s::scale_deployment))
        .route("/api/v1/k8s/logs", get(crate::k8s::logs))
        .route("/api/v1/remote-access", get(crate::remote_access::get_remote_access).put(crate::remote_access::set_remote_access))
        .route("/api/v1/remote-access/status", get(crate::remote_access::remote_access_status))
        .route("/api/v1/updates/status", get(crate::updates::status))
        .route("/api/v1/updates/auto", get(crate::updates::get_auto_update).put(crate::updates::put_auto_update))
        .route("/api/v1/updates/check", post(crate::updates::check_update))
        .route("/api/v1/updates/download", get(crate::updates::download_status).post(crate::updates::start_download))
        .route("/api/v1/updates/download/cancel", post(crate::updates::cancel_download))
        .route("/api/v1/updates/preflight", post(crate::updates::preflight))
        .route("/api/v1/updates/install-jobs/active", get(crate::updates::install_job_active))
        .route("/api/v1/updates/install-jobs/active/cancel", post(crate::updates::cancel_install_job))
        .route("/api/v1/updates/apply", post(crate::updates::apply))
        .route("/api/v1/updates/confirm", post(crate::updates::confirm))
        .route("/api/v1/updates/rollback", post(crate::updates::rollback))

        // ---- P2 config backup, protection & verification plans ----
        .route("/api/v1/backup/config/export", post(crate::config_backup::export_config))
        .route("/api/v1/backup/config", get(crate::config_backup::list_config_backups))
        .route("/api/v1/backup/config/{id}", get(crate::config_backup::get_config_backup).delete(crate::config_backup::delete_config_backup))
        .route("/api/v1/backup/config/{id}/download", get(crate::config_backup::download_config_backup))
        .route("/api/v1/backup/config/{id}/verify", post(crate::config_backup::verify_config_backup))
        .route("/api/v1/backup/config/import/preflight", post(crate::config_backup::import_preflight))
        .route("/api/v1/backup/config/restore-jobs", get(crate::config_backup::list_restore_jobs))
        .route("/api/v1/backup/config/restore-jobs/{id}", get(crate::config_backup::get_restore_job))
        .route("/api/v1/backup/config/restore-jobs/{id}/protection", get(crate::config_backup::restore_protection))
        .route("/api/v1/backup/config/restore-jobs/{id}/release-protection", post(crate::config_backup::release_restore_protection))
        .route("/api/v1/backup/config/restore-jobs/{id}/apply", post(crate::config_backup::apply_restore))
        .route("/api/v1/backup/config/restore-jobs/{id}/confirm", post(crate::config_backup::confirm_restore))
        .route("/api/v1/backup/verify-plans", get(crate::config_backup::list_verify_plans).post(crate::config_backup::create_verify_plan))
        .route("/api/v1/backup/verify-plans/{id}", put(crate::config_backup::update_verify_plan).delete(crate::config_backup::delete_verify_plan))
        .route("/api/v1/backup/verify-plans/{id}/run", post(crate::config_backup::run_verify_plan))
        .route("/api/v1/backup/config/verify-reports", get(crate::config_backup::list_verify_reports_ext))
        .route("/api/v1/backup/integrity-actions", post(crate::config_backup::create_integrity_action))
        .route("/api/v1/backup/health-report", get(crate::config_backup::health_report))
        // ---- P3 baseline/audit/SSH/SFTP extensions ----
        .route("/api/v1/security/baseline/fix", post(crate::security_ext::baseline_fix))
        .route("/api/v1/security/baseline/export", get(crate::security_ext::baseline_export))
        .route("/api/v1/audit/export", get(crate::security_ext::audit_export))
        .route("/api/v1/audit/retention", get(crate::security_ext::get_audit_retention).put(crate::security_ext::put_audit_retention))
        .route("/api/v1/security/sftp-groups", get(crate::security_ext::list_sftp_groups).post(crate::security_ext::create_sftp_group))
        .route("/api/v1/security/sftp-groups/{id}", put(crate::security_ext::update_sftp_group).delete(crate::security_ext::delete_sftp_group))
        .route("/api/v1/account/ssh-keys", get(crate::security_ext::list_my_ssh_keys).post(crate::security_ext::add_my_ssh_key))
        .route("/api/v1/account/ssh-keys/{id}", axum::routing::delete(crate::security_ext::delete_my_ssh_key))
        .route("/api/v1/security/ssh-access-rules", get(crate::security_ext::list_ssh_access_rules).post(crate::security_ext::create_ssh_access_rule))
        .route("/api/v1/security/ssh-access-rules/{id}", axum::routing::delete(crate::security_ext::delete_ssh_access_rule))
        .route("/api/v1/security/ssh-sessions", get(crate::security_ext::list_ssh_sessions))
        .route("/api/v1/security/ssh-sessions/{sid}/disconnect", post(crate::security_ext::disconnect_ssh_session))
        // ---- P4 app governance, runtime, downloads, AI models, media extras, registry, VM config ----
        .route("/api/v1/apps/policy", get(crate::p4::get_app_policy).put(crate::p4::put_app_policy))
        .route("/api/v1/apps/governance", get(crate::p4::list_app_governance))
        .route("/api/v1/apps/{id}/governance", put(crate::p4::put_app_governance))
        .route("/api/v1/apps/upgrades", get(crate::p4::list_app_upgrades))
        .route("/api/v1/apps/upgrades/batch", post(crate::p4::batch_upgrade_apps))
        .route("/api/v1/apps/upgrades/jobs", get(crate::p4::list_upgrade_jobs))
        .route("/api/v1/apps/upgrades/jobs/{id}/cancel", post(crate::p4::cancel_upgrade_job))
        .route("/api/v1/containers/runtime", get(crate::p4::runtime_status))
        .route("/api/v1/containers/runtime/config", put(crate::p4::put_runtime_config))
        .route("/api/v1/containers/runtime/restart", post(crate::p4::restart_runtime))
        .route("/api/v1/containers/runtime/cleanup", post(crate::p4::runtime_cleanup))
        .route("/api/v1/containers/runtime/events", get(crate::p4::runtime_events))
        .route("/api/v1/containers/raw", get(crate::p4::list_raw_containers).post(crate::p4::create_raw_container))
        .route("/api/v1/downloads/policy", get(crate::p4::get_downloads_policy).put(crate::p4::put_downloads_policy))
        .route("/api/v1/downloads/service", post(crate::p4::downloads_service_action))
        .route("/api/v1/media/models", get(crate::p4::list_models).post(crate::p4::register_model))
        .route("/api/v1/media/models/{id}/select", post(crate::p4::select_model))
        .route("/api/v1/media/models/{id}", axum::routing::delete(crate::p4::delete_model))
        .route("/api/v1/media/ai/index", get(crate::p4::ai_index_state))
        .route("/api/v1/media/ai/index/pause", post(crate::p4::set_ai_index_pause))
        .route("/api/v1/media/subtitles", get(crate::p4::list_subtitles).post(crate::p4::upload_subtitle))
        .route("/api/v1/media/photos/{id}/subtitles", get(crate::p4::list_photo_subtitles).post(crate::p4::upload_photo_subtitle))
        .route("/api/v1/media/photos/{id}/subtitles/{sid}/vtt", get(crate::p4::photo_subtitle_vtt))
        .route("/api/v1/media/subtitles/{id}", axum::routing::delete(crate::p4::delete_subtitle))
        .route("/api/v1/media/subtitles/{id}/vtt", get(crate::p4::get_subtitle_vtt))
        .route("/api/v1/media/lyrics", get(crate::p4::get_lyrics).put(crate::p4::put_lyrics))
        .route("/api/v1/media/dlna/renderers", get(crate::p4::list_dlna_renderers))
        .route("/api/v1/media/dlna/discover", post(crate::p4::discover_dlna))
        .route("/api/v1/media/dlna/casts", get(crate::p4::list_casts).post(crate::p4::start_cast))
        .route("/api/v1/media/dlna/casts/{id}/control", post(crate::p4::control_cast))
        .route("/api/v1/public/dlna/stream/{token}", get(crate::p4::cast_stream))
        .route("/api/v1/registries", get(crate::p4::list_registries).post(crate::p4::create_registry))
        .route("/api/v1/registries/{id}", axum::routing::delete(crate::p4::delete_registry))
        .route("/api/v1/registries/{id}/test", post(crate::p4::test_registry))
        .route("/api/v1/images/retag", post(crate::p4::retag_image))
        .route("/api/v1/images/dangling", get(crate::p4::list_dangling_images).post(crate::p4::cleanup_dangling_images))
        .route("/api/v1/vms/host/capabilities", get(crate::p4::vm_host_capabilities))
        .route("/api/v1/vms/host/bridges", get(crate::p4::list_host_bridges))
        .route("/api/v1/vms/host/pci", get(crate::p4::list_host_pci))
        .route("/api/v1/vms/{id}/config", get(crate::p4::get_vm_ext_config).put(crate::p4::put_vm_ext_config))
        // ---- P5 monitor WS/export, shell tasks, fan policy, schedules, recovery, privacy ----
        .route("/api/v1/ws/monitor", get(crate::p5::monitor_ws))
        .route("/api/v1/monitor/ws", get(crate::p5::monitor_ws))
        .route("/api/v1/monitor/metrics/export", get(crate::p5::export_metrics))
        .route("/api/v1/monitor/metrics/retention", get(crate::p5::get_metrics_retention).put(crate::p5::put_metrics_retention))
        .route("/api/v1/monitor/metrics/downsample", post(crate::p5::downsample_metrics))
        .route("/api/v1/system/tasks/shell", post(crate::p5::create_shell_task))
        .route("/api/v1/system/tasks/{id}/copy", post(crate::p5::copy_task))
        .route("/api/v1/system/tasks/{id}/shell-run", post(crate::p5::run_shell_task_endpoint))
        .route("/api/v1/system/tasks/{id}/runs", get(crate::p5::list_task_runs))
        .route("/api/v1/system/tasks/{id}/runs/{run_id}/cancel", post(crate::p5::cancel_task_run))
        .route("/api/v1/system/tasks/{id}/outputs/cleanup", post(crate::p5::cleanup_task_outputs))
        .route("/api/v1/system/fans/policies", get(crate::p5::list_fan_policies))
        .route("/api/v1/system/fans/policies/{chip}/{fan}", put(crate::p5::put_fan_policy))
        .route("/api/v1/system/fans/control", post(crate::p5::toggle_fan_control))
        .route("/api/v1/system/fans/preset", post(crate::p5::apply_fan_preset))
        .route("/api/v1/system/fans/policies/{chip}/{fan}/test", post(crate::p5::test_fan))
        .route("/api/v1/updates/install-schedules", get(crate::p5::list_install_schedules).post(crate::p5::create_install_schedule))
        .route("/api/v1/updates/install-schedules/{id}/cancel", post(crate::p5::cancel_install_schedule))
        .route("/api/v1/emergency/reset-owner-password", post(crate::p5::emergency_reset_owner_password))
        .route("/api/v1/emergency/reinstall", post(crate::p5::emergency_reinstall))
        .route("/api/v1/system/privacy/outbound", get(crate::p5::outbound_list))
        .route("/api/v1/system/privacy/data-map", get(crate::p5::data_map))
        .fallback(fallback_not_found)
        .with_state(state.clone())
        .layer(middleware::from_fn(
            crate::security::shutdown_guard,
        ))
        .layer(middleware::from_fn(
            crate::request_id::request_id_middleware,
        ));
    Ok((router, state))
}
