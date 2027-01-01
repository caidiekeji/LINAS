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

fn session_touch_due(session_id: &str) -> bool {
    static LAST_TOUCH: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    let map = LAST_TOUCH.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let now = std::time::Instant::now();
    let Ok(mut map) = map.lock() else {
        return true;
    };
    if map.len() >= 32768 {
        map.retain(|_, t| now.duration_since(*t).as_secs() < 60);
    }
    if let Some(last) = map.get(session_id) {
        if now.duration_since(*last).as_secs() < 60 {
            return false;
        }
    }
    map.insert(session_id.to_string(), now);
    true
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
        let mut session = match row
            .as_ref()
            .map(session_from_row)
            .transpose()
            .map_err(|e| {
                tracing::error!(error = %e, "decode session failed");
                ApiError::internal(&trace_id)
            })? {
            Some(mut session) => session,
            None => {
                if let Some(token_ctx) =
                    auth_from_api_token(&state, &token, &token_hash, &trace_id).await?
                {
                    return Ok(token_ctx);
                }
                return Err(ApiError::unauthorized(
                    &trace_id,
                    "会话不存在或已失效，请重新登录",
                ));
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

        // 会话活跃时间做 60s 节流（内存窗口 + 条件 UPDATE 双保险），避免高频轮询把 SQLite writer 打满；
        // 活跃时间写失败仅告警，绝不拒绝已通过会话与空闲超时校验的请求。
        if session_touch_due(&session.id) {
            let cutoff = iso(current - Duration::seconds(60));
            match sqlx::query(
                "UPDATE sessions SET last_seen_at = ?, updated_at = ? WHERE id = ? AND state = 'active' AND last_seen_at <= ?",
            )
            .bind(iso(current))
            .bind(iso(current))
            .bind(&session.id)
            .bind(&cutoff)
            .execute(&state.pool)
            .await
            {
                Ok(_) => session.last_seen_at = iso(current),
                Err(error) => tracing::warn!(%error, session_id = %session.id, "touch session last_seen_at failed"),
            }
        }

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
    let Some(row) = row else {
        return Ok(None);
    };
    let token_id: String = row
        .try_get("id")
        .map_err(|_| ApiError::internal(trace_id))?;
    let user_id: String = row
        .try_get("user_id")
        .map_err(|_| ApiError::internal(trace_id))?;
    let scopes_raw: String = row.try_get("scopes_json").unwrap_or_else(|_| "[]".into());
    let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
    let expires_at: Option<String> = row.try_get("expires_at").unwrap_or(None);
    let current = now();
    if expires_at.as_deref().is_some_and(is_past) {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-TOKEN-EXPIRED",
            "API 令牌已过期",
        ));
    }
    let user = load_user_by_id(&state.pool, &user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load token user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::unauthorized(trace_id, "令牌所属账户不存在"))?;
    if user.status != "active" {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-DISABLED",
            "账户已停用，请联系管理员",
        ));
    }
    let role = effective_role(&state.pool, &user.id, user.role)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "compute token effective role failed");
            ApiError::internal(trace_id)
        })?;
    let policy = policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        ApiError::internal(trace_id)
    })?;
    if !policy.api_token_enabled {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-TOKEN-DISABLED",
            "管理员已禁用 API 令牌",
        ));
    }
    if requires_mfa(role, &user, &policy) && user.mfa_methods.is_empty() {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-MFA-ENROLL-REQUIRED",
            "账户必须先完成 MFA 设置才能使用 API 令牌",
        ));
    }
    let now_iso = iso(current);
    let _ = sqlx::query("UPDATE api_tokens SET last_used_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now_iso)
        .bind(&now_iso)
        .bind(&token_id)
        .execute(&state.pool)
        .await;
    let capabilities: Vec<&'static str> = role
        .capabilities()
        .into_iter()
        .filter(|cap| scopes.iter().any(|s| s == cap))
        .collect();
    let session = SessionRow {
        id: format!("token:{token_id}"),
        user_id: user.id.clone(),
        client_type: "api".into(),
        device_name: "API Token".into(),
        ip: "127.0.0.1".into(),
        user_agent: "api-token".into(),
        mfa_state: "verified".into(),
        state: "active".into(),
        failed_mfa_count: 0,
        remember_device: false,
        mfa_expires_at: None,
        mfa_verified_at: Some(now_iso.clone()),
        created_at: now_iso.clone(),
        last_seen_at: now_iso.clone(),
        expires_at: expires_at.unwrap_or_else(|| iso(current + Duration::days(3650))),
    };
    Ok(Some(AuthContext {
        session,
        user,
        effective_role: role,
        capabilities,
        mfa_enroll_required: false,
        policy,
    }))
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
    static FAILS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Vec<Instant>>>> =
        std::sync::OnceLock::new();
    let map = FAILS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if guard.len() > 10_000 {
        guard.retain(|_, v| {
            v.iter()
                .any(|t| now.duration_since(*t) < Duration::from_secs(600))
        });
    }
    let entry = guard.entry(ip.to_string()).or_default();
    entry.retain(|t| now.duration_since(*t) < Duration::from_secs(600));
    if !record_failure {
        return entry.len() < 20;
    }
    if entry.len() >= 20 {
        return false;
    }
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
    if reason != "locked" {
        login_ip_rate_check(&ip_for_detection, true);
    }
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
    crate::incidents::detect_auth_failure(state, user.map(|u| u.id.as_str()), &ip_for_detection)
        .await;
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

    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
    _audit_guard: &crate::audit::AuditLockGuard<'_>,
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
        _audit_guard,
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

pub async fn onboarding_permanently_done(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
) -> ApiResult<Json<Value>> {
    let owner_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'owner'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if owner_exists > 0 {
        return Err(ApiError::new(
            &req.0,
            StatusCode::GONE,
            "LINAS-ONBOARDING-DONE",
            "首次初始化已完成",
            "首启接口在完成后永久不可用，仅恢复出厂设置后可重新进入",
        ));
    }
    Err(ApiError::new(
        &req.0,
        StatusCode::CONFLICT,
        "LINAS-ONBOARDING-PENDING",
        "首次初始化尚未完成",
        "请先完成 Owner 创建后再提交首启完成",
    ))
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
    let storage_ready: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM storage_pools)")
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
        "management_https_port": crate::network::management_ports().1,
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
    let existing_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if existing_users > 0 {
        return Err(ApiError::conflict(
            trace_id,
            "设备已完成首次初始化，不能重复创建 Owner",
        ));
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

    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        return Err(ApiError::conflict(
            trace_id,
            "设备已完成首次初始化，不能重复创建 Owner",
        ));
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
        &_guard,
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
    if let Err(e) = crate::posix_sync::sync_user_os_identity(&state, &user_id).await {
        tracing::error!(error = %e, "Owner 初始 POSIX 身份同步失败");
    }
    crate::nas_common::sync_os_password(&state, &body.username, &body.password, trace_id).await;
    if let Err(e) = crate::posix_sync::sync_posix_groups(&state).await {
        tracing::error!(error = %e, "Owner 初始化后 POSIX 组同步失败");
    }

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
        return Err(ApiError::new(
            trace_id,
            StatusCode::TOO_MANY_REQUESTS,
            "LINAS-RATE-001",
            "登录尝试过于频繁",
            "该来源地址登录失败次数过多，请 10 分钟后再试",
        )
        .retryable());
    }
    let ua = user_agent(&headers);

    let policy = policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        ApiError::internal(trace_id)
    })?;
    let existing_user = load_user_by_username(&state.pool, &body.username)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load user failed");
            ApiError::internal(trace_id)
        })?;
    let dir_binding_enabled: bool =
        sqlx::query_scalar::<_, i64>("SELECT enabled FROM directory_bindings LIMIT 1")
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
            != 0;
    let local_fallback = existing_user
        .as_ref()
        .filter(|u| u.auth_source == "local")
        .cloned();
    let should_try_directory = dir_binding_enabled
        && local_fallback.is_none()
        && body.username.to_ascii_lowercase() != "owner";
    let user = if should_try_directory {
        match crate::directory::authenticate_directory(
            &state,
            &body.username,
            &body.password,
            trace_id,
        )
        .await
        {
            Ok(Some(u)) => Some(u),
            Ok(None) => existing_user.clone(),
            Err(e) => {
                if let Some(local) = local_fallback {
                    Some(local)
                } else {
                    return Err(e);
                }
            }
        }
    } else {
        existing_user
    };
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
    let password_ok = if user.auth_source == "directory" {
        true
    } else if hash.is_empty() {
        false
    } else {
        // Argon2 校验属于 CPU 密集操作，放到阻塞线程池，避免拖慢异步运行时。
        let pw = body.password.clone();
        let h = hash.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &h))
            .await
            .unwrap_or(false)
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
        let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
            &_guard,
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
    _audit_guard: &crate::audit::AuditLockGuard<'_>,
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
        _audit_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let user = load_user_by_id(&state.pool, &session.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload pending user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::auth_error(trace_id, "LINAS-AUTH-002", "账户不存在"))?;
    let Some(sealed) = user.totp_secret_enc.as_deref() else {
        return Err(fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await);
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
        return Err(fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await);
    };
    let token = session_token_from_headers(&headers).unwrap_or_default();
    finish_pending_session(
        &state,
        &_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let user = load_user_by_id(&state.pool, &session.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload pending user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::auth_error(trace_id, "LINAS-AUTH-002", "账户不存在"))?;
    let normalized = normalize_recovery_code(&body.code);
    if normalized.len() != 10 {
        return Err(fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await);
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
        return Err(fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await);
    };
    let token = session_token_from_headers(&headers).unwrap_or_default();
    finish_pending_session(
        &state,
        &_guard,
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
                let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
                    &_guard,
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
        return Err(ApiError::new(
            trace_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DIRECTORY-PASSWORD",
            "目录账户不能在本机修改密码",
            "请在目录服务器修改密码；MFA 仍可在本机管理",
        ));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    let current_ok = if hash.is_empty() {
        false
    } else {
        let pw = body.current_password.clone();
        let h = hash.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &h))
            .await
            .unwrap_or(false)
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

    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
    crate::nas_common::sync_os_password(&state, &ctx.user.username, &body.new_password, trace_id)
        .await;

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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
            &_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
        return Err(ApiError::new(
            trace_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DIRECTORY-PASSWORD",
            "目录账户不能在本机修改密码",
            "请在目录服务器修改密码；MFA 仍可在本机管理",
        ));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    let current_ok = if hash.is_empty() {
        false
    } else {
        let pw = body.current_password.clone();
        let h = hash.to_string();
        tokio::task::spawn_blocking(move || verify_password(&pw, &h))
            .await
            .unwrap_or(false)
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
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
        &_guard,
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

pub(crate) mod routers;

pub async fn init_app(
    config: Config,
) -> Result<(Router, AppState), Box<dyn std::error::Error + Send + Sync>> {
    let pool = db::connect(&config).await?;
    let master_key = MasterKey::load_or_create(&config.master_key_path())?;
    let webauthn = crate::passkeys::build_webauthn(&config)?;
    let internal_token =
        crate::media_bridge::load_or_create_token(&config.internal_token_file)
            .map_err(|e| format!("load or create internal bridge token failed: {e}"))?;
    let (event_tx, _) = tokio::sync::broadcast::channel::<serde_json::Value>(512);
    let state = AppState {
        pool,
        config: Arc::new(config),
        master_key: Arc::new(master_key),
        audit_lock: Arc::new(Mutex::new(())),
        event_tx,
        webauthn: Arc::new(webauthn),
    };
    let router = routers::core_router(internal_token)
        .fallback(fallback_not_found)
        .with_state(state.clone())
        .layer(middleware::from_fn(crate::security::shutdown_guard))
        .layer(middleware::from_fn(
            crate::request_id::request_id_middleware,
        ))
        .layer(middleware::from_fn(crate::security::security_headers));
    Ok((router, state))
}
