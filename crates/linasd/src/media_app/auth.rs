//! App-local accounts and sessions. Each app database has its own users,
//! password hashes, session cookies and role assignments.

use std::sync::OnceLock;

use axum::{extract::{FromRequestParts, Path, Query, State}, http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts}, response::{IntoResponse, Response}};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{crypto::{hash_password, random_token, sha256, validate_display_name, validate_password, validate_username, verify_password}, error::{ApiError, ApiResult}, nas_common::{NasJson, iso_now, new_id}, request_id::RequestId};

use super::{AppKind, AppState, client_ip, user_agent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppRole { Owner, Member }
impl AppRole {
    pub fn as_str(self) -> &'static str { match self { Self::Owner => "owner", Self::Member => "member" } }
}

#[derive(Clone, Debug)]
pub struct AppUser {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: AppRole,
    pub status: String,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub user: AppUser,
    pub session_id: String,
    pub capabilities: Vec<&'static str>,
}

fn capabilities(role: AppRole) -> Vec<&'static str> {
    match role {
        AppRole::Owner => vec!["files.use", "media.use", "account.self", "app.users.manage"],
        AppRole::Member => vec!["files.use", "media.use", "account.self"],
    }
}

fn parse_role(raw: &str) -> AppRole {
    if raw == "owner" { AppRole::Owner } else { AppRole::Member }
}

fn row_user(row: &sqlx::sqlite::SqliteRow) -> AppUser {
    AppUser {
        id: row.get("id"),
        username: row.get("username"),
        display_name: row.get("display_name"),
        role: parse_role(row.get::<String, _>("role").as_str()),
        status: row.get("status"),
        last_login_at: row.get("last_login_at"),
        created_at: row.get("created_at"),
    }
}

#[derive(Serialize)]
pub struct UserPublic {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub auth_source: &'static str,
    pub mfa_required: bool,
    pub mfa_methods: Vec<String>,
    pub must_change_password: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

impl From<&AppUser> for UserPublic {
    fn from(user: &AppUser) -> Self {
        Self {
            id: user.id.clone(), username: user.username.clone(), display_name: user.display_name.clone(),
            role: user.role.as_str().into(), status: user.status.clone(), auth_source: "local",
            mfa_required: false, mfa_methods: Vec::new(), must_change_password: false,
            last_login_at: user.last_login_at.clone(), created_at: user.created_at.clone(),
        }
    }
}

pub fn require_cap(ctx: &AuthContext, trace: &str, cap: &str) -> ApiResult<()> {
    if !ctx.capabilities.contains(&cap) {
        return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", format!("当前应用账户缺少 {cap} 能力")));
    }
    Ok(())
}

fn session_cookie_name(kind: AppKind) -> &'static str { kind.cookie_name() }

fn extract_session_token(headers: &HeaderMap, kind: AppKind) -> Option<String> {
    if let Some(value) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = value.strip_prefix("Bearer ") {
            let token = token.trim();
            if !token.is_empty() { return Some(token.to_string()); }
        }
    }
    let name = session_cookie_name(kind);
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookies.split(';') {
        let mut pair = part.trim().splitn(2, '=');
        if pair.next()? == name {
            let value = pair.next()?.trim();
            if !value.is_empty() { return Some(value.to_string()); }
        }
    }
    None
}

fn is_expired(expires_at: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(expires_at)
        .map(|dt| Utc::now() >= dt.with_timezone(&Utc))
        .unwrap_or(true)
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let trace = parts.extensions.get::<RequestId>().map(|r| r.0.clone()).unwrap_or_default();
        let token = extract_session_token(&parts.headers, state.config.kind)
            .ok_or_else(|| ApiError::unauthorized(&trace, "请先登录该应用账户"))?;
        let token_hash = sha256(token.as_bytes()).to_vec();
        let row = sqlx::query(
            "SELECT s.id AS session_id, s.expires_at AS session_expires_at, s.state AS session_state, \
                    u.id, u.username, u.display_name, u.role, u.status, u.last_login_at, u.created_at \
             FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = ? AND s.state = 'active' LIMIT 1"
        )
        .bind(&token_hash)
        .fetch_optional(&state.pool)
        .await
        .map_err(|error| { tracing::error!(error = %error, "load app session failed"); ApiError::internal(&trace) })?
        .ok_or_else(|| ApiError::unauthorized(&trace, "应用登录会话无效或已退出，请重新登录"))?;
        let session_id: String = row.get("session_id");
        let expires_at: String = row.get("session_expires_at");
        if is_expired(&expires_at) {
            let _ = sqlx::query("UPDATE sessions SET state = 'revoked' WHERE id = ?").bind(&session_id).execute(&state.pool).await;
            return Err(ApiError::unauthorized(&trace, "应用登录会话已过期，请重新登录"));
        }
        let user = row_user(&row);
        if user.status != "active" {
            return Err(ApiError::forbidden(&trace, "LINAS-APP-AUTH-003", "该应用账户已被停用"));
        }
        let _ = sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ? AND last_seen_at < ?")
            .bind(iso_now()).bind(&session_id).bind(Utc::now().checked_sub_signed(Duration::minutes(1)).map(|d| d.to_rfc3339()).unwrap_or_default())
            .execute(&state.pool).await;
        let caps = capabilities(user.role);
        Ok(Self { user, session_id, capabilities: caps })
    }
}

fn cookie_header(kind: AppKind, token: &str, max_age: i64, secure: bool) -> String {
    let mut value = format!("{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}", session_cookie_name(kind));
    if max_age <= 0 { value.push_str("; Expires=Thu, 01 Jan 1970 00:00:00 GMT"); }
    if secure { value.push_str("; Secure"); }
    value
}

fn with_cookie(mut response: Response, cookie: String) -> Response {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn hash_blocking(password: String) -> Result<String, String> {
    match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(result) => result,
        Err(error) => {
            tracing::error!(error = %error, "hash app password task failed");
            Err("password hashing task failed".to_string())
        }
    }
}

async fn verify_blocking(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || verify_password(&password, &hash)).await.unwrap_or(false)
}

fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("linas-app-dummy-password-for-timing").unwrap_or_default())
}

fn validate_account_fields(username: &str, display_name: &str, password: &str, hostname: &str, trace: &str) -> ApiResult<()> {
    validate_username(username).map_err(|e| ApiError::field(trace, "username", e))?;
    validate_display_name(display_name).map_err(|e| ApiError::field(trace, "display_name", e))?;
    validate_password(password, username, display_name, hostname).map_err(|e| ApiError::field(trace, "password", e))?;
    Ok(())
}

// ---------- Handlers ----------

pub async fn setup_status(State(state): State<AppState>) -> ApiResult<axum::Json<Value>> {
    let owner_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'owner'")
        .fetch_one(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "query app owner count failed"); ApiError::internal("") })?;
    let kind = state.config.kind;
    Ok(axum::Json(json!({
        "app_mode": true,
        "app": kind.key(),
        "app_label": kind.label(),
        "owner_exists": owner_exists > 0,
        "storage_ready": true,
        "version": env!("CARGO_PKG_VERSION"),
        "hostname": state.config.hostname,
    })))
}

#[derive(Deserialize)]
pub struct SetupOwnerReq {
    username: String,
    #[serde(default)]
    display_name: String,
    password: String,
}

pub async fn setup_owner(State(state): State<AppState>, headers: HeaderMap, ExtensionReq(trace): ExtensionReq, NasJson(req): NasJson<SetupOwnerReq>) -> ApiResult<Response> {
    let username = req.username.trim().to_string();
    let display_name = if req.display_name.trim().is_empty() { username.clone() } else { req.display_name.trim().to_string() };
    validate_account_fields(&username, &display_name, &req.password, &state.config.hostname, &trace)?;
    let password_hash = hash_blocking(req.password).await.map_err(|error| { tracing::error!(error = %error, "hash app password failed"); ApiError::internal(&trace) })?;
    let id = new_id();
    let now = iso_now();
    let result = sqlx::query(
        "INSERT INTO users (id, username, display_name, password_hash, role, status, created_at, updated_at) \
         SELECT ?, ?, ?, ?, 'owner', 'active', ?, ? \
         WHERE NOT EXISTS (SELECT 1 FROM users WHERE role = 'owner')"
    )
    .bind(&id).bind(&username).bind(&display_name).bind(&password_hash).bind(&now).bind(&now)
    .execute(&state.pool).await;
    match result {
        Ok(done) if done.rows_affected() == 1 => {
            tracing::info!(app = state.config.kind.key(), username = %username, ip = %client_ip(&headers, state.config.trust_proxy), "app owner created");
            Ok((StatusCode::CREATED, axum::Json(json!({"id": id, "username": username, "display_name": display_name, "role": "owner"}))).into_response())
        }
        Ok(_) => Err(ApiError::conflict(&trace, "该应用已初始化所有者账户")),
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Err(ApiError::conflict(&trace, "用户名已被使用")),
        Err(error) => { tracing::error!(error = %error, "create app owner failed"); Err(ApiError::internal(&trace)) }
    }
}

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    remember_device: Option<bool>,
}

pub async fn login(State(state): State<AppState>, headers: HeaderMap, ExtensionReq(trace): ExtensionReq, NasJson(req): NasJson<LoginReq>) -> ApiResult<Response> {
    let username = req.username.trim().to_string();
    let row = sqlx::query("SELECT id, username, display_name, password_hash, role, status, failed_login_count, locked_until, last_login_at, created_at FROM users WHERE username = ? LIMIT 1")
        .bind(&username).fetch_optional(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load app login user failed"); ApiError::internal(&trace) })?;
    let Some(row) = row else {
        let _ = verify_blocking(req.password.clone(), dummy_hash().to_string()).await;
        return Err(ApiError::unauthorized(&trace, "用户名或密码错误"));
    };
    let user = row_user(&row);
    if user.status != "active" {
        return Err(ApiError::forbidden(&trace, "LINAS-APP-AUTH-003", "该应用账户已被停用，请联系应用管理员"));
    }
    if let Some(locked_until) = row.get::<Option<String>, _>("locked_until") {
        if !is_expired(&locked_until) {
            return Err(ApiError::new(&trace, StatusCode::TOO_MANY_REQUESTS, "LINAS-APP-AUTH-004", "登录尝试过多", "密码错误次数过多，请稍后再试"));
        }
    }
    let hash: String = row.get("password_hash");
    let valid = verify_blocking(req.password, hash).await;
    if !valid {
        let failed = row.get::<i64, _>("failed_login_count") + 1;
        let locked_until = if failed >= 5 { Some((Utc::now() + Duration::minutes(15)).to_rfc3339()) } else { None };
        let _ = sqlx::query("UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?")
            .bind(failed).bind(&locked_until).bind(iso_now()).bind(&user.id).execute(&state.pool).await;
        tracing::warn!(app = state.config.kind.key(), username = %username, failed_attempts = failed, "app login failed");
        return Err(ApiError::unauthorized(&trace, "用户名或密码错误"));
    }
    let now = iso_now();
    let token = random_token(32);
    let token_hash = sha256(token.as_bytes()).to_vec();
    let remember = req.remember_device.unwrap_or(false);
    let max_age = if remember { 30 * 24 * 3600 } else { 7 * 24 * 3600 };
    let expires_at = (Utc::now() + Duration::seconds(max_age)).to_rfc3339();
    let session_id = new_id();
    let device = req.device_name.unwrap_or_default().chars().take(120).collect::<String>();
    let ip = client_ip(&headers, state.config.trust_proxy);
    let ua = user_agent(&headers);
    let mut tx = state.pool.begin().await.map_err(|error| { tracing::error!(error = %error, "begin app login tx failed"); ApiError::internal(&trace) })?;
    sqlx::query("INSERT INTO sessions (id, user_id, token_hash, device_name, ip, user_agent, created_at, last_seen_at, expires_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')")
        .bind(&session_id).bind(&user.id).bind(&token_hash).bind(&device).bind(&ip).bind(&ua).bind(&now).bind(&now).bind(&expires_at)
        .execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "insert app session failed"); ApiError::internal(&trace) })?;
    sqlx::query("UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now).bind(&now).bind(&user.id).execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "update app login user failed"); ApiError::internal(&trace) })?;
    let _ = sqlx::query("DELETE FROM sessions WHERE expires_at < ? OR state = 'revoked'").bind(&now).execute(&mut *tx).await;
    tx.commit().await.map_err(|error| { tracing::error!(error = %error, "commit app login tx failed"); ApiError::internal(&trace) })?;
    let mut refreshed = user.clone();
    refreshed.last_login_at = Some(now);
    let caps = capabilities(refreshed.role);
    let body = json!({
        "status": "active",
        "user": UserPublic::from(&refreshed),
        "effective_role": refreshed.role.as_str(),
        "capabilities": caps,
        "mfa_methods": [],
        "mfa_enrollment_required": false,
        "must_change_password": false,
        "expires_at": expires_at,
    });
    tracing::info!(app = state.config.kind.key(), username = %username, ip = %ip, "app login success");
    Ok(with_cookie((StatusCode::OK, axum::Json(body)).into_response(), cookie_header(state.config.kind, &token, max_age, state.config.cookie_secure)))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_session_token(&headers, state.config.kind) {
        let hash = sha256(token.as_bytes()).to_vec();
        let _ = sqlx::query("UPDATE sessions SET state = 'revoked' WHERE token_hash = ?").bind(&hash).execute(&state.pool).await;
    }
    with_cookie((StatusCode::OK, axum::Json(json!({"ok": true}))).into_response(), cookie_header(state.config.kind, "", 0, state.config.cookie_secure))
}

pub async fn me(State(_state): State<AppState>, ctx: AuthContext) -> ApiResult<axum::Json<Value>> {
    Ok(axum::Json(json!({
        "user": UserPublic::from(&ctx.user),
        "session": { "id": ctx.session_id, "current": true },
        "effective_role": ctx.user.role.as_str(),
        "capabilities": ctx.capabilities,
        "mfa_enrollment_required": false,
        "must_change_password": false,
        "recovery_codes_remaining": 0,
    })))
}

pub async fn sso_providers(State(state): State<AppState>) -> axum::Json<Value> {
    let Some(pool) = &state.host_pool else { return axum::Json(json!({"items": []})); };
    let rows = sqlx::query("SELECT id, name FROM sso_providers WHERE enabled = 1 ORDER BY created_at ASC")
        .fetch_all(pool).await.unwrap_or_default();
    let items: Vec<Value> = rows.iter().map(|r| {
        let id = r.get::<String, _>("id");
        json!({"id": id, "name": r.get::<String, _>("name"), "start_url": format!("/api/v1/auth/sso/{id}/start")})
    }).collect();
    axum::Json(json!({"items": items}))
}

#[derive(Deserialize)]
pub struct ChangePasswordReq { current_password: String, new_password: String }

pub async fn change_password(State(state): State<AppState>, ctx: AuthContext, ExtensionReq(trace): ExtensionReq, NasJson(req): NasJson<ChangePasswordReq>) -> ApiResult<axum::Json<Value>> {
    let row = sqlx::query("SELECT password_hash FROM users WHERE id = ?").bind(&ctx.user.id).fetch_one(&state.pool).await
        .map_err(|error| { tracing::error!(error = %error, "load app user password failed"); ApiError::internal(&trace) })?;
    let hash: String = row.get("password_hash");
    if !verify_blocking(req.current_password, hash).await {
        return Err(ApiError::field(&trace, "current_password", "当前密码不正确"));
    }
    validate_password(&req.new_password, &ctx.user.username, &ctx.user.display_name, &state.config.hostname).map_err(|e| ApiError::field(&trace, "new_password", e))?;
    let new_hash = hash_blocking(req.new_password).await.map_err(|error| { tracing::error!(error = %error, "hash app password failed"); ApiError::internal(&trace) })?;
    let mut tx = state.pool.begin().await.map_err(|error| { tracing::error!(error = %error, "begin password tx failed"); ApiError::internal(&trace) })?;
    sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?").bind(&new_hash).bind(iso_now()).bind(&ctx.user.id)
        .execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "update app password failed"); ApiError::internal(&trace) })?;
    sqlx::query("UPDATE sessions SET state = 'revoked' WHERE user_id = ? AND id != ?").bind(&ctx.user.id).bind(&ctx.session_id)
        .execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "revoke app sessions failed"); ApiError::internal(&trace) })?;
    tx.commit().await.map_err(|error| { tracing::error!(error = %error, "commit password tx failed"); ApiError::internal(&trace) })?;
    Ok(axum::Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct ListUsersQuery { #[serde(default)] page_size: Option<u32>, #[serde(default)] sort: Option<String> }

pub async fn list_users(State(state): State<AppState>, ctx: AuthContext, ExtensionReq(trace): ExtensionReq, Query(q): Query<ListUsersQuery>) -> ApiResult<axum::Json<Value>> {
    require_cap(&ctx, &trace, "app.users.manage")?;
    let limit = q.page_size.unwrap_or(100).clamp(1, 500) as i64;
    let order = if q.sort.as_deref().unwrap_or("").starts_with("display_name") { "display_name COLLATE NOCASE" } else { "username COLLATE NOCASE" };
    let rows = sqlx::query(&format!("SELECT id, username, display_name, role, status, last_login_at, created_at FROM users ORDER BY {order} LIMIT ?"))
        .bind(limit).fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "list app users failed"); ApiError::internal("") })?;
    let items: Vec<UserPublic> = rows.iter().map(|r| UserPublic::from(&row_user(r))).collect();
    Ok(axum::Json(json!({"items": items, "total": items.len()})))
}

#[derive(Deserialize)]
pub struct CreateUserReq { username: String, #[serde(default)] display_name: String, password: String }

pub async fn create_user(State(state): State<AppState>, ctx: AuthContext, ExtensionReq(trace): ExtensionReq, NasJson(req): NasJson<CreateUserReq>) -> ApiResult<Response> {
    require_cap(&ctx, &trace, "app.users.manage")?;
    let username = req.username.trim().to_string();
    let display_name = if req.display_name.trim().is_empty() { username.clone() } else { req.display_name.trim().to_string() };
    validate_account_fields(&username, &display_name, &req.password, &state.config.hostname, &trace)?;
    let hash = hash_blocking(req.password).await.map_err(|error| { tracing::error!(error = %error, "hash app password failed"); ApiError::internal(&trace) })?;
    let id = new_id(); let now = iso_now();
    let result = sqlx::query("INSERT INTO users (id, username, display_name, password_hash, role, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'member', 'active', ?, ?)")
        .bind(&id).bind(&username).bind(&display_name).bind(&hash).bind(&now).bind(&now).execute(&state.pool).await;
    match result {
        Ok(_) => Ok((StatusCode::CREATED, axum::Json(json!({"id": id, "username": username, "display_name": display_name, "role": "member", "status": "active", "auth_source": "local"}))).into_response()),
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Err(ApiError::conflict(&trace, "用户名已被使用")),
        Err(error) => { tracing::error!(error = %error, "create app user failed"); Err(ApiError::internal(&trace)) }
    }
}

async fn set_user_status(state: AppState, ctx: AuthContext, id: String, trace: String, status: &'static str) -> ApiResult<axum::Json<Value>> {
    require_cap(&ctx, &trace, "app.users.manage")?;
    if id == ctx.user.id { return Err(ApiError::bad_request(&trace, "不能修改当前登录账户的状态")); }
    let mut tx = state.pool.begin().await.map_err(|error| { tracing::error!(error = %error, "begin app user status tx failed"); ApiError::internal(&trace) })?;
    let done = sqlx::query("UPDATE users SET status = ?, updated_at = ? WHERE id = ?").bind(status).bind(iso_now()).bind(&id)
        .execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "update app user status failed"); ApiError::internal(&trace) })?;
    if done.rows_affected() == 0 { return Err(ApiError::not_found(&trace)); }
    if status == "disabled" {
        sqlx::query("UPDATE sessions SET state = 'revoked' WHERE user_id = ?").bind(&id).execute(&mut *tx).await
            .map_err(|error| { tracing::error!(error = %error, "revoke disabled user sessions failed"); ApiError::internal(&trace) })?;
    }
    tx.commit().await.map_err(|error| { tracing::error!(error = %error, "commit app user status tx failed"); ApiError::internal(&trace) })?;
    Ok(axum::Json(json!({"ok": true})))
}

pub async fn enable_user(State(state): State<AppState>, ctx: AuthContext, Path(id): Path<String>, ExtensionReq(trace): ExtensionReq) -> ApiResult<axum::Json<Value>> {
    set_user_status(state, ctx, id, trace, "active").await
}
pub async fn disable_user(State(state): State<AppState>, ctx: AuthContext, Path(id): Path<String>, ExtensionReq(trace): ExtensionReq) -> ApiResult<axum::Json<Value>> {
    set_user_status(state, ctx, id, trace, "disabled").await
}

#[derive(Deserialize)]
pub struct ResetPasswordReq { new_password: String }

pub async fn reset_user_password(State(state): State<AppState>, ctx: AuthContext, Path(id): Path<String>, ExtensionReq(trace): ExtensionReq, NasJson(req): NasJson<ResetPasswordReq>) -> ApiResult<axum::Json<Value>> {
    require_cap(&ctx, &trace, "app.users.manage")?;
    let row = sqlx::query("SELECT username, display_name FROM users WHERE id = ?").bind(&id).fetch_optional(&state.pool).await
        .map_err(|error| { tracing::error!(error = %error, "load app user for reset failed"); ApiError::internal(&trace) })?
        .ok_or_else(|| ApiError::not_found(&trace))?;
    let username: String = row.get("username"); let display_name: String = row.get("display_name");
    validate_password(&req.new_password, &username, &display_name, &state.config.hostname).map_err(|e| ApiError::field(&trace, "new_password", e))?;
    let hash = hash_blocking(req.new_password).await.map_err(|error| { tracing::error!(error = %error, "hash app password failed"); ApiError::internal(&trace) })?;
    let mut tx = state.pool.begin().await.map_err(|error| { tracing::error!(error = %error, "begin app reset password tx failed"); ApiError::internal(&trace) })?;
    sqlx::query("UPDATE users SET password_hash = ?, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?")
        .bind(&hash).bind(iso_now()).bind(&id).execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "reset app password failed"); ApiError::internal(&trace) })?;
    sqlx::query("UPDATE sessions SET state = 'revoked' WHERE user_id = ? AND id != ?").bind(&id).bind(&ctx.session_id).execute(&mut *tx).await
        .map_err(|error| { tracing::error!(error = %error, "revoke reset user sessions failed"); ApiError::internal(&trace) })?;
    tx.commit().await.map_err(|error| { tracing::error!(error = %error, "commit app reset password tx failed"); ApiError::internal(&trace) })?;
    Ok(axum::Json(json!({"ok": true})))
}

pub async fn delete_user(State(state): State<AppState>, ctx: AuthContext, Path(id): Path<String>, ExtensionReq(trace): ExtensionReq) -> ApiResult<axum::Json<Value>> {
    require_cap(&ctx, &trace, "app.users.manage")?;
    if id == ctx.user.id { return Err(ApiError::bad_request(&trace, "不能删除当前登录账户")); }
    let row = sqlx::query("SELECT role FROM users WHERE id = ?").bind(&id).fetch_optional(&state.pool).await
        .map_err(|error| { tracing::error!(error = %error, "load app user before delete failed"); ApiError::internal(&trace) })?
        .ok_or_else(|| ApiError::not_found(&trace))?;
    if row.get::<String, _>("role") == "owner" { return Err(ApiError::bad_request(&trace, "不能删除应用所有者账户")); }
    sqlx::query("DELETE FROM users WHERE id = ?").bind(&id).execute(&state.pool).await
        .map_err(|error| { tracing::error!(error = %error, "delete app user failed"); ApiError::internal(&trace) })?;
    Ok(axum::Json(json!({"ok": true})))
}

pub async fn list_groups(State(state): State<AppState>, _ctx: AuthContext) -> ApiResult<axum::Json<Value>> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE status = 'active'").fetch_one(&state.pool).await
        .map_err(|error| { tracing::error!(error = %error, "count app users for group failed"); ApiError::internal("") })?;
    Ok(axum::Json(json!({"items": [{"id": "all", "name": "全部应用账号", "description": "该应用内的全部启用账户", "member_count": count}], "total": 1})))
}

#[derive(Clone, Debug)]
pub struct ExtensionReq(pub String);

impl<S> FromRequestParts<S> for ExtensionReq where S: Send + Sync {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<RequestId>().map(|r| r.0.clone()).unwrap_or_default()))
    }
}
