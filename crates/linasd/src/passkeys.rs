use axum::{
    Json,
    extract::{Extension, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Url, Webauthn,
    WebauthnBuilder,
};

use crate::{
    AppState,
    audit::{self, AuditEntry},
    auth::{
        AuthContext, Role, client_ip, ensure_enrolled, fail_mfa_attempt, finish_pending_session,
        load_pending_session, load_user_by_id, parse_iso, session_token_from_headers, user_agent,
    },
    config::Config,
    crypto::verify_password,
    error::{ApiError, ApiResult, FieldError},
    policy::{self, AuthPolicy},
    request_id::RequestId,
    totp,
};

const MAX_PASSKEYS: i64 = 8;
const CHALLENGE_MINUTES: i64 = 5;

pub fn build_webauthn(
    config: &Config,
) -> Result<Webauthn, Box<dyn std::error::Error + Send + Sync>> {
    let first = config
        .webauthn_origins
        .first()
        .ok_or("LINAS_WEBAUTHN_ORIGINS must contain at least one origin")?;
    let origin = Url::parse(first)?;
    let mut builder = WebauthnBuilder::new(&config.webauthn_rp_id, &origin)?;
    for raw in &config.webauthn_origins[1..] {
        let extra = Url::parse(raw)?;
        builder = builder.append_allowed_origin(&extra);
    }
    Ok(builder.build()?)
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn extraction_failure(trace_id: &str) -> ApiError {
    ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
}

fn ensure_can_manage_credentials(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    if ctx.user.must_change_password {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "需先修改临时密码",
        ));
    }
    Ok(())
}

fn validate_passkey_name(raw: &str, trace_id: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(ApiError::field(
            trace_id,
            "name",
            "名称长度为 1–64 个字符且不能包含控制字符",
        ));
    }
    Ok(name.to_string())
}

fn policy_requires_mfa(role: Role, user_mfa_required: bool, policy: &AuthPolicy) -> bool {
    user_mfa_required
        || (role.rank() >= Role::Admin.rank() && policy.admin_mfa_required)
        || (role == Role::Operator && policy.operator_mfa_required)
        || (role == Role::User && policy.user_mfa_required)
}

fn policy_denied(trace_id: &str, detail: &str) -> ApiError {
    ApiError::new(
        trace_id,
        StatusCode::FORBIDDEN,
        "LINAS-AUTHZ-001",
        "无权限",
        detail,
    )
}

fn forced_mfa_conflict(trace_id: &str) -> ApiError {
    ApiError::new(
        trace_id,
        StatusCode::CONFLICT,
        "LINAS-AUTHZ-001",
        "策略限制",
        "管理员要求强制 MFA，无法移除最后一种多因素认证方式",
    )
}

async fn audit_denied(
    state: &AppState,
    ctx: &AuthContext,
    headers: &HeaderMap,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    reason: &str,
    metadata: Value,
) {
    if let Err(e) = audit::record(
        &state.pool,
        &state.audit_lock,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(headers, &state.config)),
            user_agent: Some(&user_agent(headers)),
            action,
            resource_type,
            resource_id: Some(resource_id),
            outcome: "denied",
            reason: Some(reason),
            metadata,
        },
    )
    .await
    {
        tracing::error!(error = %e, action, "write denied audit failed");
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactorReq {
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

/// Verifies a current password or a TOTP code for sensitive MFA factor changes.
/// Returns the TOTP step when a code was used so the caller can persist it once.
async fn verify_factor(
    state: &AppState,
    ctx: &AuthContext,
    headers: &HeaderMap,
    trace_id: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    body: &FactorReq,
) -> ApiResult<Option<i64>> {
    let password = body.current_password.as_deref().filter(|v| !v.is_empty());
    let code = body
        .code
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if password.is_some() == code.is_some() {
        return Err(ApiError::validation(
            trace_id,
            "必须且只能提供 current_password 或 code 之一",
            vec![FieldError::new("current_password", "与 code 必须二选一")],
        ));
    }
    if let Some(password) = password {
        let hash = ctx.user.password_hash.as_deref().unwrap_or("");
        if hash.is_empty() || !verify_password(password, hash) {
            audit_denied(
                state,
                ctx,
                headers,
                action,
                resource_type,
                resource_id,
                "invalid_password",
                json!({"method": "password"}),
            )
            .await;
            return Err(ApiError::new(
                trace_id,
                StatusCode::FORBIDDEN,
                "LINAS-AUTH-001",
                "认证失败",
                "当前密码不正确",
            ));
        }
        return Ok(None);
    }
    let code = code.unwrap_or_default();
    let user = load_user_by_id(&state.pool, &ctx.user.id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload user for factor verification failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::auth_error(trace_id, "LINAS-AUTH-002", "账户不存在"))?;
    let Some(sealed) = user.totp_secret_enc.as_deref() else {
        audit_denied(
            state,
            ctx,
            headers,
            action,
            resource_type,
            resource_id,
            "invalid_code",
            json!({"method": "totp"}),
        )
        .await;
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "验证码错误或已使用",
        ));
    };
    let secret = state.master_key.open(sealed).map_err(|e| {
        tracing::error!(error = %e, "decrypt totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let secret = String::from_utf8(secret).map_err(|e| {
        tracing::error!(error = %e, "decode totp secret failed");
        ApiError::internal(trace_id)
    })?;
    let matched = totp::verify(
        &secret,
        code,
        user.totp_last_step.map(|v| v as u64),
        Utc::now().timestamp() as u64,
    );
    let Some(step) = matched else {
        audit_denied(
            state,
            ctx,
            headers,
            action,
            resource_type,
            resource_id,
            "invalid_code",
            json!({"method": "totp"}),
        )
        .await;
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "验证码错误或已使用",
        ));
    };
    Ok(Some(step as i64))
}

async fn persist_totp_step(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    step: Option<i64>,
    trace_id: &str,
) -> ApiResult<()> {
    let Some(step) = step else { return Ok(()) };
    let updated = sqlx::query(
        "UPDATE users SET totp_last_step = ?, updated_at = ? \
         WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
    )
    .bind(step)
    .bind(now_iso())
    .bind(user_id)
    .bind(step)
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "persist factor totp step failed");
        ApiError::internal(trace_id)
    })?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "验证码已使用，请等待下一个新的验证码",
        ));
    }
    Ok(())
}

pub async fn totp_disable(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<FactorReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    if ctx.user.totp_secret_enc.is_none() {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-STATE-001",
            "状态冲突",
            "当前账户未开启 TOTP 认证",
        ));
    }
    let method = if body.code.is_some() {
        "totp"
    } else {
        "password"
    };
    let step = verify_factor(
        &state,
        &ctx,
        &headers,
        trace_id,
        "auth.mfa.totp.disabled",
        "user",
        &ctx.user.id,
        &body,
    )
    .await?;
    let passkeys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
        .bind(&ctx.user.id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "count passkeys failed");
            ApiError::internal(trace_id)
        })?;
    let remaining: Vec<String> = if passkeys > 0 {
        vec!["passkey".to_string()]
    } else {
        Vec::new()
    };
    if remaining.is_empty()
        && policy_requires_mfa(ctx.effective_role, ctx.user.mfa_required, &ctx.policy)
    {
        audit_denied(
            &state,
            &ctx,
            &headers,
            "auth.mfa.totp.disabled",
            "user",
            &ctx.user.id,
            "policy_requires_mfa",
            json!({"remaining_methods": remaining}),
        )
        .await;
        return Err(forced_mfa_conflict(trace_id));
    }
    let current = now_iso();
    let methods_json = serde_json::to_string(&remaining).unwrap_or_else(|_| "[]".into());
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin totp disable failed");
        ApiError::internal(trace_id)
    })?;
    persist_totp_step(&mut tx, &ctx.user.id, step, trace_id).await?;
    let deleted_codes = sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete recovery codes failed");
            ApiError::internal(trace_id)
        })?
        .rows_affected();
    sqlx::query(
        "UPDATE users SET totp_secret_enc = NULL, totp_pending_secret_enc = NULL, \
         totp_pending_expires_at = NULL, totp_last_step = NULL, mfa_methods = ?, updated_at = ? \
         WHERE id = ?",
    )
    .bind(&methods_json)
    .bind(&current)
    .bind(&ctx.user.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "disable totp failed");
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
            action: "auth.mfa.totp.disabled",
            resource_type: "user",
            resource_id: Some(&ctx.user.id),
            outcome: "success",
            reason: None,
            metadata: json!({
                "method": method,
                "remaining_methods": remaining,
                "recovery_codes_deleted": deleted_codes
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit totp disable failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(json!({
        "totp_enabled": false,
        "mfa_methods": remaining
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStartReq {
    pub name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinishReq {
    pub challenge_id: String,
    pub credential: RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinishReq {
    pub challenge_id: String,
    pub credential: PublicKeyCredential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovePasskeyReq {
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

impl From<RemovePasskeyReq> for FactorReq {
    fn from(value: RemovePasskeyReq) -> Self {
        Self {
            current_password: value.current_password,
            code: value.code,
        }
    }
}

struct ChallengeRow {
    name: Option<String>,
    state_json: String,
}

async fn clean_expired_challenges(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at <= ?")
        .bind(now_iso())
        .execute(pool)
        .await?;
    Ok(())
}

async fn insert_challenge(
    pool: &SqlitePool,
    user_id: &str,
    session_id: Option<&str>,
    purpose: &str,
    name: Option<&str>,
    state_json: &str,
    trace_id: &str,
) -> ApiResult<(String, String)> {
    clean_expired_challenges(pool).await.map_err(|e| {
        tracing::error!(error = %e, "clean expired webauthn challenges failed");
        ApiError::internal(trace_id)
    })?;
    let id = Uuid::now_v7().to_string();
    let created = Utc::now();
    let expires_at = created + Duration::minutes(CHALLENGE_MINUTES);
    let expires = expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let created_iso = created.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query(
        "INSERT INTO webauthn_challenges \
         (id, user_id, session_id, purpose, name, state_json, expires_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(session_id)
    .bind(purpose)
    .bind(name)
    .bind(state_json)
    .bind(&expires)
    .bind(&created_iso)
    .bind(&created_iso)
    .execute(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "insert webauthn challenge failed");
        ApiError::internal(trace_id)
    })?;
    Ok((id, expires))
}

/// Validates and atomically consumes a challenge. A challenge is single-use even if verification fails.
async fn take_challenge(
    state: &AppState,
    id: &str,
    user_id: &str,
    session_id: Option<&str>,
    purpose: &str,
    trace_id: &str,
) -> ApiResult<ChallengeRow> {
    let row = sqlx::query(
        "SELECT user_id, session_id, purpose, name, state_json, expires_at \
         FROM webauthn_challenges \
         WHERE id = ? AND user_id = ? AND purpose = ? AND session_id IS ?",
    )
    .bind(id)
    .bind(user_id)
    .bind(purpose)
    .bind(session_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load webauthn challenge failed");
        ApiError::internal(trace_id)
    })?
    .ok_or_else(|| {
        ApiError::auth_error(trace_id, "LINAS-AUTH-002", "挑战不存在或已使用，请重新发起")
    })?;
    let expires_at: String = row.try_get("expires_at").unwrap_or_default();
    let deleted = sqlx::query("DELETE FROM webauthn_challenges WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete webauthn challenge failed");
            ApiError::internal(trace_id)
        })?
        .rows_affected();
    if deleted != 1 {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "挑战不存在或已使用，请重新发起",
        ));
    }
    if parse_iso(&expires_at).is_none_or(|expiry| expiry <= Utc::now()) {
        return Err(ApiError::new(
            trace_id,
            StatusCode::GONE,
            "LINAS-EXPIRED",
            "挑战已过期",
            "通行密钥操作已超时，请重新发起",
        ));
    }
    Ok(ChallengeRow {
        name: row.try_get("name").ok(),
        state_json: row.try_get("state_json").unwrap_or_default(),
    })
}

async fn load_user_passkeys(
    pool: &SqlitePool,
    user_id: &str,
    trace_id: &str,
) -> ApiResult<Vec<(String, String, Passkey)>> {
    let rows = sqlx::query(
        "SELECT id, credential_id, passkey_json FROM passkeys WHERE user_id = ? ORDER BY created_at ASC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load passkeys failed");
        ApiError::internal(trace_id)
    })?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id").unwrap_or_default();
        let credential_id: String = row.try_get("credential_id").unwrap_or_default();
        let raw: String = row.try_get("passkey_json").unwrap_or_default();
        let passkey: Passkey = serde_json::from_str(&raw).map_err(|e| {
            tracing::error!(error = %e, passkey_id = %id, "decode stored passkey failed");
            ApiError::internal(trace_id)
        })?;
        result.push((id, credential_id, passkey));
    }
    Ok(result)
}

pub async fn list_passkeys(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let rows = sqlx::query(
        "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at ASC",
    )
    .bind(&ctx.user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "list passkeys failed");
        ApiError::internal(trace_id)
    })?;
    let passkeys: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "name": row.try_get::<String, _>("name").unwrap_or_default(),
                "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
                "last_used_at": row.try_get::<Option<String>, _>("last_used_at").unwrap_or(None),
            })
        })
        .collect();
    Ok(Json(json!({
        "passkeys": passkeys,
        "max_passkeys": MAX_PASSKEYS
    })))
}

pub async fn register_passkey_start(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
    payload: Result<Json<RegisterStartReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_can_manage_credentials(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    if !ctx.policy.passkey_enabled {
        return Err(policy_denied(trace_id, "管理员已关闭通行密钥"));
    }
    let name = validate_passkey_name(&body.name, trace_id)?;
    let existing = load_user_passkeys(&state.pool, &ctx.user.id, trace_id).await?;
    if existing.len() as i64 >= MAX_PASSKEYS {
        return Err(ApiError::conflict(
            trace_id,
            format!("最多只能添加 {MAX_PASSKEYS} 个通行密钥"),
        ));
    }
    let exclude: Vec<CredentialID> = existing
        .iter()
        .map(|(_, _, passkey)| passkey.cred_id().clone())
        .collect();
    let user_uuid = Uuid::parse_str(&ctx.user.id).map_err(|e| {
        tracing::error!(error = %e, "invalid user uuid for webauthn");
        ApiError::internal(trace_id)
    })?;
    let (options, registration) = state
        .webauthn
        .start_passkey_registration(
            user_uuid,
            &ctx.user.username,
            &ctx.user.display_name,
            Some(exclude),
        )
        .map_err(|e| {
            tracing::warn!(error = %e, "start passkey registration failed");
            ApiError::internal(trace_id)
        })?;
    let state_json = serde_json::to_string(&registration).map_err(|e| {
        tracing::error!(error = %e, "serialize passkey registration state failed");
        ApiError::internal(trace_id)
    })?;
    let (challenge_id, expires_at) = insert_challenge(
        &state.pool,
        &ctx.user.id,
        None,
        "registration",
        Some(&name),
        &state_json,
        trace_id,
    )
    .await?;
    let options: CreationChallengeResponse = options;
    Ok(Json(json!({
        "challenge_id": challenge_id,
        "expires_at": expires_at,
        "options": options
    })))
}

pub async fn register_passkey_finish(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<RegisterFinishReq>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace_id = &req_id.0;
    ensure_can_manage_credentials(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    if !ctx.policy.passkey_enabled {
        return Err(policy_denied(trace_id, "管理员已关闭通行密钥"));
    }
    let challenge = take_challenge(
        &state,
        &body.challenge_id,
        &ctx.user.id,
        None,
        "registration",
        trace_id,
    )
    .await?;
    let name = challenge.name.unwrap_or_default();
    let registration: PasskeyRegistration =
        serde_json::from_str(&challenge.state_json).map_err(|e| {
            tracing::error!(error = %e, "decode passkey registration state failed");
            ApiError::internal(trace_id)
        })?;
    let passkey = match state
        .webauthn
        .finish_passkey_registration(&body.credential, &registration)
    {
        Ok(passkey) => passkey,
        Err(e) => {
            tracing::warn!(error = %e, "finish passkey registration failed");
            if let Err(err) = audit::record(
                &state.pool,
                &state.audit_lock,
                AuditEntry {
                    actor_type: "user",
                    actor_id: Some(&ctx.user.id),
                    source_ip: Some(&client_ip(&headers, &state.config)),
                    user_agent: Some(&user_agent(&headers)),
                    action: "auth.mfa.passkey.registered",
                    resource_type: "passkey",
                    resource_id: None,
                    outcome: "failure",
                    reason: Some("verification_failed"),
                    metadata: json!({"challenge_id": body.challenge_id}),
                },
            )
            .await
            {
                tracing::error!(error = %err, "write passkey registration failure audit failed");
            }
            return Err(ApiError::auth_error(
                trace_id,
                "LINAS-AUTH-002",
                "通行密钥注册验证失败，请重新发起",
            ));
        }
    };
    let credential_id = URL_SAFE_NO_PAD.encode(passkey.cred_id());
    let passkey_json = serde_json::to_string(&passkey).map_err(|e| {
        tracing::error!(error = %e, "serialize passkey failed");
        ApiError::internal(trace_id)
    })?;
    let current = now_iso();
    let passkey_id = Uuid::now_v7().to_string();
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin passkey registration transaction failed");
        ApiError::internal(trace_id)
    })?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
        .bind(&ctx.user.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "count passkeys failed");
            ApiError::internal(trace_id)
        })?;
    if count >= MAX_PASSKEYS {
        return Err(ApiError::conflict(
            trace_id,
            format!("最多只能添加 {MAX_PASSKEYS} 个通行密钥"),
        ));
    }
    if let Err(e) = sqlx::query(
        "INSERT INTO passkeys (id, user_id, name, credential_id, passkey_json, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&passkey_id)
    .bind(&ctx.user.id)
    .bind(&name)
    .bind(&credential_id)
    .bind(&passkey_json)
    .bind(&current)
    .bind(&current)
    .execute(&mut *tx)
    .await
    {
        if e.as_database_error()
            .map(|d| d.is_unique_violation())
            .unwrap_or(false)
        {
            return Err(ApiError::conflict(trace_id, "该通行密钥已注册"));
        }
        tracing::error!(error = %e, "insert passkey failed");
        return Err(ApiError::internal(trace_id));
    }
    let methods_raw: String = sqlx::query_scalar("SELECT mfa_methods FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load mfa methods failed");
            ApiError::internal(trace_id)
        })?;
    let mut methods: Vec<String> = serde_json::from_str(&methods_raw).unwrap_or_default();
    if !methods.iter().any(|m| m == "passkey") {
        methods.push("passkey".to_string());
    }
    let methods_json = serde_json::to_string(&methods).unwrap_or_else(|_| "[\"passkey\"]".into());
    sqlx::query("UPDATE users SET mfa_methods = ?, updated_at = ? WHERE id = ?")
        .bind(&methods_json)
        .bind(&current)
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update user mfa methods failed");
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
            action: "auth.mfa.passkey.registered",
            resource_type: "passkey",
            resource_id: Some(&passkey_id),
            outcome: "success",
            reason: None,
            metadata: json!({"name": name}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write passkey registration audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit passkey registration failed");
        ApiError::internal(trace_id)
    })?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "passkey": {
                "id": passkey_id,
                "name": name,
                "created_at": current,
                "last_used_at": Value::Null
            },
            "mfa_methods": methods
        })),
    ))
}

pub async fn remove_passkey(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(passkey_id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<RemovePasskeyReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    ensure_enrolled(&ctx, trace_id)?;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    let body: FactorReq = body.into();
    let method = if body.code.is_some() {
        "totp"
    } else {
        "password"
    };
    let step = verify_factor(
        &state,
        &ctx,
        &headers,
        trace_id,
        "auth.mfa.passkey.removed",
        "passkey",
        &passkey_id,
        &body,
    )
    .await?;
    let row = sqlx::query("SELECT name FROM passkeys WHERE id = ? AND user_id = ?")
        .bind(&passkey_id)
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load passkey failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    let name: String = row.try_get("name").unwrap_or_default();
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
        .bind(&ctx.user.id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "count passkeys failed");
            ApiError::internal(trace_id)
        })?;
    let other_passkeys = total - 1;
    let has_totp = ctx.user.totp_secret_enc.is_some();
    if other_passkeys <= 0
        && !has_totp
        && policy_requires_mfa(ctx.effective_role, ctx.user.mfa_required, &ctx.policy)
    {
        audit_denied(
            &state,
            &ctx,
            &headers,
            "auth.mfa.passkey.removed",
            "passkey",
            &passkey_id,
            "policy_requires_mfa",
            json!({"name": name}),
        )
        .await;
        return Err(forced_mfa_conflict(trace_id));
    }
    let mut remaining = Vec::new();
    if has_totp {
        remaining.push("totp".to_string());
    }
    if other_passkeys > 0 {
        remaining.push("passkey".to_string());
    }
    let methods_json = serde_json::to_string(&remaining).unwrap_or_else(|_| "[]".into());
    let current = now_iso();
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin passkey removal failed");
        ApiError::internal(trace_id)
    })?;
    persist_totp_step(&mut tx, &ctx.user.id, step, trace_id).await?;
    let deleted = sqlx::query("DELETE FROM passkeys WHERE id = ? AND user_id = ?")
        .bind(&passkey_id)
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete passkey failed");
            ApiError::internal(trace_id)
        })?;
    if deleted.rows_affected() != 1 {
        return Err(ApiError::not_found(trace_id));
    }
    sqlx::query("UPDATE users SET mfa_methods = ?, updated_at = ? WHERE id = ?")
        .bind(&methods_json)
        .bind(&current)
        .bind(&ctx.user.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update mfa methods failed");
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
            action: "auth.mfa.passkey.removed",
            resource_type: "passkey",
            resource_id: Some(&passkey_id),
            outcome: "success",
            reason: None,
            metadata: json!({
                "name": name,
                "method": method,
                "remaining_methods": remaining
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write passkey removal audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit passkey removal failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(json!({
        "removed": true,
        "mfa_methods": remaining
    })))
}

pub async fn login_passkey_start(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    let (session, user) = load_pending_session(&state, &headers, trace_id).await?;
    let policy = policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        ApiError::internal(trace_id)
    })?;
    if !policy.passkey_enabled {
        return Err(policy_denied(trace_id, "管理员已关闭通行密钥登录"));
    }
    let passkeys = load_user_passkeys(&state.pool, &user.id, trace_id).await?;
    if passkeys.is_empty() {
        return Err(ApiError::auth_error(
            trace_id,
            "LINAS-AUTH-002",
            "该账户尚未注册通行密钥",
        ));
    }
    let credentials: Vec<Passkey> = passkeys.into_iter().map(|(_, _, p)| p).collect();
    let (options, authentication) = state
        .webauthn
        .start_passkey_authentication(&credentials)
        .map_err(|e| {
            tracing::warn!(error = %e, "start passkey authentication failed");
            ApiError::internal(trace_id)
        })?;
    let state_json = serde_json::to_string(&authentication).map_err(|e| {
        tracing::error!(error = %e, "serialize passkey authentication state failed");
        ApiError::internal(trace_id)
    })?;
    let (challenge_id, expires_at) = insert_challenge(
        &state.pool,
        &user.id,
        Some(&session.id),
        "authentication",
        None,
        &state_json,
        trace_id,
    )
    .await?;
    let options: RequestChallengeResponse = options;
    Ok(Json(json!({
        "challenge_id": challenge_id,
        "expires_at": expires_at,
        "options": options
    })))
}

pub async fn login_passkey_finish(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<LoginFinishReq>, JsonRejection>,
) -> ApiResult<axum::response::Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| extraction_failure(trace_id))?;
    let (session, user) = load_pending_session(&state, &headers, trace_id).await?;
    let policy = policy::load(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy failed");
        ApiError::internal(trace_id)
    })?;
    if !policy.passkey_enabled {
        if let Err(e) = audit::record(
            &state.pool,
            &state.audit_lock,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&user.id),
                source_ip: Some(&client_ip(&headers, &state.config)),
                user_agent: Some(&user_agent(&headers)),
                action: "auth.mfa.passkey.login",
                resource_type: "session",
                resource_id: Some(&session.id),
                outcome: "denied",
                reason: Some("passkey_disabled"),
                metadata: json!({}),
            },
        )
        .await
        {
            tracing::error!(error = %e, "write passkey login denied audit failed");
        }
        return Err(policy_denied(trace_id, "管理员已关闭通行密钥登录"));
    }
    let challenge = match take_challenge(
        &state,
        &body.challenge_id,
        &user.id,
        Some(&session.id),
        "authentication",
        trace_id,
    )
    .await
    {
        Ok(challenge) => challenge,
        Err(e) if e.status == StatusCode::GONE => {
            return Err(e);
        }
        Err(_) => {
            let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
            return Err(
                fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await,
            );
        }
    };
    let authentication: PasskeyAuthentication = serde_json::from_str(&challenge.state_json)
        .map_err(|e| {
            tracing::error!(error = %e, "decode passkey authentication state failed");
            ApiError::internal(trace_id)
        })?;
    let auth_result = match state
        .webauthn
        .finish_passkey_authentication(&body.credential, &authentication)
    {
        Ok(result) => result,
        Err(e) => {
            tracing::warn!(error = %e, "finish passkey authentication failed");
            let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
            return Err(
                fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await,
            );
        }
    };
    let credential_id = URL_SAFE_NO_PAD.encode(auth_result.cred_id());
    let row = sqlx::query(
        "SELECT id, passkey_json FROM passkeys WHERE user_id = ? AND credential_id = ?",
    )
    .bind(&user.id)
    .bind(&credential_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load passkey for login failed");
        ApiError::internal(trace_id)
    })?;
    let Some(row) = row else {
        tracing::warn!("passkey authentication matched no stored credential");
        let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
        return Err(fail_mfa_attempt(&state, &_guard, &session, &user, &headers, trace_id).await);
    };
    let passkey_id: String = row.try_get("id").unwrap_or_default();
    let raw: String = row.try_get("passkey_json").unwrap_or_default();
    let mut passkey: Passkey = serde_json::from_str(&raw).map_err(|e| {
        tracing::error!(error = %e, "decode stored passkey failed");
        ApiError::internal(trace_id)
    })?;
    passkey.update_credential(&auth_result);
    let updated_json = serde_json::to_string(&passkey).map_err(|e| {
        tracing::error!(error = %e, "serialize updated passkey failed");
        ApiError::internal(trace_id)
    })?;
    let token = session_token_from_headers(&headers).unwrap_or_default();
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    finish_pending_session(
        &state,
        &_guard,
        &session,
        &user,
        &headers,
        &token,
        trace_id,
        None,
        None,
        Some((&passkey_id, &updated_json)),
    )
    .await
}
