use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState, audit,
    audit::AuditEntry,
    auth::{AuthContext, Role, ensure_enrolled, parse_iso},
    error::{ApiError, ApiResult, FieldError},
    policy::AuthPolicy,
    request_id::RequestId,
};

const POLICY_KEY: &str = "auth.policy";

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

struct PolicySnapshot {
    policy: AuthPolicy,
    version: i64,
    updated_at: String,
    updated_by: Option<String>,
}

impl PolicySnapshot {
    fn into_json(self) -> Value {
        json!({
            "policy": self.policy,
            "version": self.version,
            "updated_at": self.updated_at,
            "updated_by": self.updated_by,
        })
    }
}

async fn load_policy_row<'e, E>(executor: E) -> Result<PolicySnapshot, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row = sqlx::query(
        "SELECT value, version, updated_at, updated_by FROM system_settings WHERE key = ?",
    )
    .bind(POLICY_KEY)
    .fetch_one(executor)
    .await?;
    let raw: String = row.try_get("value")?;
    let policy: AuthPolicy =
        serde_json::from_str(&raw).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    Ok(PolicySnapshot {
        policy,
        version: row.try_get("version")?,
        updated_at: row.try_get("updated_at")?,
        updated_by: row.try_get("updated_by")?,
    })
}

fn with_etag(status: StatusCode, body: &Value, version: i64) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("\"{version}\"")) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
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

fn require_read_access(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    ensure_enrolled(ctx, trace_id)?;
    if ctx.effective_role == Role::User {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "缺少查看认证策略的权限",
        ));
    }
    Ok(())
}

fn validate_policy(policy: &AuthPolicy, trace_id: &str) -> ApiResult<()> {
    let errors: Vec<FieldError> = policy
        .validate()
        .into_iter()
        .map(|(field, reason)| FieldError::new(field, reason))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(
            trace_id,
            "认证策略字段不符合约束",
            errors,
        ))
    }
}

pub async fn get_auth_policy(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    require_read_access(&ctx, trace_id)?;
    let snapshot = load_policy_row(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy settings failed");
        ApiError::internal(trace_id)
    })?;
    let version = snapshot.version;
    Ok(with_etag(StatusCode::OK, &snapshot.into_json(), version))
}

pub async fn update_auth_policy(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<AuthPolicy>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let ip = client_ip(&headers, &state);
    let ua = user_agent(&headers);

    let Json(policy) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;

    ensure_enrolled(&ctx, trace_id)?;
    if !ctx.capabilities.contains(&"system.manage") {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "缺少 system.manage 能力",
        ));
    }

    // Owner 本地解锁为固定项；双因素认证由管理员按需启用，默认关闭。
    let mut fixed_violations = Vec::new();
    if !policy.owner_local_unlock {
        fixed_violations.push("owner_local_unlock");
    }
    if !fixed_violations.is_empty() {
        audit::record(
            &state.pool,
            &state.audit_lock,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&ctx.user.id),
                source_ip: Some(&ip),
                user_agent: Some(&ua),
                action: "settings.auth_policy.update",
                resource_type: "system_setting",
                resource_id: Some(POLICY_KEY),
                outcome: "denied",
                reason: Some("LINAS-POLICY-FIXED"),
                metadata: json!({"fields": fixed_violations}),
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "write denied audit failed");
            ApiError::internal(trace_id)
        })?;
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-POLICY-FIXED",
            "Owner 本地解锁为固定开启项，不能关闭",
        ));
    }

    validate_policy(&policy, trace_id)?;
    let expected_version = parse_if_match(&headers, trace_id)?;

    let now = Utc::now();
    let has_mfa = !ctx.user.mfa_methods.is_empty();
    let recently_verified = ctx
        .session
        .mfa_verified_at
        .as_deref()
        .and_then(parse_iso)
        .is_some_and(|verified| now - verified <= Duration::minutes(15));
    if has_mfa && !recently_verified {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-POLICY-DENIED",
            "保存认证策略需在 15 分钟内完成 MFA 二次验证",
        )
        .with_extra("reverify_required", true));
    }

    let _guard = state.audit_lock.lock().await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin policy update failed");
        ApiError::internal(trace_id)
    })?;
    let current = load_policy_row(&mut *tx).await.map_err(|e| {
        tracing::error!(error = %e, "load auth policy row failed");
        ApiError::internal(trace_id)
    })?;
    if current.version != expected_version {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "认证策略已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", current.version)
        .with_extra("current", current.into_json()));
    }

    let serialized = serde_json::to_string(&policy).map_err(|e| {
        tracing::error!(error = %e, "serialize auth policy failed");
        ApiError::internal(trace_id)
    })?;
    let now_iso = iso(now);
    let updated = sqlx::query(
        "UPDATE system_settings SET value = ?, updated_by = ?, updated_at = ?, version = version + 1 \
         WHERE key = ? AND version = ?",
    )
    .bind(&serialized)
    .bind(&ctx.user.id)
    .bind(&now_iso)
    .bind(POLICY_KEY)
    .bind(expected_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update auth policy failed");
        ApiError::internal(trace_id)
    })?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::conflict(trace_id, "认证策略已被其他操作修改"));
    }

    // 缩短记住设备期限或绝对有效期时，按新策略立即收紧现有记住设备会话。
    let sessions: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, created_at, expires_at FROM sessions \
         WHERE remember_device = 1 AND state IN ('active', 'pending')",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load remember-device sessions failed");
        ApiError::internal(trace_id)
    })?;
    let mut revoked = 0_u64;
    for (session_id, created_at, expires_at) in sessions {
        let Some(created) = parse_iso(&created_at) else {
            continue;
        };
        let new_deadline = created + Duration::days(policy.remember_device_days);
        if new_deadline <= now {
            sqlx::query(
                "UPDATE sessions SET state = 'revoked', revoked_reason = 'policy_changed', updated_at = ? \
                 WHERE id = ? AND state IN ('active', 'pending')",
            )
            .bind(&now_iso)
            .bind(&session_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "revoke overlong remember session failed");
                ApiError::internal(trace_id)
            })?;
            revoked += 1;
        } else if iso(new_deadline) < expires_at {
            sqlx::query("UPDATE sessions SET expires_at = ?, updated_at = ? WHERE id = ?")
                .bind(iso(new_deadline))
                .bind(&now_iso)
                .bind(&session_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "shorten remember session failed");
                    ApiError::internal(trace_id)
                })?;
        }
    }
    let changed_fields = changed_policy_fields(&current.policy, &policy);
    audit::append_tx(
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&ip),
            user_agent: Some(&ua),
            action: "settings.auth_policy.update",
            resource_type: "system_setting",
            resource_id: Some(POLICY_KEY),
            outcome: "success",
            reason: None,
            metadata: json!({
                "from_version": current.version,
                "to_version": current.version + 1,
                "changed_fields": changed_fields,
                "revoked_remember_sessions": revoked
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write policy audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit policy update failed");
        ApiError::internal(trace_id)
    })?;

    let snapshot = PolicySnapshot {
        policy,
        version: current.version + 1,
        updated_at: now_iso,
        updated_by: Some(ctx.user.id.clone()),
    };
    let version = snapshot.version;
    Ok(with_etag(StatusCode::OK, &snapshot.into_json(), version))
}

fn changed_policy_fields(before: &AuthPolicy, after: &AuthPolicy) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if before.login_failure_threshold != after.login_failure_threshold {
        fields.push("login_failure_threshold");
    }
    if before.lock_minutes != after.lock_minutes {
        fields.push("lock_minutes");
    }
    if before.admin_mfa_required != after.admin_mfa_required {
        fields.push("admin_mfa_required");
    }
    if before.operator_mfa_required != after.operator_mfa_required {
        fields.push("operator_mfa_required");
    }
    if before.user_mfa_required != after.user_mfa_required {
        fields.push("user_mfa_required");
    }
    if before.passkey_enabled != after.passkey_enabled {
        fields.push("passkey_enabled");
    }
    if before.web_idle_minutes != after.web_idle_minutes {
        fields.push("web_idle_minutes");
    }
    if before.desktop_idle_minutes != after.desktop_idle_minutes {
        fields.push("desktop_idle_minutes");
    }
    if before.session_absolute_hours != after.session_absolute_hours {
        fields.push("session_absolute_hours");
    }
    if before.remember_device_days != after.remember_device_days {
        fields.push("remember_device_days");
    }
    if before.max_concurrent_sessions != after.max_concurrent_sessions {
        fields.push("max_concurrent_sessions");
    }
    if before.api_token_enabled != after.api_token_enabled {
        fields.push("api_token_enabled");
    }
    if before.api_token_max_validity_days != after.api_token_max_validity_days {
        fields.push("api_token_max_validity_days");
    }
    if before.api_token_allow_never_expire != after.api_token_allow_never_expire {
        fields.push("api_token_allow_never_expire");
    }
    fields
}
