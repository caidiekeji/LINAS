use crate::nas_common::require_cap;
use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};

use crate::{
    AppState, audit,
    audit::AuditEntry,
    auth::{AuthContext, Role, effective_role, ensure_enrolled},
    crypto::{
        generate_temp_password, hash_password, validate_display_name, validate_password,
        verify_password,
    },
    error::{ApiError, ApiResult},
    nas_common::{NasJson, row_str},
    request_id::RequestId,
};

fn now() -> DateTime<Utc> {
    Utc::now()
}

fn iso(dt: DateTime<Utc>) -> String {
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

fn require_read(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    ensure_enrolled(ctx, trace_id)?;
    if ctx.effective_role == Role::User {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "缺少查看用户列表的权限",
        ));
    }
    Ok(())
}


fn state_error(trace_id: &str, detail: impl Into<String>) -> ApiError {
    ApiError::new(
        trace_id,
        StatusCode::CONFLICT,
        "LINAS-STATE-001",
        "当前状态不允许",
        detail,
    )
}

struct TargetUser {
    id: String,
    username: String,
    display_name: String,
    role: Role,
    auth_source: String,
    status: String,
    version: i64,
}

async fn target_from_tx(
    tx: &mut Transaction<'_, Sqlite>,
    id: &str,
) -> Result<Option<TargetUser>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, auth_source, status, version FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| TargetUser {
        id: row.try_get("id").unwrap_or_default(),
        username: row.try_get("username").unwrap_or_default(),
        display_name: row.try_get("display_name").unwrap_or_default(),
        role: Role::parse(&row.try_get::<String, _>("role").unwrap_or_default()),
        auth_source: row.try_get("auth_source").unwrap_or_default(),
        status: row.try_get("status").unwrap_or_default(),
        version: row.try_get("version").unwrap_or_default(),
    }))
}

async fn can_manage_target(
    state: &AppState,
    ctx: &AuthContext,
    target: &TargetUser,
    allow_admin_self: bool,
    trace_id: &str,
) -> ApiResult<Role> {
    let target_effective = effective_role(&state.pool, &target.id, target.role)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "compute target effective role failed");
            ApiError::internal(trace_id)
        })?;
    if ctx.effective_role == Role::Owner {
        return Ok(target_effective);
    }
    if allow_admin_self && target.id == ctx.user.id {
        return Ok(target_effective);
    }
    if target.role.rank() >= Role::Admin.rank() || target_effective.rank() >= Role::Admin.rank() {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "Admin 不能管理 Admin 或 Owner 账户",
        ));
    }
    Ok(target_effective)
}

async fn load_user_groups(
    pool: &SqlitePool,
    user_id: &str,
    trace_id: &str,
) -> ApiResult<(Vec<Value>, Vec<Value>)> {
    let rows = sqlx::query(
        "SELECT g.id, g.name, g.description, g.kind, g.gid, g.system_role, g.version, rb.role AS role_binding_role \
         FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         LEFT JOIN role_bindings rb ON rb.subject_type = 'group' AND rb.subject_id = g.id \
         WHERE gm.user_id = ? ORDER BY g.kind DESC, g.name COLLATE NOCASE ASC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load target user groups failed");
        ApiError::internal(trace_id)
    })?;
    let mut groups = Vec::with_capacity(rows.len());
    let mut bindings = Vec::new();
    for row in &rows {
        let binding_role: Option<String> = row.try_get("role_binding_role").unwrap_or(None);
        let group_id: String = row.try_get("id").unwrap_or_default();
        let group_name: String = row.try_get("name").unwrap_or_default();
        groups.push(json!({
            "id": group_id,
            "name": group_name,
            "description": row.try_get::<String, _>("description").unwrap_or_default(),
            "kind": row.try_get::<String, _>("kind").unwrap_or_default(),
            "gid": row.try_get::<i64, _>("gid").unwrap_or_default(),
            "system_role": row.try_get::<Option<String>, _>("system_role").unwrap_or(None),
            "role_binding_role": binding_role,
            "version": row.try_get::<i64, _>("version").unwrap_or_default()
        }));
        if let Some(role) = binding_role {
            bindings.push(json!({"group_id": group_id, "group_name": group_name, "role": role}));
        }
    }
    Ok((groups, bindings))
}

async fn load_user_detail(state: &AppState, id: &str, trace_id: &str) -> ApiResult<Value> {
    let row = sqlx::query(
        "SELECT id, username, display_name, role, auth_source, status, uid, gid, home_dataset_id, \
         quota_bytes, used_bytes, mfa_required, mfa_methods, must_change_password, temp_password_expires_at, \
         failed_login_count, locked_until, last_login_at, password_changed_at, version, created_at, updated_at \
         FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load user detail failed");
        ApiError::internal(trace_id)
    })?
    .ok_or_else(|| ApiError::not_found(trace_id))?;
    let direct = Role::parse(&row.try_get::<String, _>("role").unwrap_or_default());
    let effective = effective_role(&state.pool, id, direct).await.map_err(|e| {
        tracing::error!(error = %e, "compute user detail effective role failed");
        ApiError::internal(trace_id)
    })?;
    let (groups, group_bindings) = load_user_groups(&state.pool, id, trace_id).await?;
    let mfa_methods: Vec<String> = serde_json::from_str(
        &row.try_get::<String, _>("mfa_methods")
            .unwrap_or_else(|_| "[]".into()),
    )
    .unwrap_or_default();
    Ok(json!({
        "id": id,
        "username": row.try_get::<String, _>("username").unwrap_or_default(),
        "display_name": row.try_get::<String, _>("display_name").unwrap_or_default(),
        "role": direct,
        "effective_role": effective,
        "auth_source": row.try_get::<String, _>("auth_source").unwrap_or_default(),
        "status": row.try_get::<String, _>("status").unwrap_or_default(),
        "enabled": row.try_get::<String, _>("status").map(|v| v == "active").unwrap_or(false),
        "uid": row.try_get::<i64, _>("uid").unwrap_or_default(),
        "gid": row.try_get::<i64, _>("gid").unwrap_or_default(),
        "home_dataset_id": row.try_get::<Option<String>, _>("home_dataset_id").unwrap_or(None),
        "quota_bytes": row.try_get::<i64, _>("quota_bytes").unwrap_or_default(),
        "used_bytes": row.try_get::<i64, _>("used_bytes").unwrap_or_default(),
        "mfa_required": row.try_get::<i64, _>("mfa_required").unwrap_or(0) != 0,
        "mfa_methods": mfa_methods,
        "must_change_password": row.try_get::<i64, _>("must_change_password").unwrap_or(0) != 0,
        "temp_password_expires_at": row.try_get::<Option<String>, _>("temp_password_expires_at").unwrap_or(None),
        "failed_login_count": row.try_get::<i64, _>("failed_login_count").unwrap_or_default(),
        "locked_until": row.try_get::<Option<String>, _>("locked_until").unwrap_or(None),
        "last_login_at": row.try_get::<Option<String>, _>("last_login_at").unwrap_or(None),
        "password_changed_at": row.try_get::<Option<String>, _>("password_changed_at").unwrap_or(None),
        "version": row.try_get::<i64, _>("version").unwrap_or_default(),
        "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
        "updated_at": row.try_get::<String, _>("updated_at").unwrap_or_default(),
        "capabilities": effective.capabilities(),
        "groups": groups,
        "role_sources": {"direct": direct, "group_bindings": group_bindings}
    }))
}

pub async fn list_users(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Query(params): Query<HashMap<String, String>>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let allowed = [
        "page_size",
        "cursor",
        "sort",
        "status",
        "role",
        "auth_source",
    ];
    if let Some(key) = params.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(ApiError::bad_request(
            trace_id,
            format!("未知查询参数: {key}"),
        ));
    }
    let sort = params
        .get("sort")
        .map(String::as_str)
        .unwrap_or("created_at:desc");
    let (column, dir) = match sort {
        "created_at:asc" => ("created_at", "ASC"),
        "created_at:desc" => ("created_at", "DESC"),
        "username:asc" => ("username", "ASC"),
        "username:desc" => ("username", "DESC"),
        "uid:asc" => ("uid", "ASC"),
        "uid:desc" => ("uid", "DESC"),
        _ => return Err(ApiError::bad_request(trace_id, "不支持的排序字段")),
    };
    let page_size: usize = match params.get("page_size") {
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=200).contains(n))
            .ok_or_else(|| ApiError::bad_request(trace_id, "page_size 允许范围为 1–200"))?,
        None => 50,
    };
    let offset: i64 = match params.get("cursor") {
        Some(raw) => {
            let decoded = BASE64URL_NOPAD
                .decode(raw.as_bytes())
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .ok_or_else(|| ApiError::bad_request(trace_id, "cursor 格式不正确"))?;
            let parts: Vec<&str> = decoded.split('|').collect();
            if parts.len() != 3 || parts[0] != "v1" || parts[2] != sort {
                return Err(ApiError::bad_request(
                    trace_id,
                    "cursor 与当前排序不匹配或格式不正确",
                ));
            }
            parts[1]
                .parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)
                .ok_or_else(|| ApiError::bad_request(trace_id, "cursor 偏移无效"))?
        }
        None => 0,
    };

    let mut clauses = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    let filters = [
        ("status", &["active", "disabled", "deleting"][..]),
        ("role", &["owner", "admin", "operator", "user"][..]),
        ("auth_source", &["local", "directory"][..]),
    ];
    for (name, allowed_values) in filters {
        if let Some(raw) = params.get(name) {
            let values: Vec<&str> = raw.split(',').map(str::trim).collect();
            if values.is_empty()
                || values
                    .iter()
                    .any(|v| v.is_empty() || !allowed_values.contains(v))
            {
                return Err(ApiError::field(trace_id, name, "筛选值不在允许范围内"));
            }
            let placeholders = vec!["?"; values.len()].join(",");
            clauses.push(format!("{name} IN ({placeholders})"));
            for value in values {
                binds.push(value.to_string());
            }
        }
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let count_sql = format!("SELECT COUNT(*) FROM users{where_sql}");
    let mut count_query = sqlx::query_scalar::<_, i64>(&count_sql);
    for value in &binds {
        count_query = count_query.bind(value);
    }
    let total = count_query.fetch_one(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "count users failed");
        ApiError::internal(trace_id)
    })?;
    let list_sql = format!(
        "SELECT id FROM users{where_sql} ORDER BY {column} {dir}, id {dir} LIMIT ? OFFSET ?"
    );
    let mut list_query = sqlx::query_scalar::<_, String>(&list_sql);
    for value in &binds {
        list_query = list_query.bind(value);
    }
    let ids = list_query
        .bind((page_size + 1) as i64)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "list users failed");
            ApiError::internal(trace_id)
        })?;
    let has_more = ids.len() > page_size;
    let mut items = Vec::with_capacity(ids.len().min(page_size));
    for id in ids.iter().take(page_size) {
        items.push(load_user_detail(&state, id, trace_id).await?);
    }
    let next_cursor = if has_more {
        let next_offset = offset + page_size as i64;
        Some(BASE64URL_NOPAD.encode(format!("v1|{next_offset}|{sort}").as_bytes()))
    } else {
        None
    };
    Ok(Json(
        json!({"items": items, "next_cursor": next_cursor, "total": total}),
    ))
}

pub async fn get_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    Ok(Json(load_user_detail(&state, &id, trace_id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserReq {
    pub display_name: Option<String>,
    pub quota_bytes: Option<i64>,
}

pub async fn update_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<UpdateUserReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    if body.display_name.is_none() && body.quota_bytes.is_none() {
        return Err(ApiError::bad_request(trace_id, "没有可更新的字段"));
    }
    if let Some(name) = &body.display_name {
        validate_display_name(name)
            .map_err(|reason| ApiError::field(trace_id, "display_name", reason))?;
    }
    if let Some(quota) = body.quota_bytes {
        if quota < 0 {
            return Err(ApiError::field(trace_id, "quota_bytes", "配额不能为负数"));
        }
    }
    let expected_version = parse_if_match(&headers, trace_id)?;
    let target_row = sqlx::query("SELECT id, username, display_name, role, auth_source, status, version FROM users WHERE id = ?")
        .bind(&id).fetch_optional(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load target user failed"); ApiError::internal(trace_id) })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    let target = TargetUser {
        id: row_str(&target_row, "id"),
        username: row_str(&target_row, "username"),
        display_name: row_str(&target_row, "display_name"),
        role: Role::parse(&row_str(&target_row, "role")),
        auth_source: row_str(&target_row, "auth_source"),
        status: row_str(&target_row, "status"),
        version: target_row.try_get::<i64, _>("version").unwrap_or_default(),
    };
    let _ = can_manage_target(&state, &ctx, &target, false, trace_id).await?;
    let home_ds_id: Option<String> =
        sqlx::query_scalar("SELECT home_dataset_id FROM users WHERE id = ?")
            .bind(&id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load user home dataset failed");
                ApiError::internal(trace_id)
            })?;
    if target.version != expected_version {
        let current = load_user_detail(&state, &id, trace_id).await?;
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "用户资料已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", target.version)
        .with_extra("current", current));
    }
    let current_time = iso(now());
    let new_display = body
        .display_name
        .as_deref()
        .map(str::trim)
        .unwrap_or(&target.display_name)
        .to_string();

    // ZFS quota 命令在数据库事务与 audit_lock 之外执行；若后续 DB 提交失败则回滚 ZFS 配额。
    let mut quota_target: Option<(String, String, Option<i64>)> = None; // (ds_id, zfs_name, old_ds_quota)
    if let Some(quota) = body.quota_bytes {
        if let Some(ds_id) = home_ds_id.as_deref().filter(|v| !v.is_empty()) {
            let row = sqlx::query("SELECT d.id, d.quota_bytes, d.name, p.name AS pool_name FROM storage_datasets d JOIN storage_pools p ON p.id = d.pool_id WHERE d.id = ?")
                .bind(ds_id).fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "load home dataset for quota update failed"); ApiError::internal(trace_id) })?;
            if let Some(row) = row {
                let zfs_name = format!("{}/{}", row_str(&row, "pool_name"), row_str(&row, "name"));
                let quota_arg = if quota == 0 {
                    "none".to_string()
                } else {
                    quota.to_string()
                };
                let out = crate::nas_common::priv_exec(
                    &state,
                    "zfs",
                    &["set".into(), format!("quota={quota_arg}"), zfs_name.clone()],
                    None,
                    trace_id,
                )
                .await?;
                if !out.ok {
                    return Err(crate::nas_common::bad_cmd_error(
                        trace_id,
                        "更新用户主目录配额",
                        &out,
                    ));
                }
                quota_target = Some((
                    ds_id.to_string(),
                    zfs_name,
                    row.try_get::<Option<i64>, _>("quota_bytes").ok().flatten(),
                ));
            }
        }
    }
    let quota_audit = quota_target.as_ref().map(|(_, zfs_name, _)| {
        json!({"home_dataset": zfs_name, "quota_bytes": body.quota_bytes.unwrap_or(0)})
    });

    let audit_guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let persist_result: Result<(), sqlx::Error> = async {
        let mut tx = state.pool.begin().await?;
        let updated = sqlx::query("UPDATE users SET display_name = ?, quota_bytes = COALESCE(?, quota_bytes), version = version + 1, updated_at = ? WHERE id = ? AND version = ?")
            .bind(&new_display)
            .bind(body.quota_bytes)
            .bind(&current_time)
            .bind(&id)
            .bind(expected_version)
            .execute(&mut *tx)
            .await?;
        if updated.rows_affected() != 1 {
            return Err(sqlx::Error::RowNotFound);
        }
        if let Some((ds_id, _, _)) = &quota_target {
            let db_quota = body.quota_bytes.filter(|q| *q != 0);
            sqlx::query("UPDATE storage_datasets SET quota_bytes = ?, updated_at = ? WHERE id = ?").bind(db_quota).bind(&current_time).bind(ds_id).execute(&mut *tx).await?;
        }
        audit::append_tx(
            &audit_guard,
            &mut tx,
            AuditEntry {
                actor_type: "user",
                actor_id: Some(&ctx.user.id),
                source_ip: Some(&client_ip(&headers, &state)),
                user_agent: Some(&user_agent(&headers)),
                action: "user.profile.updated",
                resource_type: "user",
                resource_id: Some(&id),
                outcome: "success",
                reason: None,
                metadata: json!({"field": "display_name", "from": target.display_name, "to": new_display, "quota": quota_audit}),
            },
        )
        .await?;
        tx.commit().await
    }.await;

    if let Err(error) = persist_result {
        drop(audit_guard);
        if let Some((_, zfs_name, old_quota)) = &quota_target {
            let revert = old_quota
                .map(|q| q.to_string())
                .unwrap_or_else(|| "none".into());
            match crate::nas_common::priv_exec(
                &state,
                "zfs",
                &["set".into(), format!("quota={revert}"), zfs_name.clone()],
                None,
                trace_id,
            )
            .await
            {
                Ok(out) if out.ok => {}
                Ok(out) => {
                    tracing::error!(zfs = %zfs_name, stderr = %out.stderr, "用户配额入库失败后回滚 ZFS 配额被拒绝，需人工恢复")
                }
                Err(e) => {
                    tracing::error!(zfs = %zfs_name, error = ?e, "用户配额入库失败后回滚 ZFS 配额调用失败，需人工恢复")
                }
            }
        }
        if matches!(error, sqlx::Error::RowNotFound) {
            return Err(ApiError::new(
                trace_id,
                StatusCode::CONFLICT,
                "LINAS-VERSION-001",
                "版本冲突",
                "用户资料已被其他操作修改，请刷新后重试",
            ));
        }
        tracing::error!(error = %error, "persist user profile failed");
        return Err(ApiError::internal(trace_id));
    }
    drop(audit_guard);
    Ok(Json(load_user_detail(&state, &id, trace_id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRoleReq {
    pub role: String,
}

pub async fn update_user_role(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<UpdateRoleReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    if !matches!(body.role.as_str(), "admin" | "operator" | "user") {
        return Err(ApiError::field(
            trace_id,
            "role",
            "允许值为 admin、operator、user；Owner 角色不可通过接口授予",
        ));
    }
    let expected_version = parse_if_match(&headers, trace_id)?;
    let new_role = Role::parse(&body.role);
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin update role failed");
        ApiError::internal(trace_id)
    })?;
    let target = target_from_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load target user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if target.role == Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "不能修改 Owner 的角色",
        ));
    }
    let target_effective = can_manage_target(&state, &ctx, &target, false, trace_id).await?;
    if ctx.effective_role != Role::Owner
        && (new_role == Role::Admin
            || target.role == Role::Admin
            || target_effective == Role::Admin)
    {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "Admin 不能授予或撤销 admin 角色，也不能修改 Admin",
        ));
    }
    if target.version != expected_version {
        drop(tx);
        let current = load_user_detail(&state, &id, trace_id).await?;
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "用户资料已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", target.version)
        .with_extra("current", current));
    }
    if target.role != new_role {
        let current_time = iso(now());
        sqlx::query("UPDATE users SET role = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?")
            .bind(new_role.as_str())
            .bind(&current_time)
            .bind(&id)
            .bind(expected_version)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "update user role failed");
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
                action: "user.role.updated",
                resource_type: "user",
                resource_id: Some(&id),
                outcome: "success",
                reason: None,
                metadata: json!({"from": target.role, "to": new_role}),
            },
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "write role audit failed");
            ApiError::internal(trace_id)
        })?;
    }
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit update role failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(load_user_detail(&state, &id, trace_id).await?))
}

async fn revoke_user_sessions_tx(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: &str,
    reason: &str,
    current: &str,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE sessions SET state = 'revoked', revoked_reason = ?, updated_at = ? \
         WHERE user_id = ? AND state IN ('active', 'pending')",
    )
    .bind(reason)
    .bind(current)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected())
}

pub async fn reset_user_password(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin reset password failed");
        ApiError::internal(trace_id)
    })?;
    let target = target_from_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load target user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if target.role == Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "不能通过该接口重置 Owner 密码",
        ));
    }
    let _ = can_manage_target(&state, &ctx, &target, false, trace_id).await?;
    if target.auth_source != "local" {
        return Err(ApiError::field(
            trace_id,
            "auth_source",
            "目录用户密码请在目录服务器修改，不能本地重置",
        ));
    }
    let temp_password = generate_temp_password();
    let password_hash = hash_password(&temp_password).map_err(|e| {
        tracing::error!(error = %e, "hash temporary password failed");
        ApiError::internal(trace_id)
    })?;
    let current_dt = now();
    let current = iso(current_dt);
    let expires = iso(current_dt + Duration::hours(24));
    sqlx::query(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, must_change_password = 1, \
         temp_password_expires_at = ?, failed_login_count = 0, locked_until = NULL, version = version + 1, \
         updated_at = ? WHERE id = ?",
    )
    .bind(&password_hash)
    .bind(&current)
    .bind(&expires)
    .bind(&current)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update temporary password failed");
        ApiError::internal(trace_id)
    })?;
    let revoked = revoke_user_sessions_tx(&mut tx, &id, "password_reset", &current)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "revoke sessions after reset failed");
            ApiError::internal(trace_id)
        })?;
    audit::append_tx(&_guard,
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "user.password.reset",
            resource_type: "user",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"username": target.username, "revoked_sessions": revoked, "expires_at": expires}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write reset password audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit reset password failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    crate::nas_common::sync_os_password(&state, &target.username, &temp_password, trace_id).await;
    Ok(Json(json!({
        "user_id": id,
        "username": target.username,
        "temporary_password": temp_password,
        "temp_password_expires_at": expires,
        "must_change_password": true,
        "revoked_sessions": revoked
    })))
}

pub async fn disable_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin disable user failed");
        ApiError::internal(trace_id)
    })?;
    let target = target_from_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load target user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if target.role == Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "Owner 不可停用",
        ));
    }
    let _ = can_manage_target(&state, &ctx, &target, true, trace_id).await?;
    if target.status != "active" {
        return Err(state_error(trace_id, "只有 active 用户可以停用"));
    }
    if target.id == ctx.user.id {
        let others: Vec<(String, String)> =
            sqlx::query_as("SELECT id, role FROM users WHERE status = 'active' AND id <> ?")
                .bind(&ctx.user.id)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "check other administrators failed");
                    ApiError::internal(trace_id)
                })?;
        let mut another_admin = false;
        for (other_id, other_role) in others {
            let other_effective = effective_role(&state.pool, &other_id, Role::parse(&other_role))
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "compute other effective role failed");
                    ApiError::internal(trace_id)
                })?;
            if other_effective.rank() >= Role::Admin.rank() {
                another_admin = true;
                break;
            }
        }
        if !another_admin {
            return Err(ApiError::conflict(
                trace_id,
                "停用自己前必须存在另一个 active 的 Admin 或 Owner",
            ));
        }
    }
    let current = iso(now());
    sqlx::query(
        "UPDATE users SET status = 'disabled', version = version + 1, updated_at = ? WHERE id = ?",
    )
    .bind(&current)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "disable user failed");
        ApiError::internal(trace_id)
    })?;
    let revoked = revoke_user_sessions_tx(&mut tx, &id, "account_disabled", &current)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "revoke sessions on disable failed");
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
            action: "user.disabled",
            resource_type: "user",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"username": target.username, "revoked_sessions": revoked}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write disable user audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit disable user failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) = crate::posix_sync::sync_user_os_identity(&state, &id).await {
        tracing::error!(error = %e, "停用用户后锁定 POSIX 账户失败");
    }
    Ok(Json(load_user_detail(&state, &id, trace_id).await?))
}

pub async fn enable_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin enable user failed");
        ApiError::internal(trace_id)
    })?;
    let target = target_from_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load target user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if target.role == Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "Owner 状态不可通过该接口修改",
        ));
    }
    let _ = can_manage_target(&state, &ctx, &target, false, trace_id).await?;
    if target.status != "disabled" {
        return Err(state_error(trace_id, "只有 disabled 用户可以启用"));
    }
    let current = iso(now());
    sqlx::query(
        "UPDATE users SET status = 'active', version = version + 1, updated_at = ? WHERE id = ?",
    )
    .bind(&current)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "enable user failed");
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
            action: "user.enabled",
            resource_type: "user",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"username": target.username}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write enable user audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit enable user failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) = crate::posix_sync::sync_user_os_identity(&state, &id).await {
        tracing::error!(error = %e, "启用用户后同步 POSIX 账户失败");
    }
    Ok(Json(load_user_detail(&state, &id, trace_id).await?))
}

pub async fn force_logout_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin force logout failed");
        ApiError::internal(trace_id)
    })?;
    let target = target_from_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load target user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if target.role == Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "不能通过该接口强制下线 Owner",
        ));
    }
    let _ = can_manage_target(&state, &ctx, &target, false, trace_id).await?;
    let current = iso(now());
    let revoked = revoke_user_sessions_tx(&mut tx, &id, "admin_revoked", &current)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "revoke sessions failed");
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
            action: "user.sessions.revoked",
            resource_type: "user",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"username": target.username, "revoked_sessions": revoked}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write force logout audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit force logout failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(json!({"user_id": id, "revoked": revoked})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserReq {
    pub username: String,
    pub display_name: String,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    #[serde(default)]
    pub pool_id: Option<String>,
    #[serde(default)]
    pub create_home: bool,
}

fn default_role() -> String {
    "user".into()
}

pub async fn create_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    NasJson(body): NasJson<CreateUserReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    use crate::nas_common::{audit_action, new_id};
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let uname = body.username.trim();
    if let Err(reason) = crate::crypto::validate_username(uname) {
        return Err(ApiError::field(trace_id, "username", &reason));
    }
    if let Err(e) = validate_display_name(&body.display_name) {
        return Err(ApiError::field(trace_id, "display_name", e));
    }
    let role = match body.role.as_str() {
        "admin" => Role::Admin,
        "operator" => Role::Operator,
        "user" => Role::User,
        "owner" => {
            return Err(ApiError::field(
                trace_id,
                "role",
                "不能通过该接口创建 Owner",
            ));
        }
        _ => {
            return Err(ApiError::field(
                trace_id,
                "role",
                "role 允许 admin、operator、user",
            ));
        }
    };
    if role.rank() >= ctx.effective_role.rank() && ctx.effective_role != Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "不能创建权限不低于自己的账户",
        ));
    }
    let existing: Option<String> =
        sqlx::query_scalar("SELECT id FROM users WHERE username = ? COLLATE NOCASE")
            .bind(uname)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| ApiError::internal(trace_id))?;
    if existing.is_some() {
        return Err(ApiError::conflict(trace_id, "用户名已存在"));
    }
    let quota_bytes = body.quota_bytes.unwrap_or(0);
    if quota_bytes < 0 {
        return Err(ApiError::field(trace_id, "quota_bytes", "配额不能为负数"));
    }
    let provided_password = body.password.as_deref().filter(|v| !v.is_empty());
    if let Some(password) = provided_password {
        if let Err(reason) = validate_password(password, uname, body.display_name.trim(), "") {
            return Err(ApiError::field(trace_id, "password", &reason));
        }
    }
    let uid = crate::posix_sync::allocate_uid(&state, trace_id).await?;
    let gid = crate::posix_sync::allocate_private_gid(&state, trace_id).await?;
    let temp_password = provided_password
        .map(str::to_string)
        .unwrap_or_else(generate_temp_password);
    let password_hash = hash_password(&temp_password).map_err(|e| {
        tracing::error!(error = %e, "hash temp password failed");
        ApiError::internal(trace_id)
    })?;
    let id = new_id();
    let now_dt = now();
    let now_iso = iso(now_dt);
    let expires = if provided_password.is_some() {
        None
    } else {
        Some(iso(now_dt + Duration::hours(24)))
    };
    let pool_row = if !body.create_home {
        None
    } else if let Some(pool_id) = body.pool_id.as_deref().filter(|v| !v.is_empty()) {
        let row =
            sqlx::query("SELECT id, name FROM storage_pools WHERE id = ? AND status = 'online'")
                .bind(pool_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|_| ApiError::internal(trace_id))?;
        Some(row.ok_or_else(|| ApiError::field(trace_id, "pool_id", "指定的存储池不存在或不在线"))?)
    } else {
        sqlx::query("SELECT id, name FROM storage_pools WHERE status = 'online' ORDER BY created_at ASC LIMIT 1").fetch_optional(&state.pool).await.map_err(|_| ApiError::internal(trace_id))?
    };
    let selected_pool_name = pool_row.as_ref().map(|p| row_str(p, "name"));
    let mut home: Option<(String, String, String, String)> = None;
    if let Some(pool) = pool_row {
        let pool_id = row_str(&pool, "id");
        let pool_name = row_str(&pool, "name");
        let ds_name = format!("home-{uname}");
        let zfs_name = format!("{pool_name}/{ds_name}");
        let mount_path = format!("/mnt/{pool_name}/{ds_name}");
        let ds_id = new_id();
        let mut args: Vec<String> = vec![
            "create".into(),
            "-p".into(),
            "-o".into(),
            format!("mountpoint={mount_path}"),
            "-o".into(),
            "compression=lz4".into(),
            "-o".into(),
            "recordsize=128K".into(),
            "-o".into(),
            "sync=standard".into(),
            "-o".into(),
            "atime=off".into(),
            "-o".into(),
            "acltype=posix".into(),
            "-o".into(),
            "aclmode=passthrough".into(),
            "-o".into(),
            "aclinherit=passthrough".into(),
        ];
        if quota_bytes > 0 {
            args.extend(["-o".into(), format!("quota={quota_bytes}")]);
        }
        args.push(zfs_name.clone());
        let out = crate::nas_common::priv_exec(&state, "zfs", &args, None, trace_id).await?;
        if !out.ok {
            return Err(crate::nas_common::bad_cmd_error(
                trace_id,
                "创建用户主目录数据集",
                &out,
            ));
        }
        home = Some((ds_id, pool_id, ds_name, mount_path));
    }
    let bucket = home.as_ref().map(|h| h.0.clone());
    let home_ds_id = home.as_ref().map(|h| h.0.as_str());
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    let must_change = if provided_password.is_some() { 0 } else { 1 };
    let inserted = sqlx::query("INSERT INTO users (id, username, display_name, role, auth_source, status, uid, gid, mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, temp_password_expires_at, quota_bytes, home_dataset_id, version, created_at, updated_at) VALUES (?, ?, ?, ?, 'local', 'active', ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, 1, ?, ?)")
        .bind(&id).bind(uname).bind(body.display_name.trim()).bind(role.as_str()).bind(uid).bind(gid).bind(0).bind(&password_hash).bind(&now_iso).bind(must_change).bind(expires.as_deref()).bind(quota_bytes).bind(home_ds_id).bind(&now_iso).bind(&now_iso)
        .execute(&mut *tx).await;
    if let Err(e) = inserted {
        let _ = tx.rollback().await;
        if let Some(h) = &home {
            let _ = crate::nas_common::priv_exec(
                &state,
                "zfs",
                &[
                    "destroy".into(),
                    "-r".into(),
                    format!("{}/{}", selected_pool_name.as_deref().unwrap_or(""), h.2),
                ],
                None,
                trace_id,
            )
            .await;
        }
        tracing::error!(error = %e, "insert user failed");
        return Err(ApiError::conflict(
            trace_id,
            "创建用户失败，用户名或 UID 冲突",
        ));
    }
    if let Some(h) = &home {
        let ds_insert = sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'lz4', '128K', 'standard', 0, 0, ?, ?, ?)")
            .bind(&h.0).bind(&h.1).bind(&h.2).bind(&h.3).bind(if quota_bytes > 0 { Some(quota_bytes) } else { None }).bind(format!("用户 {uname} 主目录")).bind(&now_iso).bind(&now_iso)
            .execute(&mut *tx).await;
        if let Err(e) = ds_insert {
            let _ = tx.rollback().await;
            {
                let _ = crate::nas_common::priv_exec(
                    &state,
                    "zfs",
                    &[
                        "destroy".into(),
                        "-r".into(),
                        format!("{}/{}", selected_pool_name.as_deref().unwrap_or(""), h.2),
                    ],
                    None,
                    trace_id,
                )
                .await;
            }
            tracing::error!(error = %e, "insert user home dataset failed");
            return Err(ApiError::internal(trace_id));
        }
    }
    let _ = sqlx::query("INSERT OR IGNORE INTO group_members (group_id, user_id, created_at) SELECT id, ?, ? FROM groups WHERE name = ?").bind(&id).bind(&now_iso).bind(role.as_str()).execute(&mut *tx).await;
    tx.commit()
        .await
        .map_err(|_| ApiError::internal(trace_id))?;
    if let Some(h) = &home {
        let chown = crate::nas_common::priv_exec(
            &state,
            "chown",
            &["-R".into(), format!("{uid}:{gid}"), h.3.clone()],
            None,
            trace_id,
        )
        .await;
        if !chown.as_ref().map(|o| o.ok).unwrap_or(false) {
            tracing::warn!(path = %h.3, "用户主目录 chown 失败，需人工检查");
        }
    }
    let mut os_ok = true;
    if let Err(e) = crate::posix_sync::sync_user_os_identity(&state, &id).await {
        tracing::error!(error = %e, "创建用户后 POSIX 身份同步失败");
        os_ok = false;
    }
    if os_ok && !crate::nas_common::sync_os_password(&state, uname, &temp_password, trace_id).await
    {
        os_ok = false;
    }
    audit_action(&state, &headers, &ctx, "user.create", "user", Some(&id), json!({"username": uname, "role": role.as_str(), "quota_bytes": quota_bytes, "home_dataset_id": bucket, "os_account_synced": os_ok})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "username": uname, "display_name": body.display_name.trim(), "role": role.as_str(), "uid": uid, "quota_bytes": quota_bytes, "home_dataset_id": bucket, "home_mount_path": home.as_ref().map(|h| h.3.clone()), "temporary_password": temp_password, "temp_password_expires_at": expires, "must_change_password": expires.is_some(), "os_account_synced": os_ok}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserReq {
    pub confirm_username: String,
    pub admin_password: String,
    #[serde(default)]
    pub keep_home: bool,
}

pub async fn delete_user(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    NasJson(body): NasJson<DeleteUserReq>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    if ctx.user.id == id {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "不能删除当前登录账户",
        ));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    if hash.is_empty() || !verify_password(&body.admin_password, hash) {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTH-001",
            "管理员密码不正确",
        ));
    }
    // 目标校验、ZFS destroy 与 OS 账户清理均放在 audit_lock 之外，审计锁仅保护短 DB 删除事务与哈希链追加。
    let target_row = sqlx::query(
        "SELECT id, username, display_name, role, auth_source, status, version, home_dataset_id, uid, gid FROM users WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| { tracing::error!(error = %e, "load delete target user failed"); ApiError::internal(trace_id) })?
    .ok_or_else(|| ApiError::not_found(trace_id))?;
    let target = TargetUser {
        id: row_str(&target_row, "id"),
        username: row_str(&target_row, "username"),
        display_name: row_str(&target_row, "display_name"),
        role: Role::parse(&row_str(&target_row, "role")),
        auth_source: row_str(&target_row, "auth_source"),
        status: row_str(&target_row, "status"),
        version: target_row.try_get::<i64, _>("version").unwrap_or_default(),
    };
    if target.role == Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "Owner 不可删除",
        ));
    }
    let _ = can_manage_target(&state, &ctx, &target, false, trace_id).await?;
    if body.confirm_username.trim() != target.username {
        return Err(ApiError::field(
            trace_id,
            "confirm_username",
            "确认用户名与目标账户不一致",
        ));
    }
    let home_dataset_id: Option<String> = target_row.try_get("home_dataset_id").unwrap_or(None);
    let mut retained_share: Option<String> = None;
    let mut home_dataset_deleted: Option<String> = None;
    if let Some(dataset_id) = home_dataset_id.as_deref() {
        let ds = sqlx::query("SELECT pool_id, name, mount_path FROM storage_datasets WHERE id = ?")
            .bind(dataset_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load user home dataset failed");
                ApiError::internal(trace_id)
            })?;
        if let Some(ds) = ds {
            let pool = row_str(&ds, "pool_id");
            let ds_name = row_str(&ds, "name");
            if body.keep_home {
                let day = Utc::now().format("%Y%m%d").to_string();
                let share_name = format!("retained-{}-{day}", target.username);
                let now_iso = iso(now());
                let share_id = crate::nas_common::new_id();
                let inserted = sqlx::query("INSERT OR IGNORE INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, worm, enabled, created_at, updated_at) VALUES (?, ?, 'smb', ?, '', ?, 0, 0, 0, 1, ?, ?)")
                    .bind(&share_id).bind(&share_name).bind(dataset_id).bind(format!("保留自用户 {}", target.username)).bind(&now_iso).bind(&now_iso)
                    .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "create retained share failed"); ApiError::internal(trace_id) })?;
                if inserted.rows_affected() > 0 {
                    if let Some(owner_group_id) = sqlx::query_scalar::<_, String>(
                        "SELECT id FROM groups WHERE name = 'owner'",
                    )
                    .fetch_optional(&state.pool)
                    .await
                    .ok()
                    .flatten()
                    {
                        let acl_id = crate::nas_common::new_id();
                        if let Err(error) = sqlx::query("INSERT OR IGNORE INTO share_acls (id, share_id, subject_type, subject_id, permission, created_at, updated_at) VALUES (?, ?, 'group', ?, 'rw', ?, ?)")
                            .bind(&acl_id).bind(&share_id).bind(&owner_group_id).bind(&now_iso).bind(&now_iso).execute(&state.pool).await
                        {
                            tracing::warn!(%error, share = %share_name, "写入保留共享默认 ACL 失败");
                        }
                    }
                    retained_share = Some(share_name);
                }
            } else {
                let zfs_name = format!("{pool}/{ds_name}");
                let out = crate::nas_common::priv_exec(
                    &state,
                    "zfs",
                    &["destroy".into(), "-r".into(), zfs_name.clone()],
                    None,
                    trace_id,
                )
                .await?;
                if !out.ok {
                    return Err(crate::nas_common::bad_cmd_error(
                        trace_id,
                        "删除用户主目录数据集",
                        &out,
                    ));
                }
                home_dataset_deleted = Some(zfs_name);
            }
        }
    }
    let current = iso(now());
    let audit_guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin delete user failed");
        ApiError::internal(trace_id)
    })?;
    for sql in [
        "DELETE FROM sessions WHERE user_id = ?",
        "DELETE FROM api_tokens WHERE user_id = ?",
        "DELETE FROM group_members WHERE user_id = ?",
        "DELETE FROM role_bindings WHERE subject_type = 'user' AND subject_id = ?",
        "DELETE FROM share_acls WHERE subject_type = 'user' AND subject_id = ?",
        "DELETE FROM passkeys WHERE user_id = ?",
        "DELETE FROM recovery_codes WHERE user_id = ?",
    ] {
        if let Err(e) = sqlx::query(sql).bind(&id).execute(&mut *tx).await {
            drop(tx);
            drop(audit_guard);
            tracing::error!(error = %e, sql, "delete user related rows failed");
            return Err(ApiError::internal(trace_id));
        }
    }
    if let Some(dataset_id) = home_dataset_id.as_deref() {
        if !body.keep_home {
            if let Err(e) = sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id = ?")
                .bind(dataset_id)
                .execute(&mut *tx)
                .await
            {
                drop(tx);
                drop(audit_guard);
                tracing::error!(error = %e, "delete user home snapshots failed");
                return Err(ApiError::internal(trace_id));
            }
            if let Err(e) = sqlx::query("DELETE FROM storage_datasets WHERE id = ?")
                .bind(dataset_id)
                .execute(&mut *tx)
                .await
            {
                drop(tx);
                drop(audit_guard);
                tracing::error!(error = %e, "delete user home dataset row failed");
                return Err(ApiError::internal(trace_id));
            }
        }
    }
    let deleted = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete user row failed");
            ApiError::internal(trace_id)
        })?;
    if deleted.rows_affected() == 0 {
        drop(tx);
        drop(audit_guard);
        return Err(ApiError::not_found(trace_id));
    }
    audit::append_tx(&audit_guard, &mut tx, AuditEntry {
        actor_type: "user", actor_id: Some(&ctx.user.id), source_ip: Some(&client_ip(&headers, &state)), user_agent: Some(&user_agent(&headers)),
        action: "user.delete", resource_type: "user", resource_id: Some(&id), outcome: "success", reason: None,
        metadata: json!({"username": target.username, "keep_home": body.keep_home, "retained_share": retained_share, "home_dataset_deleted": home_dataset_deleted}),
    }).await.map_err(|e| { tracing::error!(error = %e, "write delete user audit failed"); ApiError::internal(trace_id) })?;
    if let Err(e) = tx.commit().await {
        drop(audit_guard);
        tracing::error!(error = %e, "commit delete user failed");
        if home_dataset_deleted.is_some() {
            tracing::error!(user_id = %id, "主目录数据集已在 ZFS 层销毁但删除用户事务未提交，需人工清理残留用户记录");
        }
        return Err(ApiError::internal(trace_id));
    }
    drop(audit_guard);

    if let Err(error) = crate::nas_common::priv_exec(
        &state,
        "smbpasswd",
        &["-x".into(), target.username.clone()],
        None,
        trace_id,
    )
    .await
    {
        tracing::warn!(error = ?error, username = %target.username, "删除 Samba 账户密码映射调用失败");
    }
    let target_uid: i64 = target_row.try_get("uid").unwrap_or_default();
    let target_gid: i64 = target_row.try_get("gid").unwrap_or_default();
    let os_removed = match crate::posix_sync::delete_posix_user_identity(
        &state,
        &target.username,
        target_uid,
        target_gid,
    )
    .await
    {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, username = %target.username, "删除 POSIX 账户或私有组失败");
            false
        }
    };
    Ok(Json(
        json!({"deleted": true, "user_id": id, "username": target.username, "retained_share": retained_share, "home_dataset_deleted": home_dataset_deleted, "os_account_removed": os_removed}),
    ))
}
