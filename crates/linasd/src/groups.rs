use crate::nas_common::require_cap;
use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{SecondsFormat, Utc};
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use uuid::Uuid;

use crate::{
    AppState, audit,
    audit::AuditEntry,
    auth::{AuthContext, Role, effective_role, ensure_enrolled, load_user_by_id},
    error::{ApiError, ApiResult, FieldError},
    request_id::RequestId,
};

const BUILTIN_OWNER_GROUP: &str = "019a0000-0000-7000-8000-000000000001";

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

fn require_read(ctx: &AuthContext, trace_id: &str) -> ApiResult<()> {
    ensure_enrolled(ctx, trace_id)?;
    if ctx.effective_role == Role::User {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-AUTHZ-001",
            "缺少查看用户组的权限",
        ));
    }
    Ok(())
}


fn validate_group_name(name: &str) -> Option<&'static str> {
    let chars: Vec<char> = name.chars().collect();
    if chars.is_empty() || chars.len() > 32 {
        return Some("组名长度必须为 1–32 个字符");
    }
    let first = chars[0];
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Some("组名必须以 ASCII 字母或下划线开头");
    }
    if !chars
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Some("组名只能包含 ASCII 字母、数字、下划线、连字符和点");
    }
    if name == "." || name == ".." || name == "linas-users" || name.starts_with("ug-") {
        return Some("该组名为系统保留名");
    }
    None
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

struct GroupRow {
    id: String,
    name: String,
    description: String,
    kind: String,
    gid: i64,
    system_role: Option<String>,
    version: i64,
    created_at: String,
    updated_at: String,
}

fn group_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<GroupRow, sqlx::Error> {
    Ok(GroupRow {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        kind: row.try_get("kind")?,
        gid: row.try_get("gid")?,
        system_role: row.try_get("system_role")?,
        version: row.try_get("version")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn load_group(pool: &SqlitePool, id: &str) -> Result<Option<GroupRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, name, description, kind, gid, system_role, version, created_at, updated_at FROM groups WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(group_from_row).transpose()
}

async fn load_group_tx(
    tx: &mut Transaction<'_, Sqlite>,
    id: &str,
) -> Result<Option<GroupRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, name, description, kind, gid, system_role, version, created_at, updated_at FROM groups WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(group_from_row).transpose()
}

async fn group_role_binding_tx(
    tx: &mut Transaction<'_, Sqlite>,
    group_id: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, String)>(
        "SELECT id, role FROM role_bindings WHERE subject_type = 'group' AND subject_id = ?",
    )
    .bind(group_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row)
}

async fn group_role_binding(
    pool: &SqlitePool,
    group_id: &str,
) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, role, created_by, created_at FROM role_bindings WHERE subject_type = 'group' AND subject_id = ?",
    )
    .bind(group_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| {
        json!({
            "id": row.try_get::<String, _>("id").unwrap_or_default(),
            "subject_type": "group",
            "subject_id": group_id,
            "role": row.try_get::<String, _>("role").unwrap_or_default(),
            "created_by": row.try_get::<String, _>("created_by").unwrap_or_default(),
            "created_at": row.try_get::<String, _>("created_at").unwrap_or_default()
        })
    }))
}

async fn group_members(pool: &SqlitePool, group_id: &str) -> Result<Vec<Value>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT u.id, u.username, u.display_name, u.status, u.role, u.auth_source \
         FROM group_members gm JOIN users u ON u.id = gm.user_id \
         WHERE gm.group_id = ? ORDER BY gm.created_at ASC, u.username ASC",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await?;
    let mut members = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id")?;
        let direct = Role::parse(&row.try_get::<String, _>("role")?);
        let eff = effective_role(pool, &id, direct).await?;
        members.push(json!({
            "id": id,
            "username": row.try_get::<String, _>("username")?,
            "display_name": row.try_get::<String, _>("display_name")?,
            "status": row.try_get::<String, _>("status")?,
            "auth_source": row.try_get::<String, _>("auth_source")?,
            "direct_role": direct,
            "effective_role": eff,
            "capabilities": eff.capabilities()
        }));
    }
    Ok(members)
}

async fn group_summary(pool: &SqlitePool, group: &GroupRow) -> Result<Value, sqlx::Error> {
    let role_binding = group_role_binding(pool, &group.id).await?;
    let member_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM group_members WHERE group_id = ?")
            .bind(&group.id)
            .fetch_one(pool)
            .await?;
    Ok(json!({
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "kind": group.kind,
        "gid": group.gid,
        "system_role": group.system_role,
        "role_binding": role_binding,
        "member_count": member_count,
        "version": group.version,
        "created_at": group.created_at,
        "updated_at": group.updated_at
    }))
}

async fn group_detail(pool: &SqlitePool, group: &GroupRow) -> Result<Value, sqlx::Error> {
    let mut value = group_summary(pool, group).await?;
    let members = group_members(pool, &group.id).await?;
    if let Some(object) = value.as_object_mut() {
        object.insert("members".into(), Value::Array(members));
    }
    Ok(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupReq {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub member_user_ids: Vec<String>,
}

pub async fn list_groups(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Query(params): Query<HashMap<String, String>>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;

    let allowed = ["page_size", "cursor", "sort", "kind"];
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
        "name:asc" => ("name", "ASC"),
        "name:desc" => ("name", "DESC"),
        "gid:asc" => ("gid", "ASC"),
        "gid:desc" => ("gid", "DESC"),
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
    let kind = params.get("kind").map(String::as_str);
    if let Some(kind) = kind
        && !matches!(kind, "builtin" | "custom")
    {
        return Err(ApiError::field(
            trace_id,
            "kind",
            "允许值为 builtin、custom",
        ));
    }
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

    let (total, rows) = match kind {
        Some(kind) => {
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE kind = ?")
                .bind(kind)
                .fetch_one(&state.pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "count groups failed");
                    ApiError::internal(trace_id)
                })?;
            let sql = format!(
                "SELECT id, name, description, kind, gid, system_role, version, created_at, updated_at \
                 FROM groups WHERE kind = ? ORDER BY {column} {dir}, id {dir} LIMIT ? OFFSET ?"
            );
            let rows = sqlx::query(&sql)
                .bind(kind)
                .bind((page_size + 1) as i64)
                .bind(offset)
                .fetch_all(&state.pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "list groups failed");
                    ApiError::internal(trace_id)
                })?;
            (total, rows)
        }
        None => {
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM groups")
                .fetch_one(&state.pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "count groups failed");
                    ApiError::internal(trace_id)
                })?;
            let sql = format!(
                "SELECT id, name, description, kind, gid, system_role, version, created_at, updated_at \
                 FROM groups ORDER BY {column} {dir}, id {dir} LIMIT ? OFFSET ?"
            );
            let rows = sqlx::query(&sql)
                .bind((page_size + 1) as i64)
                .bind(offset)
                .fetch_all(&state.pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "list groups failed");
                    ApiError::internal(trace_id)
                })?;
            (total, rows)
        }
    };
    let has_more = rows.len() > page_size;
    let mut items = Vec::with_capacity(rows.len().min(page_size));
    for row in rows.iter().take(page_size) {
        let group = group_from_row(row).map_err(|e| {
            tracing::error!(error = %e, "decode group failed");
            ApiError::internal(trace_id)
        })?;
        items.push(group_summary(&state.pool, &group).await.map_err(|e| {
            tracing::error!(error = %e, "build group summary failed");
            ApiError::internal(trace_id)
        })?);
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

pub async fn get_group(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_read(&ctx, trace_id)?;
    let group = load_group(&state.pool, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    let detail = group_detail(&state.pool, &group).await.map_err(|e| {
        tracing::error!(error = %e, "build group detail failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(detail))
}

pub async fn create_group(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<CreateGroupReq>, JsonRejection>,
) -> ApiResult<Response> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    require_cap(&ctx, trace_id, "system.manage")?;

    let mut errors = Vec::new();
    if let Some(reason) = validate_group_name(&body.name) {
        errors.push(FieldError::new("name", reason));
    }
    let description = body.description.clone().unwrap_or_default();
    if description.chars().count() > 128 {
        errors.push(FieldError::new("description", "描述最多 128 个字符"));
    }
    if body.member_user_ids.len() > 512 {
        errors.push(FieldError::new("member_user_ids", "成员数量过多"));
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(
            trace_id,
            "用户组字段不符合约束",
            errors,
        ));
    }

    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin create group failed");
        ApiError::internal(trace_id)
    })?;
    let duplicate: Option<String> =
        sqlx::query_scalar("SELECT id FROM groups WHERE lower(name) = lower(?) LIMIT 1")
            .bind(&body.name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "check group duplicate failed");
                ApiError::internal(trace_id)
            })?;
    if duplicate.is_some() {
        return Err(ApiError::conflict(trace_id, "组名已存在")
            .with_field_errors(vec![FieldError::new("name", "组名已存在")]));
    }
    let mut member_ids = Vec::new();
    for user_id in &body.member_user_ids {
        if !member_ids.contains(user_id) {
            member_ids.push(user_id.clone());
        }
    }
    for user_id in &member_ids {
        let status: Option<String> = sqlx::query_scalar("SELECT status FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "check group member failed");
                ApiError::internal(trace_id)
            })?;
        match status.as_deref() {
            Some("active") => {}
            Some(_) => {
                return Err(ApiError::validation(
                    trace_id,
                    "创建组时成员必须为 active 用户",
                    vec![FieldError::new(
                        "member_user_ids",
                        format!("用户 {user_id} 不是 active 状态"),
                    )],
                ));
            }
            None => {
                return Err(ApiError::validation(
                    trace_id,
                    "成员用户不存在",
                    vec![FieldError::new(
                        "member_user_ids",
                        format!("用户 {user_id} 不存在"),
                    )],
                ));
            }
        }
    }
    let max_gid: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(gid), 19999) FROM groups WHERE gid < 61000")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "allocate gid failed");
                ApiError::internal(trace_id)
            })?;
    let gid = max_gid + 1;
    if gid > 59999 {
        return Err(ApiError::conflict(
            trace_id,
            "GID 已耗尽，无法创建更多用户组",
        ));
    }
    let current = iso(Utc::now());
    let group_id = Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO groups (id, name, description, kind, gid, system_role, version, created_at, updated_at) \
         VALUES (?, ?, ?, 'custom', ?, NULL, 1, ?, ?)",
    )
    .bind(&group_id)
    .bind(&body.name)
    .bind(&description)
    .bind(gid)
    .bind(&current)
    .bind(&current)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "insert group failed");
        ApiError::internal(trace_id)
    })?;
    for user_id in &member_ids {
        sqlx::query("INSERT INTO group_members (group_id, user_id, created_at) VALUES (?, ?, ?)")
            .bind(&group_id)
            .bind(user_id)
            .bind(&current)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "insert group member failed");
                ApiError::internal(trace_id)
            })?;
    }
    audit::append_tx(
        &_guard,
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "group.create",
            resource_type: "group",
            resource_id: Some(&group_id),
            outcome: "success",
            reason: None,
            metadata: json!({"name": body.name, "gid": gid, "member_count": member_ids.len()}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write group create audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit create group failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) = crate::posix_sync::sync_posix_groups(&state).await {
        tracing::error!(error = %e, "创建组后 POSIX 组同步失败");
    }
    let group = load_group(&state.pool, &group_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload created group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    let detail = group_detail(&state.pool, &group).await.map_err(|e| {
        tracing::error!(error = %e, "build created group detail failed");
        ApiError::internal(trace_id)
    })?;
    Ok((StatusCode::CREATED, Json(detail)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupReq {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

pub async fn update_group(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<UpdateGroupReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    require_cap(&ctx, trace_id, "system.manage")?;
    let expected_version = parse_if_match(&headers, trace_id)?;
    if let Some(name) = &body.name
        && let Some(reason) = validate_group_name(name)
    {
        return Err(ApiError::field(trace_id, "name", reason));
    }
    if let Some(description) = &body.description
        && description.chars().count() > 128
    {
        return Err(ApiError::field(
            trace_id,
            "description",
            "描述最多 128 个字符",
        ));
    }
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin update group failed");
        ApiError::internal(trace_id)
    })?;
    let group = load_group_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if group.version != expected_version {
        drop(tx);
        let current = group_summary(&state.pool, &group)
            .await
            .unwrap_or(Value::Null);
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "用户组已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", group.version)
        .with_extra("current", current));
    }
    if body.name.is_some() && group.kind == "builtin" {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-POLICY-FIXED",
            "内置组不可重命名",
        ));
    }
    if let Some(name) = &body.name {
        let duplicate: Option<String> = sqlx::query_scalar(
            "SELECT id FROM groups WHERE lower(name) = lower(?) AND id <> ? LIMIT 1",
        )
        .bind(name)
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "check group duplicate failed");
            ApiError::internal(trace_id)
        })?;
        if duplicate.is_some() {
            return Err(ApiError::conflict(trace_id, "组名已存在")
                .with_field_errors(vec![FieldError::new("name", "组名已存在")]));
        }
    }
    let new_name = body.name.clone().unwrap_or_else(|| group.name.clone());
    let new_description = body
        .description
        .clone()
        .unwrap_or_else(|| group.description.clone());
    let current = iso(Utc::now());
    let updated = sqlx::query(
        "UPDATE groups SET name = ?, description = ?, version = version + 1, updated_at = ? \
         WHERE id = ? AND version = ?",
    )
    .bind(&new_name)
    .bind(&new_description)
    .bind(&current)
    .bind(&id)
    .bind(expected_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "update group failed");
        ApiError::internal(trace_id)
    })?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::conflict(trace_id, "用户组已被其他操作修改"));
    }
    audit::append_tx(
        &_guard,
        &mut tx,
        AuditEntry {
            actor_type: "user",
            actor_id: Some(&ctx.user.id),
            source_ip: Some(&client_ip(&headers, &state)),
            user_agent: Some(&user_agent(&headers)),
            action: "group.update",
            resource_type: "group",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({
                "name_changed": body.name.is_some(),
                "description_changed": body.description.is_some(),
                "from_version": expected_version,
                "to_version": expected_version + 1
            }),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write group update audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit update group failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) =
        crate::posix_sync::sync_posix_groups_renaming(&state, &group.name, &new_name).await
    {
        tracing::error!(error = %e, "更新组后 POSIX 组同步失败");
    }
    let group = load_group(&state.pool, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    let detail = group_detail(&state.pool, &group).await.map_err(|e| {
        tracing::error!(error = %e, "build group detail failed");
        ApiError::internal(trace_id)
    })?;
    Ok(Json(detail))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBindingReq {
    pub role: String,
}

async fn guard_group_role_target(
    pool: &SqlitePool,
    group: &GroupRow,
    binding_role: Option<&str>,
    ctx: &AuthContext,
    trace_id: &str,
    action: &str,
) -> ApiResult<()> {
    if group.kind == "builtin" {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-POLICY-FIXED",
            "内置角色组的角色绑定为固定项，不可修改",
        ));
    }
    let _ = pool;
    if (binding_role == Some("admin") || action == "bind_admin")
        && ctx.effective_role != Role::Owner
    {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "只有 Owner 可以绑定或解除 admin 角色",
        ));
    }
    Ok(())
}

pub async fn bind_group_role(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<RoleBindingReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    require_cap(&ctx, trace_id, "system.manage")?;
    if !matches!(body.role.as_str(), "admin" | "operator") {
        return Err(ApiError::field(
            trace_id,
            "role",
            "允许值为 admin、operator",
        ));
    }
    let expected_version = parse_if_match(&headers, trace_id)?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin bind group role failed");
        ApiError::internal(trace_id)
    })?;
    let group = load_group_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if group.version != expected_version {
        drop(tx);
        let current = group_summary(&state.pool, &group)
            .await
            .unwrap_or(Value::Null);
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "用户组已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", group.version)
        .with_extra("current", current));
    }
    guard_group_role_target(
        &state.pool,
        &group,
        None,
        &ctx,
        trace_id,
        &format!("bind_{}", body.role),
    )
    .await?;
    let existing = group_role_binding_tx(&mut tx, &id).await.map_err(|e| {
        tracing::error!(error = %e, "load group role binding failed");
        ApiError::internal(trace_id)
    })?;
    if existing.is_some() {
        return Err(ApiError::conflict(
            trace_id,
            "该组已绑定系统角色，请先解除现有绑定",
        ));
    }
    let current = iso(Utc::now());
    let binding_id = Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO role_bindings (id, subject_type, subject_id, role, created_by, created_at) \
         VALUES (?, 'group', ?, ?, ?, ?)",
    )
    .bind(&binding_id)
    .bind(&id)
    .bind(&body.role)
    .bind(&ctx.user.id)
    .bind(&current)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "insert group role binding failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query(
        "UPDATE groups SET version = version + 1, updated_at = ? WHERE id = ? AND version = ?",
    )
    .bind(&current)
    .bind(&id)
    .bind(expected_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "bump group version failed");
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
            action: "group.role.bind",
            resource_type: "group",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"role": body.role, "role_binding_id": binding_id}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write group role bind audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit bind group role failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    let group = load_group(&state.pool, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    Ok(Json(group_detail(&state.pool, &group).await.map_err(
        |e| {
            tracing::error!(error = %e, "build group detail failed");
            ApiError::internal(trace_id)
        },
    )?))
}

pub async fn unbind_group_role(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let expected_version = parse_if_match(&headers, trace_id)?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin unbind group role failed");
        ApiError::internal(trace_id)
    })?;
    let group = load_group_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if group.version != expected_version {
        drop(tx);
        let current = group_summary(&state.pool, &group)
            .await
            .unwrap_or(Value::Null);
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            "用户组已被其他操作修改，请刷新后重试",
        )
        .with_extra("version", group.version)
        .with_extra("current", current));
    }
    let existing = group_role_binding_tx(&mut tx, &id).await.map_err(|e| {
        tracing::error!(error = %e, "load group role binding failed");
        ApiError::internal(trace_id)
    })?;
    guard_group_role_target(
        &state.pool,
        &group,
        existing.as_ref().map(|(_, role)| role.as_str()),
        &ctx,
        trace_id,
        "unbind",
    )
    .await?;
    let Some((binding_id, role)) = existing else {
        return Err(ApiError::not_found(trace_id));
    };
    let current = iso(Utc::now());
    sqlx::query(
        "DELETE FROM role_bindings WHERE id = ? AND subject_type = 'group' AND subject_id = ?",
    )
    .bind(&binding_id)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "delete group role binding failed");
        ApiError::internal(trace_id)
    })?;
    sqlx::query(
        "UPDATE groups SET version = version + 1, updated_at = ? WHERE id = ? AND version = ?",
    )
    .bind(&current)
    .bind(&id)
    .bind(expected_version)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "bump group version failed");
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
            action: "group.role.unbind",
            resource_type: "group",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"role": role, "role_binding_id": binding_id}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write group role unbind audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit unbind group role failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    let group = load_group(&state.pool, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    Ok(Json(group_detail(&state.pool, &group).await.map_err(
        |e| {
            tracing::error!(error = %e, "build group detail failed");
            ApiError::internal(trace_id)
        },
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddMemberReq {
    pub user_id: String,
}

fn guard_group_membership(
    group: &GroupRow,
    binding_role: Option<&str>,
    ctx: &AuthContext,
    trace_id: &str,
) -> ApiResult<()> {
    if group.id == BUILTIN_OWNER_GROUP {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-POLICY-FIXED",
            "owner 内置组成员不可通过组接口修改",
        ));
    }
    let admin_sensitive = matches!(group.system_role.as_deref(), Some("admin" | "operator"))
        || binding_role == Some("admin");
    if admin_sensitive && ctx.effective_role != Role::Owner {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-OWNER-REQUIRED",
            "只有 Owner 可以修改管理员/运维员角色组的成员",
        ));
    }
    Ok(())
}

pub async fn add_group_member(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<AddMemberReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin add group member failed");
        ApiError::internal(trace_id)
    })?;
    let group = load_group_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    let binding = group_role_binding_tx(&mut tx, &id).await.map_err(|e| {
        tracing::error!(error = %e, "load group binding failed");
        ApiError::internal(trace_id)
    })?;
    guard_group_membership(
        &group,
        binding.as_ref().map(|(_, r)| r.as_str()),
        &ctx,
        trace_id,
    )?;
    let user = load_user_by_id(&state.pool, &body.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load member user failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if user.status == "deleting" {
        return Err(ApiError::conflict(
            trace_id,
            "目标用户正在删除，不能加入用户组",
        ));
    }
    let exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM group_members WHERE group_id = ? AND user_id = ?")
            .bind(&id)
            .bind(&user.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "check group membership failed");
                ApiError::internal(trace_id)
            })?;
    if exists > 0 {
        return Err(ApiError::conflict(trace_id, "用户已是该组成员")
            .with_field_errors(vec![FieldError::new("user_id", "已是组成员")]));
    }
    let current = iso(Utc::now());
    sqlx::query("INSERT INTO group_members (group_id, user_id, created_at) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&user.id)
        .bind(&current)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "insert group member failed");
            ApiError::internal(trace_id)
        })?;
    sqlx::query("UPDATE groups SET version = version + 1, updated_at = ? WHERE id = ?")
        .bind(&current)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "bump group version failed");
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
            action: "group.member.add",
            resource_type: "group",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"user_id": user.id, "username": user.username}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write add member audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit add group member failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) = crate::posix_sync::sync_posix_groups(&state).await {
        tracing::error!(error = %e, "添加组成员后 POSIX 组同步失败");
    }
    let group = load_group(&state.pool, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    Ok(Json(group_detail(&state.pool, &group).await.map_err(
        |e| {
            tracing::error!(error = %e, "build group detail failed");
            ApiError::internal(trace_id)
        },
    )?))
}

pub async fn remove_group_member(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path((id, user_id)): Path<(String, String)>,
    headers: HeaderMap,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace_id = &req_id.0;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin remove group member failed");
        ApiError::internal(trace_id)
    })?;
    let group = load_group_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    let binding = group_role_binding_tx(&mut tx, &id).await.map_err(|e| {
        tracing::error!(error = %e, "load group binding failed");
        ApiError::internal(trace_id)
    })?;
    guard_group_membership(
        &group,
        binding.as_ref().map(|(_, r)| r.as_str()),
        &ctx,
        trace_id,
    )?;
    let member_guard = sqlx::query(
        "SELECT u.gid AS user_gid, (SELECT COUNT(*) FROM group_members gm2 WHERE gm2.user_id = gm.user_id) AS member_count \
         FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ? AND gm.user_id = ?",
    )
    .bind(&id)
    .bind(&user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load target group member failed");
        ApiError::internal(trace_id)
    })?
    .ok_or_else(|| ApiError::not_found(trace_id))?;
    let user_gid: i64 = member_guard.try_get("user_gid").unwrap_or_default();
    let member_count: i64 = member_guard.try_get("member_count").unwrap_or_default();
    if user_gid == group.gid {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-STATE-001",
            "当前状态不允许",
            "不能移除用户的主组；请先调整用户主组后再移除",
        ));
    }
    if member_count <= 1 && user_gid < crate::posix_sync::PRIVATE_GID_MIN {
        return Err(ApiError::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-STATE-001",
            "当前状态不允许",
            "用户必须至少保留一个用户组",
        ));
    }
    let deleted = sqlx::query("DELETE FROM group_members WHERE group_id = ? AND user_id = ?")
        .bind(&id)
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete group member failed");
            ApiError::internal(trace_id)
        })?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found(trace_id));
    }
    let current = iso(Utc::now());
    sqlx::query("UPDATE groups SET version = version + 1, updated_at = ? WHERE id = ?")
        .bind(&current)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "bump group version failed");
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
            action: "group.member.remove",
            resource_type: "group",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"user_id": user_id}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write remove member audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit remove group member failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) = crate::posix_sync::sync_posix_groups(&state).await {
        tracing::error!(error = %e, "移除组成员后 POSIX 组同步失败");
    }
    let group = load_group(&state.pool, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "reload group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::internal(trace_id))?;
    Ok(Json(group_detail(&state.pool, &group).await.map_err(
        |e| {
            tracing::error!(error = %e, "build group detail failed");
            ApiError::internal(trace_id)
        },
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteGroupReq {
    pub confirm_name: String,
}

pub async fn delete_group(
    State(state): State<AppState>,
    Extension(req_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ctx: AuthContext,
    payload: Result<Json<DeleteGroupReq>, JsonRejection>,
) -> ApiResult<StatusCode> {
    let trace_id = &req_id.0;
    let Json(body) = payload.map_err(|_| {
        ApiError::bad_request(trace_id, "请求体不是合法 JSON、缺少必填字段或包含未知字段")
    })?;
    require_cap(&ctx, trace_id, "system.manage")?;
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "begin delete group failed");
        ApiError::internal(trace_id)
    })?;
    let group = load_group_tx(&mut tx, &id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load group failed");
            ApiError::internal(trace_id)
        })?
        .ok_or_else(|| ApiError::not_found(trace_id))?;
    if group.kind == "builtin" {
        return Err(ApiError::forbidden(
            trace_id,
            "LINAS-POLICY-FIXED",
            "内置组不可删除",
        ));
    }
    let binding = group_role_binding_tx(&mut tx, &id).await.map_err(|e| {
        tracing::error!(error = %e, "load group binding failed");
        ApiError::internal(trace_id)
    })?;
    guard_group_role_target(
        &state.pool,
        &group,
        binding.as_ref().map(|(_, role)| role.as_str()),
        &ctx,
        trace_id,
        "unbind",
    )
    .await?;
    if body.confirm_name != group.name {
        return Err(ApiError::field(
            trace_id,
            "confirm_name",
            "确认组名与目标组不一致",
        ));
    }
    if binding.is_some() {
        return Err(ApiError::conflict(
            trace_id,
            "组仍绑定系统角色，请先解除角色绑定",
        ));
    }
    let primary_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE gid = ?")
        .bind(group.gid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "check primary group users failed");
            ApiError::internal(trace_id)
        })?;
    if primary_users > 0 {
        return Err(ApiError::conflict(
            trace_id,
            "仍有用户以该组为主组，不能删除",
        ));
    }
    sqlx::query("DELETE FROM groups WHERE id = ? AND kind = 'custom'")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete group failed");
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
            action: "group.delete",
            resource_type: "group",
            resource_id: Some(&id),
            outcome: "success",
            reason: None,
            metadata: json!({"name": group.name, "gid": group.gid}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "write group delete audit failed");
        ApiError::internal(trace_id)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit delete group failed");
        ApiError::internal(trace_id)
    })?;
    drop(_guard);
    if let Err(e) =
        crate::posix_sync::delete_posix_group_identity(&state, &group.name, group.gid).await
    {
        tracing::error!(error = %e, "删除 OS 组失败");
    }
    if let Err(e) = crate::posix_sync::sync_posix_groups(&state).await {
        tracing::error!(error = %e, "删除组后 POSIX 组收敛失败");
    }
    Ok(StatusCode::NO_CONTENT)
}
