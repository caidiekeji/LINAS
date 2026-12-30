use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, clean_relative, get_setting, iso_now, new_id, priv_exec,
        priv_sync_webdav_bindings, priv_write_file, put_setting, require_cap, row_opt_str, row_str,
        valid_name,
    },
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn nf(trace: &str, what: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}

async fn dataset_mount(state: &AppState, dataset_id: &str, trace: &str) -> ApiResult<String> {
    let mount: Option<String> =
        sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
            .bind(dataset_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    mount.ok_or_else(|| nf(trace, "数据集"))
}

async fn share_acl_rows(state: &AppState, share_id: &str, trace: &str) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query("SELECT id, subject_type, subject_id, permission FROM share_acls WHERE share_id = ? ORDER BY created_at ASC")
        .bind(share_id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "subject_type": row_str(&r, "subject_type"), "subject_id": row_str(&r, "subject_id"), "permission": row_str(&r, "permission")})).collect())
}

async fn share_rows(state: &AppState, filter: Option<&str>, trace: &str) -> ApiResult<Vec<Value>> {
    let rows = if let Some(protocol) = filter {
        sqlx::query("SELECT s.id, s.name, s.protocol, s.dataset_id, s.subpath, s.comment, s.read_only, s.guest_ok, s.enabled, s.worm, s.created_at, s.updated_at, d.mount_path, d.pool_id, d.name AS dataset_name FROM shares s LEFT JOIN storage_datasets d ON d.id = s.dataset_id WHERE s.protocol = ? ORDER BY s.created_at ASC")
            .bind(protocol).fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    } else {
        sqlx::query("SELECT s.id, s.name, s.protocol, s.dataset_id, s.subpath, s.comment, s.read_only, s.guest_ok, s.enabled, s.worm, s.created_at, s.updated_at, d.mount_path, d.pool_id, d.name AS dataset_name FROM shares s LEFT JOIN storage_datasets d ON d.id = s.dataset_id ORDER BY s.created_at ASC")
            .fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    };
    let mut out = Vec::new();
    for row in rows {
        let id = row_str(&row, "id");
        let acls = share_acl_rows(state, &id, trace).await.unwrap_or_default();
        out.push(json!({
            "id": id, "name": row_str(&row, "name"), "protocol": row_str(&row, "protocol"), "dataset_id": row_str(&row, "dataset_id"),
            "dataset_name": row_opt_str(&row, "dataset_name"), "path": row_str(&row, "mount_path"), "subpath": row_str(&row, "subpath"),
            "comment": row_str(&row, "comment"), "read_only": row.try_get::<i64, _>("read_only").unwrap_or(0) != 0,
            "guest_ok": row.try_get::<i64, _>("guest_ok").unwrap_or(0) != 0, "enabled": row.try_get::<i64, _>("enabled").unwrap_or(0) != 0,
            "worm": row.try_get::<i64, _>("worm").unwrap_or(0) != 0, "acl": acls, "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at")
        }));
    }
    Ok(out)
}

pub async fn list_shares(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let filter = q
        .get("protocol")
        .map(String::as_str)
        .filter(|p| matches!(*p, "smb" | "nfs" | "webdav"));
    Ok(Json(
        json!({"items": share_rows(&state, filter, trace).await?}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareReq {
    pub name: String,
    pub protocol: String,
    pub dataset_id: String,
    #[serde(default)]
    pub subpath: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub guest_ok: bool,
    #[serde(default)]
    pub worm: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_true() -> bool {
    true
}

fn valid_share_name(name: &str) -> bool {
    valid_name(name, 64)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

async fn rollback_webdav_apply(
    state: &AppState,
    trace: &str,
    old_conf: Option<&str>,
    old_inc: Option<&str>,
    old_ht: Option<&str>,
) {
    let conf_path = "/etc/nginx/conf.d/linas-webdav.conf";
    let inc_path = "/etc/nginx/linas/webdav-backend-auth.inc";
    let ht_path = "/run/linas/webdav-htpasswd";
    if let Err(e) = priv_write_file(state, conf_path, old_conf.unwrap_or(""), 0o644, trace).await {
        tracing::error!(error = ?e, "rollback webdav nginx config failed");
    }
    if let Some(old) = old_inc {
        let _ = priv_write_file(state, inc_path, old, 0o600, trace).await;
    }
    if let Some(old) = old_ht {
        let _ = priv_write_file(state, ht_path, old, 0o600, trace).await;
    }
    if old_conf.is_none() {
        let _ = priv_exec(state, "rm", &["-f".into(), conf_path.into()], None, trace).await;
    }
    let _ = priv_exec(
        state,
        "systemctl",
        &["reload".into(), "nginx".into()],
        None,
        trace,
    )
    .await;
}
fn valid_protocol(p: &str) -> bool {
    matches!(p, "smb" | "nfs" | "webdav")
}

pub async fn create_share(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ShareReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    if !valid_share_name(&body.name) {
        return Err(ApiError::field(
            trace,
            "name",
            "共享名仅允许字母、数字、_、-、.，最长 64 字符",
        ));
    }
    if !valid_protocol(&body.protocol) {
        return Err(ApiError::field(
            trace,
            "protocol",
            "protocol 仅支持 smb、nfs、webdav（不提供 FTP）",
        ));
    }
    if body.protocol != "smb" && body.guest_ok {
        return Err(ApiError::field(
            trace,
            "guest_ok",
            "仅 SMB 协议支持来宾访问",
        ));
    }
    if body.guest_ok && !body.read_only {
        return Err(ApiError::field(trace, "guest_ok", "来宾共享必须为只读"));
    }
    if body.worm && !matches!(body.protocol.as_str(), "smb" | "nfs") {
        return Err(ApiError::field(
            trace,
            "worm",
            "WORM 共享目前仅支持 SMB/NFS 只读协议；写入需通过 LINAS 文件 API 一次性上传，避免协议层绕过不可变保护",
        ));
    }
    let read_only = body.read_only || body.worm;
    let mount = dataset_mount(&state, &body.dataset_id, trace).await?;
    let subpath =
        clean_relative(&body.subpath).map_err(|e| ApiError::field(trace, "subpath", e))?;
    let target = Path::new(&mount).join(&subpath);
    if !target.is_dir() {
        return Err(ApiError::field(
            trace,
            "subpath",
            "共享目录不存在或不是目录",
        ));
    }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM shares WHERE name = ?")
        .bind(&body.name)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "共享名已存在"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, worm, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.protocol).bind(&body.dataset_id).bind(&subpath).bind(&body.comment.trim()).bind(if read_only { 1 } else { 0 }).bind(if body.guest_ok { 1 } else { 0 }).bind(if body.worm { 1 } else { 0 }).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert share failed"); internal(trace) })?;
    if let Err(error) = apply_protocol(&state, &body.protocol, trace).await {
        sqlx::query("DELETE FROM shares WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await
            .ok();
        return Err(error);
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.create",
        "share",
        Some(&id),
        json!({"name": body.name, "protocol": body.protocol, "dataset_id": body.dataset_id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name, "protocol": body.protocol})),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareUpdateReq {
    pub comment: Option<String>,
    pub read_only: Option<bool>,
    pub guest_ok: Option<bool>,
    pub enabled: Option<bool>,
    pub subpath: Option<String>,
    /// 仅用于拒绝事后修改；WORM 只能在创建时开启。
    pub worm: Option<bool>,
}

pub async fn update_share(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ShareUpdateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    let row = sqlx::query("SELECT protocol, dataset_id, subpath, comment, read_only, guest_ok, worm, enabled FROM shares WHERE id = ?").bind(&id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "共享"))?;
    let protocol = row_str(&row, "protocol");
    let dataset_id = row_str(&row, "dataset_id");
    let mut subpath = row_str(&row, "subpath");
    let mut comment = row_str(&row, "comment");
    let mut read_only = row.try_get::<i64, _>("read_only").unwrap_or(0) != 0;
    let mut guest_ok = row.try_get::<i64, _>("guest_ok").unwrap_or(0) != 0;
    let mut enabled = row.try_get::<i64, _>("enabled").unwrap_or(1) != 0;
    let worm = row.try_get::<i64, _>("worm").unwrap_or(0) != 0;
    if let Some(v) = body.worm {
        if v != worm {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-WORM-IMMUTABLE-CONFIG",
                "WORM 配置不可变更",
                "WORM 只能在创建共享文件夹时开启，事后无法开启或关闭",
            ));
        }
    }
    if worm {
        if let Some(v) = body.enabled {
            if !v {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-WORM-IMMUTABLE-CONFIG",
                    "WORM 配置不可变更",
                    "WORM 共享不允许禁用，防止通过关闭保护绕过",
                ));
            }
        }
    }
    if let Some(v) = body.subpath {
        subpath = clean_relative(&v).map_err(|e| ApiError::field(trace, "subpath", e))?;
        let mount = dataset_mount(&state, &dataset_id, trace).await?;
        if !Path::new(&mount).join(&subpath).is_dir() {
            return Err(ApiError::field(trace, "subpath", "共享目录不存在"));
        }
    }
    if let Some(v) = body.comment {
        comment = v.trim().to_string();
    }
    if let Some(v) = body.read_only {
        read_only = v;
    }
    if let Some(v) = body.guest_ok {
        guest_ok = v;
    }
    if let Some(v) = body.enabled {
        enabled = v;
    }
    if worm {
        read_only = true;
        guest_ok = false;
    }
    if protocol != "smb" && guest_ok {
        return Err(ApiError::field(
            trace,
            "guest_ok",
            "仅 SMB 协议支持来宾访问",
        ));
    }
    if guest_ok && !read_only {
        return Err(ApiError::field(trace, "guest_ok", "来宾共享必须为只读"));
    }
    let now = iso_now();
    sqlx::query("UPDATE shares SET subpath = ?, comment = ?, read_only = ?, guest_ok = ?, enabled = ?, updated_at = ? WHERE id = ?")
        .bind(&subpath).bind(&comment).bind(if read_only { 1 } else { 0 }).bind(if guest_ok { 1 } else { 0 }).bind(if enabled { 1 } else { 0 }).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.update",
        "share",
        Some(&id),
        json!({"enabled": enabled}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_share(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    let row = sqlx::query("SELECT protocol, worm FROM shares WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let row = row.ok_or_else(|| nf(trace, "共享"))?;
    let protocol = row_str(&row, "protocol");
    // WORM 共享的不可变配置禁止删除，防止通过移除共享绕过保留策略。
    if row.try_get::<i64, _>("worm").unwrap_or(0) != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE-CONFIG",
            "WORM 共享不可变",
            "启用了 WORM 的共享不能删除",
        ));
    }
    sqlx::query("DELETE FROM share_acls WHERE share_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    sqlx::query("DELETE FROM shares WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.delete",
        "share",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclReq {
    pub subject_type: String,
    pub subject_id: String,
    pub permission: String,
}

pub async fn add_acl(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AclReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    if !matches!(body.subject_type.as_str(), "user" | "group" | "host") {
        return Err(ApiError::field(
            trace,
            "subject_type",
            "subject_type 允许 user、group、host",
        ));
    }
    if !matches!(body.permission.as_str(), "ro" | "rw") {
        return Err(ApiError::field(
            trace,
            "permission",
            "permission 允许 ro、rw",
        ));
    }
    if body.subject_id.trim().is_empty() || body.subject_id.len() > 253 {
        return Err(ApiError::field(trace, "subject_id", "subject_id 不合法"));
    }
    if body.subject_type == "host" {
        let valid_host = body.subject_id == "*"
            || body
                .subject_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '/' | '_'));
        if !valid_host {
            return Err(ApiError::field(
                trace,
                "subject_id",
                "host 类型仅允许 IP、CIDR 或主机名（不含空格与配置控制字符）",
            ));
        }
    }
    let protocol: Option<String> = sqlx::query_scalar("SELECT protocol FROM shares WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let protocol = protocol.ok_or_else(|| nf(trace, "共享"))?;
    let exists: Option<String> = sqlx::query_scalar(
        "SELECT id FROM share_acls WHERE share_id = ? AND subject_type = ? AND subject_id = ?",
    )
    .bind(&id)
    .bind(&body.subject_type)
    .bind(&body.subject_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "该授权对象已存在权限规则"));
    }
    let acl_id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO share_acls (id, share_id, subject_type, subject_id, permission, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&acl_id).bind(&id).bind(&body.subject_type).bind(&body.subject_id).bind(&body.permission).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(&state, &headers, &ctx, "shares.acl.add", "share", Some(&id), json!({"subject_type": body.subject_type, "subject_id": body.subject_id, "permission": body.permission})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": acl_id, "subject_type": body.subject_type, "subject_id": body.subject_id, "permission": body.permission}),
        ),
    ))
}

pub async fn delete_acl(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((share_id, acl_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    let protocol: Option<String> = sqlx::query_scalar("SELECT protocol FROM shares WHERE id = ?")
        .bind(&share_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let protocol = protocol.ok_or_else(|| nf(trace, "共享"))?;
    let res = sqlx::query("DELETE FROM share_acls WHERE id = ? AND share_id = ?")
        .bind(&acl_id)
        .bind(&share_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "ACL"));
    }
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.acl.delete",
        "share",
        Some(&share_id),
        json!({"acl_id": acl_id}),
    )
    .await;
    Ok(Json(json!({"deleted": true})))
}

fn safe_conf_value(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\0' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn samba_share_block(
    name: &str,
    path: &str,
    comment: &str,
    read_only: bool,
    guest_ok: bool,
    acls: &[(String, String, String)],
) -> String {
    let mut block = format!(
        "\n[{}]\n   path = {}\n   comment = {}\n   browseable = yes\n   read only = {}\n   guest ok = {}\n   create mask = 0660\n   directory mask = 0770\n   follow symlinks = no\n",
        safe_conf_value(name),
        safe_conf_value(path),
        safe_conf_value(comment),
        if read_only { "yes" } else { "no" },
        if guest_ok { "yes" } else { "no" }
    );
    let mut users: Vec<String> = acls
        .iter()
        .filter(|(t, _, _)| t == "user")
        .map(|(_, s, _)| safe_conf_value(s))
        .collect();
    for (t, s, _) in acls {
        if t == "group" {
            let g = format!("@{}", safe_conf_value(s));
            if !users.contains(&g) {
                users.push(g);
            }
        }
    }
    if !users.is_empty() {
        block.push_str(&format!("   valid users = {}\n", users.join(" ")));
    }
    let read_list: Vec<String> = acls
        .iter()
        .filter(|(_, _, p)| p == "ro")
        .map(|(t, s, _)| {
            if t == "group" {
                format!("@{}", safe_conf_value(s))
            } else if t == "user" {
                safe_conf_value(s)
            } else {
                String::new()
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    let write_list: Vec<String> = acls
        .iter()
        .filter(|(_, _, p)| p == "rw")
        .map(|(t, s, _)| {
            if t == "group" {
                format!("@{}", safe_conf_value(s))
            } else if t == "user" {
                safe_conf_value(s)
            } else {
                String::new()
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    if !write_list.is_empty() {
        block.push_str(&format!(
            "   write list = {}\n   read list = {} {}\n",
            write_list.join(" "),
            read_list.join(" "),
            write_list.join(" ")
        ));
    } else if !read_list.is_empty() {
        block.push_str(&format!("   read list = {}\n", read_list.join(" ")));
    }
    block
}

async fn resolve_acl_names(
    state: &AppState,
    acls: &[(String, String, String)],
) -> Vec<(String, String, String)> {
    let mut out = Vec::with_capacity(acls.len());
    for (kind, subject, permission) in acls {
        let resolved = if kind == "user" {
            sqlx::query_scalar::<_, String>(
                "SELECT username FROM users WHERE id = ? OR username = ? LIMIT 1",
            )
            .bind(subject)
            .bind(subject)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None)
        } else if kind == "group" {
            sqlx::query_scalar::<_, String>(
                "SELECT name FROM groups WHERE id = ? OR name = ? LIMIT 1",
            )
            .bind(subject)
            .bind(subject)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None)
        } else {
            Some(subject.clone())
        };
        if let Some(name) = resolved {
            if !name.is_empty() {
                out.push((kind.clone(), name, permission.clone()));
            }
        }
    }
    out
}

async fn apply_fs_acls(
    state: &AppState,
    path: &str,
    acls: &[(String, String, String)],
    trace: &str,
) -> ApiResult<()> {
    if acls.is_empty() {
        return Ok(());
    }
    let is_dir = Path::new(path).is_dir();
    if !is_dir {
        return Err(ApiError::field(
            trace,
            "path",
            "共享 ACL 目标目录不存在，无法应用文件系统 ACL",
        ));
    }
    let ds_row = sqlx::query(
        "SELECT p.name AS pool_name, d.name AS ds_name FROM storage_datasets d \
         LEFT JOIN storage_pools p ON (p.id = d.pool_id OR p.name = d.pool_id) \
         WHERE COALESCE(p.fs_type, 'zfs') = 'zfs' \
           AND (d.mount_path = ? OR substr(?, 1, length(d.mount_path) + 1) = d.mount_path || '/') \
         ORDER BY length(d.mount_path) DESC LIMIT 1",
    )
    .bind(path)
    .bind(path)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "查询共享对应 ZFS 数据集失败");
        ApiError::internal(trace)
    })?;
    let smb_windows_acl = protocol_cfg(state, "smb").await["windows_acl"]
        .as_bool()
        .unwrap_or(false);
    let acltype_flag = if smb_windows_acl { "nfsv4" } else { "posix" };
    if let Some(row) = ds_row {
        let zfs_target = format!(
            "{}/{}",
            row_str(&row, "pool_name"),
            row_str(&row, "ds_name")
        );
        let zset = priv_exec(
            state,
            "zfs",
            &[
                "set".into(),
                format!("acltype={acltype_flag},aclmode=passthrough,aclinherit=passthrough"),
                zfs_target,
            ],
            None,
            trace,
        )
        .await?;
        if !zset.ok {
            return Err(crate::nas_common::bad_cmd_error(
                trace,
                "启用数据集 ACL",
                &zset,
            ));
        }
    }
    if smb_windows_acl {
        // Windows ACL 由 SMB acl_xattr 映射到 ZFS nfsv4 ACL；POSIX setfacl 不能写入 nfsv4 ACL，跳过。
        return Ok(());
    }

    // 守护进程以 linas 身份运行，默认 ACL 保证 Web/WebDAV 后端可持续访问 SMB 用户创建的文件。
    let mut specs = vec![
        "u:linas:rwx".to_string(),
        "m::rwx".to_string(),
        "d:u:linas:rwx".to_string(),
        "d:m::rwx".to_string(),
    ];
    for (kind, subject, permission) in acls {
        let flag = match kind.as_str() {
            "user" => "u",
            "group" => "g",
            _ => continue,
        };
        if subject.is_empty() {
            continue;
        }
        let rights = if permission == "rw" { "rwx" } else { "r-x" };
        specs.push(format!("{flag}:{subject}:{rights}"));
        specs.push(format!("d:{flag}:{subject}:{rights}"));
    }
    let mut args = Vec::with_capacity(specs.len() * 2 + 1);
    for spec in &specs {
        args.push("-m".into());
        args.push(spec.clone());
    }
    args.push(path.to_string());
    let acl_out = priv_exec(state, "setfacl", &args, None, trace).await?;
    if !acl_out.ok {
        return Err(crate::nas_common::bad_cmd_error(
            trace,
            "应用共享文件系统 ACL",
            &acl_out,
        ));
    }
    Ok(())
}

async fn protocol_cfg(state: &AppState, key: &str) -> Value {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value_json FROM protocol_settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    raw.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| match key {
        "smb" => json!({"enabled": true, "signing": "mandatory", "encryption": false, "multichannel": true, "time_machine": false, "network_discovery": true, "shadow_copy": true, "windows_acl": false, "recycle_bin": false}),
        "nfs" => json!({"enabled": false, "nfsv4_1": true, "nfsv4_2": true, "nfsv3": false, "allowed_cidrs": [], "pseudo_root": "/mnt"}),
        "webdav" => json!({"enabled": true, "request_body_limit_bytes": 21474836480i64, "read_only": false, "idle_timeout_seconds": 3600}),
        _ => json!({}),
    })
}

async fn restore_locked_datasets(state: &AppState) -> HashSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT dataset_id FROM backup_restore_jobs WHERE status = 'running'",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect()
}

fn share_restore_locked(locked: &HashSet<String>, share: &Value) -> bool {
    share
        .get("dataset_id")
        .and_then(Value::as_str)
        .is_some_and(|id| locked.contains(id))
}

fn read_only_acls(acls: &[(String, String, String)]) -> Vec<(String, String, String)> {
    acls.iter()
        .map(|(t, s, _)| (t.clone(), s.clone(), "ro".to_string()))
        .collect()
}

async fn apply_protocol(state: &AppState, protocol: &str, trace: &str) -> ApiResult<()> {
    let restore_locked = restore_locked_datasets(state).await;
    match protocol {
        "smb" => {
            let shares = share_rows(state, Some("smb"), trace).await?;
            let cfg = protocol_cfg(state, "smb").await;
            let enabled = cfg["enabled"].as_bool().unwrap_or(true);
            let signing = match cfg["signing"].as_str().unwrap_or("mandatory") {
                "auto" => "auto",
                "disabled" => "no",
                _ => "mandatory",
            };
            let encrypt = if cfg["encryption"].as_bool().unwrap_or(false) {
                "required"
            } else {
                "default"
            };
            let multi = if cfg["multichannel"].as_bool().unwrap_or(true) {
                "yes"
            } else {
                "no"
            };
            let discovery = if cfg["network_discovery"].as_bool().unwrap_or(true) {
                "   disable netbios = no\n"
            } else {
                "   disable netbios = yes\n"
            };
            let tm = if cfg["time_machine"].as_bool().unwrap_or(false) {
                "   fruit:time machine = yes\n   fruit:model = MacSamba\n"
            } else {
                ""
            };
            let base_global = "# Managed by LINAS. Do not edit.\n[global]\n   workgroup = LINAS\n   server string = LINAS NAS\n   security = user\n   map to guest = never\n   load printers = no\n   printing = bsd\n   disable spoolss = yes\n   server min protocol = SMB2_10\n   server role = standalone server\n   passdb backend = tdbsam:/var/lib/linas-samba/private/passdb.tdb\n   private dir = /var/lib/linas-samba/private\n   state directory = /var/lib/linas-samba/state\n   cache directory = /var/lib/linas-samba/cache\n   lock directory = /var/lib/linas-samba/lock\n   usershare max shares = 0\n   log file = /var/log/samba/log.%m\n   max log size = 1000\n";
            // 全局层仅放可选中性 VFS（快照浏览/回收站）；acl_xattr 由 Samba 在 Windows ACL 开启时按共享自动应用。
            let mut global_vfs: Vec<&str> = Vec::new();
            if cfg["time_machine"].as_bool().unwrap_or(false) {
                global_vfs.push("fruit");
                global_vfs.push("streams_xattr");
            }
            if cfg["shadow_copy"].as_bool().unwrap_or(true) {
                global_vfs.push("shadow_copy2");
            }
            if cfg["recycle_bin"].as_bool().unwrap_or(false) {
                global_vfs.push("recycle");
            }
            let vfs_line = if global_vfs.is_empty() {
                String::new()
            } else {
                format!("   vfs objects = {}\n", global_vfs.join(" "))
            };
            let mut config = format!(
                "# Managed by LINAS. Do not edit.\n[global]\n   server signing = {signing}\n   smb encrypt = {encrypt}\n   server multi channel support = {multi}\n{discovery}{tm}{vfs_line}   ea support = yes\n   store dos attributes = yes\n   map archive = no\n   shadow:snapdir = .zfs/snapshot\n   shadow:format = %Y-%m-%d_%H-%M-%S\n   shadow:localtime = yes\n   shadow:sort = desc\n   recycle:repository = .linas-recycle\n   recycle:keeptree = yes\n   recycle:versions = yes\n   recycle:touch = yes\n   recycle:exclude = *.tmp\n   recycle:maxsize = 10485760\n"
            );
            for share in &shares {
                if !enabled || !share["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                let name = share["name"].as_str().unwrap_or("");
                let path = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() {
                    path.to_string()
                } else {
                    format!("{}/{}", path.trim_end_matches('/'), sub)
                };
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows
                    .into_iter()
                    .map(|r| {
                        (
                            row_str(&r, "subject_type"),
                            row_str(&r, "subject_id"),
                            row_str(&r, "permission"),
                        )
                    })
                    .collect();
                let acls = resolve_acl_names(state, &raw_acls).await;
                // 默认拒绝：未配置任何用户/组 ACL（且非只读来宾共享）的共享不生成 Samba 配置。
                let guest_ok = share["guest_ok"].as_bool().unwrap_or(false);
                let has_user_acl = acls.iter().any(|(t, _, _)| t == "user" || t == "group");
                if !has_user_acl && !guest_ok {
                    continue;
                }
                if cfg["windows_acl"].as_bool().unwrap_or(false) {
                    if let Some(ds_row) = sqlx::query("SELECT p.name AS pool_name, d.name AS ds_name FROM storage_datasets d JOIN storage_pools p ON (p.id = d.pool_id OR p.name = d.pool_id) WHERE d.mount_path = ? LIMIT 1").bind(&full).fetch_optional(&state.pool).await.ok().flatten() {
                        let target = format!("{}/{}", row_str(&ds_row, "pool_name"), row_str(&ds_row, "ds_name"));
                        let out = priv_exec(state, "zfs", &["set".into(), "aclinherit=passthrough,acltype=nfsv4,aclmode=passthrough".into(), target.clone()], None, trace).await?;
                        if !out.ok {
                            return Err(crate::nas_common::bad_cmd_error(trace, "启用 Windows ACL 需要 NFSv4 ACL", &out));
                        }
                    }
                } else {
                    apply_fs_acls(state, &full, &acls, trace).await?;
                }
                let is_worm = share["worm"].as_bool().unwrap_or(false);
                let restore_ro = share_restore_locked(&restore_locked, share);
                let ro = share["read_only"].as_bool().unwrap_or(false) || is_worm || restore_ro;
                if restore_ro {
                    apply_fs_acls(state, &full, &read_only_acls(&acls), trace).await?;
                }
                let mut block = samba_share_block(
                    name,
                    &full,
                    share["comment"].as_str().unwrap_or(""),
                    ro,
                    guest_ok && !is_worm,
                    &acls,
                );
                if cfg["windows_acl"].as_bool().unwrap_or(false) {
                    let mut share_vfs = vec!["acl_xattr"];
                    if cfg["time_machine"].as_bool().unwrap_or(false) {
                        share_vfs.push("fruit");
                        share_vfs.push("streams_xattr");
                    }
                    if cfg["shadow_copy"].as_bool().unwrap_or(true) {
                        share_vfs.push("shadow_copy2");
                    }
                    if cfg["recycle_bin"].as_bool().unwrap_or(false) {
                        share_vfs.push("recycle");
                    }
                    block.push_str(&format!("   vfs objects = {}\n", share_vfs.join(" ")));
                }
                config.push_str(&block);
            }
            let _ = priv_exec(
                state,
                "mkdir",
                &["-p".into(), "/run/linas/render".into()],
                None,
                trace,
            )
            .await;
            let staged = "/run/linas/render/linas-smb-full.conf";
            priv_write_file(
                state,
                staged,
                &format!("{base_global}\n{config}"),
                0o644,
                trace,
            )
            .await?;
            let check = priv_exec(
                state,
                "testparm",
                &["-s".into(), staged.into()],
                None,
                trace,
            )
            .await?;
            if !check.ok {
                let _ = priv_exec(state, "rm", &["-f".into(), staged.into()], None, trace).await;
                return Err(crate::nas_common::bad_cmd_error(
                    trace,
                    "校验 Samba 配置",
                    &check,
                ));
            }
            priv_write_file(state, "/etc/samba/linas/linas.conf", &config, 0o644, trace).await?;
            let _ = priv_exec(state, "rm", &["-f".into(), staged.into()], None, trace).await;
            let enabled_count = if enabled {
                shares
                    .iter()
                    .filter(|s| s["enabled"].as_bool().unwrap_or(false))
                    .count()
            } else {
                0
            };
            if enabled_count > 0 {
                let units: Vec<String> = if discovery.is_empty() {
                    vec![
                        "enable".into(),
                        "--now".into(),
                        "smbd".into(),
                        "nmbd".into(),
                    ]
                } else {
                    vec!["enable".into(), "--now".into(), "smbd".into()]
                };
                let _ = priv_exec(state, "systemctl", &units, None, trace).await;
                let _ = priv_exec(
                    state,
                    "smbcontrol",
                    &["all".into(), "reload-config".into()],
                    None,
                    trace,
                )
                .await;
            } else {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &[
                        "disable".into(),
                        "--now".into(),
                        "smbd".into(),
                        "nmbd".into(),
                    ],
                    None,
                    trace,
                )
                .await;
            }
            Ok(())
        }
        "nfs" => {
            let shares = share_rows(state, Some("nfs"), trace).await?;
            let cfg = protocol_cfg(state, "nfs").await;
            let enabled = cfg["enabled"].as_bool().unwrap_or(true);
            if cfg["nfsv4_1"].as_bool().unwrap_or(true) != true {
                return Err(ApiError::field(trace, "nfsv4_1", "NFSv4.1 必须保持启用"));
            }
            let allowed_cidrs: Vec<String> = cfg["allowed_cidrs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            let v3 = cfg["nfsv3"].as_bool().unwrap_or(false);
            let pseudo_root = cfg["pseudo_root"].as_str().unwrap_or("/mnt");
            let mut config = String::from("# Managed by LINAS. Do not edit.\n");
            for share in &shares {
                if !enabled || !share["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                let path = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() {
                    path.to_string()
                } else {
                    format!("{}/{}", path.trim_end_matches('/'), sub)
                };
                let mut hasher = Sha256::new();
                hasher.update(share["id"].as_str().unwrap_or("").as_bytes());
                let digest = hasher.finalize();
                let fsid = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
                    % 1_000_000
                    + 100_000;
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let acls: Vec<(String, String, String)> = acl_rows
                    .into_iter()
                    .map(|r| {
                        (
                            row_str(&r, "subject_type"),
                            row_str(&r, "subject_id"),
                            row_str(&r, "permission"),
                        )
                    })
                    .collect();
                let mut hosts: Vec<String> = acls
                    .iter()
                    .filter(|(t, _, _)| t == "host")
                    .map(|(_, h, _)| safe_conf_value(h))
                    .collect();
                if !allowed_cidrs.is_empty() {
                    hosts.retain(|h| allowed_cidrs.iter().any(|c| c == h));
                }
                let write_hosts: Vec<String> = acls
                    .iter()
                    .filter(|(t, _, p)| t == "host" && p == "rw")
                    .map(|(_, h, _)| safe_conf_value(h))
                    .collect();
                let nfs_worm = share["worm"].as_bool().unwrap_or(false);
                let restore_ro = share_restore_locked(&restore_locked, share);
                let share_ro =
                    share["read_only"].as_bool().unwrap_or(false) || nfs_worm || restore_ro;
                // 默认拒绝：未配置 host ACL 的 NFS 共享不导出，绝不回退为 * 全网开放。
                if hosts.is_empty() {
                    continue;
                }
                let mut entries: Vec<(String, String)> = Vec::new();
                for h in hosts {
                    let mode = if share_ro || !write_hosts.contains(&h) {
                        "ro"
                    } else {
                        "rw"
                    };
                    entries.push((mode.to_string(), h));
                }
                for (mode, host) in entries {
                    config.push_str(&format!(
                        "\"{}\" {}({},sync,no_subtree_check,root_squash,fsid={})\n",
                        safe_conf_value(&full),
                        host,
                        mode,
                        fsid
                    ));
                }
            }
            if enabled {
                let root: Vec<String> = shares
                    .iter()
                    .filter(|s| s["enabled"].as_bool().unwrap_or(false))
                    .flat_map(|s| s["acl"].as_array().cloned().unwrap_or_default())
                    .filter(|a| a["subject_type"] == "host")
                    .filter_map(|a| {
                        let h = a["subject_id"].as_str()?.to_string();
                        if !allowed_cidrs.is_empty() && !allowed_cidrs.iter().any(|c| c == &h) {
                            None
                        } else {
                            Some(h)
                        }
                    })
                    .collect();
                for host in root {
                    config.push_str(&format!(
                        "\"{}\" {}(ro,sync,fsid=0,crossmnt,no_subtree_check,root_squash)\n",
                        safe_conf_value(pseudo_root),
                        safe_conf_value(&host)
                    ));
                }
            }
            let old_exports = tokio::fs::read_to_string("/etc/exports.d/linas.exports")
                .await
                .unwrap_or_default();
            let old_nfs_conf = tokio::fs::read_to_string("/etc/nfs.conf.d/90-linas.conf")
                .await
                .ok();
            priv_write_file(state, "/etc/exports.d/linas.exports", &config, 0o644, trace).await?;
            let v42 = cfg["nfsv4_2"].as_bool().unwrap_or(true);
            let nfs_conf = format!(
                "# Managed by LINAS\n[nfsd]\nvers3={}\nvers4=yes\nvers4.1=y\nvers4.2={}\n[exportd]\n",
                if v3 { "y" } else { "n" },
                if v42 { "y" } else { "n" }
            );
            let _ = priv_write_file(
                state,
                "/etc/nfs.conf.d/90-linas.conf",
                &nfs_conf,
                0o644,
                trace,
            )
            .await;
            let enabled_count = if enabled {
                shares
                    .iter()
                    .filter(|s| s["enabled"].as_bool().unwrap_or(false))
                    .count()
            } else {
                0
            };
            if enabled_count > 0 {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["enable".into(), "--now".into(), "nfs-server".into()],
                    None,
                    trace,
                )
                .await;
                let out = priv_exec(state, "exportfs", &["-ra".into()], None, trace).await?;
                if !out.ok {
                    let _ = priv_write_file(
                        state,
                        "/etc/exports.d/linas.exports",
                        &old_exports,
                        0o644,
                        trace,
                    )
                    .await;
                    if let Some(old) = old_nfs_conf {
                        let _ = priv_write_file(
                            state,
                            "/etc/nfs.conf.d/90-linas.conf",
                            &old,
                            0o644,
                            trace,
                        )
                        .await;
                    }
                    let _ = priv_exec(state, "exportfs", &["-ra".into()], None, trace).await;
                    return Err(crate::nas_common::bad_cmd_error(
                        trace,
                        "重载 NFS 导出",
                        &out,
                    ));
                }
            } else {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["disable".into(), "--now".into(), "nfs-server".into()],
                    None,
                    trace,
                )
                .await;
                let _ = priv_exec(state, "exportfs", &["-ua".into()], None, trace).await;
            }
            Ok(())
        }
        "webdav" => {
            let shares = share_rows(state, Some("webdav"), trace).await?;
            let cfg = protocol_cfg(state, "webdav").await;
            let enabled = cfg["enabled"].as_bool().unwrap_or(true);
            let body_limit = cfg["request_body_limit_bytes"]
                .as_i64()
                .unwrap_or(21474836480)
                .clamp(1048576, 21474836480);
            let read_only = cfg["read_only"].as_bool().unwrap_or(false);
            let idle = cfg["idle_timeout_seconds"]
                .as_i64()
                .unwrap_or(3600)
                .clamp(60, 86400);
            let mut bindings: Vec<(String, String, bool)> = Vec::new();
            for share in &shares {
                if !enabled || !share["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() {
                    base.trim_end_matches('/').to_string()
                } else {
                    format!("{}/{}", base.trim_end_matches('/'), sub.trim_matches('/'))
                };
                if !valid_share_name(name) || !Path::new(&full).is_dir() {
                    continue;
                }
                let acl_count: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM share_acls WHERE share_id = ?")
                        .bind(share["id"].as_str().unwrap_or(""))
                        .fetch_one(&state.pool)
                        .await
                        .map_err(|_| internal(trace))?;
                if acl_count == 0 {
                    continue;
                }
                let share_ro = read_only
                    || share["read_only"].as_bool().unwrap_or(false)
                    || share["worm"].as_bool().unwrap_or(false)
                    || share_restore_locked(&restore_locked, share);
                bindings.push((name.to_string(), full, share_ro));
            }
            let any_enabled = bindings.len();

            // 后端密钥持久化在 system_settings 中用 MasterKey 封存，避免每次 apply 重启后端或口令泄露。
            let secret: String = match get_setting(&state.pool, "webdav.backend_secret")
                .await
                .and_then(|v| v.get("sealed").and_then(Value::as_str).map(str::to_string))
                .and_then(|sealed| state.master_key.open(&sealed).ok())
                .and_then(|raw| String::from_utf8(raw).ok())
                .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
            {
                Some(existing) => existing,
                None => {
                    let mut raw = [0u8; 32];
                    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
                    let hex = data_encoding::HEXLOWER.encode(&raw);
                    let sealed = state.master_key.seal(hex.as_bytes()).map_err(|e| {
                        tracing::error!(error = %e, "seal webdav backend secret failed");
                        internal(trace)
                    })?;
                    put_setting(
                        &state.pool,
                        "webdav.backend_secret",
                        &json!({"sealed": sealed}),
                        "system",
                    )
                    .await
                    .map_err(|_| internal(trace))?;
                    hex
                }
            };
            let sha1_digest = sha1::Sha1::digest(secret.as_bytes());
            let htpasswd = format!(
                "linas:{{SHA}}{}\n",
                base64::engine::general_purpose::STANDARD.encode(sha1_digest)
            );
            let basic_b64 =
                base64::engine::general_purpose::STANDARD.encode(format!("linas:{secret}"));
            let auth_inc = format!("proxy_set_header Authorization \"Basic {basic_b64}\";\n");

            let methods = if read_only {
                "    limit_except GET HEAD OPTIONS PROPFIND { deny all; }\n"
            } else {
                ""
            };
            let config = if enabled && any_enabled > 0 {
                format!(
                    "# Managed by LINAS. Do not edit.\nlocation ^~ /webdav/ {{\n    auth_request /_linas_webdav_auth;\n    auth_request_set $linas_user $upstream_http_x_linas_user;\n    auth_request_set $linas_wd_destination $upstream_http_x_linas_destination;\n    proxy_pass http://127.0.0.1:8098/;\n    proxy_set_header X-Linas-User $linas_user;\n    include /etc/nginx/linas/webdav-backend-auth.inc;\n    proxy_set_header Destination $linas_wd_destination;\n    proxy_http_version 1.1;\n    proxy_request_buffering off;\n    proxy_buffering off;\n    proxy_read_timeout {idle}s;\n    proxy_send_timeout {idle}s;\n    proxy_connect_timeout 10s;\n    client_max_body_size {body_limit};\n    dav_methods off;\n{methods}}}\nlocation = /_linas_webdav_auth {{\n    internal;\n    proxy_pass http://127.0.0.1:8443/api/v1/webdav/auth;\n    proxy_pass_request_body off;\n    proxy_pass_request_headers on;\n    proxy_set_header Content-Length \"\";\n    proxy_set_header X-Original-URI $request_uri;\n    proxy_set_header X-Original-Method $request_method;\n    proxy_set_header Destination $http_destination;\n    proxy_set_header Authorization $http_authorization;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $remote_addr;\n    proxy_set_header X-Forwarded-Proto https;\n    proxy_connect_timeout 5s;\n    proxy_read_timeout 15s;\n}}\n"
                )
            } else {
                String::new()
            };

            // 先同步 bind 视图（失败则不碰 nginx 配置）；再事务写入配置并以快照回滚。
            priv_sync_webdav_bindings(state, &bindings, trace).await?;
            let conf_path = "/etc/nginx/conf.d/linas-webdav.conf";
            let inc_path = "/etc/nginx/linas/webdav-backend-auth.inc";
            let ht_path = "/run/linas/webdav-htpasswd";
            let old_conf = tokio::fs::read_to_string(conf_path).await.ok();
            let old_inc = tokio::fs::read_to_string(inc_path).await.ok();
            let old_ht = tokio::fs::read_to_string(ht_path).await.ok();

            let mkdir_inc = priv_exec(
                state,
                "mkdir",
                &["-p".into(), "/etc/nginx/linas".into()],
                None,
                trace,
            )
            .await?;
            if !mkdir_inc.ok {
                return Err(crate::nas_common::bad_cmd_error(
                    trace,
                    "创建 Nginx 包含目录",
                    &mkdir_inc,
                ));
            }
            priv_write_file(state, ht_path, &htpasswd, 0o600, trace).await?;
            priv_write_file(state, inc_path, &auth_inc, 0o600, trace).await?;
            priv_write_file(state, conf_path, &config, 0o644, trace).await?;
            let test = priv_exec(state, "nginx", &["-t".into()], None, trace).await?;
            if !test.ok {
                let err = crate::nas_common::bad_cmd_error(trace, "校验 Nginx 配置", &test);
                rollback_webdav_apply(
                    state,
                    trace,
                    old_conf.as_deref(),
                    old_inc.as_deref(),
                    old_ht.as_deref(),
                )
                .await;
                return Err(err);
            }

            let svc_args: Vec<String> = if enabled && any_enabled > 0 {
                vec![
                    "enable".into(),
                    "--now".into(),
                    "linas-webdav.service".into(),
                ]
            } else {
                vec![
                    "disable".into(),
                    "--now".into(),
                    "linas-webdav.service".into(),
                ]
            };
            let svc = priv_exec(state, "systemctl", &svc_args, None, trace).await?;
            if !svc.ok {
                let err =
                    crate::nas_common::bad_cmd_error(trace, "切换 linas-webdav 服务状态", &svc);
                rollback_webdav_apply(
                    state,
                    trace,
                    old_conf.as_deref(),
                    old_inc.as_deref(),
                    old_ht.as_deref(),
                )
                .await;
                return Err(err);
            }
            if enabled && any_enabled > 0 {
                let restart = priv_exec(
                    state,
                    "systemctl",
                    &["restart".into(), "linas-webdav.service".into()],
                    None,
                    trace,
                )
                .await?;
                if !restart.ok {
                    let err =
                        crate::nas_common::bad_cmd_error(trace, "重启 linas-webdav 服务", &restart);
                    rollback_webdav_apply(
                        state,
                        trace,
                        old_conf.as_deref(),
                        old_inc.as_deref(),
                        old_ht.as_deref(),
                    )
                    .await;
                    return Err(err);
                }
            }
            let reload = priv_exec(
                state,
                "systemctl",
                &["reload".into(), "nginx".into()],
                None,
                trace,
            )
            .await?;
            if !reload.ok {
                let err = crate::nas_common::bad_cmd_error(trace, "重载 Nginx", &reload);
                rollback_webdav_apply(
                    state,
                    trace,
                    old_conf.as_deref(),
                    old_inc.as_deref(),
                    old_ht.as_deref(),
                )
                .await;
                return Err(err);
            }
            Ok(())
        }
        "ftp" => {
            let shares = share_rows(state, Some("ftp"), trace).await?;
            // 每个 FTP 用户只暴露被 ACL 授权的共享；无 ACL 的共享默认不暴露。
            let _ = priv_exec(
                state,
                "rm",
                &["-rf".into(), "/run/linas/ftp".into()],
                None,
                trace,
            )
            .await;
            let _ = priv_exec(
                state,
                "mkdir",
                &["-p".into(), "/run/linas/ftp".into()],
                None,
                trace,
            )
            .await;
            let _ = priv_exec(
                state,
                "chmod",
                &["0755".into(), "/run/linas/ftp".into()],
                None,
                trace,
            )
            .await;
            let _ = priv_exec(
                state,
                "mkdir",
                &["-p".into(), "/etc/linas/vsftpd_user_conf".into()],
                None,
                trace,
            )
            .await;
            let active_rows = sqlx::query(
                "SELECT id, username FROM users WHERE status = 'active' ORDER BY username ASC",
            )
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
            let active_users: Vec<(String, String)> = active_rows
                .iter()
                .filter_map(|r| {
                    let username = row_str(r, "username");
                    (valid_name(&username, 32)).then(|| (row_str(r, "id"), username))
                })
                .collect();
            let mut writable: HashMap<String, bool> = active_users
                .iter()
                .map(|(_, u)| (u.clone(), false))
                .collect();
            for (_, user) in &active_users {
                let dir = format!("/run/linas/ftp/{user}");
                let _ = priv_exec(
                    state,
                    "mkdir",
                    &["-m".into(), "0755".into(), "-p".into(), dir.clone()],
                    None,
                    trace,
                )
                .await;
                let _ = priv_exec(state, "chown", &["root:root".into(), dir], None, trace).await;
            }
            let mut enabled_count = 0usize;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() {
                    base.to_string()
                } else {
                    format!("{}/{}", base.trim_end_matches('/'), sub)
                };
                if !valid_share_name(name) || !Path::new(&full).is_dir() {
                    continue;
                }
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows
                    .into_iter()
                    .map(|r| {
                        (
                            row_str(&r, "subject_type"),
                            row_str(&r, "subject_id"),
                            row_str(&r, "permission"),
                        )
                    })
                    .collect();
                if raw_acls.is_empty() {
                    continue;
                }
                let resolved = resolve_acl_names(state, &raw_acls).await;
                let restore_ro = share_restore_locked(&restore_locked, share);
                if restore_ro {
                    apply_fs_acls(state, &full, &read_only_acls(&resolved), trace).await?;
                } else {
                    apply_fs_acls(state, &full, &resolved, trace).await?;
                }
                let share_readonly = share["read_only"].as_bool().unwrap_or(false)
                    || share["worm"].as_bool().unwrap_or(false)
                    || restore_ro;
                let mut any_user = false;
                for (uid, username) in &active_users {
                    let mut permission: Option<&str> = None;
                    for (kind, subject, perm) in &raw_acls {
                        let matched = if kind == "user" {
                            subject == uid || subject == username
                        } else if kind == "group" {
                            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ? AND (g.id = ? OR g.name = ?))")
                                .bind(uid).bind(subject).bind(subject).fetch_one(&state.pool).await.unwrap_or(false)
                        } else {
                            false
                        };
                        if matched {
                            if perm == "rw" {
                                permission = Some("rw");
                                break;
                            }
                            permission = Some("ro");
                        }
                    }
                    let Some(perm) = permission else {
                        continue;
                    };
                    any_user = true;
                    if perm == "rw" && !share_readonly {
                        writable.insert(username.clone(), true);
                    }
                    let link = format!("/run/linas/ftp/{username}/{name}");
                    let _ = priv_exec(
                        state,
                        "ln",
                        &["-sfn".into(), full.clone(), link],
                        None,
                        trace,
                    )
                    .await;
                }
                if any_user {
                    enabled_count += 1;
                }
            }
            for (_, user) in &active_users {
                let can_write = writable.get(user).copied().unwrap_or(false);
                let conf = format!(
                    "local_root=/run/linas/ftp/{user}\nwrite_enable={}\nchroot_local_user=YES\nallow_writeable_chroot=YES\nssl_enable=YES\nforce_local_logins_ssl=YES\nforce_local_data_ssl=YES\nssl_tlsv1=NO\nssl_tlsv1_1=NO\nssl_tlsv1_2=YES\nssl_sslv2=NO\nssl_sslv3=NO\n",
                    if can_write { "YES" } else { "NO" }
                );
                let path = format!("/etc/linas/vsftpd_user_conf/{user}");
                let _ = priv_write_file(state, &path, &conf, 0o644, trace).await;
                let _ = priv_exec(state, "chown", &["root:root".into(), path], None, trace).await;
            }
            let users_file = active_users
                .iter()
                .map(|(_, u)| u.as_str())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let _ =
                priv_write_file(state, "/etc/linas/vsftpd.users", &users_file, 0o644, trace).await;
            let any_writable = writable.values().any(|v| *v);
            let config = format!(
                "# Managed by LINAS. Do not edit.\nlisten=YES\nlisten_ipv6=NO\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable={}\nlocal_umask=022\nchroot_local_user=YES\nallow_writeable_chroot=YES\nuser_config_dir=/etc/linas/vsftpd_user_conf\nuserlist_enable=YES\nuserlist_deny=NO\nuserlist_file=/etc/linas/vsftpd.users\npam_service_name=vsftpd\nssl_enable=YES\nrsa_cert_file=/etc/nginx/tls/linas.crt\nrsa_private_key_file=/etc/nginx/tls/linas.key\nforce_local_logins_ssl=YES\nforce_local_data_ssl=YES\nssl_tlsv1=NO\nssl_tlsv1_1=NO\nssl_tlsv1_2=YES\nssl_sslv2=NO\nssl_sslv3=NO\nrequire_ssl_reuse=NO\npasv_enable=YES\npasv_min_port=30000\npasv_max_port=30100\nseccomp_sandbox=NO\n",
                if any_writable { "YES" } else { "NO" }
            );
            priv_write_file(state, "/etc/linas/vsftpd.conf", &config, 0o644, trace).await?;
            if enabled_count == 0 {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["disable".into(), "--now".into(), "vsftpd.service".into()],
                    None,
                    trace,
                )
                .await;
            } else {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["enable".into(), "--now".into(), "vsftpd.service".into()],
                    None,
                    trace,
                )
                .await;
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["reload-or-restart".into(), "vsftpd.service".into()],
                    None,
                    trace,
                )
                .await;
            }
            Ok(())
        }
        "afp" => {
            let shares = share_rows(state, Some("afp"), trace).await?;
            let mut config = String::from(
                "# Managed by LINAS. Do not edit.\n[Global]\nafp listen = 0.0.0.0\nzeroconf = no\n",
            );
            let mut enabled_count = 0usize;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() {
                    base.to_string()
                } else {
                    format!("{}/{}", base.trim_end_matches('/'), sub)
                };
                if !valid_share_name(name) || !Path::new(&full).is_dir() {
                    continue;
                }
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows
                    .into_iter()
                    .map(|r| {
                        (
                            row_str(&r, "subject_type"),
                            row_str(&r, "subject_id"),
                            row_str(&r, "permission"),
                        )
                    })
                    .collect();
                let acls = resolve_acl_names(state, &raw_acls).await;
                if !acls.iter().any(|(t, _, _)| t == "user" || t == "group") {
                    continue;
                }
                let restore_ro = share_restore_locked(&restore_locked, share);
                let ro = share["read_only"].as_bool().unwrap_or(false)
                    || share["worm"].as_bool().unwrap_or(false)
                    || restore_ro;
                if restore_ro {
                    apply_fs_acls(state, &full, &read_only_acls(&acls), trace).await?;
                } else {
                    apply_fs_acls(state, &full, &acls, trace).await?;
                }
                enabled_count += 1;
                let mut block = format!(
                    "\n[{}]\npath = {}\nread only = {}\n",
                    safe_conf_value(name),
                    safe_conf_value(&full),
                    if ro { "yes" } else { "no" }
                );
                let mut users: Vec<String> = acls
                    .iter()
                    .filter(|(t, _, _)| t == "user")
                    .map(|(_, s, _)| safe_conf_value(s))
                    .collect();
                for (t, s, _) in &acls {
                    if t == "group" {
                        let g = format!("@{}", safe_conf_value(s));
                        if !users.contains(&g) {
                            users.push(g);
                        }
                    }
                }
                let rw: Vec<String> = if ro {
                    Vec::new()
                } else {
                    acls.iter()
                        .filter(|(_, _, p)| p == "rw")
                        .map(|(t, s, _)| {
                            if t == "group" {
                                format!("@{}", safe_conf_value(s))
                            } else {
                                safe_conf_value(s)
                            }
                        })
                        .collect()
                };
                block.push_str(&format!("valid users = {}\n", users.join(", ")));
                if !rw.is_empty() {
                    block.push_str(&format!("rwlist = {}\n", rw.join(", ")));
                }
                config.push_str(&block);
            }
            priv_write_file(state, "/etc/netatalk/afp.conf", &config, 0o644, trace).await?;
            if enabled_count == 0 {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["disable".into(), "--now".into(), "netatalk.service".into()],
                    None,
                    trace,
                )
                .await;
            } else {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["enable".into(), "--now".into(), "netatalk.service".into()],
                    None,
                    trace,
                )
                .await;
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["restart".into(), "netatalk.service".into()],
                    None,
                    trace,
                )
                .await;
            }
            Ok(())
        }
        "rsync" => {
            let shares = share_rows(state, Some("rsync"), trace).await?;
            // Refresh secrets from encrypted service password store.
            let rows = sqlx::query("SELECT sp.username, sp.secret_enc FROM service_passwords sp JOIN users u ON u.username = sp.username WHERE u.status = 'active' ORDER BY sp.username ASC").fetch_all(&state.pool).await.unwrap_or_default();
            let mut secrets = String::new();
            let mut users: Vec<String> = Vec::new();
            for r in rows {
                let username = row_str(&r, "username");
                if !valid_name(&username, 32) {
                    continue;
                }
                if let Some(pw) = state
                    .master_key
                    .open(&row_str(&r, "secret_enc"))
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                {
                    if pw.contains('\n') || pw.contains(':') {
                        continue;
                    }
                    secrets.push_str(&format!("{username}:{pw}\n"));
                    users.push(username);
                }
            }
            priv_write_file(state, "/etc/linas/rsyncd.secrets", &secrets, 0o600, trace).await?;
            let _ = priv_exec(
                state,
                "chown",
                &["root:root".into(), "/etc/linas/rsyncd.secrets".into()],
                None,
                trace,
            )
            .await;
            let mut config = String::from(
                "# Managed by LINAS. Do not edit.\nuid = root\ngid = root\nuse chroot = yes\nport = 873\npid file = /run/linas/rsyncd.pid\nlog file = /run/linas/rsyncd.log\ntimeout = 1800\nstrict modes = yes\nsecrets file = /etc/linas/rsyncd.secrets\n",
            );
            let mut enabled_count = 0usize;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() {
                    base.to_string()
                } else {
                    format!("{}/{}", base.trim_end_matches('/'), sub)
                };
                if !valid_share_name(name) || !Path::new(&full).is_dir() {
                    continue;
                }
                enabled_count += 1;
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows
                    .into_iter()
                    .map(|r| {
                        (
                            row_str(&r, "subject_type"),
                            row_str(&r, "subject_id"),
                            row_str(&r, "permission"),
                        )
                    })
                    .collect();
                let acls = resolve_acl_names(state, &raw_acls).await;
                let restore_ro = share_restore_locked(&restore_locked, share);
                if restore_ro {
                    apply_fs_acls(state, &full, &read_only_acls(&acls), trace).await?;
                } else {
                    apply_fs_acls(state, &full, &acls, trace).await?;
                }
                let mut allowed: Vec<String> = acls
                    .iter()
                    .filter(|(t, _, _)| t == "user")
                    .map(|(_, s, _)| s.clone())
                    .filter(|u| users.contains(u))
                    .collect();
                for (kind, subject, _) in &acls {
                    if kind == "group" {
                        let members: Vec<String> = sqlx::query_scalar("SELECT u.username FROM group_members gm JOIN groups g ON g.id = gm.group_id JOIN users u ON u.id = gm.user_id WHERE u.status = 'active' AND (g.id = ? OR g.name = ?)")
                            .bind(subject).bind(subject).fetch_all(&state.pool).await.unwrap_or_default();
                        for m in members {
                            if users.contains(&m) && !allowed.contains(&m) {
                                allowed.push(m);
                            }
                        }
                    }
                }
                if allowed.is_empty() {
                    continue;
                } // 默认拒绝：未匹配到 ACL 用户的共享不生成 rsync 配置
                config.push_str(&format!(
                    "\n[{}]\npath = {}\ncomment = {}\nread only = {}\nauth users = {}\n",
                    safe_conf_value(name),
                    safe_conf_value(&full),
                    safe_conf_value(share["comment"].as_str().unwrap_or("")),
                    if share["read_only"].as_bool().unwrap_or(false)
                        || share["worm"].as_bool().unwrap_or(false)
                        || restore_ro
                    {
                        "yes"
                    } else {
                        "no"
                    },
                    allowed.join(",")
                ));
            }
            priv_write_file(state, "/etc/linas/rsyncd.conf", &config, 0o644, trace).await?;
            let unit = "[Unit]\nDescription=LINAS Rsync Daemon\nAfter=network.target\n\n[Service]\nType=simple\nExecStart=/usr/bin/rsync --daemon --no-detach --config=/etc/linas/rsyncd.conf\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n";
            priv_write_file(
                state,
                "/etc/systemd/system/linas-rsyncd.service",
                unit,
                0o644,
                trace,
            )
            .await?;
            let _ = priv_exec(state, "systemctl", &["daemon-reload".into()], None, trace).await;
            if enabled_count == 0 {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &[
                        "disable".into(),
                        "--now".into(),
                        "linas-rsyncd.service".into(),
                    ],
                    None,
                    trace,
                )
                .await;
            } else {
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &[
                        "enable".into(),
                        "--now".into(),
                        "linas-rsyncd.service".into(),
                    ],
                    None,
                    trace,
                )
                .await;
                let _ = priv_exec(
                    state,
                    "systemctl",
                    &["restart".into(), "linas-rsyncd.service".into()],
                    None,
                    trace,
                )
                .await;
            }
            Ok(())
        }
        _ => Err(ApiError::field(trace, "protocol", "不支持的协议")),
    }
}

pub async fn refresh_protocol_files(state: &AppState, trace: &str) {
    for protocol in ["ftp", "afp", "rsync"] {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE protocol = ? AND enabled = 1")
                .bind(protocol)
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        let has_rows: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE protocol = ?")
            .bind(protocol)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        if count > 0 || has_rows > 0 {
            if let Err(error) = apply_protocol(state, protocol, trace).await {
                tracing::warn!(%protocol, error = ?error, "refresh file protocol failed");
            }
        }
    }
}

/// 恢复任务开始/结束时同步协议层只读状态；只重载已启用协议，避免在未配置协议的主机上阻断恢复。
pub async fn sync_restore_protection(state: &AppState, trace: &str) -> Result<(), String> {
    let mut failures = Vec::new();
    for protocol in ["smb", "nfs", "ftp", "afp", "rsync"] {
        let active: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE protocol = ? AND enabled = 1")
                .bind(protocol)
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        if active == 0 {
            continue;
        }
        if let Err(error) = apply_protocol(state, protocol, trace).await {
            tracing::error!(%protocol, error = ?error, "apply restore read-only protection failed");
            failures.push(format!("{protocol}: {}", error.detail));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("；"))
    }
}

pub async fn protocol_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut services = Vec::new();
    for name in [
        "smbd",
        "nfs-server",
        "linas-webdav.service",
        "nginx",
        "vsftpd.service",
        "netatalk.service",
        "linas-rsyncd.service",
    ] {
        let active = priv_exec(
            &state,
            "systemctl",
            &["is-active".into(), name.into()],
            None,
            trace,
        )
        .await;
        let state_text = active
            .ok()
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_else(|| "unknown".into());
        services.push(json!({"name": name, "state": state_text}));
    }
    Ok(Json(json!({"services": services})))
}

// ---------------- A-16 protocol global settings/service/sessions ----------------

fn is_local_or_private_cidr(c: &str) -> bool {
    let Some((addr, prefix)) = c.split_once('/') else {
        return false;
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(p) = prefix.parse::<u8>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            if p > 32 || p == 0 {
                return false;
            }
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
                || o[0] == 127
        }
        std::net::IpAddr::V6(v6) => {
            if p > 128 || p == 0 {
                return false;
            }
            let seg = v6.segments();
            (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 || v6.is_loopback()
        }
    }
}

pub async fn get_protocol_settings(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    Ok(Json(json!({
        "smb": protocol_cfg(&state, "smb").await,
        "nfs": protocol_cfg(&state, "nfs").await,
        "webdav": protocol_cfg(&state, "webdav").await,
    })))
}

pub async fn put_protocol_settings(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(protocol): AxPath<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !matches!(protocol.as_str(), "smb" | "nfs" | "webdav") {
        return Err(ApiError::field(
            trace,
            "protocol",
            "protocol 允许 smb、nfs、webdav",
        ));
    }
    let obj = body
        .as_object()
        .ok_or_else(|| ApiError::field(trace, "body", "设置必须是 JSON 对象"))?;
    let allowed: &[&str] = match protocol.as_str() {
        "smb" => &[
            "enabled",
            "signing",
            "encryption",
            "multichannel",
            "time_machine",
            "network_discovery",
            "shadow_copy",
            "windows_acl",
            "recycle_bin",
        ],
        "nfs" => &[
            "enabled",
            "nfsv4_1",
            "nfsv4_2",
            "nfsv3",
            "confirm_nfsv3",
            "allowed_cidrs",
            "pseudo_root",
        ],
        _ => &[
            "enabled",
            "request_body_limit_bytes",
            "read_only",
            "idle_timeout_seconds",
        ],
    };
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ApiError::field(trace, k, "不支持的协议配置项"));
        }
    }
    let mut cfg = protocol_cfg(&state, &protocol).await;
    match protocol.as_str() {
        "smb" => {
            if let Some(v) = obj.get("enabled") {
                if let Some(b) = v.as_bool() {
                    cfg["enabled"] = json!(b);
                } else {
                    return Err(ApiError::field(trace, "enabled", "必须是布尔值"));
                }
            }
            if let Some(v) = obj.get("signing") {
                let s = v.as_str().unwrap_or("");
                if !matches!(s, "mandatory" | "auto" | "disabled") {
                    return Err(ApiError::field(
                        trace,
                        "signing",
                        "signing 允许 mandatory、auto、disabled",
                    ));
                }
                cfg["signing"] = json!(s);
            }
            for key in [
                "encryption",
                "multichannel",
                "time_machine",
                "network_discovery",
                "shadow_copy",
                "windows_acl",
                "recycle_bin",
            ] {
                if let Some(v) = obj.get(key) {
                    let b = v
                        .as_bool()
                        .ok_or_else(|| ApiError::field(trace, key, "必须是布尔值"))?;
                    cfg[key] = json!(b);
                }
            }
        }
        "nfs" => {
            if let Some(v) = obj.get("enabled") {
                cfg["enabled"] = json!(v.as_bool().ok_or_else(|| ApiError::field(
                    trace,
                    "enabled",
                    "必须是布尔值"
                ))?);
            }
            if let Some(v) = obj.get("nfsv4_1") {
                if v.as_bool() != Some(true) {
                    return Err(ApiError::field(trace, "nfsv4_1", "NFSv4.1 必须保持启用"));
                }
                cfg["nfsv4_1"] = json!(true);
            }
            if let Some(v) = obj.get("nfsv4_2") {
                let b = v
                    .as_bool()
                    .ok_or_else(|| ApiError::field(trace, "nfsv4_2", "必须是布尔值"))?;
                cfg["nfsv4_2"] = json!(b);
            }
            if let Some(v) = obj.get("pseudo_root") {
                let p = v
                    .as_str()
                    .ok_or_else(|| ApiError::field(trace, "pseudo_root", "必须是字符串"))?
                    .trim();
                if !matches!(p, "/mnt" | "/system-data") {
                    return Err(ApiError::field(
                        trace,
                        "pseudo_root",
                        "pseudo_root 仅允许 /mnt 或 /system-data",
                    ));
                }
                cfg["pseudo_root"] = json!(p);
            }
            if let Some(v) = obj.get("nfsv3") {
                let enabled = v
                    .as_bool()
                    .ok_or_else(|| ApiError::field(trace, "nfsv3", "必须是布尔值"))?;
                if enabled && obj.get("confirm_nfsv3").and_then(Value::as_bool) != Some(true) {
                    return Err(ApiError::field(
                        trace,
                        "confirm_nfsv3",
                        "启用 NFSv3 必须显式确认其安全风险（无强制加密、依赖来源控制）",
                    ));
                }
                cfg["nfsv3"] = json!(enabled);
            }
            if let Some(v) = obj.get("allowed_cidrs") {
                let arr = v
                    .as_array()
                    .ok_or_else(|| ApiError::field(trace, "allowed_cidrs", "必须是数组"))?;
                if arr.len() > 64 {
                    return Err(ApiError::field(
                        trace,
                        "allowed_cidrs",
                        "最多 64 个允许网段",
                    ));
                }
                let mut out: Vec<String> = Vec::new();
                for x in arr {
                    let c = x
                        .as_str()
                        .ok_or_else(|| ApiError::field(trace, "allowed_cidrs", "网段必须是字符串"))?
                        .trim();
                    if c == "0.0.0.0/0" || c == "::/0" {
                        return Err(ApiError::field(
                            trace,
                            "allowed_cidrs",
                            "禁止允许 0.0.0.0/0 或 ::/0",
                        ));
                    }
                    if !is_local_or_private_cidr(c) {
                        return Err(ApiError::field(
                            trace,
                            "allowed_cidrs",
                            format!("仅允许 RFC1918/RFC4193/链路本地/回环网段，拒绝：{c}"),
                        ));
                    }
                    if !out.iter().any(|o| o == c) {
                        out.push(c.to_string());
                    }
                }
                cfg["allowed_cidrs"] = json!(out);
            }
        }
        _ => {
            if let Some(v) = obj.get("enabled") {
                cfg["enabled"] = json!(v.as_bool().ok_or_else(|| ApiError::field(
                    trace,
                    "enabled",
                    "必须是布尔值"
                ))?);
            }
            if let Some(v) = obj.get("read_only") {
                cfg["read_only"] = json!(v.as_bool().ok_or_else(|| ApiError::field(
                    trace,
                    "read_only",
                    "必须是布尔值"
                ))?);
            }
            if let Some(v) = obj.get("request_body_limit_bytes") {
                let n = v.as_i64().ok_or_else(|| {
                    ApiError::field(trace, "request_body_limit_bytes", "必须是整数")
                })?;
                if !(1_048_576..=21_474_836_480).contains(&n) {
                    return Err(ApiError::field(
                        trace,
                        "request_body_limit_bytes",
                        "请求体上限必须在 1 MiB–20 GiB",
                    ));
                }
                cfg["request_body_limit_bytes"] = json!(n);
            }
            if let Some(v) = obj.get("idle_timeout_seconds") {
                let n = v
                    .as_i64()
                    .ok_or_else(|| ApiError::field(trace, "idle_timeout_seconds", "必须是整数"))?;
                if !(60..=86400).contains(&n) {
                    return Err(ApiError::field(
                        trace,
                        "idle_timeout_seconds",
                        "空闲超时必须在 60–86400 秒",
                    ));
                }
                cfg["idle_timeout_seconds"] = json!(n);
            }
            cfg["require_https"] = json!(true);
        }
    }
    let now = iso_now();
    sqlx::query("INSERT INTO protocol_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at")
        .bind(&protocol).bind(cfg.to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.protocol.settings",
        "protocol_settings",
        Some(&protocol),
        cfg.clone(),
    )
    .await;
    Ok(Json(
        json!({"protocol": protocol, "settings": cfg, "reloaded": true}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolAction {
    pub action: String,
}
pub async fn protocol_service_action(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(protocol): AxPath<String>,
    NasJson(body): NasJson<ProtocolAction>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !matches!(protocol.as_str(), "smb" | "nfs" | "webdav") {
        return Err(ApiError::field(
            trace,
            "protocol",
            "protocol 允许 smb、nfs、webdav",
        ));
    }
    if !matches!(body.action.as_str(), "start" | "stop" | "reload") {
        return Err(ApiError::field(
            trace,
            "action",
            "action 允许 start、stop、reload",
        ));
    }
    if body.action == "start" || body.action == "stop" {
        let mut cfg = protocol_cfg(&state, &protocol).await;
        cfg["enabled"] = json!(body.action == "start");
        let now = iso_now();
        sqlx::query("INSERT INTO protocol_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at")
            .bind(&protocol).bind(cfg.to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    }
    apply_protocol(&state, &protocol, trace).await?;
    if protocol == "nfs" && body.action != "stop" {
        let _ = priv_exec(
            &state,
            "systemctl",
            &["restart".into(), "nfs-server".into()],
            None,
            trace,
        )
        .await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.protocol.service",
        "protocol_settings",
        Some(&protocol),
        json!({"action": body.action}),
    )
    .await;
    Ok(Json(
        json!({"protocol": protocol, "action": body.action, "done": true}),
    ))
}

fn parse_smb_sessions(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || cols[0] == "PID" || cols[0].starts_with('-') {
            continue;
        }
        let pid = cols[0];
        let user = cols[1];
        let machine = cols[2];
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        out.push(json!({"id": format!("smb-{pid}"), "protocol": "smb", "pid": pid, "user": user, "client": machine, "connected_at": null}));
    }
    out
}

async fn tcp_sessions(protocol: &str, port: u16) -> Vec<Value> {
    let out = tokio::process::Command::new("ss")
        .args(["-tnH", &format!("( sport = :{port} )")])
        .output()
        .await;
    let mut items = Vec::new();
    if let Ok(out) = out {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 5 {
                continue;
            }
            let peer = cols[4];
            if let Some((ip, p)) = peer.rsplit_once(':') {
                items.push(json!({"id": format!("tcp-{ip}_{}", p.replace(']', "")), "protocol": protocol, "client": ip, "client_port": p.replace(']', ""), "state": cols[0]}));
            }
        }
    }
    items
}

pub async fn list_protocol_sessions(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let smb_out = tokio::process::Command::new("smbstatus")
        .arg("-b")
        .output()
        .await;
    let smb = smb_out
        .ok()
        .map(|o| parse_smb_sessions(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    let mut items = smb;
    items.extend(tcp_sessions("nfs", 2049).await);
    items.extend(tcp_sessions("webdav", 8098).await);
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisconnectSessionReq {
    pub confirm: String,
}
pub async fn disconnect_protocol_session(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(session_id): AxPath<String>,
    NasJson(body): NasJson<DisconnectSessionReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.confirm != "DISCONNECT SESSION" {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须为 DISCONNECT SESSION",
        ));
    }
    if let Some(pid) = session_id.strip_prefix("smb-") {
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            return Err(ApiError::field(trace, "session_id", "会话 ID 非法"));
        }
        let list = tokio::process::Command::new("smbstatus")
            .arg("-b")
            .output()
            .await;
        let sessions = list
            .ok()
            .map(|o| parse_smb_sessions(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();
        let Some(session) = sessions
            .iter()
            .find(|s| s["id"].as_str() == Some(session_id.as_str()))
        else {
            return Err(ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-SESSION-NOT-FOUND",
                "会话不存在",
                "该 SMB 会话可能已结束",
            ));
        };
        let client = session["client"].as_str().unwrap_or("").to_string();
        let out = priv_exec(
            &state,
            "smbcontrol",
            &[pid.to_string(), "close-ip".into(), client.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(crate::nas_common::bad_cmd_error(
                trace,
                "断开 SMB 会话",
                &out,
            ));
        }
        audit_action(
            &state,
            &headers,
            &ctx,
            "shares.session.disconnect",
            "protocol_session",
            Some(&session_id),
            json!({"protocol": "smb", "pid": pid, "client": client}),
        )
        .await;
        return Ok(Json(
            json!({"disconnected": true, "session_id": session_id, "protocol": "smb"}),
        ));
    }
    let Some(rest) = session_id.strip_prefix("tcp-") else {
        return Err(ApiError::field(trace, "session_id", "会话 ID 格式非法"));
    };
    let Some((ip, port)) = rest.rsplit_once('_') else {
        return Err(ApiError::field(trace, "session_id", "会话 ID 格式非法"));
    };
    if ip.parse::<std::net::IpAddr>().is_err() || port.parse::<u16>().is_err() {
        return Err(ApiError::field(trace, "session_id", "会话 ID 格式非法"));
    }
    let args = vec![
        "-K".into(),
        "dst".into(),
        ip.to_string(),
        "dport".into(),
        "=".into(),
        port.to_string(),
    ];
    let out = priv_exec(&state, "ss", &args, None, trace).await?;
    if !out.ok {
        return Err(crate::nas_common::bad_cmd_error(
            trace,
            "断开协议会话",
            &out,
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "shares.session.disconnect",
        "protocol_session",
        Some(&session_id),
        json!({"client": ip, "port": port}),
    )
    .await;
    Ok(Json(
        json!({"disconnected": true, "session_id": session_id, "client": ip}),
    ))
}

#[cfg(test)]
mod restore_protection_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn restore_lock_matches_share_dataset() {
        let locked: HashSet<String> = ["ds-1".to_string()].into_iter().collect();
        assert!(share_restore_locked(&locked, &json!({"dataset_id":"ds-1"})));
        assert!(!share_restore_locked(
            &locked,
            &json!({"dataset_id":"ds-2"})
        ));
        assert!(!share_restore_locked(&locked, &json!({})));
    }

    #[test]
    fn read_only_acls_never_keep_write_permission() {
        let acls = vec![
            ("user".to_string(), "u1".to_string(), "rw".to_string()),
            ("group".to_string(), "g1".to_string(), "ro".to_string()),
            (
                "host".to_string(),
                "10.0.0.0/24".to_string(),
                "rw".to_string(),
            ),
        ];
        let ro = read_only_acls(&acls);
        assert_eq!(ro.len(), 3);
        assert!(ro.iter().all(|(_, _, p)| p == "ro"));
        assert_eq!(ro[0].1, "u1");
        assert_eq!(ro[2].0, "host");
    }
}
