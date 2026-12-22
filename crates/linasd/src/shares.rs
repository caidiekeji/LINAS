use std::{collections::HashMap, path::Path};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, clean_relative, iso_now, new_id, priv_exec, priv_write_file, require_cap, row_opt_str, row_str, valid_name},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }

async fn dataset_mount(state: &AppState, dataset_id: &str, trace: &str) -> ApiResult<String> {
    let mount: Option<String> = sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?").bind(dataset_id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    mount.ok_or_else(|| nf(trace, "数据集"))
}

async fn share_acl_rows(state: &AppState, share_id: &str, trace: &str) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query("SELECT id, subject_type, subject_id, permission FROM share_acls WHERE share_id = ? ORDER BY created_at ASC")
        .bind(share_id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "subject_type": row_str(&r, "subject_type"), "subject_id": row_str(&r, "subject_id"), "permission": row_str(&r, "permission")})).collect())
}

async fn share_rows(state: &AppState, filter: Option<&str>, trace: &str) -> ApiResult<Vec<Value>> {
    let rows = if let Some(protocol) = filter {
        sqlx::query("SELECT s.id, s.name, s.protocol, s.dataset_id, s.subpath, s.comment, s.read_only, s.guest_ok, s.enabled, s.created_at, s.updated_at, d.mount_path, d.pool_id, d.name AS dataset_name FROM shares s LEFT JOIN storage_datasets d ON d.id = s.dataset_id WHERE s.protocol = ? ORDER BY s.created_at ASC")
            .bind(protocol).fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    } else {
        sqlx::query("SELECT s.id, s.name, s.protocol, s.dataset_id, s.subpath, s.comment, s.read_only, s.guest_ok, s.enabled, s.created_at, s.updated_at, d.mount_path, d.pool_id, d.name AS dataset_name FROM shares s LEFT JOIN storage_datasets d ON d.id = s.dataset_id ORDER BY s.created_at ASC")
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
            "acl": acls, "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at")
        }));
    }
    Ok(out)
}

pub async fn list_shares(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let filter = q.get("protocol").map(String::as_str).filter(|p| matches!(*p, "smb" | "nfs" | "webdav"));
    Ok(Json(json!({"items": share_rows(&state, filter, trace).await?})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareReq {
    pub name: String,
    pub protocol: String,
    pub dataset_id: String,
    #[serde(default)] pub subpath: String,
    #[serde(default)] pub comment: String,
    #[serde(default)] pub read_only: bool,
    #[serde(default)] pub guest_ok: bool,
    #[serde(default = "default_true")] pub enabled: bool,
}
fn default_true() -> bool { true }

fn valid_share_name(name: &str) -> bool {
    valid_name(name, 64) && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}
fn valid_protocol(p: &str) -> bool { matches!(p, "smb" | "nfs" | "webdav" | "afp" | "ftp" | "rsync") }

pub async fn create_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ShareReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    if !valid_share_name(&body.name) { return Err(ApiError::field(trace, "name", "共享名仅允许字母、数字、_、-、.，最长 64 字符")); }
    if !valid_protocol(&body.protocol) { return Err(ApiError::field(trace, "protocol", "protocol 允许 smb、nfs、webdav、afp、ftp、rsync")); }
    if body.protocol != "smb" && body.guest_ok { return Err(ApiError::field(trace, "guest_ok", "仅 SMB 协议支持来宾访问")); }
    if body.guest_ok && !body.read_only { return Err(ApiError::field(trace, "guest_ok", "来宾共享必须为只读")); }
    let mount = dataset_mount(&state, &body.dataset_id, trace).await?;
    let subpath = clean_relative(&body.subpath).map_err(|e| ApiError::field(trace, "subpath", e))?;
    let target = Path::new(&mount).join(&subpath);
    if !target.is_dir() { return Err(ApiError::field(trace, "subpath", "共享目录不存在或不是目录")); }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM shares WHERE name = ?").bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "共享名已存在")); }
    let id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO shares (id, name, protocol, dataset_id, subpath, comment, read_only, guest_ok, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.protocol).bind(&body.dataset_id).bind(&subpath).bind(&body.comment.trim()).bind(if body.read_only { 1 } else { 0 }).bind(if body.guest_ok { 1 } else { 0 }).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert share failed"); internal(trace) })?;
    if let Err(error) = apply_protocol(&state, &body.protocol, trace).await {
        sqlx::query("DELETE FROM shares WHERE id = ?").bind(&id).execute(&state.pool).await.ok();
        return Err(error);
    }
    audit_action(&state, &headers, &ctx, "shares.create", "share", Some(&id), json!({"name": body.name, "protocol": body.protocol, "dataset_id": body.dataset_id})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "protocol": body.protocol}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareUpdateReq {
    pub comment: Option<String>, pub read_only: Option<bool>, pub guest_ok: Option<bool>, pub enabled: Option<bool>, pub subpath: Option<String>,
}

pub async fn update_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ShareUpdateReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    let row = sqlx::query("SELECT protocol, dataset_id, subpath, comment, read_only, guest_ok, enabled FROM shares WHERE id = ?").bind(&id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "共享"))?;
    let protocol = row_str(&row, "protocol");
    let dataset_id = row_str(&row, "dataset_id");
    let mut subpath = row_str(&row, "subpath");
    let mut comment = row_str(&row, "comment");
    let mut read_only = row.try_get::<i64, _>("read_only").unwrap_or(0) != 0;
    let mut guest_ok = row.try_get::<i64, _>("guest_ok").unwrap_or(0) != 0;
    let mut enabled = row.try_get::<i64, _>("enabled").unwrap_or(1) != 0;
    if let Some(v) = body.subpath { subpath = clean_relative(&v).map_err(|e| ApiError::field(trace, "subpath", e))?; let mount = dataset_mount(&state, &dataset_id, trace).await?; if !Path::new(&mount).join(&subpath).is_dir() { return Err(ApiError::field(trace, "subpath", "共享目录不存在")); } }
    if let Some(v) = body.comment { comment = v.trim().to_string(); }
    if let Some(v) = body.read_only { read_only = v; }
    if let Some(v) = body.guest_ok { guest_ok = v; }
    if let Some(v) = body.enabled { enabled = v; }
    if protocol != "smb" && guest_ok { return Err(ApiError::field(trace, "guest_ok", "仅 SMB 协议支持来宾访问")); }
    if guest_ok && !read_only { return Err(ApiError::field(trace, "guest_ok", "来宾共享必须为只读")); }
    let now = iso_now();
    sqlx::query("UPDATE shares SET subpath = ?, comment = ?, read_only = ?, guest_ok = ?, enabled = ?, updated_at = ? WHERE id = ?")
        .bind(&subpath).bind(&comment).bind(if read_only { 1 } else { 0 }).bind(if guest_ok { 1 } else { 0 }).bind(if enabled { 1 } else { 0 }).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(&state, &headers, &ctx, "shares.update", "share", Some(&id), json!({"enabled": enabled})).await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    let protocol: Option<String> = sqlx::query_scalar("SELECT protocol FROM shares WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let protocol = protocol.ok_or_else(|| nf(trace, "共享"))?;
    sqlx::query("DELETE FROM share_acls WHERE share_id = ?").bind(&id).execute(&state.pool).await.ok();
    sqlx::query("DELETE FROM shares WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(&state, &headers, &ctx, "shares.delete", "share", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclReq { pub subject_type: String, pub subject_id: String, pub permission: String }

pub async fn add_acl(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<AclReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    if !matches!(body.subject_type.as_str(), "user" | "group" | "host") { return Err(ApiError::field(trace, "subject_type", "subject_type 允许 user、group、host")); }
    if !matches!(body.permission.as_str(), "ro" | "rw") { return Err(ApiError::field(trace, "permission", "permission 允许 ro、rw")); }
    if body.subject_id.trim().is_empty() || body.subject_id.len() > 253 { return Err(ApiError::field(trace, "subject_id", "subject_id 不合法")); }
    let protocol: Option<String> = sqlx::query_scalar("SELECT protocol FROM shares WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let protocol = protocol.ok_or_else(|| nf(trace, "共享"))?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM share_acls WHERE share_id = ? AND subject_type = ? AND subject_id = ?").bind(&id).bind(&body.subject_type).bind(&body.subject_id).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "该主体已存在 ACL")); }
    let acl_id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO share_acls (id, share_id, subject_type, subject_id, permission, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&acl_id).bind(&id).bind(&body.subject_type).bind(&body.subject_id).bind(&body.permission).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(&state, &headers, &ctx, "shares.acl.add", "share", Some(&id), json!({"subject_type": body.subject_type, "subject_id": body.subject_id, "permission": body.permission})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": acl_id, "subject_type": body.subject_type, "subject_id": body.subject_id, "permission": body.permission}))))
}

pub async fn delete_acl(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath((share_id, acl_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "shares.manage")?;
    let protocol: Option<String> = sqlx::query_scalar("SELECT protocol FROM shares WHERE id = ?").bind(&share_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let protocol = protocol.ok_or_else(|| nf(trace, "共享"))?;
    let res = sqlx::query("DELETE FROM share_acls WHERE id = ? AND share_id = ?").bind(&acl_id).bind(&share_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "ACL")); }
    apply_protocol(&state, &protocol, trace).await?;
    audit_action(&state, &headers, &ctx, "shares.acl.delete", "share", Some(&share_id), json!({"acl_id": acl_id})).await;
    Ok(Json(json!({"deleted": true})))
}

fn safe_conf_value(value: &str) -> String {
    value.chars().map(|c| if c == '\n' || c == '\r' || c == '\0' { ' ' } else { c }).collect()
}

fn samba_share_block(name: &str, path: &str, comment: &str, read_only: bool, guest_ok: bool, acls: &[(String, String, String)]) -> String {
    let mut block = format!("\n[{}]\n   path = {}\n   comment = {}\n   browseable = yes\n   read only = {}\n   guest ok = {}\n   create mask = 0664\n   directory mask = 0775\n   follow symlinks = no\n",
        safe_conf_value(name), safe_conf_value(path), safe_conf_value(comment), if read_only { "yes" } else { "no" }, if guest_ok { "yes" } else { "no" });
    let mut users: Vec<String> = acls.iter().filter(|(t, _, _)| t == "user").map(|(_, s, _)| safe_conf_value(s)).collect();
    for (t, s, _) in acls {
        if t == "group" { let g = format!("@{}", safe_conf_value(s)); if !users.contains(&g) { users.push(g); } }
    }
    if !users.is_empty() { block.push_str(&format!("   valid users = {}\n", users.join(" "))); }
    let read_list: Vec<String> = acls.iter().filter(|(_, _, p)| p == "ro").map(|(t, s, _)| if t == "group" { format!("@{}", safe_conf_value(s)) } else if t == "user" { safe_conf_value(s) } else { String::new() }).filter(|s| !s.is_empty()).collect();
    let write_list: Vec<String> = acls.iter().filter(|(_, _, p)| p == "rw").map(|(t, s, _)| if t == "group" { format!("@{}", safe_conf_value(s)) } else if t == "user" { safe_conf_value(s) } else { String::new() }).filter(|s| !s.is_empty()).collect();
    if !write_list.is_empty() { block.push_str(&format!("   write list = {}\n   read list = {} {}\n", write_list.join(" "), read_list.join(" "), write_list.join(" "))); }
    else if !read_list.is_empty() { block.push_str(&format!("   read list = {}\n", read_list.join(" "))); }
    block
}

async fn resolve_acl_names(state: &AppState, acls: &[(String, String, String)]) -> Vec<(String, String, String)> {
    let mut out = Vec::with_capacity(acls.len());
    for (kind, subject, permission) in acls {
        let resolved = if kind == "user" {
            sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = ? OR username = ? LIMIT 1")
                .bind(subject).bind(subject).fetch_optional(&state.pool).await.unwrap_or(None)
        } else if kind == "group" {
            sqlx::query_scalar::<_, String>("SELECT name FROM groups WHERE id = ? OR name = ? LIMIT 1")
                .bind(subject).bind(subject).fetch_optional(&state.pool).await.unwrap_or(None)
        } else {
            Some(subject.clone())
        };
        if let Some(name) = resolved {
            if !name.is_empty() { out.push((kind.clone(), name, permission.clone())); }
        }
    }
    out
}

async fn apply_fs_acls(state: &AppState, path: &str, acls: &[(String, String, String)], trace: &str) {
    let is_dir = Path::new(path).is_dir();
    for (kind, subject, permission) in acls {
        let flag = match kind.as_str() { "user" => "u", "group" => "g", _ => continue };
        let rights = if permission == "rw" { "rwx" } else { "r-x" };
        let _ = priv_exec(state, "setfacl", &["-m".into(), format!("{flag}:{subject}:{rights}"), path.to_string()], None, trace).await;
        if is_dir {
            let _ = priv_exec(state, "setfacl", &["-m".into(), format!("d:{flag}:{subject}:{rights}"), path.to_string()], None, trace).await;
        }
    }
    if is_dir && !acls.is_empty() {
        let _ = priv_exec(state, "setfacl", &["-m".into(), "d:m::rwx".into(), path.to_string()], None, trace).await;
    }
}

async fn apply_protocol(state: &AppState, protocol: &str, trace: &str) -> ApiResult<()> {
    match protocol {
        "smb" => {
            let shares = share_rows(state, Some("smb"), trace).await?;
            let mut config = String::from("# Managed by LINAS. Do not edit.\n[global]\n   workgroup = LINAS\n   server string = LINAS NAS\n   security = user\n   map to guest = never\n   load printers = no\n   printing = bsd\n   disable spoolss = yes\n   server min protocol = SMB2_10\n   server multi channel support = yes\n   server role = standalone server\n   passdb backend = tdbsam:/var/lib/linas-samba/private/passdb.tdb\n   private dir = /var/lib/linas-samba/private\n   state directory = /var/lib/linas-samba/state\n   cache directory = /var/lib/linas-samba/cache\n   lock directory = /var/lib/linas-samba/lock\n   usershare max shares = 0\n   log file = /var/log/samba/log.%m\n   max log size = 1000\n");
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                let name = share["name"].as_str().unwrap_or(""); let path = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { path.to_string() } else { format!("{}/{}", path.trim_end_matches('/'), sub) };
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows.into_iter().map(|r| (row_str(&r, "subject_type"), row_str(&r, "subject_id"), row_str(&r, "permission"))).collect();
                let acls = resolve_acl_names(state, &raw_acls).await;
                apply_fs_acls(state, &full, &acls, trace).await;
                config.push_str(&samba_share_block(name, &full, share["comment"].as_str().unwrap_or(""), share["read_only"].as_bool().unwrap_or(false), share["guest_ok"].as_bool().unwrap_or(false), &acls));
            }
            priv_write_file(state, "/etc/samba/linas/linas.conf", &config, 0o644, trace).await?;
            let check = priv_exec(state, "testparm", &["-s".into(), "/etc/samba/smb.conf".into()], None, trace).await?;
            if !check.ok { return Err(crate::nas_common::bad_cmd_error(trace, "校验 Samba 配置", &check)); }
            let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "smbd".into()], None, trace).await;
            let _ = priv_exec(state, "smbcontrol", &["all".into(), "reload-config".into()], None, trace).await;
            Ok(())
        }
        "nfs" => {
            let shares = share_rows(state, Some("nfs"), trace).await?;
            let mut config = String::from("# Managed by LINAS. Do not edit.\n");
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                let path = share["path"].as_str().unwrap_or(""); let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { path.to_string() } else { format!("{}/{}", path.trim_end_matches('/'), sub) };
                let mut hasher = Sha256::new(); hasher.update(share["id"].as_str().unwrap_or("").as_bytes());
                let digest = hasher.finalize(); let fsid = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000 + 100_000;
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let acls: Vec<(String, String, String)> = acl_rows.into_iter().map(|r| (row_str(&r, "subject_type"), row_str(&r, "subject_id"), row_str(&r, "permission"))).collect();
                let hosts: Vec<String> = acls.iter().filter(|(t, _, _)| t == "host").map(|(_, h, _)| safe_conf_value(h)).collect();
                let write_hosts: Vec<String> = acls.iter().filter(|(t, _, p)| t == "host" && p == "rw").map(|(_, h, _)| safe_conf_value(h)).collect();
                let default_ro = share["read_only"].as_bool().unwrap_or(false);
                let mut entries = Vec::new();
                if hosts.is_empty() { entries.push((if default_ro { "ro".to_string() } else { "rw".to_string() }, "*".to_string())); }
                else {
                    for h in hosts { entries.push((if !default_ro || write_hosts.contains(&h) { "rw".into() } else { "ro".into() }, h)); }
                }
                for (mode, host) in entries {
                    config.push_str(&format!("\"{}\" {}({},sync,no_subtree_check,no_root_squash,fsid={})\n", safe_conf_value(&full), host, mode, fsid));
                }
            }
            priv_write_file(state, "/etc/exports.d/linas.exports", &config, 0o644, trace).await?;
            let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "nfs-server".into()], None, trace).await;
            let out = priv_exec(state, "exportfs", &["-ra".into()], None, trace).await?;
            if !out.ok { return Err(crate::nas_common::bad_cmd_error(trace, "重载 NFS 导出", &out)); }
            Ok(())
        }
        "webdav" => {
            let shares = share_rows(state, Some("webdav"), trace).await?;
            let _ = priv_exec(state, "rm", &["-rf".into(), "/run/linas/webdav".into()], None, trace).await;
            let _ = priv_exec(state, "mkdir", &["-p".into(), "/run/linas/webdav".into()], None, trace).await;
            let _ = priv_exec(state, "chmod", &["0755".into(), "/run/linas/webdav".into()], None, trace).await;
            let mut any_enabled = 0i64;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                any_enabled += 1;
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { base.to_string() } else { format!("{}/{}", base.trim_end_matches('/'), sub) };
                if !valid_share_name(name) || !Path::new(&full).is_dir() { continue; }
                let link = format!("/run/linas/webdav/{name}");
                let _ = priv_exec(state, "ln", &["-s".into(), full, link], None, trace).await;
            }
            let _ = priv_exec(state, "chown", &["-R".into(), "985:985".into(), "/run/linas".into()], None, trace).await;
            let config = if any_enabled > 0 {
                "# Managed by LINAS. Do not edit.\nlocation /webdav/ {\n    auth_request /_linas_webdav_auth;\n    auth_request_set $linas_user $upstream_http_x_linas_user;\n    proxy_pass http://127.0.0.1:8098/;\n    proxy_set_header X-Linas-User $linas_user;\n    proxy_http_version 1.1;\n    proxy_request_buffering off;\n    proxy_read_timeout 3600s;\n    client_max_body_size 20g;\n    dav_methods off;\n}\nlocation = /_linas_webdav_auth {\n    internal;\n    proxy_pass http://127.0.0.1:8443/api/v1/webdav/auth;\n    proxy_pass_request_body off;\n    proxy_set_header Content-Length \"\";\n    proxy_set_header X-Original-URI $request_uri;\n    proxy_set_header X-Original-Method $request_method;\n    proxy_pass_request_headers on;\n}\n".to_string()
            } else { String::new() };
            priv_write_file(state, "/etc/nginx/conf.d/linas-webdav.conf", &config, 0o644, trace).await?;
            let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "linas-webdav.service".into()], None, trace).await;
            let test = priv_exec(state, "nginx", &["-t".into()], None, trace).await?;
            if !test.ok { return Err(crate::nas_common::bad_cmd_error(trace, "校验 Nginx 配置", &test)); }
            let _ = priv_exec(state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
            Ok(())
        }
        "ftp" => {
            let shares = share_rows(state, Some("ftp"), trace).await?;
            // Build per-user chroot directories with only the FTP shares exposed.
            let _ = priv_exec(state, "rm", &["-rf".into(), "/run/linas/ftp".into()], None, trace).await;
            let _ = priv_exec(state, "mkdir", &["-p".into(), "/run/linas/ftp".into()], None, trace).await;
            let _ = priv_exec(state, "chmod".into(), &["0755".into(), "/run/linas/ftp".into()], None, trace).await;
            let _ = priv_exec(state, "mkdir".into(), &["-p".into(), "/etc/linas/vsftpd_user_conf".into()], None, trace).await;
            let active_users = sqlx::query("SELECT username FROM users WHERE status = 'active' ORDER BY username ASC").fetch_all(&state.pool).await.unwrap_or_default();
            let usernames: Vec<String> = active_users.iter().map(|r| row_str(r, "username")).filter(|u| valid_name(u, 32)).collect();
            let mut enabled_count = 0usize;
            let mut any_writable = false;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { base.to_string() } else { format!("{}/{}", base.trim_end_matches('/'), sub) };
                if !valid_share_name(name) || !Path::new(&full).is_dir() { continue; }
                enabled_count += 1;
                if !share["read_only"].as_bool().unwrap_or(false) { any_writable = true; }
                for user in &usernames {
                    let dir = format!("/run/linas/ftp/{user}");
                    let link = format!("{dir}/{name}");
                    if Path::new(&dir).is_dir() { let _ = priv_exec(state, "ln", &["-s".into(), full.clone(), link], None, trace).await; }
                }
            }
            for user in &usernames {
                let dir = format!("/run/linas/ftp/{user}");
                let _ = priv_exec(state, "mkdir", &["-m".into(), "0755".into(), "-p".into(), dir.clone()], None, trace).await;
                // Recreate symlinks after mkdir (mkdir -p is idempotent).
                let _ = priv_exec(state, "chown", &["root:root".into(), dir.clone()], None, trace).await;
                let conf = format!("local_root=/run/linas/ftp/{user}\nwrite_enable={}\nchroot_local_user=YES\nallow_writeable_chroot=YES\nssl_enable=YES\nforce_local_logins_ssl=NO\nforce_local_data_ssl=NO\n", if any_writable { "YES" } else { "NO" });
                let path = format!("/etc/linas/vsftpd_user_conf/{user}");
                let _ = priv_write_file(state, &path, &conf, 0o644, trace).await;
                let _ = priv_exec(state, "chown", &["root:root".into(), path], None, trace).await;
            }
            // Ensure share symlinks exist for all users (mkdir above may have run after link creation).
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { base.to_string() } else { format!("{}/{}", base.trim_end_matches('/'), sub) };
                if !valid_share_name(name) || !Path::new(&full).is_dir() { continue; }
                for user in &usernames {
                    let link = format!("/run/linas/ftp/{user}/{name}");
                    if !Path::new(&link).exists() { let _ = priv_exec(state, "ln", &["-s".into(), full.clone(), link], None, trace).await; }
                }
            }
            let users_file = usernames.join("\n") + "\n";
            let _ = priv_write_file(state, "/etc/linas/vsftpd.users", &users_file, 0o644, trace).await;
            let config = format!(
                "# Managed by LINAS. Do not edit.\nlisten=YES\nlisten_ipv6=NO\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable={}\nlocal_umask=022\nchroot_local_user=YES\nallow_writeable_chroot=YES\nuser_config_dir=/etc/linas/vsftpd_user_conf\nuserlist_enable=YES\nuserlist_deny=NO\nuserlist_file=/etc/linas/vsftpd.users\npam_service_name=vsftpd\nssl_enable=YES\nrsa_cert_file=/etc/nginx/tls/linas.crt\nrsa_private_key_file=/etc/nginx/tls/linas.key\nforce_local_logins_ssl=NO\nforce_local_data_ssl=NO\nssl_tlsv1_2=YES\npasv_enable=YES\npasv_min_port=30000\npasv_max_port=30100\nseccomp_sandbox=NO\n",
                if any_writable { "YES" } else { "NO" });
            priv_write_file(state, "/etc/linas/vsftpd.conf", &config, 0o644, trace).await?;
            if enabled_count == 0 {
                let _ = priv_exec(state, "systemctl", &["disable".into(), "--now".into(), "vsftpd.service".into()], None, trace).await;
            } else {
                let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "vsftpd.service".into()], None, trace).await;
                let _ = priv_exec(state, "systemctl", &["reload-or-restart".into(), "vsftpd.service".into()], None, trace).await;
            }
            Ok(())
        }
        "afp" => {
            let shares = share_rows(state, Some("afp"), trace).await?;
            let mut config = String::from("# Managed by LINAS. Do not edit.\n[Global]\nafp listen = 0.0.0.0\nzeroconf = no\n");
            let mut enabled_count = 0usize;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { base.to_string() } else { format!("{}/{}", base.trim_end_matches('/'), sub) };
                if !valid_share_name(name) || !Path::new(&full).is_dir() { continue; }
                enabled_count += 1;
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows.into_iter().map(|r| (row_str(&r, "subject_type"), row_str(&r, "subject_id"), row_str(&r, "permission"))).collect();
                let acls = resolve_acl_names(state, &raw_acls).await;
                apply_fs_acls(state, &full, &acls, trace).await;
                let mut block = format!("\n[{}]\npath = {}\nread only = {}\n", safe_conf_value(name), safe_conf_value(&full), if share["read_only"].as_bool().unwrap_or(false) { "yes" } else { "no" });
                let users: Vec<String> = acls.iter().filter(|(t, _, _)| t == "user").map(|(_, s, _)| safe_conf_value(s)).collect();
                let rw: Vec<String> = acls.iter().filter(|(t, _, p)| t == "user" && p == "rw").map(|(_, s, _)| safe_conf_value(s)).collect();
                if !users.is_empty() { block.push_str(&format!("valid users = {}\n", users.join(", "))); }
                if !rw.is_empty() { block.push_str(&format!("rwlist = {}\n", rw.join(", "))); }
                config.push_str(&block);
            }
            priv_write_file(state, "/etc/netatalk/afp.conf", &config, 0o644, trace).await?;
            if enabled_count == 0 {
                let _ = priv_exec(state, "systemctl", &["disable".into(), "--now".into(), "netatalk.service".into()], None, trace).await;
            } else {
                let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "netatalk.service".into()], None, trace).await;
                let _ = priv_exec(state, "systemctl", &["restart".into(), "netatalk.service".into()], None, trace).await;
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
                if !valid_name(&username, 32) { continue; }
                if let Some(pw) = state.master_key.open(&row_str(&r, "secret_enc")).ok().and_then(|b| String::from_utf8(b).ok()) {
                    if pw.contains('\n') || pw.contains(':') { continue; }
                    secrets.push_str(&format!("{username}:{pw}\n"));
                    users.push(username);
                }
            }
            priv_write_file(state, "/etc/linas/rsyncd.secrets", &secrets, 0o600, trace).await?;
            let _ = priv_exec(state, "chown", &["root:root".into(), "/etc/linas/rsyncd.secrets".into()], None, trace).await;
            let mut config = String::from("# Managed by LINAS. Do not edit.\nuid = root\ngid = root\nuse chroot = yes\nport = 873\npid file = /run/linas/rsyncd.pid\nlog file = /run/linas/rsyncd.log\ntimeout = 1800\nstrict modes = yes\nsecrets file = /etc/linas/rsyncd.secrets\n");
            let mut enabled_count = 0usize;
            for share in &shares {
                if !share["enabled"].as_bool().unwrap_or(false) { continue; }
                let name = share["name"].as_str().unwrap_or("");
                let base = share["path"].as_str().unwrap_or("");
                let sub = share["subpath"].as_str().unwrap_or("");
                let full = if sub.is_empty() { base.to_string() } else { format!("{}/{}", base.trim_end_matches('/'), sub) };
                if !valid_share_name(name) || !Path::new(&full).is_dir() { continue; }
                enabled_count += 1;
                let acl_rows = sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(share["id"].as_str().unwrap_or("")).fetch_all(&state.pool).await.unwrap_or_default();
                let raw_acls: Vec<(String, String, String)> = acl_rows.into_iter().map(|r| (row_str(&r, "subject_type"), row_str(&r, "subject_id"), row_str(&r, "permission"))).collect();
                let acls = resolve_acl_names(state, &raw_acls).await;
                apply_fs_acls(state, &full, &acls, trace).await;
                let mut allowed: Vec<String> = acls.iter().filter(|(t, _, _)| t == "user").map(|(_, s, _)| s.clone()).filter(|u| users.contains(u)).collect();
                if allowed.is_empty() { allowed = users.clone(); }
                if allowed.is_empty() { continue; } // no account can authenticate yet
                config.push_str(&format!("\n[{}]\npath = {}\ncomment = {}\nread only = {}\nauth users = {}\n", safe_conf_value(name), safe_conf_value(&full), safe_conf_value(share["comment"].as_str().unwrap_or("")), if share["read_only"].as_bool().unwrap_or(false) { "yes" } else { "no" }, allowed.join(",")));
            }
            priv_write_file(state, "/etc/linas/rsyncd.conf", &config, 0o644, trace).await?;
            let unit = "[Unit]\nDescription=LINAS Rsync Daemon\nAfter=network.target\n\n[Service]\nType=simple\nExecStart=/usr/bin/rsync --daemon --no-detach --config=/etc/linas/rsyncd.conf\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n";
            priv_write_file(state, "/etc/systemd/system/linas-rsyncd.service", unit, 0o644, trace).await?;
            let _ = priv_exec(state, "systemctl", &["daemon-reload".into()], None, trace).await;
            if enabled_count == 0 {
                let _ = priv_exec(state, "systemctl", &["disable".into(), "--now".into(), "linas-rsyncd.service".into()], None, trace).await;
            } else {
                let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "linas-rsyncd.service".into()], None, trace).await;
                let _ = priv_exec(state, "systemctl", &["restart".into(), "linas-rsyncd.service".into()], None, trace).await;
            }
            Ok(())
        }
        _ => Err(ApiError::field(trace, "protocol", "不支持的协议")),
    }
}

pub async fn refresh_protocol_files(state: &AppState, trace: &str) {
    for protocol in ["ftp", "afp", "rsync"] {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE protocol = ? AND enabled = 1").bind(protocol).fetch_one(&state.pool).await.unwrap_or(0);
        let has_rows: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE protocol = ?").bind(protocol).fetch_one(&state.pool).await.unwrap_or(0);
        if count > 0 || has_rows > 0 {
            if let Err(error) = apply_protocol(state, protocol, trace).await { tracing::warn!(%protocol, error = ?error, "refresh file protocol failed"); }
        }
    }
}

pub async fn protocol_status(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut services = Vec::new();
    for name in ["smbd", "nfs-server", "linas-webdav.service", "nginx", "vsftpd.service", "netatalk.service", "linas-rsyncd.service"] {
        let active = priv_exec(&state, "systemctl", &["is-active".into(), name.into()], None, trace).await;
        let state_text = active.ok().map(|o| o.stdout.trim().to_string()).unwrap_or_else(|| "unknown".into());
        services.push(json!({"name": name, "state": state_text}));
    }
    Ok(Json(json!({"services": services})))
}
