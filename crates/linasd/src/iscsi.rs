use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, require_cap, row_opt_str, row_str, valid_name},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }

fn valid_iqn(iqn: &str, prefix_required: bool) -> bool {
    if iqn.is_empty() || iqn.len() > 223 || iqn.chars().any(|c| c.is_whitespace() || c.is_control()) { return false; }
    if prefix_required { iqn.starts_with("iqn.") || iqn.starts_with("eui.") || iqn.starts_with("naa.") } else { iqn.starts_with("iqn.") }
}

async fn ensure_configfs(state: &AppState, trace: &str) {
    let _ = priv_exec(state, "mount", &["-t".into(), "configfs".into(), "configfs".into(), "/sys/kernel/config".into()], None, trace).await;
}

async fn targetcli(state: &AppState, args: &[String], trace: &str) -> ApiResult<()> {
    ensure_configfs(state, trace).await;
    let out = priv_exec(state, "targetcli", args, None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "执行 iSCSI 管理命令", &out)); }
    Ok(())
}

async fn saveconfig(state: &AppState, trace: &str) {
    ensure_configfs(state, trace).await;
    let _ = priv_exec(state, "targetcli", &["saveconfig".into()], None, trace).await;
}

pub async fn list_targets(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, iqn, description, enabled, created_at, updated_at FROM iscsi_targets ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut items = Vec::new();
    for r in rows {
        let id = row_str(&r, "id");
        let luns = sqlx::query("SELECT id, name, dataset_id, backing_path, size_bytes, lun, created_at FROM iscsi_luns WHERE target_id = ? ORDER BY lun ASC").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
        let acls = sqlx::query("SELECT id, iqn, chap_user, mutual_user, created_at FROM iscsi_initiators WHERE target_id = ? ORDER BY created_at ASC").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
        items.push(json!({
            "id": id, "name": row_str(&r, "name"), "iqn": row_str(&r, "iqn"), "description": row_str(&r, "description"),
            "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "created_at": row_str(&r, "created_at"),
            "luns": luns.iter().map(|l| json!({"id": row_str(l,"id"), "name": row_str(l,"name"), "dataset_id": row_opt_str(l,"dataset_id"), "backing_path": row_str(l,"backing_path"), "size_bytes": l.try_get::<i64,_>("size_bytes").unwrap_or(0), "lun": l.try_get::<i64,_>("lun").unwrap_or(0)})).collect::<Vec<_>>(),
            "initiators": acls.iter().map(|a| json!({"id": row_str(a,"id"), "iqn": row_str(a,"iqn"), "chap_user": row_opt_str(a,"chap_user"), "mutual_user": row_opt_str(a,"mutual_user"), "chap_enabled": row_opt_str(a,"chap_user").is_some(), "mutual_chap": row_opt_str(a,"mutual_user").is_some(), "created_at": row_str(a,"created_at")})).collect::<Vec<_>>(),
        }));
    }
    let active = priv_exec(&state, "systemctl", &["is-active".into(), "linas-iscsi-load.service".into()], None, trace).await.map(|o| o.stdout.trim().to_string()).ok();
    Ok(Json(json!({"items": items, "default_deny_unknown": true, "load_service": active})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetReq { pub name: String, #[serde(default)] pub description: String }

pub async fn create_target(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<TargetReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if !valid_name(&body.name, 48) || !body.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') { return Err(ApiError::field(trace, "name", "目标名称仅允许字母、数字、-、_")); }
    let iqn = format!("iqn.2026-12.local.linas:{}", body.name);
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM iscsi_targets WHERE name = ? OR iqn = ?").bind(&body.name).bind(&iqn).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "iSCSI 目标已存在")); }
    targetcli(&state, &["/iscsi".into(), "create".into(), iqn.clone()], trace).await?;
    // Explicitly disable demo-mode ACL generation so unknown initiators are denied by LIO.
    let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "set".into(), "attribute".into(), "authentication".into(), "1".into()], trace).await;
    let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "set".into(), "attribute".into(), "generate_node_acls".into(), "0".into()], trace).await;
    let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "set".into(), "attribute".into(), "demo_mode_write_protect".into(), "1".into()], trace).await;
    saveconfig(&state, trace).await;
    let id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO iscsi_targets (id, name, iqn, description, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)")
        .bind(&id).bind(&body.name).bind(&iqn).bind(&body.description).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "iscsi.target.create", "iscsi_target", Some(&id), json!({"iqn": iqn})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "iqn": iqn, "default_deny": true}))))
}

async fn target_row(state: &AppState, id: &str, trace: &str) -> ApiResult<(String, String, String)> {
    let r = sqlx::query("SELECT id, name, iqn FROM iscsi_targets WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "iSCSI 目标"))?;
    Ok((row_str(&r, "id"), row_str(&r, "name"), row_str(&r, "iqn")))
}

pub async fn delete_target(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let (id, _, iqn) = target_row(&state, &id, trace).await?;
    targetcli(&state, &["/iscsi".into(), "delete".into(), iqn.clone()], trace).await?;
    saveconfig(&state, trace).await;
    let path: Option<String> = sqlx::query_scalar("SELECT backing_path FROM iscsi_luns WHERE target_id = ? LIMIT 1").bind(&id).fetch_optional(&state.pool).await.unwrap_or(None);
    sqlx::query("DELETE FROM iscsi_initiators WHERE target_id = ?").bind(&id).execute(&state.pool).await.ok();
    sqlx::query("DELETE FROM iscsi_luns WHERE target_id = ?").bind(&id).execute(&state.pool).await.ok();
    sqlx::query("DELETE FROM iscsi_targets WHERE id = ?").bind(&id).execute(&state.pool).await.ok();
    if let Some(p) = path { let _ = tokio::fs::remove_file(p).await; }
    audit_action(&state, &headers, &ctx, "iscsi.target.delete", "iscsi_target", Some(&id), json!({"iqn": iqn})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LunReq { pub name: String, pub size_gb: f64, #[serde(default)] pub dataset_id: Option<String> }

pub async fn create_lun(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<LunReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let (_, _, iqn) = target_row(&state, &id, trace).await?;
    if !valid_name(&body.name, 48) || !body.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') { return Err(ApiError::field(trace, "name", "LUN 名称不合法")); }
    if !(0.1..=1024.0).contains(&body.size_gb) { return Err(ApiError::field(trace, "size_gb", "LUN 容量允许 0.1–1024 GiB")); }
    let size_bytes = (body.size_gb * 1024.0 * 1024.0 * 1024.0) as i64;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM iscsi_luns WHERE target_id = ? AND name = ?").bind(&id).bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "LUN 名称已存在")); }
    let dir = "/system-data/iscsi";
    tokio::fs::create_dir_all(dir).await.map_err(|_| internal(trace))?;
    let backing = format!("{dir}/{}-{}.img", body.name, new_id());
    let file = tokio::fs::OpenOptions::new().create_new(true).read(true).write(true).open(&backing).await.map_err(|_| internal(trace))?;
    file.set_len(size_bytes as u64).await.map_err(|_| internal(trace))?;
    drop(file);
    let _ = priv_exec(&state, "chown", &["985:985".into(), backing.clone()], None, trace).await;
    let backstore = format!("linas_{}", body.name);
    let created = targetcli(&state, &["/backstores/fileio".into(), "create".into(), format!("name={backstore}"), format!("file_or_dev={backing}")], trace).await;
    if let Err(e) = created { let _ = tokio::fs::remove_file(&backing).await; return Err(e); }
    let lun_idx = sqlx::query_scalar::<_, i64>("SELECT COALESCE(MAX(lun) + 1, 0) FROM iscsi_luns WHERE target_id = ?").bind(&id).fetch_one(&state.pool).await.unwrap_or(0);
    let link = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "luns".into(), "create".into(), format!("/backstores/fileio/{backstore}")], trace).await;
    if let Err(e) = link { let _ = targetcli(&state, &["/backstores/fileio".into(), "delete".into(), backstore], trace).await; let _ = tokio::fs::remove_file(&backing).await; return Err(e); }
    saveconfig(&state, trace).await;
    let lun_id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO iscsi_luns (id, target_id, name, dataset_id, backing_path, size_bytes, lun, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&lun_id).bind(&id).bind(&body.name).bind(&body.dataset_id).bind(&backing).bind(size_bytes).bind(lun_idx).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "iscsi.lun.create", "iscsi_lun", Some(&lun_id), json!({"target_iqn": iqn, "name": body.name, "size_bytes": size_bytes})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": lun_id, "name": body.name, "backing_path": backing, "size_bytes": size_bytes, "lun": lun_idx}))))
}

pub async fn delete_lun(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath((id, lun_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let (_, _, iqn) = target_row(&state, &id, trace).await?;
    let row = sqlx::query("SELECT name, backing_path, lun FROM iscsi_luns WHERE id = ? AND target_id = ?").bind(&lun_id).bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "LUN"))?;
    let backstore = format!("linas_{}", row_str(&row, "name"));
    let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "luns".into(), "delete".into(), format!("lun{}", row.try_get::<i64,_>("lun").unwrap_or(0))], trace).await;
    let _ = targetcli(&state, &["/backstores/fileio".into(), "delete".into(), backstore], trace).await;
    saveconfig(&state, trace).await;
    sqlx::query("DELETE FROM iscsi_luns WHERE id = ? AND target_id = ?").bind(&lun_id).bind(&id).execute(&state.pool).await.ok();
    let _ = tokio::fs::remove_file(row_str(&row, "backing_path")).await;
    audit_action(&state, &headers, &ctx, "iscsi.lun.delete", "iscsi_lun", Some(&lun_id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": lun_id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitiatorReq {
    pub iqn: String,
    pub chap_user: Option<String>,
    pub chap_password: Option<String>,
    pub mutual_user: Option<String>,
    pub mutual_password: Option<String>,
}

pub async fn create_initiator(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<InitiatorReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let (_, _, iqn) = target_row(&state, &id, trace).await?;
    if !valid_iqn(&body.iqn, true) { return Err(ApiError::field(trace, "iqn", "Initiator IQN 格式不合法")); }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM iscsi_initiators WHERE target_id = ? AND iqn = ?").bind(&id).bind(&body.iqn).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "该 Initiator 已存在")); }
    if body.chap_user.is_some() != body.chap_password.is_some() { return Err(ApiError::field(trace, "chap_password", "CHAP 用户名和口令必须同时提供")); }
    if body.mutual_user.is_some() != body.mutual_password.is_some() { return Err(ApiError::field(trace, "mutual_password", "Mutual CHAP 用户名和口令必须同时提供")); }
    if let Some(p) = &body.chap_password { if p.len() < 8 { return Err(ApiError::field(trace, "chap_password", "CHAP 口令至少 8 位")); } }
    if let Some(p) = &body.mutual_password { if p.len() < 8 { return Err(ApiError::field(trace, "mutual_password", "Mutual CHAP 口令至少 8 位")); } }
    let acl = format!("/iscsi/{iqn}/tpg1/acls/{}/", body.iqn);
    targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "acls".into(), "create".into(), body.iqn.clone()], trace).await?;
    if let (Some(u), Some(p)) = (&body.chap_user, &body.chap_password) {
        if let Err(e) = targetcli(&state, &[acl.clone(), "set".into(), "auth".into(), format!("userid={u}"), format!("password={p}")], trace).await {
            let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "acls".into(), "delete".into(), body.iqn.clone()], trace).await;
            return Err(e);
        }
    }
    if let (Some(u), Some(p)) = (&body.mutual_user, &body.mutual_password) {
        if let Err(e) = targetcli(&state, &[acl.clone(), "set".into(), "auth".into(), format!("userid_mutual={u}"), format!("password_mutual={p}")], trace).await {
            let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "acls".into(), "delete".into(), body.iqn.clone()], trace).await;
            return Err(e);
        }
    }
    saveconfig(&state, trace).await;
    let seal = |v: &Option<String>| -> ApiResult<Option<String>> { match v { Some(s) => Ok(Some(state.master_key.seal(s.as_bytes()).map_err(|_| internal(trace))?)), None => Ok(None) } };
    let chap_enc = seal(&body.chap_password)?; let mutual_enc = seal(&body.mutual_password)?;
    let init_id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO iscsi_initiators (id, target_id, iqn, chap_user, chap_password_enc, mutual_user, mutual_password_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&init_id).bind(&id).bind(&body.iqn).bind(&body.chap_user).bind(chap_enc).bind(&body.mutual_user).bind(mutual_enc).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "iscsi.initiator.create", "iscsi_initiator", Some(&init_id), json!({"target_iqn": iqn, "initiator_iqn": body.iqn, "chap": body.chap_user.is_some(), "mutual_chap": body.mutual_user.is_some()})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": init_id, "iqn": body.iqn, "chap_enabled": body.chap_user.is_some(), "mutual_chap": body.mutual_user.is_some()}))))
}

pub async fn delete_initiator(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath((id, init_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let (_, _, iqn) = target_row(&state, &id, trace).await?;
    let init_iqn: Option<String> = sqlx::query_scalar("SELECT iqn FROM iscsi_initiators WHERE id = ? AND target_id = ?").bind(&init_id).bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let init_iqn = init_iqn.ok_or_else(|| nf(trace, "Initiator"))?;
    let _ = targetcli(&state, &["/iscsi".into(), iqn.clone(), "tpg1".into(), "acls".into(), "delete".into(), init_iqn.clone()], trace).await;
    saveconfig(&state, trace).await;
    sqlx::query("DELETE FROM iscsi_initiators WHERE id = ? AND target_id = ?").bind(&init_id).bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "iscsi.initiator.delete", "iscsi_initiator", Some(&init_id), json!({"initiator_iqn": init_iqn})).await;
    Ok(Json(json!({"deleted": true, "id": init_id})))
}

pub async fn summary(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let targets: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM iscsi_targets").fetch_one(&state.pool).await.unwrap_or(0);
    let luns: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM iscsi_luns").fetch_one(&state.pool).await.unwrap_or(0);
    let inits: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM iscsi_initiators").fetch_one(&state.pool).await.unwrap_or(0);
    let caps = priv_exec(&state, "targetcli", &["ls".into(), "/iscsi".into()], None, trace).await.map(|o| o.ok && !o.stderr.contains("No such")).unwrap_or(false);
    Ok(Json(json!({"targets": targets, "luns": luns, "initiators": inits, "targetcli_available": caps, "default_deny_unknown": true})))
}
