//! A-73/A-74/A-75: portable configuration backups, restore protection release, verification plans and health reports.
use std::path::PathBuf;
use axum::{Extension, Json, extract::{Path as AxPath, Query, State}, http::{HeaderMap, StatusCode, header}, response::Response};
use axum::body::Body;
use axum::response::IntoResponse;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::{Aead, Payload}};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{AppState, error::{ApiError, ApiResult}, nas_common::{NasJson, audit_action, iso_now, new_id, require_cap, row_opt_str, row_str}, request_id::RequestId};

fn internal(t: &str) -> ApiError { ApiError::internal(t) }
fn nf(t: &str, what: &str) -> ApiError { ApiError::new(t, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }
fn owner_required(t: &str) -> ApiError { ApiError::new(t, StatusCode::FORBIDDEN, "LINAS-OWNER-REQUIRED", "仅所有者可执行", "该操作仅 Owner 可执行") }
fn check_owner(ctx: &crate::auth::AuthContext, t: &str) -> ApiResult<()> { if ctx.effective_role != crate::auth::Role::Owner { return Err(owner_required(t)); } Ok(()) }
fn verify_current_password(ctx: &crate::auth::AuthContext, password: &str, t: &str) -> ApiResult<()> {
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    if hash.is_empty() || !crate::crypto::verify_password(password, hash) {
        return Err(ApiError::new(t, StatusCode::UNAUTHORIZED, "LINAS-REAUTH-FAILED", "身份复核失败", "当前账户口令不正确"));
    }
    Ok(())
}

const TABLES: &[&str] = &[
    "users", "groups", "group_members", "role_bindings", "passkeys", "system_settings", "storage_pools", "storage_datasets",
    "storage_snapshots", "snapshot_policies", "shares", "share_acls", "share_links", "firewall_rules", "port_forwards", "proxy_rules",
    "apps", "vms", "backup_targets", "backup_jobs", "backup_runs", "scheduled_tasks", "webhooks", "notifications", "alert_rules",
    "iscsi_targets", "iscsi_luns", "iscsi_initiators", "media_libraries", "ddns_configs", "dns_acme", "app_repositories", "app_catalog",
    "app_governance", "static_routes", "protocol_settings", "sftp_group_policies", "ssh_access_rules", "registry_credentials",
    "fan_policies", "saved_searches", "backup_verify_plans", "config_backup_restore_marker"
];
const SECRET_HINTS: &[&str] = &["password", "secret", "token_hash", "private_key", "totp", "recovery", "passkey", "credential", "chap_"];
fn is_secret_column(c: &str) -> bool { let l = c.to_ascii_lowercase(); SECRET_HINTS.iter().any(|h| l.contains(h)) }
fn dir(state: &AppState) -> PathBuf { state.config.data_dir.join("config-backups") }
fn sha_hex(b: &[u8]) -> String { format!("{:x}", Sha256::digest(b)) }
fn version() -> String { std::env::var("LINAS_VERSION").unwrap_or_else(|_| option_env!("CARGO_PKG_VERSION").unwrap_or("dev").to_string()) }

fn encrypt_envelope(plain: &[u8], pass: &str) -> Result<Value, String> {
    let mut salt = [0u8; 16]; let mut nonce = [0u8; 12]; rand::thread_rng().fill_bytes(&mut salt); rand::thread_rng().fill_bytes(&mut nonce);
    let mut key = [0u8; 32];
    argon2::Argon2::default().hash_password_into(pass.as_bytes(), &salt, &mut key).map_err(|e| e.to_string())?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let ct = cipher.encrypt((&nonce).into(), Payload { msg: plain, aad: b"linas-config-v1" }).map_err(|_| "加密失败".to_string())?;
    Ok(json!({"format":"linas-config-envelope","version":1,"encrypted":true,"kdf":{"alg":"argon2id","salt":STANDARD.encode(salt)},"nonce":STANDARD.encode(nonce),"ciphertext":STANDARD.encode(ct)}))
}
fn decrypt_envelope(v: &Value, pass: &str) -> Result<Vec<u8>, String> {
    let salt = STANDARD.decode(v["kdf"]["salt"].as_str().ok_or("缺少盐值")?).map_err(|e| e.to_string())?;
    let nonce = STANDARD.decode(v["nonce"].as_str().ok_or("缺少 nonce")?).map_err(|e| e.to_string())?;
    let ct = STANDARD.decode(v["ciphertext"].as_str().ok_or("缺少密文")?).map_err(|e| e.to_string())?;
    if nonce.len() != 12 { return Err("nonce 长度无效".into()); }
    let mut key = [0u8; 32];
    argon2::Argon2::default().hash_password_into(pass.as_bytes(), &salt, &mut key).map_err(|e| e.to_string())?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    cipher.decrypt(nonce.as_slice().into(), Payload { msg: &ct, aad: b"linas-config-v1" }).map_err(|_| "口令错误或备份文件已被篡改".to_string())
}

async fn table_columns(state: &AppState, table: &str) -> Vec<String> {
    let q = format!("PRAGMA table_info({table})");
    sqlx::query(&q).fetch_all(&state.pool).await.unwrap_or_default().iter().map(|r| row_str(r, "name")).collect()
}

async fn build_export(state: &AppState, include_sensitive: bool) -> Result<(Value, Vec<String>), String> {
    let mut tables = serde_json::Map::new(); let mut omitted = Vec::new();
    for table in TABLES {
        if *table == "config_backup_restore_marker" { continue; }
        let cols = table_columns(state, table).await;
        if cols.is_empty() { continue; }
        let selected: Vec<String> = if include_sensitive { cols.clone() } else { cols.iter().filter(|c| !is_secret_column(c)).cloned().collect() };
        if selected.len() != cols.len() { omitted.push(format!("{}:{}", table, cols.iter().filter(|c| is_secret_column(c)).cloned().collect::<Vec<_>>().join(","))); }
        if selected.is_empty() { continue; }
        let sql = format!("SELECT {} FROM {}", selected.iter().map(|c| format!("\"{}\"", c)).collect::<Vec<_>>().join(", "), table);
        let rows = sqlx::query(&sql).fetch_all(&state.pool).await.map_err(|e| e.to_string())?;
        let mut arr = Vec::new();
        for r in rows {
            let mut obj = serde_json::Map::new();
            for c in &selected {
                let v: Option<String> = r.try_get_unchecked::<Option<String>, _>(c.as_str()).ok().flatten().or_else(|| r.try_get_unchecked::<Option<i64>, _>(c.as_str()).ok().flatten().map(|x| x.to_string())).or_else(|| r.try_get_unchecked::<Option<f64>, _>(c.as_str()).ok().flatten().map(|x| x.to_string()));
                let val = v.map(|s| if s=="true"||s=="false" { json!(s) } else { json!(s) }).unwrap_or(Value::Null);
                obj.insert(c.clone(), val);
            }
            arr.push(Value::Object(obj));
        }
        tables.insert(table.to_string(), json!({"columns": selected, "rows": arr}));
    }
    Ok((json!({"format":"linas-config-backup","version":1,"system_version":version(),"created_at":iso_now(),"include_sensitive":include_sensitive,"omitted_columns":omitted,"tables":tables}), omitted))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportReq { pub name: String, #[serde(default)] pub include_sensitive: bool, #[serde(default)] pub passphrase: Option<String>, pub current_password: String }
pub async fn export_config(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ExportReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0; require_cap(&ctx, t, "backup.manage")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 { return Err(ApiError::field(t, "name", "名称长度必须为 1–64")); }
    verify_current_password(&ctx, &body.current_password, t)?;
    if body.include_sensitive { check_owner(&ctx, t)?; let p = body.passphrase.as_deref().unwrap_or(""); if p.chars().count() < 12 { return Err(ApiError::field(t, "passphrase", "含敏感项的备份口令至少 12 位")); } }
    let (doc, omitted) = build_export(&state, body.include_sensitive).await.map_err(|_| internal(t))?;
    let plain = serde_json::to_vec(&doc).map_err(|_| internal(t))?;
    if plain.len() > 100 * 1024 * 1024 { return Err(ApiError::new(t, StatusCode::PAYLOAD_TOO_LARGE, "LINAS-CONFIG-TOO-LARGE", "配置备份过大", "配置备份超过 100 MiB")); }
    let (bytes, encrypted, ext) = match body.passphrase.as_deref() { Some(p) if !p.is_empty() => (serde_json::to_vec(&encrypt_envelope(&plain, p).map_err(|_| internal(t))?).map_err(|_| internal(t))?, true, "linasconfig.enc"), _ => (plain, false, "linasconfig") };
    let id = new_id(); let d = dir(&state); tokio::fs::create_dir_all(&d).await.map_err(|_| internal(t))?;
    let path = d.join(format!("{id}.{ext}"));
    tokio::fs::write(&path, &bytes).await.map_err(|_| internal(t))?;
    let now = iso_now(); let sha = sha_hex(&bytes);
    let meta = json!({"encrypted":encrypted,"include_sensitive":body.include_sensitive,"system_version":version(),"omitted_columns":omitted,"table_count":doc["tables"].as_object().map(|m| m.len()).unwrap_or(0)});
    sqlx::query("INSERT INTO config_backups (id, name, kind, path, sha256, size_bytes, status, meta_json, created_by, created_at) VALUES (?, ?, 'full', ?, ?, ?, 'ready', ?, ?, ?)")
        .bind(&id).bind(name).bind(path.to_string_lossy().to_string()).bind(&sha).bind(bytes.len() as i64).bind(meta.to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state, &headers, &ctx, "backup.config.export", "config_backup", Some(&id), json!({"include_sensitive":body.include_sensitive,"encrypted":encrypted,"sha256":sha})).await;
    Ok((StatusCode::CREATED, Json(json!({"id":id,"name":name,"size_bytes":bytes.len(),"sha256":sha,"encrypted":encrypted,"include_sensitive":body.include_sensitive,"status":"ready","created_at":now,"omitted_columns":omitted}))))
}
/// A-98：系统更新前自动创建不含敏感项的配置快照，保留最近 3 份。
pub async fn create_update_snapshot(state: &AppState, created_by: &str) -> Result<Value, String> {
    let (doc, omitted) = build_export(state, false).await?;
    let plain = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
    if plain.len() > 100 * 1024 * 1024 { return Err("配置快照超过 100 MiB".into()); }
    let id = new_id(); let d = dir(state); tokio::fs::create_dir_all(&d).await.map_err(|e| e.to_string())?;
    let path = d.join(format!("{id}.linasconfig"));
    tokio::fs::write(&path, &plain).await.map_err(|e| e.to_string())?;
    let now = iso_now(); let sha = sha_hex(&plain);
    let meta = json!({"encrypted":false,"include_sensitive":false,"auto":true,"reason":"system_update","system_version":version(),"omitted_columns":omitted,"table_count":doc["tables"].as_object().map(|m| m.len()).unwrap_or(0)});
    sqlx::query("INSERT INTO config_backups (id, name, kind, path, sha256, size_bytes, status, meta_json, created_by, created_at) VALUES (?, ?, 'update', ?, ?, ?, 'ready', ?, ?, ?)")
        .bind(&id).bind("系统更新前自动快照").bind(path.to_string_lossy().to_string()).bind(&sha).bind(plain.len() as i64).bind(meta.to_string()).bind(created_by).bind(&now)
        .execute(&state.pool).await.map_err(|e| e.to_string())?;
    // 保留最近 3 份自动更新快照；更早的标记删除并清理文件（失败日志不阻断更新）。
    let old = sqlx::query("SELECT id, path FROM config_backups WHERE kind = 'update' AND status != 'deleted' ORDER BY created_at DESC LIMIT -1 OFFSET 3")
        .fetch_all(&state.pool).await.unwrap_or_default();
    for row in old {
        let old_id = row_str(&row, "id"); let old_path = row_str(&row, "path");
        let _ = tokio::fs::remove_file(&old_path).await;
        let _ = sqlx::query("UPDATE config_backups SET status = 'deleted' WHERE id = ?").bind(&old_id).execute(&state.pool).await;
    }
    Ok(json!({"id": id, "name": "系统更新前自动快照", "sha256": sha, "size_bytes": plain.len(), "include_sensitive": false, "created_at": now}))
}

fn backup_view(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"kind":row_str(r,"kind"),"sha256":row_str(r,"sha256"),"size_bytes":r.try_get::<i64,_>("size_bytes").unwrap_or(0),"status":row_str(r,"status"),"meta":serde_json::from_str::<Value>(&row_str(r,"meta_json")).unwrap_or(json!({})),"created_by":row_str(r,"created_by"),"created_at":row_str(r,"created_at"),"verified_at":row_opt_str(r,"verified_at")})
}
pub async fn list_config_backups(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let rows = sqlx::query("SELECT id,name,kind,path,sha256,size_bytes,status,meta_json,created_by,created_at,verified_at FROM config_backups WHERE status != 'deleted' ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(json!({"items": rows.iter().map(backup_view).collect::<Vec<_>>()})))
}
pub async fn get_config_backup(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let r = sqlx::query("SELECT id,name,kind,path,sha256,size_bytes,status,meta_json,created_by,created_at,verified_at FROM config_backups WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"配置备份"))?;
    let mut v=backup_view(&r); v["path"]=json!(row_str(&r,"path")); Ok(Json(v))
}
pub async fn download_config_backup(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let r = sqlx::query("SELECT name,path,sha256,status FROM config_backups WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"配置备份"))?;
    if row_str(&r,"status")=="deleted" { return Err(nf(t,"配置备份")); }
    let bytes = tokio::fs::read(row_str(&r,"path")).await.map_err(|_| nf(t,"备份文件"))?;
    if sha_hex(&bytes) != row_str(&r,"sha256") { return Err(ApiError::new(t, StatusCode::CONFLICT, "LINAS-CONFIG-CORRUPT", "备份文件校验失败", "文件 SHA-256 与索引不一致")); }
    audit_action(&state,&headers,&ctx,"backup.config.download","config_backup",Some(&id),json!({"size_bytes":bytes.len()})).await;
    let filename = format!("{}-{}.linasconfig", row_str(&r,"name").chars().map(|c| if c.is_alphanumeric()||c=='-'||c=='_' {c} else {'_'}).collect::<String>(), &id[..8.min(id.len())]);
    Ok(Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE,"application/octet-stream").header(header::CONTENT_DISPOSITION,format!("attachment; filename=\"{filename}\"")).body(Body::from(bytes)).unwrap())
}
pub async fn verify_config_backup(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let r = sqlx::query("SELECT path,sha256 FROM config_backups WHERE id = ? AND status != 'deleted'").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"配置备份"))?;
    let path = row_str(&r,"path"); let ok = match tokio::fs::read(&path).await { Ok(b) => { let sha=sha_hex(&b); let parse_ok = serde_json::from_slice::<Value>(&b).is_ok(); (sha == row_str(&r,"sha256")) && parse_ok } Err(_) => false };
    let status = if ok {"verified"} else {"corrupt"}; let now=iso_now();
    sqlx::query("UPDATE config_backups SET status = ?, verified_at = ? WHERE id = ?").bind(status).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"backup.config.verify","config_backup",Some(&id),json!({"ok":ok})).await;
    Ok(Json(json!({"id":id,"ok":ok,"status":status,"verified_at":now})))
}
pub async fn delete_config_backup(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let r = sqlx::query("SELECT path FROM config_backups WHERE id = ? AND status != 'deleted'").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"配置备份"))?;
    let _ = tokio::fs::remove_file(row_str(&r,"path")).await;
    sqlx::query("UPDATE config_backups SET status = 'deleted' WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"backup.config.delete","config_backup",Some(&id),json!({})).await;
    Ok(Json(json!({"id":id,"deleted":true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPreflightReq { pub filename: String, pub content_base64: String, #[serde(default)] pub passphrase: Option<String> }
fn decode_backup(content_base64: &str, passphrase: Option<&str>) -> Result<(Value, bool), String> {
    let bytes = STANDARD.decode(content_base64).map_err(|_| "文件不是有效的 Base64".to_string())?;
    if bytes.len() > 100 * 1024 * 1024 { return Err("导入文件超过 100 MiB".into()); }
    let outer: Value = serde_json::from_slice(&bytes).map_err(|_| "导入文件不是有效的 JSON 配置备份".to_string())?;
    if outer["format"] == "linas-config-envelope" {
        let pass = passphrase.ok_or_else(|| "该备份已加密，请输入导出时设置的口令".to_string())?;
        let plain = decrypt_envelope(&outer, pass)?;
        let v: Value = serde_json::from_slice(&plain).map_err(|_| "解密后的备份格式无效".to_string())?;
        Ok((v, true))
    } else { Ok((outer, false)) }
}
fn validate_doc(doc: &Value) -> Result<(), String> {
    if doc["format"] != "linas-config-backup" { return Err("不是 LINAS 系统配置备份".into()); }
    if doc["version"].as_i64() != Some(1) { return Err("备份版本不受支持或高于当前系统版本".into()); }
    let tables = doc["tables"].as_object().ok_or("缺少 tables 对象")?;
    for (name, _) in tables { if !TABLES.contains(&name.as_str()) { return Err(format!("备份包含不允许导入的表：{name}")); } }
    Ok(())
}
pub async fn import_preflight(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ImportPreflightReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?; check_owner(&ctx,t)?;
    if body.filename.trim().is_empty() { return Err(ApiError::field(t,"filename","文件名不能为空")); }
    let (doc, decrypted) = decode_backup(&body.content_base64, body.passphrase.as_deref()).map_err(|e| ApiError::new(t, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-CONFIG-INVALID", "无法导入配置备份", e))?;
    validate_doc(&doc).map_err(|e| ApiError::new(t, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-CONFIG-INVALID", "不支持的配置备份", e))?;
    let tables = doc["tables"].as_object().cloned().unwrap_or_default();
    let mut summary = Vec::new(); for (name, data) in &tables { summary.push(json!({"table":name,"rows":data["rows"].as_array().map(|a| a.len()).unwrap_or(0),"columns":data["columns"]})); }
    let id=new_id(); let now=iso_now(); let d=dir(&state).join("imports"); tokio::fs::create_dir_all(&d).await.map_err(|_| internal(t))?;
    let path=d.join(format!("{id}.json")); tokio::fs::write(&path, serde_json::to_vec(&doc).map_err(|_| internal(t))?).await.map_err(|_| internal(t))?;
    let preflight=json!({"filename":body.filename,"source_system_version":doc["system_version"],"created_at":doc["created_at"],"include_sensitive":doc["include_sensitive"],"encrypted_input":decrypted,"decrypted":decrypted,"omitted_columns":doc["omitted_columns"],"tables":summary,"import_path":path.to_string_lossy(),"warnings":if doc["include_sensitive"].as_bool()==Some(true) { json!(["备份包含敏感项，导入后将替换账户凭据与密钥"]) } else { json!(["备份不含敏感项，现有敏感字段将保持不变"]) }});
    sqlx::query("INSERT INTO config_restore_jobs (id, backup_id, state, preflight_json, created_by, created_at) VALUES (?, ?, 'preflight', ?, ?, ?)").bind(&id).bind(&body.filename).bind(preflight.to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"backup.config.import.preflight","config_restore_job",Some(&id),json!({"filename":body.filename,"tables":summary.len()})).await;
    Ok((StatusCode::CREATED, Json(json!({"id":id,"state":"preflight","preflight":preflight}))))
}

async fn has_blockers(state: &AppState) -> Vec<String> {
    let mut out=Vec::new();
    let now=iso_now();
    let checks: [(&str,&str);6] = [
        ("SELECT COUNT(*) FROM backup_runs WHERE status = 'running'", "备份任务运行中"),
        ("SELECT COUNT(*) FROM backup_restore_jobs WHERE status = 'running'", "文件恢复任务运行中"),
        ("SELECT COUNT(*) FROM update_history WHERE status IN ('downloading','verifying','installing','pending','staged','running')", "系统更新进行中"),
        ("SELECT COUNT(*) FROM alert_rules WHERE 1=0", "告警"),
        ("SELECT COUNT(*) FROM config_restore_jobs WHERE state = 'applying'", "其他配置恢复进行中"),
        ("SELECT COUNT(*) FROM archive_jobs WHERE state IN ('running','cancelling')", "压缩/解压任务运行中"),
    ];
    for (sql,label) in checks { if let Ok(n)=sqlx::query_scalar::<_,i64>(sql).fetch_one(&state.pool).await { if n>0 && label!="告警" { out.push(format!("{label}（{n} 个）")); } } }
    let _=now; out
}
pub async fn restore_protection(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?; check_owner(&ctx,t)?;
    let r=sqlx::query("SELECT state, protection_released FROM config_restore_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"恢复任务"))?;
    let blockers = has_blockers(&state).await;
    Ok(Json(json!({"job_id":id,"state":row_str(&r,"state"),"protection_released":r.try_get::<i64,_>("protection_released").unwrap_or(0)!=0,"blockers":blockers,"can_release":blockers.is_empty()})))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseReq { pub current_password: String, pub confirm: String }
pub async fn release_restore_protection(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ReleaseReq>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?; check_owner(&ctx,t)?;
    verify_current_password(&ctx,&body.current_password,t)?;
    if body.confirm != "RELEASE PROTECTION" { return Err(ApiError::field(t,"confirm","请输入 RELEASE PROTECTION 确认")); }
    let r=sqlx::query("SELECT state FROM config_restore_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"恢复任务"))?;
    if row_str(&r,"state")!="preflight" { return Err(ApiError::new(t, StatusCode::CONFLICT, "LINAS-CONFIG-STATE", "恢复任务状态不允许释放保护", format!("当前状态：{}", row_str(&r,"state")))); }
    let blockers=has_blockers(&state).await; if !blockers.is_empty() { return Err(ApiError::new(t, StatusCode::CONFLICT, "LINAS-CONFIG-BLOCKED", "存在运行中任务，暂不能释放保护", blockers.join("；"))); }
    sqlx::query("UPDATE config_restore_jobs SET state = 'protection_pending', protection_released = 1 WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"backup.config.protection.release","config_restore_job",Some(&id),json!({"blockers":blockers})).await;
    Ok(Json(json!({"id":id,"state":"protection_pending","protection_released":true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyReq { pub confirm: String, #[serde(default)] pub current_password: Option<String> }
fn bind_doc_value<'q>(q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>, v: &'q Value) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    match v { Value::Null => q.bind(None::<String>), Value::String(s) => q.bind(s.as_str()), Value::Number(n) => q.bind(n.to_string()), Value::Bool(b) => q.bind(if *b { "1" } else { "0" }), _ => q.bind(None::<String>) }
}

async fn insert_doc_tx(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, doc: &Value) -> Result<(), String> {
    let tables=doc["tables"].as_object().ok_or("缺少 tables")?;
    let includes_sensitive = doc["include_sensitive"].as_bool()==Some(true);
    for (table, data) in tables {
        if !TABLES.contains(&table.as_str()) { return Err(format!("不允许的表：{table}")); }
        let cols: Vec<String> = data["columns"].as_array().ok_or("缺少 columns")?.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
        let actual = sqlx::query(&format!("PRAGMA table_info({table})")).fetch_all(&mut **tx).await.map_err(|e| e.to_string())?;
        let actual_cols: Vec<String> = actual.iter().map(|r| row_str(r,"name")).collect();
        for c in &cols { if !actual_cols.contains(c) { return Err(format!("表 {table} 不存在列 {c}")); } }
        let rows=data["rows"].as_array().ok_or("缺少 rows")?;
        let missing: Vec<String> = actual_cols.iter().filter(|c| !cols.contains(c)).cloned().collect();
        let has_id = actual_cols.iter().any(|c| c=="id") && cols.iter().any(|c| c=="id");
        if !includes_sensitive && has_id && !missing.is_empty() {
            // 非敏感快照未包含口令/密钥等列：按主键原地更新备份中存在的行，缺失列保持现状；
            // 备份中不存在的行再删除，避免 DELETE+INSERT 把敏感字段清空。
            let set_sql = format!("UPDATE {table} SET {} WHERE id = ?", cols.iter().filter(|c| c.as_str()!="id").map(|c| format!("\"{c}\" = ?")).collect::<Vec<_>>().join(", "));
            let insert_sql = format!("INSERT OR REPLACE INTO {table} ({}) VALUES ({})", cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(","), vec!["?"; cols.len()].join(","));
            let mut keep_ids: Vec<String> = Vec::new();
            for row in rows {
                let obj=row.as_object().ok_or("行必须为对象")?;
                let vals: Vec<Value> = cols.iter().map(|c| obj.get(c).cloned().unwrap_or(Value::Null)).collect();
                let id_val = obj.get("id").cloned().unwrap_or(Value::Null);
                let id_str = match &id_val { Value::String(s)=>s.clone(), Value::Number(n)=>n.to_string(), _=>return Err(format!("表 {table} 存在缺少主键 id 的行")) };
                keep_ids.push(id_str.clone());
                let mut q=sqlx::query(&set_sql);
                for (c,v) in cols.iter().zip(vals.iter()) { if c.as_str()=="id" { continue; } q=bind_doc_value(q,v); }
                q=q.bind(id_str.as_str());
                let res=q.execute(&mut **tx).await.map_err(|e| format!("更新 {table} 失败：{e}"))?;
                if res.rows_affected()==0 {
                    let mut ins=sqlx::query(&insert_sql);
                    for v in &vals { ins=bind_doc_value(ins,v); }
                    ins.execute(&mut **tx).await.map_err(|e| format!("写入 {table} 失败：{e}"))?;
                }
            }
            // 删除快照中不存在的行（分批避免 SQLite 绑定参数上限）。
            if keep_ids.is_empty() {
                sqlx::query(&format!("DELETE FROM {table}")).execute(&mut **tx).await.map_err(|e| e.to_string())?;
            } else {
                let existing: Vec<String> = sqlx::query_scalar(&format!("SELECT id FROM {table}")).fetch_all(&mut **tx).await.map_err(|e| e.to_string())?;
                for chunk in existing.chunks(400) {
                    let ids: Vec<&String> = chunk.iter().filter(|id| !keep_ids.contains(id)).collect();
                    if ids.is_empty() { continue; }
                    let ph=vec!["?"; ids.len()].join(",");
                    let del_sql=format!("DELETE FROM {table} WHERE id IN ({ph})");
                    let mut q=sqlx::query(&del_sql);
                    for id in ids { q=q.bind(id.as_str()); }
                    q.execute(&mut **tx).await.map_err(|e| format!("清理 {table} 旧行失败：{e}"))?;
                }
            }
            continue;
        }
        if !cols.is_empty() { sqlx::query(&format!("DELETE FROM {table}")).execute(&mut **tx).await.map_err(|e| e.to_string())?; }
        for row in rows {
            let obj=row.as_object().ok_or("行必须为对象")?;
            let vals: Vec<Value> = cols.iter().map(|c| obj.get(c).cloned().unwrap_or(Value::Null)).collect();
            let placeholders=vec!["?";cols.len()].join(",");
            let sql=format!("INSERT OR REPLACE INTO {table} ({}) VALUES ({placeholders})", cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(","));
            let mut q=sqlx::query(&sql);
            for v in &vals { q=bind_doc_value(q,v); }
            q.execute(&mut **tx).await.map_err(|e| format!("写入 {table} 失败：{e}"))?;
        }
    }
    Ok(())
}

/// A-98：手动更新回滚时回灌更新前自动创建的非敏感配置快照；敏感列按主键保留当前值。
pub async fn restore_update_snapshot(state: &AppState, snapshot_id: &str) -> Result<Value, String> {
    let row = sqlx::query("SELECT path, status FROM config_backups WHERE id = ? AND kind = 'update'")
        .bind(snapshot_id).fetch_optional(&state.pool).await.map_err(|e| e.to_string())?
        .ok_or_else(|| "更新前配置快照不存在".to_string())?;
    if row_str(&row, "status") == "deleted" { return Err("更新前配置快照已过期清理".into()); }
    let path = row_str(&row, "path");
    let raw = tokio::fs::read(&path).await.map_err(|e| format!("读取配置快照失败：{e}"))?;
    let doc: Value = serde_json::from_slice(&raw).map_err(|e| format!("配置快照格式无效：{e}"))?;
    validate_doc(&doc)?;
    if doc["include_sensitive"].as_bool() == Some(true) { return Err("更新前快照不得包含敏感项".into()); }
    let mut tx = state.pool.begin().await.map_err(|e| e.to_string())?;
    insert_doc_tx(&mut tx, &doc).await?;
    tx.commit().await.map_err(|e| e.to_string())?;
    let tables = doc["tables"].as_object().map(|m| m.len()).unwrap_or(0);
    Ok(json!({"snapshot_id": snapshot_id, "tables": tables, "sensitive_columns_preserved": true}))
}

pub async fn apply_restore(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ApplyReq>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?; check_owner(&ctx,t)?;
    if body.confirm != "RESTORE CONFIG" { return Err(ApiError::field(t,"confirm","请输入 RESTORE CONFIG 确认")); }
    let r=sqlx::query("SELECT state, protection_released, preflight_json FROM config_restore_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"恢复任务"))?;
    if row_str(&r,"state")!="protection_pending" || r.try_get::<i64,_>("protection_released").unwrap_or(0)==0 { return Err(ApiError::new(t, StatusCode::CONFLICT,"LINAS-CONFIG-PROTECTION","尚未释放恢复前保护","请先完成保护释放")); }
    let preflight:Value=serde_json::from_str(&row_str(&r,"preflight_json")).unwrap_or(json!({}));
    let path=preflight["import_path"].as_str().ok_or_else(|| internal(t))?;
    let doc:Value=serde_json::from_slice(&tokio::fs::read(path).await.map_err(|_| nf(t,"导入文件"))?).map_err(|_| internal(t))?;
    validate_doc(&doc).map_err(|e| ApiError::new(t,StatusCode::UNPROCESSABLE_ENTITY,"LINAS-CONFIG-INVALID","配置备份无效",e))?;
    // Pre-restore snapshot for automatic rollback on failure.
    let (snap_doc, _) = build_export(&state, true).await.map_err(|_| internal(t))?;
    let snap_path=dir(&state).join("imports").join(format!("{id}-pre-restore.json")); tokio::fs::write(&snap_path, serde_json::to_vec(&snap_doc).map_err(|_| internal(t))?).await.map_err(|_| internal(t))?;
    let prev_state=row_str(&r,"state");
    sqlx::query("UPDATE config_restore_jobs SET state = 'applying' WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    let mut tx=state.pool.begin().await.map_err(|_| internal(t))?;
    let applied=insert_doc_tx(&mut tx,&doc).await;
    let applied_err=applied.as_ref().err().cloned();
    if applied.is_ok() { if let Err(e)=tx.commit().await { let _=snap_path.clone(); return Err(ApiError::new(t,StatusCode::INTERNAL_SERVER_ERROR,"LINAS-CONFIG-APPLY","配置应用失败",e.to_string())); } }
    else {
        let _=tx.rollback().await;
        let mut rtx=state.pool.begin().await.map_err(|_| internal(t))?;
        let rollback=insert_doc_tx(&mut rtx,&snap_doc).await;
        let _=rtx.commit().await;
        sqlx::query("UPDATE config_restore_jobs SET state = ?, result_json = ? WHERE id = ?").bind(prev_state).bind(json!({"rollback_attempted":true,"rollback_ok":rollback.is_ok(),"error":applied_err.clone()}).to_string()).bind(&id).execute(&state.pool).await.ok();
        return Err(ApiError::new(t,StatusCode::UNPROCESSABLE_ENTITY,"LINAS-CONFIG-APPLY","配置恢复失败，已回滚",applied_err.unwrap_or_default()));
    }
    let now=iso_now();
    sqlx::query("UPDATE config_restore_jobs SET state = 'completed', applied_at = ?, result_json = ? WHERE id = ?").bind(&now).bind(json!({"tables":doc["tables"].as_object().map(|m| m.len()).unwrap_or(0),"pre_restore_snapshot":snap_path.to_string_lossy(),"requires_reboot":true}).to_string()).bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    let _=tokio::fs::remove_file(path).await;
    audit_action(&state,&headers,&ctx,"backup.config.restore.apply","config_restore_job",Some(&id),json!({"requires_reboot":true})).await;
    let _ = state.event_tx.send(json!({"type":"config.restore.completed","job_id":id,"message":"系统配置已恢复，请重启系统以应用网络与凭据配置"}));
    Ok(Json(json!({"id":id,"state":"completed","applied_at":now,"requires_reboot":true,"pre_restore_snapshot":snap_path.to_string_lossy()})))
}
pub async fn list_restore_jobs(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let rows=sqlx::query("SELECT id, backup_id, state, preflight_json, result_json, protection_released, created_by, created_at, applied_at FROM config_restore_jobs ORDER BY created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(json!({"items":rows.iter().map(|r| json!({"id":row_str(r,"id"),"backup_id":row_str(r,"backup_id"),"state":row_str(r,"state"),"preflight":serde_json::from_str::<Value>(&row_str(r,"preflight_json")).unwrap_or(json!({})),"result":serde_json::from_str::<Value>(&row_str(r,"result_json")).unwrap_or(json!({})),"protection_released":r.try_get::<i64,_>("protection_released").unwrap_or(0)!=0,"created_by":row_str(r,"created_by"),"created_at":row_str(r,"created_at"),"applied_at":row_opt_str(r,"applied_at")})).collect::<Vec<_>>()})))
}
pub async fn get_restore_job(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let r=sqlx::query("SELECT id, backup_id, state, preflight_json, result_json, protection_released, created_by, created_at, applied_at FROM config_restore_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(t))?.ok_or_else(|| nf(t,"恢复任务"))?;
    let blockers=has_blockers(&state).await;
    Ok(Json(json!({"id":row_str(&r,"id"),"backup_id":row_str(&r,"backup_id"),"state":row_str(&r,"state"),"preflight":serde_json::from_str::<Value>(&row_str(&r,"preflight_json")).unwrap_or(json!({})),"result":serde_json::from_str::<Value>(&row_str(&r,"result_json")).unwrap_or(json!({})),"protection_released":r.try_get::<i64,_>("protection_released").unwrap_or(0)!=0,"blockers":blockers,"created_at":row_str(&r,"created_at"),"applied_at":row_opt_str(&r,"applied_at")})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanReq { pub name: String, #[serde(default)] pub target_id: Option<String>, #[serde(default = "default_sched")] pub schedule: String, #[serde(default)] pub ignore_protection: bool, #[serde(default = "default_enabled")] pub enabled: bool }
fn default_sched()->String{"0 3 * * 0".into()} fn default_enabled()->bool{true}
fn valid_cron(s:&str)->bool{ let p:Vec<&str>=s.split_whitespace().collect(); p.len()==5 && p.iter().all(|x| x.chars().all(|c| c.is_ascii_digit()||"*/,-".contains(c))) }
pub async fn list_verify_plans(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let rows=sqlx::query("SELECT id,name,target_id,schedule,ignore_protection,enabled,last_run_at,last_status,created_at,updated_at FROM backup_verify_plans ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(json!({"items":rows.iter().map(|r| json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"target_id":row_opt_str(r,"target_id"),"schedule":row_str(r,"schedule"),"ignore_protection":r.try_get::<i64,_>("ignore_protection").unwrap_or(0)!=0,"enabled":r.try_get::<i64,_>("enabled").unwrap_or(1)!=0,"last_run_at":row_opt_str(r,"last_run_at"),"last_status":row_opt_str(r,"last_status"),"created_at":row_str(r,"created_at"),"updated_at":row_str(r,"updated_at")})).collect::<Vec<_>>()})))
}
pub async fn create_verify_plan(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(b): NasJson<PlanReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    if b.name.trim().is_empty()||b.name.chars().count()>64{return Err(ApiError::field(t,"name","名称长度必须为 1–64"));}
    if !valid_cron(&b.schedule){return Err(ApiError::field(t,"schedule","计划必须是 5 段 cron 表达式"));}
    let id=new_id(); let now=iso_now();
    sqlx::query("INSERT INTO backup_verify_plans (id,name,target_id,schedule,ignore_protection,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)").bind(&id).bind(b.name.trim()).bind(&b.target_id).bind(&b.schedule).bind(if b.ignore_protection{1}else{0}).bind(if b.enabled{1}else{0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"backup.verify_plan.create","backup_verify_plan",Some(&id),json!({"name":b.name,"schedule":b.schedule,"ignore_protection":b.ignore_protection})).await;
    Ok((StatusCode::CREATED,Json(json!({"id":id,"name":b.name,"schedule":b.schedule,"ignore_protection":b.ignore_protection,"enabled":b.enabled}))))
}
pub async fn update_verify_plan(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(b): NasJson<PlanReq>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    if b.name.trim().is_empty()||!valid_cron(&b.schedule){return Err(ApiError::field(t,"schedule","计划格式无效"));}
    let res=sqlx::query("UPDATE backup_verify_plans SET name=?, target_id=?, schedule=?, ignore_protection=?, enabled=?, updated_at=? WHERE id=?").bind(b.name.trim()).bind(&b.target_id).bind(&b.schedule).bind(if b.ignore_protection{1}else{0}).bind(if b.enabled{1}else{0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    if res.rows_affected()==0{return Err(nf(t,"校验计划"));}
    audit_action(&state,&headers,&ctx,"backup.verify_plan.update","backup_verify_plan",Some(&id),json!({"name":b.name,"schedule":b.schedule})).await;
    Ok(Json(json!({"id":id,"updated":true})))
}
pub async fn delete_verify_plan(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let res=sqlx::query("DELETE FROM backup_verify_plans WHERE id=?").bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    if res.rows_affected()==0{return Err(nf(t,"校验计划"));}
    audit_action(&state,&headers,&ctx,"backup.verify_plan.delete","backup_verify_plan",Some(&id),json!({})).await;
    Ok(Json(json!({"id":id,"deleted":true})))
}
pub async fn run_verify_plan(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let v=run_verify_plan_internal(&state,&id,&ctx.user.id,None).await?;
    audit_action(&state,&headers,&ctx,"backup.verify_plan.run","backup_verify_plan",Some(&id),json!({"status":v["status"],"checked":v["checked_objects"],"problems":v["problems"]})).await;
    Ok(Json(v))
}
pub async fn run_verify_plan_internal(state:&AppState,id:&str,operator_id:&str,trigger:Option<&str>)->ApiResult<Value>{
    let plan=sqlx::query("SELECT target_id, ignore_protection FROM backup_verify_plans WHERE id=? AND enabled=1").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal("verify"))?.ok_or_else(|| nf("verify","校验计划"))?;
    let target=row_opt_str(&plan,"target_id"); let ignore=plan.try_get::<i64,_>("ignore_protection").unwrap_or(0)!=0;
    let started=std::time::Instant::now(); let mut problems=Vec::new();
    let db_ok: String = sqlx::query_scalar("PRAGMA integrity_check").fetch_one(&state.pool).await.unwrap_or_else(|e| e.to_string());
    if db_ok!="ok" { problems.push(format!("数据库完整性检查失败：{db_ok}")); }
    let rows=sqlx::query("SELECT id, path, sha256, status FROM config_backups WHERE status IN ('ready','verified')").fetch_all(&state.pool).await.map_err(|_| internal("verify"))?;
    let mut checked=0; for r in rows { checked+=1; let ok=match tokio::fs::read(row_str(&r,"path")).await { Ok(b)=>sha_hex(&b)==row_str(&r,"sha256"), Err(_)=>false }; if !ok { problems.push(format!("配置备份 {} 校验失败",row_str(&r,"id"))); if target.is_none() { sqlx::query("UPDATE config_backups SET status='corrupt' WHERE id=?").bind(row_str(&r,"id")).execute(&state.pool).await.ok(); } } }
    if let Some(tid)=&target { let exists_backup: Option<i64>=sqlx::query_scalar("SELECT COUNT(*) FROM backup_targets WHERE id=?").bind(tid).fetch_optional(&state.pool).await.unwrap_or(Some(0)); if exists_backup.unwrap_or(0)==0 { problems.push(format!("备份目标 {tid} 不存在或不可达")); } }
    if !ignore && !problems.is_empty() { if let Some(tid)=&target { let protected:i64=sqlx::query_scalar("SELECT COUNT(*) FROM backup_jobs WHERE target_id=? AND enabled=1").bind(tid).fetch_one(&state.pool).await.unwrap_or(0); if protected>0 { problems.push(format!("目标受 {} 个启用备份任务保护；如需强制校验请开启忽略保护", protected)); } } }
    let status=if problems.is_empty(){"success"}else{"failed"}; let now=iso_now(); let report_id=new_id();
    let summary=if problems.is_empty(){format!("完整性校验通过，检查 {checked} 份配置备份")}else{problems.join("；")};
    sqlx::query("INSERT INTO backup_verify_reports (id,job_id,target_id,mode,status,checked_objects,duration_ms,summary,operator_id,created_at,finished_at) VALUES (?,?,'verify-plan','quick',?,?,?,?,?,?,?)")
        .bind(&report_id).bind(id).bind(status).bind(checked as i64).bind(started.elapsed().as_millis() as i64).bind(&summary).bind(operator_id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal("verify"))?;
    sqlx::query("UPDATE backup_verify_plans SET last_run_at=?, last_status=? WHERE id=?").bind(&now).bind(status).bind(id).execute(&state.pool).await.map_err(|_| internal("verify"))?;
    Ok(json!({"plan_id":id,"report_id":report_id,"status":status,"checked_objects":checked,"problems":problems,"duration_ms":started.elapsed().as_millis(),"trigger":trigger}))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityActionReq { pub action: String, #[serde(default)] pub verify_report_id: Option<String>, #[serde(default)] pub target_id: Option<String>, #[serde(default)] pub note: String }
pub async fn create_integrity_action(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(b): NasJson<IntegrityActionReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    if !["mark_corrupt","quarantine","repair","restore_from_snapshot"].contains(&b.action.as_str()){return Err(ApiError::field(t,"action","不支持的处置动作"));}
    if b.note.chars().count()>500{return Err(ApiError::field(t,"note","备注过长"));}
    let id=new_id(); let now=iso_now();
    if b.action=="mark_corrupt" { if let Some(tid)=&b.target_id { sqlx::query("UPDATE config_backups SET status='corrupt' WHERE id=?").bind(tid).execute(&state.pool).await.map_err(|_| internal(t))?; } }
    sqlx::query("INSERT INTO backup_integrity_actions (id,verify_report_id,target_id,action,note,created_by,created_at) VALUES (?,?,?,?,?,?,?)").bind(&id).bind(&b.verify_report_id).bind(&b.target_id).bind(&b.action).bind(&b.note).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"backup.integrity.action","backup_integrity_action",Some(&id),json!({"action":b.action,"target_id":b.target_id})).await;
    Ok((StatusCode::CREATED,Json(json!({"id":id,"action":b.action,"created_at":now}))))
}
pub async fn list_verify_reports_ext(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let rows=sqlx::query("SELECT id,job_id,target_id,mode,status,checked_objects,duration_ms,summary,operator_id,created_at,finished_at FROM backup_verify_reports ORDER BY created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    let actions=sqlx::query("SELECT id,verify_report_id,target_id,action,note,created_by,created_at FROM backup_integrity_actions ORDER BY created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(json!({"reports":rows.iter().map(|r| json!({"id":row_str(r,"id"),"job_id":row_str(r,"job_id"),"target_id":row_str(r,"target_id"),"mode":row_str(r,"mode"),"status":row_str(r,"status"),"checked_objects":r.try_get::<i64,_>("checked_objects").unwrap_or(0),"duration_ms":r.try_get::<i64,_>("duration_ms").unwrap_or(0),"summary":row_str(r,"summary"),"created_at":row_str(r,"created_at")})).collect::<Vec<_>>(),"actions":actions.iter().map(|r| json!({"id":row_str(r,"id"),"verify_report_id":row_opt_str(r,"verify_report_id"),"target_id":row_opt_str(r,"target_id"),"action":row_str(r,"action"),"note":row_str(r,"note"),"created_by":row_str(r,"created_by"),"created_at":row_str(r,"created_at")})).collect::<Vec<_>>()})))
}
pub async fn health_report(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<std::collections::HashMap<String,String>>) -> ApiResult<Response> {
    let t=&req.0; require_cap(&ctx,t,"backup.manage")?;
    let jobs: i64=sqlx::query_scalar("SELECT COUNT(*) FROM backup_jobs WHERE enabled=1").fetch_one(&state.pool).await.unwrap_or(0);
    let targets: i64=sqlx::query_scalar("SELECT COUNT(*) FROM backup_targets").fetch_one(&state.pool).await.unwrap_or(0);
    let runs=sqlx::query("SELECT status, started_at FROM backup_runs ORDER BY started_at DESC LIMIT 20").fetch_all(&state.pool).await.unwrap_or_default();
    let ok_runs=runs.iter().filter(|r| matches!(row_str(r,"status").as_str(),"success"|"completed")).count();
    let last_ok:Option<String>=sqlx::query_scalar("SELECT MAX(finished_at) FROM backup_runs WHERE status IN ('success','completed')").fetch_optional(&state.pool).await.ok().flatten();
    let last_restore:Option<String>=sqlx::query_scalar("SELECT MAX(finished_at) FROM backup_restore_jobs WHERE status='success'").fetch_optional(&state.pool).await.ok().flatten();
    let corrupt:i64=sqlx::query_scalar("SELECT COUNT(*) FROM config_backups WHERE status='corrupt'").fetch_one(&state.pool).await.unwrap_or(0);
    let plans=sqlx::query("SELECT id,name,schedule,last_run_at,last_status,enabled FROM backup_verify_plans ORDER BY created_at DESC").fetch_all(&state.pool).await.unwrap_or_default();
    let report=json!({"generated_at":iso_now(),"summary":{"enabled_jobs":jobs,"targets":targets,"recent_success_rate":if runs.is_empty(){Value::Null}else{json!(ok_runs as f64 / runs.len() as f64)},"recent_runs":runs.len(),"recent_success":ok_runs,"last_successful_backup":last_ok,"last_successful_restore":last_restore,"corrupt_config_backups":corrupt},"verify_plans":plans.iter().map(|r| json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"schedule":row_str(r,"schedule"),"last_run_at":row_opt_str(r,"last_run_at"),"last_status":row_opt_str(r,"last_status"),"enabled":r.try_get::<i64,_>("enabled").unwrap_or(1)!=0})).collect::<Vec<_>>()});
    if q.get("format").map(String::as_str)==Some("html") {
        let html=format!("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>LINAS 备份健康报告</title><style>body{{font-family:system-ui,sans-serif;margin:32px;color:#111}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:8px;text-align:left}}</style></head><body><h1>LINAS 备份健康报告</h1><p>生成时间：{}</p><table><tr><th>启用备份任务</th><td>{}</td></tr><tr><th>备份目标</th><td>{}</td></tr><tr><th>最近 20 次成功率</th><td>{} / {}（{}%）</td></tr><tr><th>最近成功备份</th><td>{}</td></tr><tr><th>最近成功恢复演练</th><td>{}</td></tr><tr><th>损坏的配置备份</th><td>{}</td></tr></table><h2>校验计划</h2><pre>{}</pre></body></html>", report["generated_at"].as_str().unwrap_or(""), jobs,targets,ok_runs,runs.len(), if runs.is_empty(){0}else{ok_runs*100/runs.len()}, last_ok.unwrap_or_else(||"无".into()), last_restore.unwrap_or_else(||"无".into()), corrupt, serde_json::to_string_pretty(&report["verify_plans"]).unwrap_or_default());
        return Ok(Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE,"text/html; charset=utf-8").header(header::CONTENT_DISPOSITION,"inline; filename=\"linas-backup-health.html\"").body(Body::from(html)).unwrap());
    }
    Ok(Json(report).into_response())
}
pub async fn verify_plans_tick(state: &AppState) {
    let now=chrono::Utc::now();
    let minute=now.format("%Y-%m-%d %H:%M").to_string();
    let plans=sqlx::query("SELECT id,schedule,last_run_at FROM backup_verify_plans WHERE enabled=1").fetch_all(&state.pool).await.unwrap_or_default();
    for p in plans {
        let schedule=row_str(&p,"schedule");
        if !crate::p5::cron_matches(&schedule,now) { continue; }
        if row_opt_str(&p,"last_run_at").as_deref().and_then(|v|v.get(0..16))==Some(minute.as_str()) { continue; }
        let id=row_str(&p,"id");
        if run_verify_plan_internal(state,&id,"system",Some("schedule")).await.is_err() {
            let _=sqlx::query("UPDATE backup_verify_plans SET last_run_at=?, last_status='failed' WHERE id=?").bind(iso_now()).bind(&id).execute(&state.pool).await;
        }
    }
}
