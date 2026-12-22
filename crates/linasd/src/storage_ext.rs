use std::collections::HashMap;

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
    nas_common::{NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, priv_write_file, require_cap, row_opt_str, row_str, valid_name},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }

async fn encrypted_row(state: &AppState, id: &str, trace: &str) -> ApiResult<(String, String, String, String, Option<String>)> {
    let r = sqlx::query("SELECT d.id, d.pool_id, d.name, d.mount_path, d.encryption_key_enc FROM storage_datasets d WHERE d.id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "数据集"))?;
    Ok((row_str(&r, "id"), row_str(&r, "pool_id"), row_str(&r, "name"), row_str(&r, "mount_path"), row_opt_str(&r, "encryption_key_enc")))
}

async fn write_key(state: &AppState, id: &str, passphrase: &str, trace: &str) -> ApiResult<String> {
    let path = format!("/run/linas/zfs-key-{id}.key");
    priv_write_file(state, &path, passphrase, 0o600, trace).await?;
    Ok(path)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockReq { pub passphrase: Option<String> }

pub async fn unlock_dataset(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<UnlockReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.operate")?;
    let (id, pool, name, _, sealed) = encrypted_row(&state, &id, trace).await?;
    let zfs_name = format!("{pool}/{name}");
    let passphrase = if let Some(p) = body.passphrase { p } else {
        let raw = sealed.as_deref().ok_or_else(|| ApiError::field(trace, "passphrase", "该数据集不是加密数据集"))?;
        String::from_utf8(state.master_key.open(raw).map_err(|_| internal(trace))?).map_err(|_| internal(trace))?
    };
    if passphrase.is_empty() { return Err(ApiError::field(trace, "passphrase", "恢复口令不能为空")); }
    let key_path = write_key(&state, &id, &passphrase, trace).await?;
    let _ = priv_exec(&state, "zfs", &["set".into(), format!("keylocation=file://{key_path}"), zfs_name.clone()], None, trace).await;
    let load = priv_exec(&state, "zfs", &["load-key".into(), zfs_name.clone()], None, trace).await?;
    if !load.ok { let _ = tokio::fs::remove_file(&key_path).await; return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-ENC-KEY", "无法解锁加密数据集", load.stderr.trim().chars().take(200).collect::<String>())); }
    let mount = priv_exec(&state, "zfs", &["mount".into(), zfs_name.clone()], None, trace).await?;
    if !mount.ok { return Err(bad_cmd_error(trace, "挂载数据集", &mount)); }
    let _ = priv_exec(&state, "chown", &["985:985".into(), pool_mount(&state, &id, trace).await.unwrap_or_default()], None, trace).await;
    let now = iso_now();
    sqlx::query("UPDATE storage_datasets SET locked = 0, updated_at = ? WHERE id = ?").bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "storage.dataset.unlock", "storage_dataset", Some(&id), json!({"zfs_name": zfs_name})).await;
    Ok(Json(json!({"unlocked": true, "id": id, "zfs_name": zfs_name})))
}

async fn pool_mount(state: &AppState, id: &str, _trace: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT mount_path FROM storage_datasets WHERE id = ?").bind(id).fetch_optional(&state.pool).await.ok().flatten()
}

pub async fn lock_dataset(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.operate")?;
    let (id, pool, name, _, _) = encrypted_row(&state, &id, trace).await?;
    let zfs_name = format!("{pool}/{name}");
    let _ = priv_exec(&state, "zfs", &["unmount".into(), zfs_name.clone()], None, trace).await;
    let out = priv_exec(&state, "zfs", &["unload-key".into(), zfs_name.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "锁定数据集", &out)); }
    let now = iso_now();
    sqlx::query("UPDATE storage_datasets SET locked = 1, updated_at = ? WHERE id = ?").bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "storage.dataset.lock", "storage_dataset", Some(&id), json!({"zfs_name": zfs_name})).await;
    Ok(Json(json!({"locked": true, "id": id})))
}

pub async fn export_recovery_key(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅所有者可导出恢复密钥")); }
    let (id, pool, name, _, sealed) = encrypted_row(&state, &id, trace).await?;
    let sealed = sealed.ok_or_else(|| ApiError::field(trace, "id", "该数据集未启用加密"))?;
    let recovery_key = String::from_utf8(state.master_key.open(&sealed).map_err(|_| internal(trace))?).map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "storage.dataset.recovery_key.export", "storage_dataset", Some(&id), json!({"zfs_name": format!("{pool}/{name}")})).await;
    Ok(Json(json!({"id": id, "zfs_name": format!("{pool}/{name}"), "recovery_key": recovery_key, "warning": "请离线妥善保管，泄露后可直接解锁数据"})))
}

// ---------- External storage ----------

fn flatten_blockdevices(value: &Value, out: &mut Vec<Value>) {
    if let Some(arr) = value.as_array() {
        for v in arr {
            out.push(v.clone());
            if let Some(children) = v.get("children") { flatten_blockdevices(children, out); }
        }
    }
}

pub async fn list_external(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let out = priv_exec(&state, "lsblk", &["-J".into(), "-b".into(), "-o".into(), "PATH,NAME,TYPE,FSTYPE,LABEL,UUID,SIZE,MOUNTPOINT,RM".into()], None, trace).await?;
    let mut flat = Vec::new();
    if out.ok { if let Ok(v) = serde_json::from_str::<Value>(&out.stdout) { if let Some(devs) = v.get("blockdevices") { flatten_blockdevices(devs, &mut flat); } } }
    let devices: Vec<Value> = flat.into_iter().filter(|v| {
        let path = v["path"].as_str().or_else(|| v["name"].as_str().map(|_| "")).unwrap_or("");
        let kind = v["type"].as_str().unwrap_or("");
        let is_system = path == "/dev/vda" || path.starts_with("/dev/vda") || path.starts_with("/dev/sr") || path.starts_with("/dev/loop") || kind == "rom" || kind == "loop";
        !is_system && matches!(kind, "disk" | "part")
    }).map(|v| {
        let path = v["path"].as_str().map(str::to_string).unwrap_or_else(|| format!("/dev/{}", v["name"].as_str().unwrap_or("")));
        let fstype = v["fstype"].as_str().unwrap_or("").to_string();
        let label = v["label"].as_str().unwrap_or("").to_string();
        let mountpoint = v["mountpoint"].as_str().map(str::to_string);
        json!({"device": path, "name": v["name"], "type": v["type"], "fs_type": fstype, "label": label, "uuid": v["uuid"], "size_bytes": v["size"].as_u64().or_else(|| v["size"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0), "mountpoint": mountpoint, "removable": v["rm"].as_bool().unwrap_or(false) || v["rm"].as_str() == Some("1"), "supported": matches!(fstype.as_str(), "ext4" | "ext3" | "xfs" | "exfat" | "vfat" | "ntfs" | "ntfs3" | "")})
    }).collect();
    let saved = sqlx::query("SELECT id, device, label, fs_type, mount_path, readonly, mounted, created_at FROM external_mounts ORDER BY created_at DESC").fetch_all(&state.pool).await.unwrap_or_default();
    let mounts: Vec<Value> = saved.into_iter().map(|r| json!({"id": row_str(&r,"id"), "device": row_str(&r,"device"), "label": row_str(&r,"label"), "fs_type": row_str(&r,"fs_type"), "mount_path": row_str(&r,"mount_path"), "readonly": r.try_get::<i64,_>("readonly").unwrap_or(0) != 0, "mounted": r.try_get::<i64,_>("mounted").unwrap_or(0) != 0, "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"devices": devices, "mounts": mounts})))
}

fn valid_external_device(device: &str) -> bool {
    let Some(name) = device.strip_prefix("/dev/") else { return false; };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 || !name.chars().all(|c| c.is_ascii_alphanumeric()) { return false; }
    if name.starts_with("vda") || name.starts_with("sr") || name.starts_with("loop") || name.starts_with("dm-") { return false; }
    name.starts_with("sd") || name.starts_with("vd") || name.starts_with("nvme") || name.starts_with("mmcblk")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalMountReq { pub device: String, pub mount_path: Option<String>, #[serde(default)] pub readonly: bool }

pub async fn mount_external(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ExternalMountReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if !valid_external_device(&body.device) { return Err(ApiError::field(trace, "device", "设备路径不合法或为系统盘")); }
    if !std::path::Path::new(&body.device).exists() { return Err(ApiError::field(trace, "device", "设备不存在")); }
    let probe = priv_exec(&state, "blkid", &["-o".into(), "export".into(), body.device.clone()], None, trace).await?;
    let mut info: HashMap<String, String> = HashMap::new();
    if probe.ok { for line in probe.stdout.lines() { if let Some((k, v)) = line.split_once('=') { info.insert(k.to_string(), v.trim_matches('"').to_string()); } } }
    let fstype = info.get("TYPE").cloned().unwrap_or_default();
    if !matches!(fstype.as_str(), "ext4" | "ext3" | "xfs" | "exfat" | "vfat" | "ntfs" | "ntfs3") { return Err(ApiError::field(trace, "device", format!("不支持的文件系统类型: {fstype}"))); }
    let label = info.get("LABEL").cloned().unwrap_or_default();
    let name = body.mount_path.clone().unwrap_or_else(|| label.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect::<String>());
    let dirname = if name.is_empty() { std::path::Path::new(&body.device).file_name().and_then(|s| s.to_str()).unwrap_or("usb").to_string() } else { name };
    if !valid_name(&dirname, 64) { return Err(ApiError::field(trace, "mount_path", "挂载点名称不合法")); }
    let mount_path = format!("/mnt/external/{dirname}");
    priv_exec(&state, "mkdir", &["-p".into(), mount_path.clone()], None, trace).await?;
    let mut opts = vec!["noatime".to_string()]; if body.readonly { opts.push("ro".into()); } else { opts.push("rw".into()); }
    if fstype == "ntfs" { opts.push("uid=985,gid=985".into()); }
    if fstype == "exfat" || fstype == "vfat" { opts.push("uid=985,gid=985".into()); opts.push("umask=0002".into()); }
    let args = vec!["-t".to_string(), fstype.clone(), "-o".to_string(), opts.join(","), body.device.clone(), mount_path.clone()];
    let out = priv_exec(&state, "mount", &args, None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "挂载外接卷", &out)); }
    let now = iso_now(); let id = new_id();
    sqlx::query("INSERT INTO external_mounts (id, device, label, fs_type, mount_path, readonly, mounted, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT(mount_path) DO UPDATE SET device=excluded.device, label=excluded.label, fs_type=excluded.fs_type, readonly=excluded.readonly, mounted=1, updated_at=excluded.updated_at")
        .bind(&id).bind(&body.device).bind(&label).bind(&fstype).bind(&mount_path).bind(if body.readonly {1} else {0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "storage.external.mount", "external_mount", Some(&mount_path), json!({"device": body.device, "readonly": body.readonly})).await;
    Ok(Json(json!({"mounted": true, "device": body.device, "mount_path": mount_path, "fs_type": fstype, "readonly": body.readonly})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPathReq { pub mount_path: String }

pub async fn unmount_external(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ExternalPathReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if !body.mount_path.starts_with("/mnt/external/") || body.mount_path.contains("..") { return Err(ApiError::field(trace, "mount_path", "挂载点路径不合法")); }
    let out = priv_exec(&state, "umount", &[body.mount_path.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "卸载外接卷", &out)); }
    let now = iso_now();
    let _ = sqlx::query("UPDATE external_mounts SET mounted = 0, updated_at = ? WHERE mount_path = ?").bind(&now).bind(&body.mount_path).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "storage.external.unmount", "external_mount", Some(&body.mount_path), json!({})).await;
    Ok(Json(json!({"unmounted": true, "mount_path": body.mount_path})))
}

// ---------- Remote mounts ----------

pub async fn list_remote_mounts(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, protocol, source, mount_path, username, options, enabled, mounted, created_at FROM remote_mounts ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "protocol": row_str(&r,"protocol"), "source": row_str(&r,"source"), "mount_path": row_str(&r,"mount_path"), "username": row_str(&r,"username"), "options": row_str(&r,"options"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "mounted": r.try_get::<i64,_>("mounted").unwrap_or(0) != 0, "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteMountReq { pub name: String, pub protocol: String, pub source: String, #[serde(default)] pub username: String, pub password: Option<String>, #[serde(default)] pub options: String, #[serde(default = "default_true")] pub mount_now: bool }
fn default_true() -> bool { true }

fn safe_mount_options(opts: &str) -> bool {
    opts.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '=' | '.' | '_' | '-' | ':' | '/'))
}

pub async fn create_remote_mount(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<RemoteMountReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if !valid_name(&body.name, 48) || !body.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') { return Err(ApiError::field(trace, "name", "远程挂载名称不合法")); }
    if !matches!(body.protocol.as_str(), "smb" | "nfs") { return Err(ApiError::field(trace, "protocol", "protocol 允许 smb、nfs")); }
    if body.source.len() > 512 || body.source.contains(['\n', '\r', '\0']) || !safe_mount_options(&body.source) { return Err(ApiError::field(trace, "source", "远程源地址不合法")); }
    if !safe_mount_options(&body.options) { return Err(ApiError::field(trace, "options", "挂载选项包含非法字符")); }
    if body.protocol == "nfs" && body.source.split_once(':').is_none() { return Err(ApiError::field(trace, "source", "NFS 源格式应为 host:/path")); }
    if body.protocol == "smb" && !body.source.starts_with("//") { return Err(ApiError::field(trace, "source", "SMB 源格式应为 //host/share")); }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM remote_mounts WHERE name = ?").bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "远程挂载名称已存在")); }
    let id = new_id(); let now = iso_now();
    let mount_path = format!("/mnt/remote/{}", body.name);
    let password_enc = match &body.password { Some(p) => Some(state.master_key.seal(p.as_bytes()).map_err(|_| internal(trace))?), None => None };
    sqlx::query("INSERT INTO remote_mounts (id, name, protocol, source, mount_path, username, password_enc, options, enabled, mounted, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.protocol).bind(&body.source).bind(&mount_path).bind(&body.username).bind(&password_enc).bind(&body.options).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if body.mount_now {
        if let Err(e) = mount_remote_internal(&state, &id, trace).await {
            let _ = sqlx::query("DELETE FROM remote_mounts WHERE id = ?").bind(&id).execute(&state.pool).await;
            return Err(e);
        }
    }
    audit_action(&state, &headers, &ctx, "storage.remote_mount.create", "remote_mount", Some(&id), json!({"protocol": body.protocol, "source": body.source})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "mount_path": mount_path, "mounted": body.mount_now}))))
}

async fn mount_remote_internal(state: &AppState, id: &str, trace: &str) -> ApiResult<Value> {
    let r = sqlx::query("SELECT id, protocol, source, mount_path, username, password_enc, options FROM remote_mounts WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "远程挂载"))?;
    let protocol = row_str(&r, "protocol"); let source = row_str(&r, "source"); let mount_path = row_str(&r, "mount_path"); let username = row_str(&r, "username"); let options = row_str(&r, "options");
    if !mount_path.starts_with("/mnt/remote/") || mount_path.contains("..") { return Err(ApiError::internal(trace)); }
    priv_exec(state, "mkdir", &["-p".into(), mount_path.clone()], None, trace).await?;
    let mut mount_args: Vec<String>;
    if protocol == "smb" {
        let pass = row_opt_str(&r, "password_enc").and_then(|s| state.master_key.open(&s).ok()).and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
        let cred_path = format!("/run/linas/remote-{id}.cred");
        priv_write_file(state, &cred_path, &format!("username={username}\npassword={pass}\n"), 0o600, trace).await?;
        let mut opts = vec![format!("credentials={cred_path}"), "iocharset=utf8".to_string(), "vers=3.0".to_string()];
        if !options.is_empty() { opts.push(options); }
        mount_args = vec!["-t".into(), "cifs".into(), "-o".into(), opts.join(","), source, mount_path.clone()];
    } else {
        mount_args = vec!["-t".into(), "nfs4".into()];
        if !options.is_empty() { mount_args.extend(["-o".into(), options]); }
        mount_args.extend([source, mount_path.clone()]);
    }
    let out = priv_exec(state, "mount", &mount_args, None, trace).await?;
    if protocol == "smb" { let _ = tokio::fs::remove_file(format!("/run/linas/remote-{id}.cred")).await; }
    if !out.ok { return Err(bad_cmd_error(trace, "挂载远程目录", &out)); }
    let _ = sqlx::query("UPDATE remote_mounts SET mounted = 1, updated_at = ? WHERE id = ?").bind(iso_now()).bind(id).execute(&state.pool).await;
    Ok(json!({"mounted": true, "mount_path": mount_path}))
}

pub async fn mount_remote(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let res = mount_remote_internal(&state, &id, trace).await?;
    Ok(Json(res))
}

pub async fn unmount_remote(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let mount_path: Option<String> = sqlx::query_scalar("SELECT mount_path FROM remote_mounts WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let mount_path = mount_path.ok_or_else(|| nf(trace, "远程挂载"))?;
    let out = priv_exec(&state, "umount", &[mount_path.clone()], None, trace).await?;
    if !out.ok && !out.stderr.contains("not mounted") { return Err(bad_cmd_error(trace, "卸载远程目录", &out)); }
    let _ = sqlx::query("UPDATE remote_mounts SET mounted = 0, updated_at = ? WHERE id = ?").bind(iso_now()).bind(&id).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "storage.remote_mount.unmount", "remote_mount", Some(&id), json!({})).await;
    Ok(Json(json!({"unmounted": true, "mount_path": mount_path})))
}

pub async fn delete_remote_mount(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let mount_path: Option<String> = sqlx::query_scalar("SELECT mount_path FROM remote_mounts WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let mount_path = mount_path.ok_or_else(|| nf(trace, "远程挂载"))?;
    let _ = priv_exec(&state, "umount", &[mount_path], None, trace).await;
    sqlx::query("DELETE FROM remote_mounts WHERE id = ?").bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "storage.remote_mount.delete", "remote_mount", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}
