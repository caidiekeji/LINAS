use std::{collections::HashMap, sync::OnceLock};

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
    nas_common::{
        NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, priv_write_file,
        require_cap, row_opt_str, row_str, valid_name,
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

async fn encrypted_row(
    state: &AppState,
    id: &str,
    trace: &str,
) -> ApiResult<(String, String, String, String, Option<String>)> {
    let r = sqlx::query("SELECT d.id, d.pool_id, d.name, d.mount_path, d.encryption_key_enc FROM storage_datasets d WHERE d.id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "数据集"))?;
    Ok((
        row_str(&r, "id"),
        row_str(&r, "pool_id"),
        row_str(&r, "name"),
        row_str(&r, "mount_path"),
        row_opt_str(&r, "encryption_key_enc"),
    ))
}

async fn write_key(state: &AppState, id: &str, passphrase: &str, trace: &str) -> ApiResult<String> {
    let path = format!("/run/linas/zfs-key-{id}.key");
    priv_write_file(state, &path, passphrase, 0o600, trace).await?;
    Ok(path)
}

/// 把自动解锁密钥配置为持久化文件路径，重启后由 auto_unlock_datasets 自动 load-key（需管理员显式启用）。
pub async fn configure_autounlock(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AutoUnlockReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, pool, name, _, sealed) = encrypted_row(&state, &id, trace).await?;
    let sealed = sealed.ok_or_else(|| ApiError::field(trace, "id", "该数据集未加密"))?;
    if body.enabled {
        ensure_autounlock_key(&state, &id, &sealed, trace)
            .await
            .map_err(|e| ApiError::new(trace, StatusCode::INTERNAL_SERVER_ERROR, "LINAS-STORAGE-KEY", "自动解锁配置失败", e))?;
    }
    let mode = if body.enabled { "auto" } else { "prompt" };
    sqlx::query("UPDATE storage_datasets SET keylocation_mode = ?, updated_at = ? WHERE id = ?")
        .bind(mode)
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.autounlock",
        "storage_dataset",
        Some(&id),
        json!({"zfs_name": format!("{pool}/{name}"), "enabled": body.enabled}),
    )
    .await;
    Ok(Json(json!({"id": id, "autounlock": body.enabled})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateKeyReq {
    pub new_passphrase: String,
}

/// 轮换加密数据集恢复密码：写入新恢复密码密钥文件并 change-key，再更新 DB 封存密文；失败保留旧密钥配置。
pub async fn rotate_dataset_key(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<RotateKeyReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if body.new_passphrase.len() < 8 || body.new_passphrase.len() > 256 {
        return Err(ApiError::field(
            trace,
            "new_passphrase",
            "新恢复密码长度必须为 8–256",
        ));
    }
    let (id, pool, name, _, sealed) = encrypted_row(&state, &id, trace).await?;
    let sealed = sealed.ok_or_else(|| ApiError::field(trace, "id", "该数据集未加密"))?;
    let old_passphrase = String::from_utf8(
        state
            .master_key
            .open(&sealed)
            .map_err(|_| internal(trace))?,
    )
    .map_err(|_| internal(trace))?;
    let zfs_name = format!("{pool}/{name}");
    let old_key_path = write_key(&state, &id, &old_passphrase, trace).await?;
    let new_key_path = format!("/run/linas/zfs-key-{id}.next");
    priv_write_file(&state, &new_key_path, &body.new_passphrase, 0o600, trace).await?;
    let change = priv_exec(
        &state,
        "zfs",
        &[
            "change-key".into(),
            "-o".into(),
            format!("keylocation=file://{new_key_path}"),
            zfs_name.clone(),
        ],
        None,
        trace,
    )
    .await?;
    if !change.ok {
        let _ = priv_exec(
            &state,
            "zfs",
            &[
                "set".into(),
                format!("keylocation=file://{old_key_path}"),
                zfs_name.clone(),
            ],
            None,
            trace,
        )
        .await;
        let _ = priv_exec(&state, "rm", &["-f".into(), new_key_path.clone()], None, trace).await;
        return Err(bad_cmd_error(trace, "轮换恢复密码", &change));
    }
    let new_sealed = state
        .master_key
        .seal(body.new_passphrase.as_bytes())
        .map_err(|_| internal(trace))?;
    sqlx::query("UPDATE storage_datasets SET encryption_key_enc = ?, updated_at = ? WHERE id = ?")
        .bind(&new_sealed)
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.rotate_key",
        "storage_dataset",
        Some(&id),
        json!({"zfs_name": zfs_name}),
    )
    .await;
    Ok(Json(json!({"rotated": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoUnlockReq {
    pub enabled: bool,
}

/// 加密数据集主密钥备份文件：开机后按需从 master.key 解封并写入 ZFS 可读的 0600 密钥文件，实现无人值守自动解锁。
/// 出于安全考虑文件存放在 /system-data/keys 下（与主密钥同级），仅 linas 用户可读。
async fn ensure_autounlock_key(state: &AppState, id: &str, sealed: &str, trace: &str) -> Result<String, String> {
    let path = format!("/system-data/keys/zfs-{id}.key");
    let need_write = match tokio::fs::read_to_string(&path).await {
        Ok(existing) => {
            // 校验既有文件仍能被当前恢复密码解封出的内容读取（长度与解封结果一致），否则重写。
            let opened = state
                .master_key
                .open(sealed)
                .map_err(|_| "解封主密钥失败".to_string())?;
            existing.as_bytes() != opened.as_slice()
        }
        Err(_) => true,
    };
    if need_write {
        let passphrase = state
            .master_key
            .open(sealed)
            .map_err(|_| "解封主密钥失败".to_string())?;
        let text = String::from_utf8(passphrase).map_err(|_| "恢复密码不是合法 UTF-8".to_string())?;
        priv_write_file(state, &path, &text, 0o600, trace)
            .await
            .map_err(|e| format!("写入自动解锁密钥失败: {}", e.code))?;
    }
    Ok(path)
}

pub async fn auto_unlock_datasets(state: &AppState) {
    let rows: Vec<(String, String)> = match sqlx::query_as(
        "SELECT id, encryption_key_enc FROM storage_datasets WHERE encrypted = 1 AND locked = 1 AND encryption_key_enc IS NOT NULL AND COALESCE(purpose, 'filesystem') = 'filesystem' AND COALESCE(keylocation_mode, 'prompt') = 'auto'",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "读取待自动解锁的加密数据集失败");
            return;
        }
    };
    for (id, sealed) in rows {
        let row = match sqlx::query(
            "SELECT d.id, d.pool_id, d.name, d.mount_path, d.encryption_key_enc FROM storage_datasets d WHERE d.id = ?",
        )
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = %e, dataset = %id, "读取加密数据集失败");
                continue;
            }
        };
        let pool = row_str(&row, "pool_id");
        let name = row_str(&row, "name");
        let zfs_name = format!("{pool}/{name}");
        let allow = match crate::nas_common::get_setting(&state.pool, "storage.autounlock").await {
            Some(v) => v.as_bool().unwrap_or(true),
            None => true,
        };
        if !allow {
            continue;
        }
        let key_path = match ensure_autounlock_key(state, &id, &sealed, "storage-autounlock").await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(dataset = %id, error = %e, "准备自动解锁密钥失败");
                continue;
            }
        };
        let set = priv_exec(
            state,
            "zfs",
            &["set".into(), format!("keylocation=file://{key_path}"), zfs_name.clone()],
            None,
            "storage-autounlock",
        )
        .await;
        if !set.as_ref().map(|o| o.ok).unwrap_or(false) {
            tracing::warn!(dataset = %zfs_name, "设置自动解锁 keylocation 失败");
            continue;
        }
        match priv_exec(
            state,
            "zfs",
            &["load-key".into(), zfs_name.clone()],
            None,
            "storage-autounlock",
        )
        .await
        {
            Ok(out) if out.ok => {
                let mount = priv_exec(
                    state,
                    "zfs",
                    &["mount".into(), zfs_name.clone()],
                    None,
                    "storage-autounlock",
                )
                .await;
                if mount.as_ref().map(|o| o.ok).unwrap_or(false) {
                    let now = iso_now();
                    let _ = sqlx::query(
                        "UPDATE storage_datasets SET locked = 0, updated_at = ? WHERE id = ?",
                    )
                    .bind(&now)
                    .bind(&id)
                    .execute(&state.pool)
                    .await;
                    tracing::info!(dataset = %zfs_name, "加密数据集已自动解锁");
                } else {
                    tracing::warn!(dataset = %zfs_name, "自动解锁后挂载失败");
                }
            }
            _ => {
                tracing::warn!(dataset = %zfs_name, "加密数据集自动解锁失败（将保持锁定）");
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockReq {
    pub passphrase: Option<String>,
}

pub async fn unlock_dataset(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UnlockReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (id, pool, name, _, sealed) = encrypted_row(&state, &id, trace).await?;
    let zfs_name = format!("{pool}/{name}");
    let passphrase = if let Some(p) = body.passphrase {
        p
    } else {
        let raw = sealed
            .as_deref()
            .ok_or_else(|| ApiError::field(trace, "passphrase", "该数据集不是加密数据集"))?;
        String::from_utf8(state.master_key.open(raw).map_err(|_| internal(trace))?)
            .map_err(|_| internal(trace))?
    };
    if passphrase.is_empty() {
        return Err(ApiError::field(trace, "passphrase", "恢复密码不能为空"));
    }
    // 自动解锁模式使用持久密钥文件（重启后仍可 load-key）；临时模式沿用重启即失效的 /run 密钥。
    let auto_mode: i64 = sqlx::query_scalar(
        "SELECT CASE WHEN COALESCE(keylocation_mode, 'prompt') = 'auto' THEN 1 ELSE 0 END FROM storage_datasets WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .unwrap_or(0);
    let key_path = if auto_mode != 0 {
        let sealed = sealed
            .as_deref()
            .ok_or_else(|| ApiError::field(trace, "passphrase", "自动解锁需要已封存恢复密钥"))?;
        ensure_autounlock_key(&state, &id, sealed, trace)
            .await
            .map_err(|e| ApiError::new(trace, StatusCode::INTERNAL_SERVER_ERROR, "LINAS-STORAGE-KEY", "写入持久密钥失败", e))?
    } else {
        write_key(&state, &id, &passphrase, trace).await?
    };
    let _ = priv_exec(
        &state,
        "zfs",
        &[
            "set".into(),
            format!("keylocation=file://{key_path}"),
            zfs_name.clone(),
        ],
        None,
        trace,
    )
    .await;
    let load = priv_exec(
        &state,
        "zfs",
        &["load-key".into(), zfs_name.clone()],
        None,
        trace,
    )
    .await?;
    if !load.ok {
        let _ = tokio::fs::remove_file(&key_path).await;
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-STORAGE-KEY",
            "加密数据集密码错误",
            load.stderr.trim().chars().take(200).collect::<String>(),
        ));
    }
    let mount = priv_exec(
        &state,
        "zfs",
        &["mount".into(), zfs_name.clone()],
        None,
        trace,
    )
    .await?;
    if !mount.ok {
        return Err(bad_cmd_error(trace, "挂载数据集", &mount));
    }
    let _ = priv_exec(
        &state,
        "chown",
        &[
            "985:985".into(),
            pool_mount(&state, &id, trace).await.unwrap_or_default(),
        ],
        None,
        trace,
    )
    .await;
    let now = iso_now();
    sqlx::query("UPDATE storage_datasets SET locked = 0, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.unlock",
        "storage_dataset",
        Some(&id),
        json!({"zfs_name": zfs_name}),
    )
    .await;
    Ok(Json(
        json!({"unlocked": true, "id": id, "zfs_name": zfs_name}),
    ))
}

async fn pool_mount(state: &AppState, id: &str, _trace: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT mount_path FROM storage_datasets WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
}

pub async fn lock_dataset(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (id, pool, name, _, _) = encrypted_row(&state, &id, trace).await?;
    let zfs_name = format!("{pool}/{name}");
    let _ = priv_exec(
        &state,
        "zfs",
        &["unmount".into(), zfs_name.clone()],
        None,
        trace,
    )
    .await;
    let out = priv_exec(
        &state,
        "zfs",
        &["unload-key".into(), zfs_name.clone()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "锁定数据集", &out));
    }
    let now = iso_now();
    sqlx::query("UPDATE storage_datasets SET locked = 1, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.lock",
        "storage_dataset",
        Some(&id),
        json!({"zfs_name": zfs_name}),
    )
    .await;
    Ok(Json(json!({"locked": true, "id": id})))
}

pub async fn export_recovery_key(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可导出恢复密钥",
        ));
    }
    let (id, pool, name, _, sealed) = encrypted_row(&state, &id, trace).await?;
    let sealed = sealed.ok_or_else(|| ApiError::field(trace, "id", "该数据集未启用加密"))?;
    let recovery_key = String::from_utf8(
        state
            .master_key
            .open(&sealed)
            .map_err(|_| internal(trace))?,
    )
    .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.recovery_key.export",
        "storage_dataset",
        Some(&id),
        json!({"zfs_name": format!("{pool}/{name}")}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "zfs_name": format!("{pool}/{name}"), "recovery_key": recovery_key, "warning": "请离线妥善保管，泄露后可直接解锁数据"}),
    ))
}

// ---------- External storage ----------

fn flatten_blockdevices(value: &Value, out: &mut Vec<Value>) {
    if let Some(arr) = value.as_array() {
        for v in arr {
            out.push(v.clone());
            if let Some(children) = v.get("children") {
                flatten_blockdevices(children, out);
            }
        }
    }
}

pub async fn list_external(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let out = priv_exec(
        &state,
        "lsblk",
        &[
            "-J".into(),
            "-b".into(),
            "-o".into(),
            "PATH,NAME,TYPE,FSTYPE,LABEL,UUID,SIZE,MOUNTPOINT,RM".into(),
        ],
        None,
        trace,
    )
    .await?;
    let mut flat = Vec::new();
    if out.ok {
        if let Ok(v) = serde_json::from_str::<Value>(&out.stdout) {
            if let Some(devs) = v.get("blockdevices") {
                flatten_blockdevices(devs, &mut flat);
            }
        }
    }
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
    let saved = sqlx::query("SELECT id, device, label, fs_type, mount_path, readonly, mounted, auto_mount, uuid, created_at FROM external_mounts ORDER BY created_at DESC").fetch_all(&state.pool).await.unwrap_or_default();
    let mounts: Vec<Value> = saved.into_iter().map(|r| json!({"id": row_str(&r,"id"), "device": row_str(&r,"device"), "label": row_str(&r,"label"), "fs_type": row_str(&r,"fs_type"), "mount_path": row_str(&r,"mount_path"), "readonly": r.try_get::<i64,_>("readonly").unwrap_or(0) != 0, "mounted": r.try_get::<i64,_>("mounted").unwrap_or(0) != 0, "auto_mount": r.try_get::<i64,_>("auto_mount").unwrap_or(0) != 0, "uuid": row_str(&r,"uuid"), "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"devices": devices, "mounts": mounts})))
}

fn valid_external_device(device: &str) -> bool {
    let Some(name) = device.strip_prefix("/dev/") else {
        return false;
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 || !name.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if name.starts_with("vda")
        || name.starts_with("sr")
        || name.starts_with("loop")
        || name.starts_with("dm-")
    {
        return false;
    }
    name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("nvme")
        || name.starts_with("mmcblk")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalMountReq {
    pub device: String,
    pub mount_path: Option<String>,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default)]
    pub auto_mount: bool,
}

async fn do_mount_external(
    state: &AppState,
    device: &str,
    fstype: &str,
    mount_path: &str,
    readonly: bool,
    trace: &str,
) -> Result<(), ApiError> {
    priv_exec(
        state,
        "mkdir",
        &["-p".into(), mount_path.to_string()],
        None,
        trace,
    )
    .await?;
    let mut opts = vec!["noatime".to_string()];
    opts.push(if readonly { "ro".into() } else { "rw".into() });
    if matches!(fstype, "ntfs" | "ntfs3" | "exfat" | "vfat") {
        opts.push("uid=985,gid=985".into());
    }
    if matches!(fstype, "exfat" | "vfat") {
        opts.push("umask=0002".into());
    }
    // NTFS/FAT32 交换盘禁用系统缓存写穿风险：使用内核 ntfs3/vfat 驱动并统一属主 985:985。
    let args = vec![
        "-t".to_string(),
        fstype.to_string(),
        "-o".to_string(),
        opts.join(","),
        device.to_string(),
        mount_path.to_string(),
    ];
    let out = priv_exec(state, "mount", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "挂载外接卷", &out));
    }
    Ok(())
}

fn mounted_in_proc(mount_path: &str) -> bool {
    std::fs::read_to_string("/proc/mounts")
        .map(|t| {
            t.lines()
                .any(|l| l.split_whitespace().nth(1) == Some(mount_path))
        })
        .unwrap_or(false)
}

pub async fn mount_external(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ExternalMountReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !valid_external_device(&body.device) {
        return Err(ApiError::field(trace, "device", "设备路径不合法或为系统盘"));
    }
    if !std::path::Path::new(&body.device).exists() {
        return Err(ApiError::field(trace, "device", "设备不存在"));
    }
    let probe = priv_exec(
        &state,
        "blkid",
        &["-o".into(), "export".into(), body.device.clone()],
        None,
        trace,
    )
    .await?;
    let mut info: HashMap<String, String> = HashMap::new();
    if probe.ok {
        for line in probe.stdout.lines() {
            if let Some((k, v)) = line.split_once('=') {
                info.insert(k.to_string(), v.trim_matches('"').to_string());
            }
        }
    }
    let fstype = info.get("TYPE").cloned().unwrap_or_default();
    if !matches!(
        fstype.as_str(),
        "ext4" | "ext3" | "xfs" | "exfat" | "vfat" | "ntfs" | "ntfs3"
    ) {
        return Err(ApiError::field(
            trace,
            "device",
            format!("不支持的文件系统类型: {fstype}"),
        ));
    }
    let label = info.get("LABEL").cloned().unwrap_or_default();
    let uuid = info.get("UUID").cloned().unwrap_or_default();
    let name = body.mount_path.clone().unwrap_or_else(|| {
        label
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>()
    });
    let dirname = if name.is_empty() {
        std::path::Path::new(&body.device)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("usb")
            .to_string()
    } else {
        name
    };
    if !valid_name(&dirname, 64) {
        return Err(ApiError::field(trace, "mount_path", "挂载点名称不合法"));
    }
    let mount_path = format!("/mnt/external/{dirname}");
    do_mount_external(
        &state,
        &body.device,
        &fstype,
        &mount_path,
        body.readonly,
        trace,
    )
    .await?;
    let now = iso_now();
    let id = new_id();
    sqlx::query("INSERT INTO external_mounts (id, device, label, fs_type, mount_path, readonly, mounted, auto_mount, uuid, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?) ON CONFLICT(mount_path) DO UPDATE SET device=excluded.device, label=excluded.label, fs_type=excluded.fs_type, readonly=excluded.readonly, mounted=1, auto_mount=excluded.auto_mount, uuid=excluded.uuid, updated_at=excluded.updated_at")
        .bind(&id).bind(&body.device).bind(&label).bind(&fstype).bind(&mount_path).bind(if body.readonly {1} else {0}).bind(if body.auto_mount {1} else {0}).bind(&uuid).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.external.mount",
        "external_mount",
        Some(&mount_path),
        json!({"device": body.device, "readonly": body.readonly, "auto_mount": body.auto_mount}),
    )
    .await;
    Ok(Json(
        json!({"mounted": true, "device": body.device, "mount_path": mount_path, "fs_type": fstype, "readonly": body.readonly, "auto_mount": body.auto_mount, "uuid": uuid}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPathReq {
    pub mount_path: String,
}

pub async fn unmount_external(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ExternalPathReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !body.mount_path.starts_with("/mnt/external/") || body.mount_path.contains("..") {
        return Err(ApiError::field(trace, "mount_path", "挂载点路径不合法"));
    }
    let row = sqlx::query("SELECT device, uuid FROM external_mounts WHERE mount_path = ?")
        .bind(&body.mount_path)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let out = priv_exec(&state, "umount", &[body.mount_path.clone()], None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "卸载外接卷", &out));
    }
    let now = iso_now();
    let _ =
        sqlx::query("UPDATE external_mounts SET mounted = 0, updated_at = ? WHERE mount_path = ?")
            .bind(&now)
            .bind(&body.mount_path)
            .execute(&state.pool)
            .await;
    // 手动卸载后，在设备拔出/重新接入之前不自动重挂；auto_mount 偏好保留，换盘或开启开关即恢复。
    if let Some(r) = row {
        let uuid = row_str(&r, "uuid");
        let key = if uuid.is_empty() {
            row_str(&r, "device")
        } else {
            uuid
        };
        external_unmounted()
            .lock()
            .await
            .insert(body.mount_path.clone(), key);
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.external.unmount",
        "external_mount",
        Some(&body.mount_path),
        json!({}),
    )
    .await;
    Ok(Json(
        json!({"unmounted": true, "mount_path": body.mount_path}),
    ))
}

// ---------- Remote mounts ----------

pub async fn list_remote_mounts(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, protocol, source, mount_path, username, options, enabled, mounted, created_at FROM remote_mounts ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "protocol": row_str(&r,"protocol"), "source": row_str(&r,"source"), "mount_path": row_str(&r,"mount_path"), "username": row_str(&r,"username"), "options": row_str(&r,"options"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "mounted": r.try_get::<i64,_>("mounted").unwrap_or(0) != 0, "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteMountReq {
    pub name: String,
    pub protocol: String,
    pub source: String,
    #[serde(default)]
    pub username: String,
    pub password: Option<String>,
    #[serde(default)]
    pub options: String,
    #[serde(default = "default_true")]
    pub mount_now: bool,
}
fn default_true() -> bool {
    true
}

fn safe_mount_options(opts: &str) -> bool {
    opts.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '=' | '.' | '_' | '-' | ':' | '/'))
}

pub async fn create_remote_mount(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<RemoteMountReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !valid_name(&body.name, 48)
        || !body
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::field(trace, "name", "远程挂载名称不合法"));
    }
    if !matches!(body.protocol.as_str(), "smb" | "nfs") {
        return Err(ApiError::field(trace, "protocol", "protocol 允许 smb、nfs"));
    }
    if body.source.len() > 512
        || body.source.contains(['\n', '\r', '\0'])
        || !safe_mount_options(&body.source)
    {
        return Err(ApiError::field(trace, "source", "远程源地址不合法"));
    }
    if !safe_mount_options(&body.options) {
        return Err(ApiError::field(trace, "options", "挂载选项包含非法字符"));
    }
    if body.protocol == "nfs" && body.source.split_once(':').is_none() {
        return Err(ApiError::field(
            trace,
            "source",
            "NFS 源格式应为 host:/path",
        ));
    }
    if body.protocol == "smb" && !body.source.starts_with("//") {
        return Err(ApiError::field(
            trace,
            "source",
            "SMB 源格式应为 //host/share",
        ));
    }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM remote_mounts WHERE name = ?")
        .bind(&body.name)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "远程挂载名称已存在"));
    }
    let id = new_id();
    let now = iso_now();
    let mount_path = format!("/mnt/remote/{}", body.name);
    let password_enc = match &body.password {
        Some(p) => Some(
            state
                .master_key
                .seal(p.as_bytes())
                .map_err(|_| internal(trace))?,
        ),
        None => None,
    };
    sqlx::query("INSERT INTO remote_mounts (id, name, protocol, source, mount_path, username, password_enc, options, enabled, mounted, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.protocol).bind(&body.source).bind(&mount_path).bind(&body.username).bind(&password_enc).bind(&body.options).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if body.mount_now {
        if let Err(e) = mount_remote_internal(&state, &id, trace).await {
            let _ = sqlx::query("DELETE FROM remote_mounts WHERE id = ?")
                .bind(&id)
                .execute(&state.pool)
                .await;
            return Err(e);
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.remote_mount.create",
        "remote_mount",
        Some(&id),
        json!({"protocol": body.protocol, "source": body.source}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "mount_path": mount_path, "mounted": body.mount_now}),
        ),
    ))
}

async fn mount_remote_internal(state: &AppState, id: &str, trace: &str) -> ApiResult<Value> {
    let r = sqlx::query("SELECT id, protocol, source, mount_path, username, password_enc, options FROM remote_mounts WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "远程挂载"))?;
    let protocol = row_str(&r, "protocol");
    let source = row_str(&r, "source");
    let mount_path = row_str(&r, "mount_path");
    let username = row_str(&r, "username");
    let options = row_str(&r, "options");
    if !mount_path.starts_with("/mnt/remote/") || mount_path.contains("..") {
        return Err(ApiError::internal(trace));
    }
    priv_exec(
        state,
        "mkdir",
        &["-p".into(), mount_path.clone()],
        None,
        trace,
    )
    .await?;
    let mut mount_args: Vec<String>;
    if protocol == "smb" {
        let pass = row_opt_str(&r, "password_enc")
            .and_then(|s| state.master_key.open(&s).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let cred_path = format!("/run/linas/remote-{id}.cred");
        priv_write_file(
            state,
            &cred_path,
            &format!("username={username}\npassword={pass}\n"),
            0o600,
            trace,
        )
        .await?;
        let mut opts = vec![
            format!("credentials={cred_path}"),
            "iocharset=utf8".to_string(),
            "vers=3.0".to_string(),
        ];
        if !options.is_empty() {
            opts.push(options);
        }
        mount_args = vec![
            "-t".into(),
            "cifs".into(),
            "-o".into(),
            opts.join(","),
            source,
            mount_path.clone(),
        ];
    } else {
        mount_args = vec!["-t".into(), "nfs4".into()];
        if !options.is_empty() {
            mount_args.extend(["-o".into(), options]);
        }
        mount_args.extend([source, mount_path.clone()]);
    }
    let out = priv_exec(state, "mount", &mount_args, None, trace).await?;
    if protocol == "smb" {
        let _ = tokio::fs::remove_file(format!("/run/linas/remote-{id}.cred")).await;
    }
    if !out.ok {
        return Err(bad_cmd_error(trace, "挂载远程目录", &out));
    }
    let _ = sqlx::query("UPDATE remote_mounts SET mounted = 1, updated_at = ? WHERE id = ?")
        .bind(iso_now())
        .bind(id)
        .execute(&state.pool)
        .await;
    Ok(json!({"mounted": true, "mount_path": mount_path}))
}

pub async fn mount_remote(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let res = mount_remote_internal(&state, &id, trace).await?;
    Ok(Json(res))
}

pub async fn unmount_remote(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let mount_path: Option<String> =
        sqlx::query_scalar("SELECT mount_path FROM remote_mounts WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mount_path = mount_path.ok_or_else(|| nf(trace, "远程挂载"))?;
    let out = priv_exec(&state, "umount", &[mount_path.clone()], None, trace).await?;
    if !out.ok && !out.stderr.contains("not mounted") {
        return Err(bad_cmd_error(trace, "卸载远程目录", &out));
    }
    let _ = sqlx::query("UPDATE remote_mounts SET mounted = 0, updated_at = ? WHERE id = ?")
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.remote_mount.unmount",
        "remote_mount",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"unmounted": true, "mount_path": mount_path})))
}

pub async fn delete_remote_mount(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let mount_path: Option<String> =
        sqlx::query_scalar("SELECT mount_path FROM remote_mounts WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mount_path = mount_path.ok_or_else(|| nf(trace, "远程挂载"))?;
    let _ = priv_exec(&state, "umount", &[mount_path], None, trace).await;
    sqlx::query("DELETE FROM remote_mounts WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.remote_mount.delete",
        "remote_mount",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAutoReq {
    pub mount_path: String,
    pub auto_mount: bool,
}

pub async fn set_external_auto_mount(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ExternalAutoReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !body.mount_path.starts_with("/mnt/external/") || body.mount_path.contains("..") {
        return Err(ApiError::field(trace, "mount_path", "挂载点路径不合法"));
    }
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM external_mounts WHERE mount_path = ?")
            .bind(&body.mount_path)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "外接卷"));
    }
    sqlx::query("UPDATE external_mounts SET auto_mount = ?, updated_at = ? WHERE mount_path = ?")
        .bind(if body.auto_mount { 1 } else { 0 })
        .bind(iso_now())
        .bind(&body.mount_path)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    external_unmounted().lock().await.remove(&body.mount_path);
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.external.auto_mount",
        "external_mount",
        Some(&body.mount_path),
        json!({"auto_mount": body.auto_mount}),
    )
    .await;
    Ok(Json(
        json!({"updated": true, "mount_path": body.mount_path, "auto_mount": body.auto_mount}),
    ))
}

fn external_unmounted() -> &'static tokio::sync::Mutex<HashMap<String, String>> {
    static UNMOUNTED: OnceLock<tokio::sync::Mutex<HashMap<String, String>>> = OnceLock::new();
    UNMOUNTED.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

fn lsblk_is_truthy(v: &Value) -> bool {
    v.as_bool().unwrap_or(false)
        || v.as_u64() == Some(1)
        || v.as_i64() == Some(1)
        || v.as_str() == Some("1")
        || v.as_str() == Some("true")
}

fn external_supported_fs(fs: &str) -> bool {
    matches!(
        fs,
        "ext4" | "ext3" | "xfs" | "exfat" | "vfat" | "ntfs" | "ntfs3"
    )
}

/// 外置盘热插拔与开机恢复：按 UUID 自动重新挂载，新插入的 USB/可移动盘自动识别，拔出后标记已卸载。
pub async fn external_tick(state: &AppState) {
    let trace = "monitor-external";
    let rows = sqlx::query("SELECT id, device, label, fs_type, mount_path, readonly, mounted, auto_mount, uuid FROM external_mounts").fetch_all(&state.pool).await.unwrap_or_default();
    let mut known_devices: Vec<String> = Vec::new();
    let mut known_uuids: Vec<String> = Vec::new();
    for r in &rows {
        let device = row_str(r, "device");
        let mount_path = row_str(r, "mount_path");
        known_devices.push(device.clone());
        let uuid = row_str(r, "uuid");
        if !uuid.is_empty() {
            known_uuids.push(uuid.clone());
        }
        let mounted_live = mounted_in_proc(&mount_path);
        let was_mounted = r.try_get::<i64, _>("mounted").unwrap_or(0) != 0;
        if was_mounted && !mounted_live {
            let _ =
                sqlx::query("UPDATE external_mounts SET mounted = 0, updated_at = ? WHERE id = ?")
                    .bind(iso_now())
                    .bind(row_str(r, "id"))
                    .execute(&state.pool)
                    .await;
        }
        if r.try_get::<i64, _>("auto_mount").unwrap_or(0) == 0 || mounted_live {
            continue;
        }
        let fs_type = row_str(r, "fs_type");
        if !external_supported_fs(&fs_type) {
            continue;
        }
        let resolved = if !uuid.is_empty()
            && std::path::Path::new(&format!("/dev/disk/by-uuid/{uuid}")).exists()
        {
            format!("/dev/disk/by-uuid/{uuid}")
        } else if std::path::Path::new(&device).exists() {
            device.clone()
        } else {
            continue;
        };
        let suppress_key = if uuid.is_empty() {
            device.clone()
        } else {
            uuid.clone()
        };
        let suppress = {
            let mut sup = external_unmounted().lock().await;
            if sup.get(&mount_path) == Some(&suppress_key) {
                if resolved == device || std::path::Path::new(&resolved).exists() {
                    true
                } else {
                    sup.remove(&mount_path);
                    false
                }
            } else {
                false
            }
        };
        if suppress {
            continue;
        }
        let readonly = r.try_get::<i64, _>("readonly").unwrap_or(0) != 0;
        match do_mount_external(state, &resolved, &fs_type, &mount_path, readonly, trace).await {
            Ok(()) => {
                let _ = sqlx::query("UPDATE external_mounts SET mounted = 1, device = ?, updated_at = ? WHERE id = ?").bind(&resolved).bind(iso_now()).bind(row_str(r, "id")).execute(&state.pool).await;
                tracing::info!(device = %resolved, mount_path = %mount_path, "外置卷已自动挂载");
            }
            Err(e) => {
                tracing::warn!(error = ?e, device = %resolved, "外置卷自动挂载失败");
            }
        }
    }
    // 新插入的可移动设备自动挂载（排除系统盘、存储池成员、已有挂载及 swap/LVM/加密盘）。
    let pool_devices: Vec<String> =
        sqlx::query_scalar::<_, String>("SELECT devices_json FROM storage_pools")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default()
            .into_iter()
            .flat_map(|raw| serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default())
            .collect();
    let live_mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let swaps = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
    let Ok(out) = priv_exec(
        state,
        "lsblk",
        &[
            "-J".into(),
            "-b".into(),
            "-o".into(),
            "PATH,NAME,TYPE,FSTYPE,LABEL,UUID,SIZE,MOUNTPOINT,RM,TRAN".into(),
        ],
        None,
        trace,
    )
    .await
    else {
        return;
    };
    if !out.ok {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(&out.stdout) else {
        return;
    };
    let mut flat = Vec::new();
    if let Some(devs) = v.get("blockdevices") {
        flatten_blockdevices(devs, &mut flat);
    }
    for d in flat {
        let kind = d["type"].as_str().unwrap_or("");
        if !matches!(kind, "part" | "disk") {
            continue;
        }
        let removable = lsblk_is_truthy(&d["rm"])
            || d["tran"]
                .as_str()
                .is_some_and(|t| t.eq_ignore_ascii_case("usb"));
        if !removable {
            continue;
        }
        let path = d["path"].as_str().unwrap_or("").to_string();
        if !valid_external_device(&path) {
            continue;
        }
        let fstype = d["fstype"].as_str().unwrap_or("").to_string();
        if !external_supported_fs(&fstype) {
            continue;
        }
        let uuid = d["uuid"].as_str().unwrap_or("").to_string();
        if d["mountpoint"].is_string() && !d["mountpoint"].is_null() {
            continue;
        }
        if live_mounts
            .lines()
            .any(|l| l.split_whitespace().next() == Some(path.as_str()))
            || swaps
                .lines()
                .any(|l| l.split_whitespace().next() == Some(path.as_str()))
        {
            continue;
        }
        if pool_devices.iter().any(|p| p == &path)
            || known_devices.iter().any(|p| p == &path)
            || (!uuid.is_empty() && known_uuids.iter().any(|u| u == &uuid))
        {
            continue;
        }
        let label = d["label"]
            .as_str()
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>();
        let base = if label.is_empty() {
            d["name"].as_str().unwrap_or("usb").to_string()
        } else {
            label.clone()
        };
        let mut dirname = base.clone();
        let mut idx = 2;
        while rows
            .iter()
            .any(|r| row_str(r, "mount_path") == format!("/mnt/external/{dirname}"))
        {
            dirname = format!("{base}-{idx}");
            idx += 1;
        }
        let mount_path = format!("/mnt/external/{dirname}");
        match do_mount_external(state, &path, &fstype, &mount_path, false, trace).await {
            Ok(()) => {
                let now = iso_now();
                let res = sqlx::query("INSERT INTO external_mounts (id, device, label, fs_type, mount_path, readonly, mounted, auto_mount, uuid, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, 1, 1, ?, ?, ?)")
                    .bind(new_id()).bind(&path).bind(label).bind(&fstype).bind(&mount_path).bind(&uuid).bind(&now).bind(&now).execute(&state.pool).await;
                if let Err(e) = res {
                    tracing::error!(error = %e, "记录自动挂载外置卷失败");
                } else {
                    tracing::info!(device = %path, mount_path = %mount_path, "检测到可移动磁盘并已自动挂载");
                }
            }
            Err(e) => {
                tracing::warn!(error = ?e, device = %path, "可移动磁盘自动挂载失败");
            }
        }
    }
}
