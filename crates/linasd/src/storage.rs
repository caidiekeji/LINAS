use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use std::{collections::HashMap, path::Path, sync::Arc};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        CmdOutput, NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec,
        priv_write_file, require_cap, row_opt_str, row_str, valid_name,
    },
    request_id::RequestId,
};

const ZFS_BINARY_PRESENT: &str = "zfs";

fn not_found(trace_id: &str, what: &str) -> ApiError {
    ApiError::new(
        trace_id,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}

fn conflict(trace_id: &str, detail: impl Into<String>) -> ApiError {
    ApiError::conflict(trace_id, detail)
}

fn mount_usage(path: &str) -> Option<(u64, u64, u64)> {
    use std::ffi::CString;
    let c = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let fr = st.f_frsize as u64;
    let total = (st.f_blocks as u64).saturating_mul(fr);
    let free = (st.f_bavail as u64).saturating_mul(fr);
    let avail = (st.f_bfree as u64).saturating_mul(fr);
    Some((total, total.saturating_sub(free), avail))
}

fn fs_mount_active(path: &str) -> bool {
    std::fs::read_to_string("/proc/mounts")
        .map(|t| t.lines().any(|l| l.split_whitespace().nth(1) == Some(path)))
        .unwrap_or(false)
}

fn pool_fs_status(mountpoint: &str) -> (String, Option<Value>) {
    if !fs_mount_active(mountpoint) {
        return ("offline".into(), None);
    }
    match mount_usage(mountpoint) {
        Some((size, alloc, free)) => (
            "online".into(),
            Some(json!({"size": size, "alloc": alloc, "free": free})),
        ),
        None => ("offline".into(), None),
    }
}

async fn pool_fs_info(state: &AppState, name: &str) -> (String, String) {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT fs_type, fs_device FROM storage_pools WHERE name = ?")
            .bind(name)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    row.unwrap_or_else(|| ("zfs".into(), "".into()))
}

pub async fn dataset_fs_type(state: &AppState, dataset_id: &str) -> String {
    sqlx::query_scalar::<_, String>("SELECT COALESCE(p.fs_type, 'zfs') FROM storage_datasets d LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?")
        .bind(dataset_id).fetch_optional(&state.pool).await.ok().flatten().unwrap_or_else(|| "zfs".into())
}

fn btrfs_snap_dir(pool: &str, dataset: &str) -> String {
    format!("/mnt/{pool}/.snapshots/{dataset}")
}
fn btrfs_snap_path(pool: &str, dataset: &str, name: &str) -> String {
    format!("{}/{name}", btrfs_snap_dir(pool, dataset))
}

pub async fn list_fs_snapshot_names(state: &AppState, dataset_id: &str) -> Vec<String> {
    let row = sqlx::query("SELECT d.pool_id, d.name, d.mount_path, COALESCE(p.fs_type, 'zfs') AS fs_type FROM storage_datasets d LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?")
        .bind(dataset_id).fetch_optional(&state.pool).await.ok().flatten();
    let Some(row) = row else {
        return vec![];
    };
    let pool = row_str(&row, "pool_id");
    let ds = row_str(&row, "name");
    let fs_type = row_str(&row, "fs_type");
    match fs_type.as_str() {
        "zfs" => {
            let out = priv_exec(
                state,
                "zfs",
                &[
                    "list".into(),
                    "-Hp".into(),
                    "-t".into(),
                    "snapshot".into(),
                    "-o".into(),
                    "name".into(),
                    format!("{pool}/{ds}@*"),
                ],
                None,
                "snapshot-list",
            )
            .await
            .ok()
            .filter(|o| o.ok);
            out.map(|o| {
                o.stdout
                    .lines()
                    .filter_map(|l| {
                        l.trim()
                            .strip_prefix(&format!("{pool}/{ds}@"))
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
        }
        "btrfs" => {
            let dir = btrfs_snap_dir(&pool, &ds);
            std::fs::read_dir(&dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .filter(|e| e.path().is_dir())
                        .filter_map(|e| e.file_name().into_string().ok())
                        .collect()
                })
                .unwrap_or_default()
        }
        _ => vec![],
    }
}

pub async fn delete_fs_snapshot(
    state: &AppState,
    dataset_id: &str,
    snap: &str,
    trace: &str,
) -> ApiResult<()> {
    let row = sqlx::query("SELECT d.pool_id, d.name, d.mount_path, COALESCE(p.fs_type, 'zfs') AS fs_type FROM storage_datasets d LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?")
        .bind(dataset_id).fetch_optional(&state.pool).await.map_err(|_| ApiError::internal(trace))?.ok_or_else(|| not_found(trace, "数据集"))?;
    let pool = row_str(&row, "pool_id");
    let ds = row_str(&row, "name");
    let fs_type = row_str(&row, "fs_type");
    match fs_type.as_str() {
        "zfs" => {
            let out = priv_exec(
                state,
                "zfs",
                &["destroy".into(), format!("{pool}/{ds}@{snap}")],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "删除快照", &out));
            }
        }
        "btrfs" => {
            let path = btrfs_snap_path(&pool, &ds, snap);
            if Path::new(&path).exists() {
                let _ = priv_exec(
                    state,
                    "btrfs",
                    &[
                        "property".into(),
                        "set".into(),
                        "-ts".into(),
                        path.clone(),
                        "ro".into(),
                        "false".into(),
                    ],
                    None,
                    trace,
                )
                .await;
                let out = priv_exec(
                    state,
                    "btrfs",
                    &["subvolume".into(), "delete".into(), path],
                    None,
                    trace,
                )
                .await?;
                if !out.ok {
                    return Err(bad_cmd_error(trace, "删除 Btrfs 快照", &out));
                }
            }
        }
        _ => {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-SNAP-UNSUPPORTED",
                "ext4 不支持快照",
                "ext4 数据集不支持原生快照，请使用 ZFS 或 Btrfs 数据集",
            ));
        }
    }
    Ok(())
}

/// 在数据集上创建快照（ZFS 原生快照 / Btrfs 只读子卷快照），并写入 storage_snapshots。
pub async fn make_dataset_snapshot(
    state: &AppState,
    dataset_id: &str,
    snap: &str,
    immutable_days: i64,
    trace: &str,
) -> ApiResult<(String, String, Option<String>)> {
    let row = sqlx::query("SELECT d.pool_id, d.name, d.mount_path, d.compression, COALESCE(p.fs_type, 'zfs') AS fs_type FROM storage_datasets d LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?")
        .bind(dataset_id).fetch_optional(&state.pool).await.map_err(|_| ApiError::internal(trace))?.ok_or_else(|| not_found(trace, "数据集"))?;
    let pool = row_str(&row, "pool_id");
    let ds = row_str(&row, "name");
    let mount_path = row_str(&row, "mount_path");
    let fs_type = row_str(&row, "fs_type");
    let full = format!("{pool}/{ds}@{snap}");
    if !valid_name(snap, 80) || snap.contains('@') || snap.contains('/') {
        return Err(ApiError::field(trace, "name", "快照名称不合法"));
    }
    match fs_type.as_str() {
        "zfs" => {
            let out = priv_exec(
                state,
                "zfs",
                &["snapshot".into(), full.clone()],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "创建快照", &out));
            }
            if immutable_days > 0 {
                let hold = priv_exec(
                    state,
                    "zfs",
                    &["hold".into(), "linas-worm".into(), full.clone()],
                    None,
                    trace,
                )
                .await?;
                if !hold.ok {
                    let _ = priv_exec(state, "zfs", &["destroy".into(), full.clone()], None, trace)
                        .await;
                    return Err(bad_cmd_error(trace, "设置快照不可变保留", &hold));
                }
            }
        }
        "btrfs" => {
            let dir = btrfs_snap_dir(&pool, &ds);
            let dest = btrfs_snap_path(&pool, &ds, snap);
            if Path::new(&dest).exists() {
                return Err(conflict(trace, format!("快照 {snap} 已存在")));
            }
            let mk = priv_exec(state, "mkdir", &["-p".into(), dir.clone()], None, trace).await?;
            if !mk.ok {
                return Err(bad_cmd_error(trace, "创建快照目录", &mk));
            }
            let out = priv_exec(
                state,
                "btrfs",
                &[
                    "subvolume".into(),
                    "snapshot".into(),
                    "-r".into(),
                    mount_path,
                    dest,
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "创建 Btrfs 只读快照", &out));
            }
        }
        _ => {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-SNAP-UNSUPPORTED",
                "ext4 不支持快照",
                "ext4 数据集不支持原生快照/快照策略/回滚，请使用 ZFS 或 Btrfs 数据集",
            ));
        }
    }
    let now = iso_now();
    let sid = new_id();
    sqlx::query("INSERT INTO storage_snapshots (id, dataset_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(dataset_id, name) DO UPDATE SET created_at = excluded.created_at, updated_at = excluded.updated_at")
        .bind(&sid).bind(dataset_id).bind(snap).bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert snapshot failed"); ApiError::internal(trace) })?;
    let mut immutable_until: Option<String> = None;
    if immutable_days > 0 {
        let set_at = Utc::now();
        let until = (set_at + ChronoDuration::days(immutable_days))
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let set_at_s = set_at.to_rfc3339_opts(SecondsFormat::Millis, true);
        let _ = sqlx::query("UPDATE storage_snapshots SET immutable = 1, immutable_until = ?, immutable_set_at = ?, updated_at = ? WHERE dataset_id = ? AND name = ?")
            .bind(&until).bind(&set_at_s).bind(&set_at_s).bind(dataset_id).bind(snap).execute(&state.pool).await;
        immutable_until = Some(until);
    }
    Ok((full, sid, immutable_until))
}

/// 恢复前快照：保留 7 天（ZFS hold / Btrfs 只读快照 + 过期清理任务处理）。
pub async fn create_restore_pre_snapshot(
    state: &AppState,
    dataset_id: &str,
    restore_id: &str,
) -> Result<Option<String>, String> {
    let fs_type = dataset_fs_type(state, dataset_id).await;
    if fs_type == "ext4" {
        return Err("ext4 数据集不支持原生快照，无法创建恢复前安全快照；请改用 ZFS/Btrfs 数据集，或先自行备份目标目录".into());
    }
    let short: String = restore_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let snap = format!("linas-pre-restore-{}", Utc::now().format("%Y%m%d-%H%M%S"));
    let name = if short.is_empty() {
        snap
    } else {
        format!("{snap}-{short}")
    };
    let (full, _id, _until) =
        make_dataset_snapshot(state, dataset_id, &name, 7, "restore-pre-snapshot")
            .await
            .map_err(|e| e.detail)?;
    Ok(Some(full))
}

/// 清理过期的恢复前快照（保留 7 天后释放持锁并销毁）。
pub async fn cleanup_expired_restore_snapshots(state: &AppState) {
    let now = iso_now();
    let rows = sqlx::query("SELECT s.id, s.dataset_id, s.name, d.pool_id, d.name AS ds_name, COALESCE(p.fs_type, 'zfs') AS fs_type FROM storage_snapshots s JOIN storage_datasets d ON d.id = s.dataset_id LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE s.name LIKE 'linas-pre-restore-%' AND s.immutable = 1 AND s.immutable_until IS NOT NULL AND s.immutable_until <= ?")
        .bind(&now).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let dataset_id = row_str(&r, "dataset_id");
        let name = row_str(&r, "name");
        let pool = row_str(&r, "pool_id");
        let fs_type = row_str(&r, "fs_type");
        let sid = row_str(&r, "id");
        let full = format!("{pool}/{}@{name}", row_str(&r, "ds_name"));
        if fs_type == "zfs" {
            let _ = priv_exec(
                state,
                "zfs",
                &["release".into(), "linas-worm".into(), full.clone()],
                None,
                "snapshot-gc",
            )
            .await;
        }
        if delete_fs_snapshot(state, &dataset_id, &name, "snapshot-gc")
            .await
            .is_ok()
        {
            let _ = sqlx::query("DELETE FROM storage_snapshots WHERE id = ?")
                .bind(&sid)
                .execute(&state.pool)
                .await;
            tracing::info!(snapshot = %full, "expired pre-restore snapshot cleaned");
        }
    }
}

async fn ensure_fs_pool_mounted(
    state: &AppState,
    name: &str,
    fs_type: &str,
    fs_device: &str,
    devices: &[String],
    trace: &str,
) -> Result<bool, ApiError> {
    let mountpoint = format!("/mnt/{name}");
    if fs_mount_active(&mountpoint) {
        return Ok(true);
    }
    priv_exec(
        state,
        "mkdir",
        &["-p".into(), mountpoint.clone()],
        None,
        trace,
    )
    .await?;
    let (fs, source, opts) = match fs_type {
        "btrfs" => {
            let src = devices
                .first()
                .cloned()
                .unwrap_or_else(|| fs_device.to_string());
            if src.is_empty() {
                return Ok(false);
            }
            (
                "btrfs",
                src,
                "noatime,compress=zstd:3,space_cache=v2".to_string(),
            )
        }
        "ext4" => {
            if fs_device.is_empty() {
                return Ok(false);
            }
            ("ext4", fs_device.to_string(), "noatime".to_string())
        }
        _ => return Ok(false),
    };
    if !Path::new(&source).exists() && !Path::new(&mountpoint).exists() {
        return Ok(false);
    }
    let out = priv_exec(
        state,
        "mount",
        &[
            "-t".into(),
            fs.into(),
            "-o".into(),
            opts,
            source.clone(),
            mountpoint.clone(),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        tracing::warn!(pool = %name, fs = fs_type, source = %source, stderr = %out.stderr, "挂载非 ZFS 存储池失败");
        return Ok(false);
    }
    let _ = priv_exec(state, "chown", &["985:985".into(), mountpoint], None, trace).await;
    Ok(true)
}

pub async fn fs_pool_tick(state: &AppState) {
    reconcile_fs_pools(state, "monitor-fs-pools").await;
}

async fn reconcile_fs_pools(state: &AppState, trace: &str) {
    let rows = sqlx::query(
        "SELECT name, fs_type, fs_device, devices_json FROM storage_pools WHERE fs_type != 'zfs'",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "reconcile_fs_pools 查询非 ZFS 池失败，本轮跳过挂载收敛");
        Vec::new()
    });
    for row in rows {
        let name = row_str(&row, "name");
        let fs_type = row_str(&row, "fs_type");
        let fs_device = row_str(&row, "fs_device");
        let raw_devices = row_str(&row, "devices_json");
        let devices: Vec<String> = match serde_json::from_str(&raw_devices) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(pool = %name, error = %e, "reconcile_fs_pools 解析 devices_json 失败");
                Vec::new()
            }
        };
        if !fs_mount_active(&format!("/mnt/{name}")) {
            let _ =
                ensure_fs_pool_mounted(state, &name, &fs_type, &fs_device, &devices, trace).await;
        }
    }
}

async fn zpool_list(state: &AppState, trace_id: &str) -> ApiResult<Vec<Value>> {
    let out = priv_exec(
        state,
        "zpool",
        &[
            "list".into(),
            "-Hp".into(),
            "-o".into(),
            "name,size,alloc,free,health,guid".into(),
        ],
        None,
        trace_id,
    )
    .await?;
    if !out.ok {
        return Ok(vec![]);
    }
    Ok(out.stdout.lines().filter_map(|line| {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 { return None; }
        Some(json!({
            "name": cols[0], "size": cols[1].parse::<u64>().unwrap_or(0),
            "alloc": cols[2].parse::<u64>().unwrap_or(0), "free": cols[3].parse::<u64>().unwrap_or(0),
            "health": cols[4], "guid": cols[5]
        }))
    }).collect())
}

async fn zfs_list_datasets(state: &AppState, trace_id: &str) -> ApiResult<Vec<Value>> {
    let out = priv_exec(
        state,
        "zfs",
        &[
            "list".into(),
            "-Hp".into(),
            "-t".into(),
            "filesystem".into(),
            "-o".into(),
            "name,used,avail,refer,mountpoint,compression,quota,readonly".into(),
        ],
        None,
        trace_id,
    )
    .await?;
    if !out.ok {
        return Ok(vec![]);
    }
    Ok(out.stdout.lines().filter_map(|line| {
        let c: Vec<&str> = line.split('\t').collect();
        if c.len() < 8 { return None; }
        Some(json!({
            "zfs_name": c[0], "used": c[1].parse::<u64>().unwrap_or(0), "avail": c[2].parse::<u64>().unwrap_or(0),
            "refer": c[3].parse::<u64>().unwrap_or(0), "mountpoint": c[4], "compression": c[5],
            "quota": if c[6] == "none" || c[6] == "-" { None } else { c[6].parse::<u64>().ok() },
            "readonly": c[7] == "on"
        }))
    }).collect())
}

async fn load_datasets(state: &AppState, trace_id: &str) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query("SELECT id, pool_id, name, mount_path, quota_bytes, reservation_bytes, refquota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, dedup, created_at, updated_at FROM storage_datasets ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list datasets failed"); ApiError::internal(trace_id) })?;
    let pool_fs: HashMap<String, String> = sqlx::query("SELECT name, fs_type FROM storage_pools")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (row_str(&r, "name"), row_str(&r, "fs_type")))
        .collect();
    let live = zfs_list_datasets(state, trace_id).await.unwrap_or_default();
    let live_map: HashMap<String, Value> = live
        .into_iter()
        .filter_map(|v| v["zfs_name"].as_str().map(|n| (n.to_string(), v.clone())))
        .collect();
    let snapshot_map: HashMap<String, (i64, Option<String>)> = sqlx::query("SELECT dataset_id, COUNT(*) AS cnt, MAX(created_at) AS latest FROM storage_snapshots GROUP BY dataset_id")
        .fetch_all(&state.pool).await.unwrap_or_default().into_iter().map(|row| (
            row_str(&row, "dataset_id"),
            (row.try_get::<i64, _>("cnt").unwrap_or(0), row.try_get::<Option<String>, _>("latest").unwrap_or(None)),
        )).collect();
    let mut service_map: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(share_rows) = sqlx::query("SELECT dataset_id, protocol FROM shares WHERE enabled = 1")
        .fetch_all(&state.pool)
        .await
    {
        for row in share_rows {
            let protocols = service_map.entry(row_str(&row, "dataset_id")).or_default();
            let protocol = row_str(&row, "protocol");
            if !protocol.is_empty() && !protocols.contains(&protocol) {
                protocols.push(protocol);
            }
        }
    }
    Ok(rows.into_iter().map(|row| {
        let pool_name = row_str(&row, "pool_id");
        let name = row_str(&row, "name");
        let zfs_name = format!("{pool_name}/{name}");
        let stat = live_map.get(&zfs_name);
        let fs_type = pool_fs.get(&pool_name).cloned().unwrap_or_else(|| "zfs".into());
        let mount_path = row_str(&row, "mount_path");
        let fs_usage = if fs_type == "zfs" { None } else { mount_usage(&mount_path) };
        let dataset_id = row_str(&row, "id");
        let (snapshot_count, latest_snapshot_at) = snapshot_map.get(&dataset_id).cloned().unwrap_or((0, None));
        let services = service_map.get(&dataset_id).cloned().unwrap_or_default();
        let mut v = json!({
            "id": dataset_id, "pool": pool_name, "name": name, "zfs_name": zfs_name, "fs_type": fs_type,
            "mount_path": mount_path, "quota_bytes": row.try_get::<Option<i64>, _>("quota_bytes").unwrap_or(None),
            "reservation_bytes": row.try_get::<Option<i64>, _>("reservation_bytes").unwrap_or(None),
            "refquota_bytes": row.try_get::<Option<i64>, _>("refquota_bytes").unwrap_or(None),
            "compression": row_str(&row, "compression"), "recordsize": row_str(&row, "recordsize"),
            "sync": row_str(&row, "sync_mode"), "atime": row.try_get::<i64, _>("atime").unwrap_or(0) != 0,
            "readonly": row.try_get::<i64, _>("readonly").unwrap_or(0) != 0, "comment": row_str(&row, "comment"),
            "dedup": row.try_get::<i64, _>("dedup").unwrap_or(0) != 0,
            "encrypted": row.try_get::<i64, _>("encrypted").unwrap_or(0) != 0,
            "locked": row.try_get::<i64, _>("locked").unwrap_or(0) != 0,
            "snapshot_count": snapshot_count, "latest_snapshot_at": latest_snapshot_at, "services": services,
            "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at"),
            "available": stat.is_some() || fs_usage.is_some() || (fs_type != "zfs" && Path::new(&mount_path).exists())
        });
        if let Some(s) = stat {
            v["used_bytes"] = s["used"].clone(); v["avail_bytes"] = s["avail"].clone();
            v["live_compression"] = s["compression"].clone();
        } else if let Some((total, used, free)) = fs_usage {
            v["used_bytes"] = json!(used); v["avail_bytes"] = json!(free); v["size_bytes"] = json!(total);
            v["live_compression"] = json!(row_str(&row, "compression"));
        }
        v
    }).collect())
}

pub(crate) fn physical_disks() -> Vec<Value> {
    disks_from_sysfs()
}

pub(crate) fn is_physical_disk(device: &str) -> bool {
    disks_from_sysfs()
        .iter()
        .any(|d| d["device"].as_str() == Some(device))
}

fn disks_from_sysfs() -> Vec<Value> {
    let mut disks = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return disks;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("dm-")
            || name.starts_with("md")
        {
            continue;
        }
        let base = entry.path();
        let read = |p: &str| {
            std::fs::read_to_string(base.join(p))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let sectors: u64 = read("size").parse().unwrap_or(0);
        let size = sectors * 512;
        if size == 0 {
            continue;
        }
        let rotational = read("queue/rotational") == "1";
        let model = read("device/model");
        let vendor = read("device/vendor");
        let serial = read("device/serial");
        let tran = std::fs::read_link(base.join("device"))
            .ok()
            .and_then(|p| p.parent().map(|q| q.to_string_lossy().to_string()))
            .unwrap_or_default();
        disks.push(json!({
            "device": format!("/dev/{name}"), "name": name, "size_bytes": size,
            "model": model, "vendor": vendor, "serial": serial,
            "kind": if name.starts_with("nvd") || name.starts_with("nvme") { "nvme" } else if rotational { "hdd" } else { "ssd" },
            "rotational": rotational, "transport": tran,
        }));
    }
    disks
}

async fn reconcile_live_pools(state: &AppState, trace: &str) {
    let live = zpool_list(state, trace).await.unwrap_or_default();
    if live.is_empty() {
        return;
    }
    let datasets_live = zfs_list_datasets(state, trace).await.unwrap_or_default();
    for pool in live {
        let Some(name) = pool["name"].as_str() else {
            continue;
        };
        let exists: Option<String> =
            sqlx::query_scalar("SELECT id FROM storage_pools WHERE name = ?")
                .bind(name)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None);
        if exists.is_some() {
            continue;
        }
        let now = iso_now();
        let id = crate::nas_common::new_id();
        let devices = if name == "tank" && Path::new("/dev/disk/by-partlabel/LINAS_POOL").exists() {
            json!(["/dev/disk/by-partlabel/LINAS_POOL"])
        } else {
            json!([])
        };
        let mountpoint = format!("/mnt/{name}");
        if sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES (?, ?, 'single', ?, ?, 'online', ?, ?)")
            .bind(&id).bind(name).bind(devices.to_string()).bind(&mountpoint).bind(&now).bind(&now)
            .execute(&state.pool).await.is_err() { continue; }
        let preferred = datasets_live
            .iter()
            .find(|d| d["zfs_name"].as_str() == Some(format!("{name}/main").as_str()))
            .or_else(|| {
                datasets_live.iter().find(|d| {
                    d["zfs_name"]
                        .as_str()
                        .is_some_and(|n| n.starts_with(&format!("{name}/")))
                })
            });
        let (ds_name, mount_path) = preferred
            .and_then(|d| {
                Some((
                    d["zfs_name"].as_str()?.rsplit('/').next()?.to_string(),
                    d["mountpoint"].as_str()?.to_string(),
                ))
            })
            .unwrap_or(("main".into(), format!("{mountpoint}/main")));
        let _ = sqlx::query("INSERT OR IGNORE INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, 'lz4', '128K', 'standard', 0, 0, '', ?, ?)")
            .bind(crate::nas_common::new_id()).bind(name).bind(&ds_name).bind(&mount_path).bind(&now).bind(&now)
            .execute(&state.pool).await;
    }
}

pub async fn overview(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    reconcile_live_pools(&state, trace).await;
    reconcile_fs_pools(&state, trace).await;
    let pools_db = sqlx::query("SELECT id, name, topology, devices_json, mountpoint, status, ssd_reserve_percent, fs_type, fs_device, created_at, updated_at FROM storage_pools ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list pools failed"); ApiError::internal(trace) })?;
    let live_pools = zpool_list(&state, trace).await.unwrap_or_default();
    let live_map: HashMap<String, Value> = live_pools
        .iter()
        .filter_map(|p| p["name"].as_str().map(|n| (n.to_string(), p.clone())))
        .collect();
    let mut pools = Vec::new();
    for row in pools_db {
        let name = row_str(&row, "name");
        let fs_type = row_str(&row, "fs_type");
        let live = live_map.get(&name);
        let mountpoint = row_str(&row, "mountpoint");
        let fs_status = if fs_type != "zfs" {
            {
                let (st, info) = pool_fs_status(&mountpoint);
                Some((st, info))
            }
        } else {
            None
        };
        let status = if fs_type == "zfs" {
            live.map(|v| v["health"].as_str().unwrap_or("unknown").to_lowercase())
                .unwrap_or_else(|| "offline".into())
        } else {
            fs_status
                .as_ref()
                .map(|(st, _)| st.clone())
                .unwrap_or_else(|| "offline".into())
        };
        let fs_info = fs_status.as_ref().and_then(|(_, info)| info.clone());
        let size = live
            .map(|v| v["size"].as_u64().unwrap_or(0))
            .or_else(|| fs_info.as_ref().and_then(|v| v["size"].as_u64()))
            .unwrap_or(0);
        let alloc = live
            .map(|v| v["alloc"].as_u64().unwrap_or(0))
            .or_else(|| fs_info.as_ref().and_then(|v| v["alloc"].as_u64()))
            .unwrap_or(0);
        let free = live
            .map(|v| v["free"].as_u64().unwrap_or(0))
            .or_else(|| fs_info.as_ref().and_then(|v| v["free"].as_u64()))
            .unwrap_or(0);
        let self_healing = match fs_type.as_str() {
            "zfs" => matches!(
                row_str(&row, "topology").as_str(),
                "mirror" | "raidz1" | "raidz2" | "raidz3" | "raid10" | "raid50" | "raid60"
            ),
            "btrfs" => {
                row_str(&row, "topology").contains("mirror")
                    || row_str(&row, "topology").contains("raid1")
                    || row_str(&row, "topology").contains("raid10")
            }
            "ext4" => {
                !row_str(&row, "topology").starts_with("single")
                    && row_str(&row, "fs_device").starts_with("/dev/md/")
            }
            _ => false,
        };
        pools.push(json!({
            "id": row_str(&row, "id"), "name": name, "topology": row_str(&row, "topology"), "fs_type": fs_type,
            "pool_class": if fs_type == "zfs" { "managed_zfs" } else { "external_import" },
            "fs_device": row_str(&row, "fs_device"),
            "devices": serde_json::from_str::<Value>(&row_str(&row, "devices_json")).unwrap_or(json!([])),
            "mountpoint": mountpoint,
            "status": status,
            "self_healing": self_healing,
            "ssd_reserve_percent": row.try_get::<i64, _>("ssd_reserve_percent").unwrap_or(0),
            "size_bytes": size, "alloc_bytes": alloc, "free_bytes": free,
            "guid": live.and_then(|v| v["guid"].as_str()),
            "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at"),
        }));
    }
    let datasets = load_datasets(&state, trace).await?;
    let disks = disks_from_sysfs();
    static TOOL_VERSIONS: tokio::sync::OnceCell<Value> = tokio::sync::OnceCell::const_new();
    let versions = TOOL_VERSIONS
        .get_or_init(|| async {
            let cap = priv_exec(&state, ZFS_BINARY_PRESENT, &["version".into()], None, trace)
                .await
                .ok()
                .filter(|o| o.ok)
                .map(|o| o.stdout.lines().next().unwrap_or("").to_string());
            let btrfs = priv_exec(&state, "btrfs", &["--version".into()], None, trace)
                .await
                .ok()
                .filter(|o| o.ok)
                .map(|o| o.stdout.trim().to_string());
            let mdadm = priv_exec(&state, "mdadm", &["--version".into()], None, trace)
                .await
                .ok()
                .filter(|o| o.ok)
                .map(|o| o.stdout.lines().next().unwrap_or("").to_string());
            json!({"zfs": {"available": cap.is_some(), "version": cap}, "btrfs": {"available": btrfs.is_some(), "version": btrfs}, "mdadm": {"available": mdadm.is_some(), "version": mdadm}})
        })
        .await;
    let cap = versions["zfs"]["version"].as_str().map(str::to_string);
    let btrfs = versions["btrfs"]["version"].as_str().map(str::to_string);
    let mdadm = versions["mdadm"]["version"].as_str().map(str::to_string);
    Ok(Json(
        json!({"zfs": {"available": cap.is_some(), "version": cap}, "btrfs": {"available": btrfs.is_some(), "version": btrfs}, "mdadm": {"available": mdadm.is_some(), "version": mdadm}, "pools": pools, "datasets": datasets, "disks": disks}),
    ))
}

pub async fn list_disks(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req.0, "monitor.read")?;
    Ok(Json(json!({"items": disks_from_sysfs()})))
}

pub async fn disk_smart(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(dev): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let dev_name = dev;
    let dev_path = format!("/dev/{dev_name}");
    if !disks_from_sysfs()
        .iter()
        .any(|d| d["device"].as_str() == Some(dev_path.as_str()))
    {
        return Err(not_found(trace, "磁盘"));
    }
    let out = crate::smart::check_disk(State(state), Extension(req), ctx, AxPath(dev_name)).await?;
    Ok(out)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePoolReq {
    pub name: String,
    pub topology: String,
    pub devices: Vec<String>,
    pub confirmed: bool,
    #[serde(default)]
    pub allow_mixed: bool,
    #[serde(default)]
    pub ssd_reserve_percent: i64,
    #[serde(default)]
    pub fs_type: Option<String>,
    #[serde(default)]
    pub dedup: bool,
    #[serde(default)]
    pub hot_spare: bool,
    #[serde(default)]
    pub log_device: Option<String>,
    #[serde(default)]
    pub cache_device: Option<String>,
    #[serde(default)]
    pub special_device: Option<String>,
}

fn validate_device(state: &AppState, dev: &str, trace: &str) -> ApiResult<String> {
    let devices = disks_from_sysfs();
    let wanted = dev.trim_start_matches("/dev/");
    if let Some(d) = devices
        .iter()
        .find(|d| d["device"].as_str() == Some(dev) || d["name"].as_str() == Some(wanted))
    {
        return Ok(d["device"].as_str().unwrap_or(dev).to_string());
    }
    let _ = state;
    Err(ApiError::field(
        trace,
        "devices",
        format!("设备 {dev} 不存在或不是可用的整块磁盘"),
    ))
}

fn device_mounted_or_swap(device: &str) -> bool {
    let prefix = format!("{device}");
    let matches_dev = |source: &str| {
        source == device
            || source.starts_with(&format!("{prefix}p"))
            || (source.starts_with(&prefix)
                && source[prefix.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit()))
    };
    for path in ["/proc/mounts", "/proc/swaps"] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text
            .lines()
            .skip(if path.ends_with("swaps") { 1 } else { 0 })
        {
            if let Some(source) = line.split_whitespace().next() {
                if matches_dev(source) {
                    return true;
                }
            }
        }
    }
    false
}

fn validate_pool_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub async fn create_pool(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CreatePoolReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !validate_pool_name(&body.name) {
        return Err(ApiError::field(
            trace,
            "name",
            "池名必须以小写字母开头，仅含小写字母、数字、_、-，最长 32 字符",
        ));
    }
    if !body.confirmed {
        return Err(ApiError::field(
            trace,
            "confirmed",
            "创建存储池会格式化所选磁盘，必须确认",
        ));
    }
    let topology = body.topology.as_str();
    let fs_type = body.fs_type.clone().unwrap_or_else(|| "zfs".into());
    if !matches!(fs_type.as_str(), "zfs") {
        return Err(ApiError::field(
            trace,
            "fs_type",
            "托管数据池仅支持 ZFS；Btrfs/ext4 请通过外部挂载（外部导入）接入，按外部盘/只读导入使用",
        ));
    }
    let devices = body
        .devices
        .iter()
        .map(|d| validate_device(&state, d, trace))
        .collect::<ApiResult<Vec<_>>>()?;
    let unique: std::collections::HashSet<_> = devices.iter().collect();
    if unique.len() != devices.len() {
        return Err(ApiError::field(trace, "devices", "设备不能重复"));
    }
    let min = match topology {
        "single" | "stripe" => 1,
        "mirror" => 2,
        "raidz1" => 3,
        "raidz2" => 4,
        "raidz3" => 5,
        "raid10" => 4,
        "raid50" => 6,
        "raid60" => 8,
        _ => {
            return Err(ApiError::field(
                trace,
                "topology",
                "ZFS 支持 single、stripe、mirror、raidz1、raidz2、raidz3、raid10、raid50、raid60",
            ));
        }
    };
    if devices.len() < min {
        return Err(ApiError::field(
            trace,
            "devices",
            format!("{fs_type} {topology} 至少需要 {min} 块磁盘"),
        ));
    }
    if matches!(topology, "raid10") && devices.len() % 2 != 0 {
        return Err(ApiError::field(
            trace,
            "devices",
            format!("{topology} 需要偶数块磁盘以组成两个对称子组"),
        ));
    }
    if topology == "raidz3" && devices.len() > 16 {
        return Err(ApiError::field(trace, "topology", "单组 raidz3 超过 16 盘会增加重建风险，请改用 raid60 拆分子组"));
    }
    if topology == "raidz1" && devices.len() > 8 {
        return Err(ApiError::field(
            trace,
            "topology",
            "单组 raidz1 超过 8 盘会增加重建风险，请改用 raid50 拆分子组",
        ));
    }
    if topology == "raidz2" && devices.len() > 12 {
        return Err(ApiError::field(
            trace,
            "topology",
            "单组 raidz2 超过 12 盘会增加重建风险，请改用 raid60 拆分子组",
        ));
    }
    if !(0..=20).contains(&body.ssd_reserve_percent) {
        return Err(ApiError::field(
            trace,
            "ssd_reserve_percent",
            "SSD 预留空间比例必须为 0–20",
        ));
    }
    let exists: Option<String> =
        sqlx::query_scalar("SELECT name FROM storage_pools WHERE name = ?")
            .bind(&body.name)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    if exists.is_some() {
        return Err(conflict(trace, "存储池已存在"));
    }
    // 混盘检查：容量差异超过 5% 或 HDD/SSD 混用默认拒绝；容量相同但品牌/型号不同只提示，不阻止创建。
    let all_disks = disks_from_sysfs();
    let selected: Vec<&Value> = devices
        .iter()
        .filter_map(|dev| {
            all_disks
                .iter()
                .find(|d| d["device"].as_str() == Some(dev.as_str()))
        })
        .collect();
    let sizes: Vec<u64> = selected
        .iter()
        .filter_map(|d| d["size_bytes"].as_u64())
        .collect();
    let kinds: std::collections::HashSet<&str> =
        selected.iter().filter_map(|d| d["kind"].as_str()).collect();
    let models: std::collections::HashSet<&str> = selected
        .iter()
        .filter_map(|d| d["model"].as_str())
        .filter(|m| !m.is_empty())
        .collect();
    let mut warnings: Vec<String> = Vec::new();
    if let (Some(min_s), Some(max_s)) = (sizes.iter().min(), sizes.iter().max()) {
        if *max_s > 0 && (*max_s - *min_s) * 100 > *max_s * 5 {
            warnings.push(format!("所选磁盘容量不一致（{:.1}–{:.1} GiB），存储池将按最小盘容量计算，浪费空间并影响性能", *min_s as f64 / 1073741824.0, *max_s as f64 / 1073741824.0));
        }
    }
    if kinds.len() > 1 {
        warnings.push("所选磁盘混合了 HDD 与 SSD/不同介质类型，整池性能会按最慢盘退化".into());
    }
    if models.len() > 1 {
        warnings.push(format!(
            "所选磁盘包含 {} 种型号/品牌，建议同批次同型号混组",
            models.len()
        ));
    }
    let blocking = warnings
        .iter()
        .any(|w| w.contains("容量不一致") || w.contains("混合了 HDD"));
    if blocking && !body.allow_mixed {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DISK-MIXED",
            "磁盘混用风险",
            warnings.join("；") + "。确认理解风险后可勾选“允许混用不同容量/介质磁盘”再创建",
        ));
    }
    let total_bytes: u64 = sizes.iter().sum();
    let all_ssd = !kinds.is_empty() && kinds.iter().all(|k| *k == "ssd" || *k == "nvme");
    // 创建池会格式化整盘：禁止使用已挂载、处于 swap 或已属于其他存储池的磁盘；不传 -f 让 ZFS 再次拒绝已有文件系统/池标签的设备。
    let used_rows = sqlx::query("SELECT devices_json FROM storage_pools")
        .fetch_all(&state.pool)
        .await
        .map_err(|_| ApiError::internal(trace))?;
    let used_devices: Vec<String> = used_rows.iter().flat_map(pool_devices).collect();
    for dev in &devices {
        if used_devices.iter().any(|u| u == dev) {
            return Err(conflict(trace, format!("设备 {dev} 已被其他存储池使用")));
        }
        if device_mounted_or_swap(dev) {
            return Err(conflict(
                trace,
                format!("设备 {dev} 已挂载或用于 swap，请先卸载后再创建存储池"),
            ));
        }
    }
    for (kind, opt) in [("log", &body.log_device), ("cache", &body.cache_device), ("special", &body.special_device)] {
        if let Some(dev) = opt {
            let d = validate_device(&state, dev, trace)?;
            if devices.contains(&d) || used_devices.iter().any(|u| u == &d) {
                return Err(ApiError::field(trace, kind, format!("{kind} 设备已被占用或与数据盘重复")));
            }
            if device_mounted_or_swap(&d) {
                return Err(conflict(trace, format!("设备 {d} 已挂载或用于 swap")));
            }
        }
    }
    let mut args = vec![
        "create".into(),
        "-m".into(),
        format!("/mnt/{}", body.name),
        "-O".into(),
        "compression=lz4".into(),
        "-O".into(),
        "atime=off".into(),
        body.name.clone(),
    ];
    match topology {
        "mirror" => {
            args.push("mirror".into());
            args.extend(devices.clone());
        }
        "raidz1" => {
            args.push("raidz1".into());
            args.extend(devices.clone());
        }
        "raidz2" => {
            args.push("raidz2".into());
            args.extend(devices.clone());
        }
        "raidz3" => {
            args.push("raidz3".into());
            args.extend(devices.clone());
        }
        "raid10" => {
            for pair in devices.chunks(2) {
                args.push("mirror".into());
                args.extend(pair.iter().cloned());
            }
        }
        "raid50" | "raid60" => {
            let keyword = if topology == "raid50" {
                "raidz1"
            } else {
                "raidz2"
            };
            let half = devices.len() / 2;
            for group in devices.chunks(half) {
                args.push(keyword.into());
                args.extend(group.iter().cloned());
            }
        }
        "stripe" => args.extend(devices.clone()),
        _ => args.push(devices[0].clone()),
    }
    for (kind, opt) in [("log", &body.log_device), ("cache", &body.cache_device), ("special", &body.special_device)] {
        if let Some(dev) = opt {
            let d = validate_device(&state, dev, trace)?;
            if devices.contains(&d) {
                return Err(ApiError::field(trace, kind, format!("{kind} 设备不能与数据盘重复")));
            }
            args.push(kind.to_string());
            args.push(d);
        }
    }
    let out = priv_exec(&state, "zpool", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "创建存储池", &out));
    }
    let out2 = priv_exec(
        &state,
        "zfs",
        &[
            "create".into(),
            "-o".into(),
            "mountpoint=/mnt/{pool}/main".replace("{pool}", &body.name),
            "-o".into(),
            "acltype=posix".into(),
            "-o".into(),
            "aclmode=passthrough".into(),
            "-o".into(),
            "aclinherit=passthrough".into(),
            format!("{}/main", body.name),
        ],
        None,
        trace,
    )
    .await?;
    if !out2.ok {
        let _ = priv_exec(
            &state,
            "zpool",
            &["destroy".into(), body.name.clone()],
            None,
            trace,
        )
        .await;
        return Err(bad_cmd_error(trace, "创建默认数据集", &out2));
    }
    let mount_path = format!("/mnt/{}/main", body.name);
    if body.dedup {
        dedup_safety_check(&state, &body.name, trace).await?;
        let set = priv_exec(
            &state,
            "zfs",
            &[
                "set".into(),
                "dedup=on".into(),
                format!("{}/main", body.name),
            ],
            None,
            trace,
        )
        .await?;
        if !set.ok {
            let _ = priv_exec(
                &state,
                "zpool",
                &["destroy".into(), body.name.clone()],
                None,
                trace,
            )
            .await;
            return Err(bad_cmd_error(trace, "启用 ZFS 去重", &set));
        }
    }
    // SSD 预留空间：用一个不会被业务挂载的隐藏数据集 reservation 占住容量，阻止普通数据集把它写满，保留给 SSD 磨损均衡/GC。
    if body.ssd_reserve_percent > 0 && total_bytes > 0 {
        let reserve_bytes = (total_bytes / 100).saturating_mul(body.ssd_reserve_percent as u64);
        let reserve_name = format!("{}/.reserve", body.name);
        let out3 = priv_exec(
            &state,
            "zfs",
            &[
                "create".into(),
                "-o".into(),
                "mountpoint=none".into(),
                "-o".into(),
                format!("reservation={reserve_bytes}"),
                reserve_name,
            ],
            None,
            trace,
        )
        .await;
        if let Ok(o) = &out3 {
            if !o.ok {
                let _ = priv_exec(
                    &state,
                    "zpool",
                    &["destroy".into(), body.name.clone()],
                    None,
                    trace,
                )
                .await;
                return Err(bad_cmd_error(trace, "创建 SSD 预留空间", o));
            }
        }
    }
    if all_ssd {
        let _ = priv_exec(
            &state,
            "zpool",
            &["set".into(), "autotrim=on".into(), body.name.clone()],
            None,
            trace,
        )
        .await;
    }
    let _ = priv_exec(
        &state,
        "chown",
        &["985:985".into(), mount_path.clone()],
        None,
        trace,
    )
    .await;
    let now = iso_now();
    let id = new_id();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, ssd_reserve_percent, fs_type, fs_device, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'online', ?, 'zfs', '', ?, ?)")
        .bind(&id).bind(&body.name).bind(topology).bind(json!(devices).to_string()).bind(format!("/mnt/{}", body.name)).bind(body.ssd_reserve_percent)
        .bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert pool failed"); ApiError::internal(trace) })?;
    let ds_id = new_id();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, dedup, created_at, updated_at) VALUES (?, ?, 'main', ?, NULL, 'lz4', '128K', 'standard', 0, 0, '', ?, ?, ?)")
        .bind(&ds_id).bind(&body.name).bind(&mount_path).bind(if body.dedup { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert default dataset failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.pool.create", "storage_pool", Some(&body.name), json!({"fs_type": "zfs", "topology": topology, "devices": devices, "ssd_reserve_percent": body.ssd_reserve_percent, "dedup": body.dedup, "warnings": warnings})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "dataset_id": ds_id, "mount_path": mount_path, "status": "online", "fs_type": "zfs", "dedup": body.dedup, "warnings": warnings, "ssd_reserve_percent": body.ssd_reserve_percent}),
        ),
    ))
}

async fn pool_row(
    state: &AppState,
    id_or_name: &str,
    trace: &str,
) -> ApiResult<(String, String, String, String)> {
    let row = sqlx::query(
        "SELECT id, name, topology, mountpoint FROM storage_pools WHERE id = ? OR name = ?",
    )
    .bind(id_or_name)
    .bind(id_or_name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load pool failed");
        ApiError::internal(trace)
    })?
    .ok_or_else(|| not_found(trace, "存储池"))?;
    Ok((
        row_str(&row, "id"),
        row_str(&row, "name"),
        row_str(&row, "topology"),
        row_str(&row, "mountpoint"),
    ))
}

pub async fn pool_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (_, name, topology, mountpoint) = pool_row(&state, &id, trace).await?;
    let (fs_type, _) = pool_fs_info(&state, &name).await;
    if fs_type != "zfs" {
        let (status, info) = pool_fs_status(&mountpoint);
        let mut status_text = format!("{fs_type} 存储池 {name}：{status}");
        let mut replace_status = String::new();
        if fs_type == "btrfs" && status == "online" {
            if let Ok(out) = priv_exec(
                &state,
                "btrfs",
                &["replace".into(), "status".into(), mountpoint.clone()],
                None,
                trace,
            )
            .await
            {
                replace_status = format!("{}{}", out.stdout, out.stderr).trim().to_string();
            }
        }
        if fs_type == "btrfs" && status == "online" {
            if let Ok(usage) = priv_exec(
                &state,
                "btrfs",
                &[
                    "filesystem".into(),
                    "usage".into(),
                    "-b".into(),
                    mountpoint.clone(),
                ],
                None,
                trace,
            )
            .await
            {
                if usage.ok {
                    status_text = usage.stdout;
                }
            }
        }
        let self_healing = fs_type == "btrfs"
            && (topology.contains("mirror")
                || topology.contains("raid1")
                || topology.contains("raid10"));
        let thr = pool_thresholds(&state, &id).await?;
        return Ok(Json(
            json!({"name": name, "fs_type": fs_type, "threshold_warn": thr.0, "threshold_crit": thr.1, "ok": status == "online", "mounted": status == "online", "status_text": status_text, "replace_status": replace_status, "stderr": "", "self_healing": self_healing, "live": info.map(|v| json!({"name": name, "size": v["size"], "alloc": v["alloc"], "free": v["free"], "health": "ONLINE"}))}),
        ));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &["status".into(), "-p".into(), name.clone()],
        None,
        trace,
    )
    .await?;
    let list = zpool_list(&state, trace).await?;
    let thr = pool_thresholds(&state, &id).await?;
    Ok(Json(
        json!({"name": name, "fs_type": "zfs", "threshold_warn": thr.0, "threshold_crit": thr.1, "ok": out.ok, "status_text": out.stdout, "stderr": out.stderr, "live": list.into_iter().find(|p| p["name"].as_str() == Some(name.as_str()))}),
    ))
}

async fn pool_thresholds(state: &AppState, id: &str) -> ApiResult<(i64, i64)> {
    let row = sqlx::query("SELECT threshold_warn, threshold_crit FROM storage_pools WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| ApiError::internal("pool-thresholds"))?;
    match row {
        Some(r) => Ok((
            r.try_get::<i64, _>("threshold_warn").unwrap_or(80),
            r.try_get::<i64, _>("threshold_crit").unwrap_or(90),
        )),
        None => Err(ApiError::not_found("pool-thresholds")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolThresholdReq {
    pub threshold_warn: i64,
    pub threshold_crit: i64,
}

/// 存储池使用率告警阈值（A-07 / A-92：池自身 threshold_warn 默认 80%、threshold_crit 默认 90%）。
pub async fn update_pool_thresholds(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PoolThresholdReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !(50..=95).contains(&body.threshold_warn) {
        return Err(ApiError::field(
            trace,
            "threshold_warn",
            "预警阈值允许 50–95",
        ));
    }
    if !(51..=99).contains(&body.threshold_crit) {
        return Err(ApiError::field(
            trace,
            "threshold_crit",
            "严重阈值允许 51–99",
        ));
    }
    if body.threshold_crit <= body.threshold_warn {
        return Err(ApiError::field(
            trace,
            "threshold_crit",
            "严重阈值必须大于预警阈值",
        ));
    }
    let res = sqlx::query("UPDATE storage_pools SET threshold_warn = ?, threshold_crit = ?, updated_at = ? WHERE id = ?")
        .bind(body.threshold_warn).bind(body.threshold_crit).bind(iso_now()).bind(&id)
        .execute(&state.pool).await.map_err(|_| ApiError::internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.thresholds.update",
        "storage_pool",
        Some(&id),
        json!({"threshold_warn": body.threshold_warn, "threshold_crit": body.threshold_crit}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "threshold_warn": body.threshold_warn, "threshold_crit": body.threshold_crit}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmReq {
    pub confirm: String,
}

pub async fn delete_pool(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (pool_id, name, _, mountpoint) = pool_row(&state, &id, trace).await?;
    let held: Vec<String> = sqlx::query_scalar("SELECT s.name FROM storage_snapshots s JOIN storage_datasets d ON d.id = s.dataset_id WHERE d.pool_id = ? AND (s.immutable = 1 OR (s.hold = 1 AND (s.hold_until IS NULL OR s.hold_until > ?))) ORDER BY s.name LIMIT 50")
        .bind(&name).bind(&iso_now()).fetch_all(&state.pool).await.unwrap_or_default();
    if !held.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-SNAPSHOT-PROTECTED",
            "存储池包含保护快照",
            format!(
                "存储池内存在 {} 个未到期不可变/保护快照：{}",
                held.len(),
                held.join("、")
            ),
        ));
    }
    let worm_shares: Vec<String> = sqlx::query_scalar("SELECT s.name FROM shares s JOIN storage_datasets d ON d.id = s.dataset_id WHERE d.pool_id = ? AND s.worm = 1 ORDER BY s.name LIMIT 50")
        .bind(&name).fetch_all(&state.pool).await.unwrap_or_default();
    if !worm_shares.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE-CONFIG",
            "存储池包含 WORM 共享",
            format!(
                "以下 WORM 共享受不可变策略保护，禁止销毁存储池：{}",
                worm_shares.join("、")
            ),
        ));
    }
    let (fs_type, fs_device) = pool_fs_info(&state, &name).await;
    let row = sqlx::query("SELECT devices_json FROM storage_pools WHERE id = ?")
        .bind(&pool_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| ApiError::internal(trace))?;
    let devices: Vec<String> = row
        .and_then(|r| serde_json::from_str::<Vec<String>>(&row_str(&r, "devices_json")).ok())
        .unwrap_or_default();
    if body.confirm != name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于存储池名称",
        ));
    }
    if fs_type != "zfs" {
        let _ = priv_exec(&state, "umount", &[mountpoint.clone()], None, trace).await;
        if fs_type == "ext4" && fs_device.starts_with("/dev/md/") {
            let _ = priv_exec(
                &state,
                "mdadm",
                &["--stop".into(), fs_device.clone()],
                None,
                trace,
            )
            .await;
        }
        for dev in &devices {
            let _ = priv_exec(&state, "wipefs", &["-a".into(), dev.clone()], None, trace).await;
        }
    } else {
        let out = priv_exec(
            &state,
            "zpool",
            &["destroy".into(), name.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "销毁存储池", &out));
        }
    }
    // storage_datasets.pool_id 存的是池名（files/storage/completion 均按池名解析 ZFS 路径），清理时不能用 storage_pools.id。
    let ds_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM storage_datasets WHERE pool_id = ?")
            .bind(&name)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    for ds_id in &ds_ids {
        let _ = sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id = ?")
            .bind(ds_id)
            .execute(&state.pool)
            .await;
        let _ = sqlx::query("DELETE FROM snapshot_policies WHERE dataset_id = ?")
            .bind(ds_id)
            .execute(&state.pool)
            .await;
        let share_ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM shares WHERE dataset_id = ?")
                .bind(ds_id)
                .fetch_all(&state.pool)
                .await
                .unwrap_or_default();
        for share_id in share_ids {
            let _ = sqlx::query("DELETE FROM share_acls WHERE share_id = ?")
                .bind(&share_id)
                .execute(&state.pool)
                .await;
            let _ = sqlx::query("DELETE FROM shares WHERE id = ?")
                .bind(&share_id)
                .execute(&state.pool)
                .await;
        }
    }
    sqlx::query("DELETE FROM storage_datasets WHERE pool_id = ?")
        .bind(&name)
        .execute(&state.pool)
        .await
        .ok();
    sqlx::query("DELETE FROM storage_pools WHERE id = ?")
        .bind(&pool_id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.delete",
        "storage_pool",
        Some(&name),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "name": name})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpandPoolReq {
    pub topology: String,
    pub devices: Vec<String>,
    #[serde(default)]
    pub confirm: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceDeviceReq {
    pub old_device: String,
    pub new_device: String,
    #[serde(default)]
    pub confirm: String,
}

fn pool_devices(row: &sqlx::sqlite::SqliteRow) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(&row_str(row, "devices_json")).unwrap_or_default()
}

fn topology_minimum(topology: &str) -> Option<usize> {
    match topology {
        "stripe" => Some(1),
        "mirror" => Some(2),
        "raidz1" => Some(3),
        "raidz2" => Some(4),
        "raidz3" => Some(5),
        _ => None,
    }
}

pub async fn expand_pool(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ExpandPoolReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let row = sqlx::query("SELECT id, name, topology, devices_json, mountpoint, COALESCE(fs_type,'zfs') AS fs_type, fs_device FROM storage_pools WHERE id = ? OR name = ?")
        .bind(&id).bind(&id).fetch_optional(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load pool for expand failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "存储池"))?;
    let pool_id = row_str(&row, "id");
    let name = row_str(&row, "name");
    let current_topology = row_str(&row, "topology");
    let mountpoint = row_str(&row, "mountpoint");
    let fs_type = row_str(&row, "fs_type");
    let fs_device = row_str(&row, "fs_device");
    let mut devices = pool_devices(&row);
    if body.confirm != name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于存储池名称",
        ));
    }
    let allowed = match fs_type.as_str() {
        "zfs" => ["stripe", "mirror", "raidz1", "raidz2", "raidz3"].contains(&body.topology.as_str()),
        "btrfs" => [
            "single", "stripe", "raid0", "mirror", "raid1", "raid10", "raid5", "raid6",
        ]
        .contains(&body.topology.as_str()),
        "ext4" => ["mirror", "raid1", "raid5", "raid10"].contains(&body.topology.as_str()),
        _ => false,
    };
    if !allowed {
        return Err(ApiError::field(
            trace,
            "topology",
            format!("{fs_type} 存储池不支持该扩容策略"),
        ));
    }
    if body.devices.is_empty() || body.devices.len() > 32 {
        return Err(ApiError::field(
            trace,
            "devices",
            "一次扩容允许 1–32 块磁盘",
        ));
    }
    let new_devices = body
        .devices
        .iter()
        .map(|d| validate_device(&state, d, trace))
        .collect::<ApiResult<Vec<_>>>()?;
    let unique: std::collections::HashSet<_> = new_devices.iter().collect();
    if unique.len() != new_devices.len() {
        return Err(ApiError::field(trace, "devices", "设备不能重复"));
    }
    let used_rows = sqlx::query("SELECT devices_json FROM storage_pools")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load pool devices failed");
            ApiError::internal(trace)
        })?;
    for used in used_rows.iter().flat_map(pool_devices) {
        if new_devices.contains(&used) {
            return Err(conflict(trace, format!("设备 {used} 已被其他存储池使用")));
        }
    }
    for dev in &new_devices {
        if device_mounted_or_swap(dev) {
            return Err(conflict(
                trace,
                format!("设备 {dev} 已挂载或用于 swap，请先卸载后再扩容"),
            ));
        }
    }
    let now = iso_now();
    match fs_type.as_str() {
        "zfs" => {
            let live = zpool_list(&state, trace).await?;
            let live_pool = live
                .iter()
                .find(|p| p["name"].as_str() == Some(name.as_str()))
                .ok_or_else(|| conflict(trace, "存储池当前未导入或未在线"))?;
            let health = live_pool["health"]
                .as_str()
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            if health != "online" {
                return Err(conflict(
                    trace,
                    format!("存储池健康状态为 {health}，请先修复后再扩容"),
                ));
            }
            let mut args = vec!["add".to_string(), name.clone()];
            match body.topology.as_str() {
                "mirror" => {
                    if new_devices.len() < 2 {
                        return Err(ApiError::field(trace, "devices", "mirror 扩容至少需要 2 块磁盘"));
                    }
                    args.push("mirror".into());
                }
                "raidz1" => {
                    if new_devices.len() < 3 {
                        return Err(ApiError::field(trace, "devices", "raidz1 扩容至少需要 3 块磁盘"));
                    }
                    args.push("raidz1".into());
                }
                "raidz2" => {
                    if new_devices.len() < 4 {
                        return Err(ApiError::field(trace, "devices", "raidz2 扩容至少需要 4 块磁盘"));
                    }
                    args.push("raidz2".into());
                }
                "raidz3" => {
                    if new_devices.len() < 5 {
                        return Err(ApiError::field(trace, "devices", "raidz3 扩容至少需要 5 块磁盘"));
                    }
                    args.push("raidz3".into());
                }
                "stripe" => {
                    if new_devices.len() != 1 {
                        return Err(ApiError::field(trace, "devices", "stripe 扩容仅允许单盘 vdev"));
                    }
                }
                _ => {
                    return Err(ApiError::field(
                        trace,
                        "topology",
                        "zfs 扩容仅支持 stripe、mirror、raidz1、raidz2、raidz3",
                    ));
                }
            }
            args.extend(new_devices.clone());
            let out = priv_exec(&state, "zpool", &args, None, trace).await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "扩容存储池", &out));
            }
            devices.extend(new_devices.clone());
            let combined = if current_topology.is_empty() {
                body.topology.clone()
            } else {
                format!("{current_topology}+{}", body.topology)
            };
            sqlx::query("UPDATE storage_pools SET devices_json = ?, topology = ?, updated_at = ? WHERE id = ?")
                .bind(json!(devices).to_string()).bind(&combined).bind(&now).bind(&pool_id)
                .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "update expanded pool failed"); ApiError::internal(trace) })?;
            audit_action(
                &state,
                &headers,
                &ctx,
                "storage.pool.expand",
                "storage_pool",
                Some(&name),
                json!({"fs_type": "zfs", "topology": body.topology, "devices": new_devices}),
            )
            .await;
            Ok(Json(
                json!({"expanded": true, "pool": name, "fs_type": "zfs", "topology": body.topology, "devices": new_devices}),
            ))
        }
        "btrfs" => {
            if !fs_mount_active(&mountpoint) {
                return Err(conflict(trace, "Btrfs 存储池当前未挂载，无法在线扩容"));
            }
            for dev in &new_devices {
                let add = priv_exec(
                    &state,
                    "btrfs",
                    &[
                        "device".into(),
                        "add".into(),
                        "-f".into(),
                        dev.clone(),
                        mountpoint.clone(),
                    ],
                    None,
                    trace,
                )
                .await?;
                if !add.ok {
                    if devices.contains(dev) {
                        devices.retain(|d| d != dev);
                    }
                    return Err(ApiError::new(
                        trace,
                        StatusCode::CONFLICT,
                        "LINAS-BTRFS-EXPAND",
                        "Btrfs 添加设备失败",
                        format!(
                            "设备 {dev} 添加失败：{}",
                            add.stderr.trim().chars().take(300).collect::<String>()
                        ),
                    ));
                }
                devices.push(dev.clone());
            }
            let profile = match body.topology.as_str() {
                "stripe" => "raid0",
                "mirror" => "raid1",
                other => other,
            };
            let data_profile = match body.topology.as_str() {
                "raid5" | "raid6" => body.topology.as_str(),
                other => profile,
            };
            let combined = if current_topology.is_empty() {
                body.topology.clone()
            } else {
                format!("{current_topology}+{}", body.topology)
            };
            sqlx::query("UPDATE storage_pools SET devices_json = ?, topology = ?, updated_at = ? WHERE id = ?")
                .bind(json!(devices).to_string()).bind(&combined).bind(&now).bind(&pool_id)
                .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "update expanded pool failed"); ApiError::internal(trace) })?;
            let bal = priv_exec(
                &state,
                "btrfs",
                &[
                    "balance".into(),
                    "start".into(),
                    "-dconvert".into(),
                    data_profile.into(),
                    "-mconvert".into(),
                    profile.into(),
                    mountpoint.clone(),
                ],
                None,
                trace,
            )
            .await;
            let balance_ok = bal.as_ref().map(|o| o.ok).unwrap_or(false);
            let balance_msg = bal
                .as_ref()
                .map(|o| o.stderr.trim().chars().take(300).collect::<String>())
                .unwrap_or_default();
            audit_action(&state, &headers, &ctx, "storage.pool.expand", "storage_pool", Some(&name), json!({"fs_type": "btrfs", "topology": body.topology, "devices": new_devices, "balance_ok": balance_ok})).await;
            if !balance_ok {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-BTRFS-BALANCE",
                    "设备已加入但 RAID 配置转换未完成",
                    format!(
                        "新磁盘已加入存储池并可继续写入，但 RAID 配置转换失败（可能超出在线超时或空间不足）：{balance_msg}。可稍后在命令行执行 btrfs balance 完成转换"
                    ),
                ));
            }
            Ok(Json(
                json!({"expanded": true, "pool": name, "fs_type": "btrfs", "topology": body.topology, "devices": new_devices, "balance": true}),
            ))
        }
        _ => {
            // ext4 仅 mdadm 软 RAID 支持在线扩容；单盘 ext4 不能扩容文件系统设备。
            if !fs_device.starts_with("/dev/md/") {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-EXPAND-UNSUPPORTED",
                    "ext4 单盘池不支持在线扩容",
                    "ext4 单盘池无法在线扩容，请新建存储池并迁移数据",
                ));
            }
            let old_count = devices.len();
            let mut add_args = vec!["--add".to_string(), fs_device.clone()];
            add_args.extend(new_devices.clone());
            let add = priv_exec(&state, "mdadm", &add_args, None, trace).await?;
            if !add.ok {
                return Err(bad_cmd_error(trace, "向 mdadm 阵列添加磁盘", &add));
            }
            devices.extend(new_devices.clone());
            let combined = if current_topology.is_empty() {
                body.topology.clone()
            } else {
                format!("{current_topology}+{}", body.topology)
            };
            sqlx::query("UPDATE storage_pools SET devices_json = ?, topology = ?, updated_at = ? WHERE id = ?")
                .bind(json!(devices).to_string()).bind(&combined).bind(&now).bind(&pool_id)
                .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "update expanded pool failed"); ApiError::internal(trace) })?;
            let grow = priv_exec(
                &state,
                "mdadm",
                &[
                    "--grow".into(),
                    fs_device.clone(),
                    "--raid-devices".into(),
                    (old_count + new_devices.len()).to_string(),
                ],
                None,
                trace,
            )
            .await?;
            if !grow.ok {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-MDADM-GROW",
                    "磁盘已加入但阵列扩容失败",
                    format!(
                        "磁盘已加入阵列，但 mdadm --grow 失败：{}；阵列仍在重建/同步，完成后可手工 resize2fs",
                        grow.stderr.trim().chars().take(300).collect::<String>()
                    ),
                ));
            }
            let resize = priv_exec(&state, "resize2fs", &[fs_device.clone()], None, trace).await;
            let resized = resize.as_ref().map(|o| o.ok).unwrap_or(false);
            let resize_msg = resize
                .as_ref()
                .map(|o| o.stderr.trim().chars().take(300).collect::<String>())
                .unwrap_or_default();
            audit_action(&state, &headers, &ctx, "storage.pool.expand", "storage_pool", Some(&name), json!({"fs_type": "ext4", "topology": body.topology, "devices": new_devices, "resized": resized})).await;
            if !resized {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-EXT4-RESIZE",
                    "阵列已扩容但 ext4 文件系统尚未扩容",
                    format!(
                        "阵列已扩容，但 resize2fs 失败（可能仍在 reshape）：{resize_msg}。reshape 完成后执行 resize2fs {fs_device} 即可生效"
                    ),
                ));
            }
            Ok(Json(
                json!({"expanded": true, "pool": name, "fs_type": "ext4", "topology": body.topology, "devices": new_devices, "resized": true}),
            ))
        }
    }
}

pub async fn replace_pool_device(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ReplaceDeviceReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let row = sqlx::query("SELECT id, name, devices_json, mountpoint, COALESCE(fs_type,'zfs') AS fs_type, fs_device FROM storage_pools WHERE id = ? OR name = ?")
        .bind(&id).bind(&id).fetch_optional(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load pool for replace failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "存储池"))?;
    let pool_id = row_str(&row, "id");
    let name = row_str(&row, "name");
    let mountpoint = row_str(&row, "mountpoint");
    let fs_type = row_str(&row, "fs_type");
    let fs_device = row_str(&row, "fs_device");
    let mut devices = pool_devices(&row);
    if body.confirm != name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于存储池名称",
        ));
    }
    let requested_old = if body.old_device.starts_with('/') {
        body.old_device.clone()
    } else {
        format!("/dev/{}", body.old_device)
    };
    let old_device = devices
        .iter()
        .find(|d| {
            **d == requested_old
                || d.trim_start_matches("/dev/") == body.old_device.trim_start_matches("/dev/")
        })
        .cloned()
        .ok_or_else(|| ApiError::field(trace, "old_device", "旧磁盘不在该存储池成员列表中"))?;
    let new_device = validate_device(&state, &body.new_device, trace)?;
    if devices.iter().any(|d| d == &new_device) {
        return Err(ApiError::field(trace, "new_device", "新磁盘已在该存储池中"));
    }
    let used_rows = sqlx::query("SELECT devices_json FROM storage_pools")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load pool devices failed");
            ApiError::internal(trace)
        })?;
    for used in used_rows.iter().flat_map(pool_devices) {
        if used == new_device {
            return Err(conflict(
                trace,
                format!("设备 {new_device} 已被其他存储池使用"),
            ));
        }
    }
    if device_mounted_or_swap(&new_device) {
        return Err(conflict(
            trace,
            format!("设备 {new_device} 已挂载或用于 swap，请先卸载后再替换"),
        ));
    }
    let state_label = match fs_type.as_str() {
        "zfs" => {
            let out = priv_exec(
                &state,
                "zpool",
                &[
                    "replace".into(),
                    name.clone(),
                    old_device.clone(),
                    new_device.clone(),
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "替换存储池磁盘", &out));
            }
            "resilvering"
        }
        "btrfs" => {
            if !fs_mount_active(&mountpoint) {
                return Err(conflict(trace, "Btrfs 存储池当前未挂载，无法替换磁盘"));
            }
            let out = priv_exec(
                &state,
                "btrfs",
                &[
                    "replace".into(),
                    "start".into(),
                    old_device.clone(),
                    new_device.clone(),
                    mountpoint.clone(),
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "启动 Btrfs 磁盘替换", &out));
            }
            "replacing"
        }
        _ => {
            if !fs_device.starts_with("/dev/md/") {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-REPLACE-UNSUPPORTED",
                    "ext4 单盘池不支持在线替换磁盘",
                    "ext4 单盘池无法在线替换磁盘，请先备份数据后重建存储池",
                ));
            }
            let out = priv_exec(
                &state,
                "mdadm",
                &[
                    "--manage".into(),
                    fs_device.clone(),
                    "--replace".into(),
                    old_device.clone(),
                    "--with".into(),
                    new_device.clone(),
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "替换 mdadm 阵列磁盘", &out));
            }
            "recovering"
        }
    };
    devices = devices
        .into_iter()
        .map(|d| {
            if d == old_device {
                new_device.clone()
            } else {
                d
            }
        })
        .collect();
    let now = iso_now();
    sqlx::query("UPDATE storage_pools SET devices_json = ?, updated_at = ? WHERE id = ?")
        .bind(json!(devices).to_string())
        .bind(&now)
        .bind(&pool_id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "update replaced pool failed");
            ApiError::internal(trace)
        })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.replace",
        "storage_pool",
        Some(&name),
        json!({"fs_type": fs_type, "old_device": old_device, "new_device": new_device}),
    )
    .await;
    Ok(Json(
        json!({"replaced": true, "pool": name, "fs_type": fs_type, "old_device": old_device, "new_device": new_device, "state": state_label}),
    ))
}

pub async fn evaluate_pool_health(state: &AppState) {
    let out = match priv_exec(
        state,
        "zpool",
        &[
            "list".into(),
            "-Hp".into(),
            "-o".into(),
            "name,size,alloc,free,health".into(),
        ],
        None,
        "monitor-pool-health",
    )
    .await
    {
        Ok(out) if out.ok => out,
        _ => return,
    };
    let mut live: HashMap<String, (String, u64, u64)> = HashMap::new();
    for line in out.stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let name = cols[0].trim();
        if name.is_empty() {
            continue;
        }
        live.insert(
            name.to_string(),
            (
                cols[4].trim().to_ascii_lowercase(),
                cols[1].parse().unwrap_or(0),
                cols[2].parse().unwrap_or(0),
            ),
        );
    }
    let rows = match sqlx::query("SELECT id, name, fs_type, fs_device, mountpoint, devices_json, threshold_warn, threshold_crit FROM storage_pools").fetch_all(&state.pool).await {
        Ok(rows) => rows,
        Err(_) => return,
    };
    for row in rows {
        let pool_id = row_str(&row, "id");
        let name = row_str(&row, "name");
        let fs_type = row_str(&row, "fs_type");
        let (health, size, alloc) = if fs_type != "zfs" {
            let mountpoint = row_str(&row, "mountpoint");
            let devices: Vec<String> =
                serde_json::from_str(&row_str(&row, "devices_json")).unwrap_or_default();
            if !fs_mount_active(&mountpoint) {
                let _ = ensure_fs_pool_mounted(
                    state,
                    &name,
                    &fs_type,
                    &row_str(&row, "fs_device"),
                    &devices,
                    "monitor-pool-health",
                )
                .await;
            }
            let (st, info) = pool_fs_status(&mountpoint);
            let info = info.unwrap_or_else(|| json!({}));
            (
                st,
                info["size"].as_u64().unwrap_or(0),
                info["alloc"].as_u64().unwrap_or(0),
            )
        } else {
            live.get(&name)
                .cloned()
                .unwrap_or_else(|| ("offline".to_string(), 0, 0))
        };
        // A-92：POOL_FAULTED 强制规则与 POOL_DEGRADED 分开评估，资源 ID 使用池 ID。
        let faulted = matches!(health.as_str(), "faulted" | "unavailable" | "offline");
        let degraded = health == "degraded";
        crate::monitor::evaluate_threshold(
            state,
            crate::monitor::RULE_POOL_FAULTED,
            "storage_pool",
            &pool_id,
            &format!("存储池 {name} 故障：{health}"),
            faulted,
            json!({"pool_id": pool_id, "name": name, "health": health}),
            "critical",
        )
        .await;
        crate::monitor::evaluate_threshold(
            state,
            crate::monitor::RULE_POOL_DEGRADED,
            "storage_pool",
            &pool_id,
            &format!("存储池 {name} 健康状态降级：{health}"),
            degraded,
            json!({"pool_id": pool_id, "name": name, "health": health}),
            "warning",
        )
        .await;
        // 空间管理：池自身 threshold_warn / threshold_crit（默认 80% / 90%，可在存储池设置中调整）。
        let pct = if size > 0 {
            alloc as f64 / size as f64 * 100.0
        } else {
            0.0
        };
        let warn_at = row
            .try_get::<i64, _>("threshold_warn")
            .unwrap_or(80)
            .clamp(50, 99) as f64;
        let crit_at = row
            .try_get::<i64, _>("threshold_crit")
            .unwrap_or(90)
            .clamp(51, 99) as f64;
        let details = json!({"pool_id": pool_id, "name": name, "used_bytes": alloc, "size_bytes": size, "percent": pct, "threshold_warn": warn_at, "threshold_crit": crit_at});
        crate::monitor::evaluate_threshold(
            state,
            crate::monitor::RULE_POOL_USAGE_WARN,
            "storage_pool",
            &pool_id,
            &format!("存储池 {name} 容量使用率达到 {pct:.0}%（池阈值 {warn_at:.0}%）"),
            pct >= warn_at,
            details.clone(),
            "warning",
        )
        .await;
        crate::monitor::evaluate_threshold(
            state,
            crate::monitor::RULE_POOL_USAGE_CRIT,
            "storage_pool",
            &pool_id,
            &format!(
                "存储池 {name} 容量使用率达到 {pct:.0}%，写入与快照空间告急（池阈值 {crit_at:.0}%）"
            ),
            pct >= crit_at,
            details,
            "critical",
        )
        .await;
    }
    evaluate_dataset_quota(state).await;
}

async fn btrfs_subvolume_used(state: &AppState, pool: &str, ds: &str) -> Option<u64> {
    let mount = format!("/mnt/{pool}/{ds}");
    let out = priv_exec(
        state,
        "btrfs",
        &["inspect-internal".into(), "rootid".into(), mount],
        None,
        "btrfs-quota",
    )
    .await
    .ok()
    .filter(|o| o.ok)?;
    let rootid: u64 = out.stdout.trim().parse().ok()?;
    let q = priv_exec(
        state,
        "btrfs",
        &[
            "qgroup".into(),
            "show".into(),
            "--raw".into(),
            format!("/mnt/{pool}"),
        ],
        None,
        "btrfs-quota",
    )
    .await
    .ok()
    .filter(|o| o.ok)?;
    for line in q.stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == format!("0/{rootid}") {
            return cols[1].parse().ok();
        }
    }
    None
}

/// 数据集配额使用率告警：配额是空间治理的硬上限，超过 85% 预警、95% 严重告警。
pub async fn evaluate_dataset_quota(state: &AppState) {
    let out = match priv_exec(
        state,
        "zfs",
        &[
            "list".into(),
            "-Hp".into(),
            "-t".into(),
            "filesystem".into(),
            "-o".into(),
            "name,used".into(),
        ],
        None,
        "monitor-dataset-quota",
    )
    .await
    {
        Ok(out) if out.ok => out,
        _ => return,
    };
    let used_map: HashMap<String, u64> = out
        .stdout
        .lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let name = cols.next()?.trim().to_string();
            let used = cols.next()?.trim().parse::<u64>().ok()?;
            Some((name, used))
        })
        .collect();
    let rows = match sqlx::query("SELECT id, pool_id, name, quota_bytes FROM storage_datasets WHERE quota_bytes IS NOT NULL AND quota_bytes > 0").fetch_all(&state.pool).await {
        Ok(rows) => rows,
        Err(_) => return,
    };
    for row in rows {
        let zfs_name = format!("{}/{}", row_str(&row, "pool_id"), row_str(&row, "name"));
        let fs_type = dataset_fs_type(state, &row_str(&row, "id")).await;
        let used_opt = if fs_type == "zfs" {
            used_map.get(&zfs_name).copied()
        } else if fs_type == "btrfs" {
            btrfs_subvolume_used(state, &row_str(&row, "pool_id"), &row_str(&row, "name")).await
        } else {
            None
        };
        let Some(used) = used_opt else {
            continue;
        };
        let quota = row.try_get::<i64, _>("quota_bytes").unwrap_or(0).max(1) as f64;
        let pct = used as f64 / quota * 100.0;
        let resource_id = row_str(&row, "id");
        let details = json!({"dataset": zfs_name, "used_bytes": used, "quota_bytes": quota as u64, "percent": pct});
        let warn_at =
            crate::monitor::rule_threshold(state, crate::monitor::RULE_DATASET_QUOTA_WARN, 85.0)
                .await;
        let crit_at =
            crate::monitor::rule_threshold(state, crate::monitor::RULE_DATASET_QUOTA_CRIT, 95.0)
                .await;
        crate::monitor::evaluate_threshold(
            state,
            crate::monitor::RULE_DATASET_QUOTA_WARN,
            "storage_dataset",
            &resource_id,
            &format!("数据集 {zfs_name} 配额已使用 {pct:.0}%"),
            pct >= warn_at,
            details.clone(),
            "warning",
        )
        .await;
        crate::monitor::evaluate_threshold(
            state,
            crate::monitor::RULE_DATASET_QUOTA_CRIT,
            "storage_dataset",
            &resource_id,
            &format!("数据集 {zfs_name} 配额已使用 {pct:.0}%，接近或达到上限"),
            pct >= crit_at,
            details,
            "critical",
        )
        .await;
    }
}

fn parse_scrub_status(name: &str, status_text: &str) -> Value {
    let mut scan = String::new();
    let mut state = String::new();
    let mut errors = String::new();
    for line in status_text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("scan:") {
            if scan.is_empty() {
                scan = v.trim().to_string();
            }
        } else if let Some(v) = line.strip_prefix("state:") {
            if state.is_empty() {
                state = v.trim().to_string();
            }
        } else if let Some(v) = line.strip_prefix("errors:") {
            if errors.is_empty() {
                errors = v.trim().to_string();
            }
        }
    }
    let running = scan.starts_with("scrub in progress") || scan.starts_with("resilver in progress");
    json!({"name": name, "state": state, "scan": scan, "errors": errors, "running": running})
}

pub async fn scrub_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (_, name, topology, mountpoint) = pool_row(&state, &id, trace).await?;
    let (fs_type, _) = pool_fs_info(&state, &name).await;
    if fs_type != "zfs" {
        if fs_type == "ext4" {
            return Ok(Json(
                json!({"name": name, "fs_type": "ext4", "supported": false, "state": "unsupported", "running": false, "errors": "", "self_healing": false, "message": "ext4 不支持在线数据清理（Scrub），可使用 e2fsck 离线检查"}),
            ));
        }
        let out = priv_exec(
            &state,
            "btrfs",
            &[
                "scrub".into(),
                "status".into(),
                "-R".into(),
                mountpoint.clone(),
            ],
            None,
            trace,
        )
        .await?;
        let text = format!("{}{}", out.stdout, out.stderr);
        let running = text
            .lines()
            .any(|l| l.trim().starts_with("Status:") && l.contains("running"));
        let finished = text
            .lines()
            .any(|l| l.trim().starts_with("Status:") && l.contains("finished"));
        let state = if running {
            "scrub in progress"
        } else if finished {
            "finished"
        } else {
            "idle"
        };
        let mut errors = String::new();
        for line in text.lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("Error summary:") {
                errors = v.trim().to_string();
            }
        }
        let self_healing = topology.contains("mirror")
            || topology.contains("raid1")
            || topology.contains("raid10");
        return Ok(Json(
            json!({"name": name, "fs_type": "btrfs", "supported": true, "state": state, "scan": text.trim(), "running": running, "errors": errors, "self_healing": self_healing, "ok": out.ok, "status_text": out.stdout, "stderr": out.stderr}),
        ));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &["status".into(), "-p".into(), name.clone()],
        None,
        trace,
    )
    .await?;
    let mut v = parse_scrub_status(&name, &out.stdout);
    v["fs_type"] = json!("zfs");
    v["supported"] = json!(true);
    let self_healing = matches!(
        topology.as_str(),
        "mirror" | "raidz1" | "raidz2" | "raid10" | "raid50" | "raid60"
    );
    v["self_healing"] = json!(self_healing);
    v["ok"] = json!(out.ok);
    v["status_text"] = json!(out.stdout);
    v["stderr"] = json!(out.stderr);
    Ok(Json(v))
}

pub async fn scrub_pool(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, name, topology, mountpoint) = pool_row(&state, &id, trace).await?;
    let (fs_type, _) = pool_fs_info(&state, &name).await;
    if fs_type == "ext4" {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SCRUB-UNSUPPORTED",
            "ext4 不支持在线 Scrub",
            "ext4 请在卸载后使用 e2fsck -n 检查",
        ));
    }
    if fs_type == "btrfs" {
        let out = priv_exec(
            &state,
            "btrfs",
            &["scrub".into(), "start".into(), mountpoint.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "启动 Btrfs Scrub", &out));
        }
        let self_healing = topology.contains("mirror")
            || topology.contains("raid1")
            || topology.contains("raid10");
        audit_action(
            &state,
            &headers,
            &ctx,
            "storage.pool.scrub",
            "storage_pool",
            Some(&name),
            json!({"fs_type": "btrfs", "self_healing": self_healing}),
        )
        .await;
        return Ok(Json(
            json!({"started": true, "pool": name, "fs_type": "btrfs", "self_healing": self_healing}),
        ));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &["scrub".into(), name.clone()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "启动存储池 Scrub", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.scrub",
        "storage_pool",
        Some(&name),
        json!({"fs_type": "zfs"}),
    )
    .await;
    Ok(Json(
        json!({"started": true, "pool": name, "fs_type": "zfs"}),
    ))
}

pub async fn stop_scrub(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, name, _, mountpoint) = pool_row(&state, &id, trace).await?;
    let (fs_type, _) = pool_fs_info(&state, &name).await;
    if fs_type == "ext4" {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SCRUB-UNSUPPORTED",
            "ext4 不支持在线 Scrub",
            "ext4 请在卸载后使用 e2fsck -n 检查",
        ));
    }
    if fs_type == "btrfs" {
        let out = priv_exec(
            &state,
            "btrfs",
            &["scrub".into(), "cancel".into(), mountpoint],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "停止 Btrfs Scrub", &out));
        }
        audit_action(
            &state,
            &headers,
            &ctx,
            "storage.pool.scrub.stop",
            "storage_pool",
            Some(&name),
            json!({"fs_type": "btrfs"}),
        )
        .await;
        return Ok(Json(
            json!({"stopped": true, "pool": name, "fs_type": "btrfs"}),
        ));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &["scrub".into(), "-s".into(), name.clone()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "停止存储池 Scrub", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.scrub.stop",
        "storage_pool",
        Some(&name),
        json!({"fs_type": "zfs"}),
    )
    .await;
    Ok(Json(
        json!({"stopped": true, "pool": name, "fs_type": "zfs"}),
    ))
}

pub async fn export_pool(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (pool_id, name, _, mountpoint) = pool_row(&state, &id, trace).await?;
    let (fs_type, fs_device) = pool_fs_info(&state, &name).await;
    if fs_type == "zfs" {
        let out = priv_exec(
            &state,
            "zpool",
            &["export".into(), name.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "导出存储池", &out));
        }
    } else {
        if fs_mount_active(&mountpoint) {
            let out = priv_exec(&state, "umount", &[mountpoint.clone()], None, trace).await?;
            if !out.ok {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-POOL-BUSY",
                    "存储池仍在使用中",
                    format!(
                        "卸载 {mountpoint} 失败：{}",
                        out.stderr.trim().chars().take(300).collect::<String>()
                    ),
                ));
            }
        }
        if fs_type == "btrfs" {
            let _ = priv_exec(
                &state,
                "btrfs",
                &["device".into(), "scan".into()],
                None,
                trace,
            )
            .await;
        }
        if fs_type == "ext4" && fs_device.starts_with("/dev/md/") {
            let _ = priv_exec(
                &state,
                "mdadm",
                &["--stop".into(), fs_device.clone()],
                None,
                trace,
            )
            .await;
        }
        let now = iso_now();
        let _ =
            sqlx::query("UPDATE storage_pools SET status = 'offline', updated_at = ? WHERE id = ?")
                .bind(&now)
                .bind(&pool_id)
                .execute(&state.pool)
                .await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.export",
        "storage_pool",
        Some(&name),
        json!({"fs_type": fs_type}),
    )
    .await;
    Ok(Json(
        json!({"exported": true, "name": name, "fs_type": fs_type}),
    ))
}

pub async fn import_pool(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (pool_id, name, _, mountpoint) = pool_row(&state, &id, trace).await?;
    let (fs_type, fs_device) = pool_fs_info(&state, &name).await;
    if fs_type == "zfs" {
        let out = priv_exec(
            &state,
            "zpool",
            &["import".into(), name.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "导入存储池", &out));
        }
    } else {
        let row = sqlx::query("SELECT devices_json FROM storage_pools WHERE id = ?")
            .bind(&pool_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal_err(trace))?
            .ok_or_else(|| not_found(trace, "存储池"))?;
        let devices = pool_devices(&row);
        if fs_type == "btrfs" {
            let _ = priv_exec(
                &state,
                "btrfs",
                &["device".into(), "scan".into()],
                None,
                trace,
            )
            .await;
        }
        if fs_type == "ext4" && fs_device.starts_with("/dev/md/") {
            let _ = priv_exec(
                &state,
                "mdadm",
                &["--assemble".into(), "--scan".into()],
                None,
                trace,
            )
            .await;
        }
        let mounted =
            ensure_fs_pool_mounted(&state, &name, &fs_type, &fs_device, &devices, trace).await?;
        if !mounted {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-POOL-IMPORT",
                "导入存储池失败",
                "无法挂载存储池设备，请检查磁盘是否在线",
            ));
        }
        if fs_type == "ext4" && fs_device.starts_with("/dev/md/") {
            let _ = priv_exec(&state, "resize2fs", &[fs_device.clone()], None, trace).await;
        }
        let now = iso_now();
        let _ =
            sqlx::query("UPDATE storage_pools SET status = 'online', updated_at = ? WHERE id = ?")
                .bind(&now)
                .bind(&pool_id)
                .execute(&state.pool)
                .await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.import",
        "storage_pool",
        Some(&name),
        json!({"fs_type": fs_type}),
    )
    .await;
    Ok(Json(
        json!({"imported": true, "name": name, "fs_type": fs_type}),
    ))
}
/// ZFS dedup 需要巨量 DDT 内存；未做内存评估直接开启会导致 ARC 抖动甚至 OOM。
/// 这里基于 /proc/meminfo 评估可用内存并读取池 dedup 配置；若内存不足 16 GiB 或池未显式确认则拒绝。
async fn dedup_safety_check(state: &AppState, pool_name: &str, trace: &str) -> ApiResult<()> {
    let mem_kb: i64 = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<i64>().ok())
        })
        .unwrap_or(0);
    let mem_gib = mem_kb / (1024 * 1024);
    let confirmed: Option<String> = sqlx::query_scalar(
        "SELECT value_json FROM system_settings WHERE key = ?",
    )
    .bind(format!("storage.dedup_ack.{pool_name}"))
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    let ack = confirmed
        .as_deref()
        .map(|v| v.contains("true"))
        .unwrap_or(false);
    if mem_gib < 16 && !ack {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DEDUP-RAM",
            "ZFS 去重内存不足",
            format!("主机内存约 {mem_gib} GiB；ZFS dedup 每 TiB 数据约需 1–2 GiB DDT 内存，低于 16 GiB 禁止开启（可设置 storage.dedup_ack.{pool_name}=true 显式承担风险）"),
        ));
    }
    let out = priv_exec(
        state,
        "zpool",
        &["get".into(), "-H".into(), "-o".into(), "value".into(), "feature@dedup".into(), pool_name.to_string()],
        None,
        trace,
    )
    .await;
    if let Ok(o) = out {
        if o.ok {
            let v = o.stdout.trim().to_ascii_lowercase();
            if v != "active" && v != "enabled" {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-DEDUP-UNSUPPORTED",
                    "存储池不支持去重",
                    format!("feature@dedup 当前状态 {v}，无法启用 dedup"),
                ));
            }
        }
    }
    Ok(())
}

fn internal_err(trace: &str) -> ApiError {
    ApiError::internal(trace)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDatasetReq {
    pub pool: String,
    pub name: String,
    pub quota_bytes: Option<i64>,
    pub compression: Option<String>,
    pub recordsize: Option<String>,
    pub sync: Option<String>,
    pub atime: Option<bool>,
    pub readonly: Option<bool>,
    pub comment: Option<String>,
    #[serde(default)]
    pub encrypted: bool,
    pub passphrase: Option<String>,
    pub reservation_bytes: Option<i64>,
    pub refquota_bytes: Option<i64>,
    #[serde(default)]
    pub dedup: bool,
}

fn validate_dataset_props(
    compression: &str,
    recordsize: &str,
    sync_mode: &str,
    trace: &str,
) -> ApiResult<()> {
    if !matches!(compression, "off" | "lz4" | "zstd" | "gzip" | "lzjb") {
        return Err(ApiError::field(trace, "compression", "不支持的压缩算法"));
    }
    if !matches!(
        recordsize,
        "4K" | "8K" | "16K" | "32K" | "64K" | "128K" | "256K" | "512K" | "1M"
    ) {
        return Err(ApiError::field(trace, "recordsize", "不支持的记录大小"));
    }
    if !matches!(sync_mode, "standard" | "always" | "disabled") {
        return Err(ApiError::field(
            trace,
            "sync",
            "sync 允许 standard、always、disabled",
        ));
    }
    Ok(())
}

fn btrfs_compression(value: &str) -> Option<&'static str> {
    match value {
        "off" | "none" => Some("none"),
        "zstd" => Some("zstd"),
        "lzo" => Some("lzo"),
        "zlib" => Some("zlib"),
        _ => None,
    }
}

async fn create_fs_dataset(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &crate::auth::AuthContext,
    body: &CreateDatasetReq,
    pool_name: &str,
    fs_type: &str,
    trace: &str,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let mount_path = format!("/mnt/{pool_name}/{}", body.name);
    if body.encrypted {
        return Err(ApiError::field(
            trace,
            "encrypted",
            format!("{fs_type} 数据集不支持原生加密，请使用 ZFS 数据集"),
        ));
    }
    if body.reservation_bytes.unwrap_or(0) > 0 || body.refquota_bytes.unwrap_or(0) > 0 {
        return Err(ApiError::field(
            trace,
            "reservation_bytes",
            format!("{fs_type} 不支持预留空间/引用配额"),
        ));
    }
    if let Some(r) = &body.recordsize {
        if r != "128K" {
            return Err(ApiError::field(
                trace,
                "recordsize",
                format!("{fs_type} 不支持自定义 recordsize"),
            ));
        }
    }
    if let Some(s) = &body.sync {
        if s != "standard" {
            return Err(ApiError::field(
                trace,
                "sync",
                format!("{fs_type} 不支持数据集级 sync 属性"),
            ));
        }
    }
    if body.atime == Some(true) {
        return Err(ApiError::field(
            trace,
            "atime",
            format!("{fs_type} 存储池统一以 noatime 挂载"),
        ));
    }
    if fs_type == "ext4" {
        if body.quota_bytes.unwrap_or(0) > 0 {
            return Err(ApiError::field(
                trace,
                "quota_bytes",
                "ext4 数据集不支持配额，请使用 ZFS/Btrfs 存储池",
            ));
        }
        if let Some(c) = &body.compression {
            if c != "off" {
                return Err(ApiError::field(
                    trace,
                    "compression",
                    "ext4 不支持透明的每数据集压缩，仅支持 off",
                ));
            }
        }
        if body.readonly.unwrap_or(false) {
            return Err(ApiError::field(
                trace,
                "readonly",
                "ext4 数据集不支持只读子卷",
            ));
        }
        priv_exec(
            state,
            "mkdir",
            &["-p".into(), mount_path.clone()],
            None,
            trace,
        )
        .await?;
        let _ = priv_exec(
            state,
            "chown",
            &["985:985".into(), mount_path.clone()],
            None,
            trace,
        )
        .await;
    } else {
        if body.readonly.unwrap_or(false) && body.quota_bytes.unwrap_or(0) > 0 {
            return Err(ApiError::field(
                trace,
                "readonly",
                "只读 Btrfs 子卷不能同时设置配额",
            ));
        }
        let compression = body.compression.clone().unwrap_or_else(|| "zstd".into());
        let Some(prop_comp) = btrfs_compression(&compression) else {
            return Err(ApiError::field(
                trace,
                "compression",
                "Btrfs 压缩支持 off、zstd、lzo、zlib",
            ));
        };
        let sub = priv_exec(
            state,
            "btrfs",
            &["subvolume".into(), "create".into(), mount_path.clone()],
            None,
            trace,
        )
        .await?;
        if !sub.ok {
            return Err(bad_cmd_error(trace, "创建 Btrfs 子卷", &sub));
        }
        if prop_comp != "none" {
            let prop = priv_exec(
                state,
                "btrfs",
                &[
                    "property".into(),
                    "set".into(),
                    "-ts".into(),
                    mount_path.clone(),
                    "compression".into(),
                    prop_comp.into(),
                ],
                None,
                trace,
            )
            .await?;
            if !prop.ok {
                let _ = priv_exec(
                    state,
                    "btrfs",
                    &["subvolume".into(), "delete".into(), mount_path.clone()],
                    None,
                    trace,
                )
                .await;
                return Err(bad_cmd_error(trace, "设置 Btrfs 压缩", &prop));
            }
        }
        if let Some(q) = body.quota_bytes.filter(|q| *q > 0) {
            let root = format!("/mnt/{pool_name}");
            let _ = priv_exec(
                state,
                "btrfs",
                &["quota".into(), "enable".into(), root],
                None,
                trace,
            )
            .await;
            let lim = priv_exec(
                state,
                "btrfs",
                &[
                    "qgroup".into(),
                    "limit".into(),
                    q.to_string(),
                    mount_path.clone(),
                ],
                None,
                trace,
            )
            .await?;
            if !lim.ok {
                let _ = priv_exec(
                    state,
                    "btrfs",
                    &["subvolume".into(), "delete".into(), mount_path.clone()],
                    None,
                    trace,
                )
                .await;
                return Err(bad_cmd_error(trace, "设置 Btrfs 配额", &lim));
            }
        }
        if body.readonly.unwrap_or(false) {
            let ro = priv_exec(
                state,
                "btrfs",
                &[
                    "property".into(),
                    "set".into(),
                    "-ts".into(),
                    mount_path.clone(),
                    "ro".into(),
                    "true".into(),
                ],
                None,
                trace,
            )
            .await?;
            if !ro.ok {
                let _ = priv_exec(
                    state,
                    "btrfs",
                    &["subvolume".into(), "delete".into(), mount_path.clone()],
                    None,
                    trace,
                )
                .await;
                return Err(bad_cmd_error(trace, "设置 Btrfs 只读", &ro));
            }
        }
        let _ = priv_exec(
            state,
            "chown",
            &["985:985".into(), mount_path.clone()],
            None,
            trace,
        )
        .await;
        let compression = compression.clone();
        let id = new_id();
        let now = iso_now();
        sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, reservation_bytes, refquota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, encryption_key_enc, dedup, created_at, updated_at) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, '128K', 'standard', 0, ?, ?, 0, 0, NULL, 0, ?, ?)")
            .bind(&id).bind(pool_name).bind(&body.name).bind(&mount_path).bind(body.quota_bytes.filter(|q| *q > 0)).bind(&compression).bind(if body.readonly.unwrap_or(false) {1} else {0}).bind(body.comment.clone().unwrap_or_default()).bind(&now).bind(&now)
            .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert btrfs dataset failed"); ApiError::internal(trace) })?;
        audit_action(state, headers, ctx, "storage.dataset.create", "storage_dataset", Some(&format!("{pool_name}/{}", body.name)), json!({"fs_type": fs_type, "compression": compression, "quota_bytes": body.quota_bytes})).await;
        return Ok((
            StatusCode::CREATED,
            Json(
                json!({"id": id, "zfs_name": format!("{pool_name}/{}", body.name), "fs_type": fs_type, "name": body.name, "pool": pool_name, "mount_path": mount_path, "compression": compression, "quota_bytes": body.quota_bytes}),
            ),
        ));
    }
    let id = new_id();
    let now = iso_now();
    let compression = "off";
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, reservation_bytes, refquota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, encryption_key_enc, dedup, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, '128K', 'standard', 0, 0, ?, 0, 0, NULL, 0, ?, ?)")
        .bind(&id).bind(pool_name).bind(&body.name).bind(&mount_path).bind(compression).bind(body.comment.clone().unwrap_or_default()).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert ext4 dataset failed"); ApiError::internal(trace) })?;
    audit_action(
        state,
        headers,
        ctx,
        "storage.dataset.create",
        "storage_dataset",
        Some(&format!("{pool_name}/{}", body.name)),
        json!({"fs_type": fs_type}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "zfs_name": format!("{pool_name}/{}", body.name), "fs_type": fs_type, "name": body.name, "pool": pool_name, "mount_path": mount_path, "compression": compression}),
        ),
    ))
}

async fn update_fs_dataset(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &crate::auth::AuthContext,
    id: &str,
    pool: &str,
    name: &str,
    fs_type: &str,
    body: &UpdateDatasetReq,
    trace: &str,
) -> ApiResult<Json<Value>> {
    let mount_path = if fs_type == "btrfs" {
        format!("/mnt/{pool}/{name}")
    } else {
        format!("/mnt/{pool}/{name}")
    };
    if body.reservation_bytes.is_some() || body.refquota_bytes.is_some() {
        return Err(ApiError::field(
            trace,
            "reservation_bytes",
            format!("{fs_type} 不支持预留空间/引用配额"),
        ));
    }
    if let Some(r) = &body.recordsize {
        if r != "128K" {
            return Err(ApiError::field(
                trace,
                "recordsize",
                format!("{fs_type} 不支持自定义 recordsize"),
            ));
        }
    }
    if let Some(s) = &body.sync {
        if s != "standard" {
            return Err(ApiError::field(
                trace,
                "sync",
                format!("{fs_type} 不支持数据集级 sync 属性"),
            ));
        }
    }
    if body.atime == Some(true) {
        return Err(ApiError::field(
            trace,
            "atime",
            format!("{fs_type} 存储池统一以 noatime 挂载"),
        ));
    }
    let mut changed = false;
    if fs_type == "ext4" {
        if body.quota_bytes.is_some_and(|q| q != 0) {
            return Err(ApiError::field(
                trace,
                "quota_bytes",
                "ext4 数据集不支持配额",
            ));
        }
        if body.compression.as_deref().is_some_and(|c| c != "off") {
            return Err(ApiError::field(trace, "compression", "ext4 仅支持 off"));
        }
        if body.readonly == Some(true) {
            return Err(ApiError::field(
                trace,
                "readonly",
                "ext4 数据集不支持只读子卷",
            ));
        }
        if body.quota_bytes.is_some()
            || body.compression.is_some()
            || body.readonly.is_some()
            || body.atime.is_some()
            || body.recordsize.is_some()
            || body.sync.is_some()
        {
            changed = true;
        }
        if body.comment.is_some() {
            changed = true;
        }
    } else {
        if let Some(c) = &body.compression {
            let Some(prop_comp) = btrfs_compression(c) else {
                return Err(ApiError::field(
                    trace,
                    "compression",
                    "Btrfs 压缩支持 off、zstd、lzo、zlib",
                ));
            };
            let out = priv_exec(
                state,
                "btrfs",
                &[
                    "property".into(),
                    "set".into(),
                    "-ts".into(),
                    mount_path.clone(),
                    "compression".into(),
                    prop_comp.into(),
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "设置 Btrfs 压缩", &out));
            }
            changed = true;
        }
        if let Some(ro) = body.readonly {
            let out = priv_exec(
                state,
                "btrfs",
                &[
                    "property".into(),
                    "set".into(),
                    "-ts".into(),
                    mount_path.clone(),
                    "ro".into(),
                    if ro { "true".into() } else { "false".into() },
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "设置 Btrfs 只读", &out));
            }
            changed = true;
        }
        if let Some(q) = body.quota_bytes {
            if q < 0 {
                return Err(ApiError::field(trace, "quota_bytes", "配额不能为负数"));
            }
            if q > 0 {
                let root = format!("/mnt/{pool}");
                let _ = priv_exec(
                    state,
                    "btrfs",
                    &["quota".into(), "enable".into(), root],
                    None,
                    trace,
                )
                .await;
            }
            let out = priv_exec(
                state,
                "btrfs",
                &[
                    "qgroup".into(),
                    "limit".into(),
                    if q == 0 { "none".into() } else { q.to_string() },
                    mount_path.clone(),
                ],
                None,
                trace,
            )
            .await?;
            if !out.ok {
                return Err(bad_cmd_error(trace, "设置 Btrfs 配额", &out));
            }
            changed = true;
        }
        if body.atime.is_some()
            || body.recordsize.is_some()
            || body.sync.is_some()
            || body.comment.is_some()
        {
            changed = true;
        }
    }
    if !changed {
        return Err(ApiError::bad_request(trace, "没有可更新的字段"));
    }
    let now = iso_now();
    let mut sets = vec!["updated_at = ?"];
    if body.quota_bytes.is_some() {
        sets.push("quota_bytes = ?");
    }
    if body.compression.is_some() {
        sets.push("compression = ?");
    }
    if body.readonly.is_some() {
        sets.push("readonly = ?");
    }
    if body.atime.is_some() {
        sets.push("atime = ?");
    }
    if body.recordsize.is_some() {
        sets.push("recordsize = ?");
    }
    if body.sync.is_some() {
        sets.push("sync_mode = ?");
    }
    if body.comment.is_some() {
        sets.push("comment = ?");
    }
    if body.dedup.is_some() {
        sets.push("dedup = ?");
    }
    let sql = format!(
        "UPDATE storage_datasets SET {} WHERE id = ?",
        sets.join(", ")
    );
    let mut qb = sqlx::query(&sql).bind(&now);
    if let Some(q) = body.quota_bytes {
        qb = qb.bind(if q == 0 { None } else { Some(q) });
    }
    if let Some(v) = &body.compression {
        qb = qb.bind(v);
    }
    if let Some(v) = body.readonly {
        qb = qb.bind(if v { 1 } else { 0 });
    }
    if let Some(v) = body.atime {
        qb = qb.bind(if v { 1 } else { 0 });
    }
    if let Some(v) = &body.recordsize {
        qb = qb.bind(v);
    }
    if let Some(v) = &body.sync {
        qb = qb.bind(v);
    }
    if let Some(v) = &body.comment {
        qb = qb.bind(v);
    }
    qb.bind(id).execute(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "update fs dataset failed");
        ApiError::internal(trace)
    })?;
    audit_action(
        state,
        headers,
        ctx,
        "storage.dataset.update",
        "storage_dataset",
        Some(&format!("{pool}/{name}")),
        json!({"fs_type": fs_type}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id, "fs_type": fs_type})))
}

pub async fn create_dataset(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CreateDatasetReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, pool_name, _, _) = pool_row(&state, &body.pool, trace).await?;
    if !valid_name(&body.name, 64) || body.name.contains('@') || body.name.contains('#') {
        return Err(ApiError::field(trace, "name", "数据集名称不合法"));
    }
    if let Some(q) = body.quota_bytes
        && q < 0
    {
        return Err(ApiError::field(trace, "quota_bytes", "配额不能为负数"));
    }
    if body.reservation_bytes.is_some_and(|v| v < 0) || body.refquota_bytes.is_some_and(|v| v < 0) {
        return Err(ApiError::field(
            trace,
            "reservation_bytes",
            "预留空间与引用配额不能为负数",
        ));
    }
    let compression = body.compression.clone().unwrap_or_else(|| "lz4".into());
    let recordsize = body.recordsize.clone().unwrap_or_else(|| "128K".into());
    let sync_mode = body.sync.clone().unwrap_or_else(|| "standard".into());
    validate_dataset_props(&compression, &recordsize, &sync_mode, trace)?;
    let zfs_name = format!("{pool_name}/{}", body.name);
    let mount_path = format!("/mnt/{}/{}", pool_name, body.name);
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM storage_datasets WHERE pool_id = ? AND name = ?")
            .bind(&pool_name)
            .bind(&body.name)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    if exists.is_some() {
        return Err(conflict(trace, "数据集已存在"));
    }
    let (fs_type, _) = pool_fs_info(&state, &pool_name).await;
    if fs_type != "zfs" {
        return create_fs_dataset(&state, &headers, &ctx, &body, &pool_name, &fs_type, trace).await;
    }
    if body.dedup && body.encrypted {
        return Err(ApiError::field(trace, "dedup", "加密数据集不支持去重"));
    }
    if body.dedup {
        let pool_name_clone = pool_name.clone();
        dedup_safety_check(&state, &pool_name_clone, trace).await?;
    }
    let id = new_id();
    let key_path = format!("/run/linas/zfs-key-{id}.key");
    let (key_enc, mut locked) = if body.encrypted {
        let pass = body
            .passphrase
            .clone()
            .filter(|v| v.len() >= 8)
            .ok_or_else(|| {
                ApiError::field(trace, "passphrase", "加密数据集必须提供至少 8 位恢复密码")
            })?;
        let sealed = state
            .master_key
            .seal(pass.as_bytes())
            .map_err(|_| ApiError::internal(trace))?;
        (Some(sealed), true)
    } else {
        (None, false)
    };
    let mut args = vec![
        "create".into(),
        "-p".into(),
        "-o".into(),
        format!("mountpoint={mount_path}"),
        "-o".into(),
        format!("compression={compression}"),
        "-o".into(),
        format!("recordsize={recordsize}"),
        "-o".into(),
        format!("sync={sync_mode}"),
        "-o".into(),
        format!(
            "atime={}",
            if body.atime.unwrap_or(false) {
                "on"
            } else {
                "off"
            }
        ),
        "-o".into(),
        "acltype=posix".into(),
        "-o".into(),
        "aclmode=passthrough".into(),
        "-o".into(),
        "aclinherit=passthrough".into(),
    ];
    if let Some(sealed) = &key_enc {
        let pass = state
            .master_key
            .open(sealed)
            .map_err(|_| ApiError::internal(trace))?;
        priv_write_file(
            &state,
            &key_path,
            std::str::from_utf8(&pass).unwrap_or(""),
            0o600,
            trace,
        )
        .await?;
        args.extend([
            "-o".into(),
            format!("encryption=aes-256-gcm"),
            "-o".into(),
            "keyformat=passphrase".into(),
            "-o".into(),
            format!("keylocation=file://{key_path}"),
        ]);
    }
    if body.dedup {
        args.extend(["-o".into(), "dedup=on".into()]);
    }
    if let Some(q) = body.quota_bytes {
        args.push("-o".into());
        args.push(format!("quota={q}"));
    }
    if let Some(v) = body.reservation_bytes {
        if v > 0 {
            args.push("-o".into());
            args.push(format!("reservation={v}"));
        }
    }
    if let Some(v) = body.refquota_bytes {
        if v > 0 {
            args.push("-o".into());
            args.push(format!("refquota={v}"));
        }
    }
    args.push(zfs_name.clone());
    let out = priv_exec(&state, "zfs", &args, None, trace).await?;
    if !out.ok {
        let _ = tokio::fs::remove_file(&key_path).await;
        return Err(bad_cmd_error(trace, "创建数据集", &out));
    }
    if key_enc.is_some() {
        let _ = crate::nas_common::priv_exec(
            &state,
            "zfs",
            &["unload-key".into(), format!("{pool_name}/{}", body.name)],
            None,
            trace,
        )
        .await;
        locked = true;
    }
    let _ = tokio::fs::remove_file(&key_path).await;
    let _ = priv_exec(
        &state,
        "chown",
        &["985:985".into(), mount_path.clone()],
        None,
        trace,
    )
    .await;
    if body.readonly.unwrap_or(false) {
        let set = priv_exec(
            &state,
            "zfs",
            &["set".into(), "readonly=on".into(), zfs_name.clone()],
            None,
            trace,
        )
        .await?;
        if !set.ok {
            let _ = priv_exec(
                &state,
                "zfs",
                &["destroy".into(), zfs_name.clone()],
                None,
                trace,
            )
            .await;
            return Err(bad_cmd_error(trace, "设置只读", &set));
        }
    }
    let now = iso_now();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, reservation_bytes, refquota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, encryption_key_enc, dedup, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&pool_name).bind(&body.name).bind(&mount_path).bind(body.quota_bytes).bind(body.reservation_bytes.filter(|v| *v > 0)).bind(body.refquota_bytes.filter(|v| *v > 0)).bind(&compression).bind(&recordsize).bind(&sync_mode)
        .bind(if body.atime.unwrap_or(false) { 1 } else { 0 }).bind(if body.readonly.unwrap_or(false) { 1 } else { 0 })
        .bind(body.comment.clone().unwrap_or_default()).bind(if key_enc.is_some() { 1 } else { 0 }).bind(if locked { 1 } else { 0 }).bind(&key_enc).bind(if body.dedup { 1 } else { 0 }).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert dataset failed"); ApiError::internal(trace) })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.create",
        "storage_dataset",
        Some(&zfs_name),
        json!({"mount_path": mount_path, "encrypted": key_enc.is_some()}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "zfs_name": zfs_name, "name": body.name, "pool": pool_name, "mount_path": mount_path, "encrypted": key_enc.is_some(), "locked": locked}),
        ),
    ))
}

async fn dataset_row(
    state: &AppState,
    id_or_name: &str,
    trace: &str,
) -> ApiResult<(String, String, String, String)> {
    let row = sqlx::query(
        "SELECT id, pool_id, name, mount_path FROM storage_datasets WHERE id = ? OR mount_path = ?",
    )
    .bind(id_or_name)
    .bind(id_or_name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load dataset failed");
        ApiError::internal(trace)
    })?
    .ok_or_else(|| not_found(trace, "数据集"))?;
    Ok((
        row_str(&row, "id"),
        row_str(&row, "pool_id"),
        row_str(&row, "name"),
        row_str(&row, "mount_path"),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDatasetReq {
    pub quota_bytes: Option<i64>,
    pub dedup: Option<bool>,
    pub reservation_bytes: Option<i64>,
    pub refquota_bytes: Option<i64>,
    pub compression: Option<String>,
    pub recordsize: Option<String>,
    pub sync: Option<String>,
    pub atime: Option<bool>,
    pub readonly: Option<bool>,
    pub comment: Option<String>,
}

pub async fn update_dataset(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UpdateDatasetReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    let zfs_name = format!("{pool}/{name}");
    let (fs_type, _) = pool_fs_info(&state, &pool).await;
    if fs_type != "zfs" {
        return update_fs_dataset(
            &state, &headers, &ctx, &id, &pool, &name, &fs_type, &body, trace,
        )
        .await;
    }
    let mut props: Vec<(String, String)> = Vec::new();
    if let Some(d) = body.dedup {
        props.push(("dedup".into(), if d { "on".into() } else { "off".into() }));
    }
    // quota_bytes=0 代表取消配额上限（ZFS quota=none，数据库存 NULL）；未传该字段则保持不变。
    let quota_clear = body.quota_bytes == Some(0);
    if let Some(q) = body.quota_bytes {
        if q < 0 {
            return Err(ApiError::field(trace, "quota_bytes", "配额不能为负数"));
        }
        props.push((
            "quota".into(),
            if q == 0 { "none".into() } else { q.to_string() },
        ));
    }
    let reservation_clear = body.reservation_bytes == Some(0);
    if let Some(v) = body.reservation_bytes {
        if v < 0 {
            return Err(ApiError::field(
                trace,
                "reservation_bytes",
                "预留空间不能为负数",
            ));
        }
        props.push((
            "reservation".into(),
            if v == 0 { "none".into() } else { v.to_string() },
        ));
    }
    let refquota_clear = body.refquota_bytes == Some(0);
    if let Some(v) = body.refquota_bytes {
        if v < 0 {
            return Err(ApiError::field(
                trace,
                "refquota_bytes",
                "引用配额不能为负数",
            ));
        }
        props.push((
            "refquota".into(),
            if v == 0 { "none".into() } else { v.to_string() },
        ));
    }
    if let Some(c) = &body.compression {
        validate_dataset_props(c, "128K", "standard", trace)?;
        props.push(("compression".into(), c.clone()));
    }
    if let Some(r) = &body.recordsize {
        validate_dataset_props("lz4", r, "standard", trace)?;
        props.push(("recordsize".into(), r.clone()));
    }
    if let Some(s) = &body.sync {
        validate_dataset_props("lz4", "128K", s, trace)?;
        props.push(("sync".into(), s.clone()));
    }
    if let Some(a) = body.atime {
        props.push(("atime".into(), if a { "on".into() } else { "off".into() }));
    }
    if let Some(r) = body.readonly {
        props.push((
            "readonly".into(),
            if r { "on".into() } else { "off".into() },
        ));
    }
    if props.is_empty() && body.comment.is_none() {
        return Err(ApiError::bad_request(trace, "没有可更新的字段"));
    }
    if !props.is_empty() {
        // 一次 zfs set 传多个属性，避免逐条失败造成半更新状态。
        let mut args: Vec<String> = vec!["set".into()];
        for (key, value) in &props {
            args.push(format!("{key}={value}"));
        }
        args.push(zfs_name.clone());
        let out = priv_exec(&state, "zfs", &args, None, trace).await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "更新数据集属性", &out));
        }
    }
    let now = iso_now();
    let mut sets = vec!["updated_at = ?"];
    if body.quota_bytes.is_some() {
        sets.push("quota_bytes = ?");
    }
    if body.reservation_bytes.is_some() {
        sets.push("reservation_bytes = ?");
    }
    if body.refquota_bytes.is_some() {
        sets.push("refquota_bytes = ?");
    }
    if body.compression.is_some() {
        sets.push("compression = ?");
    }
    if body.recordsize.is_some() {
        sets.push("recordsize = ?");
    }
    if body.sync.is_some() {
        sets.push("sync_mode = ?");
    }
    if body.atime.is_some() {
        sets.push("atime = ?");
    }
    if body.readonly.is_some() {
        sets.push("readonly = ?");
    }
    if body.comment.is_some() {
        sets.push("comment = ?");
    }
    let sql = format!(
        "UPDATE storage_datasets SET {} WHERE id = ?",
        sets.join(", ")
    );
    let mut qb = sqlx::query(&sql).bind(&now);
    if let Some(q) = body.quota_bytes {
        qb = qb.bind(if quota_clear { None } else { Some(q) });
    }
    if let Some(v) = body.reservation_bytes {
        qb = qb.bind(if reservation_clear { None } else { Some(v) });
    }
    if let Some(v) = body.refquota_bytes {
        qb = qb.bind(if refquota_clear { None } else { Some(v) });
    }
    if let Some(v) = &body.compression {
        qb = qb.bind(v);
    }
    if let Some(v) = &body.recordsize {
        qb = qb.bind(v);
    }
    if let Some(v) = &body.sync {
        qb = qb.bind(v);
    }
    if let Some(v) = body.atime {
        qb = qb.bind(if v { 1 } else { 0 });
    }
    if let Some(v) = body.readonly {
        qb = qb.bind(if v { 1 } else { 0 });
    }
    if let Some(v) = &body.comment {
        qb = qb.bind(v);
    }
    if let Some(v) = body.dedup {
        qb = qb.bind(if v { 1 } else { 0 });
    }
    qb.bind(&id).execute(&state.pool).await.map_err(|e| {
        tracing::error!(error = %e, "update dataset failed");
        ApiError::internal(trace)
    })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.update",
        "storage_dataset",
        Some(&zfs_name),
        json!({"properties": props}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_dataset(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    if body.confirm != name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于数据集名称",
        ));
    }
    let zfs_name = format!("{pool}/{name}");
    let now_iso = iso_now();
    let held_names: Vec<String> = sqlx::query_scalar("SELECT name FROM storage_snapshots WHERE dataset_id = ? AND (immutable = 1 OR (hold = 1 AND (hold_until IS NULL OR hold_until > ?))) ORDER BY hold_until ASC")
        .bind(&id).bind(&now_iso).fetch_all(&state.pool).await.unwrap_or_default();
    if !held_names.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-SNAPSHOT-PROTECTED",
            "存在保护快照",
            format!(
                "数据集包含 {} 个未到期保护快照：{}",
                held_names.len(),
                held_names.join("、")
            ),
        ));
    }
    let worm_shares: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM shares WHERE dataset_id = ? AND worm = 1 ORDER BY name LIMIT 50",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    if !worm_shares.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE-CONFIG",
            "数据集包含 WORM 共享",
            format!(
                "数据集挂载了受保护的 WORM 共享，禁止删除数据集：{}",
                worm_shares.join("、")
            ),
        ));
    }
    let (fs_type, _) = pool_fs_info(&state, &pool).await;
    if fs_type == "btrfs" {
        let mount_path = format!("/mnt/{pool}/{name}");
        for snap in list_fs_snapshot_names(&state, &id).await {
            let _ = delete_fs_snapshot(&state, &id, &snap, trace).await;
        }
        let _ = priv_exec(
            &state,
            "btrfs",
            &[
                "property".into(),
                "set".into(),
                "-ts".into(),
                mount_path.clone(),
                "ro".into(),
                "false".into(),
            ],
            None,
            trace,
        )
        .await;
        let out = priv_exec(
            &state,
            "btrfs",
            &["subvolume".into(), "delete".into(), mount_path],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "删除 Btrfs 子卷", &out));
        }
    } else if fs_type == "ext4" {
        let mount_path_str = format!("/mnt/{pool}/{name}");
        let mount_path = Path::new(&mount_path_str);
        if !name.starts_with('.') && mount_path_str.starts_with(&format!("/mnt/{pool}")) {
            if let Err(e) = std::fs::remove_dir_all(mount_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::error!(error = %e, "remove ext4 dataset dir failed");
                    return Err(ApiError::internal(trace));
                }
            }
        }
    } else {
        let out = priv_exec(
            &state,
            "zfs",
            &["destroy".into(), "-r".into(), zfs_name.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "删除数据集", &out));
        }
    }
    sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    sqlx::query("DELETE FROM storage_datasets WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.delete",
        "storage_dataset",
        Some(&zfs_name),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "zfs_name": zfs_name})))
}

pub async fn list_snapshots(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    let rows = sqlx::query("SELECT id, name, created_at, immutable, immutable_until, immutable_set_at, hold, hold_until, hold_reason, hold_created_by FROM storage_snapshots WHERE dataset_id = ? ORDER BY created_at DESC").bind(&id)
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list snapshots failed"); ApiError::internal(trace) })?;
    let fs_type = dataset_fs_type(&state, &id).await;
    let live_set: std::collections::HashSet<String> = list_fs_snapshot_names(&state, &id)
        .await
        .into_iter()
        .collect();
    let _ = (&pool, &name);
    let items: Vec<Value> = rows.into_iter().map(|row| {
        let sname = row_str(&row, "name");
        let live = if fs_type == "btrfs" { live_set.contains(&sname) } else { live_set.contains(&format!("{pool}/{name}@{sname}")) };
        let hold_until = row_opt_str(&row, "hold_until");
        let hold_active = row.try_get::<i64, _>("hold").unwrap_or(0) != 0
            && hold_until.as_deref().and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok()).map(|v| v.with_timezone(&Utc) > Utc::now()).unwrap_or(true);
        json!({"id": row_str(&row, "id"), "name": sname, "full_name": format!("{pool}/{name}@{sname}"),
            "created_at": row_str(&row, "created_at"), "available": live,
            "immutable": row.try_get::<i64, _>("immutable").unwrap_or(0) != 0,
            "immutable_until": row_opt_str(&row, "immutable_until"),
            "immutable_set_at": row_opt_str(&row, "immutable_set_at"),
            "hold": hold_active,
            "hold_until": hold_until,
            "hold_expired": row.try_get::<i64, _>("hold").unwrap_or(0) != 0 && !hold_active,
            "hold_reason": row_opt_str(&row, "hold_reason"),
            "hold_created_by": row_opt_str(&row, "hold_created_by")})
    }).collect();
    Ok(Json(
        json!({"dataset_id": id, "fs_type": fs_type, "supports_snapshots": fs_type != "ext4", "items": items}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotReq {
    pub name: String,
    #[serde(default)]
    pub immutable_days: i64,
}

pub async fn create_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<CreateSnapshotReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (id, _pool, _name, _) = dataset_row(&state, &id, trace).await?;
    if !valid_name(&body.name, 80) || body.name.contains('@') {
        return Err(ApiError::field(trace, "name", "快照名称不合法"));
    }
    if !(0..=3650).contains(&body.immutable_days) {
        return Err(ApiError::field(
            trace,
            "immutable_days",
            "不可变保留天数允许 0–3650",
        ));
    }
    let (full, sid, immutable_until) =
        make_dataset_snapshot(&state, &id, &body.name, body.immutable_days, trace).await?;
    let fs_type = dataset_fs_type(&state, &id).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot.create",
        "storage_snapshot",
        Some(&full),
        json!({"immutable_days": body.immutable_days, "fs_type": fs_type}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": sid, "name": body.name, "full_name": full, "fs_type": fs_type, "created_at": iso_now(), "immutable": body.immutable_days > 0, "immutable_until": immutable_until}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloneSnapshotReq {
    pub target_name: String,
    #[serde(default)]
    pub readonly: bool,
}

/// 从快照零拷贝克隆新数据集（ZFS clone）：无需全量拷贝，适合开发/测试/临时隔离环境。
pub async fn clone_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<CloneSnapshotReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let sc = snapshot_row(&state, &id, trace).await?;
    if sc.fs_type != "zfs" {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DS-UNSUPPORTED",
            "仅 ZFS 支持快照克隆",
            "Btrfs/ext4 快照不支持 ZFS clone 语义",
        ));
    }
    if !valid_name(&body.target_name, 64)
        || body.target_name.contains('@')
        || body.target_name.contains('#')
        || body.target_name.contains('/')
    {
        return Err(ApiError::field(trace, "target_name", "克隆目标数据集名称不合法"));
    }
    let exists: Option<String> = sqlx::query_scalar(
        "SELECT id FROM storage_datasets WHERE pool_id = ? AND name = ?",
    )
    .bind(&sc.pool)
    .bind(&body.target_name)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    if exists.is_some() {
        return Err(conflict(trace, "目标数据集已存在"));
    }
    let zfs_target = format!("{}/{}", sc.pool, body.target_name);
    let mount_path = format!("/mnt/{}/{}", sc.pool, body.target_name);
    let snap_full = format!("{}@{}", sc.zfs, sc.name);
    let mut args = vec!["clone".to_string()];
    if body.readonly {
        args.push("-o".into());
        args.push("readonly=on".into());
    }
    args.push(snap_full.clone());
    args.push(zfs_target.clone());
    let out = priv_exec(&state, "zfs", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "克隆快照", &out));
    }
    let set = priv_exec(
        &state,
        "zfs",
        &["set".into(), format!("mountpoint={mount_path}"), zfs_target.clone()],
        None,
        trace,
    )
    .await?;
    if !set.ok {
        let _ = priv_exec(&state, "zfs", &["destroy".into(), zfs_target.clone()], None, trace).await;
        return Err(bad_cmd_error(trace, "设置克隆数据集挂载点", &set));
    }
    let now = iso_now();
    let new_id = new_id();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, encryption_key_enc, dedup, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, 'lz4', '128K', 'standard', 0, ?, ?, 0, 0, NULL, 0, ?, ?)")
        .bind(&new_id)
        .bind(&sc.pool)
        .bind(&body.target_name)
        .bind(&mount_path)
        .bind(if body.readonly { 1 } else { 0 })
        .bind(format!("快照克隆自 {}", format!("{}@{}", sc.zfs, sc.name)))
        .bind(&now)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "insert cloned dataset failed");
            internal_err(trace)
        })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot.clone",
        "storage_dataset",
        Some(&zfs_target),
        json!({"source_snapshot": snap_full, "target": zfs_target}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": new_id, "zfs_name": zfs_target, "name": body.target_name, "pool": sc.pool, "mount_path": mount_path, "readonly": body.readonly})),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolCheckpointReq {
    pub action: String,
}

/// zpool checkpoint：在破坏性操作（升级/回滚/扩容）前创建池级回滚点，也可丢弃 checkpoint。
pub async fn pool_checkpoint(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PoolCheckpointReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, name, _, _) = pool_row(&state, &id, trace).await?;
    let (fs_type, _) = pool_fs_info(&state, &name).await;
    if fs_type != "zfs" {
        return Err(ApiError::field(trace, "id", "仅 ZFS 池支持 checkpoint"));
    }
    let args: Vec<String> = match body.action.as_str() {
        "create" => vec!["checkpoint".into(), name.clone()],
        "discard" => vec!["checkpoint".into(), "-d".into(), name.clone()],
        _ => {
            return Err(ApiError::field(
                trace,
                "action",
                "action 允许 create 或 discard",
            ));
        }
    };
    let out = priv_exec(&state, "zpool", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "存储池 checkpoint", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.checkpoint",
        "storage_pool",
        Some(&name),
        json!({"action": body.action}),
    )
    .await;
    Ok(Json(json!({"pool": name, "action": body.action, "ok": true})))
}

struct SnapshotCtx {
    id: String,
    name: String,
    zfs: String,
    dataset_id: String,
    pool: String,
    ds_name: String,
    fs_type: String,
}
async fn snapshot_row(state: &AppState, id: &str, trace: &str) -> ApiResult<SnapshotCtx> {
    let row = sqlx::query("SELECT s.id, s.dataset_id, s.name, d.pool_id || '/' || d.name AS zfs, d.pool_id, d.name AS ds_name, COALESCE(p.fs_type, 'zfs') AS fs_type FROM storage_snapshots s JOIN storage_datasets d ON d.id = s.dataset_id LEFT JOIN storage_pools p ON p.name = d.pool_id WHERE s.id = ?")
        .bind(id).fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "load snapshot failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "快照"))?;
    Ok(SnapshotCtx {
        id: row_str(&row, "id"),
        name: row_str(&row, "name"),
        zfs: row_str(&row, "zfs"),
        dataset_id: row_str(&row, "dataset_id"),
        pool: row_str(&row, "pool_id"),
        ds_name: row_str(&row, "ds_name"),
        fs_type: row_str(&row, "fs_type"),
    })
}

pub async fn delete_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let sc = snapshot_row(&state, &id, trace).await?;
    let (immutable, hold, hold_until): (i64, i64, Option<String>) =
        sqlx::query_as("SELECT immutable, hold, hold_until FROM storage_snapshots WHERE id = ?")
            .bind(&sc.id)
            .fetch_one(&state.pool)
            .await
            .map_err(|_| ApiError::internal(trace))?;
    let hold_active = hold != 0
        && hold_until
            .as_deref()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            .map(|v| v.with_timezone(&Utc) > Utc::now())
            .unwrap_or(true);
    if immutable != 0 || hold_active {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-SNAPSHOT-PROTECTED",
            "快照受保护",
            if hold_active {
                format!(
                    "保护快照尚未到期（{}），请先由 Owner 提前解除",
                    hold_until.unwrap_or_default()
                )
            } else {
                "快照处于不可变保护中，需到期并释放后才能删除".to_string()
            },
        ));
    }
    delete_fs_snapshot(&state, &sc.dataset_id, &sc.name, trace).await?;
    sqlx::query("DELETE FROM storage_snapshots WHERE id = ?")
        .bind(&sc.id)
        .execute(&state.pool)
        .await
        .ok();
    let full = format!("{}@{}", sc.zfs, sc.name);
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot.delete",
        "storage_snapshot",
        Some(&full),
        json!({"fs_type": sc.fs_type}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "full_name": full})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldSnapshotReq {
    pub days: u32,
    #[serde(default)]
    pub confirm: String,
    #[serde(default)]
    pub reason: String,
}

pub async fn hold_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<HoldSnapshotReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let sc = snapshot_row(&state, &id, trace).await?;
    if !body.confirm.is_empty() && body.confirm != sc.name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于快照名称",
        ));
    }
    if body.days == 0 || body.days > 3650 {
        return Err(ApiError::field(
            trace,
            "days",
            "保护天数必须在 1–3650 天之间",
        ));
    }
    let reason = body.reason.trim();
    if reason.chars().count() < 4 || reason.chars().count() > 128 {
        return Err(ApiError::field(
            trace,
            "reason",
            "保护原因长度必须为 4–128 字符",
        ));
    }
    if sc.fs_type == "ext4" {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SNAP-UNSUPPORTED",
            "ext4 不支持快照",
            "ext4 数据集不支持快照与保护",
        ));
    }
    let row = sqlx::query("SELECT hold, hold_until FROM storage_snapshots WHERE id = ?")
        .bind(&sc.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "load snapshot hold failed");
            ApiError::internal(trace)
        })?
        .ok_or_else(|| not_found(trace, "快照"))?;
    let now = Utc::now();
    let until = now + ChronoDuration::days(body.days as i64);
    let until_s = until.to_rfc3339_opts(SecondsFormat::Millis, true);
    if row.try_get::<i64, _>("hold").unwrap_or(0) != 0 {
        let old_raw = row_opt_str(&row, "hold_until").unwrap_or_default();
        let old = DateTime::parse_from_rfc3339(&old_raw)
            .map(|v| v.with_timezone(&Utc))
            .unwrap_or(now);
        if until <= old {
            return Err(ApiError::field(
                trace,
                "days",
                "延长保护后的到期时间必须晚于原到期时间；缩短请先提前解除",
            ));
        }
        if until > now + ChronoDuration::days(3650) {
            return Err(ApiError::field(
                trace,
                "days",
                "延长后的保护到期时间不能超过当前时间 3650 天",
            ));
        }
    }
    let set_at = iso_now();
    sqlx::query("UPDATE storage_snapshots SET hold = 1, hold_until = ?, hold_reason = ?, hold_created_by = ?, updated_at = ? WHERE id = ?")
        .bind(&until_s).bind(reason).bind(&ctx.user.id).bind(&set_at).bind(&sc.id).execute(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "update snapshot hold failed"); ApiError::internal(trace) })?;
    let full = format!("{}@{}", sc.zfs, sc.name);
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot.protect",
        "storage_snapshot",
        Some(&full),
        json!({"days": body.days, "hold_until": until_s, "reason": reason, "fs_type": sc.fs_type}),
    )
    .await;
    Ok(Json(
        json!({"held": true, "protected": true, "full_name": full, "days": body.days, "hold_until": until_s, "reason": reason, "fs_type": sc.fs_type}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSnapshotReq {
    #[serde(default)]
    pub confirm: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub current_password: String,
    #[serde(default)]
    pub mfa_code: Option<String>,
}

pub async fn release_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ReleaseSnapshotReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let sc = snapshot_row(&state, &id, trace).await?;
    let row = sqlx::query(
        "SELECT hold, hold_until, immutable, immutable_until FROM storage_snapshots WHERE id = ?",
    )
    .bind(&sc.id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "load snapshot hold failed");
        ApiError::internal(trace)
    })?
    .ok_or_else(|| not_found(trace, "快照"))?;
    let hold = row.try_get::<i64, _>("hold").unwrap_or(0) != 0;
    let immutable = row.try_get::<i64, _>("immutable").unwrap_or(0) != 0;
    if !hold && !immutable {
        return Err(conflict(trace, "该快照未设置保护"));
    }
    let full = format!("{}@{}", sc.zfs, sc.name);
    if hold {
        if ctx.effective_role != crate::auth::Role::Owner {
            return Err(ApiError::new(
                trace,
                StatusCode::FORBIDDEN,
                "LINAS-OWNER-REQUIRED",
                "仅所有者可提前解除",
                "提前解除保护快照需要 Owner 账户完成密码与 MFA 验证",
            ));
        }
        if body.confirm != "RELEASE" {
            return Err(ApiError::field(trace, "confirm", "确认文本必须为 RELEASE"));
        }
        let reason = body.reason.trim();
        if reason.chars().count() < 4 {
            return Err(ApiError::field(
                trace,
                "reason",
                "提前解除原因至少 4 个字符",
            ));
        }
        if body.current_password.is_empty() {
            return Err(ApiError::field(
                trace,
                "current_password",
                "请输入当前账户密码",
            ));
        }
        let hash: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
                .bind(&ctx.user.id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|_| ApiError::internal(trace))?;
        if !hash
            .as_deref()
            .map(|h| crate::crypto::verify_password(&body.current_password, h))
            .unwrap_or(false)
        {
            return Err(ApiError::field(
                trace,
                "current_password",
                "当前账户密码不正确",
            ));
        }
        if !ctx.user.mfa_methods.is_empty() {
            let fresh = ctx
                .session
                .mfa_verified_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| {
                    Utc::now().signed_duration_since(d.with_timezone(&Utc))
                        <= ChronoDuration::minutes(5)
                })
                .unwrap_or(false);
            let mut mfa_ok = fresh;
            if !mfa_ok {
                if let Some(code) = body.mfa_code.as_deref().filter(|c| !c.trim().is_empty()) {
                    let secret_enc: Option<String> =
                        sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE id = ?")
                            .bind(&ctx.user.id)
                            .fetch_optional(&state.pool)
                            .await
                            .map_err(|_| ApiError::internal(trace))?;
                    if let Some(enc) = secret_enc {
                        if let Ok(raw) = state.master_key.open(&enc) {
                            if let Ok(secret) = String::from_utf8(raw) {
                                if let Some(step) = crate::totp::verify(
                                    &secret,
                                    code.trim(),
                                    ctx.user.totp_last_step.map(|v| v as u64),
                                    chrono::Utc::now().timestamp() as u64,
                                ) {
                                    let _ = sqlx::query("UPDATE users SET totp_last_step = ?, updated_at = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)").bind(step as i64).bind(iso_now()).bind(&ctx.user.id).bind(step as i64).execute(&state.pool).await;
                                    mfa_ok = true;
                                }
                            }
                        }
                    }
                }
            }
            if !mfa_ok {
                return Err(ApiError::new(
                    trace,
                    StatusCode::FORBIDDEN,
                    "LINAS-MFA-REQUIRED",
                    "需要 MFA 验证",
                    "请输入当前 TOTP 动态码，或先调用 /auth/reverify 完成 MFA 二次验证",
                ));
            }
        }
        let now = iso_now();
        sqlx::query(
            "UPDATE storage_snapshots SET hold = 0, hold_until = NULL, updated_at = ? WHERE id = ?",
        )
        .bind(&now)
        .bind(&sc.id)
        .execute(&state.pool)
        .await
        .map_err(|_| ApiError::internal(trace))?;
        audit_action(&state, &headers, &ctx, "storage.snapshot.unprotect", "storage_snapshot", Some(&full), json!({"reason": reason, "early_release": true, "hold_until": row_opt_str(&row, "hold_until")})).await;
        return Ok(Json(
            json!({"released": true, "full_name": full, "fs_type": sc.fs_type, "reason": reason}),
        ));
    }
    // 兼容旧 WORM 不可变快照释放：保留期到期后释放 ZFS hold。
    require_cap(&ctx, trace, "storage.manage")?;
    if body.confirm != sc.name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于快照名称",
        ));
    }
    let until_raw = row_opt_str(&row, "immutable_until")
        .ok_or_else(|| conflict(trace, "快照缺少保留期记录"))?;
    let until = DateTime::parse_from_rfc3339(&until_raw)
        .map_err(|_| conflict(trace, "快照保留期记录格式无效"))?
        .with_timezone(&Utc);
    if Utc::now() < until {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-LOCKED",
            "不可变快照仍在保留期内",
            format!("保留期至 {until_raw}，到期后才能释放 WORM 锁"),
        ));
    }
    if sc.fs_type == "zfs" {
        let out = priv_exec(
            &state,
            "zfs",
            &["release".into(), "linas-worm".into(), full.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "释放不可变快照", &out));
        }
    }
    let now = iso_now();
    sqlx::query("UPDATE storage_snapshots SET immutable = 0, immutable_until = NULL, immutable_set_at = NULL, updated_at = ? WHERE id = ?")
        .bind(&now).bind(&sc.id).execute(&state.pool).await.map_err(|_| ApiError::internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot.release",
        "storage_snapshot",
        Some(&full),
        json!({"released_at": now, "fs_type": sc.fs_type}),
    )
    .await;
    Ok(Json(
        json!({"released": true, "full_name": full, "fs_type": sc.fs_type, "readonly_preserved": sc.fs_type == "btrfs"}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackReq {
    #[serde(default)]
    pub confirm: String,
    #[serde(default)]
    pub force: bool,
}

pub async fn rollback_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<RollbackReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let sc = snapshot_row(&state, &id, trace).await?;
    if body.confirm != sc.name {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于快照名称",
        ));
    }
    let full = format!("{}@{}", sc.zfs, sc.name);
    if sc.fs_type == "ext4" {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SNAP-UNSUPPORTED",
            "ext4 不支持快照回滚",
            "ext4 数据集不支持快照回滚",
        ));
    }
    let target_created: String =
        sqlx::query_scalar("SELECT created_at FROM storage_snapshots WHERE id = ?")
            .bind(&sc.id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
    let now_iso = iso_now();
    let protected_newer: Vec<String> = sqlx::query_scalar("SELECT name FROM storage_snapshots WHERE dataset_id = ? AND created_at > ? AND (immutable = 1 OR (hold = 1 AND (hold_until IS NULL OR hold_until > ?))) ORDER BY created_at ASC")
        .bind(&sc.dataset_id).bind(&target_created).bind(&now_iso).fetch_all(&state.pool).await.unwrap_or_default();
    if !protected_newer.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-SNAPSHOT-PROTECTED",
            "较新的保护快照阻止回滚",
            format!(
                "以下较新快照受保护，无法回滚：{}",
                protected_newer.join("、")
            ),
        ));
    }
    if sc.fs_type == "zfs" {
        let mut args = vec!["rollback".to_string()];
        if body.force {
            args.push("-r".into());
        }
        args.push(full.clone());
        let out = priv_exec(&state, "zfs", &args, None, trace).await?;
        if !out.ok {
            let detail = if body.force {
                out.stderr.trim().to_string()
            } else {
                format!(
                    "回滚失败（若存在更新的快照需先处理，或确认强制回滚）：{}",
                    out.stderr.trim()
                )
            };
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-SNAPSHOT-ROLLBACK",
                "快照回滚失败",
                detail,
            ));
        }
    } else {
        // Btrfs：把当前子卷移到临时路径保留现场，再从只读快照创建可写子卷；存在更新快照且未 force 时拒绝。
        let snap_path = btrfs_snap_path(&sc.pool, &sc.ds_name, &sc.name);
        if !Path::new(&snap_path).exists() {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-SNAPSHOT-MISSING",
                "快照不在磁盘上",
                "Btrfs 快照子卷不存在，可能已被外部删除",
            ));
        }
        let newer_names: Vec<String> = if target_created.is_empty() {
            vec![]
        } else {
            sqlx::query_scalar("SELECT name FROM storage_snapshots WHERE dataset_id = ? AND name != ? AND created_at > ? ORDER BY created_at ASC")
                .bind(&sc.dataset_id).bind(&sc.name).bind(&target_created).fetch_all(&state.pool).await.unwrap_or_default()
        };
        if !newer_names.is_empty() && !body.force {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-SNAPSHOT-ROLLBACK",
                "存在更新的快照",
                format!(
                    "存在更新的快照：{}。如需回滚并丢弃它们请勾选强制回滚",
                    newer_names.join("、")
                ),
            ));
        }
        let row = sqlx::query("SELECT mount_path, compression FROM storage_datasets WHERE id = ?")
            .bind(&sc.dataset_id)
            .fetch_one(&state.pool)
            .await
            .map_err(|_| ApiError::internal(trace))?;
        let mount_path = row_str(&row, "mount_path");
        let compression = row_str(&row, "compression");
        let ts = Utc::now().format("%Y%m%d-%H%M%S").to_string();
        let old_tmp = format!("/mnt/{}/.rollback-{}-{}", sc.pool, sc.ds_name, ts);
        let mv = priv_exec(
            &state,
            "mv",
            &[mount_path.clone(), old_tmp.clone()],
            None,
            trace,
        )
        .await?;
        if !mv.ok {
            return Err(bad_cmd_error(trace, "移出当前子卷", &mv));
        }
        let snap = priv_exec(
            &state,
            "btrfs",
            &[
                "subvolume".into(),
                "snapshot".into(),
                snap_path.clone(),
                mount_path.clone(),
            ],
            None,
            trace,
        )
        .await?;
        if !snap.ok {
            let _ = priv_exec(
                &state,
                "mv",
                &[old_tmp.clone(), mount_path.clone()],
                None,
                trace,
            )
            .await;
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-SNAPSHOT-ROLLBACK",
                "快照回滚失败",
                snap.stderr.trim().chars().take(400).collect::<String>(),
            ));
        }
        let _ = priv_exec(
            &state,
            "chown",
            &["985:985".into(), mount_path.clone()],
            None,
            trace,
        )
        .await;
        if let Some(prop) = btrfs_compression(&compression) {
            if prop != "none" {
                let _ = priv_exec(
                    &state,
                    "btrfs",
                    &[
                        "property".into(),
                        "set".into(),
                        "-ts".into(),
                        mount_path.clone(),
                        "compression".into(),
                        prop.into(),
                    ],
                    None,
                    trace,
                )
                .await;
            }
        }
        let _ = priv_exec(
            &state,
            "btrfs",
            &["subvolume".into(), "delete".into(), old_tmp],
            None,
            trace,
        )
        .await;
        for n in &newer_names {
            let p = btrfs_snap_path(&sc.pool, &sc.ds_name, n);
            if Path::new(&p).exists() {
                let _ = priv_exec(
                    &state,
                    "btrfs",
                    &["subvolume".into(), "delete".into(), p],
                    None,
                    trace,
                )
                .await;
            }
            let _ = sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id = ? AND name = ?")
                .bind(&sc.dataset_id)
                .bind(n)
                .execute(&state.pool)
                .await;
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot.rollback",
        "storage_snapshot",
        Some(&full),
        json!({"force": body.force, "fs_type": sc.fs_type}),
    )
    .await;
    Ok(Json(
        json!({"rolled_back": true, "full_name": full, "force": body.force, "fs_type": sc.fs_type}),
    ))
}

// ---------------- Btrfs 离线去重（duperemove） ----------------

#[derive(Debug, Serialize)]
pub struct DedupJobView {
    pub id: String,
    pub dataset_id: String,
    pub status: String,
    pub output_tail: String,
    pub error: String,
    pub created_at: String,
    pub started_at: String,
    pub finished_at: Option<String>,
}

fn dedup_job_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": row_str(r, "id"), "dataset_id": row_str(r, "dataset_id"), "status": row_str(r, "status"),
        "output_tail": row_str(r, "output_tail"), "error": row_str(r, "error"),
        "created_by": row_str(r, "created_by"), "created_at": row_str(r, "created_at"),
        "started_at": row_str(r, "started_at"), "finished_at": row_opt_str(r, "finished_at")
    })
}

async fn execute_dedup_job(state: AppState, job_id: String, mount_path: String) {
    let trace = "dedup-worker";
    let result = tokio::time::timeout(std::time::Duration::from_secs(12 * 3600), async {
        tokio::process::Command::new("duperemove")
            .args(["-dr", "-q", &mount_path])
            .output()
            .await
    })
    .await;
    let now = iso_now();
    let (status, error, tail) = match result {
        Err(_) => (
            "failed",
            "duperemove 执行超时（12 小时）".to_string(),
            String::new(),
        ),
        Ok(Err(e)) => ("failed", format!("无法启动 duperemove：{e}"), String::new()),
        Ok(Ok(out)) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let tail: String = text
                .chars()
                .rev()
                .take(4000)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if out.status.success() {
                ("success", String::new(), tail)
            } else {
                (
                    "failed",
                    format!(
                        "duperemove 退出码 {:?}：{}",
                        out.status.code(),
                        text.chars()
                            .rev()
                            .take(500)
                            .collect::<String>()
                            .chars()
                            .rev()
                            .collect::<String>()
                    ),
                    tail,
                )
            }
        }
    };
    let _ = sqlx::query("UPDATE storage_dedup_jobs SET status = ?, error = ?, output_tail = ?, finished_at = ?, updated_at = ? WHERE id = ?")
        .bind(status).bind(error.chars().take(1000).collect::<String>()).bind(tail).bind(&now).bind(&now).bind(&job_id).execute(&state.pool).await;
    tracing::info!(job = %job_id, status, "btrfs dedup job finished");
    let _ = trace;
}

pub async fn start_dataset_dedup(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (ds_id, pool, name, mount_path) = dataset_row(&state, &id, trace).await?;
    let fs_type = dataset_fs_type(&state, &ds_id).await;
    match fs_type.as_str() {
        "btrfs" => {}
        "zfs" => {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-DEDUP-NOT-NEEDED",
                "ZFS 无需离线去重",
                "ZFS 数据集通过 dedup 属性在写入时在线去重，不需要 duperemove",
            ));
        }
        _ => {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-DEDUP-UNSUPPORTED",
                "ext4 不支持去重",
                "ext4 没有原生的块级去重能力，也无法安全执行离线重删；请使用 ZFS（写入时去重）或 Btrfs（duperemove 离线去重）",
            ));
        }
    }
    let available = tokio::process::Command::new("duperemove")
        .arg("--help")
        .output()
        .await
        .map(|o| o.status.success() || !o.stderr.is_empty())
        .unwrap_or(false);
    if !available {
        return Err(ApiError::new(
            trace,
            StatusCode::PRECONDITION_FAILED,
            "LINAS-TOOL-MISSING",
            "缺少 duperemove",
            "系统未安装 duperemove，无法执行 Btrfs 去重；请先安装 duperemove 软件包",
        ));
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM storage_dedup_jobs WHERE dataset_id = ? AND status = 'running'",
    )
    .bind(&ds_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(conflict(trace, "该数据集已有运行中的去重任务"));
    }
    let job_id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO storage_dedup_jobs (id, dataset_id, status, created_by, created_at, started_at, updated_at) VALUES (?, ?, 'running', ?, ?, ?, ?)")
        .bind(&job_id).bind(&ds_id).bind(&ctx.user.id).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert dedup job failed"); ApiError::internal(trace) })?;
    let st = state.clone();
    let jid = job_id.clone();
    let mp = mount_path.clone();
    tokio::spawn(async move {
        execute_dedup_job(st, jid, mp).await;
    });
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.dataset.dedup",
        "storage_dataset",
        Some(&format!("{pool}/{name}")),
        json!({"job_id": job_id}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"id": job_id, "dataset_id": ds_id, "status": "running"})),
    ))
}

pub async fn list_dedup_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let ds_id = match id.as_str() {
        "all" => None,
        other => Some(other.to_string()),
    };
    let rows = if let Some(ds) = &ds_id {
        sqlx::query("SELECT * FROM storage_dedup_jobs WHERE dataset_id = ? ORDER BY created_at DESC LIMIT 50").bind(ds).fetch_all(&state.pool).await.map_err(|_| ApiError::internal(trace))?
    } else {
        sqlx::query("SELECT * FROM storage_dedup_jobs ORDER BY created_at DESC LIMIT 50")
            .fetch_all(&state.pool)
            .await
            .map_err(|_| ApiError::internal(trace))?
    };
    let items: Vec<Value> = rows.iter().map(dedup_job_json).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn get_dedup_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let row = sqlx::query("SELECT * FROM storage_dedup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| ApiError::internal(trace))?
        .ok_or_else(|| not_found(trace, "去重任务"))?;
    Ok(Json(dedup_job_json(&row)))
}
