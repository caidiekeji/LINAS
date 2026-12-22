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
        CmdOutput, NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, priv_write_file,
        require_cap, row_opt_str, row_str, valid_name,
    },
    request_id::RequestId,
};

const ZFS_BINARY_PRESENT: &str = "zfs";

fn not_found(trace_id: &str, what: &str) -> ApiError {
    ApiError::new(trace_id, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在"))
}

fn conflict(trace_id: &str, detail: impl Into<String>) -> ApiError {
    ApiError::conflict(trace_id, detail)
}

async fn zpool_list(state: &AppState, trace_id: &str) -> ApiResult<Vec<Value>> {
    let out = priv_exec(state, "zpool", &["list".into(), "-Hp".into(), "-o".into(), "name,size,alloc,free,health,guid".into()], None, trace_id).await?;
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
    let out = priv_exec(state, "zfs", &[
        "list".into(), "-Hp".into(), "-t".into(), "filesystem".into(), "-o".into(),
        "name,used,avail,refer,mountpoint,compression,quota,readonly".into(),
    ], None, trace_id).await?;
    if !out.ok { return Ok(vec![]); }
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
    let rows = sqlx::query("SELECT id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, created_at, updated_at FROM storage_datasets ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list datasets failed"); ApiError::internal(trace_id) })?;
    let live = zfs_list_datasets(state, trace_id).await.unwrap_or_default();
    let live_map: HashMap<String, Value> = live.into_iter().filter_map(|v| v["zfs_name"].as_str().map(|n| (n.to_string(), v.clone()))).collect();
    Ok(rows.into_iter().map(|row| {
        let pool_name = row_str(&row, "pool_id");
        let name = row_str(&row, "name");
        let zfs_name = format!("{pool_name}/{name}");
        let stat = live_map.get(&zfs_name);
        let mut v = json!({
            "id": row_str(&row, "id"), "pool": pool_name, "name": name, "zfs_name": zfs_name,
            "mount_path": row_str(&row, "mount_path"), "quota_bytes": row.try_get::<Option<i64>, _>("quota_bytes").unwrap_or(None),
            "compression": row_str(&row, "compression"), "recordsize": row_str(&row, "recordsize"),
            "sync": row_str(&row, "sync_mode"), "atime": row.try_get::<i64, _>("atime").unwrap_or(0) != 0,
            "readonly": row.try_get::<i64, _>("readonly").unwrap_or(0) != 0, "comment": row_str(&row, "comment"),
            "encrypted": row.try_get::<i64, _>("encrypted").unwrap_or(0) != 0,
            "locked": row.try_get::<i64, _>("locked").unwrap_or(0) != 0,
            "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at"),
            "available": stat.is_some()
        });
        if let Some(s) = stat {
            v["used_bytes"] = s["used"].clone(); v["avail_bytes"] = s["avail"].clone();
            v["live_compression"] = s["compression"].clone();
        }
        v
    }).collect())
}

fn disks_from_sysfs() -> Vec<Value> {
    let mut disks = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/block") else { return disks; };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") || name.starts_with("md") { continue; }
        let base = entry.path();
        let read = |p: &str| std::fs::read_to_string(base.join(p)).unwrap_or_default().trim().to_string();
        let sectors: u64 = read("size").parse().unwrap_or(0);
        let size = sectors * 512;
        if size == 0 { continue; }
        let rotational = read("queue/rotational") == "1";
        let model = read("device/model");
        let vendor = read("device/vendor");
        let serial = read("device/serial");
        let tran = std::fs::read_link(base.join("device")).ok().and_then(|p| p.parent().map(|q| q.to_string_lossy().to_string())).unwrap_or_default();
        disks.push(json!({
            "device": format!("/dev/{name}"), "name": name, "size_bytes": size,
            "model": model, "vendor": vendor, "serial": serial,
            "kind": if name.starts_with("nvd") || name.starts_with("nvme") { "nvme" } else if rotational { "hdd" } else { "ssd" },
            "rotational": rotational, "transport": tran,
        }));
    }
    disks
}

pub async fn overview(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let pools_db = sqlx::query("SELECT id, name, topology, devices_json, mountpoint, status, created_at, updated_at FROM storage_pools ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list pools failed"); ApiError::internal(trace) })?;
    let live_pools = zpool_list(&state, trace).await.unwrap_or_default();
    let live_map: HashMap<String, Value> = live_pools.iter().filter_map(|p| p["name"].as_str().map(|n| (n.to_string(), p.clone()))).collect();
    let mut pools = Vec::new();
    for row in pools_db {
        let name = row_str(&row, "name");
        let live = live_map.get(&name);
        pools.push(json!({
            "id": row_str(&row, "id"), "name": name, "topology": row_str(&row, "topology"),
            "devices": serde_json::from_str::<Value>(&row_str(&row, "devices_json")).unwrap_or(json!([])),
            "mountpoint": row_str(&row, "mountpoint"),
            "status": live.map(|v| v["health"].as_str().unwrap_or("unknown").to_lowercase()).unwrap_or_else(|| "offline".into()),
            "size_bytes": live.map(|v| v["size"].as_u64().unwrap_or(0)),
            "alloc_bytes": live.map(|v| v["alloc"].as_u64().unwrap_or(0)),
            "free_bytes": live.map(|v| v["free"].as_u64().unwrap_or(0)),
            "guid": live.and_then(|v| v["guid"].as_str()),
            "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at"),
        }));
    }
    let datasets = load_datasets(&state, trace).await?;
    let disks = disks_from_sysfs();
    let cap = priv_exec(&state, ZFS_BINARY_PRESENT, &["version".into()], None, trace).await.ok().filter(|o| o.ok)
        .map(|o| o.stdout.lines().next().unwrap_or("").to_string());
    Ok(Json(json!({"zfs": {"available": cap.is_some(), "version": cap}, "pools": pools, "datasets": datasets, "disks": disks})))
}

pub async fn list_disks(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req.0, "monitor.read")?;
    Ok(Json(json!({"items": disks_from_sysfs()})))
}

pub async fn disk_smart(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(dev): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let dev = format!("/dev/{dev}");
    if !disks_from_sysfs().iter().any(|d| d["device"].as_str() == Some(dev.as_str())) {
        return Err(not_found(trace, "磁盘"));
    }
    let out = priv_exec(&state, "smartctl", &["-H".into(), "-A".into(), "-j".into(), dev.clone()], None, trace).await?;
    let parsed = serde_json::from_str::<Value>(&out.stdout).unwrap_or(Value::Null);
    Ok(Json(json!({"device": dev, "ok": out.ok || !parsed.is_null(), "smart": parsed, "stderr": out.stderr})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePoolReq {
    pub name: String,
    pub topology: String,
    pub devices: Vec<String>,
    pub confirmed: bool,
}

fn validate_device(state: &AppState, dev: &str, trace: &str) -> ApiResult<String> {
    let devices = disks_from_sysfs();
    let wanted = dev.trim_start_matches("/dev/");
    if let Some(d) = devices.iter().find(|d| d["device"].as_str() == Some(dev) || d["name"].as_str() == Some(wanted)) {
        return Ok(d["device"].as_str().unwrap_or(dev).to_string());
    }
    let _ = state;
    Err(ApiError::field(trace, "devices", format!("设备 {dev} 不存在或不是可用的整块磁盘")))
}

fn validate_pool_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && name.len() <= 32
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub async fn create_pool(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, NasJson(body): NasJson<CreatePoolReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !validate_pool_name(&body.name) { return Err(ApiError::field(trace, "name", "池名必须以小写字母开头，仅含小写字母、数字、_、-，最长 32 字符")); }
    if !body.confirmed { return Err(ApiError::field(trace, "confirmed", "创建存储池会格式化所选磁盘，必须确认")); }
    let topology = body.topology.as_str();
    let devices = body.devices.iter().map(|d| validate_device(&state, d, trace)).collect::<ApiResult<Vec<_>>>()?;
    let unique: std::collections::HashSet<_> = devices.iter().collect();
    if unique.len() != devices.len() { return Err(ApiError::field(trace, "devices", "设备不能重复")); }
    let min = match topology { "single" | "stripe" => 1, "mirror" => 2, "raidz1" => 3, "raidz2" => 4, _ => return Err(ApiError::field(trace, "topology", "支持 single、mirror、raidz1、raidz2、stripe")) };
    if devices.len() < min { return Err(ApiError::field(trace, "devices", format!("{topology} 至少需要 {min} 块磁盘"))); }
    let exists: Option<String> = sqlx::query_scalar("SELECT name FROM storage_pools WHERE name = ?").bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(conflict(trace, "存储池已存在")); }
    let mut args = vec!["create".into(), "-f".into(), "-m".into(), format!("/mnt/{}", body.name), "-O".into(), "compression=lz4".into(), "-O".into(), "atime=off".into(), body.name.clone()];
    match topology {
        "mirror" => { args.push("mirror".into()); args.extend(devices.clone()); }
        "raidz1" => { args.push("raidz1".into()); args.extend(devices.clone()); }
        "raidz2" => { args.push("raidz2".into()); args.extend(devices.clone()); }
        "stripe" => args.extend(devices.clone()),
        _ => args.push(devices[0].clone()),
    }
    let out = priv_exec(&state, "zpool", &args, None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "创建存储池", &out)); }
    let out2 = priv_exec(&state, "zfs", &["create".into(), "-o".into(), "mountpoint=/mnt/{pool}/main".replace("{pool}", &body.name), format!("{}/main", body.name)], None, trace).await?;
    if !out2.ok {
        let _ = priv_exec(&state, "zpool", &["destroy".into(), body.name.clone()], None, trace).await;
        return Err(bad_cmd_error(trace, "创建默认数据集", &out2));
    }
    let mount_path = format!("/mnt/{}/main", body.name);
    let _ = priv_exec(&state, "chown", &["985:985".into(), mount_path.clone()], None, trace).await;
    let now = iso_now(); let id = new_id();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'online', ?, ?)")
        .bind(&id).bind(&body.name).bind(topology).bind(json!(devices).to_string()).bind(format!("/mnt/{}", body.name))
        .bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert pool failed"); ApiError::internal(trace) })?;
    let ds_id = new_id();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, created_at, updated_at) VALUES (?, ?, 'main', ?, NULL, 'lz4', '128K', 'standard', 0, 0, '', ?, ?)")
        .bind(&ds_id).bind(&body.name).bind(&mount_path).bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert default dataset failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.pool.create", "storage_pool", Some(&body.name), json!({"topology": topology, "devices": devices})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "dataset_id": ds_id, "mount_path": mount_path, "status": "online"}))))
}

async fn pool_row(state: &AppState, id_or_name: &str, trace: &str) -> ApiResult<(String, String, String, String)> {
    let row = sqlx::query("SELECT id, name, topology, mountpoint FROM storage_pools WHERE id = ? OR name = ?")
        .bind(id_or_name).bind(id_or_name).fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "load pool failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "存储池"))?;
    Ok((row_str(&row, "id"), row_str(&row, "name"), row_str(&row, "topology"), row_str(&row, "mountpoint")))
}

pub async fn pool_status(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (_, name, _, _) = pool_row(&state, &id, trace).await?;
    let out = priv_exec(&state, "zpool", &["status".into(), "-p".into(), name.clone()], None, trace).await?;
    let list = zpool_list(&state, trace).await?;
    Ok(Json(json!({"name": name, "ok": out.ok, "status_text": out.stdout, "stderr": out.stderr, "live": list.into_iter().find(|p| p["name"].as_str() == Some(name.as_str()))})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmReq { pub confirm: String }

pub async fn delete_pool(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (pool_id, name, _, _) = pool_row(&state, &id, trace).await?;
    if body.confirm != name { return Err(ApiError::field(trace, "confirm", "确认文本必须等于存储池名称")); }
    let out = priv_exec(&state, "zpool", &["destroy".into(), name.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "销毁存储池", &out)); }
    sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id IN (SELECT id FROM storage_datasets WHERE pool_id = ?)").bind(&pool_id).execute(&state.pool).await.ok();
    sqlx::query("DELETE FROM storage_datasets WHERE pool_id = ?").bind(&pool_id).execute(&state.pool).await.ok();
    sqlx::query("DELETE FROM storage_pools WHERE id = ?").bind(&pool_id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "storage.pool.delete", "storage_pool", Some(&name), json!({})).await;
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
        _ => None,
    }
}

pub async fn expand_pool(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ExpandPoolReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let row = sqlx::query("SELECT id, name, topology, devices_json FROM storage_pools WHERE id = ? OR name = ?")
        .bind(&id).bind(&id).fetch_optional(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load pool for expand failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "存储池"))?;
    let pool_id = row_str(&row, "id");
    let name = row_str(&row, "name");
    let current_topology = row_str(&row, "topology");
    let mut devices = pool_devices(&row);
    if body.confirm != name { return Err(ApiError::field(trace, "confirm", "确认文本必须等于存储池名称")); }
    let min = topology_minimum(&body.topology).ok_or_else(|| ApiError::field(trace, "topology", "扩容支持 stripe、mirror、raidz1、raidz2"))?;
    if body.devices.len() < min { return Err(ApiError::field(trace, "devices", format!("{} 至少需要 {} 块磁盘", body.topology, min))); }
    let new_devices = body.devices.iter().map(|d| validate_device(&state, d, trace)).collect::<ApiResult<Vec<_>>>()?;
    let unique: std::collections::HashSet<_> = new_devices.iter().collect();
    if unique.len() != new_devices.len() { return Err(ApiError::field(trace, "devices", "设备不能重复")); }
    let live = zpool_list(&state, trace).await?;
    let live_pool = live.iter().find(|p| p["name"].as_str() == Some(name.as_str())).ok_or_else(|| conflict(trace, "存储池当前未导入或未在线"))?;
    let health = live_pool["health"].as_str().unwrap_or("unknown").to_ascii_lowercase();
    if health != "online" { return Err(conflict(trace, format!("存储池健康状态为 {health}，请先修复后再扩容"))); }
    let used_rows = sqlx::query("SELECT devices_json FROM storage_pools").fetch_all(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load pool devices failed"); ApiError::internal(trace) })?;
    for used in used_rows.iter().flat_map(pool_devices) {
        if new_devices.contains(&used) { return Err(conflict(trace, format!("设备 {used} 已被其他存储池使用"))); }
    }
    let mut args = vec!["add".to_string(), name.clone()];
    match body.topology.as_str() {
        "mirror" => args.push("mirror".into()),
        "raidz1" => args.push("raidz1".into()),
        "raidz2" => args.push("raidz2".into()),
        "stripe" => {}
        _ => unreachable!(),
    }
    args.extend(new_devices.clone());
    let out = priv_exec(&state, "zpool", &args, None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "扩容存储池", &out)); }
    devices.extend(new_devices.clone());
    let combined = if current_topology.is_empty() { body.topology.clone() } else { format!("{current_topology}+{}", body.topology) };
    let now = iso_now();
    sqlx::query("UPDATE storage_pools SET devices_json = ?, topology = ?, updated_at = ? WHERE id = ?")
        .bind(json!(devices).to_string()).bind(&combined).bind(&now).bind(&pool_id)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "update expanded pool failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.pool.expand", "storage_pool", Some(&name), json!({"topology": body.topology, "devices": new_devices})).await;
    Ok(Json(json!({"expanded": true, "pool": name, "topology": body.topology, "devices": new_devices})))
}

pub async fn replace_pool_device(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ReplaceDeviceReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let row = sqlx::query("SELECT id, name, devices_json FROM storage_pools WHERE id = ? OR name = ?")
        .bind(&id).bind(&id).fetch_optional(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load pool for replace failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "存储池"))?;
    let pool_id = row_str(&row, "id");
    let name = row_str(&row, "name");
    let mut devices = pool_devices(&row);
    if body.confirm != name { return Err(ApiError::field(trace, "confirm", "确认文本必须等于存储池名称")); }
    let requested_old = if body.old_device.starts_with('/') { body.old_device.clone() } else { format!("/dev/{}", body.old_device) };
    let old_device = devices.iter().find(|d| **d == requested_old || d.trim_start_matches("/dev/") == body.old_device.trim_start_matches("/dev/")).cloned()
        .ok_or_else(|| ApiError::field(trace, "old_device", "旧磁盘不在该存储池成员列表中"))?;
    let new_device = validate_device(&state, &body.new_device, trace)?;
    if devices.iter().any(|d| d == &new_device) { return Err(ApiError::field(trace, "new_device", "新磁盘已在该存储池中")); }
    let used_rows = sqlx::query("SELECT devices_json FROM storage_pools").fetch_all(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "load pool devices failed"); ApiError::internal(trace) })?;
    for used in used_rows.iter().flat_map(pool_devices) {
        if used == new_device { return Err(conflict(trace, format!("设备 {new_device} 已被其他存储池使用"))); }
    }
    let out = priv_exec(&state, "zpool", &["replace".into(), name.clone(), old_device.clone(), new_device.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "替换存储池磁盘", &out)); }
    devices = devices.into_iter().map(|d| if d == old_device { new_device.clone() } else { d }).collect();
    let now = iso_now();
    sqlx::query("UPDATE storage_pools SET devices_json = ?, updated_at = ? WHERE id = ?")
        .bind(json!(devices).to_string()).bind(&now).bind(&pool_id)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "update replaced pool failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.pool.replace", "storage_pool", Some(&name), json!({"old_device": old_device, "new_device": new_device})).await;
    Ok(Json(json!({"replaced": true, "pool": name, "old_device": old_device, "new_device": new_device, "state": "resilvering"})))
}

pub async fn evaluate_pool_health(state: &AppState) {
    let out = match priv_exec(state, "zpool", &["list".into(), "-Hp".into(), "-o".into(), "name,health".into()], None, "monitor-pool-health").await {
        Ok(out) if out.ok => out,
        _ => return,
    };
    let live: HashMap<String, String> = out.stdout.lines().filter_map(|line| {
        let mut cols = line.split('\t');
        let name = cols.next()?.trim();
        let health = cols.next()?.trim().to_ascii_lowercase();
        if name.is_empty() || health.is_empty() { None } else { Some((name.to_string(), health)) }
    }).collect();
    let rows = match sqlx::query("SELECT name FROM storage_pools").fetch_all(&state.pool).await {
        Ok(rows) => rows,
        Err(_) => return,
    };
    for row in rows {
        let name = row_str(&row, "name");
        let health = live.get(&name).cloned().unwrap_or_else(|| "offline".to_string());
        let active = health != "online";
        let severity = if health == "degraded" || health == "offline" { "warning" } else { "critical" };
        let summary = if active { format!("存储池 {name} 健康状态异常：{health}") } else { format!("存储池 {name} 已恢复在线") };
        crate::monitor::evaluate_threshold(
            state,
            "019a0000-0000-7000-8000-000000000301",
            "storage_pool",
            &name,
            &summary,
            active,
            json!({"health": health}),
            severity,
        ).await;
    }
}

pub async fn export_pool(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, name, _, _) = pool_row(&state, &id, trace).await?;
    let out = priv_exec(&state, "zpool", &["export".into(), name.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "导出存储池", &out)); }
    audit_action(&state, &headers, &ctx, "storage.pool.export", "storage_pool", Some(&name), json!({})).await;
    Ok(Json(json!({"exported": true, "name": name})))
}

pub async fn import_pool(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, name, _, _) = pool_row(&state, &id, trace).await?;
    let out = priv_exec(&state, "zpool", &["import".into(), name.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "导入存储池", &out)); }
    audit_action(&state, &headers, &ctx, "storage.pool.import", "storage_pool", Some(&name), json!({})).await;
    Ok(Json(json!({"imported": true, "name": name})))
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
    #[serde(default)] pub encrypted: bool,
    pub passphrase: Option<String>,
}

fn validate_dataset_props(compression: &str, recordsize: &str, sync_mode: &str, trace: &str) -> ApiResult<()> {
    if !matches!(compression, "off" | "lz4" | "zstd" | "gzip" | "lzjb") { return Err(ApiError::field(trace, "compression", "不支持的压缩算法")); }
    if !matches!(recordsize, "4K" | "8K" | "16K" | "32K" | "64K" | "128K" | "256K" | "512K" | "1M") { return Err(ApiError::field(trace, "recordsize", "不支持的记录大小")); }
    if !matches!(sync_mode, "standard" | "always" | "disabled") { return Err(ApiError::field(trace, "sync", "sync 允许 standard、always、disabled")); }
    Ok(())
}

pub async fn create_dataset(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, NasJson(body): NasJson<CreateDatasetReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (_, pool_name, _, _) = pool_row(&state, &body.pool, trace).await?;
    if !valid_name(&body.name, 64) || body.name.contains('@') || body.name.contains('#') { return Err(ApiError::field(trace, "name", "数据集名称不合法")); }
    if let Some(q) = body.quota_bytes && q < 0 { return Err(ApiError::field(trace, "quota_bytes", "配额不能为负数")); }
    let compression = body.compression.clone().unwrap_or_else(|| "lz4".into());
    let recordsize = body.recordsize.clone().unwrap_or_else(|| "128K".into());
    let sync_mode = body.sync.clone().unwrap_or_else(|| "standard".into());
    validate_dataset_props(&compression, &recordsize, &sync_mode, trace)?;
    let zfs_name = format!("{pool_name}/{}", body.name);
    let mount_path = format!("/mnt/{}/{}", pool_name, body.name);
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM storage_datasets WHERE pool_id = ? AND name = ?").bind(&pool_name).bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(conflict(trace, "数据集已存在")); }
    let id = new_id();
    let key_path = format!("/run/linas/zfs-key-{id}.key");
    let (key_enc, mut locked) = if body.encrypted {
        let pass = body.passphrase.clone().filter(|v| v.len() >= 8).ok_or_else(|| ApiError::field(trace, "passphrase", "加密数据集必须提供至少 8 位恢复口令"))?;
        let sealed = state.master_key.seal(pass.as_bytes()).map_err(|_| ApiError::internal(trace))?;
        (Some(sealed), true)
    } else { (None, false) };
    let mut args = vec!["create".into(), "-p".into(), "-o".into(), format!("mountpoint={mount_path}"), "-o".into(), format!("compression={compression}"), "-o".into(), format!("recordsize={recordsize}"), "-o".into(), format!("sync={sync_mode}"), "-o".into(), format!("atime={}", if body.atime.unwrap_or(false) { "on" } else { "off" })];
    if let Some(sealed) = &key_enc {
        let pass = state.master_key.open(sealed).map_err(|_| ApiError::internal(trace))?;
        priv_write_file(&state, &key_path, std::str::from_utf8(&pass).unwrap_or(""), 0o600, trace).await?;
        args.extend(["-o".into(), format!("encryption=aes-256-gcm"), "-o".into(), "keyformat=passphrase".into(), "-o".into(), format!("keylocation=file://{key_path}")]);
    }
    if let Some(q) = body.quota_bytes { args.push("-o".into()); args.push(format!("quota={q}")); }
    args.push(zfs_name.clone());
    let out = priv_exec(&state, "zfs", &args, None, trace).await?;
    if !out.ok { let _ = tokio::fs::remove_file(&key_path).await; return Err(bad_cmd_error(trace, "创建数据集", &out)); }
    if key_enc.is_some() {
        let _ = crate::nas_common::priv_exec(&state, "zfs", &["unload-key".into(), format!("{pool_name}/{}", body.name)], None, trace).await;
        locked = true;
    }
    let _ = tokio::fs::remove_file(&key_path).await;
    let _ = priv_exec(&state, "chown", &["985:985".into(), mount_path.clone()], None, trace).await;
    if body.readonly.unwrap_or(false) {
        let set = priv_exec(&state, "zfs", &["set".into(), "readonly=on".into(), zfs_name.clone()], None, trace).await?;
        if !set.ok { let _ = priv_exec(&state, "zfs", &["destroy".into(), zfs_name.clone()], None, trace).await; return Err(bad_cmd_error(trace, "设置只读", &set)); }
    }
    let now = iso_now();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, quota_bytes, compression, recordsize, sync_mode, atime, readonly, comment, encrypted, locked, encryption_key_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&pool_name).bind(&body.name).bind(&mount_path).bind(body.quota_bytes).bind(&compression).bind(&recordsize).bind(&sync_mode)
        .bind(if body.atime.unwrap_or(false) { 1 } else { 0 }).bind(if body.readonly.unwrap_or(false) { 1 } else { 0 })
        .bind(body.comment.clone().unwrap_or_default()).bind(if key_enc.is_some() { 1 } else { 0 }).bind(if locked { 1 } else { 0 }).bind(&key_enc).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert dataset failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.dataset.create", "storage_dataset", Some(&zfs_name), json!({"mount_path": mount_path, "encrypted": key_enc.is_some()})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "zfs_name": zfs_name, "name": body.name, "pool": pool_name, "mount_path": mount_path, "encrypted": key_enc.is_some(), "locked": locked}))))
}

async fn dataset_row(state: &AppState, id_or_name: &str, trace: &str) -> ApiResult<(String, String, String, String)> {
    let row = sqlx::query("SELECT id, pool_id, name, mount_path FROM storage_datasets WHERE id = ? OR mount_path = ?")
        .bind(id_or_name).bind(id_or_name).fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "load dataset failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "数据集"))?;
    Ok((row_str(&row, "id"), row_str(&row, "pool_id"), row_str(&row, "name"), row_str(&row, "mount_path")))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDatasetReq {
    pub quota_bytes: Option<i64>,
    pub compression: Option<String>,
    pub recordsize: Option<String>,
    pub sync: Option<String>,
    pub atime: Option<bool>,
    pub readonly: Option<bool>,
    pub comment: Option<String>,
}

pub async fn update_dataset(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<UpdateDatasetReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    let zfs_name = format!("{pool}/{name}");
    let mut props: Vec<(String, String)> = Vec::new();
    if let Some(q) = body.quota_bytes { if q < 0 { return Err(ApiError::field(trace, "quota_bytes", "配额不能为负数")); } props.push(("quota".into(), q.to_string())); }
    if let Some(c) = &body.compression { validate_dataset_props(c, "128K", "standard", trace)?; props.push(("compression".into(), c.clone())); }
    if let Some(r) = &body.recordsize { validate_dataset_props("lz4", r, "standard", trace)?; props.push(("recordsize".into(), r.clone())); }
    if let Some(s) = &body.sync { validate_dataset_props("lz4", "128K", s, trace)?; props.push(("sync".into(), s.clone())); }
    if let Some(a) = body.atime { props.push(("atime".into(), if a { "on".into() } else { "off".into() })); }
    if let Some(r) = body.readonly { props.push(("readonly".into(), if r { "on".into() } else { "off".into() })); }
    for (key, value) in &props {
        let out = priv_exec(&state, "zfs", &["set".into(), format!("{key}={value}"), zfs_name.clone()], None, trace).await?;
        if !out.ok { return Err(bad_cmd_error(trace, &format!("设置 {key}"), &out)); }
    }
    if props.is_empty() && body.comment.is_none() { return Err(ApiError::bad_request(trace, "没有可更新的字段")); }
    let now = iso_now();
    let mut sets = vec!["updated_at = ?"]; 
    if let Some(q) = body.quota_bytes { sets.push("quota_bytes = ?"); }
    if body.compression.is_some() { sets.push("compression = ?"); }
    if body.recordsize.is_some() { sets.push("recordsize = ?"); }
    if body.sync.is_some() { sets.push("sync_mode = ?"); }
    if body.atime.is_some() { sets.push("atime = ?"); }
    if body.readonly.is_some() { sets.push("readonly = ?"); }
    if body.comment.is_some() { sets.push("comment = ?"); }
    let sql = format!("UPDATE storage_datasets SET {} WHERE id = ?", sets.join(", "));
    let mut qb = sqlx::query(&sql).bind(&now);
    if let Some(q) = body.quota_bytes { qb = qb.bind(q); }
    if let Some(v) = &body.compression { qb = qb.bind(v); }
    if let Some(v) = &body.recordsize { qb = qb.bind(v); }
    if let Some(v) = &body.sync { qb = qb.bind(v); }
    if let Some(v) = body.atime { qb = qb.bind(if v { 1 } else { 0 }); }
    if let Some(v) = body.readonly { qb = qb.bind(if v { 1 } else { 0 }); }
    if let Some(v) = &body.comment { qb = qb.bind(v); }
    qb.bind(&id).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "update dataset failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.dataset.update", "storage_dataset", Some(&zfs_name), json!({"properties": props})).await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_dataset(
    State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap,
    ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    if body.confirm != name { return Err(ApiError::field(trace, "confirm", "确认文本必须等于数据集名称")); }
    let zfs_name = format!("{pool}/{name}");
    let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM storage_snapshots WHERE dataset_id = ? AND immutable = 1").bind(&id).fetch_one(&state.pool).await.unwrap_or(0);
    if held > 0 { return Err(conflict(trace, format!("数据集包含 {held} 个不可变快照，请先释放 WORM 锁"))); }
    let out = priv_exec(&state, "zfs", &["destroy".into(), "-r".into(), zfs_name.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "删除数据集", &out)); }
    sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id = ?").bind(&id).execute(&state.pool).await.ok();
    sqlx::query("DELETE FROM storage_datasets WHERE id = ?").bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "storage.dataset.delete", "storage_dataset", Some(&zfs_name), json!({})).await;
    Ok(Json(json!({"deleted": true, "zfs_name": zfs_name})))
}

pub async fn list_snapshots(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    let rows = sqlx::query("SELECT id, name, created_at, immutable, immutable_until, immutable_set_at FROM storage_snapshots WHERE dataset_id = ? ORDER BY created_at DESC").bind(&id)
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list snapshots failed"); ApiError::internal(trace) })?;
    let live_out = priv_exec(&state, "zfs", &["list".into(), "-Hp".into(), "-t".into(), "snapshot".into(), "-o".into(), "name,used,creation".into(), format!("{pool}/{name}@*")], None, trace).await.ok().filter(|o| o.ok);
    let live_set: std::collections::HashSet<String> = live_out.map(|o| o.stdout.lines().filter_map(|l| l.split('\t').next().map(str::to_string)).collect()).unwrap_or_default();
    let items: Vec<Value> = rows.into_iter().map(|row| {
        let sname = row_str(&row, "name");
        json!({"id": row_str(&row, "id"), "name": sname, "full_name": format!("{pool}/{name}@{sname}"),
            "created_at": row_str(&row, "created_at"), "available": live_set.contains(&format!("{pool}/{name}@{sname}")),
            "immutable": row.try_get::<i64, _>("immutable").unwrap_or(0) != 0,
            "immutable_until": row_opt_str(&row, "immutable_until"),
            "immutable_set_at": row_opt_str(&row, "immutable_set_at")})
    }).collect();
    Ok(Json(json!({"dataset_id": id, "items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotReq { pub name: String }

pub async fn create_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<CreateSnapshotReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (id, pool, name, _) = dataset_row(&state, &id, trace).await?;
    if !valid_name(&body.name, 80) || body.name.contains('@') { return Err(ApiError::field(trace, "name", "快照名称不合法")); }
    let full = format!("{pool}/{name}@{}", body.name);
    let out = priv_exec(&state, "zfs", &["snapshot".into(), full.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "创建快照", &out)); }
    let now = iso_now(); let sid = new_id();
    sqlx::query("INSERT INTO storage_snapshots (id, dataset_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(dataset_id, name) DO UPDATE SET created_at = excluded.created_at, updated_at = excluded.updated_at")
        .bind(&sid).bind(&id).bind(&body.name).bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert snapshot failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.snapshot.create", "storage_snapshot", Some(&full), json!({})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": sid, "name": body.name, "full_name": full, "created_at": now}))))
}

async fn snapshot_row(state: &AppState, id: &str, trace: &str) -> ApiResult<(String, String, String)> {
    let row = sqlx::query("SELECT s.id, s.name, d.pool_id || '/' || d.name AS zfs FROM storage_snapshots s JOIN storage_datasets d ON d.id = s.dataset_id WHERE s.id = ?")
        .bind(id).fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "load snapshot failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "快照"))?;
    Ok((row_str(&row, "id"), row_str(&row, "name"), row_str(&row, "zfs")))
}

pub async fn delete_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (id, name, zfs) = snapshot_row(&state, &id, trace).await?;
    let immutable: i64 = sqlx::query_scalar("SELECT immutable FROM storage_snapshots WHERE id = ?").bind(&id).fetch_one(&state.pool).await.unwrap_or(0);
    if immutable != 0 { return Err(conflict(trace, "该快照受 WORM 不可变保护，需保留期到期并释放锁后才能删除")); }
    let full = format!("{zfs}@{name}");
    let out = priv_exec(&state, "zfs", &["destroy".into(), full.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "删除快照", &out)); }
    sqlx::query("DELETE FROM storage_snapshots WHERE id = ?").bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "storage.snapshot.delete", "storage_snapshot", Some(&full), json!({})).await;
    Ok(Json(json!({"deleted": true, "full_name": full})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldSnapshotReq {
    pub days: u32,
    #[serde(default)]
    pub confirm: String,
}

pub async fn hold_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<HoldSnapshotReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, name, zfs) = snapshot_row(&state, &id, trace).await?;
    if body.confirm != name { return Err(ApiError::field(trace, "confirm", "确认文本必须等于快照名称")); }
    if body.days == 0 || body.days > 3650 { return Err(ApiError::field(trace, "days", "保留天数必须在 1–3650 天之间")); }
    let immutable: i64 = sqlx::query_scalar("SELECT immutable FROM storage_snapshots WHERE id = ?").bind(&id).fetch_one(&state.pool).await.unwrap_or(0);
    if immutable != 0 { return Err(conflict(trace, "该快照已处于 WORM 不可变保留状态")); }
    let full = format!("{zfs}@{name}");
    let out = priv_exec(&state, "zfs", &["hold".into(), "linas-worm".into(), full.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "设置不可变快照", &out)); }
    let now = Utc::now();
    let set_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let until = (now + ChronoDuration::days(body.days as i64)).to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("UPDATE storage_snapshots SET immutable = 1, immutable_until = ?, immutable_set_at = ?, updated_at = ? WHERE id = ?")
        .bind(&until).bind(&set_at).bind(&set_at).bind(&id).execute(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "update snapshot hold failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.snapshot.hold", "storage_snapshot", Some(&full), json!({"days": body.days, "immutable_until": until})).await;
    Ok(Json(json!({"held": true, "full_name": full, "days": body.days, "immutable_until": until})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSnapshotReq {
    #[serde(default)]
    pub confirm: String,
}

pub async fn release_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ReleaseSnapshotReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let (id, name, zfs) = snapshot_row(&state, &id, trace).await?;
    if body.confirm != name { return Err(ApiError::field(trace, "confirm", "确认文本必须等于快照名称")); }
    let row = sqlx::query("SELECT immutable, immutable_until FROM storage_snapshots WHERE id = ?").bind(&id)
        .fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "load snapshot hold failed"); ApiError::internal(trace) })?
        .ok_or_else(|| not_found(trace, "快照"))?;
    if row.try_get::<i64, _>("immutable").unwrap_or(0) == 0 { return Err(conflict(trace, "该快照未设置 WORM 不可变保留")); }
    let until_raw = row_opt_str(&row, "immutable_until").ok_or_else(|| conflict(trace, "快照缺少保留期记录"))?;
    let until = DateTime::parse_from_rfc3339(&until_raw).map_err(|_| conflict(trace, "快照保留期记录格式无效"))?.with_timezone(&Utc);
    if Utc::now() < until {
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-WORM-LOCKED", "不可变快照仍在保留期内", format!("保留期至 {until_raw}，到期后才能释放 WORM 锁")));
    }
    let full = format!("{zfs}@{name}");
    let out = priv_exec(&state, "zfs", &["release".into(), "linas-worm".into(), full.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "释放不可变快照", &out)); }
    let now = iso_now();
    sqlx::query("UPDATE storage_snapshots SET immutable = 0, immutable_until = NULL, immutable_set_at = NULL, updated_at = ? WHERE id = ?")
        .bind(&now).bind(&id).execute(&state.pool).await
        .map_err(|e| { tracing::error!(error = %e, "update snapshot release failed"); ApiError::internal(trace) })?;
    audit_action(&state, &headers, &ctx, "storage.snapshot.release", "storage_snapshot", Some(&full), json!({"released_at": now})).await;
    Ok(Json(json!({"released": true, "full_name": full})))
}

pub async fn rollback_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let (_, name, zfs) = snapshot_row(&state, &id, trace).await?;
    let full = format!("{zfs}@{name}");
    let out = priv_exec(&state, "zfs", &["rollback".into(), "-r".into(), full.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "回滚快照", &out)); }
    audit_action(&state, &headers, &ctx, "storage.snapshot.rollback", "storage_snapshot", Some(&full), json!({})).await;
    Ok(Json(json!({"rolled_back": true, "full_name": full})))
}
