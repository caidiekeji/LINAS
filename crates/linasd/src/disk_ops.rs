//! A-03 disk locate, member retirement, cancellable erase jobs, external disk format.
use std::time::Duration;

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
        NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, priv_wipe,
        priv_write_file, require_cap, row_opt_str, row_str,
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

fn valid_disk_name(disk: &str) -> bool {
    let prefix = ["sd", "vd", "hd", "xvd"]
        .iter()
        .find(|p| disk.starts_with(**p))
        .copied();
    if let Some(p) = prefix {
        disk.len() > p.len() && disk[p.len()..].chars().all(|c| c.is_ascii_lowercase())
    } else if disk.starts_with("nvme") || disk.starts_with("mmcblk") {
        disk.chars().all(|c| c.is_ascii_alphanumeric()) && disk.contains('n')
    } else {
        false
    }
}

fn disk_info(name: &str) -> Option<Value> {
    let base = format!("/sys/block/{name}");
    let meta = std::fs::metadata(&base).ok()?;
    let _ = meta;
    let read = |p: &str| {
        std::fs::read_to_string(format!("{base}/{p}"))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let sectors: u64 = read("size").parse().unwrap_or(0);
    let size = sectors * 512;
    if size == 0 {
        return None;
    }
    let rotational = read("queue/rotational") == "1";
    let kind = if name.starts_with("nvme") {
        "nvme"
    } else if rotational {
        "hdd"
    } else {
        "ssd"
    };
    let mounts = read_mounts_for(name);
    Some(json!({
        "device": format!("/dev/{name}"), "name": name, "size_bytes": size,
        "model": read("device/model"), "vendor": read("device/vendor"), "serial": read("device/serial"),
        "kind": kind, "rotational": rotational, "mountpoints": mounts,
    }))
}

fn read_mounts_for(disk: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/proc/mounts") {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(src), Some(mp)) = (parts.next(), parts.next()) else {
                continue;
            };
            if let Some(dev) = src.strip_prefix("/dev/") {
                if dev == disk
                    || dev.starts_with(&format!("{disk}p"))
                    || (dev.starts_with(disk)
                        && dev[disk.len()..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_digit()))
                {
                    out.push(mp.to_string());
                }
            }
        }
    }
    out
}

fn root_disk() -> Option<String> {
    let text = std::fs::read_to_string("/proc/mounts").ok()?;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("/dev/root") || it.nth(1) == Some("/") {
            // Re-evaluate properly below when mountpoint is "/".
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() > 1 && parts[1] == "/" {
            let src = parts[0].trim_start_matches("/dev/");
            let part_path = format!("/sys/class/block/{src}");
            if let Ok(real) = std::fs::canonicalize(&part_path) {
                if let Some(name) = real
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                {
                    if valid_disk_name(&name) {
                        return Some(name);
                    }
                }
            }
            if valid_disk_name(src) {
                return Some(src.to_string());
            }
            if let Some(pos) = src.rfind(|c: char| !c.is_ascii_digit()) {
                let cand = &src[..=pos];
                if valid_disk_name(cand) {
                    return Some(cand.to_string());
                }
            }
        }
    }
    None
}

fn pool_device_set(pool: &Value) -> Vec<String> {
    pool["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|d| d.trim_start_matches("/dev/").to_string())
        .collect()
}

fn erase_view(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": row_str(r,"id"), "disk": row_str(r,"disk"), "serial": row_str(r,"serial"), "method": row_str(r,"method"),
        "state": row_str(r,"state"), "can_cancel": r.try_get::<i64,_>("can_cancel").unwrap_or(0) != 0,
        "progress_pct": r.try_get::<f64,_>("progress_pct").unwrap_or(0.0), "bytes_written": r.try_get::<i64,_>("bytes_written").unwrap_or(0),
        "error": row_opt_str(r,"error"), "started_by": row_str(r,"started_by"), "started_at": row_str(r,"started_at"), "completed_at": row_opt_str(r,"completed_at")
    })
}

pub async fn list_disks(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut used: Vec<String> = Vec::new();
    let rows = sqlx::query("SELECT devices_json FROM storage_pools")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    for r in rows {
        let v: Value =
            serde_json::from_str(&row_str(&r, "devices_json")).unwrap_or_else(|_| json!([]));
        used.extend(
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|d| d.trim_start_matches("/dev/").to_string()),
        );
    }
    let root = root_disk().unwrap_or_default();
    let mut items = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !valid_disk_name(&name) {
                continue;
            }
            if let Some(mut info) = disk_info(&name) {
                let in_pool = used.iter().any(|d| {
                    d == &name
                        || d.starts_with(&format!("{name}p"))
                        || (d.starts_with(&name)
                            && d[name.len()..]
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_digit()))
                });
                info["system_disk"] = json!(root == name);
                info["pool_member"] = json!(in_pool);
                info["locatable"] = json!(locate_path(&name).is_some());
                items.push(info);
            }
        }
    }
    Ok(Json(json!({"items": items})))
}

fn locate_path(disk: &str) -> Option<std::path::PathBuf> {
    let root = std::path::Path::new("/sys/class/enclosure");
    for enc in std::fs::read_dir(root).ok()?.flatten() {
        let slots = enc.path().join("device/slot");
        for slot in std::fs::read_dir(slots).ok()?.flatten() {
            let block = slot.path().join("device/block");
            if std::fs::read_dir(block)
                .ok()?
                .flatten()
                .any(|b| b.file_name() == disk)
            {
                let locate = slot.path().join("locate");
                if locate.exists() {
                    return Some(locate);
                }
            }
        }
    }
    None
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocateReq {
    #[serde(default = "default_locate_secs")]
    pub duration_seconds: u64,
}
fn default_locate_secs() -> u64 {
    30
}

pub async fn locate_disk(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(disk): AxPath<String>,
    NasJson(body): NasJson<LocateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !valid_disk_name(&disk) {
        return Err(ApiError::field(trace, "disk", "磁盘名非法"));
    }
    if !(1..=300).contains(&body.duration_seconds) {
        return Err(ApiError::field(
            trace,
            "duration_seconds",
            "定位时长必须在 1–300 秒",
        ));
    }
    if disk_info(&disk).is_none() {
        return Err(nf(trace, "磁盘"));
    }
    let Some(locate) = locate_path(&disk) else {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DISK-NO-LOCATE",
            "该磁盘不支持定位指示灯",
            "未找到机箱 Enclosure locate 控制节点；请检查磁盘背板或服务器管理接口",
        ));
    };
    let path = locate.to_string_lossy().to_string();
    priv_write_file(&state, &path, "1", 0o644, trace).await?;
    let state2 = state.clone();
    let path2 = path.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(body.duration_seconds)).await;
        let _ = priv_write_file(&state2, &path2, "0", 0o644, "disk-locate-timeout").await;
    });
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.locate",
        "storage_disk",
        Some(&disk),
        json!({"duration_seconds": body.duration_seconds}),
    )
    .await;
    Ok(Json(
        json!({"disk": disk, "locating": true, "duration_seconds": body.duration_seconds, "control": path}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EraseReq {
    pub method: String,
    pub password: String,
    pub serial: String,
}

fn valid_serial(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control())
}

pub async fn start_erase(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(disk): AxPath<String>,
    NasJson(body): NasJson<EraseReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !valid_disk_name(&disk) {
        return Err(ApiError::field(
            trace,
            "disk",
            "disk 必须是整块磁盘名（如 sdb、nvme0n1）",
        ));
    }
    if !matches!(
        body.method.as_str(),
        "overwrite" | "ata-secure-erase" | "nvme-format" | "trim"
    ) {
        return Err(ApiError::field(
            trace,
            "method",
            "method 允许 overwrite、ata-secure-erase、nvme-format、trim",
        ));
    }
    let info = disk_info(&disk).ok_or_else(|| nf(trace, "磁盘"))?;
    if !valid_serial(&body.serial) {
        return Err(ApiError::field(
            trace,
            "serial",
            "必须输入磁盘序列号确认目标磁盘",
        ));
    }
    let serial = info["serial"].as_str().unwrap_or("");
    if serial.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DISK-NO-SERIAL",
            "磁盘没有可读序列号",
            "无法核对磁盘序列号，拒绝擦除",
        ));
    }
    if body.serial.trim() != serial {
        return Err(ApiError::field(
            trace,
            "serial",
            "输入的序列号与目标磁盘不一致",
        ));
    }
    if root_disk().as_deref() == Some(disk.as_str()) {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DISK-SYSTEM",
            "不能擦除系统盘",
            "系统盘禁止擦除",
        ));
    }
    let pools = sqlx::query("SELECT name, devices_json FROM storage_pools")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    if pools.iter().any(|p| pool_device_set(&json!({"devices": serde_json::from_str::<Value>(&row_str(p,"devices_json")).unwrap_or_else(|_| json!([]))})).iter().any(|d| d == &disk || d.starts_with(&format!("{disk}p")))) {
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-DISK-POOL-MEMBER", "在线存储池成员盘不可擦除", "请先导出存储池或执行成员盘退役后再擦除"));
    }
    if !info["mountpoints"]
        .as_array()
        .map(|a| a.is_empty())
        .unwrap_or(true)
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DISK-MOUNTED",
            "磁盘仍被挂载",
            "请先卸载该磁盘上的所有文件系统",
        ));
    }
    let busy: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM disk_erase_jobs WHERE disk = ? AND state IN ('queued','running','cancelling')").bind(&disk).fetch_one(&state.pool).await.unwrap_or(0);
    if busy > 0 {
        return Err(ApiError::conflict(trace, "该磁盘已有进行中的擦除任务"));
    }
    let kind = info["kind"].as_str().unwrap_or("hdd");
    if body.method == "nvme-format" && kind != "nvme" {
        return Err(ApiError::field(
            trace,
            "method",
            "nvme-format 仅适用于 NVMe 磁盘",
        ));
    }
    if body.method == "ata-secure-erase" && kind == "nvme" {
        return Err(ApiError::field(
            trace,
            "method",
            "ata-secure-erase 不支持 NVMe 磁盘，请使用 nvme-format",
        ));
    }
    if body.method == "trim" && kind == "hdd" {
        return Err(ApiError::field(
            trace,
            "method",
            "TRIM 仅适用于 SSD/NVMe，机械硬盘请选择全盘写零",
        ));
    }
    let owner = sqlx::query("SELECT password_hash, status FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::auth_error(trace, "LINAS-AUTH-001", "当前用户不存在"))?;
    let hash = row_str(&owner, "password_hash");
    if hash.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DISK-PASSWORD",
            "需要本地密码确认",
            "当前账户未设置本地密码，无法确认擦除",
        ));
    }
    if !crate::crypto::verify_password(&body.password, &hash) {
        return Err(ApiError::auth_error(trace, "LINAS-AUTH-001", "密码错误"));
    }
    let id = new_id();
    let now = iso_now();
    let size = info["size_bytes"].as_u64().unwrap_or(0) as i64;
    let can_cancel = matches!(body.method.as_str(), "overwrite" | "trim");
    sqlx::query("INSERT INTO disk_erase_jobs (id, disk, serial, method, state, can_cancel, progress_pct, bytes_written, started_by, started_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'queued', ?, 0, 0, ?, ?, ?, ?)")
        .bind(&id).bind(&disk).bind(serial).bind(&body.method).bind(if can_cancel { 1 } else { 0 }).bind(&ctx.user.id).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.erase.start",
        "disk_erase_job",
        Some(&id),
        json!({"disk": disk, "serial": serial, "method": body.method}),
    )
    .await;
    let st = state.clone();
    let jid = id.clone();
    let dname = disk.clone();
    let method = body.method.clone();
    tokio::spawn(async move {
        run_erase_job(st, jid, dname, method, size).await;
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(
            json!({"id": id, "disk": disk, "method": body.method, "state": "queued", "can_cancel": can_cancel, "notice": if body.method == "trim" { Some("TRIM 仅通知 SSD 控制器回收块，不保证物理介质覆盖") } else { None }}),
        ),
    ))
}

async fn cancel_requested(state: &AppState, id: &str) -> bool {
    sqlx::query_scalar::<_, String>("SELECT state FROM disk_erase_jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .as_deref()
        == Some("cancelling")
}

async fn run_erase_job(state: AppState, id: String, disk: String, method: String, size: i64) {
    let trace = "disk-erase-job";
    let device = format!("/dev/{disk}");
    let _ =
        sqlx::query("UPDATE disk_erase_jobs SET state = 'running', updated_at = ? WHERE id = ?")
            .bind(iso_now())
            .bind(&id)
            .execute(&state.pool)
            .await;
    let result: Result<i64, String> = async {
        match method.as_str() {
            "overwrite" => {
                let chunk_mib: i64 = 1024;
                let total_mib = ((size + 1024 * 1024 - 1) / (1024 * 1024)).max(1);
                let mut done_mib: i64 = 0;
                while done_mib < total_mib {
                    if cancel_requested(&state, &id).await { return Err("__cancelled__".into()); }
                    let count = chunk_mib.min(total_mib - done_mib);
                    let args = vec!["if=/dev/zero".into(), format!("of={device}"), "bs=1M".into(), format!("count={count}"), format!("seek={done_mib}"), "conv=fsync".into(), "status=none".into()];
                    let out = priv_wipe(&state, "dd", &args, trace).await.map_err(|e| e.detail)?;
                    if !out.ok { return Err(format!("dd 失败（退出码 {:?}）：{}", out.status, out.stderr.chars().take(300).collect::<String>())); }
                    done_mib += count;
                    let bytes = (done_mib * 1024 * 1024).min(size);
                    let pct = (done_mib as f64 / total_mib as f64 * 100.0).min(100.0);
                    let _ = sqlx::query("UPDATE disk_erase_jobs SET bytes_written = ?, progress_pct = ?, updated_at = ? WHERE id = ?").bind(bytes).bind(pct).bind(iso_now()).bind(&id).execute(&state.pool).await;
                }
                Ok(size)
            }
            "trim" => {
                let out = priv_wipe(&state, "blkdiscard", &[device.clone()], trace).await.map_err(|e| e.detail)?;
                if !out.ok { return Err(format!("blkdiscard 失败：{}", out.stderr.chars().take(300).collect::<String>())); }
                Ok(size)
            }
            "ata-secure-erase" => {
                let set = priv_wipe(&state, "hdparm", &["--user-master".into(), "u".into(), "--security-set-pass".into(), "linas-erase".into(), device.clone()], trace).await.map_err(|e| e.detail)?;
                if !set.ok { return Err(format!("ATA 安全擦除预置失败：{}", set.stderr.chars().take(300).collect::<String>())); }
                let out = priv_wipe(&state, "hdparm", &["--user-master".into(), "u".into(), "--security-erase".into(), "linas-erase".into(), device.clone()], trace).await.map_err(|e| e.detail)?;
                if !out.ok { return Err(format!("ATA Secure Erase 失败：{}", out.stderr.chars().take(300).collect::<String>())); }
                Ok(size)
            }
            "nvme-format" => {
                let out = priv_wipe(&state, "nvme", &["format".into(), device.clone(), "-s".into(), "1".into()], trace).await.map_err(|e| e.detail)?;
                if !out.ok { return Err(format!("NVMe Format 失败：{}", out.stderr.chars().take(300).collect::<String>())); }
                Ok(size)
            }
            _ => Err("未知擦除方式".into()),
        }
    }.await;
    let now = iso_now();
    match result {
        Ok(bytes) => {
            let _ = sqlx::query("UPDATE disk_erase_jobs SET state = 'completed', bytes_written = ?, progress_pct = 100, completed_at = ?, updated_at = ? WHERE id = ?").bind(bytes).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Err(e) if e == "__cancelled__" => {
            let _ = sqlx::query("UPDATE disk_erase_jobs SET state = 'cancelled', completed_at = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Err(e) => {
            let _ = sqlx::query("UPDATE disk_erase_jobs SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(e.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
    }
}

pub async fn list_erases(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, disk, serial, method, state, can_cancel, progress_pct, bytes_written, error, started_by, started_at, completed_at FROM disk_erase_jobs ORDER BY created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(
        json!({"items": rows.iter().map(erase_view).collect::<Vec<_>>()}),
    ))
}

pub async fn get_erase(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let row = sqlx::query("SELECT id, disk, serial, method, state, can_cancel, progress_pct, bytes_written, error, started_by, started_at, completed_at FROM disk_erase_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "擦除任务"))?;
    Ok(Json(erase_view(&row)))
}

pub async fn cancel_erase(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let row = sqlx::query("SELECT state, can_cancel FROM disk_erase_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "擦除任务"))?;
    let state_str = row_str(&row, "state");
    if row.try_get::<i64, _>("can_cancel").unwrap_or(0) == 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ERASE-NOT-CANCELLABLE",
            "该擦除方式不支持取消",
            "ATA Secure Erase 与 NVMe Format 启动后不可中断",
        ));
    }
    if !matches!(state_str.as_str(), "queued" | "running") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ERASE-STATE",
            "任务当前状态不可取消",
            format!("当前状态：{state_str}"),
        ));
    }
    sqlx::query("UPDATE disk_erase_jobs SET state = 'cancelling', updated_at = ? WHERE id = ? AND state IN ('queued','running')").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.erase.cancel",
        "disk_erase_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id": id, "state": "cancelling"})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireMemberReq {
    pub confirm: String,
    pub password: String,
}
pub async fn retire_pool_member(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((pool_id, disk)): AxPath<(String, String)>,
    NasJson(body): NasJson<RetireMemberReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !valid_disk_name(&disk) {
        return Err(ApiError::field(trace, "disk", "磁盘名非法"));
    }
    if body.confirm != format!("RETIRE MEMBER {disk}") {
        return Err(ApiError::field(
            trace,
            "confirm",
            format!("确认文本必须为 RETIRE MEMBER {disk}"),
        ));
    }
    let row = sqlx::query("SELECT name, devices_json FROM storage_pools WHERE id = ?")
        .bind(&pool_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "存储池"))?;
    let devices: Value =
        serde_json::from_str(&row_str(&row, "devices_json")).unwrap_or_else(|_| json!([]));
    let is_member = devices
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|d| d.trim_start_matches("/dev/") == disk || d.contains(&format!("/{disk}p")));
    if is_member {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-POOL-MEMBER-ATTACHED",
            "成员盘仍在使用中",
            "仅允许退役已 detach 的成员盘；请先在存储池替换/移除该磁盘",
        ));
    }
    let user = sqlx::query("SELECT password_hash FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::auth_error(trace, "LINAS-AUTH-001", "当前用户不存在"))?;
    let hash = row_str(&user, "password_hash");
    if hash.is_empty() || !crate::crypto::verify_password(&body.password, &hash) {
        return Err(ApiError::auth_error(trace, "LINAS-AUTH-001", "密码错误"));
    }
    let info = disk_info(&disk).ok_or_else(|| nf(trace, "磁盘"))?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO disk_retire_requests (id, pool_id, disk, state, message, requested_by, created_at, updated_at) VALUES (?, ?, ?, 'retired', ?, ?, ?, ?)")
        .bind(&id).bind(&pool_id).bind(&disk).bind(format!("已 detach 成员盘退役；序列号 {}；请在擦除前确认无残留数据", info["serial"].as_str().unwrap_or(""))).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.pool.member.retire",
        "storage_pool",
        Some(&pool_id),
        json!({"disk": disk}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "pool_id": pool_id, "disk": disk, "state": "retired", "erase_recommended": true}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatExternalReq {
    pub disk: String,
    pub filesystem: String,
    #[serde(default)]
    pub label: String,
    pub confirm: String,
}

pub async fn format_external(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<FormatExternalReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let disk = body.disk.trim();
    if !valid_disk_name(disk) {
        return Err(ApiError::field(trace, "disk", "disk 必须是整块磁盘名"));
    }
    if !matches!(body.filesystem.as_str(), "ext4" | "exfat" | "ntfs") {
        return Err(ApiError::field(
            trace,
            "filesystem",
            "filesystem 允许 ext4、exfat、ntfs",
        ));
    }
    if body.label.chars().count() > 32 || body.label.chars().any(|c| c.is_control()) {
        return Err(ApiError::field(
            trace,
            "label",
            "卷标最长 32 字符且不能包含控制字符",
        ));
    }
    if body.confirm != format!("FORMAT {disk}") {
        return Err(ApiError::field(
            trace,
            "confirm",
            format!("确认文本必须为 FORMAT {disk}"),
        ));
    }
    let info = disk_info(disk).ok_or_else(|| nf(trace, "磁盘"))?;
    if root_disk().as_deref() == Some(disk) {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DISK-SYSTEM",
            "不能格式化系统盘",
            "系统盘禁止格式化",
        ));
    }
    if info["pool_member"].as_bool().unwrap_or(false) {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DISK-POOL-MEMBER",
            "存储池成员盘不能作为外部盘格式化",
            "请先导出/退役存储池",
        ));
    }
    if !info["mountpoints"]
        .as_array()
        .map(|a| a.is_empty())
        .unwrap_or(true)
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DISK-MOUNTED",
            "外部盘仍已挂载",
            "请先卸载外部盘再格式化",
        ));
    }
    let device = format!("/dev/{disk}");
    let label = body.label.trim();
    let (program, args): (&str, Vec<String>) = match body.filesystem.as_str() {
        "ext4" => (
            "mkfs.ext4",
            vec![
                "-F".into(),
                "-L".into(),
                if label.is_empty() {
                    "LINAS".into()
                } else {
                    label.into()
                },
                device.clone(),
            ],
        ),
        "exfat" => (
            "mkfs.exfat",
            vec![
                "-n".into(),
                if label.is_empty() {
                    "LINAS".into()
                } else {
                    label.into()
                },
                device.clone(),
            ],
        ),
        _ => (
            "mkfs.ntfs",
            vec![
                "-F".into(),
                "-Q".into(),
                "-L".into(),
                if label.is_empty() {
                    "LINAS".into()
                } else {
                    label.into()
                },
                device.clone(),
            ],
        ),
    };
    let out = priv_exec(&state, program, &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(
            trace,
            &format!("格式化为 {}", body.filesystem),
            &out,
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.external.format",
        "storage_disk",
        Some(disk),
        json!({"filesystem": body.filesystem, "label": body.label}),
    )
    .await;
    Ok(Json(
        json!({"disk": disk, "filesystem": body.filesystem, "label": body.label, "formatted": true}),
    ))
}
