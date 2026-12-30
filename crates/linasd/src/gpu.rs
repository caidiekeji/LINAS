//! A-56 GPU 与加速器分配：设备探测、独占/会话租约、转码策略与回退、自检、占用历史与掉线告警。
use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson,
        audit_action,
        bad_cmd_error,
        get_setting,
        iso_now,
        new_id,
        priv_docker_exec,
        priv_exec,
        priv_virsh_exec,
        priv_write_file,
        put_setting,
        require_cap,
        row_str,
    },
    request_id::RequestId,
};
use std::collections::HashMap;

fn internal(t: &str) -> ApiError {
    ApiError::internal(t)
}
fn nf(t: &str, what: &str) -> ApiError {
    ApiError::new(
        t,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}
fn conflict_gpu(t: &str, code: &str, title: &str, detail: impl Into<String>) -> ApiError {
    ApiError::new(t, StatusCode::CONFLICT, code, title, detail.into())
}
fn read_trim(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn vendor_name(vendor: &str) -> &'static str {
    match vendor.trim().to_ascii_lowercase().as_str() {
        "0x10de" => "NVIDIA",
        "0x1002" => "AMD",
        "0x8086" => "Intel",
        "0x1234" => "QEMU",
        "0x1af4" => "VirtIO",
        _ => "未验证厂商",
    }
}

fn read_temp_util(
    pci: &str,
    driver: &str,
    vendor: &str,
) -> (Option<f64>, Option<f64>, Option<u64>) {
    let mut temp = None;
    let mut util = None;
    let mut vram = None;
    if driver == "amdgpu" {
        let base = format!("/sys/bus/pci/devices/{pci}/hwmon");
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if temp.is_none() {
                    temp = read_trim(&e.path().join("temp1_input"))
                        .parse::<f64>()
                        .ok()
                        .map(|v| v / 1000.0);
                }
            }
        }
        // amdgpu 利用率在 /sys/bus/pci/devices/<pci>/drm/cardN/device/gpu_busy_percent，需按该 PCI 的 drm 节点读取，不能按总线号猜 cardN。
        let drm_dir = format!("/sys/bus/pci/devices/{pci}/drm");
        if let Ok(rd) = std::fs::read_dir(&drm_dir) {
            for e in rd.flatten() {
                if util.is_some() {
                    break;
                }
                let p = e.path().join("device/gpu_busy_percent");
                util = read_trim(&p).parse::<f64>().ok();
                if util.is_none() {
                    util = read_trim(&e.path().join("gpu_busy_percent"))
                        .parse::<f64>()
                        .ok();
                }
            }
        }
        vram = read_trim(&Path::new(&format!(
            "/sys/bus/pci/devices/{pci}/mem_info_vram_total"
        )))
        .parse::<u64>()
        .ok();
    }
    if vendor == "0x10de" {
        if let Ok(out) = std::process::Command::new("nvidia-smi")
            .args([
                "--query-gpu=temperature.gpu,utilization.gpu,memory.total,pci.bus_id",
                "--format=csv,noheader,nounits",
            ])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                    if parts.len() >= 4
                        && parts[3]
                            .to_ascii_lowercase()
                            .ends_with(&pci.to_ascii_lowercase())
                    {
                        temp = parts[0].parse::<f64>().ok();
                        util = parts[1].parse::<f64>().ok();
                        vram = parts[2].parse::<u64>().ok().map(|m| m * 1024 * 1024);
                    }
                }
            }
        }
    }
    (temp, util, vram)
}

fn device_json(pci: &str, dir: &Path) -> Value {
    let class = read_trim(&dir.join("class"));
    let vendor = read_trim(&dir.join("vendor")).to_ascii_lowercase();
    let device_id = read_trim(&dir.join("device")).to_ascii_lowercase();
    let driver = std::fs::read_link(dir.join("driver"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
    let driver_loaded = driver.is_some();
    let iommu_group = std::fs::read_link(dir.join("iommu_group"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
    let boot_vga = read_trim(&dir.join("boot_vga")) == "1";
    let mut render_node: Option<String> = None;
    let mut card_nodes = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir.join("drm")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("renderD") {
                render_node = Some(format!("/dev/dri/{n}"));
            } else if n.starts_with("card") && !n.contains('-') {
                card_nodes.push(format!("/dev/dri/{n}"));
            }
        }
    }
    let nvidia_dev = vendor == "0x10de" && Path::new("/dev/nvidia0").exists();
    let standardized = matches!(vendor.as_str(), "0x10de" | "0x1002" | "0x8086");
    let transcode = driver_loaded
        && ((standardized
            && matches!(
                driver.as_deref(),
                Some("i915") | Some("xe") | Some("amdgpu") | Some("radeon")
            )
            && render_node.is_some())
            || nvidia_dev);
    let encode = transcode;
    let ai = vendor == "0x10de" && driver_loaded && nvidia_dev;
    let passthrough = iommu_group.is_some() && !boot_vga;
    let model = std::process::Command::new("lspci")
        .args(["-s", pci])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .split_once(": ")
                .map(|(_, rest)| rest.to_string())
                .unwrap_or_default()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} 设备 {}", vendor_name(&vendor), device_id));
    let (temperature_c, utilization_pct, vram_bytes) =
        read_temp_util(pci, driver.as_deref().unwrap_or(""), &vendor);
    let mut badges = Vec::new();
    if transcode {
        badges.push("转码");
    }
    if encode {
        badges.push("编码");
    }
    if ai {
        badges.push("AI");
    }
    if passthrough {
        badges.push("直通");
    }
    let state = if !driver_loaded && !standardized {
        "unverified"
    } else if !driver_loaded {
        "driver_error"
    } else if transcode {
        "ready"
    } else if passthrough {
        "passthrough_only"
    } else {
        "unverified"
    };
    let error = if !driver_loaded && standardized {
        Some(format!("驱动未加载（PCI {pci}）"))
    } else {
        None
    };
    let selftest: Option<Value> = None;
    json!({
        "pci_address": pci, "class": class, "vendor_id": vendor, "vendor": vendor_name(&vendor), "device_id": device_id, "model": model,
        "driver": driver, "driver_loaded": driver_loaded, "firmware_status": if driver_loaded { "loaded" } else { "unknown" },
        "iommu_group": iommu_group, "boot_vga": boot_vga,
        "capabilities": {"transcode": transcode, "encode": encode, "ai": ai, "passthrough": passthrough, "unverified": !standardized},
        "badges": badges, "render_node": render_node, "card_nodes": card_nodes,
        "temperature_c": temperature_c, "utilization_pct": utilization_pct, "vram_bytes": vram_bytes,
        "state": state, "error": error, "selftest": selftest
    })
}

pub fn scan_devices() -> Vec<Value> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/bus/pci/devices") {
        for e in entries.flatten() {
            let class = read_trim(&e.path().join("class"));
            // 显示/3D/加速器(0x03xx) 与处理加速器(0x12xx，含 NPU/VPU)
            if !(class.starts_with("0x03") || class.starts_with("0x12")) {
                continue;
            }
            let pci = e.file_name().to_string_lossy().to_string();
            out.push(device_json(&pci, &e.path()));
        }
    }
    out.sort_by(|a, b| {
        a["pci_address"]
            .as_str()
            .unwrap_or("")
            .cmp(b["pci_address"].as_str().unwrap_or(""))
    });
    out
}

async fn events_insert_pool(
    pool: &sqlx::SqlitePool,
    event_type: &str,
    pci: &str,
    assigned_type: &str,
    assigned_id: &str,
    detail: &str,
) {
    let now = iso_now();
    let _ = sqlx::query("INSERT INTO gpu_events (id, event_type, pci_address, assigned_type, assigned_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(new_id()).bind(event_type).bind(pci).bind(assigned_type).bind(assigned_id).bind(detail.chars().take(500).collect::<String>()).bind(&now).execute(pool).await;
    let _ = sqlx::query("DELETE FROM gpu_events WHERE id NOT IN (SELECT id FROM gpu_events ORDER BY created_at DESC LIMIT 200)").execute(pool).await;
}
async fn events_insert(
    state: &AppState,
    event_type: &str,
    pci: &str,
    assigned_type: &str,
    assigned_id: &str,
    detail: &str,
) {
    events_insert_pool(
        &state.pool,
        event_type,
        pci,
        assigned_type,
        assigned_id,
        detail,
    )
    .await;
}

async fn raise_gpu_missing_alert(state: &AppState, pci: &str, existing: &str) {
    let now = iso_now();
    let active: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM alerts WHERE resource_type = 'gpu' AND resource_id = ? AND state = 'active'").bind(pci).fetch_one(&state.pool).await.unwrap_or(0);
    if active == 0 {
        let _ = sqlx::query("INSERT INTO alerts (id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, 'gpu-missing', 'critical', 'active', 'gpu', ?, ?, ?, 1, ?, ?, ?, ?)")
            .bind(new_id()).bind(pci).bind(format!("GPU {pci} 从系统掉线")).bind(existing).bind(&now).bind(&now).bind(&now).bind(&now).execute(&state.pool).await;
    }
    crate::ops_ext::notify_event_categorized(
        state,
        "critical",
        "system",
        Some(&format!("gpu-missing:{pci}")),
        Some("gpu"),
        Some(pci),
        &format!("GPU {pci} 掉线"),
        &format!("设备从系统消失，原占用：{existing}；相关转码/应用/虚拟机任务需人工检查"),
    )
    .await;
}

/// 将数据库中记录但当前枚举不到的租约标记 missing，并在恢复后自动回到 active。
async fn reconcile_missing(state: &AppState) -> Vec<Value> {
    let devices = scan_devices();
    let present: std::collections::HashSet<String> = devices
        .iter()
        .filter_map(|d| d["pci_address"].as_str().map(|s| s.to_string()))
        .collect();
    let rows = sqlx::query("SELECT id, pci_address, assigned_type, assigned_id, status FROM gpu_assignments WHERE status IN ('active','missing')").fetch_all(&state.pool).await.unwrap_or_default();
    let now = iso_now();
    for r in rows {
        let pci = row_str(&r, "pci_address");
        let status = row_str(&r, "status");
        if !present.contains(&pci) && status == "active" {
            let _ = sqlx::query(
                "UPDATE gpu_assignments SET status = 'missing', updated_at = ? WHERE id = ?",
            )
            .bind(&now)
            .bind(row_str(&r, "id"))
            .execute(&state.pool)
            .await;
            let desc = format!(
                "{}:{}",
                row_str(&r, "assigned_type"),
                row_str(&r, "assigned_id")
            );
            events_insert(
                state,
                "missing",
                &pci,
                &row_str(&r, "assigned_type"),
                &row_str(&r, "assigned_id"),
                "设备从系统掉线",
            )
            .await;
            raise_gpu_missing_alert(state, &pci, &desc).await;
        } else if present.contains(&pci) && status == "missing" {
            let _ = sqlx::query(
                "UPDATE gpu_assignments SET status = 'active', updated_at = ? WHERE id = ?",
            )
            .bind(&now)
            .bind(row_str(&r, "id"))
            .execute(&state.pool)
            .await;
            events_insert(
                state,
                "recover",
                &pci,
                &row_str(&r, "assigned_type"),
                &row_str(&r, "assigned_id"),
                "设备重新上线",
            )
            .await;
        }
    }
    devices
}

async fn reconcile_missing_pool(pool: &sqlx::SqlitePool) -> Vec<Value> {
    let devices = scan_devices();
    let present: std::collections::HashSet<String> = devices
        .iter()
        .filter_map(|d| d["pci_address"].as_str().map(|s| s.to_string()))
        .collect();
    let rows = sqlx::query(
        "SELECT id, pci_address, status FROM gpu_assignments WHERE status IN ('active','missing')",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let now = iso_now();
    for r in rows {
        let pci = row_str(&r, "pci_address");
        let status = row_str(&r, "status");
        if !present.contains(&pci) && status == "active" {
            let _ = sqlx::query(
                "UPDATE gpu_assignments SET status = 'missing', updated_at = ? WHERE id = ?",
            )
            .bind(&now)
            .bind(row_str(&r, "id"))
            .execute(pool)
            .await;
        } else if present.contains(&pci) && status == "missing" {
            let _ = sqlx::query(
                "UPDATE gpu_assignments SET status = 'active', updated_at = ? WHERE id = ?",
            )
            .bind(&now)
            .bind(row_str(&r, "id"))
            .execute(pool)
            .await;
        }
    }
    devices
}

fn default_policy() -> Value {
    json!({"auto_select": true, "cpu_fallback": true, "cpu_concurrency": 2, "media_gpu": ""})
}
pub async fn load_policy_pool(pool: &sqlx::SqlitePool) -> Value {
    let raw = get_setting(pool, "gpu.transcode_policy")
        .await
        .unwrap_or_else(default_policy);
    let mut v = default_policy();
    if let (Some(dst), Some(src)) = (v.as_object_mut(), raw.as_object()) {
        for (k, val) in src {
            dst.insert(k.clone(), val.clone());
        }
    }
    v
}
pub async fn load_policy(state: &AppState) -> Value {
    let raw = get_setting(&state.pool, "gpu.transcode_policy")
        .await
        .unwrap_or_else(default_policy);
    let mut v = default_policy();
    if let (Some(dst), Some(src)) = (v.as_object_mut(), raw.as_object()) {
        for (k, val) in src {
            dst.insert(k.clone(), val.clone());
        }
    }
    v
}

async fn enrich(state: &AppState, devices: Vec<Value>) -> (Vec<Value>, Vec<Value>) {
    let rows = sqlx::query("SELECT id, pci_address, assigned_type, assigned_id, mode, status, detail, started_at, created_at, updated_at FROM gpu_assignments ORDER BY created_at DESC").fetch_all(&state.pool).await.unwrap_or_default();
    let mut assignments = Vec::new();
    for r in rows {
        let at = row_str(&r, "assigned_type");
        let aid = row_str(&r, "assigned_id");
        let name: Option<String> = match at.as_str() {
            "vm" => sqlx::query_scalar("SELECT name FROM vms WHERE id = ?")
                .bind(&aid)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten(),
            "app" => sqlx::query_scalar("SELECT name FROM apps WHERE id = ?")
                .bind(&aid)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten(),
            _ => sqlx::query_scalar("SELECT title FROM media_photos WHERE id = ?")
                .bind(&aid)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten(),
        };
        assignments.push(json!({
            "id": row_str(&r, "id"), "pci_address": row_str(&r, "pci_address"), "assigned_type": at, "assigned_id": aid, "name": name.unwrap_or_else(|| aid.clone()),
            "mode": row_str(&r, "mode"), "status": row_str(&r, "status"), "detail": row_str(&r, "detail"),
            "started_at": row_str(&r, "started_at"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")
        }));
    }
    let mut devices = devices;
    for d in devices.iter_mut() {
        let pci = d["pci_address"].as_str().unwrap_or("").to_string();
        let active: Vec<&Value> = assignments
            .iter()
            .filter(|a| a["pci_address"] == pci.as_str() && a["status"] == "active")
            .collect();
        let primary = active
            .iter()
            .find(|a| a["mode"] == "exclusive")
            .or_else(|| active.first());
        d["occupancy"] = match primary {
            Some(a) => {
                json!({"busy": true, "type": a["assigned_type"], "id": a["assigned_id"], "name": a["name"], "mode": a["mode"], "session_count": active.iter().filter(|x| x["assigned_type"] == "transcode").count() })
            }
            None => json!({"busy": false, "session_count": 0}),
        };
        if let Some(raw) = get_setting(&state.pool, &format!("gpu.selftest.{pci}")).await {
            d["selftest"] = raw;
        }
    }
    (devices, assignments)
}

pub async fn list_accelerators(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let devices = reconcile_missing(&state).await;
    let (devices, assignments) = enrich(&state, devices).await;
    let events = sqlx::query("SELECT id, event_type, pci_address, assigned_type, assigned_id, detail, created_at FROM gpu_events ORDER BY created_at DESC LIMIT 200").fetch_all(&state.pool).await.unwrap_or_default()
        .into_iter().map(|r| json!({"id": row_str(&r,"id"),"event_type": row_str(&r,"event_type"),"pci_address": row_str(&r,"pci_address"),"assigned_type": row_str(&r,"assigned_type"),"assigned_id": row_str(&r,"assigned_id"),"detail": row_str(&r,"detail"),"created_at": row_str(&r,"created_at")})).collect::<Vec<_>>();
    let policy = load_policy(&state).await;
    let iommu_enabled = Path::new("/sys/kernel/iommu_groups")
        .read_dir()
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    let active_transcode: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM gpu_assignments WHERE assigned_type = 'transcode' AND status = 'active'").fetch_one(&state.pool).await.unwrap_or(0);
    Ok(Json(
        json!({"items": devices, "assignments": assignments, "events": events, "policy": policy, "iommu_enabled": iommu_enabled, "vfio_available": Path::new("/sys/bus/pci/drivers/vfio-pci").exists(), "active_hw_sessions": active_transcode, "cpu_active": CPU_ACTIVE.load(Ordering::Relaxed)}),
    ))
}

pub async fn probe_accelerators(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let devices = reconcile_missing(&state).await;
    events_insert(
        &state,
        "probe",
        "",
        "",
        "",
        &format!("枚举到 {} 个加速设备", devices.len()),
    )
    .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "gpu.probe",
        "gpu",
        None,
        json!({"devices": devices.len()}),
    )
    .await;
    let (devices, assignments) = enrich(&state, devices).await;
    Ok(Json(
        json!({"items": devices, "assignments": assignments, "policy": load_policy(&state).await}),
    ))
}

async fn active_exclusive_pool(pool: &sqlx::SqlitePool, pci: &str) -> Option<Value> {
    let rows = sqlx::query("SELECT id, assigned_type, assigned_id, mode, status FROM gpu_assignments WHERE pci_address = ? AND status = 'active'").bind(pci).fetch_all(pool).await.unwrap_or_default();
    rows.into_iter().map(|r| json!({"id": row_str(&r,"id"),"assigned_type": row_str(&r,"assigned_type"),"assigned_id": row_str(&r,"assigned_id"),"mode": row_str(&r,"mode")}))
        .find(|a| a["assigned_type"] == "app" || a["assigned_type"] == "vm" || a["mode"] == "exclusive")
}
async fn active_exclusive(state: &AppState, pci: &str) -> Option<Value> {
    let rows = sqlx::query("SELECT id, assigned_type, assigned_id, mode, status FROM gpu_assignments WHERE pci_address = ? AND status = 'active'").bind(pci).fetch_all(&state.pool).await.unwrap_or_default();
    rows.into_iter().map(|r| json!({"id": row_str(&r,"id"),"assigned_type": row_str(&r,"assigned_type"),"assigned_id": row_str(&r,"assigned_id"),"mode": row_str(&r,"mode")}))
        .find(|a| a["assigned_type"] == "app" || a["assigned_type"] == "vm" || a["mode"] == "exclusive")
}

async fn vm_running(state: &AppState, vm_id: &str, vm_name: &str, trace: &str) -> bool {
    if Path::new("/var/run/libvirt/libvirt-sock").exists() {
        if let Ok(o) = priv_virsh_exec(
        state,
        &[
                "-c".into(),
                "qemu:///system".into(),
                "domstate".into(),
                format!("linas-{vm_name}"),
            ],
        trace,
    )
        .await
        {
            if o.ok && o.stdout.to_lowercase().contains("running") {
                return true;
            }
        }
    }
    let st: Option<String> = sqlx::query_scalar("SELECT state FROM vms WHERE id = ?")
        .bind(vm_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    matches!(st.as_deref(), Some("running"))
}

pub async fn set_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<Value>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let auto_select = body["auto_select"].as_bool().unwrap_or(true);
    let cpu_fallback = body["cpu_fallback"].as_bool().unwrap_or(true);
    let cpu_concurrency = body["cpu_concurrency"].as_i64().unwrap_or(2);
    if !(1..=4).contains(&cpu_concurrency) {
        return Err(ApiError::field(
            trace,
            "cpu_concurrency",
            "CPU 转码并发允许 1–4",
        ));
    }
    let media_gpu = body["media_gpu"].as_str().unwrap_or("").trim().to_string();
    if !media_gpu.is_empty() && media_gpu != "cpu" && media_gpu != "auto" {
        let devices = scan_devices();
        let ok = devices.iter().any(|d| {
            d["pci_address"] == media_gpu.as_str()
                && d["capabilities"]["transcode"].as_bool().unwrap_or(false)
                && d["driver_loaded"].as_bool().unwrap_or(false)
        });
        if !ok {
            return Err(ApiError::field(
                trace,
                "media_gpu",
                "所选设备不存在、驱动异常或不支持视频编解码",
            ));
        }
    }
    let policy = json!({"auto_select": auto_select, "cpu_fallback": cpu_fallback, "cpu_concurrency": cpu_concurrency, "media_gpu": media_gpu});
    put_setting(&state.pool, "gpu.transcode_policy", &policy, &ctx.user.id)
        .await
        .map_err(|_| internal(trace))?;
    events_insert(&state, "policy", &media_gpu, "", "", &format!("转码策略更新：自动选择={auto_select}，无硬件回退={cpu_fallback}，CPU并发={cpu_concurrency}")).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "gpu.policy.update",
        "gpu_policy",
        None,
        policy.clone(),
    )
    .await;
    Ok(Json(json!({"policy": policy})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignAccelReq {
    pub pci_address: String,
    pub target_type: String,
    pub target_id: String,
}

pub async fn assign_accelerator(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<AssignAccelReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let pci = body.pci_address.trim().to_ascii_lowercase();
    if pci.len() > 20
        || !pci
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
    {
        return Err(ApiError::field(trace, "pci_address", "PCI 地址格式不合法"));
    }
    let devices = reconcile_missing(&state).await;
    let Some(dev) = devices.iter().find(|d| d["pci_address"] == pci.as_str()) else {
        return Err(ApiError::field(
            trace,
            "pci_address",
            "加速设备不存在或已掉线",
        ));
    };
    if let Some(occ) = active_exclusive(&state, &pci).await {
        return Err(conflict_gpu(
            trace,
            "LINAS-GPU-BUSY",
            "设备已被占用",
            format!(
                "{} 已被 {}（{}）占用，请先释放",
                pci,
                occ["assigned_type"].as_str().unwrap_or(""),
                occ["assigned_id"].as_str().unwrap_or("")
            ),
        ));
    }
    let id = new_id();
    let now = iso_now();
    match body.target_type.as_str() {
        "app" => {
            if !dev["capabilities"]["transcode"].as_bool().unwrap_or(false)
                && !dev["capabilities"]["ai"].as_bool().unwrap_or(false)
            {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-GPU-UNSUPPORTED",
                    "设备不支持应用加速",
                    "该设备未通过认证或驱动未加载，仅可直通给虚拟机",
                ));
            }
            let row = sqlx::query("SELECT name, manifest_json FROM apps WHERE id = ?")
                .bind(&body.target_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|_| internal(trace))?
                .ok_or_else(|| nf(trace, "应用"))?;
            let manifest: Value =
                serde_json::from_str(&row_str(&row, "manifest_json")).unwrap_or_else(|_| json!({}));
            if !manifest["requires_gpu"].as_bool().unwrap_or(false) {
                return Err(conflict_gpu(
                    trace,
                    "LINAS-GPU-NO-DECL",
                    "应用未声明需要 GPU",
                    "请先在应用manifest中声明 requires_gpu=true，再分配加速设备",
                ));
            }
            let existing: Option<String> = sqlx::query_scalar("SELECT pci_address FROM gpu_assignments WHERE assigned_type = 'app' AND assigned_id = ? AND status = 'active'").bind(&body.target_id).fetch_optional(&state.pool).await.ok().flatten();
            if let Some(old) = existing {
                return Err(conflict_gpu(
                    trace,
                    "LINAS-GPU-BUSY",
                    "应用已绑定 GPU",
                    format!("该应用已绑定 {old}，请先释放"),
                ));
            }
            crate::apps::rebuild_app_with_gpu(&state, &body.target_id, &pci, trace).await?;
            sqlx::query("INSERT INTO gpu_assignments (id, pci_address, assigned_type, assigned_id, mode, status, detail, started_at, created_at, updated_at) VALUES (?, ?, 'app', ?, 'exclusive', 'active', ?, ?, ?, ?)")
                .bind(&id).bind(&pci).bind(&body.target_id).bind("容器设备透传").bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
            events_insert(
                &state,
                "assign",
                &pci,
                "app",
                &body.target_id,
                "分配给应用（独占）",
            )
            .await;
            audit_action(
                &state,
                &headers,
                &ctx,
                "gpu.assign",
                "gpu_assignment",
                Some(&id),
                json!({"pci_address": pci, "target_type": "app", "target_id": body.target_id}),
            )
            .await;
            Ok(Json(
                json!({"assigned": true, "pci_address": pci, "target_type": "app", "target_id": body.target_id, "recreated": true}),
            ))
        }
        "vm" => {
            let vm = sqlx::query("SELECT name, state FROM vms WHERE id = ?")
                .bind(&body.target_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|_| internal(trace))?
                .ok_or_else(|| nf(trace, "虚拟机"))?;
            let vm_name = row_str(&vm, "name");
            if vm_running(&state, &body.target_id, &vm_name, trace).await {
                return Err(conflict_gpu(
                    trace,
                    "LINAS-GPU-BUSY",
                    "虚拟机仍在运行",
                    "请先关闭虚拟机再分配 PCI 直通设备",
                ));
            }
            if read_trim(Path::new(&format!("/sys/bus/pci/devices/{pci}/boot_vga"))) == "1" {
                return Err(ApiError::field(
                    trace,
                    "pci_address",
                    "不能直通当前主显示 GPU，否则主机控制台将丢失输出",
                ));
            }
            if dev["iommu_group"].is_null() {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-GPU-IOMMU",
                    "IOMMU 组不可隔离",
                    "该设备没有独立 IOMMU 组，无法安全直通",
                ));
            }
            if !Path::new("/sys/bus/pci/drivers/vfio-pci").exists() {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-GPU-VFIO",
                    "VFIO 驱动不可用",
                    "系统未加载 vfio-pci 驱动",
                ));
            }
            // 同 IOMMU 组内其他设备若被占用则拒绝，避免拆分不可隔离组。
            let grp = dev["iommu_group"].as_str().unwrap_or("");
            let siblings = scan_devices();
            for s in &siblings {
                if s["iommu_group"] == dev["iommu_group"] && s["pci_address"] != dev["pci_address"]
                {
                    if active_exclusive(&state, s["pci_address"].as_str().unwrap_or(""))
                        .await
                        .is_some()
                    {
                        return Err(conflict_gpu(
                            trace,
                            "LINAS-GPU-BUSY",
                            "IOMMU 组内有设备被占用",
                            format!("同组设备 {} 正在使用", s["pci_address"]),
                        ));
                    }
                }
            }
            let Some(parts) = parse_pci(&pci) else {
                return Err(ApiError::field(trace, "pci_address", "PCI 地址格式不合法"));
            };
            let (domain, bus, slot, func) = parts;
            let xml = format!(
                "<hostdev mode='subsystem' type='pci' managed='yes'>\n  <source>\n    <address domain='0x{domain}' bus='0x{bus}' slot='0x{slot}' function='0x{func}'/>\n  </source>\n</hostdev>\n"
            );
            let xml_path = format!("/run/linas/gpu-{}-{bus}{slot}.xml", body.target_id);
            priv_write_file(&state, &xml_path, &xml, 0o600, trace).await?;
            let mut args = vec![
                "-c".to_string(),
                "qemu:///system".to_string(),
                "attach-device".to_string(),
                format!("linas-{vm_name}"),
                xml_path.clone(),
                "--config".into(),
            ];
            let out = priv_virsh_exec(
        &state,
        &args,
        trace,
    ).await?;
            let _ = tokio::fs::remove_file(&xml_path).await;
            if !out.ok {
                return Err(bad_cmd_error(trace, "为虚拟机附加 GPU", &out));
            }
            args.clear();
            // 绑定 VFIO：记录原驱动用于释放时恢复。
            let old_driver = dev["driver"].as_str().unwrap_or("").to_string();
            let _ = priv_write_file(
                &state,
                &format!("/sys/bus/pci/devices/{pci}/driver_override"),
                &format!("{pci}\n"),
                0o644,
                trace,
            )
            .await;
            if !old_driver.is_empty() {
                let _ = priv_write_file(
                    &state,
                    &format!("/sys/bus/pci/devices/{pci}/driver/unbind"),
                    &format!("{pci}\n"),
                    0o644,
                    trace,
                )
                .await;
            }
            let bind = priv_write_file(
                &state,
                &format!("/sys/bus/pci/drivers/vfio-pci/bind"),
                &format!("{pci}\n"),
                0o644,
                trace,
            )
            .await;
            if let Err(e) = bind {
                // VFIO 绑定失败回滚：先把刚附加的 hostdev 从虚拟机配置中移除，再解除 driver_override 并尝试恢复原驱动。
                let rollback_xml = format!("/run/linas/gpu-rollback-{id}.xml");
                let _ =
                    priv_write_file(&state, &rollback_xml, &detach_xml(&pci), 0o600, trace).await;
                let _ = priv_virsh_exec(
        &state,
        &[
                        "-c".into(),
                        "qemu:///system".into(),
                        "detach-device".into(),
                        format!("linas-{vm_name}"),
                        rollback_xml.clone(),
                        "--config".into(),
                    ],
        trace,
    )
                .await;
                let _ = tokio::fs::remove_file(&rollback_xml).await;
                let _ = priv_write_file(
                    &state,
                    &format!("/sys/bus/pci/devices/{pci}/driver_override"),
                    "\n",
                    0o644,
                    trace,
                )
                .await;
                if !old_driver.is_empty() {
                    let _ = priv_write_file(
                        &state,
                        &format!("/sys/bus/pci/devices/{pci}/driver/unbind"),
                        &format!("{pci}\n"),
                        0o644,
                        trace,
                    )
                    .await;
                    let _ = priv_write_file(
                        &state,
                        &format!("/sys/bus/pci/drivers/{old_driver}/bind"),
                        &format!("{pci}\n"),
                        0o644,
                        trace,
                    )
                    .await;
                }
                return Err(e);
            }
            sqlx::query("INSERT INTO gpu_assignments (id, pci_address, assigned_type, assigned_id, mode, status, detail, started_at, created_at, updated_at) VALUES (?, ?, 'vm', ?, 'exclusive', 'active', ?, ?, ?, ?)")
                .bind(&id).bind(&pci).bind(&body.target_id).bind(json!({"old_driver": old_driver, "iommu_group": grp}).to_string()).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
            events_insert(
                &state,
                "assign",
                &pci,
                "vm",
                &body.target_id,
                "PCI 直通给虚拟机（独占，绑定 VFIO）",
            )
            .await;
            audit_action(
                &state,
                &headers,
                &ctx,
                "gpu.assign",
                "gpu_assignment",
                Some(&id),
                json!({"pci_address": pci, "target_type": "vm", "target_id": body.target_id}),
            )
            .await;
            Ok(Json(
                json!({"assigned": true, "pci_address": pci, "target_type": "vm", "target_id": body.target_id, "replug_required": true}),
            ))
        }
        _ => Err(ApiError::field(
            trace,
            "target_type",
            "target_type 允许 app 或 vm",
        )),
    }
}

fn parse_pci(pci: &str) -> Option<(String, String, String, String)> {
    let (domain, rest) = pci.split_once(':')?;
    let (bus, rest) = rest.split_once(':')?;
    let (slot, func) = rest.split_once('.')?;
    if domain.len() != 4 || bus.len() != 2 || slot.len() != 2 || func.len() != 1 {
        return None;
    }
    Some((
        domain.to_string(),
        bus.to_string(),
        slot.to_string(),
        func.to_string(),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAccelReq {
    pub assignment_id: String,
}

pub async fn release_accelerator(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ReleaseAccelReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let row = sqlx::query("SELECT id, pci_address, assigned_type, assigned_id, detail FROM gpu_assignments WHERE id = ?").bind(&body.assignment_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "设备租约"))?;
    let pci = row_str(&row, "pci_address");
    let at = row_str(&row, "assigned_type");
    let aid = row_str(&row, "assigned_id");
    match at.as_str() {
        "vm" => {
            let vm: Option<(String, String)> =
                sqlx::query("SELECT name, state FROM vms WHERE id = ?")
                    .bind(&aid)
                    .fetch_optional(&state.pool)
                    .await
                    .ok()
                    .flatten()
                    .map(|r| (row_str(&r, "name"), row_str(&r, "state")));
            if let Some((name, _)) = &vm {
                if vm_running(&state, &aid, name, trace).await {
                    return Err(conflict_gpu(
                        trace,
                        "LINAS-GPU-BUSY",
                        "负载仍在运行",
                        format!("虚拟机 {name} 正在运行，请先关闭"),
                    ));
                }
            }
            if let Some((name, _)) = vm {
                let detail: Value =
                    serde_json::from_str(&row_str(&row, "detail")).unwrap_or_else(|_| json!({}));
                let old_driver = detail["old_driver"].as_str().unwrap_or("");
                let _ = priv_write_file(
                    &state,
                    &format!("/run/linas/gpu-release-{}.xml", row_str(&row, "id")),
                    &detach_xml(&pci),
                    0o600,
                    trace,
                )
                .await;
                let _ = priv_virsh_exec(
        &state,
        &[
                        "-c".into(),
                        "qemu:///system".into(),
                        "detach-device".into(),
                        format!("linas-{name}"),
                        format!("/run/linas/gpu-release-{}.xml", row_str(&row, "id")),
                        "--config".into(),
                    ],
        trace,
    )
                .await;
                let _ = tokio::fs::remove_file(format!(
                    "/run/linas/gpu-release-{}.xml",
                    row_str(&row, "id")
                ))
                .await;
                let _ = priv_write_file(
                    &state,
                    &format!("/sys/bus/pci/devices/{pci}/driver_override"),
                    "\n",
                    0o644,
                    trace,
                )
                .await;
                if !old_driver.is_empty()
                    && Path::new(&format!("/sys/bus/pci/drivers/{old_driver}/bind")).exists()
                {
                    let _ = priv_write_file(
                        &state,
                        &format!("/sys/bus/pci/drivers/{old_driver}/bind"),
                        &format!("{pci}\n"),
                        0o644,
                        trace,
                    )
                    .await;
                }
            }
        }
        "app" => {
            let name = format!("linas-app-{aid}");
            let running: bool = priv_docker_exec(
        &state,
        &[
                    "inspect".into(),
                    "--format".into(),
                    "{{.State.Running}}".into(),
                    name.clone(),
                ],
        None,
        trace,
    )
            .await
            .ok()
            .map(|o| o.ok && o.stdout.trim() == "true")
            .unwrap_or(false);
            if running {
                return Err(conflict_gpu(
                    trace,
                    "LINAS-GPU-BUSY",
                    "负载仍在运行",
                    "应用容器仍在运行，请先停止应用再释放 GPU",
                ));
            }
            crate::apps::rebuild_app_with_gpu(&state, &aid, "", trace).await?;
        }
        "transcode" => {
            return Err(conflict_gpu(
                trace,
                "LINAS-GPU-BUSY",
                "转码会话由媒体服务管理",
                "转码共享租约随播放会话自动释放",
            ));
        }
        _ => {}
    }
    sqlx::query("DELETE FROM gpu_assignments WHERE id = ?")
        .bind(&body.assignment_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    events_insert(&state, "release", &pci, &at, &aid, "释放设备").await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "gpu.release",
        "gpu_assignment",
        Some(&body.assignment_id),
        json!({"pci_address": pci, "target_type": at, "target_id": aid}),
    )
    .await;
    Ok(Json(json!({"released": true, "pci_address": pci})))
}

fn detach_xml(pci: &str) -> String {
    let (d, b, s, f) = parse_pci(pci).unwrap_or_default();
    format!(
        "<hostdev mode='subsystem' type='pci' managed='yes'>\n  <source>\n    <address domain='0x{d}' bus='0x{b}' slot='0x{s}' function='0x{f}'/>\n  </source>\n</hostdev>\n"
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelftestReq {
    pub pci_address: String,
}

pub async fn selftest_accelerator(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SelftestReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let pci = body.pci_address.trim().to_ascii_lowercase();
    if let Some(occ) = active_exclusive(&state, &pci).await {
        return Err(conflict_gpu(
            trace,
            "LINAS-GPU-BUSY",
            "设备正在被占用",
            format!(
                "{} 正被 {} 使用，自检需在空闲状态运行",
                pci,
                occ["assigned_type"].as_str().unwrap_or("")
            ),
        ));
    }
    let devices = scan_devices();
    let Some(dev) = devices.iter().find(|d| d["pci_address"] == pci.as_str()) else {
        return Err(ApiError::field(trace, "pci_address", "加速设备不存在"));
    };
    let vendor = dev["vendor_id"].as_str().unwrap_or("");
    let driver = dev["driver"].as_str().unwrap_or("");
    let render = dev["render_node"].as_str().unwrap_or("");
    let started = Instant::now();
    let mut ok = true;
    let mut detail = String::new();
    if dev["capabilities"]["transcode"].as_bool().unwrap_or(false) {
        let ff = if vendor == "0x10de" {
            vec![
                "-hide_banner".into(),
                "-loglevel".into(),
                "error".into(),
                "-f".into(),
                "lavfi".into(),
                "-i".into(),
                "testsrc=size=128x128:rate=10".into(),
                "-t".into(),
                "1".into(),
                "-c:v".into(),
                "h264_nvenc".into(),
                "-f".into(),
                "null".into(),
                "-".into(),
            ]
        } else if !render.is_empty() {
            vec![
                "-hide_banner".into(),
                "-loglevel".into(),
                "error".into(),
                "-vaapi_device".into(),
                render.to_string(),
                "-f".into(),
                "lavfi".into(),
                "-i".into(),
                "testsrc=size=128x128:rate=10".into(),
                "-vf".into(),
                "format=nv12,hwupload".into(),
                "-t".into(),
                "1".into(),
                "-c:v".into(),
                "h264_vaapi".into(),
                "-f".into(),
                "null".into(),
                "-".into(),
            ]
        } else {
            vec![]
        };
        if ff.is_empty() {
            ok = false;
            detail = "缺少编码设备节点".into();
        } else {
            match tokio::time::timeout(
                Duration::from_secs(8),
                priv_exec(&state, "ffmpeg", &ff, None, trace),
            )
            .await
            {
                Ok(Ok(o)) if o.ok => {
                    detail = format!(
                        "编码自检通过（{}，1 秒 128×128 测试流，不写用户数据）",
                        if vendor == "0x10de" { "NVENC" } else { "VAAPI" }
                    );
                }
                Ok(Ok(o)) => {
                    ok = false;
                    detail = format!(
                        "编码自检失败：{}",
                        o.stderr
                            .lines()
                            .rev()
                            .take(2)
                            .collect::<Vec<_>>()
                            .join(" ")
                            .chars()
                            .take(300)
                            .collect::<String>()
                    );
                }
                Ok(Err(e)) => {
                    ok = false;
                    detail = format!("无法调用 ffmpeg 自检：{}", e.detail);
                }
                Err(_) => {
                    ok = false;
                    detail = "编码自检超时（超过 8 秒）".into();
                }
            }
        }
    } else if dev["driver_loaded"].as_bool().unwrap_or(false) {
        detail = format!(
            "仅直通设备：驱动 {} 状态正常，未执行编码测试",
            if driver.is_empty() { "未知" } else { driver }
        );
    } else {
        ok = false;
        detail = "驱动未加载，无法自检".into();
    }
    let duration_ms = started.elapsed().as_millis() as i64;
    let result = json!({"ok": ok, "detail": detail, "duration_ms": duration_ms, "at": iso_now()});
    let _ = put_setting(
        &state.pool,
        &format!("gpu.selftest.{pci}"),
        &result,
        &ctx.user.id,
    )
    .await;
    events_insert(&state, "self_test", &pci, "", "", &detail).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "gpu.selftest",
        "gpu",
        Some(&pci),
        result.clone(),
    )
    .await;
    if !ok {
        crate::ops_ext::notify_event_categorized(
            &state,
            "warning",
            "system",
            None,
            Some("gpu"),
            Some(&pci),
            &format!("GPU {pci} 自检未通过"),
            &detail,
        )
        .await;
    }
    Ok(Json(json!({"pci_address": pci, "result": result})))
}

// ---------------- 媒体转码租约 ----------------

static CPU_ACTIVE: AtomicUsize = AtomicUsize::new(0);

pub struct TranscodeLease {
    pub lease_id: Option<String>,
    pub pci: String,
    pub hw: Option<HwKind>,
    pub cpu_slot: bool,
}
pub enum HwKind {
    Nvenc,
    Vaapi { node: String },
}

impl TranscodeLease {
    pub fn is_hw(&self) -> bool {
        self.hw.is_some()
    }
}
fn free_cpu_slot() -> bool {
    loop {
        let cur = CPU_ACTIVE.load(Ordering::SeqCst);
        if cur >= 4 {
            return false;
        }
        if CPU_ACTIVE
            .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

/// 媒体 HLS 会话启动时申请租约：优先按策略选择空闲硬件（会话级共享），否则按 CPU 并发/回退策略处理。
pub async fn acquire_transcode_lease(
    pool: &sqlx::SqlitePool,
    media_id: &str,
) -> Result<TranscodeLease, (StatusCode, &'static str, &'static str, String)> {
    let policy = load_policy_pool(pool).await;
    let auto = policy["auto_select"].as_bool().unwrap_or(true);
    let fallback = policy["cpu_fallback"].as_bool().unwrap_or(true);
    let cpu_limit = policy["cpu_concurrency"].as_i64().unwrap_or(2).clamp(1, 4) as usize;
    let preferred = policy["media_gpu"].as_str().unwrap_or("");
    let devices = reconcile_missing_pool(pool).await;
    let mut candidates: Vec<&Value> = Vec::new();
    if preferred != "cpu" {
        for d in devices.iter() {
            if !d["capabilities"]["transcode"].as_bool().unwrap_or(false) {
                continue;
            }
            if !d["driver_loaded"].as_bool().unwrap_or(false) {
                continue;
            }
            let pci = d["pci_address"].as_str().unwrap_or("");
            if active_exclusive_pool(pool, pci).await.is_some() {
                continue;
            }
            if preferred.is_empty() || preferred == "auto" {
                if auto {
                    candidates.push(d);
                }
            } else if preferred == pci {
                candidates.push(d);
            }
        }
    }
    if let Some(dev) = candidates.first() {
        let pci = dev["pci_address"].as_str().unwrap_or("").to_string();
        let vendor = dev["vendor_id"].as_str().unwrap_or("");
        let hw = if vendor == "0x10de" && Path::new("/dev/nvidia0").exists() {
            Some(HwKind::Nvenc)
        } else {
            dev["render_node"].as_str().map(|n| HwKind::Vaapi {
                node: n.to_string(),
            })
        };
        if let Some(kind) = hw {
            let id = new_id();
            let now = iso_now();
            let detail = match &kind {
                HwKind::Nvenc => "NVENC",
                HwKind::Vaapi { .. } => "VAAPI",
            };
            let _ = sqlx::query("INSERT INTO gpu_assignments (id, pci_address, assigned_type, assigned_id, mode, status, detail, started_at, created_at, updated_at) VALUES (?, ?, 'transcode', ?, 'session', 'active', ?, ?, ?, ?)")
                .bind(&id).bind(&pci).bind(media_id).bind(detail).bind(&now).bind(&now).bind(&now).execute(pool).await;
            events_insert_pool(
                pool,
                "assign",
                &pci,
                "transcode",
                media_id,
                &format!("转码会话共享租约（{detail}）"),
            )
            .await;
            return Ok(TranscodeLease {
                lease_id: Some(id),
                pci,
                hw: Some(kind),
                cpu_slot: false,
            });
        }
    }
    if !fallback {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "LINAS-MEDIA-002",
            "无可用转码资源",
            "没有空闲硬件加速器且未开启 CPU 回退，请稍后重试".into(),
        ));
    }
    // CPU 槽位并发：基于当前媒体会话，全局不超过策略并发；先检查原子计数。
    let mut acquired = false;
    loop {
        let cur = CPU_ACTIVE.load(Ordering::SeqCst);
        if cur >= cpu_limit {
            break;
        }
        if CPU_ACTIVE
            .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            acquired = true;
            break;
        }
    }
    if !acquired {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "LINAS-MEDIA-002",
            "转码并发已满",
            format!(
                "没有空闲硬件加速器，CPU 转码并发已达上限 {cpu_limit} 路，请关闭其他播放后重试"
            ),
        ));
    }
    Ok(TranscodeLease {
        lease_id: None,
        pci: String::new(),
        hw: None,
        cpu_slot: true,
    })
}

/// 仅申请 CPU 转码槽位（硬件编码失败后的回退路径，仍遵守并发与回退开关）。
pub async fn acquire_cpu_lease(
    pool: &sqlx::SqlitePool,
    _media_id: &str,
) -> Result<TranscodeLease, (StatusCode, &'static str, &'static str, String)> {
    let policy = load_policy_pool(pool).await;
    if !policy["cpu_fallback"].as_bool().unwrap_or(true) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "LINAS-MEDIA-002",
            "未开启 CPU 回退",
            "硬件转码失败且策略禁止回退 CPU".into(),
        ));
    }
    let cpu_limit = policy["cpu_concurrency"].as_i64().unwrap_or(2).clamp(1, 4) as usize;
    let mut acquired = false;
    loop {
        let cur = CPU_ACTIVE.load(Ordering::SeqCst);
        if cur >= cpu_limit {
            break;
        }
        if CPU_ACTIVE
            .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            acquired = true;
            break;
        }
    }
    if !acquired {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "LINAS-MEDIA-002",
            "转码并发已满",
            format!("CPU 转码并发已达上限 {cpu_limit} 路"),
        ));
    }
    Ok(TranscodeLease {
        lease_id: None,
        pci: String::new(),
        hw: None,
        cpu_slot: true,
    })
}

pub async fn release_transcode_lease(pool: &sqlx::SqlitePool, lease: &TranscodeLease) {
    if lease.cpu_slot {
        let _ = CPU_ACTIVE.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            Some(v.saturating_sub(1))
        });
    }
    if let Some(id) = &lease.lease_id {
        let pci: Option<String> =
            sqlx::query_scalar("SELECT pci_address FROM gpu_assignments WHERE id = ?")
                .bind(id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        let _ = sqlx::query("DELETE FROM gpu_assignments WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await;
        events_insert_pool(
            pool,
            "release",
            pci.as_deref().unwrap_or(""),
            "transcode",
            "",
            "转码会话结束，释放共享租约",
        )
        .await;
    }
}

pub async fn gpu_tick(state: &AppState) {
    let _ = reconcile_missing(state).await;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppManifestReq {
    #[serde(default)]
    pub requires_gpu: bool,
    #[serde(default)]
    pub description: Option<String>,
}

/// 应用 manifest 的加速声明（A-56 分配前置条件）。仅保存声明，不改变已运行容器。
pub async fn set_app_manifest(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AppManifestReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let exists: Option<String> = sqlx::query_scalar("SELECT manifest_json FROM apps WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let Some(existing_raw) = exists else {
        return Err(nf(trace, "应用"));
    };
    let mut manifest: Value = serde_json::from_str(&existing_raw).unwrap_or_else(|_| json!({}));
    if !manifest.is_object() {
        manifest = json!({});
    }
    manifest["requires_gpu"] = json!(body.requires_gpu);
    if let Some(desc) = &body.description {
        manifest["description"] = json!(desc);
    } else if manifest.get("description").is_none() {
        manifest["description"] = json!("");
    }
    sqlx::query("UPDATE apps SET manifest_json = ?, updated_at = ? WHERE id = ?")
        .bind(manifest.to_string())
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.manifest.update",
        "app",
        Some(&id),
        manifest.clone(),
    )
    .await;
    Ok(Json(json!({"id": id, "manifest": manifest})))
}
