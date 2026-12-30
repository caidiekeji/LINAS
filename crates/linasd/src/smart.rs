use std::{
    sync::atomic::{AtomicI64, Ordering},
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    auth::AuthContext,
    error::{ApiError, ApiResult},
    nas_common::{audit_action, iso_now, priv_exec, priv_write_file, require_cap, row_str},
    request_id::RequestId,
};

const SMART_INTERVAL_SECS: i64 = 300;
const SMART_TIMEOUT_SECS: u64 = 15;
/// smartctl `-n standby,STATUS` 自定义退出码：避开 bit1(2, 打开失败/低功耗复用) 与 bit3(8, DISK FAILING)。
const SMART_STANDBY_EXIT: i32 = 20;
const SMARTD_CONF: &str =
    "# Managed by LINAS. Standby-aware SMART monitoring.\nDEVICESCAN -a -n standby,q\n";
static LAST_TICK: AtomicI64 = AtomicI64::new(0);

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}

fn attr_number(attrs: &[Value], id: &str) -> Option<i64> {
    let attr = attrs
        .iter()
        .find(|a| a["id"].as_u64() == id.parse::<u64>().ok())?;
    let raw = &attr["raw"];
    raw["value"]
        .as_i64()
        .or_else(|| {
            raw["value"]
                .as_str()
                .and_then(|s| s.trim().parse::<i64>().ok())
        })
        .or_else(|| {
            raw["string"].as_str().and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<i64>().ok())
            })
        })
}

fn int_field(value: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|k| {
        value.get(*k).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
    })
}

/// 将 smartctl --json 输出收敛成稳定的白名单结构，并给出 passed/failed/unknown 三态。
/// smartctl 的退出码位掩码在不同版本差异很大，不能直接作为健康状态。
pub fn normalize_smart(device: &str, raw: &Value, stderr: &str) -> Value {
    let mut model = raw["model_name"].as_str().unwrap_or("").to_string();
    let mut serial = raw["serial_number"].as_str().unwrap_or("").to_string();
    let mut kind = if raw["nvme_smart_health_information_log"].is_object() {
        "nvme"
    } else {
        ""
    }
    .to_string();
    let mut temperature_c = None;
    let mut power_on_hours = None;
    let mut reallocated_sectors = None;
    let mut pending_sectors = None;
    let mut media_errors = None;
    let mut critical_warning = None;
    let mut percentage_used = None;
    let mut message = String::new();

    if let Some(log) = raw.get("nvme_smart_health_information_log") {
        kind = "nvme".into();
        temperature_c = int_field(log, &["temperature"]);
        power_on_hours = int_field(log, &["power_on_hours"]);
        media_errors = int_field(log, &["media_errors"]);
        critical_warning = int_field(log, &["critical_warning"]);
        percentage_used = int_field(log, &["percentage_used"]);
    }
    if let Some(attrs) = raw["ata_smart_attributes"]["table"].as_array() {
        if kind.is_empty() {
            kind = "sata".into();
        }
        reallocated_sectors = attr_number(attrs, "5");
        pending_sectors = attr_number(attrs, "197");
        power_on_hours = power_on_hours.or_else(|| attr_number(attrs, "9"));
        if temperature_c.is_none() {
            let t = attr_number(attrs, "194").or_else(|| attr_number(attrs, "190"));
            if let Some(v) = t {
                temperature_c = Some(if v >= 1000 { v / 1000 } else { v });
            }
        }
    }
    if model.is_empty() {
        model = raw["scsi_model_name"].as_str().unwrap_or("").to_string();
    }
    if serial.is_empty() {
        serial = raw["scsi_serial_number"].as_str().unwrap_or("").to_string();
    }
    if let Some(t) = raw["temperature"]["current"].as_i64() {
        temperature_c = Some(t);
    }

    let passed = raw["smart_status"]["passed"].as_bool();
    let (state, default_message) = match passed {
        Some(true) => ("passed", String::new()),
        Some(false) => ("failed", "SMART 健康自检失败".to_string()),
        None => {
            let msg = raw["smartctl"]["messages"]
                .as_array()
                .and_then(|arr| {
                    arr.iter()
                        .find_map(|m| m["string"].as_str().map(str::to_string))
                })
                .or_else(|| {
                    raw["nvme_smart_health_information_log"]["critical_warning"]
                        .as_i64()
                        .filter(|v| *v != 0)
                        .map(|_| "NVMe 报告 critical_warning".to_string())
                })
                .unwrap_or_else(|| "设备不支持 SMART 或缺少读取权限".to_string());
            ("unknown", msg)
        }
    };
    if !stderr.trim().is_empty() && message.is_empty() {
        message = stderr.trim().chars().take(240).collect();
    }
    if message.is_empty() {
        message = default_message;
    }
    if state == "unknown" && kind.is_empty() {
        kind = "unknown".into();
    }
    let _ = &mut message;

    json!({
        "device": device, "state": state, "model": model, "serial": serial, "kind": kind,
        "temperature_c": temperature_c, "power_on_hours": power_on_hours,
        "reallocated_sectors": reallocated_sectors, "pending_sectors": pending_sectors,
        "media_errors": media_errors, "critical_warning": critical_warning, "percentage_used": percentage_used,
        "message": message, "checked_at": iso_now(),
    })
}

/// 退出码精确等于自定义值才是待机跳过，不能按位与，否则会与 SMART 失败位混淆。
fn is_smartctl_standby(status: Option<i32>) -> bool {
    status == Some(SMART_STANDBY_EXIT)
}

async fn read_and_store(state: &AppState, device: &str, trace: &str, non_waking: bool) -> Value {
    let mut args = Vec::new();
    if non_waking {
        args.push(format!("-n standby,{SMART_STANDBY_EXIT}"));
    }
    args.extend([
        "-H".to_string(),
        "-A".into(),
        "-j".into(),
        device.to_string(),
    ]);
    let call = priv_exec(state, "smartctl", &args, None, trace);
    let outcome = tokio::time::timeout(Duration::from_secs(SMART_TIMEOUT_SECS), call).await;
    if non_waking {
        if let Ok(Ok(out)) = &outcome {
            if is_smartctl_standby(out.status) {
                // 休眠盘跳过时不覆盖 disk_health 快照、不触发 unknown 告警，仅返回待机标记。
                return json!({"device": device, "state": "standby", "message": "磁盘处于休眠/待机状态，已跳过唤醒", "checked_at": iso_now()});
            }
        }
    }
    let health = match outcome {
        Ok(Ok(out)) => match serde_json::from_str::<Value>(&out.stdout) {
            Ok(raw) => normalize_smart(device, &raw, &out.stderr),
            Err(_) => {
                json!({"device": device, "state": "unknown", "model": "", "serial": "", "kind": "", "message": "smartctl 输出不是合法 JSON", "checked_at": iso_now()})
            }
        },
        Ok(Err(e)) => {
            json!({"device": device, "state": "unknown", "model": "", "serial": "", "kind": "", "message": format!("smartctl 不可用: {}", e.detail.chars().take(180).collect::<String>()), "checked_at": iso_now()})
        }
        Err(_) => {
            json!({"device": device, "state": "unknown", "model": "", "serial": "", "kind": "", "message": "smartctl 执行超时", "checked_at": iso_now()})
        }
    };
    let now = iso_now();
    let prev_state: Option<String> =
        sqlx::query_scalar("SELECT state FROM disk_health WHERE device = ?")
            .bind(device)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    let _ = sqlx::query(
        "INSERT INTO disk_health (device, state, model, serial, kind, temperature_c, power_on_hours, reallocated_sectors, pending_sectors, media_errors, critical_warning, percentage_used, message, checked_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(device) DO UPDATE SET state = excluded.state, model = excluded.model, serial = excluded.serial, kind = excluded.kind, temperature_c = excluded.temperature_c, power_on_hours = excluded.power_on_hours, reallocated_sectors = excluded.reallocated_sectors, pending_sectors = excluded.pending_sectors, media_errors = excluded.media_errors, critical_warning = excluded.critical_warning, percentage_used = excluded.percentage_used, message = excluded.message, checked_at = excluded.checked_at, updated_at = excluded.updated_at",
    ).bind(device).bind(health["state"].as_str().unwrap_or("unknown"))
        .bind(health["model"].as_str().unwrap_or("")).bind(health["serial"].as_str().unwrap_or("")).bind(health["kind"].as_str().unwrap_or(""))
        .bind(health["temperature_c"].as_i64()).bind(health["power_on_hours"].as_i64())
        .bind(health["reallocated_sectors"].as_i64()).bind(health["pending_sectors"].as_i64())
        .bind(health["media_errors"].as_i64()).bind(health["critical_warning"].as_i64()).bind(health["percentage_used"].as_i64())
        .bind(health["message"].as_str().unwrap_or("")).bind(health["checked_at"].as_str().unwrap_or(&now)).bind(&now).bind(&now)
        .execute(&state.pool).await;
    if health["state"].as_str() == Some("failed") && prev_state.as_deref() != Some("failed") {
        crate::incidents::record_security_event(
            state,
            "storage.smart_failed",
            "critical",
            &format!("磁盘 {device} SMART 健康检查失败"),
            &format!("disk:{device}"),
            health.clone(),
        )
        .await;
    }
    // A-92：DISK_SMART_FAIL 内置强制告警规则（失败触发，恢复后自动解决）。
    crate::monitor::evaluate_threshold(
        state, crate::monitor::RULE_DISK_SMART_FAIL, "storage_disk", device,
        &format!("磁盘 {device} SMART 健康检查失败：{}", health["message"].as_str().unwrap_or("")),
        health["state"].as_str() == Some("failed"),
        json!({"device": device, "state": health["state"], "model": health["model"], "serial": health["serial"], "message": health["message"]}),
        "critical",
    ).await;
    health
}

pub async fn check_disk(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(dev): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let device = format!("/dev/{dev}");
    if !crate::storage::is_physical_disk(&device) {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "物理磁盘不存在",
        ));
    }
    let health = read_and_store(&state, &device, trace, false).await;
    Ok(Json(
        json!({"device": device, "state": health["state"], "health": health}),
    ))
}

/// 启用并重启独立 smartd 守护：周期性属性/自检监控不依赖 linasd 后台循环存活。
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmartSelftestReq {
    pub kind: String,
}

pub async fn run_smart_selftest(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    AxPath(dev): AxPath<String>,
    Json(body): Json<SmartSelftestReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let kind = match body.kind.as_str() {
        "short" | "long" | "conveyance" | "offline" => body.kind.as_str(),
        _ => {
            return Err(ApiError::field(
                trace,
                "kind",
                "kind 允许 short、long、conveyance、offline",
            ));
        }
    };
    let device = format!("/dev/{dev}");
    if !crate::storage::is_physical_disk(&device) {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "物理磁盘不存在",
        ));
    }
    let out = priv_exec(
        &state,
        "smartctl",
        &["-t".into(), kind.into(), device.clone()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-SMART-SELFTEST",
            "SMART 自检启动失败",
            out.stderr.chars().take(300).collect::<String>(),
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.smart_selftest",
        "disk",
        Some(&device),
        json!({"kind": kind}),
    )
    .await;
    Ok(Json(json!({"device": device, "kind": kind, "started": true})))
}

pub async fn get_smart_selftest(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(dev): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let device = format!("/dev/{dev}");
    if !crate::storage::is_physical_disk(&device) {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "物理磁盘不存在",
        ));
    }
    let out = priv_exec(
        &state,
        "smartctl",
        &["-l".into(), "selftest".into(), "-j".into(), device.clone()],
        None,
        trace,
    )
    .await?;
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
    Ok(Json(json!({"device": device, "selftest": parsed, "ok": out.ok})))
}

/// 将周期自检计划写入 smartd.conf：短自检每周一次、扩展自检每月一次（使用 smartd -s 正则调度，不依赖 linasd 存活）。
pub async fn configure_smart_schedule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let enable_short = body["short_weekly"].as_bool().unwrap_or(true);
    let enable_long = body["long_monthly"].as_bool().unwrap_or(true);
    let mut conf = String::from("# Managed by LINAS. Standby-aware SMART monitoring.\n");
    let mut schedule = String::new();
    if enable_short {
        schedule.push_str(" (S/../.././02|L/../../6/03)");
    }
    if enable_long && !enable_short {
        schedule.push_str(" (L/../../1/04)");
    }
    if schedule.is_empty() {
        conf.push_str("DEVICESCAN -a -n standby,q\n");
    } else {
        conf.push_str(&format!("DEVICESCAN -a -n standby,q -s{schedule}\n"));
    }
    priv_write_file(&state, "/etc/smartd.conf", &conf, 0o644, trace).await?;
    let out = priv_exec(
        &state,
        "systemctl",
        &["restart".into(), "smartmontools.service".into()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(crate::nas_common::bad_cmd_error(trace, "重启 smartd", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.smart_schedule",
        "system_setting",
        Some("smart.schedule"),
        json!({"short_weekly": enable_short, "long_monthly": enable_long}),
    )
    .await;
    Ok(Json(json!({"short_weekly": enable_short, "long_monthly": enable_long, "restarted": true})))
}

pub async fn ensure_smartd_daemon(state: &AppState) -> ApiResult<()> {
    let trace = "smartd-init";
    priv_write_file(state, "/etc/smartd.conf", SMARTD_CONF, 0o644, trace).await?;
    for args in [
        vec!["enable", "--now", "smartmontools.service"],
        vec!["restart", "smartmontools.service"],
    ] {
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let out = priv_exec(state, "systemctl", &argv, None, trace).await?;
        if !out.ok {
            tracing::warn!(stderr = %out.stderr, "failed to enable/restart smartmontools daemon");
            return Err(crate::nas_common::bad_cmd_error(
                trace,
                "启用 smartd 独立监控守护",
                &out,
            ));
        }
    }
    Ok(())
}

pub async fn list_health(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT device, state, model, serial, kind, temperature_c, power_on_hours, reallocated_sectors, pending_sectors, media_errors, critical_warning, percentage_used, message, checked_at FROM disk_health ORDER BY device ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "device": row_str(&r, "device"), "state": row_str(&r, "state"), "model": row_str(&r, "model"), "serial": row_str(&r, "serial"), "kind": row_str(&r, "kind"),
        "temperature_c": r.try_get::<Option<i64>, _>("temperature_c").unwrap_or(None), "power_on_hours": r.try_get::<Option<i64>, _>("power_on_hours").unwrap_or(None),
        "reallocated_sectors": r.try_get::<Option<i64>, _>("reallocated_sectors").unwrap_or(None), "pending_sectors": r.try_get::<Option<i64>, _>("pending_sectors").unwrap_or(None),
        "media_errors": r.try_get::<Option<i64>, _>("media_errors").unwrap_or(None), "critical_warning": r.try_get::<Option<i64>, _>("critical_warning").unwrap_or(None),
        "percentage_used": r.try_get::<Option<i64>, _>("percentage_used").unwrap_or(None), "message": row_str(&r, "message"), "checked_at": row_str(&r, "checked_at"),
    })).collect();
    Ok(Json(
        json!({"items": items, "interval_seconds": SMART_INTERVAL_SECS}),
    ))
}

pub async fn smart_tick(state: &AppState) {
    let now = chrono::Utc::now().timestamp();
    let last = LAST_TICK.load(Ordering::Relaxed);
    if last != 0 && now - last < SMART_INTERVAL_SECS {
        return;
    }
    LAST_TICK.store(now, Ordering::Relaxed);
    for disk in crate::storage::physical_disks() {
        let Some(device) = disk["device"].as_str() else {
            continue;
        };
        let health = read_and_store(state, device, "smart-tick", true).await;
        if health["state"].as_str() == Some("failed") {
            tracing::warn!(device, "SMART health check failed");
        }
    }
}

pub async fn mark_smart_for_audit(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &AuthContext,
    device: &str,
    state_label: &str,
) {
    audit_action(
        state,
        headers,
        ctx,
        "storage.disk.smart_check",
        "disk",
        Some(device),
        json!({"state": state_label}),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ata_failed_whitelists_fields() {
        let raw = json!({
            "model_name": "WD Test", "serial_number": "S1",
            "smart_status": {"passed": false},
            "ata_smart_attributes": {"table": [
                {"id": 5, "raw": {"value": 12}},
                {"id": 197, "raw": {"value": 3}},
                {"id": 9, "raw": {"value": 1234}},
                {"id": 194, "raw": {"value": 41}}
            ]}
        });
        let h = normalize_smart("/dev/sda", &raw, "");
        assert_eq!(h["state"], "failed");
        assert_eq!(h["reallocated_sectors"], 12);
        assert_eq!(h["pending_sectors"], 3);
        assert_eq!(h["power_on_hours"], 1234);
        assert_eq!(h["temperature_c"], 41);
        assert!(h.get("raw").is_none());
    }

    #[test]
    fn nvme_and_unknown_states() {
        let raw = json!({
            "model_name": "NVMe", "smart_status": {"passed": true},
            "nvme_smart_health_information_log": {"temperature": 55, "media_errors": 2, "critical_warning": 0, "percentage_used": 7, "power_on_hours": 99}
        });
        let h = normalize_smart("/dev/nvme0", &raw, "");
        assert_eq!(h["state"], "passed");
        assert_eq!(h["kind"], "nvme");
        assert_eq!(h["media_errors"], 2);
        assert_eq!(h["percentage_used"], 7);
        let unknown = normalize_smart("/dev/sdb", &json!({}), "Permission denied");
        assert_eq!(unknown["state"], "unknown");
        assert_eq!(unknown["message"], "Permission denied");
    }

    #[test]
    fn standby_exit_code_is_not_confused_with_smart_failure_bit() {
        assert!(is_smartctl_standby(Some(20)));
        assert!(!is_smartctl_standby(Some(8))); // bit3 DISK FAILING 绝不能判为待机
        assert!(!is_smartctl_standby(Some(2))); // bit1 打开失败/默认待机码不能判为已确认待机
        assert!(!is_smartctl_standby(Some(0)));
        assert!(!is_smartctl_standby(None));
    }
}
