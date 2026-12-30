use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{audit_action, iso_now, new_id, require_cap, row_opt_str, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}

#[derive(Clone, Debug, Default)]
pub struct Metrics {
    pub cpu_pct: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub uptime_secs: u64,
    pub processes: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub temperature_c: Option<f64>,
}

static PREV_CPU: OnceLock<Mutex<(u64, u64)>> = OnceLock::new();

fn read_cpu() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let line = stat.lines().next().unwrap_or("");
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse().ok())
        .collect();
    let idle = nums.get(3).copied().unwrap_or(0) + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    (total, idle)
}

fn disk_usage(path: &str) -> (u64, u64) {
    let Ok(c_path) = std::ffi::CString::new(path) else {
        return (0, 0);
    };
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return (0, 0);
        }
        let total = stat.f_blocks as u64 * stat.f_frsize as u64;
        let free = stat.f_bavail as u64 * stat.f_frsize as u64;
        (total.saturating_sub(free), total)
    }
}

pub fn sample_metrics() -> Metrics {
    let (total, idle) = read_cpu();
    let prev = PREV_CPU.get_or_init(|| Mutex::new((total, idle)));
    let cpu_pct = if let Ok(mut guard) = prev.lock() {
        let (pt, pi) = *guard;
        *guard = (total, idle);
        if total > pt {
            (1.0 - (idle.saturating_sub(pi)) as f64 / (total - pt) as f64) * 100.0
        } else {
            0.0
        }
    } else {
        0.0
    };
    let loadavg = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let loads: Vec<f64> = loadavg
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect();
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut map = HashMap::new();
    for line in meminfo.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                map.insert(k.to_string(), kb * 1024);
            }
        }
    }
    let mem_total = map.get("MemTotal").copied().unwrap_or(0);
    let mem_avail = map
        .get("MemAvailable")
        .copied()
        .unwrap_or_else(|| map.get("MemFree").copied().unwrap_or(0));
    let swap_total = map.get("SwapTotal").copied().unwrap_or(0);
    let swap_free = map.get("SwapFree").copied().unwrap_or(0);
    let uptime_secs = std::fs::read_to_string("/proc/uptime")
        .unwrap_or_default()
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    let processes = std::fs::read_dir("/proc")
        .map(|d| {
            d.flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .chars()
                        .all(|c| c.is_ascii_digit())
                })
                .count() as u64
        })
        .unwrap_or(0);
    let (mut rx, mut tx) = (0u64, 0u64);
    if let Ok(raw) = std::fs::read_to_string("/proc/net/dev") {
        for line in raw.lines().skip(2) {
            if let Some((name, rest)) = line.split_once(':') {
                if name.trim() == "lo" {
                    continue;
                }
                let cols: Vec<&str> = rest.split_whitespace().collect();
                if cols.len() >= 9 {
                    rx += cols[0].parse::<u64>().unwrap_or(0);
                    tx += cols[8].parse::<u64>().unwrap_or(0);
                }
            }
        }
    }
    let (disk_used, disk_total) = disk_usage("/");
    let mut temperature_c = None;
    if let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            for kind in ["temp1_input", "temp2_input"] {
                if let Ok(raw) = std::fs::read_to_string(entry.path().join(kind)) {
                    if let Ok(milli) = raw.trim().parse::<f64>() {
                        let c = milli / 1000.0;
                        if (0.0..150.0).contains(&c) {
                            temperature_c = Some(temperature_c.map_or(c, |old: f64| old.max(c)));
                        }
                    }
                }
            }
        }
    }
    Metrics {
        cpu_pct,
        load1: loads.first().copied().unwrap_or(0.0),
        load5: loads.get(1).copied().unwrap_or(0.0),
        load15: loads.get(2).copied().unwrap_or(0.0),
        mem_total,
        mem_used: mem_total.saturating_sub(mem_avail),
        swap_total,
        swap_used: swap_total.saturating_sub(swap_free),
        uptime_secs,
        processes,
        net_rx: rx,
        net_tx: tx,
        disk_used,
        disk_total,
        temperature_c,
    }
}

impl Metrics {
    pub fn to_json(&self) -> Value {
        json!({"cpu_pct": (self.cpu_pct * 10.0).round() / 10.0, "load": [self.load1, self.load5, self.load15], "mem_total": self.mem_total, "mem_used": self.mem_used,
            "swap_total": self.swap_total, "swap_used": self.swap_used, "uptime_secs": self.uptime_secs, "processes": self.processes,
            "net_rx": self.net_rx, "net_tx": self.net_tx, "disk_used": self.disk_used, "disk_total": self.disk_total, "temperature_c": self.temperature_c})
    }
}

async fn service_states() -> Vec<Value> {
    let names = [
        "linasd",
        "linasd-priv",
        "nginx",
        "chrony",
        "dbus",
        "smbd",
        "nfs-server",
        "docker",
        "libvirtd",
        "ssh",
        "linas-webdav.service",
        "wg-quick@wg0.service",
    ];
    let names_owned: Vec<&'static str> = names.to_vec();
    tokio::task::spawn_blocking(move || {
        let run = |verb: &str| {
            std::process::Command::new("systemctl")
                .args(std::iter::once(verb).chain(names_owned.iter().copied()))
                .output()
        };
        let active: Vec<String> = run("is-active")
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .collect()
            })
            .unwrap_or_default();
        let enabled: Vec<String> = run("is-enabled")
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .collect()
            })
            .unwrap_or_default();
        names_owned
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let st = active
                    .get(i)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".into());
                let en = enabled.get(i).is_some_and(|s| {
                    matches!(
                        s.as_str(),
                        "enabled" | "enabled-runtime" | "static" | "indirect" | "alias"
                    )
                });
                json!({"name": n, "state": st, "enabled": en})
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

/// 设备信息页所需的真实主机标识：处理器型号、物理核心数、逻辑线程数与设备 ID（/etc/machine-id）。
fn host_facts() -> Value {
    let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut model = String::new();
    let mut logical = 0u32;
    let mut pairs = std::collections::HashSet::new();
    let mut phys = 0u32;
    let mut core = 0u32;
    for line in cpu.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "model name" if model.is_empty() => model = v.trim().to_string(),
            "processor" => {
                logical += 1;
                phys = 0;
                core = 0;
            }
            "physical id" => phys = v.trim().parse().unwrap_or(0),
            "core id" => {
                core = v.trim().parse().unwrap_or(0);
                pairs.insert((phys, core));
            }
            _ => {}
        }
    }
    let physical = if pairs.is_empty() {
        logical
    } else {
        pairs.len() as u32
    };
    let device_id = std::fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/var/lib/dbus/machine-id")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    json!({"cpu_model": model, "cpu_cores": physical, "cpu_threads": logical, "device_id": device_id})
}

pub async fn dashboard_overview(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let metrics = tokio::task::spawn_blocking(sample_metrics)
        .await
        .map_err(|_| internal(trace))?;
    let services = service_states().await;
    let alerts: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM alerts WHERE state = 'active'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let users: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE status = 'active'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let datasets: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM storage_datasets")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let shares: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE enabled = 1")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let apps: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM apps")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let vms: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM vms")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let failed_backups: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM backup_runs WHERE status = 'failed' AND started_at > datetime('now', '-7 days')").fetch_one(&state.pool).await.unwrap_or(0);
    let audit_rows = sqlx::query("SELECT id, ts, actor_type, action, resource_type, resource_id, outcome FROM audit_events ORDER BY rowid DESC LIMIT 10").fetch_all(&state.pool).await.unwrap_or_default();
    let recent_audit: Vec<Value> = audit_rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "ts": row_str(&r, "ts"), "actor_type": row_str(&r, "actor_type"), "action": row_str(&r, "action"), "resource_type": row_str(&r, "resource_type"), "resource_id": row_opt_str(&r, "resource_id"), "outcome": row_str(&r, "outcome")})).collect();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    let hostname = std::fs::read_to_string("/etc/hostname")
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok(Json(
        json!({"metrics": metrics.to_json(), "services": services, "hostname": hostname, "kernel": kernel, "hardware": host_facts(),
        "counts": {"alerts_active": alerts, "users_active": users, "datasets": datasets, "shares_enabled": shares, "apps": apps, "vms": vms, "failed_backups_7d": failed_backups},
        "recent_audit": recent_audit, "generated_at": iso_now()}),
    ))
}

pub async fn metrics_history(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let range = q.get("range").map(String::as_str).unwrap_or("1h");
    let (seconds, bucket_secs) = match range {
        "15m" => (900i64, 30i64),
        "1h" => (3600, 60),
        "6h" => (21600, 300),
        "24h" => (86400, 900),
        "7d" => (604800, 3600),
        _ => {
            return Err(ApiError::field(
                trace,
                "range",
                "range 允许 15m、1h、6h、24h、7d",
            ));
        }
    };
    let since = (chrono::Utc::now() - chrono::Duration::seconds(seconds))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let rows = sqlx::query("SELECT sampled_at, cpu_pct, mem_used, mem_total, load1, net_rx, net_tx, disk_used, disk_total FROM metric_samples WHERE sampled_at >= ? ORDER BY sampled_at ASC")
        .bind(&since).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut buckets: HashMap<i64, Vec<Value>> = HashMap::new();
    for r in rows {
        let ts = chrono::DateTime::parse_from_rfc3339(&row_str(&r, "sampled_at"))
            .ok()
            .map(|d| d.timestamp());
        if let Some(ts) = ts {
            let bucket = ts / bucket_secs * bucket_secs;
            buckets.entry(bucket).or_default().push(json!({"cpu_pct": r.try_get::<f64, _>("cpu_pct").unwrap_or(0.0), "mem_used": r.try_get::<i64, _>("mem_used").unwrap_or(0), "mem_total": r.try_get::<i64, _>("mem_total").unwrap_or(0), "load1": r.try_get::<f64, _>("load1").unwrap_or(0.0), "net_rx": r.try_get::<i64, _>("net_rx").unwrap_or(0), "net_tx": r.try_get::<i64, _>("net_tx").unwrap_or(0), "disk_used": r.try_get::<i64, _>("disk_used").unwrap_or(0), "disk_total": r.try_get::<i64, _>("disk_total").unwrap_or(0)}));
        }
    }
    let mut keys: Vec<i64> = buckets.keys().copied().collect();
    keys.sort();
    let series: Vec<Value> = keys.iter().map(|k| {
        let arr = &buckets[k]; let n = arr.len() as f64;
        let avg = |key: &str| arr.iter().filter_map(|v| v[key].as_f64()).sum::<f64>() / n;
        json!({"ts": chrono::DateTime::from_timestamp(*k, 0).map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)), "cpu_pct": (avg("cpu_pct") * 10.0).round() / 10.0, "mem_pct": if avg("mem_total") > 0.0 { (avg("mem_used") / avg("mem_total") * 1000.0).round() / 10.0 } else { 0.0 }, "disk_pct": if avg("disk_total") > 0.0 { (avg("disk_used") / avg("disk_total") * 1000.0).round() / 10.0 } else { 0.0 }, "load1": (avg("load1") * 100.0).round() / 100.0})
    }).collect();
    let live = tokio::task::spawn_blocking(sample_metrics)
        .await
        .map_err(|_| internal(trace))?
        .to_json();
    Ok(Json(
        json!({"range": range, "series": series, "live": live, "sample_count": buckets.values().map(Vec::len).sum::<usize>()}),
    ))
}

// ---------- Alerts ----------

pub async fn list_alerts(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let state_filter = q.get("state").map(String::as_str);
    let rows = if let Some(s) = state_filter {
        let valid = matches!(s, "active" | "acknowledged" | "resolved");
        if !valid { return Err(ApiError::field(trace, "state", "state 允许 active、acknowledged、resolved")); }
        sqlx::query("SELECT id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, acknowledged_by, resolved_at, created_at FROM alerts WHERE state = ? ORDER BY last_seen_at DESC LIMIT 200").bind(s).fetch_all(&state.pool).await
    } else {
        sqlx::query("SELECT id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, acknowledged_by, resolved_at, created_at FROM alerts ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, last_seen_at DESC LIMIT 200").fetch_all(&state.pool).await
    }.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "rule_id": row_str(&r, "rule_id"), "severity": row_str(&r, "severity"), "state": row_str(&r, "state"), "resource_type": row_str(&r, "resource_type"), "resource_id": row_str(&r, "resource_id"), "summary": row_str(&r, "summary"), "details": serde_json::from_str::<Value>(&row_str(&r, "details")).unwrap_or(Value::Null), "occurrence_count": r.try_get::<i64, _>("occurrence_count").unwrap_or(0), "first_seen_at": row_str(&r, "first_seen_at"), "last_seen_at": row_str(&r, "last_seen_at"), "acknowledged_by": row_opt_str(&r, "acknowledged_by"), "resolved_at": row_opt_str(&r, "resolved_at"), "created_at": row_str(&r, "created_at")})).collect();
    let active: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM alerts WHERE state = 'active'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    Ok(Json(json!({"items": items, "active_count": active})))
}

pub async fn ack_alert(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE alerts SET state = 'acknowledged', acknowledged_by = ?, updated_at = ? WHERE id = ? AND state = 'active'").bind(&ctx.user.id).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::conflict(trace, "告警不存在或状态不允许确认"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "alerts.ack",
        "alert",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"acked": true, "id": id})))
}

pub async fn resolve_alert(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ? WHERE id = ? AND state IN ('active', 'acknowledged')").bind(&now).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::conflict(trace, "告警不存在或已解决"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "alerts.resolve",
        "alert",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"resolved": true, "id": id})))
}

/// 内置告警规则固定 ID（A-92，与迁移 0043 种子一致）。
pub const RULE_MEM_HIGH: &str = "019a0000-0000-7000-8000-000000000101";
pub const RULE_ROOTFS_HIGH: &str = "019a0000-0000-7000-8000-000000000102";
pub const RULE_TEMPERATURE_CRIT: &str = "019a0000-0000-7000-8000-000000000103";
pub const RULE_DISK_SMART_FAIL: &str = "019a0000-0000-7000-8000-000000000104";
pub const RULE_DISK_TEMP_WARN: &str = "019a0000-0000-7000-8000-000000000105";
pub const RULE_DISK_TEMP_CRIT: &str = "019a0000-0000-7000-8000-000000000106";
pub const RULE_SERVICE_DOWN: &str = "019a0000-0000-7000-8000-000000000201";
pub const RULE_POOL_FAULTED: &str = "019a0000-0000-7000-8000-000000000301";
pub const RULE_POOL_USAGE_WARN: &str = "019a0000-0000-7000-8000-000000000302";
pub const RULE_POOL_USAGE_CRIT: &str = "019a0000-0000-7000-8000-000000000303";
pub const RULE_DATASET_QUOTA_WARN: &str = "019a0000-0000-7000-8000-000000000304";
pub const RULE_DATASET_QUOTA_CRIT: &str = "019a0000-0000-7000-8000-000000000305";
pub const RULE_POOL_DEGRADED: &str = "019a0000-0000-7000-8000-000000000306";

/// 读取规则阈值（内置规则阈值可调，A-92）；规则不存在时使用默认值。
pub async fn rule_threshold(state: &AppState, rule_id: &str, default: f64) -> f64 {
    sqlx::query_scalar::<_, f64>("SELECT threshold FROM alert_rules WHERE id = ?")
        .bind(rule_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(default)
}

static CONDITION_SINCE: OnceLock<Mutex<HashMap<(String, String), i64>>> = OnceLock::new();
fn condition_since() -> &'static Mutex<HashMap<(String, String), i64>> {
    CONDITION_SINCE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 评估一条告警条件（内置或自定义规则）。规则行存在时按其 enabled / severity / duration_seconds /
/// muted_until 执行：停用规则自动解决现有告警（linasd 自身检测除外）；muted 只静音通知不改变告警状态；
/// duration_seconds > 0 时需持续满足才触发。
pub async fn evaluate_threshold(
    state: &AppState,
    rule_id: &str,
    resource_type: &str,
    resource_id: &str,
    summary: &str,
    active: bool,
    details: Value,
    severity: &str,
) {
    let now = iso_now();
    let row = sqlx::query(
        "SELECT enabled, duration_seconds, severity, muted_until FROM alert_rules WHERE id = ?",
    )
    .bind(rule_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let (enabled, duration, muted, eff_severity) = match &row {
        Some(r) => {
            let enabled = r.try_get::<i64, _>("enabled").unwrap_or(1) != 0;
            let duration = r.try_get::<i64, _>("duration_seconds").unwrap_or(0);
            let muted = row_opt_str(r, "muted_until")
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                .is_some_and(|d| d.with_timezone(&chrono::Utc) > chrono::Utc::now());
            let sev = row_str(r, "severity");
            (
                enabled,
                duration,
                muted,
                if sev.is_empty() {
                    severity.to_string()
                } else {
                    sev
                },
            )
        }
        None => (true, 0, false, severity.to_string()),
    };
    let key = (
        rule_id.to_string(),
        format!("{resource_type}:{resource_id}"),
    );
    // linasd 自身不可用检测即使规则被停用也保持生效（A-92）。
    let always_on = rule_id == RULE_SERVICE_DOWN && resource_id == "linasd";
    if !enabled && !always_on {
        condition_since().lock().unwrap().remove(&key);
        let _ = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ?, details = json_set(COALESCE(NULLIF(details, ''), '{}'), '$.resolution_note', '规则已停用') WHERE rule_id = ? AND resource_type = ? AND resource_id = ? AND state IN ('active', 'acknowledged')")
            .bind(&now).bind(&now).bind(rule_id).bind(resource_type).bind(resource_id).execute(&state.pool).await;
        return;
    }
    if active {
        if duration > 0 {
            let now_ts = chrono::Utc::now().timestamp();
            let mut map = condition_since().lock().unwrap();
            let since = *map.entry(key.clone()).or_insert(now_ts);
            if now_ts - since < duration {
                return;
            }
        }
        let existing: Option<String> = sqlx::query_scalar("SELECT id FROM alerts WHERE rule_id = ? AND resource_type = ? AND resource_id = ? AND state IN ('active', 'acknowledged') ORDER BY created_at DESC LIMIT 1")
            .bind(rule_id).bind(resource_type).bind(resource_id).fetch_optional(&state.pool).await.ok().flatten();
        if let Some(id) = existing {
            let _ = sqlx::query("UPDATE alerts SET occurrence_count = occurrence_count + 1, last_seen_at = ?, details = ?, updated_at = ? WHERE id = ?").bind(&now).bind(details.to_string()).bind(&now).bind(&id).execute(&state.pool).await;
        } else {
            let inserted = sqlx::query("INSERT INTO alerts (id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, 1, ?, ?, ?, ?)")
                .bind(new_id()).bind(rule_id).bind(&eff_severity).bind(resource_type).bind(resource_id).bind(summary).bind(details.to_string()).bind(&now).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.is_ok();
            if inserted && !muted {
                // 维护窗口内的站内落库与外部渠道静音统一由通知分发器处理（A-93/D-21）。
                crate::ops_ext::notify_event(state, &eff_severity, summary, &details.to_string())
                    .await;
            }
        }
    } else {
        condition_since().lock().unwrap().remove(&key);
        let _ = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ? WHERE rule_id = ? AND resource_type = ? AND resource_id = ? AND state IN ('active', 'acknowledged')")
            .bind(&now).bind(&now).bind(rule_id).bind(resource_type).bind(resource_id).execute(&state.pool).await;
    }
}

const METRICS_BUDGET_BYTES: i64 = 5 * 1024 * 1024 * 1024;

/// A-91：指标库上限 5 GiB；达到上限先清理最旧的原始样本并产生 warning 告警。
async fn enforce_metrics_budget(state: &AppState) {
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(4096);
    let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let total = page_size.max(0).saturating_mul(page_count.max(0));
    if total <= METRICS_BUDGET_BYTES {
        return;
    }
    let raw_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metric_samples")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if raw_count > 0 {
        let chunk = (raw_count / 10).max(10_000).min(raw_count);
        let _ = sqlx::query("DELETE FROM metric_samples WHERE rowid IN (SELECT rowid FROM metric_samples ORDER BY sampled_at ASC LIMIT ?)").bind(chunk).execute(&state.pool).await;
    }
    let _ = sqlx::query("VACUUM").execute(&state.pool).await;
    crate::ops_ext::notify_event(
        state,
        "warning",
        "指标库占用超过 5 GiB 上限，已清理最旧的原始数据",
        &json!({"limit_bytes": METRICS_BUDGET_BYTES, "deleted_raw_samples": raw_count}).to_string(),
    )
    .await;
}

pub const RULE_RAM_ECC_ERROR: &str = "019a0000-0000-7000-8000-0000000001a7";

/// 读取 EDAC/ECC 采集状态并驱动告警：仅当 ue>0 时触发 critical，恢复为 0 后自动解决。
pub async fn evaluate_edac_state(state: &AppState) {
    let path = "/run/linas-edac/state.json";
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let controllers = v["controllers"].as_object().cloned().unwrap_or_default();
    let mut total_ue = 0i64;
    let mut total_ce = 0i64;
    for (name, c) in &controllers {
        let ue = c["ue"].as_i64().unwrap_or(0);
        let ce = c["ce"].as_i64().unwrap_or(0);
        total_ue += ue;
        total_ce += ce;
        evaluate_threshold(
            state,
            RULE_RAM_ECC_ERROR,
            "memory_edac",
            name,
            &format!("内存控制器 {name} 检测到 {ue} 次未纠正 ECC 错误（ce={ce}）"),
            ue > 0,
            json!({"controller": name, "ue": ue, "ce": ce}),
            "critical",
        )
        .await;
    }
}

/// IPMI/BMC 传感器温度采集（无 BMC 或权限不足时静默跳过）；阈值复用 TEMPERATURE_CRIT。
pub async fn evaluate_ipmi_sensors(state: &AppState) {
    let Ok(out) = crate::nas_common::priv_exec(
        state,
        "ipmitool",
        &["sensor".into()],
        None,
        "monitor-ipmi",
    )
    .await
    else {
        return;
    };
    if !out.ok {
        return;
    }
    let limit = rule_threshold(state, RULE_TEMPERATURE_CRIT, 95.0).await;
    let mut worst: Option<(String, f64)> = None;
    for line in out.stdout.lines() {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 4 || cols[2] != "degrees C" {
            continue;
        }
        let Ok(v) = cols[1].parse::<f64>() else {
            continue;
        };
        if worst.as_ref().map(|(_, w)| v > *w).unwrap_or(true) {
            worst = Some((cols[0].to_string(), v));
        }
    }
    if let Some((name, temp)) = worst {
        evaluate_threshold(
            state,
            RULE_TEMPERATURE_CRIT,
            "system",
            &format!("ipmi:{name}"),
            &format!("IPMI 传感器 {name} 温度过高（当前 {temp:.1}°C）"),
            temp >= limit,
            json!({"sensor": name, "celsius": temp, "threshold": limit}),
            "critical",
        )
        .await;
    }
}

pub async fn collect_and_store(state: &AppState) {
    let Ok(m) = tokio::task::spawn_blocking(sample_metrics).await else {
        return;
    };
    let now = iso_now();
    let _ = sqlx::query("INSERT INTO metric_samples (sampled_at, cpu_pct, mem_used, mem_total, load1, net_rx, net_tx, disk_used, disk_total) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&now).bind(m.cpu_pct).bind(m.mem_used as i64).bind(m.mem_total as i64).bind(m.load1).bind(m.net_rx as i64).bind(m.net_tx as i64).bind(m.disk_used as i64).bind(m.disk_total as i64).execute(&state.pool).await;
    let mem_pct = if m.mem_total > 0 {
        m.mem_used as f64 / m.mem_total as f64 * 100.0
    } else {
        0.0
    };
    let disk_pct = if m.disk_total > 0 {
        m.disk_used as f64 / m.disk_total as f64 * 100.0
    } else {
        0.0
    };
    let mem_limit = rule_threshold(state, RULE_MEM_HIGH, 92.0).await;
    let rootfs_limit = rule_threshold(state, RULE_ROOTFS_HIGH, 85.0).await;
    let temp_limit = rule_threshold(state, RULE_TEMPERATURE_CRIT, 95.0).await;
    evaluate_threshold(
        state,
        RULE_MEM_HIGH,
        "system",
        "memory",
        &format!("内存使用率过高（当前 {mem_pct:.1}%）"),
        mem_pct >= mem_limit,
        json!({"percent": mem_pct, "threshold": mem_limit}),
        "warning",
    )
    .await;
    evaluate_threshold(
        state,
        RULE_ROOTFS_HIGH,
        "system",
        "rootfs",
        &format!("系统盘使用率过高（当前 {disk_pct:.1}%）"),
        disk_pct >= rootfs_limit,
        json!({"percent": disk_pct, "threshold": rootfs_limit}),
        "warning",
    )
    .await;
    if let Some(temp) = m.temperature_c {
        evaluate_threshold(
            state,
            RULE_TEMPERATURE_CRIT,
            "system",
            "temperature",
            &format!("主板/CPU 温度过高（当前 {temp:.1}°C）"),
            temp >= temp_limit,
            json!({"celsius": temp, "threshold": temp_limit}),
            "critical",
        )
        .await;
    }
    // 磁盘 SMART 温度告警：默认 55°C 提醒、65°C 严重，阈值可在告警规则中调整。
    if let Ok(Some((dev, temp))) = sqlx::query_as::<_, (String, f64)>("SELECT device, temperature_c * 1.0 AS temperature_c FROM disk_health WHERE temperature_c IS NOT NULL AND temperature_c > 0 ORDER BY temperature_c DESC LIMIT 1").fetch_optional(&state.pool).await {
        let warn_limit = rule_threshold(state, RULE_DISK_TEMP_WARN, 55.0).await;
        let crit_limit = rule_threshold(state, RULE_DISK_TEMP_CRIT, 65.0).await;
        evaluate_threshold(state, RULE_DISK_TEMP_WARN, "disk", &dev, &format!("磁盘 {dev} 温度偏高（当前 {temp:.0}°C）"), temp >= warn_limit && temp < crit_limit, json!({"device": dev, "celsius": temp, "threshold": warn_limit}), "warning").await;
        evaluate_threshold(state, RULE_DISK_TEMP_CRIT, "disk", &dev, &format!("磁盘 {dev} 温度严重过高（当前 {temp:.0}°C）"), temp >= crit_limit, json!({"device": dev, "celsius": temp, "threshold": crit_limit}), "critical").await;
    }
    let services = service_states().await;
    let core = [
        "linasd",
        "linasd-priv",
        "nginx",
        "smbd",
        "nfs-server",
        "docker",
        "libvirtd",
    ];
    for svc in &services {
        let name = svc["name"].as_str().unwrap_or("");
        if !core.contains(&name) {
            continue;
        }
        let st = svc["state"].as_str().unwrap_or("unknown");
        let enabled = svc["enabled"].as_bool().unwrap_or(false);
        // 未启用的可选服务不告警；linasd 自身与面板依赖的 nginx/linasd-priv 始终检测。
        let must_check = name == "linasd" || ["nginx", "linasd-priv"].contains(&name) || enabled;
        let active = must_check && st != "active" && st != "unknown";
        evaluate_threshold(
            state,
            RULE_SERVICE_DOWN,
            "service",
            name,
            &format!("核心服务 {name} 未运行（当前 {st}）"),
            active,
            json!({"state": st, "enabled": enabled}),
            "critical",
        )
        .await;
    }
    crate::ops_ext::evaluate_custom_rules(state, &m).await;
    evaluate_ipmi_sensors(state).await;
    crate::storage::evaluate_pool_health(state).await;
    enforce_metrics_budget(state).await;
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let _ = sqlx::query("DELETE FROM metric_samples WHERE sampled_at < ?")
        .bind(&cutoff)
        .execute(&state.pool)
        .await;
}
