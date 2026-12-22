use std::{collections::HashMap, sync::{Mutex, OnceLock}, time::Duration};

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

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }

#[derive(Clone, Debug, Default)]
pub struct Metrics {
    pub cpu_pct: f64, pub load1: f64, pub load5: f64, pub load15: f64,
    pub mem_total: u64, pub mem_used: u64, pub swap_total: u64, pub swap_used: u64,
    pub uptime_secs: u64, pub processes: u64, pub net_rx: u64, pub net_tx: u64,
    pub disk_used: u64, pub disk_total: u64, pub temperature_c: Option<f64>,
}

static PREV_CPU: OnceLock<Mutex<(u64, u64)>> = OnceLock::new();

fn read_cpu() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let line = stat.lines().next().unwrap_or("");
    let nums: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    let idle = nums.get(3).copied().unwrap_or(0) + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    (total, idle)
}

fn disk_usage(path: &str) -> (u64, u64) {
    let Ok(c_path) = std::ffi::CString::new(path) else { return (0, 0); };
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 { return (0, 0); }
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
        if total > pt { (1.0 - (idle.saturating_sub(pi)) as f64 / (total - pt) as f64) * 100.0 } else { 0.0 }
    } else { 0.0 };
    let loadavg = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let loads: Vec<f64> = loadavg.split_whitespace().take(3).filter_map(|v| v.parse().ok()).collect();
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut map = HashMap::new();
    for line in meminfo.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) { map.insert(k.to_string(), kb * 1024); }
        }
    }
    let mem_total = map.get("MemTotal").copied().unwrap_or(0);
    let mem_avail = map.get("MemAvailable").copied().unwrap_or_else(|| map.get("MemFree").copied().unwrap_or(0));
    let swap_total = map.get("SwapTotal").copied().unwrap_or(0);
    let swap_free = map.get("SwapFree").copied().unwrap_or(0);
    let uptime_secs = std::fs::read_to_string("/proc/uptime").unwrap_or_default().split_whitespace().next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) as u64;
    let processes = std::fs::read_dir("/proc").map(|d| d.flatten().filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())).count() as u64).unwrap_or(0);
    let (mut rx, mut tx) = (0u64, 0u64);
    if let Ok(raw) = std::fs::read_to_string("/proc/net/dev") {
        for line in raw.lines().skip(2) {
            if let Some((name, rest)) = line.split_once(':') {
                if name.trim() == "lo" { continue; }
                let cols: Vec<&str> = rest.split_whitespace().collect();
                if cols.len() >= 9 { rx += cols[0].parse::<u64>().unwrap_or(0); tx += cols[8].parse::<u64>().unwrap_or(0); }
            }
        }
    }
    let (disk_used, disk_total) = disk_usage("/");
    let mut temperature_c = None;
    if let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            for kind in ["temp1_input", "temp2_input"] {
                if let Ok(raw) = std::fs::read_to_string(entry.path().join(kind)) {
                    if let Ok(milli) = raw.trim().parse::<f64>() { let c = milli / 1000.0; if (0.0..150.0).contains(&c) { temperature_c = Some(temperature_c.map_or(c, |old: f64| old.max(c))); } }
                }
            }
        }
    }
    Metrics { cpu_pct, load1: loads.first().copied().unwrap_or(0.0), load5: loads.get(1).copied().unwrap_or(0.0), load15: loads.get(2).copied().unwrap_or(0.0),
        mem_total, mem_used: mem_total.saturating_sub(mem_avail), swap_total, swap_used: swap_total.saturating_sub(swap_free), uptime_secs, processes, net_rx: rx, net_tx: tx, disk_used, disk_total, temperature_c }
}

impl Metrics {
    pub fn to_json(&self) -> Value {
        json!({"cpu_pct": (self.cpu_pct * 10.0).round() / 10.0, "load": [self.load1, self.load5, self.load15], "mem_total": self.mem_total, "mem_used": self.mem_used,
            "swap_total": self.swap_total, "swap_used": self.swap_used, "uptime_secs": self.uptime_secs, "processes": self.processes,
            "net_rx": self.net_rx, "net_tx": self.net_tx, "disk_used": self.disk_used, "disk_total": self.disk_total, "temperature_c": self.temperature_c})
    }
}

async fn service_states() -> Vec<Value> {
    let names = ["linasd", "linasd-priv", "nginx", "chrony", "dbus", "smbd", "nfs-server", "docker", "libvirtd", "ssh", "linas-webdav.service", "wg-quick@wg0.service"];
    let names_owned: Vec<&'static str> = names.to_vec();
    tokio::task::spawn_blocking(move || {
        let output = std::process::Command::new("systemctl").args(std::iter::once("is-active").chain(names_owned.iter().copied())).output();
        match output {
            Ok(out) => { let lines: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::trim).map(str::to_string).collect(); names_owned.iter().enumerate().map(|(i, n)| json!({"name": n, "state": lines.get(i).cloned().unwrap_or_else(|| "unknown".into())})).collect() }
            Err(_) => names_owned.iter().map(|n| json!({"name": n, "state": "unknown"})).collect(),
        }
    }).await.unwrap_or_default()
}

pub async fn dashboard_overview(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let metrics = tokio::task::spawn_blocking(sample_metrics).await.map_err(|_| internal(trace))?;
    let services = service_states().await;
    let alerts: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM alerts WHERE state = 'active'").fetch_one(&state.pool).await.unwrap_or(0);
    let users: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE status = 'active'").fetch_one(&state.pool).await.unwrap_or(0);
    let datasets: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM storage_datasets").fetch_one(&state.pool).await.unwrap_or(0);
    let shares: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM shares WHERE enabled = 1").fetch_one(&state.pool).await.unwrap_or(0);
    let apps: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM apps").fetch_one(&state.pool).await.unwrap_or(0);
    let vms: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM vms").fetch_one(&state.pool).await.unwrap_or(0);
    let failed_backups: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM backup_runs WHERE status = 'failed' AND started_at > datetime('now', '-7 days')").fetch_one(&state.pool).await.unwrap_or(0);
    let audit_rows = sqlx::query("SELECT id, ts, actor_type, action, resource_type, resource_id, outcome FROM audit_events ORDER BY rowid DESC LIMIT 10").fetch_all(&state.pool).await.unwrap_or_default();
    let recent_audit: Vec<Value> = audit_rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "ts": row_str(&r, "ts"), "actor_type": row_str(&r, "actor_type"), "action": row_str(&r, "action"), "resource_type": row_str(&r, "resource_type"), "resource_id": row_opt_str(&r, "resource_id"), "outcome": row_str(&r, "outcome")})).collect();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let hostname = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
    Ok(Json(json!({"metrics": metrics.to_json(), "services": services, "hostname": hostname, "kernel": kernel,
        "counts": {"alerts_active": alerts, "users_active": users, "datasets": datasets, "shares_enabled": shares, "apps": apps, "vms": vms, "failed_backups_7d": failed_backups},
        "recent_audit": recent_audit, "generated_at": iso_now()})))
}

pub async fn metrics_history(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let range = q.get("range").map(String::as_str).unwrap_or("1h");
    let (seconds, bucket_secs) = match range { "15m" => (900i64, 30i64), "1h" => (3600, 60), "6h" => (21600, 300), "24h" => (86400, 900), "7d" => (604800, 3600), _ => return Err(ApiError::field(trace, "range", "range 允许 15m、1h、6h、24h、7d")) };
    let since = (chrono::Utc::now() - chrono::Duration::seconds(seconds)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let rows = sqlx::query("SELECT sampled_at, cpu_pct, mem_used, mem_total, load1, net_rx, net_tx, disk_used, disk_total FROM metric_samples WHERE sampled_at >= ? ORDER BY sampled_at ASC")
        .bind(&since).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut buckets: HashMap<i64, Vec<Value>> = HashMap::new();
    for r in rows {
        let ts = chrono::DateTime::parse_from_rfc3339(&row_str(&r, "sampled_at")).ok().map(|d| d.timestamp());
        if let Some(ts) = ts {
            let bucket = ts / bucket_secs * bucket_secs;
            buckets.entry(bucket).or_default().push(json!({"cpu_pct": r.try_get::<f64, _>("cpu_pct").unwrap_or(0.0), "mem_used": r.try_get::<i64, _>("mem_used").unwrap_or(0), "mem_total": r.try_get::<i64, _>("mem_total").unwrap_or(0), "load1": r.try_get::<f64, _>("load1").unwrap_or(0.0), "net_rx": r.try_get::<i64, _>("net_rx").unwrap_or(0), "net_tx": r.try_get::<i64, _>("net_tx").unwrap_or(0), "disk_used": r.try_get::<i64, _>("disk_used").unwrap_or(0), "disk_total": r.try_get::<i64, _>("disk_total").unwrap_or(0)}));
        }
    }
    let mut keys: Vec<i64> = buckets.keys().copied().collect(); keys.sort();
    let series: Vec<Value> = keys.iter().map(|k| {
        let arr = &buckets[k]; let n = arr.len() as f64;
        let avg = |key: &str| arr.iter().filter_map(|v| v[key].as_f64()).sum::<f64>() / n;
        json!({"ts": chrono::DateTime::from_timestamp(*k, 0).map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)), "cpu_pct": (avg("cpu_pct") * 10.0).round() / 10.0, "mem_pct": if avg("mem_total") > 0.0 { (avg("mem_used") / avg("mem_total") * 1000.0).round() / 10.0 } else { 0.0 }, "disk_pct": if avg("disk_total") > 0.0 { (avg("disk_used") / avg("disk_total") * 1000.0).round() / 10.0 } else { 0.0 }, "load1": (avg("load1") * 100.0).round() / 100.0})
    }).collect();
    let live = tokio::task::spawn_blocking(sample_metrics).await.map_err(|_| internal(trace))?.to_json();
    Ok(Json(json!({"range": range, "series": series, "live": live, "sample_count": buckets.values().map(Vec::len).sum::<usize>()})))
}

// ---------- Alerts ----------

pub async fn list_alerts(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let state_filter = q.get("state").map(String::as_str);
    let rows = if let Some(s) = state_filter {
        let valid = matches!(s, "active" | "acknowledged" | "resolved");
        if !valid { return Err(ApiError::field(trace, "state", "state 允许 active、acknowledged、resolved")); }
        sqlx::query("SELECT id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, acknowledged_by, resolved_at, created_at FROM alerts WHERE state = ? ORDER BY last_seen_at DESC LIMIT 200").bind(s).fetch_all(&state.pool).await
    } else {
        sqlx::query("SELECT id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, acknowledged_by, resolved_at, created_at FROM alerts ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, last_seen_at DESC LIMIT 200").fetch_all(&state.pool).await
    }.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "rule_id": row_str(&r, "rule_id"), "severity": row_str(&r, "severity"), "state": row_str(&r, "state"), "resource_type": row_str(&r, "resource_type"), "resource_id": row_str(&r, "resource_id"), "summary": row_str(&r, "summary"), "details": serde_json::from_str::<Value>(&row_str(&r, "details")).unwrap_or(Value::Null), "occurrence_count": r.try_get::<i64, _>("occurrence_count").unwrap_or(0), "first_seen_at": row_str(&r, "first_seen_at"), "last_seen_at": row_str(&r, "last_seen_at"), "acknowledged_by": row_opt_str(&r, "acknowledged_by"), "resolved_at": row_opt_str(&r, "resolved_at"), "created_at": row_str(&r, "created_at")})).collect();
    let active: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM alerts WHERE state = 'active'").fetch_one(&state.pool).await.unwrap_or(0);
    Ok(Json(json!({"items": items, "active_count": active})))
}

pub async fn ack_alert(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE alerts SET state = 'acknowledged', acknowledged_by = ?, updated_at = ? WHERE id = ? AND state = 'active'").bind(&ctx.user.id).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::conflict(trace, "告警不存在或状态不允许确认")); }
    audit_action(&state, &headers, &ctx, "alerts.ack", "alert", Some(&id), json!({})).await;
    Ok(Json(json!({"acked": true, "id": id})))
}

pub async fn resolve_alert(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ? WHERE id = ? AND state IN ('active', 'acknowledged')").bind(&now).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::conflict(trace, "告警不存在或已解决")); }
    audit_action(&state, &headers, &ctx, "alerts.resolve", "alert", Some(&id), json!({})).await;
    Ok(Json(json!({"resolved": true, "id": id})))
}

pub async fn evaluate_threshold(state: &AppState, rule_id: &str, resource_type: &str, resource_id: &str, summary: &str, active: bool, details: Value, severity: &str) {
    let now = iso_now();
    if active {
        let existing: Option<String> = sqlx::query_scalar("SELECT id FROM alerts WHERE rule_id = ? AND resource_type = ? AND resource_id = ? AND state IN ('active', 'acknowledged') ORDER BY created_at DESC LIMIT 1")
            .bind(rule_id).bind(resource_type).bind(resource_id).fetch_optional(&state.pool).await.ok().flatten();
        if let Some(id) = existing {
            let _ = sqlx::query("UPDATE alerts SET occurrence_count = occurrence_count + 1, last_seen_at = ?, details = ?, updated_at = ? WHERE id = ?").bind(&now).bind(details.to_string()).bind(&now).bind(&id).execute(&state.pool).await;
        } else {
            let inserted = sqlx::query("INSERT INTO alerts (id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, 1, ?, ?, ?, ?)")
                .bind(new_id()).bind(rule_id).bind(severity).bind(resource_type).bind(resource_id).bind(summary).bind(details.to_string()).bind(&now).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.is_ok();
            if inserted {
                let mw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'maintenance_window'").fetch_optional(&state.pool).await.ok().flatten();
                let mw_val: Option<Value> = mw.and_then(|v| serde_json::from_str(&v).ok());
                if !crate::ops_ext::maintenance_active(&mw_val) {
                    crate::ops_ext::notify_event(state, severity, summary, &details.to_string()).await;
                }
            }
        }
    } else {
        let _ = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, updated_at = ? WHERE rule_id = ? AND resource_type = ? AND resource_id = ? AND state IN ('active', 'acknowledged')")
            .bind(&now).bind(&now).bind(rule_id).bind(resource_type).bind(resource_id).execute(&state.pool).await;
    }
}

pub async fn collect_and_store(state: &AppState) {
    let Ok(m) = tokio::task::spawn_blocking(sample_metrics).await else { return; };
    let now = iso_now();
    let _ = sqlx::query("INSERT INTO metric_samples (sampled_at, cpu_pct, mem_used, mem_total, load1, net_rx, net_tx, disk_used, disk_total) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&now).bind(m.cpu_pct).bind(m.mem_used as i64).bind(m.mem_total as i64).bind(m.load1).bind(m.net_rx as i64).bind(m.net_tx as i64).bind(m.disk_used as i64).bind(m.disk_total as i64).execute(&state.pool).await;
    let mem_pct = if m.mem_total > 0 { m.mem_used as f64 / m.mem_total as f64 * 100.0 } else { 0.0 };
    let disk_pct = if m.disk_total > 0 { m.disk_used as f64 / m.disk_total as f64 * 100.0 } else { 0.0 };
    evaluate_threshold(state, "019a0000-0000-7000-8000-000000000101", "system", "memory", "内存使用率过高", mem_pct >= 90.0, json!({"percent": mem_pct}), "warning").await;
    evaluate_threshold(state, "019a0000-0000-7000-8000-000000000102", "system", "rootfs", "系统盘使用率过高", disk_pct >= 85.0, json!({"percent": disk_pct}), "warning").await;
    if let Some(temp) = m.temperature_c { evaluate_threshold(state, "019a0000-0000-7000-8000-000000000103", "system", "temperature", "设备温度过高", temp >= 85.0, json!({"celsius": temp}), "critical").await; }
    let services = service_states().await;
    for svc in &services {
        let name = svc["name"].as_str().unwrap_or("");
        let st = svc["state"].as_str().unwrap_or("unknown");
        if ["linasd", "nginx", "linasd-priv"].contains(&name) {
            evaluate_threshold(state, &format!("019a0000-0000-7000-8000-0000000002{:02}", name.len()), "service", name, &format!("关键服务 {name} 未运行"), st != "active", json!({"state": st}), "critical").await;
        }
    }
    crate::ops_ext::evaluate_custom_rules(state, &m).await;
    crate::storage::evaluate_pool_health(state).await;
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let _ = sqlx::query("DELETE FROM metric_samples WHERE sampled_at < ?").bind(&cutoff).execute(&state.pool).await;
}
