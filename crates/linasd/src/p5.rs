//! P5 completion: monitoring WS/export/retention, alert & notification governance, shell tasks, fan policies,
//! scheduled installs, emergency owner reset, privacy outbound/data map/offline firewall.
use axum::body::Body;
use axum::{
    Extension, Json,
    extract::{
        Path as AxPath, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use std::{collections::HashMap, path::Path, time::Duration};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, bad_cmd_error, get_setting, iso_now, new_id, priv_exec,
        priv_write_file, put_setting, require_cap, row_opt_str, row_str, valid_name,
    },
    request_id::RequestId,
};

fn default_true() -> bool {
    true
}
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

// ---------- A-90 WebSocket monitor ----------
async fn ws_live_metrics(state: &AppState) -> Value {
    let load = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut mt = 0u64;
    let mut ma = 0u64;
    for l in meminfo.lines() {
        let p: Vec<&str> = l.split_whitespace().collect();
        if p.len() >= 2 {
            if p[0] == "MemTotal:" {
                mt = p[1].parse().unwrap_or(0);
            }
            if p[0] == "MemAvailable:" {
                ma = p[1].parse().unwrap_or(0);
            }
        }
    }
    let mem_pct = if mt > 0 {
        ((mt - ma) as f64 / mt as f64 * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let cpu = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| {
            let l = s.lines().next()?;
            let vals: Vec<u64> = l
                .split_whitespace()
                .skip(1)
                .filter_map(|v| v.parse().ok())
                .collect();
            if vals.len() >= 4 {
                let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
                let total: u64 = vals.iter().sum();
                Some((total - idle) as f64 / total.max(1) as f64 * 1000.0 / 10.0)
            } else {
                None
            }
        })
        .unwrap_or(0.0);
    // CPU percentage from instantaneous /proc/stat is cumulative-since-boot; expose load and derived usage as snapshot.
    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    let active_alerts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE state='active'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let offline = get_setting(&state.pool, "offline_mode")
        .await
        .and_then(|v| v.as_str().map(|s| s == "true"))
        .unwrap_or(false);
    json!({"ts":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis,true),"cpu_pct":cpu,"mem_pct":mem_pct,"load1":load,"uptime_secs":uptime,"active_alerts":active_alerts,"offline_mode":offline})
}
async fn ws_loop(mut socket: WebSocket, state: AppState) {
    let _ = socket
        .send(Message::Text(
            ws_live_metrics(&state).await.to_string().into(),
        ))
        .await;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _=tick.tick()=>{
                let msg=ws_live_metrics(&state).await.to_string();
                if socket.send(Message::Text(msg.into())).await.is_err(){break;}
            },
            msg=socket.recv()=>{
                match msg {
                    Some(Ok(Message::Close(_)))|None=>break,
                    Some(Ok(Message::Ping(p)))=>{let _=socket.send(Message::Pong(p)).await;},
                    _=>{}
                }
            }
        }
    }
}
pub async fn monitor_ws(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    ws: WebSocketUpgrade,
) -> Response {
    let t = &req.0;
    if let Err(e) = require_cap(&ctx, t, "monitor.read") {
        return e.into_response();
    }
    ws.on_upgrade(move |socket| ws_loop(socket, state))
}

// ---------- A-91 metrics export / retention / downsample ----------
fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoursQuery {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub hours: Option<u32>,
}
pub async fn export_metrics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let hours = q
        .get("hours")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(24)
        .clamp(1, 24 * 90);
    let format = q.get("format").map(String::as_str).unwrap_or("csv");
    if !matches!(format, "csv" | "json" | "prometheus") {
        return Err(ApiError::field(t, "format", "format 允许 csv、json 或 prometheus"));
    }
    let since = (chrono::Utc::now() - chrono::Duration::hours(hours as i64))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    // A-91：导出最多 50,000 行，超出直接拒绝，不生成部分文件。
    const MAX_EXPORT_ROWS: i64 = 50_000;
    let total_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM metric_samples WHERE sampled_at>=?")
            .bind(&since)
            .fetch_one(&state.pool)
            .await
            .map_err(|_| internal(t))?;
    if total_rows > MAX_EXPORT_ROWS {
        return Err(ApiError::new(
            t,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-LIMIT-001",
            "导出行数超过上限",
            format!("请缩小时间范围或降低时间精度（{total_rows} 行 / 上限 50,000 行）"),
        ));
    }
    let rows=sqlx::query("SELECT sampled_at,cpu_pct,mem_used,mem_total,load1,net_rx,net_tx,disk_used,disk_total FROM metric_samples WHERE sampled_at>=? ORDER BY sampled_at ASC LIMIT ?").bind(&since).bind(MAX_EXPORT_ROWS).fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    let mut body = String::new();
    let ct;
    if format == "prometheus" {
        // OpenMetrics/Prometheus 文本格式：只导出最近一个采样点，避免把长历史展开成海量时间序列。
        let latest = rows.last();
        body.push_str("# HELP linas_up Whether linasd exporter responded\n# TYPE linas_up gauge\nlinas_up 1\n");
        if let Some(r) = latest {
            body.push_str("# HELP linas_cpu_usage_percent CPU usage percent\n# TYPE linas_cpu_usage_percent gauge\n");
            body.push_str(&format!("linas_cpu_usage_percent {:.2}\n", r.try_get::<f64,_>("cpu_pct").unwrap_or(0.0)));
            body.push_str("# HELP linas_memory_used_bytes Memory used bytes\n# TYPE linas_memory_used_bytes gauge\n");
            body.push_str(&format!("linas_memory_used_bytes {}\n", r.try_get::<i64,_>("mem_used").unwrap_or(0)));
            body.push_str("# HELP linas_memory_total_bytes Memory total bytes\n# TYPE linas_memory_total_bytes gauge\n");
            body.push_str(&format!("linas_memory_total_bytes {}\n", r.try_get::<i64,_>("mem_total").unwrap_or(0)));
            body.push_str("# HELP linas_load1 System load 1m\n# TYPE linas_load1 gauge\n");
            body.push_str(&format!("linas_load1 {:.2}\n", r.try_get::<f64,_>("load1").unwrap_or(0.0)));
            body.push_str("# HELP linas_net_rx_bytes_total Network received bytes counter\n# TYPE linas_net_rx_bytes_total counter\n");
            body.push_str(&format!("linas_net_rx_bytes_total {}\n", r.try_get::<i64,_>("net_rx").unwrap_or(0)));
            body.push_str("# HELP linas_net_tx_bytes_total Network transmitted bytes counter\n# TYPE linas_net_tx_bytes_total counter\n");
            body.push_str(&format!("linas_net_tx_bytes_total {}\n", r.try_get::<i64,_>("net_tx").unwrap_or(0)));
            body.push_str("# HELP linas_disk_used_bytes Disk used bytes\n# TYPE linas_disk_used_bytes gauge\n");
            body.push_str(&format!("linas_disk_used_bytes {}\n", r.try_get::<i64,_>("disk_used").unwrap_or(0)));
            body.push_str("# HELP linas_disk_total_bytes Disk total bytes\n# TYPE linas_disk_total_bytes gauge\n");
            body.push_str(&format!("linas_disk_total_bytes {}\n", r.try_get::<i64,_>("disk_total").unwrap_or(0)));
        }
        ct = "text/plain; version=0.0.4; charset=utf-8";
    } else if format == "json" {
        let arr:Vec<Value>=rows.iter().map(|r|json!({"sampled_at":row_str(r,"sampled_at"),"cpu_pct":r.try_get::<f64,_>("cpu_pct").unwrap_or(0.0),"mem_used":r.try_get::<i64,_>("mem_used").unwrap_or(0),"mem_total":r.try_get::<i64,_>("mem_total").unwrap_or(0),"load1":r.try_get::<f64,_>("load1").unwrap_or(0.0),"net_rx":r.try_get::<i64,_>("net_rx").unwrap_or(0),"net_tx":r.try_get::<i64,_>("net_tx").unwrap_or(0),"disk_used":r.try_get::<i64,_>("disk_used").unwrap_or(0),"disk_total":r.try_get::<i64,_>("disk_total").unwrap_or(0)})).collect();
        body = json!({"hours":hours,"count":arr.len(),"items":arr}).to_string();
        ct = "application/json";
    } else {
        body.push_str(
            "sampled_at,cpu_pct,mem_used,mem_total,load1,net_rx,net_tx,disk_used,disk_total\n",
        );
        for r in &rows {
            body.push_str(&format!(
                "{},{:.2},{},{},{:.2},{},{},{},{}\n",
                csv_escape(&row_str(r, "sampled_at")),
                r.try_get::<f64, _>("cpu_pct").unwrap_or(0.0),
                r.try_get::<i64, _>("mem_used").unwrap_or(0),
                r.try_get::<i64, _>("mem_total").unwrap_or(0),
                r.try_get::<f64, _>("load1").unwrap_or(0.0),
                r.try_get::<i64, _>("net_rx").unwrap_or(0),
                r.try_get::<i64, _>("net_tx").unwrap_or(0),
                r.try_get::<i64, _>("disk_used").unwrap_or(0),
                r.try_get::<i64, _>("disk_total").unwrap_or(0)
            ));
        }
        ct = "text/csv; charset=utf-8";
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "monitor.metrics.export",
        "metric_samples",
        None,
        json!({"format":format,"hours":hours,"rows":rows.len()}),
    )
    .await;
    let filename = format!(
        "linas-metrics-{}.{}",
        chrono::Utc::now().format("%Y%m%d-%H%M%S"),
        if format == "json" { "json" } else if format == "prometheus" { "prom" } else { "csv" }
    );
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, ct)
        .header(
            header::CONTENT_DISPOSITION,
            format!(
                "attachment; filename=\"linas-metrics-{}.{}\"",
                chrono::Utc::now().format("%Y%m%d-%H%M%S"),
                if format == "json" { "json" } else { "csv" }
            ),
        )
        .body(Body::from(body))
        .unwrap())
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsRetentionReq {
    pub raw_days: i64,
    pub rollup_days: i64,
}
fn valid_metric_retention(raw: i64, rollup: i64) -> Result<(), &'static str> {
    if !(1..=3650).contains(&raw) {
        return Err("原始样本保留天数允许 1–3650");
    }
    if !(7..=3650).contains(&rollup) || rollup < raw {
        return Err("聚合保留天数允许 7–3650 且不小于原始保留");
    }
    Ok(())
}
pub async fn get_metrics_retention(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let v = get_setting(&state.pool, "monitor.metrics_retention")
        .await
        .unwrap_or_else(
            || json!({"raw_days":1,"rollup_days":365,"downsample_action":"hourly_avg"}),
        );
    Ok(Json(json!({"retention":v})))
}
pub async fn put_metrics_retention(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<MetricsRetentionReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if let Err(e) = valid_metric_retention(b.raw_days, b.rollup_days) {
        return Err(ApiError::field(t, "raw_days", e));
    }
    let v = json!({"raw_days":b.raw_days,"rollup_days":b.rollup_days});
    put_setting(&state.pool, "monitor.metrics_retention", &v, &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "monitor.metrics.retention.update",
        "metric_retention",
        None,
        json!({"raw_days":b.raw_days,"rollup_days":b.rollup_days}),
    )
    .await;
    Ok(Json(json!({"retention":v})))
}
pub async fn downsample_metrics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    let res = downsample_now(&state).await.map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "monitor.metrics.downsample",
        "metric_samples",
        None,
        json!({"rollups":res}),
    )
    .await;
    Ok(Json(json!({"downsampled":res})))
}
async fn downsample_now(state: &AppState) -> Result<u64, sqlx::Error> {
    let now = chrono::Utc::now();
    let end = (now.timestamp() / 3600) * 3600;
    let start = end - 3600 * 24 * 30;
    let rows=sqlx::query("SELECT sampled_at,cpu_pct,mem_used,mem_total,load1,net_rx,net_tx,disk_used,disk_total FROM metric_samples WHERE sampled_at>=? AND sampled_at<?").bind(chrono::DateTime::from_timestamp(start,0).unwrap().to_rfc3339()).bind(chrono::DateTime::from_timestamp(end,0).unwrap().to_rfc3339()).fetch_all(&state.pool).await?;
    let mut buckets: HashMap<(String, String), Vec<(f64, f64)>> = HashMap::new();
    for r in rows {
        let Some(ts) = chrono::DateTime::parse_from_rfc3339(&row_str(&r, "sampled_at")).ok() else {
            continue;
        };
        let b = ts.timestamp() / 3600 * 3600;
        let bs = chrono::DateTime::from_timestamp(b, 0).unwrap().to_rfc3339();
        let metrics = [
            ("cpu_pct", r.try_get::<f64, _>("cpu_pct").unwrap_or(0.0)),
            (
                "mem_pct",
                if r.try_get::<i64, _>("mem_total").unwrap_or(0) > 0 {
                    r.try_get::<i64, _>("mem_used").unwrap_or(0) as f64
                        / r.try_get::<i64, _>("mem_total").unwrap_or(1) as f64
                        * 100.0
                } else {
                    0.0
                },
            ),
            ("load1", r.try_get::<f64, _>("load1").unwrap_or(0.0)),
        ];
        for (m, v) in metrics {
            buckets
                .entry((m.to_string(), bs.clone()))
                .or_default()
                .push((v, 1.0));
        }
    }
    let mut n = 0u64;
    let now_iso = iso_now();
    for ((metric, bs), vals) in buckets {
        let sum: Vec<f64> = vals.iter().map(|(v, _)| *v).collect();
        let avg = sum.iter().sum::<f64>() / sum.len() as f64;
        let min = sum.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = sum.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        sqlx::query("INSERT INTO metric_rollups (metric,bucket_start,bucket_seconds,avg_value,min_value,max_value,samples,created_at) VALUES (?,?,3600,?,?,?,?,?) ON CONFLICT(metric,bucket_start,bucket_seconds) DO UPDATE SET avg_value=excluded.avg_value,min_value=excluded.min_value,max_value=excluded.max_value,samples=excluded.samples,created_at=excluded.created_at").bind(&metric).bind(&bs).bind(avg).bind(min).bind(max).bind(sum.len() as i64).bind(&now_iso).execute(&state.pool).await?;
        n += 1;
    }
    Ok(n)
}
pub async fn metrics_retention_tick(state: &AppState) {
    let r = get_setting(&state.pool, "monitor.metrics_retention")
        .await
        .unwrap_or_else(|| json!({"raw_days":1,"rollup_days":365}));
    let raw_days = r["raw_days"].as_i64().unwrap_or(1);
    let rollup_days = r["rollup_days"].as_i64().unwrap_or(365);
    let raw_cut = (chrono::Utc::now() - chrono::Duration::days(raw_days))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let roll_cut = (chrono::Utc::now() - chrono::Duration::days(rollup_days))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let _ = sqlx::query("DELETE FROM metric_samples WHERE sampled_at<?")
        .bind(&raw_cut)
        .execute(&state.pool)
        .await;
    let _ = sqlx::query("DELETE FROM metric_rollups WHERE bucket_start<?")
        .bind(&roll_cut)
        .execute(&state.pool)
        .await;
    let _=sqlx::query("DELETE FROM notification_events WHERE created_at<? AND status IN ('sent','failed','skipped')").bind((chrono::Utc::now()-chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true)).execute(&state.pool).await;
}

// ---------- A-92 alert rules edit/toggle/mute ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRuleEdit {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub metric: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub threshold: Option<f64>,
    #[serde(default)]
    pub duration_seconds: Option<i64>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}
pub async fn list_alert_rules_full(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows=sqlx::query("SELECT id,name,metric,operator,threshold,duration_seconds,severity,enabled,builtin,enforce_enabled,threshold_min,threshold_max,description,last_triggered_at,muted_until,created_at,updated_at FROM alert_rules ORDER BY builtin DESC, created_at").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r|json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"metric":row_str(r,"metric"),"operator":row_str(r,"operator"),"threshold":r.try_get::<f64,_>("threshold").unwrap_or(0.0),"duration_seconds":r.try_get::<i64,_>("duration_seconds").unwrap_or(60),"severity":row_str(r,"severity"),"enabled":r.try_get::<i64,_>("enabled").unwrap_or(1)!=0,"builtin":r.try_get::<i64,_>("builtin").unwrap_or(0)!=0,"enforce_enabled":r.try_get::<i64,_>("enforce_enabled").unwrap_or(0)!=0,"threshold_min":r.try_get::<Option<f64>,_>("threshold_min").unwrap_or(None),"threshold_max":r.try_get::<Option<f64>,_>("threshold_max").unwrap_or(None),"description":row_str(r,"description"),"last_triggered_at":row_opt_str(r,"last_triggered_at"),"muted_until":row_opt_str(r,"muted_until"),"created_at":row_str(r,"created_at"),"updated_at":row_str(r,"updated_at")})).collect::<Vec<_>>()}),
    ))
}
pub async fn update_alert_rule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<AlertRuleEdit>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let r=sqlx::query("SELECT name,metric,operator,threshold,duration_seconds,severity,enabled,builtin,enforce_enabled,threshold_min,threshold_max FROM alert_rules WHERE id=?").bind(&id).fetch_optional(&state.pool).await.map_err(|_|internal(t))?.ok_or_else(||nf(t,"告警规则"))?;
    let old_name = row_str(&r, "name");
    let old_metric = row_str(&r, "metric");
    let old_op = row_str(&r, "operator");
    let old_sev = row_str(&r, "severity");
    let builtin = r.try_get::<i64, _>("builtin").unwrap_or(0) != 0;
    let enforce = r.try_get::<i64, _>("enforce_enabled").unwrap_or(0) != 0;
    let tmin = r.try_get::<Option<f64>, _>("threshold_min").unwrap_or(None);
    let tmax = r.try_get::<Option<f64>, _>("threshold_max").unwrap_or(None);
    // 内置规则只允许调整阈值（在范围内）、持续时间、静音与启停（强制规则不可停用）；名称/指标/操作符/级别不可改。
    if builtin {
        if b.name.as_deref().is_some_and(|v| v.trim() != old_name) {
            return Err(ApiError::field(t, "name", "内置规则名称不可修改"));
        }
        if b.metric.as_deref().is_some_and(|v| v != old_metric) {
            return Err(ApiError::field(t, "metric", "内置规则指标不可修改"));
        }
        if b.operator.as_deref().is_some_and(|v| v != old_op) {
            return Err(ApiError::field(t, "operator", "内置规则操作符不可修改"));
        }
        if b.severity.as_deref().is_some_and(|v| v != old_sev) {
            return Err(ApiError::field(t, "severity", "内置规则级别不可修改"));
        }
        if b.threshold.is_some() && tmin.is_none() && tmax.is_none() {
            return Err(ApiError::field(t, "threshold", "该内置规则没有可调阈值"));
        }
    }
    let name = if builtin {
        old_name.clone()
    } else {
        b.name.unwrap_or_else(|| old_name.clone())
    };
    if name.chars().count() > 64 {
        return Err(ApiError::field(t, "name", "名称最多 64 字符"));
    }
    let metric = b.metric.unwrap_or_else(|| old_metric.clone());
    if !builtin
        && !matches!(
            metric.as_str(),
            "cpu_pct" | "mem_pct" | "disk_pct" | "load1" | "temperature_c" | "uptime_secs"
        )
    {
        return Err(ApiError::field(t, "metric", "不支持的指标"));
    }
    let operator = b.operator.unwrap_or_else(|| old_op.clone());
    if !builtin && !matches!(operator.as_str(), ">" | ">=" | "<" | "<=") {
        return Err(ApiError::field(t, "operator", "operator 非法"));
    }
    let threshold = b
        .threshold
        .unwrap_or_else(|| r.try_get::<f64, _>("threshold").unwrap_or(0.0));
    if !threshold.is_finite() {
        return Err(ApiError::field(t, "threshold", "阈值必须有限"));
    }
    if let Some(lo) = tmin {
        if threshold < lo {
            return Err(ApiError::field(
                t,
                "threshold",
                format!("阈值不得低于 {lo}"),
            ));
        }
    }
    if let Some(hi) = tmax {
        if threshold > hi {
            return Err(ApiError::field(
                t,
                "threshold",
                format!("阈值不得高于 {hi}"),
            ));
        }
    }
    let dur = b
        .duration_seconds
        .unwrap_or_else(|| r.try_get::<i64, _>("duration_seconds").unwrap_or(60));
    if !(0..=86400).contains(&dur) {
        return Err(ApiError::field(
            t,
            "duration_seconds",
            "持续时间允许 0–86400",
        ));
    }
    let sev = b.severity.unwrap_or_else(|| old_sev.clone());
    if !builtin && !matches!(sev.as_str(), "warning" | "critical") {
        return Err(ApiError::field(
            t,
            "severity",
            "severity 允许 warning、critical",
        ));
    }
    let was_enabled = r.try_get::<i64, _>("enabled").unwrap_or(1) != 0;
    let en = b.enabled.unwrap_or(was_enabled);
    if !en && enforce {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-POLICY-FIXED",
            "该规则为强制规则，不能停用",
            format!("{old_name} 属于内置强制规则，禁止停用"),
        ));
    }
    sqlx::query("UPDATE alert_rules SET name=?,metric=?,operator=?,threshold=?,duration_seconds=?,severity=?,enabled=?,updated_at=? WHERE id=?").bind(&name).bind(&metric).bind(&operator).bind(threshold).bind(dur).bind(&sev).bind(if en{1}else{0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_|internal(t))?;
    if was_enabled && !en {
        // 停用规则后当前 active/acknowledged 告警自动解决并注明规则停用（A-92）。
        let now = iso_now();
        let _=sqlx::query("UPDATE alerts SET state='resolved', resolved_at=?, updated_at=?, details=json_set(COALESCE(NULLIF(details,''),'{}'),'$.resolution_note','规则已停用') WHERE rule_id=? AND state IN ('active','acknowledged')").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "alert_rule.update",
        "alert_rule",
        Some(&id),
        json!({"enabled":en,"metric":metric,"threshold":threshold}),
    )
    .await;
    Ok(Json(
        json!({"id":id,"updated":true,"enabled":en,"threshold":threshold}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuteReq {
    pub minutes: i64,
}
pub async fn mute_alert_rule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<MuteReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    if !(0..=1440 * 30).contains(&b.minutes) {
        return Err(ApiError::field(
            t,
            "minutes",
            "静音时长允许 0（取消静音）或 1–43200 分钟",
        ));
    }
    let pending = if b.minutes == 0 {
        None
    } else {
        Some(
            (chrono::Utc::now() + chrono::Duration::minutes(b.minutes))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        )
    };
    let res = sqlx::query("UPDATE alert_rules SET muted_until=?,updated_at=? WHERE id=?")
        .bind(pending.clone())
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(nf(t, "告警规则"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "alert_rule.mute",
        "alert_rule",
        Some(&id),
        json!({"muted_until":pending}),
    )
    .await;
    Ok(Json(json!({"id":id,"muted_until":pending})))
}

// ---------- A-93 notifications edit & delivery log ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationEdit {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub config: Option<Value>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub clear_secret: Option<bool>,
    #[serde(default)]
    pub min_severity: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}
pub async fn update_notification(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<NotificationEdit>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let r=sqlx::query("SELECT kind,name,config_json,secret_enc,min_severity,enabled FROM notifications WHERE id=?").bind(&id).fetch_optional(&state.pool).await.map_err(|_|internal(t))?.ok_or_else(||nf(t,"通知渠道"))?;
    let old_kind = row_str(&r, "kind");
    let kind = b.kind.unwrap_or_else(|| old_kind.clone());
    if !matches!(kind.as_str(), "inapp") && !crate::ops_ext::notification_kind_supported(&kind) {
        return Err(ApiError::field(t, "kind", "不支持的接收渠道类型"));
    }
    if old_kind == "inapp" && kind != "inapp" {
        return Err(ApiError::field(t, "kind", "内置桌面渠道不可更改类型"));
    }
    if old_kind != "inapp" && kind == "inapp" {
        return Err(ApiError::field(
            t,
            "kind",
            "站内通知为系统固定内置渠道，不可将其他渠道改为站内通知",
        ));
    }
    let name = b.name.unwrap_or_else(|| row_str(&r, "name"));
    if !valid_name(&name, 80) || name.trim().is_empty() {
        return Err(ApiError::field(t, "name", "通知名称不合法"));
    }
    let config = b.config.unwrap_or_else(|| {
        serde_json::from_str(&row_str(&r, "config_json")).unwrap_or_else(|_| json!({}))
    });
    if !config.is_object() {
        return Err(ApiError::field(t, "config", "config 必须是对象"));
    }
    validate_notification_config(&kind, &config, t)?;
    let sev = b
        .min_severity
        .unwrap_or_else(|| row_str(&r, "min_severity"));
    if !matches!(sev.as_str(), "info" | "warning" | "critical") {
        return Err(ApiError::field(
            t,
            "min_severity",
            "最低级别允许 info、warning、critical",
        ));
    }
    let enabled = b
        .enabled
        .unwrap_or_else(|| r.try_get::<i64, _>("enabled").unwrap_or(1) != 0);
    if enabled && kind == "webhook" && config["url"].as_str().unwrap_or("").trim().is_empty() {
        return Err(ApiError::field(
            t,
            "enabled",
            "Webhook 未配置 URL 时不可启用",
        ));
    }
    let secret_changed =
        b.secret.as_deref().is_some_and(|s| !s.is_empty()) || b.clear_secret.unwrap_or(false);
    let secret_enc = if b.clear_secret == Some(true) {
        None
    } else if let Some(s) = b.secret.as_deref().filter(|s| !s.is_empty()) {
        Some(
            state
                .master_key
                .seal(s.as_bytes())
                .map_err(|_| internal(t))?,
        )
    } else {
        row_opt_str(&r, "secret_enc")
    };
    // 不同渠道的 secret 语义不同（Webhook 签名密钥 vs Bark Key vs 钉钉加签），切换类型时必须重新提供，不能复用旧渠道的密钥。
    let secret_matches_kind = secret_enc.is_some() && (old_kind == kind || secret_changed);
    crate::ops_ext::validate_notification_secret(&kind, secret_matches_kind, t)?;
    sqlx::query("UPDATE notifications SET kind=?,name=?,config_json=?,secret_enc=?,min_severity=?,enabled=?,updated_at=? WHERE id=?").bind(&kind).bind(&name).bind(config.to_string()).bind(&secret_enc).bind(&sev).bind(if enabled{1}else{0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_|internal(t))?;
    // 编辑渠道后自动测试；测试失败则保存为 disabled（保留配置供修正），并返回失败原因。
    let mut test_ok: Option<bool> = None;
    let mut test_error: Option<String> = None;
    let mut test_ms: Option<i64> = None;
    if enabled && kind != "inapp" {
        if let Some(res) = crate::ops_ext::probe_notification_channel(&state, &id).await {
            match res {
                Ok(ms) => {
                    test_ok = Some(true);
                    test_ms = Some(ms);
                }
                Err(e) => {
                    test_ok = Some(false);
                    test_error = Some(e);
                    let _ = sqlx::query(
                        "UPDATE notifications SET enabled = 0, updated_at = ? WHERE id = ?",
                    )
                    .bind(iso_now())
                    .bind(&id)
                    .execute(&state.pool)
                    .await;
                }
            }
        }
    }
    let final_enabled = if test_ok == Some(false) {
        false
    } else {
        enabled
    };
    audit_action(&state,&headers,&ctx,"notification.update","notification",Some(&id),json!({"kind":kind,"enabled":final_enabled,"secret_changed":secret_changed,"test_ok":test_ok})).await;
    Ok(Json(
        json!({"id":id,"kind":kind,"name":name,"enabled":final_enabled,"min_severity":sev,"test_ok":test_ok,"test_error":test_error,"test_ms":test_ms}),
    ))
}
fn validate_notification_config(kind: &str, c: &Value, t: &str) -> Result<(), ApiError> {
    crate::ops_ext::validate_notification_config(kind, c, t)
}
pub async fn notification_delivery_log(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let nid = q.get("notification_id").filter(|s| !s.is_empty());
    let rows = if let Some(id) = nid {
        sqlx::query("SELECT id,notification_id,severity,title,body,status,error,created_at,sent_at,retry_count FROM notification_events WHERE notification_id=? ORDER BY created_at DESC LIMIT ?").bind(id).bind(limit).fetch_all(&state.pool).await.map_err(|_|internal(t))?
    } else {
        sqlx::query("SELECT id,notification_id,severity,title,body,status,error,created_at,sent_at,retry_count FROM notification_events ORDER BY created_at DESC LIMIT ?").bind(limit).fetch_all(&state.pool).await.map_err(|_|internal(t))?
    };
    let operator_view = matches!(ctx.effective_role, crate::auth::Role::Operator);
    Ok(Json(
        json!({"items":rows.iter().map(|r| { let body = row_str(r,"body"); let error = row_opt_str(r,"error"); json!({"id":row_str(r,"id"),"notification_id":row_opt_str(r,"notification_id"),"severity":row_str(r,"severity"),"title":row_str(r,"title"),"body": if operator_view { crate::ops_ext::mask_emails(&body) } else { body },"status":row_str(r,"status"),"error":error.map(|e| if operator_view { crate::ops_ext::mask_emails(&e) } else { e }),"created_at":row_str(r,"created_at"),"sent_at":row_opt_str(r,"sent_at"),"retry_count":r.try_get::<i64,_>("retry_count").unwrap_or(0)}) }).collect::<Vec<_>>()}),
    ))
}

// ---------- A-94 shell tasks & task run history ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellTaskReq {
    pub name: String,
    pub command: String,
    pub schedule: String,
    #[serde(default = "default_run_as")]
    pub run_as: String,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: i64,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default = "default_keep")]
    pub keep_runs: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_run_as() -> String {
    "owner".into()
}
fn default_timeout() -> i64 {
    300
}
fn default_keep() -> i64 {
    20
}
fn valid_shell_task(b: &ShellTaskReq, t: &str) -> Result<(), ApiError> {
    if b.name.trim().is_empty() || b.name.chars().count() > 64 {
        return Err(ApiError::field(t, "name", "名称长度必须 1–64"));
    }
    let cmd = b.command.trim();
    if cmd.is_empty() || cmd.len() > 4096 {
        return Err(ApiError::field(t, "command", "命令长度必须 1–4096"));
    }
    if !valid_cron(&b.schedule) {
        return Err(ApiError::field(
            t,
            "schedule",
            "Cron 表达式必须为 5 段（分 时 日 月 周）",
        ));
    }
    if !matches!(b.run_as.as_str(), "owner" | "root") {
        return Err(ApiError::field(t, "run_as", "run_as 允许 owner 或 root"));
    }
    if !(1..=86400).contains(&b.timeout_seconds) {
        return Err(ApiError::field(t, "timeout_seconds", "超时允许 1–86400 秒"));
    }
    if !(1..=100).contains(&b.keep_runs) {
        return Err(ApiError::field(t, "keep_runs", "保留输出份数允许 1–100"));
    }
    if b.env.len() > 5 {
        return Err(ApiError::field(t, "env", "环境变量最多 5 组"));
    }
    let mut total = 0;
    for (k, v) in &b.env {
        if k.is_empty()
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || k.starts_with(|c: char| c.is_ascii_digit())
        {
            return Err(ApiError::field(t, "env", "环境变量名不合法"));
        }
        total += k.len() + v.len();
        if v.contains('\0') {
            return Err(ApiError::field(t, "env", "环境变量值含非法字符"));
        }
    }
    if total > 1024 {
        return Err(ApiError::field(t, "env", "环境变量总长度超过 1024"));
    }
    Ok(())
}
pub fn valid_cron(expr: &str) -> bool {
    crate::cron::valid_cron(expr)
}

pub fn cron_matches(expr: &str, dt: chrono::DateTime<chrono::Utc>) -> bool {
    crate::cron::cron_matches(expr, dt)
}

pub async fn create_shell_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<ShellTaskReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅所有者可创建 shell 任务",
        ));
    }
    valid_shell_task(&b, t)?;
    let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_tasks WHERE action='shell'")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if cnt >= 50 {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-TASK-LIMIT",
            "shell 任务已达上限 50",
            "",
        ));
    }
    let dup: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_tasks WHERE name=?")
        .bind(b.name.trim())
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if dup > 0 {
        return Err(ApiError::field(t, "name", "任务名称已存在"));
    }
    let id = new_id();
    let now = iso_now();
    let payload = json!({"command":b.command.trim(),"run_as":b.run_as,"timeout_seconds":b.timeout_seconds,"env":b.env,"keep_runs":b.keep_runs});
    sqlx::query("INSERT INTO scheduled_tasks (id,name,schedule,action,payload_json,enabled,created_at,updated_at) VALUES (?,?,?,'shell',?,?,?,?)").bind(&id).bind(b.name.trim()).bind(b.schedule.split_whitespace().collect::<Vec<_>>().join(" ")).bind(payload.to_string()).bind(if b.enabled{1}else{0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.create",
        "scheduled_task",
        Some(&id),
        json!({"name":b.name,"run_as":b.run_as,"schedule":b.schedule}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id":id,"name":b.name,"action":"shell","schedule":b.schedule,"next_run":next_run_hint(&b.schedule)}),
        ),
    ))
}
fn next_run_hint(expr: &str) -> Option<String> {
    crate::cron::CronSchedule::parse(expr)
        .ok()
        .and_then(|s| s.next_after(chrono::Utc::now()))
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskEditReq {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub run_as: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<i64>,
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,
    #[serde(default)]
    pub keep_runs: Option<i64>,
}
pub async fn edit_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<TaskEditReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    let r = sqlx::query(
        "SELECT name,schedule,action,payload_json,enabled FROM scheduled_tasks WHERE id=?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(t))?
    .ok_or_else(|| nf(t, "定时任务"))?;
    let action = row_str(&r, "action");
    let shell = action == "shell";
    let is_owner = ctx.effective_role == crate::auth::Role::Owner;
    if !shell
        && (b.command.is_some()
            || b.run_as.is_some()
            || b.timeout_seconds.is_some()
            || b.env.is_some()
            || b.keep_runs.is_some())
    {
        return Err(ApiError::field(
            t,
            "action",
            "内置任务只允许修改名称、计划与启用状态",
        ));
    }
    if shell && !is_owner && b.command.is_some() {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅所有者可修改 shell 命令",
        ));
    }
    let name = b.name.unwrap_or_else(|| row_str(&r, "name"));
    if !valid_name(&name, 64) || name.trim().is_empty() {
        return Err(ApiError::field(t, "name", "任务名称不合法"));
    }
    let schedule = b.schedule.unwrap_or_else(|| row_str(&r, "schedule"));
    if !valid_cron(&schedule) {
        return Err(ApiError::field(t, "schedule", "Cron 表达式必须为 5 段"));
    }
    let enabled = b
        .enabled
        .unwrap_or_else(|| r.try_get::<i64, _>("enabled").unwrap_or(1) != 0);
    let mut payload: Value =
        serde_json::from_str(&row_str(&r, "payload_json")).unwrap_or_else(|_| json!({}));
    if shell {
        payload["command"] = json!(
            b.command
                .unwrap_or_else(|| payload["command"].as_str().unwrap_or("").to_string())
                .trim()
        );
        payload["run_as"] = json!(
            b.run_as
                .unwrap_or_else(|| payload["run_as"].as_str().unwrap_or("owner").to_string())
        );
        payload["timeout_seconds"] = json!(
            b.timeout_seconds
                .unwrap_or_else(|| payload["timeout_seconds"].as_i64().unwrap_or(300))
        );
        if let Some(e) = b.env {
            payload["env"] = json!(e);
        }
        payload["keep_runs"] = json!(
            b.keep_runs
                .unwrap_or_else(|| payload["keep_runs"].as_i64().unwrap_or(20))
        );
        let check = ShellTaskReq {
            name: name.clone(),
            command: payload["command"].as_str().unwrap_or("").into(),
            schedule: schedule.clone(),
            run_as: payload["run_as"].as_str().unwrap_or("owner").into(),
            timeout_seconds: payload["timeout_seconds"].as_i64().unwrap_or(300),
            env: serde_json::from_value(payload["env"].clone()).unwrap_or_default(),
            keep_runs: payload["keep_runs"].as_i64().unwrap_or(20),
            enabled,
        };
        valid_shell_task(&check, t)?;
    }
    sqlx::query("UPDATE scheduled_tasks SET name=?,schedule=?,payload_json=?,enabled=?,updated_at=? WHERE id=?").bind(name.trim()).bind(schedule.split_whitespace().collect::<Vec<_>>().join(" ")).bind(payload.to_string()).bind(if enabled{1}else{0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.update",
        "scheduled_task",
        Some(&id),
        json!({"schedule":schedule,"enabled":enabled}),
    )
    .await;
    Ok(Json(
        json!({"id":id,"name":name.trim(),"schedule":schedule,"enabled":enabled,"payload":payload}),
    ))
}
pub async fn copy_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    let r = sqlx::query("SELECT name,schedule,action,payload_json FROM scheduled_tasks WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "定时任务"))?;
    let base = row_str(&r, "name");
    let mut name = format!("{base} 副本");
    let mut n = 0;
    while sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM scheduled_tasks WHERE name=?")
        .bind(&name)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0)
        > 0
    {
        n += 1;
        name = format!("{base} 副本 {n}");
        if name.chars().count() > 64 {
            name = format!("{} 副本{}", base.chars().take(50).collect::<String>(), n);
        }
    }
    let nid = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO scheduled_tasks (id,name,schedule,action,payload_json,enabled,created_at,updated_at) VALUES (?,?,?,?,?,0,?,?)").bind(&nid).bind(&name).bind(row_str(&r,"schedule")).bind(row_str(&r,"action")).bind(row_str(&r,"payload_json")).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.copy",
        "scheduled_task",
        Some(&nid),
        json!({"source":id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":nid,"name":name,"enabled":false})),
    ))
}
pub async fn cancel_task_run(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((id, run_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    let r = sqlx::query("SELECT state FROM scheduled_task_runs WHERE id=? AND task_id=?")
        .bind(&run_id)
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "任务运行"))?;
    if row_str(&r, "state") != "running" {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-TASK-STATE",
            "运行已结束",
            "只能取消正在运行的实例",
        ));
    }
    let unit = format!("linas-task-{run_id}");
    let out = priv_exec(
        &state,
        "systemctl",
        &[
            "kill".into(),
            "--kill-whom=all".into(),
            "-s".into(),
            "SIGKILL".into(),
            unit.clone(),
        ],
        None,
        t,
    )
    .await;
    let _ = out;
    let out = priv_exec(&state, "systemctl", &["stop".into(), unit], None, t).await?;
    if !out.ok {
        let _ = out;
    }
    let now = iso_now();
    sqlx::query(
        "UPDATE scheduled_task_runs SET state='cancelled',cancelled_at=?,finished_at=? WHERE id=?",
    )
    .bind(&now)
    .bind(&now)
    .bind(&run_id)
    .execute(&state.pool)
    .await
    .map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.run.cancel",
        "scheduled_task_run",
        Some(&run_id),
        json!({"task_id":id}),
    )
    .await;
    Ok(Json(json!({"id":run_id,"state":"cancelled"})))
}
pub async fn list_task_runs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows=sqlx::query("SELECT id,state,substr(output,1,4096) AS output,started_at,finished_at,cancelled_at FROM scheduled_task_runs WHERE task_id=? ORDER BY started_at DESC LIMIT 20").bind(&id).fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r|json!({"id":row_str(r,"id"),"state":row_str(r,"state"),"output":row_str(r,"output"),"started_at":row_str(r,"started_at"),"finished_at":row_opt_str(r,"finished_at"),"cancelled_at":row_opt_str(r,"cancelled_at")})).collect::<Vec<_>>()}),
    ))
}
pub async fn cleanup_task_outputs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if b.confirm != "CLEANUP" {
        return Err(ApiError::field(t, "confirm", "请输入 CLEANUP 确认"));
    }
    let r = sqlx::query("SELECT payload_json FROM scheduled_tasks WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "定时任务"))?;
    let payload: Value =
        serde_json::from_str(&row_str(&r, "payload_json")).unwrap_or_else(|_| json!({}));
    let keep = payload["keep_runs"].as_i64().unwrap_or(20).clamp(1, 100);
    let res=sqlx::query("DELETE FROM scheduled_task_runs WHERE task_id=? AND id NOT IN (SELECT id FROM scheduled_task_runs WHERE task_id=? ORDER BY started_at DESC LIMIT ?)").bind(&id).bind(&id).bind(keep).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.outputs.cleanup",
        "scheduled_task",
        Some(&id),
        json!({"removed":res.rows_affected(),"keep":keep}),
    )
    .await;
    Ok(Json(json!({"removed":res.rows_affected(),"kept":keep})))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmReq {
    pub confirm: String,
}
/// Start a shell task run (real root/systemd transient unit, output tail 64KiB captured by poller).
pub async fn run_shell_task_now(
    state: &AppState,
    task_id: &str,
    trigger: &str,
    t: &str,
) -> ApiResult<String> {
    let r = sqlx::query("SELECT payload_json FROM scheduled_tasks WHERE id=? AND action='shell'")
        .bind(task_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "shell 任务"))?;
    let p: Value = serde_json::from_str(&row_str(&r, "payload_json")).unwrap_or_else(|_| json!({}));
    let command = p["command"].as_str().unwrap_or("").to_string();
    let run_as = p["run_as"].as_str().unwrap_or("owner");
    let timeout = p["timeout_seconds"].as_i64().unwrap_or(300).clamp(1, 86400);
    let env: HashMap<String, String> = serde_json::from_value(p["env"].clone()).unwrap_or_default();
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM scheduled_task_runs WHERE task_id=? AND state='running'",
    )
    .bind(task_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-TASK-BUSY",
            "任务上一实例仍在运行",
            "本次触发已跳过",
        ));
    }
    let run_id = new_id();
    let now = iso_now();
    let log_dir = "/run/linas/task-runs";
    let _ = priv_exec(
        state,
        "mkdir",
        &["-p".into(), log_dir.into(), "-m".into(), "0750".into()],
        None,
        t,
    )
    .await;
    let log_path = format!("{log_dir}/{run_id}.log");
    sqlx::query("INSERT INTO scheduled_task_runs (id,task_id,state,output,started_at) VALUES (?,?,'running','',?)").bind(&run_id).bind(task_id).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    let unit = format!("linas-task-{run_id}");
    let mut args = vec![
        "--unit".into(),
        unit.clone(),
        "--collect".into(),
        "--service-type=exec".into(),
        format!("--property=RuntimeMaxSec={timeout}"),
        format!("--property=StandardOutput=append:{log_path}"),
        format!("--property=StandardError=append:{log_path}"),
        format!("--property=TimeoutStopSec=10"),
    ];
    if run_as == "root" {
        args.push("--uid=0".into());
        args.push("--gid=0".into());
    } else {
        args.push("--uid=linas".into());
        args.push("--gid=linas".into());
        args.push("--setenv=HOME=/system-data".into());
    }
    args.push("--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    for (k, v) in env {
        args.push(format!("--setenv={k}={v}"));
    }
    args.push("/bin/sh".into());
    args.push("-c".into());
    args.push(command);
    let out = priv_exec(state, "systemd-run", &args, None, t).await;
    match out {
        Ok(o) if o.ok => {}
        Ok(o) => {
            let msg = format!("systemd-run 失败：{}", o.stderr.trim());
            let _ = sqlx::query(
                "UPDATE scheduled_task_runs SET state='failed',output=?,finished_at=? WHERE id=?",
            )
            .bind(msg.chars().take(65536).collect::<String>())
            .bind(iso_now())
            .bind(&run_id)
            .execute(&state.pool)
            .await;
            return Err(ApiError::new(
                t,
                StatusCode::BAD_GATEWAY,
                "LINAS-TASK-SPAWN",
                "任务启动失败",
                o.stderr,
            ));
        }
        Err(e) => {
            let _ = sqlx::query(
                "UPDATE scheduled_task_runs SET state='failed',output=?,finished_at=? WHERE id=?",
            )
            .bind(e.detail.chars().take(65536).collect::<String>())
            .bind(iso_now())
            .bind(&run_id)
            .execute(&state.pool)
            .await;
            return Err(e);
        }
    }
    let st = state.clone();
    let rid2 = run_id.clone();
    let unit2 = unit.clone();
    let task_owned = task_id.to_string();
    let trig_owned = trigger.to_string();
    tokio::spawn(async move {
        poll_task_run(st, rid2, unit2, task_owned, log_path, trig_owned).await;
    });
    Ok(run_id)
}
/// 只读取日志文件末尾 `max_bytes` 字节，避免长任务全文读入内存。
async fn read_log_tail(path: &str, max_bytes: u64) -> String {
    use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
    let Ok(mut f) = tokio::fs::File::open(path).await else {
        return String::new();
    };
    let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
    let skip = len.saturating_sub(max_bytes);
    if skip > 0 && f.seek(SeekFrom::Start(skip)).await.is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(max_bytes.min(len) as usize);
    if f.take(max_bytes).read_to_end(&mut buf).await.is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).to_string()
}

async fn poll_task_run(
    state: AppState,
    run_id: String,
    unit: String,
    task_id: String,
    log_path: String,
    trigger: String,
) {
    let mut last_flush = std::time::Instant::now() - Duration::from_secs(10);
    let mut not_active_streak = 0u32;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let is_active_out = match priv_exec(
            &state,
            "systemctl",
            &["is-active".into(), unit.clone()],
            None,
            "task-poll",
        )
        .await
        {
            Ok(o) => o,
            Err(e) => {
                // D-Bus 瞬时异常不能当作单元已退出，否则会把仍在运行的任务误判为失败。
                tracing::warn!(unit = %unit, error = %e.detail, "查询任务单元状态失败，本轮跳过");
                continue;
            }
        };
        let active = is_active_out.stdout.trim().to_string();
        if active == "active" || active == "activating" {
            not_active_streak = 0;
            if last_flush.elapsed() >= Duration::from_secs(10) {
                let tail = read_log_tail(&log_path, 65_536).await;
                if let Err(e) = sqlx::query(
                    "UPDATE scheduled_task_runs SET output=? WHERE id=? AND state='running'",
                )
                .bind(&tail)
                .bind(&run_id)
                .execute(&state.pool)
                .await
                {
                    tracing::warn!(run_id = %run_id, error = %e, "刷新任务运行输出失败");
                }
                last_flush = std::time::Instant::now();
            }
            continue;
        }

        not_active_streak += 1;
        let show_out = priv_exec(
            &state,
            "systemctl",
            &[
                "show".into(),
                unit.clone(),
                "-p".into(),
                "ExecMainStatus".into(),
                "-p".into(),
                "Result".into(),
            ],
            None,
            "task-poll",
        )
        .await;
        let result = match &show_out {
            Ok(o) if o.ok => o.stdout.clone(),
            _ if not_active_streak < 3 => continue,
            _ => String::new(),
        };
        if !result.contains("ExecMainStatus=") && not_active_streak < 3 {
            continue;
        }
        let tail = read_log_tail(&log_path, 65_536).await;
        let code = result
            .lines()
            .find_map(|l| l.strip_prefix("ExecMainStatus="))
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(1);
        let res = result
            .lines()
            .find_map(|l| l.strip_prefix("Result="))
            .unwrap_or("");
        let done = sqlx::query("UPDATE scheduled_task_runs SET output=?,state=?,finished_at=? WHERE id=? AND state='running'")
            .bind(&tail)
            .bind(if code == 0 { "completed" } else { "failed" })
            .bind(iso_now())
            .bind(&run_id)
            .execute(&state.pool)
            .await;
        match &done {
            Ok(r) if r.rows_affected() > 0 => {
                let now = iso_now();
                if let Err(e) = sqlx::query(
                    "UPDATE scheduled_tasks SET last_run_at=?,last_status=?,updated_at=? WHERE id=?",
                )
                .bind(&now)
                .bind(if code == 0 { "success" } else { "failed" })
                .bind(&now)
                .bind(&task_id)
                .execute(&state.pool)
                .await
                {
                    tracing::warn!(task_id = %task_id, error = %e, "更新计划任务最近状态失败");
                }
                if let Err(e) = crate::audit::record(&state.pool, &state.audit_lock, crate::audit::AuditEntry {
                    actor_type: "system",
                    actor_id: Some("scheduler"),
                    source_ip: Some("127.0.0.1"),
                    user_agent: Some("task-runner"),
                    action: "tasks.run.finish",
                    resource_type: "scheduled_task_run",
                    resource_id: Some(&run_id),
                    outcome: if code == 0 { "success" } else { "failure" },
                    reason: None,
                    metadata: json!({"exit_code": code, "result": res, "trigger": trigger, "task_id": task_id}),
                }).await
                {
                    tracing::warn!(run_id = %run_id, error = %e, "写入任务完成审计失败");
                }
                if res == "timeout" {
                    let _ = crate::monitor::evaluate_threshold(
                        &state,
                        "task-timeout",
                        "scheduled_task",
                        &task_id,
                        &format!("计划任务运行超时（{task_id}）"),
                        true,
                        json!({"run_id": run_id}),
                        "warning",
                    )
                    .await;
                }
                if let Err(e) = tokio::fs::remove_file(&log_path).await
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(log = %log_path, error = %e, "清理任务日志文件失败");
                }
                break;
            }
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(run_id = %run_id, error = %e, "回写任务终态失败，稍后重试");
            }
        }
    }
}
pub async fn run_shell_task_endpoint(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    let rid = run_shell_task_now(&state, &id, "manual", t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.run",
        "scheduled_task",
        Some(&id),
        json!({"run_id":rid,"action":"shell"}),
    )
    .await;
    Ok(Json(json!({"run_id":rid,"started":true})))
}
/// Background tick for shell tasks and keeping run outputs trimmed.
pub async fn shell_tasks_tick(state: &AppState) {
    let now = chrono::Utc::now();
    let minute = now.format("%Y-%m-%dT%H:%M").to_string();
    let rows=sqlx::query("SELECT id,schedule,last_run_at,payload_json FROM scheduled_tasks WHERE enabled=1 AND action='shell'").fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        if row_opt_str(&r, "last_run_at").is_some_and(|v| v.starts_with(&minute)) {
            continue;
        }
        if !cron_matches(&row_str(&r, "schedule"), now) {
            continue;
        }
        let _ = run_shell_task_now(state, &id, "schedule", "task-tick").await;
    }
    let tasks = sqlx::query("SELECT id,payload_json FROM scheduled_tasks WHERE action='shell'")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    for r in tasks {
        let id = row_str(&r, "id");
        let keep = serde_json::from_str::<Value>(&row_str(&r, "payload_json"))
            .ok()
            .and_then(|v| v["keep_runs"].as_i64())
            .unwrap_or(20);
        let _=sqlx::query("DELETE FROM scheduled_task_runs WHERE task_id=? AND state!='running' AND id NOT IN (SELECT id FROM scheduled_task_runs WHERE task_id=? AND state!='running' ORDER BY started_at DESC LIMIT ?)").bind(&id).bind(&id).bind(keep).execute(&state.pool).await;
    }
}

// ---------- A-96 fan policies ----------
fn read_sys(path: &str) -> Option<i64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
}
fn hwmon_temps() -> Vec<(String, String, i64)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/hwmon") {
        for e in rd.flatten() {
            let chip = e.file_name().to_string_lossy().to_string();
            if let Ok(inner) = std::fs::read_dir(e.path()) {
                for f in inner.flatten() {
                    let name = f.file_name().to_string_lossy().to_string();
                    if name.starts_with("temp") && name.ends_with("_input") {
                        if let Some(raw) = read_sys(f.path().to_string_lossy().as_ref()) {
                            out.push((chip.clone(), name, raw / 1000));
                        }
                    }
                }
            }
        }
    }
    out
}
fn hwmon_kind(chip: &str) -> String {
    std::fs::read_to_string(format!("/sys/class/hwmon/{chip}/name"))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}
fn temp_groups(temps: &[(String, String, i64)]) -> (Option<i64>, Option<i64>, Option<i64>) {
    let mut cpu = None;
    let mut disk = None;
    let mut other = None;
    for (chip, name, t) in temps {
        let kind = hwmon_kind(chip);
        let label = std::fs::read_to_string(format!(
            "/sys/class/hwmon/{chip}/{}_label",
            name.trim_end_matches("_input")
        ))
        .unwrap_or_default()
        .to_lowercase();
        if kind.contains("coretemp")
            || kind.contains("k10temp")
            || kind.contains("zenpower")
            || kind.contains("cpu")
        {
            cpu = Some(cpu.map_or(*t, |v: i64| v.max(*t)));
        } else if kind.contains("nvme")
            || kind.contains("drivetemp")
            || kind.contains("hdd")
            || label.contains("composite")
            || label.contains("drive")
        {
            disk = Some(disk.map_or(*t, |v: i64| v.max(*t)));
        } else {
            other = Some(other.map_or(*t, |v: i64| v.max(*t)));
        }
    }
    (cpu, disk, other)
}
fn control_temp_from(temps: &[(String, String, i64)]) -> Option<i64> {
    let (cpu, disk, other) = temp_groups(temps);
    match (cpu, disk, other) {
        (None, None, None) => None,
        _ => Some(
            cpu.unwrap_or(i64::MIN)
                .max(disk.unwrap_or(i64::MIN))
                .max(other.unwrap_or(i64::MIN)),
        ),
    }
}
fn safety_force_full_temps(temps: &[(String, String, i64)]) -> bool {
    let (cpu, disk, other) = temp_groups(temps);
    cpu.is_some_and(|t| t > 85) || disk.is_some_and(|t| t > 60) || other.is_some_and(|t| t > 85)
}
fn hwmon_fans() -> Vec<(String, String, i64, i64)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/hwmon") {
        for e in rd.flatten() {
            let chip = e.file_name().to_string_lossy().to_string();
            if let Ok(inner) = std::fs::read_dir(e.path()) {
                for f in inner.flatten() {
                    let name = f.file_name().to_string_lossy().to_string();
                    if name.starts_with("fan") && name.ends_with("_input") {
                        let idx = name.trim_start_matches("fan").trim_end_matches("_input");
                        let rpm = read_sys(f.path().to_string_lossy().as_ref()).unwrap_or(0);
                        let pwm =
                            read_sys(&format!("/sys/class/hwmon/{chip}/pwm{idx}")).unwrap_or(-1);
                        out.push((chip.clone(), format!("pwm{idx}"), rpm, pwm));
                    }
                }
            }
        }
    }
    out
}
fn preset_pwm(preset: &str) -> i64 {
    match preset {
        "silent" => 64,
        "performance" => 220,
        _ => 140,
    }
}
fn pct_to_pwm(pct: i64) -> i64 {
    ((pct * 255 + 50) / 100).clamp(0, 255)
}
fn preset_curve(preset: &str) -> Vec<Value> {
    let pts: &[(i64, i64)] = match preset {
        "silent" => &[(30, 30), (45, 30), (65, 70), (75, 100), (90, 100)],
        "performance" => &[(30, 50), (40, 50), (60, 100), (90, 100)],
        _ => &[(30, 35), (40, 35), (65, 80), (75, 100), (90, 100)],
    };
    pts.iter()
        .map(|(t, pct)| json!({"temp_c": t, "pwm": pct_to_pwm(*pct)}))
        .collect()
}
fn parse_curve(raw: &[Value], t: &str) -> ApiResult<Vec<Value>> {
    if raw.len() < 2 || raw.len() > 6 {
        return Err(ApiError::field(t, "curve", "曲线需要 2–6 个温度点"));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut prev_t = i64::MIN;
    let mut prev_p = i64::MIN;
    for p in raw {
        let tc = p
            .get("temp_c")
            .or_else(|| p.get("temp"))
            .and_then(Value::as_i64)
            .ok_or_else(|| ApiError::field(t, "curve", "曲线点缺少 temp_c"))?;
        if !(30..=90).contains(&tc) {
            return Err(ApiError::field(t, "curve", "温度点允许 30–90°C"));
        }
        let pwm = if let Some(duty) = p.get("duty_pct").and_then(Value::as_i64) {
            if !(20..=100).contains(&duty) {
                return Err(ApiError::field(t, "curve", "占空比允许 20%–100%"));
            }
            pct_to_pwm(duty)
        } else {
            let pwm = p
                .get("pwm")
                .and_then(Value::as_i64)
                .ok_or_else(|| ApiError::field(t, "curve", "曲线点缺少 pwm 或 duty_pct"))?;
            if !(20..=255).contains(&pwm) {
                return Err(ApiError::field(t, "curve", "占空比允许 20%–100%（51–255）"));
            }
            pwm
        };
        if tc <= prev_t {
            return Err(ApiError::field(t, "curve", "温度点必须严格递增"));
        }
        if pwm < prev_p {
            return Err(ApiError::field(t, "curve", "占空比必须随温度单调不减"));
        }
        prev_t = tc;
        prev_p = pwm;
        out.push(json!({"temp_c": tc, "pwm": pwm}));
    }
    Ok(out)
}
fn eval_curve(curve: &[Value], temp_c: i64) -> i64 {
    let pts: Vec<(i64, i64)> = curve
        .iter()
        .filter_map(|p| Some((p.get("temp_c")?.as_i64()?, p.get("pwm")?.as_i64()?)))
        .collect();
    if pts.is_empty() {
        return 140;
    }
    if temp_c <= pts[0].0 {
        return pts[0].1;
    }
    for w in pts.windows(2) {
        let (t0, p0) = w[0];
        let (t1, p1) = w[1];
        if temp_c <= t1 {
            return (p0 as f64 + (temp_c - t0) as f64 / (t1 - t0).max(1) as f64 * (p1 - p0) as f64)
                .round() as i64;
        }
    }
    pts.last().map(|p| p.1).unwrap_or(140)
}
fn safe_mode_pwm(temp_c: i64) -> i64 {
    if temp_c >= 85 {
        255
    } else if temp_c <= 60 {
        pct_to_pwm(50)
    } else {
        (pct_to_pwm(50) as f64 + (temp_c - 60) as f64 / 25.0 * (255 - pct_to_pwm(50)) as f64)
            .round() as i64
    }
}
fn max_temp_now() -> Option<i64> {
    control_temp_from(&hwmon_temps())
}
async fn apply_policy_raw(
    state: &AppState,
    chip: &str,
    fan: &str,
    mode: &str,
    manual_pwm: i64,
    curve: &[Value],
    min_pwm: i64,
    max_pwm: i64,
    temp_c: i64,
    t: &str,
) -> ApiResult<i64> {
    let pwm_path = format!("/sys/class/hwmon/{chip}/{fan}");
    if !std::path::Path::new(&pwm_path).exists() {
        return Err(ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-HW-UNSUPPORTED",
            "PWM 不可控制",
            "该主板未暴露可写 PWM 通道",
        ));
    }
    let en = format!(
        "/sys/class/hwmon/{chip}/{}_enable",
        fan.trim_start_matches("pwm")
    );
    match mode {
        "auto" => {
            if std::path::Path::new(&en).exists() {
                priv_write_file(state, &en, "2", 0o644, t)
                    .await
                    .map_err(|_| {
                        ApiError::new(
                            t,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-FAN-WRITE",
                            "恢复固件自动失败",
                            "写入 pwm_enable=2 失败",
                        )
                    })?;
            }
            Ok(-1)
        }
        "manual" | "curve" => {
            let target = if mode == "manual" {
                manual_pwm
            } else if temp_c >= 85 {
                255
            } else {
                eval_curve(curve, temp_c)
            };
            let target = target.clamp(min_pwm, max_pwm).clamp(0, 255);
            if std::path::Path::new(&en).exists() {
                priv_write_file(state, &en, "1", 0o644, t)
                    .await
                    .map_err(|_| {
                        ApiError::new(
                            t,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-FAN-WRITE",
                            "写入 PWM 使能失败",
                            "写入 pwm_enable=1 失败，保持原策略",
                        )
                    })?;
            }
            if let Err(_) = priv_write_file(state, &pwm_path, &target.to_string(), 0o644, t).await {
                if std::path::Path::new(&en).exists() {
                    let _ = priv_write_file(state, &en, "2", 0o644, t).await;
                }
                return Err(ApiError::new(
                    t,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-FAN-WRITE",
                    "写入 PWM 失败，已恢复原策略",
                    format!("写入 {pwm_path}={target} 失败，已尝试交还固件自动"),
                ));
            }
            Ok(target)
        }
        _ => Err(ApiError::field(t, "mode", "mode 允许 auto、manual、curve")),
    }
}
pub async fn list_fan_policies(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let control_enabled = get_setting(&state.pool, "fans.control_enabled")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let safe_mode = get_setting(&state.pool, "fans.safe_mode")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let temps = hwmon_temps();
    let max_temp = control_temp_from(&temps);
    let (cpu_temp, disk_temp, _) = temp_groups(&temps);
    let rows = sqlx::query("SELECT chip,fan,mode,preset,curve_json,min_pwm,max_pwm,temp_threshold_c,hysteresis_c,manual_pwm,last_pwm,last_temp_c,applied_status,applied_error,last_applied_at,updated_by,updated_at FROM fan_policies ORDER BY chip,fan").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    let tests = sqlx::query(
        "SELECT chip,fan,pwm,started_at,ends_at,started_by FROM fan_tests ORDER BY started_at",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let fans = hwmon_fans();
    let items: Vec<Value> = fans.iter().map(|(chip, fan, rpm, pwm)| {
        let row = rows.iter().find(|r| row_str(r, "chip") == *chip && row_str(r, "fan") == *fan);
        let test = tests.iter().find(|r| row_str(r, "chip") == *chip && row_str(r, "fan") == *fan);
        json!({
            "chip": chip, "fan": fan, "controllable": *pwm >= 0, "rpm": rpm, "pwm": if *pwm >= 0 { Some(*pwm) } else { None },
            "test": test.map(|r| json!({"pwm": r.try_get::<i64,_>("pwm").unwrap_or(0), "started_at": row_str(r, "started_at"), "ends_at": row_str(r, "ends_at"), "started_by": row_str(r, "started_by")})),
            "policy": row.map(|r| json!({
                "mode": row_str(r, "mode"), "preset": row_str(r, "preset"),
                "curve": serde_json::from_str::<Value>(&row_str(r, "curve_json")).unwrap_or(json!([])),
                "min_pwm": r.try_get::<i64,_>("min_pwm").unwrap_or(51), "max_pwm": r.try_get::<i64,_>("max_pwm").unwrap_or(255),
                "temp_threshold_c": r.try_get::<i64,_>("temp_threshold_c").unwrap_or(75), "hysteresis_c": r.try_get::<i64,_>("hysteresis_c").unwrap_or(3),
                "manual_pwm": r.try_get::<i64,_>("manual_pwm").unwrap_or(140), "last_pwm": r.try_get::<Option<i64>,_>("last_pwm").ok().flatten(),
                "last_temp_c": r.try_get::<Option<i64>,_>("last_temp_c").ok().flatten(), "applied_status": row_str(r, "applied_status"),
                "applied_error": row_opt_str(r, "applied_error"), "last_applied_at": row_opt_str(r, "last_applied_at"),
                "updated_by": row_str(r, "updated_by"), "updated_at": row_str(r, "updated_at")
            }))
        })
    }).collect();
    Ok(Json(
        json!({"control_enabled": control_enabled, "safe_mode": safe_mode, "max_temp_c": max_temp, "cpu_temp_c": cpu_temp, "disk_temp_c": disk_temp, "safety_forced": safety_force_full_temps(&temps), "fans": items,
        "safety": {"cpu_force_full_c": 85, "disk_force_full_c": 60, "read_failure_seconds": 10, "min_curve_points": 2, "max_curve_points": 6, "hysteresis_min_c": 2, "hysteresis_max_c": 10}}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanPolicyReq {
    pub mode: String,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub curve: Option<Vec<Value>>,
    #[serde(default)]
    pub min_pwm: Option<i64>,
    #[serde(default)]
    pub max_pwm: Option<i64>,
    #[serde(default)]
    pub temp_threshold_c: Option<i64>,
    #[serde(default)]
    pub hysteresis_c: Option<i64>,
    #[serde(default)]
    pub manual_pwm: Option<i64>,
    #[serde(default)]
    pub duty_pct: Option<i64>,
    #[serde(default)]
    pub confirm: Option<String>,
}
pub async fn put_fan_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((chip, fan)): AxPath<(String, String)>,
    NasJson(b): NasJson<FanPolicyReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            t,
            "LINAS-OWNER-REQUIRED",
            "仅所有者可修改风扇策略",
        ));
    }
    if !chip
        .strip_prefix("hwmon")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        || !fan
            .strip_prefix("pwm")
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(ApiError::field(t, "fan", "风扇 PWM 路径不合法"));
    }
    if !std::path::Path::new(&format!("/sys/class/hwmon/{chip}/{fan}")).exists() {
        return Err(nf(t, "PWM 控制点"));
    }
    if !matches!(b.mode.as_str(), "auto" | "manual" | "curve") {
        return Err(ApiError::field(t, "mode", "mode 允许 auto、manual、curve"));
    }
    let old = sqlx::query("SELECT preset,curve_json,min_pwm,max_pwm,temp_threshold_c,hysteresis_c,manual_pwm FROM fan_policies WHERE chip=? AND fan=?").bind(&chip).bind(&fan).fetch_optional(&state.pool).await.map_err(|_| internal(t))?;
    let preset = b
        .preset
        .clone()
        .or_else(|| old.as_ref().map(|r| row_str(r, "preset")))
        .unwrap_or_else(|| "balanced".into());
    if !matches!(
        preset.as_str(),
        "silent" | "balanced" | "performance" | "custom"
    ) {
        return Err(ApiError::field(
            t,
            "preset",
            "preset 允许 silent、balanced、performance、custom",
        ));
    }
    let enabled = get_setting(&state.pool, "fans.control_enabled")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if b.mode != "auto" && !enabled {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-FANS-DISABLED",
            "风扇控制总开关未开启",
            "请先开启风扇控制总开关并确认风险",
        ));
    }
    if b.mode == "manual" && b.confirm.as_deref() != Some("FAN PWM") {
        return Err(ApiError::field(
            t,
            "confirm",
            "手动模式需要输入 FAN PWM 确认",
        ));
    }
    let curve = if let Some(c) = &b.curve {
        parse_curve(c, t)?
    } else if let Some(r) = &old {
        let existing: Vec<Value> =
            serde_json::from_str(&row_str(r, "curve_json")).unwrap_or_default();
        if existing.is_empty() {
            preset_curve(&preset)
        } else {
            existing
        }
    } else {
        preset_curve(&preset)
    };
    if b.mode == "curve" && b.curve.is_none() && curve.is_empty() {
        return Err(ApiError::field(t, "curve", "曲线为空"));
    }
    let min_pwm = b
        .min_pwm
        .or_else(|| {
            old.as_ref()
                .and_then(|r| r.try_get::<i64, _>("min_pwm").ok())
        })
        .unwrap_or(51)
        .clamp(0, 255);
    let max_pwm = b
        .max_pwm
        .or_else(|| {
            old.as_ref()
                .and_then(|r| r.try_get::<i64, _>("max_pwm").ok())
        })
        .unwrap_or(255)
        .clamp(0, 255);
    let threshold = b
        .temp_threshold_c
        .or_else(|| {
            old.as_ref()
                .and_then(|r| r.try_get::<i64, _>("temp_threshold_c").ok())
        })
        .unwrap_or(75);
    if min_pwm > max_pwm || !(40..=90).contains(&threshold) {
        return Err(ApiError::field(t, "max_pwm", "PWM 上下限或温度阈值不合法"));
    }
    let hysteresis = b
        .hysteresis_c
        .or_else(|| {
            old.as_ref()
                .and_then(|r| r.try_get::<i64, _>("hysteresis_c").ok())
        })
        .unwrap_or(3);
    if !(2..=10).contains(&hysteresis) {
        return Err(ApiError::field(t, "hysteresis_c", "迟滞允许 2–10°C"));
    }
    let manual_pwm = if let Some(p) = b.manual_pwm {
        if !(20..=255).contains(&p) {
            return Err(ApiError::field(
                t,
                "manual_pwm",
                "手动占空比允许 20%–100%（51–255）",
            ));
        }
        p
    } else if let Some(d) = b.duty_pct {
        if !(20..=100).contains(&d) {
            return Err(ApiError::field(t, "duty_pct", "占空比允许 20%–100%"));
        }
        pct_to_pwm(d)
    } else {
        old.as_ref()
            .and_then(|r| r.try_get::<i64, _>("manual_pwm").ok())
            .unwrap_or_else(|| preset_pwm(&preset))
    };
    let temps = hwmon_temps();
    let temp_c = control_temp_from(&temps).unwrap_or(-1);
    let forced = safety_force_full_temps(&temps);
    if b.mode != "auto" && temp_c < 0 {
        return Err(ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-FAN-NO-SENSOR",
            "无可用温度传感器",
            "传感器不可读时拒绝应用策略",
        ));
    }
    let apply_temp = if forced { 100 } else { temp_c.max(0) };
    let written = apply_policy_raw(
        &state,
        &chip,
        &fan,
        &b.mode,
        manual_pwm,
        &curve,
        if forced { 255 } else { min_pwm },
        255,
        apply_temp,
        t,
    )
    .await?;
    let now = iso_now();
    sqlx::query("INSERT INTO fan_policies (id,chip,fan,mode,preset,curve_json,min_pwm,max_pwm,temp_threshold_c,hysteresis_c,manual_pwm,last_pwm,last_temp_c,applied_status,applied_error,last_applied_at,updated_by,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(chip,fan) DO UPDATE SET mode=excluded.mode,preset=excluded.preset,curve_json=excluded.curve_json,min_pwm=excluded.min_pwm,max_pwm=excluded.max_pwm,temp_threshold_c=excluded.temp_threshold_c,hysteresis_c=excluded.hysteresis_c,manual_pwm=excluded.manual_pwm,last_pwm=excluded.last_pwm,last_temp_c=excluded.last_temp_c,applied_status=excluded.applied_status,applied_error=excluded.applied_error,last_applied_at=excluded.last_applied_at,updated_by=excluded.updated_by,updated_at=excluded.updated_at")
        .bind(new_id()).bind(&chip).bind(&fan).bind(&b.mode).bind(&preset).bind(json!(curve).to_string()).bind(min_pwm).bind(max_pwm).bind(threshold).bind(hysteresis).bind(manual_pwm).bind(if written >= 0 { Some(written) } else { None }).bind(if b.mode == "auto" { None } else { Some(temp_c) }).bind("applied").bind("").bind(&now).bind(&ctx.user.id).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(t))?;
    let _ = sqlx::query("DELETE FROM fan_tests WHERE chip=? AND fan=?")
        .bind(&chip)
        .bind(&fan)
        .execute(&state.pool)
        .await;
    if b.mode != "auto" {
        let _ = put_setting(&state.pool, "fans.safe_mode", &json!(false), &ctx.user.id).await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.fan.policy",
        "fan",
        Some(&format!("{chip}/{fan}")),
        json!({"mode": b.mode, "preset": preset, "pwm": written, "hysteresis_c": hysteresis}),
    )
    .await;
    Ok(Json(
        json!({"chip": chip, "fan": fan, "mode": b.mode, "preset": preset, "pwm": if written >= 0 { Some(written) } else { None }, "applied": "applied"}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanToggleReq {
    pub enabled: bool,
    pub confirm: String,
}
pub async fn toggle_fan_control(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<FanToggleReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            t,
            "LINAS-OWNER-REQUIRED",
            "仅所有者可切换风扇控制总开关",
        ));
    }
    if b.confirm != "FAN CONTROL" {
        return Err(ApiError::field(t, "confirm", "请输入 FAN CONTROL 确认"));
    }
    if b.enabled {
        let controllable: Vec<_> = hwmon_fans()
            .into_iter()
            .filter(|(_, _, _, pwm)| *pwm >= 0)
            .collect();
        if controllable.is_empty() {
            return Err(ApiError::new(
                t,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-HW-UNSUPPORTED",
                "此设备风扇由 BIOS/EC 控制",
                "hwmon 未暴露可写 PWM 通道",
            ));
        }
        let temps = hwmon_temps();
        let (cpu, disk, _) = temp_groups(&temps);
        let temp = control_temp_from(&temps).ok_or_else(|| {
            ApiError::new(
                t,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-FAN-NO-SENSOR",
                "未检测到温度传感器",
                "无法开启风扇控制",
            )
        })?;
        if cpu.is_none() {
            return Err(ApiError::new(
                t,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-FAN-NO-CPU-SENSOR",
                "未检测到 CPU 温度传感器",
                "开启风扇控制前必须可读 CPU 封装/核心温度传感器",
            ));
        }
        if disk.is_none() {
            return Err(ApiError::new(
                t,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-FAN-NO-DISK-SENSOR",
                "未检测到硬盘温度传感器",
                "开启风扇控制前至少需要 1 个可读硬盘温度传感器",
            ));
        }
        put_setting(
            &state.pool,
            "fans.control_enabled",
            &json!(true),
            &ctx.user.id,
        )
        .await
        .map_err(|_| internal(t))?;
        put_setting(&state.pool, "fans.safe_mode", &json!(true), &ctx.user.id)
            .await
            .map_err(|_| internal(t))?;
        for (chip, fan, _, _) in controllable {
            let target = safe_mode_pwm(temp);
            let _ = apply_policy_raw(&state, &chip, &fan, "manual", target, &[], 51, 255, temp, t)
                .await;
        }
    } else {
        put_setting(
            &state.pool,
            "fans.control_enabled",
            &json!(false),
            &ctx.user.id,
        )
        .await
        .map_err(|_| internal(t))?;
        put_setting(&state.pool, "fans.safe_mode", &json!(false), &ctx.user.id)
            .await
            .map_err(|_| internal(t))?;
        let _ = sqlx::query("DELETE FROM fan_tests")
            .execute(&state.pool)
            .await;
        for (chip, fan, _, pwm) in hwmon_fans() {
            if pwm >= 0 {
                let _ = apply_policy_raw(&state, &chip, &fan, "auto", 0, &[], 0, 255, 0, t).await;
            }
        }
        let _ = sqlx::query("UPDATE fan_policies SET mode='auto',last_pwm=NULL,applied_status='applied',applied_error='',updated_at=?").bind(iso_now()).execute(&state.pool).await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.fan.control",
        "fan_policy",
        None,
        json!({"enabled": b.enabled}),
    )
    .await;
    Ok(Json(
        json!({"control_enabled": b.enabled, "safe_mode": b.enabled}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanPresetReq {
    pub preset: String,
}
pub async fn apply_fan_preset(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<FanPresetReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            t,
            "LINAS-OWNER-REQUIRED",
            "仅所有者可修改风扇策略",
        ));
    }
    if !matches!(b.preset.as_str(), "silent" | "balanced" | "performance") {
        return Err(ApiError::field(
            t,
            "preset",
            "preset 允许 silent、balanced、performance",
        ));
    }
    let enabled = get_setting(&state.pool, "fans.control_enabled")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !enabled {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-FANS-DISABLED",
            "风扇控制总开关未开启",
            "请先开启风扇控制总开关并确认风险",
        ));
    }
    let temps = hwmon_temps();
    let temp = control_temp_from(&temps).ok_or_else(|| {
        ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-FAN-NO-SENSOR",
            "无可用温度传感器",
            "传感器不可读时拒绝应用策略",
        )
    })?;
    let forced = safety_force_full_temps(&temps);
    let fans: Vec<_> = hwmon_fans()
        .into_iter()
        .filter(|(_, _, _, pwm)| *pwm >= 0)
        .collect();
    if fans.is_empty() {
        return Err(ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-HW-UNSUPPORTED",
            "此设备风扇由 BIOS/EC 控制",
            "hwmon 未暴露可写 PWM 通道",
        ));
    }
    let curve = preset_curve(&b.preset);
    let now = iso_now();
    let mut applied = Vec::new();
    let mut failed = Vec::new();
    for (chip, fan, _, _) in fans {
        match apply_policy_raw(
            &state,
            &chip,
            &fan,
            "curve",
            140,
            &curve,
            if forced { 255 } else { 51 },
            255,
            if forced { 100 } else { temp },
            t,
        )
        .await
        {
            Ok(v) => {
                sqlx::query("INSERT INTO fan_policies (id,chip,fan,mode,preset,curve_json,min_pwm,max_pwm,temp_threshold_c,hysteresis_c,manual_pwm,last_pwm,last_temp_c,applied_status,applied_error,last_applied_at,updated_by,updated_at) VALUES (?,?,?,'curve',?,?,51,255,75,3,140,?,?,'applied','',?,?,?) ON CONFLICT(chip,fan) DO UPDATE SET mode='curve',preset=excluded.preset,curve_json=excluded.curve_json,min_pwm=51,max_pwm=255,hysteresis_c=3,last_pwm=excluded.last_pwm,last_temp_c=excluded.last_temp_c,applied_status='applied',applied_error='',last_applied_at=excluded.last_applied_at,updated_by=excluded.updated_by,updated_at=excluded.updated_at")
                    .bind(new_id()).bind(&chip).bind(&fan).bind(&b.preset).bind(json!(curve).to_string()).bind(Some(v)).bind(Some(temp)).bind(&now).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.ok();
                applied.push(format!("{chip}/{fan}"));
            }
            Err(e) => failed.push(json!({"chip": chip, "fan": fan, "error": e.detail})),
        }
    }
    let _ = sqlx::query("DELETE FROM fan_tests")
        .execute(&state.pool)
        .await;
    let _ = put_setting(&state.pool, "fans.safe_mode", &json!(false), &ctx.user.id).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.fan.preset",
        "fan",
        None,
        json!({"preset": b.preset, "applied": applied, "failed": failed.len()}),
    )
    .await;
    if applied.is_empty() {
        return Err(ApiError::new(
            t,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-FAN-WRITE",
            "风扇预设应用失败",
            format!("{} 个通道写入失败", failed.len()),
        ));
    }
    Ok(Json(
        json!({"preset": b.preset, "applied": applied, "failed": failed, "pwm_temp_c": temp}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanTestReq {
    #[serde(default)]
    pub pwm: Option<i64>,
    #[serde(default)]
    pub duty_pct: Option<i64>,
    pub seconds: i64,
    pub confirm: String,
}
pub async fn test_fan(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((chip, fan)): AxPath<(String, String)>,
    NasJson(b): NasJson<FanTestReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            t,
            "LINAS-OWNER-REQUIRED",
            "仅所有者可执行风扇手动测试",
        ));
    }
    if b.confirm != "FAN TEST" {
        return Err(ApiError::field(t, "confirm", "请输入 FAN TEST 确认"));
    }
    if !(5..=30).contains(&b.seconds) {
        return Err(ApiError::field(t, "seconds", "测试持续时间允许 5–30 秒"));
    }
    if !chip
        .strip_prefix("hwmon")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        || !fan
            .strip_prefix("pwm")
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(ApiError::field(t, "fan", "风扇 PWM 路径不合法"));
    }
    let pwm_path = format!("/sys/class/hwmon/{chip}/{fan}");
    if !std::path::Path::new(&pwm_path).exists() {
        return Err(ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-HW-UNSUPPORTED",
            "此设备风扇由 BIOS/EC 控制",
            "PWM 通道不存在",
        ));
    }
    let enabled = get_setting(&state.pool, "fans.control_enabled")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !enabled {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-FANS-DISABLED",
            "风扇控制总开关未开启",
            "请先开启风扇控制总开关",
        ));
    }
    let pwm = if let Some(p) = b.pwm {
        if !(77..=255).contains(&p) {
            return Err(ApiError::field(t, "pwm", "测试占空比允许 30%–100%"));
        }
        p
    } else if let Some(d) = b.duty_pct {
        if !(30..=100).contains(&d) {
            return Err(ApiError::field(t, "duty_pct", "测试占空比允许 30%–100%"));
        }
        pct_to_pwm(d)
    } else {
        return Err(ApiError::field(t, "pwm", "缺少 pwm 或 duty_pct"));
    };
    let temps = hwmon_temps();
    if safety_force_full_temps(&temps) {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-FAN-SAFETY-ACTIVE",
            "安全保护已触发，禁止降低风扇转速",
            "当前 CPU >85°C 或硬盘 >60°C，安全曲线优先于手动测试",
        ));
    }
    let active: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM fan_tests")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if active > 0 {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-FAN-TEST-BUSY",
            "已有风扇测试运行中",
            "同时仅允许 1 个手动测试",
        ));
    }
    let now = chrono::Utc::now();
    let ends = now + chrono::Duration::seconds(b.seconds);
    let id = new_id();
    let started = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let ends_s = ends.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    sqlx::query("INSERT INTO fan_tests (id,chip,fan,pwm,started_at,ends_at,started_by) VALUES (?,?,?,?,?,?,?)").bind(&id).bind(&chip).bind(&fan).bind(pwm).bind(&started).bind(&ends_s).bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(t))?;
    if let Err(e) = apply_policy_raw(
        &state,
        &chip,
        &fan,
        "manual",
        pwm,
        &[],
        0,
        255,
        max_temp_now().unwrap_or(0),
        t,
    )
    .await
    {
        let _ = sqlx::query("DELETE FROM fan_tests WHERE id=?")
            .bind(&id)
            .execute(&state.pool)
            .await;
        return Err(e);
    }
    let rpm = hwmon_fans()
        .into_iter()
        .find(|(c, f, _, _)| c == &chip && f == &fan)
        .map(|x| x.2)
        .unwrap_or(0);
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.fan.test",
        "fan",
        Some(&format!("{chip}/{fan}")),
        json!({"pwm": pwm, "seconds": b.seconds, "rpm": rpm}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "chip": chip, "fan": fan, "pwm": pwm, "rpm": rpm, "started_at": started, "ends_at": ends_s, "restores_after_seconds": b.seconds}),
    ))
}
async fn restore_after_test(state: &AppState, chip: &str, fan: &str) {
    let row = sqlx::query("SELECT mode,preset,curve_json,min_pwm,max_pwm,manual_pwm FROM fan_policies WHERE chip=? AND fan=?").bind(chip).bind(fan).fetch_optional(&state.pool).await.ok().flatten();
    let temp = max_temp_now().unwrap_or(0);
    if let Some(r) = row {
        let mode = row_str(&r, "mode");
        let preset = row_str(&r, "preset");
        let curve: Vec<Value> =
            serde_json::from_str(&row_str(&r, "curve_json")).unwrap_or_default();
        let _ = apply_policy_raw(
            state,
            chip,
            fan,
            &mode,
            r.try_get::<i64, _>("manual_pwm").unwrap_or(140),
            &curve,
            r.try_get::<i64, _>("min_pwm").unwrap_or(51),
            r.try_get::<i64, _>("max_pwm").unwrap_or(255),
            temp,
            "fan-test-restore",
        )
        .await;
        let _ = sqlx::query("UPDATE fan_policies SET last_pwm=CASE WHEN mode='auto' THEN NULL ELSE last_pwm END,last_applied_at=?,updated_at=? WHERE chip=? AND fan=?").bind(iso_now()).bind(iso_now()).bind(chip).bind(fan).execute(&state.pool).await;
        let _ = preset;
    } else {
        let _ = apply_policy_raw(
            state,
            chip,
            fan,
            "auto",
            0,
            &[],
            0,
            255,
            temp,
            "fan-test-restore",
        )
        .await;
    }
}
pub async fn fans_policy_tick(state: &AppState) {
    let enabled = get_setting(&state.pool, "fans.control_enabled")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !enabled {
        return;
    }
    let temps = hwmon_temps();
    let (cpu_temp, disk_temp, _) = temp_groups(&temps);
    let _ = (&cpu_temp, &disk_temp);
    if temps.is_empty() {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let since = get_setting(&state.pool, "fans.sensor_fail_since")
            .await
            .and_then(|v| v.as_i64());
        if since.is_none() {
            let _ = put_setting(
                &state.pool,
                "fans.sensor_fail_since",
                &json!(now_ms),
                "fan-tick",
            )
            .await;
            return;
        }
        if now_ms - since.unwrap_or(now_ms) < 10_000 {
            return;
        }
        for (chip, fan, _, pwm) in hwmon_fans() {
            if pwm >= 0 {
                let _ = apply_policy_raw(
                    state,
                    &chip,
                    &fan,
                    "manual",
                    255,
                    &[],
                    0,
                    255,
                    85,
                    "fan-tick",
                )
                .await;
            }
        }
        let alerted = get_setting(&state.pool, "fans.sensor_fail_alerted")
            .await
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !alerted {
            let _ = put_setting(
                &state.pool,
                "fans.sensor_fail_alerted",
                &json!(true),
                "fan-tick",
            )
            .await;
            crate::monitor::evaluate_threshold(
                state,
                "fan-sensor-lost",
                "fan",
                "hwmon",
                "温度传感器读取失败超过 10 秒，风扇已回退 100%",
                true,
                json!({}),
                "critical",
            )
            .await;
            crate::ops_ext::notify_event(
                state,
                "critical",
                "风扇安全保护触发",
                "温度传感器连续 10 秒不可读，所有受控风扇已强制 100%",
            )
            .await;
        }
        return;
    }
    let max_temp = control_temp_from(&temps).unwrap_or(0);
    let safety_force = safety_force_full_temps(&temps);
    if get_setting(&state.pool, "fans.sensor_fail_since")
        .await
        .is_some()
    {
        let _ = put_setting(
            &state.pool,
            "fans.sensor_fail_since",
            &Value::Null,
            "fan-tick",
        )
        .await;
        let _ = put_setting(
            &state.pool,
            "fans.sensor_fail_alerted",
            &json!(false),
            "fan-tick",
        )
        .await;
        crate::monitor::evaluate_threshold(
            state,
            "fan-sensor-lost",
            "fan",
            "hwmon",
            "温度传感器读取失败超过 10 秒，风扇已回退 100%",
            false,
            json!({}),
            "critical",
        )
        .await;
    }
    let now_s = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let tests = sqlx::query("SELECT id,chip,fan,pwm,ends_at FROM fan_tests")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    let mut tested: std::collections::HashSet<String> = std::collections::HashSet::new();
    for tr in &tests {
        let chip = row_str(tr, "chip");
        let fan = row_str(tr, "fan");
        let key = format!("{chip}/{fan}");
        let ends = chrono::DateTime::parse_from_rfc3339(&row_str(tr, "ends_at"))
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc));
        if ends.is_some_and(|e| chrono::Utc::now() >= e) {
            restore_after_test(state, &chip, &fan).await;
            let _ = sqlx::query("DELETE FROM fan_tests WHERE id=?")
                .bind(row_str(tr, "id"))
                .execute(&state.pool)
                .await;
            continue;
        }
        tested.insert(key);
        if max_temp >= 85 {
            let _ = apply_policy_raw(
                state,
                &chip,
                &fan,
                "manual",
                255,
                &[],
                0,
                255,
                max_temp,
                "fan-tick",
            )
            .await;
        }
    }
    let safe_mode = get_setting(&state.pool, "fans.safe_mode")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if safe_mode {
        let auto_fans: std::collections::HashSet<String> =
            sqlx::query("SELECT chip,fan FROM fan_policies WHERE mode='auto'")
                .fetch_all(&state.pool)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|r| format!("{}/{}", row_str(&r, "chip"), row_str(&r, "fan")))
                .collect();
        for (chip, fan, _, pwm) in hwmon_fans() {
            if pwm < 0
                || tested.contains(&format!("{chip}/{fan}"))
                || auto_fans.contains(&format!("{chip}/{fan}"))
            {
                continue;
            }
            let target = if safety_force {
                255
            } else {
                safe_mode_pwm(max_temp)
            };
            let path = format!("/sys/class/hwmon/{chip}/{fan}");
            if read_sys(&path) == Some(target) {
                continue;
            }
            let _ = apply_policy_raw(
                state,
                &chip,
                &fan,
                "manual",
                target,
                &[],
                if safety_force { 255 } else { 51 },
                255,
                if safety_force { 100 } else { max_temp },
                "fan-tick",
            )
            .await;
        }
    } else {
        let rows = sqlx::query("SELECT chip,fan,mode,preset,min_pwm,max_pwm,curve_json,hysteresis_c,manual_pwm,last_pwm,last_temp_c FROM fan_policies WHERE mode!='auto'").fetch_all(&state.pool).await.unwrap_or_default();
        for r in rows {
            let chip = row_str(&r, "chip");
            let fan = row_str(&r, "fan");
            let key = format!("{chip}/{fan}");
            if tested.contains(&key) {
                continue;
            }
            let path = format!("/sys/class/hwmon/{chip}/{fan}");
            if !std::path::Path::new(&path).exists() {
                continue;
            }
            let min_pwm = r.try_get::<i64, _>("min_pwm").unwrap_or(51);
            let max_pwm = r.try_get::<i64, _>("max_pwm").unwrap_or(255);
            let curve: Vec<Value> =
                serde_json::from_str(&row_str(&r, "curve_json")).unwrap_or_default();
            let hyst = r.try_get::<i64, _>("hysteresis_c").unwrap_or(3);
            let last_pwm = r.try_get::<Option<i64>, _>("last_pwm").ok().flatten();
            let last_temp = r.try_get::<Option<i64>, _>("last_temp_c").ok().flatten();
            let mode = row_str(&r, "mode");
            let mut target = if safety_force {
                255
            } else if mode == "curve" {
                eval_curve(&curve, max_temp)
            } else {
                r.try_get::<i64, _>("manual_pwm").unwrap_or(140)
            };
            if let (Some(lp), Some(lt)) = (last_pwm, last_temp) {
                if (max_temp - lt).abs() < hyst.max(1) && max_temp < 85 {
                    target = lp;
                }
            }
            let target = if safety_force {
                255
            } else {
                target.clamp(min_pwm, max_pwm).clamp(0, 255)
            };
            if read_sys(&path) == Some(target) && last_pwm == Some(target) {
                continue;
            }
            match apply_policy_raw(
                state,
                &chip,
                &fan,
                mode.as_str(),
                r.try_get::<i64, _>("manual_pwm").unwrap_or(140),
                &curve,
                if safety_force { 255 } else { min_pwm },
                255,
                if safety_force { 100 } else { max_temp },
                "fan-tick",
            )
            .await
            {
                Ok(v) => {
                    let _ = sqlx::query("UPDATE fan_policies SET last_pwm=?,last_temp_c=?,applied_status='applied',applied_error='',last_applied_at=?,updated_at=? WHERE chip=? AND fan=?").bind(if v >= 0 { Some(v) } else { None }).bind(Some(max_temp)).bind(&now_s).bind(&now_s).bind(&chip).bind(&fan).execute(&state.pool).await;
                }
                Err(e) => {
                    let _ = sqlx::query("UPDATE fan_policies SET applied_status='failed',applied_error=?,updated_at=? WHERE chip=? AND fan=?").bind(e.detail.chars().take(300).collect::<String>()).bind(&now_s).bind(&chip).bind(&fan).execute(&state.pool).await;
                    crate::monitor::evaluate_threshold(
                        state,
                        "fan-control-failsafe",
                        "fan",
                        &key,
                        "风扇 PWM 写入失败",
                        true,
                        json!({"error": e.detail}),
                        "critical",
                    )
                    .await;
                }
            }
        }
    }
    let stop_now = chrono::Utc::now().timestamp_millis();
    for (chip, fan, rpm, pwm) in hwmon_fans() {
        let key = format!("{chip}/{fan}");
        let skey = format!("fans.stopped_since.{chip}.{fan}");
        if rpm == 0 && pwm > 0 {
            let since = get_setting(&state.pool, &skey)
                .await
                .and_then(|v| v.as_i64());
            let since = match since {
                Some(v) => v,
                None => {
                    let _ = put_setting(&state.pool, &skey, &json!(stop_now), "fan-tick").await;
                    stop_now
                }
            };
            if stop_now - since >= 10_000 {
                crate::monitor::evaluate_threshold(
                    state,
                    "fan-stopped",
                    "fan",
                    &key,
                    "风扇停转超过 10 秒",
                    true,
                    json!({"rpm": rpm, "pwm": pwm, "seconds": (stop_now - since) / 1000}),
                    "warning",
                )
                .await;
            }
        } else {
            if get_setting(&state.pool, &skey).await.is_some() {
                let _ = put_setting(&state.pool, &skey, &Value::Null, "fan-tick").await;
            }
            crate::monitor::evaluate_threshold(
                state,
                "fan-stopped",
                "fan",
                &key,
                "风扇停转",
                false,
                json!({}),
                "warning",
            )
            .await;
        }
    }
}

// ---------- A-98 scheduled installs ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleInstallReq {
    pub package_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default = "default_action")]
    pub action: String,
    pub scheduled_at: String,
    #[serde(default)]
    pub bundle_dir: Option<String>,
}
fn default_action() -> String {
    "upgrade".into()
}
fn valid_bundle_dir(dir: &str) -> bool {
    (dir.starts_with("/system-data/updates/") || dir.starts_with("/mnt/"))
        && !dir.contains("..")
        && Path::new(dir).is_dir()
}
pub(crate) fn ups_on_battery() -> bool {
    if let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") {
        for e in rd.flatten() {
            let kind = std::fs::read_to_string(e.path().join("type")).unwrap_or_default();
            if kind.trim() != "UPS" {
                continue;
            }
            let online = std::fs::read_to_string(e.path().join("online"))
                .ok()
                .map(|v| v.trim().to_string());
            let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
            if online.as_deref() == Some("0") || status.trim() == "Discharging" {
                return true;
            }
        }
    }
    false
}
pub fn free_bytes(path: &str) -> Option<u64> {
    use std::ffi::CString;
    let c = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}
async fn schedule_block_reason(
    state: &AppState,
    bundle: Option<&str>,
    version: &str,
) -> Option<String> {
    if Path::new("/system-data/update-pending.json").exists() {
        return Some("已有待确认的更新任务".into());
    }
    let running_tasks: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM scheduled_task_runs WHERE state='running'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if running_tasks > 0 {
        return Some("有系统任务正在运行".into());
    }
    let running_backups: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM backup_jobs WHERE state='running'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if running_backups > 0 {
        return Some("有备份任务正在运行".into());
    }
    if ups_on_battery() {
        return Some("UPS 正处于电池供电状态".into());
    }
    let dir = bundle.unwrap_or("");
    if dir.is_empty() || !valid_bundle_dir(dir) {
        return Some("更新包目录不存在或不在 /system-data/updates/、/mnt/ 下".into());
    }
    if !Path::new(&format!("{dir}/manifest.json")).is_file()
        || !Path::new(&format!("{dir}/manifest.sig")).is_file()
    {
        return Some("更新包缺少 manifest.json 或 manifest.sig".into());
    }
    let free = free_bytes(dir).unwrap_or(u64::MAX);
    if free < 1024 * 1024 * 1024 {
        return Some(format!(
            "目标位置可用空间不足（剩余 {} MiB）",
            free / 1024 / 1024
        ));
    }
    if !version.is_empty() {
        let manifest_version = tokio::fs::read_to_string(format!("{dir}/manifest.json"))
            .await
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v["version"].as_str().map(str::to_string))
            .unwrap_or_default();
        if !manifest_version.is_empty() && manifest_version != version {
            return Some(format!(
                "更新包版本 {manifest_version} 与预约版本 {version} 不一致"
            ));
        }
    }
    None
}
pub async fn list_install_schedules(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows = sqlx::query("SELECT id,package_id,version,action,scheduled_at,state,payload_json,created_by,created_at,cancelled_at,error FROM install_schedules ORDER BY scheduled_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(
        json!({"items": rows.iter().map(|r| json!({"id": row_str(r,"id"), "package_id": row_str(r,"package_id"), "version": row_str(r,"version"), "action": row_str(r,"action"), "scheduled_at": row_str(r,"scheduled_at"), "state": row_str(r,"state"), "payload": serde_json::from_str::<Value>(&row_str(r,"payload_json")).unwrap_or(json!({})), "created_by": row_str(r,"created_by"), "created_at": row_str(r,"created_at"), "cancelled_at": row_opt_str(r,"cancelled_at"), "error": row_opt_str(r,"error")})).collect::<Vec<_>>()}),
    ))
}
pub async fn create_install_schedule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<ScheduleInstallReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner
        && ctx.effective_role != crate::auth::Role::Admin
    {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可预约安装",
        ));
    }
    if !matches!(b.action.as_str(), "install" | "upgrade" | "reinstall") {
        return Err(ApiError::field(
            t,
            "action",
            "action 允许 install、upgrade、reinstall",
        ));
    }
    if b.package_id.trim().is_empty() || b.package_id.len() > 128 {
        return Err(ApiError::field(t, "package_id", "缺少更新包标识或标识过长"));
    }
    let at = chrono::DateTime::parse_from_rfc3339(&b.scheduled_at)
        .map_err(|_| ApiError::field(t, "scheduled_at", "scheduled_at 必须为 RFC3339 时间"))?
        .with_timezone(&chrono::Utc);
    let now = chrono::Utc::now();
    if at < now + chrono::Duration::minutes(5) {
        return Err(ApiError::field(
            t,
            "scheduled_at",
            "预约开始时间必须晚于当前时间至少 5 分钟",
        ));
    }
    if at > now + chrono::Duration::hours(24) {
        return Err(ApiError::field(t, "scheduled_at", "预约必须位于 24 小时内"));
    }
    let bundle = b
        .bundle_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::field(t, "bundle_dir", "预约安装必须提供已下载的更新包目录"))?;
    if !valid_bundle_dir(bundle) {
        return Err(ApiError::field(
            t,
            "bundle_dir",
            "更新包目录必须位于 /system-data/updates/ 或 /mnt/ 且存在",
        ));
    }
    if !Path::new(&format!("{bundle}/manifest.json")).is_file() {
        return Err(ApiError::field(t, "bundle_dir", "更新包缺少 manifest.json"));
    }
    if !Path::new(&format!("{bundle}/manifest.sig")).is_file() {
        return Err(ApiError::field(t, "bundle_dir", "更新包缺少 manifest.sig"));
    }
    let existing: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM install_schedules WHERE state IN ('scheduled','running')",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if existing > 0 {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-SCHEDULE-EXISTS",
            "已有预约安装",
            "同时仅允许一个预约或进行中的安装",
        ));
    }
    let payload = json!({"bundle_dir": bundle});
    let id = new_id();
    let now_iso = iso_now();
    sqlx::query("INSERT INTO install_schedules (id,package_id,version,action,scheduled_at,state,payload_json,created_by,created_at) VALUES (?,?,?,?,?,'scheduled',?,?,?)")
        .bind(&id).bind(b.package_id.trim()).bind(&b.version).bind(&b.action).bind(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).bind(payload.to_string()).bind(&ctx.user.id).bind(&now_iso)
        .execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.install.schedule",
        "install_schedule",
        Some(&id),
        json!({"action": b.action, "scheduled_at": b.scheduled_at, "bundle_dir": bundle}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "state": "scheduled"})),
    ))
}
pub async fn cancel_install_schedule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    let row = sqlx::query("SELECT state FROM install_schedules WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "预约安装"))?;
    let st = row_str(&row, "state");
    if st == "running" {
        if !matches!(
            ctx.effective_role,
            crate::auth::Role::Admin | crate::auth::Role::Owner
        ) {
            return Err(ApiError::forbidden(
                t,
                "LINAS-AUTHZ-001",
                "仅管理员或所有者可取消安装",
            ));
        }
        let out = crate::updates::cancel_active_install(Some(&id), t)?;
        audit_action(
            &state,
            &headers,
            &ctx,
            "updates.install.cancel",
            "install_schedule",
            Some(&id),
            json!({"phase": out["phase"], "build_cancel": true}),
        )
        .await;
        return Ok(Json(
            json!({"id": id, "state": "cancelling", "phase": out["phase"], "message": "已请求取消写槽，正在清理非活动槽位"}),
        ));
    }
    if st != "scheduled" {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-SCHEDULE-STATE",
            "预约不可取消",
            "仅尚未开始的预约或写槽阶段的安装可以取消",
        ));
    }
    let res = sqlx::query("UPDATE install_schedules SET state='cancelled',cancelled_at=? WHERE id=? AND state='scheduled'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-SCHEDULE-STATE",
            "预约不可取消",
            "仅尚未开始的预约可以取消",
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.install.cancel",
        "install_schedule",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id": id, "state": "cancelled"})))
}
async fn owner_context(
    state: &AppState,
    user_id: &str,
    t: &str,
) -> ApiResult<crate::auth::AuthContext> {
    let user = crate::auth::load_user_by_id(&state.pool, user_id)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "所有者账户"))?;
    let now = iso_now();
    Ok(crate::auth::AuthContext {
        session: crate::auth::SessionRow {
            id: "scheduled-task".into(),
            user_id: user.id.clone(),
            client_type: "system".into(),
            device_name: "scheduler".into(),
            ip: "127.0.0.1".into(),
            user_agent: "linas-scheduler".into(),
            mfa_state: "verified".into(),
            state: "active".into(),
            failed_mfa_count: 0,
            remember_device: false,
            mfa_expires_at: None,
            mfa_verified_at: Some(now.clone()),
            created_at: now.clone(),
            last_seen_at: now.clone(),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
        },
        user: user.clone(),
        effective_role: crate::auth::Role::Owner,
        capabilities: crate::auth::Role::Owner.capabilities(),
        mfa_enroll_required: false,
        policy: crate::policy::AuthPolicy::default_policy(),
    })
}
async fn run_schedule_row(state: &AppState, row_id: &str, t: &str) {
    let Ok(Some(r)) = sqlx::query("SELECT package_id,version,action,payload_json,created_by FROM install_schedules WHERE id=? AND state='scheduled'").bind(row_id).fetch_optional(&state.pool).await else { return; };
    let payload: Value =
        serde_json::from_str(&row_str(&r, "payload_json")).unwrap_or_else(|_| json!({}));
    let bundle = payload["bundle_dir"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let version = row_str(&r, "version");
    if let Some(reason) = schedule_block_reason(state, bundle.as_deref(), &version).await {
        let mut p = payload.clone();
        p["last_skip_reason"] = json!(reason);
        p["last_skip_at"] = json!(iso_now());
        let _ = sqlx::query(
            "UPDATE install_schedules SET payload_json=?,error=? WHERE id=? AND state='scheduled'",
        )
        .bind(p.to_string())
        .bind(reason.chars().take(500).collect::<String>())
        .bind(row_id)
        .execute(&state.pool)
        .await;
        return;
    }
    let claimed = sqlx::query(
        "UPDATE install_schedules SET state='running',error='' WHERE id=? AND state='scheduled'",
    )
    .bind(row_id)
    .execute(&state.pool)
    .await;
    if claimed.map(|r| r.rows_affected() == 0).unwrap_or(true) {
        return;
    }
    let owner = match owner_context(state, &row_str(&r, "created_by"), t).await {
        Ok(c) => c,
        Err(_) => match sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE role='owner' AND status='active' ORDER BY created_at LIMIT 1").fetch_optional(&state.pool).await {
            Ok(Some(id)) => match owner_context(state, &id, t).await { Ok(c) => c, Err(_) => { let _ = sqlx::query("UPDATE install_schedules SET state='failed',error='找不到可执行安装的用户' WHERE id=?").bind(row_id).execute(&state.pool).await; return; } },
            _ => { let _ = sqlx::query("UPDATE install_schedules SET state='failed',error='找不到可执行安装的用户' WHERE id=?").bind(row_id).execute(&state.pool).await; return; }
        }
    };
    let body = crate::updates::ApplyReq {
        bundle_dir: bundle,
        version: Some(version).filter(|v| !v.is_empty()),
        root_image_path: None,
        uki_path: None,
        sha256: None,
        signature_b64: None,
        preflight_token: None,
        reboot: true,
        confirm: "UPDATE".into(),
        internal_bypass: true,
        schedule_id: Some(row_id.to_string()),
        skip_config_snapshot: false,
    };
    let result = if body.bundle_dir.is_none() {
        Err(ApiError::field(
            t,
            "bundle_dir",
            "预约安装必须提供已下载的更新包目录",
        ))
    } else {
        crate::updates::apply(
            State(state.clone()),
            Extension(RequestId(new_id())),
            HeaderMap::new(),
            owner,
            NasJson(body),
        )
        .await
        .map(|_| ())
    };
    match result {
        Ok(()) => {
            let _ =
                sqlx::query("UPDATE install_schedules SET state='completed',error='' WHERE id=?")
                    .bind(row_id)
                    .execute(&state.pool)
                    .await;
            crate::ops_ext::notify_event(
                state,
                "info",
                "预约安装已完成",
                &format!("预约任务 {row_id} 已完成槽位写入并进入重启流程"),
            )
            .await;
        }
        Err(e) if e.code == "LINAS-UPDATE-CANCELLED" => {
            let _ = sqlx::query("UPDATE install_schedules SET state='cancelled',cancelled_at=?,error='写槽阶段已取消并清理非活动槽' WHERE id=?").bind(iso_now()).bind(row_id).execute(&state.pool).await;
            crate::ops_ext::notify_event(
                state,
                "info",
                "预约安装已取消",
                &format!("预约任务 {row_id} 在写槽阶段已取消，当前系统槽未改动"),
            )
            .await;
        }
        Err(e) => {
            let detail = format!("{}：{}", e.title, e.detail)
                .chars()
                .take(500)
                .collect::<String>();
            let _ = sqlx::query("UPDATE install_schedules SET state='failed',error=? WHERE id=?")
                .bind(&detail)
                .bind(row_id)
                .execute(&state.pool)
                .await;
            crate::ops_ext::notify_event(
                state,
                "warning",
                "预约安装失败",
                &format!("预约任务 {row_id} 执行失败：{detail}"),
            )
            .await;
        }
    }
}
pub async fn install_schedules_tick(state: &AppState) {
    let now = chrono::Utc::now();
    let rows = sqlx::query("SELECT id,version,payload_json,scheduled_at,error FROM install_schedules WHERE state='scheduled' ORDER BY scheduled_at ASC").fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        let scheduled = chrono::DateTime::parse_from_rfc3339(&row_str(&r, "scheduled_at"))
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc));
        if scheduled.is_some_and(|t| now > t + chrono::Duration::hours(24)) {
            let reason = "预约窗口已过期（超过预约时间 24 小时未执行），已自动作废";
            let res = sqlx::query("UPDATE install_schedules SET state='failed',error=? WHERE id=? AND state='scheduled'").bind(reason).bind(&id).execute(&state.pool).await;
            if res.map(|r| r.rows_affected() > 0).unwrap_or(false) {
                crate::ops_ext::notify_event(
                    state,
                    "warning",
                    "预约安装已作废",
                    &format!("预约任务 {id}：{reason}"),
                )
                .await;
            }
            continue;
        }
        let Some(scheduled) = scheduled else {
            continue;
        };
        if now < scheduled {
            continue;
        }
        let payload: Value =
            serde_json::from_str(&row_str(&r, "payload_json")).unwrap_or_else(|_| json!({}));
        let bundle = payload["bundle_dir"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(reason) =
            schedule_block_reason(state, bundle.as_deref(), &row_str(&r, "version")).await
        {
            let last_notified = payload["skip_notified_at"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&chrono::Utc));
            let should_notify = last_notified
                .is_none_or(|t| now - t > chrono::Duration::minutes(30))
                || row_opt_str(&r, "error").as_deref() != Some(reason.as_str());
            let mut p = payload.clone();
            if should_notify {
                p["skip_notified_at"] =
                    json!(now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
                crate::ops_ext::notify_event(
                    state,
                    "warning",
                    "预约安装已跳过",
                    &format!("预约任务 {id} 到点未执行：{reason}"),
                )
                .await;
            }
            p["last_skip_reason"] = json!(reason);
            p["last_skip_at"] = json!(now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            let _ = sqlx::query("UPDATE install_schedules SET payload_json=?,error=? WHERE id=? AND state='scheduled'").bind(p.to_string()).bind(reason).bind(&id).execute(&state.pool).await;
            continue;
        }
        run_schedule_row(state, &id, "schedule-tick").await;
    }
}

// ---------- A-100 recovery-mode owner reset & reinstall ----------
pub fn local_console_only(trace: &str, headers: &HeaderMap) -> ApiResult<()> {
    let expected = std::fs::read_to_string("/run/linas-desktop/console-token").unwrap_or_default();
    let supplied = headers
        .get("x-linas-console")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let e = expected.trim().as_bytes();
    let s = supplied.as_bytes();
    let mut diff = e.len() ^ s.len();
    for i in 0..e.len().max(s.len()) {
        diff |= *e.get(i).unwrap_or(&0) as usize ^ *s.get(i).unwrap_or(&0) as usize;
    }
    if e.is_empty() || diff != 0 {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-LOCAL-ONLY",
            "仅限本地控制台物理访问",
        ));
    }
    Ok(())
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetOwnerReq {
    pub new_password: String,
    pub confirm: String,
}
pub async fn emergency_reset_owner_password(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    NasJson(b): NasJson<ResetOwnerReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    local_console_only(t, &headers)?;
    if b.confirm != "RESET OWNER PASSWORD" {
        return Err(ApiError::field(
            t,
            "confirm",
            "请输入 RESET OWNER PASSWORD 确认",
        ));
    }
    let row=sqlx::query("SELECT id,username,display_name FROM users WHERE role='owner' AND status='active' ORDER BY created_at LIMIT 1").fetch_optional(&state.pool).await.map_err(|_|internal(t))?.ok_or_else(||ApiError::new(t,StatusCode::UNPROCESSABLE_ENTITY,"LINAS-OWNER-MISSING","找不到可用的 Owner 账户",""))?;
    let username = row_str(&row, "username");
    let display = row_str(&row, "display_name");
    let hostname = std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "linas".into())
        .trim()
        .to_string();
    crate::crypto::validate_password(&b.new_password, &username, &display, &hostname)
        .map_err(|e| ApiError::field(t, "new_password", e))?;
    let hash = crate::crypto::hash_password(&b.new_password).map_err(|_| internal(t))?;
    let now = iso_now();
    let exp = (chrono::Utc::now() + chrono::Duration::hours(24))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let uid = row_str(&row, "id");
    let _guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    let mut tx = state.pool.begin().await.map_err(|_| internal(t))?;
    sqlx::query("UPDATE users SET password_hash=?,must_change_password=1,temp_password_expires_at=?,totp_secret_enc=NULL,totp_pending_secret_enc=NULL,totp_pending_expires_at=NULL,totp_last_step=NULL,mfa_required=0,mfa_methods='[]',failed_login_count=0,locked_until=NULL,version=version+1,updated_at=? WHERE id=?").bind(&hash).bind(&exp).bind(&now).bind(&uid).execute(&mut *tx).await.map_err(|_|internal(t))?;
    sqlx::query("UPDATE sessions SET state='revoked',updated_at=? WHERE user_id=?")
        .bind(&now)
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(|_| internal(t))?;
    sqlx::query("DELETE FROM webauthn_credentials WHERE user_id=?")
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error=%e, "clear owner webauthn credentials failed");
            internal(t)
        })?;
    // 走统一审计链，保持哈希链连续，防止恢复模式重置造成审计断链。
    crate::audit::append_tx(
        &_guard,
        &mut tx,
        crate::audit::AuditEntry {
            actor_type: "local_console",
            actor_id: Some(&username),
            source_ip: Some("127.0.0.1"),
            user_agent: Some("recovery-mode"),
            action: "auth.owner.password.reset",
            resource_type: "user",
            resource_id: Some(&uid),
            outcome: "success",
            reason: Some("恢复模式重置 Owner 密码"),
            metadata: json!({"mfa_reset": true, "sessions_revoked": true}),
        },
    )
    .await
    .map_err(|e| {
        tracing::error!(error=%e, "write owner reset audit failed");
        internal(t)
    })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error=%e, "commit owner reset failed");
        internal(t)
    })?;
    drop(_guard);
    Ok(Json(
        json!({"reset":true,"username":username,"must_change_password":true,"temp_password_expires_at":exp,"sessions_revoked":true,"mfa_reset":true}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyReinstallReq {
    pub bundle_dir: String,
    pub confirm: String,
}
pub async fn emergency_reinstall(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    NasJson(b): NasJson<EmergencyReinstallReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    local_console_only(t, &headers)?;
    if b.confirm != "REINSTALL" {
        return Err(ApiError::field(t, "confirm", "请输入 REINSTALL 确认"));
    }
    if !b.bundle_dir.starts_with("/system-data/updates/") && !b.bundle_dir.starts_with("/mnt/")
        || b.bundle_dir.contains("..")
    {
        return Err(ApiError::field(
            t,
            "bundle_dir",
            "安装包目录必须位于 /system-data/updates/ 或 /mnt/",
        ));
    }
    let owner_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM users WHERE role='owner' AND status='active' ORDER BY created_at LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(t))?;
    let oid = owner_id.ok_or_else(|| {
        ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-OWNER-MISSING",
            "找不到可用的 Owner 账户",
            "",
        )
    })?;
    let owner = owner_context(&state, &oid, t).await?;
    let body = crate::updates::ApplyReq {
        bundle_dir: Some(b.bundle_dir.clone()),
        version: None,
        root_image_path: None,
        uki_path: None,
        sha256: None,
        signature_b64: None,
        preflight_token: None,
        reboot: true,
        confirm: "UPDATE".into(),
        internal_bypass: true,
        schedule_id: None,
        skip_config_snapshot: false,
    };
    let res = crate::updates::apply(
        State(state.clone()),
        Extension(RequestId(new_id())),
        HeaderMap::new(),
        owner,
        NasJson(body),
    )
    .await?;
    Ok(res)
}

// ---------- A-101 privacy outbound list / data map / offline mode firewall ----------
pub async fn outbound_list(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let mut items: Vec<Value> = Vec::new();
    let mut add = |purpose: &str, target: &str, protocol: &str, trigger: &str, setting: &str| {
        if !target.trim().is_empty() {
            items.push(json!({"purpose":purpose,"target":target.trim(),"protocol":protocol,"trigger":trigger,"setting":setting}));
        }
    };
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    for l in resolv.lines() {
        if let Some(v) = l.trim().strip_prefix("nameserver") {
            add(
                "DNS 查询",
                v.trim(),
                "UDP/TCP 53",
                "自动",
                "/etc/resolv.conf",
            );
        }
    }
    let chrony = std::fs::read_to_string("/etc/chrony.conf")
        .or_else(|_| std::fs::read_to_string("/etc/systemd/timesyncd.conf"))
        .unwrap_or_default();
    for l in chrony.lines() {
        let s = l.trim();
        if s.starts_with('#') {
            continue;
        }
        for prefix in ["server ", "pool ", "NTP="] {
            if let Some(v) = s.strip_prefix(prefix) {
                add(
                    "NTP 时间同步",
                    v.trim().split_whitespace().next().unwrap_or(""),
                    "NTP/UDP 123",
                    "自动",
                    "/etc/chrony.conf",
                );
                break;
            }
        }
    }
    if let Some(v) = get_setting(&state.pool, "updates.channel_url")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
    {
        add("系统更新", &v, "HTTPS 443", "自动", "/api/v1/updates");
    }
    if let Some(v) = get_setting(&state.pool, "updates.server")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
    {
        add("系统更新", &v, "HTTPS 443", "自动", "/api/v1/updates");
    }
    if let Some(v) = get_setting(&state.pool, "acme.directory")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
    {
        add("证书 ACME", &v, "HTTPS 443", "自动", "/api/v1/certificates");
    }
    if get_setting(&state.pool, "tmdb.api_key").await.is_some()
        || get_setting(&state.pool, "media.tmdb_api_key")
            .await
            .is_some()
    {
        add(
            "TMDB 元数据",
            "api.themoviedb.org",
            "HTTPS 443",
            "刮削时",
            "/api/v1/system/privacy",
        );
    }
    if let Ok(rows)=sqlx::query("SELECT name, url FROM webhooks WHERE enabled=1 UNION ALL SELECT name, COALESCE(json_extract(config_json,'$.url'), json_extract(config_json,'$.webhook_url'), json_extract(config_json,'$.server_url')) AS url FROM notifications WHERE enabled=1 AND kind <> 'inapp'").fetch_all(&state.pool).await{for r in rows{add("外部通知渠道",&format!("{} ({})",row_str(&r,"name"),row_opt_str(&r,"url").unwrap_or_else(|| "第三方接口".into())),"HTTPS","事件触发","/api/v1/notifications");}}
    if let Ok(rows) = sqlx::query("SELECT id,domain,provider FROM ddns_configs WHERE enabled=1")
        .fetch_all(&state.pool)
        .await
    {
        for r in rows {
            add(
                "DDNS 动态域名",
                &format!("{}: {}", row_str(&r, "domain"), row_str(&r, "provider")),
                "HTTPS",
                "自动",
                "/api/v1/system/ddns",
            );
        }
    }
    if let Ok(rows) =
        sqlx::query("SELECT name,kind,provider FROM backup_repositories WHERE enabled=1")
            .fetch_all(&state.pool)
            .await
    {
        for r in rows {
            add(
                "备份目标",
                &format!("{} ({})", row_str(&r, "name"), row_str(&r, "provider")),
                "HTTPS/SFTP",
                "自动",
                "/api/v1/backup/repositories",
            );
        }
    }
    // live outbound connections (non-loopback, non-RFC1918)
    if let Ok(out) = tokio::process::Command::new("ss")
        .args(["-tnp", "state", "established"])
        .output()
        .await
    {
        let mut seen = std::collections::HashMap::new();
        for l in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
            let cols: Vec<&str> = l.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let peer = cols[3];
            let host = peer
                .rsplit_once(':')
                .map(|x| x.0)
                .unwrap_or(peer)
                .trim_matches(['[', ']']);
            if host.starts_with("127.")
                || host == "::1"
                || host.starts_with("10.")
                || host.starts_with("192.168.")
                || host.starts_with("172.16.")
                || host.starts_with("172.17.")
                || host.starts_with("172.18.")
                || host.starts_with("172.19.")
                || host.starts_with("172.2")
                || host.starts_with("172.30.")
                || host.starts_with("172.31.")
                || host.starts_with("fe80")
                || host.starts_with("fc")
                || host.starts_with("fd")
            {
                continue;
            }
            let proc = cols.last().unwrap_or(&"");
            let e = seen
                .entry(host.to_string())
                .or_insert((0usize, proc.to_string()));
            e.0 += 1;
        }
        let mut live:Vec<Value>=seen.into_iter().map(|(h,(c,p))|json!({"purpose":"应用/系统当前出站连接","target":h,"protocol":"TCP","trigger":"实时统计","connections":c,"process":p,"setting":"仅统计"})).collect();
        live.truncate(20);
        items.extend(live);
    }
    Ok(Json(
        json!({"items":items,"telemetry":{"enabled":false,"statement":"LINAS 不内置遥测、崩溃自动上报或厂商云账号"},"offline_mode":get_setting(&state.pool,"offline_mode").await.and_then(|v|v.as_bool()).unwrap_or(false)}),
    ))
}
pub async fn data_map(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let db_size = std::fs::metadata("/system-data/linas.db")
        .ok()
        .map(|m| m.len())
        .unwrap_or(0);
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let metrics: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metric_samples")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let photos: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM media_photos")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let datasets:Vec<Value>=sqlx::query("SELECT id,name,mount_path,used_bytes,quota_bytes FROM storage_datasets").fetch_all(&state.pool).await.unwrap_or_default().iter().map(|r|json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"mount_path":row_str(r,"mount_path"),"used_bytes":r.try_get::<i64,_>("used_bytes").unwrap_or(0),"quota_bytes":r.try_get::<i64,_>("quota_bytes").unwrap_or(0)})).collect();
    Ok(Json(
        json!({"items":[{"category":"控制面数据库","path":"/system-data/linas.db","size_bytes":db_size,"retention":"随系统保留，出厂重置清除","deletion":"系统重置 / 恢复出厂"},{"category":"用户文件","path":"/mnt","datasets":datasets,"retention":"用户控制","deletion":"用户删除 / 回收站清理"},{"category":"缩略图与 AI 索引","path":"/system-data/media","count":photos,"retention":"随媒体文件，可重建","deletion":"暂停/重建索引或删除媒体"},{"category":"审计日志","path":"/system-data/linas.db#audit_events","count":audit,"retention":"按审计保留策略（默认 180 天，可在 30–3650 天范围内调整）","deletion":"保留期自动清理或导出后清理"},{"category":"指标样本","path":"/system-data/linas.db#metric_samples","count":metrics,"retention":"按指标保留策略","deletion":"保留期自动清理"},{"category":"系统日志","path":"/var/log/journal","retention":"journald 配置","deletion":"日志轮转"},{"category":"备份与快照","path":"/system-data/backups","retention":"备份任务保留策略","deletion":"备份保留与手动删除"}]}),
    ))
}
async fn nft_run(state: &AppState, args: &[String], t: &str) -> ApiResult<()> {
    let out = priv_exec(state, "nft", args, None, t).await?;
    if !out.ok {
        return Err(ApiError::new(
            t,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-NFT",
            "防火墙规则更新失败",
            out.stderr.chars().take(300).collect::<String>(),
        ));
    }
    Ok(())
}
pub async fn apply_offline_firewall(state: &AppState, enabled: bool) -> ApiResult<()> {
    let t = "offline-tick";
    let _ = nft_run(
        state,
        &[
            "delete".into(),
            "table".into(),
            "inet".into(),
            "linas_offline".into(),
        ],
        t,
    )
    .await;
    if !enabled {
        return Ok(());
    }
    let rules = "table inet linas_offline {\n chain output {\n  type filter hook output priority -10; policy accept;\n  oifname != \"lo\" ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 } drop\n  oifname != \"lo\" ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } drop\n }\n}\n";
    priv_write_file(state, "/run/linas/offline.nft", rules, 0o600, t).await?;
    nft_run(state, &["-f".into(), "/run/linas/offline.nft".into()], t).await
}
pub async fn offline_sync_tick(state: &AppState) {
    let enabled = get_setting(&state.pool, "offline_mode")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let _ = apply_offline_firewall(state, enabled).await;
}


/// 极简 OpenAPI 3.0 描述：覆盖认证、存储、共享、备份、监控核心路径，供第三方集成与 SDK 生成。
pub async fn openapi_spec() -> Json<Value> {
    Json(json!({
        "openapi": "3.0.3",
        "info": {"title": "LINAS NAS API", "version": env!("CARGO_PKG_VERSION")},
        "servers": [{"url": "/"}],
        "components": {"securitySchemes": {
            "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "linas_session"},
            "bearerAuth": {"type": "http", "scheme": "bearer"}
        }},
        "paths": {
            "/api/v1/health": {"get": {"summary": "Health check", "responses": {"200": {"description": "OK"}}}},
            "/api/v1/auth/login": {"post": {"summary": "Login with username/password", "responses": {"200": {"description": "session"}}}},
            "/api/v1/auth/me": {"get": {"summary": "Current identity", "responses": {"200": {"description": "user"}}}},
            "/api/v1/storage/overview": {"get": {"summary": "Storage overview", "security": [{"cookieAuth": []}], "responses": {"200": {"description": "ok"}}}},
            "/api/v1/storage/pools": {"get": {"summary": "List pools"}, "post": {"summary": "Create pool"}},
            "/api/v1/storage/datasets": {"get": {"summary": "List datasets"}, "post": {"summary": "Create dataset"}},
            "/api/v1/storage/snapshots": {"get": {"summary": "List snapshots"}, "post": {"summary": "Create snapshot"}},
            "/api/v1/storage/snapshots/{id}/clone": {"post": {"summary": "Clone snapshot"}},
            "/api/v1/storage/pools/{id}/checkpoint": {"post": {"summary": "Create/discard zpool checkpoint"}},
            "/api/v1/shares": {"get": {"summary": "List shares"}, "post": {"summary": "Create share"}},
            "/api/v1/backup/targets": {"get": {"summary": "List backup targets"}, "post": {"summary": "Create backup target"}},
            "/api/v1/monitor/metrics/export": {"get": {"summary": "Export metrics (csv/json/prometheus)"}},
            "/api/v1/monitor/snmp": {"get": {"summary": "Get SNMP settings"}, "put": {"summary": "Update SNMP settings"}},
            "/api/v1/directory": {"get": {"summary": "Get directory binding"}, "put": {"summary": "Save directory binding"}}
        }
    }))
}
