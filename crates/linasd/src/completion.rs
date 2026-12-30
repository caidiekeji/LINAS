use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, require_cap, row_opt_str,
        row_str, valid_name,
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

// ---------- Scheduled snapshot policies ----------

fn schedule_seconds(schedule: &str, trace: &str) -> ApiResult<i64> {
    match schedule.trim().to_ascii_lowercase().as_str() {
        "hourly" => Ok(3600),
        "daily" => Ok(86400),
        "weekly" => Ok(604800),
        s if s.starts_with("interval:") => {
            let minutes: i64 = s
                .trim_start_matches("interval:")
                .parse()
                .map_err(|_| ApiError::field(trace, "schedule", "间隔格式应为 interval:<分钟>"))?;
            if !(1..=10080).contains(&minutes) {
                return Err(ApiError::field(trace, "schedule", "间隔分钟数允许 1–10080"));
            }
            Ok(minutes * 60)
        }
        _ => Err(ApiError::field(
            trace,
            "schedule",
            "schedule 允许 hourly、daily、weekly 或 interval:<分钟>",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPolicyReq {
    pub dataset_id: String,
    #[serde(default = "auto_prefix")]
    pub name_prefix: String,
    pub schedule: String,
    #[serde(default = "seven")]
    pub keep: i64,
    #[serde(default)]
    pub immutable_days: i64,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub keep_hourly: i64,
    #[serde(default)]
    pub keep_daily: i64,
    #[serde(default)]
    pub keep_weekly: i64,
    #[serde(default)]
    pub keep_monthly: i64,
    #[serde(default)]
    pub keep_yearly: i64,
}
fn auto_prefix() -> String {
    "auto".into()
}
fn seven() -> i64 {
    7
}
fn yes() -> bool {
    true
}

fn validate_policy(body: &SnapshotPolicyReq, trace: &str) -> ApiResult<i64> {
    if !valid_name(&body.name_prefix, 32) || body.name_prefix.contains('@') {
        return Err(ApiError::field(trace, "name_prefix", "快照前缀不合法"));
    }
    if !(1..=500).contains(&body.keep) {
        return Err(ApiError::field(trace, "keep", "保留数量允许 1–500"));
    }
    if !(0..=3650).contains(&body.immutable_days) {
        return Err(ApiError::field(
            trace,
            "immutable_days",
            "不可变保留天数允许 0–3650（0 表示不自动 hold）",
        ));
    }
    for (name, v) in [
        ("keep_hourly", body.keep_hourly),
        ("keep_daily", body.keep_daily),
        ("keep_weekly", body.keep_weekly),
        ("keep_monthly", body.keep_monthly),
        ("keep_yearly", body.keep_yearly),
    ] {
        if !(0..=10000).contains(&v) {
            return Err(ApiError::field(trace, name, "GFS 分层保留数量允许 0–10000"));
        }
    }
    schedule_seconds(&body.schedule, trace)
}

async fn dataset_zfs(state: &AppState, dataset_id: &str, trace: &str) -> ApiResult<String> {
    let zfs: Option<String> = sqlx::query_scalar("SELECT p.name || '/' || d.name FROM storage_datasets d JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?")
        .bind(dataset_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    zfs.ok_or_else(|| nf(trace, "数据集"))
}

pub async fn list_snapshot_policies(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = if let Some(ds) = q.get("dataset_id") {
        sqlx::query("SELECT id, dataset_id, name_prefix, schedule, keep, immutable_days, enabled, gfs_enabled, keep_hourly, keep_daily, keep_weekly, keep_monthly, keep_yearly, last_run_at, created_at, updated_at FROM snapshot_policies WHERE dataset_id = ? ORDER BY created_at DESC").bind(ds).fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    } else {
        sqlx::query("SELECT id, dataset_id, name_prefix, schedule, keep, immutable_days, enabled, gfs_enabled, keep_hourly, keep_daily, keep_weekly, keep_monthly, keep_yearly, last_run_at, created_at, updated_at FROM snapshot_policies ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    };
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "dataset_id": row_str(r,"dataset_id"), "name_prefix": row_str(r,"name_prefix"), "schedule": row_str(r,"schedule"), "keep": r.try_get::<i64,_>("keep").unwrap_or(7), "immutable_days": r.try_get::<i64,_>("immutable_days").unwrap_or(0), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "gfs_enabled": r.try_get::<i64,_>("gfs_enabled").unwrap_or(0) != 0, "keep_hourly": r.try_get::<i64,_>("keep_hourly").unwrap_or(0), "keep_daily": r.try_get::<i64,_>("keep_daily").unwrap_or(0), "keep_weekly": r.try_get::<i64,_>("keep_weekly").unwrap_or(0), "keep_monthly": r.try_get::<i64,_>("keep_monthly").unwrap_or(0), "keep_yearly": r.try_get::<i64,_>("keep_yearly").unwrap_or(0), "last_run_at": row_opt_str(r,"last_run_at"), "created_at": row_str(r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_snapshot_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SnapshotPolicyReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    validate_policy(&body, trace)?;
    let _ = dataset_zfs(&state, &body.dataset_id, trace).await?;
    if crate::storage::dataset_fs_type(&state, &body.dataset_id).await == "ext4" {
        return Err(ApiError::new(
            trace,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SNAP-UNSUPPORTED",
            "ext4 不支持快照策略",
            "ext4 数据集不支持原生快照，无法创建快照计划；请使用 ZFS 或 Btrfs 数据集",
        ));
    }
    let id = new_id();
    let now = iso_now();
    let gfs_enabled = body.keep_hourly > 0 || body.keep_daily > 0 || body.keep_weekly > 0 || body.keep_monthly > 0 || body.keep_yearly > 0;
    let res = sqlx::query("INSERT INTO snapshot_policies (id, dataset_id, name_prefix, schedule, keep, immutable_days, enabled, gfs_enabled, keep_hourly, keep_daily, keep_weekly, keep_monthly, keep_yearly, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.dataset_id).bind(&body.name_prefix).bind(&body.schedule).bind(body.keep).bind(body.immutable_days).bind(if body.enabled {1} else {0}).bind(if gfs_enabled {1} else {0}).bind(body.keep_hourly).bind(body.keep_daily).bind(body.keep_weekly).bind(body.keep_monthly).bind(body.keep_yearly).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "该数据集已存在相同计划"));
        }
        return Err(internal(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot_policy.create",
        "snapshot_policy",
        Some(&id),
        json!({"dataset_id": body.dataset_id, "schedule": body.schedule, "keep": body.keep}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPolicyPatch {
    pub name_prefix: Option<String>,
    pub schedule: Option<String>,
    pub keep: Option<i64>,
    pub immutable_days: Option<i64>,
    pub enabled: Option<bool>,
    pub keep_hourly: Option<i64>,
    pub keep_daily: Option<i64>,
    pub keep_weekly: Option<i64>,
    pub keep_monthly: Option<i64>,
    pub keep_yearly: Option<i64>,
}

pub async fn update_snapshot_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<SnapshotPolicyPatch>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let row = sqlx::query("SELECT dataset_id, name_prefix, schedule, keep, immutable_days, enabled, gfs_enabled, keep_hourly, keep_daily, keep_weekly, keep_monthly, keep_yearly FROM snapshot_policies WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "快照策略"))?;
    let ds = row_str(&row, "dataset_id");
    let checked = SnapshotPolicyReq {
        dataset_id: ds,
        name_prefix: body
            .name_prefix
            .unwrap_or_else(|| row_str(&row, "name_prefix")),
        schedule: body
            .schedule
            .clone()
            .unwrap_or_else(|| row_str(&row, "schedule")),
        keep: body
            .keep
            .unwrap_or_else(|| row.try_get::<i64, _>("keep").unwrap_or(7)),
        immutable_days: body
            .immutable_days
            .unwrap_or_else(|| row.try_get::<i64, _>("immutable_days").unwrap_or(0)),
        enabled: body
            .enabled
            .unwrap_or_else(|| row.try_get::<i64, _>("enabled").unwrap_or(1) != 0),
        keep_hourly: body.keep_hourly.unwrap_or_else(|| row.try_get::<i64, _>("keep_hourly").unwrap_or(0)),
        keep_daily: body.keep_daily.unwrap_or_else(|| row.try_get::<i64, _>("keep_daily").unwrap_or(0)),
        keep_weekly: body.keep_weekly.unwrap_or_else(|| row.try_get::<i64, _>("keep_weekly").unwrap_or(0)),
        keep_monthly: body.keep_monthly.unwrap_or_else(|| row.try_get::<i64, _>("keep_monthly").unwrap_or(0)),
        keep_yearly: body.keep_yearly.unwrap_or_else(|| row.try_get::<i64, _>("keep_yearly").unwrap_or(0)),
    };
    validate_policy(&checked, trace)?;
    let gfs_enabled = checked.keep_hourly > 0 || checked.keep_daily > 0 || checked.keep_weekly > 0 || checked.keep_monthly > 0 || checked.keep_yearly > 0;
    sqlx::query("UPDATE snapshot_policies SET name_prefix = ?, schedule = ?, keep = ?, immutable_days = ?, enabled = ?, gfs_enabled = ?, keep_hourly = ?, keep_daily = ?, keep_weekly = ?, keep_monthly = ?, keep_yearly = ?, updated_at = ? WHERE id = ?")
        .bind(&checked.name_prefix).bind(&checked.schedule).bind(checked.keep).bind(checked.immutable_days).bind(if checked.enabled {1} else {0})
        .bind(if gfs_enabled {1} else {0})
        .bind(checked.keep_hourly).bind(checked.keep_daily).bind(checked.keep_weekly).bind(checked.keep_monthly).bind(checked.keep_yearly)
        .bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot_policy.update",
        "snapshot_policy",
        Some(&id),
        json!({"schedule": body.schedule, "keep": body.keep, "enabled": body.enabled}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_snapshot_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let res = sqlx::query("DELETE FROM snapshot_policies WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "快照策略"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot_policy.delete",
        "snapshot_policy",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

/// GFS 等留数量：按时间段（小时/日/周/月/年）分组，对每组只保留最新 N 个快照，其余交由调用方删除。
#[derive(Clone, Copy, Default)]
struct GfsCounts {
    hourly: i64,
    daily: i64,
    weekly: i64,
    monthly: i64,
    yearly: i64,
}

impl GfsCounts {
    fn any(&self) -> bool {
        self.hourly > 0 || self.daily > 0 || self.weekly > 0 || self.monthly > 0 || self.yearly > 0
    }
}

fn snapshot_timestamp(name: &str, prefix: &str) -> Option<chrono::NaiveDateTime> {
    let suffix = name.strip_prefix(prefix)?.trim_start_matches('-');
    chrono::NaiveDateTime::parse_from_str(suffix, "%Y%m%d-%H%M%S").ok()
}

/// 返回需要删除的旧快照名集合：GFS 保留最多 hourly/daily/weekly/monthly/yearly 个各周期代表，其余删除。
fn gfs_expired(names: &[(String, chrono::NaiveDateTime)], counts: GfsCounts, fallback_keep: usize) -> Vec<String> {
    if !counts.any() {
        // 非 GFS 模式沿用简单 keep 数量：按时间升序保留最新 fallback_keep 个。
        let skip = names.len().saturating_sub(fallback_keep);
        return names.iter().take(skip).map(|(n, _)| n.clone()).collect();
    }
    let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut buckets: Vec<(chrono::NaiveDateTime, String, &'static str)> = Vec::new();
    for (name, ts) in names {
        if counts.hourly > 0 {
            buckets.push((*ts, name.clone(), "hour"));
        }
        if counts.daily > 0 {
            buckets.push((*ts, name.clone(), "day"));
        }
        if counts.weekly > 0 {
            buckets.push((*ts, name.clone(), "week"));
        }
        if counts.monthly > 0 {
            buckets.push((*ts, name.clone(), "month"));
        }
        if counts.yearly > 0 {
            buckets.push((*ts, name.clone(), "year"));
        }
    }
    use chrono::Datelike;
    use chrono::Timelike;
    for period in ["hour", "day", "week", "month", "year"] {
        let limit = match period {
            "hour" => counts.hourly,
            "day" => counts.daily,
            "week" => counts.weekly,
            "month" => counts.monthly,
            _ => counts.yearly,
        };
        if limit <= 0 {
            continue;
        }
        let mut by_bucket: std::collections::BTreeMap<String, Vec<(chrono::NaiveDateTime, String)>> =
            std::collections::BTreeMap::new();
        for (ts, name, p) in buckets.iter().filter(|(_, _, p)| *p == period) {
            let key = match period {
                "hour" => ts.format("%Y%m%d%H").to_string(),
                "day" => ts.format("%Y%m%d").to_string(),
                "week" => format!("{}-W{:02}", ts.iso_week().year(), ts.iso_week().week()),
                "month" => ts.format("%Y%m").to_string(),
                _ => ts.format("%Y").to_string(),
            };
            by_bucket.entry(key).or_default().push((*ts, name.clone()));
        }
        let mut bucket_vec: Vec<(String, Vec<(chrono::NaiveDateTime, String)>)> = by_bucket.into_iter().collect();
        bucket_vec.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, mut snaps) in bucket_vec.into_iter().take(limit as usize) {
            snaps.sort_by(|a, b| b.0.cmp(&a.0));
            if let Some((_, name)) = snaps.first() {
                keep.insert(name.clone());
            }
        }
    }
    names.iter().filter(|(n, _)| !keep.contains(n)).map(|(n, _)| n.clone()).collect()
}

#[allow(clippy::too_many_arguments)]
async fn run_policy_once(
    state: &AppState,
    id: &str,
    dataset_id: &str,
    prefix: &str,
    keep: i64,
    immutable_days: i64,
    gfs: GfsCounts,
    trace: &str,
) -> ApiResult<String> {
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let snap = format!("{prefix}-{stamp}");
    let (full, _sid, _until) =
        crate::storage::make_dataset_snapshot(state, dataset_id, &snap, immutable_days, trace)
            .await?;
    // 仅清理该策略前缀产生的旧快照；GFS 启用时按周期等留，否则保留最新 keep 个；不可变快照由 delete_fs_snapshot 的 WORM 校验阻止删除。
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM storage_snapshots WHERE dataset_id = ? AND name LIKE ? ORDER BY created_at ASC")
        .bind(dataset_id).bind(format!("{prefix}-%")).fetch_all(&state.pool).await.unwrap_or_default();
    let mut stamped: Vec<(String, chrono::NaiveDateTime)> = names
        .iter()
        .filter_map(|n| snapshot_timestamp(n, prefix).map(|ts| (n.clone(), ts)))
        .collect();
    stamped.sort_by(|a, b| a.1.cmp(&b.1));
    let candidates: std::collections::HashSet<String> = gfs_expired(&stamped, gfs, keep.max(0) as usize).into_iter().collect();
    for old in names.into_iter().filter(|n| candidates.contains(n)) {
        let row = sqlx::query("SELECT immutable, hold, hold_until FROM storage_snapshots WHERE dataset_id = ? AND name = ?").bind(dataset_id).bind(&old).fetch_optional(&state.pool).await.ok().flatten();
        let protected = row
            .as_ref()
            .map(|r| {
                let imm = r.try_get::<i64, _>("immutable").unwrap_or(0) != 0;
                let hold = r.try_get::<i64, _>("hold").unwrap_or(0) != 0
                    && r.try_get::<Option<String>, _>("hold_until")
                        .unwrap_or(None)
                        .and_then(|v| chrono::DateTime::parse_from_rfc3339(&v).ok())
                        .map(|v| v.with_timezone(&chrono::Utc) > chrono::Utc::now())
                        .unwrap_or(true);
                imm || hold
            })
            .unwrap_or(false);
        if protected {
            continue;
        }
        if crate::storage::delete_fs_snapshot(state, dataset_id, &old, trace)
            .await
            .is_ok()
        {
            let _ = sqlx::query("DELETE FROM storage_snapshots WHERE dataset_id = ? AND name = ?")
                .bind(dataset_id)
                .bind(&old)
                .execute(&state.pool)
                .await;
        }
    }
    let now = iso_now();
    sqlx::query("UPDATE snapshot_policies SET last_run_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&now)
        .bind(id)
        .execute(&state.pool)
        .await
        .ok();
    Ok(full)
}

pub async fn run_snapshot_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let row = sqlx::query(
        "SELECT dataset_id, name_prefix, keep, immutable_days, keep_hourly, keep_daily, keep_weekly, keep_monthly, keep_yearly FROM snapshot_policies WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "快照策略"))?;
    let dataset_id = row_str(&row, "dataset_id");
    let prefix = row_str(&row, "name_prefix");
    let keep = row.try_get::<i64, _>("keep").unwrap_or(7);
    let immutable_days = row.try_get::<i64, _>("immutable_days").unwrap_or(0);
    let gfs = GfsCounts {
        hourly: row.try_get::<i64, _>("keep_hourly").unwrap_or(0),
        daily: row.try_get::<i64, _>("keep_daily").unwrap_or(0),
        weekly: row.try_get::<i64, _>("keep_weekly").unwrap_or(0),
        monthly: row.try_get::<i64, _>("keep_monthly").unwrap_or(0),
        yearly: row.try_get::<i64, _>("keep_yearly").unwrap_or(0),
    };
    let full = run_policy_once(
        &state,
        &id,
        &dataset_id,
        &prefix,
        keep,
        immutable_days,
        gfs,
        trace,
    )
    .await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.snapshot_policy.run",
        "snapshot_policy",
        Some(&id),
        json!({"snapshot": full}),
    )
    .await;
    Ok(Json(json!({"id": id, "snapshot": full})))
}

pub async fn file_request_tick(state: &AppState) {
    fr_release_expired(state).await;
}

pub async fn snapshot_policy_tick(state: &AppState) {
    let rows = sqlx::query("SELECT id, dataset_id, name_prefix, schedule, keep, immutable_days, keep_hourly, keep_daily, keep_weekly, keep_monthly, keep_yearly, last_run_at FROM snapshot_policies WHERE enabled = 1").fetch_all(&state.pool).await.unwrap_or_default();
    let now = chrono::Utc::now().timestamp();
    for row in rows {
        let schedule = row_str(&row, "schedule");
        let Ok(period) = schedule_seconds(&schedule, "snapshot-tick") else {
            continue;
        };
        let last = row_opt_str(&row, "last_run_at")
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.timestamp())
            .unwrap_or(0);
        if now - last < period {
            continue;
        }
        let id = row_str(&row, "id");
        let ds = row_str(&row, "dataset_id");
        let prefix = row_str(&row, "name_prefix");
        let keep = row.try_get::<i64, _>("keep").unwrap_or(7);
        let immutable_days = row.try_get::<i64, _>("immutable_days").unwrap_or(0);
        let gfs = GfsCounts {
            hourly: row.try_get::<i64, _>("keep_hourly").unwrap_or(0),
            daily: row.try_get::<i64, _>("keep_daily").unwrap_or(0),
            weekly: row.try_get::<i64, _>("keep_weekly").unwrap_or(0),
            monthly: row.try_get::<i64, _>("keep_monthly").unwrap_or(0),
            yearly: row.try_get::<i64, _>("keep_yearly").unwrap_or(0),
        };
        if let Err(e) = run_policy_once(
            state,
            &id,
            &ds,
            &prefix,
            keep,
            immutable_days,
            gfs,
            "snapshot-tick",
        )
        .await
        {
            tracing::warn!(policy = %id, code = %e.code, "scheduled snapshot failed");
        }
    }
}

// ---------- File requests (upload-only collection) ----------

use crate::crypto::{hash_password, random_token, verify_password};
use axum::body::Body;
use futures_util::TryStreamExt;
use tokio::io::AsyncWriteExt;
use tokio_util::io::StreamReader;
use uuid::Uuid;

const FR_DEFAULT_FILE_BYTES: i64 = 50 * 1024 * 1024 * 1024;
const FR_MAX_FILE_BYTES: u64 = 50 * 1024 * 1024 * 1024;

fn fr_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

fn fr_state(
    state: &str,
    expires_at: &str,
    files: i64,
    bytes: i64,
    max_files: i64,
    max_bytes: i64,
) -> &'static str {
    if state == "revoked" {
        return "revoked";
    }
    if chrono::DateTime::parse_from_rfc3339(expires_at)
        .map(|d| d.with_timezone(&chrono::Utc) <= fr_now())
        .unwrap_or(true)
    {
        return "expired";
    }
    if files >= max_files || bytes >= max_bytes {
        return "full";
    }
    "active"
}

fn fr_ext(name: &str) -> String {
    std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn fr_safe_name(name: &str, trace: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.starts_with(".linas-")
    {
        return Err(ApiError::field(trace, "name", "文件名不合法"));
    }
    Ok(name.to_string())
}

async fn fr_release_expired(state: &AppState) {
    let now = iso_now();
    let rows = sqlx::query("SELECT id, request_id, reserved_bytes FROM file_request_uploads WHERE status = 'reserved' AND expires_at <= ?").bind(&now).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        let rid = row_str(&r, "request_id");
        let bytes: i64 = r.try_get("reserved_bytes").unwrap_or(0);
        let mut tx = match state.pool.begin().await {
            Ok(t) => t,
            Err(_) => continue,
        };
        let upd = sqlx::query("UPDATE file_request_uploads SET status = 'cancelled', updated_at = ? WHERE id = ? AND status = 'reserved'").bind(&now).bind(&id).execute(&mut *tx).await;
        if upd.as_ref().map(|u| u.rows_affected()).unwrap_or(0) == 1 {
            let _ = sqlx::query("UPDATE file_requests SET reserved_files = CASE WHEN reserved_files > 0 THEN reserved_files - 1 ELSE 0 END, reserved_bytes = CASE WHEN reserved_bytes >= ? THEN reserved_bytes - ? ELSE 0 END, updated_at = ? WHERE id = ?")
                .bind(bytes).bind(bytes).bind(&now).bind(&rid).execute(&mut *tx).await;
        }
        let _ = tx.commit().await;
    }
}

fn fr_item(r: &sqlx::sqlite::SqliteRow, base_url: &str) -> Value {
    let state_raw = row_str(r, "state");
    let expires = row_str(r, "expires_at");
    let files: i64 = r.try_get("received_files").unwrap_or(0);
    let bytes: i64 = r.try_get("received_bytes").unwrap_or(0);
    let max_files: i64 = r.try_get("max_files").unwrap_or(1);
    let max_bytes: i64 = r.try_get("max_total_bytes").unwrap_or(0);
    let reserved_files: i64 = r.try_get("reserved_files").unwrap_or(0);
    let reserved_bytes: i64 = r.try_get("reserved_bytes").unwrap_or(0);
    let exts: Vec<String> =
        serde_json::from_str(&row_str(r, "allowed_extensions_json")).unwrap_or_default();
    let slug = row_str(r, "slug");
    json!({
        "id": row_str(r, "id"), "slug": slug, "url": format!("{base_url}/r/{slug}"),
        "dataset_id": row_str(r, "dataset_id"), "subpath": row_str(r, "subpath"),
        "title": row_str(r, "title"), "description": row_str(r, "description"),
        "requires_password": r.try_get::<Option<String>,_>("password_hash").ok().flatten().is_some(),
        "expires_at": expires, "state": fr_state(&state_raw, &expires, files, bytes, max_files, max_bytes),
        "max_files": max_files, "max_total_bytes": max_bytes, "max_file_bytes": r.try_get::<i64,_>("max_file_bytes").unwrap_or(FR_DEFAULT_FILE_BYTES),
        "allowed_extensions": exts, "received_files": files, "received_bytes": bytes,
        "reserved_files": reserved_files, "reserved_bytes": reserved_bytes,
        "remaining_files": (max_files - files - reserved_files).max(0), "remaining_bytes": (max_bytes - bytes - reserved_bytes).max(0),
        "created_by": row_str(r, "created_by"), "created_at": row_str(r, "created_at"), "updated_at": row_str(r, "updated_at")
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateFileRequestReq {
    pub dataset_id: String,
    #[serde(default)]
    pub subpath: String,
    #[serde(default = "fr_inbox")]
    pub inbox: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub password: Option<String>,
    pub expires_in_days: i64,
    pub max_files: i64,
    pub max_total_bytes: i64,
    pub max_file_bytes: Option<i64>,
    #[serde(default)]
    pub allowed_extensions: Vec<String>,
}
fn fr_inbox() -> String {
    "上传收件箱".into()
}

fn fr_validate_exts(exts: &[String], trace: &str) -> ApiResult<Vec<String>> {
    if exts.len() > 20 {
        return Err(ApiError::field(
            trace,
            "allowed_extensions",
            "允许扩展名最多 20 个",
        ));
    }
    let mut out = Vec::new();
    for raw in exts {
        let e = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if e.is_empty()
            || e.len() > 16
            || !e
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(ApiError::field(
                trace,
                "allowed_extensions",
                "扩展名格式应为 [a-z0-9]+，且 ≤ 20 个",
            ));
        }
        if !out.contains(&e) {
            out.push(e);
        }
    }
    Ok(out)
}

fn fr_expiry(days: i64, trace: &str) -> ApiResult<String> {
    if !(1..=90).contains(&days) {
        return Err(ApiError::field(
            trace,
            "expires_in_days",
            "有效期允许 1–90 天",
        ));
    }
    Ok((fr_now() + chrono::Duration::days(days)).to_rfc3339())
}

fn fr_check_limits(
    max_files: i64,
    max_total_bytes: i64,
    max_file_bytes: i64,
    trace: &str,
) -> ApiResult<()> {
    if !(1..=10_000).contains(&max_files) {
        return Err(ApiError::field(
            trace,
            "max_files",
            "最多文件数允许 1–10000",
        ));
    }
    if !(1024 * 1024..=10 * 1024 * 1024 * 1024 * 1024i64).contains(&max_total_bytes) {
        return Err(ApiError::field(
            trace,
            "max_total_bytes",
            "最大总容量允许 1 MiB–10 TiB",
        ));
    }
    if max_file_bytes <= 0 || max_file_bytes as u64 > FR_MAX_FILE_BYTES {
        return Err(ApiError::field(
            trace,
            "max_file_bytes",
            "单文件上限最多 50 GiB",
        ));
    }
    Ok(())
}

pub async fn create_file_request(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CreateFileRequestReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let title = body.title.trim().to_string();
    if title.is_empty() || title.chars().count() > 120 {
        return Err(ApiError::field(
            trace,
            "title",
            "标题不能为空且不超过 120 字",
        ));
    }
    if body.description.chars().count() > 1024 {
        return Err(ApiError::field(trace, "description", "说明不超过 1024 字"));
    }
    let inbox = body.inbox.trim();
    if !valid_name(inbox, 120) {
        return Err(ApiError::field(trace, "inbox", "收件子目录名称不合法"));
    }
    let max_file_bytes = body.max_file_bytes.unwrap_or(FR_DEFAULT_FILE_BYTES);
    fr_check_limits(body.max_files, body.max_total_bytes, max_file_bytes, trace)?;
    let exts = fr_validate_exts(&body.allowed_extensions, trace)?;
    let expires_at = fr_expiry(body.expires_in_days, trace)?;
    let password_hash = match body.password.as_deref() {
        Some(p) if !p.is_empty() => {
            if p.len() < 6 || p.len() > 128 {
                return Err(ApiError::field(
                    trace,
                    "password",
                    "访问密码长度必须为 6–128",
                ));
            }
            Some(hash_password(p).map_err(|_| internal(trace))?)
        }
        _ => None,
    };
    let (_, root, readonly) =
        crate::files::request_dataset_dir(&state, &body.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::conflict(
            trace,
            "目标数据集是只读的，无法收集文件",
        ));
    }
    let _ = root;
    let rel = crate::files::request_clean_rel(&body.subpath)?;
    let inbox_rel = if rel.is_empty() {
        inbox.to_string()
    } else {
        format!("{rel}/{inbox}")
    };
    let _ = crate::files::request_safe_join(&root, &inbox_rel)?;
    let slug = random_token(18);
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO file_requests (id, slug, dataset_id, subpath, title, description, password_hash, expires_at, max_files, max_total_bytes, max_file_bytes, allowed_extensions_json, state, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)")
        .bind(&id).bind(&slug).bind(&body.dataset_id).bind(&inbox_rel).bind(&title).bind(&body.description).bind(&password_hash).bind(&expires_at)
        .bind(body.max_files).bind(body.max_total_bytes).bind(max_file_bytes).bind(serde_json::to_string(&exts).unwrap_or_else(|_| "[]".into())).bind(&ctx.user.id).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error=%e, "create file request failed"); internal(trace) })?;
    audit_action(&state, &headers, &ctx, "files.request.create", "file_request", Some(&id), json!({"dataset_id": body.dataset_id, "subpath": inbox_rel, "max_files": body.max_files, "max_total_bytes": body.max_total_bytes})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "slug": slug, "url": format!("/r/{slug}"), "subpath": inbox_rel, "expires_at": expires_at, "state": "active"}),
        ),
    ))
}

pub async fn list_file_requests(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    fr_release_expired(&state).await;
    let rows = sqlx::query("SELECT id, slug, dataset_id, subpath, title, description, password_hash, expires_at, max_files, max_total_bytes, max_file_bytes, allowed_extensions_json, received_files, received_bytes, reserved_files, reserved_bytes, state, created_by, created_at, updated_at FROM file_requests WHERE created_by = ? OR ? IN ('owner','admin') ORDER BY created_at DESC")
        .bind(&ctx.user.id).bind(ctx.effective_role.as_str()).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let base = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|h| format!("https://{h}"))
        .unwrap_or_default();
    let items: Vec<Value> = rows.iter().map(|r| fr_item(r, &base)).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateFileRequestReq {
    pub title: Option<String>,
    pub description: Option<String>,
    pub expires_in_days: Option<i64>,
    pub max_files: Option<i64>,
    pub max_total_bytes: Option<i64>,
    pub max_file_bytes: Option<i64>,
    pub allowed_extensions: Option<Vec<String>>,
    pub password: Option<String>,
    pub clear_password: Option<bool>,
}

async fn fr_authorized_row(
    state: &AppState,
    ctx: &crate::auth::AuthContext,
    id: &str,
    trace: &str,
) -> ApiResult<sqlx::sqlite::SqliteRow> {
    let row = sqlx::query("SELECT id, slug, dataset_id, subpath, title, description, password_hash, expires_at, max_files, max_total_bytes, max_file_bytes, allowed_extensions_json, received_files, received_bytes, reserved_files, reserved_bytes, state, created_by, created_at, updated_at FROM file_requests WHERE id = ?")
        .bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "文件请求"))?;
    let is_admin = matches!(ctx.effective_role.as_str(), "owner" | "admin");
    if !is_admin && row_str(&row, "created_by") != ctx.user.id {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "无权管理该文件请求",
        ));
    }
    Ok(row)
}

pub async fn update_file_request(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UpdateFileRequestReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    fr_release_expired(&state).await;
    let row = fr_authorized_row(&state, &ctx, &id, trace).await?;
    let state_raw = row_str(&row, "state");
    let expires_at = row_str(&row, "expires_at");
    let rf: i64 = row.try_get("received_files").unwrap_or(0);
    let rb: i64 = row.try_get("received_bytes").unwrap_or(0);
    if state_raw != "active"
        || fr_state(
            &state_raw,
            &expires_at,
            rf,
            rb,
            row.try_get("max_files").unwrap_or(1),
            row.try_get("max_total_bytes").unwrap_or(0),
        ) == "expired"
    {
        return Err(ApiError::conflict(
            trace,
            "文件请求已撤销或已过期，不能修改",
        ));
    }
    let title = body
        .title
        .clone()
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| row_str(&row, "title"));
    if title.is_empty() || title.chars().count() > 120 {
        return Err(ApiError::field(
            trace,
            "title",
            "标题不能为空且不超过 120 字",
        ));
    }
    let description = body
        .description
        .clone()
        .unwrap_or_else(|| row_str(&row, "description"));
    if description.chars().count() > 1024 {
        return Err(ApiError::field(trace, "description", "说明不超过 1024 字"));
    }
    let expires = match body.expires_in_days {
        Some(d) => fr_expiry(d, trace)?,
        None => expires_at.clone(),
    };
    let max_files = body
        .max_files
        .unwrap_or_else(|| row.try_get("max_files").unwrap_or(1));
    let max_total = body
        .max_total_bytes
        .unwrap_or_else(|| row.try_get("max_total_bytes").unwrap_or(0));
    let max_file = body.max_file_bytes.unwrap_or_else(|| {
        row.try_get("max_file_bytes")
            .unwrap_or(FR_DEFAULT_FILE_BYTES)
    });
    fr_check_limits(max_files, max_total, max_file, trace)?;
    let reserved_f: i64 = row.try_get("reserved_files").unwrap_or(0);
    let reserved_b: i64 = row.try_get("reserved_bytes").unwrap_or(0);
    if max_files < rf + reserved_f || max_total < rb + reserved_b {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SHARE-004",
            "新限额低于已收用量",
            "新限额不得低于已收文件数与容量（含上传中预留）",
        ));
    }
    let exts = match body.allowed_extensions {
        Some(v) => fr_validate_exts(&v, trace)?,
        None => serde_json::from_str(&row_str(&row, "allowed_extensions_json")).unwrap_or_default(),
    };
    let clear_pw = body.clear_password.unwrap_or(false);
    let pw_hash: Option<String> = if clear_pw {
        None
    } else if let Some(p) = body.password.as_deref() {
        if p.is_empty() {
            None
        } else {
            if p.len() < 6 || p.len() > 128 {
                return Err(ApiError::field(
                    trace,
                    "password",
                    "访问密码长度必须为 6–128",
                ));
            }
            Some(hash_password(p).map_err(|_| internal(trace))?)
        }
    } else {
        row.try_get::<Option<String>, _>("password_hash")
            .ok()
            .flatten()
    };
    sqlx::query("UPDATE file_requests SET title = ?, description = ?, password_hash = ?, expires_at = ?, max_files = ?, max_total_bytes = ?, max_file_bytes = ?, allowed_extensions_json = ?, updated_at = ? WHERE id = ?")
        .bind(&title).bind(&description).bind(&pw_hash).bind(&expires).bind(max_files).bind(max_total).bind(max_file).bind(serde_json::to_string(&exts).unwrap_or_else(|_| "[]".into())).bind(iso_now()).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.request.update",
        "file_request",
        Some(&id),
        json!({"max_files": max_files, "max_total_bytes": max_total}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn revoke_file_request(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let _ = fr_authorized_row(&state, &ctx, &id, trace).await?;
    let now = iso_now();
    sqlx::query("UPDATE file_requests SET state = 'revoked', updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    // Release active reservations so the public endpoints consistently reject immediately.
    let rows = sqlx::query("SELECT id, reserved_bytes FROM file_request_uploads WHERE request_id = ? AND status = 'reserved'").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let uid = row_str(&r, "id");
        let b: i64 = r.try_get("reserved_bytes").unwrap_or(0);
        let res = sqlx::query("UPDATE file_request_uploads SET status = 'cancelled', updated_at = ? WHERE id = ? AND status = 'reserved'").bind(&now).bind(&uid).execute(&state.pool).await;
        if res.as_ref().map(|x| x.rows_affected()).unwrap_or(0) == 1 {
            let _ = sqlx::query("UPDATE file_requests SET reserved_files = CASE WHEN reserved_files > 0 THEN reserved_files - 1 ELSE 0 END, reserved_bytes = CASE WHEN reserved_bytes >= ? THEN reserved_bytes - ? ELSE 0 END, updated_at = ? WHERE id = ?").bind(b).bind(b).bind(&now).bind(&id).execute(&state.pool).await;
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.request.revoke",
        "file_request",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"revoked": true, "id": id})))
}

async fn fr_public_row(
    state: &AppState,
    slug: &str,
    trace: &str,
) -> ApiResult<sqlx::sqlite::SqliteRow> {
    fr_release_expired(state).await;
    sqlx::query("SELECT id, slug, dataset_id, subpath, title, description, password_hash, expires_at, max_files, max_total_bytes, max_file_bytes, allowed_extensions_json, received_files, received_bytes, reserved_files, reserved_bytes, state, created_by, created_at, updated_at FROM file_requests WHERE slug = ?")
        .bind(slug).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "文件请求"))
}

fn fr_public_state(row: &sqlx::sqlite::SqliteRow) -> &'static str {
    fr_state(
        &row_str(row, "state"),
        &row_str(row, "expires_at"),
        row.try_get("received_files").unwrap_or(0),
        row.try_get("received_bytes").unwrap_or(0),
        row.try_get("max_files").unwrap_or(1),
        row.try_get("max_total_bytes").unwrap_or(0),
    )
}

fn fr_check_pw(
    row: &sqlx::sqlite::SqliteRow,
    headers: &HeaderMap,
    q: &HashMap<String, String>,
    trace: &str,
) -> ApiResult<()> {
    if let Some(hash) = row
        .try_get::<Option<String>, _>("password_hash")
        .ok()
        .flatten()
    {
        let supplied = headers
            .get("x-request-password")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| q.get("password").cloned())
            .unwrap_or_default();
        if !verify_password(&supplied, &hash) {
            return Err(ApiError::new(
                trace,
                StatusCode::UNAUTHORIZED,
                "LINAS-REQUEST-PASSWORD",
                "需要访问密码",
                "访问密码错误或未提供",
            ));
        }
    }
    Ok(())
}

fn fr_gone(trace: &str, state: &str) -> ApiError {
    match state {
        "revoked" => ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-SHARE-001",
            "文件请求已撤销",
            "该文件请求已被撤销",
        ),
        "expired" => ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-SHARE-002",
            "文件请求已过期",
            "该文件请求已过期",
        ),
        _ => ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-SHARE-003",
            "文件请求配额已用完",
            "文件数量或容量已达上限",
        ),
    }
}

/// @public 访客只获取文件请求的展示元数据与剩余额度，不暴露目录结构。
pub async fn public_file_request_info(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    AxPath(slug): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let row = fr_public_row(&state, &slug, trace).await?;
    let st = fr_public_state(&row);
    let exts: Vec<String> =
        serde_json::from_str(&row_str(&row, "allowed_extensions_json")).unwrap_or_default();
    let max_files: i64 = row.try_get("max_files").unwrap_or(1);
    let max_total: i64 = row.try_get("max_total_bytes").unwrap_or(0);
    let files: i64 = row.try_get("received_files").unwrap_or(0);
    let bytes: i64 = row.try_get("received_bytes").unwrap_or(0);
    let reserved_f: i64 = row.try_get("reserved_files").unwrap_or(0);
    let reserved_b: i64 = row.try_get("reserved_bytes").unwrap_or(0);
    let item = json!({
        "slug": row_str(&row, "slug"), "title": row_str(&row, "title"), "description": row_str(&row, "description"),
        "requires_password": row.try_get::<Option<String>,_>("password_hash").ok().flatten().is_some(),
        "state": st, "expires_at": row_str(&row, "expires_at"), "allowed_extensions": exts,
        "max_files": max_files, "max_total_bytes": max_total, "max_file_bytes": row.try_get("max_file_bytes").unwrap_or(FR_DEFAULT_FILE_BYTES),
        "received_files": files, "received_bytes": bytes,
        "remaining_files": (max_files - files - reserved_f).max(0), "remaining_bytes": (max_total - bytes - reserved_b).max(0)
    });
    Ok(Json(json!({"item": item, "active": st == "active"})))
}

pub async fn public_file_request_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    AxPath(slug): AxPath<String>,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    let row = fr_public_row(&state, &slug, trace).await?;
    fr_check_pw(&row, &headers, &q, trace)?;
    let st = fr_public_state(&row);
    if st != "active" {
        return Err(fr_gone(trace, st));
    }
    let id = row_str(&row, "id");
    let dataset_id = row_str(&row, "dataset_id");
    let subpath = row_str(&row, "subpath");
    let name = fr_safe_name(q.get("name").map(String::as_str).unwrap_or(""), trace)?;
    let exts: Vec<String> =
        serde_json::from_str(&row_str(&row, "allowed_extensions_json")).unwrap_or_default();
    if !exts.is_empty() && !exts.contains(&fr_ext(&name)) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SHARE-003",
            "文件类型不在允许范围内",
            format!("允许的扩展名: {}", exts.join(", ")),
        ));
    }
    let declared: i64 = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(-1);
    let max_file: i64 = row
        .try_get("max_file_bytes")
        .unwrap_or(FR_DEFAULT_FILE_BYTES);
    if declared < 0 {
        return Err(ApiError::field(
            trace,
            "Content-Length",
            "上传必须提供 Content-Length",
        ));
    }
    if declared == 0 {
        return Err(ApiError::field(trace, "file", "不允许上传空文件"));
    }
    if declared > max_file {
        return Err(ApiError::new(
            trace,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-SHARE-003",
            "单文件超过上限",
            format!("单文件上限 {} 字节", max_file),
        ));
    }
    let (_, root, readonly) = crate::files::request_dataset_dir(&state, &dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::conflict(trace, "收件数据集只读"));
    }
    let inbox_rel = crate::files::request_clean_rel(&subpath)?;
    let inbox_full = crate::files::request_safe_join(&root, &inbox_rel)?;
    let now = iso_now();
    let expires_res = (fr_now() + chrono::Duration::hours(24)).to_rfc3339();
    let upload_id = new_id();
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    let updated = sqlx::query("UPDATE file_requests SET reserved_files = reserved_files + 1, reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE id = ? AND state = 'active' AND expires_at > ? AND received_files + reserved_files + 1 <= max_files AND received_bytes + reserved_bytes + ? <= max_total_bytes")
        .bind(declared).bind(&now).bind(&id).bind(&now).bind(declared)
        .execute(&mut *tx).await.map_err(|_| internal(trace))?;
    if updated.rows_affected() != 1 {
        let _ = tx.rollback().await;
        let fresh = fr_public_row(&state, &slug, trace).await?;
        let st = fr_public_state(&fresh);
        if st != "active" {
            return Err(fr_gone(trace, st));
        }
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-SHARE-003",
            "文件请求配额不足",
            "剩余文件数或容量不足以接收该文件",
        ));
    }
    sqlx::query("INSERT INTO file_request_uploads (id, request_id, original_name, reserved_bytes, status, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, 'reserved', ?, ?, ?)")
        .bind(&upload_id).bind(&id).bind(&name).bind(declared).bind(&expires_res).bind(&now).bind(&now).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    tx.commit().await.map_err(|_| internal(trace))?;

    // From here on every failure must release the reservation and remove partial data.
    let release = |state: AppState, upload_id: String, id: String, declared: i64| async move {
        let now = iso_now();
        let mut tx = match state.pool.begin().await {
            Ok(t) => t,
            Err(e) => {
                tracing::error!(error=%e, "release reservation begin failed");
                return;
            }
        };
        let res = sqlx::query("UPDATE file_request_uploads SET status = 'cancelled', updated_at = ? WHERE id = ? AND status = 'reserved'").bind(&now).bind(&upload_id).execute(&mut *tx).await;
        if res.as_ref().map(|x| x.rows_affected()).unwrap_or(0) == 1 {
            let _ = sqlx::query("UPDATE file_requests SET reserved_files = CASE WHEN reserved_files > 0 THEN reserved_files - 1 ELSE 0 END, reserved_bytes = CASE WHEN reserved_bytes >= ? THEN reserved_bytes - ? ELSE 0 END, updated_at = ? WHERE id = ?")
                .bind(declared).bind(declared).bind(&now).bind(&id).execute(&mut *tx).await;
        }
        if let Err(e) = tx.commit().await {
            tracing::error!(error=%e, "release reservation commit failed");
        }
    };

    if let Err(e) = tokio::fs::create_dir_all(&inbox_full).await {
        release(state.clone(), upload_id.clone(), id.clone(), declared).await;
        tracing::error!(error=%e, "create inbox dir failed");
        return Err(internal(trace));
    }
    let tmp = inbox_full.join(format!(".linas-fr-{}", Uuid::new_v4()));
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            release(state.clone(), upload_id.clone(), id.clone(), declared).await;
            tracing::error!(error=%e, "create temp upload failed");
            return Err(internal(trace));
        }
    };
    let mut stream = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    let copied = match tokio::io::copy(&mut stream, &mut file).await {
        Ok(n) => n,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            release(state.clone(), upload_id.clone(), id.clone(), declared).await;
            tracing::warn!(error=%e, "request upload stream interrupted");
            return Err(ApiError::bad_request(
                trace,
                "上传数据流中断，预留额度已释放",
            ));
        }
    };
    if copied as i64 != declared {
        let _ = tokio::fs::remove_file(&tmp).await;
        release(state.clone(), upload_id.clone(), id.clone(), declared).await;
        return Err(ApiError::bad_request(
            trace,
            "上传数据长度与声明大小不一致，已回滚",
        ));
    }
    if let Err(e) = file.flush().await {
        drop(file);
        let _ = tokio::fs::remove_file(&tmp).await;
        release(state.clone(), upload_id.clone(), id.clone(), declared).await;
        tracing::error!(error=%e, "flush upload failed");
        return Err(internal(trace));
    }
    drop(file);

    // Atomically link to a non-conflicting name; never overwrite an existing file.
    let mut final_name: Option<String> = None;
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    for n in 0..10_000u32 {
        let candidate = if n == 0 {
            name.clone()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let target = inbox_full.join(&candidate);
        if target.exists() {
            continue;
        }
        match tokio::fs::hard_link(&tmp, &target).await {
            Ok(()) => {
                final_name = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                release(state.clone(), upload_id.clone(), id.clone(), declared).await;
                tracing::error!(error=%e, "finalize upload link failed");
                return Err(internal(trace));
            }
        }
    }
    let _ = tokio::fs::remove_file(&tmp).await;
    let Some(final_name) = final_name else {
        release(state.clone(), upload_id.clone(), id.clone(), declared).await;
        return Err(ApiError::conflict(
            trace,
            "同名文件过多，无法生成可用文件名",
        ));
    };
    let now = iso_now();
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    let completed = sqlx::query("UPDATE file_request_uploads SET status = 'completed', completed_name = ?, completed_at = ?, updated_at = ? WHERE id = ? AND status = 'reserved'").bind(&final_name).bind(&now).bind(&now).bind(&upload_id).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    if completed.rows_affected() != 1 {
        let _ = tx.rollback().await;
        let _ = tokio::fs::remove_file(inbox_full.join(&final_name)).await;
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-SHARE-003",
            "上传会话已失效",
            "预留已过期或被撤销",
        ));
    }
    // If request expired/revoked during transfer, reject and clean the final file.
    let still = sqlx::query("UPDATE file_requests SET received_files = received_files + 1, received_bytes = received_bytes + ?, reserved_files = CASE WHEN reserved_files > 0 THEN reserved_files - 1 ELSE 0 END, reserved_bytes = CASE WHEN reserved_bytes >= ? THEN reserved_bytes - ? ELSE 0 END, updated_at = ? WHERE id = ? AND state = 'active' AND expires_at > ?")
        .bind(declared).bind(declared).bind(declared).bind(&now).bind(&id).bind(&now).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    if still.rows_affected() != 1 {
        let _ = tx.rollback().await;
        let _ = tokio::fs::remove_file(inbox_full.join(&final_name)).await;
        release(state.clone(), upload_id.clone(), id.clone(), declared).await;
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-SHARE-001",
            "文件请求已失效",
            "上传完成前请求已过期或被撤销",
        ));
    }
    tx.commit().await.map_err(|_| internal(trace))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"uploaded": true, "name": final_name, "size": copied})),
    ))
}
