//! 持久化后台任务队列（唯一队列事实源 + 业务状态同事务终态同步）。
//!
//! 设计原则（对齐 TrueNAS middlewared 任务模型）：
//! - 队列执行状态保存在 `durable_tasks`，由独立 `linas-worker`（按资源类拆分为 backup / jobs
//!   两类 unit）通过单条原子 `UPDATE ... RETURNING` 领取并定期续租。
//! - 业务表（`backup_runs` / `backup_restore_jobs` / `archive_jobs` / `security_scans`）保存
//!   业务明细（快照 id、进度、失败文件等）；队列进入**终态**（完成/失败/取消/租约耗尽失败）
//!   时，在同一个 SQLite 写事务内对仍处于 `queued/running` 的业务行做条件收敛，消除
//!   “队列说失败、业务表永远 running”的双写漂移。正常执行期间业务函数写的成功/进度结果
//!   不会被终态条件更新覆盖。
//! - 任务带有 `owner_user_id`（提交者）时仅对提交者与系统管理员可见；系统级任务
//!   （`owner_user_id IS NULL`）不对普通用户暴露 payload。

use serde_json::{Value, json};
use sqlx::{Row, Sqlite, SqliteConnection, Transaction};

use crate::{
    AppState,
    nas_common::{iso_now, new_id, row_opt_str, row_str},
};

/// 允许入队的控制面后台任务类型。媒体扫描不属于控制面队列，由各自 `linas-appsd`
/// 进程内消费 `media_scan_jobs`（避免跨进程写 app SQLite 与 3 套库同进程争抢内存）。
pub const KNOWN_KINDS: &[&str] = &[
    "backup_run",
    "cloud_sync",
    "restore_job",
    "backup_verify",
    "compress",
    "extract",
    "security_scan",
];

#[derive(Debug)]
pub struct TaskRow {
    pub id: String,
    pub kind: String,
    pub state: String,
    pub payload: Value,
    pub attempts: i64,
    pub max_attempts: i64,
    pub last_error: Option<String>,
    pub owner_user_id: Option<String>,
}

impl TaskRow {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id, "kind": self.kind, "state": self.state, "payload": self.payload,
            "attempts": self.attempts, "max_attempts": self.max_attempts, "last_error": self.last_error,
            "owner_user_id": self.owner_user_id,
        })
    }
}

fn kind_allowed(kind: &str) -> bool {
    KNOWN_KINDS.contains(&kind)
}

/// 判断指定用户是否有权查看某条任务（纯函数，便于无 root 契约测试）。
/// `privileged` 表示调用者拥有 `system.manage` 或 `backup.manage` 全局运维权限。
pub fn can_view_task(privileged: bool, owner_user_id: Option<&str>, current_user_id: &str) -> bool {
    if privileged {
        return true;
    }
    matches!(owner_user_id, Some(owner) if !owner.is_empty() && owner == current_user_id)
}

fn row_to_task(r: &sqlx::sqlite::SqliteRow) -> TaskRow {
    TaskRow {
        id: row_str(r, "id"),
        kind: row_str(r, "kind"),
        state: row_str(r, "state"),
        payload: serde_json::from_str(&row_str(r, "payload_json")).unwrap_or(Value::Null),
        attempts: r.try_get::<i64, _>("attempts").unwrap_or(0),
        max_attempts: r.try_get::<i64, _>("max_attempts").unwrap_or(1),
        last_error: row_opt_str(r, "last_error"),
        owner_user_id: row_opt_str(r, "owner_user_id"),
    }
}

const TASK_SELECT: &str = "SELECT id, kind, state, payload_json, attempts, max_attempts, last_error, owner_user_id FROM durable_tasks";

/// 在已有 SQLite 事务内写入任务行（供业务行 + 队列行同事务提交使用）。
pub async fn enqueue_in_tx(
    tx: &mut SqliteConnection,
    kind: &str,
    payload: Value,
    priority: i64,
    dedupe: bool,
    owner_user_id: Option<&str>,
) -> Result<String, String> {
    if !kind_allowed(kind) {
        return Err(format!("未知后台任务类型: {kind}"));
    }
    let now = iso_now();
    if dedupe && let Some(key) = payload.get("dedupe_key").and_then(Value::as_str) {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM durable_tasks WHERE kind = ? AND state IN ('queued','running') AND json_extract(payload_json, '$.dedupe_key') = ? ORDER BY created_at LIMIT 1",
        )
        .bind(kind)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("查询去重任务失败: {e}"))?;
        if let Some(id) = existing {
            return Ok(id);
        }
    }
    let id = new_id();
    sqlx::query(
        "INSERT INTO durable_tasks (id, kind, payload_json, state, priority, created_at, updated_at, owner_user_id) VALUES (?, ?, ?, 'queued', ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(kind)
    .bind(payload.to_string())
    .bind(priority)
    .bind(&now)
    .bind(&now)
    .bind(owner_user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("写入任务队列失败: {e}"))?;
    Ok(id)
}

/// 入队一个后台任务（独立事务提交），立即返回任务 id。
pub async fn enqueue(
    state: &AppState,
    kind: &str,
    payload: Value,
    priority: i64,
    dedupe: bool,
) -> Result<String, String> {
    enqueue_owned(state, kind, payload, priority, dedupe, None).await
}

/// 带属主的入队接口：HTTP 入口传入 `ctx.user.id`，定时调度器传 `None`。
pub async fn enqueue_owned(
    state: &AppState,
    kind: &str,
    payload: Value,
    priority: i64,
    dedupe: bool,
    owner_user_id: Option<&str>,
) -> Result<String, String> {
    let mut tx: Transaction<'_, Sqlite> = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("开启任务入队事务失败: {e}"))?;
    let id = enqueue_in_tx(&mut tx, kind, payload, priority, dedupe, owner_user_id).await?;
    tx.commit()
        .await
        .map_err(|e| format!("提交任务入队事务失败: {e}"))?;
    Ok(id)
}

/// 队列进入终态时，同事务条件收敛仍在排队的业务状态。
/// 条件 `status/state IN ('queued','running')` 保证不覆盖业务执行函数已写入的最终结果。
async fn reconcile_business_terminal_tx(
    tx: &mut SqliteConnection,
    kind: &str,
    payload: &Value,
    terminal: &str,
    error_msg: &str,
) -> Result<(), String> {
    let now = iso_now();
    let short_err: String = error_msg.chars().take(500).collect();
    match kind {
        "backup_run" => {
            if let Some(run_id) = payload.get("run_id").and_then(Value::as_str) {
                let status = match terminal {
                    "cancelled" => "canceled",
                    "failed" => "failed",
                    _ => "success",
                };
                sqlx::query("UPDATE backup_runs SET status = ?, finished_at = COALESCE(finished_at, ?), error = COALESCE(error, ?), updated_at = ? WHERE id = ? AND status = 'running'")
                    .bind(status).bind(&now).bind(if terminal == "failed" || terminal == "cancelled" { Some(short_err.as_str()) } else { None }).bind(&now).bind(run_id)
                    .execute(&mut *tx).await.map_err(|e| format!("同步 backup_runs 终态失败: {e}"))?;
            }
        }
        "restore_job" => {
            if let Some(restore_id) = payload.get("restore_id").and_then(Value::as_str) {
                let status = match terminal {
                    "cancelled" => "canceled",
                    "failed" => "failed",
                    _ => "success",
                };
                sqlx::query("UPDATE backup_restore_jobs SET status = ?, finished_at = COALESCE(finished_at, ?), error = CASE WHEN ? != '' THEN ? ELSE error END, updated_at = ? WHERE id = ? AND status = 'running'")
                    .bind(status).bind(&now).bind(if terminal == "failed" || terminal == "cancelled" { short_err.as_str() } else { "" }).bind(&short_err).bind(&now).bind(restore_id)
                    .execute(&mut *tx).await.map_err(|e| format!("同步 backup_restore_jobs 终态失败: {e}"))?;
            }
        }
        "compress" | "extract" => {
            if let Some(id) = payload.get("id").and_then(Value::as_str) {
                let state = match terminal {
                    "cancelled" => "cancelled",
                    "failed" => "failed",
                    _ => "completed",
                };
                sqlx::query("UPDATE archive_jobs SET state = ?, completed_at = COALESCE(completed_at, ?), error = CASE WHEN ? != '' THEN ? ELSE error END, updated_at = ? WHERE id = ? AND state IN ('queued','running','cancelling')")
                    .bind(state).bind(&now).bind(if terminal == "failed" || terminal == "cancelled" { short_err.as_str() } else { "" }).bind(&short_err).bind(&now).bind(id)
                    .execute(&mut *tx).await.map_err(|e| format!("同步 archive_jobs 终态失败: {e}"))?;
            }
        }
        "security_scan" => {
            if let Some(scan_id) = payload.get("scan_id").and_then(Value::as_str) {
                let status = match terminal {
                    "cancelled" => "cancelled",
                    "failed" => "failed",
                    _ => "completed",
                };
                sqlx::query("UPDATE security_scans SET status = ?, finished_at = COALESCE(finished_at, ?), error = CASE WHEN ? != '' THEN ? ELSE error END, updated_at = ? WHERE id = ? AND status IN ('queued','running')")
                    .bind(status).bind(&now).bind(if terminal == "failed" || terminal == "cancelled" { short_err.as_str() } else { "" }).bind(&short_err).bind(&now).bind(scan_id)
                    .execute(&mut *tx).await.map_err(|e| format!("同步 security_scans 终态失败: {e}"))?;
            }
        }
        "cloud_sync" => {
            if let Some(job_id) = payload.get("job_id").and_then(Value::as_str) {
                let status = match terminal {
                    "cancelled" => "canceled",
                    "failed" => "failed",
                    _ => "success",
                };
                sqlx::query("UPDATE cloud_sync_jobs SET last_status = ?, last_message = ?, updated_at = ? WHERE id = ? AND last_status = 'running'")
                    .bind(status).bind(&short_err).bind(&now).bind(job_id)
                    .execute(&mut *tx).await.map_err(|e| format!("同步 cloud_sync_jobs 终态失败: {e}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// worker 领取一个可执行任务：原子 UPDATE...RETURNING 防多 worker 抢同一任务。
pub async fn claim_next(
    state: &AppState,
    worker: &str,
    kinds: Option<&[String]>,
) -> Result<Option<TaskRow>, String> {
    let now = iso_now();
    let lease = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let (filter, binds): (String, Vec<String>) = match kinds {
        Some(list) if !list.is_empty() => {
            let placeholders = std::iter::repeat_n("?", list.len())
                .collect::<Vec<_>>()
                .join(",");
            (format!(" AND kind IN ({placeholders})"), list.to_vec())
        }
        _ => (String::new(), Vec::new()),
    };
    let sql = format!(
        "UPDATE durable_tasks SET state = 'running', worker = ?, attempts = attempts + 1, started_at = COALESCE(started_at, ?), updated_at = ?, lease_expires_at = ?
         WHERE id = (
             SELECT id FROM durable_tasks
             WHERE state = 'queued' AND attempts < max_attempts{filter}
             ORDER BY priority DESC, created_at ASC
             LIMIT 1
         )
         RETURNING id, kind, state, payload_json, attempts, max_attempts, last_error, owner_user_id"
    );
    let mut query = sqlx::query(&sql)
        .bind(worker)
        .bind(&now)
        .bind(&now)
        .bind(&lease);
    for kind in &binds {
        query = query.bind(kind);
    }
    let row = query
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| format!("领取任务失败: {e}"))?;
    Ok(row.map(|r| row_to_task(&r)))
}

/// 标记任务完成，并在同一事务内收敛尚未写入终态的业务状态。
pub async fn finish(
    state: &AppState,
    id: &str,
    outcome: &str,
    error: Option<&str>,
) -> Result<(), String> {
    let now = iso_now();
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("开启任务完成事务失败: {e}"))?;
    match outcome {
        "cancelled" => {
            sqlx::query("UPDATE durable_tasks SET state = 'cancelled', finished_at = ?, updated_at = ?, lease_expires_at = NULL WHERE id = ?")
                .bind(&now).bind(&now).bind(id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        "failed" => {
            sqlx::query("UPDATE durable_tasks SET state = 'failed', last_error = ?, finished_at = ?, updated_at = ?, lease_expires_at = NULL WHERE id = ?")
                .bind(error.unwrap_or("任务执行失败")).bind(&now).bind(&now).bind(id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        _ => {
            sqlx::query("UPDATE durable_tasks SET state = 'completed', finished_at = ?, updated_at = ?, lease_expires_at = NULL WHERE id = ?")
                .bind(&now).bind(&now).bind(id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT kind, payload_json FROM durable_tasks WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    if let Some((kind, payload_json)) = row {
        let payload: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
        let terminal = match outcome {
            "cancelled" => "cancelled",
            "failed" => "failed",
            _ => "completed",
        };
        reconcile_business_terminal_tx(&mut tx, &kind, &payload, terminal, error.unwrap_or(""))
            .await?;
    }
    tx.commit()
        .await
        .map_err(|e| format!("提交任务完成事务失败: {e}"))?;
    Ok(())
}

/// 任务失败后回退为排队状态以等待重试；超过 max_attempts 则永久失败并同事务收敛业务表。
pub async fn retry_or_fail(
    state: &AppState,
    id: &str,
    attempts: i64,
    max_attempts: i64,
    error: &str,
) -> Result<(), String> {
    let now = iso_now();
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("开启任务重试事务失败: {e}"))?;
    let truncated: String = error.chars().take(500).collect();
    if attempts < max_attempts {
        sqlx::query("UPDATE durable_tasks SET state = 'queued', worker = NULL, lease_expires_at = NULL, last_error = ?, updated_at = ? WHERE id = ?")
            .bind(&truncated).bind(&now).bind(id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
    } else {
        sqlx::query("UPDATE durable_tasks SET state = 'failed', last_error = ?, finished_at = ?, updated_at = ?, lease_expires_at = NULL WHERE id = ?")
            .bind(&truncated).bind(&now).bind(&now).bind(id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT kind, payload_json FROM durable_tasks WHERE id = ?")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        if let Some((kind, payload_json)) = row {
            let payload: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
            reconcile_business_terminal_tx(&mut tx, &kind, &payload, "failed", &truncated).await?;
        }
    }
    tx.commit()
        .await
        .map_err(|e| format!("提交任务重试事务失败: {e}"))
}

/// 收到 systemd 停止信号时把当前任务放回队列，并退还一次尝试计数（不记为失败）。
pub async fn requeue_for_shutdown(state: &AppState, id: &str) -> Result<(), String> {
    let now = iso_now();
    sqlx::query("UPDATE durable_tasks SET state = 'queued', worker = NULL, lease_expires_at = NULL, attempts = MAX(attempts - 1, 0), updated_at = ? WHERE id = ? AND state = 'running'")
        .bind(&now).bind(id).execute(&state.pool).await.map(|_| ()).map_err(|e| format!("退回任务队列失败: {e}"))
}

pub async fn is_cancelled(state: &AppState, id: &str) -> bool {
    matches!(
        sqlx::query_scalar::<_, String>("SELECT state FROM durable_tasks WHERE id = ?")
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .as_deref(),
        Some("cancelled")
    )
}

pub async fn renew_lease(state: &AppState, id: &str) -> Result<(), String> {
    let now = iso_now();
    let lease = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    sqlx::query("UPDATE durable_tasks SET updated_at = ?, lease_expires_at = ? WHERE id = ? AND state = 'running'")
        .bind(&now).bind(&lease).bind(id).execute(&state.pool).await
        .map(|_| ()).map_err(|e| format!("任务续约失败: {e}"))
}

/// 重置租约已过期的 running 任务：
/// - `attempts < max_attempts` 重新排队；
/// - `attempts >= max_attempts` 标记永久失败（避免永久悬挂在 running）并同事务收敛业务表。
pub async fn recover_stale(state: &AppState, stale_seconds: i64) -> Result<u64, String> {
    let now = iso_now();
    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(stale_seconds)).to_rfc3339();
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("开启任务恢复事务失败: {e}"))?;

    let dead_full: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, kind, payload_json FROM durable_tasks WHERE state = 'running' AND attempts >= max_attempts
           AND ((lease_expires_at IS NOT NULL AND lease_expires_at < ?) OR (lease_expires_at IS NULL AND updated_at < ?))",
    )
    .bind(&now).bind(&cutoff).fetch_all(&mut *tx).await.map_err(|e| e.to_string())?;

    let fail_res = sqlx::query(
        "UPDATE durable_tasks SET state = 'failed', last_error = 'worker 租约过期且重试次数已耗尽', finished_at = ?, updated_at = ?, lease_expires_at = NULL
         WHERE state = 'running' AND attempts >= max_attempts
           AND ((lease_expires_at IS NOT NULL AND lease_expires_at < ?) OR (lease_expires_at IS NULL AND updated_at < ?))",
    )
    .bind(&now).bind(&now).bind(&now).bind(&cutoff).execute(&mut *tx).await.map_err(|e| e.to_string())?;

    for (_, kind, payload_json) in &dead_full {
        let payload: Value = serde_json::from_str(payload_json).unwrap_or(Value::Null);
        reconcile_business_terminal_tx(
            &mut tx,
            kind,
            &payload,
            "failed",
            "worker 租约过期且重试次数已耗尽",
        )
        .await?;
    }

    let res = sqlx::query(
        "UPDATE durable_tasks SET state = 'queued', worker = NULL, lease_expires_at = NULL, updated_at = ?
         WHERE state = 'running' AND attempts < max_attempts
           AND ((lease_expires_at IS NOT NULL AND lease_expires_at < ?)
                OR (lease_expires_at IS NULL AND updated_at < ?))",
    )
    .bind(&now).bind(&now).bind(&cutoff).execute(&mut *tx).await.map_err(|e| format!("回收超时任务失败: {e}"))?;

    let total = res.rows_affected() + fail_res.rows_affected();
    tx.commit()
        .await
        .map_err(|e| format!("提交任务恢复事务失败: {e}"))?;
    Ok(total)
}

pub async fn get(state: &AppState, id: &str) -> Option<TaskRow> {
    let row = sqlx::query(&format!("{TASK_SELECT} WHERE id = ?"))
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    row.as_ref().map(row_to_task)
}

pub async fn cancel(state: &AppState, id: &str) -> Result<(), String> {
    let now = iso_now();
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| format!("开启任务取消事务失败: {e}"))?;
    let res = sqlx::query("UPDATE durable_tasks SET state = 'cancelled', finished_at = ?, updated_at = ?, lease_expires_at = NULL WHERE id = ? AND state IN ('queued','running')")
        .bind(&now).bind(&now).bind(id).execute(&mut *tx).await.map_err(|e| format!("取消任务失败: {e}"))?;
    if res.rows_affected() == 0 {
        return Err("任务不存在或已结束".into());
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT kind, payload_json FROM durable_tasks WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    if let Some((kind, payload_json)) = row {
        let payload: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
        reconcile_business_terminal_tx(&mut tx, &kind, &payload, "cancelled", "用户取消任务")
            .await?;
        // 协作式取消标志：运行中的 restic/restore 子进程轮询 cancel_requested 并自行清理临时目录。
        if kind == "restore_job"
            && let Some(restore_id) = payload.get("restore_id").and_then(Value::as_str)
        {
            sqlx::query("UPDATE backup_restore_jobs SET cancel_requested = 1 WHERE id = ? AND status = 'running'")
                .bind(restore_id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        if kind == "backup_run"
            && let Some(run_id) = payload.get("run_id").and_then(Value::as_str)
        {
            sqlx::query(
                "UPDATE backup_runs SET cancel_requested = 1 WHERE id = ? AND status = 'running'",
            )
            .bind(run_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    tx.commit()
        .await
        .map_err(|e| format!("提交任务取消事务失败: {e}"))
}

/// 按属主过滤列出任务：`privileged=false` 时仅返回 `owner_user_id = viewer_id` 的任务。
pub async fn list_recent(
    state: &AppState,
    kind: Option<&str>,
    limit: i64,
    viewer: Option<(&str, bool)>,
) -> Vec<TaskRow> {
    let limit = limit.clamp(1, 200);
    let mut sql = String::from(TASK_SELECT);
    let mut conds: Vec<&str> = Vec::new();
    if kind.is_some() {
        conds.push("kind = ?");
    }
    if let Some((_, false)) = viewer {
        conds.push("owner_user_id = ?");
    }
    if !conds.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&conds.join(" AND "));
    }
    sql.push_str(" ORDER BY created_at DESC LIMIT ?");
    let mut q = sqlx::query(&sql);
    if let Some(k) = kind {
        q = q.bind(k);
    }
    if let Some((uid, false)) = viewer {
        q = q.bind(uid);
    }
    q = q.bind(limit);
    let rows = match q.fetch_all(&state.pool).await {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(%error, "list durable tasks query failed");
            return Vec::new();
        }
    };
    rows.iter().map(row_to_task).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_visibility_isolates_regular_users_and_hides_system_tasks() {
        assert!(can_view_task(true, None, "admin-1"));
        assert!(can_view_task(true, Some("alice"), "admin-1"));
        assert!(can_view_task(false, Some("alice"), "alice"));
        assert!(!can_view_task(false, Some("bob"), "alice"));
        assert!(!can_view_task(false, None, "alice"));
        assert!(!can_view_task(false, Some(""), "alice"));
    }

    #[test]
    fn media_index_is_not_a_control_plane_queue_kind() {
        assert!(!kind_allowed("media_index"));
        assert!(kind_allowed("backup_run"));
        assert!(kind_allowed("compress"));
    }
}
