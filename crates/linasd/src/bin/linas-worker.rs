//! LINAS 后台任务 worker（仅控制面持久化队列）。
//!
//! 部署模型（与 systemd unit 一一对应，按资源类隔离故障域）：
//! - `linas-worker-backup.service`（`linas-backup.slice`）：
//!   `--kind backup_run --kind restore_job --kind backup_verify --kind cloud_sync`
//! - `linas-worker-io.service`（`linas-jobs.slice`）：
//!   `--kind compress --kind extract --kind security_scan`
//!
//! 每个进程一次只执行**一个**任务，并受所属 service unit 自身的 `MemoryMax` / cgroup OOM
//! 约束：单个大备份或解压触发 OOM 时只会杀掉对应 unit 的进程，不会连带中断另一资源类的
//! 任务，也不会出现多任务同进程连环 OOM。媒体库扫描不在此消费——它由各自 `linas-appsd`
//! 进程在进程内消费本 app 库的 `media_scan_jobs`，本进程**绝不打开或迁移 app SQLite**。

use std::sync::Arc;
use std::time::Duration;

use linasd::{AppState, config::Config, task_queue};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = Config::from_env();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // 拒绝旧的跨库扫描参数，防止运维或旧 unit 误配后 worker 再次写 app SQLite。
    if args.iter().any(|a| a == "--app-kind" || a == "--app-only") {
        return Err("--app-kind / --app-only 已废弃：媒体扫描由 linas-appsd 进程内消费，请使用 linas-worker-backup 或 linas-worker-io".into());
    }
    let kinds: Vec<String> = args
        .chunks(2)
        .filter(|pair| pair.len() == 2 && pair[0] == "--kind")
        .map(|pair| pair[1].clone())
        .collect();
    for k in &kinds {
        if !task_queue::KNOWN_KINDS.contains(&k.as_str()) {
            return Err(format!("worker 配置了未知或已移除的任务类型 --kind {k}").into());
        }
    }

    let state: Arc<AppState> = Arc::new(linasd::db::connect_worker_state(&config).await?);
    let worker_name = format!("linas-worker-{}", std::process::id());
    tracing::info!(worker = %worker_name, kinds = ?kinds, "linas-worker started (control-plane only)");

    // 启动时先回收一次崩溃遗留任务（包含租约过期与 attempts 耗尽判失败）。
    match task_queue::recover_stale(&state, 30 * 60).await {
        Ok(n) if n > 0 => tracing::warn!(
            recovered = n,
            "requeued/failed stale durable tasks on startup"
        ),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "initial recover_stale failed"),
    }

    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown_signal() => { tracing::info!("linas-worker stopping"); break; }
        }
        if let Ok(n) = task_queue::recover_stale(&state, 30 * 60).await {
            if n > 0 {
                tracing::warn!(recovered = n, "recovered stale durable tasks");
            }
        }

        let kind_filter = if kinds.is_empty() {
            None
        } else {
            Some(kinds.as_slice())
        };
        let stop = shutdown_signal();
        tokio::pin!(stop);
        let next = tokio::select! {
            _ = &mut stop => None,
            claimed = task_queue::claim_next(&state, &worker_name, kind_filter) => claimed.unwrap_or_else(|error| {
                tracing::error!(error = %error, "claim durable task failed");
                None
            }),
        };
        let Some(task) = next else { continue };

        // 单任务执行：15s 续租 + 取消检测 + 停止信号优雅退回队列。
        let mut renew = tokio::time::interval(Duration::from_secs(15));
        renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut cancelled = false;
        let result = {
            let work = dispatch(&state, &task);
            tokio::pin!(work);
            let mut done: Option<Result<(), String>> = None;
            loop {
                tokio::select! {
                    _ = &mut stop => {
                        let _ = task_queue::requeue_for_shutdown(&state, &task.id).await;
                        tracing::info!(task_id = %task.id, "requeued durable task on shutdown");
                        done = None;
                        break;
                    }
                    _ = renew.tick() => {
                        if let Err(error) = task_queue::renew_lease(&state, &task.id).await {
                            tracing::warn!(task_id = %task.id, error = %error, "renew durable task lease failed");
                        }
                        if task_queue::is_cancelled(&state, &task.id).await {
                            cancelled = true;
                            done = Some(Ok(()));
                            break;
                        }
                    }
                    r = &mut work => { done = Some(r); break; }
                }
            }
            done
        };
        let Some(result) = result else { break };
        if cancelled {
            // 业务状态终态在 cancel() 事务中已同步；此处确保 durable_tasks 与业务表一致完成。
            if let Err(error) = task_queue::finish(&state, &task.id, "cancelled", None).await {
                tracing::warn!(task_id = %task.id, error = %error, "finalize cancelled task failed");
            }
            tracing::info!(task_id = %task.id, kind = %task.kind, "durable task cancelled while running");
            continue;
        }
        match result {
            Ok(()) => {
                if let Err(error) = task_queue::finish(&state, &task.id, "completed", None).await {
                    tracing::error!(task_id = %task.id, error = %error, "mark durable task completed failed");
                }
            }
            Err(error) => {
                tracing::warn!(task_id = %task.id, kind = %task.kind, error = %error, "durable task failed");
                if let Err(update) = task_queue::retry_or_fail(
                    &state,
                    &task.id,
                    task.attempts,
                    task.max_attempts,
                    &error,
                )
                .await
                {
                    tracing::error!(task_id = %task.id, error = %update, "update durable task failure state failed");
                }
            }
        }
    }
    Ok(())
}

async fn dispatch(state: &AppState, task: &task_queue::TaskRow) -> Result<(), String> {
    let payload = &task.payload;
    match task.kind.as_str() {
        "backup_run" => {
            let job_id = payload
                .get("job_id")
                .and_then(|v| v.as_str())
                .ok_or("backup_run 缺少 job_id")?
                .to_string();
            let run_id = payload
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or("backup_run 缺少 run_id")?
                .to_string();
            linasd::backup::execute_backup_run(state.clone(), &job_id, &run_id).await;
            Ok(())
        }
        "cloud_sync" => {
            let job_id = payload
                .get("job_id")
                .and_then(|v| v.as_str())
                .ok_or("cloud_sync 缺少 job_id")?
                .to_string();
            linasd::client_sync::execute_cloud_job(state.clone(), &job_id).await;
            Ok(())
        }
        "restore_job" => {
            let restore_id = payload
                .get("restore_id")
                .and_then(|v| v.as_str())
                .ok_or("restore_job 缺少 restore_id")?
                .to_string();
            linasd::backup::execute_restore_job_public(state.clone(), &restore_id).await;
            Ok(())
        }
        "backup_verify" => {
            let report_id = payload
                .get("report_id")
                .and_then(|v| v.as_str())
                .ok_or("backup_verify 缺少 report_id")?
                .to_string();
            let job_id = payload
                .get("job_id")
                .and_then(|v| v.as_str())
                .ok_or("backup_verify 缺少 job_id")?
                .to_string();
            let mode = payload
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("quick")
                .to_string();
            let snapshot = payload
                .get("snapshot")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let sample = payload
                .get("sample_files")
                .and_then(|v| v.as_u64())
                .unwrap_or(20) as usize;
            linasd::backup::execute_verify_public(
                state.clone(),
                &report_id,
                &job_id,
                &mode,
                snapshot.as_deref(),
                sample,
            )
            .await;
            Ok(())
        }
        "compress" => linasd::transfer::run_compress_public(state.clone(), payload).await,
        "extract" => linasd::transfer::run_extract_public(state.clone(), payload).await,
        "security_scan" => {
            let scan_id = payload
                .get("scan_id")
                .and_then(|v| v.as_str())
                .ok_or("security_scan 缺少 scan_id")?
                .to_string();
            let path = payload
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or("security_scan 缺少 path")?
                .to_string();
            linasd::ops_ext::run_scan_public(state.clone(), scan_id, path).await;
            Ok(())
        }
        other => Err(format!("未知任务类型 {other}")),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = async { std::future::pending::<()>().await };
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
