//! Independent LINAS application backend (Cinema / Photos / Music).
//! One process per app, selected with `LINAS_APP_KIND=cinema|photos|music`.

use linasd::media_app::{AppConfig, init_app, run_scan_loop};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let config =
        AppConfig::from_env().map_err(|e| format!("invalid app service configuration: {e}"))?;
    let app_name = config.kind.key();
    let label = config.kind.label();
    let addr = config.addr;
    let (app, state) = init_app(config).await?;

    // 本进程是 app SQLite 的唯一写入/迁移属主：扫描循环直接在本进程内消费 media_scan_jobs，
    // 不再由外部 linas-worker 跨进程打开本库。systemd 单实例部署保证每库只有一个扫描循环。
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let scan_handle = tokio::spawn(run_scan_loop(state, shutdown_rx));

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(app = app_name, label, %addr, "linas-appsd listening");

    let http_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(shutdown_tx))
        .await;
    let _ = scan_handle.await;
    http_result?;
    Ok(())
}

async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        #[cfg(unix)]
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    };
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
    // 通知扫描循环停止领取新任务（当前扫描任务由 appsd 最长 TimeoutStopSec 约束）。
    let _ = shutdown_tx.send(true);
}
