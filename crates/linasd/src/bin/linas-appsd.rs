//! Independent LINAS application backend (Cinema / Photos / Music).
//! One process per app, selected with `LINAS_APP_KIND=cinema|photos|music`.

use linasd::media_app::{init_app, AppConfig};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let config = AppConfig::from_env().map_err(|e| format!("invalid app service configuration: {e}"))?;
    let app_name = config.kind.key();
    let label = config.kind.label();
    let addr = config.addr;
    let (app, state) = init_app(config).await?;
    // 定时向主控续期活跃转码租约；租约失效时终止本地 ffmpeg 会话，保证跨进程并发配额真实生效。
    linasd::media_app::media::spawn_lease_keeper(state);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(app = app_name, label, %addr, "linas-appsd listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.expect("install Ctrl+C handler");
    };
    let terminate = async {
        #[cfg(unix)]
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => { signal.recv().await; }
            Err(error) => {
                tracing::error!(%error, "install SIGTERM handler failed");
                std::future::pending::<()>().await;
            }
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
