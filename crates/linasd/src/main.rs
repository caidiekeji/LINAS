use linasd::config::Config;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let config = Config::from_env();
    let addr = config.addr;
    let (app, state) = linasd::init_app(config).await?;
    linasd::security::spawn_background(state.clone()).await;
    // 媒体服务通过 Unix socket 内部接口向主控申请转码租约与同步 DLNA 状态，身份由内核 SO_PEERCRED 校验。
    let internal_state = state.clone();
    let internal_socket = state.config.internal_socket.clone();
    tokio::spawn(async move {
        if let Err(error) = linasd::internal_api::serve_at(internal_state, &internal_socket, linasd::internal_api::InternalAuth::from_system()).await {
            tracing::error!(%error, socket = %internal_socket.display(), "linasd internal API stopped");
        }
    });
    // 首启即幂等应用与数据库实时配置一致的默认拒绝防火墙（静态 /etc/nftables.conf 已在网络前加载兜底）。
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if let Err(e) = linasd::network::apply_firewall(&state, "startup-firewall").await {
            tracing::error!(error = %e.detail, code = %e.code, "启动时应用默认防火墙规则失败");
        }
    });
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "linasd listening");

    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl+C handler");
    };
    let terminate = async {
        #[cfg(unix)]
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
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
