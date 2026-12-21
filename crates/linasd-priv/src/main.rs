use linasd_priv::{PrivConfig, serve};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();
    let config = match PrivConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "linasd-priv 配置错误");
            std::process::exit(1);
        }
    };
    let address = std::env::var("LINAS_PRIV_BUS_ADDRESS").ok();
    // Keep the zbus Connection alive for the lifetime of the daemon: dropping
    // it releases org.linas.Priv1 and makes systemd's Type=dbus unit stop.
    let _connection = match serve(config, address.as_deref()).await {
        Ok(connection) => connection,
        Err(error) => {
            tracing::error!(%error, "linasd-priv 启动失败");
            std::process::exit(1);
        }
    };
    tracing::info!("linasd-priv 已连接到 D-Bus");
    let _ = tokio::signal::ctrl_c().await;
}
