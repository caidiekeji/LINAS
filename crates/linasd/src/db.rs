use std::{fs, str::FromStr};

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::config::Config;

pub async fn connect(config: &Config) -> Result<SqlitePool, sqlx::Error> {
    connect_inner(config, true).await
}

/// 打开一个已经由 `linasd` 初始化过的数据库（worker 专用）。
/// 不创建数据目录、不收紧目录权限、也不运行迁移：`/system-data` 的权限和 schema 由
/// 控制面（linasd）负责，后台 worker 不应在控制面之外改写它们。
pub async fn connect_existing(config: &Config) -> Result<SqlitePool, sqlx::Error> {
    connect_inner(config, false).await
}

async fn connect_inner(config: &Config, owner_bootstrap: bool) -> Result<SqlitePool, sqlx::Error> {
    if owner_bootstrap {
        fs::create_dir_all(&config.data_dir).map_err(sqlx::Error::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config.data_dir, fs::Permissions::from_mode(0o700))
                .map_err(sqlx::Error::Io)?;
        }
    } else if !config.db_path().is_file() {
        return Err(sqlx::Error::Configuration(
            format!(
                "worker 启动时数据库尚未初始化: {}",
                config.db_path().display()
            )
            .into(),
        ));
    }
    let options =
        SqliteConnectOptions::from_str(&format!("sqlite://{}", config.db_path().display()))
            .map_err(|e| sqlx::Error::Configuration(Box::new(e)))?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;
    if owner_bootstrap {
        sqlx::migrate!("./migrations").run(&pool).await?;
    }
    Ok(pool)
}

/// 构造 worker 自己的 `AppState`：打开已经由 linasd 初始化过的数据库。
/// 不创建数据目录、不修改目录权限、不运行迁移、不读取 master.key
/// （这些都由控制面 linasd 负责）；webauthn 仅用于填充结构体字段，worker 不会发起
/// WebAuthn 流程。
pub async fn connect_worker_state(
    config: &Config,
) -> Result<crate::AppState, Box<dyn std::error::Error + Send + Sync>> {
    let pool = connect_existing(config).await?;
    let (event_tx, _) = tokio::sync::broadcast::channel(64);
    let webauthn = crate::passkeys::build_webauthn(config)?;
    Ok(crate::AppState {
        pool,
        config: std::sync::Arc::new(config.clone()),
        // worker 只执行排队任务，不调用 seal/open；master.key 只由 linasd 加载。
        master_key: std::sync::Arc::new(crate::crypto::MasterKey::from_bytes([0u8; 32])),
        audit_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        event_tx,
        webauthn: std::sync::Arc::new(webauthn),
    })
}
