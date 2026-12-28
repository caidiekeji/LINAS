use std::{fs, str::FromStr};

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::config::Config;

pub async fn connect(config: &Config) -> Result<SqlitePool, sqlx::Error> {
    fs::create_dir_all(&config.data_dir).map_err(|e| sqlx::Error::Io(e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 目录 0750 允许 linas 补充组（独立影音服务）只读遍历，但 keys/ 子目录保持 0700 隔离。
        fs::set_permissions(&config.data_dir, fs::Permissions::from_mode(0o750))
            .map_err(sqlx::Error::Io)?;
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
    sqlx::migrate!("./migrations").run(&pool).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 主库与 WAL/SHM 显式设为 0640，防止默认 umask 022 产生 0644，同时保证补充组可读。
        for suffix in ["linas.db", "linas.db-wal", "linas.db-shm"] {
            let path = config.data_dir.join(suffix);
            if path.exists() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).map_err(sqlx::Error::Io)?;
            }
        }
    }
    Ok(pool)
}
