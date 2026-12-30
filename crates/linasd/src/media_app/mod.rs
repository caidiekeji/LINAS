//! Independent backend services for LINAS Cinema / Photos / Music.
//!
//! One `linas-appsd` binary is launched three times (one systemd unit per app)
//! with `LINAS_APP_KIND=cinema|photos|music`. Every process has its own loopback
//! listener and SQLite database (media libraries & media index). Identity and sessions
//! belong to the main NAS `linasd` (shared `linas_session` cookie); no local account silos.
//! Media scan jobs (`media_scan_jobs`) are consumed **in this process** by a single
//! background loop — never by external worker processes sharing the SQLite file.

pub mod auth;
pub mod media;
pub mod nas_client;

use std::{fs, net::SocketAddr, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::Extension,
    middleware,
    routing::{delete, get, patch, post, put},
};
use serde_json::{Value, json};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::{error::ApiError, request_id::RequestId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppKind {
    Cinema,
    Photos,
    Music,
}

impl AppKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cinema" | "videos" => Some(Self::Cinema),
            "photos" => Some(Self::Photos),
            "music" => Some(Self::Music),
            _ => None,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Cinema => "cinema",
            Self::Photos => "photos",
            Self::Music => "music",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Cinema => "影视",
            Self::Photos => "相册",
            Self::Music => "音乐",
        }
    }
    pub fn media_type(self) -> &'static str {
        match self {
            Self::Cinema => "video",
            Self::Photos => "photo",
            Self::Music => "audio",
        }
    }
    pub fn default_addr(self) -> &'static str {
        match self {
            Self::Cinema => "127.0.0.1:8455",
            Self::Photos => "127.0.0.1:8456",
            Self::Music => "127.0.0.1:8457",
        }
    }
    pub fn public_port(self) -> u16 {
        match self {
            Self::Cinema => 8005,
            Self::Photos => 8006,
            Self::Music => 8007,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub kind: AppKind,
    pub addr: SocketAddr,
    pub data_dir: PathBuf,
    pub cookie_secure: bool,
    pub trust_proxy: bool,
    pub hostname: String,
    pub nas_api_addr: String,
    pub internal_token_file: PathBuf,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, String> {
        let raw_kind = std::env::var("LINAS_APP_KIND")
            .map_err(|_| "LINAS_APP_KIND 未设置（cinema/photos/music）".to_string())?;
        let kind = AppKind::parse(&raw_kind)
            .ok_or_else(|| format!("无效的 LINAS_APP_KIND: {raw_kind}"))?;
        let addr = std::env::var("LINAS_APP_ADDR")
            .unwrap_or_else(|_| kind.default_addr().to_string())
            .parse()
            .map_err(|e| format!("LINAS_APP_ADDR 必须是 socket 地址: {e}"))?;
        let data_dir = std::env::var("LINAS_APP_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(format!("./data/apps/{}", kind.key())));
        let cookie_secure = std::env::var("LINAS_COOKIE_SECURE")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let trust_proxy = std::env::var("LINAS_TRUST_PROXY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let hostname = std::env::var("LINAS_HOSTNAME").unwrap_or_else(|_| {
            fs::read_to_string("/etc/hostname")
                .map(|s| s.trim().to_string())
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "linas".into())
        });
        let nas_api_addr =
            std::env::var("LINASD_API_ADDR").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
        let internal_token_file = std::env::var("LINAS_INTERNAL_TOKEN_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| crate::media_bridge::internal_token_path());
        Ok(Self {
            kind,
            addr,
            data_dir,
            cookie_secure,
            trust_proxy,
            hostname,
            nas_api_addr,
            internal_token_file,
        })
    }

    pub fn for_test(
        kind: AppKind,
        data_dir: PathBuf,
        nas_api_addr: String,
        internal_token_file: PathBuf,
    ) -> Self {
        Self {
            kind,
            addr: "127.0.0.1:0".parse().expect("valid test socket address"),
            data_dir,
            cookie_secure: false,
            trust_proxy: false,
            hostname: "linas-test".into(),
            nas_api_addr,
            internal_token_file,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("app.db")
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<AppConfig>,
    pub nas_client: Arc<nas_client::NasClient>,
    pub event_tx: tokio::sync::broadcast::Sender<Value>,
}

async fn connect_app_db(config: &AppConfig) -> Result<SqlitePool, sqlx::Error> {
    fs::create_dir_all(&config.data_dir).map_err(sqlx::Error::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&config.data_dir, fs::Permissions::from_mode(0o750));
    }
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", config.db_path().display()))
        .map_err(|e| sqlx::Error::Configuration(Box::new(e)))?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations_app").run(&pool).await?;
    Ok(pool)
}

/// 领取并执行一条 app 的 media_scan_jobs。由本 app 的 `linas-appsd` 进程内扫描循环调用，
/// 与 HTTP 请求处理器隔离，扫描期间不阻塞 app 响应。返回 Ok(true) 表示处理了一条任务，
/// Ok(false) 表示队列为空。每个 app 库同时只有一个扫描循环，避免并发写冲突。
pub async fn run_scan_worker(state: AppState, worker: &str) -> Result<bool, String> {
    let Some((job_id, library_id, kind_key)) = media::claim_scan_job(&state.pool, worker).await?
    else {
        return Ok(false);
    };
    let result = media::run_scan(state.clone(), &library_id).await;
    let (ok, payload, error) = match result {
        Ok(value) => (true, value, String::new()),
        Err(error) => (false, json!({}), error),
    };
    let row = sqlx::query("SELECT attempts, max_attempts FROM media_scan_jobs WHERE id = ?")
        .bind(&job_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| e.to_string())?;
    let (attempts, max_attempts) = match row {
        Some(r) => {
            use sqlx::Row;
            (
                r.try_get::<i64, _>("attempts").unwrap_or(1),
                r.try_get::<i64, _>("max_attempts").unwrap_or(1),
            )
        }
        None => (1, 1),
    };
    media::finish_scan_job(
        &state.pool,
        &job_id,
        ok,
        attempts,
        max_attempts,
        &payload,
        &error,
    )
    .await?;
    tracing::info!(job_id = %job_id, kind = %kind_key, library = %library_id, ok, error = %error, "app media scan job finished");
    Ok(true)
}

/// 进程启动时恢复上次 `linas-appsd` 崩溃遗留的 running 扫描任务。
/// 仅允许在各 app DB 的唯一属主进程（`linas-appsd`）启动阶段调用一次。
pub async fn recover_orphan_scan_jobs(pool: &sqlx::SqlitePool) -> Result<u64, String> {
    let now = crate::nas_common::iso_now();
    sqlx::query("UPDATE media_scan_jobs SET state = 'failed', error = COALESCE(error, '') || ' [orphaned scan marked failed on service start]', finished_at = ?, updated_at = ? WHERE state = 'running' AND attempts >= max_attempts")
        .bind(&now).bind(&now).execute(pool).await.map_err(|e| format!("recover terminal orphan scan jobs failed: {e}"))?;
    let res = sqlx::query("UPDATE media_scan_jobs SET state = 'queued', worker = NULL, updated_at = ? WHERE state = 'running' AND attempts < max_attempts")
        .bind(&now).execute(pool).await.map_err(|e| format!("recover orphan scan jobs failed: {e}"))?;
    Ok(res.rows_affected())
}

/// 每个 `linas-appsd` 进程内唯一的扫描循环：
/// - 一次只跑一个扫描任务，单库单写者；
/// - 空闲时 5 秒轮询（低频唤醒避免妨碍 HDD 休眠），有任务连续消费但最多连跑 4 个即让出；
/// - 支持 watch 关闭信号优雅退出（当前任务跑完或被中断后不再领新任务）。
pub async fn run_scan_loop(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let worker = format!("appsd-{}-{}", state.config.kind.key(), std::process::id());
    if let Ok(n) = recover_orphan_scan_jobs(&state.pool).await {
        if n > 0 {
            tracing::warn!(kind = %state.config.kind.key(), recovered = n, "requeued orphan media scan jobs");
        }
    }
    loop {
        if *shutdown.borrow() {
            break;
        }
        let mut handled = 0usize;
        for _ in 0..4 {
            if *shutdown.borrow() {
                return;
            }
            match run_scan_worker(state.clone(), &worker).await {
                Ok(true) => handled += 1,
                Ok(false) => break,
                Err(error) => {
                    tracing::warn!(kind = %state.config.kind.key(), %error, "media scan worker failed");
                    break;
                }
            }
        }
        let delay = if handled > 0 {
            Duration::from_millis(200)
        } else {
            Duration::from_secs(5)
        };
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            changed = shutdown.changed() => { if changed.is_err() || *shutdown.borrow() { return; } }
        }
    }
}

pub async fn init_app(
    config: AppConfig,
) -> Result<(Router, AppState), Box<dyn std::error::Error + Send + Sync>> {
    let pool = connect_app_db(&config).await?;
    crate::media_bridge::load_or_create_token(&config.internal_token_file)
        .map_err(|e| format!("初始化内部桥 token 失败: {e}"))?;
    let nas_client = Arc::new(nas_client::NasClient::new(
        &config.nas_api_addr,
        config.internal_token_file.clone(),
    )?);
    let (event_tx, _) = tokio::sync::broadcast::channel(256);
    let state = AppState {
        pool,
        config: Arc::new(config),
        nas_client,
        event_tx,
    };
    let kind = state.config.kind;
    let mut router = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/setup/status", get(auth::setup_status))
        .route("/api/v1/setup/owner", post(auth::setup_owner))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/sso/providers", get(auth::sso_providers))
        .route("/api/v1/auth/sso/{id}/start", get(auth::sso_start))
        .route("/api/v1/auth/mfa/verify", post(auth::mfa_verify))
        .route("/api/v1/auth/mfa/recovery", post(auth::mfa_recovery))
        .route("/api/v1/auth/mfa/totp/setup", post(auth::totp_setup))
        .route("/api/v1/auth/mfa/totp/enable", post(auth::totp_enable))
        .route("/api/v1/auth/mfa/passkey/start", post(auth::passkey_start))
        .route(
            "/api/v1/auth/mfa/passkey/finish",
            post(auth::passkey_finish),
        )
        .route("/api/v1/account/password", post(auth::change_password))
        .route(
            "/api/v1/account/preferences",
            get(auth::get_preferences).put(auth::put_preferences),
        )
        .route("/api/v1/users", get(auth::list_users))
        .route("/api/v1/groups", get(auth::list_groups))
        .route("/api/v1/files/datasets", get(media::list_host_datasets))
        .route(
            "/api/v1/media/libraries",
            get(media::list_libraries).post(media::create_library),
        )
        .route(
            "/api/v1/media/libraries/{id}",
            delete(media::delete_library),
        )
        .route(
            "/api/v1/media/libraries/{id}/scan",
            post(media::scan_library),
        )
        .route("/api/v1/media/photos", get(media::list_photos))
        .route(
            "/api/v1/media/photos/{id}",
            patch(media::update_photo).delete(media::delete_photo),
        )
        .route("/api/v1/media/photos/{id}/stream", get(media::stream_photo))
        .route(
            "/api/v1/media/photos/{id}/transcode-info",
            get(media::transcode_info),
        )
        .route(
            "/api/v1/media/photos/{id}/transcode",
            get(media::transcode_photo),
        )
        .route(
            "/api/v1/media/photos/{id}/favorite",
            post(media::set_favorite),
        )
        .route(
            "/api/v1/media/photos/{id}/progress",
            put(media::save_progress),
        )
        .route(
            "/api/v1/media/photos/{id}/subtitles",
            get(media::list_media_subtitles).post(media::upload_media_subtitle),
        )
        .route(
            "/api/v1/media/photos/{id}/subtitles/{sub_ref}/vtt",
            get(media::media_subtitle_vtt),
        )
        .route(
            "/api/v1/media/photos/{id}/subtitles/{sub_id}",
            delete(media::delete_media_subtitle),
        )
        .route(
            "/api/v1/media/photos/{id}/hls/playlist.m3u8",
            get(media::hls_playlist),
        )
        .route(
            "/api/v1/media/photos/{id}/hls/{session}/{file}",
            get(media::hls_file),
        )
        .route("/api/v1/media/progress/stream", get(media::stream_progress))
        .route(
            "/api/v1/media/photos/{id}/share",
            post(media::create_media_share),
        )
        .route(
            "/api/v1/media/progress",
            get(media::list_progress).post(media::clear_progress),
        )
        .route(
            "/api/v1/public/media/{token}",
            get(media::public_media_download),
        );
    if kind == AppKind::Photos {
        router = router
            .route("/api/v1/media/photos/ai-index", post(media::ai_index))
            .route(
                "/api/v1/media/albums",
                get(media::list_albums).post(media::create_album),
            )
            .route("/api/v1/media/albums/{id}", delete(media::delete_album))
            .route(
                "/api/v1/media/albums/{id}/items",
                post(media::add_album_item),
            )
            .route(
                "/api/v1/media/albums/{id}/items/{photo_id}",
                delete(media::remove_album_item),
            )
            .route(
                "/api/v1/media/albums/{id}/shares",
                get(media::list_album_shares).post(media::share_album),
            )
            .route(
                "/api/v1/media/albums/{id}/shares/{share_id}",
                delete(media::remove_album_share),
            )
            .route("/api/v1/media/people", get(media::list_people))
            .route("/api/v1/media/people/merge", post(media::merge_people))
            .route(
                "/api/v1/media/people/{id}/rename",
                post(media::rename_person),
            )
            .route("/api/v1/media/people/{id}/hide", post(media::hide_person))
            .route("/api/v1/media/duplicates", get(media::duplicate_groups));
    }
    if kind == AppKind::Music {
        router = router
            .route(
                "/api/v1/media/playlists",
                get(media::list_playlists).post(media::create_playlist),
            )
            .route(
                "/api/v1/media/playlists/{id}",
                get(media::list_playlist_items).delete(media::delete_playlist),
            )
            .route(
                "/api/v1/media/playlists/{id}/items",
                post(media::add_playlist_item),
            )
            .route(
                "/api/v1/media/playlists/{id}/items/{photo_id}",
                delete(media::remove_playlist_item),
            );
    }
    if kind == AppKind::Cinema {
        router = router.route(
            "/api/v1/media/dlna",
            get(media::get_dlna).put(media::save_dlna),
        );
    }
    let fallback_state = state.clone();
    let router = router
        .fallback(move |Extension(req_id): Extension<RequestId>| {
            let _ = &fallback_state;
            async move { ApiError::not_found(&req_id.0) }
        })
        .with_state(state.clone())
        .layer(middleware::from_fn(
            crate::request_id::request_id_middleware,
        ));
    Ok((router, state))
}

async fn health(axum::extract::State(state): axum::extract::State<AppState>) -> axum::Json<Value> {
    axum::Json(
        json!({"ok": true, "app": state.config.kind.key(), "label": state.config.kind.label()}),
    )
}
