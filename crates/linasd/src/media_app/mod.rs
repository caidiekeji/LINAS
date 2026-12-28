//! Independent backend services for LINAS Cinema / Photos / Music.
//!
//! One `linas-appsd` binary is launched three times (one systemd unit per app)
//! with `LINAS_APP_KIND=cinema|photos|music`. Every process has its own loopback
//! listener, SQLite database, accounts, sessions, media libraries and index.

pub mod auth;
pub mod internal;
pub mod media;

use std::{fs, net::SocketAddr, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use axum::{Router, extract::Extension, http::{HeaderMap, StatusCode, header}, middleware, routing::{get, post, put, patch, delete}};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{SqlitePool, sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous}};

use crate::{error::{ApiError, ApiResult}, request_id::RequestId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppKind { Cinema, Photos, Music }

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
        match self { Self::Cinema => "cinema", Self::Photos => "photos", Self::Music => "music" }
    }
    pub fn label(self) -> &'static str {
        match self { Self::Cinema => "影视", Self::Photos => "相册", Self::Music => "音乐" }
    }
    pub fn media_type(self) -> &'static str {
        match self { Self::Cinema => "video", Self::Photos => "photo", Self::Music => "audio" }
    }
    pub fn cookie_name(self) -> &'static str {
        match self { Self::Cinema => "linas_cinema_session", Self::Photos => "linas_photos_session", Self::Music => "linas_music_session" }
    }
    pub fn default_addr(self) -> &'static str {
        match self { Self::Cinema => "127.0.0.1:8455", Self::Photos => "127.0.0.1:8456", Self::Music => "127.0.0.1:8457" }
    }
    pub fn public_port(self) -> u16 {
        match self { Self::Cinema => 8005, Self::Photos => 8006, Self::Music => 8007 }
    }
    /// 每个媒体应用拥有独立 DLNA 实例与固定默认端口，避免三个应用互相覆盖同一份 minidlna.conf。
    pub fn dlna_port(self) -> u16 {
        match self { Self::Cinema => 8201, Self::Photos => 8202, Self::Music => 8203 }
    }
    pub fn dlna_label(self) -> &'static str {
        match self { Self::Cinema => "影视", Self::Photos => "相册", Self::Music => "音乐" }
    }
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub kind: AppKind,
    pub addr: SocketAddr,
    pub data_dir: PathBuf,
    pub host_db_path: Option<PathBuf>,
    pub cookie_secure: bool,
    pub trust_proxy: bool,
    pub hostname: String,
    pub priv_bus_address: Option<String>,
    pub internal_socket: PathBuf,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, String> {
        let raw_kind = std::env::var("LINAS_APP_KIND").map_err(|_| "LINAS_APP_KIND 未设置（cinema/photos/music）".to_string())?;
        let kind = AppKind::parse(&raw_kind).ok_or_else(|| format!("无效的 LINAS_APP_KIND: {raw_kind}"))?;
        let addr = std::env::var("LINAS_APP_ADDR").unwrap_or_else(|_| kind.default_addr().to_string())
            .parse().map_err(|e| format!("LINAS_APP_ADDR 必须是 socket 地址: {e}"))?;
        let data_dir = std::env::var("LINAS_APP_DATA_DIR").map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(format!("./data/apps/{}", kind.key())));
        let host_db_path = std::env::var("LINAS_HOST_DB_PATH").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).map(PathBuf::from)
            .or_else(|| { let p = data_dir.join("../linas.db"); if p.exists() { Some(p) } else { None } });
        let cookie_secure = std::env::var("LINAS_COOKIE_SECURE").map(|v| v != "0" && !v.eq_ignore_ascii_case("false")).unwrap_or(true);
        let trust_proxy = std::env::var("LINAS_TRUST_PROXY").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);
        let hostname = std::env::var("LINAS_HOSTNAME").unwrap_or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "linas".into()));
        let priv_bus_address = std::env::var("LINAS_PRIV_BUS_ADDRESS").ok().filter(|v| !v.trim().is_empty());
        let internal_socket = std::env::var("LINAS_INTERNAL_SOCKET").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
            .map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/run/linas/internal.sock"));
        Ok(Self { kind, addr, data_dir, host_db_path, cookie_secure, trust_proxy, hostname, priv_bus_address, internal_socket })
    }

    pub fn for_test(kind: AppKind, data_dir: PathBuf, host_db_path: Option<PathBuf>) -> Self {
        let internal_socket = data_dir.join("..").join("internal-test.sock");
        Self {
            kind,
            addr: "127.0.0.1:0".parse().expect("valid test socket address"),
            data_dir,
            host_db_path,
            cookie_secure: false,
            trust_proxy: false,
            hostname: "linas-test".into(),
            priv_bus_address: None,
            internal_socket,
        }
    }

    pub fn db_path(&self) -> PathBuf { self.data_dir.join("app.db") }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub host_pool: Option<SqlitePool>,
    pub config: Arc<AppConfig>,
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
    let pool = SqlitePoolOptions::new().max_connections(5).connect_with(opts).await?;
    sqlx::migrate!("./migrations_app").run(&pool).await?;
    Ok(pool)
}

async fn connect_host_db(path: Option<&PathBuf>) -> Option<SqlitePool> {
    let path = path?;
    if !path.is_file() { return None; }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .busy_timeout(Duration::from_secs(2));
    match SqlitePoolOptions::new().max_connections(2).connect_with(opts).await {
        Ok(pool) => Some(pool),
        Err(error) => { tracing::warn!(error = %error, path = %path.display(), "open host storage database failed"); None }
    }
}

pub async fn init_app(config: AppConfig) -> Result<(Router, AppState), Box<dyn std::error::Error + Send + Sync>> {
    let pool = connect_app_db(&config).await?;
    let host_pool = connect_host_db(config.host_db_path.as_ref()).await;
    let (event_tx, _) = tokio::sync::broadcast::channel(256);
    let state = AppState { pool, host_pool, config: Arc::new(config), event_tx };
    let kind = state.config.kind;
    let mut router = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/setup/status", get(auth::setup_status))
        .route("/api/v1/setup/owner", post(auth::setup_owner))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/sso/providers", get(auth::sso_providers))
        .route("/api/v1/account/password", post(auth::change_password))
        .route("/api/v1/users", get(auth::list_users).post(auth::create_user))
        .route("/api/v1/users/{id}", delete(auth::delete_user))
        .route("/api/v1/users/{id}/enable", post(auth::enable_user))
        .route("/api/v1/users/{id}/disable", post(auth::disable_user))
        .route("/api/v1/users/{id}/password", post(auth::reset_user_password))
        .route("/api/v1/groups", get(auth::list_groups))
        .route("/api/v1/files/datasets", get(media::list_host_datasets))
        .route("/api/v1/media/libraries", get(media::list_libraries).post(media::create_library))
        .route("/api/v1/media/libraries/{id}", delete(media::delete_library))
        .route("/api/v1/media/libraries/{id}/scan", post(media::scan_library))
        .route("/api/v1/media/photos", get(media::list_photos))
        .route("/api/v1/media/photos/{id}", patch(media::update_photo).delete(media::delete_photo))
        .route("/api/v1/media/photos/{id}/stream", get(media::stream_photo))
        .route("/api/v1/media/photos/{id}/transcode-info", get(media::transcode_info))
        .route("/api/v1/media/photos/{id}/transcode", get(media::transcode_photo))
        .route("/api/v1/media/photos/{id}/favorite", post(media::set_favorite))
        .route("/api/v1/media/photos/{id}/progress", put(media::save_progress))
        .route("/api/v1/media/photos/{id}/subtitles", get(media::list_media_subtitles).post(media::upload_media_subtitle))
        .route("/api/v1/media/photos/{id}/subtitles/{sub_ref}/vtt", get(media::media_subtitle_vtt))
        .route("/api/v1/media/photos/{id}/subtitles/{sub_id}", delete(media::delete_media_subtitle))
        .route("/api/v1/media/photos/{id}/hls/playlist.m3u8", get(media::hls_playlist))
        .route("/api/v1/media/photos/{id}/hls/{session}/{file}", get(media::hls_file))
        .route("/api/v1/media/progress/stream", get(media::stream_progress))
        .route("/api/v1/media/photos/{id}/share", post(media::create_media_share))
        .route("/api/v1/media/progress", get(media::list_progress).post(media::clear_progress))
        .route("/api/v1/public/media/{token}", get(media::public_media_download));
    if kind == AppKind::Photos {
        router = router
            .route("/api/v1/media/photos/ai-index", post(media::ai_index))
            .route("/api/v1/media/albums", get(media::list_albums).post(media::create_album))
            .route("/api/v1/media/albums/{id}", delete(media::delete_album))
            .route("/api/v1/media/albums/{id}/items", post(media::add_album_item))
            .route("/api/v1/media/albums/{id}/items/{photo_id}", delete(media::remove_album_item))
            .route("/api/v1/media/albums/{id}/shares", get(media::list_album_shares).post(media::share_album))
            .route("/api/v1/media/albums/{id}/shares/{share_id}", delete(media::remove_album_share))
            .route("/api/v1/media/people", get(media::list_people))
            .route("/api/v1/media/people/merge", post(media::merge_people))
            .route("/api/v1/media/people/{id}/rename", post(media::rename_person))
            .route("/api/v1/media/people/{id}/hide", post(media::hide_person))
            .route("/api/v1/media/duplicates", get(media::duplicate_groups));
    }
    if kind == AppKind::Music {
        router = router
            .route("/api/v1/media/playlists", get(media::list_playlists).post(media::create_playlist))
            .route("/api/v1/media/playlists/{id}", get(media::list_playlist_items).delete(media::delete_playlist))
            .route("/api/v1/media/playlists/{id}/items", post(media::add_playlist_item))
            .route("/api/v1/media/playlists/{id}/items/{photo_id}", delete(media::remove_playlist_item));
    }
    if kind == AppKind::Cinema {
        router = router.route("/api/v1/media/dlna", get(media::get_dlna).put(media::save_dlna));
    }
    let fallback_state = state.clone();
    let router = router
        .fallback(move |Extension(req_id): Extension<RequestId>| {
            let _ = &fallback_state;
            async move { ApiError::not_found(&req_id.0) }
        })
        .with_state(state.clone())
        .layer(middleware::from_fn(crate::request_id::request_id_middleware));
    Ok((router, state))
}

async fn health(axum::extract::State(state): axum::extract::State<AppState>) -> axum::Json<Value> {
    axum::Json(json!({"ok": true, "app": state.config.kind.key(), "label": state.config.kind.label()}))
}

// ---- privileged helper client (DLNA config / optional system integration) ----

#[derive(Debug, Clone)]
pub enum PrivError { Unavailable(String), Timeout, Dbus(String), Decode(String) }

#[derive(Clone, Debug, Serialize)]
pub struct CmdOutput { pub ok: bool, pub status: Option<i32>, pub stdout: String, pub stderr: String }
impl From<Value> for CmdOutput {
    fn from(value: Value) -> Self {
        Self { ok: value["ok"].as_bool().unwrap_or(false), status: value["status"].as_i64().map(|v| v as i32), stdout: value["stdout"].as_str().unwrap_or("").into(), stderr: value["stderr"].as_str().unwrap_or("").into() }
    }
}

pub async fn priv_raw(state: &AppState, method: &'static str, body: impl Serialize + zbus::zvariant::DynamicType + Send) -> Result<String, PrivError> {
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivError::Unavailable(e.to_string()))?;
        let reply = connection.call_method(Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), method, &body).await.map_err(|e| PrivError::Dbus(e.to_string()))?;
        reply.body().deserialize::<String>().map_err(|e| PrivError::Decode(e.to_string()))
    };
    match tokio::time::timeout(Duration::from_secs(310), call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(PrivError::Timeout),
    }
}

pub(crate) async fn priv_call_void(state: &AppState, method: &'static str, body: impl Serialize + zbus::zvariant::DynamicType + Send) -> Result<(), PrivError> {
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivError::Unavailable(e.to_string()))?;
        connection.call_method(Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), method, &body)
            .await.map_err(|e| PrivError::Dbus(e.to_string()))?;
        Ok(())
    };
    match tokio::time::timeout(Duration::from_secs(310), call).await {
        Ok(result) => result,
        Err(_) => Err(PrivError::Timeout),
    }
}

pub(crate) fn priv_error(trace: &str, target: &str, error: PrivError) -> ApiError {
    tracing::error!(%target, ?error, "privileged helper call failed");
    let message = match error {
        PrivError::Unavailable(_) => "特权代理 linasd-priv 不可用".to_string(),
        PrivError::Timeout => "特权代理 linasd-priv 响应超时".to_string(),
        PrivError::Dbus(e) | PrivError::Decode(e) => format!("特权代理调用失败: {}", e.chars().take(200).collect::<String>()),
    };
    ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-APP-DEP-001", "系统依赖不可用", message).with_extra("dependency", "linasd-priv").retryable()
}

pub async fn priv_exec(state: &AppState, program: &str, args: &[String], stdin: Option<&str>, trace: &str) -> ApiResult<CmdOutput> {
    let body = (program.to_string(), args.to_vec(), stdin.unwrap_or("").to_string());
    let raw = priv_raw(state, "Execute", body).await.map_err(|e| priv_error(trace, program, e))?;
    serde_json::from_str::<Value>(&raw).map(CmdOutput::from).map_err(|e| { tracing::error!(error = %e, program, "decode priv execute result failed"); ApiError::internal(trace) })
}

pub async fn priv_write_file(state: &AppState, path: &str, content: &str, mode: u32, trace: &str) -> ApiResult<()> {
    let body = (path.to_string(), content.to_string(), mode);
    let address = state.config.priv_bus_address.clone();
    let call = async move {
        let builder = match address {
            Some(address) => zbus::connection::Builder::address(address.as_str()).map_err(|e| PrivError::Unavailable(e.to_string()))?,
            None => zbus::connection::Builder::system().map_err(|e| PrivError::Unavailable(e.to_string()))?,
        };
        let connection = builder.build().await.map_err(|e| PrivError::Unavailable(e.to_string()))?;
        connection.call_method(Some("org.linas.Priv1"), "/org/linas/Priv1", Some("org.linas.Priv1"), "WriteFile", &body).await.map_err(|e| PrivError::Dbus(e.to_string()))?;
        Ok::<(), PrivError>(())
    };
    match tokio::time::timeout(Duration::from_secs(30), call).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(priv_error(trace, path, error)),
        Err(_) => Err(priv_error(trace, path, PrivError::Timeout)),
    }
}

pub fn client_ip(headers: &HeaderMap, trust_proxy: bool) -> String {
    if trust_proxy {
        if let Some(value) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|s| s.split(',').next()) {
            let ip = value.trim();
            if !ip.is_empty() { return ip.chars().take(64).collect(); }
        }
        if let Some(value) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let ip = value.trim();
            if !ip.is_empty() { return ip.chars().take(64).collect(); }
        }
    }
    "local".into()
}

pub fn user_agent(headers: &HeaderMap) -> String {
    headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(512).collect()
}
