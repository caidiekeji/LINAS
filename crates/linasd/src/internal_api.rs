//! 主控内部 API：只监听 Unix 域套接字，供 `linas-cinema` / `linas-photos` / `linas-music`
//! 三个受信媒体进程调用（转码租约仲裁、DLNA 端口状态同步）。
//!
//! 调用方身份直接取自内核 SO_PEERCRED，不信任请求体自报身份；每个媒体 UID 只能以
//! 自己所属的应用身份操作，不能伪造其它应用。

use std::{collections::HashMap, path::Path, sync::Arc};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path as AxPath, State, connect_info::Connected},
    http::StatusCode,
    routing::{delete, post},
    serve::IncomingStream,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UnixListener;

use crate::gpu::{self, HwKind, LeaseGrant};

/// 由 axum 从已接受的 Unix 连接提取的内核凭证 UID。
#[derive(Clone, Copy, Debug)]
pub struct PeerUid(pub u32);

impl Connected<IncomingStream<'_, UnixListener>> for PeerUid {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        match stream.io().peer_cred() {
            Ok(cred) => PeerUid(cred.uid()),
            Err(error) => {
                tracing::warn!(%error, "读取内部套接字对端 UID 失败");
                PeerUid(u32::MAX)
            }
        }
    }
}

#[derive(Clone)]
pub struct InternalAuth {
    app_by_uid: Arc<HashMap<u32, String>>,
}

impl InternalAuth {
    /// 从系统 passwd 解析三个媒体服务账号；也可通过 `LINAS_INTERNAL_APP_UIDS=cinema=973,photos=972,music=971` 覆盖。
    pub fn from_system() -> Self {
        if let Ok(raw) = std::env::var("LINAS_INTERNAL_APP_UIDS") {
            let mut map = HashMap::new();
            for item in raw.split(',') {
                if let Some((app, uid)) = item.split_once('=')
                    && let Ok(uid) = uid.trim().parse::<u32>()
                    && matches!(app.trim(), "cinema" | "photos" | "music")
                {
                    map.insert(uid, app.trim().to_string());
                }
            }
            return Self { app_by_uid: Arc::new(map) };
        }
        let mut map = HashMap::new();
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let mut fields = line.split(':');
                let name = fields.next().unwrap_or("");
                let uid = fields.nth(1).and_then(|v| v.parse::<u32>().ok());
                let app = match name {
                    "linas-cinema" => "cinema",
                    "linas-photos" => "photos",
                    "linas-music" => "music",
                    _ => continue,
                };
                if let Some(uid) = uid {
                    map.insert(uid, app.to_string());
                }
            }
        }
        Self { app_by_uid: Arc::new(map) }
    }

    pub fn for_test(pairs: &[(&str, u32)]) -> Self {
        let mut map = HashMap::new();
        for (app, uid) in pairs {
            map.insert(*uid, (*app).to_string());
        }
        Self { app_by_uid: Arc::new(map) }
    }

    fn app_for(&self, peer: PeerUid) -> Option<&str> {
        self.app_by_uid.get(&peer.0).map(String::as_str)
    }
}

type ApiJson = (StatusCode, Json<Value>);

fn deny(peer: PeerUid) -> ApiJson {
    tracing::warn!(peer_uid = peer.0, "拒绝未授权的内部 API 调用");
    (
        StatusCode::FORBIDDEN,
        Json(json!({"code": "LINAS-INTERNAL-AUTH", "title": "未授权", "detail": "内部接口仅允许受信媒体服务调用"})),
    )
}

fn lease_json(grant: &LeaseGrant) -> Value {
    let hw = match &grant.hw {
        Some(HwKind::Nvenc) => json!({"type": "nvenc"}),
        Some(HwKind::Vaapi { node }) => json!({"type": "vaapi", "node": node}),
        None => Value::Null,
    };
    json!({
        "lease_id": grant.lease_id,
        "kind": grant.kind,
        "pci": grant.pci,
        "hw": hw,
        "ttl_seconds": gpu::TRANSCODE_LEASE_TTL_SECS,
    })
}

/// 校验租约标识格式，避免把任意字符串拼进路径。
fn valid_lease_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseReq {
    pub media_id: String,
    #[serde(default)]
    pub cpu_only: bool,
}

async fn create_lease(
    State(state): State<crate::AppState>,
    Extension(auth): Extension<Arc<InternalAuth>>,
    ConnectInfo(peer): ConnectInfo<PeerUid>,
    Json(body): Json<LeaseReq>,
) -> ApiJson {
    let Some(app) = auth.app_for(peer) else { return deny(peer); };
    match gpu::lease_acquire(&state, app, &body.media_id, body.cpu_only).await {
        Ok(grant) => (StatusCode::OK, Json(lease_json(&grant))),
        Err((status, code, title, detail)) => (
            status,
            Json(json!({"code": code, "title": title, "detail": detail, "status": status.as_u16()})),
        ),
    }
}

async fn renew_lease(
    State(state): State<crate::AppState>,
    Extension(auth): Extension<Arc<InternalAuth>>,
    ConnectInfo(peer): ConnectInfo<PeerUid>,
    AxPath(id): AxPath<String>,
) -> ApiJson {
    let Some(app) = auth.app_for(peer) else { return deny(peer); };
    if !valid_lease_id(&id) {
        return (StatusCode::BAD_REQUEST, Json(json!({"code": "LINAS-INTERNAL-002", "detail": "租约标识不合法"})));
    }
    match gpu::lease_renew(&state, app, &id).await {
        Ok(renewed) => (StatusCode::OK, Json(json!({"renewed": renewed}))),
        Err(()) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"code": "LINAS-INTERNAL-003", "detail": "续期租约失败"}))),
    }
}

async fn release_lease(
    State(state): State<crate::AppState>,
    Extension(auth): Extension<Arc<InternalAuth>>,
    ConnectInfo(peer): ConnectInfo<PeerUid>,
    AxPath(id): AxPath<String>,
) -> ApiJson {
    let Some(app) = auth.app_for(peer) else { return deny(peer); };
    if !valid_lease_id(&id) {
        return (StatusCode::BAD_REQUEST, Json(json!({"code": "LINAS-INTERNAL-002", "detail": "租约标识不合法"})));
    }
    let released = gpu::lease_release(&state, app, &id).await;
    (StatusCode::OK, Json(json!({"released": released})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlnaSyncReq {
    pub enabled: bool,
    pub port: u16,
}

/// 媒体应用保存自身 DLNA 实例后同步端口状态：主控校验端口不与其它实例冲突、持久化后重渲染防火墙。
async fn sync_dlna_state(
    State(state): State<crate::AppState>,
    Extension(auth): Extension<Arc<InternalAuth>>,
    ConnectInfo(peer): ConnectInfo<PeerUid>,
    Json(body): Json<DlnaSyncReq>,
) -> ApiJson {
    let Some(app) = auth.app_for(peer) else { return deny(peer); };
    if body.port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"code": "LINAS-DLNA-CONFIG", "title": "端口非法", "detail": "端口必须为 1–65535"})),
        );
    }
    let mut apps = crate::nas_common::get_setting(&state.pool, "media.dlna.apps").await.unwrap_or_else(|| json!({}));
    if !apps.is_object() {
        apps = json!({});
    }
    let previous = apps.clone();
    let global = crate::nas_common::get_setting(&state.pool, "media.dlna").await.unwrap_or(Value::Null);
    if body.enabled && global["enabled"].as_bool() == Some(true) && global["port"].as_u64() == Some(body.port as u64) {
        return (
            StatusCode::CONFLICT,
            Json(json!({"code": "LINAS-DLNA-PORT-CONFLICT", "title": "端口已被占用", "detail": format!("端口 {} 已被主控 DLNA 实例使用", body.port)})),
        );
    }
    for other in ["cinema", "photos", "music"] {
        if other == app {
            continue;
        }
        let entry = &apps[other];
        if body.enabled && entry["enabled"].as_bool() == Some(true) && entry["port"].as_u64() == Some(body.port as u64) {
            return (
                StatusCode::CONFLICT,
                Json(json!({"code": "LINAS-DLNA-PORT-CONFLICT", "title": "端口已被占用", "detail": format!("端口 {} 已被 {} 应用 DLNA 实例使用", body.port, other)})),
            );
        }
    }
    apps[app] = json!({"enabled": body.enabled, "port": body.port});
    if let Err(error) = crate::nas_common::put_setting(&state.pool, "media.dlna.apps", &apps, &format!("internal:{app}")).await {
        tracing::error!(%error, app, "保存应用 DLNA 端口状态失败");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"code": "LINAS-INTERNAL-004", "detail": "保存 DLNA 端口状态失败"})));
    }
    if let Err(error) = crate::network::apply_firewall(&state, "internal-dlna-sync").await {
        if let Err(rollback) = crate::nas_common::put_setting(&state.pool, "media.dlna.apps", &previous, &format!("internal:{app}")).await {
            tracing::error!(%rollback, app, "回滚应用 DLNA 端口状态失败");
        }
        tracing::error!(code = %error.code, detail = %error.detail, app, "应用 DLNA 端口防火墙规则失败，已回滚端口状态");
        return (error.status, Json(json!({"code": error.code, "title": error.title, "detail": error.detail})));
    }
    (StatusCode::OK, Json(json!({"saved": true})))
}

pub fn router(state: crate::AppState, auth: InternalAuth) -> Router {
    Router::new()
        .route("/internal/v1/transcode/leases", post(create_lease))
        .route("/internal/v1/transcode/leases/{id}/renew", post(renew_lease))
        .route("/internal/v1/transcode/leases/{id}", delete(release_lease))
        .route("/internal/v1/media/dlna-state", post(sync_dlna_state))
        .with_state(state)
        .layer(Extension(Arc::new(auth)))
}

/// 绑定并服务内部 Unix 套接字。套接字权限 0660：仅 linas 主组（主控、同组媒体服务）可连接。
pub async fn serve_at(state: crate::AppState, socket_path: &Path, auth: InternalAuth) -> std::io::Result<()> {
    if let Some(parent) = socket_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    match tokio::fs::remove_file(socket_path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    }
    let app = router(state, auth);
    tracing::info!(socket = %socket_path.display(), "linasd internal API listening on unix socket");
    axum::serve(listener, app.into_make_service_with_connect_info::<PeerUid>()).await
}