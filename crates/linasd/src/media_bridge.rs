//! 媒体子服务（`linas-appsd`）访问主 NAS 能力的唯一内部桥。
//! 媒体子进程不再直连 `/system-data/linas.db`：会话身份、用户/组目录、数据集、GPU 租约
//! 全部由主进程 `linasd` 裁决；本路由仅监听 loopback 且要求 `x-linas-internal-token`。

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    auth::{AuthContext, Role},
    crypto::random_token,
    error::{ApiError, ApiResult},
    gpu::{self, HwKind},
    nas_common::{iso_now, row_str},
    request_id::RequestId,
};

pub const INTERNAL_TOKEN_HEADER: &str = "x-linas-internal-token";

pub fn internal_token_path() -> PathBuf {
    if let Ok(raw) = std::env::var("LINAS_INTERNAL_TOKEN_FILE") {
        let p = raw.trim();
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("/run/linas/internal-api.token")
}

pub(crate) fn valid_token(raw: &str) -> Option<String> {
    let token = raw.trim();
    // 令牌由 `crypto::random_token(32)` 生成，是 32 字节的 base64url(no-pad) 文本：43 个字符，
    // 字母表包含 '-' 与 '_'。旧实现只接受纯字母数字，导致刚写入的令牌再次读取时永远校验失败。
    (token.len() >= 32
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        .then(|| token.to_string())
}

/// 读取或原子创建内部 token。使用 create_new + 短重试避免并发首次启动时互相覆盖产生两个 token。
pub fn load_or_create_token(path: &Path) -> std::io::Result<String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    for _ in 0..20 {
        if let Ok(raw) = fs::read_to_string(path)
            && let Some(token) = valid_token(&raw)
        {
            set_private_permissions(path)?;
            return Ok(token);
        }
        let token = random_token(32);
        let created = {
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o640)
                    .open(path)
                    .and_then(|mut f| {
                        f.write_all(format!("{token}\n").as_bytes())?;
                        f.sync_all()?;
                        Ok(())
                    })
            }
            #[cfg(not(unix))]
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .and_then(|mut f| {
                    use std::io::Write;
                    f.write_all(format!("{token}\n").as_bytes())
                })
        };
        match created {
            Ok(()) => {
                set_private_permissions(path)?;
                return Ok(token);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => return Err(e),
        }
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|s| valid_token(&s))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                "internal token file exists but is unreadable or invalid",
            )
        })
}

fn set_private_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o640))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn digest_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff: u8 = 0;
    for i in 0..da.len() {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}

async fn require_internal_token(
    State(expected): State<Arc<String>>,
    req: Request,
    next: Next,
) -> Response {
    let supplied = req
        .headers()
        .get(INTERNAL_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if supplied.is_empty() || !digest_eq(supplied.as_bytes(), expected.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": {"code": "LINAS-INTERNAL-AUTH", "message": "internal token required"}}))).into_response();
    }
    next.run(req).await
}

pub fn router(token: String) -> Router<AppState> {
    Router::new()
        .route("/api/v1/internal/media/context", get(context))
        .route("/api/v1/internal/media/directory", get(directory))
        .route(
            "/api/v1/internal/media/transcode-lease",
            post(transcode_lease),
        )
        .route(
            "/api/v1/internal/media/dlna",
            get(crate::media_dlna::bridge_get_dlna).put(crate::media_dlna::bridge_save_dlna),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::new(token),
            require_internal_token,
        ))
}

async fn context(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Extension(req_id): axum::Extension<RequestId>,
) -> ApiResult<Json<Value>> {
    let mut req = axum::http::Request::new(());
    *req.method_mut() = axum::http::Method::GET;
    *req.uri_mut() = axum::http::Uri::from_static("/api/v1/auth/me");
    for name in [header::COOKIE, header::AUTHORIZATION, header::USER_AGENT] {
        if let Some(v) = headers.get(&name) {
            req.headers_mut().insert(name, v.clone());
        }
    }
    req.extensions_mut().insert(RequestId(req_id.0.clone()));
    let (mut parts, _) = req.into_parts();
    let ctx = AuthContext::from_request_parts(&mut parts, &state).await?;
    let group_rows = sqlx::query("SELECT g.id FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "query session user groups failed"); ApiError::internal(&req_id.0) })?;
    let group_ids: Vec<String> = group_rows
        .iter()
        .map(|r| r.get::<String, _>("id"))
        .collect();
    let is_admin = matches!(ctx.effective_role, Role::Owner | Role::Admin);
    Ok(Json(json!({
        "user": crate::auth::UserPublic::from(&ctx.user),
        "role": ctx.effective_role.as_str(),
        "is_admin": is_admin,
        "effective_role": ctx.effective_role.as_str(),
        "capabilities": ctx.capabilities,
        "group_ids": group_ids,
        "session_id": ctx.session.id,
        "mfa_enrollment_required": ctx.mfa_enroll_required,
        "must_change_password": ctx.user.must_change_password,
        "expires_at": ctx.session.expires_at,
    })))
}

pub async fn build_directory(state: &AppState) -> ApiResult<Value> {
    let trace = "media-bridge";
    let users = sqlx::query("SELECT id, username, display_name, role, status, last_login_at FROM users WHERE status = 'active' ORDER BY username COLLATE NOCASE ASC LIMIT 1000")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "bridge query users failed"); ApiError::internal(trace) })?;
    let user_items: Vec<Value> = users.iter().map(|r| json!({
        "id": row_str(r, "id"), "username": row_str(r, "username"), "display_name": row_str(r, "display_name"),
        "role": row_str(r, "role"), "status": row_str(r, "status"), "last_login_at": r.try_get::<Option<String>, _>("last_login_at").ok().flatten(),
    })).collect();
    let groups = sqlx::query("SELECT g.id, g.name, g.description, (SELECT COUNT(1) FROM group_members gm WHERE gm.group_id = g.id) AS member_count FROM groups g ORDER BY g.name COLLATE NOCASE ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "bridge query groups failed"); ApiError::internal(trace) })?;
    let group_items: Vec<Value> = groups.iter().map(|r| json!({
        "id": row_str(r, "id"), "name": row_str(r, "name"), "description": row_str(r, "description"),
        "member_count": r.try_get::<i64, _>("member_count").unwrap_or(0),
    })).collect();
    let memberships = sqlx::query("SELECT user_id, group_id FROM group_members")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "bridge query memberships failed");
            ApiError::internal(trace)
        })?;
    let mut user_groups = serde_json::Map::new();
    for r in memberships {
        let uid = row_str(&r, "user_id");
        user_groups
            .entry(uid)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .map(|a| a.push(json!(row_str(&r, "group_id"))));
    }
    let datasets = sqlx::query("SELECT id, pool_id, name, mount_path, quota_bytes, readonly FROM storage_datasets ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "bridge query datasets failed"); ApiError::internal(trace) })?;
    let dataset_items: Vec<Value> = datasets.iter().map(|r| json!({
        "id": row_str(r, "id"), "pool_id": row_str(r, "pool_id"), "name": row_str(r, "name"),
        "mount_path": row_str(r, "mount_path"), "quota_bytes": r.try_get::<Option<i64>, _>("quota_bytes").ok().flatten(),
        "readonly": r.try_get::<i64, _>("readonly").unwrap_or(0) != 0,
    })).collect();
    let paused = crate::nas_common::get_setting(&state.pool, "ai.index_paused")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(
        json!({"users": user_items, "groups": group_items, "user_groups": user_groups, "datasets": dataset_items, "ai_index_paused": paused, "generated_at": iso_now()}),
    )
}

async fn directory(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    Ok(Json(build_directory(&state).await?))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MediaLeaseDto {
    pub lease_id: Option<String>,
    pub pci: String,
    pub hw_kind: Option<String>,
    pub vaapi_node: Option<String>,
    pub cpu_slot: bool,
}

impl From<&gpu::TranscodeLease> for MediaLeaseDto {
    fn from(l: &gpu::TranscodeLease) -> Self {
        let (hw_kind, vaapi_node) = match &l.hw {
            Some(HwKind::Nvenc) => (Some("nvenc".to_string()), None),
            Some(HwKind::Vaapi { node }) => (Some("vaapi".to_string()), Some(node.clone())),
            None => (None, None),
        };
        Self {
            lease_id: l.lease_id.clone(),
            pci: l.pci.clone(),
            hw_kind,
            vaapi_node,
            cpu_slot: l.cpu_slot,
        }
    }
}

impl MediaLeaseDto {
    pub fn is_hw(&self) -> bool {
        self.hw_kind.is_some()
    }

    pub fn to_gpu_lease(&self) -> gpu::TranscodeLease {
        self.clone().into_gpu_lease()
    }

    fn into_gpu_lease(self) -> gpu::TranscodeLease {
        let hw = match self.hw_kind.as_deref() {
            Some("nvenc") => Some(HwKind::Nvenc),
            Some("vaapi") => Some(HwKind::Vaapi {
                node: self.vaapi_node.unwrap_or_default(),
            }),
            _ => None,
        };
        gpu::TranscodeLease {
            lease_id: self.lease_id,
            pci: self.pci,
            hw,
            cpu_slot: self.cpu_slot,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseReq {
    action: String,
    #[serde(default)]
    media_id: Option<String>,
    #[serde(default)]
    lease: Option<MediaLeaseDto>,
}

async fn transcode_lease(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    Json(body): Json<LeaseReq>,
) -> ApiResult<Json<Value>> {
    match body.action.as_str() {
        "acquire" | "acquire_cpu" => {
            let media_id = body.media_id.as_deref().unwrap_or("");
            if media_id.len() > 128 || media_id.chars().any(|c| c.is_control()) {
                return Err(ApiError::bad_request(&req_id.0, "media_id 不合法"));
            }
            let res = if body.action == "acquire" {
                gpu::acquire_transcode_lease(&state.pool, media_id).await
            } else {
                gpu::acquire_cpu_lease(&state.pool, media_id).await
            };
            match res {
                Ok(lease) => Ok(Json(json!({"lease": MediaLeaseDto::from(&lease)}))),
                Err((status, code, title, detail)) => {
                    Err(ApiError::new(&req_id.0, status, code, title, detail))
                }
            }
        }
        "release" => {
            let dto = body
                .lease
                .ok_or_else(|| ApiError::bad_request(&req_id.0, "release 缺少 lease"))?;
            gpu::release_transcode_lease(&state.pool, &dto.into_gpu_lease()).await;
            Ok(Json(json!({"released": true})))
        }
        _ => Err(ApiError::bad_request(&req_id.0, "未知租约操作")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_file_roundtrip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("internal.token");
        let t1 = load_or_create_token(&path).unwrap();
        let t2 = load_or_create_token(&path).unwrap();
        assert_eq!(t1, t2);
        // random_token(32) 为 32 字节 base64url(no-pad) 文本，长度 43。
        assert_eq!(t1.len(), 43);
        assert!(t1.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert!(digest_eq(t1.as_bytes(), t2.as_bytes()));
        assert!(!digest_eq(t1.as_bytes(), b"wrong"));
    }
}
