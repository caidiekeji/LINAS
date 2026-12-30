//! 影音子应用认证：唯一身份源为主 NAS `linasd` 会话（`linas_session` Cookie 或 Bearer Token）。
//! 本模块不读写应用本地 `users` / `sessions` 表，也不创建应用独立 Owner。
//! 登录、MFA、退出与修改密码透明代理到主 NAS loopback API；会话鉴权经内部桥
//! `/api/v1/internal/media/context` 由 `linasd` 的 `AuthContext` 裁决（含 MFA pending 拦截、
//! 空闲过期、账户停用与 RBAC 能力）。

use axum::{
    Json,
    extract::{FromRequestParts, Path as AxPath, State},
    http::{HeaderMap, Method, StatusCode, request::Parts},
    response::Response,
};
use serde_json::{Value, json};

use crate::{
    error::{ApiError, ApiResult},
    request_id::RequestId,
};

use super::{AppState, nas_client::build_proxy_headers};

pub const NAS_SESSION_COOKIE: &str = "linas_session";

#[derive(Clone, Debug, serde::Serialize)]
pub struct AppUser {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub auth_source: String,
    pub mfa_required: bool,
    pub must_change_password: bool,
    pub last_login_at: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub user: AppUser,
    pub is_admin: bool,
    pub group_ids: Vec<String>,
    pub session_id: String,
    pub capabilities: Vec<String>,
    pub mfa_enrollment_required: bool,
}

pub fn require_cap(ctx: &AuthContext, trace: &str, cap: &str) -> ApiResult<()> {
    if ctx.mfa_enrollment_required {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTH-MFA-ENROLL",
            "请先在主 NAS 完成双因素认证配置后再使用媒体功能",
        ));
    }
    if !ctx.capabilities.iter().any(|c| c == cap) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            format!("当前账户缺少 {cap} 能力"),
        ));
    }
    Ok(())
}

fn context_from_json(v: &Value) -> Result<AuthContext, String> {
    let u = &v["user"];
    let user = AppUser {
        id: u["id"].as_str().unwrap_or("").to_string(),
        username: u["username"].as_str().unwrap_or("").to_string(),
        display_name: u["display_name"].as_str().unwrap_or("").to_string(),
        role: v["role"]
            .as_str()
            .or_else(|| u["role"].as_str())
            .unwrap_or("user")
            .to_string(),
        status: u["status"].as_str().unwrap_or("active").to_string(),
        auth_source: u["auth_source"].as_str().unwrap_or("local").to_string(),
        mfa_required: u["mfa_required"].as_bool().unwrap_or(false),
        must_change_password: v["must_change_password"]
            .as_bool()
            .or_else(|| u["must_change_password"].as_bool())
            .unwrap_or(false),
        last_login_at: u["last_login_at"].as_str().map(str::to_string),
    };
    if user.id.is_empty() || user.username.is_empty() {
        return Err("会话上下文缺少用户标识".into());
    }
    let group_ids = v["group_ids"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let capabilities = v["capabilities"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(AuthContext {
        user,
        is_admin: v["is_admin"].as_bool().unwrap_or(false),
        group_ids,
        session_id: v["session_id"].as_str().unwrap_or("").to_string(),
        capabilities,
        mfa_enrollment_required: v["mfa_enrollment_required"].as_bool().unwrap_or(false),
    })
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let trace = parts
            .extensions
            .get::<RequestId>()
            .map(|r| r.0.clone())
            .unwrap_or_else(|| "media-auth".into());
        let v = state
            .nas_client
            .context(&parts.headers)
            .await
            .map_err(|msg| ApiError::unauthorized(&trace, msg))?;
        context_from_json(&v).map_err(|e| {
            tracing::error!(error = %e, "invalid media context payload");
            ApiError::internal(&trace)
        })
    }
}

async fn proxy_to_nas(
    state: &AppState,
    trace: &str,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Vec<u8>,
) -> ApiResult<Response> {
    let mut fwd = build_proxy_headers(headers, state.config.trust_proxy);
    if !body.is_empty() {
        fwd.push(("content-type".into(), "application/json".into()));
    }
    let reply = state
        .nas_client
        .send(
            &method,
            path,
            &fwd,
            if body.is_empty() { None } else { Some(body) },
        )
        .await
        .map_err(|e| {
            tracing::warn!(trace, error = %e, path, "linasd proxy request failed");
            ApiError::new(
                trace,
                StatusCode::BAD_GATEWAY,
                "LINAS-APP-DEP-002",
                "主 NAS 服务暂时不可达",
                e,
            )
        })?;
    if reply.status.is_server_error() {
        tracing::error!(
            app = state.config.kind.key(),
            path,
            status = reply.status.as_u16(),
            "proxy to linasd returned server error"
        );
    }
    Ok(reply.into_response())
}

fn json_body_checked(body: axum::body::Bytes, trace: &str) -> ApiResult<Vec<u8>> {
    if body.len() > 256 * 1024 {
        return Err(ApiError::bad_request(trace, "请求体过大"));
    }
    if body.is_empty() {
        return Ok(b"{}".to_vec());
    }
    serde_json::from_slice::<Value>(&body)
        .map_err(|_| ApiError::bad_request(trace, "请求体必须是合法 JSON"))?;
    Ok(body.to_vec())
}

pub async fn setup_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    proxy_to_nas(
        &state,
        "media-setup-status",
        Method::GET,
        "/api/v1/setup/status",
        &headers,
        Vec::new(),
    )
    .await
}

/// 禁止在影音子应用内创建独立 Owner：统一使用主 NAS 初始化与登录。
pub async fn setup_owner(
    axum::Extension(req_id): axum::Extension<RequestId>,
) -> ApiResult<Json<Value>> {
    Err(ApiError::new(
        &req_id.0,
        StatusCode::CONFLICT,
        "LINAS-APP-NAS-SETUP",
        "请使用主 NAS 账户",
        "影音应用已与主 NAS 统一账户体系，不能单独创建应用所有者。请在主 NAS 管理界面完成初始化并使用 NAS 账户登录",
    ))
}

pub async fn login(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let body = json_body_checked(body, &req_id.0)?;
    proxy_to_nas(
        &state,
        &req_id.0,
        Method::POST,
        "/api/v1/auth/login",
        &headers,
        body,
    )
    .await
}

pub async fn logout(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    proxy_to_nas(
        &state,
        &req_id.0,
        Method::POST,
        "/api/v1/auth/logout",
        &headers,
        body.to_vec(),
    )
    .await
}

pub async fn me(
    axum::Extension(req_id): axum::Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    Ok(Json(json!({
        "user": ctx.user,
        "session": {"id": ctx.session_id, "current": true},
        "effective_role": ctx.user.role,
        "capabilities": ctx.capabilities,
        "mfa_enrollment_required": ctx.mfa_enrollment_required,
        "must_change_password": ctx.user.must_change_password,
        "app_context": {"is_admin": ctx.is_admin, "group_ids": ctx.group_ids, "via": "nas-bridge", "trace_id": req_id.0}
    })))
}

pub async fn sso_providers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    proxy_to_nas(
        &state,
        "media-sso-providers",
        Method::GET,
        "/api/v1/auth/sso/providers",
        &headers,
        Vec::new(),
    )
    .await
}

pub async fn sso_start(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    AxPath(id): AxPath<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::bad_request(&req_id.0, "无效的 SSO 提供方 ID"));
    }
    proxy_to_nas(
        &state,
        &req_id.0,
        Method::GET,
        &format!("/api/v1/auth/sso/{id}/start"),
        &headers,
        Vec::new(),
    )
    .await
}

macro_rules! proxy_post_handler {
    ($fn_name:ident, $upstream:expr) => {
        pub async fn $fn_name(
            State(state): State<AppState>,
            axum::Extension(req_id): axum::Extension<RequestId>,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> ApiResult<Response> {
            let body = json_body_checked(body, &req_id.0)?;
            proxy_to_nas(&state, &req_id.0, Method::POST, $upstream, &headers, body).await
        }
    };
}

proxy_post_handler!(mfa_verify, "/api/v1/auth/mfa/verify");
proxy_post_handler!(mfa_recovery, "/api/v1/auth/mfa/recovery");
proxy_post_handler!(totp_setup, "/api/v1/auth/mfa/totp/setup");
proxy_post_handler!(totp_enable, "/api/v1/auth/mfa/totp/enable");
proxy_post_handler!(passkey_start, "/api/v1/auth/mfa/passkey/start");
proxy_post_handler!(passkey_finish, "/api/v1/auth/mfa/passkey/finish");
proxy_post_handler!(change_password, "/api/v1/account/password");

pub async fn get_preferences(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    proxy_to_nas(
        &state,
        "media-pref-get",
        Method::GET,
        "/api/v1/account/preferences",
        &headers,
        Vec::new(),
    )
    .await
}

pub async fn put_preferences(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let body = json_body_checked(body, &req_id.0)?;
    proxy_to_nas(
        &state,
        &req_id.0,
        Method::PUT,
        "/api/v1/account/preferences",
        &headers,
        body,
    )
    .await
}

/// 主 NAS 活跃用户目录只读投影，供相册“共享给…”选择器使用。
pub async fn list_users(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req_id.0, "media.use")?;
    let dir = state.nas_client.directory(&req_id.0, false).await?;
    let items: Vec<&Value> = dir["users"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let count = items.len();
    Ok(Json(json!({"items": items, "total": count})))
}

/// 主 NAS 用户组目录只读投影（替代原伪造的“全部应用账号”组）。
pub async fn list_groups(
    State(state): State<AppState>,
    axum::Extension(req_id): axum::Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req_id.0, "media.use")?;
    let dir = state.nas_client.directory(&req_id.0, false).await?;
    let items: Vec<&Value> = dir["groups"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let count = items.len();
    Ok(Json(json!({"items": items, "total": count})))
}

/// 将目录中的 NAS 用户/组解析为规范 ID，供相册共享校验使用。
pub fn resolve_share_subject(dir: &Value, subject_type: &str, subject_id: &str) -> Option<String> {
    match subject_type {
        "user" => dir["users"]
            .as_array()?
            .iter()
            .find(|u| {
                u["id"].as_str() == Some(subject_id) && u["status"].as_str() == Some("active")
            })
            .and_then(|u| u["id"].as_str().map(str::to_string)),
        "group" => dir["groups"]
            .as_array()?
            .iter()
            .find(|g| {
                g["id"].as_str() == Some(subject_id) || g["name"].as_str() == Some(subject_id)
            })
            .and_then(|g| g["id"].as_str().map(str::to_string)),
        _ => None,
    }
}
