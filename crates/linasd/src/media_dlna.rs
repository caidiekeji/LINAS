//! MiniDLNA 的唯一配置属主：统一写入 `/etc/minidlna.conf`、`system_settings['media.dlna']`
//! 与 nftables 客户端白名单。影视应用的 DLNA 开关通过内部桥调用本模块，不再旁路写配置。

use std::{collections::HashSet, path::Path};

use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    auth::AuthContext,
    error::{ApiError, ApiResult},
    nas_common::{
        audit_action, bad_cmd_error, get_setting, iso_now, new_id, priv_exec, priv_write_file,
        put_setting, require_cap, row_str,
    },
    request_id::RequestId,
};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/media/dlna", get(get_dlna).put(save_dlna))
}

fn internal(t: &str) -> ApiError {
    ApiError::internal(t)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlnaSaveInput {
    pub enabled: bool,
    #[serde(default)]
    pub library_ids: Vec<String>,
    #[serde(default)]
    pub user_groups: Vec<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    #[serde(default)]
    pub media_dirs: Option<Vec<Value>>,
}

fn default_port() -> u16 {
    8200
}

fn kind_code(kind: &str) -> Vec<&'static str> {
    match kind.to_ascii_lowercase().as_str() {
        "video" | "videos" | "movie" | "movies" => vec!["V"],
        "photo" | "photos" | "image" | "images" => vec!["P"],
        "audio" | "music" => vec!["A"],
        _ => vec!["V", "P", "A"],
    }
}

fn normalize_media_dirs(raw: Vec<Value>, trace: &str) -> ApiResult<Vec<Value>> {
    if raw.len() > 64 {
        return Err(ApiError::field(trace, "media_dirs", "媒体目录数量超出限制"));
    }
    let mut out = Vec::new();
    let mut seen_paths = HashSet::new();
    for item in raw {
        let path = item["path"].as_str().unwrap_or("").trim().to_string();
        if path.is_empty()
            || path.contains('\0')
            || path.contains('\n')
            || path.contains('\r')
            || path.contains(',')
        {
            return Err(ApiError::field(
                trace,
                "media_dirs",
                "媒体目录路径不合法（不可为空或包含换行/逗号）",
            ));
        }
        if !seen_paths.insert(path.clone()) {
            continue;
        }
        let kind = item["kind"].as_str().unwrap_or("video").to_string();
        let name: String = item["name"]
            .as_str()
            .unwrap_or("媒体库")
            .chars()
            .take(128)
            .collect();
        let id: String = item["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(new_id);
        let full_path = std::fs::canonicalize(&path)
            .map_err(|_| ApiError::field(trace, "media_dirs", format!("媒体目录不存在: {path}")))?;
        if !full_path.is_dir() {
            return Err(ApiError::field(
                trace,
                "media_dirs",
                format!("媒体路径不是目录: {path}"),
            ));
        }
        out.push(
            json!({"id": id, "name": name, "kind": kind, "path": full_path.to_string_lossy()}),
        );
    }
    Ok(out)
}

async fn legacy_library_dirs(state: &AppState, ids: &[String]) -> ApiResult<Vec<Value>> {
    let mut out = Vec::new();
    for id in ids {
        if id.len() > 64 || id.contains('\'') {
            continue;
        }
        let row = sqlx::query("SELECT l.id, l.name, l.subpath, l.enabled, l.kind, d.mount_path FROM media_libraries l JOIN storage_datasets d ON d.id = l.dataset_id WHERE l.id = ?")
            .bind(id).fetch_optional(&state.pool).await.map_err(|_| internal("media-dlna"))?;
        if let Some(r) = row {
            if r.try_get::<i64, _>("enabled").unwrap_or(1) == 0 {
                continue;
            }
            let mount = row_str(&r, "mount_path");
            let sub = row_str(&r, "subpath");
            let full = if sub.is_empty() {
                mount
            } else {
                format!("{}/{}", mount.trim_end_matches('/'), sub)
            };
            out.push(json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "kind": row_str(&r, "kind"), "path": full}));
        }
    }
    Ok(out)
}

pub async fn get_dlna_info(state: &AppState) -> ApiResult<Value> {
    let cfg = get_setting(&state.pool, "media.dlna").await.unwrap_or_else(|| json!({"enabled": false, "library_ids": [], "user_groups": [], "port": 8200, "allowed_clients": [], "media_dirs": []}));
    let active = priv_exec(
        state,
        "systemctl",
        &["is-active".into(), "minidlna".into()],
        None,
        "media-dlna",
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|_| "unknown".into());
    let hostname = state.config.hostname.replace(['\n', '\r'], "");
    let mut libraries: Vec<Value> = cfg["media_dirs"].as_array().cloned().unwrap_or_default().into_iter().map(|d| {
        json!({"id": d["id"], "name": d["name"], "enabled": true, "kind": d["kind"], "path": d["path"]})
    }).collect();
    let ids: Vec<String> = cfg["library_ids"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    for lib in legacy_library_dirs(state, &ids).await? {
        if !libraries.iter().any(|l| l["id"] == lib["id"]) {
            libraries.push(lib);
        }
    }
    Ok(
        json!({"config": cfg, "service_state": active, "service_name": format!("LINAS Media ({hostname})"), "hostname": hostname, "libraries": libraries}),
    )
}

pub async fn save_dlna_core(
    state: &AppState,
    user_id: &str,
    input: DlnaSaveInput,
    trace: &str,
) -> ApiResult<Value> {
    if input.port == 0 {
        return Err(ApiError::field(trace, "port", "端口必须在 1–65535 之间"));
    }
    if input.library_ids.len() > 64
        || input.user_groups.len() > 64
        || input.library_ids.iter().any(|id| id.trim().is_empty())
    {
        return Err(ApiError::field(
            trace,
            "library_ids",
            "媒体库或用户组数量超出限制或存在空 ID",
        ));
    }
    let mut seen_groups = HashSet::new();
    for gid in &input.user_groups {
        let gid = gid.trim();
        if gid.is_empty() || !seen_groups.insert(gid.to_string()) {
            return Err(ApiError::field(
                trace,
                "user_groups",
                "用户组不能为空或重复",
            ));
        }
        let exists: Option<String> =
            sqlx::query_scalar("SELECT id FROM groups WHERE id = ? OR name = ?")
                .bind(gid)
                .bind(gid)
                .fetch_optional(&state.pool)
                .await
                .map_err(|_| internal(trace))?;
        if exists.is_none() {
            return Err(ApiError::field(
                trace,
                "user_groups",
                format!("用户组不存在: {gid}"),
            ));
        }
    }
    if input.allowed_clients.len() > 64 {
        return Err(ApiError::field(
            trace,
            "allowed_clients",
            "客户端白名单最多 64 项",
        ));
    }
    let mut seen_clients = HashSet::new();
    for cidr in &input.allowed_clients {
        let cidr = cidr.trim();
        if !crate::network::valid_client_cidr(cidr) {
            return Err(ApiError::field(
                trace,
                "allowed_clients",
                format!("非法客户端 IP/CIDR（不可使用 0 前缀）: {cidr}"),
            ));
        }
        if !seen_clients.insert(cidr.to_string()) {
            return Err(ApiError::field(
                trace,
                "allowed_clients",
                format!("客户端白名单重复: {cidr}"),
            ));
        }
    }

    let previous: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'media.dlna'")
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    let prev_cfg: Value = previous
        .as_ref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));
    let has_explicit_dirs = input.media_dirs.is_some();
    let mut resolved_dirs = match input.media_dirs {
        Some(raw) => normalize_media_dirs(raw, trace)?,
        None => prev_cfg["media_dirs"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    };
    if !has_explicit_dirs && !input.library_ids.is_empty() {
        let keep: HashSet<&str> = input.library_ids.iter().map(|s| s.as_str()).collect();
        resolved_dirs.retain(|d| d["id"].as_str().is_some_and(|id| keep.contains(id)));
        for lib in legacy_library_dirs(state, &input.library_ids).await? {
            if !resolved_dirs.iter().any(|d| d["id"] == lib["id"]) {
                resolved_dirs.push(lib);
            }
        }
    }
    if input.enabled {
        if resolved_dirs.is_empty() {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-DLNA-CONFIG",
                "DLNA 配置不完整",
                "没有可用的媒体库目录",
            ));
        }
        if input.user_groups.is_empty() {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-DLNA-CONFIG",
                "DLNA 配置不完整",
                "启用 DLNA 前必须配置用户组",
            ));
        }
        let hostname = state.config.hostname.replace(['\n', '\r'], "");
        let mut lines = format!(
            "# Managed by LINAS\nfriendly_name=LINAS Media ({hostname})\nexpand_wide=yes\ninotify=yes\nnotify_interval=60\nport={}\n",
            input.port
        );
        let mut seen = 0usize;
        for d in &resolved_dirs {
            let path = d["path"].as_str().unwrap_or("");
            if !Path::new(path).is_dir() {
                continue;
            }
            for k in kind_code(d["kind"].as_str().unwrap_or("video")) {
                lines.push_str(&format!("media_dir={k},{path}\n"));
            }
            seen += 1;
        }
        if seen == 0 {
            return Err(ApiError::field(trace, "media_dirs", "没有可用的媒体库目录"));
        }
        priv_write_file(state, "/etc/minidlna.conf", &lines, 0o644, trace).await?;
        let cleared = priv_exec(
            state,
            "rm",
            &["-f".into(), "/var/cache/minidlna/files.db".into()],
            None,
            trace,
        )
        .await?;
        if !cleared.ok {
            tracing::warn!(stderr = %cleared.stderr, "clear minidlna cache failed");
        }
        let start = priv_exec(
            state,
            "systemctl",
            &["enable".into(), "--now".into(), "minidlna.service".into()],
            None,
            trace,
        )
        .await?;
        if !start.ok {
            return Err(bad_cmd_error(trace, "启动 DLNA 服务", &start));
        }
        let restart = priv_exec(
            state,
            "systemctl",
            &["restart".into(), "minidlna.service".into()],
            None,
            trace,
        )
        .await?;
        if !restart.ok {
            return Err(bad_cmd_error(trace, "重启 DLNA 服务", &restart));
        }
    } else {
        let stop = priv_exec(
            state,
            "systemctl",
            &["disable".into(), "--now".into(), "minidlna.service".into()],
            None,
            trace,
        )
        .await?;
        if !stop.ok {
            return Err(bad_cmd_error(trace, "停用 DLNA 服务", &stop));
        }
    }

    let library_ids: Vec<String> = resolved_dirs
        .iter()
        .filter_map(|d| d["id"].as_str().map(str::to_string))
        .collect();
    let allowed_clients: Vec<String> = input
        .allowed_clients
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    let cfg = json!({"enabled": input.enabled, "library_ids": library_ids, "user_groups": input.user_groups, "port": input.port, "allowed_clients": allowed_clients, "media_dirs": resolved_dirs, "updated_at": iso_now()});
    put_setting(&state.pool, "media.dlna", &cfg, user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "save media.dlna failed");
            internal(trace)
        })?;
    if let Err(error) = crate::network::apply_firewall(state, trace).await {
        if let Some(prev) = previous {
            let _ = sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'media.dlna'")
                .bind(prev)
                .execute(&state.pool)
                .await;
        } else {
            let _ = sqlx::query("DELETE FROM system_settings WHERE key = 'media.dlna'")
                .execute(&state.pool)
                .await;
        }
        let _ = crate::network::apply_firewall(state, trace).await;
        return Err(error);
    }
    Ok(cfg)
}

async fn get_dlna(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req.0, "media.use")?;
    Ok(Json(get_dlna_info(&state).await?))
}

async fn save_dlna(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    body: axum::Json<DlnaSaveInput>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let cfg = save_dlna_core(&state, &ctx.user.id, body.0, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.dlna.save",
        "media_dlna",
        None,
        cfg.clone(),
    )
    .await;
    Ok(Json(json!({"saved": true, "config": cfg})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeDlnaReq {
    pub enabled: bool,
    #[serde(default)]
    pub library_ids: Vec<String>,
    #[serde(default)]
    pub user_groups: Vec<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    #[serde(default)]
    pub media_dirs: Option<Vec<Value>>,
    #[serde(default)]
    pub user_id: Option<String>,
}

pub async fn bridge_get_dlna(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    Ok(Json(get_dlna_info(&state).await?))
}

pub async fn bridge_save_dlna(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    Json(body): Json<BridgeDlnaReq>,
) -> ApiResult<Json<Value>> {
    let cfg = save_dlna_core(
        &state,
        body.user_id.as_deref().unwrap_or("media-service"),
        DlnaSaveInput {
            enabled: body.enabled,
            library_ids: body.library_ids,
            user_groups: body.user_groups,
            port: body.port,
            allowed_clients: body.allowed_clients,
            media_dirs: body.media_dirs,
        },
        &req.0,
    )
    .await?;
    Ok(Json(json!({"saved": true, "config": cfg})))
}
