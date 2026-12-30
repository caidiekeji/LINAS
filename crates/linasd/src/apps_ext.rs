use axum::{
    Extension, Json,
    body::Body,
    extract::{
        Path as AxPath, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson,
        audit_action,
        bad_cmd_error,
        iso_now,
        new_id,
        priv_docker_exec,
        priv_exec,
        priv_write_file,
        require_cap,
        row_opt_str,
        row_str,
    },
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn nf(trace: &str, what: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}
fn conflict(trace: &str, msg: &str) -> ApiError {
    ApiError::conflict(trace, msg)
}

// ---------------- Application templates & Compose ----------------

fn templates() -> Vec<Value> {
    vec![
        json!({"id": "jellyfin", "name": "Jellyfin 媒体服务器", "category": "media", "description": "开源媒体库与串流服务", "icon": "jellyfin",
            "ports": ["8096:8096"], "volumes": ["jellyfin_config:/config", "jellyfin_cache:/cache", "/mnt:/media:ro"],
            "compose": "services:\n  jellyfin:\n    image: jellyfin/jellyfin:latest\n    container_name: linas-jellyfin\n    restart: unless-stopped\n    ports:\n      - \"8096:8096\"\n    volumes:\n      - jellyfin_config:/config\n      - jellyfin_cache:/cache\n      - /mnt:/media:ro\nvolumes:\n  jellyfin_config:\n  jellyfin_cache:\n"}),
        json!({"id": "nextcloud", "name": "Nextcloud 私有云盘", "category": "productivity", "description": "自托管文件同步与协作平台", "icon": "nextcloud",
            "ports": ["8080:80"], "volumes": ["nextcloud_data:/var/www/html/data", "/mnt:/mnt:ro"],
            "compose": "services:\n  nextcloud:\n    image: nextcloud:stable-apache\n    container_name: linas-nextcloud\n    restart: unless-stopped\n    ports:\n      - \"8080:80\"\n    volumes:\n      - nextcloud_data:/var/www/html/data\n      - /mnt:/mnt:ro\nvolumes:\n  nextcloud_data:\n"}),
        json!({"id": "immich", "name": "Immich 照片管理", "category": "media", "description": "高颜值自托管照片和视频备份", "icon": "immich",
            "ports": ["2283:2283"], "volumes": ["immich_upload:/usr/src/app/upload", "/etc/localtime:/etc/localtime:ro"],
            "compose": "services:\n  immich-server:\n    image: ghcr.io/immich-app/immich-server:release\n    container_name: linas-immich\n    restart: unless-stopped\n    ports:\n      - \"2283:2283\"\n    volumes:\n      - immich_upload:/usr/src/app/upload\n      - /etc/localtime:/etc/localtime:ro\nvolumes:\n  immich_upload:\n"}),
        json!({"id": "vaultwarden", "name": "Vaultwarden 密码库", "category": "security", "description": "轻量兼容 Bitwarden 的密码管理", "icon": "vaultwarden",
            "ports": ["8222:80"], "volumes": ["vaultwarden_data:/data"],
            "compose": "services:\n  vaultwarden:\n    image: vaultwarden/server:latest\n    container_name: linas-vaultwarden\n    restart: unless-stopped\n    ports:\n      - \"8222:80\"\n    volumes:\n      - vaultwarden_data:/data\nvolumes:\n  vaultwarden_data:\n"}),
        json!({"id": "homeassistant", "name": "Home Assistant", "category": "smart-home", "description": "本地智能家居自动化平台", "icon": "homeassistant",
            "ports": ["8123:8123"], "volumes": ["homeassistant_config:/config", "/etc/localtime:/etc/localtime:ro"],
            "compose": "services:\n  homeassistant:\n    image: ghcr.io/home-assistant/home-assistant:stable\n    container_name: linas-homeassistant\n    restart: unless-stopped\n    ports:\n      - \"8123:8123\"\n    volumes:\n      - homeassistant_config:/config\n      - /etc/localtime:/etc/localtime:ro\nvolumes:\n  homeassistant_config:\n"}),
        json!({"id": "qbittorrent", "name": "qBittorrent 下载器", "category": "download", "description": "国内常用的 BT/PT 下载工具，数据保存到 /mnt", "icon": "qbittorrent",
            "ports": ["8081:8081", "6881:6881", "6881:6881/udp"], "volumes": ["qbittorrent_config:/config", "/mnt:/downloads"],
            "compose": "services:\n  qbittorrent:\n    image: lscr.io/linuxserver/qbittorrent:latest\n    container_name: linas-qbittorrent\n    restart: unless-stopped\n    environment:\n      - PUID=985\n      - PGID=985\n      - TZ=Asia/Shanghai\n      - WEBUI_PORT=8081\n    ports:\n      - \"8081:8081\"\n      - \"6881:6881\"\n      - \"6881:6881/udp\"\n    volumes:\n      - qbittorrent_config:/config\n      - /mnt:/downloads\nvolumes:\n  qbittorrent_config:\n"}),
        json!({"id": "alist", "name": "AList 网盘聚合", "category": "productivity", "description": "统一聚合本地文件与常见网盘目录", "icon": "alist",
            "ports": ["5244:5244"], "volumes": ["alist_data:/opt/alist/data", "/mnt:/data"],
            "compose": "services:\n  alist:\n    image: xhofe/alist:latest\n    container_name: linas-alist\n    restart: unless-stopped\n    ports:\n      - \"5244:5244\"\n    volumes:\n      - alist_data:/opt/alist/data\n      - /mnt:/data\nvolumes:\n  alist_data:\n"}),
        json!({"id": "transmission", "name": "Transmission 下载器", "category": "download", "description": "轻量 BT 下载工具，带 Web 管理界面", "icon": "transmission",
            "ports": ["9091:9091", "51413:51413", "51413:51413/udp"], "volumes": ["transmission_config:/config", "/mnt:/downloads"],
            "compose": "services:\n  transmission:\n    image: lscr.io/linuxserver/transmission:latest\n    container_name: linas-transmission\n    restart: unless-stopped\n    environment:\n      - PUID=985\n      - PGID=985\n      - TZ=Asia/Shanghai\n    ports:\n      - \"9091:9091\"\n      - \"51413:51413\"\n      - \"51413:51413/udp\"\n    volumes:\n      - transmission_config:/config\n      - /mnt:/downloads\nvolumes:\n  transmission_config:\n"}),
        json!({"id": "syncthing", "name": "Syncthing 文件同步", "category": "productivity", "description": "多设备点对点文件同步，数据目录映射 /mnt", "icon": "syncthing",
            "ports": ["8384:8384", "22000:22000", "21027:21027/udp"], "volumes": ["syncthing_config:/var/syncthing", "/mnt:/data"],
            "compose": "services:\n  syncthing:\n    image: syncthing/syncthing:latest\n    container_name: linas-syncthing\n    restart: unless-stopped\n    environment:\n      - PUID=985\n      - PGID=985\n      - TZ=Asia/Shanghai\n    ports:\n      - \"8384:8384\"\n      - \"22000:22000\"\n      - \"21027:21027/udp\"\n    volumes:\n      - syncthing_config:/var/syncthing\n      - /mnt:/data\nvolumes:\n  syncthing_config:\n"}),
    ]
}

pub async fn list_templates(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    Ok(Json(json!({"items": templates()})))
}

fn valid_project_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

async fn project_dir(state: &AppState, id: &str) -> String {
    let dir = format!("/system-data/compose/{id}");
    let _ = priv_exec(state, "mkdir", &["-p".into(), dir.clone()], None, "compose").await;
    let _ = priv_exec(
        state,
        "chown",
        &["985:985".into(), dir.clone()],
        None,
        "compose",
    )
    .await;
    dir
}

async fn compose_cmd(state: &AppState, id: &str, action: &str, trace: &str) -> ApiResult<String> {
    let r = sqlx::query("SELECT name FROM compose_projects WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "Compose 项目"))?;
    let name = row_str(&r, "name");
    let dir = project_dir(state, id).await;
    let file = format!("{dir}/docker-compose.yml");
    let project = format!("linas-{name}");
    let args: Vec<String> = match action {
        "up" => vec![
            "compose".into(),
            "-f".into(),
            file,
            "-p".into(),
            project,
            "up".into(),
            "-d".into(),
            "--remove-orphans".into(),
        ],
        "down" => vec![
            "compose".into(),
            "-f".into(),
            file,
            "-p".into(),
            project,
            "down".into(),
            "--remove-orphans".into(),
        ],
        "restart" => vec![
            "compose".into(),
            "-f".into(),
            file,
            "-p".into(),
            project,
            "restart".into(),
        ],
        "ps" => vec![
            "compose".into(),
            "-f".into(),
            file,
            "-p".into(),
            project,
            "ps".into(),
            "--format".into(),
            "json".into(),
        ],
        "logs" => vec![
            "compose".into(),
            "-f".into(),
            file,
            "-p".into(),
            project,
            "logs".into(),
            "--no-color".into(),
            "--tail".into(),
            "200".into(),
        ],
        _ => return Err(ApiError::field(trace, "action", "不支持的操作")),
    };
    let out = priv_docker_exec(
        state,
        &args,
        None,
        trace,
    ).await?;
    if !out.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-COMPOSE",
            "Docker Compose 操作失败",
            out.stderr.trim().chars().take(500).collect::<String>(),
        ));
    }
    Ok(out.stdout)
}

pub async fn list_compose(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, yaml, status, created_at, updated_at FROM compose_projects ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "yaml": row_str(&r,"yaml"), "status": row_str(&r,"status"), "created_at": row_str(&r,"created_at"), "updated_at": row_str(&r,"updated_at")})).collect();
    Ok(Json(json!({"items": items, "templates": templates()})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeReq {
    pub name: String,
    pub yaml: String,
}

pub(crate) fn compose_policy_violation(yaml: &str) -> Option<String> {
    let mut in_devices = false;
    for raw in yaml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let value = lower
            .split_once(':')
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default();
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            in_devices = false;
        }
        if lower.starts_with("devices:") {
            if value.is_empty() || value == "[]" {
                continue;
            }
            return Some("Compose 安全策略禁止挂载宿主设备（devices）".into());
        }
        if in_devices {
            if lower.starts_with('-') {
                return Some("Compose 安全策略禁止挂载宿主设备（devices）".into());
            }
        }
        if lower.starts_with("privileged:") && matches!(value.as_str(), "true" | "yes" | "on" | "1")
        {
            return Some("Compose 安全策略禁止 privileged 特权容器".into());
        }
        if lower.starts_with("network_mode:") && value == "host" {
            return Some("Compose 安全策略禁止 network_mode: host".into());
        }
        if (lower.starts_with("pid:")
            || lower.starts_with("ipc:")
            || lower.starts_with("uts:")
            || lower.starts_with("userns_mode:")
            || lower.starts_with("cgroup:"))
            && value == "host"
        {
            return Some("Compose 安全策略禁止共享宿主命名空间".into());
        }
        if lower.starts_with("cap_add:") {
            return Some("Compose 安全策略禁止 cap_add 增加 Linux 能力".into());
        }
        if lower.starts_with("security_opt:")
            && (value.contains("unconfined") || value.contains("seccomp=unconfined"))
        {
            return Some("Compose 安全策略禁止关闭 seccomp/AppArmor 隔离".into());
        }
        if lower.starts_with("sysctls:") && !value.is_empty() && value != "{}" {
            return Some("Compose 安全策略禁止自定义 sysctls".into());
        }
        if lower.starts_with("volumes_from:") || lower.starts_with("extends:") {
            return Some("Compose 安全策略禁止 volumes_from/extends".into());
        }
        if lower.contains("/var/run/docker.sock") || lower.contains("/run/docker.sock") {
            return Some("Compose 安全策略禁止挂载 Docker 套接字".into());
        }
        for forbidden in [
            "/etc:",
            "/proc:",
            "/sys:",
            "/dev:",
            "/boot:",
            "/root:",
            "/var/lib/linas",
            "/system-data/secret",
        ] {
            if lower.contains(forbidden) {
                return Some(format!(
                    "Compose 安全策略禁止挂载敏感宿主路径：{}",
                    forbidden.trim_end_matches(':')
                ));
            }
        }
        let trimmed = lower
            .trim_start_matches("- ")
            .trim_start_matches("source:")
            .trim();
        if trimmed == "/" || trimmed.starts_with("/:") || trimmed.starts_with("/ ") {
            return Some("Compose 安全策略禁止挂载宿主根目录 /".into());
        }
    }
    None
}

pub async fn create_compose(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ComposeReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    if !valid_project_name(&body.name) {
        return Err(ApiError::field(
            trace,
            "name",
            "项目名称仅允许小写字母、数字、-、_，最长 40 字符",
        ));
    }
    if body.yaml.len() > 256 * 1024 || body.yaml.contains('\0') {
        return Err(ApiError::field(
            trace,
            "yaml",
            "Compose YAML 过大或包含非法字符",
        ));
    }
    if !body.yaml.contains("services:") {
        return Err(ApiError::field(
            trace,
            "yaml",
            "YAML 必须包含 services 定义",
        ));
    }
    if let Some(reason) = compose_policy_violation(&body.yaml) {
        return Err(ApiError::field(trace, "yaml", reason));
    }
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM compose_projects WHERE name = ?")
            .bind(&body.name)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    if exists.is_some() {
        return Err(conflict(trace, "Compose 项目已存在"));
    }
    let id = new_id();
    let now = iso_now();
    let dir = project_dir(&state, &id).await;
    priv_write_file(
        &state,
        &format!("{dir}/docker-compose.yml"),
        &body.yaml,
        0o600,
        trace,
    )
    .await?;
    sqlx::query("INSERT INTO compose_projects (id, name, yaml, status, created_at, updated_at) VALUES (?, ?, ?, 'stopped', ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.yaml).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "compose.create",
        "compose_project",
        Some(&id),
        json!({"name": body.name}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name, "status": "stopped"})),
    ))
}

pub async fn deploy_template(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(template_id): AxPath<String>,
    NasJson(body): NasJson<ComposeReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let Some(tpl) = templates()
        .into_iter()
        .find(|t| t["id"].as_str() == Some(template_id.as_str()))
    else {
        return Err(nf(trace, "应用模板"));
    };
    let name = if body.name.trim().is_empty() {
        template_id.clone()
    } else {
        body.name
    };
    let yaml = if body.yaml.trim().is_empty() {
        tpl["compose"].as_str().unwrap_or("").to_string()
    } else {
        body.yaml
    };
    let res = create_compose(
        State(state),
        Extension(req),
        headers,
        ctx,
        NasJson(ComposeReq {
            name: name.clone(),
            yaml,
        }),
    )
    .await?;
    Ok(res)
}

pub async fn compose_action(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((id, action)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.operate")?;
    if !matches!(action.as_str(), "up" | "down" | "restart") {
        return Err(ApiError::field(
            trace,
            "action",
            "action 允许 up、down、restart",
        ));
    }
    let out = compose_cmd(&state, &id, &action, trace).await?;
    let status = match action.as_str() {
        "up" => "running",
        "down" => "stopped",
        _ => "running",
    };
    let now = iso_now();
    let _ = sqlx::query("UPDATE compose_projects SET status = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "compose.action",
        "compose_project",
        Some(&id),
        json!({"action": action, "status": status}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "status": status, "output": out.lines().rev().take(20).collect::<Vec<_>>().join("\n")}),
    ))
}

pub async fn compose_logs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let out = compose_cmd(&state, &id, "logs", trace).await?;
    Ok(Json(
        json!({"id": id, "logs": out.lines().rev().take(400).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")}),
    ))
}

pub async fn delete_compose(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM compose_projects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "Compose 项目"));
    }
    let _ = compose_cmd(&state, &id, "down", trace).await;
    let dir = format!("/system-data/compose/{id}");
    let _ = priv_exec(&state, "rm", &["-rf".into(), dir], None, trace).await;
    sqlx::query("DELETE FROM compose_projects WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "compose.delete",
        "compose_project",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

// ---------------- ISO upload / delete ----------------

fn valid_iso_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.to_ascii_lowercase().ends_with(".iso")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | ' '))
        && !name.contains("..")
        && !name.starts_with('.')
}

pub async fn upload_iso(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(filename): AxPath<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.manage")?;
    let expected_sha = ["x-checksum-sha256", "x-content-sha256", "x-linas-sha256"]
        .iter()
        .find_map(|k| headers.get(*k).and_then(|v| v.to_str().ok()))
        .map(str::to_string)
        .or_else(|| q.get("sha256").cloned())
        .filter(|s| !s.trim().is_empty());
    if let Some(s) = &expected_sha {
        if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ApiError::field(
                trace,
                "sha256",
                "SHA-256 必须为 64 位十六进制字符串",
            ));
        }
    }
    if !valid_iso_name(&filename) {
        return Err(ApiError::field(
            trace,
            "filename",
            "ISO 文件名不合法，仅允许字母数字和 . - _ + 空格且必须以 .iso 结尾",
        ));
    }
    let content_length = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if content_length > 20 * 1024 * 1024 * 1024 {
        return Err(ApiError::bad_request(trace, "ISO 文件超过 20 GiB 上限"));
    }
    let tmp_dir = "/system-data/isos";
    let _ = priv_exec(&state, "mkdir", &["-p".into(), tmp_dir.into()], None, trace).await;
    let _ = priv_exec(
        &state,
        "chown",
        &["985:985".into(), tmp_dir.into()],
        None,
        trace,
    )
    .await;
    let tmp_path = format!("{tmp_dir}/upload-{}.tmp", new_id());
    let mut file = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|_| internal(trace))?;
    let mut stream = body.into_data_stream();
    let mut written: u64 = 0;
    let mut failed: Option<String> = None;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                written += bytes.len() as u64;
                if written > 20 * 1024 * 1024 * 1024 {
                    failed = Some("ISO 文件超过 20 GiB 上限".into());
                    break;
                }
                if file.write_all(&bytes).await.is_err() {
                    failed = Some("写入 ISO 临时文件失败".into());
                    break;
                }
            }
            Err(_) => {
                failed = Some("客户端上传中断".into());
                break;
            }
        }
    }
    let _ = file.flush().await;
    drop(file);
    if let Some(err) = failed {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::bad_request(trace, err));
    }
    if written == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::bad_request(trace, "上传内容为空"));
    }
    if let Some(expected) = &expected_sha {
        use sha2::{Digest as _, Sha256};
        let expect = expected.to_ascii_lowercase();
        let tmp_for_hash = tmp_path.clone();
        let actual = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let mut f = std::fs::File::open(&tmp_for_hash).map_err(|e| e.to_string())?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                use std::io::Read as _;
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>())
        })
        .await
        .map_err(|_| internal(trace))?
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-ISO-001",
                "计算 ISO 校验和失败",
                e,
            )
        })?;
        if actual != expect {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-CHECKSUM-MISMATCH",
                "ISO 校验和不匹配",
                format!("期望 {expect}，实际 {actual}；已删除临时文件，未创建资产"),
            )
            .with_extra("expected_sha256", expect)
            .with_extra("actual_sha256", actual));
        }
    }
    let dest_dir = "/system-data/libvirt/images/isos";
    priv_exec(
        &state,
        "mkdir",
        &["-p".into(), dest_dir.into()],
        None,
        trace,
    )
    .await?;
    let dest = format!("{dest_dir}/{filename}");
    if tokio::fs::metadata(&dest).await.is_ok() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(conflict(trace, "同名 ISO 已存在"));
    }
    let mv = priv_exec(&state, "mv", &[tmp_path.clone(), dest.clone()], None, trace).await?;
    if !mv.ok {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(bad_cmd_error(trace, "安装 ISO 文件", &mv));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "vms.iso.upload",
        "iso",
        Some(&dest),
        json!({"size_bytes": written, "filename": filename}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"uploaded": true, "path": format!("/var/lib/libvirt/images/isos/{filename}"), "size_bytes": written}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsoDeleteReq {
    pub path: String,
}

pub async fn delete_iso(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<IsoDeleteReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.manage")?;
    let path = body.path.trim();
    if !path.starts_with("/var/lib/libvirt/images/")
        || !path.ends_with(".iso")
        || path.contains("..")
    {
        return Err(ApiError::field(
            trace,
            "path",
            "ISO 路径必须位于 /var/lib/libvirt/images/ 下",
        ));
    }
    let vm_names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM vms WHERE iso_path = ? ORDER BY name")
            .bind(path)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    if !vm_names.is_empty() {
        return Err(ApiError::conflict(
            trace,
            format!(
                "ISO 正被虚拟机挂载，请先修改虚拟机介质：{}",
                vm_names.join("、")
            ),
        )
        .with_extra("vms", json!(vm_names)));
    }
    let out = priv_exec(&state, "rm", &["-f".into(), path.into()], None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "删除 ISO", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "vms.iso.delete",
        "iso",
        Some(path),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "path": path})))
}

// ---------------- GPU passthrough ----------------

fn read_hex(path: &std::path::Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn list_gpus(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut items = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/bus/pci/devices") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let class = read_hex(&e.path().join("class"));
            if !class.starts_with("0x03") {
                continue;
            }
            let vendor = read_hex(&e.path().join("vendor"));
            let device = read_hex(&e.path().join("device"));
            let driver = std::fs::read_link(e.path().join("driver"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
            let mut parts = name.split(':');
            let domain = parts.next().unwrap_or("0000");
            let bus = parts.next().unwrap_or("00");
            let slot = parts.next().unwrap_or("00");
            let func = parts.next().unwrap_or("0");
            items.push(json!({
                "pci_address": format!("{domain}:{bus}:{slot}.{func}"),
                "vendor_id": vendor, "device_id": device, "driver": driver,
                "is_vga": class.starts_with("0x0300"), "is_3d": class.starts_with("0x0302"),
                "iommu_group": std::fs::read_link(e.path().join("iommu_group")).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())),
                "boot_vga": read_hex(&e.path().join("boot_vga")) == "1"
            }));
        }
    }
    let rows = sqlx::query("SELECT id, pci_address, assigned_type, assigned_id, created_at, updated_at FROM gpu_assignments ORDER BY created_at ASC").fetch_all(&_state.pool).await.unwrap_or_default();
    let assignments: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "pci_address": row_str(&r,"pci_address"), "assigned_type": row_str(&r,"assigned_type"), "assigned_id": row_str(&r,"assigned_id"), "created_at": row_str(&r,"created_at"), "updated_at": row_str(&r,"updated_at")})).collect();
    let iommu_enabled = std::path::Path::new("/sys/kernel/iommu_groups")
        .read_dir()
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    Ok(Json(
        json!({"items": items, "assignments": assignments, "iommu_enabled": iommu_enabled, "vfio_available": iommu_enabled}),
    ))
}

fn normalize_pci(pci: &str) -> Option<(String, String, String, String, String)> {
    let p = pci.trim().to_ascii_lowercase();
    if p.len() > 20
        || !p
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
    {
        return None;
    }
    let (domain, rest) = p.split_once(':')?;
    let (bus, rest) = rest.split_once(':')?;
    let (slot, func) = rest.split_once('.')?;
    if domain.len() != 4 || bus.len() != 2 || slot.len() != 2 || func.len() != 1 {
        return None;
    }
    Some((
        domain.to_string(),
        bus.to_string(),
        slot.to_string(),
        func.to_string(),
        format!("{domain}:{bus}:{slot}.{func}"),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuAssignReq {
    pub pci_address: String,
}

pub async fn assign_gpu(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(vm_id): AxPath<String>,
    NasJson(body): NasJson<GpuAssignReq>,
) -> ApiResult<Json<Value>> {
    // 兼容旧入口：统一走 A-56 加速器分配（独占检查、IOMMU 组检查、VFIO 绑定、旧驱动记录与回滚）。
    require_cap(&ctx, &req.0, "vms.operate")?;
    crate::gpu::assign_accelerator(
        State(state),
        Extension(req),
        headers,
        ctx,
        NasJson(crate::gpu::AssignAccelReq {
            pci_address: body.pci_address,
            target_type: "vm".into(),
            target_id: vm_id,
        }),
    )
    .await
}

pub async fn release_gpu(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(vm_id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req.0, "vms.operate")?;
    let r = sqlx::query("SELECT id FROM gpu_assignments WHERE assigned_type = 'vm' AND assigned_id = ? AND status = 'active'").bind(&vm_id).fetch_optional(&state.pool).await.map_err(|_| internal(&req.0))?.ok_or_else(|| nf(&req.0, "GPU 分配"))?;
    crate::gpu::release_accelerator(
        State(state),
        Extension(req),
        headers,
        ctx,
        NasJson(crate::gpu::ReleaseAccelReq {
            assignment_id: row_str(&r, "id"),
        }),
    )
    .await
}

// ---------------- VM console session token ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleReq {
    pub vm_id: String,
}

pub async fn create_console_session(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ConsoleReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.operate")?;
    let r = sqlx::query("SELECT name, state, vnc_port FROM vms WHERE id = ?")
        .bind(&body.vm_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "虚拟机"))?;
    if row_str(&r, "state") != "running" {
        return Err(conflict(trace, "虚拟机未运行"));
    }
    let port = r
        .try_get::<Option<i64>, _>("vnc_port")
        .unwrap_or(None)
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-VM-VNC",
                "VNC 尚未就绪",
                "虚拟机未分配 VNC 端口",
            )
        })?;
    let token = crate::crypto::random_token(32);
    let expires = (chrono::Utc::now() + chrono::Duration::seconds(120)).to_rfc3339();
    let now = iso_now();
    let _ = sqlx::query("DELETE FROM vnc_sessions WHERE expires_at < ?")
        .bind(&now)
        .execute(&state.pool)
        .await;
    sqlx::query("INSERT INTO vnc_sessions (token, vm_id, port, expires_at, created_at) VALUES (?, ?, ?, ?, ?)").bind(&token).bind(&body.vm_id).bind(port).bind(&expires).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "vms.console.token",
        "vm",
        Some(&body.vm_id),
        json!({"port": port}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"token": token, "vm_id": body.vm_id, "port": port, "expires_at": expires, "ws_path": format!("/api/v1/vms/{}/console/ws?token={}", body.vm_id, token)}),
        ),
    ))
}

pub async fn console_ws(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(vm_id): AxPath<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.operate")?;
    let token = q.get("token").cloned().unwrap_or_default();
    if token.len() < 20 {
        return Err(ApiError::unauthorized(trace, "缺少 VNC 会话令牌"));
    }
    let row = sqlx::query("SELECT vm_id, port, expires_at FROM vnc_sessions WHERE token = ?")
        .bind(&token)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::unauthorized(trace, "VNC 会话令牌无效或已使用"))?;
    if row_str(&row, "vm_id") != vm_id {
        return Err(ApiError::unauthorized(trace, "VNC 会话令牌与虚拟机不匹配"));
    }
    let expires = chrono::DateTime::parse_from_rfc3339(&row_str(&row, "expires_at"))
        .map_err(|_| ApiError::unauthorized(trace, "VNC 会话令牌无效"))?;
    if expires.with_timezone(&chrono::Utc) < chrono::Utc::now() {
        return Err(ApiError::unauthorized(trace, "VNC 会话令牌已过期"));
    }
    let port = row.try_get::<i64, _>("port").unwrap_or(5900) as u16;
    // 一次性令牌：握手升级前删除，防止复用。
    let _ = sqlx::query("DELETE FROM vnc_sessions WHERE token = ?")
        .bind(&token)
        .execute(&state.pool)
        .await;
    Ok(ws.on_upgrade(move |socket| proxy_vnc(socket, port)))
}

async fn proxy_vnc(socket: WebSocket, port: u16) {
    let Ok(tcp) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return;
    };
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();
    let to_vnc = async {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => {
                    if tcp_tx.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Message::Text(text) => {
                    if tcp_tx.write_all(text.as_bytes()).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    };
    let from_vnc = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = match tcp_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if ws_tx
                .send(Message::Binary(buf[..n].to_vec().into()))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    tokio::select! { _ = to_vnc => {}, _ = from_vnc => {} }
}
