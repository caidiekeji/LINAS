//! P4 completion: app governance/runtime/downloads, AI models, subtitles/lyrics/DLNA cast, registries/images, VM hardware.
use axum::body::Body;
use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson,
        audit_action,
        bad_cmd_error,
        get_setting,
        iso_now,
        new_id,
        priv_docker_exec,
        priv_exec,
        priv_virsh_exec,
        priv_write_file,
        put_setting,
        require_cap,
        row_opt_str,
        row_str,
        valid_name,
    },
    request_id::RequestId,
};

fn internal(t: &str) -> ApiError {
    ApiError::internal(t)
}
fn nf(t: &str, what: &str) -> ApiError {
    ApiError::new(
        t,
        axum::http::StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}
fn owner_required(t: &str) -> ApiError {
    ApiError::new(
        t,
        axum::http::StatusCode::FORBIDDEN,
        "LINAS-OWNER-REQUIRED",
        "仅所有者可执行",
        "该操作仅 Owner 可执行",
    )
}
fn sha_hex(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn default_true() -> bool {
    true
}
fn zh() -> String {
    "zh".into()
}
fn generic() -> String {
    "generic".into()
}
fn gguf() -> String {
    "gguf".into()
}

// ---------- A-51/A-52/A-53 app governance & global policy ----------
fn default_app_policy() -> Value {
    json!({
        "auto_update_default":false,"check_time":"04:00","window_start":"02:00","window_end":"06:00","max_retries":2,"retry_interval_minutes":30,
        "auto_snapshot":true,"allow_breaking_auto":false,"permissions":{"denied_roots":["/","/etc","/var","/run","/proc","/sys","/dev"],"allow_root_exception":false,"log_max_size_mb":10,"log_max_files":3,"container_user":"image_default","cpu_oversell_max":1.5,"memory_reserve_percent":80,"allow_privileged":false},
        "runtime":{"registry_mirrors":[],"raw_container_allowed":true,"live_restore":true,"log_driver":"json-file","restart_policy":"unless-stopped"},
        "downloads":{"enabled":false,"protocols":{"http":true,"https":true,"magnet":true,"bit_torrent":true,"dht":true,"pex":true,"private_torrent_no_dht":true},"max_active":5,"max_seeding":20,"max_global_connections":200,"max_conn_per_task":60,"global_download_limit_kib":0,"global_upload_limit_kib":0,"default_dataset_id":"","default_subpath":"","max_task_bytes":549755813888u64,"seed_ratio_limit":0,"seed_time_limit_minutes":0,"allowed_groups":["administrators","operators"],"compliance_notice":true,"completed_retention_days":30}
    })
}
pub async fn get_app_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let policy = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    Ok(Json(
        json!({"policy":policy,"defaults":default_app_policy()}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReq {
    #[serde(flatten)]
    pub policy: Value,
}
fn valid_hhmm(s: &str) -> bool {
    let Some((h, m)) = s.split_once(':') else {
        return false;
    };
    let (Ok(h), Ok(m)) = (h.parse::<u32>(), m.parse::<u32>()) else {
        return false;
    };
    h < 24 && m < 60
}
fn minutes(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    Some(h.parse::<u32>().ok()? * 60 + m.parse::<u32>().ok()?)
}
pub async fn put_app_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<PolicyReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let mut p = body.policy;
    if !p.is_object() {
        return Err(ApiError::field(t, "policy", "策略必须是 JSON 对象"));
    }
    let base = default_app_policy();
    for (k, v) in base.as_object().unwrap() {
        if p.get(k).is_none() {
            p[k] = v.clone();
        }
    }
    let ws = p["window_start"].as_str().unwrap_or("").to_string();
    let we = p["window_end"].as_str().unwrap_or("").to_string();
    let (ws, we) = (ws.as_str(), we.as_str());
    if !valid_hhmm(ws) || !valid_hhmm(we) {
        return Err(ApiError::field(t, "window_start", "维护窗口必须为 HH:MM"));
    }
    let (a, b) = (minutes(ws).unwrap_or(0), minutes(we).unwrap_or(0));
    let dur = (b + 1440 - a) % 1440;
    if !(60..=360).contains(&dur) {
        return Err(ApiError::field(
            t,
            "window_end",
            "维护窗口持续时间必须为 1–6 小时",
        ));
    }
    let retries = p["max_retries"].as_i64().unwrap_or(-1);
    if !(0..=5).contains(&retries) {
        return Err(ApiError::field(t, "max_retries", "重试次数允许 0–5"));
    }
    if p["auto_snapshot"].as_bool() == Some(true) {
        let pools: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM storage_pools WHERE status NOT IN ('faulted','unavailable')",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
        if pools == 0 {
            return Err(ApiError::field(
                t,
                "auto_snapshot",
                "启用自动快照前至少需要一个可用存储池",
            ));
        }
    }
    let perm = &mut p["permissions"];
    if !perm["cpu_oversell_max"].is_null() {
        let v = perm["cpu_oversell_max"].as_f64().unwrap_or(0.0);
        if !(1.0..=1.5).contains(&v) {
            return Err(ApiError::field(
                t,
                "permissions.cpu_oversell_max",
                "CPU 超卖系数允许 1.0–1.5",
            ));
        }
    }
    let mem = perm["memory_reserve_percent"].as_i64().unwrap_or(80);
    if !(10..=80).contains(&mem) {
        return Err(ApiError::field(
            t,
            "permissions.memory_reserve_percent",
            "内存可分配比例允许 10%–80%",
        ));
    }
    if let Some(mirrors) = p["runtime"]["registry_mirrors"].as_array() {
        if mirrors.len() > 3 {
            return Err(ApiError::field(
                t,
                "runtime.registry_mirrors",
                "镜像加速地址最多 3 个",
            ));
        }
        for m in mirrors {
            let s = m.as_str().unwrap_or("");
            let rest = s.strip_prefix("https://").unwrap_or("");
            if rest.is_empty()
                || s.len() > 256
                || rest.contains('@')
                || rest.contains(char::is_whitespace)
            {
                return Err(ApiError::field(
                    t,
                    "runtime.registry_mirrors",
                    "镜像加速地址必须是 HTTPS URL 且不超过 256 字符、不含用户信息",
                ));
            }
        }
    }
    if let Err(e) = validate_downloads_config(&state, &p["downloads"], t).await {
        return Err(e);
    }
    if p["runtime"]["registry_mirrors"].is_array() {
        let mirrors: Vec<String> = p["runtime"]["registry_mirrors"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        apply_docker_mirrors(&state, &mirrors, t).await?;
    }
    put_setting(&state.pool, "apps.global_policy", &p, &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"apps.policy.update","app_policy",None,json!({"auto_update_default":p["auto_update_default"],"window":[ws,we],"auto_snapshot":p["auto_snapshot"]})).await;
    Ok(Json(json!({"policy":p})))
}
async fn apply_docker_mirrors(state: &AppState, mirrors: &[String], t: &str) -> ApiResult<()> {
    let live_restore = get_setting(&state.pool, "apps.global_policy")
        .await
        .and_then(|p| p["runtime"]["live_restore"].as_bool())
        .unwrap_or(true);
    crate::nas_common::priv_configure_docker_mirrors(state, mirrors, live_restore, t).await?;
    Ok(())
}
async fn validate_downloads_config(state: &AppState, d: &Value, t: &str) -> Result<(), ApiError> {
    if !d.is_object() {
        return Err(ApiError::field(t, "downloads", "downloads 必须是对象"));
    }
    let ma = d["max_active"].as_i64().unwrap_or(5);
    if !(1..=30).contains(&ma) {
        return Err(ApiError::field(
            t,
            "downloads.max_active",
            "最大活动任务允许 1–30",
        ));
    }
    let ms = d["max_seeding"].as_i64().unwrap_or(20);
    if !(10..=200).contains(&ms) {
        return Err(ApiError::field(
            t,
            "downloads.max_seeding",
            "最大种子任务允许 10–200",
        ));
    }
    let gc = d["max_global_connections"].as_i64().unwrap_or(200);
    if !(50..=2000).contains(&gc) {
        return Err(ApiError::field(
            t,
            "downloads.max_global_connections",
            "全局连接数允许 50–2000",
        ));
    }
    let pt = d["max_conn_per_task"].as_i64().unwrap_or(60);
    if !(20..=200).contains(&pt) || pt > gc {
        return Err(ApiError::field(
            t,
            "downloads.max_conn_per_task",
            "单任务连接数允许 20–200 且不超过全局连接数",
        ));
    }
    for k in ["global_download_limit_kib", "global_upload_limit_kib"] {
        let v = d[k].as_i64().unwrap_or(0);
        if v != 0 && !(1..=1_000_000).contains(&v) {
            return Err(ApiError::field(
                t,
                &format!("downloads.{k}"),
                "限速允许 0（不限）或 1–1000000 KiB/s",
            ));
        }
    }
    let mt = d["max_task_bytes"]
        .as_u64()
        .unwrap_or(500 * 1024 * 1024 * 1024);
    if !(1024 * 1024 * 1024..=10 * 1024 * 1024 * 1024 * 1024).contains(&mt) {
        return Err(ApiError::field(
            t,
            "downloads.max_task_bytes",
            "单任务最大字节允许 1 GiB–10 TiB",
        ));
    }
    if let Some(ds) = d["default_dataset_id"].as_str().filter(|s| !s.is_empty()) {
        let row = sqlx::query("SELECT readonly FROM storage_datasets WHERE id=?")
            .bind(ds)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(t))?
            .ok_or_else(|| {
                ApiError::field(t, "downloads.default_dataset_id", "默认下载数据集不存在")
            })?;
        if row.try_get::<i64, _>("readonly").unwrap_or(0) != 0 {
            return Err(ApiError::field(
                t,
                "downloads.default_dataset_id",
                "默认下载数据集为只读",
            ));
        }
    }
    if let Some(gs) = d["allowed_groups"].as_array() {
        for g in gs {
            let name = g.as_str().unwrap_or("");
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE name=? OR id=?")
                .bind(name)
                .bind(name)
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
            if n == 0 {
                return Err(ApiError::field(
                    t,
                    "downloads.allowed_groups",
                    format!("用户组不存在：{name}"),
                ));
            }
        }
    }
    Ok(())
}
pub async fn list_app_governance(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows=sqlx::query("SELECT a.id,a.name,a.image,a.enabled,g.pinned_version,g.auto_update,g.permissions_json,g.runtime_json,g.upgrade_window_json,g.source_kind,g.updated_at AS gov_updated_at FROM apps a LEFT JOIN app_governance g ON g.app_id=a.id ORDER BY a.name").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    let items:Vec<Value>=rows.iter().map(|r| json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"image":row_str(r,"image"),"enabled":r.try_get::<i64,_>("enabled").unwrap_or(1)!=0,"pinned_version":row_opt_str(r,"pinned_version"),"auto_update":r.try_get::<Option<i64>,_>("auto_update").ok().flatten().map(|v| if v<0{Value::Null}else{json!(v!=0)}),"permissions":serde_json::from_str::<Value>(&row_str(r,"permissions_json")).unwrap_or(json!({})),"runtime":serde_json::from_str::<Value>(&row_str(r,"runtime_json")).unwrap_or(json!({})),"upgrade_window":serde_json::from_str::<Value>(&row_str(r,"upgrade_window_json")).unwrap_or(json!({})),"source_kind":if row_opt_str(r,"source_kind").is_some(){row_str(r,"source_kind")}else{"container".into()},"updated_at":row_opt_str(r,"gov_updated_at")})).collect();
    Ok(Json(
        json!({"items":items,"policy":get_setting(&state.pool,"apps.global_policy").await.unwrap_or_else(default_app_policy)}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovReq {
    #[serde(default)]
    pub pinned_version: Option<Value>,
    #[serde(default)]
    pub auto_update: Option<bool>,
    #[serde(default)]
    pub permissions: Option<Value>,
    #[serde(default)]
    pub runtime: Option<Value>,
    #[serde(default)]
    pub upgrade_window: Option<Value>,
    #[serde(default)]
    pub source_kind: Option<String>,
}
fn forbidden_dir(path: &str, allow_root: bool) -> bool {
    if path.is_empty() || !path.starts_with('/') || path.contains("..") || path.contains('\0') {
        return true;
    }
    if path.split('/').any(|p| p.starts_with(".linas-")) {
        return true;
    }
    let p = path.trim_end_matches('/');
    if ["", "/etc", "/var", "/run", "/proc", "/sys", "/dev"].contains(&p) {
        return true;
    }
    if p == "/" && !allow_root {
        return true;
    }
    false
}
pub async fn put_app_governance(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<GovReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let app =
        sqlx::query("SELECT id,name,image,ports_json,volumes_json,enabled FROM apps WHERE id=?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(t))?
            .ok_or_else(|| nf(t, "应用"))?;
    let policy = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    let active_upgrade: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM app_upgrade_jobs WHERE app_id=? AND state IN ('queued','running')",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if b.pinned_version.is_some() && active_upgrade > 0 {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::CONFLICT,
            "LINAS-APP-UPGRADING",
            "应用正在升级",
            "升级进行中不可固定新版本，请先取消升级",
        ));
    }
    let existing=sqlx::query("SELECT pinned_version,auto_update,permissions_json,runtime_json,upgrade_window_json,source_kind FROM app_governance WHERE app_id=?").bind(&id).fetch_optional(&state.pool).await.map_err(|_|internal(t))?;
    let mut pinned = existing
        .as_ref()
        .and_then(|r| row_opt_str(r, "pinned_version"))
        .unwrap_or_default();
    if let Some(pv) = &b.pinned_version {
        pinned = if pv.is_null() {
            String::new()
        } else {
            pv.as_str().unwrap_or("").to_string()
        };
        if pinned.len() > 128 {
            return Err(ApiError::field(t, "pinned_version", "固定版本格式无效"));
        }
    }
    let auto_update = match b.auto_update {
        Some(v) => {
            if v {
                1
            } else {
                0
            }
        }
        None => existing
            .as_ref()
            .map(|r| r.try_get::<i64, _>("auto_update").unwrap_or(-1))
            .unwrap_or(-1),
    };
    let mut perms: Value = existing
        .as_ref()
        .and_then(|r| serde_json::from_str(&row_str(r, "permissions_json")).ok())
        .unwrap_or(json!({}));
    if let Some(up) = b.permissions.clone() {
        if !up.is_object() {
            return Err(ApiError::field(t, "permissions", "permissions 必须是对象"));
        }
        let allow_root = policy["permissions"]["allow_root_exception"]
            .as_bool()
            .unwrap_or(false)
            && ctx.effective_role == crate::auth::Role::Owner;
        if let Some(dirs) = up["directories"].as_array() {
            if dirs.len() > 32 {
                return Err(ApiError::field(
                    t,
                    "permissions.directories",
                    "目录授权最多 32 项",
                ));
            }
            for d in dirs {
                let p = d["path"].as_str().unwrap_or("");
                if forbidden_dir(p, allow_root) {
                    return Err(ApiError::field(
                        t,
                        "permissions.directories",
                        format!("禁止授权宿主机敏感目录：{p}"),
                    ));
                }
                let ro = d["readonly"].as_bool().unwrap_or(false);
                let _ = ro;
                if !std::path::Path::new(p).is_dir() {
                    return Err(ApiError::field(
                        t,
                        "permissions.directories",
                        format!("目录不存在或未挂载：{p}"),
                    ));
                }
            }
        }
        if let Some(ports) = up["ports"].as_array() {
            if ports.len() > 8 {
                return Err(ApiError::field(t, "permissions.ports", "端口发布最多 8 项"));
            }
            let mut seen = std::collections::HashSet::new();
            for p in ports {
                let host = p["host"].as_u64().unwrap_or(0);
                let cont = p["container"].as_u64().unwrap_or(0);
                let proto = p["protocol"].as_str().unwrap_or("tcp");
                if !(1024..=65535).contains(&host)
                    || cont == 0
                    || cont > 65535
                    || !matches!(proto, "tcp" | "udp")
                {
                    return Err(ApiError::field(
                        t,
                        "permissions.ports",
                        "宿主端口必须为 1024–65535，协议 tcp/udp",
                    ));
                }
                if !seen.insert((host, proto.to_string())) {
                    return Err(ApiError::field(t, "permissions.ports", "端口重复"));
                }
                let conflict: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM apps WHERE id!=? AND ports_json LIKE ?",
                )
                .bind(&id)
                .bind(format!("%\"host\":{host}%"))
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
                if conflict > 0 {
                    return Err(ApiError::field(
                        t,
                        "permissions.ports",
                        format!("宿主端口 {host} 已被其他应用占用"),
                    ));
                }
            }
        }
        if up["host_network"].as_bool() == Some(true) {
            if ctx.effective_role != crate::auth::Role::Owner {
                return Err(owner_required(t));
            }
            if up["ports"].as_array().is_some_and(|a| !a.is_empty()) {
                return Err(ApiError::field(
                    t,
                    "permissions.ports",
                    "主机网络模式禁止同时发布端口",
                ));
            }
        }
        if up["privileged"].as_bool() == Some(true) {
            if ctx.effective_role != crate::auth::Role::Owner
                || policy["permissions"]["allow_privileged"].as_bool() != Some(true)
            {
                return Err(ApiError::field(
                    t,
                    "permissions.privileged",
                    "未允许特权应用，不能开启 privileged",
                ));
            }
        }
        if let Some(res) = up["resources"].as_object() {
            let mem = res.get("memory_mb").and_then(|v| v.as_i64()).unwrap_or(0);
            if mem < 0 || mem > 262144 {
                return Err(ApiError::field(
                    t,
                    "permissions.resources",
                    "内存限额超范围",
                ));
            }
            let cpu = res.get("cpu").and_then(|v| v.as_f64()).unwrap_or(0.0);
            if cpu < 0.0 || cpu > 64.0 {
                return Err(ApiError::field(
                    t,
                    "permissions.resources",
                    "CPU 限额超范围",
                ));
            }
        }
        if let Some(h) = up["ingress_host"].as_str() {
            if !h.is_empty() {
                let ok = !h.is_empty()
                    && h.len() <= 253
                    && h.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                    && !h.starts_with('-')
                    && !h.ends_with('-');
                if !ok {
                    return Err(ApiError::field(
                        t,
                        "permissions.ingress_host",
                        "入口主机名不合法",
                    ));
                }
                let conflict: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM proxy_rules WHERE hostname LIKE ?")
                        .bind(format!("%{h}%"))
                        .fetch_one(&state.pool)
                        .await
                        .unwrap_or(0);
                if conflict > 0 {
                    return Err(ApiError::field(
                        t,
                        "permissions.ingress_host",
                        "主机名已被反向代理规则占用",
                    ));
                }
            }
        }
        perms = up;
        // Reflect directory/port grants into app runtime definition.
        if let Some(dirs) = perms["directories"].as_array() {
            let mut vols = Vec::new();
            for (i, d) in dirs.iter().enumerate() {
                let p = d["path"].as_str().unwrap_or("");
                if p.is_empty() {
                    continue;
                }
                let mut v = json!({"source":p,"target":format!("/mnt/data-{}",i+1)});
                if d["readonly"].as_bool().unwrap_or(false) {
                    v["readonly"] = json!(true);
                }
                vols.push(v);
            }
            sqlx::query("UPDATE apps SET volumes_json=?, updated_at=? WHERE id=?")
                .bind(json!(vols).to_string())
                .bind(iso_now())
                .bind(&id)
                .execute(&state.pool)
                .await
                .map_err(|_| internal(t))?;
        }
        if let Some(ports) = perms["ports"].as_array() {
            sqlx::query("UPDATE apps SET ports_json=?, updated_at=? WHERE id=?")
                .bind(json!(ports).to_string())
                .bind(iso_now())
                .bind(&id)
                .execute(&state.pool)
                .await
                .map_err(|_| internal(t))?;
        }
    }
    let runtime: Value = b
        .runtime
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&row_str(r, "runtime_json")).ok())
        })
        .unwrap_or(json!({}));
    if !runtime.is_object() {
        return Err(ApiError::field(t, "runtime", "runtime 必须是对象"));
    }
    let window: Value = b
        .upgrade_window
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|r| serde_json::from_str(&row_str(r, "upgrade_window_json")).ok())
        })
        .unwrap_or(json!({}));
    if !window.is_null() {
        if let Some(s) = window["start"].as_str() {
            if !valid_hhmm(s) {
                return Err(ApiError::field(
                    t,
                    "upgrade_window.start",
                    "时间必须为 HH:MM",
                ));
            }
        }
        if let Some(e) = window["end"].as_str() {
            if !valid_hhmm(e) {
                return Err(ApiError::field(t, "upgrade_window.end", "时间必须为 HH:MM"));
            }
        }
    }
    let source_kind = b.source_kind.unwrap_or_else(|| {
        existing
            .as_ref()
            .and_then(|r| row_opt_str(r, "source_kind"))
            .unwrap_or_else(|| "container".into())
    });
    if !matches!(
        source_kind.as_str(),
        "container" | "compose" | "vm" | "native"
    ) {
        return Err(ApiError::field(t, "source_kind", "不支持的来源类型"));
    }
    let now = iso_now();
    sqlx::query("INSERT INTO app_governance (app_id,pinned_version,permissions_json,runtime_json,upgrade_window_json,auto_update,source_kind,updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(app_id) DO UPDATE SET pinned_version=excluded.pinned_version,permissions_json=excluded.permissions_json,runtime_json=excluded.runtime_json,upgrade_window_json=excluded.upgrade_window_json,auto_update=excluded.auto_update,source_kind=excluded.source_kind,updated_at=excluded.updated_at")
        .bind(&id).bind(if pinned.is_empty(){None::<String>}else{Some(pinned.clone())}).bind(perms.to_string()).bind(runtime.to_string()).bind(window.to_string()).bind(auto_update).bind(&source_kind).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(&state,&headers,&ctx,"apps.governance.update","app",Some(&id),json!({"pinned_version":if pinned.is_empty(){None}else{Some(&pinned)},"auto_update":auto_update,"permissions_changed":b.permissions.is_some()})).await;
    Ok(Json(
        json!({"app_id":id,"name":row_str(&app,"name"),"pinned_version":if pinned.is_empty(){None}else{Some(pinned)},"auto_update":auto_update,"permissions":perms,"runtime":runtime,"upgrade_window":window,"source_kind":source_kind,"rebuild_required":b.permissions.is_some()}),
    ))
}
pub async fn list_app_upgrades(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let apps=sqlx::query("SELECT a.id,a.name,a.image,g.pinned_version,g.auto_update FROM apps a LEFT JOIN app_governance g ON g.app_id=a.id").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    let mut items = Vec::new();
    for a in apps {
        let name = row_str(&a, "name");
        let image = row_str(&a, "image");
        let cat=sqlx::query("SELECT id,version,image,breaking,description FROM app_catalog WHERE quarantined=0 AND (name=? OR app_key=?) ORDER BY created_at DESC LIMIT 1").bind(&name).bind(&name).fetch_optional(&state.pool).await.map_err(|_|internal(t))?;
        if let Some(c) = cat {
            let new_image = row_str(&c, "image");
            if new_image.is_empty() || new_image == image {
                continue;
            }
            let breaking = row_opt_str(&c, "breaking")
                .map(|s| s == "1" || s == "true")
                .unwrap_or(false);
            let pinned = row_opt_str(&a, "pinned_version");
            let compatible = !new_image.is_empty();
            items.push(json!({"app_id":row_str(&a,"id"),"name":name,"current_image":image,"catalog_id":row_str(&c,"id"),"new_version":row_str(&c,"version"),"new_image":new_image,"breaking":breaking,"compatible":compatible,"pinned":pinned.is_some(),"description":row_str(&c,"description"),"auto_update":row_a(&a,"auto_update")}));
        }
    }
    Ok(Json(json!({"items":items,"checked_at":iso_now()})))
}
fn row_a(r: &sqlx::sqlite::SqliteRow, c: &str) -> Value {
    match r.try_get::<Option<i64>, _>(c) {
        Ok(Some(-1)) => Value::Null,
        Ok(Some(v)) => json!(v != 0),
        Ok(None) => Value::Null,
        Err(_) => Value::Null,
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchUpgradeReq {
    pub app_ids: Vec<String>,
    #[serde(default)]
    pub confirm_breaking: bool,
    #[serde(default)]
    pub confirm_app_name: Option<String>,
    #[serde(default)]
    pub take_snapshot: bool,
}
pub async fn batch_upgrade_apps(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<BatchUpgradeReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    if b.app_ids.is_empty() || b.app_ids.len() > 50 {
        return Err(ApiError::field(t, "app_ids", "请选择 1–50 个应用"));
    }
    let policy = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    let mut planned = Vec::new();
    let mut skipped = Vec::new();
    for id in &b.app_ids {
        let a=sqlx::query("SELECT a.id,a.name,a.image,g.pinned_version FROM apps a LEFT JOIN app_governance g ON g.app_id=a.id WHERE a.id=?").bind(id).fetch_optional(&state.pool).await.map_err(|_|internal(t))?.ok_or_else(||nf(t,"应用"))?;
        if row_opt_str(&a, "pinned_version").is_some() {
            skipped.push(json!({"app_id":id,"reason":"pinned_skip"}));
            continue;
        }
        let name = row_str(&a, "name");
        let cat=sqlx::query("SELECT version,image,breaking FROM app_catalog WHERE quarantined=0 AND (name=? OR app_key=?) ORDER BY created_at DESC LIMIT 1").bind(&name).bind(&name).fetch_optional(&state.pool).await.map_err(|_|internal(t))?.ok_or_else(||ApiError::field(t,"app_ids",format!("应用 {name} 没有可用更新")))?;
        let new_image = row_str(&cat, "image");
        let from_image = row_str(&a, "image");
        if new_image.is_empty() || new_image == from_image {
            skipped.push(json!({"app_id":id,"reason":"already_latest"}));
            continue;
        }
        let breaking = row_str(&cat, "breaking") == "1" || row_str(&cat, "breaking") == "true";
        if breaking {
            if !b.confirm_breaking || b.confirm_app_name.as_deref() != Some(name.as_str()) {
                return Err(ApiError::new(
                    t,
                    axum::http::StatusCode::CONFLICT,
                    "LINAS-APP-BREAKING",
                    "该升级为不兼容升级",
                    "需要确认已阅读变更说明并输入应用名：".to_string() + &name,
                ));
            }
        }
        let running:i64=sqlx::query_scalar("SELECT COUNT(*) FROM app_upgrade_jobs WHERE app_id=? AND state IN ('queued','running')").bind(id).fetch_one(&state.pool).await.unwrap_or(0);
        if running > 0 {
            return Err(ApiError::new(
                t,
                axum::http::StatusCode::CONFLICT,
                "LINAS-APP-UPGRADING",
                "应用已有进行中的升级",
                format!("{name} 正在升级"),
            ));
        }
        planned.push((
            id.clone(),
            name,
            from_image,
            new_image,
            row_str(&cat, "version"),
            breaking,
        ));
    }
    if planned.is_empty() {
        return Ok((
            axum::http::StatusCode::OK,
            Json(json!({"jobs":[],"skipped":skipped,"message":"没有可执行的升级"})),
        ));
    }
    let mut job_ids = Vec::new();
    for (id, name, from_img, new_img, version, breaking) in &planned {
        let jid = new_id();
        let now = iso_now();
        sqlx::query("INSERT INTO app_upgrade_jobs (id,app_id,from_version,to_version,state,blocking_reason,created_by,created_at) VALUES (?,?,?,?, 'queued', NULL, ?, ?)").bind(&jid).bind(id).bind(from_img).bind(format!("{version}|{new_img}")).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
        job_ids.push(json!({"job_id":jid,"app_id":id,"name":name,"breaking":breaking,"take_snapshot":b.take_snapshot||policy["auto_snapshot"].as_bool().unwrap_or(true)}));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.upgrades.batch",
        "app_upgrade_job",
        None,
        json!({"jobs":job_ids,"skipped":skipped}),
    )
    .await;
    let st = state.clone();
    tokio::spawn(async move {
        run_upgrade_queue(st).await;
    });
    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(json!({"jobs":job_ids,"skipped":skipped})),
    ))
}
async fn run_upgrade_queue(state: AppState) {
    loop {
        let row=match sqlx::query("SELECT id,app_id,to_version FROM app_upgrade_jobs WHERE state='queued' ORDER BY created_at LIMIT 1").fetch_optional(&state.pool).await{Ok(Some(r))=>r,_=>return};
        let jid = row_str(&row, "id");
        let app_id = row_str(&row, "app_id");
        let target = row_str(&row, "to_version");
        let Some((version, new_image)) = target.split_once('|') else {
            let _=sqlx::query("UPDATE app_upgrade_jobs SET state='failed',error='升级目标格式无效',completed_at=? WHERE id=?").bind(iso_now()).bind(&jid).execute(&state.pool).await;
            continue;
        };
        let _ = sqlx::query("UPDATE app_upgrade_jobs SET state='running' WHERE id=?")
            .bind(&jid)
            .execute(&state.pool)
            .await;
        let pull = priv_docker_exec(
        &state,
        &["pull".into(), new_image.to_string()],
        None,
        "app-upgrade",
    )
        .await;
        let ok = pull.as_ref().map(|o| o.ok).unwrap_or(false);
        if ok {
            let now = iso_now();
            let r = sqlx::query("UPDATE apps SET image=?, updated_at=? WHERE id=?")
                .bind(new_image)
                .bind(&now)
                .bind(&app_id)
                .execute(&state.pool)
                .await;
            if r.is_ok() {
                let _ = sqlx::query(
                    "UPDATE app_upgrade_jobs SET state='completed',completed_at=? WHERE id=?",
                )
                .bind(&now)
                .bind(&jid)
                .execute(&state.pool)
                .await;
            } else {
                let _=sqlx::query("UPDATE app_upgrade_jobs SET state='failed',error='写入应用镜像版本失败',completed_at=? WHERE id=?").bind(&now).bind(&jid).execute(&state.pool).await;
            }
        } else {
            let err = pull
                .err()
                .map(|e| e.detail)
                .unwrap_or_else(|| "拉取新镜像失败".into());
            let _ = sqlx::query(
                "UPDATE app_upgrade_jobs SET state='failed',error=?,completed_at=? WHERE id=?",
            )
            .bind(err.chars().take(500).collect::<String>())
            .bind(iso_now())
            .bind(&jid)
            .execute(&state.pool)
            .await;
        }
    }
}
pub async fn list_upgrade_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows=sqlx::query("SELECT j.id,j.app_id,a.name AS app_name,j.from_version,j.to_version,j.state,j.blocking_reason,j.scheduled_at,j.created_by,j.created_at,j.completed_at,j.error FROM app_upgrade_jobs j LEFT JOIN apps a ON a.id=j.app_id ORDER BY j.created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r|json!({"id":row_str(r,"id"),"app_id":row_str(r,"app_id"),"app_name":row_opt_str(r,"app_name"),"from_version":row_str(r,"from_version"),"to_version":row_str(r,"to_version"),"state":row_str(r,"state"),"blocking_reason":row_opt_str(r,"blocking_reason"),"scheduled_at":row_opt_str(r,"scheduled_at"),"created_by":row_str(r,"created_by"),"created_at":row_str(r,"created_at"),"completed_at":row_opt_str(r,"completed_at"),"error":row_opt_str(r,"error")})).collect::<Vec<_>>()}),
    ))
}
pub async fn cancel_upgrade_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let res=sqlx::query("UPDATE app_upgrade_jobs SET state='cancelled',completed_at=?,error='用户取消' WHERE id=? AND state IN ('queued','blocked')").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_|internal(t))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::CONFLICT,
            "LINAS-APP-UPGRADE-STATE",
            "任务不可取消",
            "仅排队中的升级可以取消",
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.upgrade.cancel",
        "app_upgrade_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"state":"cancelled"})))
}

// ---------- A-53 container runtime governance ----------
pub async fn runtime_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let info = priv_docker_exec(
        &state,
        &[
            "info".into(),
            "--format".into(),
            "{{.ServerVersion}}".into(),
        ],
        None,
        t,
    )
    .await;
    let cfg = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    let containers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let images = priv_docker_exec(
        &state,
        &["images".into(), "-q".into()],
        None,
        t,
    )
        .await
        .map(|o| o.stdout.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);
    Ok(Json(
        json!({"available":info.as_ref().map(|o|o.ok).unwrap_or(false),"version":info.as_ref().ok().map(|o|o.stdout.trim().to_string()),"app_containers":containers,"image_count":images,"runtime":cfg["runtime"],"raw_container_allowed":cfg["runtime"]["raw_container_allowed"].as_bool().unwrap_or(true),"policy":cfg["permissions"]}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCfgReq {
    pub registry_mirrors: Vec<String>,
    pub raw_container_allowed: bool,
    pub live_restore: bool,
}
pub async fn put_runtime_config(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<RuntimeCfgReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    if b.registry_mirrors.len() > 3 {
        return Err(ApiError::field(
            t,
            "registry_mirrors",
            "最多 3 个镜像加速地址",
        ));
    }
    for m in &b.registry_mirrors {
        let rest = m.strip_prefix("https://").unwrap_or("");
        if rest.is_empty() || m.len() > 256 || rest.contains('@') || m.contains(char::is_whitespace)
        {
            return Err(ApiError::field(
                t,
                "registry_mirrors",
                "镜像加速地址必须是 HTTPS URL",
            ));
        }
    }
    let mut p = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    p["runtime"]["registry_mirrors"] = json!(b.registry_mirrors);
    p["runtime"]["raw_container_allowed"] = json!(b.raw_container_allowed);
    p["runtime"]["live_restore"] = json!(b.live_restore);
    apply_docker_mirrors(&state, &b.registry_mirrors, t).await?;
    put_setting(&state.pool, "apps.global_policy", &p, &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    audit_action(&state,&headers,&ctx,"apps.runtime.configure","container_runtime",None,json!({"mirrors":b.registry_mirrors.len(),"raw_container_allowed":b.raw_container_allowed,"live_restore":b.live_restore})).await;
    Ok(Json(
        json!({"runtime":p["runtime"],"restart_required":true}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmReq {
    pub confirm: String,
}
pub async fn restart_runtime(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    if b.confirm != "RESTART DOCKER" {
        return Err(ApiError::field(t, "confirm", "请输入 RESTART DOCKER 确认"));
    }
    let busy: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM app_upgrade_jobs WHERE state='running'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if busy > 0 {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::CONFLICT,
            "LINAS-DOCKER-BUSY",
            "有升级任务运行中",
            "请等待应用升级结束后再重启运行时",
        ));
    }
    let out = priv_exec(
        &state,
        "systemctl",
        &["restart".into(), "docker".into()],
        None,
        t,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "重启容器运行时", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.runtime.restart",
        "container_runtime",
        None,
        json!({}),
    )
    .await;
    Ok(Json(json!({"restarted":true})))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupReq {
    #[serde(default)]
    pub targets: Vec<String>,
    pub confirm: String,
}
pub async fn runtime_cleanup(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<CleanupReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    if b.confirm != "CLEANUP" {
        return Err(ApiError::field(t, "confirm", "请输入 CLEANUP 确认"));
    }
    if b.targets.is_empty() {
        return Err(ApiError::field(t, "targets", "请选择清理项目"));
    }
    let mut results = serde_json::Map::new();
    for target in &b.targets {
        let args: Vec<&str> = match target.as_str() {
            "stopped_containers" => vec!["container", "prune", "-f"],
            "dangling_images" => vec!["image", "prune", "-f"],
            "build_cache" => vec!["builder", "prune", "-f"],
            "networks" => vec!["network", "prune", "-f"],
            _ => {
                return Err(ApiError::field(
                    t,
                    "targets",
                    format!("不支持的清理项：{target}"),
                ));
            }
        };
        let out = priv_docker_exec(
        &state,
        &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        None,
        t,
    )
        .await?;
        results.insert(target.clone(),json!({"ok":out.ok,"output":out.stdout.lines().last().unwrap_or("").to_string(),"error":if out.ok{None}else{Some(out.stderr.trim().to_string())}}));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.runtime.cleanup",
        "container_runtime",
        None,
        json!({"targets":b.targets}),
    )
    .await;
    Ok(Json(json!({"results":results})))
}
pub async fn runtime_events(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let out = priv_docker_exec(
        &state,
        &[
            "events".into(),
            "--since".into(),
            "1h".into(),
            "--until".into(),
            "0s".into(),
            "--format".into(),
            "{{json .}}".into(),
        ],
        None,
        t,
    )
    .await;
    match out {
        Ok(o) if o.ok => {
            let items:Vec<Value>=o.stdout.lines().rev().take(200).filter_map(|l|serde_json::from_str::<Value>(l).ok()).map(|v|json!({"type":v["Type"],"action":v["Action"],"actor":v["Actor"]["Attributes"]["name"],"time":v["timeNano"]})).collect();
            Ok(Json(json!({"items":items})))
        }
        Ok(o) => Ok(Json(json!({"items":[],"error":o.stderr.trim()}))),
        Err(e) => Err(e),
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawContainerReq {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub ports: Vec<Value>,
}
pub async fn create_raw_container(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<RawContainerReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let policy = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    if policy["runtime"]["raw_container_allowed"].as_bool() != Some(true) {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::FORBIDDEN,
            "LINAS-RAW-DISABLED",
            "原始容器创建已禁用",
            "管理员已在运行时策略中禁止创建原始容器",
        ));
    }
    if !valid_name(&b.name, 64) || b.name.starts_with('-') {
        return Err(ApiError::field(t, "name", "容器名称不合法"));
    }
    if !valid_name(
        &b.image.replace([':', '/', '.', '@', '-', '_', '+'], ""),
        256,
    ) || b.image.is_empty()
    {
        return Err(ApiError::field(t, "image", "镜像引用不合法"));
    }
    let name = format!("raw-{}", b.name);
    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "--name".to_string(),
        name.clone(),
        "--restart".to_string(),
        "unless-stopped".to_string(),
        "--label".to_string(),
        "io.linas.raw=true".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--security-opt".to_string(),
        "no-new-privileges:true".to_string(),
    ];
    for p in &b.ports {
        let host = p["host"].as_u64().unwrap_or(0);
        let cont = p["container"].as_u64().unwrap_or(0);
        let proto = p["protocol"].as_str().unwrap_or("tcp");
        if !(1024..=65535).contains(&host) || cont == 0 || !matches!(proto, "tcp" | "udp") {
            return Err(ApiError::field(t, "ports", "端口映射不合法"));
        }
        args.push("-p".into());
        args.push(format!("{host}:{cont}/{proto}"));
    }
    for (k, v) in &b.env {
        if !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || k.len() > 128
            || v.len() > 4096
        {
            return Err(ApiError::field(t, "env", "环境变量不合法"));
        }
        args.push("-e".into());
        args.push(format!("{k}={v}"));
    }
    args.push(b.image.clone());
    args.extend(b.command.iter().cloned());
    let out = priv_docker_exec(
        &state,
        &args,
        None,
        t,
    ).await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "创建原始容器", &out));
    }
    let id = out.stdout.trim().to_string();
    let now = iso_now();
    audit_action(
        &state,
        &headers,
        &ctx,
        "containers.raw.create",
        "raw_container",
        Some(&name),
        json!({"image":b.image,"id":id}),
    )
    .await;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(json!({"name":name,"id":id,"image":b.image,"created_at":now})),
    ))
}
pub async fn list_raw_containers(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let out = priv_docker_exec(
        &state,
        &[
            "ps".into(),
            "-a".into(),
            "--format".into(),
            "{{json .}}".into(),
        ],
        None,
        t,
    )
    .await?;
    let mut items = Vec::new();
    if out.ok {
        for line in out.stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let name = v["Names"].as_str().unwrap_or("");
            if !name.starts_with("raw-") && !name.starts_with("linas-app-") {
                continue;
            }
            items.push(json!({"id":v["ID"],"name":name,"image":v["Image"],"state":v["State"],"status":v["Status"],"raw":name.starts_with("raw-"),"created_at":v["CreatedAt"]}));
        }
    }
    Ok(Json(json!({"items":items})))
}

// ---------- A-57 downloads governance ----------
pub async fn get_downloads_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let policy = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    let active = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "aria2-linas".into()],
        None,
        t,
    )
    .await
    .ok()
    .map(|o| o.stdout.trim() == "active")
    .unwrap_or(false);
    Ok(Json(
        json!({"downloads":policy["downloads"],"engine_active":active}),
    ))
}
pub async fn put_downloads_policy(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<Value>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    validate_downloads_config(&state, &b, t).await?;
    let mut p = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    p["downloads"] = b.clone();
    put_setting(&state.pool, "apps.global_policy", &p, &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    let d = &b;
    let mut global = json!({"max-concurrent-downloads":d["max_active"].as_i64().unwrap_or(5),"max-overall-download-limit":format!("{}K",d["global_download_limit_kib"].as_i64().unwrap_or(0)),"max-overall-upload-limit":format!("{}K",d["global_upload_limit_kib"].as_i64().unwrap_or(0)),"bt-max-peers":d["max_conn_per_task"].as_i64().unwrap_or(60)});
    if let Some(ds) = d["default_dataset_id"].as_str().filter(|s| !s.is_empty()) {
        if let Ok(Some(mount)) =
            sqlx::query_scalar::<_, String>("SELECT mount_path FROM storage_datasets WHERE id=?")
                .bind(ds)
                .fetch_optional(&state.pool)
                .await
        {
            let sub = d["default_subpath"].as_str().unwrap_or("");
            let dir = if sub.is_empty() {
                mount
            } else {
                format!("{}/{}", mount.trim_end_matches('/'), sub.trim_matches('/'))
            };
            global["dir"] = json!(dir);
        }
    }
    let _ = crate::apps::aria2_change_global_option(&state, global, t).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "downloads.policy.update",
        "download_policy",
        None,
        json!({"enabled":b["enabled"],"max_active":b["max_active"]}),
    )
    .await;
    Ok(Json(json!({"downloads":b})))
}
pub async fn downloads_service_action(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let action = if b.confirm == "start" {
        "start"
    } else if b.confirm == "stop" {
        "stop"
    } else {
        return Err(ApiError::field(t, "confirm", "confirm 允许 start 或 stop"));
    };
    let mut p = get_setting(&state.pool, "apps.global_policy")
        .await
        .unwrap_or_else(default_app_policy);
    if action == "start" {
        let ds = p["downloads"]["default_dataset_id"].as_str().unwrap_or("");
        if ds.is_empty() {
            return Err(ApiError::field(
                t,
                "downloads.default_dataset_id",
                "启动前必须设置默认下载目录",
            ));
        }
        let row = sqlx::query("SELECT readonly FROM storage_datasets WHERE id=?")
            .bind(ds)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(t))?
            .ok_or_else(|| {
                ApiError::field(t, "downloads.default_dataset_id", "默认下载数据集不存在")
            })?;
        if row.try_get::<i64, _>("readonly").unwrap_or(0) != 0 {
            return Err(ApiError::field(
                t,
                "downloads.default_dataset_id",
                "默认下载数据集为只读",
            ));
        }
        p["downloads"]["enabled"] = json!(true);
        let out = priv_exec(
            &state,
            "systemctl",
            &[
                "enable".into(),
                "--now".into(),
                "aria2-linas.service".into(),
            ],
            None,
            t,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(t, "启动下载服务", &out));
        }
    } else {
        p["downloads"]["enabled"] = json!(false);
        let out = priv_exec(
            &state,
            "systemctl",
            &["stop".into(), "aria2-linas.service".into()],
            None,
            t,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(t, "停止下载服务", &out));
        }
    }
    put_setting(&state.pool, "apps.global_policy", &p, &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        &format!("downloads.service.{action}"),
        "download_service",
        None,
        json!({}),
    )
    .await;
    Ok(Json(json!({"enabled":action=="start"})))
}

// ---------- F-42 AI models and index pause ----------
pub async fn list_models(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows=sqlx::query("SELECT id,name,version,task,format,path,size_bytes,sha256,status,enabled,created_by,created_at,updated_at FROM model_packages ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    let active = get_setting(&state.pool, "ai.active_model")
        .await
        .and_then(|v| v.as_str().map(str::to_string));
    let paused = get_setting(&state.pool, "ai.index_paused")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(Json(
        json!({"items":rows.iter().map(|r|json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"version":row_str(r,"version"),"task":row_str(r,"task"),"format":row_str(r,"format"),"path":row_str(r,"path"),"size_bytes":r.try_get::<i64,_>("size_bytes").unwrap_or(0),"sha256":row_str(r,"sha256"),"status":row_str(r,"status"),"enabled":r.try_get::<i64,_>("enabled").unwrap_or(1)!=0,"active":active.as_deref()==Some(row_str(r,"id").as_str()),"created_at":row_str(r,"created_at"),"updated_at":row_str(r,"updated_at")})).collect::<Vec<_>>(),"active_model_id":active,"index_paused":paused}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelReq {
    pub name: String,
    #[serde(default = "v1")]
    pub version: String,
    #[serde(default = "generic")]
    pub task: String,
    #[serde(default = "gguf")]
    pub format: String,
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
}
fn v1() -> String {
    "1.0.0".into()
}
pub async fn register_model(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<ModelReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    if b.name.trim().is_empty() || b.name.chars().count() > 64 {
        return Err(ApiError::field(t, "name", "模型名称长度必须为 1–64"));
    }
    if !matches!(
        b.task.as_str(),
        "generic" | "vision" | "ocr" | "embedding" | "llm" | "speech"
    ) {
        return Err(ApiError::field(t, "task", "不支持的模型任务类型"));
    }
    if !matches!(
        b.format.as_str(),
        "gguf" | "onnx" | "safetensors" | "pytorch" | "openvino"
    ) {
        return Err(ApiError::field(t, "format", "不支持的模型格式"));
    }
    if !b.path.starts_with("/system-data/models/") || b.path.contains("..") || b.path.contains('\0')
    {
        return Err(ApiError::field(
            t,
            "path",
            "模型文件必须位于 /system-data/models/ 下",
        ));
    }
    let meta = tokio::fs::metadata(&b.path)
        .await
        .map_err(|_| ApiError::field(t, "path", "模型文件不存在"))?;
    if !meta.is_file() {
        return Err(ApiError::field(t, "path", "模型路径不是文件"));
    }
    let bytes = tokio::fs::read(&b.path).await.map_err(|_| internal(t))?;
    let sha = sha_hex(&bytes);
    if let Some(expect) = &b.sha256 {
        if !expect.is_empty() && !expect.eq_ignore_ascii_case(&sha) {
            return Err(ApiError::new(
                t,
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-MODEL-HASH",
                "模型文件校验失败",
                "SHA-256 与预期不一致",
            ));
        }
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO model_packages (id,name,version,task,format,path,size_bytes,sha256,status,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,'ready',1,?,?,?)").bind(&id).bind(b.name.trim()).bind(&b.version).bind(&b.task).bind(&b.format).bind(&b.path).bind(bytes.len() as i64).bind(&sha).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.model.register",
        "model_package",
        Some(&id),
        json!({"name":b.name,"sha256":sha,"size_bytes":bytes.len()}),
    )
    .await;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(
            json!({"id":id,"name":b.name,"version":b.version,"task":b.task,"format":b.format,"path":b.path,"size_bytes":bytes.len(),"sha256":sha,"status":"ready"}),
        ),
    ))
}
pub async fn select_model(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let r = sqlx::query("SELECT path,sha256,status FROM model_packages WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "模型包"))?;
    let bytes = tokio::fs::read(row_str(&r, "path")).await.map_err(|_| {
        ApiError::new(
            t,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-MODEL-MISSING",
            "模型文件缺失",
            "注册的模型文件不存在",
        )
    })?;
    if sha_hex(&bytes) != row_str(&r, "sha256") {
        let _ = sqlx::query("UPDATE model_packages SET status='error',updated_at=? WHERE id=?")
            .bind(iso_now())
            .bind(&id)
            .execute(&state.pool)
            .await;
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-MODEL-HASH",
            "模型文件校验失败",
            "模型文件已被修改或损坏，拒绝加载",
        ));
    }
    put_setting(&state.pool, "ai.active_model", &json!(id), &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    sqlx::query("UPDATE model_packages SET status='ready',enabled=1,updated_at=? WHERE id=?")
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.model.select",
        "model_package",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"active_model_id":id})))
}
pub async fn delete_model(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let res = sqlx::query("DELETE FROM model_packages WHERE id=?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(nf(t, "模型包"));
    }
    if get_setting(&state.pool, "ai.active_model")
        .await
        .and_then(|v| v.as_str().map(str::to_string))
        .as_deref()
        == Some(id.as_str())
    {
        put_setting(&state.pool, "ai.active_model", &Value::Null, &ctx.user.id)
            .await
            .map_err(|_| internal(t))?;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.model.delete",
        "model_package",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"deleted":true})))
}
pub async fn ai_index_state(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let paused = get_setting(&state.pool, "ai.index_paused")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let active = get_setting(&state.pool, "ai.active_model").await;
    let indexed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM media_photos WHERE indexed_at IS NOT NULL AND indexed_at != ''",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM media_photos")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    // Photos/DLNA-independent media apps have their own app.db; merge its photo index counters so the governance page reflects both control-plane and app scans.
    let app_db = state
        .config
        .data_dir
        .join("apps")
        .join("photos")
        .join("app.db");
    let (mut app_total, mut app_indexed) = (0i64, 0i64);
    let mut app_available = false;
    if app_db.is_file() {
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&app_db)
            .read_only(true)
            .busy_timeout(Duration::from_secs(1));
        if let Ok(app_pool) = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
        {
            app_available = true;
            app_total =
                sqlx::query_scalar("SELECT COUNT(*) FROM media_photos WHERE media_type='photo'")
                    .fetch_one(&app_pool)
                    .await
                    .unwrap_or(0);
            app_indexed=sqlx::query_scalar("SELECT COUNT(*) FROM media_photos WHERE media_type='photo' AND indexed_at IS NOT NULL AND indexed_at != ''").fetch_one(&app_pool).await.unwrap_or(0);
        }
    }
    let sum_total = total + app_total;
    let sum_indexed = indexed + app_indexed;
    Ok(Json(
        json!({"paused":paused,"active_model_id":active,"indexed":sum_indexed,"total":sum_total,"pending":(sum_total-sum_indexed).max(0),"host":{"indexed":indexed,"total":total,"pending":(total-indexed).max(0)},"photos_app":{"available":app_available,"indexed":app_indexed,"total":app_total,"pending":(app_total-app_indexed).max(0)}}),
    ))
}
pub async fn set_ai_index_pause(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<ConfirmReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let paused = if b.confirm == "pause" {
        true
    } else if b.confirm == "resume" {
        false
    } else {
        return Err(ApiError::field(
            t,
            "confirm",
            "confirm 允许 pause 或 resume",
        ));
    };
    put_setting(&state.pool, "ai.index_paused", &json!(paused), &ctx.user.id)
        .await
        .map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        if paused {
            "media.ai.index.pause"
        } else {
            "media.ai.index.resume"
        },
        "ai_index",
        None,
        json!({"paused":paused}),
    )
    .await;
    Ok(Json(json!({"paused":paused})))
}

// ---------- F-45 subtitles ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtitleReq {
    pub media_path: String,
    pub content: String,
    #[serde(default = "zh")]
    pub language: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub format: String,
}
pub fn srt_to_vtt(s: &str) -> String {
    let mut out = String::from("WEBVTT\n\n");
    for line in s.lines() {
        if line.contains("-->") {
            out.push_str(&line.replace(',', "."));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}
fn subtitle_to_vtt(t: &str, format: &str, content: &str) -> ApiResult<String> {
    if content.len() > 5 * 1024 * 1024 {
        return Err(ApiError::field(t, "content", "字幕文件超过 5 MiB"));
    }
    if content.contains('\0') {
        return Err(ApiError::field(t, "content", "字幕包含非法控制字符"));
    }
    match format {
        "vtt" => Ok(content.to_string()),
        "srt" => Ok(srt_to_vtt(content)),
        "ass" | "ssa" => Err(ApiError::new(
            t,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SUBTITLE-FORMAT",
            "ASS/SSA 需要转码烧录",
            "文本字幕接口仅支持 SRT/VTT",
        )),
        _ => Err(ApiError::field(
            t,
            "format",
            "字幕格式仅支持 srt、vtt、ass、ssa",
        )),
    }
}
/// Media paths must be absolute, free of control characters/traversal, and located
/// inside a dataset the caller may read. Owner/Admin bypass the ACL check.
async fn authorize_media_path(
    state: &AppState,
    ctx: &crate::auth::AuthContext,
    mp: &str,
    t: &str,
) -> ApiResult<()> {
    if mp.is_empty()
        || mp.len() > 1024
        || !mp.starts_with('/')
        || mp.contains("..")
        || mp.chars().any(|c| c.is_control())
    {
        return Err(ApiError::field(t, "media_path", "媒体路径不合法"));
    }
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    if privileged {
        return Ok(());
    }
    let rows = sqlx::query("SELECT id, mount_path FROM storage_datasets")
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    for row in rows {
        let id = row_str(&row, "id");
        let root = row_str(&row, "mount_path")
            .trim_end_matches('/')
            .to_string();
        if root.is_empty() {
            continue;
        }
        if mp == root || mp.starts_with(&format!("{root}/")) {
            let rel = mp.strip_prefix(&root).unwrap_or("").trim_start_matches('/');
            crate::files::require_dataset_access(state, ctx, &id, rel, false, t).await?;
            return Ok(());
        }
    }
    Err(ApiError::forbidden(
        t,
        "LINAS-AUTHZ-001",
        "没有该媒体路径所在数据集的访问权限",
    ))
}

pub async fn list_subtitles(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    let own_only = if privileged { 0 } else { 1 };
    let rows = if let Some(mp) = q.get("media_path").filter(|s| !s.is_empty()) {
        authorize_media_path(&state, &ctx, mp, t).await?;
        sqlx::query("SELECT id,media_path,language,label,format,created_by,created_at,updated_at FROM media_subtitles WHERE media_path=? AND (?=0 OR created_by=?) ORDER BY created_at DESC").bind(mp).bind(own_only).bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_|internal(t))?
    } else {
        sqlx::query("SELECT id,media_path,language,label,format,created_by,created_at,updated_at FROM media_subtitles WHERE (?=0 OR created_by=?) ORDER BY created_at DESC LIMIT 200").bind(own_only).bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_|internal(t))?
    };
    Ok(Json(
        json!({"items":rows.iter().map(|r|json!({"id":row_str(r,"id"),"media_path":row_str(r,"media_path"),"language":row_str(r,"language"),"label":row_str(r,"label"),"format":row_str(r,"format"),"created_by":row_str(r,"created_by"),"created_at":row_str(r,"created_at"),"updated_at":row_str(r,"updated_at")})).collect::<Vec<_>>()}),
    ))
}
pub async fn upload_subtitle(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<SubtitleReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    upload_subtitle_inner(&state, &headers, &ctx, b, t).await
}
async fn upload_subtitle_inner(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &crate::auth::AuthContext,
    b: SubtitleReq,
    t: &str,
) -> ApiResult<(StatusCode, Json<Value>)> {
    require_cap(ctx, t, "media.use")?;
    authorize_media_path(state, ctx, &b.media_path, t).await?;
    if b.language.is_empty()
        || b.language.len() > 16
        || !b
            .language
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::field(t, "language", "语言代码不合法"));
    }
    if b.label.chars().count() > 64 {
        return Err(ApiError::field(t, "label", "字幕标签过长"));
    }
    let format = if b.format.is_empty() {
        "vtt".to_string()
    } else {
        b.format.to_ascii_lowercase()
    };
    let vtt = subtitle_to_vtt(t, &format, &b.content)?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO media_subtitles (id,media_path,language,label,content,format,created_by,created_at,updated_at) VALUES (?,?,?,?,?, 'vtt', ?,?,?)").bind(&id).bind(&b.media_path).bind(&b.language).bind(&b.label).bind(&vtt).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        state,
        headers,
        ctx,
        "media.subtitle.upload",
        "media_subtitle",
        Some(&id),
        json!({"media_path":b.media_path,"format":format,"vtt_bytes":vtt.len()}),
    )
    .await;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(
            json!({"id":id,"media_path":b.media_path,"language":b.language,"label":b.label,"format":"vtt","created_at":now}),
        ),
    ))
}
async fn photo_media_path(state: &AppState, id: &str, t: &str) -> ApiResult<String> {
    sqlx::query_scalar::<_, String>("SELECT path FROM media_photos WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "媒体文件"))
}
pub async fn list_photo_subtitles(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let mp = photo_media_path(&state, &id, t).await?;
    authorize_media_path(&state, &ctx, &mp, t).await?;
    let rows=sqlx::query("SELECT id,media_path,language,label,format,created_by,created_at,updated_at FROM media_subtitles WHERE media_path=? ORDER BY created_at DESC").bind(&mp).fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    let uploaded:Vec<Value>=rows.iter().map(|r|json!({"id":row_str(r,"id"),"language":row_str(r,"language"),"label":row_str(r,"label"),"format":row_str(r,"format"),"default":false,"bitmap":false,"burn":false})).collect();
    Ok(Json(
        json!({"embedded":[],"sidecar":[],"uploaded":uploaded}),
    ))
}
pub async fn upload_photo_subtitle(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<SubtitleReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let mp = photo_media_path(&state, &id, t).await?;
    let mut req_body = b;
    req_body.media_path = mp;
    upload_subtitle_inner(&state, &headers, &ctx, req_body, t).await
}
pub async fn photo_subtitle_vtt(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath((id, sid)): AxPath<(String, String)>,
) -> ApiResult<Response> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let mp = photo_media_path(&state, &id, t).await?;
    authorize_media_path(&state, &ctx, &mp, t).await?;
    let r = sqlx::query(
        "SELECT content,created_by,media_path FROM media_subtitles WHERE id=? AND media_path=?",
    )
    .bind(&sid)
    .bind(&mp)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(t))?
    .ok_or_else(|| nf(t, "字幕"))?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) && row_str(&r, "created_by") != ctx.user.id
    {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "没有访问该字幕的权限",
        ));
    }
    Ok(Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/vtt; charset=utf-8")
        .body(Body::from(row_str(&r, "content")))
        .unwrap())
}
pub async fn get_subtitle_vtt(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let r = sqlx::query("SELECT content, media_path, created_by FROM media_subtitles WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "字幕"))?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    ) && row_str(&r, "created_by") != ctx.user.id
    {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "没有访问该字幕的权限",
        ));
    }
    authorize_media_path(&state, &ctx, &row_str(&r, "media_path"), t).await?;
    Ok(Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/vtt; charset=utf-8")
        .body(Body::from(row_str(&r, "content")))
        .unwrap())
}
pub async fn delete_subtitle(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let row = sqlx::query("SELECT created_by FROM media_subtitles WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "字幕"))?;
    if row_str(&row, "created_by") != ctx.user.id && ctx.effective_role == crate::auth::Role::User {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "只能删除自己上传的字幕",
        ));
    }
    sqlx::query("DELETE FROM media_subtitles WHERE id=?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.subtitle.delete",
        "media_subtitle",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"deleted":true})))
}

// ---------- F-47 lyrics ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LyricsReq {
    pub media_path: String,
    pub content: String,
    #[serde(default = "zh")]
    pub language: String,
}
pub fn parse_lrc(content: &str) -> Vec<Value> {
    let mut lines = Vec::new();
    for raw in content.lines() {
        let mut rest = raw.trim();
        let mut times = Vec::new();
        while rest.starts_with('[') {
            if let Some(end) = rest.find(']') {
                let inner = &rest[1..end];
                let parts: Vec<&str> = inner.split(':').collect();
                if parts.len() >= 2 {
                    let m = parts[0].parse::<u32>();
                    let s = parts[1].parse::<f64>();
                    if let (Ok(m), Ok(s)) = (m, s) {
                        times.push(m as f64 * 60.0 + s);
                        rest = &rest[end + 1..];
                        continue;
                    }
                }
            }
            break;
        }
        if times.is_empty() {
            if !rest.trim().is_empty() {
                lines.push(json!({"time":Value::Null,"text":raw}));
            }
        } else {
            let text = rest.trim().to_string();
            for t in times {
                lines.push(json!({"time":t,"text":text}));
            }
        }
    }
    lines
}
pub async fn get_lyrics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let mp = q
        .get("media_path")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::field(t, "media_path", "缺少 media_path"))?;
    authorize_media_path(&state, &ctx, mp, t).await?;
    let r = sqlx::query(
        "SELECT language,content,synced,updated_by,updated_at FROM media_lyrics WHERE media_path=?",
    )
    .bind(mp)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(t))?;
    let (language, content, synced, source) = if let Some(r) = r {
        (
            row_str(&r, "language"),
            row_str(&r, "content"),
            r.try_get::<i64, _>("synced").unwrap_or(1) != 0,
            "database".to_string(),
        )
    } else {
        let side = std::path::Path::new(mp).with_extension("lrc");
        match tokio::fs::read_to_string(&side).await {
            Ok(s) if s.len() <= 1024 * 1024 => {
                let trimmed = s.trim().to_string();
                (
                    "zh".to_string(),
                    trimmed.clone(),
                    true,
                    "sidecar".to_string(),
                )
            }
            _ => ("zh".to_string(), String::new(), true, "none".to_string()),
        }
    };
    Ok(Json(
        json!({"media_path":mp,"language":language,"content":content,"synced":synced,"lines":parse_lrc(&content),"source":source}),
    ))
}
pub async fn put_lyrics(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<LyricsReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    authorize_media_path(&state, &ctx, &b.media_path, t).await?;
    if b.content.len() > 1024 * 1024 {
        return Err(ApiError::field(t, "content", "歌词超过 1 MiB"));
    }
    if b.content.contains('\0') {
        return Err(ApiError::field(t, "content", "歌词包含非法字符"));
    }
    let synced = b
        .content
        .lines()
        .any(|l| l.trim_start().starts_with('[') && l.contains(':'));
    let now = iso_now();
    sqlx::query("INSERT INTO media_lyrics (media_path,language,content,synced,updated_by,updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(media_path) DO UPDATE SET language=excluded.language,content=excluded.content,synced=excluded.synced,updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(&b.media_path).bind(&b.language).bind(&b.content).bind(if synced{1}else{0}).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.lyrics.save",
        "media_lyrics",
        Some(&b.media_path),
        json!({"synced":synced,"bytes":b.content.len()}),
    )
    .await;
    Ok(Json(
        json!({"media_path":b.media_path,"language":b.language,"synced":synced,"lines":parse_lrc(&b.content),"updated_at":now}),
    ))
}

// ---------- F-48 DLNA renderer discovery & casting ----------
fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let a = body.find(&open)? + open.len();
    let b = body[a..].find(&close)? + a;
    Some(body[a..b].trim().to_string())
}
async fn http_get_small(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("仅支持 http UPnP 设备描述")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    };
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| "连接超时".to_string())?
    .map_err(|e| e.to_string())?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
            .await
            .map_err(|_| "读取超时".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 512 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or(text);
    Ok(body)
}
fn ssdp_discover() -> Vec<(String, String, String)> {
    use std::net::{SocketAddr, UdpSocket};
    let mut out = Vec::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return out;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
    if sock
        .send_to(
            msg.as_bytes(),
            SocketAddr::from(([239, 255, 255, 250], 1900)),
        )
        .is_err()
    {
        return out;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut seen = std::collections::HashSet::new();
    while std::time::Instant::now() < deadline {
        let mut buf = [0u8; 4096];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut loc = String::new();
                let mut usn = String::new();
                let mut st = String::new();
                for l in text.lines() {
                    let low = l.to_ascii_lowercase();
                    if low.starts_with("location:") {
                        loc = l[9..].trim().to_string();
                    }
                    if low.starts_with("usn:") {
                        usn = l[4..].trim().to_string();
                    }
                    if low.starts_with("st:") {
                        st = l[3..].trim().to_string();
                    }
                }
                if !loc.is_empty() && seen.insert(loc.clone()) {
                    out.push((loc, usn, st));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    out
}
async fn dlna_enabled(state: &AppState) -> bool {
    get_setting(&state.pool, "media.dlna")
        .await
        .and_then(|v| v["enabled"].as_bool())
        .unwrap_or(false)
}
async fn allowed_media_path(
    state: &AppState,
    path: &str,
    t: &str,
) -> ApiResult<std::path::PathBuf> {
    // 只允许投送 DLNA 配置中显式暴露的媒体库；未暴露的库即使已启用也不能通过投送读取。
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'media.dlna'")
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    let configured: Vec<String> = raw
        .as_ref()
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .and_then(|cfg| cfg["library_ids"].as_array().cloned())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let dirs: Vec<String> = raw
        .as_ref()
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .and_then(|cfg| cfg["media_dirs"].as_array().cloned())
        .map(|a| {
            a.iter()
                .filter_map(|d| d["path"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if configured.is_empty() && dirs.is_empty() {
        return Err(ApiError::field(
            t,
            "media_path",
            "DLNA 未配置可访问的媒体库",
        ));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|_| ApiError::field(t, "media_path", "媒体文件不存在或不可读"))?;
    if !canonical.is_file() {
        return Err(ApiError::field(t, "media_path", "媒体路径不是文件"));
    }
    for d in &dirs {
        if let Ok(root) = std::fs::canonicalize(d) {
            if canonical.starts_with(&root) {
                return Ok(canonical);
            }
        }
    }
    if configured.is_empty() {
        return Err(ApiError::field(
            t,
            "media_path",
            "媒体文件不在已启用且允许访问的媒体库中",
        ));
    }
    let placeholders = vec!["?"; configured.len()].join(",");
    let sql = format!(
        "SELECT d.mount_path, l.subpath FROM media_libraries l JOIN storage_datasets d ON d.id = l.dataset_id WHERE l.enabled = 1 AND l.id IN ({placeholders})"
    );
    let mut q = sqlx::query(&sql);
    for id in &configured {
        q = q.bind(id);
    }
    let rows = q.fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    for r in rows {
        let mount = row_str(&r, "mount_path");
        let sub = row_str(&r, "subpath");
        let root = if sub.is_empty() {
            std::path::PathBuf::from(&mount)
        } else {
            std::path::PathBuf::from(&mount).join(&sub)
        };
        let Ok(root) = std::fs::canonicalize(root) else {
            continue;
        };
        if canonical.starts_with(&root) {
            return Ok(canonical);
        }
    }
    Err(ApiError::field(
        t,
        "media_path",
        "媒体文件不在已启用且允许访问的媒体库中",
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverReq {
    #[serde(default = "default_true")]
    pub refresh: bool,
}
pub async fn discover_dlna(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    if !dlna_enabled(&state).await {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-DLNA-DISABLED",
            "DLNA 服务未启用",
            "请先在管理员设置中启用 DLNA 并配置媒体库与用户组",
        ));
    }
    let refresh = if body.is_empty() {
        true
    } else {
        serde_json::from_slice::<DiscoverReq>(&body)
            .map(|b| b.refresh)
            .unwrap_or(true)
    };
    if !refresh {
        let rows=sqlx::query("SELECT id,name,device_type,location,control_url,last_seen_at FROM dlna_renderers WHERE last_seen_at >= ? ORDER BY last_seen_at DESC").bind((chrono::Utc::now()-chrono::Duration::seconds(60)).to_rfc3339()).fetch_all(&state.pool).await.unwrap_or_default();
        if !rows.is_empty() {
            let items:Vec<Value>=rows.iter().map(|r|json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"device_type":row_str(r,"device_type"),"location":row_str(r,"location"),"control_url":row_str(r,"control_url"),"last_seen_at":row_str(r,"last_seen_at"),"online":true})).collect();
            return Ok(Json(
                json!({"items":items,"renderers":items,"cached":true,"ssdp_timeout_seconds":5}),
            ));
        }
    }
    let found = tokio::task::spawn_blocking(ssdp_discover)
        .await
        .map_err(|_| internal(t))?;
    let now = iso_now();
    let mut results = Vec::new();
    for (location, usn, st) in found {
        if st.contains("MediaServer") {
            continue;
        }
        let desc = http_get_small(&location).await.unwrap_or_default();
        let name = xml_tag(&desc, "friendlyName").unwrap_or_else(|| "DLNA 渲染器".into());
        let model = xml_tag(&desc, "modelName").unwrap_or_default();
        let device_type = xml_tag(&desc, "deviceType").unwrap_or_default();
        let control_base = xml_tag(&desc, "URLBase").unwrap_or_else(|| {
            if let Some(i) = location
                .find("://")
                .and_then(|k| location[k + 3..].find('/').map(|j| k + 3 + j))
            {
                location[..i].to_string()
            } else {
                location.trim_end_matches('/').to_string()
            }
        });
        let control = desc
            .find("AVTransport")
            .and_then(|idx| {
                let chunk = &desc[idx..];
                xml_tag(chunk, "controlURL")
            })
            .map(|c| {
                if c.starts_with("http") {
                    c
                } else if c.starts_with('/') {
                    format!("{control_base}{c}")
                } else {
                    format!("{control_base}/{c}")
                }
            })
            .unwrap_or_default();
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM dlna_renderers WHERE location=?")
                .bind(&location)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten();
        let id = existing.unwrap_or_else(new_id);
        let _=sqlx::query("INSERT INTO dlna_renderers (id,name,device_type,location,control_url,last_seen_at,created_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(location) DO UPDATE SET name=excluded.name,device_type=excluded.device_type,control_url=excluded.control_url,last_seen_at=excluded.last_seen_at").bind(&id).bind(&name).bind(&device_type).bind(&location).bind(&control).bind(&now).bind(&now).execute(&state.pool).await;
        results.push(json!({"id":id,"name":name,"model":model,"device_type":device_type,"location":location,"control_url":control,"usn":usn,"online":true,"last_seen_at":now}));
    }
    Ok(Json(
        json!({"items":results,"renderers":results,"discovered_at":now,"ssdp_timeout_seconds":5}),
    ))
}
pub async fn list_dlna_renderers(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let rows=sqlx::query("SELECT id,name,device_type,location,control_url,last_seen_at,created_at FROM dlna_renderers ORDER BY last_seen_at DESC").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    let now = chrono::Utc::now();
    Ok(Json(
        json!({"items":rows.iter().map(|r|{ let last=row_str(r,"last_seen_at"); let online=chrono::DateTime::parse_from_rfc3339(&last).ok().map(|d|(now-d.with_timezone(&chrono::Utc)).num_seconds()<120).unwrap_or(false); json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"device_type":row_str(r,"device_type"),"location":row_str(r,"location"),"control_url":row_str(r,"control_url"),"last_seen_at":last,"online":online}) }).collect::<Vec<_>>()}),
    ))
}
static CAMERA_CASTS: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
fn cast_state() -> &'static Mutex<HashMap<String, Value>> {
    CAMERA_CASTS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn soap_action(control_url: &str, service: &str, action: &str, body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"urn:schemas-upnp-org:service:{service}:1\">{body}</u:{action}></s:Body></s:Envelope>"
    )
}
async fn soap_post(
    control: &str,
    service: &str,
    action: &str,
    body: &str,
) -> Result<String, String> {
    let rest = control
        .strip_prefix("http://")
        .ok_or("控制接口地址仅支持 HTTP")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    };
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| "连接渲染器超时".to_string())?
    .map_err(|e| e.to_string())?;
    let payload = soap_action(control, service, action, body);
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: text/xml; charset=utf-8\r\nSOAPACTION: \"urn:schemas-upnp-org:service:{service}:1#{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| "读取响应超时".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 256 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("渲染器返回错误：{status}"));
    }
    Ok(text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default())
}
fn parse_upnp_time(s: &str) -> i64 {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() == 3 {
        let h = parts[0]
            .trim_matches(|c: char| !c.is_ascii_digit())
            .parse::<i64>()
            .unwrap_or(0);
        let m = parts[1]
            .trim_matches(|c: char| !c.is_ascii_digit())
            .parse::<i64>()
            .unwrap_or(0);
        let sec = parts[2]
            .split('.')
            .next()
            .unwrap_or("0")
            .trim_matches(|c: char| !c.is_ascii_digit())
            .parse::<i64>()
            .unwrap_or(0);
        h * 3600 + m * 60 + sec
    } else {
        0
    }
}
async fn query_transport(control: &str) -> Result<(String, i64, i64), String> {
    let info = soap_post(
        control,
        "AVTransport",
        "GetTransportInfo",
        "<InstanceID>0</InstanceID>",
    )
    .await?;
    let raw_state = xml_tag(&info, "CurrentTransportState").unwrap_or_else(|| "UNKNOWN".into());
    let mapped = match raw_state.as_str() {
        "PLAYING" => "playing",
        "PAUSED_PLAYBACK" => "paused",
        "STOPPED" => "stopped",
        "TRANSITIONING" => "buffering",
        _ => "unknown",
    };
    let (mut pos, mut dur) = (0i64, 0i64);
    if let Ok(p) = soap_post(
        control,
        "AVTransport",
        "GetPositionInfo",
        "<InstanceID>0</InstanceID>",
    )
    .await
    {
        if let Some(v) = xml_tag(&p, "RelTime") {
            pos = parse_upnp_time(&v);
        }
        if let Some(v) = xml_tag(&p, "TrackDuration") {
            dur = parse_upnp_time(&v);
        }
    }
    Ok((mapped.to_string(), pos, dur))
}
fn server_base_url() -> String {
    std::env::var("LINAS_PUBLIC_URL").unwrap_or_else(|_| {
        format!(
            "http://{}:{}",
            std::env::var("LINAS_HOSTNAME").unwrap_or_else(|_| "linas.local".into()),
            std::env::var("LINAS_HTTP_PORT")
                .ok()
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(80)
        )
    })
}
fn mime_for_path(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "aac" | "m4a" => "audio/mp4",
        "ogg" | "oga" => "audio/ogg",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CastReq {
    pub renderer_id: String,
    pub media_path: String,
}
pub async fn start_cast(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<CastReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    if !dlna_enabled(&state).await {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-DLNA-DISABLED",
            "DLNA 服务未启用",
            "请先在管理员设置中启用 DLNA",
        ));
    }
    let cfg_raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'media.dlna'")
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    let cfg_groups: std::collections::HashSet<String> = cfg_raw
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .and_then(|cfg| cfg["user_groups"].as_array().cloned())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if cfg_groups.is_empty() {
        return Err(ApiError::new(
            t,
            StatusCode::FORBIDDEN,
            "LINAS-DLNA-GROUP",
            "当前账户不在 DLNA 允许的用户组中",
            "请联系管理员在 DLNA 配置中允许你所在的用户组",
        ));
    }
    let user_groups=sqlx::query("SELECT g.id, g.name FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?").bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    if !user_groups
        .iter()
        .any(|g| cfg_groups.contains(&row_str(g, "id")) || cfg_groups.contains(&row_str(g, "name")))
    {
        return Err(ApiError::new(
            t,
            StatusCode::FORBIDDEN,
            "LINAS-DLNA-GROUP",
            "当前账户不在 DLNA 允许的用户组中",
            "请联系管理员在 DLNA 配置中允许你所在的用户组",
        ));
    }
    let r = sqlx::query("SELECT name,location,control_url FROM dlna_renderers WHERE id=?")
        .bind(&b.renderer_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "DLNA 渲染器"))?;
    if row_str(&r, "control_url").is_empty() {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-DLNA-NO-CONTROL",
            "渲染器缺少控制接口地址",
            "重新发现渲染器后再试",
        ));
    }
    if b.media_path.trim().is_empty()
        || b.media_path.contains("..")
        || b.media_path.contains('\0')
        || b.media_path.len() > 1024
    {
        return Err(ApiError::field(t, "media_path", "媒体路径不合法"));
    }
    let canonical = allowed_media_path(&state, &b.media_path, t).await?;
    let media_path = canonical.to_string_lossy().to_string();
    let renderer_ip = row_str(&r, "location")
        .split("://")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.split(':').next())
        .unwrap_or("0.0.0.0")
        .to_string();
    let id = new_id();
    let exp = (chrono::Utc::now() + chrono::Duration::hours(4)).timestamp_millis();
    let token = state
        .master_key
        .seal(
            json!({"id":id,"media_path":media_path,"renderer_ip":renderer_ip,"exp":exp})
                .to_string()
                .as_bytes(),
        )
        .map_err(|_| internal(t))?;
    let url = format!(
        "{}/api/v1/public/dlna/stream/{}",
        server_base_url(),
        base64_url(&token)
    );
    let mime = mime_for_path(&media_path);
    let title = media_path
        .rsplit('/')
        .next()
        .unwrap_or("media")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let didl = format!(
        "<DIDL-Lite xmlns=\"urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/\"><item id=\"{id}\" parentID=\"0\" restricted=\"1\"><dc:title xmlns:dc=\"http://purl.org/dc/elements/1.1/\">{title}</dc:title><upnp:class xmlns:upnp=\"urn:schemas-upnp-org:metadata-1-0/upnp/\">{}</upnp:class><res protocolInfo=\"http-get:*:{mime}:*\">{url}</res></item></DIDL-Lite>",
        if mime.starts_with("audio/") {
            "object.item.audioItem.musicTrack"
        } else if mime.starts_with("image/") {
            "object.item.imageItem.photo"
        } else {
            "object.item.videoItem"
        }
    );
    let set_body = format!(
        "<InstanceID>0</InstanceID><CurrentURI>{}</CurrentURI><CurrentURIMetaData>{}</CurrentURIMetaData>",
        url.replace('&', "&amp;"),
        didl.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    );
    soap_post(
        &row_str(&r, "control_url"),
        "AVTransport",
        "SetAVTransportURI",
        &set_body,
    )
    .await
    .map_err(|e| {
        ApiError::new(
            t,
            axum::http::StatusCode::BAD_GATEWAY,
            "LINAS-DLNA-CONTROL",
            "渲染器控制失败",
            e,
        )
    })?;
    soap_post(
        &row_str(&r, "control_url"),
        "AVTransport",
        "Play",
        "<InstanceID>0</InstanceID><Speed>1</Speed>",
    )
    .await
    .map_err(|e| {
        ApiError::new(
            t,
            axum::http::StatusCode::BAD_GATEWAY,
            "LINAS-DLNA-CONTROL",
            "渲染器播放失败",
            e,
        )
    })?;
    // 同一渲染器只保留一个当前投送会话。
    if let Ok(mut g) = cast_state().lock() {
        let old: Vec<String> = g
            .iter()
            .filter(|(_, v)| {
                v["renderer_id"].as_str() == Some(b.renderer_id.as_str())
                    && v["state"].as_str() != Some("stopped")
                    && v["state"].as_str() != Some("ended")
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in old {
            if let Some(v) = g.get_mut(&k) {
                v["state"] = json!("stopped");
                v["stopped_at"] = json!(chrono::Utc::now().timestamp_millis());
            }
        }
    }
    let sess = json!({"id":id,"renderer_id":b.renderer_id,"renderer_name":row_str(&r,"name"),"renderer_ip":renderer_ip,"media_path":media_path,"mime":mime,"url":url,"state":"playing","transport_state":"playing","position_seconds":0,"duration_seconds":0,"failures":0,"expires_at":exp,"started_by":ctx.user.id,"started_at":iso_now(),"updated_at":iso_now()});
    cast_state()
        .lock()
        .map_err(|_| internal(t))?
        .insert(id.clone(), sess.clone());
    let _ = sqlx::query("UPDATE dlna_renderers SET last_seen_at=? WHERE id=?")
        .bind(iso_now())
        .bind(&b.renderer_id)
        .execute(&state.pool)
        .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.dlna.cast.start",
        "dlna_cast",
        Some(&id),
        json!({"renderer_id":b.renderer_id,"media_path":media_path,"mime":mime}),
    )
    .await;
    Ok(Json(sess))
}
fn base64_url(s: &str) -> String {
    STANDARD_NO_PAD.encode(s)
}
async fn refresh_cast(state: &AppState, id: &str) {
    let sess = {
        let Ok(g) = cast_state().lock() else {
            return;
        };
        let Some(v) = g.get(id) else {
            return;
        };
        if matches!(v["state"].as_str(), Some("stopped" | "ended" | "error")) {
            return;
        }
        v.clone()
    };
    let rid = sess["renderer_id"].as_str().unwrap_or("").to_string();
    let row = sqlx::query("SELECT control_url FROM dlna_renderers WHERE id=?")
        .bind(&rid)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let ctrl = row
        .as_ref()
        .map(|r| row_str(r, "control_url"))
        .unwrap_or_default();
    let result = if ctrl.is_empty() {
        Err("缺少控制接口地址".to_string())
    } else {
        match tokio::time::timeout(Duration::from_secs(2), query_transport(&ctrl)).await {
            Ok(r) => r,
            Err(_) => Err("状态查询超时（2 秒）".to_string()),
        }
    };
    match result {
        Ok((st, pos, dur)) => {
            let _ = sqlx::query("UPDATE dlna_renderers SET last_seen_at=? WHERE id=?")
                .bind(iso_now())
                .bind(&rid)
                .execute(&state.pool)
                .await;
            if let Ok(mut g) = cast_state().lock() {
                if let Some(v) = g.get_mut(id) {
                    let mapped = if st == "stopped" {
                        "stopped"
                    } else {
                        st.as_str()
                    };
                    v["transport_state"] = json!(st);
                    v["state"] = json!(mapped);
                    v["position_seconds"] = json!(pos);
                    v["duration_seconds"] = json!(dur);
                    v["failures"] = json!(0);
                    v["updated_at"] = json!(iso_now());
                    if mapped == "stopped" && v.get("stopped_at").is_none() {
                        v["stopped_at"] = json!(chrono::Utc::now().timestamp_millis());
                    }
                }
            }
        }
        Err(e) => {
            let failures = {
                let Ok(mut g) = cast_state().lock() else {
                    return;
                };
                if let Some(v) = g.get_mut(id) {
                    let f = v["failures"].as_i64().unwrap_or(0) + 1;
                    v["failures"] = json!(f);
                    v["last_error"] = json!(e);
                    v["updated_at"] = json!(iso_now());
                    if f >= 3 {
                        v["state"] = json!("error");
                    }
                    f
                } else {
                    0
                }
            };
            if failures >= 3 {
                let _ = sqlx::query("UPDATE dlna_renderers SET last_seen_at=? WHERE id=?")
                    .bind("1970-01-01T00:00:00Z")
                    .bind(&rid)
                    .execute(&state.pool)
                    .await;
            }
        }
    }
}
pub async fn list_casts(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let ids: Vec<String> = {
        let g = cast_state().lock().map_err(|_| internal(t))?;
        g.keys().cloned().collect()
    };
    for id in ids {
        refresh_cast(&state, &id).await;
    }
    let now = chrono::Utc::now().timestamp_millis();
    let mut g = cast_state().lock().map_err(|_| internal(t))?;
    g.retain(|_, v| {
        let exp = v["expires_at"].as_i64().unwrap_or(0);
        let stopped = v["stopped_at"].as_i64().unwrap_or(0);
        exp > now && !(stopped > 0 && now - stopped > 300_000)
    });
    let mut items = g.values().cloned().collect::<Vec<_>>();
    items.sort_by(|a, b| {
        b["started_at"]
            .as_str()
            .unwrap_or("")
            .cmp(a["started_at"].as_str().unwrap_or(""))
    });
    Ok(Json(json!({"items":items})))
}
pub async fn dlna_cast_tick(state: &AppState) {
    let now = chrono::Utc::now().timestamp_millis();
    let ids: Vec<String> = {
        let Ok(g) = cast_state().lock() else {
            return;
        };
        g.keys().cloned().collect()
    };
    for id in ids {
        refresh_cast(state, &id).await;
    }
    if let Ok(mut g) = cast_state().lock() {
        g.retain(|_, v| {
            let exp = v["expires_at"].as_i64().unwrap_or(0);
            let stopped = v["stopped_at"].as_i64().unwrap_or(0);
            exp > now && !(stopped > 0 && now - stopped > 300_000)
        });
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CastActionReq {
    pub action: String,
}
pub async fn control_cast(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<CastActionReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "media.use")?;
    let sess = {
        let g = cast_state().lock().map_err(|_| internal(t))?;
        g.get(&id).cloned().ok_or_else(|| nf(t, "投送会话"))?
    };
    let renderer_id = sess["renderer_id"].as_str().unwrap_or("").to_string();
    let r = sqlx::query("SELECT control_url FROM dlna_renderers WHERE id=?")
        .bind(&renderer_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "DLNA 渲染器"))?;
    let ctrl = row_str(&r, "control_url");
    if b.action == "status" || b.action == "refresh" {
        refresh_cast(&state, &id).await;
        let out = cast_state()
            .lock()
            .map_err(|_| internal(t))?
            .get(&id)
            .cloned()
            .unwrap_or(sess);
        return Ok(Json(json!({"id":id,"session":out})));
    }
    if sess["state"] == "stopped" || sess["state"] == "ended" {
        return Err(ApiError::new(
            t,
            StatusCode::GONE,
            "LINAS-DLNA-SESSION-ENDED",
            "投送会话已结束",
            "请重新开始投送",
        ));
    }
    let (action, state_name) = match b.action.as_str() {
        "play" => ("Play", "playing"),
        "pause" => ("Pause", "paused"),
        "stop" => ("Stop", "stopped"),
        _ => {
            return Err(ApiError::field(
                t,
                "action",
                "action 允许 play、pause、stop、status",
            ));
        }
    };
    if action == "Play" {
        soap_post(
            &ctrl,
            "AVTransport",
            "Play",
            "<InstanceID>0</InstanceID><Speed>1</Speed>",
        )
        .await
        .map_err(|e| {
            ApiError::new(
                t,
                axum::http::StatusCode::BAD_GATEWAY,
                "LINAS-DLNA-CONTROL",
                "渲染器控制失败",
                e,
            )
        })?;
    } else {
        soap_post(&ctrl, "AVTransport", action, "<InstanceID>0</InstanceID>")
            .await
            .map_err(|e| {
                ApiError::new(
                    t,
                    axum::http::StatusCode::BAD_GATEWAY,
                    "LINAS-DLNA-CONTROL",
                    "渲染器控制失败",
                    e,
                )
            })?;
    }
    if let Ok(mut g) = cast_state().lock() {
        if let Some(s) = g.get_mut(&id) {
            s["state"] = json!(state_name);
            s["transport_state"] = json!(state_name);
            s["updated_at"] = json!(iso_now());
            if b.action == "stop" {
                s["stopped_at"] = json!(chrono::Utc::now().timestamp_millis());
            } else {
                s["failures"] = json!(0);
            }
        }
    }
    if b.action != "stop" {
        refresh_cast(&state, &id).await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "media.dlna.cast.control",
        "dlna_cast",
        Some(&id),
        json!({"action":b.action}),
    )
    .await;
    Ok(Json(json!({"id":id,"action":b.action,"state":state_name})))
}
pub async fn cast_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: axum::extract::ConnectInfo<std::net::SocketAddr>,
    AxPath(token_b64): AxPath<String>,
) -> Result<Response, ApiError> {
    let trace = "dlna-stream";
    let sealed = String::from_utf8(STANDARD_NO_PAD.decode(&token_b64).map_err(|_| {
        ApiError::new(
            trace,
            axum::http::StatusCode::BAD_REQUEST,
            "LINAS-DLNA-TOKEN",
            "令牌无效",
            "",
        )
    })?)
    .map_err(|_| {
        ApiError::new(
            trace,
            axum::http::StatusCode::BAD_REQUEST,
            "LINAS-DLNA-TOKEN",
            "令牌无效",
            "",
        )
    })?;
    let data = state.master_key.open(&sealed).map_err(|_| {
        ApiError::new(
            trace,
            axum::http::StatusCode::BAD_REQUEST,
            "LINAS-DLNA-TOKEN",
            "令牌无效",
            "",
        )
    })?;
    let v: Value = serde_json::from_slice(&data).map_err(|_| {
        ApiError::new(
            trace,
            axum::http::StatusCode::BAD_REQUEST,
            "LINAS-DLNA-TOKEN",
            "令牌无效",
            "",
        )
    })?;
    let sid = v["id"].as_str().unwrap_or("");
    {
        let g = cast_state().lock().map_err(|_| internal(trace))?;
        let Some(s) = g.get(sid) else {
            return Err(ApiError::new(
                trace,
                axum::http::StatusCode::GONE,
                "LINAS-DLNA-SESSION-ENDED",
                "投送会话已结束",
                "请重新开始投送",
            ));
        };
        if matches!(s["state"].as_str(), Some("stopped" | "ended")) {
            return Err(ApiError::new(
                trace,
                axum::http::StatusCode::GONE,
                "LINAS-DLNA-SESSION-ENDED",
                "投送会话已结束",
                "视频已停止，临时链接已释放",
            ));
        }
    }
    if chrono::Utc::now().timestamp_millis() > v["exp"].as_i64().unwrap_or(0) {
        return Err(ApiError::new(
            trace,
            axum::http::StatusCode::GONE,
            "LINAS-DLNA-EXPIRED",
            "投送链接已过期",
            "重新投送",
        ));
    }
    // Bind to the actual TCP peer; X-Forwarded-For is client-controlled and must not
    // bypass the renderer IP binding.
    let peer = connect.0.ip().to_string();
    if !peer.is_empty() && peer != v["renderer_ip"].as_str().unwrap_or("") {
        return Err(ApiError::new(
            trace,
            axum::http::StatusCode::FORBIDDEN,
            "LINAS-DLNA-BIND",
            "该投送链接绑定其他渲染器",
            "",
        ));
    }
    let path = v["media_path"].as_str().unwrap_or("");
    if !path.starts_with('/') || path.contains("..") {
        return Err(ApiError::new(
            trace,
            axum::http::StatusCode::FORBIDDEN,
            "LINAS-DLNA-PATH",
            "媒体路径无效",
            "",
        ));
    }
    // 以流式方式读取并支持 Range，避免整文件读入内存导致大视频 OOM。
    let mut file = tokio::fs::File::open(path).await.map_err(|_| {
        ApiError::new(
            trace,
            axum::http::StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "媒体不存在",
            "",
        )
    })?;
    let total = file
        .metadata()
        .await
        .map_err(|_| {
            ApiError::new(
                trace,
                axum::http::StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "媒体不存在",
                "",
            )
        })?
        .len();
    let mime = mime_for_path(path);
    let range = headers.get(header::RANGE).and_then(|x| x.to_str().ok());
    let (status, start, end) = if let Some(r) = range {
        if let Some(spec) = r.strip_prefix("bytes=") {
            let (a, b) = spec.split_once('-').unwrap_or((spec, ""));
            let start: u64 = a
                .parse::<u64>()
                .ok()
                .or_else(|| b.parse::<u64>().ok().map(|_| 0))
                .unwrap_or(0);
            let end: u64 = if b.is_empty() {
                total.saturating_sub(1)
            } else {
                b.parse::<u64>()
                    .unwrap_or(total.saturating_sub(1))
                    .min(total.saturating_sub(1))
            };
            if total == 0 || start >= total || start > end {
                return Ok(Response::builder()
                    .status(axum::http::StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                    .body(Body::empty())
                    .unwrap());
            }
            (axum::http::StatusCode::PARTIAL_CONTENT, start, end)
        } else {
            (axum::http::StatusCode::OK, 0, total.saturating_sub(1))
        }
    } else {
        (axum::http::StatusCode::OK, 0, total.saturating_sub(1))
    };
    let len = if total == 0 { 0 } else { end - start + 1 };
    use tokio::io::AsyncSeekExt;
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(|_| internal(trace))?;
    let stream = ReaderStream::new(file.take(len));
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len.to_string());
    if status == axum::http::StatusCode::PARTIAL_CONTENT {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}"),
        );
    }
    Ok(builder.body(Body::from_stream(stream)).unwrap())
}

// ---------- F-65 registries & images ----------
fn valid_registry_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        && !h.contains("..")
}
fn is_private_host(h: &str) -> bool {
    let ip = h.trim_matches(['[', ']']).split(':').next().unwrap_or(h);
    ip == "localhost"
        || ip.starts_with("127.")
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("169.254.")
        || ip.starts_with("172.16.")
        || ip.starts_with("172.17.")
        || ip.starts_with("172.18.")
        || ip.starts_with("172.19.")
        || ip.starts_with("172.2")
        || ip.starts_with("172.30.")
        || ip.starts_with("172.31.")
}
pub async fn list_registries(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let rows=sqlx::query("SELECT id,registry,username,created_at,updated_at FROM registry_credentials ORDER BY registry").fetch_all(&state.pool).await.map_err(|_|internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r|json!({"id":row_str(r,"id"),"registry":row_str(r,"registry"),"username":row_str(r,"username"),"created_at":row_str(r,"created_at"),"updated_at":row_str(r,"updated_at")})).collect::<Vec<_>>()}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryReq {
    pub registry: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub insecure_http_lan: bool,
}
async fn registry_auth_check(
    state: &AppState,
    host: &str,
    user: &str,
    pass: &str,
    insecure: bool,
    t: &str,
) -> ApiResult<bool> {
    if user.contains(['"', '\n', '\r']) || pass.contains(['"', '\n', '\r']) {
        return Err(ApiError::field(t, "password", "用户名或密码包含非法字符"));
    }
    let scheme = if insecure { "http" } else { "https" };
    let url = format!("{scheme}://{host}/v2/");
    let cfg = format!("user = \"{user}:{pass}\"\n");
    let out = priv_exec(
        state,
        "curl",
        &[
            "-sS".into(),
            "--max-time".into(),
            "10".into(),
            "-o".into(),
            "/dev/null".into(),
            "-w".into(),
            "%{http_code}".into(),
            "-K".into(),
            "-".into(),
            url,
        ],
        Some(&cfg),
        t,
    )
    .await?;
    if !out.ok {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::BAD_GATEWAY,
            "LINAS-REGISTRY-UNREACHABLE",
            "无法连接镜像仓库",
            out.stderr.chars().take(300).collect::<String>(),
        ));
    }
    let code = out.stdout.trim();
    let ok = matches!(code, "200" | "401");
    if !ok {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::BAD_GATEWAY,
            "LINAS-REGISTRY-UNREACHABLE",
            "镜像仓库响应异常",
            format!("仓库 /v2/ 返回 HTTP {code}"),
        ));
    }
    Ok(code == "200")
}
pub async fn create_registry(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<RegistryReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let host = b.registry.trim().trim_end_matches('/');
    if !valid_registry_host(host) {
        return Err(ApiError::field(t, "registry", "仓库地址不合法"));
    }
    if b.username.trim().is_empty()
        || b.username.len() > 128
        || b.password.is_empty()
        || b.password.len() > 512
    {
        return Err(ApiError::field(t, "username", "用户名或密码不合法"));
    }
    if b.insecure_http_lan && !is_private_host(host) {
        return Err(ApiError::field(
            t,
            "insecure_http_lan",
            "仅局域网仓库允许明文 HTTP",
        ));
    }
    let exists: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registry_credentials WHERE registry=?")
            .bind(host)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if exists > 0 {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::CONFLICT,
            "LINAS-CONFLICT",
            "仓库凭据已存在",
            "该仓库地址已有凭据，请编辑",
        ));
    }
    let authentic = registry_auth_check(
        &state,
        host,
        &b.username,
        &b.password,
        b.insecure_http_lan,
        t,
    )
    .await?;
    let id = new_id();
    let now = iso_now();
    let enc = state
        .master_key
        .seal(format!("{}:{}", b.username, b.password).as_bytes())
        .map_err(|_| internal(t))?;
    sqlx::query("INSERT INTO registry_credentials (id,registry,username,password_enc,created_at,updated_at) VALUES (?,?,?,?,?,?)").bind(&id).bind(host).bind(&b.username).bind(&enc).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    // Real docker login: pass password via --password-stdin.
    let out = priv_docker_exec(
        &state,
        &[
            "login".into(),
            host.to_string(),
            "--username".into(),
            b.username.clone(),
            "--password-stdin".into(),
        ],
        Some(&b.password),
        t,
    )
    .await?;
    if !out.ok {
        let _ = sqlx::query("DELETE FROM registry_credentials WHERE id=?")
            .bind(&id)
            .execute(&state.pool)
            .await;
        return Err(bad_cmd_error(t, "登录镜像仓库", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "registry.create",
        "registry",
        Some(&id),
        json!({"registry":host,"username":b.username,"auth_verified":authentic}),
    )
    .await;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(json!({"id":id,"registry":host,"username":b.username,"authenticated":authentic})),
    ))
}
pub async fn test_registry(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let r =
        sqlx::query("SELECT registry,username,password_enc FROM registry_credentials WHERE id=?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(t))?
            .ok_or_else(|| nf(t, "仓库凭据"))?;
    let raw = state
        .master_key
        .open(&row_str(&r, "password_enc"))
        .map_err(|_| internal(t))?;
    let plain = String::from_utf8(raw).map_err(|_| internal(t))?;
    let (user, pass) = plain.split_once(':').ok_or_else(|| internal(t))?;
    let host = row_str(&r, "registry");
    let insecure = is_private_host(&host);
    let ok = registry_auth_check(&state, &host, user, pass, insecure, t).await?;
    let out = priv_docker_exec(
        &state,
        &[
            "login".into(),
            host.clone(),
            "--username".into(),
            user.to_string(),
            "--password-stdin".into(),
        ],
        Some(pass),
        t,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "登录镜像仓库", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "registry.test",
        "registry",
        Some(&id),
        json!({"registry":host,"basic_auth":ok}),
    )
    .await;
    Ok(Json(
        json!({"id":id,"registry":host,"reachable":true,"basic_auth_accepted":ok,"docker_login":true}),
    ))
}
pub async fn delete_registry(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let r = sqlx::query("SELECT registry FROM registry_credentials WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "仓库凭据"))?;
    sqlx::query("DELETE FROM registry_credentials WHERE id=?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    let _ = priv_docker_exec(
        &state,
        &["logout".into(), row_str(&r, "registry")],
        None,
        t,
    )
    .await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "registry.delete",
        "registry",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"deleted":true})))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetagReq {
    pub from: String,
    pub to: String,
}
fn valid_image_ref(s: &str) -> bool {
    s.len() <= 256
        && !s.contains(char::is_whitespace)
        && !s.contains("..")
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '.' | '-' | ':' | '@'))
}
pub async fn retag_image(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<RetagReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    if !valid_image_ref(&b.from) || !valid_image_ref(&b.to) {
        return Err(ApiError::field(t, "from", "镜像引用不合法"));
    }
    let inspect = priv_docker_exec(
        &state,
        &[
            "image".into(),
            "inspect".into(),
            b.from.clone(),
            "--format".into(),
            "{{.Id}}".into(),
        ],
        None,
        t,
    )
    .await?;
    if !inspect.ok {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "源镜像不存在",
            "",
        ));
    }
    let out = priv_docker_exec(
        &state,
        &["tag".into(), b.from.clone(), b.to.clone()],
        None,
        t,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "重打镜像标签", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "image.retag",
        "image",
        None,
        json!({"from":b.from,"to":b.to,"image_id":inspect.stdout.trim()}),
    )
    .await;
    Ok(Json(
        json!({"from":b.from,"to":b.to,"image_id":inspect.stdout.trim(),"tagged":true}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DanglingCleanupReq {
    #[serde(default)]
    pub dry_run: bool,
}
pub async fn list_dangling_images(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let ls = priv_docker_exec(
        &state,
        &[
            "images".into(),
            "-f".into(),
            "dangling=true".into(),
            "--format".into(),
            "{{.ID}}|{{.Size}}|{{.CreatedSince}}".into(),
        ],
        None,
        t,
    )
    .await?;
    if !ls.ok {
        return Err(bad_cmd_error(t, "列出悬空镜像", &ls));
    }
    let items: Vec<Value> = ls
        .stdout
        .lines()
        .filter_map(|l| {
            let mut p = l.split('|');
            Some(json!({"id":p.next()?,"size":p.next()?, "created":p.next()?}))
        })
        .collect();
    Ok(Json(json!({"dry_run":true,"items":items,"removed":0})))
}
pub async fn cleanup_dangling_images(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<DanglingCleanupReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "apps.manage")?;
    let ls = priv_docker_exec(
        &state,
        &[
            "images".into(),
            "-f".into(),
            "dangling=true".into(),
            "--format".into(),
            "{{.ID}}|{{.Size}}|{{.CreatedSince}}".into(),
        ],
        None,
        t,
    )
    .await?;
    if !ls.ok {
        return Err(bad_cmd_error(t, "列出悬空镜像", &ls));
    }
    let items: Vec<Value> = ls
        .stdout
        .lines()
        .filter_map(|l| {
            let mut p = l.split('|');
            Some(json!({"id":p.next()?,"size":p.next()?, "created":p.next()?}))
        })
        .collect();
    if b.dry_run || items.is_empty() {
        return Ok(Json(json!({"dry_run":b.dry_run,"items":items,"removed":0})));
    }
    let out = priv_docker_exec(
        &state,
        &["image".into(), "prune".into(), "-f".into()],
        None,
        t,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "清理悬空镜像", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "image.dangling.cleanup",
        "image",
        None,
        json!({"candidates":items.len()}),
    )
    .await;
    Ok(Json(
        json!({"dry_run":false,"items":items,"removed":items.len(),"output":out.stdout.trim()}),
    ))
}

// ---------- F-67 VM hardware/network/passthrough ----------
fn linux_bridges() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Ok(br) = std::fs::read_to_string(e.path().join("bridge/bridge_id")) {
                if !br.trim().is_empty() {
                    v.push(name);
                }
            }
        }
    }
    v.sort();
    v
}
fn host_pci_devices() -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/bus/pci/devices") else {
        return out;
    };
    for e in rd.flatten() {
        let addr = e.file_name().to_string_lossy().to_string();
        let read = |n: &str| {
            std::fs::read_to_string(e.path().join(n))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let class = read("class");
        if class.starts_with("06") {
            continue;
        }
        let vendor = read("vendor").trim_start_matches("0x").to_string();
        let device = read("device").trim_start_matches("0x").to_string();
        let iommu = e
            .path()
            .join("iommu_group")
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()));
        let driver = e
            .path()
            .join("driver")
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()));
        if vendor.is_empty() {
            continue;
        }
        out.push(json!({"address":addr,"vendor":vendor,"device":device,"class":class,"iommu_group":iommu,"driver":driver}));
    }
    out
}
fn valid_mac(s: &str) -> bool {
    let p: Vec<&str> = s.split(':').collect();
    p.len() == 6
        && p.iter()
            .all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit()))
        && s != "00:00:00:00:00:00"
}
fn derive_mac(vm_id: &str, idx: usize) -> String {
    let b = &Sha256::digest(format!("{vm_id}:{idx}").as_bytes())[..5];
    format!(
        "52:54:00:{:02x}:{:02x}:{:02x}",
        b[0],
        b[1] ^ b[3],
        b[2] ^ b[4]
    )
}
async fn vm_config_for(state: &AppState, vm_id: &str, t: &str) -> ApiResult<Option<Value>> {
    let r=sqlx::query("SELECT machine,firmware,cpu_mode,nics_json,disks_json,passthrough_json,tpm,autostart,updated_at FROM vm_runtime_configs WHERE vm_id=?").bind(vm_id).fetch_optional(&state.pool).await.map_err(|_|internal(t))?;
    Ok(r.map(|r|json!({"vm_id":vm_id,"machine":row_str(&r,"machine"),"firmware":row_str(&r,"firmware"),"cpu_mode":row_str(&r,"cpu_mode"),"nics":serde_json::from_str::<Value>(&row_str(&r,"nics_json")).unwrap_or(json!([])),"disks":serde_json::from_str::<Value>(&row_str(&r,"disks_json")).unwrap_or(json!([])),"passthrough":serde_json::from_str::<Value>(&row_str(&r,"passthrough_json")).unwrap_or(json!([])),"tpm":r.try_get::<i64,_>("tpm").unwrap_or(0)!=0,"autostart":r.try_get::<i64,_>("autostart").unwrap_or(0)!=0,"updated_at":row_str(&r,"updated_at")})))
}
async fn dump_vm_xml(state: &AppState, domain: &str, t: &str) -> ApiResult<String> {
    let out = priv_virsh_exec(
        state,
        &[
            "-c".into(),
            "qemu:///system".into(),
            "dumpxml".into(),
            domain.into(),
        ],
        t,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "读取虚拟机定义", &out));
    }
    Ok(out.stdout)
}
fn replace_or_insert_devices(xml: &str, device_xml: &str) -> String {
    if let Some(pos) = xml.rfind("</devices>") {
        let mut s = String::with_capacity(xml.len() + device_xml.len());
        s.push_str(&xml[..pos]);
        s.push('\n');
        s.push_str(device_xml);
        s.push_str(&xml[pos..]);
        s
    } else {
        xml.to_string()
    }
}
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&apos;")
        .replace('"', "&quot;")
}
fn strip_tag_blocks(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = String::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let next = rest[i + open.len()..].chars().next();
        if !matches!(next,Some(c) if c.is_whitespace()||c=='>'||c=='/') {
            out.push_str(&rest[..i + open.len()]);
            rest = &rest[i + open.len()..];
            continue;
        }
        let Some(gt_rel) = rest[i..].find('>') else {
            out.push_str(rest);
            return out;
        };
        let gt = i + gt_rel;
        out.push_str(&rest[..i]);
        if rest[i..=gt].trim_end().ends_with("/>") {
            rest = &rest[gt + 1..];
            continue;
        }
        if let Some(end_rel) = rest[gt + 1..].find(&close) {
            rest = &rest[gt + 1 + end_rel + close.len()..];
        } else {
            out.push_str(&rest[i..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}
async fn define_vm_xml(state: &AppState, domain: &str, xml: &str, t: &str) -> ApiResult<()> {
    let path = format!(
        "/run/linas/vm-update-{}.xml",
        new_id().chars().take(8).collect::<String>()
    );
    priv_write_file(state, &path, xml, 0o600, t).await?;
    let out = priv_virsh_exec(
        state,
        &[
            "-c".into(),
            "qemu:///system".into(),
            "define".into(),
            path.clone(),
        ],
        t,
    )
    .await;
    let _ = priv_exec(state, "rm", &["-f".into(), path], None, t).await;
    let out = out?;
    if !out.ok {
        return Err(bad_cmd_error(t, "更新虚拟机定义", &out));
    }
    Ok(())
}
fn remove_attr(tag: &str, name: &str) -> String {
    for quote in ['\'', '"'] {
        let key = format!(" {name}={quote}");
        if let Some(i) = tag.find(&key) {
            let start = i + key.len();
            if let Some(end) = tag[start..].find(quote) {
                let mut s = tag.to_string();
                s.replace_range(i..start + end + 1, "");
                return s;
            }
        }
    }
    tag.to_string()
}
fn apply_firmware(xml: &str, fw: &str) -> String {
    let mut x = strip_tag_blocks(xml, "loader");
    x = strip_tag_blocks(&x, "nvram");
    if let Some(i) = x.find("<os") {
        if let Some(gt) = x[i..].find('>') {
            let end = i + gt;
            let tag = &x[i..=end];
            let trimmed = tag.trim_end();
            let mut newtag = remove_attr(trimmed, "firmware");
            if fw == "uefi" {
                if newtag.ends_with("/>") {
                    newtag = format!(
                        "{} firmware='efi'/>",
                        newtag.trim_end_matches("/>").trim_end()
                    );
                } else {
                    newtag = format!("{} firmware='efi'>", newtag.trim_end_matches('>'));
                }
            } else if !newtag.ends_with("/>") && !trimmed.ends_with("/>") {
                newtag = format!("{}>", newtag.trim_end_matches('>'));
            }
            let mut y = x.clone();
            y.replace_range(i..=end, &newtag);
            x = y;
        }
    }
    x
}
fn rebuild_vm_devices(xml: &str, cfg: &Value, base_mac: &str) -> String {
    let mut x = strip_tag_blocks(xml, "interface");
    let mut nics: Vec<Value> = cfg["nics"].as_array().cloned().unwrap_or_default();
    if nics.is_empty() {
        nics.push(json!({"idx":0,"model":"virtio","bridge":"linas0","mac":base_mac,"ip":"","enabled":true}));
    }
    for (i, n) in nics.iter().enumerate() {
        if n["enabled"].as_bool() == Some(false) {
            continue;
        }
        let mac = n["mac"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| derive_mac(base_mac, i));
        let model = n["model"].as_str().unwrap_or("virtio");
        let kind = n["kind"].as_str().unwrap_or("bridge");
        let dev = if kind == "nat" {
            format!(
                "<interface type='user'><model type='{}'/></interface>",
                xml_escape(model)
            )
        } else {
            let br = n["bridge"].as_str().unwrap_or("linas0");
            format!(
                "<interface type='bridge'><source bridge='{}'/><mac address='{}'/><model type='{}'/></interface>",
                xml_escape(br),
                xml_escape(&mac),
                xml_escape(model)
            )
        };
        x = replace_or_insert_devices(&x, &dev);
    }
    // disks: keep root volume, append extra configs
    x = strip_tag_blocks(&x, "disk");
    let root_path = format!(
        "/var/lib/libvirt/images/{}.qcow2",
        xml_domain_name(xml).replace(' ', "")
    );
    let mut disks = vec![
        json!({"idx":0,"target":"vda","bus":"virtio","format":"qcow2","path":root_path,"readonly":false}),
    ];
    if let Some(extra) = cfg["disks"].as_array() {
        for (i, d) in extra.iter().enumerate() {
            let mut dd = d.clone();
            if dd["target"].as_str().unwrap_or("").is_empty() {
                dd["target"] = json!(format!("vd{}", (b'a' + i as u8 + 1) as char));
            }
            if dd["bus"].as_str().unwrap_or("").is_empty() {
                dd["bus"] = json!("virtio");
            }
            if dd["format"].as_str().unwrap_or("").is_empty() {
                dd["format"] = json!("qcow2");
            }
            if dd["path"].as_str().unwrap_or("").is_empty() {
                dd["path"] = json!(format!(
                    "/var/lib/libvirt/images/{}-data-{}.qcow2",
                    xml_domain_name(xml).replace(' ', ""),
                    i + 1
                ));
            }
            disks.push(dd);
        }
    }
    for d in &disks {
        let bus = d["bus"].as_str().unwrap_or("virtio");
        let fmt = d["format"].as_str().unwrap_or("qcow2");
        let ro = if d["readonly"].as_bool().unwrap_or(false) {
            " readonly='yes'"
        } else {
            ""
        };
        let dev = format!(
            "<disk type='file' device='disk'><driver name='qemu' type='{}'/><source file='{}'/><target dev='{}' bus='{}'/>{ro}</disk>",
            xml_escape(fmt),
            xml_escape(d["path"].as_str().unwrap_or("")),
            xml_escape(d["target"].as_str().unwrap_or("vda")),
            xml_escape(bus)
        );
        x = replace_or_insert_devices(&x, &dev);
    }
    // passthrough hosts
    x = strip_tag_blocks(&x, "hostdev");
    if let Some(pts) = cfg["passthrough"].as_array() {
        for p in pts {
            if p["enabled"].as_bool() == Some(false) {
                continue;
            }
            let addr = p["address"].as_str().unwrap_or("");
            let (domain, bus, slot, func) = split_pci(addr);
            let dev = format!(
                "<hostdev mode='subsystem' type='pci' managed='yes'><source><address domain='0x{domain}' bus='0x{bus}' slot='0x{slot}' function='0x{func}'/></source></hostdev>"
            );
            x = replace_or_insert_devices(&x, &dev);
        }
    }
    // machine/cpu mode edits
    if let Some(m) = cfg["machine"].as_str() {
        x = replace_attr(&x, "domain", "machine", &xml_escape(m));
    }
    if let Some(c) = cfg["cpu_mode"].as_str() {
        if let Some(i) = x.find("<cpu") {
            if let Some(gt) = x[i..].find('>') {
                let end = i + gt;
                let tag = &x[i..=end];
                let newtag = if tag.contains(" mode=") {
                    set_attr(tag, "mode", &xml_escape(c))
                } else if tag.ends_with("/>") {
                    format!("<cpu mode='{}'/>", xml_escape(c))
                } else {
                    format!(
                        "{}{}>",
                        tag.trim_end_matches('>'),
                        format!(" mode='{}'", xml_escape(c))
                    )
                };
                let mut y = x.clone();
                y.replace_range(i..=end, &newtag);
                x = y;
            }
        }
    }
    x = apply_firmware(&x, cfg["firmware"].as_str().unwrap_or("uefi"));
    x = strip_tag_blocks(&x, "tpm");
    if cfg["tpm"].as_bool().unwrap_or(false) {
        x = replace_or_insert_devices(
            &x,
            "<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>",
        );
    }
    x
}
fn xml_domain_name(xml: &str) -> String {
    xml_tag(xml, "name")
        .or_else(|| xml_tag(xml, "domain"))
        .unwrap_or_else(|| "linas-vm".into())
}
fn split_pci(addr: &str) -> (String, String, String, String) {
    let p: Vec<&str> = addr.trim_start_matches("0000:").split([':', '.']).collect();
    (
        if addr.starts_with("0000:") {
            "0000"
        } else {
            "0000"
        }
        .into(),
        if p.len() >= 3 {
            p[0].to_string()
        } else {
            "00".into()
        },
        if p.len() >= 3 {
            p[1].to_string()
        } else {
            "00".into()
        },
        if p.len() >= 3 {
            p.get(2).copied().unwrap_or("0").to_string()
        } else {
            "0".into()
        },
    )
}
fn set_attr(tag: &str, name: &str, val: &str) -> String {
    let key = format!("{name}='");
    if let Some(i) = tag.find(&key) {
        let start = i + key.len();
        if let Some(end) = tag[start..].find('\'') {
            let mut s = tag.to_string();
            s.replace_range(start..start + end, val);
            return s;
        }
    }
    tag.to_string()
}
fn replace_attr(xml: &str, element: &str, attr: &str, val: &str) -> String {
    let pat = format!("<{element}");
    if let Some(i) = xml.find(&pat) {
        if let Some(gt) = xml[i..].find('>') {
            let end = i + gt;
            let tag = &xml[i..=end];
            let mut newtag = if tag.contains(&format!(" {attr}=")) {
                set_attr(tag, attr, val)
            } else {
                tag.replacen(
                    &format!("<{element}"),
                    &format!("<{element} {attr}='{val}'"),
                    1,
                )
            };
            if tag.ends_with("/>") && !newtag.ends_with("/>") {
                newtag.push_str("/>");
            }
            let mut out = xml.to_string();
            out.replace_range(i..=end, &newtag);
            return out;
        }
    }
    xml.to_string()
}
fn host_swtpm_available() -> bool {
    ["/usr/bin/swtpm", "/usr/sbin/swtpm", "/usr/bin/swtpm_setup"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}
fn host_uefi_available() -> bool {
    ["/usr/share/OVMF", "/usr/share/edk2", "/usr/share/qemu"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}
pub async fn vm_host_capabilities(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let mem_total_kb: u64 = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0);
    let mem_avail_kb: u64 = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemAvailable:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0);
    let mem_total_mb = mem_total_kb / 1024;
    let mem_available_mb = mem_avail_kb / 1024;
    let mem_limit_mb = (mem_total_mb * 80 / 100).min(mem_total_mb.saturating_sub(512));
    let vcpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let kvm = std::path::Path::new("/dev/kvm").exists();
    let swtpm = host_swtpm_available();
    let uefi = host_uefi_available();
    // TPM 2.0 is optional. Windows 11 only gets a recommendation, never a hard requirement.
    Ok(Json(
        json!({"kvm": kvm, "libvirt": priv_virsh_exec(
        &state,
        &["-c".into(),"qemu:///system".into(),"version".into()],
        t,
    ).await.map(|o|o.ok).unwrap_or(false), "uefi": uefi, "bios": true, "tpm2": swtpm, "swtpm_available": swtpm, "tpm_required": false, "vcpus": vcpus, "memory_total_mb": mem_total_mb, "memory_available_mb": mem_available_mb, "memory_limit_mb": mem_limit_mb, "network_default": "default"}),
    ))
}

pub async fn list_host_bridges(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    Ok(Json(json!({"bridges":linux_bridges()})))
}
pub async fn list_host_pci(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "vms.manage")?;
    let devices = host_pci_devices();
    let iommu = std::path::Path::new("/sys/kernel/iommu_groups").is_dir();
    Ok(Json(json!({"items":devices,"iommu_enabled":iommu})))
}
pub async fn get_vm_ext_config(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let vm = sqlx::query(
        "SELECT id,name,vcpus,memory_mb,disk_gb,iso_path,network,state FROM vms WHERE id=?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(t))?
    .ok_or_else(|| nf(t, "虚拟机"))?;
    let mut cfg=vm_config_for(&state,&id,t).await?.unwrap_or_else(||json!({"vm_id":id,"machine":"q35","firmware":"uefi","cpu_mode":"host-model","nics":[{"idx":0,"kind":"bridge","model":"virtio","bridge":row_str(&vm,"network"),"mac":derive_mac(&row_str(&vm,"id"),0),"enabled":true}],"disks":[{"idx":0,"target":"vda","bus":"virtio","format":"qcow2","path":format!("/var/lib/libvirt/images/{}.qcow2",row_str(&vm,"name")),"readonly":false}],"passthrough":[],"tpm":false,"autostart":false}));
    cfg["bridges"] = json!(linux_bridges());
    cfg["iommu_enabled"] = json!(std::path::Path::new("/sys/kernel/iommu_groups").is_dir());
    Ok(Json(
        json!({"vm":{"id":row_str(&vm,"id"),"name":row_str(&vm,"name"),"state":row_str(&vm,"state"),"vcpus":vm.try_get::<i64,_>("vcpus").unwrap_or(0),"memory_mb":vm.try_get::<i64,_>("memory_mb").unwrap_or(0)},"config":cfg}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmExtReq {
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub firmware: Option<String>,
    #[serde(default)]
    pub cpu_mode: Option<String>,
    #[serde(default)]
    pub nics: Option<Vec<Value>>,
    #[serde(default)]
    pub disks: Option<Vec<Value>>,
    #[serde(default)]
    pub passthrough: Option<Vec<Value>>,
    #[serde(default)]
    pub tpm: Option<bool>,
    #[serde(default)]
    pub autostart: Option<bool>,
    #[serde(default)]
    pub confirm_recreate: bool,
}
pub async fn put_vm_ext_config(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<VmExtReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "vms.manage")?;
    let vm = sqlx::query("SELECT id,name,network,state FROM vms WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(t))?
        .ok_or_else(|| nf(t, "虚拟机"))?;
    let name = row_str(&vm, "name");
    let domain = if name.starts_with("linas-vm-") {
        name.clone()
    } else {
        format!("linas-vm-{name}")
    };
    let old=vm_config_for(&state,&id,t).await?.unwrap_or_else(||json!({"vm_id":id,"machine":"q35","firmware":"uefi","cpu_mode":"host-model","nics":[{"idx":0,"kind":"bridge","model":"virtio","bridge":row_str(&vm,"network"),"mac":derive_mac(&id,0),"enabled":true}],"disks":[{"idx":0,"target":"vda","bus":"virtio","format":"qcow2","path":format!("/var/lib/libvirt/images/{domain}.qcow2"),"readonly":false}],"passthrough":[],"tpm":false,"autostart":false}));
    let mut cfg = old.clone().as_object().cloned().unwrap_or_default();
    if let Some(v) = b.machine {
        if !matches!(v.as_str(), "q35" | "i440fx" | "pc-q35-8.2") {
            return Err(ApiError::field(
                t,
                "machine",
                "machine 仅支持 q35 或 i440fx",
            ));
        }
        cfg.insert("machine".into(), json!(v));
    }
    if let Some(v) = b.firmware {
        if !matches!(v.as_str(), "uefi" | "bios") {
            return Err(ApiError::field(
                t,
                "firmware",
                "firmware 仅支持 uefi 或 bios",
            ));
        }
        cfg.insert("firmware".into(), json!(v));
    }
    if let Some(v) = b.cpu_mode {
        if !matches!(v.as_str(), "host-passthrough" | "host-model") {
            return Err(ApiError::field(
                t,
                "cpu_mode",
                "cpu_mode 仅支持 host-model 或 host-passthrough",
            ));
        }
        cfg.insert("cpu_mode".into(), json!(v));
    }
    if let Some(v) = b.tpm {
        if v && !host_swtpm_available() {
            return Err(ApiError::new(
                t,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-VM-NO-SWTPM",
                "TPM 2.0 不可用",
                "当前主机未安装 swtpm；可不启用 TPM 继续配置其他硬件",
            ));
        }
        cfg.insert("tpm".into(), json!(v));
    }
    if let Some(v) = b.autostart {
        cfg.insert("autostart".into(), json!(v));
    }
    if let Some(nics) = b.nics {
        if nics.len() > 8 {
            return Err(ApiError::field(t, "nics", "网卡最多 8 个"));
        }
        let mut seen = std::collections::HashSet::new();
        for (i, n) in nics.iter().enumerate() {
            let kind = n["kind"].as_str().unwrap_or("bridge");
            let model = n["model"].as_str().unwrap_or("virtio");
            if !matches!(kind, "bridge" | "nat") {
                return Err(ApiError::field(t, "nics", "网卡模式仅支持 bridge 或 nat"));
            }
            if !["virtio", "e1000", "e1000e", "rtl8139"].contains(&model) {
                return Err(ApiError::field(t, "nics", "网卡型号不支持"));
            }
            if kind == "bridge" {
                let br = n["bridge"].as_str().unwrap_or("");
                if !linux_bridges().iter().any(|x| x == br) {
                    return Err(ApiError::field(t, "nics", format!("宿主桥不存在：{br}")));
                }
            }
            let mac = n["mac"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| derive_mac(&id, i));
            if !valid_mac(&mac) {
                return Err(ApiError::field(t, "nics", "MAC 地址不合法"));
            }
            if !seen.insert(mac.to_ascii_lowercase()) {
                return Err(ApiError::field(t, "nics", "MAC 地址重复"));
            }
        }
        let arr: Vec<Value> = nics
            .into_iter()
            .enumerate()
            .map(|(i, mut n)| {
                if n["mac"].as_str().unwrap_or("").is_empty() {
                    n["mac"] = json!(derive_mac(&id, i));
                }
                n["idx"] = json!(i);
                n
            })
            .collect();
        cfg.insert("nics".into(), json!(arr));
    }
    if let Some(disks) = b.disks {
        if disks.len() > 8 {
            return Err(ApiError::field(t, "disks", "磁盘最多 8 个"));
        }
        let mut targets = std::collections::HashSet::new();
        for (i, d) in disks.iter().enumerate() {
            let bus = d["bus"].as_str().unwrap_or("virtio");
            let fmt = d["format"].as_str().unwrap_or("qcow2");
            let size = d["size_gb"].as_u64().unwrap_or(0);
            if !matches!(bus, "virtio" | "sata" | "scsi")
                || !matches!(fmt, "qcow2" | "raw")
                || size > 65536
            {
                return Err(ApiError::field(t, "disks", "磁盘总线/格式/容量不合法"));
            }
            let target = d["target"].as_str().unwrap_or("");
            if target.is_empty()
                || target.len() > 16
                || !target
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                || !targets.insert(target.to_string())
            {
                return Err(ApiError::field(t, "disks", "磁盘目标名不合法或重复"));
            }
            let path = d["path"].as_str().unwrap_or("");
            if path.is_empty()
                || !path.starts_with("/var/lib/libvirt/images/")
                || path.contains("..")
                || path.contains(['\n', '\r', '\0'])
                || path.len() > 512
            {
                return Err(ApiError::field(
                    t,
                    "disks",
                    "磁盘路径必须在 /var/lib/libvirt/images/ 下",
                ));
            }
            let _ = i;
        }
        cfg.insert("disks".into(), json!(disks));
    }
    if let Some(pts) = b.passthrough {
        if !std::path::Path::new("/sys/kernel/iommu_groups").is_dir() && !pts.is_empty() {
            return Err(ApiError::new(
                t,
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-VM-NO-IOMMU",
                "IOMMU 未启用",
                "BIOS/UEFI 未启用 IOMMU，无法直通 PCI 设备",
            ));
        }
        let host = host_pci_devices();
        let mut groups = std::collections::HashSet::new();
        for p in &pts {
            let addr = p["address"].as_str().unwrap_or("");
            let h = host
                .iter()
                .find(|h| h["address"].as_str() == Some(addr))
                .ok_or_else(|| {
                    ApiError::field(t, "passthrough", format!("PCI 设备不存在：{addr}"))
                })?;
            let grp = h["iommu_group"].as_str().unwrap_or("").to_string();
            if grp.is_empty() {
                return Err(ApiError::field(
                    t,
                    "passthrough",
                    format!("设备 {addr} 没有独立 IOMMU 组"),
                ));
            }
            if !groups.insert(grp.clone()) {
                return Err(ApiError::field(
                    t,
                    "passthrough",
                    format!("同一 IOMMU 组 {grp} 仅可直通一个设备"),
                ));
            }
        }
        cfg.insert("passthrough".into(), json!(pts));
    }
    let new = Value::Object(cfg.clone());
    let live = row_str(&vm, "state") == "running" || row_str(&vm, "state") == "paused";
    if live && !b.confirm_recreate {
        return Err(ApiError::new(
            t,
            axum::http::StatusCode::CONFLICT,
            "LINAS-VM-LIVE",
            "虚拟机正在运行",
            "需要确认重建（confirm_recreate=true）后应用硬件配置",
        ));
    }
    let xml = dump_vm_xml(&state, &domain, t).await?;
    let new_xml = rebuild_vm_devices(&xml, &new, &derive_mac(&id, 0));
    // Apply storage disks first, roll back files on failure.
    let mut created: Vec<String> = Vec::new();
    if let Some(disks) = new["disks"].as_array() {
        for d in disks.iter().skip(1) {
            let p = d["path"].as_str().unwrap_or("");
            if p.is_empty() || std::path::Path::new(p).exists() {
                continue;
            }
            if !p.starts_with("/var/lib/libvirt/images/") || p.contains("..") {
                return Err(ApiError::field(
                    t,
                    "disks",
                    "磁盘路径必须在 /var/lib/libvirt/images/ 下",
                ));
            }
            let size = d["size_gb"].as_u64().unwrap_or(0);
            if size == 0 {
                return Err(ApiError::field(t, "disks", "新磁盘需要 size_gb"));
            }
            let fmt = d["format"].as_str().unwrap_or("qcow2");
            let out = priv_exec(
                &state,
                "qemu-img",
                &[
                    "create".into(),
                    "-f".into(),
                    fmt.into(),
                    p.into(),
                    format!("{size}G"),
                ],
                None,
                t,
            )
            .await?;
            if !out.ok {
                for f in &created {
                    let _ = priv_exec(&state, "rm", &["-f".into(), f.clone()], None, t).await;
                }
                return Err(bad_cmd_error(t, "创建附加虚拟磁盘", &out));
            }
            created.push(p.to_string());
        }
    }
    let was_running = live;
    if was_running {
        let out = priv_virsh_exec(
        &state,
        &[
                "-c".into(),
                "qemu:///system".into(),
                "destroy".into(),
                domain.clone(),
            ],
        t,
    )
        .await?;
        if !out.ok {
            for f in &created {
                let _ = priv_exec(&state, "rm", &["-f".into(), f.clone()], None, t).await;
            }
            return Err(bad_cmd_error(t, "关闭虚拟机以应用配置", &out));
        }
    }
    if let Err(e) = define_vm_xml(&state, &domain, &new_xml, t).await {
        let _ = define_vm_xml(&state, &domain, &xml, t).await;
        if was_running {
            let _ = priv_virsh_exec(
        &state,
        &[
                    "-c".into(),
                    "qemu:///system".into(),
                    "start".into(),
                    domain.clone(),
                ],
        t,
    )
            .await;
        }
        for f in &created {
            let _ = priv_exec(&state, "rm", &["-f".into(), f.clone()], None, t).await;
        }
        return Err(e);
    }
    let mut nvram_removed = false;
    if old["firmware"].as_str() == Some("uefi") && new["firmware"].as_str() == Some("bios") {
        let nvram = format!("/var/lib/libvirt/qemu/nvram/{domain}_VARS.fd");
        if let Ok(out) = priv_exec(&state, "rm", &["-f".into(), nvram.clone()], None, t).await {
            nvram_removed = out.ok;
            if !out.ok {
                tracing::warn!(%domain, stderr=%out.stderr, "清理 UEFI NVRAM 失败");
            }
        }
    }
    let now = iso_now();
    sqlx::query("INSERT INTO vm_runtime_configs (vm_id,machine,firmware,cpu_mode,nics_json,disks_json,passthrough_json,tpm,autostart,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(vm_id) DO UPDATE SET machine=excluded.machine,firmware=excluded.firmware,cpu_mode=excluded.cpu_mode,nics_json=excluded.nics_json,disks_json=excluded.disks_json,passthrough_json=excluded.passthrough_json,tpm=excluded.tpm,autostart=excluded.autostart,updated_at=excluded.updated_at").bind(&id).bind(new["machine"].as_str().unwrap_or("q35")).bind(new["firmware"].as_str().unwrap_or("uefi")).bind(new["cpu_mode"].as_str().unwrap_or("host-model")).bind(new["nics"].to_string()).bind(new["disks"].to_string()).bind(new["passthrough"].to_string()).bind(i64::from(new["tpm"].as_bool().unwrap_or(false))).bind(i64::from(new["autostart"].as_bool().unwrap_or(false))).bind(&now).execute(&state.pool).await.map_err(|_|internal(t))?;
    let auto_out = if new["autostart"].as_bool().unwrap_or(false) {
        priv_virsh_exec(
        &state,
        &[
                "-c".into(),
                "qemu:///system".into(),
                "autostart".into(),
                domain.clone(),
            ],
        t,
    )
        .await?
    } else {
        priv_virsh_exec(
        &state,
        &[
                "-c".into(),
                "qemu:///system".into(),
                "autostart".into(),
                domain.clone(),
                "--disable".into(),
            ],
        t,
    )
        .await?
    };
    if !auto_out.ok {
        tracing::warn!(domain=%domain, stderr=%auto_out.stderr, "设置虚拟机自动启动失败");
    }
    if was_running {
        let out = priv_virsh_exec(
        &state,
        &[
                "-c".into(),
                "qemu:///system".into(),
                "start".into(),
                domain.clone(),
            ],
        t,
    )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(t, "重新启动虚拟机", &out));
        }
    }
    audit_action(&state,&headers,&ctx,"vms.config.update","vm",Some(&id),json!({"nics":new["nics"].as_array().map(|a|a.len()).unwrap_or(0),"disks":new["disks"].as_array().map(|a|a.len()).unwrap_or(0),"passthrough":new["passthrough"].as_array().map(|a|a.len()).unwrap_or(0),"recreated":was_running})).await;
    Ok(Json(
        json!({"vm_id":id,"config":new,"recreated":was_running,"nvram_removed":nvram_removed,"note":if new["firmware"].as_str()==Some("bios"){if nvram_removed{"已按 BIOS 固件重建域定义，并清理旧 UEFI NVRAM 文件"}else{"已按 BIOS 固件重建域定义"}}else{"已按 UEFI（libvirt 自动固件）重建域定义"}}),
    ))
}
