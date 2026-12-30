use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    crypto::random_token,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, clean_relative, iso_now, new_id, priv_exec, require_cap,
        row_opt_str, row_str, valid_name,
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

fn validate_local_path(raw: &str, trace: &str) -> ApiResult<String> {
    let p = raw.trim();
    if !p.starts_with('/') || p.contains('\0') || p.split('/').any(|s| s == "..") || p.len() > 1024
    {
        return Err(ApiError::field(
            trace,
            "local_path",
            "必须是绝对路径且不能包含 ..",
        ));
    }
    if !(p.starts_with("/mnt/") || p.starts_with("/system-data/")) {
        return Err(ApiError::field(
            trace,
            "local_path",
            "仅允许 /mnt 或 /system-data 下的路径",
        ));
    }
    Ok(p.trim_end_matches('/').to_string())
}

fn valid_remote_name(name: &str) -> bool {
    valid_name(name, 48)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn rclone_obscure_sync(value: &str) -> Result<String, String> {
    let out = std::process::Command::new("rclone")
        .arg("obscure")
        .arg(value)
        .output()
        .map_err(|e| format!("无法执行 rclone obscure：{e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn checked_conf_value(key: &str, value: &str) -> Result<String, String> {
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(format!("配置键 {key} 非法"));
    }
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(format!("配置项 {key} 不能包含换行或空字符"));
    }
    Ok(value.to_string())
}

fn build_rclone_config(provider: &str, config: &Value) -> Result<String, String> {
    let obj = config
        .as_object()
        .ok_or_else(|| "config 必须是对象".to_string())?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    let s = |k: &str| {
        obj.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    match provider {
        "s3" => {
            for k in ["endpoint", "bucket", "access_key_id", "secret_access_key"] {
                if s(k).is_empty() {
                    return Err(format!("S3 远程缺少 {k}"));
                }
            }
            pairs.push(("type".into(), "s3".into()));
            pairs.push((
                "provider".into(),
                if s("vendor").is_empty() {
                    "Other".into()
                } else {
                    s("vendor")
                },
            ));
            pairs.push(("access_key_id".into(), s("access_key_id")));
            pairs.push(("secret_access_key".into(), s("secret_access_key")));
            pairs.push(("endpoint".into(), s("endpoint")));
            if !s("region").is_empty() {
                pairs.push(("region".into(), s("region")));
            }
            pairs.push(("env_auth".into(), "false".into()));
        }
        "webdav" => {
            let url = s("url");
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("WebDAV URL 必须以 http:// 或 https:// 开头".into());
            }
            if s("user").is_empty() || s("password").is_empty() {
                return Err("WebDAV 远程缺少 user 或 password".into());
            }
            pairs.push(("type".into(), "webdav".into()));
            pairs.push(("url".into(), url));
            pairs.push(("vendor".into(), "other".into()));
            pairs.push(("user".into(), s("user")));
            pairs.push(("pass".into(), rclone_obscure_sync(&s("password"))?));
        }
        "sftp" => {
            if s("host").is_empty() || s("user").is_empty() || s("password").is_empty() {
                return Err("SFTP 远程缺少 host、user 或 password".into());
            }
            pairs.push(("type".into(), "sftp".into()));
            pairs.push(("host".into(), s("host")));
            pairs.push(("user".into(), s("user")));
            pairs.push(("pass".into(), rclone_obscure_sync(&s("password"))?));
            if !s("key_file").is_empty() {
                pairs.push(("key_file".into(), s("key_file")));
            }
        }
        "ftp" => {
            if s("host").is_empty() || s("user").is_empty() || s("password").is_empty() {
                return Err("FTP 远程缺少 host、user 或 password".into());
            }
            pairs.push(("type".into(), "ftp".into()));
            pairs.push(("host".into(), s("host")));
            pairs.push(("user".into(), s("user")));
            pairs.push(("pass".into(), rclone_obscure_sync(&s("password"))?));
            pairs.push((
                "tls".into(),
                if obj.get("tls").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "true".into()
                } else {
                    "false".into()
                },
            ));
        }
        "custom" => {
            if s("type").is_empty() {
                return Err("custom 远程必须在 config 中提供 type".into());
            }
            for (k, v) in obj {
                let val = v
                    .as_str()
                    .ok_or_else(|| format!("custom 配置项 {k} 必须是字符串"))?;
                pairs.push((k.to_ascii_lowercase(), val.to_string()));
            }
        }
        _ => return Err("provider 允许 s3、webdav、sftp、ftp、custom".into()),
    }
    let mut out = String::from("[linas]\n");
    for (k, v) in pairs {
        out.push_str(&format!("{k} = {}\n", checked_conf_value(&k, &v)?));
    }
    Ok(out)
}

fn secret_remote_config(provider: &str, config: &Value) -> Value {
    let mut cleaned = config.clone();
    if let Some(obj) = cleaned.as_object_mut() {
        for key in ["password", "secret_access_key", "token", "pass"] {
            if obj.contains_key(key) {
                obj.insert(key.into(), json!("***"));
            }
        }
    }
    json!({"provider": provider, "config": cleaned})
}

async fn write_rclone_conf(state: &AppState, remote_id: &str, content: &str) -> ApiResult<PathBuf> {
    let dir = state.config.data_dir.join("tmp");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|_| internal("rclone-config"))?;
    let path = dir.join(format!("rclone-{remote_id}.conf"));
    tokio::fs::write(&path, content)
        .await
        .map_err(|_| internal("rclone-config"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

pub async fn list_remotes(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, provider, config_enc, enabled, last_test_at, last_test_status, last_test_message, created_at, updated_at FROM cloud_remotes ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| {
        let provider = row_str(&r, "provider");
        let cfg = state.master_key.open(&row_str(&r, "config_enc")).ok().and_then(|b| String::from_utf8(b).ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok()).unwrap_or(json!({}));
        json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "provider": provider, "config": secret_remote_config(&provider, &cfg)["config"].clone(),
            "enabled": r.try_get::<i64, _>("enabled").unwrap_or(0) != 0, "last_test_at": row_opt_str(&r, "last_test_at"), "last_test_status": row_opt_str(&r, "last_test_status"),
            "last_test_message": row_opt_str(&r, "last_test_message"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")})
    }).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteReq {
    pub name: String,
    pub provider: String,
    pub config: Value,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_true() -> bool {
    true
}

pub async fn create_remote(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<RemoteReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    if !valid_remote_name(&body.name) {
        return Err(ApiError::field(
            trace,
            "name",
            "远程名称仅允许字母、数字、_、-、.，最长 48 字符",
        ));
    }
    build_rclone_config(&body.provider, &body.config)
        .map_err(|e| ApiError::field(trace, "config", e))?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM cloud_remotes WHERE name = ?")
        .bind(&body.name)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "云远程名称已存在"));
    }
    let enc = state
        .master_key
        .seal(body.config.to_string().as_bytes())
        .map_err(|_| internal(trace))?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO cloud_remotes (id, name, provider, config_enc, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.provider).bind(&enc).bind(i64::from(body.enabled)).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "cloud.remote.create",
        "cloud_remote",
        Some(&id),
        json!({"name": body.name, "provider": body.provider}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name, "provider": body.provider})),
    ))
}

pub async fn delete_remote(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let jobs: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM cloud_sync_jobs WHERE remote_id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if jobs > 0 {
        return Err(ApiError::conflict(
            trace,
            "仍有云同步任务引用该远程，请先删除任务",
        ));
    }
    let res = sqlx::query("DELETE FROM cloud_remotes WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "云远程"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "cloud.remote.delete",
        "cloud_remote",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

async fn remote_config_from_db(
    state: &AppState,
    remote_id: &str,
    trace: &str,
) -> ApiResult<(String, String, String)> {
    let row = sqlx::query(
        "SELECT name, provider, config_enc FROM cloud_remotes WHERE id = ? AND enabled = 1",
    )
    .bind(remote_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "云远程"))?;
    let provider = row_str(&row, "provider");
    let cfg_raw = state
        .master_key
        .open(&row_str(&row, "config_enc"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| internal(trace))?;
    let cfg: Value = serde_json::from_str(&cfg_raw).map_err(|_| internal(trace))?;
    let conf = build_rclone_config(&provider, &cfg).map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-CLOUD-CONFIG",
            "云远程配置无效",
            e,
        )
    })?;
    Ok((row_str(&row, "name"), provider, conf))
}

pub async fn test_remote(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let (_name, _provider, conf) = remote_config_from_db(&state, &id, trace).await?;
    let path = write_rclone_conf(&state, &id, &conf).await?;
    let out = priv_exec(
        &state,
        "rclone",
        &[
            "--config".into(),
            path.to_string_lossy().to_string(),
            "lsd".into(),
            "linas:".into(),
            "--max-depth".into(),
            "1".into(),
        ],
        None,
        trace,
    )
    .await;
    let _ = std::fs::remove_file(&path);
    let (ok, message) = match out {
        Ok(o) if o.ok => (
            true,
            format!("连接成功，顶层目录 {} 项", o.stdout.lines().count()),
        ),
        Ok(o) => (
            false,
            o.stderr
                .lines()
                .last()
                .unwrap_or("rclone 执行失败")
                .chars()
                .take(240)
                .collect(),
        ),
        Err(e) => {
            let _ = sqlx::query("UPDATE cloud_remotes SET last_test_at = ?, last_test_status = 'failed', last_test_message = ?, updated_at = ? WHERE id = ?").bind(iso_now()).bind(&e.detail).bind(iso_now()).bind(&id).execute(&state.pool).await;
            return Err(e);
        }
    };
    let now = iso_now();
    sqlx::query("UPDATE cloud_remotes SET last_test_at = ?, last_test_status = ?, last_test_message = ?, updated_at = ? WHERE id = ?")
        .bind(&now).bind(if ok { "success" } else { "failed" }).bind(&message).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "cloud.remote.test",
        "cloud_remote",
        Some(&id),
        json!({"ok": ok}),
    )
    .await;
    Ok(Json(json!({"ok": ok, "message": message})))
}

pub async fn list_cloud_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT j.id, j.name, j.remote_id, r.name AS remote_name, r.provider, j.remote_path, j.local_path, j.direction, j.schedule, j.delete_extra, j.enabled, j.last_run_at, j.last_status, j.last_message, j.created_at, j.updated_at FROM cloud_sync_jobs j LEFT JOIN cloud_remotes r ON r.id = j.remote_id ORDER BY j.created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "remote_id": row_str(&r, "remote_id"), "remote_name": row_opt_str(&r, "remote_name"), "provider": row_opt_str(&r, "provider"),
        "remote_path": row_str(&r, "remote_path"), "local_path": row_str(&r, "local_path"), "direction": row_str(&r, "direction"), "schedule": row_str(&r, "schedule"),
        "delete_extra": r.try_get::<i64, _>("delete_extra").unwrap_or(0) != 0, "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0, "last_run_at": row_opt_str(&r, "last_run_at"), "last_status": row_opt_str(&r, "last_status"), "last_message": row_opt_str(&r, "last_message"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudJobReq {
    pub name: String,
    pub remote_id: String,
    #[serde(default)]
    pub remote_path: String,
    pub local_path: String,
    #[serde(default = "default_push")]
    pub direction: String,
    #[serde(default)]
    pub schedule: String,
    #[serde(default)]
    pub delete_extra: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_push() -> String {
    "push".into()
}

pub async fn create_cloud_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CloudJobReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "任务名称不合法"));
    }
    if !matches!(body.direction.as_str(), "push" | "pull") {
        return Err(ApiError::field(
            trace,
            "direction",
            "direction 允许 push、pull",
        ));
    }
    let local = validate_local_path(&body.local_path, trace)?;
    if !Path::new(&local).is_dir() {
        return Err(ApiError::field(trace, "local_path", "本地目录不存在"));
    }
    if body.remote_path.chars().any(|c| c.is_control())
        || body.remote_path.starts_with('/')
        || body.remote_path.split('/').any(|s| s == "..")
    {
        return Err(ApiError::field(
            trace,
            "remote_path",
            "远端路径必须是相对路径且不能包含 ..",
        ));
    }
    let remote_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM cloud_remotes WHERE id = ?")
            .bind(&body.remote_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if remote_exists.is_none() {
        return Err(ApiError::field(trace, "remote_id", "云远程不存在"));
    }
    if !body.schedule.trim().is_empty() && !crate::security::valid_cron(body.schedule.trim()) {
        return Err(ApiError::field(
            trace,
            "schedule",
            "schedule 必须为 5 段 cron 表达式",
        ));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO cloud_sync_jobs (id, name, remote_id, remote_path, local_path, direction, schedule, delete_extra, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.remote_id).bind(body.remote_path.trim_matches('/')).bind(&local).bind(&body.direction).bind(body.schedule.trim()).bind(i64::from(body.delete_extra)).bind(i64::from(body.enabled)).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "cloud.sync.create",
        "cloud_sync_job",
        Some(&id),
        json!({"name": body.name, "direction": body.direction}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name})),
    ))
}

pub async fn delete_cloud_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let res = sqlx::query("DELETE FROM cloud_sync_jobs WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "云同步任务"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "cloud.sync.delete",
        "cloud_sync_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn run_cloud_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM cloud_sync_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "云同步任务"));
    }
    let now = iso_now();
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| internal(trace))?;
    sqlx::query("UPDATE cloud_sync_jobs SET last_run_at = ?, last_status = 'running', last_message = NULL, updated_at = ? WHERE id = ?")
        .bind(&now).bind(&now).bind(&id).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    crate::task_queue::enqueue_in_tx(
        &mut tx,
        "cloud_sync",
        json!({"job_id": id}),
        0,
        true,
        Some(&ctx.user.id),
    )
    .await
    .map_err(|error| {
        ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-TASK-ENQUEUE",
            "任务入队失败",
            error,
        )
    })?;
    tx.commit().await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "cloud.sync.run",
        "cloud_sync_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"queued": true, "id": id})),
    ))
}

pub async fn execute_cloud_job(state: AppState, job_id: &str) {
    let trace = "cloud-sync";
    let row = sqlx::query("SELECT id, remote_id, remote_path, local_path, direction, delete_extra FROM cloud_sync_jobs WHERE id = ?").bind(job_id).fetch_optional(&state.pool).await.ok().flatten();
    let Some(row) = row else {
        return;
    };
    let remote_id = row_str(&row, "remote_id");
    let remote_path = row_str(&row, "remote_path");
    let local = row_str(&row, "local_path");
    let direction = row_str(&row, "direction");
    let delete_extra = row.try_get::<i64, _>("delete_extra").unwrap_or(0) != 0;
    let (ok, message) = match remote_config_from_db(&state, &remote_id, trace).await {
        Ok((_name, _provider, conf)) => {
            let conf_path = match write_rclone_conf(&state, &remote_id, &conf).await {
                Ok(p) => p,
                Err(e) => {
                    finish_cloud_job(&state, job_id, false, &e.detail).await;
                    return;
                }
            };
            let remote_spec = if remote_path.is_empty() {
                "linas:".to_string()
            } else {
                format!("linas:{}", remote_path)
            };
            let command = if delete_extra { "sync" } else { "copy" };
            let mut args = vec![
                "--config".to_string(),
                conf_path.to_string_lossy().to_string(),
                command.to_string(),
                "--transfers".into(),
                "4".into(),
                "--checkers".into(),
                "8".into(),
            ];
            if direction == "push" {
                args.push(local.clone());
                args.push(remote_spec);
            } else {
                args.push(remote_spec);
                args.push(local.clone());
            }
            let result = priv_exec(&state, "rclone", &args, None, trace).await;
            let _ = std::fs::remove_file(&conf_path);
            match result {
                Ok(o) if o.ok => (
                    true,
                    o.stderr
                        .lines()
                        .rev()
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" | ")
                        .chars()
                        .take(300)
                        .collect::<String>(),
                ),
                Ok(o) => (
                    false,
                    o.stderr
                        .lines()
                        .last()
                        .unwrap_or("rclone 执行失败")
                        .chars()
                        .take(300)
                        .collect(),
                ),
                Err(e) => (false, e.detail),
            }
        }
        Err(e) => (false, e.detail),
    };
    finish_cloud_job(&state, job_id, ok, &message).await;
}

async fn finish_cloud_job(state: &AppState, job_id: &str, ok: bool, message: &str) {
    let now = iso_now();
    let _ = sqlx::query("UPDATE cloud_sync_jobs SET last_run_at = ?, last_status = ?, last_message = ?, updated_at = ? WHERE id = ?")
        .bind(&now).bind(if ok { "success" } else { "failed" }).bind(message).bind(&now).bind(job_id).execute(&state.pool).await;
}

pub async fn cloud_tick(state: &AppState) {
    let now = Utc::now();
    let minute_key = now.format("%Y-%m-%dT%H:%M").to_string();
    let rows = sqlx::query("SELECT id, schedule, last_run_at FROM cloud_sync_jobs WHERE enabled = 1 AND schedule != ''").fetch_all(&state.pool).await.unwrap_or_default();
    for row in rows {
        if row_opt_str(&row, "last_run_at").is_some_and(|t| t.starts_with(&minute_key)) {
            continue;
        }
        if !crate::security::cron_matches(&row_str(&row, "schedule"), now) {
            continue;
        }
        let job_id = row_str(&row, "id");
        let now_iso = iso_now();
        let _ = sqlx::query("UPDATE cloud_sync_jobs SET last_run_at = ?, last_status = 'running', updated_at = ? WHERE id = ?").bind(&now_iso).bind(&now_iso).bind(&job_id).execute(&state.pool).await;
        if let Err(error) =
            crate::task_queue::enqueue(state, "cloud_sync", json!({"job_id": job_id}), 0, true)
                .await
        {
            tracing::error!(job_id = %job_id, error = %error, "enqueue scheduled cloud sync failed");
        }
    }
}

// ---------- Client sync folders / devices / files ----------

pub async fn list_client_sync(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let folders = sqlx::query("SELECT id, name, local_path, owner_id, enabled, created_at, updated_at FROM sync_folders ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let devices = sqlx::query("SELECT id, name, folder_id, owner_id, paired_at, last_seen_at, last_sync_at, revoked_at, created_at FROM sync_devices ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let folder_items: Vec<Value> = folders.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "local_path": row_str(&r, "local_path"), "owner_id": row_str(&r, "owner_id"), "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0, "created_at": row_str(&r, "created_at")})).collect();
    let device_items: Vec<Value> = devices.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "folder_id": row_str(&r, "folder_id"), "paired_at": row_str(&r, "paired_at"), "last_seen_at": row_opt_str(&r, "last_seen_at"), "last_sync_at": row_opt_str(&r, "last_sync_at"), "revoked_at": row_opt_str(&r, "revoked_at")})).collect();
    let pairings = sqlx::query("SELECT id, folder_id, expires_at FROM sync_pairings WHERE used_at IS NULL AND expires_at > ? ORDER BY created_at DESC").bind(iso_now()).fetch_all(&state.pool).await.unwrap_or_default();
    let pairing_items: Vec<Value> = pairings.into_iter().map(|r| json!({"id": row_str(&r, "id"), "folder_id": row_str(&r, "folder_id"), "expires_at": row_str(&r, "expires_at")})).collect();
    Ok(Json(
        json!({"folders": folder_items, "devices": device_items, "pending_pairings": pairing_items}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncFolderReq {
    pub name: String,
    pub local_path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn create_sync_folder(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SyncFolderReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if !valid_name(&body.name, 64) || body.name.chars().any(|c| c.is_control() || c == '/') {
        return Err(ApiError::field(trace, "name", "同步文件夹名称不合法"));
    }
    let path = validate_local_path(&body.local_path, trace)?;
    if !Path::new(&path).is_dir() {
        return Err(ApiError::field(trace, "local_path", "同步目录不存在"));
    }
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM sync_folders WHERE name = ? OR local_path = ?")
            .bind(&body.name)
            .bind(&path)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "同步文件夹名称或目录已存在"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO sync_folders (id, name, local_path, owner_id, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&path).bind(&ctx.user.id).bind(i64::from(body.enabled)).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_sync.folder.create",
        "sync_folder",
        Some(&id),
        json!({"name": body.name, "local_path": path}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name, "local_path": path})),
    ))
}

pub async fn delete_sync_folder(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM sync_devices WHERE folder_id = ? AND revoked_at IS NULL",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if active > 0 {
        return Err(ApiError::conflict(
            trace,
            "仍有已配对的同步设备，请先撤销设备",
        ));
    }
    let res = sqlx::query("DELETE FROM sync_folders WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "同步文件夹"));
    }
    sqlx::query("DELETE FROM sync_pairings WHERE folder_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_sync.folder.delete",
        "sync_folder",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingReq {
    pub folder_id: String,
}

pub async fn create_pairing(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<PairingReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let folder: Option<String> =
        sqlx::query_scalar("SELECT id FROM sync_folders WHERE id = ? AND enabled = 1")
            .bind(&body.folder_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if folder.is_none() {
        return Err(ApiError::field(
            trace,
            "folder_id",
            "同步文件夹不存在或已停用",
        ));
    }
    let code = format!("{}{}", random_token(4), random_token(4))
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .collect::<String>()
        .to_uppercase();
    let hash = Sha256::digest(code.as_bytes());
    let id = new_id();
    let now = Utc::now();
    let expires = (now + ChronoDuration::minutes(10)).to_rfc3339();
    sqlx::query("INSERT INTO sync_pairings (id, folder_id, code_hash, owner_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.folder_id).bind(hash.as_slice()).bind(&ctx.user.id).bind(&expires).bind(now.to_rfc3339()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_sync.pairing.create",
        "sync_pairing",
        Some(&id),
        json!({"folder_id": body.folder_id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "code": code, "expires_at": expires})),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairReq {
    pub code: String,
    pub device_name: String,
}

pub async fn pair_device(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    NasJson(body): NasJson<PairReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    let code = body.code.trim().to_uppercase();
    if code.len() < 6 || body.device_name.trim().is_empty() || body.device_name.len() > 64 {
        return Err(ApiError::field(trace, "code", "配对码或设备名不合法"));
    }
    let hash = Sha256::digest(code.as_bytes());
    let row = sqlx::query("SELECT p.id, p.folder_id, p.owner_id, p.expires_at, p.used_at, f.name AS folder_name FROM sync_pairings p JOIN sync_folders f ON f.id = p.folder_id WHERE p.code_hash = ?").bind(hash.as_slice())
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::new(trace, StatusCode::UNAUTHORIZED, "LINAS-PAIR-001", "配对码无效", "配对码不存在"))?;
    if row_opt_str(&row, "used_at").is_some() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-PAIR-001",
            "配对码已使用",
            "请重新生成配对码",
        ));
    }
    let expires = chrono::DateTime::parse_from_rfc3339(&row_str(&row, "expires_at"))
        .map_err(|_| internal(trace))?
        .with_timezone(&Utc);
    if Utc::now() > expires {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-PAIR-001",
            "配对码已过期",
            "请重新生成配对码",
        ));
    }
    let consumed =
        sqlx::query("UPDATE sync_pairings SET used_at = ? WHERE id = ? AND used_at IS NULL")
            .bind(iso_now())
            .bind(row_str(&row, "id"))
            .execute(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if consumed.rows_affected() == 0 {
        return Err(ApiError::conflict(trace, "配对码已被使用"));
    }
    let token = random_token(32);
    let token_hash = Sha256::digest(token.as_bytes());
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO sync_devices (id, name, folder_id, token_hash, owner_id, paired_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(body.device_name.trim()).bind(row_str(&row, "folder_id")).bind(token_hash.as_slice()).bind(row_str(&row, "owner_id")).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"device_id": id, "token": token, "folder_id": row_str(&row, "folder_id"), "folder_name": row_str(&row, "folder_name")}),
        ),
    ))
}

pub async fn revoke_device(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE sync_devices SET revoked_at = ?, updated_at = ? WHERE id = ? AND revoked_at IS NULL").bind(&now).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "同步设备"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_sync.device.revoke",
        "sync_device",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"revoked": true, "id": id})))
}

async fn authenticate_device(
    state: &AppState,
    headers: &HeaderMap,
    trace: &str,
) -> ApiResult<(String, String, PathBuf)> {
    let token = headers
        .get("x-linas-device-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::unauthorized(trace, "缺少设备令牌"))?;
    let hash = Sha256::digest(token.as_bytes());
    let row = sqlx::query("SELECT d.id, d.folder_id, d.revoked_at, f.local_path, f.enabled FROM sync_devices d JOIN sync_folders f ON f.id = d.folder_id WHERE d.token_hash = ?").bind(hash.as_slice())
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::unauthorized(trace, "设备令牌无效"))?;
    if row_opt_str(&row, "revoked_at").is_some() {
        return Err(ApiError::unauthorized(trace, "设备已被撤销"));
    }
    if row.try_get::<i64, _>("enabled").unwrap_or(0) == 0 {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-SYNC-DISABLED",
            "同步文件夹已停用",
        ));
    }
    let now = iso_now();
    let _ = sqlx::query("UPDATE sync_devices SET last_seen_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&now)
        .bind(row_str(&row, "id"))
        .execute(&state.pool)
        .await;
    Ok((
        row_str(&row, "id"),
        row_str(&row, "folder_id"),
        PathBuf::from(row_str(&row, "local_path")),
    ))
}

fn safe_child(root: &Path, rel: &str) -> ApiResult<PathBuf> {
    let clean = clean_relative(rel).map_err(|e| ApiError::field("sync-path", "path", e))?;
    if clean.is_empty() {
        return Err(ApiError::field("sync-path", "path", "path 不能为空"));
    }
    let candidate = root.join(&clean);
    if !candidate.starts_with(root) {
        return Err(ApiError::field("sync-path", "path", "路径越界"));
    }
    Ok(candidate)
}

fn collect_manifest(root: &Path) -> Vec<Value> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<Value>, limit: usize) {
        if out.len() >= limit {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= limit {
                return;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".linas-trash"
                || name == ".linas-sync-state.json"
                || name.starts_with(".linas-upload-")
            {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                walk(base, &path, out, limit);
                continue;
            }
            if !meta.is_file() || meta.len() > 2 * 1024 * 1024 * 1024 {
                continue;
            }
            let Ok(rel) = path.strip_prefix(base) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let sha = std::fs::File::open(&path).ok().and_then(|mut f| {
                let mut h = Sha256::new();
                std::io::copy(&mut f, &mut h)
                    .ok()
                    .map(|_| format!("{:x}", h.finalize()))
            });
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            out.push(
                json!({"path": rel_str, "size": meta.len(), "mtime_ms": mtime_ms, "sha256": sha}),
            );
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out, 5000);
    out
}

pub async fn device_manifest(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let (device_id, folder_id, root) = authenticate_device(&state, &headers, trace).await?;
    if !root.is_dir() {
        return Err(ApiError::conflict(trace, "同步目录不存在"));
    }
    let items = tokio::task::spawn_blocking(move || collect_manifest(&root))
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(
        json!({"device_id": device_id, "folder_id": folder_id, "items": items, "count": items.len(), "generated_at": iso_now()}),
    ))
}

pub async fn device_download(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let trace = &req.0;
    let (_device_id, _folder_id, root) = authenticate_device(&state, &headers, trace).await?;
    let rel = q.get("path").map(String::as_str).unwrap_or("");
    let path = safe_child(&root, rel)?;
    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|_| nf(trace, "同步文件"))?;
    if !meta.is_file() {
        return Err(ApiError::field(trace, "path", "不是普通文件"));
    }
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| internal(trace))?;
    let stream = ReaderStream::with_capacity(file, 128 * 1024);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, meta.len())
        .header(
            "x-linas-mtime-ms",
            meta.modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis().to_string())
                .unwrap_or_default(),
        )
        .body(Body::from_stream(stream))
        .map_err(|_| internal(trace))
}

pub async fn device_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    request: Request,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let (device_id, _folder_id, root) = authenticate_device(&state, &headers, trace).await?;
    let rel = q.get("path").map(String::as_str).unwrap_or("");
    let dest = safe_child(&root, rel)?;
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|_| internal(trace))?;
    }
    let tmp = dest
        .parent()
        .unwrap_or(&root)
        .join(format!(".linas-upload-{}", new_id()));
    let max_bytes: u64 = 5 * 1024 * 1024 * 1024;
    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|_| internal(trace))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut stream = request.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            ApiError::field(trace, "body", "上传流中断")
        })?;
        total += chunk.len() as u64;
        if total > max_bytes {
            let _ = file.shutdown().await;
            let _ = std::fs::remove_file(&tmp);
            return Err(ApiError::field(trace, "body", "文件超过 5GB 上限"));
        }
        hasher.update(&chunk);
        if file.write_all(&chunk).await.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(internal(trace));
        }
    }
    file.flush().await.map_err(|_| internal(trace))?;
    drop(file);
    let digest = format!("{:x}", hasher.finalize());
    if let Some(expected) = headers
        .get("x-linas-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !expected.eq_ignore_ascii_case(&digest) {
            let _ = std::fs::remove_file(&tmp);
            return Err(ApiError::field(
                trace,
                "x-linas-sha256",
                "上传内容校验和不匹配",
            ));
        }
    }
    tokio::fs::rename(&tmp, &dest).await.map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        internal(trace)
    })?;
    let now = iso_now();
    let _ = sqlx::query("UPDATE sync_devices SET last_sync_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&now)
        .bind(&device_id)
        .execute(&state.pool)
        .await;
    Ok(Json(json!({"path": rel, "size": total, "sha256": digest})))
}

pub async fn device_delete(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let (device_id, _folder_id, root) = authenticate_device(&state, &headers, trace).await?;
    let rel = q.get("path").map(String::as_str).unwrap_or("");
    let path = safe_child(&root, rel)?;
    if !path.exists() {
        return Ok(Json(json!({"deleted": false, "reason": "not_found"})));
    }
    let trash = root.join(".linas-trash").join(&device_id);
    tokio::fs::create_dir_all(&trash)
        .await
        .map_err(|_| internal(trace))?;
    let target = trash.join(format!("{}-{}", Utc::now().timestamp_millis(), new_id()));
    tokio::fs::rename(&path, &target)
        .await
        .map_err(|_| internal(trace))?;
    let now = iso_now();
    let _ = sqlx::query("UPDATE sync_devices SET last_sync_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&now)
        .bind(&device_id)
        .execute(&state.pool)
        .await;
    Ok(Json(json!({"deleted": true, "path": rel})))
}

pub const SYNC_AGENT_SCRIPT: &str = include_str!("../../../scripts/linas_sync_agent.py");

pub async fn client_agent(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/x-python; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"linas_sync_agent.py\"",
            ),
        ],
        SYNC_AGENT_SCRIPT,
    )
        .into_response())
}

// ---------- Phone photo backup & PC whole-machine backup ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileCleanupReq {
    pub id: String,
}

pub async fn list_mobile_backups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT m.id, m.user_id, m.device_name, m.dataset_id, d.name AS dataset_name, m.directory, m.filename, m.size_bytes, m.sha256, m.media_type, m.created_at FROM mobile_backups m LEFT JOIN storage_datasets d ON d.id = m.dataset_id WHERE m.user_id = ? ORDER BY m.created_at DESC LIMIT 200")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "user_id": row_str(&r, "user_id"), "device_name": row_str(&r, "device_name"), "dataset_id": row_str(&r, "dataset_id"), "dataset_name": row_opt_str(&r, "dataset_name"),
        "directory": row_str(&r, "directory"), "filename": row_str(&r, "filename"), "size_bytes": r.try_get::<i64, _>("size_bytes").unwrap_or(0), "sha256": row_str(&r, "sha256"), "media_type": row_str(&r, "media_type"), "created_at": row_str(&r, "created_at")})).collect();
    let total: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM mobile_backups WHERE user_id = ?")
        .bind(&ctx.user.id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    Ok(Json(json!({"items": items, "total": total})))
}

fn media_extension(filename: &str) -> &'static str {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "webp" | "gif" | "heic" | "heif" | "bmp" | "tiff" => "photo",
        "mp4" | "mov" | "m4v" | "avi" | "mkv" | "webm" | "3gp" => "video",
        _ => "file",
    }
}

fn sanitize_backup_filename(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    if base.is_empty()
        || base.len() > 180
        || base.starts_with('.')
        || base.chars().any(|c| c.is_control() || c == '\0')
    {
        return None;
    }
    let cleaned: String = base
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    Some(cleaned)
}

pub async fn upload_mobile_photo(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
    request: Request,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let dataset_id = q.get("dataset_id").map(String::as_str).unwrap_or("");
    let device = q
        .get("device")
        .map(String::as_str)
        .unwrap_or("mobile")
        .trim();
    if device.is_empty()
        || device.len() > 64
        || device
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(ApiError::field(trace, "device", "设备名称不合法"));
    }
    let filename = sanitize_backup_filename(q.get("filename").map(String::as_str).unwrap_or(""))
        .ok_or_else(|| ApiError::field(trace, "filename", "文件名不合法"))?;
    let media_type = media_extension(&filename);
    if media_type == "file" {
        return Err(ApiError::field(
            trace,
            "filename",
            "仅支持常见图片和视频格式",
        ));
    }
    let mount: Option<String> = sqlx::query_scalar(
        "SELECT d.mount_path FROM storage_datasets d WHERE d.id = ? AND d.locked = 0",
    )
    .bind(dataset_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let mount =
        mount.ok_or_else(|| ApiError::field(trace, "dataset_id", "数据集不存在或已锁定"))?;
    if !Path::new(&mount).is_dir() {
        return Err(ApiError::field(trace, "dataset_id", "数据集未挂载"));
    }
    let rel_dir = format!(
        "MobileBackup/{}",
        device
            .chars()
            .map(
                |c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                    c
                } else {
                    '_'
                }
            )
            .collect::<String>()
    );
    let dir = Path::new(&mount).join(&rel_dir);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|_| internal(trace))?;
    let tmp = dir.join(format!(".linas-upload-{}", new_id()));
    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|_| internal(trace))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let max_bytes: u64 = 512 * 1024 * 1024;
    let mut stream = request.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            ApiError::field(trace, "body", "上传中断")
        })?;
        total += chunk.len() as u64;
        if total > max_bytes {
            let _ = file.shutdown().await;
            let _ = std::fs::remove_file(&tmp);
            return Err(ApiError::field(trace, "body", "单个相册文件不能超过 512MB"));
        }
        hasher.update(&chunk);
        if file.write_all(&chunk).await.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(internal(trace));
        }
    }
    file.flush().await.map_err(|_| internal(trace))?;
    drop(file);
    if total == 0 {
        let _ = std::fs::remove_file(&tmp);
        return Err(ApiError::field(trace, "body", "文件为空"));
    }
    let digest = format!("{:x}", hasher.finalize());
    let existing: Option<String> = sqlx::query_scalar("SELECT id FROM mobile_backups WHERE user_id = ? AND dataset_id = ? AND directory = ? AND filename = ? AND sha256 = ?").bind(&ctx.user.id).bind(dataset_id).bind(&rel_dir).bind(&filename).bind(&digest).fetch_optional(&state.pool).await.unwrap_or(None);
    if existing.is_some() {
        let _ = std::fs::remove_file(&tmp);
        return Ok((
            StatusCode::OK,
            Json(json!({"deduplicated": true, "sha256": digest})),
        ));
    }
    let mut final_name = filename.clone();
    let mut n = 1;
    while dir.join(&final_name).exists() {
        final_name = format!(
            "{}-{}.{}",
            Path::new(&filename)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("file"),
            n,
            Path::new(&filename)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("bin")
        );
        n += 1;
        if n > 1000 {
            let _ = std::fs::remove_file(&tmp);
            return Err(ApiError::conflict(trace, "同名文件过多"));
        }
    }
    let dest = dir.join(&final_name);
    tokio::fs::rename(&tmp, &dest)
        .await
        .map_err(|_| internal(trace))?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO mobile_backups (id, user_id, device_name, dataset_id, directory, filename, size_bytes, sha256, media_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&ctx.user.id).bind(device).bind(dataset_id).bind(&rel_dir).bind(&final_name).bind(total as i64).bind(&digest).bind(media_type).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_backup.mobile.upload",
        "mobile_backup",
        Some(&id),
        json!({"dataset_id": dataset_id, "filename": final_name, "size": total}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "filename": final_name, "size_bytes": total, "sha256": digest, "media_type": media_type, "relative_path": format!("{rel_dir}/{final_name}")}),
        ),
    ))
}

pub async fn delete_mobile_backup(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = sqlx::query("SELECT m.id, m.dataset_id, m.directory, m.filename, d.mount_path FROM mobile_backups m LEFT JOIN storage_datasets d ON d.id = m.dataset_id WHERE m.id = ? AND m.user_id = ?")
        .bind(&id).bind(&ctx.user.id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "相册备份记录"))?;
    if let Some(mount) = row_opt_str(&row, "mount_path") {
        let rel = format!(
            "{}/{}",
            row_str(&row, "directory"),
            row_str(&row, "filename")
        );
        if let Ok(clean) = clean_relative(&rel) {
            let path = Path::new(&mount).join(clean);
            if path.starts_with(Path::new(&mount)) && path.is_file() {
                let _ = tokio::fs::remove_file(&path).await;
            }
        }
    }
    sqlx::query("DELETE FROM mobile_backups WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&ctx.user.id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_backup.mobile.delete",
        "mobile_backup",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn list_pc_plans(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT p.id, p.name, p.target_id, t.name AS target_name, t.kind AS target_kind, p.include_paths_json, p.exclude_json, p.created_at, p.updated_at FROM pc_backup_plans p LEFT JOIN backup_targets t ON t.id = p.target_id ORDER BY p.created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "target_id": row_str(&r, "target_id"), "target_name": row_opt_str(&r, "target_name"), "target_kind": row_opt_str(&r, "target_kind"),
        "include_paths": serde_json::from_str::<Value>(&row_str(&r, "include_paths_json")).unwrap_or(json!([])), "exclude": serde_json::from_str::<Value>(&row_str(&r, "exclude_json")).unwrap_or(json!([])), "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcPlanReq {
    pub name: String,
    pub target_id: String,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

pub async fn create_pc_plan(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<PcPlanReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "计划名称不合法"));
    }
    let target = sqlx::query("SELECT kind FROM backup_targets WHERE id = ?")
        .bind(&body.target_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::field(trace, "target_id", "备份目标不存在"))?;
    let kind = row_str(&target, "kind");
    if !matches!(kind.as_str(), "sftp" | "s3" | "webdav" | "local" | "usb") {
        return Err(ApiError::field(trace, "target_id", "不支持的备份目标类型"));
    }
    if body.include_paths.is_empty() || body.include_paths.len() > 32 {
        return Err(ApiError::field(
            trace,
            "include_paths",
            "至少提供一个备份路径，最多 32 个",
        ));
    }
    for p in &body.include_paths {
        if !p.starts_with('/')
            && !p.chars().nth(1).is_some_and(|d| d.is_ascii_alphabetic())
            && !p.starts_with("C:")
            && !p.starts_with("c:")
        {
            return Err(ApiError::field(
                trace,
                "include_paths",
                "路径必须为绝对路径",
            ));
        }
        if p.contains('\0') || p.contains('\n') {
            return Err(ApiError::field(trace, "include_paths", "路径包含非法字符"));
        }
    }
    for e in &body.exclude {
        if e.is_empty() || e.contains('\0') || e.contains('\n') {
            return Err(ApiError::field(trace, "exclude", "排除模式非法"));
        }
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO pc_backup_plans (id, name, target_id, include_paths_json, exclude_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.target_id).bind(json!(body.include_paths).to_string()).bind(json!(body.exclude).to_string()).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_backup.pc.create",
        "pc_backup_plan",
        Some(&id),
        json!({"name": body.name, "target_id": body.target_id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name})),
    ))
}

pub async fn delete_pc_plan(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let res = sqlx::query("DELETE FROM pc_backup_plans WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "整机备份计划"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_backup.pc.delete",
        "pc_backup_plan",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

fn sh_single(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn ps_single(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn generic_target_script_lines(
    target_kind: &str,
    config: &Value,
    password: &str,
    shell: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>), String> {
    let mut env = Vec::new();
    let mut repo_args = Vec::new();
    let mut pre = Vec::new();
    match target_kind {
        "sftp" => {
            let host = config["host"].as_str().unwrap_or("");
            let user = config["user"].as_str().unwrap_or("");
            let path = config["path"].as_str().unwrap_or("");
            if host.is_empty() || user.is_empty() || path.is_empty() {
                return Err("SFTP 目标配置不完整".into());
            }
            let repo = format!("sftp:{user}@{host}:{path}");
            env.push(format!("RESTIC_REPOSITORY={repo}"));
            if let Some(key) = config["ssh_key_path"].as_str().filter(|s| !s.is_empty()) {
                repo_args.push("-o".into());
                repo_args.push(format!("sftp.command=ssh -i {} -o BatchMode=yes -o StrictHostKeyChecking=accept-new -s", key));
            }
        }
        "s3" => {
            let endpoint = config["endpoint"].as_str().unwrap_or("");
            let bucket = config["bucket"].as_str().unwrap_or("");
            let prefix = config["path"].as_str().unwrap_or("");
            let repo = if prefix.is_empty() {
                format!("s3:{endpoint}/{bucket}")
            } else {
                format!("s3:{endpoint}/{bucket}/{prefix}")
            };
            env.push(format!("RESTIC_REPOSITORY={repo}"));
            env.push(format!(
                "AWS_ACCESS_KEY_ID={}",
                config["access_key_id"].as_str().unwrap_or("")
            ));
            env.push(format!(
                "AWS_SECRET_ACCESS_KEY={}",
                config["secret_access_key"].as_str().unwrap_or("")
            ));
            if let Some(region) = config["region"].as_str().filter(|s| !s.is_empty()) {
                env.push(format!("AWS_DEFAULT_REGION={region}"));
            }
        }
        "webdav" => {
            let url = config["url"].as_str().unwrap_or("");
            let user = config["user"].as_str().unwrap_or("");
            let pass = config["password"].as_str().unwrap_or("");
            let path = config["path"].as_str().unwrap_or("");
            let obscured = rclone_obscure_sync(pass)?;
            env.push("RCLONE_CONFIG_LINAS_TYPE=webdav".into());
            env.push(format!("RCLONE_CONFIG_LINAS_URL={url}"));
            env.push("RCLONE_CONFIG_LINAS_VENDOR=other".into());
            env.push(format!("RCLONE_CONFIG_LINAS_USER={user}"));
            env.push(format!("RCLONE_CONFIG_LINAS_PASS={obscured}"));
            env.push(format!(
                "RESTIC_REPOSITORY=rclone:linas:/{}",
                path.trim_matches('/')
            ));
        }
        "local" | "usb" => {
            let path = config["path"].as_str().unwrap_or("");
            if !path.starts_with('/') {
                return Err("本地路径非法".into());
            }
            env.push(format!("RESTIC_REPOSITORY={path}"));
        }
        _ => return Err("不支持的备份目标类型".into()),
    }
    env.push(format!("RESTIC_PASSWORD={password}"));
    if env
        .iter()
        .any(|line| line.contains('\n') || line.contains('\r') || line.contains('\0'))
    {
        return Err("仓库配置或密码包含非法换行字符".into());
    }
    let _ = shell;
    Ok((env, repo_args, pre))
}

pub async fn pc_script(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((id, os)): AxPath<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    if !matches!(os.as_str(), "linux" | "macos" | "windows") {
        return Err(ApiError::field(
            trace,
            "os",
            "os 允许 linux、macos、windows",
        ));
    }
    let plan = sqlx::query("SELECT name, target_id, include_paths_json, exclude_json FROM pc_backup_plans WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "整机备份计划"))?;
    let target =
        sqlx::query("SELECT kind, config_json, password_enc FROM backup_targets WHERE id = ?")
            .bind(row_str(&plan, "target_id"))
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "备份目标"))?;
    let kind = row_str(&target, "kind");
    let config: Value = serde_json::from_str(&row_str(&target, "config_json")).unwrap_or(json!({}));
    let password = state
        .master_key
        .open(&row_str(&target, "password_enc"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| internal(trace))?;
    let paths: Vec<String> =
        serde_json::from_str(&row_str(&plan, "include_paths_json")).unwrap_or_default();
    let excludes: Vec<String> =
        serde_json::from_str(&row_str(&plan, "exclude_json")).unwrap_or_default();
    let (env, repo_args, _pre) = generic_target_script_lines(&kind, &config, &password, &os)
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-PC-SCRIPT",
                "无法生成整机备份脚本",
                e,
            )
        })?;
    let host = q
        .get("hostname")
        .cloned()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
        .unwrap_or_else(|| "workstation".into());
    let script = if os == "windows" {
        let mut s = String::from(
            "# LINAS PC 整机备份脚本（PowerShell）。请妥善保管，脚本包含仓库凭据。\n$ErrorActionPreference = \"Stop\"\n",
        );
        for line in &env {
            if let Some((k, v)) = line.split_once('=') {
                s.push_str(&format!("$env:{k} = {}\n", ps_single(v)));
            }
        }
        s.push_str(&format!(
            "$repoArgs = @({})\n",
            repo_args
                .iter()
                .map(|a| ps_single(a))
                .collect::<Vec<_>>()
                .join(",")
        ));
        s.push_str("& restic @repoArgs init\n");
        let mut bak = String::from("& restic @repoArgs backup --tag linas-pc");
        bak.push_str(&format!(" --host {} ", ps_single(&host)));
        for p in &paths {
            bak.push_str(&format!("{} ", ps_single(p)));
        }
        for e in &excludes {
            bak.push_str(&format!("--exclude {} ", ps_single(e)));
        }
        bak.push_str("--verbose\n");
        s.push_str(&bak);
        s.push_str("& restic @repoArgs forget --tag linas-pc --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune\n");
        s.push_str("# 计划任务：以管理员身份运行 `schtasks /Create /SC DAILY /ST 22:00 /TN LINAS-PC-Backup /TR \"powershell -ExecutionPolicy Bypass -File <本脚本绝对路径>\"`\n");
        s
    } else {
        let mut s = String::from(
            "#!/bin/sh\n# LINAS PC 整机备份脚本。请妥善保管，脚本包含仓库凭据。\nset -eu\n",
        );
        for line in &env {
            if let Some((k, v)) = line.split_once('=') {
                s.push_str(&format!("export {k}={}\n", sh_single(v)));
            }
        }
        let opts = if repo_args.is_empty() {
            String::new()
        } else {
            format!(
                " {}",
                repo_args
                    .iter()
                    .map(|a| sh_single(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        s.push_str(&format!(
            "restic{} init || true\nrestic{} backup --tag linas-pc --host {} ",
            opts,
            opts,
            sh_single(&host)
        ));
        for p in &paths {
            s.push_str(&sh_single(p));
            s.push(' ');
        }
        for e in &excludes {
            s.push_str(&format!("--exclude {} ", sh_single(e)));
        }
        s.push_str("--verbose\n");
        s.push_str(&format!("restic{} forget --tag linas-pc --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune\n", opts));
        s.push_str("# 定时：crontab -e 添加一行 `0 22 * * * /bin/sh <本脚本绝对路径> >> ~/linas-backup.log 2>&1`\n");
        if os == "macos" {
            s = s.replace("#!/bin/sh", "#!/bin/zsh");
        }
        s
    };
    let filename = format!(
        "linas-pc-backup-{}-{}.{}",
        row_str(&plan, "name")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>(),
        host,
        if os == "windows" { "ps1" } else { "sh" }
    );
    audit_action(
        &state,
        &headers,
        &ctx,
        "client_backup.pc.script",
        "pc_backup_plan",
        Some(&id),
        json!({"os": os, "target_kind": kind, "host": host}),
    )
    .await;
    Ok(Json(
        json!({"script": script, "filename": filename, "warning": "脚本包含备份仓库凭据，请仅在受信设备保存并在使用后限制文件权限"}),
    ))
}

// ---------- 3-2-1 compliance ----------

pub async fn compliance(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let targets = sqlx::query("SELECT t.id, t.name, t.kind, (SELECT COUNT(1) FROM backup_runs r JOIN backup_jobs j ON j.id = r.job_id WHERE j.target_id = t.id AND r.status = 'success') AS success_runs FROM backup_targets t").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut successful_kinds: HashMap<String, i64> = HashMap::new();
    let mut successful_targets = 0i64;
    let mut target_names = Vec::new();
    for t in &targets {
        let runs: i64 = t.try_get::<i64, _>("success_runs").unwrap_or(0);
        if runs > 0 {
            successful_targets += 1;
            *successful_kinds.entry(row_str(t, "kind")).or_insert(0) += 1;
            target_names.push(row_str(t, "name"));
        }
    }
    let cloud_jobs: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM cloud_sync_jobs WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let cloud_remotes: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM cloud_remotes WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let rep_jobs: Vec<(String, Option<String>)> =
        sqlx::query("SELECT enabled, last_status FROM replication_jobs")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                (
                    r.try_get::<i64, _>("enabled").unwrap_or(0).to_string(),
                    r.try_get::<Option<String>, _>("last_status").ok().flatten(),
                )
            })
            .collect();
    let replication_on = rep_jobs.iter().filter(|(e, _)| e == "1").count() as i64;
    let replication_success = rep_jobs
        .iter()
        .filter(|(_, s)| s.as_deref() == Some("success"))
        .count() as i64;
    let immutable_snapshots: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM storage_snapshots WHERE immutable = 1")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let total_snapshots: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM storage_snapshots")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let copies = successful_targets
        + if cloud_jobs > 0 && cloud_remotes > 0 {
            cloud_jobs
        } else {
            0
        }
        + if replication_on > 0 {
            replication_on
        } else {
            0
        };
    let mut media_classes: HashSet<String> = successful_kinds.keys().cloned().collect();
    if cloud_remotes > 0 && cloud_jobs > 0 {
        media_classes.insert("cloud".into());
    }
    if replication_on > 0 {
        media_classes.insert("replication".into());
    }
    let remote_copy = successful_kinds
        .keys()
        .any(|k| matches!(k.as_str(), "s3" | "sftp" | "webdav"))
        || replication_success > 0
        || (cloud_jobs > 0 && cloud_remotes > 0);
    let checks = vec![
        json!({"key": "copies", "title": "至少 3 份数据副本", "ok": copies >= 3, "detail": format!("当前检测到 {copies} 份具备成功记录或已启用的副本（备份目标 {successful_targets}，云同步 {cloud_jobs}，复制任务 {replication_on}）")}),
        json!({"key": "media", "title": "至少 2 种不同介质/位置", "ok": media_classes.len() >= 2, "detail": format!("当前介质/位置类型：{}", if media_classes.is_empty() { "无".to_string() } else { media_classes.iter().cloned().collect::<Vec<_>>().join("、") })}),
        json!({"key": "offsite", "title": "至少 1 份异地副本", "ok": remote_copy, "detail": if remote_copy { "已检测到成功的远端备份目标、云同步或异地复制" } else { "尚无成功的远端备份目标（S3/SFTP/WebDAV）、云同步或异地复制成功记录" }}),
        json!({"key": "encryption", "title": "备份加密", "ok": successful_targets > 0, "detail": "restic 备份仓库使用加密存储；请妥善保管仓库密码"}),
        json!({"key": "immutable", "title": "不可变/防勒索保护", "ok": immutable_snapshots > 0, "detail": format!("当前 {immutable_snapshots}/{total_snapshots} 个快照启用了 WORM 不可变保护")}),
        json!({"key": "restore", "title": "具备恢复记录", "ok": successful_targets > 0, "detail": if successful_targets > 0 { "可在数据保护中通过备份目标快照执行恢复" } else { "尚无成功备份，无法验证恢复链路" }}),
    ];
    let passed = checks
        .iter()
        .filter(|c| c["ok"].as_bool().unwrap_or(false))
        .count();
    Ok(Json(
        json!({"score": passed * 100 / checks.len(), "passed": passed, "total": checks.len(), "checks": checks, "successful_targets": target_names, "cloud_sync_jobs": cloud_jobs, "replication_jobs": replication_on, "immutable_snapshots": immutable_snapshots, "total_snapshots": total_snapshots}),
    ))
}

pub async fn cleanup_pairings(state: &AppState) {
    let _ = sqlx::query("DELETE FROM sync_pairings WHERE expires_at < ? OR used_at IS NOT NULL")
        .bind(Utc::now().to_rfc3339())
        .execute(&state.pool)
        .await;
}
