use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    auth::Role,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, bad_cmd_error, clean_relative, get_setting, iso_now, new_id,
        priv_exec, priv_write_file, put_setting, require_cap, row_opt_str, row_str, valid_name,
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

pub async fn dataset_root(state: &AppState, dataset_id: &str, trace: &str) -> ApiResult<PathBuf> {
    let mount: Option<String> =
        sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
            .bind(dataset_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mount = mount.ok_or_else(|| nf(trace, "数据集"))?;
    let root = std::fs::canonicalize(&mount).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "数据集挂载路径当前不可用",
        )
    })?;
    if !root.is_dir() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集不可用",
            "数据集挂载路径不是目录",
        ));
    }
    Ok(root)
}

fn safe_target(root: &Path, rel: &str, trace: &str) -> ApiResult<PathBuf> {
    let clean = clean_relative(rel).map_err(|e| ApiError::field(trace, "path", e))?;
    if clean.is_empty() {
        return Err(ApiError::field(trace, "path", "路径不能为空"));
    }
    let target = root.join(&clean);
    let mut cur = root.to_path_buf();
    for part in clean.split('/') {
        cur.push(part);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(ApiError::field(trace, "path", "路径包含符号链接"));
            }
        }
    }
    if let Some(parent) = target.parent() {
        let canonical = std::fs::canonicalize(parent).map_err(|_| nf(trace, "父目录"))?;
        if !canonical.starts_with(root) {
            return Err(ApiError::field(trace, "path", "路径越界"));
        }
    }
    Ok(target)
}

// ---------- File versions ----------

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

pub async fn snapshot_existing(
    state: &AppState,
    dataset_id: &str,
    rel: &str,
    abs: &Path,
    user_id: &str,
    trace: &str,
) -> ApiResult<Option<String>> {
    if !abs.is_file() {
        return Ok(None);
    }
    let clean = clean_relative(rel).map_err(|e| ApiError::bad_request(trace, e))?;
    let version: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM file_versions WHERE dataset_id = ? AND path = ?",
    )
    .bind(dataset_id)
    .bind(&clean)
    .fetch_one(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let id = new_id();
    let dir = PathBuf::from(format!("/system-data/file-versions/{dataset_id}"));
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|_| internal(trace))?;
    let storage = dir.join(&id);
    let size = tokio::fs::metadata(abs)
        .await
        .map_err(|_| internal(trace))?
        .len();
    let hash = sha256_file(abs).map_err(|_| internal(trace))?;
    let src = abs.to_path_buf();
    let dst = storage.clone();
    tokio::task::spawn_blocking(move || std::fs::copy(&src, &dst))
        .await
        .map_err(|_| internal(trace))?
        .map_err(|_| internal(trace))?;
    sqlx::query("INSERT INTO file_versions (id, dataset_id, path, version, size_bytes, sha256, storage_path, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(dataset_id).bind(&clean).bind(version).bind(size as i64).bind(&hash).bind(storage.to_string_lossy().to_string()).bind(user_id).bind(iso_now())
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Some(id))
}

pub async fn list_versions(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let dataset_id = q.get("dataset_id").cloned().unwrap_or_default();
    let path = clean_relative(q.get("path").map(String::as_str).unwrap_or(""))
        .map_err(|e| ApiError::field(trace, "path", e))?;
    let rows = if dataset_id.is_empty() {
        sqlx::query("SELECT id, dataset_id, path, version, size_bytes, sha256, created_by, created_at FROM file_versions ORDER BY created_at DESC LIMIT 500")
            .fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    } else if path.is_empty() {
        sqlx::query("SELECT id, dataset_id, path, version, size_bytes, sha256, created_by, created_at FROM file_versions WHERE dataset_id = ? ORDER BY path ASC, version DESC LIMIT 500")
            .bind(&dataset_id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    } else {
        sqlx::query("SELECT id, dataset_id, path, version, size_bytes, sha256, created_by, created_at FROM file_versions WHERE dataset_id = ? AND path = ? ORDER BY version DESC")
            .bind(&dataset_id).bind(&path).fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    };
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "dataset_id": row_str(r,"dataset_id"), "path": row_str(r,"path"), "version": r.try_get::<i64,_>("version").unwrap_or(0), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0), "sha256": row_str(r,"sha256"), "created_by": row_opt_str(r,"created_by"), "created_at": row_str(r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionCreateReq {
    pub dataset_id: String,
    pub path: String,
}

pub async fn create_version(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<VersionCreateReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let root = dataset_root(&state, &body.dataset_id, trace).await?;
    let target = safe_target(&root, &body.path, trace)?;
    if !target.is_file() {
        return Err(ApiError::field(trace, "path", "只能为普通文件创建版本"));
    }
    let id = snapshot_existing(
        &state,
        &body.dataset_id,
        &body.path,
        &target,
        &ctx.user.id,
        trace,
    )
    .await?
    .ok_or_else(|| nf(trace, "文件"))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.version.create",
        "file_version",
        Some(&id),
        json!({"dataset_id": body.dataset_id, "path": body.path}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

pub async fn restore_version(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = sqlx::query("SELECT dataset_id, path, storage_path FROM file_versions WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "文件版本"))?;
    let dataset_id = row_str(&row, "dataset_id");
    let path = row_str(&row, "path");
    let storage = PathBuf::from(row_str(&row, "storage_path"));
    if !storage.is_file() {
        return Err(nf(trace, "版本文件"));
    }
    let root = dataset_root(&state, &dataset_id, trace).await?;
    // WORM 共享范围内禁止恢复旧版本覆盖不可变文件。
    if crate::files::worm_protected(&state, &dataset_id, &path, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "文件位于 WORM 不可变范围内，不能恢复历史版本覆盖",
        ));
    }
    let target = safe_target(&root, &path, trace)?;
    if target.is_file() {
        let _ = snapshot_existing(&state, &dataset_id, &path, &target, &ctx.user.id, trace).await;
    }
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|_| internal(trace))?;
    }
    let tmp = target.with_file_name(format!(".linas-restore-{}", uuid::Uuid::new_v4()));
    tokio::fs::copy(&storage, &tmp)
        .await
        .map_err(|_| internal(trace))?;
    tokio::fs::rename(&tmp, &target)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.version.restore",
        "file_version",
        Some(&id),
        json!({"dataset_id": dataset_id, "path": path}),
    )
    .await;
    Ok(Json(json!({"restored": true, "id": id, "path": path})))
}

pub async fn delete_version(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let storage: Option<String> =
        sqlx::query_scalar("SELECT storage_path FROM file_versions WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let Some(storage) = storage else {
        return Err(nf(trace, "文件版本"));
    };
    sqlx::query("DELETE FROM file_versions WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let _ = tokio::fs::remove_file(&storage).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.version.delete",
        "file_version",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

// ---------- Sync jobs ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncReq {
    pub name: String,
    pub source_path: String,
    pub target_path: String,
    #[serde(default = "sync_mode")]
    pub mode: String,
    #[serde(default)]
    pub schedule: String,
    #[serde(default)]
    pub delete_extra: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}
fn sync_mode() -> String {
    "manual".into()
}
fn yes() -> bool {
    true
}

fn validate_abs_path(raw: &str, field: &str, trace: &str) -> ApiResult<String> {
    let p = raw.trim();
    if !p.starts_with('/') || p.contains('\0') || p.split('/').any(|s| s == "..") || p.len() > 1024
    {
        return Err(ApiError::field(trace, field, "必须是绝对路径且不能包含 .."));
    }
    if !(p.starts_with("/mnt/")
        || p.starts_with("/system-data/")
        || p == "/mnt"
        || p == "/system-data")
    {
        return Err(ApiError::field(
            trace,
            field,
            "仅允许同步 /mnt 或 /system-data 下的路径",
        ));
    }
    let trimmed = p.trim_end_matches('/');
    Ok(if trimmed.is_empty() {
        "/".into()
    } else {
        trimmed.to_string()
    })
}

pub async fn list_sync_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, direction, source_path, target_path, mode, schedule, delete_extra, enabled, last_run_at, last_status, last_message, created_at, updated_at FROM sync_jobs ORDER BY created_at DESC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "name": row_str(r,"name"), "source_path": row_str(r,"source_path"), "target_path": row_str(r,"target_path"), "mode": row_str(r,"mode"), "schedule": row_str(r,"schedule"), "delete_extra": r.try_get::<i64,_>("delete_extra").unwrap_or(0) != 0, "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "last_run_at": row_opt_str(r,"last_run_at"), "last_status": row_opt_str(r,"last_status"), "last_message": row_opt_str(r,"last_message"), "created_at": row_str(r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_sync_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SyncReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "名称不合法"));
    }
    let src = validate_abs_path(&body.source_path, "source_path", trace)?;
    let dst = validate_abs_path(&body.target_path, "target_path", trace)?;
    if !Path::new(&src).is_dir() {
        return Err(ApiError::field(trace, "source_path", "源目录不存在"));
    }
    if !matches!(body.mode.as_str(), "manual" | "hourly" | "daily") {
        return Err(ApiError::field(
            trace,
            "mode",
            "mode 允许 manual、hourly、daily",
        ));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO sync_jobs (id, name, direction, source_path, target_path, mode, schedule, delete_extra, enabled, created_by, created_at, updated_at) VALUES (?, ?, 'push', ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&src).bind(&dst).bind(&body.mode).bind(&body.schedule).bind(if body.delete_extra {1} else {0}).bind(if body.enabled {1} else {0}).bind(&ctx.user.id).bind(&now).bind(&now)
        .execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "同步任务名称已存在"));
        }
        return Err(internal(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "sync.job.create",
        "sync_job",
        Some(&id),
        json!({"name": body.name, "source_path": src, "target_path": dst}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name})),
    ))
}

pub async fn delete_sync_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let res = sqlx::query("DELETE FROM sync_jobs WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "同步任务"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "sync.job.delete",
        "sync_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn run_sync_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = sqlx::query(
        "SELECT source_path, target_path, delete_extra, enabled FROM sync_jobs WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "同步任务"))?;
    if row.try_get::<i64, _>("enabled").unwrap_or(1) == 0 {
        return Err(ApiError::conflict(trace, "同步任务已停用"));
    }
    let src = row_str(&row, "source_path");
    let dst = row_str(&row, "target_path");
    if !Path::new(&src).is_dir() {
        return Err(ApiError::conflict(trace, "源目录不存在"));
    }
    if let Err(e) = std::fs::create_dir_all(&dst) {
        tracing::error!(error = %e, "create sync target failed");
        return Err(internal(trace));
    }
    let mut args = vec![
        if row.try_get::<i64, _>("delete_extra").unwrap_or(0) != 0 {
            "sync".to_string()
        } else {
            "copy".to_string()
        },
        src,
        dst,
    ];
    args.push("--create-empty-src-dirs".into());
    let out = priv_exec(&state, "rclone", &args, None, trace).await?;
    let status = if out.ok { "success" } else { "failed" };
    let now = iso_now();
    let message: String = if out.ok {
        out.stdout
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect()
    } else {
        format!("{} {}", out.stdout, out.stderr)
            .chars()
            .take(1000)
            .collect()
    };
    sqlx::query("UPDATE sync_jobs SET last_run_at = ?, last_status = ?, last_message = ?, updated_at = ? WHERE id = ?")
        .bind(&now).bind(status).bind(&message).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "sync.job.run",
        "sync_job",
        Some(&id),
        json!({"status": status}),
    )
    .await;
    if !out.ok {
        return Err(bad_cmd_error(trace, "执行同步任务", &out));
    }
    Ok(Json(
        json!({"id": id, "status": status, "message": message}),
    ))
}

pub async fn sync_tick(state: &AppState) {
    let rows = sqlx::query("SELECT id, source_path, target_path, mode, delete_extra, last_run_at FROM sync_jobs WHERE enabled = 1 AND mode != 'manual'").fetch_all(&state.pool).await.unwrap_or_default();
    let now_secs = chrono::Utc::now().timestamp();
    for row in rows {
        let id = row_str(&row, "id");
        let period = if row_str(&row, "mode") == "hourly" {
            3600
        } else {
            86400
        };
        let last = row_opt_str(&row, "last_run_at")
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.timestamp())
            .unwrap_or(0);
        if now_secs - last < period {
            continue;
        }
        let src = row_str(&row, "source_path");
        let dst = row_str(&row, "target_path");
        if !Path::new(&src).is_dir() {
            continue;
        }
        let _ = std::fs::create_dir_all(&dst);
        let args = vec![
            if row.try_get::<i64, _>("delete_extra").unwrap_or(0) != 0 {
                "sync".into()
            } else {
                "copy".into()
            },
            src,
            dst,
            "--create-empty-src-dirs".into(),
        ];
        let out = priv_exec(state, "rclone", &args, None, "sync-tick").await;
        let ok = out.as_ref().map(|o| o.ok).unwrap_or(false);
        let now = iso_now();
        let _ = sqlx::query(
            "UPDATE sync_jobs SET last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&now)
        .bind(if ok { "success" } else { "failed" })
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await;
    }
}

// ---------- Seek asset library ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeekReq {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub allowed_folders: Vec<String>,
    #[serde(default)]
    pub allowed_extensions: Vec<String>,
}

const DEFAULT_SEEK_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "webp", "gif", "bmp", "tif", "tiff", "heic", "mp4", "mov", "mkv", "webm",
    "mp3", "wav", "flac", "pdf", "svg", "psd", "ai",
];

fn clean_exts(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = raw
        .iter()
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric()))
        .collect();
    if out.is_empty() {
        out = DEFAULT_SEEK_EXTENSIONS
            .iter()
            .map(|s| s.to_string())
            .collect();
    }
    out.sort();
    out.dedup();
    out.truncate(64);
    out
}

fn clean_folders(raw: &[String], trace: &str) -> ApiResult<Vec<String>> {
    let mut out = Vec::new();
    for f in raw {
        let p = validate_abs_path(f, "allowed_folders", trace)?;
        if !Path::new(&p).is_dir() {
            return Err(ApiError::field(
                trace,
                "allowed_folders",
                format!("授权目录不存在: {p}"),
            ));
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if out.len() > 32 {
        return Err(ApiError::field(
            trace,
            "allowed_folders",
            "授权目录最多 32 个",
        ));
    }
    Ok(out)
}

pub async fn list_seek_projects(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT id, name, description, allowed_folders_json, allowed_extensions_json, created_by, created_at, updated_at FROM seek_projects ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "name": row_str(r,"name"), "description": row_str(r,"description"), "allowed_folders": serde_json::from_str::<Value>(&row_str(r,"allowed_folders_json")).unwrap_or(json!([])), "allowed_extensions": serde_json::from_str::<Value>(&row_str(r,"allowed_extensions_json")).unwrap_or(json!([])), "created_at": row_str(r,"created_at")})).collect();
    Ok(Json(
        json!({"items": items, "supported_extensions": DEFAULT_SEEK_EXTENSIONS}),
    ))
}

pub async fn create_seek_project(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SeekReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "项目名称不合法"));
    }
    let folders = clean_folders(&body.allowed_folders, trace)?;
    let exts = clean_exts(&body.allowed_extensions);
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO seek_projects (id, name, description, allowed_folders_json, allowed_extensions_json, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.description).bind(json!(folders).to_string()).bind(json!(exts).to_string()).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "项目名称已存在"));
        }
        return Err(internal(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "seek.project.create",
        "seek_project",
        Some(&id),
        json!({"name": body.name}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "allowed_folders": folders, "allowed_extensions": exts}),
        ),
    ))
}

pub async fn update_seek_project(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<SeekReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM seek_projects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "项目"));
    }
    let folders = clean_folders(&body.allowed_folders, trace)?;
    let exts = clean_exts(&body.allowed_extensions);
    sqlx::query("UPDATE seek_projects SET name = ?, description = ?, allowed_folders_json = ?, allowed_extensions_json = ?, updated_at = ? WHERE id = ?")
        .bind(&body.name).bind(&body.description).bind(json!(folders).to_string()).bind(json!(exts).to_string()).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "seek.project.update",
        "seek_project",
        Some(&id),
        json!({"name": body.name}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_seek_project(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let res = sqlx::query("DELETE FROM seek_projects WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "项目"));
    }
    sqlx::query("DELETE FROM seek_project_members WHERE project_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "seek.project.delete",
        "seek_project",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeekMemberReq {
    pub user_id: String,
    #[serde(default = "read_perm")]
    pub permission: String,
}
fn read_perm() -> String {
    "read".into()
}

pub async fn list_seek_members(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT m.user_id, u.username, m.permission, m.created_at FROM seek_project_members m LEFT JOIN users u ON u.id = m.user_id WHERE m.project_id = ? ORDER BY m.created_at ASC").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"user_id": row_str(r,"user_id"), "username": row_str(r,"username"), "permission": row_str(r,"permission"), "created_at": row_str(r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn add_seek_member(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<SeekMemberReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if !matches!(body.permission.as_str(), "read" | "write" | "admin") {
        return Err(ApiError::field(
            trace,
            "permission",
            "permission 允许 read、write、admin",
        ));
    }
    let project: Option<String> = sqlx::query_scalar("SELECT id FROM seek_projects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if project.is_none() {
        return Err(nf(trace, "项目"));
    }
    let user: Option<String> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = ? AND status = 'active'")
            .bind(&body.user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if user.is_none() {
        return Err(ApiError::field(trace, "user_id", "用户不存在"));
    }
    sqlx::query("INSERT INTO seek_project_members (project_id, user_id, permission, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(project_id, user_id) DO UPDATE SET permission = excluded.permission")
        .bind(&id).bind(&body.user_id).bind(&body.permission).bind(iso_now()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "seek.member.set",
        "seek_project",
        Some(&id),
        json!({"user_id": body.user_id, "permission": body.permission}),
    )
    .await;
    Ok(Json(json!({"added": true})))
}

pub async fn remove_seek_member(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((id, user_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    sqlx::query("DELETE FROM seek_project_members WHERE project_id = ? AND user_id = ?")
        .bind(&id)
        .bind(&user_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "seek.member.remove",
        "seek_project",
        Some(&id),
        json!({"user_id": user_id}),
    )
    .await;
    Ok(Json(json!({"removed": true})))
}

pub async fn browse_seek_project(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = sqlx::query(
        "SELECT allowed_folders_json, allowed_extensions_json FROM seek_projects WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "项目"))?;
    let is_admin = matches!(ctx.effective_role, Role::Owner | Role::Admin);
    if !is_admin {
        let member: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM seek_project_members WHERE project_id = ? AND user_id = ?",
        )
        .bind(&id)
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
        if member.is_none() {
            return Err(ApiError::forbidden(
                trace,
                "LINAS-AUTHZ-001",
                "不是该项目成员",
            ));
        }
    }
    let folders: Vec<String> =
        serde_json::from_str(&row_str(&row, "allowed_folders_json")).unwrap_or_default();
    let exts: Vec<String> =
        serde_json::from_str(&row_str(&row, "allowed_extensions_json")).unwrap_or_default();
    let requested = q.get("path").cloned().unwrap_or_default();
    let base = if requested.is_empty() {
        folders.first().cloned().unwrap_or_default()
    } else {
        let clean = validate_abs_path(&requested, "path", trace)?;
        if !folders
            .iter()
            .any(|f| clean == *f || clean.starts_with(&format!("{f}/")))
        {
            return Err(ApiError::forbidden(
                trace,
                "LINAS-PATH-001",
                "目录未授权给该项目",
            ));
        }
        clean
    };
    if base.is_empty() || !Path::new(&base).is_dir() {
        return Ok(Json(json!({"path": base, "items": [], "total": 0})));
    }
    let mut items = Vec::new();
    fn walk(dir: &Path, exts: &[String], out: &mut Vec<Value>, depth: usize) {
        if depth > 4 || out.len() >= 500 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            if out.len() >= 500 {
                break;
            }
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                walk(&p, exts, out, depth + 1);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !exts.iter().any(|x| x == &ext) {
                continue;
            }
            let meta = e.metadata().ok();
            out.push(json!({"name": name, "path": p.to_string_lossy(), "extension": ext, "size_bytes": meta.as_ref().map(|m| m.len()).unwrap_or(0), "modified_at": meta.and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())}));
        }
    }
    walk(Path::new(&base), &exts, &mut items, 0);
    Ok(Json(
        json!({"path": base, "items": items, "total": items.len(), "allowed_extensions": exts}),
    ))
}

// ---------- Disk power, disk sleep and ZFS L2ARC ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskPowerReq {
    pub spindown_minutes: i64,
    pub apm_level: Option<i64>,
}

async fn disk_power_mode(state: &AppState, disk: &str, trace: &str) -> String {
    // -n standby 在磁盘已休眠时不会唤醒磁盘，只读取电源状态。
    let out = priv_exec(
        state,
        "smartctl",
        &[
            "-n".into(),
            "standby".into(),
            "-j".into(),
            format!("/dev/{disk}"),
        ],
        None,
        trace,
    )
    .await
    .ok();
    out.and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok())
        .and_then(|v| v["power_mode"].as_str().map(|s| s.to_ascii_uppercase()))
        .unwrap_or_else(|| "ACTIVE".into())
}

pub async fn wake_disk(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(disk): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if disk.contains('/')
        || !disk.starts_with("sd")
            && !disk.starts_with("hd")
            && !disk.starts_with("vd")
            && !disk.starts_with("nvme")
    {
        return Err(ApiError::field(trace, "disk", "磁盘名称不合法"));
    }
    if !Path::new(&format!("/sys/block/{disk}")).exists() {
        return Err(nf(trace, "磁盘"));
    }
    let before = disk_power_mode(&state, &disk, trace).await;
    let dev = format!("/dev/{disk}");
    // 读取一个 4K 扇区触发块层按需唤醒，不修改磁盘内容；O_DIRECT 避免污染页缓存。
    let out = priv_exec(
        &state,
        "dd",
        &[
            format!("if={dev}"),
            "of=/dev/null".into(),
            "bs=4096".into(),
            "count=1".into(),
            "iflag=direct".into(),
            "status=none".into(),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "唤醒磁盘", &out));
    }
    let after = disk_power_mode(&state, &disk, trace).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.wake",
        "disk",
        Some(&disk),
        json!({"before": before, "after": after}),
    )
    .await;
    Ok(Json(
        json!({"disk": disk, "woken": true, "power_mode": after}),
    ))
}

/// 开机/新接入磁盘自动下发已保存的休眠与 APM 策略；按策略 updated_at 幂等执行，避免周期重置休眠计时。
pub async fn disk_power_tick(state: &AppState) {
    static APPLIED: OnceLock<tokio::sync::Mutex<HashMap<String, String>>> = OnceLock::new();
    let applied = APPLIED.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    let rows = sqlx::query(
        "SELECT disk_id, spindown_minutes, apm_level, updated_at FROM disk_power_policies",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    for row in rows {
        let disk = row_str(&row, "disk_id");
        let version = row_str(&row, "updated_at");
        if !Path::new(&format!("/sys/block/{disk}")).exists() {
            continue;
        }
        let mut map = applied.lock().await;
        if map.get(&disk) == Some(&version) {
            continue;
        }
        drop(map);
        let minutes = row.try_get::<i64, _>("spindown_minutes").unwrap_or(0);
        let apm = row.try_get::<Option<i64>, _>("apm_level").unwrap_or(None);
        let dev = format!("/dev/{disk}");
        let mut ok = true;
        if minutes > 0 {
            let seconds = (minutes * 60).to_string();
            match priv_exec(
                state,
                "smartctl",
                &["-s".into(), format!("standby,{seconds}"), dev.clone()],
                None,
                "monitor-disk-power",
            )
            .await
            {
                Ok(o) if o.ok => {}
                other => {
                    ok = false;
                    tracing::warn!(disk = %disk, result = ?other.map(|o| o.stderr), "开机恢复磁盘休眠策略失败");
                }
            }
        }
        if let Some(level) = apm {
            if let Ok(o) = priv_exec(
                state,
                "smartctl",
                &["-s".into(), format!("apm,{level}"), dev],
                None,
                "monitor-disk-power",
            )
            .await
            {
                if !o.ok {
                    ok = false;
                    tracing::warn!(disk = %disk, stderr = %o.stderr, "恢复磁盘 APM 策略失败");
                }
            }
        }
        if ok {
            applied.lock().await.insert(disk, version);
        }
    }
}

pub async fn list_disk_power(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut items = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/block") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.starts_with("sd")
                || name.starts_with("hd")
                || name.starts_with("vd")
                || name.starts_with("nvme"))
                || name.contains("boot")
                || name.contains("rpmb")
            {
                continue;
            }
            let rotational = std::fs::read_to_string(e.path().join("queue/rotational"))
                .unwrap_or_default()
                .trim()
                == "1";
            let model = std::fs::read_to_string(e.path().join("device/model"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let row: Option<(i64, Option<i64>)> = sqlx::query_as(
                "SELECT spindown_minutes, apm_level FROM disk_power_policies WHERE disk_id = ?",
            )
            .bind(&name)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
            let power_mode = disk_power_mode(&state, &name, trace).await;
            items.push(json!({"disk": name, "device": format!("/dev/{name}"), "model": model, "rotational": rotational, "spindown_minutes": row.map(|r| r.0).unwrap_or(0), "apm_level": row.and_then(|r| r.1), "power_mode": power_mode, "sleeping": matches!(power_mode.as_str(), "STANDBY" | "SLEEP"), "wakeable": rotational}));
        }
    }
    Ok(Json(json!({"items": items})))
}

pub async fn set_disk_power(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(disk): AxPath<String>,
    NasJson(body): NasJson<DiskPowerReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !disk.starts_with("sd")
        && !disk.starts_with("hd")
        && !disk.starts_with("vd")
        && !disk.starts_with("nvme")
        || disk.contains('/')
    {
        return Err(ApiError::field(trace, "disk", "磁盘名称不合法"));
    }
    if !Path::new(&format!("/sys/block/{disk}")).exists() {
        return Err(nf(trace, "磁盘"));
    }
    if !(0..=1440).contains(&body.spindown_minutes) {
        return Err(ApiError::field(
            trace,
            "spindown_minutes",
            "休眠时间允许 0–1440 分钟，0 表示不休眠",
        ));
    }
    if let Some(apm) = body.apm_level {
        if !(1..=255).contains(&apm) {
            return Err(ApiError::field(trace, "apm_level", "APM 级别允许 1–255"));
        }
    }
    let dev = format!("/dev/{disk}");
    let mut applied = false;
    if body.spindown_minutes > 0 {
        let seconds = (body.spindown_minutes * 60).to_string();
        let out = priv_exec(
            &state,
            "smartctl",
            &["-s".into(), format!("standby,{seconds}"), dev.clone()],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "设置磁盘休眠", &out));
        }
        applied = true;
    }
    if let Some(apm) = body.apm_level {
        let out = priv_exec(
            &state,
            "smartctl",
            &["-s".into(), format!("apm,{apm}"), dev],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "设置磁盘 APM", &out));
        }
        applied = true;
    }
    let now = iso_now();
    sqlx::query("INSERT INTO disk_power_policies (disk_id, spindown_minutes, apm_level, updated_by, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(disk_id) DO UPDATE SET spindown_minutes = excluded.spindown_minutes, apm_level = excluded.apm_level, updated_by = excluded.updated_by, updated_at = excluded.updated_at")
        .bind(&disk).bind(body.spindown_minutes).bind(body.apm_level).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.power",
        "disk",
        Some(&disk),
        json!({"spindown_minutes": body.spindown_minutes, "apm_level": body.apm_level}),
    )
    .await;
    Ok(Json(
        json!({"disk": disk, "saved": true, "applied": applied}),
    ))
}

pub async fn sleep_disk(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(disk): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if disk.contains('/') || !Path::new(&format!("/sys/block/{disk}")).exists() {
        return Err(ApiError::field(trace, "disk", "磁盘不存在"));
    }
    let out = priv_exec(
        &state,
        "smartctl",
        &["-s".into(), "standby,now".into(), format!("/dev/{disk}")],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "磁盘立即休眠", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.disk.sleep",
        "disk",
        Some(&disk),
        json!({}),
    )
    .await;
    Ok(Json(json!({"disk": disk, "sleeping": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheDiskReq {
    pub disk: String,
    #[serde(default)]
    pub tier: String,
}

pub async fn add_ssd_cache(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(pool): AxPath<String>,
    NasJson(body): NasJson<CacheDiskReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !pool
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::field(trace, "pool", "池名称不合法"));
    }
    let disk = body.disk.trim_start_matches("/dev/");
    if disk.contains('/') || !Path::new(&format!("/sys/block/{disk}")).exists() {
        return Err(ApiError::field(trace, "disk", "磁盘不存在"));
    }
    let tier = if body.tier.is_empty() {
        "cache".to_string()
    } else {
        body.tier.clone()
    };
    if !matches!(tier.as_str(), "cache" | "log" | "special") {
        return Err(ApiError::field(
            trace,
            "tier",
            "tier 支持 cache（L2ARC 读缓存）、log（SLOG 写日志）、special（元数据专用盘）",
        ));
    }
    // 专用盘必须整盘且未挂载：日志/特殊 vdev 丢失会导致整池不可用，必须确认是独立 SSD。
    if !crate::storage::is_physical_disk(&format!("/dev/{disk}")) {
        return Err(ApiError::field(trace, "disk", "磁盘不存在或不是整块物理盘"));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &[
            "add".into(),
            pool.clone(),
            tier.clone(),
            format!("/dev/{disk}"),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "添加 SSD 缓存", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.cache.add",
        "pool",
        Some(&pool),
        json!({"disk": disk, "tier": tier}),
    )
    .await;
    Ok(Json(
        json!({"added": true, "pool": pool, "disk": disk, "tier": tier}),
    ))
}

pub async fn remove_ssd_cache(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((pool, disk)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    if !pool
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        || disk.contains('/')
    {
        return Err(ApiError::field(trace, "disk", "参数不合法"));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &["remove".into(), pool.clone(), format!("/dev/{disk}")],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "移除 SSD 缓存", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "storage.cache.remove",
        "pool",
        Some(&pool),
        json!({"disk": disk}),
    )
    .await;
    Ok(Json(json!({"removed": true, "pool": pool, "disk": disk})))
}

pub async fn list_ssd_cache(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let Some(pool) = q.get("pool") else {
        return Ok(Json(json!({"pool": null, "caches": []})));
    };
    if !pool
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::field(trace, "pool", "池名称不合法"));
    }
    let out = priv_exec(
        &state,
        "zpool",
        &["status".into(), "-P".into(), pool.clone()],
        None,
        trace,
    )
    .await?;
    let mut tiers: HashMap<&str, Vec<String>> = HashMap::new();
    tiers.insert("cache", Vec::new());
    tiers.insert("logs", Vec::new());
    tiers.insert("special", Vec::new());
    let mut current: Option<&str> = None;
    for line in out.stdout.lines() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if indent <= 2 {
            current = match trimmed {
                "cache" => Some("cache"),
                "logs" => Some("logs"),
                "special" => Some("special"),
                _ if !trimmed.is_empty() => None,
                _ => current,
            };
            continue;
        }
        if let Some(tier) = current {
            if trimmed.starts_with('/') {
                tiers.get_mut(tier).unwrap().push(
                    trimmed
                        .split_whitespace()
                        .next()
                        .unwrap_or(trimmed)
                        .to_string(),
                );
            }
        }
    }
    let caches: Vec<String> = ["cache", "logs", "special"]
        .iter()
        .flat_map(|t| tiers.get(t).cloned().unwrap_or_default())
        .collect();
    Ok(Json(
        json!({"pool": pool, "caches": caches, "tiers": tiers, "l2arc": tiers.get("cache"), "slog": tiers.get("logs"), "special": tiers.get("special")}),
    ))
}

// ---------- Sensors, fans and UPS ----------

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub async fn hardware_sensors(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut temperatures = Vec::new();
    let mut fans = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/hwmon") {
        for e in rd.flatten() {
            let base = e.path();
            let chip = read_trim(&base.join("name")).unwrap_or_else(|| "unknown".into());
            for i in 1..=16 {
                if let Some(raw) = read_trim(&base.join(format!("temp{i}_input"))) {
                    if let Ok(milli) = raw.parse::<f64>() {
                        let label = read_trim(&base.join(format!("temp{i}_label")))
                            .unwrap_or_else(|| format!("temp{i}"));
                        temperatures.push(json!({"chip": chip, "label": label, "celsius": (milli / 1000.0 * 10.0).round() / 10.0}));
                    }
                }
                if let Some(raw) = read_trim(&base.join(format!("fan{i}_input"))) {
                    if let Ok(rpm) = raw.parse::<i64>() {
                        let label = read_trim(&base.join(format!("fan{i}_label")))
                            .unwrap_or_else(|| format!("fan{i}"));
                        let pwm = read_trim(&base.join(format!("pwm{i}")))
                            .and_then(|v| v.parse::<i64>().ok());
                        fans.push(json!({"chip": chip, "label": label, "rpm": rpm, "pwm": pwm}));
                    }
                }
            }
        }
    }
    let mut ups = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") {
        for e in rd.flatten() {
            let kind = read_trim(&e.path().join("type")).unwrap_or_default();
            if kind != "UPS" && kind != "Mains" {
                continue;
            }
            let online = read_trim(&e.path().join("online")).map(|v| v == "1");
            let percent = read_trim(&e.path().join("capacity")).and_then(|v| v.parse::<i64>().ok());
            let runtime = read_trim(&e.path().join("battery/time_to_empty_now"))
                .and_then(|v| v.parse::<i64>().ok());
            let status = read_trim(&e.path().join("status")).unwrap_or_default();
            let state = match online {
                Some(false) => "on_battery",
                Some(true) => "online",
                None if status == "Discharging" => "on_battery",
                _ => "unknown",
            };
            ups.push(json!({"id": e.file_name().to_string_lossy(), "name": read_trim(&e.path().join("model_name")).unwrap_or_else(|| kind.clone()), "type": kind, "state": state, "battery_percent": percent, "runtime_seconds": runtime, "status": status}));
        }
    }
    Ok(Json(
        json!({"temperatures": temperatures, "fans": fans, "ups": ups}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsReq {
    #[serde(default = "ups_name")]
    pub name: String,
    #[serde(default = "ups_source")]
    pub source: String,
    #[serde(default)]
    pub nut_name: Option<String>,
    #[serde(default)]
    pub nut_driver: Option<String>,
    #[serde(default = "yes")]
    pub shutdown_on_battery: bool,
    #[serde(default = "ups_minutes")]
    pub shutdown_after_minutes: i64,
    #[serde(default = "ups_percent")]
    pub shutdown_at_percent: i64,
}
fn ups_name() -> String {
    "UPS".into()
}
fn ups_source() -> String {
    "sysfs".into()
}
fn ups_minutes() -> i64 {
    5
}
fn ups_percent() -> i64 {
    30
}

#[derive(Debug, Clone, Default)]
struct UpsReading {
    online: Option<bool>,
    percent: Option<i64>,
    runtime: Option<i64>,
    status: String,
    error: Option<String>,
}

fn parse_nut_status(status: &str) -> Option<bool> {
    let tokens: Vec<&str> = status.split_whitespace().collect();
    if tokens
        .iter()
        .any(|t| *t == "OB" || *t == "LB" || *t == "FSD")
    {
        return Some(false);
    }
    if tokens.iter().any(|t| *t == "OL" || *t == "HB") {
        return Some(true);
    }
    None
}

fn parse_nut_output(text: &str) -> UpsReading {
    let mut r = UpsReading::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "ups.status" => {
                r.status = v.to_string();
                r.online = parse_nut_status(v);
            }
            "battery.charge" => r.percent = v.parse::<f64>().ok().map(|n| n.round() as i64),
            "battery.runtime" => r.runtime = v.parse::<f64>().ok().map(|n| n.round() as i64),
            _ => {}
        }
    }
    r
}

async fn read_ups(
    state: &AppState,
    source: &str,
    sysfs: &str,
    nut_name: &str,
    trace: &str,
) -> UpsReading {
    if source == "nut" {
        let target = format!("{nut_name}@127.0.0.1");
        let args = [target];
        let call = priv_exec(state, "upsc", &args, None, trace);
        return match tokio::time::timeout(std::time::Duration::from_secs(5), call).await {
            Ok(Ok(out)) if out.ok => parse_nut_output(&out.stdout),
            Ok(Ok(out)) => UpsReading {
                error: Some(out.stderr.trim().chars().take(200).collect()),
                ..Default::default()
            },
            Ok(Err(e)) => UpsReading {
                error: Some(format!(
                    "upsc 不可用: {}",
                    e.detail.chars().take(160).collect::<String>()
                )),
                ..Default::default()
            },
            Err(_) => UpsReading {
                error: Some("upsc 执行超时".into()),
                ..Default::default()
            },
        };
    }
    let base = Path::new(sysfs);
    let online_raw = read_trim(&base.join("online")).map(|v| v == "1");
    let status = read_trim(&base.join("status")).unwrap_or_default();
    let online = match online_raw {
        Some(v) => Some(v),
        None if status == "Discharging" => Some(false),
        None if status == "Charging" || status == "Full" => Some(true),
        None => None,
    };
    let status_empty = status.is_empty();
    UpsReading {
        online,
        percent: read_trim(&base.join("battery/capacity")).and_then(|v| v.parse::<i64>().ok()),
        runtime: read_trim(&base.join("battery/time_to_empty_now"))
            .and_then(|v| v.parse::<i64>().ok()),
        status,
        error: if online_raw.is_none() && status_empty {
            Some("无法读取 UPS 状态字段".into())
        } else {
            None
        },
    }
}

/// 纯函数决策，便于单元测试断电阈值、字段缺失和超时场景。
fn evaluate_ups(
    online: Option<bool>,
    percent: Option<i64>,
    runtime: Option<i64>,
    abnormal_secs: i64,
    after_secs: i64,
    percent_threshold: i64,
) -> (&'static str, bool, &'static str) {
    match online {
        Some(true) => ("online", false, "市电正常"),
        Some(false) => {
            if percent.is_some_and(|p| p <= percent_threshold) {
                ("on_battery", true, "电池电量低于阈值")
            } else if runtime.is_some_and(|r| r <= after_secs) {
                ("on_battery", true, "剩余续航低于安全关机时间")
            } else if abnormal_secs >= after_secs {
                ("on_battery", true, "断电持续时间达到安全关机上界")
            } else {
                ("on_battery", false, "电池供电中，等待阈值")
            }
        }
        None => {
            // 驱动/字段缺失不能当在线；持续 unknown 超过安全窗口后同样安全关机。
            if abnormal_secs >= after_secs {
                ("unknown", true, "UPS 状态未知超时，按最坏情况安全关机")
            } else {
                ("unknown", false, "UPS 状态未知，等待恢复")
            }
        }
    }
}

fn valid_nut_ups_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn valid_nut_driver(driver: &str) -> bool {
    matches!(
        driver,
        "usbhid-ups" | "nutdrv_qx" | "blazer_usb" | "blazer_ser" | "apcupsd-ups"
    )
}

struct NutRendered {
    nut_conf: String,
    ups_conf: String,
    upsd_conf: String,
    upsd_users: String,
    upsmon_conf: String,
    upssched_conf: String,
}

/// 生成 NUT 原生守护配置：upsd + upsmon（独立关机）+ upssched（断电时长/低电量定时关机）。
/// 调用方须已校验 nut_name 与 driver 白名单，password 为 48 位 hex。
fn render_nut_configs(devices: &[(String, String, i64)], password: &str) -> NutRendered {
    let mut sorted = devices.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut ups_conf = String::from("# Managed by LINAS. Do not edit.\nmaxretry = 3\n");
    let mut mon = String::from("# Managed by LINAS. Do not edit.\nRUN_AS_USER nut\n");
    let mut sched = String::from(
        "# Managed by LINAS. Do not edit.\nCMDSCRIPT /usr/lib/linas/linas-ups-shutdown\nPIPEFN /run/nut/upssched.pipe\nLOCKFN /run/nut/upssched.lock\n",
    );
    for (name, driver, after_minutes) in &sorted {
        let port = if driver == "apcupsd-ups" {
            "localhost:3551"
        } else {
            "auto"
        };
        ups_conf.push_str(&format!("\n[{name}]\n    driver = {driver}\n    port = {port}\n    desc = \"LINAS UPS managed\"\n"));
        mon.push_str(&format!(
            "MONITOR {name}@127.0.0.1 1 linas-mon {password} primary\n"
        ));
        let timer_secs = after_minutes.saturating_mul(60).max(60);
        let target = format!("{name}@127.0.0.1");
        sched.push_str(&format!(
            "AT ONBATT {target} START-TIMER onbatt-{name} {timer_secs}\n"
        ));
        sched.push_str(&format!("AT ONLINE {target} CANCEL-TIMER onbatt-{name}\n"));
        sched.push_str(&format!("AT LOWBATT {target} EXECUTE lowbatt-{name}\n"));
    }
    mon.push_str(
        "MINSUPPLIES 1\nSHUTDOWNCMD \"/usr/bin/systemctl poweroff\"\nNOTIFYCMD \"/usr/sbin/upssched\"\n\
         POLLFREQ 5\nPOLLFREQALERT 2\nHOSTSYNC 15\nDEADTIME 15\nFINALDELAY 5\nRBWARNTIME 43200\nNOCOMMWARNTIME 300\n\
         NOTIFYFLAG ONLINE SYSLOG+EXEC\nNOTIFYFLAG ONBATT SYSLOG+EXEC\nNOTIFYFLAG LOWBATT SYSLOG+EXEC\n",
    );
    NutRendered {
        nut_conf: "# Managed by LINAS. Do not edit.\nMODE=standalone\n".into(),
        ups_conf,
        upsd_conf: "# Managed by LINAS. Do not edit.\nLISTEN 127.0.0.1 3493\n".into(),
        upsd_users: format!(
            "# Managed by LINAS. Do not edit.\n[linas-mon]\n    password = {password}\n    upsmon primary\n"
        ),
        upsmon_conf: mon,
        upssched_conf: sched,
    }
}

async fn nut_monitor_password(state: &AppState, trace: &str) -> ApiResult<String> {
    let from_db = get_setting(&state.pool, "ups.nut_mon_secret")
        .await
        .and_then(|v| v.get("sealed").and_then(Value::as_str).map(str::to_string))
        .and_then(|sealed| state.master_key.open(&sealed).ok())
        .and_then(|raw| String::from_utf8(raw).ok())
        .filter(|s| s.len() == 48 && s.chars().all(|c| c.is_ascii_hexdigit()));
    if let Some(existing) = from_db {
        return Ok(existing);
    }
    let mut raw = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    let hex = data_encoding::HEXLOWER.encode(&raw);
    let sealed = state
        .master_key
        .seal(hex.as_bytes())
        .map_err(|_| internal(trace))?;
    put_setting(
        &state.pool,
        "ups.nut_mon_secret",
        &json!({"sealed": sealed}),
        "system",
    )
    .await
    .map_err(|_| internal(trace))?;
    Ok(hex)
}

/// 按数据库中全部 NUT 设备重建 NUT 原生配置并同步 systemd 守护；无 NUT 设备时停用 upsmon/upsd 防残留误关机。
async fn apply_nut_config_for_rows(
    state: &AppState,
    devices: Vec<(String, String, i64)>,
    trace: &str,
) -> ApiResult<()> {
    let password = nut_monitor_password(state, trace).await?;
    let rendered = render_nut_configs(&devices, &password);
    priv_write_file(state, "/etc/nut/nut.conf", &rendered.nut_conf, 0o644, trace).await?;
    priv_write_file(state, "/etc/nut/ups.conf", &rendered.ups_conf, 0o644, trace).await?;
    priv_write_file(
        state,
        "/etc/nut/upsd.conf",
        &rendered.upsd_conf,
        0o644,
        trace,
    )
    .await?;
    priv_write_file(
        state,
        "/etc/nut/upsd.users",
        &rendered.upsd_users,
        0o640,
        trace,
    )
    .await?;
    priv_write_file(
        state,
        "/etc/nut/upsmon.conf",
        &rendered.upsmon_conf,
        0o640,
        trace,
    )
    .await?;
    priv_write_file(
        state,
        "/etc/nut/upssched.conf",
        &rendered.upssched_conf,
        0o644,
        trace,
    )
    .await?;
    // upsmon 启动后降权为 nut 重读配置/发送 SIGHUP 重载，upsd 读取 upsd.users 需 nut 组可读。
    let chown = priv_exec(
        state,
        "chown",
        &[
            "root:nut".into(),
            "/etc/nut/upsd.users".into(),
            "/etc/nut/upsmon.conf".into(),
        ],
        None,
        trace,
    )
    .await?;
    if !chown.ok {
        return Err(bad_cmd_error(trace, "设置 NUT 配置属组", &chown));
    }
    if devices.is_empty() {
        let stop = priv_exec(
            state,
            "systemctl",
            &[
                "disable".into(),
                "--now".into(),
                "nut-driver-enumerator.path".into(),
                "nut-monitor.service".into(),
                "nut-server.service".into(),
                "nut.target".into(),
            ],
            None,
            trace,
        )
        .await?;
        if !stop.ok {
            return Err(bad_cmd_error(trace, "停用无设备对应的 NUT 守护", &stop));
        }
        return Ok(());
    }
    for args in [
        vec!["daemon-reload"],
        vec!["enable", "--now", "nut.target"],
        vec!["enable", "--now", "nut-driver-enumerator.path"],
        vec![
            "restart",
            "nut-driver-enumerator.service",
            "nut-server.service",
            "nut-monitor.service",
        ],
    ] {
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let out = priv_exec(state, "systemctl", &argv, None, trace).await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "配置 NUT 独立 UPS 守护", &out));
        }
    }
    Ok(())
}

async fn nut_devices_from_db(
    state: &AppState,
    exclude_id: &str,
    trace: &str,
) -> ApiResult<Vec<(String, String, i64)>> {
    let rows = sqlx::query("SELECT nut_name, nut_driver, shutdown_after_minutes FROM ups_devices WHERE source = 'nut' AND id != ?")
        .bind(exclude_id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut out = Vec::new();
    for r in rows {
        let name = row_opt_str(&r, "nut_name").unwrap_or_default();
        let driver = row_opt_str(&r, "nut_driver").unwrap_or_default();
        if !valid_nut_ups_name(&name) || !valid_nut_driver(&driver) {
            continue;
        }
        out.push((
            name,
            driver,
            r.try_get::<i64, _>("shutdown_after_minutes")
                .unwrap_or(5)
                .clamp(1, 1440),
        ));
    }
    Ok(out)
}

pub async fn list_ups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, source, sysfs_path, nut_name, nut_driver, shutdown_on_battery, shutdown_after_minutes, shutdown_at_percent, last_event_at, on_battery_since, last_action, updated_at FROM ups_devices ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut items: Vec<Value> = Vec::new();
    for r in &rows {
        let source = row_str(r, "source");
        let sysfs = row_str(r, "sysfs_path");
        let nut_name = row_opt_str(r, "nut_name").unwrap_or_default();
        let reading = read_ups(&state, &source, &sysfs, &nut_name, trace).await;
        let since = row_opt_str(r, "on_battery_since");
        let abnormal_secs = since
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| (chrono::Utc::now() - d.with_timezone(&chrono::Utc)).num_seconds())
            .unwrap_or(0)
            .max(0);
        let after_secs = r.try_get::<i64, _>("shutdown_after_minutes").unwrap_or(5) * 60;
        let threshold = r.try_get::<i64, _>("shutdown_at_percent").unwrap_or(30);
        let (state_label, would_shutdown, reason) = evaluate_ups(
            reading.online,
            reading.percent,
            reading.runtime,
            abnormal_secs,
            after_secs,
            threshold,
        );
        items.push(json!({"id": row_str(r,"id"), "name": row_str(r,"name"), "source": source, "sysfs_path": sysfs, "nut_name": row_opt_str(r,"nut_name"), "nut_driver": row_opt_str(r,"nut_driver"), "online": reading.online, "state": state_label, "battery_percent": reading.percent, "runtime_seconds": reading.runtime, "status": reading.status, "error": reading.error, "shutdown_on_battery": r.try_get::<i64,_>("shutdown_on_battery").unwrap_or(1) != 0, "shutdown_after_minutes": r.try_get::<i64,_>("shutdown_after_minutes").unwrap_or(5), "shutdown_at_percent": r.try_get::<i64,_>("shutdown_at_percent").unwrap_or(30), "on_battery_since": since, "last_event_at": row_opt_str(r,"last_event_at"), "last_action": row_opt_str(r,"last_action"), "would_shutdown": would_shutdown, "decision_reason": reason, "updated_at": row_str(r,"updated_at")}));
    }
    Ok(Json(json!({"items": items})))
}

pub async fn configure_ups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UpsReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !valid_name(&id, 64) || id.contains('/') {
        return Err(ApiError::field(trace, "id", "UPS 设备名不合法"));
    }
    if !matches!(body.source.as_str(), "sysfs" | "nut") {
        return Err(ApiError::field(trace, "source", "source 允许 sysfs 或 nut"));
    }
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "名称不合法"));
    }
    if !(1..=1440).contains(&body.shutdown_after_minutes)
        || !(5..=95).contains(&body.shutdown_at_percent)
    {
        return Err(ApiError::field(
            trace,
            "shutdown_after_minutes",
            "关机阈值超出范围",
        ));
    }
    let sysfs = format!("/sys/class/power_supply/{id}");
    let (nut_name, nut_driver) = if body.source == "nut" {
        let name = body
            .nut_name
            .clone()
            .filter(|v| valid_nut_ups_name(v))
            .ok_or_else(|| {
                ApiError::field(
                    trace,
                    "nut_name",
                    "NUT 模式必须提供合法 UPS 名称（首字符字母或数字，仅字母数字、_、-，最长 32）",
                )
            })?;
        let driver = body
            .nut_driver
            .clone()
            .unwrap_or_else(|| "usbhid-ups".into());
        if !valid_nut_driver(&driver) {
            return Err(ApiError::field(trace, "nut_driver", "不支持的 NUT 驱动"));
        }
        let mut devices = nut_devices_from_db(&state, &id, trace).await?;
        devices.retain(|(n, _, _)| n != &name);
        devices.push((name.clone(), driver.clone(), body.shutdown_after_minutes));
        apply_nut_config_for_rows(&state, devices, trace).await?;
        (Some(name), Some(driver))
    } else {
        let kind = read_trim(&Path::new(&sysfs).join("type")).unwrap_or_default();
        if kind != "UPS" && kind != "Mains" {
            return Err(ApiError::field(trace, "id", "未检测到该 UPS 设备"));
        }
        (None, None)
    };
    let now = iso_now();
    sqlx::query("INSERT INTO ups_devices (id, name, source, sysfs_path, nut_name, nut_driver, shutdown_on_battery, shutdown_after_minutes, shutdown_at_percent, updated_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, source = excluded.source, sysfs_path = excluded.sysfs_path, nut_name = excluded.nut_name, nut_driver = excluded.nut_driver, shutdown_on_battery = excluded.shutdown_on_battery, shutdown_after_minutes = excluded.shutdown_after_minutes, shutdown_at_percent = excluded.shutdown_at_percent, updated_by = excluded.updated_by, updated_at = excluded.updated_at")
        .bind(&id).bind(&body.name).bind(&body.source).bind(&sysfs).bind(&nut_name).bind(&nut_driver).bind(if body.shutdown_on_battery {1} else {0}).bind(body.shutdown_after_minutes).bind(body.shutdown_at_percent).bind(&ctx.user.id).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if body.source != "nut" {
        // 若由 NUT 模式切换回 sysfs 或更新 sysfs 配置，清理不再使用的 NUT 关机守护或刷新其余 NUT 设备。
        let remaining = nut_devices_from_db(&state, "", trace).await?;
        apply_nut_config_for_rows(&state, remaining, trace).await?;
    }
    audit_action(&state, &headers, &ctx, "system.ups.configure", "ups", Some(&id), json!({"name": body.name, "source": body.source, "shutdown_after_minutes": body.shutdown_after_minutes, "shutdown_at_percent": body.shutdown_at_percent})).await;
    Ok(Json(json!({"saved": true, "id": id})))
}

/// 启动时恢复 NUT 原生守护配置，保证控制面重启后断电保护立即处于托管态。
pub async fn reconcile_nut_at_boot(state: &AppState) {
    let trace = "nut-boot-reconcile";
    match nut_devices_from_db(state, "", trace).await {
        Ok(devices) if !devices.is_empty() => {
            if let Err(e) = apply_nut_config_for_rows(state, devices, trace).await {
                tracing::warn!(error = %e.detail, "boot NUT daemon reconcile failed");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e.detail, "boot NUT device query failed"),
    }
}

/// UPS 状态与 sysfs 电源兜底。NUT 源的实际关机 100% 交给独立系统守护 `upsmon`/`upssched`
/// （`nut-monitor.service`），即使 linasd 崩溃也不会失去断电保护；本函数只做状态簿记与 sysfs 兜底。
pub async fn ups_tick(state: &AppState) {
    let rows = sqlx::query("SELECT id, source, sysfs_path, nut_name, shutdown_on_battery, shutdown_after_minutes, shutdown_at_percent, on_battery_since FROM ups_devices").fetch_all(&state.pool).await.unwrap_or_default();
    let now = chrono::Utc::now();
    for row in rows {
        let id = row_str(&row, "id");
        let source = row_str(&row, "source");
        let nut_name = row_opt_str(&row, "nut_name").unwrap_or_default();
        let reading = read_ups(
            state,
            &source,
            &row_str(&row, "sysfs_path"),
            &nut_name,
            "ups-tick",
        )
        .await;
        let prev_since = row_opt_str(&row, "on_battery_since");
        if reading.online == Some(true) {
            if prev_since.is_some() {
                let now_s = iso_now();
                let _ = sqlx::query("UPDATE ups_devices SET on_battery_since = NULL, last_action = 'online_recovered', updated_at = ? WHERE id = ?").bind(&now_s).bind(&id).execute(&state.pool).await;
            }
            continue;
        }
        if reading.online.is_none() && source == "nut" {
            continue;
        }
        let since = match prev_since {
            Some(s) => s,
            None => {
                let n = iso_now();
                let _ = sqlx::query(
                    "UPDATE ups_devices SET on_battery_since = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&n)
                .bind(&n)
                .bind(&id)
                .execute(&state.pool)
                .await;
                n
            }
        };
        if source == "nut" {
            // NUT 模式关机由 upsmon + upssched 独立执行，控制面绝不直接触发 poweroff。
            continue;
        }
        if row.try_get::<i64, _>("shutdown_on_battery").unwrap_or(0) == 0 {
            continue;
        }
        let abnormal_secs = chrono::DateTime::parse_from_rfc3339(&since)
            .ok()
            .map(|d| (now - d.with_timezone(&chrono::Utc)).num_seconds())
            .unwrap_or(0)
            .max(0);
        let after_secs = row.try_get::<i64, _>("shutdown_after_minutes").unwrap_or(5) * 60;
        let threshold = row.try_get::<i64, _>("shutdown_at_percent").unwrap_or(30);
        let (state_label, should_shutdown, reason) = evaluate_ups(
            reading.online,
            reading.percent,
            reading.runtime,
            abnormal_secs,
            after_secs,
            threshold,
        );
        if should_shutdown {
            let now_s = iso_now();
            crate::incidents::record_security_event(state, "system.ups.shutdown", "critical", &format!("UPS {id} 触发安全关机：{reason}"), &format!("ups:{id}"), json!({"state": state_label, "battery_percent": reading.percent, "runtime_seconds": reading.runtime, "source": source, "reason": reason})).await;
            let _ = sqlx::query("UPDATE ups_devices SET last_event_at = ?, last_action = 'poweroff', updated_at = ? WHERE id = ?").bind(&now_s).bind(&now_s).bind(&id).execute(&state.pool).await;
            tracing::warn!(ups = %id, battery = ?reading.percent, runtime = ?reading.runtime, reason, "UPS sysfs safety shutdown triggered");
            // sync 落盘，避免电源彻底耗尽时文件缓存丢失。
            let _ = priv_exec(state, "sync", &[], None, "ups-tick").await;
            let _ = priv_exec(
                state,
                "systemctl",
                &["poweroff".into(), "--no-block".into()],
                None,
                "ups-tick",
            )
            .await;
            break;
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsTestReq {
    #[serde(default = "yes")]
    pub simulate_on_battery: bool,
}

/// 断电模拟测试只执行决策逻辑并返回结果，不真正关机，避免误触发生产关机。
pub async fn test_ups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UpsTestReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let row = sqlx::query("SELECT id, source, sysfs_path, nut_name, shutdown_after_minutes, shutdown_at_percent FROM ups_devices WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "UPS"))?;
    let source = row_str(&row, "source");
    let nut_name = row_opt_str(&row, "nut_name").unwrap_or_default();
    let reading = read_ups(
        &state,
        &source,
        &row_str(&row, "sysfs_path"),
        &nut_name,
        trace,
    )
    .await;
    let after_secs = row.try_get::<i64, _>("shutdown_after_minutes").unwrap_or(5) * 60;
    let threshold = row.try_get::<i64, _>("shutdown_at_percent").unwrap_or(30);
    let online = if body.simulate_on_battery {
        Some(false)
    } else {
        reading.online
    };
    // 模拟“断电后已到达安全关机窗口”，验证阈值/时间逻辑，不等待真实时长。
    let (state_label, would_shutdown, reason) = evaluate_ups(
        online,
        reading.percent,
        reading.runtime,
        after_secs,
        after_secs,
        threshold,
    );
    audit_action(&state, &headers, &ctx, "system.ups.test", "ups", Some(&id), json!({"simulate_on_battery": body.simulate_on_battery, "would_shutdown": would_shutdown, "reason": reason})).await;
    Ok(Json(
        json!({"simulated": true, "actual_shutdown": false, "state": state_label, "would_shutdown": would_shutdown, "reason": reason, "battery_percent": reading.percent, "runtime_seconds": reading.runtime, "current_error": reading.error}),
    ))
}

#[cfg(test)]
mod ups_tests {
    use super::{evaluate_ups, render_nut_configs, valid_nut_ups_name};

    #[test]
    fn battery_thresholds_and_unknown_fail_safe() {
        assert_eq!(
            evaluate_ups(Some(true), Some(100), Some(3600), 0, 300, 30).1,
            false
        );
        assert_eq!(
            evaluate_ups(Some(false), Some(25), Some(3600), 0, 300, 30).1,
            true
        );
        assert_eq!(
            evaluate_ups(Some(false), Some(80), Some(120), 0, 300, 30).1,
            true
        );
        assert_eq!(
            evaluate_ups(Some(false), Some(80), Some(3600), 299, 300, 30).1,
            false
        );
        assert_eq!(
            evaluate_ups(Some(false), Some(80), Some(3600), 300, 300, 30).1,
            true
        );
        // 字段缺失不能按在线处理，持续超过窗口后必须关机。
        assert_eq!(evaluate_ups(None, None, None, 299, 300, 30).1, false);
        assert_eq!(evaluate_ups(None, None, None, 300, 300, 30).1, true);
    }

    #[test]
    fn nut_configs_use_native_upsmon_and_upssched() {
        let pass = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let r = render_nut_configs(
            &[
                ("apc".into(), "usbhid-ups".into(), 10),
                ("net".into(), "apcupsd-ups".into(), 3),
            ],
            pass,
        );
        assert!(r.nut_conf.contains("MODE=standalone"));
        assert!(
            r.ups_conf
                .contains("[apc]\n    driver = usbhid-ups\n    port = auto")
        );
        assert!(
            r.ups_conf
                .contains("[net]\n    driver = apcupsd-ups\n    port = localhost:3551")
        );
        assert!(r.upsd_users.contains("upsmon primary"));
        assert!(
            r.upsmon_conf.contains("MONITOR apc@127.0.0.1 1 linas-mon")
                && r.upsmon_conf.contains(pass)
        );
        assert!(
            r.upsmon_conf
                .contains("SHUTDOWNCMD \"/usr/bin/systemctl poweroff\"")
        );
        assert!(r.upsmon_conf.contains("NOTIFYCMD \"/usr/sbin/upssched\""));
        assert!(
            r.upssched_conf
                .contains("AT ONBATT apc@127.0.0.1 START-TIMER onbatt-apc 600")
        );
        assert!(
            r.upssched_conf
                .contains("AT ONLINE apc@127.0.0.1 CANCEL-TIMER onbatt-apc")
        );
        assert!(
            r.upssched_conf
                .contains("AT LOWBATT net@127.0.0.1 EXECUTE lowbatt-net")
        );
        assert!(!r.upssched_conf.contains(pass));

        assert!(valid_nut_ups_name("ups_1-a"));
        assert!(!valid_nut_ups_name("bad name]"));
        assert!(!valid_nut_ups_name("_leading"));
        assert!(!valid_nut_ups_name("中文名"));
        assert!(!valid_nut_ups_name(""));
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanPwmReq {
    pub pwm: i64,
}

pub async fn set_fan_pwm(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((chip, fan)): AxPath<(String, String)>,
    NasJson(body): NasJson<FanPwmReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let valid_chip = chip
        .strip_prefix("hwmon")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    let valid_fan = fan
        .strip_prefix("pwm")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    if !valid_chip || !valid_fan {
        return Err(ApiError::field(trace, "fan", "风扇 PWM 路径不合法"));
    }
    if !(0..=255).contains(&body.pwm) {
        return Err(ApiError::field(trace, "pwm", "PWM 值允许 0–255"));
    }
    let pwm_path = format!("/sys/class/hwmon/{chip}/{fan}");
    if !Path::new(&pwm_path).exists() {
        return Err(nf(trace, "PWM 控制点"));
    }
    let enable_path = format!(
        "/sys/class/hwmon/{chip}/pwm{}_enable",
        fan.trim_start_matches("pwm")
    );
    if Path::new(&enable_path).exists() {
        let _ = priv_write_file(&state, &enable_path, "1", 0o644, trace).await;
    }
    priv_write_file(&state, &pwm_path, &body.pwm.to_string(), 0o644, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.fan.pwm",
        "fan",
        Some(&format!("{chip}/{fan}")),
        json!({"pwm": body.pwm}),
    )
    .await;
    Ok(Json(json!({"chip": chip, "fan": fan, "pwm": body.pwm})))
}

// ---------- UPnP IGD port mapping ----------

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_value(body: &str, tag: &str) -> Option<String> {
    let start = format!("<{tag}>");
    let end = format!("</{tag}>");
    let a = body.find(&start)? + start.len();
    let b = body[a..].find(&end)? + a;
    Some(body[a..b].trim().to_string())
}

fn upnp_service(body: &str) -> Option<(String, String)> {
    let mut rest = body;
    while let Some(idx) = rest.find("<service>") {
        let chunk = &rest[idx..];
        let end_idx = chunk.find("</service>")? + "</service>".len();
        let block = &chunk[..end_idx];
        if let Some(kind) = xml_value(block, "serviceType") {
            if kind.contains("WANIPConnection") || kind.contains("WANPPPConnection") {
                if let Some(control) = xml_value(block, "controlURL") {
                    return Some((kind, control));
                }
            }
        }
        rest = &chunk[end_idx..];
    }
    None
}

async fn upnp_gateway(state: &AppState, trace: &str) -> ApiResult<(String, String, String)> {
    let ssdp = tokio::task::spawn_blocking(|| -> Option<String> {
        use std::net::{SocketAddr, UdpSocket};
        let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
        let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        sock.send_to(msg.as_bytes(), SocketAddr::from(([239, 255, 255, 250], 1900))).ok()?;
        let mut buf = [0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        text.lines().find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower.strip_prefix("location:").map(|v| v.trim().to_string())
        })
    }).await.map_err(|_| internal(trace))?;
    let location = ssdp.ok_or_else(|| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPNP-001",
            "未发现 UPnP 网关",
            "路由器未开启 UPnP 或网络不可达",
        )
    })?;
    let out = priv_exec(
        state,
        "curl",
        &[
            "-s".into(),
            "--max-time".into(),
            "4".into(),
            location.clone(),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok || out.stdout.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPNP-002",
            "读取 UPnP 网关描述失败",
            "无法获取路由器设备描述",
        ));
    }
    let (service, control) = upnp_service(&out.stdout).ok_or_else(|| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPNP-003",
            "路由器不支持 WANIPConnection",
            "未找到可用的 UPnP 端口映射服务",
        )
    })?;
    let control_url = if control.starts_with("http://") || control.starts_with("https://") {
        control
    } else {
        let base = if let Some(pos) = location
            .find("://")
            .and_then(|i| location[i + 3..].find('/').map(|j| i + 3 + j))
        {
            &location[..pos]
        } else {
            location.trim_end_matches('/')
        };
        if control.starts_with('/') {
            format!("{base}{control}")
        } else {
            format!("{base}/{control}")
        }
    };
    Ok((location, service, control_url))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpnpMapReq {
    #[serde(default = "upnp_tcp")]
    pub protocol: String,
    pub external_port: i64,
    pub internal_ip: String,
    pub internal_port: i64,
    #[serde(default = "upnp_desc")]
    pub description: String,
}
fn upnp_tcp() -> String {
    "tcp".into()
}
fn upnp_desc() -> String {
    "LINAS".into()
}

pub async fn upnp_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, protocol, external_port, internal_ip, internal_port, description, enabled, created_at FROM upnp_mappings ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "protocol": row_str(r,"protocol"), "external_port": r.try_get::<i64,_>("external_port").unwrap_or(0), "internal_ip": row_str(r,"internal_ip"), "internal_port": r.try_get::<i64,_>("internal_port").unwrap_or(0), "description": row_str(r,"description"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "created_at": row_str(r,"created_at")})).collect();
    let gateway = upnp_gateway(&state, trace)
        .await
        .ok()
        .map(|(loc, service, _)| json!({"location": loc, "service": service}));
    Ok(Json(json!({"gateway": gateway, "items": items})))
}

pub async fn upnp_add(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<UpnpMapReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !matches!(body.protocol.as_str(), "tcp" | "udp") {
        return Err(ApiError::field(trace, "protocol", "protocol 允许 tcp、udp"));
    }
    if !(1..=65535).contains(&body.external_port) || !(1..=65535).contains(&body.internal_port) {
        return Err(ApiError::field(
            trace,
            "external_port",
            "端口必须为 1–65535",
        ));
    }
    let ip: std::net::Ipv4Addr = body
        .internal_ip
        .parse()
        .map_err(|_| ApiError::field(trace, "internal_ip", "internal_ip 必须是 IPv4 地址"))?;
    if !(ip.is_private() || ip.is_loopback()) {
        return Err(ApiError::field(
            trace,
            "internal_ip",
            "只允许映射到内网地址",
        ));
    }
    if body.description.len() > 64 {
        return Err(ApiError::field(trace, "description", "描述最多 64 字符"));
    }
    let (_, service, control) = upnp_gateway(&state, trace).await?;
    let soap = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort><NewProtocol>{}</NewProtocol><NewInternalPort>{}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>",
        body.external_port,
        body.protocol.to_ascii_uppercase(),
        body.internal_port,
        ip,
        xml_escape(&body.description)
    );
    let soap_action = format!("{service}#AddPortMapping");
    let out = priv_exec(
        &state,
        "curl",
        &[
            "-s".into(),
            "--max-time".into(),
            "6".into(),
            "-H".into(),
            "Content-Type: text/xml; charset=utf-8".into(),
            "-H".into(),
            format!("SOAPAction: \"{soap_action}\""),
            "--data-binary".into(),
            "@-".into(),
            control,
        ],
        Some(&soap),
        trace,
    )
    .await?;
    if !out.ok
        || (!out.stdout.contains("AddPortMappingResponse") && out.stdout.contains("<UPnPError"))
    {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPNP-004",
            "UPnP 端口映射失败",
            out.stdout.chars().take(300).collect::<String>(),
        ));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO upnp_mappings (id, protocol, external_port, internal_ip, internal_port, description, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT(protocol, external_port) DO UPDATE SET internal_ip = excluded.internal_ip, internal_port = excluded.internal_port, description = excluded.description, updated_at = excluded.updated_at")
        .bind(&id).bind(&body.protocol).bind(body.external_port).bind(ip.to_string()).bind(body.internal_port).bind(&body.description).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "network.upnp.add", "upnp_mapping", Some(&body.external_port.to_string()), json!({"protocol": body.protocol, "internal_ip": ip.to_string(), "internal_port": body.internal_port})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"added": true, "protocol": body.protocol, "external_port": body.external_port}),
        ),
    ))
}

pub async fn upnp_delete(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let row = sqlx::query("SELECT protocol, external_port FROM upnp_mappings WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "映射"))?;
    let protocol = row_str(&row, "protocol");
    let ext = row.try_get::<i64, _>("external_port").unwrap_or(0);
    let (_, service, control) = upnp_gateway(&state, trace).await?;
    let soap = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:DeletePortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{ext}</NewExternalPort><NewProtocol>{}</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>",
        protocol.to_ascii_uppercase()
    );
    let soap_action = format!("{service}#DeletePortMapping");
    let out = priv_exec(
        &state,
        "curl",
        &[
            "-s".into(),
            "--max-time".into(),
            "6".into(),
            "-H".into(),
            "Content-Type: text/xml; charset=utf-8".into(),
            "-H".into(),
            format!("SOAPAction: \"{soap_action}\""),
            "--data-binary".into(),
            "@-".into(),
            control,
        ],
        Some(&soap),
        trace,
    )
    .await?;
    if !out.ok || out.stdout.contains("<UPnPError") {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPNP-005",
            "删除 UPnP 映射失败",
            out.stdout.chars().take(300).collect::<String>(),
        ));
    }
    sqlx::query("DELETE FROM upnp_mappings WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.upnp.delete",
        "upnp_mapping",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}
