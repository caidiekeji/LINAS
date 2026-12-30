//! F-20 resumable uploads and F-26 archive jobs/preview/cancel.
use std::{
    collections::HashMap,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path as StdPath, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, clean_relative, iso_now, new_id, require_cap, row_opt_str, row_str,
    },
    request_id::RequestId,
};

const PART_SIZE: u64 = 8 * 1024 * 1024;
const UPLOAD_TTL: i64 = 900;
const RESERVATION_TTL: i64 = 86400;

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

fn clean_rel(path: &str, trace: &str) -> ApiResult<String> {
    let p = clean_relative(path).map_err(|e| ApiError::field(trace, "path", e))?;
    if p.split('/')
        .any(|x| x == ".linas-trash" || x.starts_with(".linas-"))
    {
        return Err(ApiError::field(trace, "path", "路径包含保留名称"));
    }
    Ok(p)
}

async fn dataset_root(
    state: &AppState,
    dataset_id: &str,
    trace: &str,
) -> ApiResult<(PathBuf, bool, Option<i64>)> {
    let row =
        sqlx::query("SELECT mount_path, readonly, quota_bytes FROM storage_datasets WHERE id = ?")
            .bind(dataset_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "数据集"))?;
    let root = PathBuf::from(row_str(&row, "mount_path"));
    let readonly = row.try_get::<i64, _>("readonly").unwrap_or(0) != 0;
    let quota = row.try_get::<Option<i64>, _>("quota_bytes").unwrap_or(None);
    let canonical = std::fs::canonicalize(&root).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "数据集挂载路径不可用",
        )
    })?;
    Ok((canonical, readonly, quota))
}

fn safe_join(root: &StdPath, rel: &str, trace: &str) -> ApiResult<PathBuf> {
    let clean = clean_relative(rel).map_err(|e| ApiError::field(trace, "path", e))?;
    let mut cur = root.to_path_buf();
    for part in clean.split('/').filter(|p| !p.is_empty()) {
        cur.push(part);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(ApiError::field(trace, "path", "路径包含符号链接，已拒绝"));
            }
        }
    }
    Ok(cur)
}

fn free_bytes(path: &StdPath) -> u64 {
    use std::ffi::CString;
    let Ok(c) = CString::new(path.to_string_lossy().as_bytes()) else {
        return 0;
    };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) == 0 {
            (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
        } else {
            0
        }
    }
}

fn quota_error(trace: &str, detail: String) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::INSUFFICIENT_STORAGE,
        "LINAS-QUOTA-001",
        "空间或配额不足",
        detail,
    )
}

pub(crate) async fn check_quota(
    state: &AppState,
    dataset_id: &str,
    root: &StdPath,
    quota: Option<i64>,
    needed: u64,
    exclude_upload: Option<&str>,
    trace: &str,
) -> ApiResult<()> {
    let reserved: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(reserved_bytes), 0) FROM upload_sessions WHERE dataset_id = ? AND state = 'open' AND id != ? AND reservation_expires_at > ?")
        .bind(dataset_id).bind(exclude_upload.unwrap_or("")).bind(iso_now()).fetch_one(&state.pool).await.unwrap_or(0);
    if let Some(q) = quota {
        if q > 0 && needed as i64 + reserved > q {
            return Err(quota_error(
                trace,
                format!(
                    "数据集配额不足：需要 {} 字节，已预留 {} 字节，配额 {} 字节",
                    needed, reserved, q
                ),
            ));
        }
    }
    let free = free_bytes(root);
    if free > 0 && needed.saturating_add(reserved.max(0) as u64) > free {
        return Err(quota_error(
            trace,
            format!(
                "底层存储空间不足：可用 {} 字节，需要 {} 字节（含预留 {}）",
                free, needed, reserved
            ),
        ));
    }
    Ok(())
}

// -------------------- F-20 upload sessions --------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadCreateReq {
    pub dataset_id: String,
    pub path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub mime: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

pub async fn create_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<UploadCreateReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rel = clean_rel(&body.path, trace)?;
    if rel.is_empty() {
        return Err(ApiError::field(trace, "path", "上传目标不能是根目录"));
    }
    if body.size_bytes == 0 {
        return Err(ApiError::field(trace, "size_bytes", "文件大小必须大于 0"));
    }
    if body.size_bytes > 1024u64 * 1024 * 1024 * 1024 * 16 {
        return Err(ApiError::field(trace, "size_bytes", "单文件最大 16 TiB"));
    }
    let (root, readonly, quota) = dataset_root(&state, &body.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "该数据集当前为只读",
        ));
    }
    crate::files::require_dataset_access(&state, &ctx, &body.dataset_id, &rel, true, trace).await?;
    if crate::files::worm_protected(&state, &body.dataset_id, &rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "WORM 保护路径请使用文件管理一次性上传接口，分片上传不支持原子不可变锁定",
        ));
    }
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let target = safe_join(&root, &rel, trace)?;
    if target.is_dir() {
        return Err(ApiError::conflict(trace, "目标是目录"));
    }
    if target.exists() && !body.overwrite {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-EXISTS",
            "目标文件已存在",
            "追加 overwrite=true 可覆盖",
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| ApiError::field(trace, "path", "目标路径非法"))?;
    if !parent.is_dir() {
        return Err(ApiError::field(trace, "path", "父目录不存在"));
    }
    check_quota(
        &state,
        &body.dataset_id,
        &root,
        quota,
        body.size_bytes,
        None,
        trace,
    )
    .await?;
    let old: i64 = target
        .metadata()
        .ok()
        .map(|m| m.len() as i64)
        .unwrap_or_default();
    let needed = body.size_bytes.saturating_sub(old.max(0) as u64);
    if old > 0 {
        check_quota(&state, &body.dataset_id, &root, quota, needed, None, trace).await?;
    }
    let id = new_id();
    let now = Utc::now();
    let expires = (now + ChronoDuration::seconds(UPLOAD_TTL)).to_rfc3339();
    let resv_expires = (now + ChronoDuration::seconds(RESERVATION_TTL)).to_rfc3339();
    let mime = body
        .mime
        .unwrap_or_else(|| "application/octet-stream".into());
    if mime.len() > 128 || mime.chars().any(|c| c.is_control()) {
        return Err(ApiError::field(trace, "mime", "mime 非法"));
    }
    sqlx::query("INSERT INTO upload_sessions (id, dataset_id, rel_path, size_bytes, reserved_bytes, reservation_expires_at, mime, state, upload_ttl_seconds, reservation_ttl_seconds, received_bytes, created_by, created_at, expires_at, updated_at, overwrite) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 0, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.dataset_id).bind(&rel).bind(body.size_bytes as i64).bind(body.size_bytes as i64).bind(&resv_expires).bind(&mime)
        .bind(UPLOAD_TTL).bind(RESERVATION_TTL).bind(&ctx.user.id).bind(now.to_rfc3339()).bind(&expires).bind(now.to_rfc3339()).bind(if body.overwrite { 1i64 } else { 0i64 })
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.upload.session.create",
        "upload_session",
        Some(&id),
        json!({"dataset_id": body.dataset_id, "path": rel, "size_bytes": body.size_bytes}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "upload_id": id, "dataset_id": body.dataset_id, "path": rel, "size_bytes": body.size_bytes,
            "part_size_bytes": PART_SIZE, "parts_total": (body.size_bytes + PART_SIZE - 1) / PART_SIZE,
            "expires_at": expires, "reservation_expires_at": resv_expires, "reserved_bytes": body.size_bytes
        })),
    ))
}

fn require_upload_owner(
    row: &sqlx::sqlite::SqliteRow,
    ctx: &crate::auth::AuthContext,
    trace: &str,
) -> ApiResult<()> {
    let owner = row_str(row, "created_by");
    if owner != ctx.user.id
        && !matches!(
            ctx.effective_role,
            crate::auth::Role::Owner | crate::auth::Role::Admin
        )
    {
        return Err(nf(trace, "上传会话"));
    }
    Ok(())
}

fn upload_lock(id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static STRIPES: OnceLock<Vec<Arc<tokio::sync::Mutex<()>>>> = OnceLock::new();
    let stripes = STRIPES.get_or_init(|| {
        (0..64)
            .map(|_| Arc::new(tokio::sync::Mutex::new(())))
            .collect()
    });
    let h = Sha256::digest(id.as_bytes());
    stripes[(u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % 64) as usize].clone()
}

async fn upload_row(state: &AppState, id: &str, trace: &str) -> ApiResult<sqlx::sqlite::SqliteRow> {
    sqlx::query("SELECT id, dataset_id, rel_path, size_bytes, reserved_bytes, mime, state, received_bytes, created_by, created_at, expires_at, reservation_expires_at, overwrite FROM upload_sessions WHERE id = ?")
        .bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "上传会话"))
}

fn upload_view(r: &sqlx::sqlite::SqliteRow) -> Value {
    let size = r.try_get::<i64, _>("size_bytes").unwrap_or(0);
    json!({"upload_id": row_str(r,"id"), "dataset_id": row_str(r,"dataset_id"), "path": row_str(r,"rel_path"), "size_bytes": size,
        "received_bytes": r.try_get::<i64,_>("received_bytes").unwrap_or(0), "part_size_bytes": PART_SIZE,
        "parts_total": (size as u64 + PART_SIZE - 1) / PART_SIZE, "state": row_str(r,"state"), "expires_at": row_str(r,"expires_at"),
        "reservation_expires_at": row_str(r,"reservation_expires_at"), "reserved_bytes": r.try_get::<i64,_>("reserved_bytes").unwrap_or(0)})
}

fn tmp_upload_path(state: &AppState, id: &str) -> PathBuf {
    crate::nas_common::data_dir(state)
        .join("uploads")
        .join(format!("{id}.part"))
}

pub async fn get_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = upload_row(&state, &id, trace).await?;
    require_upload_owner(&row, &ctx, trace)?;
    let parts = sqlx::query("SELECT part_no, size_bytes, sha256 FROM upload_parts WHERE upload_id = ? ORDER BY part_no ASC").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
    let mut view = upload_view(&row);
    view["parts"] = json!(parts.iter().map(|p| json!({"part_no": p.try_get::<i64,_>("part_no").unwrap_or(0), "size_bytes": p.try_get::<i64,_>("size_bytes").unwrap_or(0), "sha256": row_str(p,"sha256")})).collect::<Vec<_>>());
    Ok(Json(view))
}

pub async fn upload_part(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((id, part_no)): AxPath<(String, u32)>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let _lock_guard = upload_lock(&id).lock_owned().await;
    let row = upload_row(&state, &id, trace).await?;
    require_upload_owner(&row, &ctx, trace)?;
    if row_str(&row, "state") != "open" {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-CLOSED",
            "上传会话已关闭",
            format!("当前状态：{}", row_str(&row, "state")),
        ));
    }
    crate::files::require_dataset_access(
        &state,
        &ctx,
        &row_str(&row, "dataset_id"),
        &row_str(&row, "rel_path"),
        true,
        trace,
    )
    .await?;
    if crate::files::worm_protected(
        &state,
        &row_str(&row, "dataset_id"),
        &row_str(&row, "rel_path"),
        trace,
    )
    .await?
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "WORM 保护路径禁止分片上传",
        ));
    }
    crate::backup::ensure_dataset_writable(&state, &row_str(&row, "dataset_id"), trace).await?;
    let size = row.try_get::<i64, _>("size_bytes").unwrap_or(0) as u64;
    let total_parts = (size + PART_SIZE - 1) / PART_SIZE;
    if part_no == 0 || part_no as u64 > total_parts {
        return Err(ApiError::field(
            trace,
            "part_no",
            format!("part_no 必须在 1–{total_parts}"),
        ));
    }
    let offset = (part_no as u64 - 1) * PART_SIZE;
    let expected_max = PART_SIZE.min(size - offset);
    let dir = crate::nas_common::data_dir(&state).join("uploads");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|_| internal(trace))?;
    let tmp = tmp_upload_path(&state, &id);
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&tmp)
        .await
        .map_err(|_| internal(trace))?;
    let meta = file.metadata().await.map_err(|_| internal(trace))?;
    if meta.len() < size {
        file.set_len(size).await.map_err(|_| internal(trace))?;
    }
    file.seek(SeekFrom::Start(offset))
        .await
        .map_err(|_| internal(trace))?;
    let mut stream = body.into_data_stream();
    use futures_util::TryStreamExt;
    let mut written: u64 = 0;
    let mut hasher = Sha256::new();
    while let Some(chunk) = stream
        .try_next()
        .await
        .map_err(|_| ApiError::bad_request(trace, "分片数据流中断"))?
    {
        written += chunk.len() as u64;
        if written > expected_max {
            return Err(ApiError::new(
                trace,
                StatusCode::PAYLOAD_TOO_LARGE,
                "LINAS-UPLOAD-PART-TOO-LARGE",
                "分片超出大小上限",
                format!("单个分片最大 {expected_max} 字节"),
            ));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(|_| internal(trace))?;
    }
    file.flush().await.map_err(|_| internal(trace))?;
    drop(file);
    let sha = format!("{:x}", hasher.finalize());
    let now = iso_now();
    sqlx::query("INSERT INTO upload_parts (upload_id, part_no, size_bytes, sha256, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(upload_id, part_no) DO UPDATE SET size_bytes = excluded.size_bytes, sha256 = excluded.sha256, created_at = excluded.created_at")
        .bind(&id).bind(part_no as i64).bind(written as i64).bind(&sha).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let received: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM upload_parts WHERE upload_id = ?",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let expires = (Utc::now() + ChronoDuration::seconds(UPLOAD_TTL)).to_rfc3339();
    sqlx::query("UPDATE upload_sessions SET received_bytes = ?, expires_at = ?, updated_at = ? WHERE id = ? AND state = 'open'").bind(received).bind(&expires).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.upload.part",
        "upload_session",
        Some(&id),
        json!({"part_no": part_no, "bytes": written, "sha256": sha}),
    )
    .await;
    Ok(Json(
        json!({"upload_id": id, "part_no": part_no, "bytes": written, "sha256": sha, "received_bytes": received, "expires_at": expires}),
    ))
}

pub async fn complete_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let _lock_guard = upload_lock(&id).lock_owned().await;
    let row = upload_row(&state, &id, trace).await?;
    require_upload_owner(&row, &ctx, trace)?;
    if row_str(&row, "state") != "open" {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-CLOSED",
            "上传会话已关闭",
            format!("当前状态：{}", row_str(&row, "state")),
        ));
    }
    let size = row.try_get::<i64, _>("size_bytes").unwrap_or(0) as u64;
    let received = row.try_get::<i64, _>("received_bytes").unwrap_or(0) as u64;
    if received != size {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-INCOMPLETE",
            "上传尚未完成",
            format!("已接收 {received} / {size} 字节"),
        ));
    }
    let parts_total = (size + PART_SIZE - 1) / PART_SIZE;
    let parts_count: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM upload_parts WHERE upload_id = ?")
            .bind(&id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if parts_count as u64 != parts_total {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-INCOMPLETE",
            "分片不完整",
            format!("已上传 {parts_count} / {parts_total} 个分片"),
        ));
    }
    let dataset_id = row_str(&row, "dataset_id");
    let rel = row_str(&row, "rel_path");
    let (root, readonly, quota) = dataset_root(&state, &dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "数据集当前为只读",
        ));
    }
    crate::files::require_dataset_access(&state, &ctx, &dataset_id, &rel, true, trace).await?;
    if crate::files::worm_protected(&state, &dataset_id, &rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "WORM 保护路径禁止分片覆盖写入",
        ));
    }
    crate::backup::ensure_dataset_writable(&state, &dataset_id, trace).await?;
    let target = safe_join(&root, &rel, trace)?;
    let declared_overwrite = row.try_get::<i64, _>("overwrite").unwrap_or(0) != 0;
    if let Ok(m) = tokio::fs::symlink_metadata(&target).await {
        if m.file_type().is_symlink() || m.is_dir() {
            return Err(ApiError::conflict(
                trace,
                "目标为目录或符号链接，无法完成上传",
            ));
        }
        if !declared_overwrite {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-UPLOAD-EXISTS",
                "目标文件已存在",
                "上传期间目标位置出现了同名文件且会话未开启覆盖，已拒绝覆盖",
            ));
        }
    }
    check_quota(&state, &dataset_id, &root, quota, size, Some(&id), trace).await?;
    let tmp = tmp_upload_path(&state, &id);
    let meta = tokio::fs::metadata(&tmp).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-MISSING",
            "上传临时文件缺失",
            "分片数据已丢失，请重新创建上传会话",
        )
    })?;
    if meta.len() != size {
        tokio::fs::OpenOptions::new()
            .write(true)
            .open(&tmp)
            .await
            .map_err(|_| internal(trace))?
            .set_len(size)
            .await
            .map_err(|_| internal(trace))?;
    }
    let target_clone = target.clone();
    if target_clone.is_file() {
        let _ = crate::advanced::snapshot_existing(
            &state,
            &dataset_id,
            &rel,
            &target_clone,
            &ctx.user.id,
            trace,
        )
        .await;
    }
    tokio::fs::rename(&tmp, &target)
        .await
        .map_err(|_| internal(trace))?;
    let now = iso_now();
    sqlx::query("UPDATE upload_sessions SET state = 'completed', reserved_bytes = 0, updated_at = ? WHERE id = ?").bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.upload.complete",
        "upload_session",
        Some(&id),
        json!({"dataset_id": dataset_id, "path": rel, "bytes": size}),
    )
    .await;
    Ok(Json(
        json!({"upload_id": id, "state": "completed", "dataset_id": dataset_id, "path": rel, "size_bytes": size}),
    ))
}

pub async fn cancel_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let _lock_guard = upload_lock(&id).lock_owned().await;
    let row = upload_row(&state, &id, trace).await?;
    require_upload_owner(&row, &ctx, trace)?;
    if row_str(&row, "state") != "open" {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPLOAD-CLOSED",
            "上传会话已关闭",
            format!("当前状态：{}", row_str(&row, "state")),
        ));
    }
    let now = iso_now();
    sqlx::query("UPDATE upload_sessions SET state = 'cancelled', reserved_bytes = 0, updated_at = ? WHERE id = ?").bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let _ = tokio::fs::remove_file(tmp_upload_path(&state, &id)).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.upload.cancel",
        "upload_session",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"upload_id": id, "state": "cancelled"})))
}

pub async fn expired_upload_tick(state: &AppState) {
    let rows = sqlx::query("SELECT id FROM upload_sessions WHERE state = 'open' AND (expires_at <= ? OR reservation_expires_at <= ?)").bind(iso_now()).bind(iso_now()).fetch_all(&state.pool).await.unwrap_or_default();
    for r in rows {
        let id = row_str(&r, "id");
        if let Ok(res) = sqlx::query("UPDATE upload_sessions SET state = 'expired', reserved_bytes = 0, updated_at = ? WHERE id = ? AND state = 'open'").bind(iso_now()).bind(&id).execute(&state.pool).await { if res.rows_affected() > 0 { let _ = tokio::fs::remove_file(tmp_upload_path(state, &id)).await; } }
    }
}

// -------------------- F-26 archives --------------------

fn jobs() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    static J: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    J.get_or_init(|| Mutex::new(HashMap::new()))
}
fn cancel_flag(id: &str) -> Arc<AtomicBool> {
    jobs()
        .lock()
        .unwrap()
        .entry(id.to_string())
        .or_insert_with(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

fn archive_view(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({"id": row_str(r,"id"), "dataset_id": row_str(r,"dataset_id"), "action": row_str(r,"action"), "source": serde_json::from_str::<Value>(&row_str(r,"source_json")).unwrap_or_else(|_| json!([])),
        "dest_path": row_str(r,"dest_path"), "state": row_str(r,"state"), "can_cancel": r.try_get::<i64,_>("can_cancel").unwrap_or(0) != 0,
        "format": r.try_get::<String,_>("format").map(|v| if v.is_empty() { row_str(r,"dest_path").rsplit_once('.').map(|(_,e)| e.to_string()).unwrap_or_default() } else { v }).unwrap_or_default(),
        "progress_pct": r.try_get::<f64,_>("progress_pct").unwrap_or(0.0), "total_bytes": r.try_get::<i64,_>("total_bytes").unwrap_or(0).max(0),
        "processed_bytes": r.try_get::<i64,_>("processed_bytes").unwrap_or(0).max(0), "speed_bps": r.try_get::<i64,_>("speed_bps").unwrap_or(0).max(0),
        "started_at": row_opt_str(r,"started_at"), "output_path": row_opt_str(r,"output_path"), "error": row_opt_str(r,"error"),
        "created_at": row_str(r,"created_at"), "completed_at": row_opt_str(r,"completed_at")})
}

async fn get_job(state: &AppState, id: &str, trace: &str) -> ApiResult<sqlx::sqlite::SqliteRow> {
    sqlx::query("SELECT id, dataset_id, action, source_json, dest_path, options_json, state, can_cancel, progress_pct, format, total_bytes, processed_bytes, speed_bps, started_at, output_path, error, created_by, created_at, completed_at FROM archive_jobs WHERE id = ?")
        .bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "压缩任务"))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressReq {
    pub dataset_id: String,
    pub paths: Vec<String>,
    pub dest_path: String,
    pub format: String,
    #[serde(default = "default_level")]
    pub level: u8,
    #[serde(default)]
    pub password: Option<String>,
}
fn default_level() -> u8 {
    6
}

pub async fn compress(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CompressReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if body.paths.is_empty() || body.paths.len() > 500 {
        return Err(ApiError::field(
            trace,
            "paths",
            "paths 必须包含 1–500 个路径",
        ));
    }
    if !matches!(body.format.as_str(), "zip" | "tar.gz" | "7z") {
        return Err(ApiError::field(
            trace,
            "format",
            "format 允许 zip、tar.gz、7z",
        ));
    }
    if !(1..=9).contains(&body.level) {
        return Err(ApiError::field(trace, "level", "压缩级别必须为 1–9"));
    }
    if let Some(p) = &body.password {
        if p.len() < 8 || p.len() > 128 {
            return Err(ApiError::field(
                trace,
                "password",
                "压缩密码长度必须为 8–128",
            ));
        }
        if body.format == "tar.gz" {
            return Err(ApiError::field(
                trace,
                "password",
                "tar.gz 不支持内置密码，请使用 zip 或 7z",
            ));
        }
    }
    let dest_rel = clean_rel(&body.dest_path, trace)?;
    if dest_rel.is_empty() {
        return Err(ApiError::field(
            trace,
            "dest_path",
            "目标压缩包路径不能为空",
        ));
    }
    let (root, readonly, quota) = dataset_root(&state, &body.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "该数据集当前为只读",
        ));
    }
    crate::files::require_dataset_access(&state, &ctx, &body.dataset_id, &dest_rel, true, trace)
        .await?;
    if crate::files::worm_protected(&state, &body.dataset_id, &dest_rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "压缩产物未设置不可变属性，不能输出到 WORM 保护目录",
        ));
    }
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let dest = safe_join(&root, &dest_rel, trace)?;
    if dest.exists() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ARCHIVE-EXISTS",
            "目标文件已存在",
            "请更换目标路径",
        ));
    }
    let parent = dest
        .parent()
        .ok_or_else(|| ApiError::field(trace, "dest_path", "目标路径非法"))?;
    if !parent.is_dir() {
        return Err(ApiError::field(trace, "dest_path", "目标目录不存在"));
    }
    let mut total: u64 = 0;
    for p in &body.paths {
        let rel = clean_rel(p, trace)?;
        if rel.is_empty() {
            return Err(ApiError::field(trace, "paths", "不能压缩数据集根目录本身"));
        }
        crate::files::require_dataset_access(&state, &ctx, &body.dataset_id, &rel, false, trace)
            .await?;
        let full = safe_join(&root, &rel, trace)?;
        if !full.exists() {
            return Err(ApiError::field(
                trace,
                "paths",
                format!("路径不存在：{rel}"),
            ));
        }
        total = total.saturating_add(dir_size(&full).0);
    }
    let existing: i64 = dest.metadata().ok().map(|m| m.len() as i64).unwrap_or(0);
    check_quota(
        &state,
        &body.dataset_id,
        &root,
        quota,
        total.saturating_sub(existing as u64).max(1),
        None,
        trace,
    )
    .await?;
    let id = new_id();
    let now = iso_now();
    let opts = json!({"format": body.format, "level": body.level, "password_provided": body.password.is_some(), "partial_path": format!(".linas-archive-{id}.part")});
    sqlx::query("INSERT INTO archive_jobs (id, dataset_id, action, source_json, dest_path, options_json, state, can_cancel, created_by, created_at, updated_at, format, total_bytes) VALUES (?, ?, 'compress', ?, ?, ?, 'queued', 1, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.dataset_id).bind(json!(body.paths).to_string()).bind(&dest_rel).bind(opts.to_string()).bind(&ctx.user.id).bind(&now).bind(&now).bind(&body.format).bind(total as i64).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.archive.compress.start",
        "archive_job",
        Some(&id),
        json!({"format": body.format, "dest_path": dest_rel, "count": body.paths.len()}),
    )
    .await;
    // 入队失败时把作业标记失败，避免用户看到永久 queued。
    if let Err(error) = crate::task_queue::enqueue_owned(&state, "compress", json!({"id": id, "dataset_id": body.dataset_id, "root": root.to_string_lossy(), "paths": body.paths, "dest_rel": dest_rel, "format": body.format, "level": body.level, "password": body.password}), 0, false, Some(&ctx.user.id)).await {
        let now = iso_now();
        let _ = sqlx::query("UPDATE archive_jobs SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(error.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        return Err(ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-TASK-ENQUEUE", "任务入队失败", error));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(
            json!({"id": id, "dataset_id": body.dataset_id, "dest_path": dest_rel, "format": body.format, "level": body.level, "state": "queued", "can_cancel": true, "password_saved": false}),
        ),
    ))
}

fn dir_size(path: &StdPath) -> (u64, u64) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if meta.file_type().is_symlink() {
        return (0, 0);
    }
    if meta.is_file() {
        return (meta.len(), 1);
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    if meta.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name == ".linas-trash" || name.starts_with(".linas-") {
                    continue;
                }
                let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                if m.is_dir() {
                    stack.push(e.path());
                } else if m.is_file() {
                    bytes = bytes.saturating_add(m.len());
                    files += 1;
                }
            }
        }
    }
    (bytes, files)
}

fn collect_files(
    path: &StdPath,
    base_name: &str,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        out.push((path.to_path_buf(), base_name.to_string()));
        return Ok(());
    }
    for entry in std::fs::read_dir(path)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".linas-trash" || name.starts_with(".linas-") {
            continue;
        }
        let rel = format!("{base_name}/{name}");
        collect_files(&entry.path(), &rel, out)?;
    }
    Ok(())
}

fn copy_with_cancel(
    mut src: std::fs::File,
    dst: &mut impl Write,
    cancel: &Arc<AtomicBool>,
) -> Result<bool, String> {
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let n = src.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(true);
        }
        dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
    }
}

async fn set_job_progress(state: &AppState, id: &str, pct: f64) {
    let _ = sqlx::query("UPDATE archive_jobs SET progress_pct = ?, updated_at = ? WHERE id = ?")
        .bind(pct)
        .bind(iso_now())
        .bind(id)
        .execute(&state.pool)
        .await;
}
async fn job_cancelled(state: &AppState, id: &str) -> bool {
    sqlx::query_scalar::<_, String>("SELECT state FROM archive_jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .as_deref()
        == Some("cancelling")
}

/// 后台 worker（独立进程）执行压缩任务时从队列 payload 还原参数并运行。
pub async fn run_compress_public(
    state: AppState,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let id = payload["id"]
        .as_str()
        .ok_or("compress 缺少 id")?
        .to_string();
    let dataset_id = payload["dataset_id"].as_str().unwrap_or("").to_string();
    let root = PathBuf::from(payload["root"].as_str().ok_or("compress 缺少 root")?);
    let paths: Vec<String> = serde_json::from_value(payload["paths"].clone()).unwrap_or_default();
    let dest_rel = payload["dest_rel"].as_str().unwrap_or("").to_string();
    let format = payload["format"].as_str().unwrap_or("zip").to_string();
    let level = payload["level"].as_u64().unwrap_or(5) as u8;
    let password = payload["password"].as_str().map(str::to_string);
    run_compress(
        state, id, dataset_id, root, paths, dest_rel, format, level, password,
    )
    .await;
    Ok(())
}

/// 后台 worker 执行解压任务。
pub async fn run_extract_public(
    state: AppState,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let id = payload["id"].as_str().ok_or("extract 缺少 id")?.to_string();
    let dataset_id = payload["dataset_id"].as_str().unwrap_or("").to_string();
    let root = PathBuf::from(payload["root"].as_str().ok_or("extract 缺少 root")?);
    let rel = payload["rel"].as_str().unwrap_or("").to_string();
    let dest_rel = payload["dest_rel"].as_str().unwrap_or("").to_string();
    let password = payload["password"].as_str().map(str::to_string);
    let conflict_policy = payload["conflict_policy"]
        .as_str()
        .unwrap_or("rename")
        .to_string();
    run_extract(
        state,
        id,
        dataset_id,
        root,
        rel,
        dest_rel,
        password,
        conflict_policy,
    )
    .await;
    Ok(())
}

fn run_child_cancellable(
    mut cmd: std::process::Command,
    flag: &Arc<AtomicBool>,
) -> Result<bool, String> {
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    loop {
        if flag.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(false);
        }
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => {
                return if status.success() {
                    Ok(true)
                } else {
                    Err(format!("压缩命令失败（退出码 {:?}）", status.code()))
                };
            }
            None => std::thread::sleep(std::time::Duration::from_millis(300)),
        }
    }
}

/// 定时把已处理字节/速度写入 archive_jobs；done 为 Some 时由压缩线程累加精确源字节，其余场景以输出/暂存目录字节估算。
fn spawn_archive_monitor(
    state: AppState,
    id: String,
    total: u64,
    flag: Arc<AtomicBool>,
    watch_path: Option<PathBuf>,
    done: Arc<std::sync::atomic::AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        let mut last_bytes = 0u64;
        let mut last_at = started;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if flag.load(Ordering::Relaxed) || total == 0 {
                break;
            }
            let mut cur = done.load(Ordering::Relaxed);
            if cur == 0 {
                if let Some(p) = &watch_path {
                    cur = if p.is_dir() {
                        dir_size(p).0
                    } else {
                        std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
                    };
                }
            }
            let now = std::time::Instant::now();
            let dt = now.duration_since(last_at).as_secs_f64();
            let speed = if dt > 0.2 && cur >= last_bytes {
                ((cur - last_bytes) as f64 / dt) as u64
            } else {
                0
            };
            if cur > last_bytes && dt > 0.2 {
                last_bytes = cur;
                last_at = now;
            }
            let pct = ((cur as f64 / total as f64) * 100.0).clamp(0.0, 99.0);
            let _ = sqlx::query("UPDATE archive_jobs SET progress_pct = ?, processed_bytes = ?, speed_bps = ? WHERE id = ? AND state IN ('running','cancelling')")
                .bind(pct).bind(cur.min(total) as i64).bind(speed as i64).bind(&id).execute(&state.pool).await;
        }
    })
}

async fn run_compress(
    state: AppState,
    id: String,
    _dataset_id: String,
    root: PathBuf,
    paths: Vec<String>,
    dest_rel: String,
    format: String,
    level: u8,
    password: Option<String>,
) {
    let trace = "archive-compress";
    let flag = cancel_flag(&id);
    let started = iso_now();
    let _ = sqlx::query(
        "UPDATE archive_jobs SET state = 'running', started_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&started)
    .bind(&started)
    .bind(&id)
    .execute(&state.pool)
    .await;
    let dest = root.join(&dest_rel);
    let partial = dest
        .parent()
        .unwrap_or(&root)
        .join(format!(".linas-archive-{id}.part"));
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    let mut collect_err: Option<String> = None;
    for p in &paths {
        let clean = clean_rel(p, trace).unwrap_or_default();
        let full = root.join(&clean);
        if let Err(e) = collect_files(&full, &clean, &mut files) {
            collect_err = Some(e);
            break;
        }
    }
    let total_bytes: u64 = files
        .iter()
        .filter_map(|(p, _)| std::fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    let _ = sqlx::query("UPDATE archive_jobs SET total_bytes = ?, format = ? WHERE id = ?")
        .bind(total_bytes as i64)
        .bind(&format)
        .bind(&id)
        .execute(&state.pool)
        .await;
    let done = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mon_handle = spawn_archive_monitor(
        state.clone(),
        id.clone(),
        total_bytes,
        flag.clone(),
        None,
        done.clone(),
    );
    let root_for_job = root.clone();
    let result: Result<(), String> = if let Some(e) = collect_err {
        Err(e)
    } else {
        let dest_for_job = partial.clone();
        let flag2 = flag.clone();
        let format2 = format.clone();
        let password2 = password.clone();
        let root3 = root_for_job.clone();
        let paths3 = paths.clone();
        let done2 = done.clone();
        let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let tmp = dest_for_job.parent().unwrap_or(&root3).join(format!(
                "{}.tmp",
                dest_for_job
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
            ));
            let _ = std::fs::remove_file(&tmp);
            let r: Result<(), String> = if password2.is_some() || format2 == "7z" {
                let exe = ["/usr/bin/7z", "/usr/bin/7zz", "/usr/local/bin/7z"]
                    .iter()
                    .find(|p| StdPath::new(p).exists())
                    .ok_or_else(|| "系统未安装 7z，无法执行 7z/密码加密压缩".to_string())?;
                let mut cmd = std::process::Command::new(exe);
                cmd.current_dir(&root3)
                    .arg("a")
                    .arg("-y")
                    .arg(format!("-mx={}", level.min(9)))
                    .arg("-mmt=off");
                if format2 == "zip" {
                    cmd.arg("-tzip");
                } else {
                    cmd.arg("-t7z");
                }
                if let Some(pw) = &password2 {
                    cmd.arg(format!("-p{pw}"));
                }
                cmd.arg(&tmp);
                for p in &paths3 {
                    cmd.arg(format!("./{}", clean_rel(p, trace).unwrap_or_default()));
                }
                if !run_child_cancellable(cmd, &flag2)? {
                    return Ok(());
                }
                std::fs::rename(&tmp, &dest_for_job).map_err(|e| e.to_string())?;
                Ok(())
            } else if format2 == "zip" {
                let f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
                let mut zip = zip::ZipWriter::new(f);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .unix_permissions(0o644);
                for (full, rel) in &files {
                    if flag2.load(Ordering::Relaxed) {
                        drop(zip);
                        let _ = std::fs::remove_file(&tmp);
                        return Ok(());
                    }
                    zip.start_file(rel.as_str(), opts)
                        .map_err(|e| e.to_string())?;
                    let mut src = std::fs::File::open(full).map_err(|e| e.to_string())?;
                    let mut buf = vec![0u8; 1024 * 1024];
                    loop {
                        if flag2.load(Ordering::Relaxed) {
                            drop(zip);
                            let _ = std::fs::remove_file(&tmp);
                            return Ok(());
                        }
                        let n = src.read(&mut buf).map_err(|e| e.to_string())?;
                        if n == 0 {
                            break;
                        }
                        zip.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                        done2.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                let f = zip.finish().map_err(|e| e.to_string())?;
                drop(f);
                std::fs::rename(&tmp, &dest_for_job).map_err(|e| e.to_string())?;
                Ok(())
            } else {
                let mut cmd = std::process::Command::new("tar");
                cmd.current_dir(&root3).arg("-czf").arg(&tmp).arg("--");
                for p in &paths3 {
                    cmd.arg(format!("./{}", clean_rel(p, trace).unwrap_or_default()));
                }
                if !run_child_cancellable(cmd, &flag2)? {
                    return Ok(());
                }
                std::fs::rename(&tmp, &dest_for_job).map_err(|e| e.to_string())?;
                Ok(())
            };
            if flag2.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&tmp);
                return Ok(());
            }
            r
        })
        .await;
        let mut r: Result<(), String> = match res {
            Ok(inner) => inner,
            Err(_) => Err("压缩工作线程异常终止".into()),
        };
        if r.is_ok() && !flag.load(Ordering::Relaxed) && !job_cancelled(&state, &id).await {
            let partial_mv = partial.clone();
            let dest_mv = dest.clone();
            let mv = tokio::task::spawn_blocking(move || {
                crate::files::rename_noreplace(&partial_mv, &dest_mv)
            })
            .await;
            match mv {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    r = Err(if e.raw_os_error() == Some(libc::EEXIST) {
                        "目标位置在压缩期间出现了同名文件，已保留目标文件不覆盖".to_string()
                    } else {
                        format!("移动压缩结果失败: {e}")
                    });
                }
                Err(_) => {
                    r = Err("写入压缩结果线程异常".to_string());
                }
            }
        }
        r
    };
    mon_handle.abort();
    let now = iso_now();
    let cancelled = job_cancelled(&state, &id).await || flag.load(Ordering::Relaxed);
    let _ = tokio::fs::remove_file(&partial).await;
    let _ = tokio::fs::remove_file(partial.parent().unwrap_or(&root).join(format!(
        "{}.tmp",
        partial.file_name().unwrap_or_default().to_string_lossy()
    )))
    .await;
    match result {
        Ok(()) if cancelled => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'cancelled', completed_at = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Ok(()) => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'completed', progress_pct = 100, processed_bytes = total_bytes, speed_bps = 0, output_path = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(&dest_rel).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Err(e) => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'failed', speed_bps = 0, error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(e.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
    }
    jobs().lock().unwrap().remove(&id);
}

pub async fn list_archives(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    let rows = if privileged {
        sqlx::query("SELECT id, dataset_id, action, source_json, dest_path, state, can_cancel, progress_pct, format, total_bytes, processed_bytes, speed_bps, started_at, output_path, error, created_at, completed_at FROM archive_jobs ORDER BY created_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    } else {
        sqlx::query("SELECT id, dataset_id, action, source_json, dest_path, state, can_cancel, progress_pct, format, total_bytes, processed_bytes, speed_bps, started_at, output_path, error, created_at, completed_at FROM archive_jobs WHERE created_by = ? ORDER BY created_at DESC LIMIT 100").bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?
    };
    Ok(Json(
        json!({"items": rows.iter().map(archive_view).collect::<Vec<_>>()}),
    ))
}

fn require_job_owner(
    row: &sqlx::sqlite::SqliteRow,
    ctx: &crate::auth::AuthContext,
    trace: &str,
) -> ApiResult<()> {
    let owner = row_str(row, "created_by");
    if owner != ctx.user.id
        && !matches!(
            ctx.effective_role,
            crate::auth::Role::Owner | crate::auth::Role::Admin
        )
    {
        return Err(nf(trace, "压缩任务"));
    }
    Ok(())
}

pub async fn get_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = get_job(&state, &id, trace).await?;
    require_job_owner(&row, &ctx, trace)?;
    Ok(Json(archive_view(&row)))
}

pub async fn cancel_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let row = get_job(&state, &id, trace).await?;
    require_job_owner(&row, &ctx, trace)?;
    if row.try_get::<i64, _>("can_cancel").unwrap_or(0) == 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ARCHIVE-NOT-CANCELLABLE",
            "该任务不可取消",
            "任务已进入不可取消阶段",
        ));
    }
    let st = row_str(&row, "state");
    if !matches!(st.as_str(), "queued" | "running") {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ARCHIVE-STATE",
            "任务当前状态不可取消",
            format!("当前状态：{st}"),
        ));
    }
    if st == "queued" {
        // 归档任务现在由 durable_tasks + 独立 worker 执行：先撤销对应队列任务，
        // 避免 worker 已领取却被业务层标成已取消的竞态。
        let _ = sqlx::query("UPDATE durable_tasks SET state = 'cancelled', finished_at = ?, updated_at = ? WHERE kind IN ('compress','extract') AND state = 'queued' AND json_extract(payload_json, '$.id') = ?")
            .bind(iso_now()).bind(iso_now()).bind(&id).execute(&state.pool).await;
        let done = sqlx::query("UPDATE archive_jobs SET state = 'cancelled', completed_at = ?, updated_at = ? WHERE id = ? AND state = 'queued'").bind(iso_now()).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
        if done.rows_affected() == 0 {
            sqlx::query("UPDATE archive_jobs SET state = 'cancelling', updated_at = ? WHERE id = ? AND state = 'running'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
            if let Some(flag) = jobs().lock().unwrap().get(&id).cloned() {
                flag.store(true, Ordering::Relaxed);
            }
        }
    } else {
        sqlx::query("UPDATE archive_jobs SET state = 'cancelling', updated_at = ? WHERE id = ? AND state = 'running'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
        if let Some(flag) = jobs().lock().unwrap().get(&id).cloned() {
            flag.store(true, Ordering::Relaxed);
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.archive.cancel",
        "archive_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id": id, "state": "cancelled"})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveEstimateReq {
    pub dataset_id: String,
    pub paths: Vec<String>,
}
/// 估算压缩源总大小与文件数；不伪造压缩比，返回未压缩总量供前端提示"输出不超过源大小"。
pub async fn estimate_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ArchiveEstimateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if body.paths.is_empty() || body.paths.len() > 500 {
        return Err(ApiError::field(
            trace,
            "paths",
            "paths 必须包含 1–500 个路径",
        ));
    }
    let (root, _readonly, _quota) = dataset_root(&state, &body.dataset_id, trace).await?;
    let mut total: u64 = 0;
    let mut files: u64 = 0;
    let mut missing: Vec<String> = Vec::new();
    for p in &body.paths {
        let rel = clean_rel(p, trace)?;
        if rel.is_empty() {
            return Err(ApiError::field(trace, "paths", "不能压缩数据集根目录本身"));
        }
        crate::files::require_dataset_access(&state, &ctx, &body.dataset_id, &rel, false, trace)
            .await?;
        let full = safe_join(&root, &rel, trace)?;
        if !full.exists() {
            missing.push(rel);
            continue;
        }
        let (b, n) = dir_size(&full);
        total = total.saturating_add(b);
        files = files.saturating_add(n);
    }
    Ok(Json(
        json!({"total_bytes": total, "file_count": files, "missing": missing, "estimate_max_bytes": total}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivePreviewReq {
    pub dataset_id: String,
    pub path: String,
    #[serde(default)]
    pub password: Option<String>,
}
fn timed_command(program: &str, args: &[String], secs: u64) -> std::process::Command {
    if StdPath::new("/usr/bin/timeout").exists() {
        let mut cmd = std::process::Command::new("/usr/bin/timeout");
        cmd.args(["-s", "KILL"])
            .arg(secs.to_string())
            .arg(program)
            .args(args);
        cmd
    } else {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        cmd
    }
}

fn is_unsafe_entry(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\0') {
        return true;
    }
    if name.contains('\\') {
        return true;
    }
    name.split('/').any(|p| p == ".." || p == ".")
        || name
            .split_once(':')
            .is_some_and(|(drive, _)| drive.len() == 1)
}

pub async fn preview_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ArchivePreviewReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rel = clean_rel(&body.path, trace)?;
    if rel.is_empty() {
        return Err(ApiError::field(trace, "path", "请指定压缩包路径"));
    }
    if let Some(p) = &body.password {
        if p.len() < 8 || p.len() > 128 {
            return Err(ApiError::field(trace, "password", "密码长度必须为 8–128"));
        }
    }
    crate::files::require_dataset_access(&state, &ctx, &body.dataset_id, &rel, false, trace)
        .await?;
    let (root, _, _) = dataset_root(&state, &body.dataset_id, trace).await?;
    let full = safe_join(&root, &rel, trace)?;
    if !full.is_file() {
        return Err(nf(trace, "压缩包"));
    }
    let meta = std::fs::metadata(&full).map_err(|_| nf(trace, "压缩包"))?;
    if meta.len() > 2 * 1024 * 1024 * 1024 {
        return Err(ApiError::new(
            trace,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-ARCHIVE-TOO-LARGE",
            "压缩包过大",
            "单个压缩包最大 2 GiB",
        ));
    }
    let lower = rel.to_lowercase();
    let password = body.password.clone();
    let entries_res = tokio::task::spawn_blocking(move || -> Result<(Vec<Value>, usize, u64, usize), String> {
        let mut entries = Vec::new(); let mut total = 0usize; let mut expanded: u64 = 0; let mut unsafe_total = 0usize;
        const MAX_ENTRIES: usize = 1_000_000;
        if lower.ends_with(".zip") && password.is_none() {
            let file = std::fs::File::open(&full).map_err(|e| e.to_string())?;
            let mut zip = zip::ZipArchive::new(file).map_err(|e| format!("不是有效的 ZIP 文件: {e}"))?;
            total = zip.len();
            if total > MAX_ENTRIES { return Err("压缩包成员超过 100 万，拒绝预览与解压".into()); }
            for i in 0..total {
                let e = zip.by_index(i).map_err(|e| {
                    if e.to_string().to_ascii_lowercase().contains("password") || e.to_string().contains("加密") { "压缩包已加密，请提供密码".to_string() } else { e.to_string() }
                })?;
                let name = e.name().to_string();
                let is_dir = e.is_dir();
                let mode = e.unix_mode().unwrap_or(0);
                let is_symlink = (mode & 0o170000) == 0o120000;
                let unsafe_entry = is_unsafe_entry(&name) || is_symlink;
                if unsafe_entry { unsafe_total += 1; }
                if !is_dir && !is_symlink { expanded = expanded.saturating_add(e.size()); }
                if entries.len() < 1000 { entries.push(json!({"name": name, "size": e.size(), "compressed_size": e.compressed_size(), "is_dir": is_dir, "is_symlink": is_symlink, "unsafe": unsafe_entry})); }
            }
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            let out = timed_command("tar", &["-tzvf".to_string(), "--numeric-owner".to_string(), full.to_string_lossy().to_string()], 60).output().map_err(|e| e.to_string())?;
            if !out.status.success() { return Err(format!("无法读取 tar.gz：{}", String::from_utf8_lossy(&out.stderr).chars().take(200).collect::<String>())); }
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                total += 1; if total > MAX_ENTRIES { return Err("压缩包成员超过 100 万，拒绝预览与解压".into()); }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 8 { continue; }
                let mode = cols[0]; let size: u64 = cols[4].parse().unwrap_or(0);
                let name = cols[7..].join(" ");
                let is_dir = mode.starts_with('d') || name.ends_with('/');
                let is_symlink = mode.starts_with('l') || mode.starts_with('h');
                let unsafe_entry = is_unsafe_entry(&name) || is_symlink;
                if unsafe_entry { unsafe_total += 1; }
                if !is_dir && !is_symlink { expanded = expanded.saturating_add(size); }
                if entries.len() < 1000 { entries.push(json!({"name": name, "size": size, "compressed_size": null, "is_dir": is_dir, "is_symlink": is_symlink, "unsafe": unsafe_entry})); }
            }
        } else {
            let exe = ["/usr/bin/7z", "/usr/bin/7zz", "/usr/local/bin/7z"].iter().find(|p| StdPath::new(p).exists()).ok_or_else(|| "系统未安装 7z，无法预览 7z/加密压缩包".to_string())?;
            let mut cmd = std::process::Command::new(exe);
            cmd.stdin(std::process::Stdio::null());
            cmd.args(["l", "-slt"]); if let Some(pw) = &password { cmd.arg(format!("-p{pw}")); } cmd.arg(&full);
            let out = cmd.output().map_err(|e| e.to_string())?;
            if !out.status.success() { return Err(format!("读取 7z 失败：{}", String::from_utf8_lossy(&out.stderr).chars().take(200).collect::<String>())); }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut cur: Option<(String,u64,bool)> = None;
            let mut flush = |cur: Option<(String,u64,bool)>, entries: &mut Vec<Value>, total: &mut usize, expanded: &mut u64, unsafe_total: &mut usize| -> Result<(), String> {
                if let Some((n,s,d)) = cur {
                    *total += 1; if *total > MAX_ENTRIES { return Err("压缩包成员超过 100 万，拒绝预览与解压".into()); }
                    let sym = false; let unsafe_entry = is_unsafe_entry(&n) || sym;
                    if unsafe_entry { *unsafe_total += 1; }
                    if !d && !sym { *expanded = (*expanded).saturating_add(s); }
                    if entries.len() < 1000 { entries.push(json!({"name": n, "size": s, "compressed_size": null, "is_dir": d, "is_symlink": sym, "unsafe": unsafe_entry})); }
                }
                Ok(())
            };
            for line in text.lines().chain(std::iter::once("")) {
                if let Some(path) = line.strip_prefix("Path = ") { flush(cur.take(), &mut entries, &mut total, &mut expanded, &mut unsafe_total)?; cur = Some((path.to_string(), 0, false)); }
                else if let Some(size) = line.strip_prefix("Size = ") { if let Some((_, s, _)) = cur.as_mut() { *s = size.parse().unwrap_or(0); } }
                else if let Some(attrs) = line.strip_prefix("Attributes = ") { if let Some((_,_,d)) = cur.as_mut() { *d = attrs.contains('D') || attrs.starts_with('D'); } }
            }
        }
        if expanded > 2 * 1024 * 1024 * 1024 * 1024 { return Err("压缩包解压后超过 2 TiB，拒绝操作".into()); }
        Ok((entries, total, expanded, unsafe_total))
    }).await.map_err(|_| internal(trace))?;
    let (entries, total, expanded, unsafe_total) = entries_res.map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-ARCHIVE-INVALID",
            "无法预览压缩包",
            e,
        )
    })?;
    Ok(Json(
        json!({"dataset_id": body.dataset_id, "path": rel, "entry_count": total, "entries": entries, "truncated": total > 1000, "expanded_bytes": expanded, "unsafe_entries": unsafe_total, "password_used": body.password.is_some()}),
    ))
}

fn default_true() -> bool {
    true
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractReq {
    pub dataset_id: String,
    pub path: String,
    #[serde(default)]
    pub dest_path: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub conflict_policy: Option<String>,
    #[serde(default = "default_true")]
    pub create_subfolder: bool,
}
pub async fn extract_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ExtractReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rel = clean_rel(&body.path, trace)?;
    if rel.is_empty() {
        return Err(ApiError::field(trace, "path", "请指定压缩包路径"));
    }
    if let Some(p) = &body.password {
        if p.len() < 8 || p.len() > 128 {
            return Err(ApiError::field(trace, "password", "密码长度必须为 8–128"));
        }
    }
    let conflict_policy = match body.conflict_policy.as_deref() {
        Some(p) if matches!(p, "skip" | "overwrite" | "rename") => p.to_string(),
        Some(_) => {
            return Err(ApiError::field(
                trace,
                "conflict_policy",
                "conflict_policy 允许 skip、overwrite、rename",
            ));
        }
        None => {
            if body.overwrite {
                "overwrite".to_string()
            } else {
                "rename".to_string()
            }
        }
    };
    let dest_rel = body
        .dest_path
        .as_deref()
        .map(|p| clean_rel(p, trace))
        .transpose()?
        .unwrap_or_default();
    let base_name = rel.rsplit('/').next().unwrap_or(&rel);
    let stem = if base_name.to_ascii_lowercase().ends_with(".tar.gz") {
        base_name[..base_name.len() - 7].to_string()
    } else if let Some(pos) = base_name.rfind('.') {
        base_name[..pos].to_string()
    } else {
        base_name.to_string()
    };
    let stem = stem.trim_matches('.').trim();
    let sub = if stem.is_empty() {
        "archive".to_string()
    } else {
        stem.chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                {
                    '_'
                } else {
                    c
                }
            })
            .collect::<String>()
    };
    let (root, readonly, quota) = dataset_root(&state, &body.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "该数据集当前为只读",
        ));
    }
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "该数据集当前为只读",
        ));
    }
    let full = safe_join(&root, &rel, trace)?;
    crate::files::require_dataset_access(&state, &ctx, &body.dataset_id, &rel, false, trace)
        .await?;
    if !full.is_file() {
        return Err(nf(trace, "压缩包"));
    }
    let dest = if dest_rel.is_empty() {
        root.clone()
    } else {
        safe_join(&root, &dest_rel, trace)?
    };
    if !dest.is_dir() {
        return Err(ApiError::field(trace, "dest_path", "解压目标目录不存在"));
    }
    let preview = preview_archive(
        State(state.clone()),
        Extension(req.clone()),
        ctx.clone(),
        NasJson(ArchivePreviewReq {
            dataset_id: body.dataset_id.clone(),
            path: rel.clone(),
            password: body.password.clone(),
        }),
    )
    .await?
    .0;
    if preview["unsafe_entries"].as_u64().unwrap_or(0) > 0 {
        crate::nas_common::audit_action(
            &state,
            &headers,
            &ctx,
            "ARCHIVE_TRAVERSAL",
            "archive",
            Some(&rel),
            json!({"dataset_id": body.dataset_id, "dest_path": dest_rel}),
        )
        .await;
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-ARCHIVE-TRAVERSAL",
            "压缩包含路径穿越或符号链接",
            "整包已拒绝解压，并已记录安全审计",
        ));
    }
    if preview["entry_count"].as_u64().unwrap_or(0) > 1_000_000 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-ARCHIVE-TOO-MANY",
            "压缩包成员过多",
            "上限 100 万成员",
        ));
    }
    let expanded = preview["expanded_bytes"].as_u64().unwrap_or(0);
    let (final_dest_rel, final_sub) = if body.create_subfolder {
        (
            if dest_rel.is_empty() {
                sub.clone()
            } else {
                format!("{dest_rel}/{sub}")
            },
            Some(sub.clone()),
        )
    } else {
        (dest_rel.clone(), None)
    };
    crate::files::require_dataset_access(
        &state,
        &ctx,
        &body.dataset_id,
        &final_dest_rel,
        true,
        trace,
    )
    .await?;
    if crate::files::worm_protected(&state, &body.dataset_id, &final_dest_rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "解压产物未设置不可变属性，不能解压到 WORM 保护目录",
        ));
    }
    let final_dest = if final_dest_rel.is_empty() {
        root.clone()
    } else {
        safe_join(&root, &final_dest_rel, trace)?
    };
    if final_dest.exists() && !final_dest.is_dir() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-ARCHIVE-EXISTS",
            "解压目标已存在同名文件",
            "请更换目标目录或关闭同名子文件夹",
        ));
    }
    check_quota(
        &state,
        &body.dataset_id,
        &root,
        quota,
        expanded.max(1),
        None,
        trace,
    )
    .await?;
    if !final_dest.exists() {
        std::fs::create_dir_all(&final_dest).map_err(|_| internal(trace))?;
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO archive_jobs (id, dataset_id, action, source_json, dest_path, options_json, state, can_cancel, created_by, created_at, updated_at) VALUES (?, ?, 'extract', ?, ?, ?, 'queued', 1, ?, ?, ?)")
        .bind(&id).bind(&body.dataset_id).bind(json!(rel).to_string()).bind(&dest_rel).bind(json!({"password_provided": body.password.is_some(), "overwrite": body.overwrite}).to_string()).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "files.archive.extract.start", "archive_job", Some(&id), json!({"dataset_id": body.dataset_id, "path": rel, "dest_path": final_dest_rel, "conflict_policy": conflict_policy})).await;
    let options_json = json!({"password_provided": body.password.is_some(), "conflict_policy": conflict_policy, "create_subfolder": final_sub}).to_string();
    let _ = sqlx::query("UPDATE archive_jobs SET dest_path = ?, options_json = ? WHERE id = ?")
        .bind(&final_dest_rel)
        .bind(&options_json)
        .bind(&id)
        .execute(&state.pool)
        .await;
    let _ = sqlx::query("UPDATE archive_jobs SET total_bytes = ?, format = ? WHERE id = ?")
        .bind(expanded.min(i64::MAX as u64) as i64)
        .bind(
            rel.rsplit_once('.')
                .map(|(_, e)| e.to_string())
                .unwrap_or_default(),
        )
        .bind(&id)
        .execute(&state.pool)
        .await;
    if let Err(error) = crate::task_queue::enqueue_owned(&state, "extract", json!({"id": id, "dataset_id": body.dataset_id, "root": root.to_string_lossy(), "rel": rel, "dest_rel": final_dest_rel, "password": body.password, "conflict_policy": conflict_policy}), 0, false, Some(&ctx.user.id)).await {
        let now = iso_now();
        let _ = sqlx::query("UPDATE archive_jobs SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(error.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        return Err(ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-TASK-ENQUEUE", "任务入队失败", error));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(
            json!({"id": id, "action": "extract", "state": "queued", "can_cancel": true, "dataset_id": body.dataset_id, "path": rel, "dest_path": final_dest_rel, "subfolder": final_sub, "conflict_policy": conflict_policy}),
        ),
    ))
}

async fn run_extract(
    state: AppState,
    id: String,
    dataset_id: String,
    root: PathBuf,
    rel: String,
    dest_rel: String,
    password: Option<String>,
    conflict_policy: String,
) {
    let trace = "archive-extract";
    let flag = cancel_flag(&id);
    let started = iso_now();
    let _ = sqlx::query(
        "UPDATE archive_jobs SET state = 'running', started_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&started)
    .bind(&started)
    .bind(&id)
    .execute(&state.pool)
    .await;
    let archive = root.join(&rel);
    let dest = if dest_rel.is_empty() {
        root.clone()
    } else {
        root.join(&dest_rel)
    };
    let staging = dest.join(format!(".linas-extract-{id}"));
    let total_expanded: u64 =
        sqlx::query_scalar::<_, i64>("SELECT total_bytes FROM archive_jobs WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
            .max(0) as u64;
    let mon = spawn_archive_monitor(
        state.clone(),
        id.clone(),
        total_expanded,
        flag.clone(),
        Some(staging.clone()),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
    );
    let res: Result<(), (StatusCode, &'static str, String)> = async {
        tokio::fs::create_dir_all(&staging).await.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-ARCHIVE-STAGING",
                e.to_string(),
            )
        })?;
        let lower = rel.to_lowercase();
        let archive2 = archive.clone();
        let staging2 = staging.clone();
        let flag2 = flag.clone();
        let password2 = password.clone();
        let out = tokio::task::spawn_blocking(
            move || -> Result<(), (StatusCode, &'static str, String)> {
                if lower.ends_with(".zip") && password2.is_none() {
                    let file = std::fs::File::open(&archive2).map_err(|e| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-ARCHIVE-READ",
                            e.to_string(),
                        )
                    })?;
                    let mut zip = zip::ZipArchive::new(file).map_err(|e| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-ARCHIVE-CORRUPT",
                            e.to_string(),
                        )
                    })?;
                    for i in 0..zip.len() {
                        if flag2.load(Ordering::Relaxed) {
                            return Ok(());
                        }
                        let mut e = zip.by_index(i).map_err(|e| {
                            (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "LINAS-ARCHIVE-CORRUPT",
                                e.to_string(),
                            )
                        })?;
                        let name = e.name().to_string();
                        let mode = e.unix_mode().unwrap_or(0);
                        if is_unsafe_entry(&name) || (mode & 0o170000) == 0o120000 {
                            return Err((
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "LINAS-ARCHIVE-TRAVERSAL",
                                format!("危险条目：{name}"),
                            ));
                        }
                        let target = staging2.join(&name);
                        if e.is_dir() {
                            std::fs::create_dir_all(&target).map_err(|e| {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "LINAS-ARCHIVE-IO",
                                    e.to_string(),
                                )
                            })?;
                        } else {
                            if let Some(p) = target.parent() {
                                std::fs::create_dir_all(p).map_err(|e| {
                                    (
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "LINAS-ARCHIVE-IO",
                                        e.to_string(),
                                    )
                                })?;
                            }
                            let mut f = std::fs::File::create(&target).map_err(|e| {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "LINAS-ARCHIVE-IO",
                                    e.to_string(),
                                )
                            })?;
                            std::io::copy(&mut e, &mut f).map_err(|e| {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "LINAS-ARCHIVE-IO",
                                    e.to_string(),
                                )
                            })?;
                        }
                    }
                    Ok(())
                } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
                    let mut cmd = std::process::Command::new("tar");
                    cmd.args([
                        "-xzf",
                        &archive2.to_string_lossy(),
                        "-C",
                        &staging2.to_string_lossy(),
                        "--no-same-owner",
                        "--no-same-permissions",
                    ]);
                    let mut child = cmd.spawn().map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-ARCHIVE-EXTRACT",
                            e.to_string(),
                        )
                    })?;
                    loop {
                        if flag2.load(Ordering::Relaxed) {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Ok(());
                        }
                        match child.try_wait().map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "LINAS-ARCHIVE-EXTRACT",
                                e.to_string(),
                            )
                        })? {
                            Some(s) if s.success() => break,
                            Some(s) => {
                                return Err((
                                    StatusCode::UNPROCESSABLE_ENTITY,
                                    "LINAS-ARCHIVE-CORRUPT",
                                    format!("tar 解压失败（退出码 {:?}）", s.code()),
                                ));
                            }
                            None => std::thread::sleep(std::time::Duration::from_millis(300)),
                        }
                    }
                    Ok(())
                } else {
                    let exe = ["/usr/bin/7z", "/usr/bin/7zz", "/usr/local/bin/7z"]
                        .iter()
                        .find(|p| StdPath::new(p).exists())
                        .ok_or((
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-ARCHIVE-7Z-MISSING",
                            "系统未安装 7z".to_string(),
                        ))?;
                    let mut cmd = std::process::Command::new(exe);
                    cmd.stdin(std::process::Stdio::null());
                    cmd.arg("x")
                        .arg("-y")
                        .arg(format!("-o{}", staging2.to_string_lossy()));
                    if let Some(pw) = &password2 {
                        cmd.arg(format!("-p{pw}"));
                    }
                    cmd.arg(&archive2);
                    let mut child = cmd.spawn().map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-ARCHIVE-EXTRACT",
                            e.to_string(),
                        )
                    })?;
                    loop {
                        if flag2.load(Ordering::Relaxed) {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Ok(());
                        }
                        match child.try_wait().map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "LINAS-ARCHIVE-EXTRACT",
                                e.to_string(),
                            )
                        })? {
                            Some(s) if s.success() => break,
                            Some(s) => {
                                return Err((
                                    StatusCode::UNPROCESSABLE_ENTITY,
                                    "LINAS-ARCHIVE-CORRUPT",
                                    format!("7z 解压失败（退出码 {:?}）", s.code()),
                                ));
                            }
                            None => std::thread::sleep(std::time::Duration::from_millis(300)),
                        }
                    }
                    Ok(())
                }
            },
        )
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-ARCHIVE-WORKER",
                "解压线程异常终止".to_string(),
            )
        })?;
        out?;
        if flag.load(Ordering::Relaxed) {
            return Ok(());
        }
        // 先确认暂存目录中没有符号链接，再按冲突策略合并到目标目录。
        let mut scan = vec![staging.clone()];
        while let Some(dir) = scan.pop() {
            let mut rd = tokio::fs::read_dir(&dir).await.map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-ARCHIVE-MOVE",
                    e.to_string(),
                )
            })?;
            while let Some(ent) = rd.next_entry().await.map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-ARCHIVE-MOVE",
                    e.to_string(),
                )
            })? {
                let md = tokio::fs::symlink_metadata(ent.path()).await.map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "LINAS-ARCHIVE-MOVE",
                        e.to_string(),
                    )
                })?;
                if md.file_type().is_symlink()
                    || (md.is_file() && std::os::unix::fs::MetadataExt::nlink(&md) > 1)
                {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "LINAS-ARCHIVE-TRAVERSAL",
                        format!(
                            "危险符号链接或硬链接条目：{}",
                            ent.file_name().to_string_lossy()
                        ),
                    ));
                }
                if md.is_dir() {
                    scan.push(ent.path());
                }
            }
        }
        async fn unique_archive_target(path: &std::path::Path) -> PathBuf {
            let parent = path.parent().unwrap_or_else(|| StdPath::new("."));
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let (stem, ext) = if let Some(pos) = name.rfind('.') {
                if pos > 0 {
                    (name[..pos].to_string(), name[pos..].to_string())
                } else {
                    (name.clone(), String::new())
                }
            } else {
                (name.clone(), String::new())
            };
            for n in 1..=999u32 {
                let cand = parent.join(format!("{stem} ({n}){ext}"));
                if !cand.exists() {
                    return cand;
                }
            }
            let suffix: String = uuid::Uuid::new_v4()
                .simple()
                .to_string()
                .chars()
                .take(6)
                .collect();
            parent.join(format!("{stem} ({suffix}){ext}"))
        }
        // 递归合并：目录冲突时进入合并，文件按 skip/overwrite/rename 处理，避免覆盖时误删目录内无关内容。
        let mut stack: Vec<(PathBuf, PathBuf)> = vec![(staging.clone(), dest.clone())];
        while let Some((src_dir, dst_dir)) = stack.pop() {
            let mut rd = tokio::fs::read_dir(&src_dir).await.map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-ARCHIVE-MOVE",
                    e.to_string(),
                )
            })?;
            while let Some(ent) = rd.next_entry().await.map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-ARCHIVE-MOVE",
                    e.to_string(),
                )
            })? {
                if flag.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let src = ent.path();
                let name = ent.file_name();
                let candidate = dst_dir.join(&name);
                let candidate_rel = candidate
                    .strip_prefix(&root)
                    .map_err(|_| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-ARCHIVE-TRAVERSAL",
                            "解压目标超出数据集根目录".to_string(),
                        )
                    })?
                    .to_string_lossy()
                    .to_string();
                let mut target =
                    safe_join(&root, &candidate_rel, "archive-merge").map_err(|_| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-ARCHIVE-TRAVERSAL",
                            format!("解压目标路径包含符号链接或越界：{candidate_rel}"),
                        )
                    })?;
                let src_is_dir = ent
                    .file_type()
                    .await
                    .map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-ARCHIVE-MOVE",
                            e.to_string(),
                        )
                    })?
                    .is_dir();
                if target.exists() {
                    if target.is_dir() && src_is_dir {
                        stack.push((src, target));
                        continue;
                    }
                    match conflict_policy.as_str() {
                        "skip" => {
                            continue;
                        }
                        "rename" => {
                            target = unique_archive_target(&target).await;
                        }
                        "overwrite" => {
                            if target.is_dir() {
                                tokio::fs::remove_dir_all(&target).await.map_err(|e| {
                                    (
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "LINAS-ARCHIVE-MOVE",
                                        e.to_string(),
                                    )
                                })?;
                            } else if !src_is_dir { /* 同文件系统 rename 原子替换 */
                            } else {
                                tokio::fs::remove_file(&target).await.map_err(|e| {
                                    (
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "LINAS-ARCHIVE-MOVE",
                                        e.to_string(),
                                    )
                                })?;
                            }
                        }
                        _ => {
                            continue;
                        }
                    }
                }
                if src_is_dir {
                    tokio::fs::create_dir_all(&target).await.map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-ARCHIVE-MOVE",
                            e.to_string(),
                        )
                    })?;
                    stack.push((src, target));
                } else {
                    if let Some(p) = target.parent() {
                        tokio::fs::create_dir_all(p).await.map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "LINAS-ARCHIVE-MOVE",
                                e.to_string(),
                            )
                        })?;
                    }
                    tokio::fs::rename(&src, &target).await.map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "LINAS-ARCHIVE-MOVE",
                            e.to_string(),
                        )
                    })?;
                }
            }
        }
        Ok(())
    }
    .await;
    mon.abort();
    let _ = tokio::fs::remove_dir_all(&staging).await;
    let now = iso_now();
    match res {
        Ok(()) if flag.load(Ordering::Relaxed) || job_cancelled(&state, &id).await => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'cancelled', completed_at = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Ok(()) => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'completed', progress_pct = 100, processed_bytes = total_bytes, speed_bps = 0, output_path = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(&dest_rel).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Err((_, code, msg)) if code == "LINAS-ARCHIVE-TRAVERSAL" => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(msg.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
            if let Err(error) = crate::audit::record(
                &state.pool,
                &state.audit_lock,
                crate::audit::AuditEntry {
                    actor_type: "system",
                    actor_id: None,
                    source_ip: None,
                    user_agent: None,
                    action: "archive_traversal",
                    resource_type: "archive",
                    resource_id: Some(&rel),
                    outcome: "denied",
                    reason: Some("路径穿越或符号链接条目"),
                    metadata: json!({"dataset_id": dataset_id, "job_id": id}),
                },
            )
            .await
            {
                tracing::error!(%error, "写入压缩包路径穿越审计失败");
            }
        }
        Err((_, _, msg)) => {
            let _ = sqlx::query("UPDATE archive_jobs SET state = 'failed', error = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(msg.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
    }
    jobs().lock().unwrap().remove(&id);
}
