//! App-scoped media libraries and index. No table here is shared with linasd or
//! with the other app processes: cinema only indexes video, photos only image,
//! and music only audio into its own SQLite database.

use std::{collections::{HashMap, HashSet}, io::Read, path::{Path, PathBuf}};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    crypto::{hash_password, random_token},
    error::{ApiError, ApiResult},
    nas_common::{NasJson, clean_relative, iso_now, new_id, row_opt_str, row_str, valid_name},
    request_id::RequestId,
};

use super::{AppKind, AppState, priv_exec, priv_write_file};
use super::auth::{AuthContext, AppRole, require_cap};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }

fn media_kind(ext: &str) -> Option<(&'static str, &'static str)> {
    match ext.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => Some(("photo", "image/jpeg")),
        "png" => Some(("photo", "image/png")),
        "webp" => Some(("photo", "image/webp")),
        "gif" => Some(("photo", "image/gif")),
        "bmp" | "tif" | "tiff" => Some(("photo", "image/bmp")),
        "heic" | "heif" => Some(("photo", "image/heic")),
        "mp4" | "m4v" => Some(("video", "video/mp4")),
        "mkv" => Some(("video", "video/x-matroska")),
        "webm" => Some(("video", "video/webm")),
        "avi" => Some(("video", "video/x-msvideo")),
        "mov" => Some(("video", "video/quicktime")),
        "ts" => Some(("video", "video/mp2t")),
        "mp3" => Some(("audio", "audio/mpeg")),
        "flac" => Some(("audio", "audio/flac")),
        "wav" => Some(("audio", "audio/wav")),
        "aac" => Some(("audio", "audio/aac")),
        "ogg" | "oga" => Some(("audio", "audio/ogg")),
        "m4a" => Some(("audio", "audio/mp4")),
        _ => None,
    }
}

fn default_true() -> bool { true }
fn default_port() -> u16 { 8200 }

fn bad_cmd_error(trace: &str, what: &str, out: &super::CmdOutput) -> ApiError {
    let detail = if out.stderr.trim().is_empty() { format!("{what}失败（退出码 {:?}）", out.status) } else { format!("{what}失败：{}", out.stderr.trim().chars().take(300).collect::<String>()) };
    ApiError::new(trace, StatusCode::BAD_GATEWAY, "LINAS-APP-DEP-002", "系统命令执行失败", detail)
}

fn host_pool<'a>(state: &'a AppState, trace: &str) -> ApiResult<&'a sqlx::SqlitePool> {
    state.host_pool.as_ref().ok_or_else(|| {
        tracing::error!(app = state.config.kind.key(), "host storage database unavailable");
        ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-APP-DEP-002", "宿主存储数据库不可用", "无法读取存储数据集，请确认 linasd 已初始化存储池").with_extra("dependency", "host-db")
    })
}

pub async fn list_host_datasets(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let pool = host_pool(&state, trace)?;
    let rows = sqlx::query("SELECT id, pool_id, name, mount_path, quota_bytes, readonly FROM storage_datasets ORDER BY created_at ASC")
        .fetch_all(pool).await.map_err(|error| { tracing::error!(error = %error, "query host storage datasets failed"); internal(trace) })?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r, "id"), "pool_id": row_str(&r, "pool_id"), "name": row_str(&r, "name"),
        "mount_path": row_str(&r, "mount_path"), "quota_bytes": r.try_get::<Option<i64>,_>("quota_bytes").ok().flatten(),
        "readonly": r.try_get::<i64,_>("readonly").unwrap_or(0) != 0,
    })).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn list_libraries(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let kind = state.config.kind.media_type();
    let rows = sqlx::query("SELECT l.id, l.name, l.dataset_id, l.dataset_name, l.mount_path, l.subpath, l.enabled, l.created_at, (SELECT COUNT(1) FROM media_photos p WHERE p.library_id = l.id AND p.media_type = ?) AS photo_count FROM media_libraries l ORDER BY l.created_at ASC")
        .bind(kind).fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "list app media libraries failed"); internal(trace) })?;
    let items: Vec<Value> = rows.into_iter().map(|r| {
        let mount = row_str(&r, "mount_path"); let sub = row_str(&r, "subpath");
        let full = if sub.is_empty() { mount.clone() } else if mount.is_empty() { sub.clone() } else { format!("{}/{}", mount.trim_end_matches('/'), sub) };
        json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "dataset_id": row_str(&r, "dataset_id"), "dataset_name": row_str(&r, "dataset_name"), "subpath": sub, "path": full, "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "photo_count": r.try_get::<i64,_>("photo_count").unwrap_or(0), "created_at": row_str(&r, "created_at")})
    }).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryReq { pub name: String, pub dataset_id: String, #[serde(default)] pub subpath: String, #[serde(default = "default_true")] pub enabled: bool }

pub async fn create_library(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, NasJson(body): NasJson<LibraryReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if !valid_name(&body.name, 64) { return Err(ApiError::field(trace, "name", "媒体库名称不合法")); }
    let sub = clean_relative(&body.subpath).map_err(|e| ApiError::field(trace, "subpath", e))?;
    let pool = host_pool(&state, trace)?;
    let row = sqlx::query("SELECT id, name, mount_path, readonly FROM storage_datasets WHERE id = ?").bind(&body.dataset_id)
        .fetch_optional(pool).await.map_err(|error| { tracing::error!(error = %error, "query host dataset failed"); internal(trace) })?
        .ok_or_else(|| nf(trace, "数据集"))?;
    let mount = row_str(&row, "mount_path");
    let dataset_name = row_str(&row, "name");
    if row.try_get::<i64,_>("readonly").unwrap_or(0) != 0 { return Err(ApiError::field(trace, "dataset_id", "只读数据集不能作为媒体库")); }
    let full = if sub.is_empty() { PathBuf::from(&mount) } else { PathBuf::from(&mount).join(&sub) };
    if !full.is_dir() { return Err(ApiError::field(trace, "subpath", "媒体目录不存在")); }
    let id = new_id(); let now = iso_now();
    let res = sqlx::query("INSERT INTO media_libraries (id, name, dataset_id, dataset_name, mount_path, subpath, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.dataset_id).bind(&dataset_name).bind(&mount).bind(&sub).bind(if body.enabled {1} else {0}).bind(&now).bind(&now)
        .execute(&state.pool).await;
    if let Err(e) = res { if e.to_string().contains("UNIQUE") { return Err(ApiError::conflict(trace, "媒体库名称已存在")); } return Err(internal(trace)); }
    tracing::info!(app = state.config.kind.key(), library = %id, dataset = %body.dataset_id, "app media library created");
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "dataset_name": dataset_name, "path": full.to_string_lossy()}))))
}

pub async fn delete_library(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let mut tx = state.pool.begin().await.map_err(|error| { tracing::error!(error = %error, "begin delete app library tx failed"); internal(trace) })?;
    let res = sqlx::query("DELETE FROM media_libraries WHERE id = ?").bind(&id).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体库")); }
    sqlx::query("DELETE FROM media_progress WHERE photo_id IN (SELECT id FROM media_photos WHERE library_id = ?)").bind(&id).execute(&mut *tx).await.ok();
    sqlx::query("DELETE FROM media_album_items WHERE photo_id IN (SELECT id FROM media_photos WHERE library_id = ?)").bind(&id).execute(&mut *tx).await.ok();
    sqlx::query("DELETE FROM media_photos WHERE library_id = ?").bind(&id).execute(&mut *tx).await.map_err(|error| { tracing::error!(error = %error, "delete app library photos failed"); internal(trace) })?;
    tx.commit().await.map_err(|error| { tracing::error!(error = %error, "commit delete app library tx failed"); internal(trace) })?;
    tracing::info!(app = state.config.kind.key(), library = %id, "app media library deleted");
    Ok(Json(json!({"deleted": true, "id": id})))
}

struct ScannedMedia { path: String, filename: String, media_type: String, mime: String, size: i64, width: Option<i64>, height: Option<i64>, duration: Option<f64>, taken_at: Option<String>, camera: Option<String>, tags: Vec<String>, title: String, year: Option<i64>, artist: String, album: String, sha256: String, phash: String }

fn file_sha256(path: &Path) -> String {
    let Ok(mut f) = std::fs::File::open(path) else { return String::new(); };
    let mut h = Sha256::new(); let mut buf = vec![0u8; 262144];
    loop { match f.read(&mut buf) { Ok(0) => break, Ok(n) => h.update(&buf[..n]), Err(_) => return String::new() } }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn perceptual_hash(path: &Path) -> String {
    let Ok(img) = image::open(path) else { return String::new(); };
    let small = img.resize_exact(8, 8, image::imageops::FilterType::Triangle).to_luma8();
    let vals: Vec<u8> = small.pixels().map(|p| p.0[0]).collect();
    let mean = vals.iter().map(|v| *v as u32).sum::<u32>() / 64;
    let mut bits: u64 = 0;
    for (i, v) in vals.iter().enumerate() { if *v as u32 > mean { bits |= 1u64 << i; } }
    format!("{bits:016x}")
}

fn probe_media(path: &Path, kind: &str) -> (Option<f64>, Option<String>, Option<i64>, String, String) {
    if kind == "photo" { return (None, None, None, String::new(), String::new()); }
    let out = std::process::Command::new("/usr/bin/ffprobe").args(["-v", "error", "-show_entries", "format=duration:format_tags=title,date,artist,album", "-of", "json"]).arg(path).output();
    let Ok(out) = out else { return (None, None, None, String::new(), String::new()); };
    if !out.status.success() { return (None, None, None, String::new(), String::new()); }
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else { return (None, None, None, String::new(), String::new()); };
    let duration = v["format"]["duration"].as_str().and_then(|x| x.parse::<f64>().ok());
    let tags = &v["format"]["tags"];
    let title = tags["title"].as_str().unwrap_or("").trim().to_string();
    let year = tags["date"].as_str().or_else(|| tags["DATE"].as_str()).and_then(|d| d.get(0..4)).and_then(|y| y.parse::<i64>().ok());
    let artist = tags["artist"].as_str().or_else(|| tags["ARTIST"].as_str()).unwrap_or("").trim().to_string();
    let album = tags["album"].as_str().or_else(|| tags["ALBUM"].as_str()).unwrap_or("").trim().to_string();
    (duration, if title.is_empty() { None } else { Some(title) }, year, artist, album)
}

fn parse_title_year(filename: &str) -> (String, Option<i64>) {
    let stem = Path::new(filename).file_stem().and_then(|s| s.to_str()).unwrap_or(filename);
    let cleaned = stem.replace(['.', '_'], " ");
    let mut year = None;
    let mut words = Vec::new();
    for w in cleaned.split_whitespace() {
        if year.is_none() && w.len() == 4 && w.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(y) = w.parse::<i64>() { if (1900..=2100).contains(&y) { year = Some(y); continue; } }
        }
        words.push(w);
    }
    let title = words.join(" ").trim().chars().take(200).collect::<String>();
    (if title.is_empty() { stem.chars().take(200).collect() } else { title }, year)
}

fn scan_directory(root: &Path, wanted_media_type: &'static str, max_files: usize) -> (Vec<ScannedMedia>, usize) {
    let mut out = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
        for entry in entries.flatten() {
            if visited >= max_files { break; }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') { continue; }
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue; };
            if meta.file_type().is_symlink() { continue; }
            if meta.is_dir() { stack.push(path); continue; }
            if !meta.is_file() { continue; }
            visited += 1;
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let Some((kind, mime)) = media_kind(ext) else { continue; };
            if kind != wanted_media_type { continue; }
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            let (mut width, mut height) = (None, None);
            if kind == "photo" && !matches!(ext.to_ascii_lowercase().as_str(), "heic" | "heif") {
                if let Ok((w, h)) = image::image_dimensions(&path) { width = Some(w as i64); height = Some(h as i64); }
            }
            let (duration, probed_title, probed_year, artist, album) = probe_media(&path, kind);
            let (parsed_title, parsed_year) = parse_title_year(&name);
            let title = probed_title.unwrap_or(parsed_title);
            let year = probed_year.or(parsed_year);
            let sha256 = file_sha256(&path);
            let phash = if kind == "photo" && !matches!(ext.to_ascii_lowercase().as_str(), "heic" | "heif") { perceptual_hash(&path) } else { String::new() };
            let modified = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| chrono::DateTime::from_timestamp(d.as_secs() as i64, 0).map(|dt| dt.to_rfc3339()));
            let taken_at = modified.flatten();
            let mut tags = Vec::new();
            let lower = name.to_ascii_lowercase();
            for (tag, patterns) in [("截图", &["screenshot", "截屏", "截图"][..]), ("自拍", &["selfie"][..]), ("全景", &["pano", "全景"][..]), ("视频", &["video", "movie"][..])] {
                if patterns.iter().any(|p| lower.contains(p)) { tags.push(tag.to_string()); }
            }
            out.push(ScannedMedia { path: rel, filename: name, media_type: kind.into(), mime: mime.into(), size: meta.len() as i64, width, height, duration, taken_at, camera: None, tags, title, year, artist, album, sha256, phash });
        }
    }
    (out, visited)
}

pub async fn scan_library(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let row = sqlx::query("SELECT id, dataset_id, mount_path, subpath FROM media_libraries WHERE id = ?").bind(&id).fetch_optional(&state.pool).await
        .map_err(|error| { tracing::error!(error = %error, "load app library for scan failed"); internal(trace) })?.ok_or_else(|| nf(trace, "媒体库"))?;
    let mount = row_str(&row, "mount_path"); let sub = row_str(&row, "subpath");
    let root_full = if sub.is_empty() { PathBuf::from(&mount) } else { PathBuf::from(&mount).join(&sub) };
    if !root_full.is_dir() { return Err(ApiError::conflict(trace, "媒体库目录不存在或未挂载")); }
    let app_kind = state.config.kind;
    let root2 = root_full.clone();
    let (items, visited) = tokio::task::spawn_blocking(move || scan_directory(&root2, app_kind.media_type(), 50_000)).await.map_err(|error| { tracing::error!(error = %error, "app media scan task failed"); internal(trace) })?;
    let now = iso_now(); let dataset_id = row_str(&row, "dataset_id");
    let mut added = 0usize; let mut updated = 0usize;
    let mut keep = HashSet::new();
    for item in &items {
        let db_path = if sub.is_empty() { item.path.clone() } else { format!("{}/{}", sub.trim_end_matches('/'), item.path) };
        keep.insert(db_path.clone());
        let existing: Option<String> = sqlx::query_scalar("SELECT id FROM media_photos WHERE library_id = ? AND path = ?").bind(&id).bind(&db_path).fetch_optional(&state.pool).await.unwrap_or(None);
        if let Some(pid) = existing {
            let _ = sqlx::query("UPDATE media_photos SET dataset_id = ?, filename = ?, media_type = ?, mime = ?, size_bytes = ?, width = ?, height = ?, duration_seconds = ?, taken_at = ?, title = ?, year = ?, artist = ?, album = ?, sha256 = ?, phash = ?, ai_tags_json = ?, updated_at = ? WHERE id = ?")
                .bind(&dataset_id).bind(&item.filename).bind(&item.media_type).bind(&item.mime).bind(item.size).bind(item.width).bind(item.height).bind(item.duration).bind(&item.taken_at).bind(&item.title).bind(item.year).bind(&item.artist).bind(&item.album).bind(&item.sha256).bind(&item.phash).bind(json!(item.tags).to_string()).bind(&now).bind(&pid).execute(&state.pool).await;
            updated += 1;
        } else {
            let _ = sqlx::query("INSERT INTO media_photos (id, library_id, dataset_id, path, filename, media_type, mime, size_bytes, width, height, duration_seconds, taken_at, camera, title, year, artist, album, sha256, phash, ai_tags_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(new_id()).bind(&id).bind(&dataset_id).bind(&db_path).bind(&item.filename).bind(&item.media_type).bind(&item.mime).bind(item.size).bind(item.width).bind(item.height).bind(item.duration).bind(&item.taken_at).bind(&item.camera).bind(&item.title).bind(item.year).bind(&item.artist).bind(&item.album).bind(&item.sha256).bind(&item.phash).bind(json!(item.tags).to_string()).bind(&now).bind(&now).execute(&state.pool).await;
            added += 1;
        }
    }
    // Remove entries that disappeared from disk, keeping albums/progress consistent.
    let existing_rows = sqlx::query("SELECT id, path FROM media_photos WHERE library_id = ?").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut removed = 0usize;
    for r in existing_rows {
        let path = row_str(&r, "path");
        if !keep.contains(&path) {
            let pid = row_str(&r, "id");
            let _ = sqlx::query("DELETE FROM media_album_items WHERE photo_id = ?").bind(&pid).execute(&state.pool).await;
            let _ = sqlx::query("DELETE FROM media_playlist_items WHERE photo_id = ?").bind(&pid).execute(&state.pool).await;
            let _ = sqlx::query("DELETE FROM media_progress WHERE photo_id = ?").bind(&pid).execute(&state.pool).await;
            let _ = sqlx::query("DELETE FROM media_media_links WHERE photo_id = ?").bind(&pid).execute(&state.pool).await;
            let _ = sqlx::query("DELETE FROM media_photos WHERE id = ?").bind(&pid).execute(&state.pool).await;
            removed += 1;
        }
    }
    tracing::info!(app = state.config.kind.key(), library = %id, visited, indexed = items.len(), added, updated, removed, "app media library scanned");
    Ok(Json(json!({"library_id": id, "visited": visited, "indexed": items.len(), "files_indexed": items.len(), "added": added, "updated": updated, "removed": removed})))
}

fn photo_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": row_str(r, "id"), "library_id": row_str(r, "library_id"), "dataset_id": row_str(r, "dataset_id"),
        "path": row_str(r, "path"), "filename": row_str(r, "filename"), "media_type": row_str(r, "media_type"),
        "mime": row_str(r, "mime"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0),
        "width": r.try_get::<Option<i64>,_>("width").ok().flatten(), "height": r.try_get::<Option<i64>,_>("height").ok().flatten(),
        "favorite": r.try_get::<i64,_>("favorite").unwrap_or(0) != 0, "rating": r.try_get::<i64,_>("rating").unwrap_or(0),
        "title": row_str(r, "title"), "year": r.try_get::<Option<i64>,_>("year").ok().flatten(), "duration_seconds": r.try_get::<Option<f64>,_>("duration_seconds").ok().flatten(),
        "artist": row_str(r, "artist"), "album": row_str(r, "album"), "sha256": row_str(r, "sha256"), "phash": row_str(r, "phash"),
        "taken_at": row_opt_str(r, "taken_at"), "camera": row_opt_str(r, "camera"),
        "ai_tags": serde_json::from_str::<Value>(&row_str(r, "ai_tags_json")).unwrap_or(json!([])),
        "people": serde_json::from_str::<Value>(&row_str(r, "people_json")).unwrap_or(json!([])),
        "indexed_at": row_opt_str(r, "indexed_at"), "created_at": row_str(r, "created_at"), "updated_at": row_str(r, "updated_at"),
        "stream_url": format!("/api/v1/media/photos/{}/stream", row_str(r, "id")),
    })
}

pub async fn list_photos(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let app_type = state.config.kind.media_type();
    if let Some(requested) = q.get("media_type").filter(|v| !v.is_empty()) {
        if requested != app_type { return Ok(Json(json!({"items": [], "total": 0, "limit": 0, "offset": 0}))); }
    }
    let limit = q.get("limit").or_else(|| q.get("page_size")).and_then(|v| v.parse::<i64>().ok()).unwrap_or(100).clamp(1, 500);
    let offset = q.get("offset").and_then(|v| v.parse::<i64>().ok()).or_else(|| q.get("page").and_then(|v| v.parse::<i64>().ok()).map(|p| (p.max(1) - 1) * limit)).unwrap_or(0).max(0);
    let library_id = q.get("library_id").cloned().unwrap_or_default();
    let album_id = q.get("album_id").cloned().unwrap_or_default();
    let search = q.get("q").cloned().unwrap_or_default();
    let favorite = q.get("favorite").map(|v| v == "1" || v == "true").unwrap_or(false);
    let mut where_sql = String::from(" WHERE p.media_type = ?");
    if favorite { where_sql.push_str(" AND p.favorite = 1"); }
    if !library_id.is_empty() { where_sql.push_str(" AND p.library_id = ?"); }
    if !album_id.is_empty() { where_sql.push_str(" AND EXISTS (SELECT 1 FROM media_album_items i WHERE i.photo_id = p.id AND i.album_id = ?)"); }
    if !search.is_empty() { where_sql.push_str(" AND (p.filename LIKE ? OR p.title LIKE ? OR p.artist LIKE ? OR p.album LIKE ? OR p.ai_tags_json LIKE ? OR p.people_json LIKE ?)"); }
    let count_sql = format!("SELECT COUNT(1) FROM media_photos p{where_sql}");
    let list_sql = format!("SELECT p.id, p.library_id, p.dataset_id, p.path, p.filename, p.media_type, p.mime, p.size_bytes, p.width, p.height, p.duration_seconds, p.taken_at, p.camera, p.title, p.year, p.artist, p.album, p.sha256, p.phash, p.favorite, p.rating, p.ai_tags_json, p.people_json, p.indexed_at, p.created_at, p.updated_at FROM media_photos p{where_sql} ORDER BY COALESCE(p.taken_at, p.created_at) DESC, p.id ASC LIMIT ? OFFSET ?");
    let mut cq = sqlx::query_scalar::<_, i64>(&count_sql).bind(app_type);
    let mut lq = sqlx::query(&list_sql).bind(app_type);
    let mut bindings: Vec<String> = Vec::new();
    if !library_id.is_empty() { bindings.push(library_id.clone()); }
    if !album_id.is_empty() { bindings.push(album_id.clone()); }
    if !search.is_empty() { let like = format!("%{}%", search.replace('%', "")); for _ in 0..6 { bindings.push(like.clone()); } }
    for b in &bindings { cq = cq.bind(b); lq = lq.bind(b); }
    let total = cq.fetch_one(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "count app photos failed"); internal(trace) })?;
    let rows = lq.bind(limit).bind(offset).fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "list app photos failed"); internal(trace) })?;
    let items: Vec<Value> = rows.iter().map(photo_json).collect();
    Ok(Json(json!({"items": items, "total": total, "limit": limit, "offset": offset})))
}

async fn photo_file(state: &AppState, id: &str, trace: &str) -> ApiResult<(PathBuf, String, String)> {
    let row = sqlx::query("SELECT p.path, p.mime, p.filename, l.mount_path FROM media_photos p JOIN media_libraries l ON l.id = p.library_id WHERE p.id = ? AND p.media_type = ?")
        .bind(id).bind(state.config.kind.media_type())
        .fetch_optional(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load app photo file failed"); internal(trace) })?
        .ok_or_else(|| nf(trace, "媒体"))?;
    let rel = clean_relative(&row_str(&row, "path")).map_err(|e| ApiError::bad_request(trace, e))?;
    let root = std::fs::canonicalize(row_str(&row, "mount_path")).map_err(|_| ApiError::conflict(trace, "媒体库目录未挂载"))?;
    let path = root.join(&rel);
    let canonical = std::fs::canonicalize(&path).map_err(|_| nf(trace, "媒体文件"))?;
    if !canonical.starts_with(&root) { return Err(ApiError::forbidden(trace, "LINAS-PATH-001", "路径越界")); }
    Ok((canonical, row_str(&row, "mime"), row_str(&row, "filename")))
}

async fn serve_file_stream(path: &Path, mime: &str, filename: &str, range_header: Option<&str>, trace: &str, disposition: &str) -> ApiResult<Response> {
    let meta = tokio::fs::metadata(path).await.map_err(|_| internal(trace))?;
    let len = meta.len();
    let range = range_header.and_then(|s| s.strip_prefix("bytes=")).and_then(|s| s.split(',').next()).map(str::trim);
    let (start, end) = if let Some(r) = range {
        let mut it = r.split('-');
        let s = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let e = it.next().and_then(|v| if v.is_empty() { None } else { v.parse::<u64>().ok() }).unwrap_or(len.saturating_sub(1)).min(len.saturating_sub(1));
        if s > e || s >= len { return Err(ApiError::new(trace, StatusCode::RANGE_NOT_SATISFIABLE, "LINAS-RANGE-001", "范围请求无效", "Range 超出文件长度")); }
        (s, e)
    } else { (0, len.saturating_sub(1)) };
    let length = if len == 0 { 0 } else { end - start + 1 };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path).await.map_err(|_| internal(trace))?;
    file.seek(std::io::SeekFrom::Start(start)).await.map_err(|_| internal(trace))?;
    let limited = file.take(length);
    let stream = tokio_util::io::ReaderStream::new(limited);
    let mut builder = Response::builder().status(if range.is_some() { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK })
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, length)
        .header(header::CONTENT_DISPOSITION, format!("{disposition}; filename=\"{}\"", filename.replace('"', "")));
    if range.is_some() { builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}")); }
    builder.body(Body::from_stream(stream)).map_err(|_| internal(trace))
}

pub async fn stream_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let (path, mime, filename) = photo_file(&state, &id, trace).await?;
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(str::to_string);
    serve_file_stream(&path, &mime, &filename, range.as_deref(), trace, "inline").await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotoUpdateReq { pub ai_tags: Option<Vec<String>>, pub people: Option<Vec<String>>, pub taken_at: Option<String> }

fn sanitize_tags(v: &[String]) -> Vec<String> { v.iter().map(|s| s.trim().chars().take(64).collect::<String>()).filter(|s| !s.is_empty()).take(32).collect() }

pub async fn update_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<PhotoUpdateReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos { return Err(ApiError::not_found(trace)); }
    let now = iso_now();
    let res = sqlx::query("UPDATE media_photos SET ai_tags_json = COALESCE(?, ai_tags_json), people_json = COALESCE(?, people_json), taken_at = COALESCE(?, taken_at), updated_at = ? WHERE id = ? AND media_type = 'photo'")
        .bind(body.ai_tags.as_ref().map(|v| json!(sanitize_tags(v)).to_string())).bind(body.people.as_ref().map(|v| json!(sanitize_tags(v)).to_string())).bind(&body.taken_at).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "update app photo failed"); internal(trace) })?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体")); }
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos { return Err(ApiError::not_found(trace)); }
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    let res = sqlx::query("DELETE FROM media_photos WHERE id = ? AND media_type = 'photo'").bind(&id).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体")); }
    sqlx::query("DELETE FROM media_album_items WHERE photo_id = ?").bind(&id).execute(&mut *tx).await.ok();
    sqlx::query("DELETE FROM media_progress WHERE photo_id = ?").bind(&id).execute(&mut *tx).await.ok();
    sqlx::query("DELETE FROM media_media_links WHERE photo_id = ?").bind(&id).execute(&mut *tx).await.ok();
    tx.commit().await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"deleted": true, "id": id, "original_preserved": true})))
}

async fn host_ai_index_paused(state: &AppState) -> bool {
    if let Some(pool) = &state.host_pool {
        if let Ok(Some(raw)) = sqlx::query_scalar::<_, String>("SELECT value FROM system_settings WHERE key = 'ai.index_paused'").fetch_optional(pool).await {
            return serde_json::from_str::<Value>(&raw).ok().and_then(|v| v.as_bool()).unwrap_or(false);
        }
    }
    false
}
pub async fn ai_index(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos { return Err(ApiError::not_found(trace)); }
    if host_ai_index_paused(&state).await { return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-AI-INDEX-PAUSED", "AI 索引已暂停", "请在模型与 AI 索引页面恢复索引后再试")); }
    let rows = sqlx::query("SELECT p.id, p.filename, p.path, p.width, p.height, l.mount_path FROM media_photos p JOIN media_libraries l ON l.id = p.library_id WHERE p.media_type = 'photo' ORDER BY p.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load app photos for ai index failed"); internal(trace) })?;
    let mut photo_rows: Vec<(String, String, String, Option<i64>, Option<i64>)> = Vec::new();
    let mut job_inputs = String::new();
    for r in &rows {
        let id = row_str(r, "id"); let filename = row_str(r, "filename"); let mount = row_str(r, "mount_path"); let rel = row_str(r, "path");
        let full = Path::new(&mount).join(&rel);
        if !full.is_file() { continue; }
        let full_str = full.to_string_lossy().to_string();
        job_inputs.push_str(&full_str); job_inputs.push('\n');
        photo_rows.push((id, filename, full_str, r.try_get::<Option<i64>,_>("width").ok().flatten(), r.try_get::<Option<i64>,_>("height").ok().flatten()));
    }
    let mut semantic_indexed = 0usize; let mut failed = 0usize; let mut total_faces = 0usize; let mut paused_after = false;
    if !photo_rows.is_empty() {
        let mut cmd = tokio::process::Command::new("/usr/bin/python3"); cmd.arg("/usr/lib/linas/vision_index.py").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
        if let Some(db) = &state.config.host_db_path { cmd.env("LINAS_HOST_DB_PATH", db); }
        let mut child = cmd.spawn().map_err(|error| { tracing::error!(error = %error, "spawn app vision worker failed"); ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-VISION-UNAVAILABLE", "本地视觉推理组件不可用", "无法启动推理脚本") })?;
        let mut stdin = child.stdin.take().ok_or_else(|| internal(trace))?;
        let writer = tokio::spawn(async move { use tokio::io::AsyncWriteExt; if let Err(e) = stdin.write_all(job_inputs.as_bytes()).await { tracing::debug!(error = %e, "app vision worker input closed early"); } });
        let output = child.wait_with_output().await.map_err(|error| { tracing::error!(error = %error, "wait app vision worker failed"); internal(trace) })?;
        let _ = writer.await;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            tracing::error!(stderr = %err, "app vision worker exited with failure");
            return Err(ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-VISION-UNAVAILABLE", "本地视觉推理组件不可用", format!("推理脚本失败：{}", err.chars().take(300).collect::<String>())));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let by_path: HashMap<String, &(String, String, String, Option<i64>, Option<i64>)> = photo_rows.iter().map(|x| (x.2.clone(), x)).collect();
        let existing_faces = sqlx::query("SELECT cluster_id, embedding_json FROM media_faces ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
        let mut cluster_vectors: Vec<(String, Vec<f64>)> = existing_faces.into_iter().filter_map(|r| { let cid = row_str(&r, "cluster_id"); serde_json::from_str::<Vec<f64>>(&row_str(&r, "embedding_json")).ok().map(|v| (cid, v)) }).collect();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { failed += 1; continue; };
            let path = v["path"].as_str().unwrap_or("");
            let Some((pid, filename, _full, width, height)) = by_path.get(path).copied() else { failed += 1; continue; };
            if !v["ok"].as_bool().unwrap_or(false) { failed += 1; tracing::warn!(filename = %filename, error = %v["error"].as_str().unwrap_or(""), "app vision decode failed"); continue; }
            let mut tags: Vec<String> = v["tags"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            if let (Some(w), Some(h)) = (width, height) { tags.push(if w > h { "横图".into() } else if h > w { "竖图".into() } else { "方图".into() }); }
            let now = iso_now(); let _ = sqlx::query("DELETE FROM media_faces WHERE photo_id = ?").bind(pid).execute(&state.pool).await;
            let mut people_names: Vec<String> = Vec::new();
            if let Some(faces) = v["faces"].as_array() {
                for (idx, face) in faces.iter().enumerate() {
                    let Ok(emb) = serde_json::from_value::<Vec<f64>>(face["embedding"].clone()) else { continue; };
                    if emb.len() != 128 { continue; }
                    let mut best: Option<(String, f64)> = None;
                    for (cid, vec) in &cluster_vectors { if vec.len() != emb.len() { continue; } let cos: f64 = vec.iter().zip(emb.iter()).map(|(a, b)| a * b).sum(); if best.as_ref().is_none_or(|(_, s)| cos > *s) { best = Some((cid.clone(), cos)); } }
                    let mut new_cluster = false;
                    let cluster_id = match best {
                        Some((cid, score)) if score >= 0.40 => cid,
                        _ => { let cid = new_id(); new_cluster = true; cid }
                    };
                    if new_cluster {
                        let count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_people WHERE state != 'merged'").fetch_one(&state.pool).await.unwrap_or(0);
                        let _ = sqlx::query("INSERT INTO media_people (id, name, state, created_at, updated_at) VALUES (?, ?, 'active', ?, ?)").bind(&cluster_id).bind(format!("人物 {}", count + 1)).bind(&now).bind(&now).execute(&state.pool).await;
                    }
                    let face_id = new_id();
                    let _ = sqlx::query("INSERT INTO media_faces (id, photo_id, face_index, bbox_json, embedding_json, cluster_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
                        .bind(&face_id).bind(pid).bind(idx as i64).bind(face["bbox"].to_string()).bind(json!(emb).to_string()).bind(&cluster_id).bind(&now).bind(&now).execute(&state.pool).await;
                    if !cluster_vectors.iter().any(|(c, _)| c == &cluster_id) { cluster_vectors.push((cluster_id.clone(), emb.clone())); }
                    let pname: Option<String> = sqlx::query_scalar("SELECT name FROM media_people WHERE id = ?").bind(&cluster_id).fetch_optional(&state.pool).await.unwrap_or(None);
                    if let Some(n) = pname { if !people_names.contains(&n) { people_names.push(n); } }
                    total_faces += 1;
                }
            }
            let _ = sqlx::query("UPDATE media_photos SET ai_tags_json = ?, people_json = ?, ai_model = 'mobilenetv2-7+yunet+sface', indexed_at = ?, updated_at = ? WHERE id = ?")
                .bind(json!(tags).to_string()).bind(json!(people_names).to_string()).bind(&now).bind(&now).bind(pid).execute(&state.pool).await;
            semantic_indexed += 1;
        }
        paused_after = host_ai_index_paused(&state).await;
        if paused_after { tracing::info!(app = state.config.kind.key(), processed = semantic_indexed, total = photo_rows.len(), "app AI index paused after current photo"); }
    }
    Ok(Json(json!({"indexed": rows.len(), "semantic_indexed": semantic_indexed, "technical_only": 0, "faces_indexed": total_faces, "failed": failed, "paused": paused_after, "remaining": if paused_after { photo_rows.len().saturating_sub(semantic_indexed + failed) } else { 0 }, "model": "mobilenetv2-7+yunet+sface", "indexed_at": iso_now(), "originals_modified": false})))
}

// ---------------- Albums (Photos) ----------------

pub async fn list_albums(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let is_owner = ctx.user.role == AppRole::Owner;
    let rows = sqlx::query("SELECT a.id, a.name, a.description, a.cover_photo_id, a.owner_id, a.created_at, (SELECT COUNT(1) FROM media_album_items i JOIN media_photos p ON p.id = i.photo_id WHERE i.album_id = a.id AND p.media_type = 'photo') AS item_count FROM media_albums a WHERE a.owner_id = '' OR a.owner_id = ? OR ? = 1 OR EXISTS (SELECT 1 FROM media_album_shares s WHERE s.album_id = a.id AND ((s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id = 'all'))) ORDER BY a.created_at ASC")
        .bind(&ctx.user.id).bind(if is_owner { 1 } else { 0 }).bind(&ctx.user.id)
        .fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "list app albums failed"); internal(trace) })?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "description": row_str(&r, "description"), "cover_photo_id": row_opt_str(&r, "cover_photo_id"), "owner_id": row_str(&r, "owner_id"), "mine": row_str(&r, "owner_id") == ctx.user.id, "item_count": r.try_get::<i64,_>("item_count").unwrap_or(0), "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumReq { pub name: String, #[serde(default)] pub description: String }

pub async fn create_album(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, NasJson(body): NasJson<AlbumReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let name = body.name.trim();
    if !valid_name(name, 80) { return Err(ApiError::field(trace, "name", "相册名称不合法")); }
    let id = new_id(); let now = iso_now();
    let res = sqlx::query("INSERT INTO media_albums (id, name, description, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(name).bind(&body.description).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res { if e.to_string().contains("UNIQUE") { return Err(ApiError::conflict(trace, "相册已存在")); } return Err(internal(trace)); }
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": name}))))
}

async fn album_write(state: &AppState, ctx: &AuthContext, id: &str, trace: &str) -> ApiResult<()> {
    let row = sqlx::query("SELECT owner_id FROM media_albums WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "相册"))?;
    let owner = row_str(&row, "owner_id");
    if owner == ctx.user.id || owner.is_empty() || ctx.user.role == AppRole::Owner { return Ok(()); }
    let edit: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_album_shares s WHERE s.album_id = ? AND s.permission = 'edit' AND ((s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id = 'all'))")
        .bind(id).bind(&ctx.user.id).fetch_one(&state.pool).await.unwrap_or(0);
    if edit > 0 { Ok(()) } else { Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", "无权修改该相册")) }
}

pub async fn delete_album(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let owner = owner.ok_or_else(|| nf(trace, "相册"))?;
    if !owner.is_empty() && owner != ctx.user.id && ctx.user.role != AppRole::Owner { return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", "仅相册所有者可删除")); }
    let res = sqlx::query("DELETE FROM media_albums WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "相册")); }
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumItemReq { pub photo_id: String }

pub async fn add_album_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<AlbumItemReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    album_write(&state, &ctx, &id, trace).await?;
    let photo: Option<String> = sqlx::query_scalar("SELECT id FROM media_photos WHERE id = ? AND media_type = 'photo'").bind(&body.photo_id).fetch_optional(&state.pool).await.unwrap_or(None);
    if photo.is_none() { return Err(nf(trace, "照片")); }
    sqlx::query("INSERT OR IGNORE INTO media_album_items (album_id, photo_id, created_at) VALUES (?, ?, ?)").bind(&id).bind(&body.photo_id).bind(iso_now()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let _ = sqlx::query("UPDATE media_albums SET cover_photo_id = COALESCE(cover_photo_id, ?), updated_at = ? WHERE id = ?").bind(&body.photo_id).bind(iso_now()).bind(&id).execute(&state.pool).await;
    Ok(Json(json!({"added": true})))
}

pub async fn remove_album_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath((id, photo_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    album_write(&state, &ctx, &id, trace).await?;
    sqlx::query("DELETE FROM media_album_items WHERE album_id = ? AND photo_id = ?").bind(&id).bind(&photo_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumShareReq { pub subject_type: String, pub subject_id: String, pub permission: String }

pub async fn share_album(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<AlbumShareReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let owner = owner.ok_or_else(|| nf(trace, "相册"))?;
    if owner != ctx.user.id && ctx.user.role != AppRole::Owner { return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", "仅相册所有者可共享")); }
    if !matches!(body.subject_type.as_str(), "user" | "group") || !matches!(body.permission.as_str(), "view" | "edit") { return Err(ApiError::field(trace, "subject_type", "subject_type 支持 user/group，permission 支持 view/edit")); }
    let exists: i64 = if body.subject_type == "user" {
        sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE id = ? AND status = 'active'").bind(&body.subject_id).fetch_one(&state.pool).await.unwrap_or(0)
    } else if body.subject_id == "all" || body.subject_id == "全部应用账号" { 1 } else { 0 };
    if exists == 0 { return Err(ApiError::field(trace, "subject_id", "共享对象不存在或已停用")); }
    let sid = new_id(); let now = iso_now();
    let subject_id = if body.subject_type == "group" { "all".to_string() } else { body.subject_id.clone() };
    sqlx::query("INSERT INTO media_album_shares (id, album_id, subject_type, subject_id, permission, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(album_id, subject_type, subject_id) DO UPDATE SET permission = excluded.permission, updated_at = excluded.updated_at")
        .bind(&sid).bind(&id).bind(&body.subject_type).bind(&subject_id).bind(&body.permission).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok((StatusCode::CREATED, Json(json!({"shared": true, "album_id": id}))))
}

pub async fn list_album_shares(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if owner.as_deref() != Some(ctx.user.id.as_str()) && ctx.user.role != AppRole::Owner { return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", "仅相册所有者可查看共享成员")); }
    let rows = sqlx::query("SELECT id, subject_type, subject_id, permission, created_at FROM media_album_shares WHERE album_id = ?").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "subject_type": row_str(&r, "subject_type"), "subject_id": row_str(&r, "subject_id"), "permission": row_str(&r, "permission"), "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn remove_album_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath((id, share_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if owner.as_deref() != Some(ctx.user.id.as_str()) && ctx.user.role != AppRole::Owner { return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", "仅相册所有者可移除共享")); }
    sqlx::query("DELETE FROM media_album_shares WHERE id = ? AND album_id = ?").bind(&share_id).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

// ---------------- People & duplicates (Photos) ----------------

pub async fn list_people(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let rows = sqlx::query("SELECT p.id, p.name, p.state, (SELECT COUNT(1) FROM media_faces f JOIN media_photos ph ON ph.id = f.photo_id WHERE f.cluster_id = p.id AND ph.media_type = 'photo') AS face_count, (SELECT f.photo_id FROM media_faces f JOIN media_photos ph ON ph.id = f.photo_id WHERE f.cluster_id = p.id AND ph.media_type = 'photo' ORDER BY f.created_at ASC LIMIT 1) AS cover_photo_id FROM media_people p WHERE p.state != 'merged' ORDER BY face_count DESC, p.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "state": row_str(&r, "state"), "face_count": r.try_get::<i64,_>("face_count").unwrap_or(0), "cover_photo_id": row_opt_str(&r, "cover_photo_id")})).collect();
    Ok(Json(json!({"items": items, "engine": "local-yunet-sface-0.40"})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonNameReq { pub name: String }

async fn refresh_photo_people(state: &AppState, photo_ids: &[String], trace: &str) -> ApiResult<()> {
    for pid in photo_ids {
        let rows = sqlx::query("SELECT DISTINCT p.name FROM media_faces f JOIN media_people p ON p.id = f.cluster_id WHERE f.photo_id = ? AND p.state = 'active'").bind(pid).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
        let names: Vec<String> = rows.into_iter().map(|r| row_str(&r, "name")).collect();
        sqlx::query("UPDATE media_photos SET people_json = ?, updated_at = ? WHERE id = ?").bind(json!(names).to_string()).bind(iso_now()).bind(pid).execute(&state.pool).await.map_err(|_| internal(trace))?;
    }
    Ok(())
}

pub async fn rename_person(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<PersonNameReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let name = body.name.trim(); if name.is_empty() || name.chars().count() > 64 { return Err(ApiError::field(trace, "name", "人物名称长度必须为 1–64")); }
    let old: Option<String> = sqlx::query_scalar("SELECT name FROM media_people WHERE id = ? AND state != 'merged'").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?; if old.is_none() { return Err(nf(trace, "人物")); }
    sqlx::query("UPDATE media_people SET name = ?, updated_at = ? WHERE id = ?").bind(name).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let ids: Vec<String> = sqlx::query_scalar("SELECT DISTINCT photo_id FROM media_faces WHERE cluster_id = ?").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
    refresh_photo_people(&state, &ids, trace).await?;
    Ok(Json(json!({"renamed": true, "id": id, "name": name})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReq { pub source_id: String, pub target_id: String }
pub async fn merge_people(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, NasJson(body): NasJson<MergeReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if body.source_id == body.target_id { return Err(ApiError::field(trace, "target_id", "不能将人物合并到自身")); }
    let target: Option<String> = sqlx::query_scalar("SELECT name FROM media_people WHERE id = ? AND state = 'active'").bind(&body.target_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if target.is_none() { return Err(ApiError::field(trace, "target_id", "目标人物不存在")); }
    let src: Option<String> = sqlx::query_scalar("SELECT state FROM media_people WHERE id = ?").bind(&body.source_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if src.as_deref() != Some("active") { return Err(ApiError::field(trace, "source_id", "源人物不存在或已合并")); }
    let ids: Vec<String> = sqlx::query_scalar("SELECT DISTINCT photo_id FROM media_faces WHERE cluster_id IN (?, ?)").bind(&body.source_id).bind(&body.target_id).fetch_all(&state.pool).await.unwrap_or_default();
    sqlx::query("UPDATE media_faces SET cluster_id = ?, updated_at = ? WHERE cluster_id = ?").bind(&body.target_id).bind(iso_now()).bind(&body.source_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    sqlx::query("UPDATE media_people SET state = 'merged', merged_into = ?, updated_at = ? WHERE id = ?").bind(&body.target_id).bind(iso_now()).bind(&body.source_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    refresh_photo_people(&state, &ids, trace).await?;
    Ok(Json(json!({"merged": true, "source_id": body.source_id, "target_id": body.target_id})))
}

pub async fn hide_person(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let res = sqlx::query("UPDATE media_people SET state = 'hidden', updated_at = ? WHERE id = ? AND state != 'merged'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "人物")); }
    Ok(Json(json!({"hidden": true, "id": id})))
}

fn popcount(mut v: u64) -> u32 { let mut n = 0; while v != 0 { v &= v - 1; n += 1; } n }

fn hamming(a: &str, b: &str) -> Option<u32> {
    if a.len() != 16 || b.len() != 16 { return None; }
    Some(popcount(u64::from_str_radix(a, 16).ok()? ^ u64::from_str_radix(b, 16).ok()?))
}

pub async fn duplicate_groups(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let threshold = q.get("threshold").and_then(|v| v.parse::<u32>().ok()).unwrap_or(90).min(100);
    let rows = sqlx::query("SELECT id, filename, media_type, size_bytes, width, height, sha256, phash, favorite FROM media_photos WHERE media_type = 'photo' ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut by_sha: HashMap<String, Vec<Value>> = HashMap::new();
    let mut items = Vec::new();
    for r in rows {
        let v = json!({"id": row_str(&r, "id"), "filename": row_str(&r, "filename"), "media_type": row_str(&r, "media_type"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0), "width": r.try_get::<Option<i64>,_>("width").ok().flatten(), "height": r.try_get::<Option<i64>,_>("height").ok().flatten(), "sha256": row_str(&r, "sha256"), "phash": row_str(&r, "phash"), "favorite": r.try_get::<i64,_>("favorite").unwrap_or(0) != 0});
        let sha = row_str(&r, "sha256");
        if !sha.is_empty() { by_sha.entry(sha).or_default().push(v.clone()); }
        items.push(v);
    }
    let exact: Vec<Value> = by_sha.into_iter().filter(|(_, v)| v.len() >= 2).map(|(sha, mut v)| { v.sort_by_key(|x| std::cmp::Reverse(x["size_bytes"].as_i64().unwrap_or(0))); json!({"sha256": sha, "items": v, "suggested_keep": v.first().and_then(|x| x["id"].as_str())}) }).collect();
    let mut remaining: Vec<&Value> = items.iter().filter(|v| v["phash"].as_str().is_some_and(|s| s.len() == 16)).collect();
    let mut similar = Vec::new();
    while let Some(first) = remaining.first().copied() {
        let mut group = vec![first.clone()];
        remaining.remove(0);
        let mut i = 0;
        while i < remaining.len() {
            if let Some(d) = hamming(first["phash"].as_str().unwrap_or(""), remaining[i]["phash"].as_str().unwrap_or("")) {
                if d * 100 / 64 <= 100 - threshold { group.push(remaining.remove(i).clone()); continue; }
            }
            i += 1;
        }
        if group.len() >= 2 {
            group.sort_by_key(|x| std::cmp::Reverse((x["width"].as_i64().unwrap_or(0) * x["height"].as_i64().unwrap_or(0), x["favorite"].as_bool().unwrap_or(false))));
            similar.push(json!({"threshold": threshold, "items": group, "suggested_keep": group.first().and_then(|x| x["id"].as_str())}));
        }
    }
    Ok(Json(json!({"exact_groups": exact, "similar_groups": similar, "threshold": threshold})))
}

// ---------------- Favorites / playlists / progress ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FavoriteReq { pub favorite: bool }

pub async fn set_favorite(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<FavoriteReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let res = sqlx::query("UPDATE media_photos SET favorite = ?, updated_at = ? WHERE id = ? AND media_type = ?")
        .bind(if body.favorite { 1 } else { 0 }).bind(iso_now()).bind(&id).bind(state.config.kind.media_type())
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体")); }
    Ok(Json(json!({"id": id, "favorite": body.favorite})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaylistReq { pub name: String, #[serde(default)] pub is_public: bool }

pub async fn list_playlists(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let rows = sqlx::query("SELECT p.id, p.owner_id, p.name, p.is_public, p.created_at, (SELECT COUNT(1) FROM media_playlist_items i JOIN media_photos ph ON ph.id = i.photo_id WHERE i.playlist_id = p.id AND ph.media_type = 'audio') AS track_count FROM media_playlists p WHERE p.owner_id = ? OR p.is_public = 1 ORDER BY p.created_at DESC")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "owner_id": row_str(&r, "owner_id"), "name": row_str(&r, "name"), "is_public": r.try_get::<i64,_>("is_public").unwrap_or(0) != 0, "track_count": r.try_get::<i64,_>("track_count").unwrap_or(0), "mine": row_str(&r, "owner_id") == ctx.user.id, "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_playlist(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, NasJson(body): NasJson<PlaylistReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 { return Err(ApiError::field(trace, "name", "歌单名称长度必须为 1–64")); }
    let id = new_id(); let now = iso_now();
    let res = sqlx::query("INSERT INTO media_playlists (id, owner_id, name, is_public, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&ctx.user.id).bind(name).bind(if body.is_public { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res { if e.to_string().contains("UNIQUE") { return Err(ApiError::conflict(trace, "已有同名歌单")); } return Err(internal(trace)); }
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": name, "is_public": body.is_public}))))
}

async fn playlist_access(state: &AppState, ctx: &AuthContext, id: &str, write: bool, trace: &str) -> ApiResult<sqlx::sqlite::SqliteRow> {
    let row = sqlx::query("SELECT id, owner_id, name, is_public FROM media_playlists WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "歌单"))?;
    let mine = row_str(&row, "owner_id") == ctx.user.id;
    if !mine && (write || row.try_get::<i64,_>("is_public").unwrap_or(0) == 0) { return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", if write { "仅歌单所有者可修改" } else { "无权查看该歌单" })); }
    Ok(row)
}

pub async fn delete_playlist(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    sqlx::query("DELETE FROM media_playlists WHERE id = ? AND owner_id = ?").bind(&id).bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaylistItemReq { pub photo_id: String }

pub async fn add_playlist_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<PlaylistItemReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    let kind: Option<String> = sqlx::query_scalar("SELECT media_type FROM media_photos WHERE id = ?").bind(&body.photo_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if kind.as_deref() != Some("audio") { return Err(ApiError::field(trace, "photo_id", "歌单只能添加音频条目")); }
    let pos: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(position), 0) + 1 FROM media_playlist_items WHERE playlist_id = ?").bind(&id).fetch_one(&state.pool).await.unwrap_or(1);
    sqlx::query("INSERT OR IGNORE INTO media_playlist_items (playlist_id, photo_id, position, created_at) VALUES (?, ?, ?, ?)").bind(&id).bind(&body.photo_id).bind(pos).bind(iso_now()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    sqlx::query("UPDATE media_playlists SET updated_at = ? WHERE id = ?").bind(iso_now()).bind(&id).execute(&state.pool).await.ok();
    Ok(Json(json!({"added": true, "playlist_id": id, "photo_id": body.photo_id})))
}

pub async fn list_playlist_items(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, false, trace).await?;
    let rows = sqlx::query("SELECT p.id, p.filename, p.title, p.artist, p.album, p.mime, p.size_bytes, p.duration_seconds, p.favorite, p.rating, p.ai_tags_json, p.people_json, p.taken_at, p.indexed_at, p.created_at, p.updated_at, i.position FROM media_playlist_items i JOIN media_photos p ON p.id = i.photo_id WHERE i.playlist_id = ? AND p.media_type = 'audio' ORDER BY i.position ASC")
        .bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "filename": row_str(&r, "filename"), "title": row_str(&r, "title"), "artist": row_str(&r, "artist"), "album": row_str(&r, "album"), "mime": row_str(&r, "mime"), "duration_seconds": r.try_get::<Option<f64>,_>("duration_seconds").ok().flatten(), "position": r.try_get::<i64,_>("position").unwrap_or(0), "stream_url": format!("/api/v1/media/photos/{}/stream", row_str(&r, "id"))})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn remove_playlist_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath((id, photo_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    sqlx::query("DELETE FROM media_playlist_items WHERE playlist_id = ? AND photo_id = ?").bind(&id).bind(&photo_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressReq { pub position_seconds: f64, pub duration_seconds: Option<f64> }

pub async fn save_progress(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ProgressReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if !body.position_seconds.is_finite() || body.position_seconds < 0.0 { return Err(ApiError::field(trace, "position_seconds", "播放位置必须是非负数")); }
    let stored: Option<Option<f64>> = sqlx::query_scalar("SELECT duration_seconds FROM media_photos WHERE id = ? AND media_type = ?").bind(&id).bind(state.config.kind.media_type()).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let Some(stored_duration) = stored else { return Err(nf(trace, "媒体")); };
    let duration = body.duration_seconds.filter(|v| v.is_finite() && *v > 0.0).or(stored_duration).unwrap_or(0.0);
    let position = if duration > 0.0 { body.position_seconds.min(duration) } else { body.position_seconds };
    let played = duration > 0.0 && position / duration > 0.95;
    let now = iso_now();
    sqlx::query("INSERT INTO media_progress (user_id, photo_id, position_seconds, duration_seconds, played, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, photo_id) DO UPDATE SET position_seconds = excluded.position_seconds, duration_seconds = excluded.duration_seconds, played = excluded.played, updated_at = excluded.updated_at")
        .bind(&ctx.user.id).bind(&id).bind(position).bind(duration).bind(if played { 1 } else { 0 }).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"photo_id": id, "position_seconds": position, "duration_seconds": duration, "played": played, "resume_from_start": played || position < duration * 0.05})))
}

pub async fn list_progress(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let app_type = state.config.kind.media_type();
    let continue_only = q.get("continue").map(|v| v == "1" || v == "true").unwrap_or(false);
    let rows = if continue_only {
        sqlx::query("SELECT g.photo_id, g.position_seconds, g.duration_seconds, g.played, g.updated_at, p.filename, p.title, p.media_type, p.mime FROM media_progress g JOIN media_photos p ON p.id = g.photo_id WHERE g.user_id = ? AND p.media_type = ? AND g.played = 0 AND g.position_seconds > 0 ORDER BY g.updated_at DESC").bind(&ctx.user.id).bind(app_type).fetch_all(&state.pool).await
    } else {
        sqlx::query("SELECT g.photo_id, g.position_seconds, g.duration_seconds, g.played, g.updated_at, p.filename, p.title, p.media_type, p.mime FROM media_progress g JOIN media_photos p ON p.id = g.photo_id WHERE g.user_id = ? AND p.media_type = ? ORDER BY g.updated_at DESC").bind(&ctx.user.id).bind(app_type).fetch_all(&state.pool).await
    }.map_err(|error| { tracing::error!(error = %error, "list app progress failed"); internal(trace) })?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"photo_id": row_str(&r, "photo_id"), "position_seconds": r.try_get::<f64,_>("position_seconds").unwrap_or(0.0), "duration_seconds": r.try_get::<f64,_>("duration_seconds").unwrap_or(0.0), "played": r.try_get::<i64,_>("played").unwrap_or(0) != 0, "updated_at": row_str(&r, "updated_at"), "filename": row_str(&r, "filename"), "title": row_str(&r, "title"), "media_type": row_str(&r, "media_type"), "mime": row_str(&r, "mime")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearProgressReq { pub confirm: String }

pub async fn clear_progress(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, NasJson(body): NasJson<ClearProgressReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if body.confirm != "CLEAR" { return Err(ApiError::field(trace, "confirm", "确认文本必须为 CLEAR")); }
    let res = sqlx::query("DELETE FROM media_progress WHERE user_id = ?").bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"cleared": res.rows_affected()})))
}

// ---------------- Public media links ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaShareReq { #[serde(default)] pub password: String, pub expires_at: Option<String>, pub max_downloads: Option<i64> }

pub async fn create_media_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<MediaShareReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos { return Err(ApiError::not_found(trace)); }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM media_photos WHERE id = ? AND media_type = 'photo'").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if exists.is_none() { return Err(nf(trace, "照片")); }
    if let Some(exp) = &body.expires_at { if chrono::DateTime::parse_from_rfc3339(exp).is_err() { return Err(ApiError::field(trace, "expires_at", "过期时间必须是 RFC3339 时间")); } }
    if body.max_downloads.is_some_and(|v| v <= 0) { return Err(ApiError::field(trace, "max_downloads", "最大下载次数必须大于 0")); }
    let password_hash = if body.password.is_empty() { None } else {
        if body.password.len() < 6 || body.password.len() > 128 { return Err(ApiError::field(trace, "password", "分享密码长度必须为 6–128")); }
        Some(hash_password(&body.password).map_err(|_| internal(trace))?)
    };
    let token = random_token(24); let link_id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO media_media_links (id, photo_id, token, password_hash, expires_at, max_downloads, download_count, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)")
        .bind(&link_id).bind(&id).bind(&token).bind(&password_hash).bind(&body.expires_at).bind(body.max_downloads).bind(&ctx.user.id).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "create app media share failed"); internal(trace) })?;
    Ok((StatusCode::CREATED, Json(json!({"id": link_id, "token": token, "url": format!("/api/v1/public/media/{token}"), "photo_id": id, "password_required": body.password.is_empty() == false, "expires_at": body.expires_at, "max_downloads": body.max_downloads}))))
}

pub async fn public_media_download(State(state): State<AppState>, AxPath(token): AxPath<String>, Query(q): Query<HashMap<String, String>>, headers: HeaderMap) -> ApiResult<Response> {
    let trace = "";
    let row = sqlx::query("SELECT id, photo_id, password_hash, expires_at, max_downloads, download_count FROM media_media_links WHERE token = ? LIMIT 1")
        .bind(&token).fetch_optional(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load public media link failed"); internal(trace) })?
        .ok_or_else(|| nf(trace, "分享链接"))?;
    if let Some(exp) = row_opt_str(&row, "expires_at") {
        if chrono::DateTime::parse_from_rfc3339(&exp).map(|dt| chrono::Utc::now() >= dt.with_timezone(&chrono::Utc)).unwrap_or(true) {
            return Err(ApiError::new(trace, StatusCode::GONE, "LINAS-APP-SHARE-001", "分享链接已过期", "该分享链接已过期"));
        }
    }
    if let Some(max) = row.try_get::<Option<i64>, _>("max_downloads").ok().flatten() {
        if row.try_get::<i64, _>("download_count").unwrap_or(0) >= max {
            return Err(ApiError::new(trace, StatusCode::GONE, "LINAS-APP-SHARE-002", "分享次数已用完", "该分享链接的下载次数已用完"));
        }
    }
    if let Some(hash) = row_opt_str(&row, "password_hash") {
        let supplied = q.get("password").cloned().unwrap_or_default();
        if supplied.is_empty() { return Err(ApiError::unauthorized(trace, "该分享链接需要提取密码")); }
        if !crate::crypto::verify_password(&supplied, &hash) { return Err(ApiError::unauthorized(trace, "分享密码不正确")); }
    }
    let updated = sqlx::query("UPDATE media_media_links SET download_count = download_count + 1, updated_at = ? WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)")
        .bind(iso_now()).bind(row_str(&row, "id")).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if updated.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::GONE, "LINAS-APP-SHARE-002", "分享次数已用完", "该分享链接的下载次数已用完")); }
    let photo_id = row_str(&row, "photo_id");
    let (path, mime, filename) = photo_file(&state, &photo_id, trace).await?;
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(str::to_string);
    serve_file_stream(&path, &mime, &filename, range.as_deref(), trace, "attachment").await
}

// ---------------- DLNA (Cinema) ----------------

pub async fn get_dlna(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let val: Option<String> = sqlx::query_scalar("SELECT value FROM app_settings WHERE key = 'media.dlna'").fetch_optional(&state.pool).await.unwrap_or(None);
    let cfg: Value = val.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_else(|| json!({"enabled": false, "library_ids": [], "user_groups": [], "port": 8200}));
    let active = priv_exec(&state, "systemctl", &["is-active".into(), "minidlna".into()], None, trace).await.map(|o| o.stdout.trim().to_string()).unwrap_or_else(|_| "unknown".into());
    Ok(Json(json!({"config": cfg, "service_state": active})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlnaReq { pub enabled: bool, #[serde(default)] pub library_ids: Vec<String>, #[serde(default)] pub user_groups: Vec<String>, #[serde(default = "default_port")] pub port: u16 }

pub async fn save_dlna(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, NasJson(body): NasJson<DlnaReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    if ctx.user.role != AppRole::Owner { return Err(ApiError::forbidden(trace, "LINAS-APP-AUTHZ-001", "仅应用所有者可配置 DLNA")); }
    if body.port == 0 { return Err(ApiError::field(trace, "port", "端口必须为 1–65535")); }
    if body.enabled {
        if body.library_ids.is_empty() || body.user_groups.is_empty() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-DLNA-CONFIG", "DLNA 配置不完整", "启用 DLNA 前必须配置媒体库与用户组映射")); }
        let user_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE status = 'active'").fetch_one(&state.pool).await.unwrap_or(0);
        for gid in &body.user_groups {
            let valid = gid == "all" || gid == "全部应用账号" || gid == "应用所有者" || gid == "owner";
            let owner_exists = user_count > 0 && sqlx::query_scalar::<_, i64>("SELECT COUNT(1) FROM users WHERE role = 'owner' AND status = 'active'").fetch_one(&state.pool).await.unwrap_or(0) > 0;
            if !valid && !(gid == "owner" && owner_exists) { return Err(ApiError::field(trace, "user_groups", format!("用户组不存在: {gid}"))); }
        }
        let mut lines = String::from("# Managed by LINAS app media service\nfriendly_name=LINAS NAS\nexpand_wide=yes\ninotify=yes\nnotify_interval=60\n");
        lines.push_str(&format!("port={}\n", body.port));
        let dlna_kind = match state.config.kind { AppKind::Cinema => "V", AppKind::Photos => "P", AppKind::Music => "A" };
        let mut seen = 0usize;
        for lib in &body.library_ids {
            let row = sqlx::query("SELECT mount_path, subpath FROM media_libraries WHERE id = ?").bind(lib).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
            let row = row.ok_or_else(|| ApiError::field(trace, "library_ids", format!("媒体库不存在: {lib}")))?;
            let mount = row_str(&row, "mount_path"); let sub = row_str(&row, "subpath");
            let full = if sub.is_empty() { mount } else { format!("{}/{}", mount.trim_end_matches('/'), sub) };
            if !Path::new(&full).is_dir() { continue; }
            lines.push_str(&format!("media_dir={dlna_kind},{full}\n"));
            seen += 1;
        }
        if seen == 0 { return Err(ApiError::field(trace, "library_ids", "没有可用的媒体库目录")); }
        priv_write_file(&state, "/etc/minidlna.conf", &lines, 0o644, trace).await?;
        let _ = priv_exec(&state, "rm", &["-f".into(), "/var/cache/minidlna/files.db".into()], None, trace).await;
        let start = priv_exec(&state, "systemctl", &["enable".into(), "--now".into(), "minidlna.service".into()], None, trace).await?;
        if !start.ok { return Err(bad_cmd_error(trace, "启动 DLNA 服务", &start)); }
        let _ = priv_exec(&state, "systemctl", &["restart".into(), "minidlna.service".into()], None, trace).await;
    } else {
        let _ = priv_exec(&state, "systemctl", &["disable".into(), "--now".into(), "minidlna.service".into()], None, trace).await;
    }
    let now = iso_now(); let cfg = json!({"enabled": body.enabled, "library_ids": body.library_ids, "user_groups": body.user_groups, "port": body.port});
    sqlx::query("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES ('media.dlna', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at")
        .bind(cfg.to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "save app dlna setting failed"); internal(trace) })?;
    Ok(Json(json!({"saved": true, "config": cfg})))
}

// ---------------- Transcoding ----------------

async fn ffmpeg_available() -> bool {
    tokio::process::Command::new("ffmpeg").arg("-version").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().await.map(|s| s.success()).unwrap_or(false)
}

pub async fn transcode_info(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let (path, mime, _) = photo_file(&state, &id, trace).await?;
    let ffmpeg = ffmpeg_available().await;
    let browser_safe = matches!(mime.as_str(), "video/mp4" | "video/webm") || mime.starts_with("image/") || mime.starts_with("audio/");
    Ok(Json(json!({"id": id, "mime": mime, "path": path.to_string_lossy(), "direct_play": browser_safe, "transcode_available": ffmpeg, "transcode_url": if browser_safe { Value::Null } else if ffmpeg { json!(format!("/api/v1/media/photos/{id}/transcode")) } else { Value::Null }, "error_code": if !browser_safe && !ffmpeg { json!("LINAS-MEDIA-001") } else { Value::Null }})))
}

pub async fn transcode_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let trace = &req.0; require_cap(&ctx, trace, "media.use")?;
    let (path, mime, filename) = photo_file(&state, &id, trace).await?;
    if matches!(mime.as_str(), "video/mp4" | "video/webm") || mime.starts_with("image/") || mime.starts_with("audio/") {
        let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(str::to_string);
        return serve_file_stream(&path, &mime, &filename, range.as_deref(), trace, "inline").await;
    }
    let safe_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    let out_path = format!("/tmp/linas-{}-transcode-{safe_id}.mp4", state.config.kind.key());
    let output = tokio::process::Command::new("ffmpeg")
        .args(["-y", "-i"]).arg(&path)
        .args(["-c:v", "libx264", "-preset", "veryfast", "-c:a", "aac", "-movflags", "frag_keyframe+empty_moov"])
        .arg(&out_path)
        .output().await.map_err(|error| { tracing::error!(error = %error, "spawn ffmpeg failed"); ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-MEDIA-001", "无法播放此媒体格式", "转码不可用或失败，可下载原文件播放") })?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        tracing::error!(stderr = %err.chars().take(500).collect::<String>(), "ffmpeg transcode failed");
        return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-MEDIA-001", "无法播放此媒体格式", "转码不可用或失败，可下载原文件播放"));
    }
    let file = tokio::fs::File::open(&out_path).await.map_err(|_| internal(trace))?;
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "video/mp4").header(header::CACHE_CONTROL, "private, max-age=300").body(Body::from_stream(tokio_util::io::ReaderStream::new(file))).map_err(|_| internal(trace))
}
