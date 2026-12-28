use std::{collections::HashMap, io::Read, path::{Path, PathBuf}};
use sha2::{Digest, Sha256};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, bad_cmd_error, clean_relative, get_setting, iso_now, new_id, priv_exec, priv_call_void, priv_error, priv_raw, require_cap, row_opt_str, row_str, valid_name},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", format!("{what}不存在")) }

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

pub async fn list_libraries(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT l.id, l.name, l.dataset_id, l.subpath, l.enabled, l.created_at, d.mount_path, (SELECT COUNT(1) FROM media_photos p WHERE p.library_id = l.id) AS photo_count FROM media_libraries l LEFT JOIN storage_datasets d ON d.id = l.dataset_id ORDER BY l.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| {
        let mount = row_str(&r, "mount_path"); let sub = row_str(&r, "subpath");
        let full = if sub.is_empty() { mount.clone() } else if mount.is_empty() { sub.clone() } else { format!("{}/{}", mount.trim_end_matches('/'), sub) };
        json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "dataset_id": row_str(&r, "dataset_id"), "subpath": sub, "path": full, "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "photo_count": r.try_get::<i64,_>("photo_count").unwrap_or(0), "created_at": row_str(&r, "created_at")})
    }).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryReq { pub name: String, pub dataset_id: String, #[serde(default)] pub subpath: String, #[serde(default = "default_true")] pub enabled: bool }
fn default_true() -> bool { true }

pub async fn create_library(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<LibraryReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if !valid_name(&body.name, 64) { return Err(ApiError::field(trace, "name", "媒体库名称不合法")); }
    let sub = clean_relative(&body.subpath).map_err(|e| ApiError::field(trace, "subpath", e))?;
    let mount: Option<String> = sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?").bind(&body.dataset_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let mount = mount.ok_or_else(|| nf(trace, "数据集"))?;
    let full = if sub.is_empty() { PathBuf::from(&mount) } else { PathBuf::from(&mount).join(&sub) };
    if !full.is_dir() { return Err(ApiError::field(trace, "subpath", "媒体目录不存在")); }
    let id = new_id(); let now = iso_now();
    let res = sqlx::query("INSERT INTO media_libraries (id, name, dataset_id, subpath, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.dataset_id).bind(&sub).bind(if body.enabled {1} else {0}).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res { if e.to_string().contains("UNIQUE") { return Err(ApiError::conflict(trace, "媒体库名称已存在")); } return Err(internal(trace)); }
    audit_action(&state, &headers, &ctx, "media.library.create", "media_library", Some(&id), json!({"name": body.name, "dataset_id": body.dataset_id})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "path": full.to_string_lossy()}))))
}

pub async fn delete_library(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    let res = sqlx::query("DELETE FROM media_libraries WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体库")); }
    sqlx::query("DELETE FROM media_photos WHERE library_id = ?").bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "media.library.delete", "media_library", Some(&id), json!({})).await;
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

fn scan_directory(root: &Path, max_files: usize) -> (Vec<ScannedMedia>, usize) {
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

pub async fn scan_library(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.operate")?;
    let row = sqlx::query("SELECT l.id, l.dataset_id, l.subpath, d.mount_path FROM media_libraries l JOIN storage_datasets d ON d.id = l.dataset_id WHERE l.id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "媒体库"))?;
    let mount = row_str(&row, "mount_path"); let sub = row_str(&row, "subpath");
    let full = if sub.is_empty() { PathBuf::from(&mount) } else { PathBuf::from(&mount).join(&sub) };
    let root2 = full.clone();
    let (items, visited) = tokio::task::spawn_blocking(move || scan_directory(&root2, 50_000)).await.map_err(|_| internal(trace))?;
    let now = iso_now(); let dataset_id = row_str(&row, "dataset_id");
    let mut added = 0usize; let mut updated = 0usize;
    for item in &items {
        let db_path = if sub.is_empty() { item.path.clone() } else { format!("{}/{}", sub, item.path) };
        let existing: Option<String> = sqlx::query_scalar("SELECT id FROM media_photos WHERE dataset_id = ? AND path = ?").bind(&dataset_id).bind(&db_path).fetch_optional(&state.pool).await.unwrap_or(None);
        if let Some(pid) = existing {
            let _ = sqlx::query("UPDATE media_photos SET library_id = ?, filename = ?, media_type = ?, mime = ?, size_bytes = ?, width = ?, height = ?, duration_seconds = ?, taken_at = ?, title = ?, year = ?, artist = ?, album = ?, sha256 = ?, phash = ?, ai_tags_json = ?, updated_at = ? WHERE id = ?")
                .bind(&id).bind(&item.filename).bind(&item.media_type).bind(&item.mime).bind(item.size).bind(item.width).bind(item.height).bind(item.duration).bind(&item.taken_at).bind(&item.title).bind(item.year).bind(&item.artist).bind(&item.album).bind(&item.sha256).bind(&item.phash).bind(json!(item.tags).to_string()).bind(&now).bind(&pid).execute(&state.pool).await;
            updated += 1;
        } else {
            let _ = sqlx::query("INSERT INTO media_photos (id, library_id, dataset_id, path, filename, media_type, mime, size_bytes, width, height, duration_seconds, taken_at, camera, title, year, artist, album, sha256, phash, ai_tags_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(new_id()).bind(&id).bind(&dataset_id).bind(&db_path).bind(&item.filename).bind(&item.media_type).bind(&item.mime).bind(item.size).bind(item.width).bind(item.height).bind(item.duration).bind(&item.taken_at).bind(&item.camera).bind(&item.title).bind(item.year).bind(&item.artist).bind(&item.album).bind(&item.sha256).bind(&item.phash).bind(json!(item.tags).to_string()).bind(&now).bind(&now).execute(&state.pool).await;
            added += 1;
        }
    }
    audit_action(&state, &headers, &ctx, "media.library.scan", "media_library", Some(&id), json!({"visited": visited, "indexed": items.len()})).await;
    Ok(Json(json!({"library_id": id, "visited": visited, "indexed": items.len(), "added": added, "updated": updated})))
}

fn photo_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": row_str(r, "id"), "library_id": row_str(r, "library_id"), "dataset_id": row_str(r, "dataset_id"),
        "path": row_str(r, "path"), "filename": row_str(r, "filename"), "media_type": row_str(r, "media_type"),
        "mime": row_str(r, "mime"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0),
        "width": r.try_get::<Option<i64>,_>("width").unwrap_or(None), "height": r.try_get::<Option<i64>,_>("height").unwrap_or(None),
        "favorite": r.try_get::<i64,_>("favorite").unwrap_or(0) != 0, "rating": r.try_get::<i64,_>("rating").unwrap_or(0),
        "title": row_str(r, "title"), "year": r.try_get::<Option<i64>,_>("year").unwrap_or(None), "duration_seconds": r.try_get::<Option<f64>,_>("duration_seconds").unwrap_or(None),
        "artist": row_str(r, "artist"), "album": row_str(r, "album"), "sha256": row_str(r, "sha256"), "phash": row_str(r, "phash"),
        "taken_at": row_opt_str(r, "taken_at"), "camera": row_opt_str(r, "camera"),
        "ai_tags": serde_json::from_str::<Value>(&row_str(r, "ai_tags_json")).unwrap_or(json!([])),
        "people": serde_json::from_str::<Value>(&row_str(r, "people_json")).unwrap_or(json!([])),
        "indexed_at": row_opt_str(r, "indexed_at"), "created_at": row_str(r, "created_at"), "updated_at": row_str(r, "updated_at"),
        "stream_url": format!("/api/v1/media/photos/{}/stream", row_str(r, "id")),
    })
}

pub async fn list_photos(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let limit = q.get("limit").or_else(|| q.get("page_size")).and_then(|v| v.parse::<i64>().ok()).unwrap_or(100).clamp(1, 500);
    let offset = q.get("offset").and_then(|v| v.parse::<i64>().ok()).or_else(|| q.get("page").and_then(|v| v.parse::<i64>().ok()).map(|p| (p.max(1) - 1) * limit)).unwrap_or(0).max(0);
    let library_id = q.get("library_id").cloned().unwrap_or_default();
    let media_type = q.get("media_type").cloned().unwrap_or_default();
    let album_id = q.get("album_id").cloned().unwrap_or_default();
    let search = q.get("q").cloned().unwrap_or_default();
    let favorite = q.get("favorite").map(|v| v == "1" || v == "true").unwrap_or(false);
    let mut where_sql = String::from(" WHERE 1=1");
    if favorite { where_sql.push_str(" AND p.favorite = 1"); }
    if !library_id.is_empty() { where_sql.push_str(" AND p.library_id = ?"); }
    if !media_type.is_empty() { where_sql.push_str(" AND p.media_type = ?"); }
    if !album_id.is_empty() { where_sql.push_str(" AND EXISTS (SELECT 1 FROM media_album_items i WHERE i.photo_id = p.id AND i.album_id = ?)"); }
    if !search.is_empty() { where_sql.push_str(" AND (p.filename LIKE ? OR p.title LIKE ? OR p.artist LIKE ? OR p.album LIKE ? OR p.ai_tags_json LIKE ? OR p.people_json LIKE ?)"); }
    let count_sql = format!("SELECT COUNT(1) FROM media_photos p{}", where_sql);
    let list_sql = format!("SELECT p.id, p.library_id, p.dataset_id, p.path, p.filename, p.media_type, p.mime, p.size_bytes, p.width, p.height, p.duration_seconds, p.taken_at, p.camera, p.title, p.year, p.artist, p.album, p.sha256, p.phash, p.favorite, p.rating, p.ai_tags_json, p.people_json, p.indexed_at, p.created_at, p.updated_at FROM media_photos p{} ORDER BY COALESCE(p.taken_at, p.created_at) DESC LIMIT ? OFFSET ?", where_sql);
    let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
    let mut lq = sqlx::query(&list_sql);
    let mut bindings: Vec<String> = Vec::new();
    if !library_id.is_empty() { bindings.push(library_id.clone()); }
    if !media_type.is_empty() { bindings.push(media_type.clone()); }
    if !album_id.is_empty() { bindings.push(album_id.clone()); }
    if !search.is_empty() { let like = format!("%{}%", search.replace('%', "")); for _ in 0..6 { bindings.push(like.clone()); } }
    for b in &bindings { cq = cq.bind(b); lq = lq.bind(b); }
    let total = cq.fetch_one(&state.pool).await.map_err(|_| internal(trace))?;
    let rows = lq.bind(limit).bind(offset).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(photo_json).collect();
    Ok(Json(json!({"items": items, "total": total, "limit": limit, "offset": offset})))
}

async fn photo_file(state: &AppState, id: &str, trace: &str) -> ApiResult<(PathBuf, String, String)> {
    let row = sqlx::query("SELECT p.path, p.mime, d.mount_path FROM media_photos p JOIN storage_datasets d ON d.id = p.dataset_id WHERE p.id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "媒体"))?;
    let rel = clean_relative(&row_str(&row, "path")).map_err(|e| ApiError::bad_request(trace, e))?;
    let root = std::fs::canonicalize(row_str(&row, "mount_path")).map_err(|_| ApiError::conflict(trace, "数据集未挂载"))?;
    let path = root.join(&rel);
    let canonical = std::fs::canonicalize(&path).map_err(|_| nf(trace, "媒体文件"))?;
    if !canonical.starts_with(&root) { return Err(ApiError::forbidden(trace, "LINAS-PATH-001", "路径越界")); }
    Ok((canonical, row_str(&row, "mime"), row_str(&row, "filename")))
}

pub async fn stream_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let (path, mime, filename) = photo_file(&state, &id, trace).await?;
    let meta = tokio::fs::metadata(&path).await.map_err(|_| internal(trace))?;
    let len = meta.len();
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("bytes=")).and_then(|s| s.split(',').next()).map(str::trim);
    let (start, end) = if let Some(r) = range {
        let mut it = r.split('-');
        let s = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let e = it.next().and_then(|v| if v.is_empty() { None } else { v.parse::<u64>().ok() }).unwrap_or(len.saturating_sub(1)).min(len.saturating_sub(1));
        if s > e || s >= len { return Err(ApiError::new(trace, StatusCode::RANGE_NOT_SATISFIABLE, "LINAS-RANGE-001", "范围请求无效", "Range 超出文件长度")); }
        (s, e)
    } else { (0, len.saturating_sub(1)) };
    let length = if len == 0 { 0 } else { end - start + 1 };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(&path).await.map_err(|_| internal(trace))?;
    file.seek(std::io::SeekFrom::Start(start)).await.map_err(|_| internal(trace))?;
    let limited = file.take(length);
    let stream = tokio_util::io::ReaderStream::new(limited);
    let mut builder = Response::builder().status(if range.is_some() { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK })
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, length)
        .header(header::CONTENT_DISPOSITION, format!("inline; filename=\"{}\"", filename.replace('"', "")));
    if range.is_some() { builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}")); }
    builder.body(Body::from_stream(stream)).map_err(|_| internal(trace))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotoUpdateReq { pub ai_tags: Option<Vec<String>>, pub people: Option<Vec<String>>, pub taken_at: Option<String> }

pub async fn update_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<PhotoUpdateReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let now = iso_now();
    let res = sqlx::query("UPDATE media_photos SET ai_tags_json = COALESCE(?, ai_tags_json), people_json = COALESCE(?, people_json), taken_at = COALESCE(?, taken_at), updated_at = ? WHERE id = ?")
        .bind(body.ai_tags.as_ref().map(|v| json!(sanitize_tags(v)).to_string())).bind(body.people.as_ref().map(|v| json!(sanitize_tags(v)).to_string())).bind(&body.taken_at).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体")); }
    audit_action(&state, &headers, &ctx, "media.photo.update", "media_photo", Some(&id), json!({})).await;
    Ok(Json(json!({"updated": true, "id": id})))
}

fn sanitize_tags(v: &[String]) -> Vec<String> { v.iter().map(|s| s.trim().chars().take(64).collect::<String>()).filter(|s| !s.is_empty()).take(32).collect() }

pub async fn delete_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let res = sqlx::query("DELETE FROM media_photos WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体")); }
    sqlx::query("DELETE FROM media_album_items WHERE photo_id = ?").bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "media.photo.deindex", "media_photo", Some(&id), json!({"original_preserved": true})).await;
    Ok(Json(json!({"deleted": true, "id": id, "original_preserved": true})))
}

pub async fn ai_index(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.operate")?;
    if get_setting(&state.pool, "ai.index_paused").await.and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(crate::error::ApiError::new(trace, StatusCode::CONFLICT, "LINAS-AI-INDEX-PAUSED", "AI 索引已暂停", "请在模型与 AI 索引页面恢复索引后再试"));
    }
    let rows = sqlx::query("SELECT p.id, p.filename, p.media_type, p.width, p.height, d.mount_path FROM media_photos p LEFT JOIN storage_datasets d ON d.id = p.dataset_id ORDER BY p.created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut photo_rows = Vec::new();
    let mut job_inputs = String::new();
    let mut technical_only = 0usize;
    for r in &rows {
        let id = row_str(r, "id"); let filename = row_str(r, "filename"); let kind = row_str(r, "media_type");
        if kind == "photo" {
            if let Some(mount) = row_opt_str(r, "mount_path") {
                let full = Path::new(&mount).join(&filename);
                if full.is_file() { job_inputs.push_str(&full.to_string_lossy()); job_inputs.push('\n'); photo_rows.push((id, filename, full.to_string_lossy().to_string(), r.try_get::<Option<i64>,_>("width").ok().flatten(), r.try_get::<Option<i64>,_>("height").ok().flatten())); continue; }
            }
        }
        // Non-photo assets keep factual media-type/orientation tags; semantic vision is only applied to real photos.
        let tags = vec![if kind == "video" { "视频" } else { "音乐" }];
        let _ = sqlx::query("UPDATE media_photos SET ai_tags_json = ?, indexed_at = ?, updated_at = ? WHERE id = ?").bind(json!(tags).to_string()).bind(iso_now()).bind(iso_now()).bind(&id).execute(&state.pool).await;
        technical_only += 1;
    }
    let mut semantic_indexed = 0usize; let mut failed = 0usize; let mut total_faces = 0usize; let mut paused_after = false;
    if !photo_rows.is_empty() {
        let mut child = tokio::process::Command::new("/usr/bin/python3").arg("/usr/lib/linas/vision_index.py").env("LINAS_HOST_DB_PATH", state.config.db_path()).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().map_err(|e| { tracing::error!(error=%e,"spawn vision worker failed"); internal(trace) })?;
        let mut stdin = child.stdin.take().ok_or_else(|| internal(trace))?;
        let writer = tokio::spawn(async move { use tokio::io::AsyncWriteExt; if let Err(e) = stdin.write_all(job_inputs.as_bytes()).await { tracing::debug!(error=%e, "vision worker input closed early"); } });
        let output = child.wait_with_output().await.map_err(|_| internal(trace))?;
        let _ = writer.await;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            tracing::error!(stderr=%err, "vision worker exited with failure");
            return Err(ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-VISION-UNAVAILABLE", "本地视觉推理组件不可用", format!("推理脚本失败：{}", err.chars().take(300).collect::<String>())));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let by_path: std::collections::HashMap<String, &(String,String,String,Option<i64>,Option<i64>)> = photo_rows.iter().map(|x| (x.2.clone(), x)).collect();
        // Existing cluster embeddings allow incremental face grouping across indexing runs.
        let existing_faces = sqlx::query("SELECT cluster_id, embedding_json FROM media_faces ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
        let mut cluster_vectors: Vec<(String, Vec<f64>)> = existing_faces.into_iter().filter_map(|r| { let cid = row_str(&r,"cluster_id"); serde_json::from_str::<Vec<f64>>(&row_str(&r,"embedding_json")).ok().map(|v| (cid,v)) }).collect();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { failed += 1; continue; };
            let path = v["path"].as_str().unwrap_or(""); let Some(photo) = by_path.get(path) else { failed += 1; continue; };
            let (pid, filename, _full, width, height) = photo;
            if !v["ok"].as_bool().unwrap_or(false) { failed += 1; tracing::warn!(filename=%filename, error=%v["error"].as_str().unwrap_or(""), "vision decode failed"); continue; }
            let mut tags: Vec<String> = v["tags"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            if let (Some(w), Some(h)) = (width, height) { tags.push(if w > h { "横图".into() } else if h > w { "竖图".into() } else { "方图".into() }); }
            let now = iso_now(); let _ = sqlx::query("DELETE FROM media_faces WHERE photo_id = ?").bind(pid).execute(&state.pool).await;
            let mut people_names = Vec::new();
            if let Some(faces) = v["faces"].as_array() {
                for (idx, face) in faces.iter().enumerate() {
                    let Ok(emb) = serde_json::from_value::<Vec<f64>>(face["embedding"].clone()) else { continue; };
                    if emb.len() != 128 { continue; }
                    let mut best: Option<(String, f64)> = None;
                    for (cid, vec) in &cluster_vectors { if vec.len() != emb.len() { continue; } let cos: f64 = vec.iter().zip(emb.iter()).map(|(a,b)| a*b).sum(); if best.as_ref().is_none_or(|(_,s)| cos > *s) { best = Some((cid.clone(), cos)); } }
                    let cluster_id = if let Some((cid, score)) = best { if score >= 0.40 { cid } else { let cid = new_id(); let count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_people").fetch_one(&state.pool).await.unwrap_or(0); let _ = sqlx::query("INSERT OR IGNORE INTO media_people (id, user_id, name, state, created_at, updated_at) VALUES (?, '', ?, 'active', ?, ?)").bind(&cid).bind(format!("人物 {}", count + 1)).bind(&now).bind(&now).execute(&state.pool).await; cid } } else { let cid = new_id(); let count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_people").fetch_one(&state.pool).await.unwrap_or(0); let _ = sqlx::query("INSERT OR IGNORE INTO media_people (id, user_id, name, state, created_at, updated_at) VALUES (?, '', ?, 'active', ?, ?)").bind(&cid).bind(format!("人物 {}", count + 1)).bind(&now).bind(&now).execute(&state.pool).await; cid };
                    let face_id = new_id();
                    let _ = sqlx::query("INSERT INTO media_faces (id, photo_id, face_index, bbox_json, embedding_json, cluster_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(&face_id).bind(pid).bind(idx as i64).bind(face["bbox"].to_string()).bind(json!(emb).to_string()).bind(&cluster_id).bind(&now).bind(&now).execute(&state.pool).await;
                    if !cluster_vectors.iter().any(|(c,_)| c == &cluster_id) { cluster_vectors.push((cluster_id.clone(), emb.clone())); }
                    let pname: Option<String> = sqlx::query_scalar("SELECT name FROM media_people WHERE id = ?").bind(&cluster_id).fetch_optional(&state.pool).await.unwrap_or(None);
                    if let Some(n) = pname { if !people_names.contains(&n) { people_names.push(n); } }
                    total_faces += 1;
                }
            }
            let _ = sqlx::query("UPDATE media_photos SET ai_tags_json = ?, people_json = ?, ai_model = 'mobilenetv2-7+yunet+sface', indexed_at = ?, updated_at = ? WHERE id = ?").bind(json!(tags).to_string()).bind(json!(people_names).to_string()).bind(&now).bind(&now).bind(pid).execute(&state.pool).await;
            semantic_indexed += 1;
        }
        paused_after = get_setting(&state.pool, "ai.index_paused").await.and_then(|v| v.as_bool()).unwrap_or(false);
        if paused_after { tracing::info!(processed = semantic_indexed, total = photo_rows.len(), "AI index paused after current photo"); }
    }
    Ok(Json(json!({"indexed": rows.len(), "semantic_indexed": semantic_indexed, "technical_only": technical_only, "faces_indexed": total_faces, "failed": failed, "paused": paused_after, "remaining": if paused_after { photo_rows.len().saturating_sub(semantic_indexed + failed) } else { 0 }, "model": "mobilenetv2-7+yunet+sface", "indexed_at": iso_now(), "originals_modified": false})))
}

pub async fn list_albums(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT a.id, a.name, a.description, a.cover_photo_id, a.owner_id, a.created_at, (SELECT COUNT(1) FROM media_album_items i WHERE i.album_id = a.id) AS item_count FROM media_albums a WHERE a.owner_id = '' OR a.owner_id = ? OR ? = 'owner' OR EXISTS (SELECT 1 FROM media_album_shares s WHERE s.album_id = a.id AND ((s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id IN (SELECT group_id FROM group_members WHERE user_id = ?)))) ORDER BY a.created_at ASC")
        .bind(&ctx.user.id).bind(ctx.effective_role.as_str()).bind(&ctx.user.id).bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "description": row_str(&r,"description"), "cover_photo_id": row_opt_str(&r,"cover_photo_id"), "owner_id": row_str(&r,"owner_id"), "mine": row_str(&r,"owner_id") == ctx.user.id, "item_count": r.try_get::<i64,_>("item_count").unwrap_or(0), "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumReq { pub name: String, #[serde(default)] pub description: String }

pub async fn create_album(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<AlbumReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    if !valid_name(&body.name, 80) { return Err(ApiError::field(trace, "name", "相册名称不合法")); }
    let id = new_id(); let now = iso_now();
    let res = sqlx::query("INSERT INTO media_albums (id, name, description, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(&id).bind(&body.name).bind(&body.description).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res { if e.to_string().contains("UNIQUE") { return Err(ApiError::conflict(trace, "相册已存在")); } return Err(internal(trace)); }
    audit_action(&state, &headers, &ctx, "media.album.create", "media_album", Some(&id), json!({"name": body.name})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name}))))
}

async fn album_write(state: &AppState, ctx: &crate::auth::AuthContext, id: &str, trace: &str) -> ApiResult<()> {
    let row = sqlx::query("SELECT owner_id FROM media_albums WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "相册"))?;
    let owner = row_str(&row, "owner_id");
    if owner == ctx.user.id || owner.is_empty() || ctx.effective_role == crate::auth::Role::Owner { return Ok(()); }
    let edit: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_album_shares s WHERE s.album_id = ? AND s.permission = 'edit' AND ((s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id IN (SELECT group_id FROM group_members WHERE user_id = ?)))").bind(id).bind(&ctx.user.id).bind(&ctx.user.id).fetch_one(&state.pool).await.unwrap_or(0);
    if edit > 0 { Ok(()) } else { Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "无权修改该相册")) }
}

pub async fn delete_album(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let owner = owner.ok_or_else(|| nf(trace, "相册"))?;
    if !owner.is_empty() && owner != ctx.user.id && ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅相册所有者可删除")); }
    let res = sqlx::query("DELETE FROM media_albums WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "相册")); }
    sqlx::query("DELETE FROM media_album_items WHERE album_id = ?").bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "media.album.delete", "media_album", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumItemReq { pub photo_id: String }

pub async fn add_album_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<AlbumItemReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    album_write(&state, &ctx, &id, trace).await?;
    let photo: Option<String> = sqlx::query_scalar("SELECT id FROM media_photos WHERE id = ?").bind(&body.photo_id).fetch_optional(&state.pool).await.unwrap_or(None);
    if photo.is_none() { return Err(nf(trace, "照片")); }
    sqlx::query("INSERT OR IGNORE INTO media_album_items (album_id, photo_id, created_at) VALUES (?, ?, ?)").bind(&id).bind(&body.photo_id).bind(iso_now()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let _ = sqlx::query("UPDATE media_albums SET cover_photo_id = COALESCE(cover_photo_id, ?), updated_at = ? WHERE id = ?").bind(&body.photo_id).bind(iso_now()).bind(&id).execute(&state.pool).await;
    Ok(Json(json!({"added": true})))
}

pub async fn remove_album_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath((id, photo_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    album_write(&state, &ctx, &id, trace).await?;
    sqlx::query("DELETE FROM media_album_items WHERE album_id = ? AND photo_id = ?").bind(&id).bind(&photo_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

pub async fn get_dlna(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let val: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'media.dlna'").fetch_optional(&state.pool).await.unwrap_or(None);
    let cfg: Value = val.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_else(|| json!({"enabled": false, "library_ids": [], "user_groups": [], "port": 8200, "allowed_clients": []}));
    let active = priv_raw(&state, "GetDlnaStatus", "global".to_string()).await.unwrap_or_else(|_| "unknown".into());
    let hostname = state.config.hostname.replace(['\n','\r'], "");
    let ids: Vec<String> = cfg["library_ids"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let mut libraries: Vec<Value> = Vec::new();
    for id in &ids { let row = sqlx::query("SELECT id,name,enabled FROM media_libraries WHERE id=?").bind(id).fetch_optional(&state.pool).await.ok().flatten(); if let Some(r) = row { libraries.push(json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0})); } }
    Ok(Json(json!({"config": cfg, "service_state": active, "service_name": format!("LINAS Media ({hostname})"), "hostname": hostname, "libraries": libraries})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlnaReq { pub enabled: bool, #[serde(default)] pub library_ids: Vec<String>, #[serde(default)] pub user_groups: Vec<String>, #[serde(default = "default_port")] pub port: u16, #[serde(default)] pub allowed_clients: Vec<String> }
fn default_port() -> u16 { 8200 }

pub async fn save_dlna(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<DlnaReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "storage.manage")?;
    if body.port < 1 { return Err(ApiError::field(trace, "port", "端口必须在 1–65535 之间")); }
    if body.enabled {
        let apps = get_setting(&state.pool, "media.dlna.apps").await.unwrap_or(Value::Null);
        for app in ["cinema", "photos", "music"] {
            if apps[app]["enabled"].as_bool() == Some(true) && apps[app]["port"].as_u64() == Some(body.port as u64) {
                return Err(ApiError::field(trace, "port", format!("端口 {} 已被 {} 应用 DLNA 实例使用，请更换端口", body.port, app)));
            }
        }
        if body.library_ids.is_empty() || body.user_groups.is_empty() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-DLNA-CONFIG", "DLNA 配置不完整", "启用 DLNA 前必须配置媒体库与用户组映射")); }
        if body.library_ids.len() > 64 || body.user_groups.len() > 64 { return Err(ApiError::field(trace, "library_ids", "媒体库或用户组数量超出限制")); }
        let mut seen_ids = std::collections::HashSet::new(); if body.library_ids.iter().any(|id| id.trim().is_empty() || !seen_ids.insert(id)) { return Err(ApiError::field(trace, "library_ids", "媒体库 ID 不能为空或重复")); }
        for gid in &body.user_groups { let exists: Option<String> = sqlx::query_scalar("SELECT id FROM groups WHERE id = ? OR name = ?").bind(gid).bind(gid).fetch_optional(&state.pool).await.unwrap_or(None); if exists.is_none() { return Err(ApiError::field(trace, "user_groups", format!("用户组不存在: {gid}"))); } }
        if body.allowed_clients.len() > 64 { return Err(ApiError::field(trace, "allowed_clients", "客户端白名单最多 64 项")); }
        let mut seen_clients = std::collections::HashSet::new();
        for cidr in &body.allowed_clients {
            let cidr = cidr.trim();
            if !crate::network::valid_client_cidr(cidr) { return Err(ApiError::field(trace, "allowed_clients", format!("非法客户端 IP/CIDR（不可使用 0 前缀）: {cidr}"))); }
            if !seen_clients.insert(cidr.to_string()) { return Err(ApiError::field(trace, "allowed_clients", format!("客户端白名单重复: {cidr}"))); }
        }
        let mut entries: Vec<(String, String)> = Vec::new();
        let mut seen = 0usize;
        for lib in &body.library_ids {
            let row = sqlx::query("SELECT l.subpath, l.enabled, l.kind, d.mount_path FROM media_libraries l JOIN storage_datasets d ON d.id = l.dataset_id WHERE l.id = ?").bind(lib).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
            let row = row.ok_or_else(|| ApiError::field(trace, "library_ids", format!("媒体库不存在: {lib}")))?;
            if row.try_get::<i64,_>("enabled").unwrap_or(1) == 0 { return Err(ApiError::field(trace, "library_ids", format!("媒体库已停用: {lib}"))); }
            let mount = row_str(&row, "mount_path"); let sub = row_str(&row, "subpath");
            let full = if sub.is_empty() { mount } else { format!("{}/{}", mount.trim_end_matches('/'), sub) };
            if !Path::new(&full).is_dir() { continue; }
            // 只把媒体库声明的类型写入 MiniDLNA；混合库才同时暴露 V/P/A，避免照片库被当成视频或音乐目录扫描。
            let library_kind = row_str(&row, "kind").to_ascii_lowercase();
            let dlna_kinds: Vec<&str> = match library_kind.as_str() {
                "video" | "videos" | "movie" | "movies" => vec!["V"],
                "photo" | "photos" | "image" | "images" => vec!["P"],
                "audio" | "music" => vec!["A"],
                _ => vec!["V", "P", "A"],
            };
            for kind in dlna_kinds { entries.push((kind.to_string(), full.clone())); }
            seen += 1;
        }
        if seen == 0 { return Err(ApiError::field(trace, "library_ids", "没有可用的媒体库目录")); }
        let friendly = format!("LINAS Media ({})", state.config.hostname.replace(['\n','\r'], ""));
        priv_call_void(&state, "ApplyDlna", ("global".to_string(), true, body.port, entries, true, friendly)).await.map_err(|e| priv_error(trace, "ApplyDlna", e))?;    } else {
        let friendly = format!("LINAS Media ({})", state.config.hostname.replace(['\n','\r'], ""));
        priv_call_void(&state, "ApplyDlna", ("global".to_string(), false, body.port, Vec::<(String, String)>::new(), true, friendly)).await.map_err(|e| priv_error(trace, "ApplyDlna", e))?;
    }
    let now = iso_now(); let cfg = json!({"enabled": body.enabled, "library_ids": body.library_ids, "user_groups": body.user_groups, "port": body.port, "allowed_clients": body.allowed_clients.iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect::<Vec<_>>()});
    let previous: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'media.dlna'").fetch_optional(&state.pool).await.unwrap_or(None);
    if sqlx::query("INSERT INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version) VALUES (?, 'media.dlna', ?, 0, ?, ?, 1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at, version = version + 1")
        .bind(new_id()).bind(cfg.to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.is_err() {
        let restored = restore_dlna_config(&state, previous.as_deref(), trace).await;
        tracing::warn!(restored, "保存 DLNA 配置失败，已尝试恢复旧 MiniDLNA 配置");
        return Err(internal(trace));
    }
    // F-48：DLNA 端口按客户端白名单经 nftables 过滤；失败则同时回退数据库与 MiniDLNA 配置，避免服务实际端口与持久化/防火墙状态不一致。
    if let Err(error) = crate::network::apply_firewall(&state, trace).await {
        match previous.as_deref() {
            Some(prev) => { if let Err(e) = sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'media.dlna'").bind(prev).execute(&state.pool).await { tracing::error!(%e, "回滚 media.dlna 设置失败"); } }
            None => { if let Err(e) = sqlx::query("DELETE FROM system_settings WHERE key = 'media.dlna'").execute(&state.pool).await { tracing::error!(%e, "删除新 media.dlna 设置失败"); } }
        }
        let restored = restore_dlna_config(&state, previous.as_deref(), trace).await;
        tracing::warn!(restored, "应用 DLNA 防火墙失败，已回滚旧配置");
        return Err(error);
    }
    audit_action(&state, &headers, &ctx, "media.dlna.save", "media_dlna", None, cfg.clone()).await;
    Ok(Json(json!({"saved": true, "config": cfg})))
}

/// 按旧的 `media.dlna` JSON 重新下发 MiniDLNA 配置（包含 enable/disable），仅用于保存失败后的回滚。
async fn restore_dlna_config(state: &AppState, previous: Option<&str>, trace: &str) -> bool {
    let prev: Value = previous.and_then(|raw| serde_json::from_str(raw).ok()).unwrap_or(Value::Null);
    let enabled = prev["enabled"].as_bool().unwrap_or(false);
    let port = prev["port"].as_u64().filter(|p| (1..=65535).contains(p)).unwrap_or(8200) as u16;
    let friendly = format!("LINAS Media ({})", state.config.hostname.replace(['\n', '\r'], ""));
    let mut entries: Vec<(String, String)> = Vec::new();
    if enabled {
        for lib in prev["library_ids"].as_array().cloned().unwrap_or_default() {
            let Some(id) = lib.as_str() else { continue; };
            let Ok(Some(row)) = sqlx::query("SELECT l.subpath, l.kind, d.mount_path FROM media_libraries l JOIN storage_datasets d ON d.id = l.dataset_id WHERE l.id = ?")
                .bind(id).fetch_optional(&state.pool).await else { continue; };
            let mount = row_str(&row, "mount_path"); let sub = row_str(&row, "subpath");
            let full = if sub.is_empty() { mount } else { format!("{}/{}", mount.trim_end_matches('/'), sub) };
            if !Path::new(&full).is_dir() { continue; }
            let kinds: Vec<&str> = match row_str(&row, "kind").to_ascii_lowercase().as_str() {
                "video" | "videos" | "movie" | "movies" => vec!["V"],
                "photo" | "photos" | "image" | "images" => vec!["P"],
                "audio" | "music" => vec!["A"],
                _ => vec!["V", "P", "A"],
            };
            for kind in kinds { entries.push((kind.to_string(), full.clone())); }
        }
    }
    let body = ("global".to_string(), enabled, port, entries, true, friendly);
    priv_call_void(state, "ApplyDlna", body).await.map_err(|e| { tracing::warn!(error = ?e, "回滚 MiniDLNA 配置失败"); e }).is_ok()
}

pub async fn transcode_info(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let (path, mime, _) = photo_file(&state, &id, trace).await?;
    let ffmpeg = priv_exec(&state, "ffmpeg", &["-version".into()], None, trace).await.map(|o| o.ok).unwrap_or(false);
    let browser_safe = matches!(mime.as_str(), "video/mp4" | "video/webm") || mime.starts_with("image/") || mime.starts_with("audio/");
    Ok(Json(json!({"id": id, "mime": mime, "path": path.to_string_lossy(), "direct_play": browser_safe, "transcode_available": ffmpeg, "transcode_url": if browser_safe { Value::Null } else if ffmpeg { json!(format!("/api/v1/media/photos/{id}/transcode")) } else { Value::Null }, "error_code": if !browser_safe && !ffmpeg { json!("LINAS-MEDIA-001") } else { Value::Null }})))
}

pub async fn transcode_photo(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let (path, mime, _) = photo_file(&state, &id, trace).await?;
    if matches!(mime.as_str(), "video/mp4" | "video/webm") || mime.starts_with("image/") || mime.starts_with("audio/") {
        return stream_photo(State(state), Extension(req), headers, ctx, AxPath(id)).await;
    }
    let out_path = format!("/tmp/linas-transcode-{id}.mp4");
    let out = priv_exec(&state, "ffmpeg", &["-y".into(), "-i".into(), path.to_string_lossy().to_string(), "-c:v".into(), "libx264".into(), "-preset".into(), "veryfast".into(), "-c:a".into(), "aac".into(), "-movflags".into(), "frag_keyframe+empty_moov".into(), out_path.clone()], None, trace).await?;
    if !out.ok { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-MEDIA-001", "无法播放此媒体格式", "转码不可用或失败，可下载原文件播放")); }
    let file = tokio::fs::File::open(&out_path).await.map_err(|_| internal(trace))?;
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "video/mp4").header(header::CACHE_CONTROL, "private, max-age=300").body(Body::from_stream(tokio_util::io::ReaderStream::new(file))).map_err(|_| internal(trace))
}
