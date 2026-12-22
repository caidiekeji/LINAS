use std::collections::HashMap;

use axum::{Extension, Json, extract::{Path as AxPath, Query, State}, http::{HeaderMap, StatusCode}};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    crypto::{hash_password, random_token},
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, iso_now, new_id, require_cap, row_opt_str, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }

fn popcount(mut v: u64) -> u32 { let mut n = 0; while v != 0 { v &= v - 1; n += 1; } n }

fn hamming(a: &str, b: &str) -> Option<u32> {
    if a.len() != 16 || b.len() != 16 { return None; }
    Some(popcount(u64::from_str_radix(a, 16).ok()? ^ u64::from_str_radix(b, 16).ok()?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FavoriteReq { pub favorite: bool }

pub async fn set_favorite(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<FavoriteReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let res = sqlx::query("UPDATE media_photos SET favorite = ?, updated_at = ? WHERE id = ?").bind(if body.favorite { 1 } else { 0 }).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "媒体")); }
    audit_action(&state, &headers, &ctx, "media.favorite.set", "media_photo", Some(&id), json!({"favorite": body.favorite})).await;
    Ok(Json(json!({"id": id, "favorite": body.favorite})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaylistReq { pub name: String, #[serde(default)] pub is_public: bool }

pub async fn list_playlists(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT p.id, p.owner_id, p.name, p.is_public, p.created_at, (SELECT COUNT(1) FROM media_playlist_items i WHERE i.playlist_id = p.id) AS track_count FROM media_playlists p WHERE p.owner_id = ? OR p.is_public = 1 ORDER BY p.created_at DESC")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "owner_id": row_str(&r,"owner_id"), "name": row_str(&r,"name"), "is_public": r.try_get::<i64,_>("is_public").unwrap_or(0) != 0, "track_count": r.try_get::<i64,_>("track_count").unwrap_or(0), "mine": row_str(&r,"owner_id") == ctx.user.id, "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_playlist(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<PlaylistReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 { return Err(ApiError::field(trace, "name", "歌单名称长度必须为 1–64")); }
    let id = new_id(); let now = iso_now();
    let res = sqlx::query("INSERT INTO media_playlists (id, owner_id, name, is_public, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&ctx.user.id).bind(name).bind(if body.is_public { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res { if e.to_string().contains("UNIQUE") { return Err(ApiError::conflict(trace, "已有同名歌单")); } return Err(internal(trace)); }
    audit_action(&state, &headers, &ctx, "media.playlist.create", "media_playlist", Some(&id), json!({"name": name})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": name, "is_public": body.is_public}))))
}

async fn playlist_access(state: &AppState, ctx: &crate::auth::AuthContext, id: &str, write: bool, trace: &str) -> ApiResult<sqlx::sqlite::SqliteRow> {
    let row = sqlx::query("SELECT id, owner_id, name, is_public FROM media_playlists WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "歌单"))?;
    let mine = row_str(&row, "owner_id") == ctx.user.id;
    if !mine && (write || row.try_get::<i64,_>("is_public").unwrap_or(0) == 0) { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", if write { "仅歌单所有者可修改" } else { "无权查看该歌单" })); }
    Ok(row)
}

pub async fn delete_playlist(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    sqlx::query("DELETE FROM media_playlists WHERE id = ? AND owner_id = ?").bind(&id).bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "media.playlist.delete", "media_playlist", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaylistItemReq { pub photo_id: String }

pub async fn add_playlist_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<PlaylistItemReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    let kind: Option<String> = sqlx::query_scalar("SELECT media_type FROM media_photos WHERE id = ?").bind(&body.photo_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if kind.as_deref() != Some("audio") { return Err(ApiError::field(trace, "photo_id", "歌单只能添加音频条目")); }
    let pos: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(position), 0) + 1 FROM media_playlist_items WHERE playlist_id = ?").bind(&id).fetch_one(&state.pool).await.unwrap_or(1);
    sqlx::query("INSERT OR IGNORE INTO media_playlist_items (playlist_id, photo_id, position, created_at) VALUES (?, ?, ?, ?)").bind(&id).bind(&body.photo_id).bind(pos).bind(iso_now()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    sqlx::query("UPDATE media_playlists SET updated_at = ? WHERE id = ?").bind(iso_now()).bind(&id).execute(&state.pool).await.ok();
    Ok(Json(json!({"added": true, "playlist_id": id, "photo_id": body.photo_id})))
}

pub async fn list_playlist_items(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    playlist_access(&state, &ctx, &id, false, trace).await?;
    let rows = sqlx::query("SELECT p.id, p.filename, p.title, p.artist, p.album, p.mime, p.size_bytes, p.duration_seconds, p.favorite, p.rating, p.ai_tags_json, p.people_json, p.taken_at, p.indexed_at, p.created_at, p.updated_at, i.position FROM media_playlist_items i JOIN media_photos p ON p.id = i.photo_id WHERE i.playlist_id = ? ORDER BY i.position ASC")
        .bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "filename": row_str(&r,"filename"), "title": row_str(&r,"title"), "artist": row_str(&r,"artist"), "album": row_str(&r,"album"), "mime": row_str(&r,"mime"), "duration_seconds": r.try_get::<Option<f64>,_>("duration_seconds").ok().flatten(), "position": r.try_get::<i64,_>("position").unwrap_or(0), "stream_url": format!("/api/v1/media/photos/{}/stream", row_str(&r,"id"))})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn remove_playlist_item(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath((id, photo_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    sqlx::query("DELETE FROM media_playlist_items WHERE playlist_id = ? AND photo_id = ?").bind(&id).bind(&photo_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressReq { pub position_seconds: f64, pub duration_seconds: Option<f64> }

pub async fn save_progress(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ProgressReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    if !body.position_seconds.is_finite() || body.position_seconds < 0.0 { return Err(ApiError::field(trace, "position_seconds", "播放位置必须是非负数")); }
    let stored_duration: Option<f64> = sqlx::query_scalar("SELECT duration_seconds FROM media_photos WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.flatten();
    let duration = body.duration_seconds.filter(|v| v.is_finite() && *v > 0.0).or(stored_duration).unwrap_or(0.0);
    let position = if duration > 0.0 { body.position_seconds.min(duration) } else { body.position_seconds };
    let played = duration > 0.0 && position / duration > 0.95;
    let now = iso_now();
    sqlx::query("INSERT INTO media_progress (user_id, photo_id, position_seconds, duration_seconds, played, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, photo_id) DO UPDATE SET position_seconds = excluded.position_seconds, duration_seconds = excluded.duration_seconds, played = excluded.played, updated_at = excluded.updated_at")
        .bind(&ctx.user.id).bind(&id).bind(position).bind(duration).bind(if played {1} else {0}).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"photo_id": id, "position_seconds": position, "duration_seconds": duration, "played": played, "resume_from_start": played || position < duration * 0.05})))
}

pub async fn list_progress(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<HashMap<String,String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let continue_only = q.get("continue").map(|v| v == "1" || v == "true").unwrap_or(false);
    let rows = if continue_only {
        sqlx::query("SELECT g.photo_id, g.position_seconds, g.duration_seconds, g.played, g.updated_at, p.filename, p.title, p.media_type, p.mime FROM media_progress g JOIN media_photos p ON p.id = g.photo_id WHERE g.user_id = ? AND g.played = 0 AND g.position_seconds > 0 ORDER BY g.updated_at DESC").bind(&ctx.user.id).fetch_all(&state.pool).await
    } else {
        sqlx::query("SELECT g.photo_id, g.position_seconds, g.duration_seconds, g.played, g.updated_at, p.filename, p.title, p.media_type, p.mime FROM media_progress g JOIN media_photos p ON p.id = g.photo_id WHERE g.user_id = ? ORDER BY g.updated_at DESC").bind(&ctx.user.id).fetch_all(&state.pool).await
    }.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"photo_id": row_str(&r,"photo_id"), "position_seconds": r.try_get::<f64,_>("position_seconds").unwrap_or(0.0), "duration_seconds": r.try_get::<f64,_>("duration_seconds").unwrap_or(0.0), "played": r.try_get::<i64,_>("played").unwrap_or(0) != 0, "updated_at": row_str(&r,"updated_at"), "filename": row_str(&r,"filename"), "title": row_str(&r,"title"), "media_type": row_str(&r,"media_type"), "mime": row_str(&r,"mime")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearProgressReq { pub confirm: String }

pub async fn clear_progress(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ClearProgressReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    if body.confirm != "CLEAR" { return Err(ApiError::field(trace, "confirm", "确认文本必须为 CLEAR")); }
    let res = sqlx::query("DELETE FROM media_progress WHERE user_id = ?").bind(&ctx.user.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "media.progress.clear", "media_progress", Some(&ctx.user.id), json!({"deleted": res.rows_affected()})).await;
    Ok(Json(json!({"cleared": res.rows_affected()})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaShareReq { #[serde(default)] pub password: String, pub expires_at: Option<String>, pub max_downloads: Option<i64> }

pub async fn create_media_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<MediaShareReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "shares.manage")?;
    let row = sqlx::query("SELECT dataset_id, path, media_type FROM media_photos WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "媒体"))?;
    if row_str(&row, "media_type") == "episode" { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-MEDIA-001", "剧集与多文件条目不可创建单一外链", "仅支持单个文件分享")); }
    if let Some(exp) = &body.expires_at { if chrono::DateTime::parse_from_rfc3339(exp).is_err() { return Err(ApiError::field(trace, "expires_at", "过期时间必须是 RFC3339 时间")); } }
    if body.max_downloads.is_some_and(|v| v <= 0) { return Err(ApiError::field(trace, "max_downloads", "最大下载次数必须大于 0")); }
    let password_hash = if body.password.is_empty() { None } else { if body.password.len() < 6 || body.password.len() > 128 { return Err(ApiError::field(trace, "password", "分享密码长度必须为 6–128")); } Some(hash_password(&body.password).map_err(|_| internal(trace))?) };
    let token = random_token(24); let link_id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO share_links (id, token, dataset_id, subpath, password_hash, expires_at, max_downloads, download_count, allow_upload, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)")
        .bind(&link_id).bind(&token).bind(row_str(&row,"dataset_id")).bind(row_str(&row,"path")).bind(&password_hash).bind(&body.expires_at).bind(body.max_downloads).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "media.share.create", "media_photo", Some(&id), json!({"link_id": link_id, "expires_at": body.expires_at})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": link_id, "token": token, "url": format!("/s/{token}"), "photo_id": id, "expires_at": body.expires_at, "max_downloads": body.max_downloads}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumShareReq { pub subject_type: String, pub subject_id: String, pub permission: String }

pub async fn share_album(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<AlbumShareReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let owner = owner.ok_or_else(|| nf(trace, "相册"))?;
    if owner != ctx.user.id && ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅相册所有者可共享")); }
    if !matches!(body.subject_type.as_str(), "user" | "group") || !matches!(body.permission.as_str(), "view" | "edit") { return Err(ApiError::field(trace, "subject_type", "subject_type 支持 user/group，permission 支持 view/edit")); }
    let exists: i64 = if body.subject_type == "user" { sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE id = ? AND status = 'active'").bind(&body.subject_id).fetch_one(&state.pool).await.unwrap_or(0) } else { sqlx::query_scalar("SELECT COUNT(1) FROM groups WHERE id = ?").bind(&body.subject_id).fetch_one(&state.pool).await.unwrap_or(0) };
    if exists == 0 { return Err(ApiError::field(trace, "subject_id", "共享对象不存在或已停用")); }
    let sid = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO media_album_shares (id, album_id, subject_type, subject_id, permission, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(album_id, subject_type, subject_id) DO UPDATE SET permission = excluded.permission, updated_at = excluded.updated_at")
        .bind(&sid).bind(&id).bind(&body.subject_type).bind(&body.subject_id).bind(&body.permission).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "media.album.share", "media_album", Some(&id), json!({"subject_type": body.subject_type, "subject_id": body.subject_id, "permission": body.permission})).await;
    Ok((StatusCode::CREATED, Json(json!({"shared": true, "album_id": id}))))
}

pub async fn list_album_shares(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if owner.as_deref() != Some(ctx.user.id.as_str()) && ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅相册所有者可查看共享成员")); }
    let rows = sqlx::query("SELECT id, subject_type, subject_id, permission, created_at FROM media_album_shares WHERE album_id = ?").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "subject_type": row_str(&r,"subject_type"), "subject_id": row_str(&r,"subject_id"), "permission": row_str(&r,"permission"), "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn remove_album_share(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath((id, share_id)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if owner.as_deref() != Some(ctx.user.id.as_str()) && ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅相册所有者可移除共享")); }
    sqlx::query("DELETE FROM media_album_shares WHERE id = ? AND album_id = ?").bind(&share_id).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

pub async fn duplicate_groups(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, Query(q): Query<HashMap<String,String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let threshold = q.get("threshold").and_then(|v| v.parse::<u32>().ok()).unwrap_or(90).min(100);
    let rows = sqlx::query("SELECT id, filename, media_type, size_bytes, width, height, sha256, phash, favorite, taken_at FROM media_photos WHERE media_type IN ('photo','video') ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut by_sha: HashMap<String, Vec<Value>> = HashMap::new();
    let mut items = Vec::new();
    for r in rows {
        let v = json!({"id": row_str(&r,"id"), "filename": row_str(&r,"filename"), "media_type": row_str(&r,"media_type"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0), "width": r.try_get::<Option<i64>,_>("width").ok().flatten(), "height": r.try_get::<Option<i64>,_>("height").ok().flatten(), "sha256": row_str(&r,"sha256"), "phash": row_str(&r,"phash"), "favorite": r.try_get::<i64,_>("favorite").unwrap_or(0) != 0});
        let sha = row_str(&r,"sha256");
        if !sha.is_empty() { by_sha.entry(sha).or_default().push(v.clone()); }
        items.push(v);
    }
    let exact: Vec<Value> = by_sha.into_iter().filter(|(_, v)| v.len() >= 2).map(|(sha, mut v)| { v.sort_by_key(|x| std::cmp::Reverse(x["size_bytes"].as_i64().unwrap_or(0))); json!({"sha256": sha, "items": v, "suggested_keep": v.first().and_then(|x| x["id"].as_str())}) }).collect();
    // Similar grouping by 64-bit aHash Hamming distance.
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

pub async fn list_people(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT p.id, p.name, p.state, p.merged_into, (SELECT COUNT(1) FROM media_faces f WHERE f.cluster_id = p.id) AS face_count, (SELECT f.photo_id FROM media_faces f WHERE f.cluster_id = p.id ORDER BY f.created_at ASC LIMIT 1) AS cover_photo_id FROM media_people p WHERE p.state != 'merged' ORDER BY face_count DESC, p.created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "state": row_str(&r,"state"), "face_count": r.try_get::<i64,_>("face_count").unwrap_or(0), "cover_photo_id": row_opt_str(&r,"cover_photo_id")})).collect();
    Ok(Json(json!({"items": items, "engine": "local-yunet-sface-0.40"})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonNameReq { pub name: String }

async fn refresh_photo_people(state: &AppState, photo_ids: &[String], trace: &str) -> ApiResult<()> {
    for pid in photo_ids {
        let rows = sqlx::query("SELECT DISTINCT p.name FROM media_faces f JOIN media_people p ON p.id = f.cluster_id WHERE f.photo_id = ? AND p.state = 'active'").bind(pid).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
        let names: Vec<String> = rows.into_iter().map(|r| row_str(&r,"name")).collect();
        sqlx::query("UPDATE media_photos SET people_json = ?, updated_at = ? WHERE id = ?").bind(json!(names).to_string()).bind(iso_now()).bind(pid).execute(&state.pool).await.map_err(|_| internal(trace))?;
    }
    Ok(())
}

pub async fn rename_person(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<PersonNameReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let name = body.name.trim(); if name.is_empty() || name.chars().count() > 64 { return Err(ApiError::field(trace, "name", "人物名称长度必须为 1–64")); }
    let old: Option<String> = sqlx::query_scalar("SELECT name FROM media_people WHERE id = ? AND state != 'merged'").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?; if old.is_none() { return Err(nf(trace, "人物")); }
    sqlx::query("UPDATE media_people SET name = ?, updated_at = ? WHERE id = ?").bind(name).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let ids: Vec<String> = sqlx::query_scalar("SELECT DISTINCT photo_id FROM media_faces WHERE cluster_id = ?").bind(&id).fetch_all(&state.pool).await.unwrap_or_default();
    refresh_photo_people(&state, &ids, trace).await?;
    audit_action(&state, &headers, &ctx, "media.person.rename", "media_person", Some(&id), json!({"name": name})).await;
    Ok(Json(json!({"renamed": true, "id": id, "name": name})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReq { pub source_id: String, pub target_id: String }
pub async fn merge_people(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<MergeReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    if body.source_id == body.target_id { return Err(ApiError::field(trace, "target_id", "不能将人物合并到自身")); }
    let target: Option<String> = sqlx::query_scalar("SELECT name FROM media_people WHERE id = ? AND state = 'active'").bind(&body.target_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if target.is_none() { return Err(ApiError::field(trace, "target_id", "目标人物不存在")); }
    let src: Option<String> = sqlx::query_scalar("SELECT state FROM media_people WHERE id = ?").bind(&body.source_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    if src.as_deref() != Some("active") { return Err(ApiError::field(trace, "source_id", "源人物不存在或已合并")); }
    let ids: Vec<String> = sqlx::query_scalar("SELECT DISTINCT photo_id FROM media_faces WHERE cluster_id IN (?, ?)").bind(&body.source_id).bind(&body.target_id).fetch_all(&state.pool).await.unwrap_or_default();
    sqlx::query("UPDATE media_faces SET cluster_id = ?, updated_at = ? WHERE cluster_id = ?").bind(&body.target_id).bind(iso_now()).bind(&body.source_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    sqlx::query("UPDATE media_people SET state = 'merged', merged_into = ?, updated_at = ? WHERE id = ?").bind(&body.target_id).bind(iso_now()).bind(&body.source_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    refresh_photo_people(&state, &ids, trace).await?;
    audit_action(&state, &headers, &ctx, "media.person.merge", "media_person", Some(&body.target_id), json!({"source_id": body.source_id})).await;
    Ok(Json(json!({"merged": true, "source_id": body.source_id, "target_id": body.target_id})))
}

pub async fn hide_person(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    let res = sqlx::query("UPDATE media_people SET state = 'hidden', updated_at = ? WHERE id = ? AND state != 'merged'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(nf(trace, "人物")); }
    Ok(Json(json!({"hidden": true, "id": id})))
}
