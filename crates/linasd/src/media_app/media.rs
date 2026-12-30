//! App-scoped media libraries and index. No table here is shared with linasd or
//! with the other app processes: cinema only indexes video, photos only image,
//! and music only audio into its own SQLite database.

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    io::Read,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, Instant},
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, State},
    http::Method,
    http::{HeaderMap, StatusCode, header},
    response::{
        Response,
        sse::{Event, Sse},
    },
};
use futures_util::{Stream, stream};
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

use super::auth::{AuthContext, require_cap, resolve_share_subject};
use super::nas_client::reply_error;
use super::{AppKind, AppState};
use crate::media_bridge::MediaLeaseDto;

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
        "ts" | "m2ts" => Some(("video", "video/mp2t")),
        "iso" => Some(("video", "video/x-bluray")),
        "mp3" => Some(("audio", "audio/mpeg")),
        "flac" => Some(("audio", "audio/flac")),
        "wav" => Some(("audio", "audio/wav")),
        "aac" => Some(("audio", "audio/aac")),
        "ogg" | "oga" => Some(("audio", "audio/ogg")),
        "m4a" => Some(("audio", "audio/mp4")),
        _ => None,
    }
}

fn default_true() -> bool {
    true
}
fn default_port() -> u16 {
    8200
}

pub async fn list_host_datasets(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let dir = state.nas_client.directory(trace, false).await?;
    let items = dir["datasets"].clone();
    Ok(Json(json!({"items": items})))
}

pub async fn list_libraries(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let kind = state.config.kind.media_type();
    let rows = sqlx::query("SELECT l.id, l.name, l.dataset_id, l.dataset_name, l.mount_path, l.subpath, l.enabled, l.created_at, (SELECT COUNT(1) FROM media_photos p WHERE p.library_id = l.id AND p.media_type = ?) AS photo_count FROM media_libraries l ORDER BY l.created_at ASC")
        .bind(kind).fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "list app media libraries failed"); internal(trace) })?;
    let mut items: Vec<Value> = Vec::with_capacity(rows.len());
    for r in rows {
        let mount = row_str(&r, "mount_path");
        let sub = row_str(&r, "subpath");
        let full = if sub.is_empty() {
            mount.clone()
        } else if mount.is_empty() {
            sub.clone()
        } else {
            format!("{}/{}", mount.trim_end_matches('/'), sub)
        };
        let id = row_str(&r, "id");
        let scan = latest_scan_job(&state.pool, &id).await;
        let mut item = json!({"id": id, "name": row_str(&r, "name"), "dataset_id": row_str(&r, "dataset_id"), "dataset_name": row_str(&r, "dataset_name"), "subpath": sub, "path": full, "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "photo_count": r.try_get::<i64,_>("photo_count").unwrap_or(0), "created_at": row_str(&r, "created_at")});
        if let Some(scan) = scan {
            item["scan"] = scan;
        }
        items.push(item);
    }
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryReq {
    pub name: String,
    pub dataset_id: String,
    #[serde(default)]
    pub subpath: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn create_library(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    NasJson(body): NasJson<LibraryReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "媒体库名称不合法"));
    }
    let sub = clean_relative(&body.subpath).map_err(|e| ApiError::field(trace, "subpath", e))?;
    let dir = state.nas_client.directory(trace, false).await?;
    let ds = dir["datasets"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["id"].as_str() == Some(body.dataset_id.as_str()))
        .ok_or_else(|| nf(trace, "数据集"))?;
    let mount = ds["mount_path"].as_str().unwrap_or("").to_string();
    let dataset_name = ds["name"].as_str().unwrap_or("").to_string();
    if mount.is_empty() || ds["readonly"].as_bool().unwrap_or(false) {
        return Err(ApiError::field(
            trace,
            "dataset_id",
            "只读数据集不能作为媒体库",
        ));
    }
    let full = if sub.is_empty() {
        PathBuf::from(&mount)
    } else {
        PathBuf::from(&mount).join(&sub)
    };
    if !full.is_dir() {
        return Err(ApiError::field(trace, "subpath", "媒体目录不存在"));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO media_libraries (id, name, dataset_id, dataset_name, mount_path, subpath, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.dataset_id).bind(&dataset_name).bind(&mount).bind(&sub).bind(if body.enabled {1} else {0}).bind(&now).bind(&now)
        .execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "媒体库名称已存在"));
        }
        return Err(internal(trace));
    }
    tracing::info!(app = state.config.kind.key(), library = %id, dataset = %body.dataset_id, "app media library created");
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "dataset_name": dataset_name, "path": full.to_string_lossy()}),
        ),
    ))
}

pub async fn delete_library(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let mut tx = state.pool.begin().await.map_err(|error| {
        tracing::error!(error = %error, "begin delete app library tx failed");
        internal(trace)
    })?;
    let res = sqlx::query("DELETE FROM media_libraries WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "媒体库"));
    }
    sqlx::query("DELETE FROM media_progress WHERE photo_id IN (SELECT id FROM media_photos WHERE library_id = ?)").bind(&id).execute(&mut *tx).await.ok();
    sqlx::query("DELETE FROM media_album_items WHERE photo_id IN (SELECT id FROM media_photos WHERE library_id = ?)").bind(&id).execute(&mut *tx).await.ok();
    sqlx::query("DELETE FROM media_photos WHERE library_id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "delete app library photos failed");
            internal(trace)
        })?;
    tx.commit().await.map_err(|error| {
        tracing::error!(error = %error, "commit delete app library tx failed");
        internal(trace)
    })?;
    tracing::info!(app = state.config.kind.key(), library = %id, "app media library deleted");
    Ok(Json(json!({"deleted": true, "id": id})))
}

struct ScannedMedia {
    path: String,
    filename: String,
    media_type: String,
    mime: String,
    size: i64,
    width: Option<i64>,
    height: Option<i64>,
    duration: Option<f64>,
    taken_at: Option<String>,
    camera: Option<String>,
    tags: Vec<String>,
    title: String,
    year: Option<i64>,
    artist: String,
    album: String,
    sha256: String,
    phash: String,
    probe_json: String,
}

fn file_sha256(path: &Path) -> String {
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 262144];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn perceptual_hash(path: &Path) -> String {
    let Ok(img) = image::open(path) else {
        return String::new();
    };
    let small = img
        .resize_exact(8, 8, image::imageops::FilterType::Triangle)
        .to_luma8();
    let vals: Vec<u8> = small.pixels().map(|p| p.0[0]).collect();
    let mean = vals.iter().map(|v| *v as u32).sum::<u32>() / 64;
    let mut bits: u64 = 0;
    for (i, v) in vals.iter().enumerate() {
        if *v as u32 > mean {
            bits |= 1u64 << i;
        }
    }
    format!("{bits:016x}")
}

fn bluray_bdmv_dir(path: &Path) -> Option<PathBuf> {
    for name in ["BDMV", "bdmv", "Bdmv"] {
        let bdmv = path.join(name);
        if bdmv.join("INDEX.BDMV").is_file() || bdmv.join("index.bdmv").is_file() {
            return Some(bdmv);
        }
    }
    None
}

fn bluray_playlists(path: &Path) -> Vec<Value> {
    let Some(bdmv) = bluray_bdmv_dir(path) else {
        return vec![];
    };
    let playlist_dir = bdmv.join("PLAYLIST");
    let mut items: Vec<Value> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&playlist_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.to_ascii_lowercase().ends_with(".mpls") {
                continue;
            }
            let id = name
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>();
            if id.is_empty() {
                continue;
            }
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            items.push(json!({"id": id, "name": name, "size_bytes": size}));
        }
    }
    items.sort_by(|a, b| {
        a["id"]
            .as_str()
            .unwrap_or("")
            .cmp(b["id"].as_str().unwrap_or(""))
    });
    items
}

fn ffprobe_json(path: &Path, bluray: bool) -> Option<Value> {
    let mut cmd = std::process::Command::new("/usr/bin/ffprobe");
    cmd.args([
        "-v",
        "error",
        "-print_format",
        "json",
        "-show_format",
        "-show_streams",
    ]);
    if bluray {
        cmd.args(["-playlist", "0"]);
        cmd.arg(format!("bluray:{}", path.display()));
    } else {
        cmd.arg(path);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn probe_media(
    path: &Path,
    kind: &str,
    bluray_candidate: bool,
) -> (
    Option<f64>,
    Option<String>,
    Option<i64>,
    String,
    String,
    Value,
) {
    if kind == "photo" {
        return (None, None, None, String::new(), String::new(), json!({}));
    }
    let is_bdmv = bluray_candidate && path.is_dir() && bluray_bdmv_dir(path).is_some();
    let is_iso = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("iso"));
    let bluray = is_bdmv || is_iso;
    let probe_path = if is_bdmv {
        path.to_path_buf()
    } else {
        path.to_path_buf()
    };
    // 蓝光目录/ISO 优先使用 libbluray 探测；普通 ISO 不是蓝光时回退普通 ffprobe。
    let v = ffprobe_json(&probe_path, bluray).or_else(|| {
        if bluray {
            ffprobe_json(&probe_path, false)
        } else {
            None
        }
    });
    let playlists = if is_bdmv {
        bluray_playlists(path)
    } else {
        vec![]
    };
    let mut extra = json!({"bluray": bluray, "bluray_playlists": playlists, "container": "", "video_codec": "", "audio_codec": "", "audio_channels": 0, "width": null, "height": null, "duration_seconds": null, "dynamic_range": "sdr", "dolby_vision": false, "dv_profile": null, "dolby_atmos": false, "dolby_audio": false, "audio_tracks": [], "subtitle_tracks": [], "probe_error": null});
    let Some(v) = v else {
        if bluray {
            return (None, None, None, String::new(), String::new(), extra);
        }
        extra["probe_error"] = json!("ffprobe 无法读取该文件");
        return (None, None, None, String::new(), String::new(), extra);
    };
    let format = &v["format"];
    let duration = format["duration"]
        .as_str()
        .and_then(|x| x.parse::<f64>().ok());
    let container = format["format_name"].as_str().unwrap_or("").to_string();
    let tags = &format["tags"];
    let title = tags["title"]
        .as_str()
        .or_else(|| tags["TITLE"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let year = tags["date"]
        .as_str()
        .or_else(|| tags["DATE"].as_str())
        .and_then(|d| d.get(0..4))
        .and_then(|y| y.parse::<i64>().ok());
    let artist = tags["artist"]
        .as_str()
        .or_else(|| tags["ARTIST"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let album = tags["album"]
        .as_str()
        .or_else(|| tags["ALBUM"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut video_codec = String::new();
    let mut audio_codec = String::new();
    let mut width = None;
    let mut height = None;
    let mut audio_channels = 0i64;
    let mut dynamic_range = "sdr".to_string();
    let mut dv_profile: Option<String> = None;
    let mut dolby_vision = false;
    let mut dolby_atmos = false;
    let mut dolby_audio = false;
    let mut audio_tracks: Vec<Value> = Vec::new();
    let mut subtitle_tracks: Vec<Value> = Vec::new();
    if let Some(streams) = v["streams"].as_array() {
        let mut audio_ordinal = 0usize;
        for st in streams {
            let codec_type = st["codec_type"].as_str().unwrap_or("");
            let codec = st["codec_name"].as_str().unwrap_or("").to_string();
            let profile = st["profile"].as_str().unwrap_or("").to_string();
            let st_tags = &st["tags"];
            let language = st_tags["language"]
                .as_str()
                .or_else(|| st_tags["LANGUAGE"].as_str())
                .unwrap_or("")
                .to_string();
            let track_title = st_tags["title"]
                .as_str()
                .or_else(|| st_tags["TITLE"].as_str())
                .unwrap_or("")
                .to_string();
            let is_default = st["disposition"]["default"].as_i64().unwrap_or(0) == 1;
            if codec_type == "video" && video_codec.is_empty() {
                video_codec = codec.clone();
                width = st["width"].as_i64();
                height = st["height"].as_i64();
                let mut side_dv = None;
                if let Some(side) = st["side_data_list"].as_array() {
                    for sd in side {
                        let kind = sd["side_data_type"].as_str().unwrap_or("");
                        if kind.to_ascii_lowercase().contains("dovi")
                            || kind.to_ascii_lowercase().contains("dolby vision")
                        {
                            side_dv = Some(
                                sd["dv_profile"]
                                    .as_str()
                                    .map(str::to_string)
                                    .or_else(|| sd["dv_profile"].as_i64().map(|n| n.to_string()))
                                    .unwrap_or_else(|| "unknown".into()),
                            );
                        }
                    }
                }
                if let Some(p) = side_dv.or_else(|| {
                    if profile.to_ascii_lowercase().contains("dolby vision") {
                        Some("unknown".into())
                    } else {
                        None
                    }
                }) {
                    dolby_vision = true;
                    dv_profile = Some(p);
                    dynamic_range = "dolby_vision".into();
                } else {
                    let transfer = st["color_transfer"].as_str().unwrap_or("");
                    if transfer.eq_ignore_ascii_case("smpte2084") {
                        dynamic_range = "hdr10".into();
                    } else if transfer.eq_ignore_ascii_case("arib-std-b67") {
                        dynamic_range = "hlg".into();
                    }
                }
            } else if codec_type == "audio" {
                let channels = st["channels"].as_i64().unwrap_or(0);
                let channel_layout = st["channel_layout"].as_str().unwrap_or("").to_string();
                let atmos = profile.to_ascii_lowercase().contains("atmos")
                    || track_title.to_ascii_lowercase().contains("atmos")
                    || (codec == "truehd" && channels >= 8)
                    || (codec == "eac3" && channels >= 8 && channel_layout.contains("7.1"));
                let spatial = matches!(codec.as_str(), "truehd" | "eac3" | "ac3") && channels >= 6;
                if atmos {
                    dolby_atmos = true;
                }
                if spatial {
                    dolby_audio = true;
                }
                if audio_codec.is_empty() {
                    audio_codec = codec.clone();
                    audio_channels = channels;
                }
                audio_tracks.push(json!({
                    "index": st["index"].as_i64().unwrap_or(audio_ordinal as i64), "ordinal": audio_ordinal, "codec": codec, "profile": profile,
                    "channels": channels, "channel_layout": channel_layout, "language": language, "title": track_title,
                    "default": is_default, "atmos": atmos, "dolby_audio": spatial
                }));
                audio_ordinal += 1;
            } else if codec_type == "subtitle" {
                let sub_index = subtitle_tracks.len() as i64;
                let bitmap = matches!(
                    codec.as_str(),
                    "hdmv_pgs_subtitle" | "dvd_subtitle" | "dvb_subtitle" | "xsub" | "dvb_teletext"
                );
                subtitle_tracks.push(json!({"index": st["index"].as_i64().unwrap_or(0), "sub_index": sub_index, "codec": codec, "bitmap": bitmap, "language": language, "title": track_title, "default": is_default}));
            }
        }
    }
    extra["container"] = json!(container);
    extra["video_codec"] = json!(video_codec);
    extra["audio_codec"] = json!(audio_codec);
    extra["audio_channels"] = json!(audio_channels);
    extra["width"] = json!(width);
    extra["height"] = json!(height);
    extra["duration_seconds"] = json!(duration);
    extra["dynamic_range"] = json!(dynamic_range);
    extra["dolby_vision"] = json!(dolby_vision);
    extra["dv_profile"] = json!(dv_profile);
    extra["dolby_atmos"] = json!(dolby_atmos);
    extra["dolby_audio"] = json!(dolby_audio);
    extra["audio_tracks"] = json!(audio_tracks);
    extra["subtitle_tracks"] = json!(subtitle_tracks);
    let mut sidecars: Vec<Value> = Vec::new();
    if path.is_file() {
        if let (Some(parent), Some(stem)) =
            (path.parent(), path.file_stem().and_then(|s| s.to_str()))
        {
            if let Ok(rd) = std::fs::read_dir(parent) {
                let stem_lower = stem.to_lowercase();
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    let ext = ent
                        .path()
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_lowercase())
                        .unwrap_or_default();
                    if !matches!(ext.as_str(), "srt" | "ass" | "ssa" | "vtt") {
                        continue;
                    }
                    let fstem = ent
                        .path()
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    let fl = fstem.to_lowercase();
                    if fl != stem_lower && !fl.starts_with(&format!("{stem_lower}.")) {
                        continue;
                    }
                    let lang = fstem
                        .strip_prefix(stem)
                        .map(|r| r.trim_start_matches('.').to_string())
                        .unwrap_or_default();
                    let lang = lang.split('.').next().unwrap_or("").to_string();
                    sidecars.push(json!({"name": name, "file": name, "format": ext, "language": if lang.is_empty() { "und".to_string() } else { lang }, "label": fstem}));
                }
            }
            sidecars.sort_by(|a, b| {
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["name"].as_str().unwrap_or(""))
            });
        }
    }
    extra["sidecar_subtitles"] = json!(sidecars);
    extra["bluray"] = json!(bluray);
    (
        duration,
        if title.is_empty() { None } else { Some(title) },
        year,
        artist,
        album,
        extra,
    )
}

fn parse_title_year(filename: &str) -> (String, Option<i64>) {
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let cleaned = stem.replace(['.', '_'], " ");
    let mut year = None;
    let mut words = Vec::new();
    for w in cleaned.split_whitespace() {
        if year.is_none() && w.len() == 4 && w.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(y) = w.parse::<i64>() {
                if (1900..=2100).contains(&y) {
                    year = Some(y);
                    continue;
                }
            }
        }
        words.push(w);
    }
    let title = words.join(" ").trim().chars().take(200).collect::<String>();
    (
        if title.is_empty() {
            stem.chars().take(200).collect()
        } else {
            title
        },
        year,
    )
}

fn scan_directory(
    root: &Path,
    wanted_media_type: &'static str,
    max_files: usize,
) -> (Vec<ScannedMedia>, usize) {
    let mut out = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if wanted_media_type == "video" {
            if let Some(_bdmv) = bluray_bdmv_dir(&dir) {
                if visited < max_files {
                    visited += 1;
                    let rel = dir
                        .strip_prefix(root)
                        .unwrap_or(&dir)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let name = dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Blu-ray")
                        .to_string();
                    let (duration, probed_title, probed_year, artist, album, extra) =
                        probe_media(&dir, "video", true);
                    let (parsed_title, parsed_year) = parse_title_year(&name);
                    let title = probed_title.unwrap_or(parsed_title);
                    let year = probed_year.or(parsed_year);
                    let mut tags = vec!["蓝光原盘".to_string()];
                    if extra["dolby_vision"].as_bool().unwrap_or(false) {
                        tags.push("杜比视界".into());
                    }
                    if extra["dolby_atmos"].as_bool().unwrap_or(false) {
                        tags.push("杜比全景声".into());
                    }
                    out.push(ScannedMedia {
                        path: rel,
                        filename: name,
                        media_type: "video".into(),
                        mime: "video/x-bluray".into(),
                        size: 0,
                        width: None,
                        height: None,
                        duration,
                        taken_at: None,
                        camera: None,
                        tags,
                        title,
                        year,
                        artist,
                        album,
                        sha256: String::new(),
                        phash: String::new(),
                        probe_json: extra.to_string(),
                    });
                }
                continue;
            }
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= max_files {
                break;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            visited += 1;
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let Some((kind, mime)) = media_kind(ext) else {
                continue;
            };
            if kind != wanted_media_type {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let (mut width, mut height) = (None, None);
            if kind == "photo" && !matches!(ext.to_ascii_lowercase().as_str(), "heic" | "heif") {
                if let Ok((w, h)) = image::image_dimensions(&path) {
                    width = Some(w as i64);
                    height = Some(h as i64);
                }
            }
            let is_iso = kind == "video" && ext.eq_ignore_ascii_case("iso");
            let (duration, probed_title, probed_year, artist, album, extra) =
                probe_media(&path, kind, is_iso);
            if width.is_none() {
                width = extra["width"].as_i64();
                height = extra["height"].as_i64();
            }
            let (parsed_title, parsed_year) = parse_title_year(&name);
            let title = probed_title.unwrap_or(parsed_title);
            let year = probed_year.or(parsed_year);
            let sha256 = file_sha256(&path);
            let phash = if kind == "photo"
                && !matches!(ext.to_ascii_lowercase().as_str(), "heic" | "heif")
            {
                perceptual_hash(&path)
            } else {
                String::new()
            };
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| {
                    chrono::DateTime::from_timestamp(d.as_secs() as i64, 0)
                        .map(|dt| dt.to_rfc3339())
                });
            let taken_at = modified.flatten();
            let mut tags = Vec::new();
            let lower = name.to_ascii_lowercase();
            for (tag, patterns) in [
                ("截图", &["screenshot", "截屏", "截图"][..]),
                ("自拍", &["selfie"][..]),
                ("全景", &["pano", "全景"][..]),
                ("视频", &["video", "movie"][..]),
            ] {
                if patterns.iter().any(|p| lower.contains(p)) {
                    tags.push(tag.to_string());
                }
            }
            if kind == "video" {
                if extra["bluray"].as_bool().unwrap_or(false) {
                    tags.push("蓝光原盘".into());
                }
                if extra["dolby_vision"].as_bool().unwrap_or(false) {
                    tags.push("杜比视界".into());
                }
                if extra["dolby_atmos"].as_bool().unwrap_or(false) {
                    tags.push("杜比全景声".into());
                }
            }
            out.push(ScannedMedia {
                path: rel,
                filename: name,
                media_type: kind.into(),
                mime: mime.into(),
                size: meta.len() as i64,
                width,
                height,
                duration,
                taken_at,
                camera: None,
                tags,
                title,
                year,
                artist,
                album,
                sha256,
                phash,
                probe_json: extra.to_string(),
            });
        }
    }
    (out, visited)
}

pub async fn scan_library(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let row =
        sqlx::query("SELECT id, dataset_id, mount_path, subpath FROM media_libraries WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|error| {
                tracing::error!(error = %error, "load app library for scan failed");
                internal(trace)
            })?
            .ok_or_else(|| nf(trace, "媒体库"))?;
    let mount = row_str(&row, "mount_path");
    let sub = row_str(&row, "subpath");
    let root_full = if sub.is_empty() {
        PathBuf::from(&mount)
    } else {
        PathBuf::from(&mount).join(&sub)
    };
    if !root_full.is_dir() {
        return Err(ApiError::conflict(trace, "媒体库目录不存在或未挂载"));
    }
    // 大目录扫描可能持续数分钟（ffmpeg 探测、图片解码），不在 app HTTP 进程里同步执行：
    // 写入 app 库的 media_scan_jobs 队列，由独立 worker（linas-worker --app-kind <kind>）
    // 领取执行；这样 app HTTP 请求不会阻塞在长扫描上。
    let kind_key = state.config.kind.key().to_string();
    let task_id = enqueue_scan_job(&state.pool, &id, &kind_key)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, library = %id, "enqueue app media scan failed");
            internal(trace)
        })?;
    tracing::info!(app = state.config.kind.key(), library = %id, task_id = %task_id, "app media scan queued");
    Ok(Json(
        json!({"library_id": id, "status": "queued", "task_id": task_id}),
    ))
}

/// 执行一次 app 媒体库扫描（由后台 worker 调用）。返回 (visited, indexed, added, updated, removed)。
pub async fn run_scan(state: AppState, library_id: &str) -> Result<Value, String> {
    let id = library_id.to_string();
    let row =
        sqlx::query("SELECT id, dataset_id, mount_path, subpath FROM media_libraries WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|error| {
                tracing::error!(error = %error, "load app library for scan failed");
                format!("查询媒体库失败: {error}")
            })?
            .ok_or_else(|| "媒体库不存在".to_string())?;
    let mount = row_str(&row, "mount_path");
    let sub = row_str(&row, "subpath");
    let root_full = if sub.is_empty() {
        PathBuf::from(&mount)
    } else {
        PathBuf::from(&mount).join(&sub)
    };
    if !root_full.is_dir() {
        return Err("媒体库目录不存在或未挂载".into());
    }
    let app_kind = state.config.kind;
    let root2 = root_full.clone();
    let (items, visited) =
        tokio::task::spawn_blocking(move || scan_directory(&root2, app_kind.media_type(), 50_000))
            .await
            .map_err(|error| {
                tracing::error!(error = %error, "app media scan task failed");
                format!("扫描任务失败: {error}")
            })?;
    let now = iso_now();
    let dataset_id = row_str(&row, "dataset_id");
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut keep = HashSet::new();
    for item in &items {
        let db_path = if sub.is_empty() {
            item.path.clone()
        } else {
            format!("{}/{}", sub.trim_end_matches('/'), item.path)
        };
        keep.insert(db_path.clone());
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM media_photos WHERE library_id = ? AND path = ?")
                .bind(&id)
                .bind(&db_path)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None);
        if let Some(pid) = existing {
            let _ = sqlx::query("UPDATE media_photos SET dataset_id = ?, filename = ?, media_type = ?, mime = ?, size_bytes = ?, width = ?, height = ?, duration_seconds = ?, taken_at = ?, title = ?, year = ?, artist = ?, album = ?, sha256 = ?, phash = ?, ai_tags_json = ?, probe_json = ?, updated_at = ? WHERE id = ?")
                .bind(&dataset_id).bind(&item.filename).bind(&item.media_type).bind(&item.mime).bind(item.size).bind(item.width).bind(item.height).bind(item.duration).bind(&item.taken_at).bind(&item.title).bind(item.year).bind(&item.artist).bind(&item.album).bind(&item.sha256).bind(&item.phash).bind(json!(item.tags).to_string()).bind(&item.probe_json).bind(&now).bind(&pid).execute(&state.pool).await;
            updated += 1;
        } else {
            let _ = sqlx::query("INSERT INTO media_photos (id, library_id, dataset_id, path, filename, media_type, mime, size_bytes, width, height, duration_seconds, taken_at, camera, title, year, artist, album, sha256, phash, ai_tags_json, probe_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(new_id()).bind(&id).bind(&dataset_id).bind(&db_path).bind(&item.filename).bind(&item.media_type).bind(&item.mime).bind(item.size).bind(item.width).bind(item.height).bind(item.duration).bind(&item.taken_at).bind(&item.camera).bind(&item.title).bind(item.year).bind(&item.artist).bind(&item.album).bind(&item.sha256).bind(&item.phash).bind(json!(item.tags).to_string()).bind(&item.probe_json).bind(&now).bind(&now).execute(&state.pool).await;
            added += 1;
        }
    }
    // Remove entries that disappeared from disk, keeping albums/progress consistent.
    let existing_rows = sqlx::query("SELECT id, path FROM media_photos WHERE library_id = ?")
        .bind(&id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| format!("query library photos for cleanup failed: {e}"))?;
    let mut removed = 0usize;
    for r in existing_rows {
        let path = row_str(&r, "path");
        if !keep.contains(&path) {
            let pid = row_str(&r, "id");
            let _ = sqlx::query("DELETE FROM media_album_items WHERE photo_id = ?")
                .bind(&pid)
                .execute(&state.pool)
                .await;
            let _ = sqlx::query("DELETE FROM media_playlist_items WHERE photo_id = ?")
                .bind(&pid)
                .execute(&state.pool)
                .await;
            let _ = sqlx::query("DELETE FROM media_progress WHERE photo_id = ?")
                .bind(&pid)
                .execute(&state.pool)
                .await;
            let _ = sqlx::query("DELETE FROM media_media_links WHERE photo_id = ?")
                .bind(&pid)
                .execute(&state.pool)
                .await;
            let _ = sqlx::query("DELETE FROM media_photos WHERE id = ?")
                .bind(&pid)
                .execute(&state.pool)
                .await;
            removed += 1;
        }
    }
    tracing::info!(app = state.config.kind.key(), library = %id, visited, indexed = items.len(), added, updated, removed, "app media library scanned");
    Ok(
        json!({"library_id": id, "visited": visited, "indexed": items.len(), "files_indexed": items.len(), "added": added, "updated": updated, "removed": removed}),
    )
}

fn scan_now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

async fn enqueue_scan_job(
    pool: &sqlx::SqlitePool,
    library_id: &str,
    kind_key: &str,
) -> Result<String, String> {
    let id = new_id();
    let now = scan_now_iso();
    sqlx::query("INSERT INTO media_scan_jobs (id, library_id, kind_key, state, created_at, updated_at) VALUES (?, ?, ?, 'queued', ?, ?)")
        .bind(&id).bind(library_id).bind(kind_key).bind(&now).bind(&now)
        .execute(pool).await.map_err(|e| format!("写入扫描队列失败: {e}"))?;
    Ok(id)
}

/// worker 领取一条 queued 的 app 扫描任务（原子 UPDATE ... RETURNING）。
/// 该函数供 linas-worker 调用，返回 (job_id, library_id, kind_key)。
pub async fn claim_scan_job(
    pool: &sqlx::SqlitePool,
    worker: &str,
) -> Result<Option<(String, String, String)>, String> {
    let now = scan_now_iso();
    let row = sqlx::query(
        "UPDATE media_scan_jobs SET state = 'running', worker = ?, attempts = attempts + 1, started_at = COALESCE(started_at, ?), updated_at = ?
         WHERE id = (SELECT id FROM media_scan_jobs WHERE state = 'queued' AND attempts < max_attempts ORDER BY created_at ASC LIMIT 1)
         RETURNING id, library_id, kind_key",
    )
    .bind(worker).bind(&now).bind(&now)
    .fetch_optional(pool).await.map_err(|e| format!("领取扫描任务失败: {e}"))?;
    Ok(row.map(|r| {
        (
            row_str(&r, "id"),
            row_str(&r, "library_id"),
            row_str(&r, "kind_key"),
        )
    }))
}

/// worker 回写扫描任务终态（completed 写入结果；failed 记录错误；attempts 未耗尽时重试）。
pub async fn finish_scan_job(
    pool: &sqlx::SqlitePool,
    id: &str,
    ok: bool,
    attempts: i64,
    max_attempts: i64,
    result: &Value,
    error: &str,
) -> Result<(), String> {
    let now = scan_now_iso();
    if ok {
        sqlx::query("UPDATE media_scan_jobs SET state = 'completed', result_json = ?, finished_at = ?, updated_at = ? WHERE id = ?")
            .bind(result.to_string()).bind(&now).bind(&now).bind(id).execute(pool).await.map(|_| ()).map_err(|e| format!("更新扫描任务失败: {e}"))
    } else if attempts < max_attempts {
        sqlx::query("UPDATE media_scan_jobs SET state = 'queued', worker = NULL, error = ?, updated_at = ? WHERE id = ?")
            .bind(error).bind(&now).bind(id).execute(pool).await.map(|_| ()).map_err(|e| format!("更新扫描任务失败: {e}"))
    } else {
        sqlx::query("UPDATE media_scan_jobs SET state = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?")
            .bind(error).bind(&now).bind(&now).bind(id).execute(pool).await.map(|_| ()).map_err(|e| format!("更新扫描任务失败: {e}"))
    }
}

/// 后台扫描任务数量（用于 /api/v1/media/libraries 返回「最近一次扫描」状态）。
pub async fn latest_scan_job(pool: &sqlx::SqlitePool, library_id: &str) -> Option<Value> {
    let row = sqlx::query("SELECT id, state, error, result_json, created_at, finished_at FROM media_scan_jobs WHERE library_id = ? ORDER BY created_at DESC LIMIT 1")
        .bind(library_id).fetch_optional(pool).await.ok().flatten()?;
    Some(json!({
        "id": row_str(&row, "id"),
        "state": row_str(&row, "state"),
        "error": row_opt_str(&row, "error"),
        "result": serde_json::from_str::<Value>(&row_str(&row, "result_json")).unwrap_or(json!({})),
        "created_at": row_str(&row, "created_at"),
        "finished_at": row_opt_str(&row, "finished_at"),
    }))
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
        "probe": serde_json::from_str::<Value>(&row_str(r, "probe_json")).unwrap_or(json!({})),
        "stream_url": format!("/api/v1/media/photos/{}/stream", row_str(r, "id")),
    })
}

pub async fn list_photos(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let app_type = state.config.kind.media_type();
    if let Some(requested) = q.get("media_type").filter(|v| !v.is_empty()) {
        if requested != app_type {
            return Ok(Json(
                json!({"items": [], "total": 0, "limit": 0, "offset": 0}),
            ));
        }
    }
    let limit = q
        .get("limit")
        .or_else(|| q.get("page_size"))
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<i64>().ok())
        .or_else(|| {
            q.get("page")
                .and_then(|v| v.parse::<i64>().ok())
                .map(|p| (p.max(1) - 1) * limit)
        })
        .unwrap_or(0)
        .max(0);
    let library_id = q.get("library_id").cloned().unwrap_or_default();
    let album_id = q.get("album_id").cloned().unwrap_or_default();
    let search = q.get("q").cloned().unwrap_or_default();
    let favorite = q
        .get("favorite")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);
    let mut where_sql = String::from(" WHERE p.media_type = ?");
    if favorite {
        where_sql.push_str(" AND p.favorite = 1");
    }
    if !library_id.is_empty() {
        where_sql.push_str(" AND p.library_id = ?");
    }
    if !album_id.is_empty() {
        if !album_can_view(&state, &ctx, &album_id, trace).await? {
            return Ok(Json(
                json!({"items": [], "total": 0, "limit": limit, "offset": offset}),
            ));
        }
        where_sql.push_str(" AND EXISTS (SELECT 1 FROM media_album_items i WHERE i.photo_id = p.id AND i.album_id = ?)");
    }
    if !search.is_empty() {
        where_sql.push_str(" AND (p.filename LIKE ? OR p.title LIKE ? OR p.artist LIKE ? OR p.album LIKE ? OR p.ai_tags_json LIKE ? OR p.people_json LIKE ?)");
    }
    let count_sql = format!("SELECT COUNT(1) FROM media_photos p{where_sql}");
    let list_sql = format!(
        "SELECT p.id, p.library_id, p.dataset_id, p.path, p.filename, p.media_type, p.mime, p.size_bytes, p.width, p.height, p.duration_seconds, p.taken_at, p.camera, p.title, p.year, p.artist, p.album, p.sha256, p.phash, p.favorite, p.rating, p.ai_tags_json, p.people_json, p.probe_json, p.indexed_at, p.created_at, p.updated_at FROM media_photos p{where_sql} ORDER BY COALESCE(p.taken_at, p.created_at) DESC, p.id ASC LIMIT ? OFFSET ?"
    );
    let mut cq = sqlx::query_scalar::<_, i64>(&count_sql).bind(app_type);
    let mut lq = sqlx::query(&list_sql).bind(app_type);
    let mut bindings: Vec<String> = Vec::new();
    if !library_id.is_empty() {
        bindings.push(library_id.clone());
    }
    if !album_id.is_empty() {
        bindings.push(album_id.clone());
    }
    if !search.is_empty() {
        let like = format!("%{}%", search.replace('%', ""));
        for _ in 0..6 {
            bindings.push(like.clone());
        }
    }
    for b in &bindings {
        cq = cq.bind(b);
        lq = lq.bind(b);
    }
    let total = cq.fetch_one(&state.pool).await.map_err(|error| {
        tracing::error!(error = %error, "count app photos failed");
        internal(trace)
    })?;
    let rows = lq
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "list app photos failed");
            internal(trace)
        })?;
    let items: Vec<Value> = rows.iter().map(photo_json).collect();
    Ok(Json(
        json!({"items": items, "total": total, "limit": limit, "offset": offset}),
    ))
}

async fn photo_file(
    state: &AppState,
    id: &str,
    trace: &str,
) -> ApiResult<(PathBuf, String, String)> {
    let row = sqlx::query("SELECT p.path, p.mime, p.filename, l.mount_path FROM media_photos p JOIN media_libraries l ON l.id = p.library_id WHERE p.id = ? AND p.media_type = ?")
        .bind(id).bind(state.config.kind.media_type())
        .fetch_optional(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load app photo file failed"); internal(trace) })?
        .ok_or_else(|| nf(trace, "媒体"))?;
    let rel =
        clean_relative(&row_str(&row, "path")).map_err(|e| ApiError::bad_request(trace, e))?;
    let root = std::fs::canonicalize(row_str(&row, "mount_path"))
        .map_err(|_| ApiError::conflict(trace, "媒体库目录未挂载"))?;
    let path = root.join(&rel);
    let canonical = std::fs::canonicalize(&path).map_err(|_| nf(trace, "媒体文件"))?;
    if !canonical.starts_with(&root) {
        return Err(ApiError::forbidden(trace, "LINAS-PATH-001", "路径越界"));
    }
    Ok((canonical, row_str(&row, "mime"), row_str(&row, "filename")))
}

async fn serve_file_stream(
    path: &Path,
    mime: &str,
    filename: &str,
    range_header: Option<&str>,
    trace: &str,
    disposition: &str,
) -> ApiResult<Response> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|_| internal(trace))?;
    let len = meta.len();
    let range = range_header
        .and_then(|s| s.strip_prefix("bytes="))
        .and_then(|s| s.split(',').next())
        .map(str::trim);
    let (start, end) = if let Some(r) = range {
        let mut it = r.split('-');
        let s = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let e = it
            .next()
            .and_then(|v| {
                if v.is_empty() {
                    None
                } else {
                    v.parse::<u64>().ok()
                }
            })
            .unwrap_or(len.saturating_sub(1))
            .min(len.saturating_sub(1));
        if s > e || s >= len {
            return Err(ApiError::new(
                trace,
                StatusCode::RANGE_NOT_SATISFIABLE,
                "LINAS-RANGE-001",
                "范围请求无效",
                "Range 超出文件长度",
            ));
        }
        (s, e)
    } else {
        (0, len.saturating_sub(1))
    };
    let length = if len == 0 { 0 } else { end - start + 1 };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|_| internal(trace))?;
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(|_| internal(trace))?;
    let limited = file.take(length);
    let stream = tokio_util::io::ReaderStream::new(limited);
    let mut builder = Response::builder()
        .status(if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        })
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, length)
        .header(
            header::CONTENT_DISPOSITION,
            format!("{disposition}; filename=\"{}\"", filename.replace('"', "")),
        );
    if range.is_some() {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    builder
        .body(Body::from_stream(stream))
        .map_err(|_| internal(trace))
}

pub async fn stream_photo(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let (path, mime, filename) = photo_file(&state, &id, trace).await?;
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    serve_file_stream(&path, &mime, &filename, range.as_deref(), trace, "inline").await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotoUpdateReq {
    pub ai_tags: Option<Vec<String>>,
    pub people: Option<Vec<String>>,
    pub taken_at: Option<String>,
}

fn sanitize_tags(v: &[String]) -> Vec<String> {
    v.iter()
        .map(|s| s.trim().chars().take(64).collect::<String>())
        .filter(|s| !s.is_empty())
        .take(32)
        .collect()
}

pub async fn update_photo(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PhotoUpdateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos {
        return Err(ApiError::not_found(trace));
    }
    let now = iso_now();
    let res = sqlx::query("UPDATE media_photos SET ai_tags_json = COALESCE(?, ai_tags_json), people_json = COALESCE(?, people_json), taken_at = COALESCE(?, taken_at), updated_at = ? WHERE id = ? AND media_type = 'photo'")
        .bind(body.ai_tags.as_ref().map(|v| json!(sanitize_tags(v)).to_string())).bind(body.people.as_ref().map(|v| json!(sanitize_tags(v)).to_string())).bind(&body.taken_at).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "update app photo failed"); internal(trace) })?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "媒体"));
    }
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_photo(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos {
        return Err(ApiError::not_found(trace));
    }
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    let res = sqlx::query("DELETE FROM media_photos WHERE id = ? AND media_type = 'photo'")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "媒体"));
    }
    sqlx::query("DELETE FROM media_album_items WHERE photo_id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .ok();
    sqlx::query("DELETE FROM media_progress WHERE photo_id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .ok();
    sqlx::query("DELETE FROM media_media_links WHERE photo_id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .ok();
    tx.commit().await.map_err(|_| internal(trace))?;
    Ok(Json(
        json!({"deleted": true, "id": id, "original_preserved": true}),
    ))
}

/// 从主 NAS 桥接读取 AI 暂停标志；主控制面不可达时按暂停处理（fail-safe），避免失控推理负载。
async fn host_ai_index_paused(state: &AppState) -> bool {
    match state.nas_client.directory("ai-pause", false).await {
        Ok(dir) => dir["ai_index_paused"].as_bool().unwrap_or(false),
        Err(e) => {
            tracing::warn!(error = %e.detail, "read ai pause flag via bridge failed; pausing AI inference");
            true
        }
    }
}
pub async fn ai_index(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos {
        return Err(ApiError::not_found(trace));
    }
    if host_ai_index_paused(&state).await {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-AI-INDEX-PAUSED",
            "AI 索引已暂停",
            "请在模型与 AI 索引页面恢复索引后再试",
        ));
    }
    let rows = sqlx::query("SELECT p.id, p.filename, p.path, p.width, p.height, l.mount_path FROM media_photos p JOIN media_libraries l ON l.id = p.library_id WHERE p.media_type = 'photo' ORDER BY p.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load app photos for ai index failed"); internal(trace) })?;
    type PhotoIndexRow = (String, String, String, Option<i64>, Option<i64>);
    let mut photo_rows: Vec<PhotoIndexRow> = Vec::new();
    let mut job_inputs = String::new();
    for r in &rows {
        let id = row_str(r, "id");
        let filename = row_str(r, "filename");
        let mount = row_str(r, "mount_path");
        let rel = row_str(r, "path");
        let full = Path::new(&mount).join(&rel);
        if !full.is_file() {
            continue;
        }
        let full_str = full.to_string_lossy().to_string();
        job_inputs.push_str(&full_str);
        job_inputs.push('\n');
        photo_rows.push((
            id,
            filename,
            full_str,
            r.try_get::<Option<i64>, _>("width").ok().flatten(),
            r.try_get::<Option<i64>, _>("height").ok().flatten(),
        ));
    }
    let mut semantic_indexed = 0usize;
    let mut failed = 0usize;
    let mut total_faces = 0usize;
    let mut paused_after = false;
    if !photo_rows.is_empty() {
        let mut cmd = tokio::process::Command::new("/usr/bin/python3");
        cmd.arg("/usr/lib/linas/vision_index.py")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|error| {
            tracing::error!(error = %error, "spawn app vision worker failed");
            ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-VISION-UNAVAILABLE",
                "本地视觉推理组件不可用",
                "无法启动推理脚本",
            )
        })?;
        use tokio::io::AsyncWriteExt;
        let mut stdin = child.stdin.take().ok_or_else(|| internal(trace))?;
        // 分批写入并在批间检查主 NAS AI 暂停标志：暂停时关闭 stdin，python 处理完已缓冲项后自然退出，
        // 不再让 python 直开主 SQLite 数据库读取暂停开关。
        let mut stopped_early = false;
        for chunk in job_inputs.lines().collect::<Vec<_>>().chunks(8) {
            if host_ai_index_paused(&state).await {
                stopped_early = true;
                break;
            }
            let mut payload = chunk.join("\n");
            payload.push('\n');
            if stdin.write_all(payload.as_bytes()).await.is_err() {
                break;
            }
            if stdin.flush().await.is_err() {
                break;
            }
        }
        drop(stdin);
        let output = child.wait_with_output().await.map_err(|error| {
            tracing::error!(error = %error, "wait app vision worker failed");
            internal(trace)
        })?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            tracing::error!(stderr = %err, "app vision worker exited with failure");
            return Err(ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-VISION-UNAVAILABLE",
                "本地视觉推理组件不可用",
                format!(
                    "推理脚本失败：{}",
                    err.chars().take(300).collect::<String>()
                ),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let by_path: HashMap<String, &(String, String, String, Option<i64>, Option<i64>)> =
            photo_rows.iter().map(|x| (x.2.clone(), x)).collect();
        let existing_faces = sqlx::query(
            "SELECT cluster_id, embedding_json FROM media_faces ORDER BY created_at ASC",
        )
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
        let mut cluster_vectors: Vec<(String, Vec<f64>)> = existing_faces
            .into_iter()
            .filter_map(|r| {
                let cid = row_str(&r, "cluster_id");
                serde_json::from_str::<Vec<f64>>(&row_str(&r, "embedding_json"))
                    .ok()
                    .map(|v| (cid, v))
            })
            .collect();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                failed += 1;
                continue;
            };
            let path = v["path"].as_str().unwrap_or("");
            let Some((pid, filename, _full, width, height)) = by_path.get(path).copied() else {
                failed += 1;
                continue;
            };
            if !v["ok"].as_bool().unwrap_or(false) {
                failed += 1;
                tracing::warn!(filename = %filename, error = %v["error"].as_str().unwrap_or(""), "app vision decode failed");
                continue;
            }
            let mut tags: Vec<String> = v["tags"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if let (Some(w), Some(h)) = (width, height) {
                tags.push(if w > h {
                    "横图".into()
                } else if h > w {
                    "竖图".into()
                } else {
                    "方图".into()
                });
            }
            let now = iso_now();
            let _ = sqlx::query("DELETE FROM media_faces WHERE photo_id = ?")
                .bind(pid)
                .execute(&state.pool)
                .await;
            let mut people_names: Vec<String> = Vec::new();
            if let Some(faces) = v["faces"].as_array() {
                for (idx, face) in faces.iter().enumerate() {
                    let Ok(emb) = serde_json::from_value::<Vec<f64>>(face["embedding"].clone())
                    else {
                        continue;
                    };
                    if emb.len() != 128 {
                        continue;
                    }
                    let mut best: Option<(String, f64)> = None;
                    for (cid, vec) in &cluster_vectors {
                        if vec.len() != emb.len() {
                            continue;
                        }
                        let cos: f64 = vec.iter().zip(emb.iter()).map(|(a, b)| a * b).sum();
                        if best.as_ref().is_none_or(|(_, s)| cos > *s) {
                            best = Some((cid.clone(), cos));
                        }
                    }
                    let mut new_cluster = false;
                    let cluster_id = match best {
                        Some((cid, score)) if score >= 0.40 => cid,
                        _ => {
                            let cid = new_id();
                            new_cluster = true;
                            cid
                        }
                    };
                    if new_cluster {
                        let count: i64 = sqlx::query_scalar(
                            "SELECT COUNT(1) FROM media_people WHERE state != 'merged'",
                        )
                        .fetch_one(&state.pool)
                        .await
                        .unwrap_or(0);
                        let _ = sqlx::query("INSERT INTO media_people (id, name, state, created_at, updated_at) VALUES (?, ?, 'active', ?, ?)").bind(&cluster_id).bind(format!("人物 {}", count + 1)).bind(&now).bind(&now).execute(&state.pool).await;
                    }
                    let face_id = new_id();
                    let _ = sqlx::query("INSERT INTO media_faces (id, photo_id, face_index, bbox_json, embedding_json, cluster_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
                        .bind(&face_id).bind(pid).bind(idx as i64).bind(face["bbox"].to_string()).bind(json!(emb).to_string()).bind(&cluster_id).bind(&now).bind(&now).execute(&state.pool).await;
                    if !cluster_vectors.iter().any(|(c, _)| c == &cluster_id) {
                        cluster_vectors.push((cluster_id.clone(), emb.clone()));
                    }
                    let pname: Option<String> =
                        sqlx::query_scalar("SELECT name FROM media_people WHERE id = ?")
                            .bind(&cluster_id)
                            .fetch_optional(&state.pool)
                            .await
                            .unwrap_or(None);
                    if let Some(n) = pname {
                        if !people_names.contains(&n) {
                            people_names.push(n);
                        }
                    }
                    total_faces += 1;
                }
            }
            let _ = sqlx::query("UPDATE media_photos SET ai_tags_json = ?, people_json = ?, ai_model = 'mobilenetv2-7+yunet+sface', indexed_at = ?, updated_at = ? WHERE id = ?")
                .bind(json!(tags).to_string()).bind(json!(people_names).to_string()).bind(&now).bind(&now).bind(pid).execute(&state.pool).await;
            semantic_indexed += 1;
        }
        paused_after = stopped_early || host_ai_index_paused(&state).await;
        if paused_after {
            tracing::info!(
                app = state.config.kind.key(),
                processed = semantic_indexed,
                total = photo_rows.len(),
                "app AI index paused after current photo"
            );
        }
    }
    Ok(Json(
        json!({"indexed": rows.len(), "semantic_indexed": semantic_indexed, "technical_only": 0, "faces_indexed": total_faces, "failed": failed, "paused": paused_after, "remaining": if paused_after { photo_rows.len().saturating_sub(semantic_indexed + failed) } else { 0 }, "model": "mobilenetv2-7+yunet+sface", "indexed_at": iso_now(), "originals_modified": false}),
    ))
}

// ---------------- Albums (Photos) ----------------

fn group_in_clause(group_ids: &[String]) -> String {
    if group_ids.is_empty() {
        "NULL".to_string()
    } else {
        group_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",")
    }
}

fn group_in_clause_vec(group_ids: &[String]) -> Vec<String> {
    group_ids.to_vec()
}

/// 统一相册可见性：本人所有 / 主 NAS 管理员 / 用户共享 / 所属 NAS 组共享（含组 ID 列表，无伪造 'all' 组）。
async fn album_permission(
    state: &AppState,
    ctx: &AuthContext,
    id: &str,
    need_edit: bool,
    trace: &str,
) -> ApiResult<Option<String>> {
    let row = sqlx::query("SELECT owner_id FROM media_albums WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let owner = row_str(&row, "owner_id");
    if ctx.is_admin || owner == ctx.user.id {
        return Ok(Some(owner));
    }
    let perm = if need_edit { "edit" } else { "view" };
    let group_sql = group_in_clause(&ctx.group_ids);
    let sql = format!(
        "SELECT COUNT(1) FROM media_album_shares s WHERE s.album_id = ? AND s.permission = ? AND ((s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id IN ({group_sql})))"
    );
    let mut q = sqlx::query_scalar::<_, i64>(&sql)
        .bind(id)
        .bind(perm)
        .bind(&ctx.user.id);
    for g in group_in_clause_vec(&ctx.group_ids) {
        q = q.bind(g);
    }
    let matched = q.fetch_one(&state.pool).await.unwrap_or(0) > 0;
    if matched {
        Ok(Some(owner))
    } else if !need_edit && owner.is_empty() {
        Ok(Some(owner))
    } else {
        Ok(None)
    }
}

async fn album_can_view(
    state: &AppState,
    ctx: &AuthContext,
    id: &str,
    trace: &str,
) -> ApiResult<bool> {
    Ok(album_permission(state, ctx, id, false, trace)
        .await?
        .is_some())
}

async fn album_write(state: &AppState, ctx: &AuthContext, id: &str, trace: &str) -> ApiResult<()> {
    let owner = album_permission(state, ctx, id, true, trace)
        .await?
        .ok_or_else(|| nf(trace, "相册"))?;
    if ctx.is_admin || owner == ctx.user.id || (!owner.is_empty()) {
        // album_permission(need_edit=true) 已过滤非 edit 授权；但公共无属主相册仍只允许管理员修改。
        if owner.is_empty() && !ctx.is_admin {
            return Err(ApiError::forbidden(
                trace,
                "LINAS-APP-AUTHZ-001",
                "无权修改该公共相册",
            ));
        }
        return Ok(());
    }
    Err(ApiError::forbidden(
        trace,
        "LINAS-APP-AUTHZ-001",
        "无权修改该相册",
    ))
}

pub async fn list_albums(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let group_sql = group_in_clause(&ctx.group_ids);
    let sql = format!(
        "SELECT a.id, a.name, a.description, a.cover_photo_id, a.owner_id, a.created_at,          (SELECT COUNT(1) FROM media_album_items i JOIN media_photos p ON p.id = i.photo_id WHERE i.album_id = a.id AND p.media_type = 'photo') AS item_count          FROM media_albums a WHERE a.owner_id = '' OR a.owner_id = ? OR ? = 1 OR EXISTS (             SELECT 1 FROM media_album_shares s WHERE s.album_id = a.id AND (                 (s.subject_type = 'user' AND s.subject_id = ?) OR (s.subject_type = 'group' AND s.subject_id IN ({group_sql}))))          ORDER BY a.created_at ASC"
    );
    let mut q = sqlx::query(&sql)
        .bind(&ctx.user.id)
        .bind(if ctx.is_admin { 1 } else { 0 })
        .bind(&ctx.user.id);
    for g in group_in_clause_vec(&ctx.group_ids) {
        q = q.bind(g);
    }
    let rows = q.fetch_all(&state.pool).await.map_err(|error| {
        tracing::error!(error = %error, "list app albums failed");
        internal(trace)
    })?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "description": row_str(&r, "description"), "cover_photo_id": row_opt_str(&r, "cover_photo_id"), "owner_id": row_str(&r, "owner_id"), "mine": row_str(&r, "owner_id") == ctx.user.id, "item_count": r.try_get::<i64,_>("item_count").unwrap_or(0), "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumReq {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

pub async fn create_album(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    NasJson(body): NasJson<AlbumReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let name = body.name.trim();
    if !valid_name(name, 80) {
        return Err(ApiError::field(trace, "name", "相册名称不合法"));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO media_albums (id, name, description, owner_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(name).bind(&body.description).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "相册已存在"));
        }
        return Err(internal(trace));
    }
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": name}))))
}

pub async fn delete_album(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let owner = owner.ok_or_else(|| nf(trace, "相册"))?;
    if !ctx.is_admin && (owner.is_empty() || owner != ctx.user.id) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            "仅相册所有者或主 NAS 管理员可删除",
        ));
    }
    let res = sqlx::query("DELETE FROM media_albums WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "相册"));
    }
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumItemReq {
    pub photo_id: String,
}

pub async fn add_album_item(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AlbumItemReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    album_write(&state, &ctx, &id, trace).await?;
    let photo: Option<String> =
        sqlx::query_scalar("SELECT id FROM media_photos WHERE id = ? AND media_type = 'photo'")
            .bind(&body.photo_id)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    if photo.is_none() {
        return Err(nf(trace, "照片"));
    }
    sqlx::query(
        "INSERT OR IGNORE INTO media_album_items (album_id, photo_id, created_at) VALUES (?, ?, ?)",
    )
    .bind(&id)
    .bind(&body.photo_id)
    .bind(iso_now())
    .execute(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let _ = sqlx::query("UPDATE media_albums SET cover_photo_id = COALESCE(cover_photo_id, ?), updated_at = ? WHERE id = ?").bind(&body.photo_id).bind(iso_now()).bind(&id).execute(&state.pool).await;
    Ok(Json(json!({"added": true})))
}

pub async fn remove_album_item(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath((id, photo_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    album_write(&state, &ctx, &id, trace).await?;
    sqlx::query("DELETE FROM media_album_items WHERE album_id = ? AND photo_id = ?")
        .bind(&id)
        .bind(&photo_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlbumShareReq {
    pub subject_type: String,
    pub subject_id: String,
    pub permission: String,
}

pub async fn share_album(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AlbumShareReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let owner = owner.ok_or_else(|| nf(trace, "相册"))?;
    if !ctx.is_admin && (owner.is_empty() || owner != ctx.user.id) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            "仅相册所有者或主 NAS 管理员可共享",
        ));
    }
    if !matches!(body.subject_type.as_str(), "user" | "group")
        || !matches!(body.permission.as_str(), "view" | "edit")
    {
        return Err(ApiError::field(
            trace,
            "subject_type",
            "subject_type 支持 user/group，permission 支持 view/edit",
        ));
    }
    let dir = state.nas_client.directory(trace, false).await?;
    let subject_id = resolve_share_subject(&dir, &body.subject_type, body.subject_id.trim())
        .ok_or_else(|| {
            ApiError::field(trace, "subject_id", "目标 NAS 用户（须启用）或用户组不存在")
        })?;
    let sid = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO media_album_shares (id, album_id, subject_type, subject_id, permission, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(album_id, subject_type, subject_id) DO UPDATE SET permission = excluded.permission, updated_at = excluded.updated_at")
        .bind(&sid).bind(&id).bind(&body.subject_type).bind(&subject_id).bind(&body.permission).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"shared": true, "album_id": id})),
    ))
}

pub async fn list_album_shares(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if owner.as_deref() != Some(ctx.user.id.as_str()) && !ctx.is_admin {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            "仅相册所有者或主 NAS 管理员可查看共享成员",
        ));
    }
    let rows = sqlx::query("SELECT id, subject_type, subject_id, permission, created_at FROM media_album_shares WHERE album_id = ?").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "subject_type": row_str(&r, "subject_type"), "subject_id": row_str(&r, "subject_id"), "permission": row_str(&r, "permission"), "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn remove_album_share(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath((id, share_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT owner_id FROM media_albums WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if owner.as_deref() != Some(ctx.user.id.as_str()) && !ctx.is_admin {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            "仅相册所有者或主 NAS 管理员可移除共享",
        ));
    }
    sqlx::query("DELETE FROM media_album_shares WHERE id = ? AND album_id = ?")
        .bind(&share_id)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

// ---------------- People & duplicates (Photos) ----------------

pub async fn list_people(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let rows = sqlx::query("SELECT p.id, p.name, p.state, (SELECT COUNT(1) FROM media_faces f JOIN media_photos ph ON ph.id = f.photo_id WHERE f.cluster_id = p.id AND ph.media_type = 'photo') AS face_count, (SELECT f.photo_id FROM media_faces f JOIN media_photos ph ON ph.id = f.photo_id WHERE f.cluster_id = p.id AND ph.media_type = 'photo' ORDER BY f.created_at ASC LIMIT 1) AS cover_photo_id FROM media_people p WHERE p.state != 'merged' ORDER BY face_count DESC, p.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "state": row_str(&r, "state"), "face_count": r.try_get::<i64,_>("face_count").unwrap_or(0), "cover_photo_id": row_opt_str(&r, "cover_photo_id")})).collect();
    Ok(Json(
        json!({"items": items, "engine": "local-yunet-sface-0.40"}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonNameReq {
    pub name: String,
}

async fn refresh_photo_people(
    state: &AppState,
    photo_ids: &[String],
    trace: &str,
) -> ApiResult<()> {
    for pid in photo_ids {
        let rows = sqlx::query("SELECT DISTINCT p.name FROM media_faces f JOIN media_people p ON p.id = f.cluster_id WHERE f.photo_id = ? AND p.state = 'active'").bind(pid).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
        let names: Vec<String> = rows.into_iter().map(|r| row_str(&r, "name")).collect();
        sqlx::query("UPDATE media_photos SET people_json = ?, updated_at = ? WHERE id = ?")
            .bind(json!(names).to_string())
            .bind(iso_now())
            .bind(pid)
            .execute(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    }
    Ok(())
}

pub async fn rename_person(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PersonNameReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "人物名称长度必须为 1–64"));
    }
    let old: Option<String> =
        sqlx::query_scalar("SELECT name FROM media_people WHERE id = ? AND state != 'merged'")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if old.is_none() {
        return Err(nf(trace, "人物"));
    }
    sqlx::query("UPDATE media_people SET name = ?, updated_at = ? WHERE id = ?")
        .bind(name)
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT photo_id FROM media_faces WHERE cluster_id = ?")
            .bind(&id)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    refresh_photo_people(&state, &ids, trace).await?;
    Ok(Json(json!({"renamed": true, "id": id, "name": name})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReq {
    pub source_id: String,
    pub target_id: String,
}
pub async fn merge_people(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    NasJson(body): NasJson<MergeReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if body.source_id == body.target_id {
        return Err(ApiError::field(trace, "target_id", "不能将人物合并到自身"));
    }
    let target: Option<String> =
        sqlx::query_scalar("SELECT name FROM media_people WHERE id = ? AND state = 'active'")
            .bind(&body.target_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if target.is_none() {
        return Err(ApiError::field(trace, "target_id", "目标人物不存在"));
    }
    let src: Option<String> = sqlx::query_scalar("SELECT state FROM media_people WHERE id = ?")
        .bind(&body.source_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if src.as_deref() != Some("active") {
        return Err(ApiError::field(trace, "source_id", "源人物不存在或已合并"));
    }
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT photo_id FROM media_faces WHERE cluster_id IN (?, ?)")
            .bind(&body.source_id)
            .bind(&body.target_id)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    sqlx::query("UPDATE media_faces SET cluster_id = ?, updated_at = ? WHERE cluster_id = ?")
        .bind(&body.target_id)
        .bind(iso_now())
        .bind(&body.source_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    sqlx::query(
        "UPDATE media_people SET state = 'merged', merged_into = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&body.target_id)
    .bind(iso_now())
    .bind(&body.source_id)
    .execute(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    refresh_photo_people(&state, &ids, trace).await?;
    Ok(Json(
        json!({"merged": true, "source_id": body.source_id, "target_id": body.target_id}),
    ))
}

pub async fn hide_person(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let res = sqlx::query("UPDATE media_people SET state = 'hidden', updated_at = ? WHERE id = ? AND state != 'merged'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "人物"));
    }
    Ok(Json(json!({"hidden": true, "id": id})))
}

fn popcount(mut v: u64) -> u32 {
    let mut n = 0;
    while v != 0 {
        v &= v - 1;
        n += 1;
    }
    n
}

fn hamming(a: &str, b: &str) -> Option<u32> {
    if a.len() != 16 || b.len() != 16 {
        return None;
    }
    Some(popcount(
        u64::from_str_radix(a, 16).ok()? ^ u64::from_str_radix(b, 16).ok()?,
    ))
}

pub async fn duplicate_groups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let threshold = q
        .get("threshold")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(90)
        .min(100);
    let rows = sqlx::query("SELECT id, filename, media_type, size_bytes, width, height, sha256, phash, favorite FROM media_photos WHERE media_type = 'photo' ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut by_sha: HashMap<String, Vec<Value>> = HashMap::new();
    let mut items = Vec::new();
    for r in rows {
        let v = json!({"id": row_str(&r, "id"), "filename": row_str(&r, "filename"), "media_type": row_str(&r, "media_type"), "size_bytes": r.try_get::<i64,_>("size_bytes").unwrap_or(0), "width": r.try_get::<Option<i64>,_>("width").ok().flatten(), "height": r.try_get::<Option<i64>,_>("height").ok().flatten(), "sha256": row_str(&r, "sha256"), "phash": row_str(&r, "phash"), "favorite": r.try_get::<i64,_>("favorite").unwrap_or(0) != 0});
        let sha = row_str(&r, "sha256");
        if !sha.is_empty() {
            by_sha.entry(sha).or_default().push(v.clone());
        }
        items.push(v);
    }
    let exact: Vec<Value> = by_sha.into_iter().filter(|(_, v)| v.len() >= 2).map(|(sha, mut v)| { v.sort_by_key(|x| std::cmp::Reverse(x["size_bytes"].as_i64().unwrap_or(0))); json!({"sha256": sha, "items": v, "suggested_keep": v.first().and_then(|x| x["id"].as_str())}) }).collect();
    let mut remaining: Vec<&Value> = items
        .iter()
        .filter(|v| v["phash"].as_str().is_some_and(|s| s.len() == 16))
        .collect();
    let mut similar = Vec::new();
    while let Some(first) = remaining.first().copied() {
        let mut group = vec![first.clone()];
        remaining.remove(0);
        let mut i = 0;
        while i < remaining.len() {
            if let Some(d) = hamming(
                first["phash"].as_str().unwrap_or(""),
                remaining[i]["phash"].as_str().unwrap_or(""),
            ) {
                if d * 100 / 64 <= 100 - threshold {
                    group.push(remaining.remove(i).clone());
                    continue;
                }
            }
            i += 1;
        }
        if group.len() >= 2 {
            group.sort_by_key(|x| {
                std::cmp::Reverse((
                    x["width"].as_i64().unwrap_or(0) * x["height"].as_i64().unwrap_or(0),
                    x["favorite"].as_bool().unwrap_or(false),
                ))
            });
            similar.push(json!({"threshold": threshold, "items": group, "suggested_keep": group.first().and_then(|x| x["id"].as_str())}));
        }
    }
    Ok(Json(
        json!({"exact_groups": exact, "similar_groups": similar, "threshold": threshold}),
    ))
}

// ---------------- Favorites / playlists / progress ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FavoriteReq {
    pub favorite: bool,
}

pub async fn set_favorite(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<FavoriteReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let res = sqlx::query(
        "UPDATE media_photos SET favorite = ?, updated_at = ? WHERE id = ? AND media_type = ?",
    )
    .bind(if body.favorite { 1 } else { 0 })
    .bind(iso_now())
    .bind(&id)
    .bind(state.config.kind.media_type())
    .execute(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "媒体"));
    }
    Ok(Json(json!({"id": id, "favorite": body.favorite})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaylistReq {
    pub name: String,
    #[serde(default)]
    pub is_public: bool,
}

pub async fn list_playlists(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let rows = sqlx::query("SELECT p.id, p.owner_id, p.name, p.is_public, p.created_at, (SELECT COUNT(1) FROM media_playlist_items i JOIN media_photos ph ON ph.id = i.photo_id WHERE i.playlist_id = p.id AND ph.media_type = 'audio') AS track_count FROM media_playlists p WHERE p.owner_id = ? OR p.is_public = 1 ORDER BY p.created_at DESC")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "owner_id": row_str(&r, "owner_id"), "name": row_str(&r, "name"), "is_public": r.try_get::<i64,_>("is_public").unwrap_or(0) != 0, "track_count": r.try_get::<i64,_>("track_count").unwrap_or(0), "mine": row_str(&r, "owner_id") == ctx.user.id, "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_playlist(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    NasJson(body): NasJson<PlaylistReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "歌单名称长度必须为 1–64"));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO media_playlists (id, owner_id, name, is_public, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&ctx.user.id).bind(name).bind(if body.is_public { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "已有同名歌单"));
        }
        return Err(internal(trace));
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "is_public": body.is_public})),
    ))
}

async fn playlist_access(
    state: &AppState,
    ctx: &AuthContext,
    id: &str,
    write: bool,
    trace: &str,
) -> ApiResult<sqlx::sqlite::SqliteRow> {
    let row = sqlx::query("SELECT id, owner_id, name, is_public FROM media_playlists WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "歌单"))?;
    let mine = row_str(&row, "owner_id") == ctx.user.id;
    if !mine && (write || row.try_get::<i64, _>("is_public").unwrap_or(0) == 0) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            if write {
                "仅歌单所有者可修改"
            } else {
                "无权查看该歌单"
            },
        ));
    }
    Ok(row)
}

pub async fn delete_playlist(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    sqlx::query("DELETE FROM media_playlists WHERE id = ? AND owner_id = ?")
        .bind(&id)
        .bind(&ctx.user.id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaylistItemReq {
    pub photo_id: String,
}

pub async fn add_playlist_item(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PlaylistItemReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    let kind: Option<String> =
        sqlx::query_scalar("SELECT media_type FROM media_photos WHERE id = ?")
            .bind(&body.photo_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if kind.as_deref() != Some("audio") {
        return Err(ApiError::field(trace, "photo_id", "歌单只能添加音频条目"));
    }
    let pos: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(position), 0) + 1 FROM media_playlist_items WHERE playlist_id = ?",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(1);
    sqlx::query("INSERT OR IGNORE INTO media_playlist_items (playlist_id, photo_id, position, created_at) VALUES (?, ?, ?, ?)").bind(&id).bind(&body.photo_id).bind(pos).bind(iso_now()).execute(&state.pool).await.map_err(|_| internal(trace))?;
    sqlx::query("UPDATE media_playlists SET updated_at = ? WHERE id = ?")
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    Ok(Json(
        json!({"added": true, "playlist_id": id, "photo_id": body.photo_id}),
    ))
}

pub async fn list_playlist_items(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, false, trace).await?;
    let rows = sqlx::query("SELECT p.id, p.filename, p.title, p.artist, p.album, p.mime, p.size_bytes, p.duration_seconds, p.favorite, p.rating, p.ai_tags_json, p.people_json, p.taken_at, p.indexed_at, p.created_at, p.updated_at, i.position FROM media_playlist_items i JOIN media_photos p ON p.id = i.photo_id WHERE i.playlist_id = ? AND p.media_type = 'audio' ORDER BY i.position ASC")
        .bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "filename": row_str(&r, "filename"), "title": row_str(&r, "title"), "artist": row_str(&r, "artist"), "album": row_str(&r, "album"), "mime": row_str(&r, "mime"), "duration_seconds": r.try_get::<Option<f64>,_>("duration_seconds").ok().flatten(), "position": r.try_get::<i64,_>("position").unwrap_or(0), "stream_url": format!("/api/v1/media/photos/{}/stream", row_str(&r, "id"))})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn remove_playlist_item(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath((id, photo_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    playlist_access(&state, &ctx, &id, true, trace).await?;
    sqlx::query("DELETE FROM media_playlist_items WHERE playlist_id = ? AND photo_id = ?")
        .bind(&id)
        .bind(&photo_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(json!({"removed": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressReq {
    pub position_seconds: f64,
    pub duration_seconds: Option<f64>,
}

pub async fn save_progress(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    headers: HeaderMap,
    NasJson(body): NasJson<ProgressReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if !body.position_seconds.is_finite() || body.position_seconds < 0.0 {
        return Err(ApiError::field(
            trace,
            "position_seconds",
            "播放位置必须是非负数",
        ));
    }
    let stored: Option<Option<f64>> = sqlx::query_scalar(
        "SELECT duration_seconds FROM media_photos WHERE id = ? AND media_type = ?",
    )
    .bind(&id)
    .bind(state.config.kind.media_type())
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let Some(stored_duration) = stored else {
        return Err(nf(trace, "媒体"));
    };
    let duration = body
        .duration_seconds
        .filter(|v| v.is_finite() && *v > 0.0)
        .or(stored_duration)
        .unwrap_or(0.0);
    let position = if duration > 0.0 {
        body.position_seconds.min(duration)
    } else {
        body.position_seconds
    };
    let played = duration > 0.0 && position / duration > 0.95;
    let now = iso_now();
    sqlx::query("INSERT INTO media_progress (user_id, photo_id, position_seconds, duration_seconds, played, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, photo_id) DO UPDATE SET position_seconds = excluded.position_seconds, duration_seconds = excluded.duration_seconds, played = excluded.played, updated_at = excluded.updated_at")
        .bind(&ctx.user.id).bind(&id).bind(position).bind(duration).bind(if played { 1 } else { 0 }).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let device_id: String = headers
        .get("x-linas-device")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(80)
        .collect();
    let _ = state.event_tx.send(json!({
        "type": "progress", "user_id": ctx.user.id, "photo_id": id, "position_seconds": position,
        "duration_seconds": duration, "played": played, "updated_at": now, "device_id": device_id
    }));
    Ok(Json(
        json!({"photo_id": id, "position_seconds": position, "duration_seconds": duration, "played": played, "resume_from_start": played || position < duration * 0.05}),
    ))
}

pub async fn list_progress(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let app_type = state.config.kind.media_type();
    let continue_only = q
        .get("continue")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);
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
pub struct ClearProgressReq {
    pub confirm: String,
}

pub async fn clear_progress(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    NasJson(body): NasJson<ClearProgressReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if body.confirm != "CLEAR" {
        return Err(ApiError::field(trace, "confirm", "确认文本必须为 CLEAR"));
    }
    let res = sqlx::query("DELETE FROM media_progress WHERE user_id = ?")
        .bind(&ctx.user.id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(json!({"cleared": res.rows_affected()})))
}

// ---------------- Public media links ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaShareReq {
    #[serde(default)]
    pub password: String,
    pub expires_at: Option<String>,
    pub max_downloads: Option<i64>,
}

pub async fn create_media_share(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<MediaShareReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if state.config.kind != AppKind::Photos {
        return Err(ApiError::not_found(trace));
    }
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM media_photos WHERE id = ? AND media_type = 'photo'")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "照片"));
    }
    if let Some(exp) = &body.expires_at {
        if chrono::DateTime::parse_from_rfc3339(exp).is_err() {
            return Err(ApiError::field(
                trace,
                "expires_at",
                "过期时间必须是 RFC3339 时间",
            ));
        }
    }
    if body.max_downloads.is_some_and(|v| v <= 0) {
        return Err(ApiError::field(
            trace,
            "max_downloads",
            "最大下载次数必须大于 0",
        ));
    }
    let password_hash = if body.password.is_empty() {
        None
    } else {
        if body.password.len() < 6 || body.password.len() > 128 {
            return Err(ApiError::field(
                trace,
                "password",
                "分享密码长度必须为 6–128",
            ));
        }
        Some(hash_password(&body.password).map_err(|_| internal(trace))?)
    };
    let token = random_token(24);
    let link_id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO media_media_links (id, photo_id, token, password_hash, expires_at, max_downloads, download_count, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)")
        .bind(&link_id).bind(&id).bind(&token).bind(&password_hash).bind(&body.expires_at).bind(body.max_downloads).bind(&ctx.user.id).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "create app media share failed"); internal(trace) })?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": link_id, "token": token, "url": format!("/api/v1/public/media/{token}"), "photo_id": id, "password_required": body.password.is_empty() == false, "expires_at": body.expires_at, "max_downloads": body.max_downloads}),
        ),
    ))
}

pub async fn public_media_download(
    State(state): State<AppState>,
    AxPath(token): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let trace = "";
    let row = sqlx::query("SELECT id, photo_id, password_hash, expires_at, max_downloads, download_count FROM media_media_links WHERE token = ? LIMIT 1")
        .bind(&token).fetch_optional(&state.pool).await.map_err(|error| { tracing::error!(error = %error, "load public media link failed"); internal(trace) })?
        .ok_or_else(|| nf(trace, "分享链接"))?;
    if let Some(exp) = row_opt_str(&row, "expires_at") {
        if chrono::DateTime::parse_from_rfc3339(&exp)
            .map(|dt| chrono::Utc::now() >= dt.with_timezone(&chrono::Utc))
            .unwrap_or(true)
        {
            return Err(ApiError::new(
                trace,
                StatusCode::GONE,
                "LINAS-APP-SHARE-001",
                "分享链接已过期",
                "该分享链接已过期",
            ));
        }
    }
    if let Some(max) = row
        .try_get::<Option<i64>, _>("max_downloads")
        .ok()
        .flatten()
    {
        if row.try_get::<i64, _>("download_count").unwrap_or(0) >= max {
            return Err(ApiError::new(
                trace,
                StatusCode::GONE,
                "LINAS-APP-SHARE-002",
                "分享次数已用完",
                "该分享链接的下载次数已用完",
            ));
        }
    }
    if let Some(hash) = row_opt_str(&row, "password_hash") {
        let supplied = q.get("password").cloned().unwrap_or_default();
        if supplied.is_empty() {
            return Err(ApiError::unauthorized(trace, "该分享链接需要提取密码"));
        }
        if !crate::crypto::verify_password(&supplied, &hash) {
            return Err(ApiError::unauthorized(trace, "分享密码不正确"));
        }
    }
    let updated = sqlx::query("UPDATE media_media_links SET download_count = download_count + 1, updated_at = ? WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)")
        .bind(iso_now()).bind(row_str(&row, "id")).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-APP-SHARE-002",
            "分享次数已用完",
            "该分享链接的下载次数已用完",
        ));
    }
    let photo_id = row_str(&row, "photo_id");
    let (path, mime, filename) = photo_file(&state, &photo_id, trace).await?;
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    serve_file_stream(
        &path,
        &mime,
        &filename,
        range.as_deref(),
        trace,
        "attachment",
    )
    .await
}

// ---------------- DLNA (Cinema) ----------------

pub async fn get_dlna(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let reply = state
        .nas_client
        .internal(&Method::GET, "/api/v1/internal/media/dlna", None, None)
        .await
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-APP-DEP-002",
                "DLNA 配置服务不可用",
                e,
            )
        })?;
    if reply.status != StatusCode::OK {
        return Err(reply_error(&reply, trace));
    }
    let v = reply.json().map_err(|_| internal(trace))?;
    Ok(Json(v))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlnaReq {
    pub enabled: bool,
    #[serde(default)]
    pub library_ids: Vec<String>,
    #[serde(default)]
    pub user_groups: Vec<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub allowed_clients: Option<Vec<String>>,
}

/// Cinema 的 DLNA 开关不再旁路写 /etc/minidlna.conf：把当前应用媒体库解析为真实目录，
/// 通过内部桥交由 linasd 唯一属主统一写入配置、重启 minidlna 并同步 nftables 白名单。
pub async fn save_dlna(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    NasJson(body): NasJson<DlnaReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    require_cap(&ctx, trace, "storage.manage")?;
    if !ctx.is_admin {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-APP-AUTHZ-001",
            "仅主 NAS 管理员可配置 DLNA",
        ));
    }
    if body.library_ids.len() > 64
        || body
            .library_ids
            .iter()
            .any(|s| s.is_empty() || s.len() > 64)
    {
        return Err(ApiError::field(
            trace,
            "library_ids",
            "媒体库 ID 不合法或数量超限",
        ));
    }
    let mut media_dirs = Vec::new();
    for lib_id in &body.library_ids {
        let row = sqlx::query("SELECT id, name, mount_path, subpath FROM media_libraries WHERE id = ? AND enabled = 1")
            .bind(lib_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
        let Some(row) = row else {
            return Err(ApiError::field(
                trace,
                "library_ids",
                format!("媒体库不存在或未启用: {lib_id}"),
            ));
        };
        let mount = row_str(&row, "mount_path");
        let sub = row_str(&row, "subpath");
        let full = if sub.is_empty() {
            mount
        } else {
            format!("{}/{}", mount.trim_end_matches('/'), sub)
        };
        if !Path::new(&full).is_dir() {
            continue;
        }
        media_dirs.push(json!({"id": row_str(&row, "id"), "name": row_str(&row, "name"), "kind": state.config.kind.media_type(), "path": full}));
    }
    let payload = json!({
        "enabled": body.enabled,
        "library_ids": body.library_ids,
        "user_groups": body.user_groups,
        "port": body.port,
        "allowed_clients": body.allowed_clients.unwrap_or_default(),
        "media_dirs": media_dirs,
        "user_id": ctx.user.id,
    });
    let reply = state
        .nas_client
        .internal(
            &Method::PUT,
            "/api/v1/internal/media/dlna",
            Some(&payload),
            None,
        )
        .await
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-APP-DEP-002",
                "DLNA 配置服务不可用",
                e,
            )
        })?;
    if reply.status != StatusCode::OK {
        return Err(reply_error(&reply, trace));
    }
    let v: Value = reply.json().map_err(|_| internal(trace))?;
    Ok(Json(json!({"saved": true, "config": v["config"]})))
}

// ---------------- Transcoding ----------------

async fn ffmpeg_available() -> bool {
    tokio::process::Command::new("ffmpeg")
        .arg("-version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

struct HlsSession {
    dir: PathBuf,
    media_id: String,
    user_id: String,
    playlist: PathBuf,
    created: Instant,
    last_access: Instant,
    child: tokio::process::Child,
    lease: MediaLeaseDto,
}

fn hls_sessions() -> &'static tokio::sync::Mutex<HashMap<String, HlsSession>> {
    static SESSIONS: OnceLock<tokio::sync::Mutex<HashMap<String, HlsSession>>> = OnceLock::new();
    SESSIONS.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

async fn cleanup_hls_sessions(state: &AppState, keep: Option<&str>) {
    let mut removed = Vec::new();
    {
        let mut map = hls_sessions().lock().await;
        let now = Instant::now();
        let expired: Vec<String> = map
            .iter()
            .filter(|(id, s)| {
                Some(id.as_str()) != keep
                    && (now.duration_since(s.last_access) > Duration::from_secs(600)
                        || now.duration_since(s.created) > Duration::from_secs(24 * 3600))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(mut session) = map.remove(&id) {
                let _ = session.child.start_kill();
                removed.push((session.dir, session.lease));
            }
        }
    }
    for (dir, lease) in removed {
        state.nas_client.release_lease(&lease).await;
        tokio::spawn(async move {
            let _ = tokio::fs::remove_dir_all(dir).await;
        });
    }
}

fn playlist_ready(path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.contains("#EXTM3U") && (text.contains("#EXTINF") || text.contains("#EXT-X-ENDLIST"))
}

fn transcode_filter(probe: &Value, max_height: i64) -> String {
    let dr = probe["dynamic_range"].as_str().unwrap_or("sdr");
    let dv = probe["dolby_vision"].as_bool().unwrap_or(false);
    if dv || dr == "hdr10" || dr == "hlg" {
        // HDR/Dolby Vision 源在客户端不直接支持时做 HDR→SDR 色调映射，避免浏览器输出灰片或偏色。
        "zscale=t=linear:npl=100,format=gbrpf32le,zscale=p=bt709,tonemap=tonemap=hable:desat=0,zscale=t=bt709:m=bt709:r=tv,format=yuv420p".to_string()
    } else {
        format!("scale=-2:'min({max_height},ih)'")
    }
}

fn choose_height(probe: &Value, requested: &str) -> i64 {
    let source_h = probe["height"].as_i64().unwrap_or(1080).max(240);
    match requested {
        "480" => 480.min(source_h),
        "720" => 720.min(source_h),
        "1080" => 1080.min(source_h),
        _ => source_h.min(1080),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSubtitleUploadReq {
    pub language: String,
    #[serde(default)]
    pub label: String,
    pub format: String,
    pub content: String,
}

fn srt_text_to_vtt(input: &str) -> String {
    let text = input
        .trim_start_matches('\u{feff}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    if text.trim_start().starts_with("WEBVTT") {
        return text;
    }
    let mut out = String::from("WEBVTT\n\n");
    for line in text.lines() {
        if line.contains("-->") {
            out.push_str(&line.replace(',', "."));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

async fn text_subtitle_to_vtt(content: &str, format: &str, trace: &str) -> ApiResult<String> {
    match format {
        "vtt" => Ok(srt_text_to_vtt(content)),
        "srt" => Ok(srt_text_to_vtt(content)),
        "ass" | "ssa" => {
            if !ffmpeg_available().await {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-MEDIA-001",
                    "转码器不可用",
                    "ASS/SSA 转 VTT 需要 ffmpeg",
                ));
            }
            let tmp =
                std::env::temp_dir().join(format!("linas-sub-{}.{}", random_token(12), format));
            tokio::fs::write(&tmp, content.as_bytes())
                .await
                .map_err(|_| internal(trace))?;
            let out = tokio::process::Command::new("ffmpeg")
                .args(["-v", "error", "-i"])
                .arg(&tmp)
                .args(["-f", "webvtt", "-"])
                .output()
                .await;
            let _ = tokio::fs::remove_file(&tmp).await;
            let out = out.map_err(|_| internal(trace))?;
            if !out.status.success() {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-SUBTITLE-FORMAT",
                    "字幕解析失败",
                    String::from_utf8_lossy(&out.stderr)
                        .chars()
                        .take(200)
                        .collect::<String>(),
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).to_string())
        }
        _ => Err(ApiError::field(
            trace,
            "format",
            "字幕格式仅支持 srt、vtt、ass、ssa",
        )),
    }
}

pub async fn list_media_subtitles(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let (_path, _mime, _filename) = photo_file(&state, &id, trace).await?;
    let probe = sqlx::query_scalar::<_, String>(
        "SELECT probe_json FROM media_photos WHERE id = ? AND media_type = ?",
    )
    .bind(&id)
    .bind(state.config.kind.media_type())
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    .unwrap_or_else(|| json!({}));
    let mut embedded: Vec<Value> = Vec::new();
    for (i, t) in probe["subtitle_tracks"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let sub_index = t["sub_index"].as_i64().unwrap_or(i as i64);
        let bitmap = t["bitmap"].as_bool().unwrap_or(false);
        embedded.push(json!({"id": format!("e:{sub_index}"), "source": "embedded", "format": t["codec"], "codec": t["codec"], "bitmap": bitmap, "language": t["language"], "label": t["title"], "default": t["default"], "text_vtt": !bitmap, "burn": bitmap}));
    }
    let mut sidecar: Vec<Value> = Vec::new();
    for (i, sc) in probe["sidecar_subtitles"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let format = sc["format"].as_str().unwrap_or("");
        sidecar.push(json!({"id": format!("s:{i}"), "source": "sidecar", "format": format, "codec": format, "bitmap": false, "language": sc["language"], "label": sc["label"], "default": false, "text_vtt": true, "burn": format == "ass" || format == "ssa"}));
    }
    let rows = sqlx::query("SELECT id, language, label, format, created_at FROM media_app_subtitles WHERE media_id = ? AND uploader_id = ? ORDER BY created_at ASC").bind(&id).bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let uploaded: Vec<Value> = rows.iter().map(|r| { let fmt = row_str(r, "format"); json!({"id": format!("u:{}", row_str(r, "id")), "row_id": row_str(r, "id"), "source": "uploaded", "format": fmt, "codec": fmt, "bitmap": false, "language": row_str(r, "language"), "label": row_str(r, "label"), "default": false, "text_vtt": true, "burn": fmt == "ass" || fmt == "ssa", "created_at": row_str(r, "created_at")}) }).collect();
    Ok(Json(
        json!({"embedded": embedded, "sidecar": sidecar, "uploaded": uploaded}),
    ))
}

pub async fn upload_media_subtitle(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AppSubtitleUploadReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let (_path, _mime, _filename) = photo_file(&state, &id, trace).await?;
    if body.content.len() > 5 * 1024 * 1024 {
        return Err(ApiError::field(trace, "content", "字幕文件超过 5 MiB"));
    }
    if body.content.contains('\0') {
        return Err(ApiError::field(trace, "content", "字幕包含非法控制字符"));
    }
    let format = body.format.trim().to_ascii_lowercase();
    if !matches!(format.as_str(), "srt" | "vtt" | "ass" | "ssa") {
        return Err(ApiError::field(
            trace,
            "format",
            "本地字幕仅支持 SRT、ASS、SSA、VTT",
        ));
    }
    if body.language.is_empty()
        || body.language.len() > 16
        || !body
            .language
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::field(trace, "language", "语言代码不合法"));
    }
    let label: String = body
        .label
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let label = if label.trim().is_empty() {
        format!("上传字幕 ({format})")
    } else {
        label.trim().to_string()
    };
    // 至少验证文本格式可解析，避免写入后无法显示。
    let _ = text_subtitle_to_vtt(&body.content, &format, trace).await?;
    let sid = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO media_app_subtitles (id, media_id, uploader_id, language, label, format, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&sid).bind(&id).bind(&ctx.user.id).bind(&body.language).bind(&label).bind(&format).bind(&body.content).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": format!("u:{sid}"), "row_id": sid, "media_id": id, "language": body.language, "label": label, "format": format, "created_at": now}),
        ),
    ))
}

pub async fn delete_media_subtitle(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath((id, sub_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let row =
        sqlx::query("SELECT uploader_id FROM media_app_subtitles WHERE id = ? AND media_id = ?")
            .bind(&sub_id)
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "字幕"))?;
    if row_str(&row, "uploader_id") != ctx.user.id {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只能删除自己上传的字幕",
        ));
    }
    sqlx::query("DELETE FROM media_app_subtitles WHERE id = ? AND media_id = ?")
        .bind(&sub_id)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(json!({"deleted": true, "id": sub_id})))
}

pub async fn media_subtitle_vtt(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath((id, sub_ref)): AxPath<(String, String)>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let (path, mime, _) = photo_file(&state, &id, trace).await?;
    let probe = sqlx::query_scalar::<_, String>(
        "SELECT probe_json FROM media_photos WHERE id = ? AND media_type = ?",
    )
    .bind(&id)
    .bind(state.config.kind.media_type())
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    .unwrap_or_else(|| json!({}));
    let (kind, val) = sub_ref
        .split_once(':')
        .ok_or_else(|| ApiError::field(trace, "sub_ref", "字幕标识不合法"))?;
    let vtt = match kind {
        "e" => {
            let idx: i64 = val
                .parse()
                .map_err(|_| ApiError::field(trace, "sub_ref", "内嵌字幕序号不合法"))?;
            let tracks = probe["subtitle_tracks"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let track = tracks
                .iter()
                .find(|t| t["sub_index"].as_i64() == Some(idx) || t["index"].as_i64() == Some(idx))
                .ok_or_else(|| nf(trace, "字幕轨道"))?;
            let bitmap = track["bitmap"].as_bool().unwrap_or(false)
                || matches!(
                    track["codec"].as_str().unwrap_or(""),
                    "hdmv_pgs_subtitle" | "dvd_subtitle" | "dvb_subtitle" | "xsub"
                );
            if bitmap {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-SUBTITLE-BITMAP",
                    "图形字幕需要烧录",
                    "请选择烧录转码播放该图形字幕",
                ));
            }
            if !ffmpeg_available().await {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-MEDIA-001",
                    "转码器不可用",
                    "提取内嵌字幕需要 ffmpeg",
                ));
            }
            let bluray = mime == "video/x-bluray" || probe["bluray"].as_bool().unwrap_or(false);
            let mut cmd = tokio::process::Command::new("ffmpeg");
            cmd.args(["-v", "error"]);
            if bluray {
                cmd.args(["-playlist", "0"]);
            }
            cmd.arg("-i").arg(if bluray {
                format!("bluray:{}", path.display())
            } else {
                path.to_string_lossy().to_string()
            });
            let rel = track["sub_index"].as_i64().unwrap_or(idx);
            cmd.args(["-map", &format!("0:s:{rel}"), "-f", "webvtt", "-"])
                .stdin(std::process::Stdio::null());
            let out = cmd.output().await.map_err(|_| internal(trace))?;
            if !out.status.success() {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-SUBTITLE-FORMAT",
                    "内嵌字幕提取失败",
                    "该字幕无法转换为 WebVTT",
                ));
            }
            String::from_utf8_lossy(&out.stdout).to_string()
        }
        "s" => {
            let idx: usize = val
                .parse()
                .map_err(|_| ApiError::field(trace, "sub_ref", "外挂字幕序号不合法"))?;
            let sc = probe["sidecar_subtitles"]
                .as_array()
                .and_then(|a| a.get(idx))
                .ok_or_else(|| nf(trace, "外挂字幕"))?;
            let name = sc["file"].as_str().unwrap_or("");
            if name.is_empty()
                || name.contains('/')
                || name.contains('\\')
                || name == "."
                || name == ".."
            {
                return Err(nf(trace, "外挂字幕"));
            }
            let dir = path.parent().ok_or_else(|| nf(trace, "外挂字幕"))?;
            let file = dir.join(name);
            if !file.is_file() {
                return Err(nf(trace, "外挂字幕"));
            }
            let content = tokio::fs::read_to_string(&file)
                .await
                .map_err(|_| nf(trace, "外挂字幕"))?;
            if content.len() > 5 * 1024 * 1024 {
                return Err(ApiError::field(trace, "sub_ref", "外挂字幕超过 5 MiB"));
            }
            text_subtitle_to_vtt(&content, sc["format"].as_str().unwrap_or("srt"), trace).await?
        }
        "u" => {
            let row = sqlx::query("SELECT uploader_id, format, content FROM media_app_subtitles WHERE id = ? AND media_id = ?").bind(val).bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "字幕"))?;
            if row_str(&row, "uploader_id") != ctx.user.id {
                return Err(ApiError::not_found(trace));
            }
            text_subtitle_to_vtt(&row_str(&row, "content"), &row_str(&row, "format"), trace).await?
        }
        _ => return Err(ApiError::field(trace, "sub_ref", "字幕标识不合法")),
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/vtt; charset=utf-8")
        .header(header::CACHE_CONTROL, "private, no-store")
        .body(Body::from(vtt))
        .map_err(|_| internal(trace))
}

pub async fn transcode_info(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let (path, mime, _) = photo_file(&state, &id, trace).await?;
    let row = sqlx::query("SELECT probe_json FROM media_photos WHERE id = ? AND media_type = ?")
        .bind(&id)
        .bind(state.config.kind.media_type())
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let probe = row
        .map(|r| serde_json::from_str::<Value>(&row_str(&r, "probe_json")).unwrap_or(json!({})))
        .unwrap_or_else(|| json!({}));
    let ffmpeg = ffmpeg_available().await;
    let is_bluray = mime == "video/x-bluray" || probe["bluray"].as_bool().unwrap_or(false);
    let container = probe["container"].as_str().unwrap_or("");
    let video_codec = probe["video_codec"].as_str().unwrap_or("");
    let audio_codec = probe["audio_codec"].as_str().unwrap_or("");
    let audio_safe = !matches!(
        audio_codec,
        "truehd" | "dts" | "dts-hd" | "dca" | "flac" | "opus"
    );
    let codec_safe = matches!(video_codec, "" | "h264" | "vp8" | "vp9" | "av1");
    let direct_play = !is_bluray
        && audio_safe
        && codec_safe
        && (matches!(mime.as_str(), "video/mp4" | "video/webm")
            || mime.starts_with("image/")
            || mime.starts_with("audio/"));
    let hls_url = if ffmpeg && !mime.starts_with("image/") && !mime.starts_with("audio/") {
        Some(format!("/api/v1/media/photos/{id}/hls/playlist.m3u8"))
    } else {
        None
    };
    let source_height = probe["height"].as_i64().unwrap_or(1080).max(480);
    let qualities: Vec<i64> = [1080, 720, 480]
        .into_iter()
        .filter(|q| *q <= source_height)
        .collect();
    Ok(Json(json!({
        "id": id, "mime": mime, "path": path.to_string_lossy(), "direct_play": direct_play, "duration_seconds": probe["duration_seconds"].clone(),
        "transcode_available": ffmpeg, "hls_available": hls_url.is_some(), "hls_url": hls_url,
        "transcode_url": if direct_play || !ffmpeg { Value::Null } else { json!(format!("/api/v1/media/photos/{id}/transcode")) },
        "error_code": if !direct_play && !ffmpeg { json!("LINAS-MEDIA-001") } else { Value::Null },
        "bluray": is_bluray, "container": container, "video_codec": video_codec, "audio_codec": audio_codec,
        "dynamic_range": probe["dynamic_range"].as_str().unwrap_or("sdr"),
        "dolby_vision": probe["dolby_vision"].as_bool().unwrap_or(false), "dv_profile": probe["dv_profile"].clone(),
        "dolby_atmos": probe["dolby_atmos"].as_bool().unwrap_or(false), "dolby_audio": probe["dolby_audio"].as_bool().unwrap_or(false),
        "audio_tracks": probe["audio_tracks"].clone(), "subtitle_tracks": probe["subtitle_tracks"].clone(),
        "bluray_playlists": probe["bluray_playlists"].clone(),
        "qualities": qualities,
    })))
}

pub async fn transcode_photo(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let (path, mime, filename) = photo_file(&state, &id, trace).await?;
    if matches!(mime.as_str(), "video/mp4" | "video/webm")
        || mime.starts_with("image/")
        || mime.starts_with("audio/")
    {
        let range = headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        return serve_file_stream(&path, &mime, &filename, range.as_deref(), trace, "inline").await;
    }
    let probe = sqlx::query_scalar::<_, String>(
        "SELECT probe_json FROM media_photos WHERE id = ? AND media_type = ?",
    )
    .bind(&id)
    .bind(state.config.kind.media_type())
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    .unwrap_or_else(|| json!({}));
    let is_bluray = mime == "video/x-bluray" || probe["bluray"].as_bool().unwrap_or(false);
    let safe_id: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let out_path = format!(
        "/tmp/linas-{}-transcode-{safe_id}.mp4",
        state.config.kind.key()
    );
    let mut cmd = tokio::process::Command::new("ffmpeg");
    cmd.arg("-y");
    if is_bluray {
        cmd.args(["-playlist", "0", "-i"])
            .arg(format!("bluray:{}", path.display()));
    } else {
        cmd.arg("-i").arg(&path);
    }
    cmd.args(["-map", "0:v:0", "-map", "0:a:0?", "-vf"])
        .arg(transcode_filter(&probe, 1080))
        .args([
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "192k",
            "-movflags",
            "frag_keyframe+empty_moov",
        ])
        .arg(&out_path);
    let output = cmd.output().await.map_err(|error| {
        tracing::error!(error = %error, "spawn ffmpeg failed");
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-MEDIA-001",
            "无法播放此媒体格式",
            "转码不可用或失败，可下载原文件播放",
        )
    })?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        tracing::error!(stderr = %err.chars().take(500).collect::<String>(), "ffmpeg transcode failed");
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-MEDIA-001",
            "无法播放此媒体格式",
            "转码不可用或失败，可下载原文件播放",
        ));
    }
    let file = tokio::fs::File::open(&out_path)
        .await
        .map_err(|_| internal(trace))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "video/mp4")
        .header(header::CACHE_CONTROL, "private, max-age=300")
        .body(Body::from_stream(tokio_util::io::ReaderStream::new(file)))
        .map_err(|_| internal(trace))
}

#[derive(Clone)]
enum HlsSubtitle {
    TextAss(PathBuf),
    Bitmap(i64),
}

fn ass_filter_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace(':', "\\:")
        .replace('\'', "\\\'")
}

async fn convert_subtitle_to_ass(input: &Path, output: &Path) -> Result<(), String> {
    let out = tokio::process::Command::new("ffmpeg")
        .args(["-v", "error", "-y", "-i"])
        .arg(input)
        .args(["-f", "ass"])
        .arg(output)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() || !output.is_file() {
        return Err(String::from_utf8_lossy(&out.stderr)
            .chars()
            .take(200)
            .collect::<String>());
    }
    Ok(())
}

fn rewrite_hls_playlist(content: &str, sid: &str) -> String {
    content
        .lines()
        .map(|line| {
            if line.is_empty() || line.starts_with('#') {
                line.to_string()
            } else {
                format!("{sid}/{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

struct HlsCmdSpec<'a> {
    path: &'a Path,
    start: f64,
    is_bluray: bool,
    playlist_id: Option<&'a str>,
    base_vf: &'a str,
    sub_mode: Option<&'a HlsSubtitle>,
    audio_index: Option<i64>,
    audio_channels: i64,
    seg_pattern: &'a Path,
    playlist: &'a Path,
}

fn build_hls_cmd(
    spec: &HlsCmdSpec<'_>,
    hw: Option<&crate::gpu::HwKind>,
    log_path: &Path,
) -> std::io::Result<tokio::process::Command> {
    let log_file = std::fs::File::create(log_path)?;
    let log_err = log_file.try_clone()?;
    let mut cmd = tokio::process::Command::new("ffmpeg");
    cmd.args(["-hide_banner", "-loglevel", "warning", "-y"]);
    let (is_vaapi, render_node, is_nvenc) = match hw {
        Some(crate::gpu::HwKind::Vaapi { node }) => (true, Some(node.as_str()), false),
        Some(crate::gpu::HwKind::Nvenc) => (false, None, true),
        None => (false, None, false),
    };
    if let Some(node) = render_node {
        cmd.arg("-vaapi_device").arg(node);
    }
    if spec.start >= 0.5 {
        cmd.args(["-ss", &format!("{:.3}", spec.start)]);
    }
    if spec.is_bluray {
        if let Some(pid) = spec.playlist_id {
            cmd.args(["-playlist", pid]);
        }
        cmd.arg("-i").arg(format!("bluray:{}", spec.path.display()));
    } else {
        cmd.arg("-i").arg(spec.path);
    }
    let hw_vf = |vf: &str| {
        if is_vaapi {
            format!("{vf},format=nv12,hwupload")
        } else {
            vf.to_string()
        }
    };
    match spec.sub_mode {
        Some(HlsSubtitle::Bitmap(rel)) => {
            let fc = if is_vaapi {
                format!(
                    "[0:v:0]{base}[vbase];[vbase][0:s:{rel}]overlay=shortest=1,format=nv12,hwupload[vout]",
                    base = spec.base_vf
                )
            } else {
                format!(
                    "[0:v:0]{base}[vbase];[vbase][0:s:{rel}]overlay=shortest=1[vout]",
                    base = spec.base_vf
                )
            };
            cmd.args(["-filter_complex", &fc, "-map", "[vout]"]);
        }
        Some(HlsSubtitle::TextAss(ass)) => {
            let vf = format!("{},ass='{}'", spec.base_vf, ass_filter_path(ass));
            cmd.args(["-map", "0:v:0", "-vf", &hw_vf(&vf)]);
        }
        None => {
            cmd.args(["-map", "0:v:0", "-vf", &hw_vf(spec.base_vf)]);
        }
    }
    if let Some(idx) = spec.audio_index {
        cmd.args(["-map", &format!("0:{idx}")]);
    } else {
        cmd.args(["-map", "0:a:0?"]);
    }
    if is_vaapi {
        cmd.args([
            "-c:v",
            "h264_vaapi",
            "-qp",
            "23",
            "-force_key_frames",
            "expr:gte(t,n_forced*4)",
        ]);
    } else if is_nvenc {
        cmd.args([
            "-c:v",
            "h264_nvenc",
            "-preset",
            "p4",
            "-cq",
            "23",
            "-b:v",
            "0",
            "-pix_fmt",
            "yuv420p",
            "-force_key_frames",
            "expr:gte(t,n_forced*4)",
        ]);
    } else {
        cmd.args([
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-tune",
            "zerolatency",
            "-crf",
            "23",
            "-pix_fmt",
            "yuv420p",
            "-force_key_frames",
            "expr:gte(t,n_forced*4)",
            "-sc_threshold",
            "0",
        ]);
    }
    if spec.audio_index.is_some() {
        cmd.args([
            "-c:a",
            "aac",
            "-b:a",
            if spec.audio_channels >= 6 {
                "384k"
            } else {
                "192k"
            },
            "-ac",
            if spec.audio_channels >= 6 { "6" } else { "2" },
        ]);
    } else {
        cmd.arg("-an");
    }
    cmd.args([
        "-max_muxing_queue_size",
        "2048",
        "-f",
        "hls",
        "-hls_time",
        "4",
        "-hls_list_size",
        "8",
        "-hls_flags",
        "independent_segments+delete_segments",
        "-hls_segment_filename",
    ])
    .arg(spec.seg_pattern)
    .arg(spec.playlist)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::from(log_file))
    .stderr(std::process::Stdio::from(log_err))
    .kill_on_drop(true);
    Ok(cmd)
}

pub async fn hls_playlist(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath(id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    // 已存在会话的列表刷新：保持同一 ffmpeg 进程，不重新起转码；分片相对地址重写为带会话前缀。
    if let Some(sid) = q.get("sid").filter(|v| !v.is_empty()) {
        if !sid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(ApiError::field(trace, "sid", "会话标识不合法"));
        }
        let mut map = hls_sessions().lock().await;
        let Some(s) = map.get_mut(sid) else {
            return Err(nf(trace, "转码会话"));
        };
        if s.media_id != id || s.user_id != ctx.user.id {
            return Err(ApiError::not_found(trace));
        }
        s.last_access = Instant::now();
        let path = s.playlist.clone();
        drop(map);
        let raw = tokio::fs::read_to_string(&path)
            .await
            .map_err(|_| nf(trace, "转码会话"))?;
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Linas-Hls-Session", sid.as_str())
            .body(Body::from(rewrite_hls_playlist(&raw, sid)))
            .map_err(|_| internal(trace));
    }
    let (path, mime, _filename) = photo_file(&state, &id, trace).await?;
    if mime.starts_with("image/") || mime.starts_with("audio/") {
        return Err(ApiError::field(trace, "id", "图片与音频无需 HLS 转码"));
    }
    if !ffmpeg_available().await {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-MEDIA-001",
            "转码不可用",
            "当前系统未安装或无法调用 ffmpeg",
        ));
    }
    let probe = sqlx::query_scalar::<_, String>(
        "SELECT probe_json FROM media_photos WHERE id = ? AND media_type = ?",
    )
    .bind(&id)
    .bind(state.config.kind.media_type())
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    .unwrap_or_else(|| json!({}));
    let is_bluray = mime == "video/x-bluray" || probe["bluray"].as_bool().unwrap_or(false);
    let start = q
        .get("t")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
        .min(86400.0);
    let quality = q.get("q").map(String::as_str).unwrap_or("auto");
    let max_height = choose_height(&probe, quality);
    // 选择音轨：只接受探测结果中真实存在的流索引，避免任意 map 注入。
    let requested_audio = q.get("audio").and_then(|v| v.parse::<i64>().ok());
    let tracks = probe["audio_tracks"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let selected_track = requested_audio
        .and_then(|idx| {
            tracks
                .iter()
                .find(|t| t["index"].as_i64() == Some(idx))
                .cloned()
        })
        .or_else(|| tracks.first().cloned());
    let audio_index = selected_track.as_ref().and_then(|t| t["index"].as_i64());
    let audio_channels = selected_track
        .as_ref()
        .and_then(|t| t["channels"].as_i64())
        .unwrap_or(2);
    let playlist_id = if is_bluray {
        q.get("pl")
            .and_then(|v| v.parse::<u32>().ok())
            .map(|n| format!("{n:05}"))
    } else {
        None
    };
    if let Some(pid) = &playlist_id {
        let exists = probe["bluray_playlists"]
            .as_array()
            .map(|arr| arr.iter().any(|p| p["id"].as_str() == Some(pid.as_str())))
            .unwrap_or(false);
        if !exists {
            return Err(ApiError::field(trace, "pl", "蓝光播放列表不存在"));
        }
    }
    cleanup_hls_sessions(&state, None).await;
    let active_sessions = hls_sessions()
        .lock()
        .await
        .values()
        .filter(|s| s.user_id == ctx.user.id)
        .count();
    if active_sessions >= 2 {
        return Err(ApiError::new(
            trace,
            StatusCode::TOO_MANY_REQUESTS,
            "LINAS-MEDIA-001",
            "并发转码会话已达上限",
            "同一账户最多同时进行 2 路转码播放，请关闭其他播放窗口后重试",
        ));
    }
    let sid = random_token(24)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>();
    let dir = std::env::temp_dir().join(format!("linas-{}-hls-{}", state.config.kind.key(), sid));
    tokio::fs::create_dir_all(&dir).await.map_err(|e| {
        tracing::error!(error = %e, "create hls dir failed");
        internal(trace)
    })?;
    let sub_mode: Option<HlsSubtitle> = if let Some(sref) = q.get("sub").filter(|v| !v.is_empty()) {
        let (kind, val) = sref
            .split_once(':')
            .ok_or_else(|| ApiError::field(trace, "sub", "字幕参数不合法"))?;
        let source_bluray = if is_bluray {
            Some(format!("bluray:{}", path.display()))
        } else {
            None
        };
        match kind {
            "e" => {
                let idx: i64 = val
                    .parse()
                    .map_err(|_| ApiError::field(trace, "sub", "内嵌字幕序号不合法"))?;
                let tracks = probe["subtitle_tracks"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let track = tracks
                    .iter()
                    .find(|t| {
                        t["sub_index"].as_i64() == Some(idx) || t["index"].as_i64() == Some(idx)
                    })
                    .ok_or_else(|| ApiError::field(trace, "sub", "内嵌字幕轨道不存在"))?;
                let rel = track["sub_index"].as_i64().unwrap_or(idx);
                let bitmap = track["bitmap"].as_bool().unwrap_or(false)
                    || matches!(
                        track["codec"].as_str().unwrap_or(""),
                        "hdmv_pgs_subtitle"
                            | "dvd_subtitle"
                            | "dvb_subtitle"
                            | "xsub"
                            | "dvb_teletext"
                    );
                if bitmap {
                    Some(HlsSubtitle::Bitmap(rel))
                } else {
                    if !ffmpeg_available().await {
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return Err(ApiError::new(
                            trace,
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-MEDIA-001",
                            "转码器不可用",
                            "字幕烧录需要 ffmpeg",
                        ));
                    }
                    let ass = dir.join("sub.ass");
                    let mut cmd = tokio::process::Command::new("ffmpeg");
                    cmd.args(["-v", "error", "-y"]);
                    if let Some(b) = &source_bluray {
                        cmd.args(["-playlist", "0", "-i", b]);
                    } else {
                        cmd.arg("-i").arg(&path);
                    }
                    let out = cmd
                        .args(["-map", &format!("0:s:{rel}"), "-f", "ass"])
                        .arg(&ass)
                        .output()
                        .await
                        .map_err(|_| internal(trace))?;
                    if !out.status.success() || !ass.is_file() {
                        let _ = tokio::fs::remove_dir_all(&dir).await;
                        return Err(ApiError::new(
                            trace,
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-SUBTITLE-FORMAT",
                            "字幕烧录准备失败",
                            "无法提取该文本字幕",
                        ));
                    }
                    Some(HlsSubtitle::TextAss(ass))
                }
            }
            "s" => {
                let idx: usize = val
                    .parse()
                    .map_err(|_| ApiError::field(trace, "sub", "外挂字幕序号不合法"))?;
                let sc = probe["sidecar_subtitles"]
                    .as_array()
                    .and_then(|a| a.get(idx))
                    .ok_or_else(|| ApiError::field(trace, "sub", "外挂字幕不存在"))?;
                let name = sc["file"].as_str().unwrap_or("");
                if name.is_empty()
                    || name.contains('/')
                    || name.contains('\\')
                    || name == "."
                    || name == ".."
                {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return Err(ApiError::field(trace, "sub", "外挂字幕不存在"));
                }
                let src = path
                    .parent()
                    .ok_or_else(|| ApiError::field(trace, "sub", "外挂字幕不存在"))?
                    .join(name);
                if !src.is_file() {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return Err(ApiError::field(trace, "sub", "外挂字幕不存在"));
                }
                let ass = dir.join("sub.ass");
                if let Err(e) = convert_subtitle_to_ass(&src, &ass).await {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return Err(ApiError::new(
                        trace,
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "LINAS-SUBTITLE-FORMAT",
                        "字幕烧录准备失败",
                        e,
                    ));
                }
                Some(HlsSubtitle::TextAss(ass))
            }
            "u" => {
                let row = sqlx::query("SELECT uploader_id, format, content FROM media_app_subtitles WHERE id = ? AND media_id = ?").bind(val).bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::field(trace, "sub", "字幕不存在"))?;
                if row_str(&row, "uploader_id") != ctx.user.id {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return Err(ApiError::not_found(trace));
                }
                let raw = dir.join(format!("upload.{}", row_str(&row, "format")));
                tokio::fs::write(&raw, row_str(&row, "content").as_bytes())
                    .await
                    .map_err(|_| internal(trace))?;
                let ass = dir.join("sub.ass");
                if let Err(e) = convert_subtitle_to_ass(&raw, &ass).await {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return Err(ApiError::new(
                        trace,
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "LINAS-SUBTITLE-FORMAT",
                        "字幕烧录准备失败",
                        e,
                    ));
                }
                let _ = tokio::fs::remove_file(&raw).await;
                Some(HlsSubtitle::TextAss(ass))
            }
            _ => {
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return Err(ApiError::field(trace, "sub", "字幕参数不合法"));
            }
        }
    } else {
        None
    };
    let playlist = dir.join("index.m3u8");
    let seg_pattern = dir.join("seg_%05d.ts");
    let log_path = dir.join("ffmpeg.log");
    let base_vf = transcode_filter(&probe, max_height);
    let spec = HlsCmdSpec {
        path: &path,
        start,
        is_bluray,
        playlist_id: playlist_id.as_deref(),
        base_vf: &base_vf,
        sub_mode: sub_mode.as_ref(),
        audio_index,
        audio_channels,
        seg_pattern: &seg_pattern,
        playlist: &playlist,
    };
    let mut lease = match state.nas_client.acquire_lease(&id, false, trace).await {
        Ok(l) => l,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return Err(e);
        }
    };
    let mut child;
    loop {
        let gpu_lease = lease.to_gpu_lease();
        let mut cmd =
            build_hls_cmd(&spec, gpu_lease.hw.as_ref(), &log_path).map_err(|_| internal(trace))?;
        child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "spawn ffmpeg hls failed");
                state.nas_client.release_lease(&lease).await;
                let _ = tokio::fs::remove_dir_all(&dir).await;
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-MEDIA-001",
                    "无法启动实时转码",
                    "ffmpeg 启动失败",
                ));
            }
        };
        let mut ready = false;
        let mut exited = false;
        for _ in 0..160 {
            if playlist_ready(&playlist) {
                ready = true;
                break;
            }
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        if ready {
            break;
        }
        let _ = child.start_kill();
        let _ = child.wait().await;
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if lease.is_hw() {
            // 硬件编码启动失败：释放硬件租约并回退 CPU（策略默认开启时）。
            tracing::warn!(log = %log.chars().take(400).collect::<String>(), media = %id, "hardware hls transcode failed, falling back to cpu");
            state.nas_client.release_lease(&lease).await;
            let _ = tokio::fs::remove_file(&playlist).await;
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_string();
                    if n.starts_with("seg_") {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
            match state.nas_client.acquire_lease(&id, true, trace).await {
                Ok(l) => {
                    lease = l;
                    continue;
                }
                Err(e) => {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    return Err(ApiError::new(
                        trace,
                        e.status,
                        "LINAS-MEDIA-002",
                        "硬件转码失败后无法回退 CPU",
                        e.detail,
                    ));
                }
            }
        }
        tracing::error!(exited, log = %log.chars().take(500).collect::<String>(), media = %id, "hls transcode failed to produce playlist");
        state.nas_client.release_lease(&lease).await;
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-MEDIA-001",
            "实时转码启动失败",
            if exited {
                "ffmpeg 提前退出，请确认媒体编码或安装 libx264 编码器"
            } else {
                "等待首个转码分片超时"
            },
        ));
    }
    let now = Instant::now();
    hls_sessions().lock().await.insert(
        sid.clone(),
        HlsSession {
            dir: dir.clone(),
            media_id: id.clone(),
            user_id: ctx.user.id.clone(),
            playlist: playlist.clone(),
            created: now,
            last_access: now,
            child,
            lease,
        },
    );
    // 302 到带会话查询参数的稳定播放列表地址：列表刷新始终命中同一 ffmpeg 会话，
    // 响应中再把分片相对地址重写为 {sid}/seg_xxxxx.ts，兼容 hls.js 与 Safari 原生 HLS。
    let location = format!("/api/v1/media/photos/{}/hls/playlist.m3u8?sid={}", id, sid);
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Linas-Hls-Session", sid.as_str())
        .header("X-Linas-Hls-Start", format!("{start:.3}"))
        .body(Body::empty())
        .map_err(|_| internal(trace))
}

pub async fn hls_file(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
    AxPath((id, session, file)): AxPath<(String, String, String)>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    if !file
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        || file.contains("..")
    {
        return Err(ApiError::field(trace, "file", "分片名称不合法"));
    }
    let mut map = hls_sessions().lock().await;
    let Some(s) = map.get_mut(&session) else {
        return Err(nf(trace, "转码会话"));
    };
    if s.media_id != id || s.user_id != ctx.user.id {
        return Err(ApiError::not_found(trace));
    }
    s.last_access = Instant::now();
    let path = if file == "playlist.m3u8" {
        s.playlist.clone()
    } else {
        s.dir.join(&file)
    };
    drop(map);
    let data = tokio::fs::read(&path)
        .await
        .map_err(|_| nf(trace, "转码分片"))?;
    let mime = if file.ends_with(".m3u8") {
        "application/vnd.apple.mpegurl"
    } else if file.ends_with(".ts") {
        "video/mp2t"
    } else {
        "application/octet-stream"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CACHE_CONTROL,
            if file.ends_with(".m3u8") {
                "no-store"
            } else {
                "private, max-age=60"
            },
        )
        .body(Body::from(data))
        .map_err(|_| internal(trace))
}

pub async fn stream_progress(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "media.use")?;
    let rx = state.event_tx.subscribe();
    let uid = ctx.user.id.clone();
    let hello = json!({"type": "hello", "user_id": uid, "server_time": iso_now()});
    let first = stream::once(async move {
        Ok::<Event, Infallible>(Event::default().event("progress").data(hello.to_string()))
    });
    let rest = stream::unfold(rx, move |mut rx| {
        let uid = uid.clone();
        async move {
            loop {
                match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
                    Ok(Ok(v)) => {
                        if v.get("user_id").and_then(Value::as_str) == Some(uid.as_str()) {
                            return Some((
                                Ok(Event::default().event("progress").data(v.to_string())),
                                rx,
                            ));
                        }
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                        return Some((Ok(Event::default().comment("lagged")), rx));
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => return None,
                    Err(_) => return Some((Ok(Event::default().comment("ping")), rx)),
                }
            }
        }
    });
    Ok(Sse::new(stream::select(first, rest)).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("keepalive"),
    ))
}
