use std::{collections::HashMap, path::Path, time::Duration};

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::process::Command;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, clean_relative, iso_now, new_id, require_cap, row_opt_str, row_str,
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

const VECTOR_DIM: usize = 192;
const VECTOR_MODEL: &str = "linas-hash-ngram-v1";

fn allowed_language(lang: &str) -> bool {
    !lang.is_empty()
        && lang.len() <= 32
        && lang
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '_' || c == '+')
}

fn allowed_image(filename: &str) -> bool {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "jpg" | "jpeg" | "png" | "webp" | "bmp" | "tif" | "tiff"
    )
}

async fn resolve_ocr_source(
    state: &AppState,
    source_type: &str,
    source_id: &str,
    dataset_id: &str,
    rel_path: &str,
    trace: &str,
) -> ApiResult<(String, String, String)> {
    if source_type == "media" {
        if source_id.is_empty() {
            return Err(ApiError::field(
                trace,
                "source_id",
                "媒体来源缺少 source_id",
            ));
        }
        let row = sqlx::query("SELECT p.filename, p.media_type, d.mount_path FROM media_photos p LEFT JOIN storage_datasets d ON d.id = p.dataset_id WHERE p.id = ?").bind(source_id)
            .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "媒体"))?;
        if row_str(&row, "media_type") != "photo" {
            return Err(ApiError::field(
                trace,
                "source_id",
                "OCR 仅支持照片类型媒体",
            ));
        }
        let filename = row_str(&row, "filename");
        if !allowed_image(&filename) {
            return Err(ApiError::field(
                trace,
                "source_id",
                "OCR 仅支持 JPG、PNG、WEBP、BMP、TIFF 图片",
            ));
        }
        let mount = row_opt_str(&row, "mount_path")
            .ok_or_else(|| ApiError::conflict(trace, "媒体文件缺少数据集挂载路径"))?;
        let full = Path::new(&mount).join(&filename);
        if !full.is_file() {
            return Err(nf(trace, "媒体文件"));
        }
        let bytes = tokio::fs::metadata(&full)
            .await
            .map_err(|_| internal(trace))?
            .len();
        if bytes > 64 * 1024 * 1024 {
            return Err(ApiError::field(
                trace,
                "source_id",
                "图片超过 OCR 64MB 上限",
            ));
        }
        return Ok((
            source_id.to_string(),
            full.to_string_lossy().to_string(),
            format!("media:{source_id}"),
        ));
    }
    if source_type == "file" {
        let rel = clean_relative(rel_path).map_err(|e| ApiError::field(trace, "path", e))?;
        if rel.is_empty() {
            return Err(ApiError::field(trace, "path", "缺少文件路径"));
        }
        let mount: Option<String> = sqlx::query_scalar(
            "SELECT mount_path FROM storage_datasets WHERE id = ? AND locked = 0",
        )
        .bind(dataset_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
        let mount =
            mount.ok_or_else(|| ApiError::field(trace, "dataset_id", "数据集不存在或已锁定"))?;
        let base = tokio::fs::canonicalize(&mount)
            .await
            .map_err(|_| ApiError::conflict(trace, "数据集未挂载"))?;
        let full = base.join(&rel);
        let canonical = tokio::fs::canonicalize(&full)
            .await
            .map_err(|_| nf(trace, "文件"))?;
        if !canonical.starts_with(&base) {
            return Err(ApiError::field(trace, "path", "路径越界"));
        }
        let meta = tokio::fs::metadata(&canonical)
            .await
            .map_err(|_| internal(trace))?;
        if !meta.is_file() {
            return Err(ApiError::field(trace, "path", "不是普通文件"));
        }
        if meta.len() > 64 * 1024 * 1024 {
            return Err(ApiError::field(trace, "path", "文件超过 OCR 64MB 上限"));
        }
        let filename = canonical.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !allowed_image(filename) {
            return Err(ApiError::field(
                trace,
                "path",
                "OCR 仅支持 JPG、PNG、WEBP、BMP、TIFF 图片",
            ));
        }
        let sid = format!("{dataset_id}:{rel}");
        return Ok((
            sid,
            canonical.to_string_lossy().to_string(),
            format!("file:{}", canonical.to_string_lossy()),
        ));
    }
    Err(ApiError::field(
        trace,
        "source_type",
        "source_type 允许 media、file",
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcrReq {
    #[serde(default = "default_media")]
    pub source_type: String,
    #[serde(default)]
    pub source_id: String,
    #[serde(default)]
    pub dataset_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_lang")]
    pub language: String,
}
fn default_media() -> String {
    "media".into()
}
fn default_lang() -> String {
    "chi_sim+eng".into()
}

pub async fn run_ocr(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<OcrReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if !allowed_language(&body.language) {
        return Err(ApiError::field(
            trace,
            "language",
            "language 仅允许小写字母、_、+，最长 32 字符",
        ));
    }
    let (source_id, full_path, source_label) = resolve_ocr_source(
        &state,
        &body.source_type,
        &body.source_id,
        &body.dataset_id,
        &body.path,
        trace,
    )
    .await?;
    let mut child = Command::new("tesseract")
        .args([full_path.as_str(), "stdout", "-l", body.language.as_str()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            tracing::error!(error = %e, "spawn tesseract failed");
            ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-OCR-UNAVAILABLE",
                "OCR 引擎不可用",
                "未安装 tesseract 或无法启动",
            )
            .retryable()
        })?;
    let output = tokio::time::timeout(Duration::from_secs(90), child.wait_with_output())
        .await
        .map_err(|_| {
            ApiError::new(
                trace,
                StatusCode::GATEWAY_TIMEOUT,
                "LINAS-OCR-TIMEOUT",
                "OCR 识别超时",
                "单张图片识别超过 90 秒",
            )
        })?
        .map_err(|_| internal(trace))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let message = err
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("tesseract 执行失败")
            .chars()
            .take(300)
            .collect::<String>();
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-OCR-FAILED",
            "OCR 识别失败",
            message,
        ));
    }
    let text: String = String::from_utf8_lossy(&output.stdout)
        .trim()
        .chars()
        .take(200_000)
        .collect();
    let id = new_id();
    let now = iso_now();
    let existing: Option<String> =
        sqlx::query_scalar("SELECT id FROM ai_ocr_results WHERE source_type = ? AND source_id = ?")
            .bind(&body.source_type)
            .bind(&source_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let result_id = existing.unwrap_or(id);
    sqlx::query("INSERT INTO ai_ocr_results (id, source_type, source_id, source_path, language, text, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(source_type, source_id) DO UPDATE SET source_path = excluded.source_path, language = excluded.language, text = excluded.text, updated_at = excluded.updated_at")
        .bind(&result_id).bind(&body.source_type).bind(&source_id).bind(&source_label).bind(&body.language).bind(&text).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "ai.ocr", "ai_ocr_result", Some(&result_id), json!({"source_type": body.source_type, "source_id": source_id, "language": body.language, "chars": text.chars().count()})).await;
    Ok(Json(
        json!({"id": result_id, "source_type": body.source_type, "source_id": source_id, "source_path": source_label, "language": body.language, "text": text, "chars": text.chars().count(), "updated_at": now}),
    ))
}

pub async fn list_ocr(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT id, source_type, source_id, source_path, language, text, updated_at FROM ai_ocr_results ORDER BY updated_at DESC LIMIT 100").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| { let text = row_str(&r, "text"); json!({"id": row_str(&r, "id"), "source_type": row_str(&r, "source_type"), "source_id": row_str(&r, "source_id"), "source_path": row_str(&r, "source_path"), "language": row_str(&r, "language"), "text_preview": text.chars().take(300).collect::<String>(), "chars": text.chars().count(), "updated_at": row_str(&r, "updated_at")}) }).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn search_ocr(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let needle = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    if needle.is_empty() || needle.chars().count() > 200 {
        return Err(ApiError::field(trace, "q", "q 不能为空且最长 200 字符"));
    }
    let pattern = format!("%{}%", needle.replace('%', "\\%").replace('_', "\\_"));
    let rows = sqlx::query("SELECT id, source_type, source_id, source_path, language, text, updated_at FROM ai_ocr_results WHERE text LIKE ? ESCAPE '\\' ORDER BY updated_at DESC LIMIT 50").bind(&pattern).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| { let text = row_str(&r, "text"); json!({"id": row_str(&r, "id"), "source_type": row_str(&r, "source_type"), "source_id": row_str(&r, "source_id"), "source_path": row_str(&r, "source_path"), "language": row_str(&r, "language"), "snippet": text.chars().take(400).collect::<String>(), "updated_at": row_str(&r, "updated_at")}) }).collect();
    Ok(Json(
        json!({"q": needle, "items": items, "count": items.len()}),
    ))
}

// ---------- Local vector index ----------

fn is_cjk(c: char) -> bool {
    matches!(c as u32, 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF)
}

fn tokenize(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if is_cjk(c) {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            tokens.push(c.to_string());
            if i + 1 < chars.len() && is_cjk(chars[i + 1]) {
                tokens.push(format!("{}{}", c, chars[i + 1]));
            }
        } else if c.is_alphanumeric() || c == '_' {
            word.push(c);
        } else if !word.is_empty() {
            tokens.push(std::mem::take(&mut word));
        }
        i += 1;
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn embed(text: &str) -> Vec<f32> {
    let mut counts: HashMap<String, f32> = HashMap::new();
    for token in tokenize(text) {
        if token.chars().count() <= 32 {
            *counts.entry(token).or_insert(0.0) += 1.0;
        }
    }
    let mut vec = vec![0f32; VECTOR_DIM];
    for (token, count) in counts {
        let h = fnv1a64(token.as_bytes());
        let idx = (h % VECTOR_DIM as u64) as usize;
        let sign = if (h >> 63) & 1 == 0 { 1.0 } else { -1.0 };
        vec[idx] += sign * (1.0 + count.ln());
    }
    let norm: f32 = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 0.0 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return 0.0;
    }
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

async fn collect_index_documents(
    state: &AppState,
    trace: &str,
) -> ApiResult<Vec<(String, String, String, String)>> {
    let rows = sqlx::query("SELECT p.id, p.filename, p.title, p.ai_tags_json, p.people_json, p.year, d.name AS dataset_name, d.mount_path FROM media_photos p LEFT JOIN storage_datasets d ON d.id = p.dataset_id").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let ocr_rows =
        sqlx::query("SELECT source_type, source_id, source_path, text FROM ai_ocr_results")
            .fetch_all(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mut ocr_map: HashMap<(String, String), String> = HashMap::new();
    for o in &ocr_rows {
        ocr_map.insert(
            (row_str(o, "source_type"), row_str(o, "source_id")),
            row_str(o, "text"),
        );
    }
    let mut docs = Vec::new();
    for r in &rows {
        let id = row_str(r, "id");
        let filename = row_str(r, "filename");
        let title = row_opt_str(r, "title")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| filename.clone());
        let tags: Vec<String> =
            serde_json::from_str::<Vec<String>>(&row_str(r, "ai_tags_json")).unwrap_or_default();
        let people: Vec<String> =
            serde_json::from_str::<Vec<String>>(&row_str(r, "people_json")).unwrap_or_default();
        let mut parts = vec![filename.clone(), title.clone()];
        if let Some(year) = r.try_get::<Option<i64>, _>("year").ok().flatten() {
            parts.push(year.to_string());
        }
        if let Some(ds) = row_opt_str(r, "dataset_name") {
            parts.push(ds);
        }
        if let Some(mount) = row_opt_str(r, "mount_path") {
            parts.push(mount);
        }
        if !tags.is_empty() {
            parts.push(tags.join(" "));
        }
        if !people.is_empty() {
            parts.push(people.join(" "));
        }
        if let Some(text) = ocr_map.get(&("media".to_string(), id.clone())) {
            parts.push(text.clone());
        }
        docs.push(("media".into(), id, title, parts.join(" ")));
    }
    for o in &ocr_rows {
        let source_type = row_str(o, "source_type");
        if source_type == "file" {
            let sid = row_str(o, "source_id");
            let path = row_str(o, "source_path");
            let text = row_str(o, "text");
            docs.push(("file".into(), sid, path, text));
        }
    }
    Ok(docs)
}

pub async fn index_vectors(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let docs = collect_index_documents(&state, trace).await?;
    let now = iso_now();
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    sqlx::query("DELETE FROM ai_vectors")
        .execute(&mut *tx)
        .await
        .map_err(|_| internal(trace))?;
    for (source_type, source_id, title, content) in &docs {
        let emb = embed(content);
        sqlx::query("INSERT INTO ai_vectors (id, source_type, source_id, title, content, embedding_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(new_id()).bind(source_type).bind(source_id).bind(title).bind(content).bind(json!(emb).to_string()).bind(&now).bind(&now).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    }
    tx.commit().await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "ai.vector.index",
        "ai_vector",
        None,
        json!({"documents": docs.len(), "model": VECTOR_MODEL}),
    )
    .await;
    Ok(Json(
        json!({"indexed": docs.len(), "dimension": VECTOR_DIM, "model": VECTOR_MODEL, "indexed_at": now}),
    ))
}

pub async fn stats_vectors(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows =
        sqlx::query("SELECT source_type, COUNT(1) AS count FROM ai_vectors GROUP BY source_type")
            .fetch_all(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mut counts = serde_json::Map::new();
    let mut total = 0i64;
    for r in rows {
        let c: i64 = r.try_get("count").unwrap_or(0);
        total += c;
        counts.insert(row_str(&r, "source_type"), json!(c));
    }
    let ocr: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM ai_ocr_results")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let last_indexed: Option<String> = sqlx::query_scalar("SELECT MAX(updated_at) FROM ai_vectors")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(None);
    Ok(Json(
        json!({"total": total, "by_type": counts, "ocr_results": ocr, "dimension": VECTOR_DIM, "model": VECTOR_MODEL, "last_indexed_at": last_indexed}),
    ))
}

#[derive(Serialize)]
struct VectorHit {
    source_type: String,
    source_id: String,
    title: String,
    score: f32,
    snippet: String,
}

use serde::Serialize;

async fn vector_search_internal(
    state: &AppState,
    query: &str,
    limit: usize,
    trace: &str,
) -> ApiResult<Vec<VectorHit>> {
    let qv = embed(query);
    let rows = sqlx::query(
        "SELECT source_type, source_id, title, content, embedding_json FROM ai_vectors",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let mut hits: Vec<VectorHit> = Vec::new();
    for r in rows {
        let Ok(ev) = serde_json::from_str::<Vec<f32>>(&row_str(&r, "embedding_json")) else {
            continue;
        };
        let score = cosine(&qv, &ev);
        if score < 0.05 {
            continue;
        }
        let content = row_str(&r, "content");
        let snippet: String = content.chars().take(240).collect();
        hits.push(VectorHit {
            source_type: row_str(&r, "source_type"),
            source_id: row_str(&r, "source_id"),
            title: row_str(&r, "title"),
            score,
            snippet,
        });
    }
    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits.truncate(limit);
    Ok(hits)
}

pub async fn search_vectors(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let query = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    if query.is_empty() || query.chars().count() > 500 {
        return Err(ApiError::field(trace, "q", "q 不能为空且最长 500 字符"));
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 50);
    let hits = vector_search_internal(&state, &query, limit, trace).await?;
    Ok(Json(
        json!({"q": query, "model": VECTOR_MODEL, "items": hits, "count": hits.len()}),
    ))
}

pub async fn clear_vectors(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let res = sqlx::query("DELETE FROM ai_vectors")
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "ai.vector.clear",
        "ai_vector",
        None,
        json!({"deleted": res.rows_affected()}),
    )
    .await;
    Ok(Json(
        json!({"cleared": true, "deleted": res.rows_affected()}),
    ))
}

// ---------- Local AI assistant (read-only over real NAS state) ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskReq {
    pub message: String,
}

fn human_bytes(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut value = n as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < units.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} {}", n, units[idx])
    } else {
        format!("{:.1} {}", value, units[idx])
    }
}

async fn build_assistant_answer(state: &AppState, message: &str, trace: &str) -> ApiResult<String> {
    let m = message.to_lowercase();
    let metrics = crate::monitor::sample_metrics();
    let active_alerts = sqlx::query("SELECT severity, summary FROM alerts WHERE state IN ('active','acknowledged') ORDER BY last_seen_at DESC LIMIT 8").fetch_all(&state.pool).await.unwrap_or_default();
    let alert_count = active_alerts.len();
    let mut sections: Vec<String> = Vec::new();
    let ask_about = |keys: &[&str]| keys.iter().any(|k| m.contains(k));

    if ask_about(&[
        "存储", "容量", "硬盘", "磁盘", "池", "快照", "storage", "disk", "pool",
    ]) {
        let pools =
            sqlx::query("SELECT name, topology, status FROM storage_pools ORDER BY created_at ASC")
                .fetch_all(&state.pool)
                .await
                .unwrap_or_default();
        let datasets: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM storage_datasets")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let snapshots: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM storage_snapshots")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let immutable: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM storage_snapshots WHERE immutable = 1")
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        let mut text = format!(
            "系统根分区已用 {} / {}（{:.1}%）。当前登记 {} 个存储池、{} 个数据集、{} 个快照（其中 {} 个 WORM 不可变）。",
            human_bytes(metrics.disk_used),
            human_bytes(metrics.disk_total),
            if metrics.disk_total > 0 {
                metrics.disk_used as f64 * 100.0 / metrics.disk_total as f64
            } else {
                0.0
            },
            pools.len(),
            datasets,
            snapshots,
            immutable
        );
        if pools.is_empty() {
            text.push_str(" 尚未登记存储池。");
        } else {
            text.push_str(" 存储池：");
            text.push_str(
                &pools
                    .iter()
                    .map(|r| {
                        format!(
                            "{}（{}，{}）",
                            row_str(r, "name"),
                            row_str(r, "topology"),
                            row_str(r, "status")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("；"),
            );
            text.push('.');
        }
        sections.push(text);
    }
    if ask_about(&["告警", "故障", "健康", "异常", "alarm", "alert", "health"])
        || active_alerts.len() > 0 && sections.is_empty()
    {
        if alert_count == 0 {
            sections.push("当前没有未处理告警。".into());
        } else {
            let lines: Vec<String> = active_alerts
                .iter()
                .map(|r| format!("[{}] {}", row_str(r, "severity"), row_str(r, "summary")))
                .collect();
            sections.push(format!(
                "当前有 {} 条未处理告警：{}",
                alert_count,
                lines.join("；")
            ));
        }
    }
    if ask_about(&["备份", "恢复", "3-2-1", "321", "backup", "restore"]) {
        let targets: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM backup_targets")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let jobs = sqlx::query("SELECT name, last_status, last_run_at FROM backup_jobs ORDER BY created_at DESC LIMIT 8").fetch_all(&state.pool).await.unwrap_or_default();
        let cloud_jobs: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM cloud_sync_jobs WHERE enabled = 1")
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        let immutable: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM storage_snapshots WHERE immutable = 1")
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        let mut text = format!(
            "共有 {} 个备份目标、{} 个备份任务、{} 个启用的云同步任务，WORM 不可变快照 {} 个。",
            targets,
            jobs.len(),
            cloud_jobs,
            immutable
        );
        if !jobs.is_empty() {
            text.push_str(" 最近任务：");
            text.push_str(
                &jobs
                    .iter()
                    .map(|r| {
                        format!(
                            "{}（{}，{}）",
                            row_str(r, "name"),
                            row_opt_str(r, "last_status").unwrap_or_else(|| "未运行".into()),
                            row_opt_str(r, "last_run_at").unwrap_or_else(|| "-".into())
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("；"),
            );
            text.push('.');
        }
        sections.push(text);
    }
    if ask_about(&["用户", "账户", "权限", "组", "user", "account", "group"]) {
        let users: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM users WHERE status = 'active'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let groups: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM groups")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let sso: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM sso_providers WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        sections.push(format!(
            "当前有 {} 个正常账户、{} 个用户组、{} 个启用的 SSO 提供商。",
            users, groups, sso
        ));
    }
    if ask_about(&[
        "共享", "协议", "smb", "nfs", "webdav", "ftp", "rsync", "afp", "share",
    ]) {
        let shares =
            sqlx::query("SELECT protocol, COUNT(1) AS count FROM shares GROUP BY protocol")
                .fetch_all(&state.pool)
                .await
                .unwrap_or_default();
        let summary = if shares.is_empty() {
            "尚未创建共享".to_string()
        } else {
            shares
                .iter()
                .map(|r| {
                    format!(
                        "{} {} 个",
                        row_str(r, "protocol").to_uppercase(),
                        r.try_get::<i64, _>("count").unwrap_or(0)
                    )
                })
                .collect::<Vec<_>>()
                .join("、")
        };
        sections.push(format!("共享配置：{}。", summary));
    }
    if ask_about(&["媒体", "照片", "相册", "视频", "音乐", "media", "photo"]) {
        let photos: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_photos")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let albums: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM media_albums")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let vectors: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM ai_vectors")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        let ocr: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM ai_ocr_results")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        sections.push(format!(
            "媒体库登记 {} 个媒体项、{} 个相册；本地向量索引 {} 条，OCR 结果 {} 条。",
            photos, albums, vectors, ocr
        ));
    }
    if ask_about(&["ocr", "文字识别", "提取文字"]) {
        let ocr: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM ai_ocr_results")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
        sections.push(format!(
            "已生成 {} 条 OCR 结果，可在 AI 能力页面对图片执行文字识别或按内容搜索。",
            ocr
        ));
    }
    if ask_about(&[
        "系统", "负载", "cpu", "内存", "运行", "状态", "system", "memory",
    ]) || sections.is_empty()
    {
        sections.push(format!("当前系统状态：CPU {:.1}%，负载 {:.2} / {:.2} / {:.2}，内存已用 {} / {}，运行时间约 {} 小时{}。",
            metrics.cpu_pct, metrics.load1, metrics.load5, metrics.load15, human_bytes(metrics.mem_used), human_bytes(metrics.mem_total), metrics.uptime_secs / 3600,
            if alert_count > 0 { format!("，有 {} 条未处理告警", alert_count) } else { "，无未处理告警".into() }));
    }
    // Retrieval augmentation: append top local vector hits when a matching index exists.
    if let Ok(hits) = vector_search_internal(state, message, 3, trace).await {
        if !hits.is_empty() {
            let lines: Vec<String> = hits
                .iter()
                .filter(|h| h.score >= 0.12)
                .map(|h| {
                    format!(
                        "{}（{}，相似度 {:.2}）",
                        h.title,
                        if h.source_type == "media" {
                            "媒体"
                        } else {
                            "文件 OCR"
                        },
                        h.score
                    )
                })
                .collect();
            if !lines.is_empty() {
                sections.push(format!(
                    "本地索引中与你的问题最相关的内容：{}。",
                    lines.join("；")
                ));
            }
        }
    }
    if sections.len() == 1
        && !ask_about(&[
            "存储", "告警", "备份", "用户", "共享", "媒体", "系统", "负载", "cpu", "内存", "状态",
        ])
    {
        sections.push("我可以基于本机真实数据回答：存储容量与存储池、未处理告警、备份与 3-2-1 状态、用户与权限、共享协议、媒体与 OCR/向量索引、系统负载等问题。助手为只读模式，不会自动修改配置。".into());
    }
    Ok(sections.join("\n"))
}

pub async fn assistant_ask(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<AskReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let message = body.message.trim();
    if message.is_empty() || message.chars().count() > 2000 {
        return Err(ApiError::field(
            trace,
            "message",
            "消息不能为空且最长 2000 字符",
        ));
    }
    let answer = build_assistant_answer(&state, message, trace).await?;
    let now = iso_now();
    let uid = new_id();
    let aid = new_id();
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    sqlx::query("INSERT INTO ai_messages (id, user_id, role, content, created_at, updated_at) VALUES (?, ?, 'user', ?, ?, ?)").bind(&uid).bind(&ctx.user.id).bind(message).bind(&now).bind(&now).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    sqlx::query("INSERT INTO ai_messages (id, user_id, role, content, created_at, updated_at) VALUES (?, ?, 'assistant', ?, ?, ?)").bind(&aid).bind(&ctx.user.id).bind(&answer).bind(&now).bind(&now).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    tx.commit().await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "ai.assistant.ask",
        "ai_message",
        Some(&aid),
        json!({"chars": message.chars().count()}),
    )
    .await;
    Ok(Json(
        json!({"id": aid, "answer": answer, "mode": "local-read-only", "created_at": now}),
    ))
}

pub async fn assistant_history(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let rows = sqlx::query("SELECT id, role, content, created_at FROM ai_messages WHERE user_id = ? ORDER BY created_at DESC LIMIT ?").bind(&ctx.user.id).bind(limit).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "role": row_str(&r, "role"), "content": row_str(&r, "content"), "created_at": row_str(&r, "created_at")})).collect();
    items.reverse();
    Ok(Json(json!({"items": items})))
}

pub async fn assistant_clear(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let res = sqlx::query("DELETE FROM ai_messages WHERE user_id = ?")
        .bind(&ctx.user.id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(Json(
        json!({"cleared": true, "deleted": res.rows_affected()}),
    ))
}
