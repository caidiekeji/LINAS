//! F-25 advanced search: keyword syntax, filters, sorting, snippets, content index, saved searches.
use crate::nas_common::row_opt_str;
use std::{
    collections::HashMap,
    io::Read,
    path::{Path, PathBuf},
    time::{Instant, SystemTime},
};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, clean_relative, iso_now, new_id, require_cap, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn nf(trace: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        "记录不存在",
    )
}

async fn dataset_info(state: &AppState, id: &str, trace: &str) -> ApiResult<(PathBuf, bool)> {
    let row = sqlx::query("SELECT mount_path, readonly FROM storage_datasets WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace))?;
    let root = PathBuf::from(row_str(&row, "mount_path"));
    let readonly = row.try_get::<i64, _>("readonly").unwrap_or(0) != 0;
    let canonical = std::fs::canonicalize(&root).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "数据集挂载路径当前不可用",
        )
    })?;
    Ok((canonical, readonly))
}

fn iso(t: SystemTime) -> String {
    DateTime::<Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn parse_terms(q: &str) -> (Vec<String>, Vec<String>) {
    let mut pos = Vec::new();
    let mut neg = Vec::new();
    let mut chars = q.chars().peekable();
    let mut cur = String::new();
    let mut quoted = false;
    let mut neg_next = false;
    let mut flush = |cur: &mut String,
                     quoted: bool,
                     neg_next: &mut bool,
                     pos: &mut Vec<String>,
                     neg: &mut Vec<String>| {
        let term = cur.trim().to_lowercase();
        cur.clear();
        if term.is_empty() {
            *neg_next = false;
            return;
        }
        if *neg_next {
            neg.push(term);
        } else {
            let _ = quoted;
            pos.push(term);
        }
        *neg_next = false;
    };
    while let Some(c) = chars.next() {
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if !quoted && c.is_whitespace() {
            flush(&mut cur, quoted, &mut neg_next, &mut pos, &mut neg);
            continue;
        }
        if !quoted && c == '-' && cur.is_empty() {
            neg_next = true;
            continue;
        }
        cur.push(c);
    }
    flush(&mut cur, quoted, &mut neg_next, &mut pos, &mut neg);
    (pos, neg)
}

fn score_text(name: &str, text: &str, pos: &[String], neg: &[String]) -> Option<i64> {
    let lname = name.to_lowercase();
    let ltext = text.to_lowercase();
    if neg.iter().any(|t| lname.contains(t) || ltext.contains(t)) {
        return None;
    }
    let mut score = 0i64;
    for t in pos {
        let in_name = lname.contains(t);
        let in_text = ltext.contains(t);
        if !in_name && !in_text {
            return None;
        }
        if in_name {
            score += 100;
        } else {
            score += 20;
        }
    }
    Some(score)
}

fn snippet(text: &str, terms: &[String]) -> String {
    let lower = text.to_lowercase();
    for t in terms {
        if let Some(idx) = lower.find(t) {
            let chars: Vec<char> = text.chars().collect();
            let byte_idx = lower[..idx].chars().count();
            let start = byte_idx.saturating_sub(60);
            let end = (byte_idx + 120).min(chars.len());
            let mut s: String = chars[start..end].iter().collect();
            s = s.replace(['\n', '\r', '\t'], " ");
            if start > 0 {
                s = format!("…{s}");
            }
            if end < chars.len() {
                s.push('…');
            }
            return s;
        }
    }
    text.chars()
        .take(160)
        .collect::<String>()
        .replace(['\n', '\r', '\t'], " ")
}

fn strip_xml(xml: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let mut last_space = false;
    for c in xml.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                last_space = false;
            }
            _ if !in_tag => {
                if c.is_whitespace() {
                    if !last_space {
                        out.push(' ');
                        last_space = true;
                    }
                } else {
                    out.push(c);
                    last_space = false;
                }
            }
            _ => {}
        }
        if out.len() > 2_000_000 {
            break;
        }
    }
    out
}

fn extract_zip_xml(path: &Path, suffixes: &[&str]) -> String {
    let Ok(file) = std::fs::File::open(path) else {
        return String::new();
    };
    let Ok(mut zip) = zip::ZipArchive::new(file) else {
        return String::new();
    };
    let mut text = String::new();
    for i in 0..zip.len().min(512) {
        let Ok(mut entry) = zip.by_index(i) else {
            continue;
        };
        let name = entry.name().to_lowercase();
        if !suffixes.iter().any(|s| name.ends_with(s)) {
            continue;
        }
        let mut buf = String::new();
        if entry.take(2 * 1024 * 1024).read_to_string(&mut buf).is_ok() {
            text.push_str(&strip_xml(&buf));
            text.push('\n');
        }
        if text.len() > 3_000_000 {
            break;
        }
    }
    text
}

pub fn extract_text(path: &Path, name: &str) -> (String, bool) {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "txt" | "md" | "log" | "conf" | "json" | "yaml" | "yml" | "toml" | "ini" | "csv"
        | "xml" | "html" | "htm" | "js" | "css" | "rs" | "py" | "sh" | "sql" => {
            let Ok(mut f) = std::fs::File::open(path) else {
                return (String::new(), false);
            };
            let mut buf = Vec::new();
            let _ = f.take(4 * 1024 * 1024).read_to_end(&mut buf);
            let text = String::from_utf8_lossy(&buf);
            if text.contains('\u{FFFD}') {
                return (String::new(), false);
            }
            (text.to_string(), true)
        }
        "pdf" => {
            if let Ok(out) = std::process::Command::new("pdftotext")
                .args(["-q", &path.to_string_lossy(), "-"])
                .output()
            {
                if out.status.success() {
                    return (
                        String::from_utf8_lossy(&out.stdout)
                            .chars()
                            .take(2_000_000)
                            .collect(),
                        true,
                    );
                }
            }
            (String::new(), false)
        }
        "docx" => (extract_zip_xml(path, &["word/document.xml"]), true),
        "xlsx" => (
            extract_zip_xml(path, &["xl/sharedstrings.xml", "/sheet", "xl/worksheets/"]),
            true,
        ),
        "pptx" => (extract_zip_xml(path, &["ppt/slides/slide"]), true),
        _ => (String::new(), false),
    }
}

fn result_type(name: &str, is_dir: bool) -> &'static str {
    if is_dir {
        return "directory";
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "heic" => "image",
        "mp4" | "mkv" | "mov" | "avi" | "webm" => "video",
        "mp3" | "flac" | "wav" | "aac" | "ogg" => "audio",
        "zip" | "rar" | "7z" | "tar" | "gz" => "archive",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" => "document",
        _ => "file",
    }
}

async fn user_can_read(state: &AppState, ctx: &crate::auth::AuthContext, dataset_id: &str) -> bool {
    if ctx.effective_role == crate::auth::Role::Owner
        || ctx.effective_role == crate::auth::Role::Admin
    {
        return true;
    }
    let share_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM shares WHERE dataset_id = ? AND enabled = 1")
            .bind(dataset_id)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    if share_ids.is_empty() {
        return true;
    }
    let user_groups: Vec<String> = sqlx::query_scalar("SELECT g.id FROM groups g JOIN group_members gm ON gm.group_id = g.id WHERE gm.user_id = ?").bind(&ctx.user.id).fetch_all(&state.pool).await.unwrap_or_default();
    let acl_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM share_acls WHERE share_id IN (SELECT id FROM shares WHERE dataset_id = ? AND enabled = 1)").bind(dataset_id).fetch_one(&state.pool).await.unwrap_or(0);
    if acl_count == 0 {
        return true;
    }
    let allowed: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM share_acls WHERE share_id IN (SELECT id FROM shares WHERE dataset_id = ? AND enabled = 1) AND permission IN ('ro','rw') AND ((subject_type = 'user' AND (subject_id = ? OR subject_id = ?)) OR (subject_type = 'group' AND subject_id IN (SELECT g.id FROM groups g WHERE g.id IN (SELECT value FROM json_each(?)) OR g.name IN (SELECT value FROM json_each(?)))))")
        .bind(dataset_id).bind(&ctx.user.id).bind(&ctx.user.username).bind(json!(user_groups).to_string()).bind(json!(user_groups).to_string()).fetch_one(&state.pool).await.unwrap_or(0);
    allowed > 0
}

pub async fn search_impl(
    state: &AppState,
    trace: &str,
    ctx: &crate::auth::AuthContext,
    params: &HashMap<String, String>,
) -> ApiResult<Value> {
    require_cap(ctx, trace, "files.use")?;
    let dataset_id = params
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?
        .clone();
    let raw_q = params
        .get("q")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw_q.is_empty() || raw_q.len() > 256 {
        return Err(ApiError::field(trace, "q", "搜索关键词长度必须为 1–256"));
    }
    if !user_can_read(state, ctx, &dataset_id).await {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "无权搜索该共享",
        ));
    }
    let (root, _) = dataset_info(state, &dataset_id, trace).await?;
    let mode = params.get("mode").map(String::as_str).unwrap_or("auto");
    let type_filter = params
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let sort = params
        .get("sort")
        .map(String::as_str)
        .unwrap_or("relevance");
    if !matches!(sort, "relevance" | "modified" | "size" | "name") {
        return Err(ApiError::field(
            trace,
            "sort",
            "sort 允许 relevance、modified、size、name",
        ));
    }
    let limit: usize = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .clamp(1, 200);
    let scope = params
        .get("path")
        .map(|p| clean_relative(p).unwrap_or_default())
        .unwrap_or_default();
    let modified_after = params
        .get("modified_after")
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc));
    let modified_before = params
        .get("modified_before")
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc));
    let min_size = params.get("min_size").and_then(|v| v.parse::<u64>().ok());
    let max_size = params.get("max_size").and_then(|v| v.parse::<u64>().ok());
    let (pos, neg) = parse_terms(&raw_q);
    if pos.is_empty() {
        return Err(ApiError::field(trace, "q", "至少需要一个正向关键词"));
    }
    let index_count: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM search_index_entries WHERE dataset_id = ?")
            .bind(&dataset_id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let mut degraded = false;
    let mut items: Vec<Value> = Vec::new();
    let want_content = mode == "content" || mode == "auto";
    if want_content && index_count > 0 {
        let rows = sqlx::query("SELECT path, name, kind, size_bytes, modified_at, content_text, mime FROM search_index_entries WHERE dataset_id = ? ORDER BY modified_at DESC LIMIT 20000")
            .bind(&dataset_id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
        for r in rows {
            let path = row_str(&r, "path");
            if !scope.is_empty() && path != scope && !path.starts_with(&format!("{scope}/")) {
                continue;
            }
            let name = row_str(&r, "name");
            let is_dir = row_str(&r, "kind") == "directory";
            if let Some(t) = &type_filter {
                if result_type(&name, is_dir) != t {
                    continue;
                }
            }
            let size = r.try_get::<i64, _>("size_bytes").unwrap_or(0).max(0) as u64;
            if min_size.is_some_and(|m| size < m) || max_size.is_some_and(|m| size > m) {
                continue;
            }
            let modified_iso = row_opt_str(&r, "modified_at");
            if let Some(m) = &modified_iso {
                if let Ok(dt) = DateTime::parse_from_rfc3339(m) {
                    let dt = dt.with_timezone(&Utc);
                    if modified_after.is_some_and(|a| dt < a)
                        || modified_before.is_some_and(|b| dt > b)
                    {
                        continue;
                    }
                }
            }
            let content = row_str(&r, "content_text");
            let Some(score) = score_text(&name, &content, &pos, &neg) else {
                continue;
            };
            let name_hit = pos.iter().any(|t| name.to_lowercase().contains(t));
            items.push(json!({
                "name": name, "path": path, "kind": row_str(&r,"kind"), "size": size, "modified_at": modified_iso,
                "type": result_type(&name, is_dir), "score": score, "match": if name_hit { "name" } else { "content" },
                "snippet": if content.is_empty() { String::new() } else { snippet(&content, &pos).to_string() }, "mime": row_str(&r,"mime")
            }));
        }
    }
    if items.is_empty() && (mode != "content" || index_count == 0 || degraded) {
        // Fallback: on-the-fly filename (and optionally small text content) scan, hard-bounded to 3s/200 items.
        degraded = mode == "content";
        let root2 = root.clone();
        let scope2 = scope.clone();
        let pos2 = pos.clone();
        let neg2 = neg.clone();
        let type2 = type_filter.clone();
        let scanned = tokio::task::spawn_blocking(move || -> Vec<Value> {
            let started = Instant::now(); let mut out = Vec::new();
            let base = if scope2.is_empty() { root2.clone() } else { root2.join(&scope2) };
            let mut stack = vec![base];
            let mut visited = 0usize;
            while let Some(dir) = stack.pop() {
                if out.len() >= 200 || started.elapsed() > std::time::Duration::from_secs(3) || visited > 200_000 { break; }
                let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
                for entry in entries.flatten() {
                    if out.len() >= 200 || started.elapsed() > std::time::Duration::from_secs(3) { break; }
                    visited += 1;
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name == ".linas-trash" || name.starts_with(".linas-") { continue; }
                    let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue; };
                    let is_dir = meta.is_dir();
                    if meta.file_type().is_symlink() { continue; }
                    if type2.as_deref().is_some_and(|t| result_type(&name, is_dir) != t) { continue; }
                    let size = if is_dir { 0 } else { meta.len() };
                    if min_size.is_some_and(|m| size < m) || max_size.is_some_and(|m| size > m) { continue; }
                    let modified = meta.modified().ok();
                    if let Some(m) = modified {
                        let dt: DateTime<Utc> = m.into();
                        if modified_after.is_some_and(|a| dt < a) || modified_before.is_some_and(|b| dt > b) { continue; }
                    }
                    let name_match = score_text(&name, "", &pos2, &neg2).is_some();
                    let mut content_match = false; let mut text = String::new();
                    if !is_dir && size <= 8 * 1024 * 1024 && started.elapsed() < std::time::Duration::from_secs(2) {
                        let (t, ok) = extract_text(&entry.path(), &name);
                        if ok { content_match = score_text(&name, &t, &pos2, &neg2).is_some(); text = t; }
                    }
                    if name_match || content_match {
                        let rel = entry.path().strip_prefix(&root2).unwrap_or(&entry.path()).to_string_lossy().to_string();
                        let score = score_text(&name, &text, &pos2, &neg2).unwrap_or(0) + if content_match { 20 } else { 0 };
                        out.push(json!({"name": name, "path": rel, "kind": if is_dir { "directory" } else { "file" }, "size": size, "modified_at": modified.map(iso), "type": result_type(&name, is_dir), "score": score, "match": if name_match { "name" } else { "content" }, "snippet": if content_match { snippet(&text, &pos2) } else { String::new() }}));
                    }
                    if is_dir { stack.push(entry.path()); }
                }
            }
            out
        }).await.map_err(|_| internal(trace))?;
        items = scanned;
    }
    match sort {
        "modified" => items.sort_by(|a, b| {
            b["modified_at"]
                .as_str()
                .unwrap_or("")
                .cmp(a["modified_at"].as_str().unwrap_or(""))
        }),
        "size" => items.sort_by(|a, b| {
            b["size"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["size"].as_u64().unwrap_or(0))
        }),
        "name" => items.sort_by(|a, b| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
        }),
        _ => items.sort_by(|a, b| {
            b["score"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["score"].as_i64().unwrap_or(0))
        }),
    }
    let truncated = items.len() > limit;
    items.truncate(limit);
    Ok(json!({
        "items": items, "query": raw_q, "terms": pos, "excluded_terms": neg, "sort": sort,
        "degraded": degraded || (mode == "content" && index_count == 0),
        "index_available": index_count > 0, "truncated": truncated
    }))
}

pub async fn search_files(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let result = search_impl(&state, &req.0, &ctx, &q).await?;
    Ok(Json(result))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSearchReq {
    pub dataset_id: String,
    pub name: String,
    pub query: Value,
}
fn validate_query_json(q: &Value, trace: &str) -> ApiResult<()> {
    let obj = q
        .as_object()
        .ok_or_else(|| ApiError::field(trace, "query", "query 必须是 JSON 对象"))?;
    if obj.len() > 20 {
        return Err(ApiError::field(trace, "query", "保存的查询参数过多"));
    }
    let raw = q.to_string();
    if raw.len() > 4096 {
        return Err(ApiError::field(trace, "query", "保存的查询过大"));
    }
    Ok(())
}

pub async fn list_saved_searches(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT id, dataset_id, name, query_json, created_at, updated_at FROM saved_searches WHERE user_id = ? ORDER BY updated_at DESC").bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "dataset_id": row_str(r,"dataset_id"), "name": row_str(r,"name"), "query": serde_json::from_str::<Value>(&row_str(r,"query_json")).unwrap_or_else(|_| json!({})), "created_at": row_str(r,"created_at"), "updated_at": row_str(r,"updated_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_saved_search(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<SavedSearchReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "名称长度必须为 1–64"));
    }
    validate_query_json(&body.query, trace)?;
    let _ = dataset_info(&state, &body.dataset_id, trace).await?;
    if !user_can_read(&state, &ctx, &body.dataset_id).await {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "无权保存该共享的搜索",
        ));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO saved_searches (id, user_id, name, query_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(&id).bind(&ctx.user.id).bind(name).bind(body.query.to_string()).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "已存在同名保存搜索"));
        }
        return Err(internal(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.search.saved.create",
        "saved_search",
        Some(&id),
        json!({"name": name, "dataset_id": body.dataset_id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "dataset_id": body.dataset_id, "name": name, "query": body.query})),
    ))
}

pub async fn delete_saved_search(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let res = sqlx::query("DELETE FROM saved_searches WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&ctx.user.id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.search.saved.delete",
        "saved_search",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebuildReq {
    pub dataset_id: String,
}
pub async fn rebuild_index(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<RebuildReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    if !user_can_read(&state, &ctx, &body.dataset_id).await {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "无权重建该共享索引",
        ));
    }
    let (root, _) = dataset_info(&state, &body.dataset_id, trace).await?;
    let running: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM search_index_jobs WHERE dataset_id = ? AND state IN ('queued','running')").bind(&body.dataset_id).fetch_one(&state.pool).await.unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(trace, "该数据集已有索引重建任务"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO search_index_jobs (id, dataset_id, state, created_by, created_at) VALUES (?, ?, 'queued', ?, ?)").bind(&id).bind(&body.dataset_id).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.search.index.rebuild",
        "search_index_job",
        Some(&id),
        json!({"dataset_id": body.dataset_id}),
    )
    .await;
    let st = state.clone();
    let jid = id.clone();
    let ds = body.dataset_id.clone();
    tokio::spawn(async move {
        run_rebuild(st, jid, ds, root).await;
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"id": id, "dataset_id": body.dataset_id, "state": "queued"})),
    ))
}

fn mime_for_name(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "md" | "log" | "conf" => "text/plain",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

async fn run_rebuild(state: AppState, job_id: String, dataset_id: String, root: PathBuf) {
    let started = iso_now();
    let _ =
        sqlx::query("UPDATE search_index_jobs SET state = 'running', started_at = ? WHERE id = ?")
            .bind(&started)
            .bind(&job_id)
            .execute(&state.pool)
            .await;
    let root2 = root.clone();
    let collected = tokio::task::spawn_blocking(move || -> Result<(Vec<(String,String,i64,Option<String>,String,String)>, i64), String> {
        let mut records = Vec::new(); let mut skipped = 0i64;
        let mut stack = vec![root2.clone()];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
            for entry in entries.flatten() {
                visited += 1;
                if visited > 500_000 { return Err("遍历文件数超过 500000 上限".into()); }
                let name = entry.file_name().to_string_lossy().to_string();
                if name == ".linas-trash" || name.starts_with(".linas-") { continue; }
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue; };
                if meta.file_type().is_symlink() { continue; }
                if meta.is_dir() { stack.push(entry.path()); continue; }
                if !meta.is_file() || meta.len() > 64 * 1024 * 1024 { skipped += 1; continue; }
                let rel = entry.path().strip_prefix(&root2).unwrap_or(&entry.path()).to_string_lossy().to_string();
                let (text, ok) = extract_text(&entry.path(), &name);
                if !ok && meta.len() > 0 { skipped += 1; }
                let modified = meta.modified().ok().map(iso);
                let mime = mime_for_name(&name).to_string();
                records.push((rel, name, meta.len() as i64, modified, text.chars().take(200_000).collect(), mime));
                if records.len() > 200_000 { return Err("文件数量超过索引上限 200000".into()); }
            }
        }
        Ok((records, skipped))
    }).await;
    match collected {
        Ok(Ok((records, skipped))) => {
            let indexed = records.len() as i64;
            let now = iso_now();
            let mut tx = match state.pool.begin().await {
                Ok(t) => t,
                Err(_) => {
                    let _ = finish_rebuild(&state, &job_id, Err("无法开启索引事务".into())).await;
                    return;
                }
            };
            let _ = sqlx::query("DELETE FROM search_index_entries WHERE dataset_id = ?")
                .bind(&dataset_id)
                .execute(&mut *tx)
                .await;
            for (rel, name, size, modified, text, mime) in records {
                let _ = sqlx::query("INSERT INTO search_index_entries (dataset_id, path, name, kind, size_bytes, modified_at, content_text, mime, indexed_at) VALUES (?, ?, ?, 'file', ?, ?, ?, ?, ?)")
                    .bind(&dataset_id).bind(&rel).bind(&name).bind(size).bind(&modified).bind(&text).bind(&mime).bind(&now).execute(&mut *tx).await;
            }
            if tx.commit().await.is_err() {
                let _ = finish_rebuild(&state, &job_id, Err("提交索引事务失败".into())).await;
                return;
            }
            let _ = finish_rebuild(&state, &job_id, Ok((indexed, skipped))).await;
        }
        Ok(Err(e)) => {
            let _ = finish_rebuild(&state, &job_id, Err(e)).await;
        }
        Err(_) => {
            let _ = finish_rebuild(&state, &job_id, Err("索引重建任务异常终止".into())).await;
        }
    }
}

async fn finish_rebuild(
    state: &AppState,
    job_id: &str,
    result: Result<(i64, i64), String>,
) -> ApiResult<()> {
    let now = iso_now();
    match result {
        Ok((indexed, skipped)) => {
            sqlx::query("UPDATE search_index_jobs SET state = 'completed', files_indexed = ?, files_skipped = ?, completed_at = ? WHERE id = ?").bind(indexed).bind(skipped).bind(&now).bind(job_id).execute(&state.pool).await.map_err(|_| internal("rebuild"))?;
        }
        Err(e) => {
            sqlx::query("UPDATE search_index_jobs SET state = 'failed', error = ?, completed_at = ? WHERE id = ?").bind(e.chars().take(500).collect::<String>()).bind(&now).bind(job_id).execute(&state.pool).await.map_err(|_| internal("rebuild"))?;
        }
    }
    Ok(())
}

pub async fn list_index_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT id, dataset_id, state, files_indexed, files_skipped, error, created_by, created_at, started_at, completed_at FROM search_index_jobs ORDER BY created_at DESC LIMIT 50").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "dataset_id": row_str(r,"dataset_id"), "state": row_str(r,"state"), "files_indexed": r.try_get::<i64,_>("files_indexed").unwrap_or(0), "files_skipped": r.try_get::<i64,_>("files_skipped").unwrap_or(0), "error": row_opt_str(r,"error"), "created_by": row_str(r,"created_by"), "created_at": row_str(r,"created_at"), "started_at": row_opt_str(r,"started_at"), "completed_at": row_opt_str(r,"completed_at")})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn index_stats(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM search_index_entries")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let by_ds: Vec<Value> = if let Some(ds) = q.get("dataset_id") {
        let c: i64 =
            sqlx::query_scalar("SELECT COUNT(1) FROM search_index_entries WHERE dataset_id = ?")
                .bind(ds)
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        vec![json!({"dataset_id": ds, "entries": c})]
    } else {
        Vec::new()
    };
    Ok(Json(
        json!({"entries": total, "by_dataset": by_ds, "content_types": ["text","pdf","docx","xlsx","pptx"]}),
    ))
}
