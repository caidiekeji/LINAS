//! P3 completion: A-82 baseline fix/export, A-83 audit export/retention, A-84 SSH/SFTP access management.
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
use std::{collections::HashMap, time::Duration};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, priv_write_file,
        require_cap, row_opt_str, row_str,
    },
    request_id::RequestId,
};

fn default_true() -> bool {
    true
}
fn default_mnt() -> String {
    "/mnt".into()
}
fn internal(t: &str) -> ApiError {
    ApiError::internal(t)
}
fn nf(t: &str, what: &str) -> ApiError {
    ApiError::new(
        t,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}

fn escape_csv(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

// ---------- A-82 baseline fix and export ----------
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixReq {
    pub check_id: String,
    #[serde(default)]
    pub confirm: Option<String>,
}
pub async fn baseline_fix(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<FixReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let mut applied = false;
    let mut message = String::new();
    match body.check_id.as_str() {
        "ssh_password" | "ssh_root_login" => {
            if body.confirm.as_deref()
                != Some(&format!("FIX {}", body.check_id.to_ascii_uppercase()))
            {
                return Err(ApiError::field(
                    t,
                    "confirm",
                    format!("请输入 FIX {} 确认修复", body.check_id.to_ascii_uppercase()),
                ));
            }
            let path = "/etc/ssh/sshd_config.d/linas.conf";
            let old = tokio::fs::read_to_string(path).await.ok();
            let cur = old.clone().unwrap_or_default();
            let port = cur
                .lines()
                .find_map(|l| {
                    l.trim()
                        .strip_prefix("Port ")
                        .and_then(|v| v.trim().parse::<u16>().ok())
                })
                .unwrap_or(22);
            let pass_on = cur.contains("PasswordAuthentication yes");
            let content = format!(
                "# Managed by LINAS. Do not edit.\nPort {port}\nPermitRootLogin no\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding no\nAllowTcpForwarding no\nMaxAuthTries 3\n"
            );
            priv_write_file(&state, path, &content, 0o644, t).await?;
            crate::nas_common::ensure_sshd_runtime(&state, t).await?;
            let check = priv_exec(&state, "sshd", &["-t".into()], None, t).await?;
            if !check.ok {
                if let Some(prev) = old {
                    let _ = priv_write_file(&state, path, &prev, 0o644, t).await;
                }
                return Err(bad_cmd_error(t, "校验 SSH 配置", &check));
            }
            let _ = priv_exec(
                &state,
                "systemctl",
                &["try-reload-or-restart".into(), "ssh".into()],
                None,
                t,
            )
            .await;
            applied = true;
            message = format!(
                "已写入安全 SSH 配置并校验重载（原密码登录：{}）",
                if pass_on { "开启" } else { "关闭" }
            );
        }
        "firewall" | "firewall_default_drop" => {
            crate::network::apply_firewall(&state, t).await?;
            applied = true;
            message = "已根据当前规则重新渲染并加载 nftables 防火墙".into();
        }
        "auto_update" => {
            let now = iso_now();
            sqlx::query("INSERT INTO system_settings (id,key,value,updated_at,version) VALUES (?, 'auto_update_enabled', 'true', ?, 1) ON CONFLICT(key) DO UPDATE SET value='true', updated_at=excluded.updated_at").bind(new_id()).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
            applied = true;
            message = "已开启安全自动更新".into();
        }
        "smb_min_protocol" | "smb_multichannel" => {
            let path = "/etc/samba/linas/linas.conf";
            let old = tokio::fs::read_to_string(path).await.unwrap_or_default();
            let mut conf = old.clone();
            if body.check_id == "smb_min_protocol" {
                if !conf.contains("server min protocol") {
                    conf.push_str("\nserver min protocol = SMB2_10\n");
                }
            } else if !conf.contains("server multi channel support") {
                conf.push_str("\nserver multi channel support = yes\n");
            }
            priv_write_file(&state, path, &conf, 0o644, t).await?;
            let check = priv_exec(&state, "testparm", &["-s".into(), path.into()], None, t).await?;
            if !check.ok {
                let _ = priv_write_file(&state, path, &old, 0o644, t).await;
                return Err(bad_cmd_error(t, "校验 Samba 配置", &check));
            }
            let _ = priv_exec(
                &state,
                "systemctl",
                &["reload".into(), "smbd".into()],
                None,
                t,
            )
            .await;
            applied = true;
            message = "已更新 Samba 安全配置并校验加载".into();
        }
        "backup_jobs" => {
            message =
                "该检查项需要创建实际备份任务，请在备份页面完成创建（系统不会创建空任务冒充完成）"
                    .into();
        }
        _ => {
            return Err(ApiError::field(
                t,
                "check_id",
                "该检查项不支持自动修复或需要管理员在对应模块中操作",
            ));
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.baseline.fix",
        "baseline",
        Some(&body.check_id),
        json!({"applied":applied,"message":message}),
    )
    .await;
    Ok(Json(
        json!({"check_id":body.check_id,"applied":applied,"message":message}),
    ))
}
pub async fn baseline_export(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let r=sqlx::query("SELECT id, passed, checks_json, created_at FROM baseline_runs ORDER BY created_at DESC LIMIT 1").fetch_optional(&state.pool).await.map_err(|_| internal(t))?;
    let (id, checks, created_at) = if let Some(r) = r {
        (
            row_str(&r, "id"),
            serde_json::from_str::<Value>(&row_str(&r, "checks_json")).unwrap_or(json!([])),
            row_str(&r, "created_at"),
        )
    } else {
        return Err(nf(t, "基线检查结果"));
    };
    if q.get("format").map(String::as_str) == Some("csv") {
        let mut out = "\u{feff}id,title,status,detail,recommendation\n".to_string();
        for c in checks.as_array().cloned().unwrap_or_default() {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                escape_csv(c["id"].as_str().unwrap_or("")),
                escape_csv(c["title"].as_str().unwrap_or("")),
                escape_csv(if c["status"].as_bool() == Some(true) {
                    "pass"
                } else {
                    "fail"
                }),
                escape_csv(c["detail"].as_str().unwrap_or("")),
                c["recommendation"].as_bool().unwrap_or(false)
            ));
        }
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"linas-baseline-{id}.csv\""),
            )
            .body(Body::from(out))
            .unwrap());
    }
    Ok(
        Json(json!({"run_id":id,"checked_at":created_at,"checks":checks,"exported_at":iso_now()}))
            .into_response(),
    )
}

// ---------- A-83 audit export and retention ----------
fn audit_filters(q: &HashMap<String, String>) -> (String, Vec<String>) {
    let mut sql = String::from(
        "SELECT e.id,e.ts,e.actor_type,e.actor_id,u.username AS actor_username,e.source_ip,e.action,e.resource_type,e.resource_id,e.outcome,e.reason,e.metadata FROM audit_events e LEFT JOIN users u ON u.id=e.actor_id WHERE 1=1",
    );
    let mut b = Vec::new();
    if let Some(v) = q.get("from").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.ts >= ?");
        b.push(v.clone());
    }
    if let Some(v) = q.get("to").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.ts <= ?");
        b.push(v.clone());
    }
    if let Some(v) = q.get("action").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.action LIKE ?");
        b.push(format!("%{v}%"));
    }
    if let Some(v) = q.get("outcome").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.outcome = ?");
        b.push(v.clone());
    }
    if let Some(v) = q.get("resource_type").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.resource_type = ?");
        b.push(v.clone());
    }
    if let Some(v) = q.get("actor_type").filter(|s| !s.is_empty()) {
        sql.push_str(" AND e.actor_type = ?");
        b.push(v.clone());
    }
    if let Some(v) = q.get("actor").filter(|s| !s.is_empty()) {
        sql.push_str(" AND (e.actor_id = ? OR u.username = ?)");
        b.push(v.clone());
        b.push(v.clone());
    }
    if let Some(v) = q.get("keyword").filter(|s| !s.is_empty()) {
        sql.push_str(" AND (e.action LIKE ? OR e.reason LIKE ? OR e.resource_id LIKE ? OR e.metadata LIKE ?)");
        let w = format!("%{v}%");
        for _ in 0..4 {
            b.push(w.clone());
        }
    }
    (sql, b)
}
fn redact_meta(raw: &str) -> String {
    let mut v: Value = serde_json::from_str(raw).unwrap_or(json!({}));
    fn walk(v: &mut Value) {
        if let Some(o) = v.as_object_mut() {
            for (k, val) in o.iter_mut() {
                let l = k.to_ascii_lowercase();
                if l.contains("password")
                    || l.contains("secret")
                    || l.contains("token")
                    || l.contains("private_key")
                    || l.contains("passphrase")
                {
                    *val = json!("***");
                } else {
                    walk(val);
                }
            }
        } else if let Some(a) = v.as_array_mut() {
            for x in a {
                walk(x);
            }
        }
    }
    walk(&mut v);
    v.to_string()
}
pub async fn audit_export(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let format = q.get("format").map(String::as_str).unwrap_or("jsonl");
    if !matches!(format, "csv" | "jsonl") {
        return Err(ApiError::field(t, "format", "格式仅支持 csv 或 jsonl"));
    }
    if let (Some(f), Some(to)) = (q.get("from"), q.get("to")) {
        if let (Ok(fd), Ok(td)) = (
            chrono::DateTime::parse_from_rfc3339(f),
            chrono::DateTime::parse_from_rfc3339(to),
        ) {
            if td < fd {
                return Err(ApiError::field(t, "to", "结束时间必须晚于开始时间"));
            }
            if (td - fd).num_days() > 365 {
                return Err(ApiError::field(t, "from", "导出时间范围最大 365 天"));
            }
        }
    }
    const LIMIT_BYTES: i64 = 100 * 1024 * 1024;
    let (mut sql, filters) = audit_filters(&q);
    let suffix = sql.split(" WHERE 1=1").nth(1).unwrap_or("").to_string();
    let est_sql = format!(
        "SELECT COUNT(*) AS c, COALESCE(SUM(LENGTH(e.id)+LENGTH(e.ts)+LENGTH(e.action)+LENGTH(e.resource_type)+LENGTH(e.outcome)+COALESCE(LENGTH(e.reason),0)+COALESCE(LENGTH(e.metadata),0)+160),0) AS b FROM audit_events e LEFT JOIN users u ON u.id=e.actor_id WHERE 1=1{suffix}"
    );
    let mut est_q = sqlx::query(&est_sql);
    for f in &filters {
        est_q = est_q.bind(f);
    }
    let est_row = est_q
        .fetch_one(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    let total_rows: i64 = est_row.try_get("c").unwrap_or(0);
    let est_bytes: i64 = est_row.try_get("b").unwrap_or(0);
    let parts: Option<usize> = match q.get("parts") {
        None => None,
        Some(v) => Some(
            v.parse::<usize>()
                .map_err(|_| ApiError::field(t, "parts", "分卷数必须为 1–12 的整数"))?,
        ),
    };
    if let Some(n) = parts {
        if n == 0 || n > 12 {
            return Err(ApiError::field(t, "parts", "分卷数最多 12 个"));
        }
    }
    if est_bytes > LIMIT_BYTES {
        match parts {
            None => {
                return Err(ApiError::new(
                    t,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "LINAS-LIMIT-001",
                    "导出超过 100 MiB 上限",
                    format!(
                        "当前约 {:.1} MiB / {total_rows} 行；请缩小时间范围、降低精度，或指定 parts=1..12 分卷导出",
                        est_bytes as f64 / 1048576.0
                    ),
                ));
            }
            Some(1) => {
                return Err(ApiError::new(
                    t,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "LINAS-LIMIT-001",
                    "单卷导出超过 100 MiB 上限",
                    "请增加分卷数（最多 12 卷）或缩小范围",
                ));
            }
            Some(_) => {}
        }
    }
    sql.push_str(" ORDER BY e.rowid DESC");
    let mut query = sqlx::query(&sql);
    for f in &filters {
        query = query.bind(f);
    }
    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    let include_meta = q.get("fields").map(String::as_str).unwrap_or("standard") != "standard";
    let mut out = String::new();
    if format == "csv" {
        out.push_str("\u{feff}id,ts,actor_type,actor_id,actor_username,source_ip,action,resource_type,resource_id,outcome,reason");
        if include_meta {
            out.push_str(",metadata");
        }
        out.push('\n');
        for r in &rows {
            let mut line = vec![
                row_str(r, "id"),
                row_str(r, "ts"),
                row_str(r, "actor_type"),
                row_opt_str(r, "actor_id").unwrap_or_default(),
                row_opt_str(r, "actor_username").unwrap_or_default(),
                row_opt_str(r, "source_ip").unwrap_or_default(),
                row_str(r, "action"),
                row_str(r, "resource_type"),
                row_opt_str(r, "resource_id").unwrap_or_default(),
                row_str(r, "outcome"),
                row_opt_str(r, "reason").unwrap_or_default(),
            ];
            if include_meta {
                line.push(redact_meta(&row_str(r, "metadata")));
            }
            out.push_str(
                &line
                    .iter()
                    .map(|s| escape_csv(s))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            out.push('\n');
        }
    } else {
        for r in &rows {
            let mut v = json!({"id":row_str(r,"id"),"ts":row_str(r,"ts"),"actor_type":row_str(r,"actor_type"),"actor_id":row_opt_str(r,"actor_id"),"actor_username":row_opt_str(r,"actor_username"),"source_ip":row_opt_str(r,"source_ip"),"action":row_str(r,"action"),"resource_type":row_str(r,"resource_type"),"resource_id":row_opt_str(r,"resource_id"),"outcome":row_str(r,"outcome"),"reason":row_opt_str(r,"reason")});
            if include_meta {
                if let Ok(m) = serde_json::from_str::<Value>(&redact_meta(&row_str(r, "metadata")))
                {
                    v["metadata"] = m;
                }
            }
            out.push_str(&v.to_string());
            out.push('\n');
        }
    }
    if out.len() as i64 > LIMIT_BYTES && parts.unwrap_or(1) <= 1 {
        return Err(ApiError::new(
            t,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-LIMIT-001",
            "导出超过 100 MiB 上限",
            "请缩小范围或使用分卷导出（parts 最多 12）",
        ));
    }
    if parts.unwrap_or(1) > 1 || out.len() as i64 > LIMIT_BYTES {
        let n = parts.unwrap_or(1);
        let lines: Vec<&str> = out.lines().collect();
        let header = if format == "csv" && !lines.is_empty() {
            Some(lines[0])
        } else {
            None
        };
        let body: Vec<&str> = if header.is_some() {
            lines[1..].to_vec()
        } else {
            lines
        };
        let per = (body.len() + n - 1) / n;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            use std::io::Write as _;
            for idx in 0..n {
                let chunk = &body[idx * per..std::cmp::min(body.len(), (idx + 1) * per)];
                let mut part = String::new();
                if let Some(h) = header {
                    part.push_str(h);
                    part.push('\n');
                }
                for l in chunk {
                    part.push_str(l);
                    part.push('\n');
                }
                if part.len() as i64 > LIMIT_BYTES {
                    return Err(ApiError::new(
                        t,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "LINAS-LIMIT-001",
                        "分卷仍超过 100 MiB 上限",
                        "请增加分卷数（最多 12 卷）或缩小范围",
                    ));
                }
                let name = if format == "csv" {
                    format!("linas-audit-export-{:02}.csv", idx + 1)
                } else {
                    format!("linas-audit-export-{:02}.jsonl", idx + 1)
                };
                zw.start_file(name, opts).map_err(|_| internal(t))?;
                zw.write_all(part.as_bytes()).map_err(|_| internal(t))?;
            }
            zw.finish().map_err(|_| internal(t))?;
        }
        audit_action(
            &state,
            &headers,
            &ctx,
            "audit.export",
            "audit",
            None,
            json!({"format":format,"rows":rows.len(),"parts":n,"bytes":buf.get_ref().len()}),
        )
        .await;
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/zip")
            .header(
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"linas-audit-export.zip\"",
            )
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(buf.into_inner()))
            .unwrap());
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "audit.export",
        "audit",
        None,
        json!({"format":format,"rows":rows.len()}),
    )
    .await;
    if format == "csv" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
            .header(
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"linas-audit-export.csv\"",
            )
            .body(Body::from(out))
            .unwrap());
    }
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"linas-audit-export.jsonl\"",
        )
        .body(Body::from(out))
        .unwrap())
}

pub async fn audit_delete_immutable(
    Extension(req): Extension<RequestId>,
    _headers: HeaderMap,
    _ctx: crate::auth::AuthContext,
) -> ApiResult<Response> {
    let t = &req.0;
    Err(ApiError::new(
        t,
        StatusCode::METHOD_NOT_ALLOWED,
        "LINAS-AUDIT-IMMUTABLE",
        "审计日志不可删除",
        "审计事件为只追加不可变记录，系统不支持删除或改写",
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionReq {
    pub online_days: u32,
}
async fn get_retention_days(state: &AppState) -> u32 {
    sqlx::query_scalar::<_, String>(
        "SELECT value FROM system_settings WHERE key='audit.retention_days'",
    )
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()
    .and_then(|v| {
        serde_json::from_str::<u32>(&v)
            .ok()
            .or_else(|| v.parse().ok())
    })
    .unwrap_or(180)
    .clamp(30, 3650)
}
pub async fn get_audit_retention(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let days = get_retention_days(&state).await;
    let mut next = chrono::Utc::now().to_rfc3339();
    if let Ok(p) = chrono::DateTime::parse_from_rfc3339(&next) {
        next = (p - chrono::Duration::days(days as i64)).to_rfc3339();
    }
    let expire: Option<i64> = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE ts < ?")
        .bind(&next)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    Ok(Json(
        json!({"online_days":days,"allowed_min":30,"allowed_max":3650,"events_past_retention":expire.unwrap_or(0),"next_purge_eligible_before":next}),
    ))
}
pub async fn put_audit_retention(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<RetentionReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    if b.online_days < 30 || b.online_days > 3650 {
        return Err(ApiError::field(
            t,
            "online_days",
            "在线保留天数必须在 30–3650 之间",
        ));
    }
    let now = iso_now();
    sqlx::query("INSERT INTO system_settings (id,key,value,updated_at,version) VALUES (?, 'audit.retention_days', ?, ?, 1) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, version=version+1").bind(new_id()).bind(b.online_days.to_string()).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "audit.retention.configure",
        "security",
        Some("audit"),
        json!({"online_days":b.online_days}),
    )
    .await;
    Ok(Json(json!({"online_days":b.online_days,"updated_at":now})))
}
pub async fn audit_retention_tick(state: &AppState) {
    let days = get_retention_days(state).await;
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(days as i64))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let guard = crate::audit::AuditLockGuard::acquire(&state.audit_lock).await;
    if let Err(error) = audit_retention_tx(state, &cutoff, days, &guard).await {
        tracing::error!(%error,"审计在线保留清理失败，已回滚");
    }
}

async fn audit_retention_tx(
    state: &AppState,
    cutoff: &str,
    days: u32,
    guard: &crate::audit::AuditLockGuard<'_>,
) -> Result<(), sqlx::Error> {
    let mut tx = state.pool.begin().await?;
    // 在写事务内计算待删边界，避免事务外预读与并发追加之间的竞态。
    let last_hash: Option<String> = sqlx::query_scalar(
        "SELECT hash FROM audit_events WHERE ts < ? ORDER BY rowid DESC LIMIT 1",
    )
    .bind(cutoff)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(last_hash) = last_hash else {
        tx.rollback().await?;
        return Ok(());
    };
    let deleted = sqlx::query("DELETE FROM audit_events WHERE ts < ?")
        .bind(cutoff)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64;
    if deleted == 0 {
        tx.rollback().await?;
        return Ok(());
    }
    let prev_purged: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key='security.audit_chain_floor_rows'",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let prev_purged: i64 = prev_purged
        .and_then(|v| serde_json::from_str::<i64>(&v).ok())
        .unwrap_or(0);
    let now = iso_now();
    sqlx::query("INSERT INTO system_settings (id,key,value,sensitive,updated_at,version) VALUES (?, 'security.audit_chain_floor', ?, 0, ?, 1) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, version=version+1")
        .bind(new_id()).bind(serde_json::to_string(&last_hash).unwrap_or_else(|_|"\"\"".into())).bind(&now).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO system_settings (id,key,value,sensitive,updated_at,version) VALUES (?, 'security.audit_chain_floor_rows', ?, 0, ?, 1) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, version=version+1")
        .bind(new_id()).bind((prev_purged+deleted).to_string()).bind(&now).execute(&mut *tx).await?;
    crate::audit::append_tx(guard,&mut tx,crate::audit::AuditEntry{
        actor_type:"system",actor_id:None,source_ip:None,user_agent:None,action:"audit.retention.purge",resource_type:"audit",resource_id:None,outcome:"success",
        reason:Some("超过在线保留期限的审计事件已清理"),metadata:json!({"deleted":deleted,"online_days":days,"cutoff":cutoff,"chain_floor":last_hash})
    }).await?;
    tx.commit().await?;
    Ok(())
}

// ---------- A-84 SSH/SFTP ----------
fn sshd_linas() -> String {
    std::fs::read_to_string("/etc/ssh/sshd_config.d/linas.conf").unwrap_or_default()
}
fn ssh_port() -> u16 {
    sshd_linas()
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("Port ")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(22)
}
pub async fn list_sftp_groups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let rows=sqlx::query("SELECT id,group_name,path,chroot,writable,enabled,created_at,updated_at FROM sftp_group_policies ORDER BY group_name").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r| json!({"id":row_str(r,"id"),"group_name":row_str(r,"group_name"),"path":row_str(r,"path"),"chroot":r.try_get::<i64,_>("chroot").unwrap_or(1)!=0,"writable":r.try_get::<i64,_>("writable").unwrap_or(0)!=0,"enabled":r.try_get::<i64,_>("enabled").unwrap_or(1)!=0,"created_at":row_str(r,"created_at"),"updated_at":row_str(r,"updated_at")})).collect::<Vec<_>>()}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpGroupReq {
    pub group_name: String,
    #[serde(default = "default_mnt")]
    pub path: String,
    #[serde(default = "default_true")]
    pub chroot: bool,
    #[serde(default)]
    pub writable: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn validate_sftp_path(p: &str) -> Result<(), &'static str> {
    if !p.starts_with('/') || p.contains("..") || p.contains('\0') || p.len() > 255 {
        return Err("路径必须是绝对路径且不能包含 ..");
    }
    if !(p == "/mnt" || p.starts_with("/mnt/") || p == "/homes" || p.starts_with("/homes/")) {
        return Err("SFTP 根路径仅允许 /mnt 或 /homes 下目录");
    }
    Ok(())
}
async fn apply_sftp_config(state: &AppState, t: &str) -> ApiResult<()> {
    let rows=sqlx::query("SELECT group_name,path,chroot,writable,enabled FROM sftp_group_policies WHERE enabled=1 ORDER BY group_name").fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    let path = "/etc/ssh/sshd_config.d/linas-sftp.conf";
    let old = tokio::fs::read_to_string(path).await.ok();
    let mut conf = String::from("# Managed by LINAS SFTP group policies\n");
    for r in rows {
        let g = row_str(&r, "group_name");
        if g.chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        {
            return Err(internal(t));
        }
        let p = row_str(&r, "path");
        validate_sftp_path(&p).map_err(|e| ApiError::field(t, "path", e))?;
        let chroot = r.try_get::<i64, _>("chroot").unwrap_or(1) != 0;
        conf.push_str(&format!("Match Group {g}\n    ForceCommand internal-sftp{}\n    AllowTcpForwarding no\n    X11Forwarding no\n    PermitTunnel no\n", if chroot { format!(" -d {p}") } else { String::new() }));
        if chroot {
            conf.push_str(&format!("    ChrootDirectory {p}\n"));
        }
    }
    priv_write_file(state, path, &conf, 0o644, t).await?;
    crate::nas_common::ensure_sshd_runtime(state, t).await?;
    let check = priv_exec(state, "sshd", &["-t".into()], None, t).await?;
    if !check.ok {
        if let Some(o) = old {
            let _ = priv_write_file(state, path, &o, 0o644, t).await;
        }
        return Err(bad_cmd_error(t, "校验 SFTP 配置", &check));
    }
    let _ = priv_exec(
        state,
        "systemctl",
        &["try-reload-or-restart".into(), "ssh".into()],
        None,
        t,
    )
    .await;
    Ok(())
}
pub async fn create_sftp_group(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<SftpGroupReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    validate_sftp_path(&b.path).map_err(|e| ApiError::field(t, "path", e))?;
    let exists: Option<i64> = sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE name=?")
        .bind(&b.group_name)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    if exists.unwrap_or(0) == 0 {
        return Err(ApiError::field(t, "group_name", "组不存在"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO sftp_group_policies (id,group_name,path,chroot,writable,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)").bind(&id).bind(&b.group_name).bind(&b.path).bind(if b.chroot{1}else{0}).bind(if b.writable{1}else{0}).bind(if b.enabled{1}else{0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|e| if e.to_string().contains("UNIQUE"){ApiError::field(t,"group_name","该组已有 SFTP 策略")}else{internal(t)})?;
    apply_sftp_config(&state, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.sftp.group.create",
        "sftp_group_policy",
        Some(&id),
        json!({"group_name":b.group_name,"path":b.path,"chroot":b.chroot,"writable":b.writable}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id":id,"group_name":b.group_name,"path":b.path,"chroot":b.chroot,"writable":b.writable,"enabled":b.enabled}),
        ),
    ))
}
pub async fn update_sftp_group(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(b): NasJson<SftpGroupReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    validate_sftp_path(&b.path).map_err(|e| ApiError::field(t, "path", e))?;
    let res=sqlx::query("UPDATE sftp_group_policies SET path=?, chroot=?, writable=?, enabled=?, updated_at=? WHERE id=?").bind(&b.path).bind(if b.chroot{1}else{0}).bind(if b.writable{1}else{0}).bind(if b.enabled{1}else{0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(nf(t, "SFTP 组策略"));
    }
    apply_sftp_config(&state, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.sftp.group.update",
        "sftp_group_policy",
        Some(&id),
        json!({"path":b.path,"chroot":b.chroot,"writable":b.writable,"enabled":b.enabled}),
    )
    .await;
    Ok(Json(json!({"id":id,"updated":true})))
}
pub async fn delete_sftp_group(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let res = sqlx::query("DELETE FROM sftp_group_policies WHERE id=?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(nf(t, "SFTP 组策略"));
    }
    apply_sftp_config(&state, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.sftp.group.delete",
        "sftp_group_policy",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"deleted":true})))
}

fn parse_openssh_key(
    input: &str,
    expected_owner: bool,
) -> Result<(String, String, String), String> {
    let _ = expected_owner;
    let line = input.trim();
    if line.len() > 4096 {
        return Err("公钥长度超过 4 KiB".into());
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err("不是有效的 OpenSSH 公钥".into());
    }
    let kt = parts[0];
    if matches!(kt, "ssh-rsa" | "ssh-dss") {
        return Err(
            "不接受 ssh-rsa/ssh-dss，请使用 RSA ≥3072（rsa-sha2-512）格式或 ed25519".into(),
        );
    }
    if !matches!(
        kt,
        "ssh-ed25519"
            | "ecdsa-sha2-nistp256"
            | "sk-ssh-ed25519@openssh.com"
            | "rsa-sha2-256"
            | "rsa-sha2-512"
    ) {
        return Err("仅支持 ed25519、ecdsa-sha2-nistp256、sk-ed25519 或 RSA ≥3072".into());
    }
    let blob = STANDARD_NO_PAD
        .decode(parts[1])
        .map_err(|_| "公钥 Base64 无效".to_string())?;
    if kt.contains("ed25519") && blob.len() < 51 {
        return Err("ed25519 公钥数据无效".into());
    }
    if kt == "ecdsa-sha2-nistp256" && blob.len() < 104 {
        return Err("ECDSA P-256 公钥数据无效".into());
    }
    if kt.starts_with("rsa-sha2") {
        let actual_type = blob_type(&blob).unwrap_or_default();
        if actual_type != "ssh-rsa"
            && actual_type != "rsa-sha2-256"
            && actual_type != "rsa-sha2-512"
        {
            return Err("RSA 公钥类型无效".into());
        }
        let bits = rsa_bits(&blob).ok_or("无法解析 RSA 公钥长度")?;
        if bits < 3072 {
            return Err(format!("RSA 公钥长度 {bits} 位，必须至少 3072 位"));
        }
    }
    let fp = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob)));
    let comment = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
    Ok((kt.to_string(), fp, comment))
}
fn blob_type(blob: &[u8]) -> Option<String> {
    if blob.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if blob.len() < 4 + n {
        return None;
    }
    String::from_utf8(blob[4..4 + n].to_vec()).ok()
}
fn rsa_bits(blob: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    for _ in 0..3 {
        if pos + 4 > blob.len() {
            return None;
        }
        let n =
            u32::from_be_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]) as usize;
        pos += 4;
        if pos + n > blob.len() {
            return None;
        }
        if pos == 4 + n {
            let b = &blob[pos..pos + n];
            let leading = b.iter().take_while(|x| **x == 0).count();
            let bytes = n - leading;
            return Some((bytes * 8) as u32);
        }
        pos += n;
    }
    None
}
async fn sync_authorized_key(
    state: &AppState,
    username: &str,
    user_id: &str,
    trace: &str,
) -> ApiResult<()> {
    let rows = sqlx::query(
        "SELECT public_key, name FROM ssh_authorized_keys WHERE user_id=? ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let mut content = String::new();
    for r in &rows {
        content.push_str(&format!(
            "{} {}\n",
            row_str(r, "public_key"),
            row_str(r, "name").replace(['\n', '\r'], " ")
        ));
    }
    if username
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
    {
        return Err(internal(trace));
    }
    priv_write_file(
        state,
        &format!("/etc/ssh/authorized_keys.d/{username}"),
        &content,
        0o600,
        trace,
    )
    .await?;
    Ok(())
}
pub async fn list_my_ssh_keys(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    let rows=sqlx::query("SELECT id,name,public_key,fingerprint,created_at FROM ssh_authorized_keys WHERE user_id=? ORDER BY created_at DESC").bind(&ctx.user.id).fetch_all(&state.pool).await.map_err(|_| internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r| json!({"id":row_str(r,"id"),"name":row_str(r,"name"),"public_key":row_str(r,"public_key"),"fingerprint":row_str(r,"fingerprint"),"created_at":row_str(r,"created_at")})).collect::<Vec<_>>(),"ssh_enabled":systemd_active(&state,"ssh").await,"shell_allowed":ctx.effective_role!=crate::auth::Role::User}),
    ))
}
pub async fn systemd_active(state: &AppState, unit: &str) -> bool {
    priv_exec(
        state,
        "systemctl",
        &["is-active".into(), unit.into()],
        None,
        "ssh-status",
    )
    .await
    .ok()
    .map(|o| o.stdout.trim() == "active")
    .unwrap_or(false)
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReq {
    pub name: String,
    pub public_key: String,
}
pub async fn add_my_ssh_key(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<KeyReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    if b.name.trim().is_empty() || b.name.chars().count() > 64 {
        return Err(ApiError::field(t, "name", "名称长度必须为 1–64"));
    }
    let (kt, fp, _comment) =
        parse_openssh_key(&b.public_key, true).map_err(|e| ApiError::field(t, "public_key", e))?;
    let dup: Option<i64> = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ssh_authorized_keys WHERE user_id=? AND fingerprint=?",
    )
    .bind(&ctx.user.id)
    .bind(&fp)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    if dup.unwrap_or(0) > 0 {
        return Err(ApiError::field(t, "public_key", "该公钥已添加"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO ssh_authorized_keys (id,user_id,name,public_key,fingerprint,created_at) VALUES (?,?,?,?,?,?)").bind(&id).bind(&ctx.user.id).bind(b.name.trim()).bind(b.public_key.trim()).bind(&fp).bind(&now).execute(&state.pool).await.map_err(|_| internal(t))?;
    sync_authorized_key(&state, &ctx.user.username, &ctx.user.id, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "account.ssh_key.add",
        "ssh_authorized_key",
        Some(&id),
        json!({"name":b.name,"fingerprint":fp,"type":kt}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":id,"name":b.name,"fingerprint":fp,"type":kt,"created_at":now})),
    ))
}
pub async fn delete_my_ssh_key(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    let res = sqlx::query("DELETE FROM ssh_authorized_keys WHERE id=? AND user_id=?")
        .bind(&id)
        .bind(&ctx.user.id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(nf(t, "SSH 公钥"));
    }
    sync_authorized_key(&state, &ctx.user.username, &ctx.user.id, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "account.ssh_key.delete",
        "ssh_authorized_key",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"deleted":true})))
}
pub async fn list_ssh_access_rules(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let rows = sqlx::query(
        "SELECT id,kind,value,note,created_at FROM ssh_access_rules ORDER BY created_at",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|_| internal(t))?;
    Ok(Json(
        json!({"items":rows.iter().map(|r| json!({"id":row_str(r,"id"),"kind":row_str(r,"kind"),"value":row_str(r,"value"),"note":row_str(r,"note"),"created_at":row_str(r,"created_at")})).collect::<Vec<_>>()}),
    ))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleReq {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: String,
}
fn valid_ssh_rule_value(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.@-:*".contains(c))
}
async fn apply_ssh_access(state: &AppState, t: &str) -> ApiResult<()> {
    let rows = sqlx::query("SELECT kind,value FROM ssh_access_rules ORDER BY created_at")
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    let mut allow_users = Vec::new();
    let mut deny_users = Vec::new();
    let mut allow_groups = Vec::new();
    let mut deny_groups = Vec::new();
    for r in rows {
        let k = row_str(&r, "kind");
        let v = row_str(&r, "value");
        if let Some(g) = v.strip_prefix("group:") {
            if k == "allow" {
                allow_groups.push(g.to_string())
            } else {
                deny_groups.push(g.to_string())
            }
        } else if k == "allow" {
            allow_users.push(v)
        } else {
            deny_users.push(v)
        }
    }
    let path = "/etc/ssh/sshd_config.d/linas-access.conf";
    let old = tokio::fs::read_to_string(path).await.ok();
    let mut conf = String::from(
        "# Managed by LINAS SSH access rules\nPermitRootLogin no\nPasswordAuthentication no\nAuthorizedKeysFile /etc/ssh/authorized_keys.d/%u .ssh/authorized_keys\n",
    );
    if !allow_users.is_empty() {
        conf.push_str(&format!("AllowUsers {}\n", allow_users.join(" ")));
    }
    if !deny_users.is_empty() {
        conf.push_str(&format!("DenyUsers {}\n", deny_users.join(" ")));
    }
    if !allow_groups.is_empty() {
        conf.push_str(&format!("AllowGroups {}\n", allow_groups.join(" ")));
    }
    if !deny_groups.is_empty() {
        conf.push_str(&format!("DenyGroups {}\n", deny_groups.join(" ")));
    }
    priv_write_file(state, path, &conf, 0o644, t).await?;
    crate::nas_common::ensure_sshd_runtime(state, t).await?;
    let check = priv_exec(state, "sshd", &["-t".into()], None, t).await?;
    if !check.ok {
        if let Some(o) = old {
            let _ = priv_write_file(state, path, &o, 0o644, t).await;
        }
        return Err(bad_cmd_error(t, "校验 SSH 访问控制", &check));
    }
    let _ = priv_exec(
        state,
        "systemctl",
        &["try-reload-or-restart".into(), "ssh".into()],
        None,
        t,
    )
    .await;
    Ok(())
}
pub async fn create_ssh_access_rule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(b): NasJson<RuleReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    if !matches!(b.kind.as_str(), "allow" | "deny") {
        return Err(ApiError::field(t, "kind", "kind 必须为 allow 或 deny"));
    }
    let val = b.value.trim();
    if !valid_ssh_rule_value(val) {
        return Err(ApiError::field(
            t,
            "value",
            "允许用户、user@host 或 group:组名；IP 访问控制请使用防火墙",
        ));
    }
    if b.note.chars().count() > 200 {
        return Err(ApiError::field(t, "note", "备注过长"));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO ssh_access_rules (id,kind,value,note,created_at) VALUES (?,?,?,?,?)")
        .bind(&id)
        .bind(&b.kind)
        .bind(val)
        .bind(&b.note)
        .bind(&now)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                ApiError::field(t, "value", "相同规则已存在")
            } else {
                internal(t)
            }
        })?;
    apply_ssh_access(&state, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.ssh.access_rule.create",
        "ssh_access_rule",
        Some(&id),
        json!({"kind":b.kind,"value":val}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":id,"kind":b.kind,"value":val,"note":b.note,"created_at":now})),
    ))
}
pub async fn delete_ssh_access_rule(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    let res = sqlx::query("DELETE FROM ssh_access_rules WHERE id=?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(t))?;
    if res.rows_affected() == 0 {
        return Err(nf(t, "SSH 访问规则"));
    }
    apply_ssh_access(&state, t).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.ssh.access_rule.delete",
        "ssh_access_rule",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"id":id,"deleted":true})))
}
pub async fn list_ssh_sessions(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let port = ssh_port();
    let filter = format!("( sport = :{port} )");
    let out = priv_exec(
        &state,
        "ss",
        &["-Htnp".into(), "state".into(), "established".into(), filter],
        None,
        t,
    )
    .await;
    let mut items = Vec::new();
    if let Ok(o) = out {
        if o.ok {
            for line in o.stdout.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let local = cols[2];
                let peer = cols[3];
                let sid = STANDARD_NO_PAD.encode(peer.as_bytes());
                items.push(json!({"id":sid,"peer":peer,"local":local,"process":cols.get(5).copied().unwrap_or(""),"protocol":"ssh"}));
            }
        }
    }
    Ok(Json(json!({"items":items,"port":port})))
}
pub async fn disconnect_ssh_session(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(sid): AxPath<String>,
    NasJson(b): NasJson<DisconnectReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "security.manage")?;
    if b.confirm != "DISCONNECT SESSION" {
        return Err(ApiError::field(
            t,
            "confirm",
            "请输入 DISCONNECT SESSION 确认",
        ));
    }
    let peer = String::from_utf8(
        STANDARD_NO_PAD
            .decode(&sid)
            .map_err(|_| ApiError::field(t, "session", "会话 ID 无效"))?,
    )
    .map_err(|_| ApiError::field(t, "session", "会话 ID 无效"))?;
    let (ip, port) = peer
        .rsplit_once(':')
        .ok_or_else(|| ApiError::field(t, "session", "会话地址格式无效"))?;
    if ip.is_empty() || port.parse::<u16>().is_err() {
        return Err(ApiError::field(t, "session", "会话地址格式无效"));
    }
    let out = priv_exec(
        &state,
        "ss",
        &[
            "-K".into(),
            "dst".into(),
            ip.into(),
            "dport".into(),
            "=".into(),
            format!(":{port}"),
        ],
        None,
        t,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(t, "断开会话", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.ssh.session.disconnect",
        "ssh_session",
        Some(&sid),
        json!({"peer":peer}),
    )
    .await;
    Ok(Json(json!({"disconnected":true,"peer":peer})))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisconnectReq {
    pub confirm: String,
}
