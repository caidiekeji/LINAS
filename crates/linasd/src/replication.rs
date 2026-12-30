use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, iso_now, new_id, priv_exec, priv_replication_ssh,
        priv_replication_transfer, priv_write_file, require_cap, row_opt_str, row_str, valid_name,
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

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
        && !host.contains("..")
}
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && !user.starts_with('-')
        && user
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
fn valid_dataset(ds: &str) -> bool {
    !ds.is_empty()
        && ds.len() <= 240
        && !ds.starts_with('/')
        && !ds.ends_with('/')
        && !ds.contains('@')
        && !ds.contains("..")
        && ds.split('/').all(|p| {
            !p.is_empty()
                && p.chars().all(|c| {
                    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == ':'
                })
        })
}
fn period_seconds(schedule: &str, trace: &str) -> ApiResult<Option<i64>> {
    match schedule.trim().to_ascii_lowercase().as_str() {
        "manual" => Ok(None),
        "hourly" => Ok(Some(3600)),
        "daily" => Ok(Some(86400)),
        "weekly" => Ok(Some(604800)),
        s if s.starts_with("interval:") => {
            let m: i64 = s
                .trim_start_matches("interval:")
                .parse()
                .map_err(|_| ApiError::field(trace, "schedule", "间隔格式应为 interval:<分钟>"))?;
            if !(15..=10080).contains(&m) {
                return Err(ApiError::field(trace, "schedule", "间隔允许 15–10080 分钟"));
            }
            Ok(Some(m * 60))
        }
        _ => Err(ApiError::field(
            trace,
            "schedule",
            "schedule 允许 manual、hourly、daily、weekly 或 interval:<分钟>",
        )),
    }
}

async fn scan_keys(
    state: &AppState,
    host: &str,
    port: i64,
    trace: &str,
) -> ApiResult<Vec<(String, String)>> {
    if !valid_host(host) || !(1..=65535).contains(&port) {
        return Err(ApiError::field(trace, "host", "主机或端口不合法"));
    }
    let out = priv_exec(
        state,
        "ssh-keyscan",
        &[
            "-p".into(),
            port.to_string(),
            "-T".into(),
            "5".into(),
            host.to_string(),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok || out.stdout.trim().is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-SSH-UNREACHABLE",
            "无法获取主机密钥",
            format!(
                "ssh-keyscan 失败: {}",
                out.stderr.chars().take(240).collect::<String>()
            ),
        ));
    }
    let host_part = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    let mut keys = Vec::new();
    for line in out.stdout.lines().take(12) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || parts[1].starts_with('#') {
            continue;
        }
        let key_type = parts[1];
        let key_data = parts[2];
        if !matches!(
            key_type,
            "ssh-ed25519"
                | "ssh-rsa"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
                | "sk-ssh-ed25519@openssh.com"
        ) {
            continue;
        }
        let key_line = format!("{host_part} {key_type} {key_data}");
        let fp_out = priv_exec(
            state,
            "ssh-keygen",
            &["-lf".into(), "-".into()],
            Some(&key_line),
            trace,
        )
        .await?;
        let fingerprint = fp_out
            .stdout
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        if fingerprint.starts_with("SHA256:")
            && !keys
                .iter()
                .any(|(_, f): &(String, String)| f == &fingerprint)
        {
            keys.push((key_line, fingerprint));
        }
    }
    if keys.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-SSH-KEYSCAN",
            "主机未返回可用 SSH 主机密钥",
            "未发现受支持的 SSH 主机密钥",
        ));
    }
    Ok(keys)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReq {
    pub host: String,
    #[serde(default = "p22")]
    pub port: i64,
}
fn p22() -> i64 {
    22
}

pub async fn scan_site_keys(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ScanReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let keys = scan_keys(&state, &body.host, body.port, trace).await?;
    let items: Vec<Value> = keys.into_iter().map(|(line, fp)| json!({"fingerprint": fp, "key_type": line.split_whitespace().nth(1).unwrap_or(""), "host_key": line})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSiteReq {
    pub name: String,
    pub kind: Option<String>,
    pub host: String,
    #[serde(default = "p22")]
    pub port: i64,
    pub username: String,
    pub private_key: Option<String>,
    #[serde(default)]
    pub generate_key: bool,
    pub host_key_fingerprint: String,
    #[serde(default)]
    pub remote_root: String,
}

fn host_key_error(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("host key verification failed")
        || s.contains("remote host identification has changed")
        || s.contains("host key is known")
        || s.contains("no matching host key")
}

async fn site_row(state: &AppState, id: &str, trace: &str) -> ApiResult<sqlx::sqlite::SqliteRow> {
    sqlx::query("SELECT id, name, kind, host, port, username, key_path, known_hosts_path, host_key_fingerprint, host_key_line, remote_root, last_test_at, last_error, created_at, updated_at FROM replication_sites WHERE id = ?")
        .bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "远端站点"))
}

pub async fn list_sites(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, kind, host, port, username, key_path, known_hosts_path, host_key_fingerprint, host_key_line, remote_root, last_test_at, last_error, created_at, updated_at FROM replication_sites ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut items = Vec::new();
    for r in rows {
        let key_path = row_str(&r, "key_path");
        let pubkey = match priv_exec(
            &state,
            "ssh-keygen",
            &["-y".into(), "-f".into(), key_path],
            None,
            trace,
        )
        .await
        {
            Ok(o) if o.ok => o.stdout.trim().to_string(),
            _ => String::new(),
        };
        items.push(json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "kind": row_str(&r,"kind"), "host": row_str(&r,"host"), "port": r.try_get::<i64,_>("port").unwrap_or(22), "username": row_str(&r,"username"), "host_key_fingerprint": row_str(&r,"host_key_fingerprint"), "remote_root": row_str(&r,"remote_root"), "public_key": pubkey, "last_test_at": row_opt_str(&r,"last_test_at"), "last_error": row_opt_str(&r,"last_error"), "created_at": row_str(&r,"created_at")}));
    }
    Ok(Json(json!({"items": items})))
}

pub async fn create_site(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CreateSiteReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    if !matches!(ctx.effective_role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以配置复制站点",
        ));
    }
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "站点名称不合法"));
    }
    if !valid_host(&body.host) {
        return Err(ApiError::field(trace, "host", "主机名或 IP 不合法"));
    }
    if !(1..=65535).contains(&body.port) {
        return Err(ApiError::field(trace, "port", "端口允许 1–65535"));
    }
    if !valid_user(&body.username) {
        return Err(ApiError::field(trace, "username", "SSH 用户名不合法"));
    }
    let kind = body.kind.clone().unwrap_or_else(|| "ssh_zfs".into());
    if !matches!(kind.as_str(), "linas" | "ssh_zfs") {
        return Err(ApiError::field(trace, "kind", "kind 允许 linas 或 ssh_zfs"));
    }
    let supplied_fp = body.host_key_fingerprint.trim();
    if supplied_fp.is_empty() || supplied_fp.len() > 200 {
        return Err(ApiError::field(
            trace,
            "host_key_fingerprint",
            "必须提供服务器的 SSH 主机密钥指纹",
        ));
    }
    let keys = scan_keys(&state, &body.host, body.port, trace).await?;
    let Some((pinned_line, fingerprint)) = keys
        .into_iter()
        .find(|(_, fp)| fp.eq_ignore_ascii_case(supplied_fp))
    else {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-SSH-HOSTKEY",
            "主机密钥指纹不匹配",
            "提供的指纹与远端主机当前指纹不一致，未保存站点",
        ));
    };
    if body.private_key.is_some() && body.generate_key {
        return Err(ApiError::field(
            trace,
            "private_key",
            "private_key 与 generate_key 不能同时使用",
        ));
    }
    let id = new_id();
    let base = "/etc/linas/replication";
    priv_exec(
        &state,
        "mkdir",
        &["-p".into(), base.into(), "-m".into(), "700".into()],
        None,
        trace,
    )
    .await?;
    let key_path = format!("{base}/site-{id}.key");
    let kh_path = format!("{base}/site-{id}.known_hosts");
    if let Some(pk) = body.private_key.as_deref() {
        if pk.len() > 16384 || !pk.contains("-----BEGIN ") || !pk.contains("PRIVATE KEY-----") {
            return Err(ApiError::field(
                trace,
                "private_key",
                "私钥必须是 ≤16 KiB 的 OpenSSH PEM 私钥",
            ));
        }
        priv_write_file(&state, &key_path, pk, 0o600, trace).await?;
    } else if body.generate_key {
        let out = priv_exec(
            &state,
            "ssh-keygen",
            &[
                "-t".into(),
                "ed25519".into(),
                "-N".into(),
                String::new(),
                "-C".into(),
                format!("linas-replication-{id}"),
                "-f".into(),
                key_path.clone(),
            ],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(ApiError::new(
                trace,
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-REPL-KEYGEN",
                "生成 SSH 密钥失败",
                out.stderr.chars().take(240).collect::<String>(),
            ));
        }
    } else {
        return Err(ApiError::field(
            trace,
            "generate_key",
            "请生成新密钥或导入私钥",
        ));
    }
    let pub_out = priv_exec(
        &state,
        "ssh-keygen",
        &["-y".into(), "-f".into(), key_path.clone()],
        None,
        trace,
    )
    .await?;
    if !pub_out.ok || !pub_out.stdout.trim().starts_with("ssh-") {
        return Err(ApiError::field(
            trace,
            "private_key",
            "无法读取私钥对应的公钥（可能受密码保护或格式无效）",
        ));
    }
    priv_write_file(&state, &kh_path, &format!("{pinned_line}\n"), 0o600, trace).await?;
    let now = iso_now();
    let res = sqlx::query("INSERT INTO replication_sites (id, name, kind, host, port, username, key_path, known_hosts_path, host_key_fingerprint, host_key_line, remote_root, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&kind).bind(&body.host).bind(body.port).bind(&body.username).bind(&key_path).bind(&kh_path).bind(&fingerprint).bind(&pinned_line).bind(&body.remote_root).bind(&now).bind(&now)
        .execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "站点名称已存在"));
        }
        tracing::error!(error=%e, "create replication site failed");
        return Err(internal(trace));
    }
    audit_action(&state, &headers, &ctx, "replication.site.create", "replication_site", Some(&id), json!({"name": body.name, "host": body.host, "port": body.port, "fingerprint": fingerprint})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "public_key": pub_out.stdout.trim(), "host_key_fingerprint": fingerprint, "host_key_line": pinned_line}),
        ),
    ))
}

pub async fn test_site(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let site = site_row(&state, &id, trace).await?;
    let out = priv_replication_ssh(
        &state,
        &site,
        &["zfs", "list", "-H", "-t", "filesystem", "-o", "name"],
        trace,
    )
    .await?;
    let now = iso_now();
    let (ok, err) = if out.ok && !out.stdout.trim().is_empty() {
        (true, None)
    } else if host_key_error(&out.stderr) {
        (
            false,
            Some("主机密钥校验失败：远端密钥与固定指纹不一致".to_string()),
        )
    } else {
        (
            false,
            Some(format!(
                "SSH/ZFS 测试失败: {}",
                out.stderr.chars().take(300).collect::<String>()
            )),
        )
    };
    sqlx::query("UPDATE replication_sites SET last_test_at = ?, last_error = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&err).bind(&now).bind(&id).execute(&state.pool).await.ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "replication.site.test",
        "replication_site",
        Some(&id),
        json!({"ok": ok}),
    )
    .await;
    if !ok {
        let code = if err.as_deref().unwrap_or("").contains("主机密钥") {
            "LINAS-SSH-HOSTKEY"
        } else {
            "LINAS-SSH-TEST"
        };
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            code,
            "远端站点测试失败",
            err.unwrap_or_default(),
        ));
    }
    let datasets: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| valid_dataset(l))
        .take(200)
        .map(str::to_string)
        .collect();
    Ok(Json(
        json!({"ok": true, "datasets": datasets, "latency_ms": 0, "tested_at": now}),
    ))
}

pub async fn delete_site(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let site = site_row(&state, &id, trace).await?;
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM replication_jobs WHERE site_id = ? AND running = 1",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(trace, "该站点有复制任务正在运行"));
    }
    let refs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM replication_jobs WHERE site_id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if refs > 0 {
        return Err(ApiError::conflict(
            trace,
            "站点仍被复制任务引用，请先删除相关任务",
        ));
    }
    let key_path = row_str(&site, "key_path");
    let kh = row_str(&site, "known_hosts_path");
    sqlx::query("DELETE FROM replication_sites WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if key_path.starts_with("/etc/linas/replication/") {
        let _ = priv_exec(&state, "rm", &["-f".into(), key_path], None, trace).await;
    }
    if kh.starts_with("/etc/linas/replication/") {
        let _ = priv_exec(&state, "rm", &["-f".into(), kh], None, trace).await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "replication.site.delete",
        "replication_site",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateJobReq {
    pub name: String,
    pub dataset_id: String,
    pub direction: Option<String>,
    pub site_id: String,
    pub remote_dataset: String,
    pub schedule: Option<String>,
    #[serde(default = "truth")]
    pub enabled: bool,
    #[serde(default)]
    pub bandwidth_limit_kbps: i64,
    #[serde(default = "truth")]
    pub encrypted_raw: bool,
    #[serde(default = "fourteen")]
    pub keep_source_snapshots: i64,
    #[serde(default = "truth")]
    pub auto_create_target: bool,
    /// 断点续传：zfs send -s 生成可恢复令牌，失败后下次发送可续传。
    #[serde(default)]
    pub resume: bool,
}
fn truth() -> bool {
    true
}
fn fourteen() -> i64 {
    14
}

async fn dataset_zfs(state: &AppState, dataset_id: &str, trace: &str) -> ApiResult<(String, bool)> {
    let row = sqlx::query("SELECT p.name || '/' || d.name AS zfs, d.encrypted FROM storage_datasets d JOIN storage_pools p ON p.name = d.pool_id WHERE d.id = ?")
        .bind(dataset_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "源数据集"))?;
    Ok((
        row_str(&row, "zfs"),
        row.try_get::<i64, _>("encrypted").unwrap_or(0) != 0,
    ))
}

fn job_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": row_str(r,"id"), "name": row_str(r,"name"), "dataset_id": row_str(r,"dataset_id"), "direction": row_str(r,"direction"),
        "site_id": row_str(r,"site_id"), "remote_dataset": row_str(r,"remote_dataset"), "schedule": row_str(r,"schedule"),
        "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "paused": r.try_get::<i64,_>("paused").unwrap_or(0) != 0,
        "running": r.try_get::<i64,_>("running").unwrap_or(0) != 0, "bandwidth_limit_kbps": r.try_get::<i64,_>("bandwidth_limit_kbps").unwrap_or(0),
        "encrypted_raw": r.try_get::<i64,_>("encrypted_raw").unwrap_or(1) != 0, "keep_source_snapshots": r.try_get::<i64,_>("keep_source_snapshots").unwrap_or(14),
        "auto_create_target": r.try_get::<i64,_>("auto_create_target").unwrap_or(1) != 0, "resume": r.try_get::<i64,_>("resume").unwrap_or(0) != 0, "last_success_at": row_opt_str(r,"last_success_at"),
        "last_run_at": row_opt_str(r,"last_run_at"), "last_status": row_opt_str(r,"last_status"), "last_error": row_opt_str(r,"last_error"),
        "last_bytes": r.try_get::<i64,_>("last_bytes").unwrap_or(0), "last_duration_ms": r.try_get::<i64,_>("last_duration_ms").unwrap_or(0),
        "created_at": row_str(r,"created_at"), "updated_at": row_str(r,"updated_at")
    })
}
const JOB_COLS: &str = "id, name, dataset_id, direction, site_id, remote_dataset, schedule, enabled, paused, running, bandwidth_limit_kbps, encrypted_raw, keep_source_snapshots, auto_create_target, resume, last_success_at, last_run_at, last_status, last_error, last_bytes, last_duration_ms, created_at, updated_at";

pub async fn list_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query(&format!(
        "SELECT {JOB_COLS} FROM replication_jobs ORDER BY created_at DESC"
    ))
    .fetch_all(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(job_json).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CreateJobReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    if !matches!(ctx.effective_role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以创建复制任务",
        ));
    }
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "任务名称不合法"));
    }
    let direction = body.direction.clone().unwrap_or_else(|| "push".into());
    if !matches!(direction.as_str(), "push" | "pull") {
        return Err(ApiError::field(
            trace,
            "direction",
            "direction 允许 push 或 pull",
        ));
    }
    if !valid_dataset(&body.remote_dataset) {
        return Err(ApiError::field(
            trace,
            "remote_dataset",
            "远端 Dataset 名称不合法",
        ));
    }
    let schedule = body.schedule.clone().unwrap_or_else(|| "manual".into());
    period_seconds(&schedule, trace)?;
    if body.bandwidth_limit_kbps != 0 && !(64..=1_000_000).contains(&body.bandwidth_limit_kbps) {
        return Err(ApiError::field(
            trace,
            "bandwidth_limit_kbps",
            "带宽上限必须为 0 或 64–1000000 KiB/s",
        ));
    }
    if !(1..=365).contains(&body.keep_source_snapshots) {
        return Err(ApiError::field(
            trace,
            "keep_source_snapshots",
            "源端快照保留数量允许 1–365",
        ));
    }
    let _ = site_row(&state, &body.site_id, trace).await?;
    let (zfs, encrypted) = dataset_zfs(&state, &body.dataset_id, trace).await?;
    if encrypted && !body.encrypted_raw {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPL-ENCRYPTED",
            "加密数据集只能原始加密发送",
            "源数据集已加密，必须设置 encrypted_raw=true",
        ));
    }
    if direction == "push" && body.remote_dataset == zfs {
        return Err(ApiError::field(
            trace,
            "remote_dataset",
            "远端 Dataset 不能与源 Dataset 相同",
        ));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO replication_jobs (id, name, dataset_id, direction, site_id, remote_dataset, schedule, enabled, bandwidth_limit_kbps, encrypted_raw, keep_source_snapshots, auto_create_target, resume, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.dataset_id).bind(&direction).bind(&body.site_id).bind(&body.remote_dataset).bind(&schedule).bind(if body.enabled {1} else {0})
        .bind(body.bandwidth_limit_kbps).bind(if body.encrypted_raw {1} else {0}).bind(body.keep_source_snapshots).bind(if body.auto_create_target {1} else {0}).bind(if body.resume {1} else {0}).bind(&now).bind(&now)
        .execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "复制任务名称已存在"));
        }
        return Err(internal(trace));
    }
    audit_action(&state, &headers, &ctx, "replication.job.create", "replication_job", Some(&id), json!({"name": body.name, "direction": direction, "site_id": body.site_id, "remote_dataset": body.remote_dataset})).await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name})),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchJobReq {
    pub schedule: Option<String>,
    pub enabled: Option<bool>,
    pub paused: Option<bool>,
    pub bandwidth_limit_kbps: Option<i64>,
    pub keep_source_snapshots: Option<i64>,
    pub auto_create_target: Option<bool>,
}

pub async fn update_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PatchJobReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let row = sqlx::query(&format!(
        "SELECT {JOB_COLS} FROM replication_jobs WHERE id = ?"
    ))
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "复制任务"))?;
    let schedule = body.schedule.unwrap_or_else(|| row_str(&row, "schedule"));
    period_seconds(&schedule, trace)?;
    let bw = body
        .bandwidth_limit_kbps
        .unwrap_or_else(|| row.try_get("bandwidth_limit_kbps").unwrap_or(0));
    if bw != 0 && !(64..=1_000_000).contains(&bw) {
        return Err(ApiError::field(
            trace,
            "bandwidth_limit_kbps",
            "带宽上限必须为 0 或 64–1000000 KiB/s",
        ));
    }
    let keep = body
        .keep_source_snapshots
        .unwrap_or_else(|| row.try_get("keep_source_snapshots").unwrap_or(14));
    if !(1..=365).contains(&keep) {
        return Err(ApiError::field(
            trace,
            "keep_source_snapshots",
            "源端快照保留数量允许 1–365",
        ));
    }
    sqlx::query("UPDATE replication_jobs SET schedule = ?, enabled = ?, paused = ?, bandwidth_limit_kbps = ?, keep_source_snapshots = ?, auto_create_target = ?, updated_at = ? WHERE id = ?")
        .bind(&schedule).bind(if body.enabled.unwrap_or_else(|| row.try_get::<i64,_>("enabled").unwrap_or(1) != 0) {1} else {0}).bind(if body.paused.unwrap_or_else(|| row.try_get::<i64,_>("paused").unwrap_or(0) != 0) {1} else {0})
        .bind(bw).bind(keep).bind(if body.auto_create_target.unwrap_or_else(|| row.try_get::<i64,_>("auto_create_target").unwrap_or(1) != 0) {1} else {0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "replication.job.update",
        "replication_job",
        Some(&id),
        json!({"schedule": schedule, "paused": body.paused, "bandwidth_limit_kbps": bw}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    let row = sqlx::query(&format!(
        "SELECT {JOB_COLS} FROM replication_jobs WHERE id = ?"
    ))
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "复制任务"))?;
    if row.try_get::<i64, _>("running").unwrap_or(0) != 0 {
        return Err(ApiError::conflict(
            trace,
            "复制任务正在运行，请等待本次传输结束后删除",
        ));
    }
    sqlx::query("DELETE FROM replication_runs WHERE job_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    sqlx::query("DELETE FROM replication_jobs WHERE id = ? AND running = 0")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "replication.job.delete",
        "replication_job",
        Some(&id),
        json!({"name": row_str(&row, "name")}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn list_runs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, job_id, status, snapshot, base_snapshot, bytes_sent, duration_ms, error, started_at, ended_at FROM replication_runs WHERE job_id = ? ORDER BY started_at DESC LIMIT 50").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "job_id": row_str(r,"job_id"), "status": row_str(r,"status"), "snapshot": row_opt_str(r,"snapshot"), "base_snapshot": row_opt_str(r,"base_snapshot"), "bytes_sent": r.try_get::<i64,_>("bytes_sent").unwrap_or(0), "duration_ms": r.try_get::<i64,_>("duration_ms").unwrap_or(0), "error": row_opt_str(r,"error"), "started_at": row_str(r,"started_at"), "ended_at": row_opt_str(r,"ended_at")})).collect();
    Ok(Json(json!({"items": items})))
}

async fn ssh_capture(
    state: &AppState,
    site: &sqlx::sqlite::SqliteRow,
    remote_args: &[&str],
    trace: &str,
) -> ApiResult<crate::nas_common::CmdOutput> {
    priv_replication_ssh(state, site, remote_args, trace).await
}

async fn list_snaps(
    state: &AppState,
    zfs: &str,
    site: Option<&sqlx::sqlite::SqliteRow>,
    trace: &str,
) -> ApiResult<Vec<String>> {
    let out = match site {
        None => {
            priv_exec(
                state,
                "zfs",
                &[
                    "list".into(),
                    "-H".into(),
                    "-t".into(),
                    "snapshot".into(),
                    "-o".into(),
                    "name".into(),
                    zfs.to_string(),
                ],
                None,
                trace,
            )
            .await?
        }
        Some(s) => {
            ssh_capture(
                state,
                s,
                &["zfs", "list", "-H", "-t", "snapshot", "-o", "name", zfs],
                trace,
            )
            .await?
        }
    };
    if !out.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-REPL-ZFS",
            "读取远端快照失败",
            out.stderr.chars().take(300).collect::<String>(),
        ));
    }
    Ok(out
        .stdout
        .lines()
        .map(str::trim)
        .filter_map(|l| l.split_once('@').map(|(_, n)| n.to_string()))
        .collect())
}

struct RunResult {
    snapshot: String,
    base: Option<String>,
    bytes: i64,
    duration_ms: i64,
}

async fn execute_job(state: &AppState, job_id: &str, trace: &str) -> ApiResult<RunResult> {
    let job = sqlx::query(&format!(
        "SELECT {JOB_COLS} FROM replication_jobs WHERE id = ?"
    ))
    .bind(job_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "复制任务"))?;
    if job.try_get::<i64, _>("paused").unwrap_or(0) != 0 {
        return Err(ApiError::conflict(trace, "复制任务已暂停"));
    }
    let claimed = sqlx::query(
        "UPDATE replication_jobs SET running = 1, updated_at = ? WHERE id = ? AND running = 0",
    )
    .bind(iso_now())
    .bind(job_id)
    .execute(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    if claimed.rows_affected() != 1 {
        return Err(ApiError::conflict(trace, "该复制任务已有运行中的实例"));
    }

    let result = execute_job_inner(state, &job, trace).await;
    let now = iso_now();
    match &result {
        Ok(r) => {
            let _ = sqlx::query("UPDATE replication_jobs SET running = 0, last_success_at = ?, last_run_at = ?, last_status = 'succeeded', last_error = NULL, last_bytes = ?, last_duration_ms = ?, updated_at = ? WHERE id = ?")
                .bind(&now).bind(&now).bind(r.bytes).bind(r.duration_ms).bind(&now).bind(job_id).execute(&state.pool).await;
        }
        Err(e) => {
            let hostkey = e.code == "LINAS-SSH-HOSTKEY";
            let _ = sqlx::query("UPDATE replication_jobs SET running = 0, paused = CASE WHEN ? THEN 1 ELSE paused END, last_run_at = ?, last_status = 'failed', last_error = ?, updated_at = ? WHERE id = ?")
                .bind(if hostkey { 1 } else { 0 }).bind(&now).bind(&e.detail).bind(&now).bind(job_id).execute(&state.pool).await;
        }
    }
    result
}

async fn execute_job_inner(
    state: &AppState,
    job: &sqlx::sqlite::SqliteRow,
    trace: &str,
) -> ApiResult<RunResult> {
    let started = std::time::Instant::now();
    let started_at = iso_now();
    let job_id = row_str(job, "id");
    let dataset_id = row_str(job, "dataset_id");
    let direction = row_str(job, "direction");
    let site_id = row_str(job, "site_id");
    let remote_dataset = row_str(job, "remote_dataset");
    let (source_zfs, encrypted) = dataset_zfs(state, &dataset_id, trace).await?;
    let site = site_row(state, &site_id, trace).await?;
    let auto_create = job.try_get::<i64, _>("auto_create_target").unwrap_or(1) != 0;
    let encrypted_raw = job.try_get::<i64, _>("encrypted_raw").unwrap_or(1) != 0;
    let job_resume = job.try_get::<i64, _>("resume").unwrap_or(0) != 0;
    let bw = job.try_get::<i64, _>("bandwidth_limit_kbps").unwrap_or(0);
    let run_id = new_id();
    let _ = sqlx::query("INSERT INTO replication_runs (id, job_id, status, started_at, created_at, updated_at) VALUES (?, ?, 'running', ?, ?, ?)").bind(&run_id).bind(&job_id).bind(&started_at).bind(&started_at).bind(&started_at).execute(&state.pool).await;

    let res: ApiResult<(String, Option<String>, i64)> = async {
        if direction == "push" {
            // ensure target exists
            let check = ssh_capture(
                state,
                &site,
                &["zfs", "list", "-H", "-o", "name", &remote_dataset],
                trace,
            )
            .await?;
            if !check.ok {
                if auto_create {
                    let create = ssh_capture(
                        state,
                        &site,
                        &["zfs", "create", "-p", &remote_dataset],
                        trace,
                    )
                    .await?;
                    if !create.ok {
                        return Err(ApiError::new(
                            trace,
                            StatusCode::BAD_GATEWAY,
                            if host_key_error(&create.stderr) {
                                "LINAS-SSH-HOSTKEY"
                            } else {
                                "LINAS-REPL-TARGET"
                            },
                            "创建远端 Dataset 失败",
                            create.stderr.chars().take(300).collect::<String>(),
                        ));
                    }
                } else {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::BAD_GATEWAY,
                        "LINAS-REPL-TARGET",
                        "远端 Dataset 不存在",
                        format!("请先在远端创建 {remote_dataset}"),
                    ));
                }
            }
            let snap_name = format!("linas-repl-{}", chrono::Utc::now().format("%Y%m%d%H%M%S"));
            let src_full = format!("{source_zfs}@{snap_name}");
            let mk = priv_exec(
                state,
                "zfs",
                &["snapshot".into(), src_full.clone()],
                None,
                trace,
            )
            .await?;
            if !mk.ok {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-REPL-SNAPSHOT",
                    "创建源快照失败",
                    mk.stderr.chars().take(300).collect::<String>(),
                ));
            }
            let local_snaps = list_snaps(state, &source_zfs, None, trace).await?;
            let remote_snaps = list_snaps(state, &remote_dataset, Some(&site), trace).await?;
            let base = local_snaps
                .iter()
                .rev()
                .find(|s| *s != &snap_name && remote_snaps.contains(s))
                .cloned();
            if base.is_none() {
                let used = priv_exec(
                    state,
                    "zfs",
                    &[
                        "list".into(),
                        "-Hp".into(),
                        "-o".into(),
                        "used".into(),
                        source_zfs.clone(),
                    ],
                    None,
                    trace,
                )
                .await?;
                let used_bytes: i64 = used.stdout.trim().parse().unwrap_or(0);
                let avail = ssh_capture(
                    state,
                    &site,
                    &["zfs", "list", "-Hp", "-o", "avail", &remote_dataset],
                    trace,
                )
                .await?;
                let avail_bytes: i64 = avail.stdout.trim().parse().unwrap_or(0);
                if avail_bytes == 0
                    || (used_bytes > 0 && avail_bytes < (used_bytes as f64 * 0.9) as i64)
                {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::CONFLICT,
                        "LINAS-QUOTA-001",
                        "远端空间不足",
                        format!(
                            "首次完整发送需要约 {} 字节，远端可用 {} 字节",
                            used_bytes, avail_bytes
                        ),
                    ));
                }
            }
            let mut send_args = vec!["send".to_string()];
            if encrypted && encrypted_raw {
                send_args.push("-w".into());
            }
            send_args.push("-p".into());
            if job_resume {
                send_args.push("-s".into());
            }
            if let Some(b) = &base {
                send_args.push("-i".into());
                send_args.push(format!("{source_zfs}@{b}"));
            }
            send_args.push(src_full.clone());
            let out = priv_replication_transfer(
                &state,
                "push",
                &site,
                send_args,
                &remote_dataset,
                bw,
                job_resume,
                trace,
            )
            .await?;
            if !out.ok {
                if host_key_error(&out.stderr) {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::BAD_GATEWAY,
                        "LINAS-SSH-HOSTKEY",
                        "远端主机密钥变化，复制已暂停",
                        "SSH 主机密钥与固定指纹不一致，已拒绝连接",
                    ));
                }
                return Err(ApiError::new(
                    trace,
                    StatusCode::BAD_GATEWAY,
                    "LINAS-REPL-SEND",
                    "ZFS 推送失败",
                    out.stderr.chars().take(500).collect::<String>(),
                ));
            }
            let size = priv_exec(
                state,
                "zfs",
                &[
                    "list".into(),
                    "-Hp".into(),
                    "-o".into(),
                    "used".into(),
                    src_full.clone(),
                ],
                None,
                trace,
            )
            .await
            .ok()
            .and_then(|o| o.stdout.trim().parse::<i64>().ok())
            .unwrap_or(0);
            Ok((snap_name, base, size))
        } else {
            // pull: newest remote snapshot -> local dataset
            let existing = priv_exec(
                state,
                "zfs",
                &[
                    "list".into(),
                    "-H".into(),
                    "-o".into(),
                    "name".into(),
                    source_zfs.clone(),
                ],
                None,
                trace,
            )
            .await?;
            if !existing.ok {
                if auto_create {
                    let c = priv_exec(
                        state,
                        "zfs",
                        &["create".into(), "-p".into(), source_zfs.clone()],
                        None,
                        trace,
                    )
                    .await?;
                    if !c.ok {
                        return Err(ApiError::new(
                            trace,
                            StatusCode::CONFLICT,
                            "LINAS-REPL-TARGET",
                            "创建本地 Dataset 失败",
                            c.stderr.chars().take(300).collect::<String>(),
                        ));
                    }
                } else {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::CONFLICT,
                        "LINAS-REPL-TARGET",
                        "本地目标 Dataset 不存在",
                        "请启用自动创建或手动创建目标 Dataset",
                    ));
                }
            }
            let remote_snaps = list_snaps(state, &remote_dataset, Some(&site), trace).await?;
            let Some(latest) = remote_snaps.last().cloned() else {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-REPL-NOSNAP",
                    "远端没有可发送的快照",
                    "请先在远端创建快照",
                ));
            };
            let local_snaps = list_snaps(state, &source_zfs, None, trace)
                .await
                .unwrap_or_default();
            let base = remote_snaps
                .iter()
                .rev()
                .find(|s| *s != &latest && local_snaps.contains(s))
                .cloned();
            if base.is_none() {
                let used = ssh_capture(
                    state,
                    &site,
                    &["zfs", "list", "-Hp", "-o", "used", &remote_dataset],
                    trace,
                )
                .await?;
                let used_bytes: i64 = used.stdout.trim().parse().unwrap_or(0);
                let avail = priv_exec(
                    state,
                    "zfs",
                    &[
                        "list".into(),
                        "-Hp".into(),
                        "-o".into(),
                        "avail".into(),
                        source_zfs.clone(),
                    ],
                    None,
                    trace,
                )
                .await?;
                let avail_bytes: i64 = avail.stdout.trim().parse().unwrap_or(0);
                if avail_bytes == 0
                    || (used_bytes > 0 && avail_bytes < (used_bytes as f64 * 0.9) as i64)
                {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::CONFLICT,
                        "LINAS-QUOTA-001",
                        "本地空间不足",
                        format!(
                            "拉取需要约 {} 字节，本地可用 {} 字节",
                            used_bytes, avail_bytes
                        ),
                    ));
                }
            }
            let mut send_args = vec!["send".to_string(), "-p".into()];
            if job_resume {
                send_args.push("-s".into());
            }
            if let Some(b) = &base {
                send_args.push("-i".into());
                send_args.push(format!("{remote_dataset}@{b}"));
            }
            send_args.push(format!("{remote_dataset}@{latest}"));
            let out = priv_replication_transfer(
                &state,
                "pull",
                &site,
                send_args,
                &source_zfs,
                bw,
                job_resume,
                trace,
            )
            .await?;
            if !out.ok {
                if host_key_error(&out.stderr) {
                    return Err(ApiError::new(
                        trace,
                        StatusCode::BAD_GATEWAY,
                        "LINAS-SSH-HOSTKEY",
                        "远端主机密钥变化，复制已暂停",
                        "SSH 主机密钥与固定指纹不一致，已拒绝连接",
                    ));
                }
                return Err(ApiError::new(
                    trace,
                    StatusCode::BAD_GATEWAY,
                    "LINAS-REPL-SEND",
                    "ZFS 拉取失败",
                    out.stderr.chars().take(500).collect::<String>(),
                ));
            }
            let size = priv_exec(
                state,
                "zfs",
                &[
                    "list".into(),
                    "-Hp".into(),
                    "-o".into(),
                    "used".into(),
                    format!("{source_zfs}@{latest}"),
                ],
                None,
                trace,
            )
            .await
            .ok()
            .and_then(|o| o.stdout.trim().parse::<i64>().ok())
            .unwrap_or(0);
            Ok((latest, base, size))
        }
    }
    .await;
    let duration_ms = started.elapsed().as_millis() as i64;
    let now = iso_now();
    match res {
        Ok((snapshot, base, bytes)) => {
            let _ = sqlx::query("UPDATE replication_runs SET status = 'succeeded', snapshot = ?, base_snapshot = ?, bytes_sent = ?, duration_ms = ?, ended_at = ?, updated_at = ? WHERE id = ?").bind(&snapshot).bind(&base).bind(bytes).bind(duration_ms).bind(&now).bind(&now).bind(&run_id).execute(&state.pool).await;
            Ok(RunResult {
                snapshot,
                base,
                bytes,
                duration_ms,
            })
        }
        Err(e) => {
            let _ = sqlx::query("UPDATE replication_runs SET status = 'failed', error = ?, duration_ms = ?, ended_at = ?, updated_at = ? WHERE id = ?").bind(&e.detail).bind(duration_ms).bind(&now).bind(&now).bind(&run_id).execute(&state.pool).await;
            // Best-effort cleanup of source snapshot we just created if push failed and no transfer committed.
            Err(e)
        }
    }
}

pub async fn run_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.operate")?;
    sqlx::query_scalar::<_, String>("SELECT id FROM replication_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "复制任务"))?;
    let result = execute_job(&state, &id, trace).await?;
    audit_action(&state, &headers, &ctx, "replication.job.run", "replication_job", Some(&id), json!({"snapshot": result.snapshot, "base": result.base, "bytes": result.bytes, "duration_ms": result.duration_ms})).await;
    Ok(Json(
        json!({"job_id": id, "status": "succeeded", "snapshot": result.snapshot, "base_snapshot": result.base, "bytes_sent": result.bytes, "duration_ms": result.duration_ms}),
    ))
}

pub async fn replication_tick(state: &AppState) {
    let rows = sqlx::query(&format!(
        "SELECT {JOB_COLS} FROM replication_jobs WHERE enabled = 1 AND paused = 0 AND running = 0"
    ))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let now = chrono::Utc::now().timestamp();
    for row in rows {
        let schedule = row_str(&row, "schedule");
        let Ok(Some(period)) = period_seconds(&schedule, "replication-tick") else {
            continue;
        };
        let last = row_opt_str(&row, "last_run_at")
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.timestamp())
            .unwrap_or(0);
        if now - last < period {
            continue;
        }
        let id = row_str(&row, "id");
        if let Err(e) = execute_job(state, &id, "replication-tick").await {
            tracing::warn!(job = %id, code = %e.code, "scheduled replication failed");
        }
    }
}
