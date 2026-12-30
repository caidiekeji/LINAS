use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    process::Stdio,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson,
        audit_action,
        iso_now,
        new_id,
        priv_exec,
        priv_virsh_exec,
        require_cap,
        row_opt_str,
        row_str,
        valid_name,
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

fn mask_config(kind: &str, config: &Value) -> Value {
    let mut out = config.clone();
    if let Some(obj) = out.as_object_mut() {
        for key in obj.keys().cloned().collect::<Vec<_>>() {
            let lower = key.to_ascii_lowercase();
            if lower.contains("secret") || lower.contains("password") || lower.contains("token") {
                obj.insert(key, json!("***"));
            }
        }
    }
    let _ = kind;
    out
}

async fn restic_exec(
    env: &[(String, String)],
    args: &[String],
    stdin: Option<&str>,
    timeout_secs: u64,
) -> Result<(bool, String, String), String> {
    let mut cmd = tokio::process::Command::new("restic");
    cmd.args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/system-data")
        .env("RESTIC_CACHE_DIR", "/system-data/backups/.cache/restic")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("无法启动 restic: {e}"))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes())
            .await
            .map_err(|e| format!("写入 restic 标准输入失败: {e}"))?;
    }
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| "restic 执行超时".to_string())?
        .map_err(|e| format!("等待 restic 失败: {e}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

async fn rclone_obscure(password: &str) -> Result<String, String> {
    let out = tokio::process::Command::new("rclone")
        .arg("obscure")
        .arg(password)
        .output()
        .await
        .map_err(|e| format!("无法执行 rclone obscure: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rclone obscure 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

struct TargetRuntime {
    repository: String,
    env: Vec<(String, String)>,
    password: String,
    local_dir: Option<PathBuf>,
}

fn allowed_local_path(path: &str) -> Result<PathBuf, &'static str> {
    if !path.starts_with('/') || path.contains("..") || path.contains('\0') {
        return Err("本地备份路径必须是绝对路径且不能包含 ..");
    }
    if !(path.starts_with("/system-data/")
        || path.starts_with("/mnt/")
        || path.starts_with("/media/"))
    {
        return Err("本地备份路径必须位于 /system-data/、/mnt/ 或 /media/ 下");
    }
    Ok(PathBuf::from(path))
}

async fn build_runtime(
    state: &AppState,
    target_row: &sqlx::sqlite::SqliteRow,
    trace: &str,
) -> ApiResult<TargetRuntime> {
    let kind = row_str(target_row, "kind");
    let config: Value =
        serde_json::from_str(&row_str(target_row, "config_json")).unwrap_or_else(|_| json!({}));
    let enc = row_str(target_row, "password_enc");
    let password = state
        .master_key
        .open(&enc)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| ApiError::internal(trace))?;
    build_runtime_from_parts(&kind, &config, &password, trace).await
}

async fn build_runtime_from_parts(
    kind: &str,
    config: &Value,
    password: &str,
    trace: &str,
) -> ApiResult<TargetRuntime> {
    let mut env = vec![("RESTIC_PASSWORD".to_string(), password.to_string())];
    match kind {
        "local" | "usb" => {
            let path = config["path"].as_str().unwrap_or("");
            let dir = allowed_local_path(path).map_err(|e| ApiError::internal(trace))?;
            Ok(TargetRuntime {
                repository: dir.to_string_lossy().to_string(),
                env,
                password: password.to_string(),
                local_dir: Some(dir),
            })
        }
        "s3" => {
            let endpoint = config["endpoint"]
                .as_str()
                .ok_or_else(|| ApiError::internal(trace))?;
            let bucket = config["bucket"]
                .as_str()
                .ok_or_else(|| ApiError::internal(trace))?;
            let prefix = config["path"].as_str().unwrap_or("");
            let repo = if prefix.is_empty() {
                format!("s3:{endpoint}/{bucket}")
            } else {
                format!("s3:{endpoint}/{bucket}/{prefix}")
            };
            env.push((
                "AWS_ACCESS_KEY_ID".into(),
                config["access_key_id"].as_str().unwrap_or("").to_string(),
            ));
            env.push((
                "AWS_SECRET_ACCESS_KEY".into(),
                config["secret_access_key"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            ));
            if let Some(region) = config["region"].as_str() {
                env.push(("AWS_DEFAULT_REGION".into(), region.to_string()));
            }
            Ok(TargetRuntime {
                repository: repo,
                env,
                password: password.to_string(),
                local_dir: None,
            })
        }
        "sftp" => {
            let host = config["host"].as_str().unwrap_or("");
            let user = config["user"].as_str().unwrap_or("");
            let path = config["path"].as_str().unwrap_or("");
            if host.is_empty() || user.is_empty() || path.is_empty() {
                return Err(ApiError::internal(trace));
            }
            let sftp_cmd = if let Some(key) =
                config["ssh_key_path"].as_str().filter(|s| !s.is_empty())
            {
                format!(
                    "ssh -i {} -o BatchMode=yes -o StrictHostKeyChecking=accept-new -s",
                    key
                )
            } else if let Some(pw) = config["password"].as_str().filter(|s| !s.is_empty()) {
                env.push(("SSHPASS".into(), pw.to_string()));
                "sshpass -e ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=accept-new -s".to_string()
            } else {
                "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -s".to_string()
            };
            env.push((
                "RESTIC_REPOSITORY".into(),
                format!("sftp:{user}@{host}:{path}"),
            ));
            env.push(("LINAS_SFTP_COMMAND".into(), sftp_cmd));
            Ok(TargetRuntime {
                repository: format!("sftp:{user}@{host}:{path}"),
                env,
                password: password.to_string(),
                local_dir: None,
            })
        }
        "webdav" => {
            let url = config["url"].as_str().unwrap_or("");
            let user = config["user"].as_str().unwrap_or("");
            let pass = config["password"].as_str().unwrap_or("");
            let path = config["path"].as_str().unwrap_or("");
            if url.is_empty() || user.is_empty() || pass.is_empty() {
                return Err(ApiError::internal(trace));
            }
            let obscured = rclone_obscure(pass).await.map_err(|e| {
                tracing::error!(error = %e, "obscure webdav password failed");
                ApiError::internal(trace)
            })?;
            env.push(("RCLONE_CONFIG_LINAS_TYPE".into(), "webdav".into()));
            env.push(("RCLONE_CONFIG_LINAS_URL".into(), url.to_string()));
            env.push(("RCLONE_CONFIG_LINAS_VENDOR".into(), "other".into()));
            env.push(("RCLONE_CONFIG_LINAS_USER".into(), user.to_string()));
            env.push(("RCLONE_CONFIG_LINAS_PASS".into(), obscured));
            Ok(TargetRuntime {
                repository: format!("rclone:linas:/{}", path.trim_matches('/')),
                env,
                password: password.to_string(),
                local_dir: None,
            })
        }
        _ => Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-KIND",
            "不支持的备份目标",
            "kind 允许 local、usb、s3、sftp、webdav",
        )),
    }
}

pub async fn list_targets(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, kind, config_json, offsite, immutable, offline, last_test_at, last_test_status, last_test_message, created_at, updated_at FROM backup_targets ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| { let kind = row_str(&r, "kind"); let config: Value = serde_json::from_str(&row_str(&r, "config_json")).unwrap_or(json!({})); json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "kind": kind, "config": mask_config(&kind, &config), "offsite": r.try_get::<i64, _>("offsite").unwrap_or(0) != 0, "immutable": r.try_get::<i64, _>("immutable").unwrap_or(0) != 0, "offline": r.try_get::<i64, _>("offline").unwrap_or(0) != 0, "last_test_at": row_opt_str(&r, "last_test_at"), "last_test_status": row_opt_str(&r, "last_test_status"), "last_test_message": row_str(&r, "last_test_message"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")}) }).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetReq {
    pub name: String,
    pub kind: String,
    pub config: Value,
    pub password: String,
    #[serde(default)]
    pub offsite: bool,
    #[serde(default)]
    pub immutable: bool,
    #[serde(default)]
    pub offline: bool,
}

fn validate_target_body(body: &TargetReq, trace: &str) -> ApiResult<()> {
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "备份目标名称不合法"));
    }
    if body.password.len() < 8 || body.password.len() > 256 {
        return Err(ApiError::field(
            trace,
            "password",
            "仓库密码长度必须为 8–256",
        ));
    }
    if !body.config.is_object() {
        return Err(ApiError::field(trace, "config", "config 必须是对象"));
    }
    match body.kind.as_str() {
        "local" | "usb" => {
            let p = body.config["path"].as_str().unwrap_or("");
            allowed_local_path(p).map_err(|e| ApiError::field(trace, "config", e))?;
        }
        "s3" => {
            for key in ["endpoint", "bucket", "access_key_id", "secret_access_key"] {
                if body.config[key].as_str().is_none_or(str::is_empty) {
                    return Err(ApiError::field(
                        trace,
                        "config",
                        format!("S3 目标缺少 {key}"),
                    ));
                }
            }
        }
        "sftp" => {
            for key in ["host", "user", "path"] {
                if body.config[key].as_str().is_none_or(str::is_empty) {
                    return Err(ApiError::field(
                        trace,
                        "config",
                        format!("SFTP 目标缺少 {key}"),
                    ));
                }
            }
            if body.config["ssh_key_path"]
                .as_str()
                .is_none_or(str::is_empty)
                && body.config["password"].as_str().is_none_or(str::is_empty)
            {
                return Err(ApiError::field(
                    trace,
                    "config",
                    "SFTP 目标需要 ssh_key_path 或 password",
                ));
            }
        }
        "webdav" => {
            for key in ["url", "user", "password"] {
                if body.config[key].as_str().is_none_or(str::is_empty) {
                    return Err(ApiError::field(
                        trace,
                        "config",
                        format!("WebDAV 目标缺少 {key}"),
                    ));
                }
            }
            if !body.config["url"]
                .as_str()
                .unwrap_or("")
                .starts_with("http")
            {
                return Err(ApiError::field(
                    trace,
                    "config",
                    "WebDAV URL 必须以 http:// 或 https:// 开头",
                ));
            }
        }
        _ => {
            return Err(ApiError::field(
                trace,
                "kind",
                "kind 允许 local、usb、s3、sftp、webdav",
            ));
        }
    }
    Ok(())
}

async fn set_local_immutable(
    state: &AppState,
    dir: &std::path::Path,
    lock: bool,
    trace: &str,
) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let flag = if lock { "+i" } else { "-i" };
    let out = priv_exec(
        state,
        "chattr",
        &["-R".into(), flag.into(), dir.to_string_lossy().to_string()],
        None,
        trace,
    )
    .await
    .map_err(|e| format!("chattr 调用失败: {}", e.detail))?;
    if !out.ok {
        return Err(format!("chattr 失败: {}", out.stderr.trim()));
    }
    Ok(())
}

async fn verify_s3_object_lock_config(
    config: &Value,
    _trace: &str,
) -> Result<(), String> {
    let endpoint = config["endpoint"].as_str().unwrap_or("");
    let bucket = config["bucket"].as_str().unwrap_or("");
    if endpoint.is_empty() || bucket.is_empty() {
        return Err("S3 目标缺少 endpoint 或 bucket".into());
    }
    // 在 D-Bus 领域执行面没有通用 curl；S3 对象锁通过 rclone 控制面探测（与 restic s3: 环境变量同源），未启用即 fail-closed。
    let endpoint = endpoint.trim_end_matches('/');
    let access = config["access_key_id"].as_str().unwrap_or("");
    let secret = config["secret_access_key"].as_str().unwrap_or("");
    let region = config["region"].as_str().unwrap_or("us-east-1");
    if access.is_empty() || secret.is_empty() {
        return Err("S3 目标缺少访问密钥".into());
    }
    let remote = format!("linas:{bucket}");
    let mut cmd = tokio::process::Command::new("rclone");
    cmd.args([
        "backend",
        "features",
        &remote,
        "--config",
        "/dev/null",
    ])
    .env_clear()
    .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    .env("RCLONE_CONFIG_LINAS_TYPE", "s3")
    .env("RCLONE_CONFIG_LINAS_PROVIDER", "Other")
    .env("RCLONE_CONFIG_LINAS_ENDPOINT", endpoint)
    .env("RCLONE_CONFIG_LINAS_ACCESS_KEY_ID", access)
    .env("RCLONE_CONFIG_LINAS_SECRET_ACCESS_KEY", secret)
    .env("RCLONE_CONFIG_LINAS_REGION", region)
    .env("RCLONE_CONFIG_LINAS_FORCE_PATH_STYLE", "true")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(20), cmd.output())
        .await
        .map_err(|_| "S3 对象锁能力探测超时".to_string())?
        .map_err(|e| format!("无法执行 rclone: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "S3 对象锁能力探测失败: {}",
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    let raw: Value = serde_json::from_slice(&out.stdout)
        .map_err(|_| "rclone backend features 输出不是合法 JSON".to_string())?;
    let has_lock = raw.to_string().to_ascii_lowercase().contains("object-lock")
        || raw.to_string().to_ascii_lowercase().contains("objectlock");
    if !has_lock {
        return Err("S3 桶未启用 Object Lock 或不支持对象锁，拒绝不可变标记".into());
    }
    Ok(())
}

async fn verify_s3_object_lock(
    state: &AppState,
    target: &sqlx::sqlite::SqliteRow,
    trace: &str,
) -> Result<(), String> {
    let config: Value =
        serde_json::from_str(&row_str(target, "config_json")).unwrap_or_else(|_| json!({}));
    verify_s3_object_lock_config(&config, trace).await
}

fn is_auth_failure(msg: &str) -> bool {
    let l = msg.to_ascii_lowercase();
    l.contains("permission denied")
        || l.contains("authentication failed")
        || l.contains("auth failed")
        || l.contains("unauthorized")
        || l.contains("invalid credentials")
        || l.contains("401")
        || l.contains("403")
        || l.contains("access denied")
}

async fn probe_target_parts(
    kind: &str,
    config: &Value,
    password: &str,
    trace: &str,
) -> Result<String, String> {
    let started = std::time::Instant::now();
    let mut rt = build_runtime_from_parts(kind, config, password, trace)
        .await
        .map_err(|e| e.detail)?;
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let prefix = global_repo_args(&rt);
    if let Some(dir) = &rt.local_dir {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建仓库目录失败：{e}"))?;
        let probe = dir.join(format!(".linas-probe-{}", Uuid::now_v7()));
        std::fs::write(&probe, b"linas-backup-probe")
            .map_err(|e| format!("仓库目录不可写：{e}"))?;
        let _ = std::fs::remove_file(&probe);
    }
    let mut args = prefix.clone();
    args.push("snapshots".into());
    args.push("--json".into());
    let (ok, _out, err) =
        restic_exec(&rt.env, &args, Some(&format!("{}\n", rt.password)), 30).await?;
    if ok {
        return Ok(format!(
            "仓库可用 · 延迟 {} ms",
            started.elapsed().as_millis()
        ));
    }
    Err(format!(
        "读取仓库失败：{}",
        err.trim().chars().take(300).collect::<String>()
    ))
}

pub async fn create_target(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<TargetReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    validate_target_body(&body, trace)?;
    if body.immutable && body.kind == "s3" {
        verify_s3_object_lock_config(&body.config, trace)
            .await
            .map_err(|e| ApiError::field(trace, "immutable", e))?;
    }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM backup_targets WHERE name = ?")
        .bind(&body.name)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    if exists.is_some() {
        return Err(ApiError::conflict(trace, "备份目标名称已存在"));
    }
    let password_enc = state
        .master_key
        .seal(body.password.as_bytes())
        .map_err(|_| internal(trace))?;
    if matches!(body.kind.as_str(), "local" | "usb") {
        if let Some(path) = body.config["path"].as_str() {
            let _ = std::fs::create_dir_all(path);
        }
    }
    if body.immutable && !matches!(body.kind.as_str(), "local" | "usb" | "s3") {
        return Err(ApiError::field(
            trace,
            "immutable",
            "只有本地/USB 或配置了对象锁的 S3 目标支持不可变副本",
        ));
    }
    if body.offline && !matches!(body.kind.as_str(), "local" | "usb") {
        return Err(ApiError::field(
            trace,
            "offline",
            "离线副本仅支持本地/USB 可插拔介质",
        ));
    }
    if matches!(body.kind.as_str(), "sftp" | "webdav") {
        if let Err(msg) = probe_target_parts(&body.kind, &body.config, &body.password, trace).await
        {
            if is_auth_failure(&msg) {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-BACKUP-AUTH",
                    "备份目标认证失败",
                    msg,
                ));
            }
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-BACKUP-001",
                "备份目标不可达",
                msg,
            ));
        }
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO backup_targets (id, name, kind, config_json, password_enc, offsite, immutable, offline, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.kind).bind(body.config.to_string()).bind(&password_enc).bind(if body.offsite {1} else {0}).bind(if body.immutable {1} else {0}).bind(if body.offline {1} else {0}).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "backup.target.create", "backup_target", Some(&id), json!({"name": body.name, "kind": body.kind, "immutable": body.immutable, "offline": body.offline})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": body.name, "kind": body.kind, "config": mask_config(&body.kind, &body.config)}),
        ),
    ))
}

pub async fn delete_target(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let job_names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM backup_jobs WHERE target_id = ? ORDER BY created_at ASC",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    if !job_names.is_empty() {
        return Err(ApiError::conflict(
            trace,
            format!(
                "仍有备份任务引用该目标，请先删除任务：{}",
                job_names.join("、")
            ),
        )
        .with_extra("jobs", json!(job_names)));
    }
    let immutable: i64 = sqlx::query_scalar("SELECT immutable FROM backup_targets WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    if immutable != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-BACKUP-IMMUTABLE",
            "不可变备份目标",
            "不可变副本配置不能直接删除；请先关闭不可变标记",
        ));
    }
    let res = sqlx::query("DELETE FROM backup_targets WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "备份目标"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.target.delete",
        "backup_target",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn target_snapshots(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let row = sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "备份目标"))?;
    let rt = build_runtime(&state, &row, trace).await?;
    let args = vec![
        "snapshots".into(),
        "--json".into(),
        "--repo".into(),
        rt.repository.clone(),
    ];
    let (ok, stdout, stderr) =
        restic_exec(&rt.env, &args, Some(&format!("{}\n", rt.password)), 120)
            .await
            .map_err(|e| {
                ApiError::new(
                    trace,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "LINAS-DEP-003",
                    "备份工具不可用",
                    e,
                )
                .retryable()
            })?;
    if !ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-001",
            "读取备份仓库失败",
            stderr.trim().chars().take(400).collect::<String>(),
        ));
    }
    let snaps: Value = serde_json::from_str(&stdout).unwrap_or(json!([]));
    Ok(Json(json!({"items": snaps})))
}

pub async fn list_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT j.id, j.name, j.target_id, t.name AS target_name, j.dataset_ids_json, j.excludes_json, j.schedule, j.retention_keep_last, j.enabled, j.last_run_at, j.last_status, j.created_at, j.updated_at FROM backup_jobs j LEFT JOIN backup_targets t ON t.id = j.target_id ORDER BY j.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "target_id": row_str(&r, "target_id"), "target_name": row_opt_str(&r, "target_name"), "dataset_ids": serde_json::from_str::<Value>(&row_str(&r, "dataset_ids_json")).unwrap_or(json!([])), "excludes": serde_json::from_str::<Value>(&row_str(&r, "excludes_json")).unwrap_or(json!([])), "schedule": row_str(&r, "schedule"), "retention_keep_last": r.try_get::<i64, _>("retention_keep_last").unwrap_or(7), "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0, "last_run_at": row_opt_str(&r, "last_run_at"), "last_status": row_opt_str(&r, "last_status"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobReq {
    pub name: String,
    pub target_id: String,
    pub dataset_ids: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub schedule: String,
    #[serde(default = "default_keep")]
    pub retention_keep_last: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_keep() -> i64 {
    7
}
fn default_true() -> bool {
    true
}

pub async fn create_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<JobReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    if !valid_name(&body.name, 64) {
        return Err(ApiError::field(trace, "name", "任务名称不合法"));
    }
    if body.dataset_ids.is_empty() || body.dataset_ids.len() > 100 {
        return Err(ApiError::field(trace, "dataset_ids", "至少选择一个数据集"));
    }
    if !(1..=3650).contains(&body.retention_keep_last) {
        return Err(ApiError::field(
            trace,
            "retention_keep_last",
            "保留份数允许 1–3650",
        ));
    }
    let target_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM backup_targets WHERE id = ?")
            .bind(&body.target_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if target_exists.is_none() {
        return Err(ApiError::field(trace, "target_id", "备份目标不存在"));
    }
    for ds in &body.dataset_ids {
        let exists: Option<String> =
            sqlx::query_scalar("SELECT id FROM storage_datasets WHERE id = ?")
                .bind(ds)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None);
        if exists.is_none() {
            return Err(ApiError::field(
                trace,
                "dataset_ids",
                format!("数据集 {ds} 不存在"),
            ));
        }
    }
    if body
        .excludes
        .iter()
        .any(|e| e.is_empty() || e.starts_with('/') || e.contains("..") || e.contains('\0'))
    {
        return Err(ApiError::field(
            trace,
            "excludes",
            "排除模式必须是相对模式且不能包含 ..",
        ));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO backup_jobs (id, name, target_id, dataset_ids_json, excludes_json, schedule, retention_keep_last, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.target_id).bind(json!(body.dataset_ids).to_string()).bind(json!(body.excludes).to_string()).bind(body.schedule.trim()).bind(body.retention_keep_last).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.job.create",
        "backup_job",
        Some(&id),
        json!({"name": body.name}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": body.name, "target_id": body.target_id})),
    ))
}

pub async fn delete_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let res = sqlx::query("DELETE FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "备份任务"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.job.delete",
        "backup_job",
        Some(&id),
        json!({}),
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
    let rows = sqlx::query("SELECT id, status, started_at, finished_at, snapshot_id, error, cancel_requested, files_scanned, bytes_processed FROM backup_runs WHERE job_id = ? ORDER BY started_at DESC LIMIT 50").bind(&id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "status": row_str(&r, "status"), "started_at": row_str(&r, "started_at"), "finished_at": row_opt_str(&r, "finished_at"), "snapshot_id": row_opt_str(&r, "snapshot_id"), "error": row_opt_str(&r, "error"), "cancel_requested": r.try_get::<i64, _>("cancel_requested").unwrap_or(0) != 0, "files_scanned": r.try_get::<i64, _>("files_scanned").unwrap_or(0), "bytes_processed": r.try_get::<i64, _>("bytes_processed").unwrap_or(0)})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn run_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "备份任务"));
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM backup_runs WHERE job_id = ? AND status = 'running'",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(
            trace,
            "该备份任务已有运行中的实例，请先取消或等待完成",
        ));
    }
    let target_ready: Option<String> = sqlx::query_scalar("SELECT last_test_status FROM backup_targets WHERE id = (SELECT target_id FROM backup_jobs WHERE id = ?)").bind(&id).fetch_optional(&state.pool).await.unwrap_or(None);
    if target_ready.as_deref() == Some("failed") {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-001",
            "备份目标不可达",
            "最近一次目标连通性测试失败，请先测试并修复目标",
        ));
    }
    let run_id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO backup_runs (id, job_id, status, started_at, created_at, updated_at) VALUES (?, ?, 'running', ?, ?, ?)").bind(&run_id).bind(&id).bind(&now).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = crate::task_queue::enqueue_owned(
        &state,
        "backup_run",
        json!({"job_id": id, "run_id": run_id}),
        0,
        false,
        Some(&ctx.user.id),
    )
    .await
    {
        let _ = sqlx::query("UPDATE backup_runs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?").bind(error.chars().take(500).collect::<String>()).bind(iso_now()).bind(iso_now()).bind(&run_id).execute(&state.pool).await;
        return Err(ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-TASK-ENQUEUE",
            "任务入队失败",
            error,
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.job.run",
        "backup_job",
        Some(&id),
        json!({"run_id": run_id}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"run_id": run_id, "status": "running"})),
    ))
}

async fn finish_run(
    state: &AppState,
    run_id: &str,
    job_id: &str,
    ok: bool,
    snapshot: Option<String>,
    error: Option<String>,
) {
    let now = iso_now();
    let _ = sqlx::query("UPDATE backup_runs SET status = ?, finished_at = ?, snapshot_id = ?, error = ?, updated_at = ? WHERE id = ?")
        .bind(if ok { "success" } else { "failed" }).bind(&now).bind(snapshot).bind(error.map(|e| e.chars().take(1000).collect::<String>())).bind(&now).bind(run_id).execute(&state.pool).await;
    let _ = sqlx::query(
        "UPDATE backup_jobs SET last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&now)
    .bind(if ok { "success" } else { "failed" })
    .bind(&now)
    .bind(job_id)
    .execute(&state.pool)
    .await;
}

async fn dataset_321_ready(state: &AppState, current_job_id: &str, dataset_ids: &[String]) -> bool {
    let jobs = sqlx::query("SELECT j.id, j.dataset_ids_json, j.last_status, t.id AS target_id, t.offsite, t.immutable, t.offline, t.last_test_status FROM backup_jobs j JOIN backup_targets t ON t.id = j.target_id").fetch_all(&state.pool).await.unwrap_or_default();
    let mut targets = std::collections::HashSet::new();
    let mut has_offsite_or_offline = false;
    let mut has_immutable = false;
    for j in jobs {
        let jid = row_str(&j, "id");
        let ok_status =
            row_opt_str(&j, "last_status").as_deref() == Some("success") || jid == current_job_id;
        if !ok_status {
            continue;
        }
        let ids: Vec<String> =
            serde_json::from_str(&row_str(&j, "dataset_ids_json")).unwrap_or_default();
        if !dataset_ids.iter().any(|d| ids.contains(d)) {
            continue;
        }
        targets.insert(row_str(&j, "target_id"));
        let offsite = j.try_get::<i64, _>("offsite").unwrap_or(0) != 0;
        let offline = j.try_get::<i64, _>("offline").unwrap_or(0) != 0;
        let immutable = j.try_get::<i64, _>("immutable").unwrap_or(0) != 0;
        if offsite || offline {
            has_offsite_or_offline = true;
        }
        if immutable || offline {
            has_immutable = true;
        }
    }
    targets.len() >= 2 && has_offsite_or_offline && has_immutable
}

pub async fn execute_backup_run(state: AppState, job_id: &str, run_id: &str) {
    let trace = "backup-worker";
    let job = match sqlx::query("SELECT target_id, dataset_ids_json, excludes_json, retention_keep_last FROM backup_jobs WHERE id = ?").bind(job_id).fetch_optional(&state.pool).await {
        Ok(Some(r)) => r, _ => { tracing::error!(job_id, "backup job not found"); return; }
    };
    let target_id = row_str(&job, "target_id");
    let target = match sqlx::query("SELECT id, name, kind, config_json, password_enc, immutable, offline FROM backup_targets WHERE id = ?").bind(&target_id).fetch_optional(&state.pool).await {
        Ok(Some(r)) => r, _ => { finish_run(&state, run_id, job_id, false, None, Some("备份目标不存在".into())).await; return; }
    };
    let target_immutable = target.try_get::<i64, _>("immutable").unwrap_or(0) != 0;
    let target_offline = target.try_get::<i64, _>("offline").unwrap_or(0) != 0;
    if target_immutable && row_str(&target, "kind") == "s3" {
        if let Err(e) = verify_s3_object_lock(&state, &target, trace).await {
            finish_run(&state, run_id, job_id, false, None, Some(format!("S3 对象锁校验失败: {e}"))).await;
            return;
        }
    }
    let mut rt = match build_runtime(&state, &target, trace).await {
        Ok(rt) => rt,
        Err(error) => {
            finish_run(&state, run_id, job_id, false, None, Some(error.detail)).await;
            return;
        }
    };
    if let Some(dir) = &rt.local_dir {
        if target_offline
            && dir.exists()
            && std::fs::read_dir(dir)
                .map(|mut d| d.next().is_none())
                .unwrap_or(false)
        {
            finish_run(
                &state,
                run_id,
                job_id,
                false,
                None,
                Some("离线备份介质未挂载或目录为空，已跳过执行".into()),
            )
            .await;
            return;
        }
        let _ = std::fs::create_dir_all(dir);
        // 不可变目标在每次写入前解除旧锁，写入后（成功/失败/取消）务必递归恢复 chattr +i；S3 需桶级 Object Lock。
        if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
            if let Err(e) = set_local_immutable(&state, dir, false, trace).await {
                finish_run(&state, run_id, job_id, false, None, Some(format!("解除不可变标记失败: {e}"))).await;
                return;
            }
        }
    }
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let global_args: Vec<String> = if let Some(cmd) = rt
        .env
        .iter()
        .find(|(k, _)| k == "LINAS_SFTP_COMMAND")
        .map(|(_, v)| v.clone())
    {
        vec!["-o".to_string(), format!("sftp.command={cmd}")]
    } else {
        vec![]
    };
    let init_args = global_args
        .iter()
        .cloned()
        .chain(["init".to_string()])
        .collect::<Vec<_>>();
    let (init_ok, _, init_err) = match restic_exec(
        &rt.env,
        &init_args,
        Some(&format!("{}\n", rt.password)),
        300,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
                if let Some(dir) = &rt.local_dir {
                    let _ = set_local_immutable(&state, dir, true, trace).await;
                }
            }
            finish_run(&state, run_id, job_id, false, None, Some(e)).await;
            return;
        }
    };
    if !init_ok && !init_err.contains("already initialized") && !init_err.contains("config already")
    {
        if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
            if let Some(dir) = &rt.local_dir {
                let _ = set_local_immutable(&state, dir, true, trace).await;
            }
        }
        finish_run(
            &state,
            run_id,
            job_id,
            false,
            None,
            Some(format!("初始化仓库失败: {init_err}")),
        )
        .await;
        return;
    }
    let dataset_ids: Vec<String> =
        serde_json::from_str(&row_str(&job, "dataset_ids_json")).unwrap_or_default();
    let mut paths = Vec::new();
    for ds in &dataset_ids {
        let p: Option<String> =
            sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
                .bind(&ds)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None);
        if let Some(p) = p {
            if std::path::Path::new(&p).is_dir() {
                paths.push(p);
            }
        }
    }
    if paths.is_empty() {
        if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
            if let Some(dir) = &rt.local_dir {
                let _ = set_local_immutable(&state, dir, true, trace).await;
            }
        }
        finish_run(
            &state,
            run_id,
            job_id,
            false,
            None,
            Some("没有可备份的已挂载数据集".into()),
        )
        .await;
        return;
    }
    let mut backup_args = global_args.clone();
    backup_args.extend(["backup".to_string(), "--json".to_string()]);
    for pattern in
        serde_json::from_str::<Vec<String>>(&row_str(&job, "excludes_json")).unwrap_or_default()
    {
        backup_args.extend(["--exclude".into(), pattern]);
    }
    backup_args.extend(paths.clone());
    let backup_result = restic_exec_cancellable(
        &rt.env,
        &backup_args,
        Some(&format!("{}\n", rt.password)),
        6 * 3600,
        &state,
        run_id,
    )
    .await;
    if matches!(&backup_result, Err(e) if e == "__CANCELED__") {
        let now = iso_now();
        let _ = sqlx::query("UPDATE backup_runs SET status = 'canceled', finished_at = ?, error = '用户已取消备份', updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(run_id).execute(&state.pool).await;
        let _ = sqlx::query("UPDATE backup_jobs SET last_run_at = ?, last_status = 'canceled', updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(job_id).execute(&state.pool).await;
        let mut unlock_args = global_args.clone();
        unlock_args.extend(["unlock".to_string(), "--remove-all".into()]);
        let _ = restic_exec(
            &rt.env,
            &unlock_args,
            Some(&format!("{}\n", rt.password)),
            60,
        )
        .await;
        if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
            if let Some(dir) = &rt.local_dir {
                let _ = set_local_immutable(&state, dir, true, trace).await;
            }
        }
        return;
    }
    let (ok, stdout, stderr) = match backup_result {
        Ok(v) => v,
        Err(e) => {
            if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
                if let Some(dir) = &rt.local_dir {
                    let _ = set_local_immutable(&state, dir, true, trace).await;
                }
            }
            finish_run(&state, run_id, job_id, false, None, Some(e)).await;
            return;
        }
    };
    if !ok {
        if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
            if let Some(dir) = &rt.local_dir {
                let _ = set_local_immutable(&state, dir, true, trace).await;
            }
        }
        finish_run(
            &state,
            run_id,
            job_id,
            false,
            None,
            Some(format!("备份失败: {stderr}")),
        )
        .await;
        return;
    }
    let summary = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["message_type"] == "summary");
    let snapshot = summary
        .as_ref()
        .and_then(|v| v["snapshot_id"].as_str().map(str::to_string));
    let files_scanned = summary
        .as_ref()
        .and_then(|v| {
            v["files_new"]
                .as_i64()
                .or_else(|| v["total_files_processed"].as_i64())
        })
        .unwrap_or(0);
    let bytes_processed = summary
        .as_ref()
        .and_then(|v| {
            v["total_bytes_processed"]
                .as_i64()
                .or_else(|| v["data_added"].as_i64())
        })
        .unwrap_or(0);
    let _ =
        sqlx::query("UPDATE backup_runs SET files_scanned = ?, bytes_processed = ? WHERE id = ?")
            .bind(files_scanned)
            .bind(bytes_processed)
            .bind(run_id)
            .execute(&state.pool)
            .await;
    let keep = job
        .try_get::<i64, _>("retention_keep_last")
        .unwrap_or(7)
        .max(1);
    // 3-2-1 强制执行：只有在数据集已拥有至少 2 个不同目标且包含异地/离线/不可变副本时才允许清理旧恢复点。
    let coverage_ok = dataset_321_ready(&state, &job_id, &dataset_ids).await;
    if coverage_ok {
        let mut forget_args = global_args.clone();
        forget_args.extend([
            "forget".to_string(),
            "--keep-last".into(),
            keep.to_string(),
            "--prune".into(),
        ]);
        let _ = restic_exec(
            &rt.env,
            &forget_args,
            Some(&format!("{}\n", rt.password)),
            2 * 3600,
        )
        .await;
    } else {
        crate::incidents::record_security_event(
            &state,
            "backup.retention.skipped",
            "warning",
            "备份保留策略因未满足 3-2-1 已跳过快照清理",
            job_id,
            json!({"job_id": job_id, "reason": "尚未满足 3-2-1 副本要求，已保留全部历史恢复点"}),
        )
        .await;
    }
    if target_immutable && matches!(row_str(&target, "kind").as_str(), "local" | "usb") {
        if let Some(dir) = &rt.local_dir {
            if let Err(e) = set_local_immutable(&state, dir, true, trace).await {
                finish_run(
                    &state,
                    run_id,
                    job_id,
                    false,
                    snapshot,
                    Some(format!("备份成功但不可变标记失败: {e}")),
                )
                .await;
                return;
            }
        }
    }
    finish_run(&state, run_id, job_id, true, snapshot, None).await;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreReq {
    pub snapshot: String,
    pub dataset_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub include: Vec<String>,
}

pub async fn restore_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<RestoreReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let _ = (&state, &body, &headers, &id);
    // 旧同步恢复接口绕过了预检查、空间预留、恢复前快照与属主映射，已停用；必须走 precheck -> restore-jobs 流程。
    return Err(ApiError::new(
        trace,
        StatusCode::CONFLICT,
        "LINAS-RESTORE-PRECHECK",
        "恢复流程已升级",
        "请先调用恢复前检查接口 /api/v1/backup/jobs/{id}/restore/precheck 获取 precheck_token，再提交 /restore-jobs 创建可审计的恢复作业",
    ));
    if body.snapshot.is_empty()
        || body.snapshot.len() > 128
        || !body.snapshot.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(ApiError::field(
            trace,
            "snapshot",
            "快照 ID 必须是十六进制字符串",
        ));
    }
    let job = sqlx::query("SELECT target_id FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "备份任务"))?;
    let target = sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(row_str(&job, "target_id"))
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "备份目标"))?;
    let mount: Option<String> =
        sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
            .bind(&body.dataset_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mount = mount.ok_or_else(|| nf(trace, "数据集"))?;
    let rel = crate::nas_common::clean_relative(&body.path)
        .map_err(|e| ApiError::field(trace, "path", e))?;
    let target_dir = std::path::PathBuf::from(&mount).join(&rel);
    let canonical_mount = std::fs::canonicalize(&mount).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "数据集挂载点不可用",
        )
    })?;
    if let Some(parent) = target_dir.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let canonical_target_parent =
        std::fs::canonicalize(target_dir.parent().unwrap_or(std::path::Path::new(&mount)))
            .map_err(|_| ApiError::field(trace, "path", "恢复目标父目录不存在"))?;
    if !canonical_target_parent.starts_with(&canonical_mount) {
        return Err(ApiError::field(trace, "path", "恢复目标路径越界"));
    }
    if body
        .include
        .iter()
        .any(|p| p.is_empty() || p.starts_with('/') || p.contains(".."))
    {
        return Err(ApiError::field(
            trace,
            "include",
            "include 必须是快照内相对路径",
        ));
    }
    let mut rt = build_runtime(&state, &target, trace).await?;
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let mut args = if let Some(cmd) = rt
        .env
        .iter()
        .find(|(k, _)| k == "LINAS_SFTP_COMMAND")
        .map(|(_, v)| v.clone())
    {
        vec!["-o".to_string(), format!("sftp.command={cmd}")]
    } else {
        vec![]
    };
    args.extend([
        "restore".to_string(),
        "--no-lock".into(),
        body.snapshot.clone(),
        "--target".into(),
        target_dir.to_string_lossy().to_string(),
    ]);
    for pattern in &body.include {
        args.extend(["--include".into(), pattern.clone()]);
    }
    let (ok, stdout, stderr) = restic_exec(
        &rt.env,
        &args,
        Some(&format!("{}\n", rt.password)),
        6 * 3600,
    )
    .await
    .map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-DEP-003",
            "备份工具不可用",
            e,
        )
        .retryable()
    })?;
    if !ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-002",
            "恢复失败",
            stderr.trim().chars().take(400).collect::<String>(),
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.restore",
        "backup_job",
        Some(&id),
        json!({"snapshot": body.snapshot, "dataset_id": body.dataset_id, "path": rel}),
    )
    .await;
    Ok(Json(
        json!({"restored": true, "stdout": stdout.chars().take(4000).collect::<String>()}),
    ))
}

// ---------------- Virtual machine backup ----------------

fn virsh_args(verb: &str, domain: &str) -> Vec<String> {
    vec![
        "-c".into(),
        "qemu:///system".into(),
        verb.into(),
        domain.into(),
    ]
}

pub async fn list_vm_backups(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(vm_id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM vms WHERE id = ?")
        .bind(&vm_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if exists.is_none() {
        return Err(nf(trace, "虚拟机"));
    }
    let rows = sqlx::query("SELECT b.id, b.vm_id, b.target_id, t.name AS target_name, b.snapshot_id, b.size_bytes, b.status, b.message, b.created_at, b.completed_at FROM vm_backups b LEFT JOIN backup_targets t ON t.id = b.target_id WHERE b.vm_id = ? ORDER BY b.created_at DESC LIMIT 50")
        .bind(&vm_id).fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "vm_id": row_str(&r, "vm_id"), "target_id": row_str(&r, "target_id"), "target_name": row_opt_str(&r, "target_name"),
        "snapshot_id": row_opt_str(&r, "snapshot_id"), "size_bytes": r.try_get::<i64, _>("size_bytes").unwrap_or(0), "status": row_str(&r, "status"), "message": row_str(&r, "message"),
        "created_at": row_str(&r, "created_at"), "completed_at": row_opt_str(&r, "completed_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmBackupReq {
    pub target_id: String,
    #[serde(default)]
    pub confirm: String,
}

pub async fn create_vm_backup(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(vm_id): AxPath<String>,
    NasJson(body): NasJson<VmBackupReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.operate")?;
    let vm = sqlx::query("SELECT id, name, state FROM vms WHERE id = ?")
        .bind(&vm_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "虚拟机"))?;
    let vm_display = row_str(&vm, "name");
    if body.confirm != vm_display {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于虚拟机名称",
        ));
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM vm_backups WHERE vm_id = ? AND status = 'running'",
    )
    .bind(&vm_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(trace, "该虚拟机已有备份任务正在运行"));
    }
    let target = sqlx::query("SELECT id FROM backup_targets WHERE id = ?")
        .bind(&body.target_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::field(trace, "target_id", "备份目标不存在"))?;
    let _ = target;
    let domain = crate::apps::vm_name(&vm_display);
    let live = priv_virsh_exec(
        &state,
        &virsh_args("domstate", &domain),
        trace,
    )
    .await?;
    if !live.ok {
        return Err(crate::nas_common::bad_cmd_error(
            trace,
            "读取虚拟机状态",
            &live,
        ));
    }
    if !live.stdout.trim().contains("shut off") {
        return Err(ApiError::conflict(
            trace,
            "请先关闭虚拟机再执行整机备份，避免磁盘快照不一致",
        ));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO vm_backups (id, vm_id, target_id, snapshot_id, status, message, created_at, updated_at) VALUES (?, ?, ?, '', 'running', '', ?, ?)")
        .bind(&id).bind(&vm_id).bind(&body.target_id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let state2 = state.clone();
    let bid = id.clone();
    let vid = vm_id.clone();
    let tid = body.target_id.clone();
    tokio::spawn(async move {
        execute_vm_backup(state2, &bid, &vid, &tid).await;
    });
    audit_action(
        &state,
        &headers,
        &ctx,
        "vms.backup.create",
        "vm",
        Some(&vm_id),
        json!({"backup_id": id, "target_id": body.target_id}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"id": id, "status": "running"})),
    ))
}

async fn execute_vm_backup(state: AppState, backup_id: &str, vm_id: &str, target_id: &str) {
    let trace = "vm-backup";
    let fail_pool = state.pool.clone();
    let fail_bid = backup_id.to_string();
    let fail = move |message: String| {
        let pool = fail_pool.clone();
        let bid = fail_bid.clone();
        async move {
            let now = iso_now();
            let _ = sqlx::query("UPDATE vm_backups SET status = 'failed', message = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(message.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&bid).execute(&pool).await;
        }
    };
    let vm = match sqlx::query("SELECT name FROM vms WHERE id = ?")
        .bind(vm_id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(r)) => row_str(&r, "name"),
        _ => {
            fail("虚拟机不存在".into()).await;
            return;
        }
    };
    let target = match sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(target_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        _ => {
            fail("备份目标不存在".into()).await;
            return;
        }
    };
    let domain = crate::apps::vm_name(&vm);
    let disk = format!("/var/lib/libvirt/images/{domain}.qcow2");
    if !std::path::Path::new(&disk).is_file() {
        fail(format!("虚拟磁盘不存在：{disk}")).await;
        return;
    }
    let tmp = format!("/system-data/backups/.vm-tmp/{backup_id}");
    let _ = tokio::fs::create_dir_all(&tmp).await;
    let xml = match priv_virsh_exec(
        &state,
        &virsh_args("dumpxml", &domain),
        trace,
    )
    .await
    {
        Ok(o) if o.ok => o.stdout,
        Ok(o) => {
            fail(format!("读取虚拟机 XML 失败：{}", o.stderr.trim())).await;
            return;
        }
        Err(e) => {
            fail(e.detail).await;
            return;
        }
    };
    if let Err(e) = tokio::fs::write(format!("{tmp}/{domain}.xml"), xml.as_bytes()).await {
        fail(format!("写入临时 XML 失败：{e}")).await;
        return;
    }
    let mut rt = match build_runtime(&state, &target, trace).await {
        Ok(rt) => rt,
        Err(e) => {
            fail(e.detail).await;
            return;
        }
    };
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let mut prefix = if let Some(cmd) = rt
        .env
        .iter()
        .find(|(k, _)| k == "LINAS_SFTP_COMMAND")
        .map(|(_, v)| v.clone())
    {
        vec!["-o".to_string(), format!("sftp.command={cmd}")]
    } else {
        vec![]
    };
    let mut init_args = prefix.clone();
    init_args.push("init".into());
    let _ = restic_exec(
        &rt.env,
        &init_args,
        Some(&format!("{}\n", rt.password)),
        300,
    )
    .await;
    let mut args = prefix.clone();
    args.extend([
        "backup".into(),
        "--tag".into(),
        "linas-vm".into(),
        "--host".into(),
        "linas-nas".into(),
        "--json".into(),
        disk.clone(),
        tmp.clone(),
    ]);
    let result = restic_exec(
        &rt.env,
        &args,
        Some(&format!("{}\n", rt.password)),
        12 * 3600,
    )
    .await;
    let _ = tokio::fs::remove_dir_all(&tmp).await;
    match result {
        Ok((true, stdout, _stderr)) => {
            let mut snapshot_id = String::new();
            let mut size: i64 = 0;
            for line in stdout.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    if v["message_type"].as_str() == Some("summary") {
                        snapshot_id = v["snapshot_id"].as_str().unwrap_or("").to_string();
                        size = v["total_bytes_processed"]
                            .as_i64()
                            .unwrap_or(v["data_added"].as_i64().unwrap_or(0));
                    }
                }
            }
            if snapshot_id.is_empty() {
                if let Some(first) = stdout.lines().find_map(|l| {
                    serde_json::from_str::<Value>(l)
                        .ok()
                        .filter(|v| v["snapshot_id"].as_str().is_some())
                }) {
                    snapshot_id = first["snapshot_id"].as_str().unwrap_or("").to_string();
                }
            }
            let now = iso_now();
            let _ = sqlx::query("UPDATE vm_backups SET status = 'success', snapshot_id = ?, size_bytes = ?, completed_at = ?, updated_at = ? WHERE id = ?").bind(&snapshot_id).bind(size).bind(&now).bind(&now).bind(backup_id).execute(&state.pool).await;
        }
        Ok((false, _stdout, stderr)) => fail(format!("restic 备份失败：{}", stderr.trim())).await,
        Err(e) => fail(format!("备份工具不可用：{e}")).await,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRestoreReq {
    #[serde(default)]
    pub confirm: String,
}

pub async fn restore_vm_backup(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((vm_id, backup_id)): AxPath<(String, String)>,
    NasJson(body): NasJson<VmRestoreReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.operate")?;
    let vm = sqlx::query("SELECT name FROM vms WHERE id = ?")
        .bind(&vm_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "虚拟机"))?;
    let vm_display = row_str(&vm, "name");
    if body.confirm != vm_display {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须等于虚拟机名称",
        ));
    }
    let backup = sqlx::query(
        "SELECT id, target_id, snapshot_id, status FROM vm_backups WHERE id = ? AND vm_id = ?",
    )
    .bind(&backup_id)
    .bind(&vm_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "虚拟机备份"))?;
    if row_str(&backup, "status") != "success" {
        return Err(ApiError::conflict(trace, "仅成功完成的备份可以恢复"));
    }
    let snapshot_id = row_str(&backup, "snapshot_id");
    if snapshot_id.is_empty() || !snapshot_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::conflict(trace, "备份快照 ID 无效"));
    }
    let domain = crate::apps::vm_name(&vm_display);
    let live = priv_virsh_exec(
        &state,
        &virsh_args("domstate", &domain),
        trace,
    )
    .await?;
    if !live.ok {
        return Err(crate::nas_common::bad_cmd_error(
            trace,
            "读取虚拟机状态",
            &live,
        ));
    }
    if !live.stdout.trim().contains("shut off") {
        return Err(ApiError::conflict(trace, "请先关闭虚拟机再执行恢复"));
    }
    let target_id = row_str(&backup, "target_id");
    let state2 = state.clone();
    let bid = backup_id.clone();
    let vid = vm_id.clone();
    tokio::spawn(async move {
        execute_vm_restore(state2, &vid, &bid, &target_id).await;
    });
    audit_action(
        &state,
        &headers,
        &ctx,
        "vms.backup.restore",
        "vm",
        Some(&vm_id),
        json!({"backup_id": backup_id, "snapshot_id": snapshot_id}),
    )
    .await;
    Ok(Json(json!({"restoring": true, "backup_id": backup_id})))
}

async fn execute_vm_restore(state: AppState, vm_id: &str, backup_id: &str, target_id: &str) {
    let trace = "vm-restore";
    let note_pool = state.pool.clone();
    let note_bid = backup_id.to_string();
    let note = move |message: String| {
        let pool = note_pool.clone();
        let bid = note_bid.clone();
        async move {
            let now = iso_now();
            let _ = sqlx::query("UPDATE vm_backups SET message = ?, updated_at = ? WHERE id = ?")
                .bind(message.chars().take(500).collect::<String>())
                .bind(&now)
                .bind(&bid)
                .execute(&pool)
                .await;
        }
    };
    let vm = match sqlx::query("SELECT name FROM vms WHERE id = ?")
        .bind(vm_id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(r)) => row_str(&r, "name"),
        _ => {
            note("恢复失败：虚拟机不存在".into()).await;
            return;
        }
    };
    let backup = match sqlx::query("SELECT snapshot_id FROM vm_backups WHERE id = ?")
        .bind(backup_id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(r)) => row_str(&r, "snapshot_id"),
        _ => {
            note("恢复失败：备份记录不存在".into()).await;
            return;
        }
    };
    let target = match sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(target_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        _ => {
            note("恢复失败：备份目标不存在".into()).await;
            return;
        }
    };
    let domain = crate::apps::vm_name(&vm);
    let tmp = format!("/system-data/backups/.vm-restore/{backup_id}");
    let _ = tokio::fs::remove_dir_all(&tmp).await;
    let _ = tokio::fs::create_dir_all(&tmp).await;
    let mut rt = match build_runtime(&state, &target, trace).await {
        Ok(rt) => rt,
        Err(e) => {
            note(format!("恢复失败：{}", e.detail)).await;
            return;
        }
    };
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let mut args = if let Some(cmd) = rt
        .env
        .iter()
        .find(|(k, _)| k == "LINAS_SFTP_COMMAND")
        .map(|(_, v)| v.clone())
    {
        vec!["-o".to_string(), format!("sftp.command={cmd}")]
    } else {
        vec![]
    };
    args.extend([
        "restore".into(),
        "--no-lock".into(),
        backup,
        "--target".into(),
        tmp.clone(),
    ]);
    let result = restic_exec(
        &rt.env,
        &args,
        Some(&format!("{}\n", rt.password)),
        12 * 3600,
    )
    .await;
    if !matches!(&result, Ok((true, _, _))) {
        let msg = match result {
            Ok((_, _, e)) => format!(
                "恢复失败：{}",
                e.trim().chars().take(300).collect::<String>()
            ),
            Err(e) => format!("恢复失败：{e}"),
        };
        let _ = tokio::fs::remove_dir_all(&tmp).await;
        note(msg).await;
        return;
    }
    let disk_src = format!("{tmp}/var/lib/libvirt/images/{domain}.qcow2");
    let xml_src = format!("{tmp}/system-data/backups/.vm-tmp/{backup_id}/{domain}.xml");
    if !std::path::Path::new(&disk_src).is_file() || !std::path::Path::new(&xml_src).is_file() {
        let _ = tokio::fs::remove_dir_all(&tmp).await;
        note("恢复失败：备份中未找到虚拟机磁盘或 XML".into()).await;
        return;
    }
    let disk_dest = format!("/var/lib/libvirt/images/{domain}.qcow2");
    let copy = priv_exec(
        &state,
        "cp",
        &["-f".into(), disk_src, disk_dest],
        None,
        trace,
    )
    .await;
    if !matches!(&copy, Ok(o) if o.ok) {
        let _ = tokio::fs::remove_dir_all(&tmp).await;
        note("恢复失败：写回虚拟磁盘失败".into()).await;
        return;
    }
    let _ = priv_exec(
        &state,
        "chown".into(),
        &[
            "root:root".into(),
            format!("/var/lib/libvirt/images/{domain}.qcow2"),
        ],
        None,
        trace,
    )
    .await;
    let define = priv_virsh_exec(
        &state,
        &[
            "-c".into(),
            "qemu:///system".into(),
            "define".into(),
            xml_src,
        ],
        trace,
    )
    .await;
    let _ = tokio::fs::remove_dir_all(&tmp).await;
    match define {
        Ok(o) if o.ok => {
            note(format!("已于 {} 完成恢复", iso_now())).await;
        }
        _ => {
            note("恢复失败：虚拟机 XML 定义失败，可能定义名称冲突".into()).await;
        }
    }
}

pub async fn delete_vm_backup(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((vm_id, backup_id)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "vms.operate")?;
    let res = sqlx::query("DELETE FROM vm_backups WHERE id = ? AND vm_id = ?")
        .bind(&backup_id)
        .bind(&vm_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace, "虚拟机备份"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "vms.backup.delete",
        "vm",
        Some(&vm_id),
        json!({"backup_id": backup_id}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": backup_id})))
}

// ---------------- 可取消 restic、备份中心总览与任务控制 ----------------

fn restic_cmd(env: &[(String, String)], args: &[String]) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("restic");
    cmd.args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/system-data")
        .env("RESTIC_CACHE_DIR", "/system-data/backups/.cache/restic")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

async fn restic_exec_cancellable(
    env: &[(String, String)],
    args: &[String],
    stdin: Option<&str>,
    timeout_secs: u64,
    state: &AppState,
    run_id: &str,
) -> Result<(bool, String, String), String> {
    let mut cmd = restic_cmd(env, args);
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = cmd.spawn().map_err(|e| format!("无法启动 restic: {e}"))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes())
            .await
            .map_err(|e| format!("写入 restic 标准输入失败: {e}"))?;
    }
    let mut stdout_pipe = child.stdout.take().ok_or("无法读取 restic 标准输出")?;
    let mut stderr_pipe = child.stderr.take().ok_or("无法读取 restic 标准错误")?;
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        buf
    });
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child
            .try_wait()
            .map_err(|e| format!("等待 restic 失败: {e}"))?
        {
            break st;
        }
        let cancelled: bool =
            sqlx::query_scalar::<_, i64>("SELECT cancel_requested FROM backup_runs WHERE id = ?")
                .bind(run_id)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten()
                .unwrap_or(0)
                != 0;
        if cancelled {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = out_task.abort();
            let _ = err_task.abort();
            return Err("__CANCELED__".into());
        }
        if started.elapsed() > Duration::from_secs(timeout_secs) {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = out_task.abort();
            let _ = err_task.abort();
            return Err("restic 执行超时".into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let out = out_task.await.unwrap_or_default();
    let err = err_task.await.unwrap_or_default();
    Ok((
        status.success(),
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

fn global_repo_args(rt: &TargetRuntime) -> Vec<String> {
    if let Some(cmd) = rt
        .env
        .iter()
        .find(|(k, _)| k == "LINAS_SFTP_COMMAND")
        .map(|(_, v)| v.clone())
    {
        vec!["-o".to_string(), format!("sftp.command={cmd}")]
    } else {
        vec![]
    }
}

fn validate_cron(schedule: &str, trace: &str) -> ApiResult<String> {
    let s = schedule.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(ApiError::field(
            trace,
            "schedule",
            "计划必须是 5 段 cron 表达式或留空",
        ));
    }
    if let Some(step) = parts[0].strip_prefix("*/") {
        let n: u64 = step
            .parse()
            .map_err(|_| ApiError::field(trace, "schedule", "cron 步长不合法"))?;
        if n < 15 {
            return Err(ApiError::field(
                trace,
                "schedule",
                "cron 最小间隔为 15 分钟",
            ));
        }
    }
    Ok(s.to_string())
}

async fn zfs_used_map(state: &AppState) -> HashMap<String, i64> {
    let Ok(out) = priv_exec(
        state,
        "zfs",
        &[
            "list".into(),
            "-Hp".into(),
            "-t".into(),
            "filesystem".into(),
            "-o".into(),
            "name,used".into(),
        ],
        None,
        "backup-overview",
    )
    .await
    else {
        return HashMap::new();
    };
    if !out.ok {
        return HashMap::new();
    }
    out.stdout
        .lines()
        .filter_map(|line| {
            let mut p = line.split('\t');
            Some((p.next()?.to_string(), p.next()?.parse::<i64>().ok()?))
        })
        .collect()
}

pub async fn backup_overview(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let target_rows =
        sqlx::query("SELECT id, name, offsite, last_test_status, last_test_at FROM backup_targets")
            .fetch_all(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let mut targets: HashMap<String, (String, bool, Option<String>, Option<String>)> =
        HashMap::new();
    for r in &target_rows {
        targets.insert(
            row_str(r, "id"),
            (
                row_str(r, "name"),
                r.try_get::<i64, _>("offsite").unwrap_or(0) != 0,
                row_opt_str(r, "last_test_status"),
                row_opt_str(r, "last_test_at"),
            ),
        );
    }
    let jobs = sqlx::query("SELECT id, name, target_id, dataset_ids_json, enabled, last_status, last_run_at FROM backup_jobs ORDER BY name COLLATE NOCASE").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let runs = sqlx::query("SELECT r.job_id, r.status, r.started_at, r.finished_at, r.snapshot_id FROM backup_runs r ORDER BY r.started_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut latest_success: HashMap<String, String> = HashMap::new();
    let mut recent_success_24h = 0i64;
    let cutoff24 = (chrono::Utc::now() - chrono::Duration::hours(24))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    for r in &runs {
        let jid = row_str(r, "job_id");
        if row_str(r, "status") == "success" {
            if let Some(at) = row_opt_str(r, "finished_at").or_else(|| row_opt_str(r, "started_at"))
            {
                latest_success.entry(jid).or_insert(at.clone());
                if at >= cutoff24 {
                    recent_success_24h += 1;
                }
            }
        }
    }
    let reports = sqlx::query("SELECT job_id, mode, status, created_at FROM backup_verify_reports ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut latest_verify: HashMap<String, String> = HashMap::new();
    let mut latest_drill: HashMap<String, String> = HashMap::new();
    for r in &reports {
        let jid = row_str(r, "job_id");
        let at = row_str(r, "created_at");
        if row_str(r, "mode") == "drill" {
            latest_drill.entry(jid.clone()).or_insert(at.clone());
        }
        latest_verify.entry(jid).or_insert(at);
    }
    let ds_rows = sqlx::query("SELECT id, name, pool_id, mount_path, quota_bytes FROM storage_datasets ORDER BY name COLLATE NOCASE").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let used_map = zfs_used_map(&state).await;
    let mut job_datasets: Vec<(
        String,
        String,
        String,
        bool,
        String,
        Option<String>,
        Option<String>,
    )> = Vec::new();
    for j in &jobs {
        let jid = row_str(j, "id");
        let jname = row_str(j, "name");
        let tid = row_str(j, "target_id");
        let offsite = targets.get(&tid).map(|t| t.1).unwrap_or(false);
        let enabled = j.try_get::<i64, _>("enabled").unwrap_or(1) != 0;
        let ds_ids: Vec<String> =
            serde_json::from_str(&row_str(j, "dataset_ids_json")).unwrap_or_default();
        for ds in ds_ids {
            job_datasets.push((
                ds,
                jid.clone(),
                jname.clone(),
                offsite,
                tid.clone(),
                row_opt_str(j, "last_status"),
                row_opt_str(j, "last_run_at"),
            ));
        }
        let _ = enabled;
    }
    let now = chrono::Utc::now();
    let mut coverage = Vec::new();
    let mut protected_bytes = 0i64;
    let mut unverified = 0i64;
    for d in &ds_rows {
        let id = row_str(d, "id");
        let name = row_str(d, "name");
        let pool = row_str(d, "pool_id");
        let mount = row_str(d, "mount_path");
        let zfs_name = format!("{pool}/{name}");
        let used = used_map.get(&zfs_name).copied().unwrap_or(0);
        let mut job_entries: Vec<Value> = Vec::new();
        let mut latest_run: Option<String> = None;
        let mut latest_ok: Option<String> = None;
        let mut target_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut offsite_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut verified: Option<String> = None;
        let mut drilled: Option<String> = None;
        let mut any_failed = false;
        for (ds, jid, jname, offsite, tid, status, last_run) in &job_datasets {
            if ds != &id {
                continue;
            }
            target_ids.insert(tid.clone());
            if *offsite {
                offsite_ids.insert(tid.clone());
            }
            job_entries.push(json!({"id": jid, "name": jname, "offsite": offsite, "last_status": status, "last_run_at": last_run}));
            if let Some(ls) = latest_success.get(jid) {
                if latest_ok.as_deref().is_none_or(|cur| ls.as_str() > cur) {
                    latest_ok = Some(ls.clone());
                }
            }
            if let Some(t) = last_run {
                if latest_run.as_deref().is_none_or(|cur| t.as_str() > cur) {
                    latest_run = Some(t.clone());
                }
            }
            if let Some(v) = latest_verify.get(jid) {
                if verified.as_deref().is_none_or(|cur| v.as_str() > cur) {
                    verified = Some(v.clone());
                }
            }
            if let Some(v) = latest_drill.get(jid) {
                if drilled.as_deref().is_none_or(|cur| v.as_str() > cur) {
                    drilled = Some(v.clone());
                }
            }
            if status.as_deref() == Some("failed") {
                any_failed = true;
            }
        }
        let mut risks: Vec<&str> = Vec::new();
        if job_entries.is_empty() {
            risks.push("no_backup");
        } else if latest_ok.is_none() {
            risks.push("no_backup");
        }
        if !job_entries.is_empty() && offsite_ids.is_empty() {
            risks.push("local_only");
        }
        if let Some(ok_at) = &latest_ok {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ok_at) {
                if now.signed_duration_since(dt.with_timezone(&chrono::Utc))
                    > chrono::Duration::days(7)
                {
                    risks.push("stale_7d");
                }
            }
            protected_bytes += used;
        }
        if drilled.is_none() && !job_entries.is_empty() {
            risks.push("unverified");
            unverified += 1;
        }
        if any_failed {
            risks.push("backup_failed");
        }
        coverage.push(json!({
            "dataset_id": id, "dataset_name": format!("{pool}/{name}"), "mount_path": mount, "used_bytes": used,
            "jobs": job_entries, "latest_success_at": latest_ok, "latest_run_at": latest_run,
            "target_count": target_ids.len(), "offsite_count": offsite_ids.len(),
            "last_verified_at": verified, "last_drill_at": drilled, "risks": risks
        }));
    }
    let failed_jobs = jobs
        .iter()
        .filter(|j| row_opt_str(j, "last_status").as_deref() == Some("failed"))
        .count() as i64;
    Ok(Json(json!({
        "protected_bytes": protected_bytes,
        "recent_success_24h": recent_success_24h,
        "failed_jobs": failed_jobs,
        "overdue_jobs": jobs.iter().filter(|j| {
            j.try_get::<i64, _>("enabled").unwrap_or(1) != 0 && row_opt_str(j, "last_run_at").and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok()).map(|d| now.signed_duration_since(d.with_timezone(&chrono::Utc)) > chrono::Duration::days(7)).unwrap_or(true)
        }).count() as i64,
        "unverified_datasets": unverified,
        "coverage": coverage,
        "generated_at": iso_now()
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateJobReq {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub retention_keep_last: Option<i64>,
    #[serde(default)]
    pub excludes: Option<Vec<String>>,
}

pub async fn update_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UpdateJobReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let row = sqlx::query("SELECT name, schedule, retention_keep_last, excludes_json, enabled FROM backup_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "备份任务"))?;
    let enabled = body
        .enabled
        .unwrap_or(row.try_get::<i64, _>("enabled").unwrap_or(1) != 0);
    let schedule = match body.schedule {
        Some(s) => validate_cron(&s, trace)?,
        None => row_str(&row, "schedule"),
    };
    let keep = body
        .retention_keep_last
        .unwrap_or(row.try_get::<i64, _>("retention_keep_last").unwrap_or(7));
    if !(1..=3650).contains(&keep) {
        return Err(ApiError::field(
            trace,
            "retention_keep_last",
            "保留份数允许 1–3650",
        ));
    }
    let excludes = match body.excludes {
        Some(x) => {
            if x.iter()
                .any(|e| e.is_empty() || e.starts_with('/') || e.contains("..") || e.contains('\0'))
            {
                return Err(ApiError::field(
                    trace,
                    "excludes",
                    "排除模式必须是相对模式且不能包含 ..",
                ));
            }
            x
        }
        None => serde_json::from_str(&row_str(&row, "excludes_json")).unwrap_or_default(),
    };
    let now = iso_now();
    sqlx::query("UPDATE backup_jobs SET enabled = ?, schedule = ?, retention_keep_last = ?, excludes_json = ?, updated_at = ? WHERE id = ?")
        .bind(if enabled {1} else {0}).bind(&schedule).bind(keep).bind(json!(excludes).to_string()).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.job.update",
        "backup_job",
        Some(&id),
        json!({"enabled": enabled, "schedule": schedule, "retention_keep_last": keep}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "enabled": enabled, "schedule": schedule, "retention_keep_last": keep, "excludes": excludes}),
    ))
}

pub async fn cancel_run(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let row = sqlx::query("SELECT job_id, status FROM backup_runs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "备份运行"))?;
    if row_str(&row, "status") != "running" {
        return Err(ApiError::conflict(trace, "仅运行中的备份可以取消"));
    }
    sqlx::query("UPDATE backup_runs SET cancel_requested = 1, updated_at = ? WHERE id = ?")
        .bind(iso_now())
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.run.cancel",
        "backup_run",
        Some(&id),
        json!({"job_id": row_str(&row, "job_id")}),
    )
    .await;
    Ok(Json(json!({"cancel_requested": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPatchReq {
    #[serde(default)]
    pub offsite: Option<bool>,
    #[serde(default)]
    pub immutable: Option<bool>,
    #[serde(default)]
    pub offline: Option<bool>,
    /// 关闭不可变保护必须提供目标名称作为二次确认，并满足 24 小时冷却。
    #[serde(default)]
    pub confirm_immutable_disable: Option<String>,
}

pub async fn update_target(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<TargetPatchReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let row =
        sqlx::query("SELECT offsite, immutable, offline, kind, name, updated_at FROM backup_targets WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "备份目标"))?;
    let offsite = body
        .offsite
        .unwrap_or(row.try_get::<i64, _>("offsite").unwrap_or(0) != 0);
    let was_immutable = row.try_get::<i64, _>("immutable").unwrap_or(0) != 0;
    let immutable = body.immutable.unwrap_or(was_immutable);
    if was_immutable && !immutable {
        let name = row_str(&row, "name");
        if body.confirm_immutable_disable.as_deref() != Some(name.as_str()) {
            return Err(ApiError::field(
                trace,
                "confirm_immutable_disable",
                "关闭不可变保护必须再次输入备份目标名称作为确认",
            ));
        }
        let updated_at = row_opt_str(&row, "updated_at").unwrap_or_default();
        let age_ok = chrono::DateTime::parse_from_rfc3339(&updated_at)
            .map(|t| chrono::Utc::now().signed_duration_since(t.with_timezone(&chrono::Utc)) >= chrono::Duration::hours(24))
            .unwrap_or(false);
        if !age_ok {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-BACKUP-IMMUTABLE-COOLDOWN",
                "不可变保护冷却期未满",
                "为防止勒索软件立即关闭保护并篡改备份，目标创建/变更后 24 小时内不允许关闭不可变标记",
            ));
        }
    }
    let offline = body
        .offline
        .unwrap_or(row.try_get::<i64, _>("offline").unwrap_or(0) != 0);
    let kind = row_str(&row, "kind");
    if immutable && !matches!(kind.as_str(), "local" | "usb" | "s3") {
        return Err(ApiError::field(
            trace,
            "immutable",
            "只有本地/USB 或对象锁 S3 目标支持不可变副本",
        ));
    }
    if offline && !matches!(kind.as_str(), "local" | "usb") {
        return Err(ApiError::field(
            trace,
            "offline",
            "离线副本仅支持本地/USB 介质",
        ));
    }
    sqlx::query("UPDATE backup_targets SET offsite = ?, immutable = ?, offline = ?, updated_at = ? WHERE id = ?").bind(if offsite {1} else {0}).bind(if immutable {1} else {0}).bind(if offline {1} else {0}).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.target.update",
        "backup_target",
        Some(&id),
        json!({"offsite": offsite, "immutable": immutable, "offline": offline}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "offsite": offsite, "immutable": immutable, "offline": offline}),
    ))
}

pub async fn test_target(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let row = sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "备份目标"))?;
    let started = std::time::Instant::now();
    let kind = row_str(&row, "kind");
    let config: Value =
        serde_json::from_str(&row_str(&row, "config_json")).unwrap_or_else(|_| json!({}));
    let password = state
        .master_key
        .open(&row_str(&row, "password_enc"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| internal(trace))?;
    let result: Result<String, String> = async {
        let mut rt = build_runtime_from_parts(&kind, &config, &password, trace)
            .await
            .map_err(|e| e.detail)?;
        rt.env
            .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
        let prefix = global_repo_args(&rt);
        if let Some(dir) = &rt.local_dir {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建仓库目录失败：{e}"))?;
            let probe = dir.join(format!(".linas-probe-{}", Uuid::now_v7()));
            std::fs::write(&probe, b"linas-backup-probe")
                .map_err(|e| format!("仓库目录不可写：{e}"))?;
            let _ = std::fs::remove_file(&probe);
        }
        let mut args = prefix.clone();
        args.push("snapshots".into());
        args.push("--json".into());
        let (mut ok, mut _out, err) =
            restic_exec(&rt.env, &args, Some(&format!("{}\n", rt.password)), 60).await?;
        if !ok
            && (err.contains("does not exist")
                || err.contains("no such repository")
                || err.contains("repository does not exist"))
        {
            let mut ia = prefix.clone();
            ia.push("init".into());
            let (iok, _, ierr) =
                restic_exec(&rt.env, &ia, Some(&format!("{}\n", rt.password)), 120).await?;
            if !iok && !ierr.contains("already initialized") && !ierr.contains("config already") {
                return Err(format!(
                    "初始化仓库失败：{}",
                    ierr.trim().chars().take(300).collect::<String>()
                ));
            }
            ok = true;
        }
        if ok {
            Ok(format!(
                "仓库可用 · 延迟 {} ms",
                started.elapsed().as_millis()
            ))
        } else {
            Err(format!(
                "读取仓库失败：{}",
                err.trim().chars().take(300).collect::<String>()
            ))
        }
    }
    .await;
    let now = iso_now();
    let (status, message) = match &result {
        Ok(m) => ("ok", m.clone()),
        Err(e) => ("failed", e.clone()),
    };
    sqlx::query("UPDATE backup_targets SET last_test_at = ?, last_test_status = ?, last_test_message = ?, updated_at = ? WHERE id = ?")
        .bind(&now).bind(status).bind(message.chars().take(500).collect::<String>()).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.target.test",
        "backup_target",
        Some(&id),
        json!({"status": status, "latency_ms": started.elapsed().as_millis()}),
    )
    .await;
    match result {
        Ok(msg) => Ok(Json(
            json!({"ok": true, "status": status, "message": msg, "latency_ms": started.elapsed().as_millis(), "tested_at": now}),
        )),
        Err(msg) => {
            let code = if is_auth_failure(&msg) {
                "LINAS-BACKUP-AUTH"
            } else {
                "LINAS-BACKUP-001"
            };
            let title = if code == "LINAS-BACKUP-AUTH" {
                "备份目标认证失败"
            } else {
                "备份目标不可达"
            };
            Err(
                ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, code, title, msg)
                    .with_extra("tested_at", now),
            )
        }
    }
}

// ---------------- 恢复点浏览、异步恢复与重试 ----------------

pub async fn browse_snapshot(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath((id, snap)): AxPath<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    if snap.is_empty() || snap.len() > 128 || !snap.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::field(
            trace,
            "snapshot",
            "快照 ID 必须是十六进制字符串",
        ));
    }
    let job = sqlx::query("SELECT target_id, dataset_ids_json FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "备份任务"))?;
    let ds_ids: Vec<String> =
        serde_json::from_str(&row_str(&job, "dataset_ids_json")).unwrap_or_default();
    let dataset_id = q
        .get("dataset_id")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| ds_ids.first().cloned())
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "任务没有数据集"))?;
    if !ds_ids.contains(&dataset_id) {
        return Err(ApiError::field(
            trace,
            "dataset_id",
            "数据集不属于该备份任务",
        ));
    }
    let mount: String = sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
        .bind(&dataset_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "数据集"))?;
    let target = sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(row_str(&job, "target_id"))
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "备份目标"))?;
    let mut rt = build_runtime(&state, &target, trace).await?;
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let mut args = global_repo_args(&rt);
    args.extend(["ls".into(), "--json".into(), snap.clone()]);
    let (ok, stdout, stderr) =
        restic_exec(&rt.env, &args, Some(&format!("{}\n", rt.password)), 120)
            .await
            .map_err(|e| {
                ApiError::new(
                    trace,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "LINAS-DEP-003",
                    "备份工具不可用",
                    e,
                )
                .retryable()
            })?;
    if !ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-004",
            "恢复点不可读",
            stderr.trim().chars().take(400).collect::<String>(),
        ));
    }
    let mount_clean = mount.trim_end_matches('/').to_string();
    let prefix = format!("{mount_clean}/");
    let search = q.get("q").map(|s| s.to_lowercase()).unwrap_or_default();
    let requested_path = q
        .get("path")
        .map(|s| s.trim_matches('/').to_string())
        .unwrap_or_default();
    let base_rel = requested_path.trim_matches('/');
    let mut all = Vec::new();
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if v["struct_type"].as_str() != Some("node") && v["type"].is_null() {
            continue;
        }
        let path = v["path"].as_str().unwrap_or("");
        let Some(rel) = path.strip_prefix(&prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        if !base_rel.is_empty() && rel != base_rel && !rel.starts_with(&format!("{base_rel}/")) {
            continue;
        }
        if !search.is_empty() && !rel.to_lowercase().contains(&search) {
            continue;
        }
        all.push(json!({"path": rel, "name": v["name"], "type": v["type"], "size": v["size"].as_i64().unwrap_or(0), "mtime": v["mtime"]}));
    }
    let total = all.len();
    all.truncate(200);
    Ok(Json(
        json!({"snapshot": snap, "dataset_id": dataset_id, "mount_path": mount, "items": all, "total": total, "truncated": total > 200}),
    ))
}

struct RestorePrecheckEntry {
    job_id: String,
    snapshot: String,
    dataset_id: String,
    target_subpath: String,
    include: Vec<String>,
    conflict_policy: String,
    verify_checksum: bool,
    digest: String,
    required_bytes: u64,
    expires_at: chrono::DateTime<chrono::Utc>,
    expires_iso: String,
}
fn restore_prechecks() -> &'static Mutex<HashMap<String, RestorePrecheckEntry>> {
    static STORE: OnceLock<Mutex<HashMap<String, RestorePrecheckEntry>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn purge_expired_prechecks() {
    let now = chrono::Utc::now();
    if let Ok(mut map) = restore_prechecks().lock() {
        map.retain(|_, v| v.expires_at > now);
    }
}

fn restore_protected_target(mount: &str, subpath: &str) -> Option<&'static str> {
    let m = mount.trim_end_matches('/');
    if m.is_empty() {
        return Some("不能直接恢复到根目录");
    }
    for p in [
        "/etc",
        "/usr",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/var",
        "/run",
        "/system-data/config",
    ] {
        if m == p || m.starts_with(&format!("{p}/")) {
            return Some("系统内置路径受保护，不允许作为恢复目标；系统级恢复请使用系统配置恢复");
        }
    }
    for c in subpath.split('/') {
        if c == ".." || c == "." {
            return Some("恢复子路径非法");
        }
        if c.starts_with(".linas-") {
            return Some("目标路径包含受保护的系统内部目录 .linas-*");
        }
    }
    None
}

/// 恢复期间目标数据集写入保护：运行中的恢复作业占用数据集时，新的写入请求返回 503。
pub async fn ensure_dataset_writable(
    state: &AppState,
    dataset_id: &str,
    trace: &str,
) -> ApiResult<()> {
    if let Ok(Some(row)) = sqlx::query("SELECT readonly, locked FROM storage_datasets WHERE id = ?")
        .bind(dataset_id)
        .fetch_optional(&state.pool)
        .await
    {
        if row.try_get::<i64, _>("locked").unwrap_or(0) != 0 {
            return Err(ApiError::new(
                trace,
                StatusCode::LOCKED,
                "LINAS-STORAGE-LOCKED",
                "数据集已锁定",
                "该加密数据集尚未解锁，无法写入",
            ));
        }
        if row.try_get::<i64, _>("readonly").unwrap_or(0) != 0 {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-STORAGE-READONLY",
                "数据集只读",
                "该数据集当前为只读，无法写入",
            ));
        }
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM backup_restore_jobs WHERE dataset_id = ? AND status = 'running'",
    )
    .bind(dataset_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-RESTORE-LOCKED",
            "数据集正在恢复，暂时只读",
            "恢复作业运行期间目标数据集对外保持只读，请等待恢复完成后再写入",
        ));
    }
    Ok(())
}

fn restore_free_bytes(path: &std::path::Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return 0;
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return 0;
    }
    (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
}

fn hash_dir_meta(
    root: &std::path::Path,
    dir: &std::path::Path,
    h: &mut Sha256,
    budget: &mut usize,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if *budget == 0 {
        return Ok(());
    }
    let mut entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return Ok(()),
    };
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let path = ent.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(&md.mtime().to_le_bytes());
        h.update(&md.mtime_nsec().to_le_bytes());
        h.update(&md.len().to_le_bytes());
        h.update(&md.mode().to_le_bytes());
        if md.is_dir() {
            hash_dir_meta(root, &path, h, budget)?;
        }
    }
    Ok(())
}
fn restore_target_digest(root: &std::path::Path) -> String {
    let Ok(md) = std::fs::symlink_metadata(root) else {
        return "absent".into();
    };
    let mut h = Sha256::new();
    h.update(b"v1\0");
    use std::os::unix::fs::MetadataExt;
    h.update(&md.mtime().to_le_bytes());
    h.update(&md.mtime_nsec().to_le_bytes());
    h.update(&md.len().to_le_bytes());
    if md.is_dir() {
        // 目录根 mtime 不能反映子目录内文件的新增，递归摘要一并覆盖；条目上限避免超大目录预检查时间失控
        let mut budget = 50_000usize;
        let _ = hash_dir_meta(root, root, &mut h, &mut budget);
        if budget == 0 {
            h.update(b"truncated");
        } else {
            h.update(b"full");
        }
    }
    format!("{:x}", h.finalize())
}

async fn restic_ls_files(
    rt: &TargetRuntime,
    snapshot: &str,
    mount_clean: &str,
    include: &[String],
) -> Result<Vec<(String, u64)>, String> {
    let mut args = global_repo_args(rt);
    args.extend([
        "ls".to_string(),
        "--json".into(),
        "--no-lock".into(),
        snapshot.to_string(),
    ]);
    let (ok, stdout, stderr) =
        restic_exec(&rt.env, &args, Some(&format!("{}\n", rt.password)), 300).await?;
    if !ok {
        return Err(format!(
            "读取恢复点文件清单失败：{}",
            stderr.trim().chars().take(400).collect::<String>()
        ));
    }
    let prefix = format!("{mount_clean}/");
    let mut out = Vec::new();
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if v["struct_type"].as_str() != Some("node") {
            continue;
        }
        if v["type"].as_str() != Some("file") {
            continue;
        }
        let path = v["path"].as_str().unwrap_or("");
        let Some(rel) = path.strip_prefix(&prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        let mut safe = true;
        for comp in rel.split('/') {
            if comp.is_empty() || comp == "." || comp == ".." || comp.contains('\0') {
                safe = false;
            }
        }
        if !safe {
            return Err(format!("恢复点中包含不安全路径：{rel}"));
        }
        if !include.is_empty()
            && !include.iter().any(|p| {
                let p = p.trim_matches('/');
                rel == p || rel.starts_with(&format!("{p}/"))
            })
        {
            continue;
        }
        out.push((rel.to_string(), v["size"].as_u64().unwrap_or(0)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn path_has_symlink_parent(root: &std::path::Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    let comps: Vec<&str> = rel.split('/').collect();
    for c in &comps[..comps.len().saturating_sub(1)] {
        cur.push(c);
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestorePrecheckReq {
    pub snapshot: String,
    pub dataset_id: String,
    #[serde(default)]
    pub target_subpath: String,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default = "default_conflict")]
    pub conflict_policy: String,
    #[serde(default = "default_true")]
    pub verify_checksum: bool,
}

async fn compute_restore_precheck(
    state: &AppState,
    trace: &str,
    job_id: &str,
    snapshot: &str,
    dataset_id: &str,
    target_subpath: &str,
    include: &[String],
    conflict_policy: &str,
) -> ApiResult<(Value, Vec<(String, u64)>, String, u64)> {
    if snapshot.is_empty()
        || snapshot.len() > 128
        || !snapshot.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(ApiError::field(
            trace,
            "snapshot",
            "快照 ID 必须是十六进制字符串",
        ));
    }
    if !matches!(conflict_policy, "skip" | "overwrite" | "rename") {
        return Err(ApiError::field(
            trace,
            "conflict_policy",
            "conflict_policy 允许 skip、overwrite、rename",
        ));
    }
    if include.len() > 1000 {
        return Err(ApiError::field(trace, "include", "一次最多选择 1000 项"));
    }
    let mut clean_include = Vec::new();
    for p in include {
        clean_include.push(
            crate::nas_common::clean_relative(p)
                .map_err(|e| ApiError::field(trace, "include", e))?,
        );
    }
    let target_subpath = if target_subpath.trim().is_empty() {
        String::new()
    } else {
        crate::nas_common::clean_relative(target_subpath)
            .map_err(|e| ApiError::field(trace, "target_subpath", e))?
    };
    let job = sqlx::query("SELECT target_id, dataset_ids_json FROM backup_jobs WHERE id = ?")
        .bind(job_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "备份任务"))?;
    let ds_ids: Vec<String> =
        serde_json::from_str(&row_str(&job, "dataset_ids_json")).unwrap_or_default();
    if !ds_ids.contains(&dataset_id.to_string()) {
        return Err(ApiError::field(
            trace,
            "dataset_id",
            "恢复目标数据集必须属于该备份任务的来源",
        ));
    }
    let drow = sqlx::query("SELECT mount_path, readonly, locked, COALESCE(quota_bytes, 0) AS quota_bytes FROM storage_datasets WHERE id = ?").bind(dataset_id).fetch_optional(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "restore precheck dataset query failed"); internal(trace) })?.ok_or_else(|| nf(trace, "数据集"))?;
    let mount = row_str(&drow, "mount_path");
    if drow.try_get::<i64, _>("readonly").unwrap_or(0) != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "目标数据集只读",
            "目标数据集处于只读状态，无法恢复",
        ));
    }
    if drow.try_get::<i64, _>("locked").unwrap_or(0) != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-LOCKED",
            "目标数据集已加密锁定",
            "请先解锁目标数据集后再恢复",
        ));
    }
    if let Some(reason) = restore_protected_target(&mount, &target_subpath) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-RESTORE-PROTECTED",
            "恢复目标受保护",
            reason,
        ));
    }
    let mount_path = std::path::PathBuf::from(&mount);
    if !mount_path.is_dir() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "目标数据集挂载点不可用",
        ));
    }
    let dest_root = if target_subpath.is_empty() {
        mount_path.clone()
    } else {
        mount_path.join(&target_subpath)
    };
    if dest_root != mount_path {
        if let Ok(canon_mount) = std::fs::canonicalize(&mount_path) {
            let mut probe = mount_path.clone();
            for c in target_subpath.split('/') {
                probe.push(c);
                if let Ok(md) = std::fs::symlink_metadata(&probe) {
                    if md.file_type().is_symlink() {
                        return Err(ApiError::new(
                            trace,
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-RESTORE-PROTECTED",
                            "恢复目标受保护",
                            "目标路径包含符号链接，拒绝写入",
                        ));
                    }
                    if let Ok(c) = std::fs::canonicalize(&probe) {
                        if !c.starts_with(&canon_mount) {
                            return Err(ApiError::new(
                                trace,
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "LINAS-RESTORE-PROTECTED",
                                "恢复目标越界",
                                "目标路径越出数据集挂载点",
                            ));
                        }
                    }
                }
            }
        }
    }
    let target = sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(row_str(&job, "target_id"))
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "备份目标"))?;
    let mut rt = build_runtime(&state, &target, trace).await?;
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let mut args = global_repo_args(&rt);
    args.extend(["snapshots".into(), "--json".into()]);
    let (ok, stdout, stderr) =
        restic_exec(&rt.env, &args, Some(&format!("{}\n", rt.password)), 120)
            .await
            .map_err(|e| {
                ApiError::new(
                    trace,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "LINAS-DEP-003",
                    "备份工具不可用",
                    e,
                )
                .retryable()
            })?;
    if !ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-001",
            "读取备份仓库失败",
            stderr.trim().chars().take(300).collect::<String>(),
        ));
    }
    let snaps: Value = serde_json::from_str(&stdout).unwrap_or(json!([]));
    let exists = snaps.as_array().is_some_and(|arr| {
        arr.iter().any(|s| {
            s["id"]
                .as_str()
                .is_some_and(|sid| sid == snapshot || sid.starts_with(snapshot))
                || s["short_id"].as_str().is_some_and(|sid| sid == snapshot)
        })
    });
    if !exists {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BACKUP-004",
            "恢复点不存在",
            "仓库中找不到指定快照，可能已被保留策略清理",
        ));
    }
    let mount_clean = mount.trim_end_matches('/').to_string();
    let files = restic_ls_files(&rt, snapshot, &mount_clean, &clean_include)
        .await
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-BACKUP-005",
                "读取恢复清单失败",
                e,
            )
        })?;
    if files.len() > 2_000_000 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-RESTORE-TOO-LARGE",
            "恢复文件过多",
            "单次恢复超过 200 万个文件，请缩小 include 范围",
        ));
    }
    let quota = drow.try_get::<i64, _>("quota_bytes").unwrap_or(0);
    let mut new_files = 0i64;
    let mut conflict_files = 0i64;
    let mut new_bytes = 0u64;
    let mut overwrite_bytes = 0u64;
    let mut rename_bytes = 0u64;
    let mut total_bytes = 0u64;
    let mut conflicts_sample: Vec<Value> = Vec::new();
    for (rel, size) in &files {
        total_bytes = total_bytes.saturating_add(*size);
        if path_has_symlink_parent(&dest_root, rel) {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-RESTORE-PROTECTED",
                "恢复目标受保护",
                format!("目标父路径包含符号链接：{rel}"),
            ));
        }
        let dest = dest_root.join(rel);
        if std::fs::symlink_metadata(&dest).is_ok() {
            conflict_files += 1;
            if conflicts_sample.len() < 50 {
                conflicts_sample.push(json!({"path": rel, "size": size}));
            }
            match conflict_policy {
                "skip" => {}
                "overwrite" => overwrite_bytes = overwrite_bytes.saturating_add(*size),
                "rename" => rename_bytes = rename_bytes.saturating_add(*size),
                _ => {}
            }
        } else {
            new_files += 1;
            new_bytes = new_bytes.saturating_add(*size);
        }
    }
    // PRD：所需空间 = 新增字节 × 1.1 + 重命名临时开销（重命名副本额外占一份）
    let base_write = new_bytes
        .saturating_add(overwrite_bytes)
        .saturating_add(rename_bytes);
    let required_bytes = ((base_write as f64) * 1.1).ceil() as u64 + rename_bytes;
    let free_bytes = restore_free_bytes(&mount_path);
    let digest = restore_target_digest(&dest_root);
    let enough = free_bytes >= required_bytes;
    let same_filesystem_warning = rt
        .local_dir
        .as_ref()
        .and_then(|repo| {
            use std::os::unix::fs::MetadataExt;
            let a = std::fs::metadata(repo).ok()?.dev();
            let b = std::fs::metadata(&mount_path).ok()?.dev();
            Some(a == b)
        })
        .unwrap_or(false);
    let same_filesystem_note = if same_filesystem_warning {
        Some(
            "备份仓库与恢复目标位于同一文件系统：恢复期间仓库与目标共享空间，请确保检查预估空间充足",
        )
    } else {
        None
    };
    let precheck = json!({
        "job_id": job_id, "snapshot": snapshot, "dataset_id": dataset_id, "dataset_mount": mount, "target_subpath": target_subpath,
        "include": clean_include, "conflict_policy": conflict_policy,
        "files_total": files.len(), "files_new": new_files, "files_conflict": conflict_files, "conflicts_sample": conflicts_sample,
        "total_bytes": total_bytes, "new_bytes": new_bytes, "overwrite_bytes": overwrite_bytes, "rename_bytes": rename_bytes,
        "required_bytes": required_bytes, "free_bytes": free_bytes, "enough_space": enough,
        "quota_bytes": quota, "target_digest": digest, "target_exists": dest_root.exists(),
        "protected": true, "readonly": false, "same_filesystem_warning": same_filesystem_warning, "same_filesystem_note": same_filesystem_note
    });
    Ok((precheck, files, target_subpath, required_bytes))
}

pub async fn precheck_restore_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<RestorePrecheckReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    purge_expired_prechecks();
    let (precheck, _files, target_subpath, required_bytes) = compute_restore_precheck(
        &state,
        trace,
        &id,
        &body.snapshot,
        &body.dataset_id,
        &body.target_subpath,
        &body.include,
        &body.conflict_policy,
    )
    .await?;
    if !precheck["enough_space"].as_bool().unwrap_or(false) {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-RESTORE-SPACE",
            "目标空间不足",
            format!(
                "恢复需要 {} 字节可用空间（已按 1.1 倍预留并计入重命名临时开销），目标数据集当前仅剩 {} 字节",
                precheck["required_bytes"], precheck["free_bytes"]
            ),
        ));
    }
    let token: String = {
        let mut bytes = [0u8; 24];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    };
    let now = chrono::Utc::now();
    let expires = now + chrono::Duration::minutes(10);
    let expires_iso = expires.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let digest = precheck["target_digest"].as_str().unwrap_or("").to_string();
    {
        let mut map = restore_prechecks().lock().map_err(|_| internal(trace))?;
        map.insert(
            token.clone(),
            RestorePrecheckEntry {
                job_id: id.clone(),
                snapshot: body.snapshot.clone(),
                dataset_id: body.dataset_id.clone(),
                target_subpath,
                include: body.include.clone(),
                conflict_policy: body.conflict_policy.clone(),
                verify_checksum: body.verify_checksum,
                digest,
                required_bytes,
                expires_at: expires,
                expires_iso: expires_iso.clone(),
            },
        );
    }
    audit_action(&state, &headers, &ctx, "backup.restore.precheck", "backup_job", Some(&id), json!({"snapshot": body.snapshot, "dataset_id": body.dataset_id, "required_bytes": required_bytes, "files_total": precheck["files_total"]})).await;
    let mut out = precheck;
    out["precheck_token"] = json!(token);
    out["expires_at"] = json!(expires_iso);
    out["token_ttl_seconds"] = json!(600);
    Ok(Json(out))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRestoreReq {
    pub snapshot: String,
    pub dataset_id: String,
    #[serde(default)]
    pub target_subpath: String,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default = "default_conflict")]
    pub conflict_policy: String,
    #[serde(default = "default_true")]
    pub verify_checksum: bool,
    #[serde(default)]
    pub precheck_token: String,
    #[serde(default)]
    pub current_password: String,
}
fn default_conflict() -> String {
    "rename".into()
}

/// 恢复作业交给独立 worker 执行；入队失败时把作业标记为失败，避免永久悬挂。
async fn spawn_restore_worker(
    state: AppState,
    restore_id: String,
    owner_user_id: Option<&str>,
) -> Result<(), String> {
    match crate::task_queue::enqueue_owned(
        &state,
        "restore_job",
        json!({"restore_id": restore_id}),
        0,
        false,
        owner_user_id,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(error) => {
            let now = iso_now();
            let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?")
                .bind(error.chars().take(500).collect::<String>()).bind(&now).bind(&now).bind(&restore_id).execute(&state.pool).await;
            Err(error)
        }
    }
}

pub async fn create_restore_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<CreateRestoreReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    purge_expired_prechecks();
    if body.precheck_token.trim().len() != 48
        || !body.precheck_token.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(ApiError::new(
            trace,
            StatusCode::PRECONDITION_REQUIRED,
            "LINAS-RESTORE-PRECHECK",
            "需要先完成恢复前检查",
            "恢复前必须执行预检查并提交有效的 precheck_token",
        ));
    }
    let entry = {
        let mut map = restore_prechecks().lock().map_err(|_| internal(trace))?;
        match map.get(&body.precheck_token) {
            Some(e) if e.expires_at > chrono::Utc::now() => Some((
                e.job_id.clone(),
                e.snapshot.clone(),
                e.dataset_id.clone(),
                e.target_subpath.clone(),
                e.include.clone(),
                e.conflict_policy.clone(),
                e.verify_checksum,
                e.digest.clone(),
                e.required_bytes,
            )),
            Some(_) => {
                map.remove(&body.precheck_token);
                return Err(ApiError::new(
                    trace,
                    StatusCode::GONE,
                    "LINAS-RESTORE-EXPIRED",
                    "检查结果已过期",
                    "检查结果超过 10 分钟有效期，请重新检查",
                ));
            }
            None => None,
        }
    };
    let Some((p_job, p_snap, p_ds, p_sub, p_inc, p_policy, p_verify, p_digest, p_need)) = entry
    else {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-RESTORE-EXPIRED",
            "检查结果已过期",
            "检查结果不存在或已使用，请重新检查",
        ));
    };
    if p_job != id
        || p_snap != body.snapshot
        || p_ds != body.dataset_id
        || p_verify != body.verify_checksum
        || p_inc != body.include
        || p_policy != body.conflict_policy
        || {
            let s = body.target_subpath.trim();
            let normalized = if s.is_empty() {
                String::new()
            } else {
                s.trim_matches('/').to_string()
            };
            normalized != p_sub
        }
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-RESTORE-PARAM-CHANGED",
            "恢复参数与预检查不一致",
            "预检查后修改了恢复参数，请重新检查",
        ));
    }
    if body.current_password.is_empty()
        || ctx
            .user
            .password_hash
            .as_deref()
            .map(|h| !crate::crypto::verify_password(&body.current_password, h))
            .unwrap_or(true)
    {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-REAUTH-FAILED",
            "身份复核失败",
            "高影响恢复操作需要输入当前账户密码复核",
        ));
    }
    // 目标是否在预检查后被修改
    let (mount, readonly, locked): (String, i64, i64) =
        sqlx::query_as("SELECT mount_path, readonly, locked FROM storage_datasets WHERE id = ?")
            .bind(&body.dataset_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "数据集"))?;
    if readonly != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "目标数据集只读",
            "目标数据集处于只读状态，无法恢复",
        ));
    }
    if locked != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-LOCKED",
            "目标数据集已加密锁定",
            "请先解锁目标数据集后再恢复",
        ));
    }
    if let Some(reason) = restore_protected_target(&mount, &p_sub) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-RESTORE-PROTECTED",
            "恢复目标受保护",
            reason,
        ));
    }
    let mount_path = PathBuf::from(&mount);
    if !mount_path.is_dir() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "目标数据集挂载点不可用",
        ));
    }
    let dest_root = if p_sub.is_empty() {
        mount_path.clone()
    } else {
        mount_path.join(&p_sub)
    };
    let current_digest = restore_target_digest(&dest_root);
    if current_digest != p_digest {
        if let Ok(mut map) = restore_prechecks().lock() {
            map.remove(&body.precheck_token);
        }
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-RESTORE-TARGET-CHANGED",
            "目标在预检查后已变化",
            "恢复目标目录在预检查后发生了变更（文件或目录已改动），请重新检查",
        ));
    }
    let free_bytes = restore_free_bytes(&mount_path);
    if free_bytes < p_need {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-RESTORE-SPACE",
            "目标空间不足",
            format!("恢复仍需预留 {p_need} 字节，当前仅剩 {free_bytes} 字节"),
        ));
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM backup_restore_jobs WHERE dataset_id = ? AND status = 'running'",
    )
    .bind(&body.dataset_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(trace, "该数据集已有运行中的恢复任务"));
    }
    let restore_id = new_id();
    let pre_snapshot =
        crate::storage::create_restore_pre_snapshot(&state, &body.dataset_id, &restore_id)
            .await
            .map_err(|e| {
                ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-RESTORE-SNAPSHOT",
                    "创建恢复前快照失败",
                    e,
                )
            })?;
    let now = iso_now();
    let precheck_json = json!({"required_bytes": p_need, "target_digest": p_digest, "conflict_policy": p_policy, "target_subpath": p_sub, "include": p_inc, "pre_restore_snapshot": pre_snapshot}).to_string();
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    let inserted = sqlx::query("INSERT INTO backup_restore_jobs (id, job_id, target_id, snapshot_id, dataset_id, target_subpath, include_json, conflict_policy, verify_checksum, status, created_by, created_at, started_at, updated_at, precheck_token, precheck_json, pre_restore_snapshot, target_digest) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&restore_id).bind(&id).bind(row_str(&sqlx::query("SELECT target_id FROM backup_jobs WHERE id = ?").bind(&id).fetch_one(&state.pool).await.map_err(|_| internal(trace))?, "target_id"))
        .bind(&body.snapshot).bind(&body.dataset_id).bind(&p_sub).bind(json!(p_inc).to_string()).bind(&p_policy).bind(if p_verify {1} else {0})
        .bind(&ctx.user.id).bind(&now).bind(&now).bind(&now).bind(&body.precheck_token).bind(&precheck_json).bind(pre_snapshot.clone().unwrap_or_default()).bind(&p_digest)
        .execute(&mut *tx).await.map_err(|_| internal(trace))?;
    let _ = inserted;
    tx.commit().await.map_err(|_| internal(trace))?;
    if let Ok(mut map) = restore_prechecks().lock() {
        map.remove(&body.precheck_token);
    }
    if let Err(error) = crate::shares::sync_restore_protection(&state, trace).await {
        let now = iso_now();
        let message = format!("启用协议共享只读保护失败：{error}");
        let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?")
            .bind(message.chars().take(1000).collect::<String>()).bind(&now).bind(&now).bind(&restore_id).execute(&state.pool).await;
        let _ = crate::shares::sync_restore_protection(&state, trace).await;
        return Err(ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-RESTORE-PROTOCOL-LOCK",
            "无法锁定协议共享写入",
            error,
        ));
    }
    // 协议配置重载期间外部客户端仍可能写入；落锁后再次校验目标摘要，避免恢复覆盖新写入。
    if restore_target_digest(&dest_root) != p_digest {
        let now = iso_now();
        let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?")
            .bind("启用协议只读保护期间目标目录发生了变化").bind(&now).bind(&now).bind(&restore_id).execute(&state.pool).await;
        let _ = crate::shares::sync_restore_protection(&state, trace).await;
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-RESTORE-TARGET-CHANGED",
            "目标在预检查后已变化",
            "启用协议只读保护期间目标目录发生了变化，请等待写入结束后重新检查",
        ));
    }
    spawn_restore_worker(state.clone(), restore_id.clone(), Some(&ctx.user.id))
        .await
        .map_err(|error| {
            ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-TASK-ENQUEUE",
                "恢复任务入队失败",
                error,
            )
        })?;
    audit_action(&state, &headers, &ctx, "backup.restore.create", "backup_restore_job", Some(&restore_id), json!({"job_id": id, "snapshot": body.snapshot, "dataset_id": body.dataset_id, "target_subpath": p_sub, "conflict_policy": p_policy, "pre_restore_snapshot": pre_snapshot})).await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"id": restore_id, "status": "running", "pre_restore_snapshot": pre_snapshot})),
    ))
}

fn collect_regular_files(
    root: &std::path::Path,
    base: &std::path::Path,
    out: &mut Vec<(std::path::PathBuf, String)>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        if ty.is_dir() {
            collect_regular_files(&path, base, out)?;
        } else if ty.is_file() {
            if let Ok(rel) = path.strip_prefix(base) {
                out.push((path.clone(), rel.to_string_lossy().to_string()));
            }
        }
    }
    Ok(())
}

fn unique_restore_dest(dest: &std::path::Path) -> std::path::PathBuf {
    let parent = dest.parent().unwrap_or(std::path::Path::new("/"));
    let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = dest.extension().and_then(|s| s.to_str());
    for i in 1..10000 {
        let suffix = if i == 1 {
            " (恢复版本)".to_string()
        } else {
            format!(" (恢复版本 {i})")
        };
        let name = match ext {
            Some(e) => format!("{stem}{suffix}.{e}"),
            None => format!("{stem}{suffix}"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dest.to_path_buf()
}

fn sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    use std::io::Read;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

struct RestoreOwnerMap {
    uids: HashMap<i64, i64>,
    gids: HashSet<i64>,
    owner_uid: u32,
    owner_gid: u32,
    remapped: i64,
    acl_stripped: i64,
}
impl RestoreOwnerMap {
    async fn load(state: &AppState) -> Self {
        let mut uids = HashMap::new();
        if let Ok(rows) = sqlx::query("SELECT uid, gid FROM users WHERE status != 'deleting'")
            .fetch_all(&state.pool)
            .await
        {
            for r in rows {
                if let (Ok(u), Ok(g)) = (r.try_get::<i64, _>("uid"), r.try_get::<i64, _>("gid")) {
                    uids.insert(u, g);
                }
            }
        }
        let mut gids = HashSet::new();
        if let Ok(rows) = sqlx::query("SELECT gid FROM groups")
            .fetch_all(&state.pool)
            .await
        {
            for r in rows {
                if let Ok(g) = r.try_get::<i64, _>("gid") {
                    gids.insert(g);
                }
            }
        }
        // 不存在用户归属 Owner；Owner 账号缺失时退回当前运行用户 root(0)
        let owner = sqlx::query("SELECT uid, gid FROM users WHERE role = 'owner' AND status = 'active' ORDER BY created_at LIMIT 1").fetch_optional(&state.pool).await.ok().flatten();
        let (owner_uid, owner_gid) = owner
            .and_then(|r| {
                Some((
                    r.try_get::<i64, _>("uid").ok()? as u32,
                    r.try_get::<i64, _>("gid").ok()? as u32,
                ))
            })
            .unwrap_or((0, 0));
        Self {
            uids,
            gids,
            owner_uid,
            owner_gid,
            remapped: 0,
            acl_stripped: 0,
        }
    }
    fn apply(&mut self, path: &std::path::Path, md: &std::fs::Metadata) {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let src_uid = md.uid() as i64;
        let src_gid = md.gid() as i64;
        let (uid, gid, remapped) = if let Some(&fallback_gid) = self.uids.get(&src_uid) {
            let mapped_gid = if self.gids.contains(&src_gid) {
                src_gid as u32
            } else {
                fallback_gid as u32
            };
            (src_uid as u32, mapped_gid, false)
        } else {
            (self.owner_uid, self.owner_gid, true)
        };
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        let rc = unsafe { libc::lchown(cpath.as_ptr(), uid, gid) };
        if rc != 0 {
            tracing::warn!(path = %path.display(), error = %std::io::Error::last_os_error(), "restore chown failed");
        }
        if remapped {
            self.remapped += 1;
            let val = format!("{src_uid}:{src_gid}");
            let name = c"user.linas.orig_owner";
            let _ = unsafe {
                libc::setxattr(
                    cpath.as_ptr(),
                    name.as_ptr(),
                    val.as_ptr() as *const libc::c_void,
                    val.len(),
                    0,
                )
            };
        }
        // 清理无效用户的 ACL 规则：源 ACL 引用了本机不存在的 UID/GID 时移除对应条目
        let out = std::process::Command::new("getfacl")
            .args(["--numeric", "--omit-header", "-p"])
            .arg(path)
            .output();
        let Ok(out) = out else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut removals: Vec<String> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            let (default, rest) = match line.strip_prefix("default:") {
                Some(r) => (true, r),
                None => (false, line),
            };
            let mut it = rest.split(':');
            let tag = it.next().unwrap_or("");
            let id = it.next().unwrap_or("");
            let Ok(num) = id.parse::<i64>() else {
                continue;
            };
            let dangling = (tag == "user" && !self.uids.contains_key(&num))
                || (tag == "group" && !self.gids.contains(&num));
            if !dangling {
                continue;
            }
            let flag = if tag == "user" { "u" } else { "g" };
            let spec = if default {
                format!("d:{flag}:{num}")
            } else {
                format!("{flag}:{num}")
            };
            if !removals.contains(&spec) {
                removals.push(spec);
            }
        }
        if !removals.is_empty() {
            let mut cmd = std::process::Command::new("setfacl");
            for spec in &removals {
                cmd.arg("-x").arg(spec);
            }
            cmd.arg(path);
            if cmd.output().map(|o| o.status.success()).unwrap_or(false) {
                self.acl_stripped += removals.len() as i64;
            }
        }
    }
}

pub async fn execute_restore_job_public(state: AppState, restore_id: &str) {
    execute_restore_job(state, restore_id).await;
}

async fn execute_restore_job(state: AppState, restore_id: &str) {
    execute_restore_job_inner(state.clone(), restore_id).await;
    if let Err(error) = crate::shares::sync_restore_protection(&state, "restore-worker").await {
        tracing::error!(restore_id = %restore_id, error = %error, "refresh protocol read-only protection after restore failed");
    }
}

async fn execute_restore_job_inner(state: AppState, restore_id: &str) {
    let trace = "restore-worker";
    let note_fail = |message: String| {
        let state = state.clone();
        let rid = restore_id.to_string();
        async move {
            let now = iso_now();
            let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?")
            .bind(message.chars().take(1000).collect::<String>()).bind(&now).bind(&now).bind(&rid).execute(&state.pool).await;
        }
    };
    let job = match sqlx::query("SELECT job_id, target_id, snapshot_id, dataset_id, target_subpath, include_json, conflict_policy, verify_checksum FROM backup_restore_jobs WHERE id = ?").bind(restore_id).fetch_optional(&state.pool).await {
        Ok(Some(r)) => r, _ => { note_fail("恢复作业不存在".into()).await; return; }
    };
    let target_id = row_str(&job, "target_id");
    let dataset_id = row_str(&job, "dataset_id");
    let snapshot = row_str(&job, "snapshot_id");
    let target_subpath = row_str(&job, "target_subpath");
    let conflict_policy = row_str(&job, "conflict_policy");
    let verify_checksum = job.try_get::<i64, _>("verify_checksum").unwrap_or(1) != 0;
    let include: Vec<String> =
        serde_json::from_str(&row_str(&job, "include_json")).unwrap_or_default();
    let mount: String =
        match sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
            .bind(&dataset_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(m)) => m,
            _ => {
                note_fail("目标数据集不存在".into()).await;
                return;
            }
        };
    let mount_path = std::path::PathBuf::from(&mount);
    let Ok(canonical_mount) = std::fs::canonicalize(&mount_path) else {
        note_fail("目标数据集挂载点不可用".into()).await;
        return;
    };
    let tmp = mount_path.join(format!(".linas-restore-{restore_id}"));
    let dest_root = mount_path.join(&target_subpath);
    if let Err(e) = std::fs::create_dir_all(&dest_root) {
        note_fail(format!("创建恢复目标目录失败：{e}")).await;
        return;
    }
    let Ok(canonical_dest_root) = std::fs::canonicalize(&dest_root) else {
        note_fail("无法解析恢复目标目录".into()).await;
        return;
    };
    if !canonical_dest_root.starts_with(&canonical_mount) {
        note_fail("恢复目标路径越界".into()).await;
        return;
    }
    let target = match sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(&target_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        _ => {
            note_fail("备份目标不存在".into()).await;
            return;
        }
    };
    let mut rt = match build_runtime(&state, &target, trace).await {
        Ok(rt) => rt,
        Err(e) => {
            note_fail(format!("备份目标不可用：{}", e.detail)).await;
            return;
        }
    };
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let mut args = global_repo_args(&rt);
    args.extend([
        "restore".into(),
        "--no-lock".into(),
        snapshot.clone(),
        "--target".into(),
        tmp.to_string_lossy().to_string(),
    ]);
    let mount_clean = mount.trim_end_matches('/').to_string();
    let patterns: Vec<String> = if include.is_empty() {
        vec![mount_clean.clone()]
    } else {
        include
            .iter()
            .map(|p| format!("{mount_clean}/{}", p.trim_matches('/')))
            .collect()
    };
    for pat in &patterns {
        args.extend(["--include".into(), pat.clone()]);
    }
    let res = restic_exec(
        &rt.env,
        &args,
        Some(&format!("{}\n", rt.password)),
        12 * 3600,
    )
    .await;
    let cancelled_flag = || {
        let state = state.clone();
        let rid = restore_id.to_string();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT cancel_requested FROM backup_restore_jobs WHERE id = ?",
            )
            .bind(&rid)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
                != 0
        }
    };
    if cancelled_flag().await {
        let _ = std::fs::remove_dir_all(&tmp);
        let now = iso_now();
        let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'canceled', error = '用户已取消恢复', finished_at = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(restore_id).execute(&state.pool).await;
        return;
    }
    match res {
        Ok((false, _, stderr)) => {
            let _ = std::fs::remove_dir_all(&tmp);
            note_fail(format!(
                "restic 恢复失败：{}",
                stderr.trim().chars().take(500).collect::<String>()
            ))
            .await;
            return;
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            note_fail(format!("恢复工具不可用：{e}")).await;
            return;
        }
        Ok((true, _, _)) => {}
    }
    let source_root = tmp.join(mount.trim_start_matches('/'));
    if !source_root.is_dir() {
        let _ = std::fs::remove_dir_all(&tmp);
        note_fail("恢复点中没有所选路径".into()).await;
        return;
    }
    let mut files = Vec::new();
    if let Err(e) = collect_regular_files(&source_root, &source_root, &mut files) {
        let _ = std::fs::remove_dir_all(&tmp);
        note_fail(format!("枚举恢复文件失败：{e}")).await;
        return;
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    let mut restored_files = 0i64;
    let mut restored_bytes = 0i64;
    let mut skipped_files = 0i64;
    let mut failed_files = 0i64;
    let mut failed_list: Vec<Value> = Vec::new();
    let mut space_exhausted = false;
    let is_enospc = |e: &std::io::Error| {
        e.raw_os_error() == Some(28) || matches!(e.kind(), std::io::ErrorKind::StorageFull)
    };
    let overwrite_backup_root = mount_path.join("restore_overwrites").join(restore_id);
    let mut owner_map = RestoreOwnerMap::load(&state).await;
    for (idx, (src, rel)) in files.iter().enumerate() {
        if cancelled_flag().await {
            let _ = std::fs::remove_dir_all(&tmp);
            let now = iso_now();
            let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'canceled', error = '用户已取消恢复', restored_files = ?, restored_bytes = ?, skipped_files = ?, failed_files = ?, failed_json = ?, finished_at = ?, updated_at = ? WHERE id = ?")
                .bind(restored_files).bind(restored_bytes).bind(skipped_files).bind(failed_files).bind(json!(&failed_list[..failed_list.len().min(200)]).to_string()).bind(&now).bind(&now).bind(restore_id).execute(&state.pool).await;
            return;
        }
        if idx % 20 == 0 {
            let now = iso_now();
            let _ = sqlx::query("UPDATE backup_restore_jobs SET restored_files = ?, restored_bytes = ?, skipped_files = ?, failed_files = ?, updated_at = ? WHERE id = ?")
                .bind(restored_files).bind(restored_bytes).bind(skipped_files).bind(failed_files).bind(&now).bind(restore_id).execute(&state.pool).await;
        }
        let mut dest = dest_root.join(rel);
        if dest.exists() {
            match conflict_policy.as_str() {
                "skip" => {
                    skipped_files += 1;
                    continue;
                }
                "rename" => {
                    dest = unique_restore_dest(&dest);
                }
                "overwrite" => {
                    let backup_dest = overwrite_backup_root.join(rel);
                    if let Some(p) = backup_dest.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    if let Err(e) = std::fs::copy(&dest, &backup_dest) {
                        failed_files += 1;
                        failed_list.push(
                            json!({"path": rel, "error": format!("保留被覆盖文件失败：{e}")}),
                        );
                        if is_enospc(&e) {
                            space_exhausted = true;
                            break;
                        }
                        continue;
                    }
                }
                _ => {}
            }
        }
        let Some(parent) = dest.parent() else {
            failed_files += 1;
            continue;
        };
        if let Err(e) = std::fs::create_dir_all(parent) {
            failed_files += 1;
            failed_list.push(json!({"path": rel, "error": format!("创建目录失败：{e}")}));
            continue;
        }
        let size = std::fs::metadata(src).map(|m| m.len() as i64).unwrap_or(0);
        let src_md = std::fs::symlink_metadata(src).ok();
        let tmp_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| format!(".{n}.linas-part-{restore_id}"))
            .unwrap_or_else(|| format!(".linas-part-{restore_id}"));
        let tmp_dest = parent.join(tmp_name);
        if verify_checksum {
            let src_hash = match sha256_file(src) {
                Ok(h) => h,
                Err(e) => {
                    failed_files += 1;
                    failed_list.push(json!({"path": rel, "error": format!("校验读取失败：{e}")}));
                    continue;
                }
            };
            if let Err(e) = std::fs::copy(src, &tmp_dest) {
                let _ = std::fs::remove_file(&tmp_dest);
                failed_files += 1;
                failed_list.push(json!({"path": rel, "error": format!("写入目标失败：{e}")}));
                if is_enospc(&e) {
                    space_exhausted = true;
                    break;
                }
                continue;
            }
            match sha256_file(&tmp_dest) {
                Ok(dst_hash) if dst_hash == src_hash => {}
                Ok(_) => {
                    failed_files += 1;
                    failed_list.push(json!({"path": rel, "error": "恢复后哈希不一致"}));
                    let _ = std::fs::remove_file(&tmp_dest);
                    continue;
                }
                Err(e) => {
                    failed_files += 1;
                    failed_list.push(json!({"path": rel, "error": format!("校验目标失败：{e}")}));
                    let _ = std::fs::remove_file(&tmp_dest);
                    continue;
                }
            }
            // 单文件原子替换：校验通过的临时文件同目录 rename 到目标路径
            if let Err(e) = std::fs::rename(&tmp_dest, &dest) {
                let _ = std::fs::remove_file(&tmp_dest);
                failed_files += 1;
                failed_list.push(json!({"path": rel, "error": format!("原子替换目标失败：{e}")}));
                continue;
            }
        } else {
            let moved = std::fs::rename(src, &dest).is_ok();
            if !moved {
                if let Err(e) = std::fs::copy(src, &tmp_dest) {
                    let _ = std::fs::remove_file(&tmp_dest);
                    failed_files += 1;
                    failed_list.push(json!({"path": rel, "error": format!("写入目标失败：{e}")}));
                    if is_enospc(&e) {
                        space_exhausted = true;
                        break;
                    }
                    continue;
                }
                if let Err(e) = std::fs::rename(&tmp_dest, &dest) {
                    let _ = std::fs::remove_file(&tmp_dest);
                    failed_files += 1;
                    failed_list
                        .push(json!({"path": rel, "error": format!("原子替换目标失败：{e}")}));
                    continue;
                }
            }
        }
        if let Some(md) = src_md.as_ref() {
            owner_map.apply(&dest, md);
        }
        restored_files += 1;
        restored_bytes += size;
        if failed_list.len() >= 200 { /* 失败清单只保留前 200 条，计数仍完整 */ }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    let now = iso_now();
    let status = if failed_files > 0 {
        "failed"
    } else {
        "success"
    };
    let mut error = if space_exhausted {
        format!(
            "目标空间不足，恢复已停止（已恢复 {restored_files} 个文件保留在目标目录，失败 {failed_files} 个；剩余文件未处理，请释放空间后使用重试）"
        )
    } else if failed_files > 0 {
        format!("{failed_files} 个文件恢复失败，已恢复文件保留在目标目录")
    } else {
        String::new()
    };
    if owner_map.remapped > 0 {
        error.push_str(&format!(
            "；{} 个文件的原属主不存在，已归属 Owner/manage 并记录 user.linas.orig_owner",
            owner_map.remapped
        ));
    }
    if owner_map.acl_stripped > 0 {
        error.push_str(&format!(
            "；已移除 {} 条无效用户的 ACL 规则",
            owner_map.acl_stripped
        ));
    }
    let _ = sqlx::query("UPDATE backup_restore_jobs SET status = ?, restored_files = ?, restored_bytes = ?, skipped_files = ?, failed_files = ?, failed_json = ?, error = ?, owner_remapped = ?, acl_stripped = ?, finished_at = ?, updated_at = ? WHERE id = ?")
        .bind(status).bind(restored_files).bind(restored_bytes).bind(skipped_files).bind(failed_files).bind(json!(&failed_list[..failed_list.len().min(200)]).to_string()).bind(error).bind(owner_map.remapped).bind(owner_map.acl_stripped).bind(&now).bind(&now).bind(restore_id).execute(&state.pool).await;
}

pub async fn list_restore_jobs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let job_filter = q.get("job_id").filter(|s| !s.is_empty()).cloned();
    let sql = if job_filter.is_some() {
        "SELECT r.id, r.job_id, j.name AS job_name, r.snapshot_id, r.dataset_id, d.name AS dataset_name, r.target_subpath, r.include_json, r.conflict_policy, r.status, r.restored_files, r.restored_bytes, r.skipped_files, r.failed_files, r.failed_json, r.attempt, r.error, r.created_at, r.finished_at, r.cancel_requested, r.pre_restore_snapshot, r.owner_remapped, r.acl_stripped, r.target_digest, r.precheck_json, r.created_by, u.username AS created_by_name FROM backup_restore_jobs r LEFT JOIN backup_jobs j ON j.id = r.job_id LEFT JOIN storage_datasets d ON d.id = r.dataset_id LEFT JOIN users u ON u.id = r.created_by WHERE r.job_id = ? ORDER BY r.created_at DESC LIMIT 200"
    } else {
        "SELECT r.id, r.job_id, j.name AS job_name, r.snapshot_id, r.dataset_id, d.name AS dataset_name, r.target_subpath, r.include_json, r.conflict_policy, r.status, r.restored_files, r.restored_bytes, r.skipped_files, r.failed_files, r.failed_json, r.attempt, r.error, r.created_at, r.finished_at, r.cancel_requested, r.pre_restore_snapshot, r.owner_remapped, r.acl_stripped, r.target_digest, r.precheck_json, r.created_by, u.username AS created_by_name FROM backup_restore_jobs r LEFT JOIN backup_jobs j ON j.id = r.job_id LEFT JOIN storage_datasets d ON d.id = r.dataset_id LEFT JOIN users u ON u.id = r.created_by ORDER BY r.created_at DESC LIMIT 200"
    };
    let mut query = sqlx::query(sql);
    if let Some(j) = &job_filter {
        query = query.bind(j);
    }
    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r, "id"), "job_id": row_str(&r, "job_id"), "job_name": row_opt_str(&r, "job_name"), "snapshot_id": row_str(&r, "snapshot_id"),
        "dataset_id": row_str(&r, "dataset_id"), "dataset_name": row_opt_str(&r, "dataset_name"), "target_subpath": row_str(&r, "target_subpath"),
        "include": serde_json::from_str::<Value>(&row_str(&r, "include_json")).unwrap_or(json!([])), "conflict_policy": row_str(&r, "conflict_policy"),
        "status": row_str(&r, "status"), "restored_files": r.try_get::<i64, _>("restored_files").unwrap_or(0), "restored_bytes": r.try_get::<i64, _>("restored_bytes").unwrap_or(0),
        "skipped_files": r.try_get::<i64, _>("skipped_files").unwrap_or(0), "failed_files": r.try_get::<i64, _>("failed_files").unwrap_or(0),
        "failed_items": serde_json::from_str::<Value>(&row_str(&r, "failed_json")).unwrap_or(json!([])), "attempt": r.try_get::<i64, _>("attempt").unwrap_or(1),
        "error": row_str(&r, "error"), "created_at": row_str(&r, "created_at"), "finished_at": row_opt_str(&r, "finished_at"),
        "cancel_requested": r.try_get::<i64, _>("cancel_requested").unwrap_or(0) != 0,
        "pre_restore_snapshot": row_str(&r, "pre_restore_snapshot"),
        "owner_remapped": r.try_get::<i64, _>("owner_remapped").unwrap_or(0),
        "acl_stripped": r.try_get::<i64, _>("acl_stripped").unwrap_or(0),
        "target_digest": row_str(&r, "target_digest"),
        "created_by": row_str(&r, "created_by"), "created_by_name": row_opt_str(&r, "created_by_name"),
        "precheck": serde_json::from_str::<Value>(&row_str(&r, "precheck_json")).unwrap_or(json!({}))
    })).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn get_restore_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    require_cap(&ctx, &req.0, "monitor.read")?;
    let rows = list_restore_jobs(
        State(state),
        Extension(req),
        ctx,
        axum::extract::Query(HashMap::new()),
    )
    .await?
    .0;
    let item = rows["items"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|v| v["id"].as_str() == Some(id.as_str()))
                .cloned()
        })
        .ok_or_else(|| nf("get-restore", "恢复作业"))?;
    Ok(Json(item))
}

pub async fn cancel_restore_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let row = sqlx::query("SELECT status FROM backup_restore_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "恢复作业"))?;
    if row_str(&row, "status") != "running" {
        return Err(ApiError::conflict(trace, "仅运行中的恢复可以取消"));
    }
    let now = iso_now();
    sqlx::query("UPDATE backup_restore_jobs SET cancel_requested = 1, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.restore.cancel",
        "backup_restore_job",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"cancel_requested": true, "id": id})))
}

pub async fn retry_restore_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    let row = sqlx::query("SELECT job_id, target_id, snapshot_id, dataset_id, target_subpath, include_json, conflict_policy, verify_checksum, status, attempt, failed_json FROM backup_restore_jobs WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "恢复作业"))?;
    if !matches!(row_str(&row, "status").as_str(), "failed" | "canceled") {
        return Err(ApiError::conflict(trace, "仅失败或已取消的恢复可以重试"));
    }
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM backup_restore_jobs WHERE dataset_id = ? AND status = 'running'",
    )
    .bind(row_str(&row, "dataset_id"))
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(trace, "该数据集已有运行中的恢复任务"));
    }
    let (mount, readonly, locked): (String, i64, i64) =
        sqlx::query_as("SELECT mount_path, readonly, locked FROM storage_datasets WHERE id = ?")
            .bind(row_str(&row, "dataset_id"))
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace, "数据集"))?;
    if readonly != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "目标数据集只读",
            "目标数据集处于只读状态，无法恢复",
        ));
    }
    if locked != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-LOCKED",
            "目标数据集已加密锁定",
            "请先解锁目标数据集后再恢复",
        ));
    }
    if let Some(reason) = restore_protected_target(&mount, &row_str(&row, "target_subpath")) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-RESTORE-PROTECTED",
            "恢复目标受保护",
            reason,
        ));
    }
    let new_id = new_id();
    let now = iso_now();
    let attempt = row.try_get::<i64, _>("attempt").unwrap_or(1) + 1;
    let failed_items: Value =
        serde_json::from_str(&row_str(&row, "failed_json")).unwrap_or(json!([]));
    let original_include: Vec<String> =
        serde_json::from_str(&row_str(&row, "include_json")).unwrap_or_default();
    let retry_include: Vec<String> =
        if failed_items.as_array().is_some_and(|a| !a.is_empty()) && !original_include.is_empty() {
            failed_items
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v["path"].as_str().map(str::to_string))
                .collect()
        } else {
            original_include
        };
    let pre_snapshot =
        crate::storage::create_restore_pre_snapshot(&state, &row_str(&row, "dataset_id"), &new_id)
            .await
            .map_err(|e| {
                ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-RESTORE-SNAPSHOT",
                    "创建恢复前快照失败",
                    e,
                )
            })?;
    sqlx::query("INSERT INTO backup_restore_jobs (id, job_id, target_id, snapshot_id, dataset_id, target_subpath, include_json, conflict_policy, verify_checksum, status, attempt, created_by, created_at, started_at, updated_at, pre_restore_snapshot, precheck_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?)")
        .bind(&new_id).bind(row_str(&row, "job_id")).bind(row_str(&row, "target_id")).bind(row_str(&row, "snapshot_id")).bind(row_str(&row, "dataset_id")).bind(row_str(&row, "target_subpath")).bind(json!(retry_include).to_string()).bind(row_str(&row, "conflict_policy")).bind(row.try_get::<i64, _>("verify_checksum").unwrap_or(1)).bind(attempt).bind(&ctx.user.id).bind(&now).bind(&now).bind(&now).bind(pre_snapshot.clone().unwrap_or_default()).bind(json!({"retry_of": id, "pre_restore_snapshot": pre_snapshot}).to_string())
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = crate::shares::sync_restore_protection(&state, trace).await {
        let now = iso_now();
        let message = format!("启用协议共享只读保护失败：{error}");
        let _ = sqlx::query("UPDATE backup_restore_jobs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?")
            .bind(message.chars().take(1000).collect::<String>()).bind(&now).bind(&now).bind(&new_id).execute(&state.pool).await;
        let _ = crate::shares::sync_restore_protection(&state, trace).await;
        return Err(ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-RESTORE-PROTOCOL-LOCK",
            "无法锁定协议共享写入",
            error,
        ));
    }
    spawn_restore_worker(state.clone(), new_id.clone(), Some(&ctx.user.id))
        .await
        .map_err(|error| {
            ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-TASK-ENQUEUE",
                "恢复任务入队失败",
                error,
            )
        })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.restore.retry",
        "backup_restore_job",
        Some(&new_id),
        json!({"previous_id": id, "attempt": attempt}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"id": new_id, "attempt": attempt, "status": "running"})),
    ))
}

fn restore_boot_time() -> &'static String {
    static BOOT: OnceLock<String> = OnceLock::new();
    BOOT.get_or_init(|| iso_now())
}

/// 服务重启后，上次进程遗留的 running 恢复作业已无 worker 执行，统一标记为失败（interrupted），允许用户重试。
pub async fn reconcile_interrupted_restores(state: &AppState) {
    let boot = restore_boot_time().clone();
    // 恢复作业现在由独立 linas-worker 执行，会跨 linasd 重启继续运行；
    // 只有仍在运行且队列中已没有对应任务（queued/running）的才判定为中断。
    let rows = match sqlx::query("SELECT id, dataset_id FROM backup_restore_jobs r WHERE r.status = 'running' AND r.started_at < ? AND NOT EXISTS (SELECT 1 FROM durable_tasks t WHERE t.kind = 'restore_job' AND t.state IN ('queued','running') AND json_extract(t.payload_json, '$.restore_id') = r.id)").bind(&boot).fetch_all(&state.pool).await { Ok(r) => r, Err(e) => { tracing::warn!(error = %e, "reconcile interrupted restores query failed"); return; } };
    let now = iso_now();
    let mut released = false;
    for r in rows {
        let id = row_str(&r, "id");
        if let Ok(res) = sqlx::query("UPDATE backup_restore_jobs SET status = 'failed', error = '服务重启导致恢复中断（interrupted），已恢复文件可能不完整，请检查目标后重试', finished_at = ?, updated_at = ? WHERE id = ? AND status = 'running'")
            .bind(&now).bind(&now).bind(&id).execute(&state.pool).await {
            if res.rows_affected() > 0 { tracing::warn!(restore_id = %id, "restore job interrupted by service restart"); released = true; }
        }
    }
    if released {
        if let Err(error) = crate::shares::sync_restore_protection(state, "restore-reconcile").await
        {
            tracing::error!(error = %error, "refresh protocol read-only protection after interrupted restore failed");
        }
    }
}

pub async fn download_restore_failures(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let row = sqlx::query(
        "SELECT failed_json, failed_files, status FROM backup_restore_jobs WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace, "恢复作业"))?;
    let items: Value = serde_json::from_str(&row_str(&row, "failed_json")).unwrap_or(json!([]));
    let fmt = q.get("format").map(|s| s.as_str()).unwrap_or("json");
    if fmt == "csv" {
        let mut csv = String::from("path,error\n");
        for it in items.as_array().into_iter().flatten() {
            let path = it["path"].as_str().unwrap_or("").replace('"', "\"\"");
            let err = it["error"].as_str().unwrap_or("").replace('"', "\"\"");
            csv.push_str(&format!("\"{path}\",\"{err}\"\n"));
        }
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"linas-restore-failures-{id}.csv\""),
            )
            .body(Body::from(csv))
            .map_err(|_| internal(trace))?)
    } else {
        Ok(Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/json; charset=utf-8").header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"linas-restore-failures-{id}.json\"")).body(Body::from(json!({"id": id, "status": row_str(&row, "status"), "failed_files": row.try_get::<i64, _>("failed_files").unwrap_or(0), "truncated": row.try_get::<i64, _>("failed_files").unwrap_or(0) > items.as_array().map(|a| a.len() as i64).unwrap_or(0), "items": items}).to_string())).map_err(|_| internal(trace))?)
    }
}

// ---------------- 备份校验与恢复演练 ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyReq {
    pub mode: String,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default = "default_samples")]
    pub sample_files: usize,
}
fn default_samples() -> usize {
    20
}

pub async fn create_verify_report(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<VerifyReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "backup.manage")?;
    if !matches!(body.mode.as_str(), "quick" | "subset5" | "full" | "drill") {
        return Err(ApiError::field(
            trace,
            "mode",
            "mode 允许 quick、subset5、full、drill",
        ));
    }
    if body.sample_files == 0 || body.sample_files > 1000 {
        return Err(ApiError::field(
            trace,
            "sample_files",
            "抽样文件数允许 1–1000",
        ));
    }
    if let Some(s) = &body.snapshot {
        if s.is_empty() || s.len() > 128 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ApiError::field(
                trace,
                "snapshot",
                "快照 ID 必须是十六进制字符串",
            ));
        }
    }
    let job = sqlx::query("SELECT target_id FROM backup_jobs WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace, "备份任务"))?;
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM backup_verify_reports WHERE job_id = ? AND status = 'running'",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    if running > 0 {
        return Err(ApiError::conflict(trace, "该任务已有运行中的校验"));
    }
    let report_id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO backup_verify_reports (id, job_id, target_id, mode, status, snapshot_id, operator_id, created_at) VALUES (?, ?, ?, ?, 'running', ?, ?, ?)")
        .bind(&report_id).bind(&id).bind(row_str(&job, "target_id")).bind(&body.mode).bind(&body.snapshot).bind(&ctx.user.id).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = crate::task_queue::enqueue(&state, "backup_verify", json!({"report_id": report_id, "job_id": id, "mode": body.mode, "snapshot": body.snapshot, "sample_files": body.sample_files}), 0, false).await {
        let _ = sqlx::query("UPDATE backup_verify_reports SET status = 'failed' WHERE id = ?").bind(&report_id).execute(&state.pool).await;
        return Err(ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-TASK-ENQUEUE", "任务入队失败", error));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "backup.verify.start",
        "backup_job",
        Some(&id),
        json!({"report_id": report_id, "mode": body.mode}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"id": report_id, "status": "running", "mode": body.mode})),
    ))
}

async fn restic_dump_file(
    rt: &TargetRuntime,
    snapshot: &str,
    path: &str,
    dest: &std::path::Path,
    timeout_secs: u64,
) -> Result<(), String> {
    let mut args = global_repo_args(rt);
    args.extend(["dump".into(), snapshot.to_string(), path.to_string()]);
    let mut cmd = restic_cmd(&rt.env, &args);
    cmd.stdin(Stdio::piped()).stdout(Stdio::from(
        std::fs::File::create(dest).map_err(|e| format!("创建演练沙箱文件失败：{e}"))?,
    ));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动 restic dump: {e}"))?;
    if let Some(mut pipe) = child.stdin.take() {
        let _ = pipe
            .write_all(format!("{}\n", rt.password).as_bytes())
            .await;
    }
    let status = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait())
        .await
        .map_err(|_| "restit dump 超时".to_string())?
        .map_err(|e| format!("等待 restic dump 失败：{e}"))?;
    if !status.success() {
        return Err("restic dump 失败".into());
    }
    Ok(())
}

pub async fn execute_verify_public(
    state: AppState,
    report_id: &str,
    job_id: &str,
    mode: &str,
    snapshot_req: Option<&str>,
    sample_files: usize,
) {
    execute_verify(state, report_id, job_id, mode, snapshot_req, sample_files).await;
}

async fn execute_verify(
    state: AppState,
    report_id: &str,
    job_id: &str,
    mode: &str,
    snapshot_req: Option<&str>,
    sample_files: usize,
) {
    let started = std::time::Instant::now();
    let finish = |status: &'static str,
                  checked: i64,
                  pct: f64,
                  missing: i64,
                  hash_errors: i64,
                  restored_ok: i64,
                  restored_failed: i64,
                  failed: Vec<Value>,
                  summary: String| {
        let state = state.clone();
        let rid = report_id.to_string();
        async move {
            let now = iso_now();
            let _ = sqlx::query("UPDATE backup_verify_reports SET status = ?, checked_objects = ?, data_read_pct = ?, missing_blobs = ?, hash_errors = ?, restored_ok = ?, restored_failed = ?, failed_files_json = ?, duration_ms = ?, summary = ?, finished_at = ? WHERE id = ?")
            .bind(status).bind(checked).bind(pct).bind(missing).bind(hash_errors).bind(restored_ok).bind(restored_failed).bind(json!(failed).to_string()).bind(started.elapsed().as_millis() as i64).bind(summary).bind(&now).bind(&rid).execute(&state.pool).await;
        }
    };
    let target_row =
        match sqlx::query("SELECT target_id, dataset_ids_json FROM backup_jobs WHERE id = ?")
            .bind(job_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(j)) => j,
            _ => {
                finish(
                    "failed",
                    0,
                    0.0,
                    0,
                    0,
                    0,
                    0,
                    vec![],
                    "备份任务不存在".into(),
                )
                .await;
                return;
            }
        };
    let target_id = row_str(&target_row, "target_id");
    let target = match sqlx::query(
        "SELECT id, name, kind, config_json, password_enc FROM backup_targets WHERE id = ?",
    )
    .bind(&target_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(t)) => t,
        _ => {
            finish(
                "failed",
                0,
                0.0,
                0,
                0,
                0,
                0,
                vec![],
                "备份目标不存在".into(),
            )
            .await;
            return;
        }
    };
    let mut rt = match build_runtime(&state, &target, "verify-worker").await {
        Ok(rt) => rt,
        Err(e) => {
            finish(
                "failed",
                0,
                0.0,
                0,
                0,
                0,
                0,
                vec![],
                format!("备份目标不可用：{}", e.detail),
            )
            .await;
            return;
        }
    };
    rt.env
        .push(("RESTIC_REPOSITORY".into(), rt.repository.clone()));
    let prefix = global_repo_args(&rt);
    if mode == "drill" {
        let mut ls_args = prefix.clone();
        ls_args.extend(["snapshots".into(), "--json".into()]);
        let (ok, stdout, stderr) =
            match restic_exec(&rt.env, &ls_args, Some(&format!("{}\n", rt.password)), 120).await {
                Ok(v) => v,
                Err(e) => {
                    finish("failed", 0, 0.0, 0, 0, 0, 0, vec![], e).await;
                    return;
                }
            };
        if !ok {
            finish(
                "failed",
                0,
                0.0,
                0,
                0,
                0,
                0,
                vec![],
                format!(
                    "读取仓库快照失败：{}",
                    stderr.trim().chars().take(300).collect::<String>()
                ),
            )
            .await;
            return;
        }
        let snaps: Value = serde_json::from_str(&stdout).unwrap_or(json!([]));
        let chosen = if let Some(req) = snapshot_req {
            snaps.as_array().and_then(|a| {
                a.iter()
                    .find(|s| {
                        s["id"]
                            .as_str()
                            .is_some_and(|sid| sid == req || sid.starts_with(req))
                            || s["short_id"].as_str() == Some(req)
                    })
                    .cloned()
            })
        } else {
            snaps.as_array().and_then(|a| {
                let mut v = a.clone();
                v.sort_by(|x, y| {
                    y["time"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(x["time"].as_str().unwrap_or(""))
                });
                v.first().cloned()
            })
        };
        let Some(chosen) = chosen else {
            finish(
                "failed",
                0,
                0.0,
                0,
                0,
                0,
                0,
                vec![],
                "仓库中没有可用于演练的恢复点".into(),
            )
            .await;
            return;
        };
        let snap_id = chosen["id"].as_str().unwrap_or("").to_string();
        let _ = sqlx::query("UPDATE backup_verify_reports SET snapshot_id = ? WHERE id = ?")
            .bind(&snap_id)
            .bind(report_id)
            .execute(&state.pool)
            .await;
        let mut list_args = prefix.clone();
        list_args.extend(["ls".into(), "--json".into(), snap_id.clone()]);
        let (ok, listing, stderr) = match restic_exec(
            &rt.env,
            &list_args,
            Some(&format!("{}\n", rt.password)),
            180,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                finish("failed", 0, 0.0, 0, 0, 0, 0, vec![], e).await;
                return;
            }
        };
        if !ok {
            finish(
                "failed",
                0,
                0.0,
                0,
                0,
                0,
                0,
                vec![],
                format!(
                    "读取恢复点文件清单失败：{}",
                    stderr.trim().chars().take(300).collect::<String>()
                ),
            )
            .await;
            return;
        }
        let mount: Option<String> = {
            let ds_ids: Vec<String> =
                serde_json::from_str(&row_str(&target_row, "dataset_ids_json")).unwrap_or_default();
            if let Some(ds) = ds_ids.first() {
                sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?")
                    .bind(ds)
                    .fetch_optional(&state.pool)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            }
        };
        let mut candidates: Vec<(String, i64)> = Vec::new();
        for line in listing.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if v["type"].as_str() != Some("file") {
                continue;
            }
            let size = v["size"].as_i64().unwrap_or(0);
            if size > 1024 * 1024 * 1024 {
                continue;
            }
            let path = v["path"].as_str().unwrap_or("").to_string();
            if path.is_empty() {
                continue;
            }
            if let Some(m) = &mount {
                if !path.starts_with(&format!("{}/", m.trim_end_matches('/'))) {
                    continue;
                }
            }
            candidates.push((path, size));
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut selected = Vec::new();
        let mut total_bytes = 0i64;
        for c in candidates {
            if selected.len() >= sample_files {
                break;
            }
            if total_bytes + c.1 > 5 * 1024 * 1024 * 1024 {
                continue;
            }
            total_bytes += c.1;
            selected.push(c);
        }
        if selected.is_empty() {
            finish(
                "warning",
                0,
                0.0,
                0,
                0,
                0,
                0,
                vec![],
                "恢复点中没有符合抽样条件的普通文件".into(),
            )
            .await;
            return;
        }
        let sandbox = std::path::PathBuf::from("/system-data/backups/.verify").join(report_id);
        let _ = std::fs::create_dir_all(&sandbox);
        let mut ok_count = 0i64;
        let mut fail_count = 0i64;
        let mut failed = Vec::new();
        for (idx, (path, _size)) in selected.iter().enumerate() {
            let dest = sandbox.join(format!("sample-{idx}.bin"));
            match restic_dump_file(&rt, &snap_id, path, &dest, 300).await {
                Ok(()) => match sha256_file(&dest) {
                    Ok(_h) => ok_count += 1,
                    Err(e) => {
                        fail_count += 1;
                        failed
                            .push(json!({"path": path, "error": format!("校验沙箱文件失败：{e}")}));
                    }
                },
                Err(e) => {
                    fail_count += 1;
                    failed.push(json!({"path": path, "error": e}));
                }
            }
            let _ = std::fs::remove_file(&dest);
        }
        let _ = std::fs::remove_dir_all(&sandbox);
        let status = if fail_count > 0 { "failed" } else { "success" };
        let summary = format!(
            "恢复演练抽样 {} 个文件，成功 {}，失败 {}",
            selected.len(),
            ok_count,
            fail_count
        );
        finish(
            status,
            selected.len() as i64,
            100.0,
            0,
            0,
            ok_count,
            fail_count,
            failed,
            summary,
        )
        .await;
        return;
    }
    let mut args = prefix.clone();
    args.push("check".into());
    let pct = match mode {
        "full" => {
            args.push("--read-data".into());
            100.0
        }
        "subset5" => {
            args.push("--read-data-subset=5%".into());
            5.0
        }
        _ => 0.0,
    };
    let (ok, _stdout, stderr) = match restic_exec(
        &rt.env,
        &args,
        Some(&format!("{}\n", rt.password)),
        12 * 3600,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            finish("failed", 0, pct, 0, 0, 0, 0, vec![], e).await;
            return;
        }
    };
    let mut snaps_args = prefix.clone();
    snaps_args.extend(["snapshots".into(), "--json".into()]);
    let checked = restic_exec(
        &rt.env,
        &snaps_args,
        Some(&format!("{}\n", rt.password)),
        120,
    )
    .await
    .ok()
    .and_then(|(ok, out, _)| {
        if ok {
            serde_json::from_str::<Value>(&out).ok()
        } else {
            None
        }
    })
    .and_then(|v| v.as_array().map(|a| a.len() as i64))
    .unwrap_or(0);
    let lower = stderr.to_lowercase();
    let missing = lower.matches("missing").count() as i64;
    let hash_errors = lower.matches("hash").count() as i64;
    let summary = if ok {
        format!(
            "校验通过（{}）",
            match mode {
                "quick" => "元数据与索引",
                "subset5" => "抽样 5% 数据块",
                _ => "全量数据块",
            }
        )
    } else {
        format!(
            "校验失败：{}",
            stderr.trim().chars().take(500).collect::<String>()
        )
    };
    finish(
        if ok { "success" } else { "failed" },
        checked,
        pct,
        missing,
        hash_errors,
        0,
        0,
        vec![],
        summary,
    )
    .await;
}

pub async fn list_verify_reports(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let job_filter = q.get("job_id").filter(|s| !s.is_empty()).cloned();
    let sql = if job_filter.is_some() {
        "SELECT r.id, r.job_id, j.name AS job_name, r.target_id, t.name AS target_name, r.mode, r.status, r.snapshot_id, r.checked_objects, r.data_read_pct, r.missing_blobs, r.hash_errors, r.restored_ok, r.restored_failed, r.failed_files_json, r.duration_ms, r.summary, r.operator_id, r.created_at, r.finished_at FROM backup_verify_reports r LEFT JOIN backup_jobs j ON j.id = r.job_id LEFT JOIN backup_targets t ON t.id = r.target_id WHERE r.job_id = ? ORDER BY r.created_at DESC LIMIT 200"
    } else {
        "SELECT r.id, r.job_id, j.name AS job_name, r.target_id, t.name AS target_name, r.mode, r.status, r.snapshot_id, r.checked_objects, r.data_read_pct, r.missing_blobs, r.hash_errors, r.restored_ok, r.restored_failed, r.failed_files_json, r.duration_ms, r.summary, r.operator_id, r.created_at, r.finished_at FROM backup_verify_reports r LEFT JOIN backup_jobs j ON j.id = r.job_id LEFT JOIN backup_targets t ON t.id = r.target_id ORDER BY r.created_at DESC LIMIT 200"
    };
    let mut query = sqlx::query(sql);
    if let Some(j) = &job_filter {
        query = query.bind(j);
    }
    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r, "id"), "job_id": row_str(&r, "job_id"), "job_name": row_opt_str(&r, "job_name"), "target_id": row_str(&r, "target_id"), "target_name": row_opt_str(&r, "target_name"),
        "mode": row_str(&r, "mode"), "status": row_str(&r, "status"), "snapshot_id": row_opt_str(&r, "snapshot_id"), "checked_objects": r.try_get::<i64, _>("checked_objects").unwrap_or(0),
        "data_read_pct": r.try_get::<f64, _>("data_read_pct").unwrap_or(0.0), "missing_blobs": r.try_get::<i64, _>("missing_blobs").unwrap_or(0), "hash_errors": r.try_get::<i64, _>("hash_errors").unwrap_or(0),
        "restored_ok": r.try_get::<i64, _>("restored_ok").unwrap_or(0), "restored_failed": r.try_get::<i64, _>("restored_failed").unwrap_or(0),
        "failed_files": serde_json::from_str::<Value>(&row_str(&r, "failed_files_json")).unwrap_or(json!([])), "duration_ms": r.try_get::<i64, _>("duration_ms").unwrap_or(0),
        "summary": row_str(&r, "summary"), "created_at": row_str(&r, "created_at"), "finished_at": row_opt_str(&r, "finished_at")
    })).collect();
    Ok(Json(json!({"items": items})))
}
