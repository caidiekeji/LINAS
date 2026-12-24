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
    nas_common::{NasJson, audit_action, bad_cmd_error, clean_relative, iso_now, new_id, priv_exec, priv_write_file, require_cap, row_str, valid_name},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }
fn nf(trace: &str, what: &str) -> ApiError { ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", format!("{what}不存在")) }
fn conflict(trace: &str, detail: &str) -> ApiError { ApiError::conflict(trace, detail) }

fn container_name(id: &str) -> String { format!("linas-app-{id}") }

async fn docker_state(state: &AppState, id: &str, trace: &str) -> Value {
    let name = container_name(id);
    let out = priv_exec(state, "docker", &["inspect".into(), "--format".into(), "{{json .State}}".into(), name.clone()], None, trace).await;
    match out {
        Ok(o) if o.ok => serde_json::from_str::<Value>(o.stdout.trim()).unwrap_or_else(|_| json!({})),
        _ => Value::Null,
    }
}

// ---------- Container apps ----------

fn container_state_json(live: &Value) -> Value {
    if live.is_null() { return json!({"state": "missing", "running": false}); }
    json!({
        "state": live["Status"].as_str().unwrap_or("unknown"),
        "running": live["Running"].as_bool().unwrap_or(false),
        "started_at": live["StartedAt"], "finished_at": live["FinishedAt"],
        "exit_code": live["ExitCode"], "restarting": live["Restarting"].as_bool().unwrap_or(false),
        "health": live["Health"]["Status"],
        "error": live["Error"].as_str().filter(|s| !s.is_empty()),
    })
}

pub async fn list_apps(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, image, command_json, ports_json, volumes_json, env_json, restart_policy, enabled, sandbox_enabled, read_only, pids_limit, memory_mb, cpu_limit, created_at, updated_at FROM apps ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let docker_ok = priv_exec(&state, "docker", &["info".into(), "--format".into(), "{{.ServerVersion}}".into()], None, trace).await.map(|o| o.ok && !o.stdout.trim().is_empty()).unwrap_or(false);
    let mut items = Vec::new();
    for row in rows {
        let id = row_str(&row, "id");
        let live = if docker_ok { docker_state(&state, &id, trace).await } else { Value::Null };
        let status = if docker_ok { container_state_json(&live) } else { json!({"state": "docker_unavailable", "running": false}) };
        let mut env: Value = serde_json::from_str(&row_str(&row, "env_json")).unwrap_or_else(|_| json!({}));
        if let Some(obj) = env.as_object_mut() { for (k, v) in obj.iter_mut() { if k.to_ascii_uppercase().contains("PASSWORD") || k.to_ascii_uppercase().contains("SECRET") || k.to_ascii_uppercase().contains("TOKEN") { *v = json!("***"); } } }
        items.push(json!({
            "id": id, "name": row_str(&row, "name"), "image": row_str(&row, "image"),
            "command": serde_json::from_str::<Value>(&row_str(&row, "command_json")).unwrap_or(json!([])),
            "ports": serde_json::from_str::<Value>(&row_str(&row, "ports_json")).unwrap_or(json!([])),
            "volumes": serde_json::from_str::<Value>(&row_str(&row, "volumes_json")).unwrap_or(json!([])),
            "env": env, "restart_policy": row_str(&row, "restart_policy"), "enabled": row.try_get::<i64, _>("enabled").unwrap_or(1) != 0,
            "sandbox_enabled": row.try_get::<i64, _>("sandbox_enabled").unwrap_or(1) != 0, "read_only": row.try_get::<i64, _>("read_only").unwrap_or(0) != 0,
            "pids_limit": row.try_get::<i64, _>("pids_limit").unwrap_or(256), "memory_mb": row.try_get::<i64, _>("memory_mb").unwrap_or(0), "cpu_limit": row_str(&row, "cpu_limit"),
            "status": status, "created_at": row_str(&row, "created_at"), "updated_at": row_str(&row, "updated_at"),
        }));
    }
    Ok(Json(json!({"items": items, "docker_available": docker_ok})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortReq { pub host: u16, pub container: u16, #[serde(default = "default_tcp")] pub protocol: String }
fn default_tcp() -> String { "tcp".into() }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeReq { pub source: String, pub target: String, #[serde(default)] pub readonly: bool }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppReq {
    pub name: String, pub image: String, #[serde(default)] pub command: Vec<String>,
    #[serde(default)] pub ports: Vec<PortReq>, #[serde(default)] pub volumes: Vec<VolumeReq>,
    #[serde(default)] pub env: HashMap<String, String>, #[serde(default = "default_restart")] pub restart_policy: String,
    #[serde(default)] pub start: bool,
    #[serde(default = "default_true")] pub sandbox_enabled: bool,
    #[serde(default)] pub read_only: bool,
    #[serde(default = "default_pids")] pub pids_limit: i64,
    #[serde(default)] pub memory_mb: i64,
    #[serde(default)] pub cpu_limit: String,
}
fn default_restart() -> String { "unless-stopped".into() }
fn default_true() -> bool { true }
fn default_pids() -> i64 { 256 }

fn validate_sandbox(trace: &str, pids_limit: i64, memory_mb: i64, cpu_limit: &str) -> ApiResult<()> {
    if !(16..=65536).contains(&pids_limit) { return Err(ApiError::field(trace, "pids_limit", "进程数上限允许 16–65536")); }
    if memory_mb != 0 && !(32..=262144).contains(&memory_mb) { return Err(ApiError::field(trace, "memory_mb", "内存上限允许 0（不限制）或 32–262144 MiB")); }
    if !cpu_limit.trim().is_empty() {
        let v: f64 = cpu_limit.trim().parse().map_err(|_| ApiError::field(trace, "cpu_limit", "CPU 上限必须是 0.1–64 的数字"))?;
        if !(0.1..=64.0).contains(&v) { return Err(ApiError::field(trace, "cpu_limit", "CPU 上限允许 0.1–64 核")); }
    }
    Ok(())
}

fn valid_image(image: &str) -> bool {
    !image.is_empty() && image.len() <= 256 && !image.starts_with('-') && image.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/' | '@'))
}

fn app_args(image: &str, command: &[String], ports: &[Value], volumes: &[Value], env: &Value, restart: &str, name: &str, start: bool, sandbox: bool, read_only: bool, pids_limit: i64, memory_mb: i64, cpu_limit: &str, gpu_args: &[String]) -> Vec<String> {
    let mut args = vec!["run".to_string(), "-d".to_string()];
    if !start { args.push("--create".to_string()); } else { args.retain(|a| a != "-d"); args.insert(0, "-d".into()); }
    if args.contains(&"--create".to_string()) { args = vec!["create".into(), "--name".into(), name.to_string()]; } else { args.extend(["--name".to_string(), name.to_string()]); }
    args.extend(["--restart".to_string(), restart.to_string(), "--label".to_string(), "io.linas.managed=true".to_string()]);
    if sandbox {
        args.extend(["--pids-limit".into(), pids_limit.to_string(), "--cap-drop".into(), "ALL".into(), "--security-opt".into(), "no-new-privileges:true".into(), "--tmpfs".into(), "/tmp:rw,noexec,nosuid,size=64m".into()]);
        if memory_mb > 0 { args.extend(["--memory".into(), format!("{memory_mb}m"), "--memory-swap".into(), format!("{memory_mb}m")]); }
        if let Ok(cpus) = cpu_limit.trim().parse::<f64>() { if cpus > 0.0 { args.extend(["--cpus".into(), format!("{cpus}")]); } }
        if read_only { args.push("--read-only".into()); }
    }
    for p in ports {
        args.extend(["-p".to_string(), format!("{}:{}/{}", p["host"].as_u64().unwrap_or(0), p["container"].as_u64().unwrap_or(0), p["protocol"].as_str().unwrap_or("tcp"))]);
    }
    for v in volumes {
        let mut vol = format!("{}:{}", v["source"].as_str().unwrap_or(""), v["target"].as_str().unwrap_or(""));
        if v["readonly"].as_bool().unwrap_or(false) { vol.push_str(":ro"); }
        args.extend(["-v".to_string(), vol]);
    }
    if let Some(map) = env.as_object() { for (k, v) in map { args.extend(["-e".to_string(), format!("{k}={}", v.as_str().unwrap_or(""))]); } }
    args.extend(gpu_args.iter().cloned());
    args.push(image.to_string());
    args.extend(command.iter().cloned());
    args
}

/// 通过 PCI 地址推导容器设备参数：NVIDIA 走 Docker GPU 运行时，其余走 /dev/dri 设备透传。
pub fn gpu_container_args(pci: &str, vendor: &str) -> Result<Vec<String>, String> {
    let v = vendor.trim().to_ascii_lowercase();
    if v == "0x10de" {
        if let Ok(out) = std::process::Command::new("nvidia-smi").args(["--query-gpu=index,pci.bus_id", "--format=csv,noheader"]).output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let mut it = line.split(',').map(|s| s.trim());
                    let Some(idx) = it.next() else { continue; };
                    let Some(bus) = it.next() else { continue; };
                    if bus.to_ascii_lowercase().ends_with(&pci.to_ascii_lowercase()) && idx.chars().all(|c| c.is_ascii_digit()) {
                        return Ok(vec!["--gpus".into(), format!("device={idx}")]);
                    }
                }
            }
        }
        return Err("未找到该 NVIDIA GPU 的运行时编号（nvidia-smi 无匹配），无法声明独占设备".into());
    }
    let drm = format!("/sys/bus/pci/devices/{pci}/drm");
    let entries = std::fs::read_dir(&drm).map_err(|_| "该 GPU 没有 DRM 设备节点，无法透传给容器".to_string())?;
    let mut nodes = Vec::new();
    for e in entries.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with("renderD") || n.starts_with("card") {
            let p = format!("/dev/dri/{n}");
            if std::path::Path::new(&p).exists() { nodes.push(p); }
        }
    }
    if !nodes.iter().any(|n| n.contains("renderD")) { return Err("该 GPU 没有可用的 render 节点，无法进行容器转码加速".into()); }
    let mut out = Vec::new();
    for n in nodes { out.push("--device".into()); out.push(n); }
    Ok(out)
}

/// 按应用的 GPU 绑定重建容器；失败时回滚 apps.gpu_pci 并尽力恢复旧容器。
pub async fn rebuild_app_with_gpu(state: &AppState, id: &str, gpu_pci: &str, trace: &str) -> ApiResult<()> {
    let row = sqlx::query("SELECT id, image, command_json, ports_json, volumes_json, env_json, restart_policy, enabled, sandbox_enabled, read_only, pids_limit, memory_mb, cpu_limit, gpu_pci FROM apps WHERE id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "应用"))?;
    let image = row_str(&row, "image"); let command: Vec<String> = serde_json::from_str(&row_str(&row, "command_json")).unwrap_or_default();
    let ports: Value = serde_json::from_str(&row_str(&row, "ports_json")).unwrap_or(json!([]));
    let volumes: Value = serde_json::from_str(&row_str(&row, "volumes_json")).unwrap_or(json!([]));
    let env: Value = serde_json::from_str(&row_str(&row, "env_json")).unwrap_or(json!({}));
    let restart = row_str(&row, "restart_policy");
    let enabled = row.try_get::<i64, _>("enabled").unwrap_or(0) != 0;
    let sandbox = row.try_get::<i64, _>("sandbox_enabled").unwrap_or(1) != 0;
    let read_only = row.try_get::<i64, _>("read_only").unwrap_or(0) != 0;
    let pids_limit = row.try_get::<i64, _>("pids_limit").unwrap_or(256);
    let memory_mb = row.try_get::<i64, _>("memory_mb").unwrap_or(0);
    let cpu_limit = row_str(&row, "cpu_limit");
    let old_pci = row_str(&row, "gpu_pci");
    let name = container_name(id);
    let gpu_args = if gpu_pci.is_empty() { Vec::new() } else {
        let vendor = std::fs::read_to_string(format!("/sys/bus/pci/devices/{gpu_pci}/vendor")).map(|s| s.trim().to_string()).unwrap_or_default();
        gpu_container_args(gpu_pci, &vendor).map_err(|e| ApiError::new(trace, axum::http::StatusCode::UNPROCESSABLE_ENTITY, "LINAS-GPU-UNSUPPORTED", "应用容器不支持该 GPU 透传", e))?
    };
    let old_args = if old_pci.is_empty() { Vec::new() } else {
        let vendor = std::fs::read_to_string(format!("/sys/bus/pci/devices/{old_pci}/vendor")).map(|s| s.trim().to_string()).unwrap_or_default();
        gpu_container_args(&old_pci, &vendor).unwrap_or_default()
    };
    let now = iso_now();
    sqlx::query("UPDATE apps SET gpu_pci = ?, updated_at = ? WHERE id = ?").bind(gpu_pci).bind(&now).bind(id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let rm = priv_exec(state, "docker", &["rm".into(), "-f".into(), name.clone()], None, trace).await?;
    if !rm.ok && !rm.stderr.contains("No such container") {
        sqlx::query("UPDATE apps SET gpu_pci = ?, updated_at = ? WHERE id = ?").bind(&old_pci).bind(&now).bind(id).execute(&state.pool).await.ok();
        return Err(bad_cmd_error(trace, "移除旧应用容器", &rm));
    }
    let args = app_args(&image, &command, ports.as_array().unwrap_or(&vec![]), volumes.as_array().unwrap_or(&vec![]), &env, &restart, &name, enabled, sandbox, read_only, pids_limit, memory_mb, &cpu_limit, &gpu_args);
    let out = priv_exec(state, "docker", &args, None, trace).await?;
    if !out.ok {
        sqlx::query("UPDATE apps SET gpu_pci = ?, updated_at = ? WHERE id = ?").bind(&old_pci).bind(&now).bind(id).execute(&state.pool).await.ok();
        let rollback_args = app_args(&image, &command, ports.as_array().unwrap_or(&vec![]), volumes.as_array().unwrap_or(&vec![]), &env, &restart, &name, enabled, sandbox, read_only, pids_limit, memory_mb, &cpu_limit, &old_args);
        let _ = priv_exec(state, "docker", &rollback_args, None, trace).await;
        return Err(bad_cmd_error(trace, "按 GPU 绑定重建应用容器", &out));
    }
    Ok(())
}

pub async fn create_app(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<AppReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    if !valid_name(&body.name, 64) { return Err(ApiError::field(trace, "name", "应用名称不合法")); }
    if !valid_image(&body.image) { return Err(ApiError::field(trace, "image", "镜像引用格式不正确")); }
    if !matches!(body.restart_policy.as_str(), "no" | "on-failure" | "always" | "unless-stopped") { return Err(ApiError::field(trace, "restart_policy", "restart_policy 不合法")); }
    let mut seen_ports = std::collections::HashSet::new();
    for p in &body.ports {
        if !matches!(p.protocol.as_str(), "tcp" | "udp") { return Err(ApiError::field(trace, "ports", "端口协议允许 tcp、udp")); }
        if p.host == 0 || p.container == 0 { return Err(ApiError::field(trace, "ports", "端口不能为 0")); }
        let (http_port, https_port) = crate::network::management_ports();
        if p.host == 22 || p.host == 8443 || p.host == http_port || p.host == https_port || crate::network::MEDIA_APP_PORTS.contains(&p.host) { return Err(ApiError::field(trace, "ports", format!("宿主端口 {} 为系统保留端口", p.host))); }
        if !seen_ports.insert((p.host, p.protocol.clone())) { return Err(ApiError::field(trace, "ports", "宿主端口重复")); }
        let taken: Option<String> = sqlx::query_scalar("SELECT id FROM apps WHERE ports_json LIKE ?").bind(format!("%\"host\":{}%", p.host)).fetch_optional(&state.pool).await.unwrap_or(None);
        if taken.is_some() { return Err(conflict(trace, &format!("宿主端口 {} 已被其他应用占用", p.host))); }
    }
    for v in &body.volumes {
        if !v.source.starts_with("/mnt/") && !v.source.starts_with("/system-data/") { return Err(ApiError::field(trace, "volumes", "卷源路径必须位于 /mnt/ 或 /system-data/ 下")); }
        if v.source.contains("..") || !v.target.starts_with('/') || v.target.contains("..") { return Err(ApiError::field(trace, "volumes", "卷路径非法")); }
        if v.source == "/system-data" || v.source == "/mnt" { return Err(ApiError::field(trace, "volumes", "不能挂载整个系统数据根目录")); }
        if let Some(clean) = clean_relative(&v.source).ok() { if !std::path::Path::new(&format!("/{}", clean.trim_start_matches('/'))).exists() && !v.source.starts_with("/mnt/") { return Err(ApiError::field(trace, "volumes", format!("卷源路径不存在: {}", v.source))); } }
    }
    for (k, val) in &body.env {
        if k.is_empty() || k.len() > 128 || !k.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { return Err(ApiError::field(trace, "env", format!("环境变量名不合法: {k}"))); }
        if val.len() > 4096 || val.contains('\0') { return Err(ApiError::field(trace, "env", "环境变量值过长或包含非法字符")); }
    }
    validate_sandbox(trace, body.pids_limit, body.memory_mb, &body.cpu_limit)?;
    let cpu_limit = body.cpu_limit.trim().to_string();
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM apps WHERE name = ?").bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(conflict(trace, "应用名称已存在")); }
    let id = new_id(); let now = iso_now();
    let ports_json = json!(body.ports.iter().map(|p| json!({"host": p.host, "container": p.container, "protocol": p.protocol})).collect::<Vec<_>>());
    let volumes_json = json!(body.volumes.iter().map(|v| json!({"source": v.source, "target": v.target, "readonly": v.readonly})).collect::<Vec<_>>());
    sqlx::query("INSERT INTO apps (id, name, image, command_json, ports_json, volumes_json, env_json, restart_policy, enabled, sandbox_enabled, read_only, pids_limit, memory_mb, cpu_limit, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&body.name).bind(&body.image).bind(json!(body.command).to_string()).bind(ports_json.to_string()).bind(volumes_json.to_string()).bind(json!(body.env).to_string()).bind(&body.restart_policy).bind(if body.start { 1 } else { 0 })
        .bind(if body.sandbox_enabled { 1 } else { 0 }).bind(if body.read_only { 1 } else { 0 }).bind(body.pids_limit).bind(body.memory_mb).bind(&cpu_limit).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    let args = app_args(&body.image, &body.command, ports_json.as_array().unwrap_or(&vec![]), volumes_json.as_array().unwrap_or(&vec![]), &json!(body.env), &body.restart_policy, &container_name(&id), body.start, body.sandbox_enabled, body.read_only, body.pids_limit, body.memory_mb, &cpu_limit, &[]);
    let out = priv_exec(&state, "docker", &args, None, trace).await?;
    if !out.ok { sqlx::query("DELETE FROM apps WHERE id = ?").bind(&id).execute(&state.pool).await.ok(); return Err(bad_cmd_error(trace, "创建应用容器", &out)); }
    audit_action(&state, &headers, &ctx, "apps.create", "app", Some(&id), json!({"name": body.name, "image": body.image})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "image": body.image, "container": container_name(&id)}))))
}

async fn app_row(state: &AppState, id: &str, trace: &str) -> ApiResult<(String, String, String, String, String, String, String, i64)> {
    let r = sqlx::query("SELECT id, name, image, command_json, ports_json, volumes_json, env_json, restart_policy FROM apps WHERE id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "应用"))?;
    Ok((row_str(&r, "id"), row_str(&r, "name"), row_str(&r, "image"), row_str(&r, "command_json"), row_str(&r, "ports_json"), row_str(&r, "volumes_json"), row_str(&r, "env_json"), 1))
}


async fn run_app_lifecycle(state: &AppState, id: &str, action: &str, trace: &str) -> ApiResult<Json<Value>> {
    let name = container_name(id);
    let out = priv_exec(state, "docker", &[action.to_string(), name.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, &format!("容器 {action}"), &out)); }
    let live = docker_state(state, id, trace).await;
    Ok(Json(json!({"id": id, "container": name, "status": container_state_json(&live)})))
}

pub async fn start_app(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "apps.operate")?;
    let _ = app_row(&state, &id, trace).await?;
    let res = run_app_lifecycle(&state, &id, "start", trace).await?;
    audit_action(&state, &headers, &ctx, "apps.start", "app", Some(&id), json!({})).await;
    Ok(res)
}

pub async fn stop_app(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "apps.operate")?;
    let _ = app_row(&state, &id, trace).await?;
    let res = run_app_lifecycle(&state, &id, "stop", trace).await?;
    audit_action(&state, &headers, &ctx, "apps.stop", "app", Some(&id), json!({})).await;
    Ok(res)
}

pub async fn restart_app(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "apps.operate")?;
    let _ = app_row(&state, &id, trace).await?;
    let res = run_app_lifecycle(&state, &id, "restart", trace).await?;
    audit_action(&state, &headers, &ctx, "apps.restart", "app", Some(&id), json!({})).await;
    Ok(res)
}

pub async fn app_logs(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let (id, _, _, _, _, _, _, _) = app_row(&state, &id, trace).await?;
    let tail = q.get("tail").and_then(|v| v.parse::<u32>().ok()).unwrap_or(200).clamp(1, 5000);
    let out = priv_exec(&state, "docker", &["logs".into(), "--tail".into(), tail.to_string(), container_name(&id)], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "读取容器日志", &out)); }
    Ok(Json(json!({"id": id, "stdout": out.stdout.chars().take(200_000).collect::<String>(), "stderr": out.stderr.chars().take(200_000).collect::<String>()})))
}

pub async fn delete_app(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "apps.manage")?;
    let (id, name, _, _, _, _, _, _) = app_row(&state, &id, trace).await?;
    let out = priv_exec(&state, "docker", &["rm".into(), "-f".into(), container_name(&id)], None, trace).await?;
    if !out.ok && !out.stderr.contains("No such container") { return Err(bad_cmd_error(trace, "删除应用容器", &out)); }
    sqlx::query("DELETE FROM apps WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "apps.delete", "app", Some(&id), json!({"name": name})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn list_images(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let out = priv_exec(&state, "docker", &["images".into(), "--format".into(), "{{json .}}".into()], None, trace).await?;
    let mut items = Vec::new();
    if out.ok {
        for line in out.stdout.lines() { if let Ok(v) = serde_json::from_str::<Value>(line) { items.push(json!({"id": v["ID"], "repository": v["Repository"], "tag": v["Tag"], "size": v["Size"], "created": v["CreatedSince"]})); } }
    }
    Ok(Json(json!({"items": items, "available": out.ok, "error": if out.ok { Value::Null } else { json!(out.stderr.trim()) }})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullReq { pub image: String }

pub async fn pull_image(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<PullReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "apps.manage")?;
    if !valid_image(&body.image) { return Err(ApiError::field(trace, "image", "镜像引用格式不正确")); }
    let out = priv_exec(&state, "docker", &["pull".into(), body.image.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "拉取镜像", &out)); }
    audit_action(&state, &headers, &ctx, "apps.image.pull", "image", Some(&body.image), json!({})).await;
    Ok(Json(json!({"pulled": true, "image": body.image, "output": out.stdout.chars().rev().take(2000).collect::<String>().chars().rev().collect::<String>()})))
}

pub async fn remove_image(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(image_id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "apps.manage")?;
    if image_id.is_empty() || image_id.len() > 128 || !image_id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-' | '/' | '@')) { return Err(ApiError::field(trace, "image_id", "镜像 ID 非法")); }
    let out = priv_exec(&state, "docker", &["rmi".into(), image_id.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "删除镜像", &out)); }
    audit_action(&state, &headers, &ctx, "apps.image.remove", "image", Some(&image_id), json!({})).await;
    Ok(Json(json!({"removed": true, "image_id": image_id})))
}

// ---------- Virtual machines ----------

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

pub fn vm_name(name: &str) -> String { format!("linas-{name}") }

fn valid_vm_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.len() <= 40 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn vm_live_state(state: &AppState, name: &str, trace: &str) -> String {
    let out = priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "domstate".into(), vm_name(name)], None, trace).await;
    match out { Ok(o) if o.ok => o.stdout.lines().next().unwrap_or("unknown").trim().to_string(), _ => "missing".to_string() }
}

async fn vm_row(state: &AppState, id: &str, trace: &str) -> ApiResult<(String, String, i64, i64, i64, String, String, Option<i64>, String)> {
    let r = sqlx::query("SELECT id, name, vcpus, memory_mb, disk_gb, iso_path, network, vnc_port, state FROM vms WHERE id = ?").bind(id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "虚拟机"))?;
    Ok((row_str(&r, "id"), row_str(&r, "name"), r.try_get("vcpus").unwrap_or(1), r.try_get("memory_mb").unwrap_or(1024), r.try_get("disk_gb").unwrap_or(10), row_str(&r, "iso_path"), row_str(&r, "network"), r.try_get::<Option<i64>, _>("vnc_port").unwrap_or(None), row_str(&r, "state")))
}

async fn vnc_port_for(state: &AppState, name: &str, trace: &str) -> Option<i64> {
    let out = priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "vncdisplay".into(), vm_name(name)], None, trace).await.ok()?;
    if !out.ok { return None; }
    let text = out.stdout.trim();
    if let Some(n) = text.strip_prefix(':') { return n.parse::<i64>().ok().map(|n| 5900 + n); }
    if let Some((_, n)) = text.rsplit_once(':') { if let Ok(n) = n.parse::<i64>() { return Some(5900 + n); } }
    None
}

pub async fn list_vms(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, vcpus, memory_mb, disk_gb, iso_path, network, vnc_port, state, os_type, created_at, updated_at FROM vms ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let kvm = std::path::Path::new("/dev/kvm").exists();
    let mut items = Vec::new();
    for r in rows {
        let id = row_str(&r, "id"); let name = row_str(&r, "name");
        let live = vm_live_state(&state, &name, trace).await;
        if live != row_str(&r, "state") && live != "missing" { let _ = sqlx::query("UPDATE vms SET state = ?, updated_at = ? WHERE id = ?").bind(&live).bind(iso_now()).bind(&id).execute(&state.pool).await; }
        let vnc = if live == "running" { vnc_port_for(&state, &name, trace).await.or(r.try_get::<Option<i64>, _>("vnc_port").unwrap_or(None)) } else { r.try_get::<Option<i64>, _>("vnc_port").unwrap_or(None) };
        items.push(json!({"id": id, "name": name, "vcpus": r.try_get::<i64, _>("vcpus").unwrap_or(1), "memory_mb": r.try_get::<i64, _>("memory_mb").unwrap_or(0),
            "disk_gb": r.try_get::<i64, _>("disk_gb").unwrap_or(0), "iso_path": row_str(&r, "iso_path"), "network": row_str(&r, "network"),
            "vnc_port": vnc, "state": live, "os_type": row_str(&r, "os_type"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")}));
    }
    Ok(Json(json!({"items": items, "kvm_available": kvm, "libvirt_live": kvm || items.iter().any(|i| i["state"] != "missing")})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmReq { pub name: String, #[serde(default = "default_vcpus")] pub vcpus: i64, #[serde(default = "default_mem")] pub memory_mb: i64, #[serde(default = "default_disk")] pub disk_gb: i64, #[serde(default)] pub iso_path: String, #[serde(default = "default_net")] pub network: String, #[serde(default)] pub start: bool, #[serde(default = "default_vm_os_type")] pub os_type: String, #[serde(default = "default_vm_firmware")] pub firmware: String, #[serde(default = "default_vm_machine")] pub machine: String, #[serde(default = "default_vm_cpu_mode")] pub cpu_mode: String, #[serde(default)] pub tpm: bool, #[serde(default)] pub autostart: bool }
fn default_vm_os_type() -> String { "linux".into() }
fn default_vm_firmware() -> String { "uefi".into() } fn default_vm_machine() -> String { "q35".into() } fn default_vm_cpu_mode() -> String { "host-passthrough".into() }
fn default_vcpus() -> i64 { 2 } fn default_mem() -> i64 { 2048 } fn default_disk() -> i64 { 20 } fn default_net() -> String { "default".into() }

fn vm_xml(name: &str, vcpus: i64, memory_mb: i64, disk_path: &str, iso_path: &str, network: &str, firmware: &str, machine: &str, cpu_mode: &str, tpm: bool) -> String {
    let iso = if iso_path.is_empty() { String::new() } else { format!("    <disk type='file' device='cdrom'>\n      <driver name='qemu' type='raw'/>\n      <source file='{}'/>\n      <target dev='sda' bus='sata'/>\n      <readonly/>\n    </disk>\n", xml_escape(iso_path)) };
    let os_attr = if firmware == "uefi" { " firmware='efi'" } else { "" };
    let tpm_xml = if tpm { "    <tpm model='tpm-crb'>\n      <backend type='emulator' version='2.0'/>\n    </tpm>\n" } else { "" };
    format!("<domain type='kvm'>\n  <name>{}</name>\n  <memory unit='MiB'>{memory_mb}</memory>\n  <vcpu>{vcpus}</vcpu>\n  <os{os_attr}>\n    <type arch='x86_64' machine='{}'>hvm</type>\n    <boot dev='cdrom'/>\n    <boot dev='hd'/>\n  </os>\n  <features><acpi/><apic/></features>\n  <cpu mode='{}' check='none'/>\n  <devices>\n    <disk type='file' device='disk'>\n      <driver name='qemu' type='qcow2' discard='unmap'/>\n      <source file='{}'/>\n      <target dev='vda' bus='virtio'/>\n    </disk>\n{}    <interface type='network'>\n      <source network='{}'/>\n      <model type='virtio'/>\n    </interface>\n{tpm_xml}    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'/>\n    <video><model type='virtio'/></video>\n    <console type='pty'/>\n    <serial type='pty'/>\n  </devices>\n</domain>\n", xml_escape(&vm_name(name)), xml_escape(machine), xml_escape(cpu_mode), xml_escape(disk_path), iso, xml_escape(network))
}

pub async fn create_vm(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<VmReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "vms.manage")?;
    if !valid_vm_name(&body.name) { return Err(ApiError::field(trace, "name", "虚拟机名称仅允许字母、数字、-、_，并以字母或数字开头")); }
    if !(1..=64).contains(&body.vcpus) { return Err(ApiError::field(trace, "vcpus", "vCPU 数量允许 1–64")); }
    if !(256..=262144).contains(&body.memory_mb) { return Err(ApiError::field(trace, "memory_mb", "内存允许 256–262144 MiB")); }
    if !(1..=4096).contains(&body.disk_gb) { return Err(ApiError::field(trace, "disk_gb", "磁盘容量允许 1–4096 GiB")); }
    if !valid_name(&body.network, 32) || body.network == ".." { return Err(ApiError::field(trace, "network", "网络名称不合法")); }
    let iso = body.iso_path.trim().to_string();
    if !iso.is_empty() {
        if !iso.starts_with("/mnt/") && !iso.starts_with("/var/lib/libvirt/images/") { return Err(ApiError::field(trace, "iso_path", "ISO 路径必须位于 /mnt/ 或 /var/lib/libvirt/images/ 下")); }
        if iso.contains("..") || !iso.to_ascii_lowercase().ends_with(".iso") || !std::path::Path::new(&iso).is_file() { return Err(ApiError::field(trace, "iso_path", "ISO 文件不存在或不是 .iso 文件")); }
    }
    if !matches!(body.os_type.as_str(), "linux" | "windows" | "windows11" | "bsd" | "other") { return Err(ApiError::field(trace, "os_type", "OS 类型仅支持 linux、windows、windows11、bsd 或 other")); }
    if !matches!(body.firmware.as_str(), "uefi" | "bios") { return Err(ApiError::field(trace, "firmware", "固件类型仅支持 uefi 或 bios")); }
    if !matches!(body.machine.as_str(), "q35" | "i440fx") { return Err(ApiError::field(trace, "machine", "机型仅支持 q35 或 i440fx")); }
    if !matches!(body.cpu_mode.as_str(), "host-model" | "host-passthrough") { return Err(ApiError::field(trace, "cpu_mode", "CPU 模式仅支持 host-model 或 host-passthrough")); }
    if !std::path::Path::new("/dev/kvm").exists() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-VM-NO-KVM", "KVM 不可用", "当前主机未提供 /dev/kvm，无法创建硬件加速虚拟机")); }
    if body.tpm && !std::path::Path::new("/usr/bin/swtpm").exists() && !std::path::Path::new("/usr/sbin/swtpm").exists() && !std::path::Path::new("/usr/bin/swtpm_setup").exists() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-VM-NO-SWTPM", "TPM 2.0 不可用", "当前主机缺少 swtpm，无法创建 TPM 2.0 模拟设备")); }
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM vms WHERE name = ?").bind(&body.name).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(conflict(trace, "虚拟机名称已存在")); }
    let id = new_id(); let now = iso_now(); let name = vm_name(&body.name);
    let disk_path = format!("/var/lib/libvirt/images/{name}.qcow2");
    let create = priv_exec(&state, "qemu-img", &["create".into(), "-f".into(), "qcow2".into(), disk_path.clone(), format!("{}G", body.disk_gb)], None, trace).await?;
    if !create.ok { return Err(bad_cmd_error(trace, "创建虚拟磁盘", &create)); }
    let xml_path = format!("/run/linas/vm-{id}.xml");
    let xml = vm_xml(&body.name, body.vcpus, body.memory_mb, &disk_path, &iso, &body.network, &body.firmware, &body.machine, &body.cpu_mode, body.tpm);
    if let Err(error) = priv_write_file(&state, &xml_path, &xml, 0o600, trace).await { let _ = priv_exec(&state, "rm".into(), &["-f".into(), disk_path], None, trace).await; return Err(error); }
    let define = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "define".into(), xml_path.clone()], None, trace).await?;
    if !define.ok { let _ = priv_exec(&state, "rm".into(), &["-f".into(), disk_path], None, trace).await; return Err(bad_cmd_error(trace, "定义虚拟机", &define)); }
    if body.autostart {
        let auto = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "autostart".into(), name.clone()], None, trace).await?;
        if !auto.ok { let _ = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "undefine".into(), name.clone()], None, trace).await; let _ = priv_exec(&state, "rm".into(), &["-f".into(), disk_path], None, trace).await; return Err(bad_cmd_error(trace, "设置虚拟机自动启动", &auto)); }
    }
    let mut cur_state = "shut off".to_string();
    if body.start {
        let start = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "start".into(), name.clone()], None, trace).await?;
        if !start.ok { let _ = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "undefine".into(), name.clone()], None, trace).await; let _ = priv_exec(&state, "rm".into(), &["-f".into(), disk_path], None, trace).await; return Err(bad_cmd_error(trace, "启动虚拟机", &start)); }
        cur_state = "running".into();
    }
    let vnc = if cur_state == "running" { vnc_port_for(&state, &body.name, trace).await } else { None };
    let nics = json!([{"idx":0,"kind":"network","model":"virtio","bridge":body.network,"enabled":true}]);
    let disks = json!([{"idx":0,"target":"vda","bus":"virtio","format":"qcow2","path":disk_path,"readonly":false}]);
    let db_ok = async {
        sqlx::query("INSERT INTO vms (id, name, vcpus, memory_mb, disk_gb, iso_path, network, vnc_port, state, os_type, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&id).bind(&body.name).bind(body.vcpus).bind(body.memory_mb).bind(body.disk_gb).bind(&iso).bind(&body.network).bind(vnc).bind(&cur_state).bind(&body.os_type).bind(&now).bind(&now)
            .execute(&state.pool).await.map_err(|_| internal(trace))?;
        sqlx::query("INSERT INTO vm_runtime_configs (vm_id,machine,firmware,cpu_mode,nics_json,disks_json,passthrough_json,tpm,autostart,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
            .bind(&id).bind(&body.machine).bind(&body.firmware).bind(&body.cpu_mode).bind(nics.to_string()).bind(disks.to_string()).bind("[]").bind(i64::from(body.tpm)).bind(i64::from(body.autostart)).bind(&now)
            .execute(&state.pool).await.map_err(|_| internal(trace))?;
        Ok::<(), ApiError>(())
    }.await;
    if let Err(e) = db_ok { let _ = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "undefine".into(), name.clone(), "--nvram".into()], None, trace).await; let _ = priv_exec(&state, "rm".into(), &["-f".into(), disk_path], None, trace).await; return Err(e); }
    audit_action(&state, &headers, &ctx, "vms.create", "vm", Some(&id), json!({"name": body.name, "vcpus": body.vcpus, "memory_mb": body.memory_mb, "disk_gb": body.disk_gb, "os_type": body.os_type, "firmware": body.firmware, "machine": body.machine, "tpm": body.tpm, "autostart": body.autostart})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name, "state": cur_state, "vnc_port": vnc, "os_type": body.os_type, "firmware": body.firmware, "tpm": body.tpm, "autostart": body.autostart}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmActionReq { pub action: String }

pub async fn vm_action(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<VmActionReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "vms.operate")?;
    let (id, name, _, _, _, _, _, _, _) = vm_row(&state, &id, trace).await?;
    let verb = match body.action.as_str() { "start" => "start", "shutdown" => "shutdown", "stop" => "destroy", "reboot" => "reboot", "suspend" => "suspend", "resume" => "resume", _ => return Err(ApiError::field(trace, "action", "action 允许 start、shutdown、stop、reboot、suspend、resume")) };
    let out = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), verb.into(), vm_name(&name)], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, &format!("虚拟机 {}", body.action), &out)); }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let live = vm_live_state(&state, &name, trace).await;
    let vnc = if live == "running" { vnc_port_for(&state, &name, trace).await } else { None };
    let _ = sqlx::query("UPDATE vms SET state = ?, vnc_port = ?, updated_at = ? WHERE id = ?").bind(&live).bind(vnc).bind(iso_now()).bind(&id).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "vms.action", "vm", Some(&id), json!({"action": body.action, "state": live})).await;
    Ok(Json(json!({"id": id, "state": live, "vnc_port": vnc})))
}

pub async fn delete_vm(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "vms.manage")?;
    let (id, name, _, _, _, _, _, _, _) = vm_row(&state, &id, trace).await?;
    let domain = vm_name(&name);
    let _ = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "destroy".into(), domain.clone()], None, trace).await;
    let out = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "undefine".into(), domain.clone(), "--nvram".into()], None, trace).await?;
    if !out.ok { let retry = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "undefine".into(), domain.clone()], None, trace).await?; if !retry.ok { return Err(bad_cmd_error(trace, "删除虚拟机定义", &retry)); } }
    let _ = priv_exec(&state, "rm".into(), &["-f".into(), format!("/var/lib/libvirt/images/{domain}.qcow2")], None, trace).await;
    sqlx::query("DELETE FROM vms WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "vms.delete", "vm", Some(&id), json!({"name": name})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn list_vm_snapshots(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let (_, name, _, _, _, _, _, _, _) = vm_row(&state, &id, trace).await?;
    let out = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "snapshot-list".into(), vm_name(&name), "--name".into()], None, trace).await?;
    let items: Vec<String> = if out.ok { out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect() } else { vec![] };
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmSnapshotReq { pub name: String, #[serde(default)] pub quiesce: bool }

async fn vm_snapshot_names(state: &AppState, domain: &str, trace: &str) -> ApiResult<Vec<String>> {
    let out = priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "snapshot-list".into(), domain.to_string(), "--name".into()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "读取虚拟机快照列表", &out)); }
    Ok(out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect())
}

pub async fn create_vm_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<VmSnapshotReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "vms.manage")?;
    let (_, name, _, _, _, _, _, _, _) = vm_row(&state, &id, trace).await?;
    if !valid_name(&body.name, 64) { return Err(ApiError::field(trace, "name", "快照名称不合法")); }
    let domain = vm_name(&name);
    let existing = vm_snapshot_names(&state, &domain, trace).await?;
    if existing.len() >= 16 { return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-VM-SNAPSHOT-LIMIT", "快照数量已达上限", "每台虚拟机最多保留 16 个快照，请先删除不再需要的快照")); }
    if existing.iter().any(|s| s == &body.name) { return Err(conflict(trace, "同名虚拟机快照已存在")); }
    let mut args = vec!["-c".to_string(), "qemu:///system".into(), "snapshot-create-as".into(), domain.clone(), body.name.clone()];
    if body.quiesce { args.push("--quiesce".into()); }
    let out = priv_exec(&state, "virsh", &args, None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "创建虚拟机快照", &out)); }
    audit_action(&state, &headers, &ctx, "vms.snapshot.create", "vm", Some(&id), json!({"snapshot": body.name, "quiesce": body.quiesce})).await;
    Ok((StatusCode::CREATED, Json(json!({"created": true, "name": body.name, "quiesce": body.quiesce}))))
}

pub async fn delete_vm_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath((id, snap)): AxPath<(String, String)>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "vms.manage")?;
    let (_, name, _, _, _, _, _, _, _) = vm_row(&state, &id, trace).await?;
    if !valid_name(&snap, 64) { return Err(ApiError::field(trace, "name", "快照名称不合法")); }
    let out = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "snapshot-delete".into(), vm_name(&name), snap.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "删除虚拟机快照", &out)); }
    audit_action(&state, &headers, &ctx, "vms.snapshot.delete", "vm", Some(&id), json!({"snapshot": snap})).await;
    Ok(Json(json!({"deleted": true, "name": snap})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmSnapshotRollbackReq { pub confirm: String, #[serde(default)] pub accept_no_pre_restore: bool }

pub async fn rollback_vm_snapshot(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath((id, snap)): AxPath<(String, String)>, NasJson(body): NasJson<VmSnapshotRollbackReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "vms.manage")?;
    let (_, name, _, _, _, _, _, _, _) = vm_row(&state, &id, trace).await?;
    if !valid_name(&snap, 64) { return Err(ApiError::field(trace, "name", "快照名称不合法")); }
    if body.confirm.trim() != snap { return Err(ApiError::field(trace, "confirm", "请输入要回滚的快照名称以确认回滚")); }
    let domain = vm_name(&name);
    let live = vm_live_state(&state, &name, trace).await;
    if matches!(live.as_str(), "running" | "paused" | "pmsuspended") { return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-VM-RUNNING", "虚拟机正在运行", "回滚快照前请先停止虚拟机")); }
    let snapshots = vm_snapshot_names(&state, &domain, trace).await?;
    if !snapshots.iter().any(|s| s == &snap) { return Err(nf(trace, "虚拟机快照")); }
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let suffix: String = new_id().chars().filter(|c| c.is_ascii_alphanumeric()).take(6).collect();
    let pre_name = format!("pre_restore_{secs}_{suffix}");
    let pre = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "snapshot-create-as".into(), domain.clone(), pre_name.clone()], None, trace).await?;
    let pre_restore = if pre.ok { Some(pre_name.clone()) } else if body.accept_no_pre_restore { None } else {
        let detail = pre.stderr.lines().last().unwrap_or("创建 pre_restore 安全快照失败").chars().take(240).collect::<String>();
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-VM-PRE-RESTORE-FAILED", "无法创建回滚前安全快照", format!("{detail}；可确认接受风险后跳过安全快照重试")));
    };
    let out = priv_exec(&state, "virsh", &["-c".into(), "qemu:///system".into(), "snapshot-revert".into(), domain, snap.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "回滚虚拟机快照", &out)); }
    let live = vm_live_state(&state, &name, trace).await;
    let vnc = if live == "running" { vnc_port_for(&state, &name, trace).await } else { None };
    let _ = sqlx::query("UPDATE vms SET state = ?, vnc_port = ?, updated_at = ? WHERE id = ?").bind(&live).bind(vnc).bind(iso_now()).bind(&id).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "vms.snapshot.rollback", "vm", Some(&id), json!({"snapshot": snap, "pre_restore": pre_restore})).await;
    Ok(Json(json!({"rolled_back": true, "snapshot": snap, "pre_restore": pre_restore, "state": live, "vnc_port": vnc})))
}

pub async fn list_isos(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let items = tokio::task::spawn_blocking(|| -> Vec<Value> {
        let mut out = Vec::new();
        let roots = ["/mnt", "/var/lib/libvirt/images"];
        for root in roots {
            let mut stack = vec![(std::path::PathBuf::from(root), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                if depth > 4 || out.len() >= 200 { continue; }
                let Ok(entries) = std::fs::read_dir(&dir) else { continue; };
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') { continue; }
                    let path = entry.path();
                    let Ok(meta) = std::fs::symlink_metadata(&path) else { continue; };
                    if meta.is_dir() { stack.push((path, depth + 1)); }
                    else if meta.is_file() && path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("iso")) {
                        out.push(json!({"path": path.to_string_lossy(), "name": name, "size": meta.len()}));
                    }
                }
            }
        }
        out
    }).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({"items": items})))
}

// ---------- Download manager (aria2 RPC) ----------

fn aria2_secret() -> String { std::env::var("LINAS_ARIA2_SECRET").unwrap_or_else(|_| "linas-aria2-local".into()) }

pub async fn aria2_change_global_option(state: &AppState, options: Value, trace: &str) -> ApiResult<Value> { aria2_call(state, "aria2.changeGlobalOption", vec![options], trace).await }

async fn aria2_call(state: &AppState, method: &str, params: Vec<Value>, trace: &str) -> ApiResult<Value> {
    let mut full = vec![json!(format!("token:{}", aria2_secret()))];
    full.extend(params);
    let payload = json!({"jsonrpc": "2.0", "id": "linas", "method": method, "params": full}).to_string();
    let out = priv_exec(state, "curl", &["-sS".into(), "--max-time".into(), "15".into(), "-H".into(), "Content-Type: application/json".into(), "-d".into(), payload, "http://127.0.0.1:6800/jsonrpc".into()], None, trace).await?;
    if !out.ok { return Err(ApiError::new(trace, StatusCode::SERVICE_UNAVAILABLE, "LINAS-DEP-002", "下载服务不可用", format!("aria2 RPC 不可用: {}", out.stderr.trim())).retryable()); }
    let parsed: Value = serde_json::from_str(&out.stdout).map_err(|_| ApiError::new(trace, StatusCode::BAD_GATEWAY, "LINAS-DEP-002", "下载服务响应异常", "aria2 返回了无法解析的数据"))?;
    if let Some(error) = parsed.get("error") { return Err(ApiError::bad_request(trace, format!("aria2 错误: {}", error["message"].as_str().unwrap_or("unknown")))); }
    Ok(parsed["result"].clone())
}

fn normalize_download(v: &Value) -> Value {
    json!({
        "gid": v["gid"], "status": v["status"], "total_length": v["totalLength"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
        "completed_length": v["completedLength"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
        "download_speed": v["downloadSpeed"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
        "dir": v["dir"], "uris": v["files"].as_array().into_iter().flatten().flat_map(|f| f["uris"].as_array().cloned().unwrap_or_default()).map(|u| u["uri"].clone()).collect::<Vec<_>>(),
        "filename": v["files"].as_array().and_then(|a| a.first()).map(|f| f["path"].clone()),
        "error_code": v["errorCode"], "error_message": v["errorMessage"],
    })
}

pub async fn list_downloads(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let active = aria2_call(&state, "aria2.tellActive", vec![], trace).await;
    let Ok(active) = active else { return Ok(Json(json!({"available": false, "items": [], "stats": null}))); };
    let waiting = aria2_call(&state, "aria2.tellWaiting", vec![json!(0), json!(200)], trace).await.unwrap_or(json!([]));
    let stopped = aria2_call(&state, "aria2.tellStopped", vec![json!(0), json!(200)], trace).await.unwrap_or(json!([]));
    let stats = aria2_call(&state, "aria2.getGlobalStat", vec![], trace).await.unwrap_or(Value::Null);
    let mut items = Vec::new();
    for group in [&active, &waiting, &stopped] { if let Some(arr) = group.as_array() { items.extend(arr.iter().map(normalize_download)); } }
    Ok(Json(json!({"available": true, "items": items, "stats": {"download_speed": stats["downloadSpeed"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0), "upload_speed": stats["uploadSpeed"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0), "active": stats["numActive"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0), "waiting": stats["numWaiting"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0), "stopped": stats["numStopped"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0)}})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadReq { pub url: String, pub dataset_id: String, #[serde(default)] pub path: String, pub filename: Option<String> }

pub async fn create_download(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<DownloadReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    if !(body.url.starts_with("http://") || body.url.starts_with("https://") || body.url.starts_with("ftp://") || body.url.starts_with("magnet:?")) || body.url.len() > 4096 || body.url.contains(['\n', '\r', '\0']) {
        return Err(ApiError::field(trace, "url", "下载 URL 仅支持 http、https、ftp、magnet 且不能包含控制字符"));
    }
    const META_LIMIT: u64 = 50 * 1024 * 1024;
    let policy = crate::nas_common::get_setting(&state.pool, "apps.global_policy").await.unwrap_or(Value::Null);
    let allowed: Vec<String> = policy["downloads"]["allowed_groups"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_else(|| vec!["administrators".into(), "operators".into()]);
    let is_privileged = matches!(ctx.effective_role, crate::auth::Role::Owner | crate::auth::Role::Admin | crate::auth::Role::Operator);
    let in_group: i64 = if allowed.is_empty() { 1 } else {
        let mut q = String::from("SELECT COUNT(*) FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ? AND (g.name IN (");
        for i in 0..allowed.len() { if i > 0 { q.push(','); } q.push('?'); }
        q.push_str(") OR g.id IN ("); for i in 0..allowed.len() { if i > 0 { q.push(','); } q.push('?'); } q.push_str("))");
        let mut query = sqlx::query_scalar::<_, i64>(&q).bind(&ctx.user.id);
        for a in &allowed { query = query.bind(a); }
        for a in &allowed { query = query.bind(a); }
        query.fetch_one(&state.pool).await.unwrap_or(0)
    };
    if !is_privileged && in_group == 0 {
        return Err(ApiError::new(trace, StatusCode::FORBIDDEN, "LINAS-AUTHZ-001", "当前用户不在下载服务授权组", "请联系管理员将你加入下载服务 allowed_groups"));
    }
    if body.url.starts_with("magnet:?") {
        for pair in body.url.split(|c| c == '?' || c == '&').skip(1) {
            if let Some(v) = pair.strip_prefix("xl=") { if let Ok(n) = v.parse::<u64>() { if n > META_LIMIT { return Err(ApiError::new(trace, StatusCode::PAYLOAD_TOO_LARGE, "LINAS-DOWNLOAD-META", "磁力元数据超过 50 MiB 上限", format!("声明的元数据大小 {:.1} MiB 超过 50 MiB，未创建任务", n as f64 / 1048576.0))); } } }
        }
    }
    let mount: Option<String> = sqlx::query_scalar("SELECT mount_path FROM storage_datasets WHERE id = ?").bind(&body.dataset_id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    let mount = mount.ok_or_else(|| nf(trace, "数据集"))?;
    let rel = clean_relative(&body.path).map_err(|e| ApiError::field(trace, "path", e))?;
    let dir = if rel.is_empty() { std::path::PathBuf::from(&mount) } else { std::path::PathBuf::from(&mount).join(&rel) };
    let canonical_mount = std::fs::canonicalize(&mount).map_err(|_| conflict(trace, "数据集未挂载"))?;
    let canonical_dir = std::fs::canonicalize(&dir).map_err(|_| ApiError::field(trace, "path", "下载目录不存在"))?;
    if !canonical_dir.starts_with(&canonical_mount) || !canonical_dir.is_dir() { return Err(ApiError::field(trace, "path", "下载目录非法")); }
    let mut opts = json!({"dir": canonical_dir.to_string_lossy(), "continue": "true", "max-connection-per-server": "4"});
    if let Some(name) = &body.filename { if !valid_name(name, 255) { return Err(ApiError::field(trace, "filename", "文件名不合法")); } opts["out"] = json!(name); }
    let is_magnet = body.url.starts_with("magnet:?");
    let gid = aria2_call(&state, "aria2.addUri", vec![json!([body.url]), opts], trace).await?;
    if is_magnet {
        // 磁力链接的元数据在添加后才解析；超过 50 MiB 时立即移除任务并返回专用错误码。
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        if let Ok(st) = aria2_call(&state, "aria2.tellStatus", vec![gid.clone(), json!(["totalLength", "bittorrent", "status"])], trace).await {
            let total = st["totalLength"].as_str().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            if total > META_LIMIT {
                let _ = aria2_call(&state, "aria2.forceRemove", vec![gid.clone()], trace).await;
                return Err(ApiError::new(trace, StatusCode::PAYLOAD_TOO_LARGE, "LINAS-DOWNLOAD-META", "磁力元数据超过 50 MiB 上限", format!("解析元数据 {:.1} MiB 超过 50 MiB，已移除任务", total as f64 / 1048576.0)).with_extra("gid", gid));
            }
        }
    }
    audit_action(&state, &headers, &ctx, "downloads.create", "download", gid.as_str(), json!({"url": body.url, "dataset_id": body.dataset_id})).await;
    Ok((StatusCode::ACCEPTED, Json(json!({"gid": gid, "status": "queued"}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadActionReq { pub action: String, pub gid: String }

pub async fn download_action(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, NasJson(body): NasJson<DownloadActionReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "files.use")?;
    if body.gid.is_empty() || body.gid.len() > 64 || !body.gid.chars().all(|c| c.is_ascii_hexdigit()) { return Err(ApiError::field(trace, "gid", "gid 不合法")); }
    let method = match body.action.as_str() { "pause" => "aria2.pause", "resume" => "aria2.unpause", "remove" => "aria2.remove", "remove_downloaded" => "aria2.removeDownloadResult", _ => return Err(ApiError::field(trace, "action", "action 允许 pause、resume、remove、remove_downloaded")) };
    let result = aria2_call(&state, method, vec![json!(body.gid)], trace).await?;
    Ok(Json(json!({"ok": true, "result": result})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxReq { pub sandbox_enabled: bool, #[serde(default)] pub read_only: bool, pub pids_limit: i64, #[serde(default)] pub memory_mb: i64, #[serde(default)] pub cpu_limit: String }

pub async fn update_app_sandbox(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<SandboxReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    validate_sandbox(trace, body.pids_limit, body.memory_mb, &body.cpu_limit)?;
    let cpu_limit = body.cpu_limit.trim().to_string();
    let row = sqlx::query("SELECT id, image, command_json, ports_json, volumes_json, env_json, restart_policy, enabled, sandbox_enabled, read_only, pids_limit, memory_mb, cpu_limit, gpu_pci FROM apps WHERE id = ?").bind(&id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace, "应用"))?;
    let image = row_str(&row, "image"); let command: Vec<String> = serde_json::from_str(&row_str(&row, "command_json")).unwrap_or_default();
    let ports: Value = serde_json::from_str(&row_str(&row, "ports_json")).unwrap_or(json!([]));
    let volumes: Value = serde_json::from_str(&row_str(&row, "volumes_json")).unwrap_or(json!([]));
    let env: Value = serde_json::from_str(&row_str(&row, "env_json")).unwrap_or(json!({}));
    let restart = row_str(&row, "restart_policy");
    let enabled = row.try_get::<i64, _>("enabled").unwrap_or(0) != 0;
    let old = (row.try_get::<i64, _>("sandbox_enabled").unwrap_or(1) != 0, row.try_get::<i64, _>("read_only").unwrap_or(0) != 0, row.try_get::<i64, _>("pids_limit").unwrap_or(256), row.try_get::<i64, _>("memory_mb").unwrap_or(0), row_str(&row, "cpu_limit"));
    let gpu_pci = row_str(&row, "gpu_pci");
    let gpu_args = if gpu_pci.is_empty() { Vec::new() } else {
        let vendor = std::fs::read_to_string(format!("/sys/bus/pci/devices/{gpu_pci}/vendor")).map(|s| s.trim().to_string()).unwrap_or_default();
        gpu_container_args(&gpu_pci, &vendor).unwrap_or_default()
    };
    let name = container_name(&id);
    let now = iso_now();
    sqlx::query("UPDATE apps SET sandbox_enabled = ?, read_only = ?, pids_limit = ?, memory_mb = ?, cpu_limit = ?, updated_at = ? WHERE id = ?")
        .bind(if body.sandbox_enabled { 1 } else { 0 }).bind(if body.read_only { 1 } else { 0 }).bind(body.pids_limit).bind(body.memory_mb).bind(&cpu_limit).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    let rm = priv_exec(&state, "docker", &["rm".into(), "-f".into(), name.clone()], None, trace).await?;
    if !rm.ok && !rm.stderr.contains("No such container") {
        sqlx::query("UPDATE apps SET sandbox_enabled = ?, read_only = ?, pids_limit = ?, memory_mb = ?, cpu_limit = ?, updated_at = ? WHERE id = ?")
            .bind(if old.0 { 1 } else { 0 }).bind(if old.1 { 1 } else { 0 }).bind(old.2).bind(old.3).bind(&old.4).bind(&now).bind(&id).execute(&state.pool).await.ok();
        return Err(bad_cmd_error(trace, "移除旧应用容器", &rm));
    }
    let args = app_args(&image, &command, ports.as_array().unwrap_or(&vec![]), volumes.as_array().unwrap_or(&vec![]), &env, &restart, &name, enabled, body.sandbox_enabled, body.read_only, body.pids_limit, body.memory_mb, &cpu_limit, &gpu_args);
    let out = priv_exec(&state, "docker", &args, None, trace).await?;
    if !out.ok {
        // Roll back configuration and try to restore the previous container so the app is not left missing.
        sqlx::query("UPDATE apps SET sandbox_enabled = ?, read_only = ?, pids_limit = ?, memory_mb = ?, cpu_limit = ?, updated_at = ? WHERE id = ?")
            .bind(if old.0 { 1 } else { 0 }).bind(if old.1 { 1 } else { 0 }).bind(old.2).bind(old.3).bind(&old.4).bind(&now).bind(&id).execute(&state.pool).await.ok();
        let old_args = app_args(&image, &command, ports.as_array().unwrap_or(&vec![]), volumes.as_array().unwrap_or(&vec![]), &env, &restart, &name, enabled, old.0, old.1, old.2, old.3, &old.4, &gpu_args);
        let _ = priv_exec(&state, "docker", &old_args, None, trace).await;
        return Err(bad_cmd_error(trace, "按新沙箱策略重建应用容器", &out));
    }
    audit_action(&state, &headers, &ctx, "apps.sandbox.update", "app", Some(&id), json!({"sandbox_enabled": body.sandbox_enabled, "read_only": body.read_only, "pids_limit": body.pids_limit, "memory_mb": body.memory_mb, "cpu_limit": cpu_limit})).await;
    Ok(Json(json!({"id": id, "sandbox_enabled": body.sandbox_enabled, "read_only": body.read_only, "pids_limit": body.pids_limit, "memory_mb": body.memory_mb, "cpu_limit": cpu_limit, "recreated": true, "running": enabled})))
}
