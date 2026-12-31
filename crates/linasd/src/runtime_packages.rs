use std::{
    path::{Path, PathBuf},
    process::Command,
};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, bad_cmd_error, priv_exec, require_cap},
    request_id::RequestId,
};

const PUBKEY_PATH: &str = "/etc/linas/update.pub";
const INSTALLER_PROGRAM: &str = "linas-package-install";

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}

fn package_base() -> PathBuf {
    if Path::new("/mnt/tank/main").is_dir() {
        PathBuf::from("/mnt/tank/main/.linas/packages")
    } else {
        PathBuf::from("/system-data/packages")
    }
}

fn repo_dir(base: &Path) -> PathBuf {
    let on_pool = base.join("repo");
    if on_pool.join("index.json").is_file() || on_pool.join("index.json.sig").is_file() {
        return on_pool;
    }
    let system = PathBuf::from("/system-data/packages/repo");
    if system.exists() { system } else { on_pool }
}

fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn load_signed_index(repo: &Path) -> Result<Value, String> {
    if !Path::new(PUBKEY_PATH).is_file() {
        return Err("缺少 /etc/linas/update.pub，拒绝加载未验签组件索引".into());
    }
    let index_path = repo.join("index.json");
    let sig_path = repo.join("index.json.sig");
    if !index_path.is_file() || !sig_path.is_file() {
        return Err("组件仓库缺少 index.json 或 index.json.sig".into());
    }
    // Ed25519 keys require pkeyutl -rawin; RSA/ECDSA keys use dgst -sha256.
    let ed = Command::new("/usr/bin/openssl")
        .args([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            PUBKEY_PATH,
            "-rawin",
            "-in",
        ])
        .arg(&index_path)
        .arg("-sigfile")
        .arg(&sig_path)
        .output()
        .map_err(|e| format!("无法执行 openssl: {e}"))?;
    if !ed.status.success() {
        let rsa = Command::new("/usr/bin/openssl")
            .args(["dgst", "-sha256", "-verify", PUBKEY_PATH, "-signature"])
            .arg(&sig_path)
            .arg(&index_path)
            .output()
            .map_err(|e| format!("无法执行 openssl: {e}"))?;
        if !rsa.status.success() {
            return Err(format!(
                "组件索引签名校验失败: {}",
                String::from_utf8_lossy(&ed.stderr).trim()
            ));
        }
    }
    let text = std::fs::read_to_string(&index_path).map_err(|e| format!("读取索引失败: {e}"))?;
    serde_json::from_str::<Value>(&text).map_err(|e| format!("组件索引不是合法 JSON: {e}"))
}

/// 镜像内置的运行时组件（国内网络无需在线下载或按需安装）。
fn preinstalled_path(id: &str) -> Option<&'static str> {
    match id {
        "docker" if Path::new("/usr/bin/docker").is_file()
            && Path::new("/usr/sbin/dockerd").is_file() =>
        {
            Some("/usr/sbin/dockerd")
        }
        "k3s" if Path::new("/usr/local/bin/k3s").is_file() => Some("/usr/local/bin/k3s"),
        _ => None,
    }
}

fn installed_receipts(base: &Path) -> Vec<Value> {
    let dir = base.join("installed");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(entry.path()) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                items.push(v);
            }
        }
    }
    items
}

fn package_view(pkg: &Value, repo: &Path, installed: &[Value]) -> Value {
    let id = pkg["id"].as_str().unwrap_or("");
    let version = pkg["version"].as_str().unwrap_or("");
    let archive = pkg["archive"].as_str().unwrap_or("");
    let installed_rec = installed.iter().find(|r| r["id"].as_str() == Some(id));
    let installed_version = installed_rec
        .and_then(|r| r["version"].as_str())
        .unwrap_or("");
    let archive_path = repo.join(archive);
    let size_bytes = std::fs::metadata(&archive_path)
        .map(|m| m.len())
        .unwrap_or(0);
    json!({
        "id": id,
        "name": pkg["name"].as_str().unwrap_or(id),
        "version": version,
        "category": pkg["category"].as_str().unwrap_or("runtime"),
        "description": pkg["description"].as_str().unwrap_or(""),
        "sha256": pkg["sha256"].as_str().unwrap_or(""),
        "archive": archive,
        "archive_present": archive_path.is_file(),
        "size_bytes": size_bytes,
        "installed": installed_rec.is_some() || preinstalled_path(id).is_some(),
        "preinstalled": preinstalled_path(id).is_some(),
        "installed_version": if installed_version.is_empty() {
            if preinstalled_path(id).is_some() { Value::String(version.to_string()) } else { Value::Null }
        } else { json!(installed_version) },
        "install_path": installed_rec.map(|r| r["install_path"].clone())
            .or_else(|| preinstalled_path(id).map(|p| Value::String(p.to_string())))
            .unwrap_or(Value::Null),
        "service": pkg["service"].as_str(),
        "restart_required": pkg["restart_required"].as_bool().unwrap_or(false),
    })
}

pub async fn list_packages(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let base = package_base();
    let repo = repo_dir(&base);
    let installed = installed_receipts(&base);
    let result = load_signed_index(&repo);
    let (ready, error, packages) = match result {
        Ok(index) => (
            true,
            None,
            index["packages"].as_array().cloned().unwrap_or_default(),
        ),
        Err(err) => (false, Some(err), Vec::new()),
    };
    let items: Vec<Value> = packages
        .iter()
        .map(|p| package_view(p, &repo, &installed))
        .collect();
    Ok(Json(json!({
        "repo": {"ready": ready, "error": error, "path": repo, "public_key": PUBKEY_PATH},
        "base_dir": base,
        "installed": installed,
        "items": items,
        "storage_policy": "优先安装到数据池 /mnt/tank/main/.linas/packages；无数据池时回退到 /system-data/packages",
        "signature_algorithm": "sha256 + RSA/EC via openssl dgst",
    })))
}

pub async fn refresh_packages(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可刷新运行时组件仓库",
        ));
    }
    let base = package_base();
    let repo = repo_dir(&base);
    let index = load_signed_index(&repo).map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-SIGNATURE",
            "组件仓库验签失败",
            e,
        )
    })?;
    let packages = index["packages"].as_array().cloned().unwrap_or_default();
    let available = packages
        .iter()
        .filter(|p| repo.join(p["archive"].as_str().unwrap_or("")).is_file())
        .count();
    audit_action(
        &_state,
        &headers,
        &ctx,
        "system.packages.refresh",
        "runtime_package_repo",
        None,
        json!({"count": packages.len(), "available": available}),
    )
    .await;
    Ok(Json(
        json!({"refreshed": true, "version": index["version"], "count": packages.len(), "available": available}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallReq {
    pub confirm: String,
}

pub async fn install_package(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<InstallReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可安装运行时组件",
        ));
    }
    if body.confirm != "INSTALL" {
        return Err(ApiError::field(trace, "confirm", "确认文本必须为 INSTALL"));
    }
    let base = package_base();
    let repo = repo_dir(&base);
    let index = load_signed_index(&repo).map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-SIGNATURE",
            "组件仓库验签失败",
            e,
        )
    })?;
    let packages = index["packages"].as_array().cloned().unwrap_or_default();
    let pkg = packages
        .iter()
        .find(|p| p["id"].as_str() == Some(id.as_str()))
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "组件不存在",
                format!("组件 {id} 不在已签名索引中"),
            )
        })?;
    if let Some(path) = preinstalled_path(&id) {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-PKG-PREINSTALLED",
            "组件已内置于系统镜像",
            format!("{id} 已随系统镜像离线预装（{path}），无需再次安装"),
        ));
    }
    let version = pkg["version"].as_str().unwrap_or("");
    let archive_name = pkg["archive"].as_str().unwrap_or("");
    if archive_name.is_empty() || archive_name.contains('/') || archive_name.contains("..") {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-ARCHIVE",
            "组件归档名非法",
            archive_name.to_string(),
        ));
    }
    let archive = repo.join(archive_name);
    if !archive.is_file() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-MISSING",
            "组件归档不存在",
            archive.display().to_string(),
        ));
    }
    let expected = pkg["sha256"].as_str().unwrap_or("");
    if expected.len() != 64 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-HASH",
            "组件索引缺少有效 SHA-256",
            "sha256 必须为 64 位十六进制",
        ));
    }
    let archive_for_hash = archive.clone();
    let actual = tokio::task::spawn_blocking(move || sha256_file(&archive_for_hash))
        .await
        .map_err(|_| internal(trace))?
        .map_err(|_| internal(trace))?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-HASH",
            "组件包 SHA-256 校验失败",
            "归档内容与签名索引不一致",
        ));
    }
    let args = vec![
        "install".into(),
        id.clone(),
        version.to_string(),
        archive.display().to_string(),
        expected.to_string(),
        base.display().to_string(),
    ];
    let out = priv_exec(&state, INSTALLER_PROGRAM, &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "安装运行时组件", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.packages.install",
        "runtime_package",
        Some(&id),
        json!({"version": version, "base": base}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"installed": true, "id": id, "version": version, "base_dir": base, "output": out.stdout.trim()}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UninstallReq {
    pub confirm: String,
}

pub async fn uninstall_package(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UninstallReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可卸载运行时组件",
        ));
    }
    if body.confirm != id {
        return Err(ApiError::field(trace, "confirm", "确认文本必须等于组件 ID"));
    }
    let base = package_base();
    let out = priv_exec(
        &state,
        INSTALLER_PROGRAM,
        &["uninstall".into(), id.clone(), base.display().to_string()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "卸载运行时组件", &out));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.packages.uninstall",
        "runtime_package",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"uninstalled": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageServiceReq {
    pub action: String,
}

/// 启停已安装组件对应的 systemd 服务（例如 Docker 安装后引擎未就绪时可重启）。
pub async fn package_service(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<PackageServiceReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可操作运行时组件服务",
        ));
    }
    if !matches!(body.action.as_str(), "start" | "stop" | "restart") {
        return Err(ApiError::field(
            trace,
            "action",
            "action 允许 start、stop、restart",
        ));
    }
    let base = package_base();
    let installed = installed_receipts(&base);
    let receipt = installed
        .iter()
        .find(|r| r["id"].as_str() == Some(id.as_str()))
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "组件尚未安装",
                format!("组件 {id} 未安装，无法操作服务"),
            )
        })?;
    let service = receipt["service"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(id.as_str());
    if !service
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
    {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-PKG-SERVICE",
            "组件服务名非法",
            service.to_string(),
        ));
    }
    let args = vec![body.action.clone(), service.to_string()];
    let out = priv_exec(&state, "systemctl", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(
            trace,
            &format!("{} 组件服务 {}", service, body.action),
            &out,
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.packages.service",
        "runtime_package",
        Some(&id),
        json!({"service": service, "action": body.action}),
    )
    .await;
    Ok(Json(
        json!({"ok": true, "id": id, "service": service, "action": body.action}),
    ))
}
