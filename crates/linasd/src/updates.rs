use std::{path::Path, time::Duration};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, bad_cmd_error, get_setting, iso_now, new_id, priv_exec, priv_write_file, put_setting, require_cap, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }

fn boot_cmdline() -> String { std::fs::read_to_string("/proc/cmdline").unwrap_or_default() }

fn slot_from_cmdline() -> (&'static str, String) {
    let cmd = boot_cmdline();
    let mut partuuid = String::new();
    for token in cmd.split_whitespace() { if let Some(v) = token.strip_prefix("root=PARTUUID=") { partuuid = v.to_string(); } }
    let a = std::fs::read_link("/dev/disk/by-partlabel/LINAS_ROOT_A").ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())).unwrap_or_default();
    let b = std::fs::read_link("/dev/disk/by-partlabel/LINAS_ROOT_B").ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())).unwrap_or_default();
    let slot = if !partuuid.is_empty() && partuuid == b { "B" } else if !partuuid.is_empty() && partuuid == a { "A" } else { "A" };
    (slot, partuuid)
}

fn current_version() -> String { std::fs::read_to_string("/etc/linas-release").map(|s| s.trim().to_string()).unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string()) }

async fn blkid_partuuid(state: &AppState, label: &str, trace: &str) -> String {
    let path = format!("/dev/disk/by-partlabel/{label}");
    let out = priv_exec(state, "blkid", &["-s".into(), "PARTUUID".into(), "-o".into(), "value".into(), path], None, trace).await;
    out.ok().map(|o| o.stdout.trim().to_string()).unwrap_or_default()
}

pub async fn status(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let (active_slot, root_partuuid) = slot_from_cmdline();
    let version = current_version();
    let pending: Option<Value> = std::fs::read_to_string("/system-data/update-pending.json").ok().and_then(|s| serde_json::from_str(&s).ok());
    let rows = sqlx::query("SELECT id, version, from_version, target_slot, status, payload_sha256, message, created_at, updated_at FROM update_history ORDER BY created_at DESC LIMIT 20").fetch_all(&state.pool).await.unwrap_or_default();
    let history: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "version": row_str(&r,"version"), "from_version": r.try_get::<Option<String>,_>("from_version").ok().flatten(), "target_slot": row_str(&r,"target_slot"), "status": row_str(&r,"status"), "payload_sha256": row_str(&r,"payload_sha256"), "message": r.try_get::<Option<String>,_>("message").ok().flatten(), "created_at": row_str(&r,"created_at"), "updated_at": row_str(&r,"updated_at")})).collect();
    let pubkey = Path::new("/etc/linas/update.pub").exists();
    let a_present = tokio::fs::metadata("/dev/disk/by-partlabel/LINAS_ROOT_A").await.is_ok();
    let b_present = tokio::fs::metadata("/dev/disk/by-partlabel/LINAS_ROOT_B").await.is_ok();
    Ok(Json(json!({
        "version": version, "active_slot": active_slot,
        "slots": {"A": {"present": a_present, "partuuid": blkid_partuuid(&state, "LINAS_ROOT_A", trace).await}, "B": {"present": b_present, "partuuid": blkid_partuuid(&state, "LINAS_ROOT_B", trace).await}},
        "root_device": root_partuuid,
        "update_channel": {"configured": pubkey, "signed": pubkey, "signature_algorithm": "ed25519-or-rsa-sha256-via-openssl", "public_key_path": "/etc/linas/update.pub", "bundle_dir": "/system-data/updates"},
        "pending": pending, "history": history
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyReq {
    pub bundle_dir: Option<String>,
    pub version: Option<String>,
    pub root_image_path: Option<String>,
    pub uki_path: Option<String>,
    pub sha256: Option<String>,
    pub signature_b64: Option<String>,
    pub confirm: String,
}

pub async fn apply(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ApplyReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅所有者可执行系统更新")); }
    if body.confirm != "UPDATE" { return Err(ApiError::field(trace, "confirm", "确认文本必须为 UPDATE")); }
    let pubkey = "/etc/linas/update.pub";
    if !Path::new(pubkey).is_file() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-NO-KEY", "更新通道未配置签名公钥", "缺少 /etc/linas/update.pub，拒绝安装未签名更新")); }
    let (bundle_dir, manifest_text) = if let Some(dir) = &body.bundle_dir {
        if !dir.starts_with("/system-data/updates/") && !dir.starts_with("/mnt/") { return Err(ApiError::field(trace, "bundle_dir", "更新包目录必须位于 /system-data/updates/ 或 /mnt/")); }
        if dir.contains("..") { return Err(ApiError::field(trace, "bundle_dir", "更新包路径非法")); }
        let manifest = tokio::fs::read_to_string(format!("{dir}/manifest.json")).await.map_err(|_| ApiError::field(trace, "bundle_dir", "更新包缺少 manifest.json"))?;
        (dir.clone(), manifest)
    } else {
        let version = body.version.clone().ok_or_else(|| ApiError::field(trace, "version", "缺少版本号"))?;
        if version.len() > 64 || !version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+')) { return Err(ApiError::field(trace, "version", "版本号不合法")); }
        let root = body.root_image_path.clone().ok_or_else(|| ApiError::field(trace, "root_image_path", "缺少根文件系统镜像路径"))?;
        let uki = body.uki_path.clone().ok_or_else(|| ApiError::field(trace, "uki_path", "缺少 UKI 路径"))?;
        let sha = body.sha256.clone().ok_or_else(|| ApiError::field(trace, "sha256", "缺少镜像 SHA-256"))?;
        (String::new(), json!({"version": version, "root_image": root, "uki": uki, "sha256": sha}).to_string())
    };
    let manifest: Value = serde_json::from_str(&manifest_text).map_err(|_| ApiError::field(trace, "bundle_dir", "manifest.json 不是合法 JSON"))?;
    let version = manifest["version"].as_str().unwrap_or("").to_string();
    if version.is_empty() { return Err(ApiError::field(trace, "version", "更新 manifest 缺少 version")); }
    let root_image = manifest["root_image"].as_str().unwrap_or("").to_string();
    let uki = manifest["uki"].as_str().unwrap_or("").to_string();
    let expected_sha = manifest["sha256"].as_str().unwrap_or("").to_string();
    if root_image.is_empty() || uki.is_empty() || expected_sha.len() != 64 { return Err(ApiError::field(trace, "manifest", "manifest 必须包含 version、root_image、uki、sha256")); }
    let resolve = |p: &str| -> String { if p.starts_with('/') { p.to_string() } else if bundle_dir.is_empty() { p.to_string() } else { format!("{}/{}", bundle_dir.trim_end_matches('/'), p) } };
    let root_path = resolve(&root_image); let uki_path = resolve(&uki);
    if !Path::new(&root_path).is_file() || !Path::new(&uki_path).is_file() { return Err(ApiError::field(trace, "manifest", "更新包内 root_image 或 uki 文件不存在")); }
    if root_path.len() > 512 || uki_path.len() > 512 || root_path.contains("..") || uki_path.contains("..") { return Err(ApiError::field(trace, "manifest", "更新包文件路径非法")); }
    // 1) Verify signature before touching any block device.
    let signature_text = if let Some(sig) = &body.signature_b64 { sig.clone() } else if !bundle_dir.is_empty() { tokio::fs::read_to_string(format!("{bundle_dir}/manifest.sig")).await.unwrap_or_default() } else { String::new() };
    let signature_text = signature_text.trim();
    if signature_text.is_empty() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-UNSIGNED", "更新包未签名", "必须提供 manifest.sig 或 signature_b64")); }
    let sig_bytes = base64::engine::general_purpose::STANDARD.decode(signature_text).or_else(|_| hex_decode(signature_text)).map_err(|_| ApiError::field(trace, "signature_b64", "签名不是合法 Base64/Hex"))?;
    priv_write_file(&state, "/run/linas/update.manifest", &manifest_text, 0o644, trace).await?;
    // 签名是二进制，先由 linasd 写入临时文件再特权复制，避免 D-Bus 字符串传输破坏字节。
    let tmp_sig = "/system-data/update-signature.bin";
    tokio::fs::write(tmp_sig, &sig_bytes).await.map_err(|_| internal(trace))?;
    priv_exec(&state, "cp", &[tmp_sig.into(), "/run/linas/update.sig".into()], None, trace).await?;
    let _ = tokio::fs::remove_file(tmp_sig).await;
    if let Err(e) = priv_exec(&state, "chmod", &["0600".into(), "/run/linas/update.sig".into()], None, trace).await { return Err(e); }
    let verify_ed = priv_exec(&state, "openssl", &["pkeyutl".into(), "-verify".into(), "-pubin".into(), "-inkey".into(), pubkey.into(), "-rawin".into(), "-in".into(), "/run/linas/update.manifest".into(), "-sigfile".into(), "/run/linas/update.sig".into()], None, trace).await?;
    let verify = if verify_ed.ok { verify_ed } else {
        priv_exec(&state, "openssl", &["dgst".into(), "-sha256".into(), "-verify".into(), pubkey.into(), "-signature".into(), "/run/linas/update.sig".into(), "/run/linas/update.manifest".into()], None, trace).await?
    };
    if !verify.ok { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-SIGNATURE", "更新签名校验失败", verify.stderr.trim().chars().take(200).collect::<String>())); }
    // 2) Verify payload SHA-256.
    let root_path2 = root_path.clone();
    let actual_sha = tokio::task::spawn_blocking(move || -> Result<String, std::io::Error> {
        use std::io::Read;
        let mut file = std::fs::File::open(&root_path2)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 { break; }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
    }).await.map_err(|_| internal(trace))?.map_err(|_| ApiError::field(trace, "root_image", "无法读取根镜像"))?;
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-HASH", "更新镜像校验失败", "payload SHA-256 与 manifest 不一致")); }
    // 3) Write inactive slot and stage UKI, keeping backup for rollback.
    let (active_slot, _) = slot_from_cmdline();
    let target_slot = if active_slot == "A" { "B" } else { "A" };
    let target_dev = format!("/dev/disk/by-partlabel/LINAS_ROOT_{target_slot}");
    if !Path::new(&target_dev).exists() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-SLOT", "目标槽位不存在", target_dev)); }
    let backup_dir = "/system-data/update-rollback";
    std::fs::create_dir_all(backup_dir).ok();
    let _ = priv_exec(&state, "cp", &["/boot/efi/EFI/BOOT/BOOTX64.EFI".into(), format!("{backup_dir}/BOOTX64.EFI")], None, trace).await;
    let _ = priv_exec(&state, "cp", &["/boot/efi/EFI/LINUX/linas-a.efi".into(), format!("{backup_dir}/linas-a.efi")], None, trace).await;
    let dd = priv_exec(&state, "dd", &[format!("if={root_path}"), format!("of={target_dev}"), "bs=4M".into(), "conv=fsync".into(), "status=none".into()], None, trace).await?;
    if !dd.ok { return Err(bad_cmd_error(trace, "写入非活动根槽位", &dd)); }
    // Mount both ESPs and install the new UKI under both slot names.
    let mount_a = if Path::new("/boot/efi/EFI/BOOT").is_dir() { true } else { priv_exec(&state, "mount", &["/dev/disk/by-partlabel/LINAS_ESP_A".into(), "/boot/efi".into()], None, trace).await.map(|o| o.ok).unwrap_or(false) };
    if !mount_a { return Err(ApiError::new(trace, StatusCode::INTERNAL_SERVER_ERROR, "LINAS-UPDATE-ESP", "无法挂载 ESP A", "更新未写入启动项")); }
    for dest in ["/boot/efi/EFI/BOOT/BOOTX64.EFI".to_string(), format!("/boot/efi/EFI/LINUX/linas-{}.efi", target_slot.to_ascii_lowercase()), "/boot/efi/EFI/LINUX/linas-a.efi".to_string()] {
        let out = priv_exec(&state, "cp", &[uki_path.clone(), dest], None, trace).await?;
        if !out.ok { return Err(bad_cmd_error(trace, "写入 EFI 启动文件", &out)); }
    }
    let _ = priv_exec(&state, "sync", &[], None, trace).await;
    let now = iso_now(); let id = new_id();
    let pending = json!({"version": version, "from_version": current_version(), "target_slot": target_slot, "backup_dir": backup_dir, "created_at": now, "attempts": 0, "manifest": manifest});
    tokio::fs::write("/system-data/update-pending.json", serde_json::to_string_pretty(&pending).unwrap_or_default()).await.map_err(|_| internal(trace))?;
    sqlx::query("INSERT INTO update_history (id, version, from_version, target_slot, status, payload_sha256, message, created_at, updated_at) VALUES (?, ?, ?, ?, 'installed', ?, ?, ?, ?)")
        .bind(&id).bind(&version).bind(current_version()).bind(target_slot).bind(&actual_sha).bind("等待重启进入新槽位并进行健康确认").bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "updates.apply", "update", Some(&id), json!({"version": version, "target_slot": target_slot})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "version": version, "target_slot": target_slot, "restart_required": true, "signed": true}))))
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 { return Err(()); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).map_err(|_| ())).collect()
}

pub async fn confirm(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    let pending_path = "/system-data/update-pending.json";
    let Some(raw) = std::fs::read_to_string(pending_path).ok() else { return Err(ApiError::conflict(trace, "没有待确认的更新")); };
    let pending: Value = serde_json::from_str(&raw).unwrap_or(json!({}));
    let (slot, _) = slot_from_cmdline();
    if pending["target_slot"].as_str() != Some(slot) { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-WRONG-SLOT", "尚未进入新系统槽位", format!("当前槽位 {slot} 与目标槽位不一致"))); }
    let _ = std::fs::remove_file(pending_path);
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'success', message = '新槽位健康确认通过', updated_at = ? WHERE target_slot = ? AND status = 'installed'").bind(&now).bind(slot).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "updates.confirm", "update", None, json!({"slot": slot, "version": pending["version"]})).await;
    Ok(Json(json!({"confirmed": true, "active_slot": slot})))
}

pub async fn rollback(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅所有者可执行回滚")); }
    let backup = "/system-data/update-rollback/BOOTX64.EFI";
    if !Path::new(backup).is_file() { return Err(ApiError::conflict(trace, "没有可用的启动回滚备份")); }
    let cp = priv_exec(&state, "cp", &[backup.into(), "/boot/efi/EFI/BOOT/BOOTX64.EFI".into()], None, trace).await?;
    if !cp.ok { return Err(bad_cmd_error(trace, "恢复上一版 UKI", &cp)); }
    let _ = priv_exec(&state, "cp", &["/system-data/update-rollback/linas-a.efi".into(), "/boot/efi/EFI/LINUX/linas-a.efi".into()], None, trace).await;
    let _ = std::fs::remove_file("/system-data/update-pending.json");
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = '已恢复上一版启动文件', updated_at = ? WHERE status IN ('installed', 'health_check')").bind(&now).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "updates.rollback", "update", None, json!({"backup": backup})).await;
    let _ = priv_exec(&state, "systemctl", &["reboot".into(), "--no-block".into()], None, trace).await;
    Ok(Json(json!({"rolled_back": true, "reboot_requested": true})))
}

pub async fn tick(state: &AppState) {
    auto_update_tick(state).await;
    let pending_path = "/system-data/update-pending.json";
    let Ok(raw) = std::fs::read_to_string(pending_path) else { return; };
    let Ok(mut pending) = serde_json::from_str::<Value>(&raw) else { return; };
    let (slot, _) = slot_from_cmdline();
    let target = pending["target_slot"].as_str().unwrap_or("");
    let created = pending["created_at"].as_str().unwrap_or("");
    let created_at = chrono::DateTime::parse_from_rfc3339(created).ok().map(|d| d.with_timezone(&chrono::Utc));
    if slot == target && current_version() == pending["version"].as_str().unwrap_or("") {
        if pending["status"].as_str().is_none() {
            pending["status"] = json!("health_check");
            let _ = tokio::fs::write(pending_path, pending.to_string()).await;
        }
        let expired = created_at.is_some_and(|t| chrono::Utc::now().signed_duration_since(t).num_seconds() > 600);
        if expired {
            let _ = rollback_from_background(state).await;
        }
    } else if slot != target {
        let attempts = pending["attempts"].as_i64().unwrap_or(0) + 1;
        pending["attempts"] = json!(attempts);
        let _ = tokio::fs::write(pending_path, pending.to_string()).await;
        if attempts >= 3 { let _ = rollback_from_background(state).await; }
    }
}

fn version_tuple(v: &str) -> Vec<u64> {
    v.trim_start_matches('v').split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).take(4).filter_map(|s| s.parse().ok()).collect()
}

fn version_newer(candidate: &str, current: &str) -> bool {
    if candidate.trim().is_empty() { return false; }
    let a = version_tuple(candidate); let b = version_tuple(current);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0); let y = b.get(i).copied().unwrap_or(0);
        if x != y { return x > y; }
    }
    false
}

fn default_auto_config() -> Value { json!({"enabled": false, "manifest_url": "", "interval_hours": 24, "channel": "stable"}) }

async fn fetch_manifest(state: &AppState, config: &Value, trace: &str) -> ApiResult<Value> {
    let url = config["manifest_url"].as_str().unwrap_or("").trim();
    if url.is_empty() || !url.starts_with("https://") || url.len() > 1024 || url.contains(char::is_whitespace) { return Err(ApiError::field(trace, "manifest_url", "更新清单地址必须是 https:// URL")); }
    let out = priv_exec(state, "curl", &["--fail".into(), "--silent".into(), "--show-error".into(), "--location".into(), "--max-time".into(), "15".into(), "--proto".into(), "=https".into(), "--".into(), url.into()], None, trace).await?;
    if !out.ok { return Err(ApiError::new(trace, StatusCode::BAD_GATEWAY, "LINAS-UPDATE-MANIFEST", "读取更新清单失败", out.stderr.trim().chars().take(240).collect::<String>())); }
    if out.stdout.len() > 256 * 1024 { return Err(ApiError::field(trace, "manifest_url", "更新清单超过 256KB 上限")); }
    let manifest: Value = serde_json::from_str(&out.stdout).map_err(|_| ApiError::new(trace, StatusCode::BAD_GATEWAY, "LINAS-UPDATE-MANIFEST", "更新清单格式错误", "响应不是合法 JSON"))?;
    let version = manifest["version"].as_str().unwrap_or("");
    if version.is_empty() || version.len() > 64 || !version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+')) { return Err(ApiError::new(trace, StatusCode::BAD_GATEWAY, "LINAS-UPDATE-MANIFEST", "更新清单版本号不合法", "manifest.version 缺失或包含非法字符")); }
    Ok(manifest)
}

pub async fn get_auto_update(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let config = get_setting(&state.pool, "security.auto_update").await.unwrap_or_else(default_auto_config);
    let last_state = get_setting(&state.pool, "security.auto_update_state").await.unwrap_or(json!({}));
    Ok(Json(json!({"config": config, "last_check": last_state, "current_version": current_version(), "signature_required": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoUpdateReq { pub enabled: bool, #[serde(default)] pub manifest_url: String, #[serde(default = "auto_interval")] pub interval_hours: i64, #[serde(default = "auto_channel")] pub channel: String }
fn auto_interval() -> i64 { 24 }
fn auto_channel() -> String { "stable".into() }

pub async fn put_auto_update(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<AutoUpdateReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    if !(1..=168).contains(&body.interval_hours) { return Err(ApiError::field(trace, "interval_hours", "检查间隔允许 1–168 小时")); }
    if !matches!(body.channel.as_str(), "stable" | "beta") { return Err(ApiError::field(trace, "channel", "channel 允许 stable、beta")); }
    let url = body.manifest_url.trim();
    if body.enabled && (!url.starts_with("https://") || url.len() > 1024 || url.contains(char::is_whitespace)) { return Err(ApiError::field(trace, "manifest_url", "启用自动更新检查必须配置 https:// 清单地址")); }
    let value = json!({"enabled": body.enabled, "manifest_url": url, "interval_hours": body.interval_hours, "channel": body.channel});
    put_setting(&state.pool, "security.auto_update", &value, &ctx.user.id).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "updates.auto.update", "update", Some("auto"), value.clone()).await;
    Ok(Json(json!({"saved": true, "config": value})))
}

async fn check_and_store(state: &AppState, config: &Value, trace: &str) -> ApiResult<Value> {
    let manifest = fetch_manifest(state, config, trace).await?;
    let latest = manifest["version"].as_str().unwrap_or("").to_string();
    let current = current_version();
    let result = json!({"checked_at": iso_now(), "latest_version": latest, "update_available": version_newer(&latest, &current), "notes": manifest["notes"], "bundle_url": manifest["bundle_url"]});
    put_setting(&state.pool, "security.auto_update_state", &result, "system").await.map_err(|_| internal(trace))?;
    Ok(result)
}

pub async fn check_update(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    let mut config = get_setting(&state.pool, "security.auto_update").await.unwrap_or_else(default_auto_config);
    if config["manifest_url"].as_str().unwrap_or("").is_empty() { return Err(ApiError::field(trace, "manifest_url", "尚未配置更新清单地址")); }
    let result = check_and_store(&state, &config, trace).await?;
    config["last_checked_at"] = result["checked_at"].clone();
    let _ = put_setting(&state.pool, "security.auto_update", &config, &ctx.user.id).await;
    audit_action(&state, &headers, &ctx, "updates.auto.check", "update", Some("auto"), result.clone()).await;
    Ok(Json(result))
}

async fn auto_update_tick(state: &AppState) {
    let config = get_setting(&state.pool, "security.auto_update").await.unwrap_or_else(default_auto_config);
    if !config["enabled"].as_bool().unwrap_or(false) { return; }
    let interval = config["interval_hours"].as_i64().unwrap_or(24).max(1);
    let last = config["last_checked_at"].as_str().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&chrono::Utc));
    if last.is_some_and(|t| chrono::Utc::now().signed_duration_since(t).num_seconds() < interval * 3600) { return; }
    let mut updated = config.clone();
    match check_and_store(state, &config, "update-tick").await {
        Ok(result) => {
            updated["last_checked_at"] = result["checked_at"].clone();
            let _ = put_setting(&state.pool, "security.auto_update", &updated, "system").await;
            if result["update_available"].as_bool() == Some(true) {
                crate::incidents::record_security_event(state, "system.update.available", "info", &format!("发现新系统版本 {}", result["latest_version"].as_str().unwrap_or("")), "update", result.clone()).await;
            }
        }
        Err(e) => tracing::warn!(code = %e.code, "automatic update check failed"),
    }
}

async fn rollback_from_background(state: &AppState) -> Result<(), ()> {
    let backup = "/system-data/update-rollback/BOOTX64.EFI";
    if !Path::new(backup).is_file() { return Err(()); }
    let cp = priv_exec(state, "cp", &[backup.into(), "/boot/efi/EFI/BOOT/BOOTX64.EFI".into()], None, "update-tick").await.map_err(|_| ())?;
    if !cp.ok { return Err(()); }
    let _ = priv_exec(state, "cp", &["/system-data/update-rollback/linas-a.efi".into(), "/boot/efi/EFI/LINUX/linas-a.efi".into()], None, "update-tick").await;
    let _ = std::fs::remove_file("/system-data/update-pending.json");
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = '健康检查失败自动回滚', updated_at = ? WHERE status IN ('installed', 'health_check')").bind(&now).execute(&state.pool).await;
    let _ = priv_exec(state, "systemctl", &["reboot".into(), "--no-block".into()], None, "update-tick").await;
    Ok(())
}
