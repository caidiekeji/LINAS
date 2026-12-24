use std::{collections::HashMap, path::Path, sync::{Arc, LazyLock, Mutex, atomic::{AtomicBool, Ordering}}, time::Duration};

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
    nas_common::{NasJson, audit_action, bad_cmd_error, get_setting, iso_now, new_id, priv_exec, priv_pipeline, priv_write_file, put_setting, require_cap, row_str},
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

const ESP_LINUX_DIR: &str = "/boot/efi/EFI/LINUX";
const UPDATE_PENDING_PATH: &str = "/system-data/update-pending.json";
const UPDATE_LAST_SNAPSHOT_PATH: &str = "/system-data/update-last-snapshot.json";

fn normalize_slot(slot: &str) -> &'static str {
    if slot.eq_ignore_ascii_case("B") { "B" } else { "A" }
}

fn slot_uki_candidates(slot: &str) -> Vec<String> {
    let s = normalize_slot(slot).to_ascii_lowercase();
    let mut names = vec![
        format!("{ESP_LINUX_DIR}/linas-{s}.efi"),
        format!("{ESP_LINUX_DIR}/linas-{s}+3.efi"),
        format!("{ESP_LINUX_DIR}/linas-{s}+2-1.efi"),
        format!("{ESP_LINUX_DIR}/linas-{s}+1-2.efi"),
        format!("{ESP_LINUX_DIR}/linas-{s}+0-3.efi"),
    ];
    for left in 0..=3 { for done in 0..=3 {
        if left == 0 && done == 0 { continue; }
        let n = format!("{ESP_LINUX_DIR}/linas-{s}+{left}-{done}.efi");
        if !names.contains(&n) { names.push(n); }
    }}
    names
}

fn existing_slot_uki_files(slot: &str) -> Vec<String> {
    slot_uki_candidates(slot).into_iter().filter(|p| Path::new(p).is_file()).collect()
}

async fn remove_slot_boot_files(state: &AppState, slot: &str, trace: &str) {
    for path in existing_slot_uki_files(slot) {
        let _ = priv_exec(state, "rm", &["-f".into(), path], None, trace).await;
    }
}

/// 将启动计数中的候选槽 UKI 重命名为无计数的正式文件（写入 boot_ok=1 的等价语义）。
async fn bless_slot(state: &AppState, slot: &str, trace: &str) -> ApiResult<()> {
    let s = normalize_slot(slot).to_ascii_lowercase();
    let plain = format!("{ESP_LINUX_DIR}/linas-{s}.efi");
    let counted = slot_uki_candidates(slot).into_iter().filter(|p| p != &plain && Path::new(p).is_file()).min_by_key(|p| {
        let name = Path::new(p).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let rest = name.rsplit_once('+').map(|(_, r)| r.trim_end_matches(".efi")).unwrap_or("");
        let mut parts = rest.split('-');
        let left = parts.next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(i32::MAX);
        let done = parts.next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(0);
        (left, -done)
    });
    if let Some(counted) = counted {
        let _ = priv_exec(state, "rm", &["-f".into(), plain.clone()], None, trace).await;
        let mv = priv_exec(state, "mv", &[counted.clone(), plain.clone()], None, trace).await?;
        if !mv.ok { return Err(bad_cmd_error(trace, "确认新槽位启动文件", &mv)); }
    }
    if !Path::new(&plain).is_file() {
        return Err(ApiError::new(trace, StatusCode::INTERNAL_SERVER_ERROR, "LINAS-UPDATE-UKI", "未找到新槽位启动文件", format!("缺少 {plain}")));
    }
    Ok(())
}

async fn write_loader_conf(state: &AppState, default_entry: &str, trace: &str) -> ApiResult<()> {
    if !matches!(default_entry, "linas-*.efi" | "linas-a.efi" | "linas-b.efi") {
        return Err(ApiError::field(trace, "default", "启动默认项不合法"));
    }
    let _ = priv_exec(state, "mkdir", &["-p".into(), "/boot/efi/loader".into()], None, trace).await;
    let content = format!("default {default_entry}\ntimeout 3\nconsole-mode auto\n");
    let staged = "/run/linas/loader.conf";
    priv_write_file(state, staged, &content, 0o644, trace).await?;
    let cp = priv_exec(state, "cp", &[staged.into(), "/boot/efi/loader/loader.conf".into()], None, trace).await?;
    if !cp.ok { return Err(bad_cmd_error(trace, "切换 systemd-boot 默认槽位", &cp)); }
    let _ = priv_exec(state, "sync", &[], None, trace).await;
    Ok(())
}

async fn write_loader_pending(state: &AppState, trace: &str) -> ApiResult<()> {
    // systemd-boot 按入口 ID 排序；新槽尝试次数耗尽后排序靠后，通配默认项会自动落到旧槽。
    write_loader_conf(state, "linas-*.efi", trace).await
}

async fn background_update_audit(state: &AppState, action: &str, resource_id: Option<&str>, metadata: Value) {
    let mut tx = match state.pool.begin().await { Ok(tx) => tx, Err(error) => { tracing::error!(%error, action, "打开后台审计事务失败"); return; } };
    let result = crate::audit::append_tx(&mut tx, crate::audit::AuditEntry {
        actor_type: "system", actor_id: None, source_ip: None, user_agent: None,
        action, resource_type: "update", resource_id, outcome: "success", reason: None, metadata,
    }).await;
    if result.is_ok() { let _ = tx.commit().await; } else { tracing::error!(action, "写入后台审计失败"); }
}

/// 新槽健康检查通过后自动确认：重命名启动计数文件、切换显式默认槽、标记历史成功。
async fn finalize_success(state: &AppState, pending: &Value, slot: &str, trace: &str) -> Result<(), ()> {
    let slot = normalize_slot(slot);
    bless_slot(state, slot, trace).await.map_err(|e| { tracing::error!(code = %e.code, "确认新槽启动文件失败"); })?;
    write_loader_default(state, slot, trace).await.map_err(|_| ())?;
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'success', message = '新槽位健康检查通过，已自动确认', updated_at = ? WHERE target_slot = ? AND status IN ('installed', 'health_check')")
        .bind(&now).bind(slot).execute(&state.pool).await;
    background_update_audit(state, "system.update.succeeded", pending["id"].as_str(), json!({
        "slot": slot, "version": pending["version"], "from_version": pending["from_version"],
        "config_snapshot_id": pending["config_snapshot_id"]
    })).await;
    let _ = state.event_tx.send(json!({"type": "update", "ts": now, "state": "succeeded", "slot": slot, "version": pending["version"]}));
    Ok(())
}

/// 新槽尝试耗尽后 systemd-boot 自动回旧槽；旧槽启动后收尾并清理坏槽启动文件，无需再次重启。
async fn finalize_boot_fallback(state: &AppState, pending: &Value, old_slot: &str, target_slot: &str, trace: &str) {
    remove_slot_boot_files(state, target_slot, trace).await;
    let _ = write_loader_default(state, old_slot, trace).await;
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = '新槽启动失败，启动器已自动回滚到旧槽', updated_at = ? WHERE target_slot = ? AND status IN ('installed', 'health_check')")
        .bind(&now).bind(normalize_slot(target_slot)).execute(&state.pool).await;
    background_update_audit(state, "system.update.auto_rollback", pending["id"].as_str(), json!({
        "from_slot": old_slot, "target_slot": target_slot, "reason": "boot_count_exhausted",
        "version": pending["version"], "boot_files": existing_slot_uki_files(old_slot)
    })).await;
    crate::ops_ext::notify_event(state, "warning", "系统更新失败已自动回滚", &format!("新槽 {} 启动失败，启动器已自动切回槽 {}，当前版本保持不变", target_slot, old_slot)).await;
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
    let other_slot = if active_slot == "A" { "B" } else { "A" };
    let other_boot_files = existing_slot_uki_files(other_slot);
    let a_boot_files = existing_slot_uki_files("A").into_iter().filter_map(|p| Path::new(&p).file_name().map(|n| n.to_string_lossy().to_string())).collect::<Vec<_>>();
    let b_boot_files = existing_slot_uki_files("B").into_iter().filter_map(|p| Path::new(&p).file_name().map(|n| n.to_string_lossy().to_string())).collect::<Vec<_>>();
    let rollback_available = other_boot_files.iter().any(|p| !p.contains("+0-"));
    Ok(Json(json!({
        "version": version, "active_slot": active_slot,
        "slots": {"A": {"present": a_present, "partuuid": blkid_partuuid(&state, "LINAS_ROOT_A", trace).await}, "B": {"present": b_present, "partuuid": blkid_partuuid(&state, "LINAS_ROOT_B", trace).await}},
        "root_device": root_partuuid,
        "rollback_available": rollback_available, "rollback_slot": other_slot,
        "boot_files": {"A": a_boot_files, "B": b_boot_files},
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
    #[serde(default)]
    pub preflight_token: Option<String>,
    #[serde(default = "default_reboot")]
    pub reboot: bool,
    pub confirm: String,
    #[serde(skip)]
    pub internal_bypass: bool,
    #[serde(skip)]
    pub schedule_id: Option<String>,
    /// 仅 Owner 可显式跳过更新前自动配置快照（PRD A-98 E-12）。
    #[serde(default)]
    pub skip_config_snapshot: bool,
}

struct PreflightEntry { user_id: String, bundle_dir: String, expires_ms: i64, version: String }
static PREFLIGHTS: LazyLock<Mutex<HashMap<String, PreflightEntry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
struct ActiveInstall { id: String, version: String, target_slot: String, schedule_id: Option<String>, phase: Arc<Mutex<String>>, cancel: Arc<AtomicBool>, started_at: String }
static ACTIVE_INSTALL: LazyLock<Mutex<Option<ActiveInstall>>> = LazyLock::new(|| Mutex::new(None));
struct ActiveGuard { id: String }
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let mut g = ACTIVE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|a| a.id == self.id) { *g = None; }
    }
}
fn lock_m<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }
fn default_reboot() -> bool { true }
fn valid_bundle_path(dir: &str) -> bool { !dir.is_empty() && (dir.starts_with("/system-data/updates/") || dir.starts_with("/mnt/")) && !dir.contains("..") && !dir.contains(['\n','\r','\0']) && dir.len() <= 512 }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightReq { pub bundle_dir: String, pub current_password: String }
pub async fn preflight(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<PreflightReq>) -> ApiResult<Json<Value>> {
    let t = &req.0; require_cap(&ctx, t, "system.manage")?;
    if !matches!(ctx.effective_role, crate::auth::Role::Admin | crate::auth::Role::Owner) { return Err(ApiError::forbidden(t, "LINAS-AUTHZ-001", "仅管理员或所有者可执行更新前检查")); }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    if hash.is_empty() || !crate::crypto::verify_password(&body.current_password, hash) { return Err(ApiError::new(t, StatusCode::FORBIDDEN, "LINAS-REAUTH-FAILED", "当前密码验证失败", "执行系统更新前必须输入当前账户密码确认")); }
    let dir = body.bundle_dir.trim().trim_end_matches('/').to_string();
    if !valid_bundle_path(&dir) { return Err(ApiError::field(t, "bundle_dir", "更新包目录必须位于 /system-data/updates/ 或 /mnt/")); }
    let mut checks: Vec<Value> = Vec::new(); let mut blockers: Vec<String> = Vec::new();
    let mut check = |name: &str, ok: bool, detail: String, blockers: &mut Vec<String>, checks: &mut Vec<Value>| { if !ok { blockers.push(detail.clone()); } checks.push(json!({"name": name, "ok": ok, "detail": detail})); };
    if Path::new("/system-data/update-pending.json").exists() { check("无待确认更新", false, "已有待确认的更新任务".into(), &mut blockers, &mut checks); } else { check("无待确认更新", true, "无待确认更新".into(), &mut blockers, &mut checks); }
    if Path::new("/run/linas/recovery-mode").exists() { check("非恢复模式", false, "系统处于恢复模式".into(), &mut blockers, &mut checks); } else { check("非恢复模式", true, "正常系统模式".into(), &mut blockers, &mut checks); }
    let active = lock_m(&ACTIVE_INSTALL).is_some();
    check("无并发安装任务", !active, if active { "已有安装任务正在执行".into() } else { "无进行中的安装任务".into() }, &mut blockers, &mut checks);
    let running_tasks: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM scheduled_task_runs WHERE state='running'").fetch_one(&state.pool).await.unwrap_or(0);
    check("无运行中计划任务", running_tasks == 0, if running_tasks > 0 { format!("有 {running_tasks} 个计划任务正在运行") } else { "无运行中计划任务".into() }, &mut blockers, &mut checks);
    let running_backups: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM backup_jobs WHERE state='running'").fetch_one(&state.pool).await.unwrap_or(0);
    check("无运行中备份", running_backups == 0, if running_backups > 0 { format!("有 {running_backups} 个备份任务正在运行") } else { "无运行中备份".into() }, &mut blockers, &mut checks);
    let battery = crate::p5::ups_on_battery();
    check("UPS 供电状态", !battery, if battery { "UPS 正在电池供电".into() } else { "市电供电或未配置 UPS".into() }, &mut blockers, &mut checks);
    let manifest_text = tokio::fs::read_to_string(format!("{dir}/manifest.json")).await.unwrap_or_default();
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap_or(json!({}));
    let manifest_ok = !manifest_text.is_empty() && manifest.is_object();
    check("manifest.json 可读", manifest_ok, if manifest_ok { "manifest.json 有效".into() } else { "缺少或无法解析 manifest.json".into() }, &mut blockers, &mut checks);
    let version = manifest["version"].as_str().unwrap_or("").to_string();
    let sig_ok = Path::new(&format!("{dir}/manifest.sig")).is_file();
    check("签名文件存在", sig_ok, if sig_ok { "manifest.sig 存在".into() } else { "缺少 manifest.sig".into() }, &mut blockers, &mut checks);
    let resolve = |p: &str| -> String { if p.starts_with('/') { p.to_string() } else { format!("{}/{}", dir, p) } };
    let root_path = resolve(manifest["root_image"].as_str().unwrap_or("")); let uki_path = resolve(manifest["uki"].as_str().unwrap_or(""));
    let payload_ok = !version.is_empty() && manifest["sha256"].as_str().is_some_and(|v| v.len() == 64) && !root_path.contains("..") && !uki_path.contains("..") && Path::new(&root_path).is_file() && Path::new(&uki_path).is_file() && root_path.len() <= 512 && uki_path.len() <= 512;
    check("更新包文件完整", payload_ok, if payload_ok { "root_image 与 uki 存在且路径合法".into() } else { "manifest 不完整，或 root_image / uki 缺失、路径非法".into() }, &mut blockers, &mut checks);
    let (active_slot, _) = slot_from_cmdline(); let target_slot = if active_slot == "A" { "B" } else { "A" };
    let target_dev = format!("/dev/disk/by-partlabel/LINAS_ROOT_{target_slot}"); let slot_ok = Path::new(&target_dev).exists();
    check("非活动槽位可用", slot_ok, if slot_ok { format!("目标槽位 {target_slot} 存在且非当前槽") } else { format!("目标槽位 {target_slot} 不存在") }, &mut blockers, &mut checks);
    let snapshot_dir = state.config.data_dir.join("config-backups");
    let snapshot_ok = tokio::fs::create_dir_all(&snapshot_dir).await.is_ok();
    check("更新前配置快照", snapshot_ok, if snapshot_ok { "可创建不含敏感项的配置快照".into() } else { format!("配置快照目录不可写：{}", snapshot_dir.display()) }, &mut blockers, &mut checks);
    let free = crate::p5::free_bytes(&dir).unwrap_or(u64::MAX);
    let space_ok = free >= 1024 * 1024 * 1024;
    check("更新包所在空间", space_ok, if space_ok { format!("可用 {} MiB", free / 1024 / 1024) } else { format!("可用空间不足 1 GiB（剩余 {} MiB）", free / 1024 / 1024) }, &mut blockers, &mut checks);
    // Verify signature and payload hash during preflight too, so the confirmation screen never claims a bad bundle is installable.
    let mut signature_valid = false;
    if manifest_ok && sig_ok && payload_ok {
        let pubkey = "/etc/linas/update.pub";
        if !Path::new(pubkey).is_file() { check("更新签名", false, "未配置 /etc/linas/update.pub 更新签名公钥".into(), &mut blockers, &mut checks); }
        else {
            let sig_text = tokio::fs::read_to_string(format!("{dir}/manifest.sig")).await.unwrap_or_default(); let sig_text = sig_text.trim().to_string();
            let sig_bytes = base64::engine::general_purpose::STANDARD.decode(&sig_text).or_else(|_| hex_decode(&sig_text));
            match sig_bytes {
                Err(_) => check("更新签名", false, "manifest.sig 不是合法 Base64/Hex".into(), &mut blockers, &mut checks),
                Ok(bytes) => {
                    let manifest_path = "/run/linas/preflight.manifest"; let sig_path = "/run/linas/preflight.sig";
                    let prep = async {
                        priv_write_file(&state, manifest_path, &manifest_text, 0o644, t).await?;
                        tokio::fs::write("/tmp/linas-preflight.sig", &bytes).await.map_err(|_| internal(t))?;
                        let cp = priv_exec(&state, "cp", &["/tmp/linas-preflight.sig".into(), sig_path.into()], None, t).await?;
                        let _ = tokio::fs::remove_file("/tmp/linas-preflight.sig").await;
                        if !cp.ok { return Err(ApiError::internal(t)); }
                        let _ = priv_exec(&state, "chmod", &["0600".into(), sig_path.into()], None, t).await?;
                        let ed = priv_exec(&state, "openssl", &["pkeyutl".into(), "-verify".into(), "-pubin".into(), "-inkey".into(), pubkey.into(), "-rawin".into(), "-in".into(), manifest_path.into(), "-sigfile".into(), sig_path.into()], None, t).await?;
                        if ed.ok { return Ok(true); }
                        let dg = priv_exec(&state, "openssl", &["dgst".into(), "-sha256".into(), "-verify".into(), pubkey.into(), "-signature".into(), sig_path.into(), manifest_path.into()], None, t).await?;
                        Ok(dg.ok)
                    }.await;
                    let _ = tokio::fs::remove_file(manifest_path).await; let _ = tokio::fs::remove_file(sig_path).await;
                    match prep { Ok(true) => signature_valid = true, Ok(false) => check("更新签名", false, "manifest.sig 验签失败".into(), &mut blockers, &mut checks), Err(_) => check("更新签名", false, "无法完成验签（特权文件写入或 OpenSSL 调用失败）".into(), &mut blockers, &mut checks) }
                    if signature_valid { check("更新签名", true, "manifest.sig 验签通过".into(), &mut blockers, &mut checks); }
                }
            }
        }
        let root_check = root_path.clone(); let expected = manifest["sha256"].as_str().unwrap_or("").to_string();
        let actual = tokio::task::spawn_blocking(move || -> Result<String, std::io::Error> {
            use std::io::Read; let mut file = std::fs::File::open(&root_check)?; let mut hasher = Sha256::new(); let mut buf = vec![0u8; 1024 * 1024];
            loop { let n = file.read(&mut buf)?; if n == 0 { break; } hasher.update(&buf[..n]); }
            Ok(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
        }).await.unwrap_or(Err(std::io::Error::other("hash task failed")));
        match actual { Ok(v) if v.eq_ignore_ascii_case(&expected) => check("更新包内容 SHA-256", true, "根镜像 SHA-256 与 manifest 一致".into(), &mut blockers, &mut checks), Ok(_) => check("更新包内容 SHA-256", false, "根镜像 SHA-256 与 manifest 不一致".into(), &mut blockers, &mut checks), Err(_) => check("更新包内容 SHA-256", false, "无法读取根镜像计算 SHA-256".into(), &mut blockers, &mut checks) }
    }
    if !blockers.is_empty() { return Err(ApiError::new(t, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-PREFLIGHT", "更新前检查未通过", blockers.join("；"))); }
    let running_vms: Vec<String> = sqlx::query_scalar("SELECT name FROM vms WHERE state IN ('running','paused')").fetch_all(&state.pool).await.unwrap_or_default();
    let running_apps: Vec<String> = sqlx::query_scalar("SELECT name FROM apps WHERE enabled=1").fetch_all(&state.pool).await.unwrap_or_default();
    let token = new_id(); let expires_ms = chrono::Utc::now().timestamp_millis() + 10 * 60 * 1000;
    { let mut p = lock_m(&PREFLIGHTS); p.retain(|_, v| v.expires_ms > chrono::Utc::now().timestamp_millis()); p.insert(token.clone(), PreflightEntry { user_id: ctx.user.id.clone(), bundle_dir: dir.clone(), expires_ms, version: version.clone() }); if p.len() > 16 { let oldest = p.iter().min_by_key(|(_, v)| v.expires_ms).map(|(k, _)| k.clone()); if let Some(k) = oldest { p.remove(&k); } } }
    audit_action(&state, &headers, &ctx, "updates.preflight", "update", None, json!({"version": version, "target_slot": target_slot, "blockers": 0})).await;
    Ok(Json(json!({
        "preflight_token": token, "expires_in_seconds": 600, "version": version, "from_version": current_version(), "bundle_dir": dir,
        "target_slot": target_slot, "requires_reboot": true, "stop_apps": running_apps, "stop_vms": running_vms, "estimated_downtime_seconds": 180,
        "checks": checks, "signature_valid": signature_valid, "note": "预检查已完成验签与更新包内容 SHA-256 校验；安装时仍会再次校验"
    })))
}

pub async fn install_job_active(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let t = &req.0; require_cap(&ctx, t, "monitor.read")?;
    let g = lock_m(&ACTIVE_INSTALL);
    Ok(Json(match g.as_ref() { Some(a) => json!({"active": true, "id": a.id, "version": a.version, "target_slot": a.target_slot, "phase": lock_m(&a.phase).clone(), "cancellable": lock_m(&a.phase).as_str() == "writing", "cancel_requested": a.cancel.load(Ordering::SeqCst), "started_at": a.started_at, "schedule_id": a.schedule_id}), None => json!({"active": false}) }))
}
pub fn cancel_active_install(schedule_id: Option<&str>, t: &str) -> ApiResult<Value> {
    let g = lock_m(&ACTIVE_INSTALL);
    let Some(a) = g.as_ref() else { return Err(ApiError::new(t, StatusCode::CONFLICT, "LINAS-UPDATE-NO-ACTIVE", "没有正在进行的安装任务", "当前没有可取消的更新写槽任务")); };
    if let Some(sid) = schedule_id { if a.schedule_id.as_deref() != Some(sid) { return Err(ApiError::new(t, StatusCode::CONFLICT, "LINAS-UPDATE-NO-ACTIVE", "该预约当前未处于写入阶段", "未找到对应的进行中安装任务")); } }
    let phase = lock_m(&a.phase).clone();
    if phase != "writing" { return Err(ApiError::new(t, StatusCode::CONFLICT, "LINAS-UPDATE-E09", "已进入启动切换阶段，不可取消", "仅阶段 1 写槽期间可以取消；已切换启动项时无法回退")); }
    a.cancel.store(true, Ordering::SeqCst);
    Ok(json!({"cancelling": true, "id": a.id, "phase": phase}))
}
pub async fn cancel_install_job(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let t = &req.0; require_cap(&ctx, t, "system.manage")?;
    if !matches!(ctx.effective_role, crate::auth::Role::Admin | crate::auth::Role::Owner) { return Err(ApiError::forbidden(t, "LINAS-AUTHZ-001", "仅管理员或所有者可取消安装")); }
    let out = cancel_active_install(None, t)?;
    audit_action(&state, &headers, &ctx, "updates.install.cancel", "update", out["id"].as_str(), json!({"phase": out["phase"]})).await;
    Ok(Json(out))
}

pub async fn apply(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ApplyReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    if body.confirm != "UPDATE" { return Err(ApiError::field(trace, "confirm", "确认文本必须为 UPDATE")); }
    if !matches!(ctx.effective_role, crate::auth::Role::Admin | crate::auth::Role::Owner) { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅管理员或所有者可执行系统更新")); }
    if body.skip_config_snapshot && ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅所有者可跳过更新前配置快照")); }
    if !body.internal_bypass {
        let token = body.preflight_token.as_deref().unwrap_or("").trim();
        if token.is_empty() { return Err(ApiError::new(trace, StatusCode::PRECONDITION_REQUIRED, "LINAS-UPDATE-PREFLIGHT-REQUIRED", "需要先完成更新前检查", "请先调用更新前检查并凭预检查 token 在 10 分钟内确认安装")); }
        let entry = { let mut p = lock_m(&PREFLIGHTS); p.remove(token) };
        let entry = entry.ok_or_else(|| ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-PREFLIGHT-TOKEN", "更新前检查 token 无效或已使用", "请重新执行检查"))?;
        if entry.expires_ms <= chrono::Utc::now().timestamp_millis() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-PREFLIGHT-TOKEN", "更新前检查已过期", "预检查 token 有效期为 10 分钟，请重新执行检查")); }
        if entry.user_id != ctx.user.id { return Err(ApiError::forbidden(trace, "LINAS-UPDATE-PREFLIGHT-TOKEN", "更新前检查 token 不属于当前用户")); }
        let submitted = body.bundle_dir.as_deref().unwrap_or("").trim().trim_end_matches('/');
        if submitted != entry.bundle_dir { return Err(ApiError::field(trace, "bundle_dir", "安装包路径与预检查时的路径不一致，请重新检查")); }
        if !entry.version.is_empty() && body.version.as_deref().is_some_and(|v| !v.is_empty() && v != entry.version) { return Err(ApiError::field(trace, "version", "版本与检查结果不一致")); }
    }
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
    // A-98：写槽前自动创建不含敏感项的系统配置快照；失败默认阻止更新，仅 Owner 可显式跳过。
    let snapshot = if body.skip_config_snapshot { None } else {
        match crate::config_backup::create_update_snapshot(&state, &ctx.user.id).await {
            Ok(v) => Some(v),
            Err(error) => return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-SNAPSHOT", "更新前配置快照失败", format!("未创建系统配置快照，更新已阻止：{}", error.chars().take(160).collect::<String>()))),
        }
    };
    let config_snapshot_id = snapshot.as_ref().and_then(|v| v["id"].as_str()).map(str::to_string);
    // 3) Write inactive slot and stage UKI, keeping backup for rollback.
    let (active_slot, _) = slot_from_cmdline();
    let target_slot = if active_slot == "A" { "B" } else { "A" };
    let target_dev = format!("/dev/disk/by-partlabel/LINAS_ROOT_{target_slot}");
    if !Path::new(&target_dev).exists() { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-SLOT", "目标槽位不存在", target_dev)); }
    let backup_dir = "/system-data/update-rollback";
    std::fs::create_dir_all(backup_dir).ok();
    let _ = priv_exec(&state, "cp", &["/boot/efi/loader/loader.conf".into(), format!("{backup_dir}/loader.conf")], None, trace).await;
    let job_id = new_id(); let cancel_flag = Arc::new(AtomicBool::new(false)); let phase = Arc::new(Mutex::new("writing".to_string()));
    {
        let mut g = lock_m(&ACTIVE_INSTALL);
        if g.is_some() { return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-E09", "已有安装任务正在执行", "请等待当前安装任务完成或取消")); }
        *g = Some(ActiveInstall { id: job_id.clone(), version: version.clone(), target_slot: target_slot.to_string(), schedule_id: body.schedule_id.clone(), phase: phase.clone(), cancel: cancel_flag.clone(), started_at: iso_now() });
    }
    let _active_guard = ActiveGuard { id: job_id.clone() };
    let root_size = tokio::fs::metadata(&root_path).await.map(|m| m.len()).unwrap_or(0);
    if root_size == 0 { let _ = wipe_inactive_slot(&state, &target_dev, trace).await; return Err(ApiError::field(trace, "root_image", "根镜像为空，无法写入")); }
    let chunk: u64 = 64 * 1024 * 1024; let chunks = root_size.div_ceil(chunk);
    for i in 0..chunks {
        if cancel_flag.load(Ordering::SeqCst) {
            let _ = wipe_inactive_slot(&state, &target_dev, trace).await;
            audit_action(&state, &headers, &ctx, "updates.apply.cancelled", "update", Some(&job_id), json!({"target_slot": target_slot, "chunks_written": i, "total_chunks": chunks})).await;
            return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-CANCELLED", "更新已取消", "已停止写入并清理非活动槽位，当前系统槽保持不变"));
        }
        let dd = priv_exec(&state, "dd", &[format!("if={root_path}"), format!("of={target_dev}"), "bs=64M".into(), format!("skip={i}"), "count=1".into(), format!("seek={i}"), "conv=notrunc".into(), "status=none".into()], None, trace).await?;
        if !dd.ok { let _ = wipe_inactive_slot(&state, &target_dev, trace).await; return Err(bad_cmd_error(trace, "写入非活动根槽位", &dd)); }
    }
    if cancel_flag.load(Ordering::SeqCst) {
        let _ = wipe_inactive_slot(&state, &target_dev, trace).await;
        audit_action(&state, &headers, &ctx, "updates.apply.cancelled", "update", Some(&job_id), json!({"target_slot": target_slot, "chunks_written": chunks, "total_chunks": chunks})).await;
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-CANCELLED", "更新已取消", "已停止写入并清理非活动槽位，当前系统槽保持不变"));
    }
    // Read back the written bytes from the inactive slot and compare with the manifest hash; never switch boot on a corrupt write.
    let _ = priv_exec(&state, "sync", &[], None, trace).await;
    let verify = priv_pipeline(&state, json!({"stages":[{"program":"dd","args":[format!("if={target_dev}"),"bs=64M".to_string(),"iflag=count_bytes".to_string(),format!("count={root_size}"),"status=none".to_string()]},{"program":"sha256sum","args":[]}]}), trace).await?;
    let readback_sha = verify.stdout.split_whitespace().next().unwrap_or("").to_string();
    if !verify.ok || !readback_sha.eq_ignore_ascii_case(&actual_sha) {
        let _ = wipe_inactive_slot(&state, &target_dev, trace).await;
        audit_action(&state, &headers, &ctx, "updates.apply.verify_failed", "update", Some(&job_id), json!({"target_slot": target_slot, "expected_sha256": actual_sha, "readback_sha256": readback_sha, "stderr": verify.stderr.chars().take(200).collect::<String>()})).await;
        return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-READBACK", "目标槽读回校验失败", "写入内容与镜像 SHA-256 不一致，已清理非活动槽并保持当前系统槽运行"));
    }
    { *lock_m(&phase) = "switching".into(); }
    // Stop applications and VMs, recording a restore manifest consumed on the next boot (also after rollback).
    let (stopped_containers, stopped_vms) = stop_runtime_services(&state, trace).await;
    let restore_path = "/system-data/update-restore.json";
    let restore_doc = json!({"containers": stopped_containers, "vms": stopped_vms, "created_at": iso_now(), "version": version});
    let _ = tokio::fs::write(restore_path, serde_json::to_string_pretty(&restore_doc).unwrap_or_default()).await;
    // Keep BOOTX64.EFI (systemd-boot) and the active slot UKI untouched; only install into the inactive slot and switch default entry.
    let mount_a = if Path::new("/boot/efi/EFI/BOOT").is_dir() { true } else { priv_exec(&state, "mount", &["/dev/disk/by-partlabel/LINAS_ESP_A".into(), "/boot/efi".into()], None, trace).await.map(|o| o.ok).unwrap_or(false) };
    if !mount_a { return Err(ApiError::new(trace, StatusCode::INTERNAL_SERVER_ERROR, "LINAS-UPDATE-ESP", "无法挂载 ESP A", "更新未写入启动项")); }
    // 清理目标槽旧 UKI（含上次升级残留），再写入带 3 次启动计数的候选 UKI。
    remove_slot_boot_files(&state, target_slot, trace).await;
    let slot_uki = format!("{ESP_LINUX_DIR}/linas-{}+3.efi", target_slot.to_ascii_lowercase());
    let out = priv_exec(&state, "cp", &[uki_path.clone(), slot_uki.clone()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "写入目标槽位 EFI 启动文件", &out)); }
    write_loader_pending(&state, trace).await?;
    let now = iso_now(); let id = new_id();
    let pending = json!({"id": id, "version": version, "from_version": current_version(), "from_slot": active_slot, "target_slot": target_slot, "backup_dir": backup_dir, "created_at": now, "attempts": 0, "boot_tries": 3, "config_snapshot_id": config_snapshot_id, "config_snapshot_skipped": body.skip_config_snapshot, "manifest": manifest, "stopped_containers": stopped_containers, "stopped_vms": stopped_vms});
    tokio::fs::write("/system-data/update-pending.json", serde_json::to_string_pretty(&pending).unwrap_or_default()).await.map_err(|_| internal(trace))?;
    if let Some(sid) = &config_snapshot_id {
        let pointer = json!({"snapshot_id": sid, "version": version, "target_slot": target_slot, "created_at": iso_now()});
        let _ = tokio::fs::write(UPDATE_LAST_SNAPSHOT_PATH, serde_json::to_string_pretty(&pointer).unwrap_or_default()).await;
    }
    sqlx::query("INSERT INTO update_history (id, version, from_version, target_slot, status, payload_sha256, message, created_at, updated_at) VALUES (?, ?, ?, ?, 'installed', ?, ?, ?, ?)")
        .bind(&id).bind(&version).bind(current_version()).bind(target_slot).bind(&actual_sha).bind("等待重启进入新槽位；启动计数 3 次，健康通过后自动确认").bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "updates.apply", "update", Some(&id), json!({"version": version, "target_slot": target_slot, "stopped_containers": stopped_containers.len(), "stopped_vms": stopped_vms.len(), "config_snapshot_id": config_snapshot_id, "config_snapshot_skipped": body.skip_config_snapshot})).await;
    let mut reboot_requested = false;
    if body.reboot {
        match priv_exec(&state, "systemctl", &["reboot".into(), "--no-block".into()], None, trace).await { Ok(out) if out.ok => reboot_requested = true, Ok(out) => tracing::error!(stderr = %out.stderr, "请求重启失败，更新已写槽但需手动重启"), Err(error) => tracing::error!(error = ?error, "请求重启调用失败，更新已写槽但需手动重启") }
    }
    Ok((StatusCode::CREATED, Json(json!({"id": id, "version": version, "target_slot": target_slot, "restart_required": true, "reboot_requested": reboot_requested, "signed": true, "stopped_containers": stopped_containers, "stopped_vms": stopped_vms, "readback_verified": true}))))
}

async fn stop_runtime_services(state: &AppState, trace: &str) -> (Vec<String>, Vec<String>) {
    let mut containers: Vec<String> = Vec::new();
    if let Ok(out) = priv_exec(state, "docker", &["ps".into(), "--filter".into(), "label=io.linas.managed=true".into(), "--format".into(), "{{.Names}}".into()], None, trace).await {
        if out.ok {
            for name in out.stdout.lines().map(str::trim).filter(|n| !n.is_empty()) {
                match priv_exec(state, "docker", &["stop".into(), "--time".into(), "20".into(), name.to_string()], None, trace).await {
                    Ok(o) if o.ok => containers.push(name.to_string()),
                    Ok(o) => tracing::warn!(container = name, stderr = %o.stderr, "停止应用容器失败，继续切换"),
                    Err(error) => tracing::warn!(container = name, error = ?error, "停止应用容器调用失败，继续切换"),
                }
            }
        }
    }
    let running_vms: Vec<String> = sqlx::query_scalar("SELECT name FROM vms WHERE state IN ('running','paused')").fetch_all(&state.pool).await.unwrap_or_default();
    let mut vms: Vec<String> = Vec::new();
    for name in running_vms {
        let domain = format!("linas-{name}");
        match priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "shutdown".into(), domain.clone()], None, trace).await {
            Ok(o) if o.ok => {
                let mut off = false;
                for _ in 0..15 { tokio::time::sleep(Duration::from_secs(2)).await; if let Ok(st) = priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "domstate".into(), domain.clone()], None, trace).await { if st.ok && st.stdout.contains("shut off") { off = true; break; } } }
                if !off { let _ = priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "destroy".into(), domain.clone()], None, trace).await; }
                vms.push(name);
            }
            Ok(o) => tracing::warn!(vm = %name, stderr = %o.stderr, "优雅关闭虚拟机失败，继续切换"),
            Err(error) => tracing::warn!(vm = %name, error = ?error, "关闭虚拟机调用失败，继续切换"),
        }
    }
    (containers, vms)
}

async fn restore_runtime_once(state: &AppState) {
    let path = "/system-data/update-restore.json";
    let Ok(raw) = tokio::fs::read_to_string(path).await else { return; };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else { let _ = tokio::fs::remove_file(path).await; return; };
    let trace = new_id();
    let mut failed = false;
    for name in doc["containers"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
        match priv_exec(state, "docker", &["start".into(), name.to_string()], None, &trace).await { Ok(o) if o.ok => tracing::info!(container = name, "已恢复应用容器"), _ => { failed = true; tracing::warn!(container = name, "恢复应用容器失败"); } }
    }
    for name in doc["vms"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
        match priv_exec(state, "virsh", &["-c".into(), "qemu:///system".into(), "start".into(), format!("linas-{name}")], None, &trace).await { Ok(o) if o.ok => tracing::info!(vm = name, "已恢复虚拟机"), _ => { failed = true; tracing::warn!(vm = name, "恢复虚拟机失败"); } }
    }
    if !failed { let _ = tokio::fs::remove_file(path).await; }
}

async fn wipe_inactive_slot(state: &AppState, target_dev: &str, trace: &str) -> ApiResult<()> {
    // Wipe the superblock area only: the target is never the active slot, and this is fast enough to run during cancellation.
    let zero = priv_exec(state, "dd", &["if=/dev/zero".into(), format!("of={target_dev}"), "bs=1M".into(), "count=8".into(), "conv=fsync".into(), "status=none".into()], None, trace).await;
    let _ = priv_exec(state, "sync", &[], None, trace).await;
    if let Ok(o) = zero { if !o.ok { tracing::error!(stderr = %o.stderr, target_dev, "清理取消后的非活动槽位失败"); } }
    Ok(())
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 { return Err(()); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).map_err(|_| ())).collect()
}

async fn health_check_failures(state: &AppState, trace: &str) -> Vec<String> {
    let mut failures = Vec::new();
    for unit in ["linasd", "nginx", "systemd-networkd"] {
        match priv_exec(state, "systemctl", &["is-active".into(), unit.to_string()], None, trace).await {
            Ok(out) if out.ok && out.stdout.trim() == "active" => {}
            Ok(out) => failures.push(format!("{unit} 未处于 active（{}）", out.stdout.trim())),
            Err(e) => failures.push(format!("{unit} 状态检查失败：{} {}", e.code, e.detail)),
        }
    }
    match priv_exec(state, "zpool", &["list".into(), "-H".into(), "-o".into(), "name,health".into()], None, trace).await {
        Ok(out) if out.ok => {
            for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let mut parts = line.split_whitespace();
                let pool = parts.next().unwrap_or("");
                let health = parts.next().unwrap_or("");
                if matches!(health, "UNAVAIL" | "FAULTED" | "REMOVED") {
                    failures.push(format!("ZFS 池 {pool} 状态异常：{health}"));
                }
            }
        }
        Ok(out) if out.stderr.to_ascii_lowercase().contains("no pools available") => {}
        Ok(out) => failures.push(format!("ZFS 池检查失败：{}", out.stderr.trim().chars().take(160).collect::<String>())),
        Err(e) => failures.push(format!("ZFS 池检查失败：{} {}", e.code, e.detail)),
    }
    match priv_exec(state, "ip", &["-o".into(), "link".into(), "show".into(), "up".into()], None, trace).await {
        Ok(out) if out.ok => {
            let usable = out.stdout.lines().any(|line| {
                let mut parts = line.split(':');
                parts.next();
                let iface = parts.next().map(str::trim).unwrap_or("");
                iface != "lo" && !iface.is_empty()
            });
            if !usable { failures.push("网络接口未就绪（没有处于 UP 的非回环接口）".into()); }
        }
        Ok(out) => failures.push(format!("网络状态检查失败：{}", out.stderr.trim().chars().take(160).collect::<String>())),
        Err(e) => failures.push(format!("网络状态检查失败：{} {}", e.code, e.detail)),
    }
    if let Err(error) = sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&state.pool).await {
        tracing::error!(%error, "update health check database query failed");
        failures.push("控制面数据库不可用".into());
    }
    failures
}

pub async fn confirm(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    let pending_path = "/system-data/update-pending.json";
    let Some(raw) = std::fs::read_to_string(pending_path).ok() else { return Err(ApiError::conflict(trace, "没有待确认的更新")); };
    let pending: Value = serde_json::from_str(&raw).unwrap_or(json!({}));
    let (slot, _) = slot_from_cmdline();
    if pending["target_slot"].as_str() != Some(slot) { return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-WRONG-SLOT", "尚未进入新系统槽位", format!("当前槽位 {slot} 与目标槽位不一致"))); }
    let failures = health_check_failures(&state, trace).await;
    if !failures.is_empty() {
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-UNHEALTHY", "新槽位健康检查未通过", failures.join("；")));
    }
    finalize_success(&state, &pending, slot, trace).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "updates.confirm", "update", pending["id"].as_str(), json!({"slot": slot, "version": pending["version"], "auto": false})).await;
    Ok(Json(json!({"confirmed": true, "active_slot": slot, "boot_blessed": true})))
}

async fn write_loader_default(state: &AppState, slot: &str, trace: &str) -> ApiResult<()> {
    let slot = match slot {
        "A" | "a" => "a",
        "B" | "b" => "b",
        _ => return Err(ApiError::field(trace, "slot", "启动槽位必须为 A 或 B")),
    };
    write_loader_conf(state, &format!("linas-{slot}.efi"), trace).await
}

pub async fn rollback(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role != crate::auth::Role::Owner { return Err(ApiError::forbidden(trace, "LINAS-AUTHZ-001", "仅所有者可执行回滚")); }
    let pending: Value = std::fs::read_to_string("/system-data/update-pending.json").ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_else(|| json!({}));
    let from_slot = pending["from_slot"].as_str().map(str::to_string).or_else(|| {
        std::fs::read_to_string("/system-data/update-rollback/loader.conf").ok().and_then(|conf| {
            conf.lines().find_map(|line| line.trim().strip_prefix("default linas-").and_then(|rest| rest.strip_suffix(".efi")).and_then(|s| match s { "a" => Some("A".into()), "b" => Some("B".into()), _ => None }))
        })
    }).ok_or_else(|| ApiError::conflict(trace, "没有可用的启动回滚备份"))?;
    if existing_slot_uki_files(&from_slot).is_empty() {
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-NO-PREVIOUS", "当前无可回滚版本", format!("槽位 {from_slot} 缺少可启动的 UKI 文件")));
    }
    // A-98：手动回滚先回灌更新前自动配置快照；失败则中止，避免只切槽不恢复配置。
    // 已确认更新时 pending 已被移除，从最近一次成功写入槽位的快照指针恢复。
    let snapshot_id: Option<String> = if let Some(sid) = pending["config_snapshot_id"].as_str() {
        Some(sid.to_string())
    } else if pending.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
        None
    } else {
        std::fs::read_to_string(UPDATE_LAST_SNAPSHOT_PATH).ok().and_then(|raw| serde_json::from_str::<Value>(&raw).ok()).and_then(|v| v["snapshot_id"].as_str().map(str::to_string))
    };
    let mut config_snapshot_restored: Option<Value> = None;
    if let Some(snapshot_id) = snapshot_id.as_deref() {
        match crate::config_backup::restore_update_snapshot(&state, snapshot_id).await {
            Ok(v) => { config_snapshot_restored = Some(v); }
            Err(error) => return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-SNAPSHOT-RESTORE", "更新前配置快照恢复失败", format!("已中止回滚，启动项未修改：{}", error.chars().take(180).collect::<String>()))),
        }
    }
    if let Some(target) = pending["target_slot"].as_str() {
        if normalize_slot(target) != normalize_slot(&from_slot) { remove_slot_boot_files(&state, target, trace).await; }
    }
    write_loader_default(&state, &from_slot, trace).await?;
    let backup = "/system-data/update-rollback/loader.conf";
    let _ = std::fs::remove_file("/system-data/update-pending.json");
    let _ = std::fs::remove_file(UPDATE_LAST_SNAPSHOT_PATH);
    let now = iso_now();
    let message = if config_snapshot_restored.is_some() { "已手动回滚：恢复更新前配置快照与上一版启动文件" } else { "已手动回滚并恢复上一版启动文件（无配置快照可恢复）" };
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = ?, updated_at = ? WHERE status IN ('installed', 'health_check', 'success')").bind(message).bind(&now).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "updates.rollback", "update", pending["id"].as_str(), json!({"backup": backup, "to_slot": from_slot, "config_snapshot_id": snapshot_id, "config_snapshot_restored": config_snapshot_restored.is_some()})).await;
    let _ = priv_exec(&state, "systemctl", &["reboot".into(), "--no-block".into()], None, trace).await;
    Ok(Json(json!({"rolled_back": true, "reboot_requested": true, "to_slot": from_slot, "config_snapshot_id": snapshot_id, "config_snapshot_restored": config_snapshot_restored})))
}

pub async fn tick(state: &AppState) {
    auto_update_tick(state).await;
    restore_runtime_once(state).await;
    let pending_path = "/system-data/update-pending.json";
    let Ok(raw) = std::fs::read_to_string(pending_path) else { return; };
    let Ok(mut pending) = serde_json::from_str::<Value>(&raw) else { return; };
    let (slot, _) = slot_from_cmdline();
    let target = pending["target_slot"].as_str().unwrap_or("");
    let created = pending["created_at"].as_str().unwrap_or("").to_string();
    let created_at = chrono::DateTime::parse_from_rfc3339(&created).ok().map(|d| d.with_timezone(&chrono::Utc));
    if slot == target && current_version() == pending["version"].as_str().unwrap_or("") {
        if pending["status"].as_str().is_none() {
            pending["status"] = json!("health_check");
            pending["health_started_at"] = json!(iso_now());
            let _ = tokio::fs::write(pending_path, pending.to_string()).await;
        }
        let health_started = pending["health_started_at"].as_str().map(str::to_string).unwrap_or_else(|| created.clone());
        let health_at = chrono::DateTime::parse_from_rfc3339(&health_started).ok().map(|d| d.with_timezone(&chrono::Utc)).or(created_at);
        let now_utc = chrono::Utc::now();
        let expired = health_at.is_some_and(|t| now_utc.signed_duration_since(t).num_seconds() > 300);
        let grace_passed = health_at.is_some_and(|t| now_utc.signed_duration_since(t).num_seconds() >= 15);
        let last_check = pending["health_last_check_at"].as_str().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&chrono::Utc));
        let check_due = grace_passed && last_check.is_none_or(|t| now_utc.signed_duration_since(t).num_seconds() >= 10);
        if expired {
            let _ = rollback_from_background(state).await;
        } else if check_due {
            let failures = health_check_failures(state, "update-health").await;
            pending["health_last_check_at"] = json!(iso_now());
            if failures.is_empty() {
                pending["health_failures"] = json!(0);
                pending["health_ok_at"] = json!(iso_now());
                let ok_checks = pending["health_ok_checks"].as_i64().unwrap_or(0) + 1;
                pending["health_ok_checks"] = json!(ok_checks);
                // 连续两次（约 20 秒）核心健康检查通过后自动确认，无需人工点击。
                if ok_checks >= 2 {
                    if finalize_success(state, &pending, slot, "update-tick").await.is_ok() { return; }
                }
            } else {
                pending["health_ok_checks"] = json!(0);
                let count = pending["health_failures"].as_i64().unwrap_or(0) + 1;
                pending["health_failures"] = json!(count);
                pending["health_last_error"] = json!(failures.join("；"));
                tracing::warn!(attempt = count, failures = %failures.join("；"), "新槽位健康检查失败");
                if count >= 3 { let _ = rollback_from_background(state).await; return; }
            }
            let _ = tokio::fs::write(pending_path, pending.to_string()).await;
        }
    } else if slot != target {
        // 仅当目标槽 UKI 已被 systemd-boot 尝试过（计数从 +3 变更为已消耗计数）才认定自动回退，避免重启前误判。
        let attempted = existing_slot_uki_files(target).iter().any(|p| !p.ends_with("+3.efi"));
        if attempted {
            finalize_boot_fallback(state, &pending, slot, target, "update-tick").await;
        }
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
    let pending: Value = std::fs::read_to_string(UPDATE_PENDING_PATH).ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_else(|| json!({}));
    let from_slot = pending["from_slot"].as_str().map(str::to_string).ok_or(())?;
    if existing_slot_uki_files(&from_slot).is_empty() { tracing::error!(from_slot, "回滚失败：旧槽缺少 UKI 文件"); return Err(()); }
    if let Some(target) = pending["target_slot"].as_str() {
        if !target.eq_ignore_ascii_case(&from_slot) { remove_slot_boot_files(state, target, "update-tick").await; }
    }
    write_loader_default(state, &from_slot, "update-tick").await.map_err(|_| ())?;
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = '新槽健康检查失败，已自动回滚到旧槽', updated_at = ? WHERE status IN ('installed', 'health_check')").bind(&now).execute(&state.pool).await;
    background_update_audit(state, "system.update.auto_rollback", pending["id"].as_str(), json!({
        "from_slot": from_slot, "target_slot": pending["target_slot"], "reason": "health_check_failed",
        "health_failures": pending["health_failures"], "last_error": pending["health_last_error"], "version": pending["version"]
    })).await;
    crate::ops_ext::notify_event(state, "warning", "系统更新健康检查失败已自动回滚", &format!("新槽位健康检查连续失败，已切回槽 {} 并重启", from_slot)).await;
    let _ = priv_exec(state, "systemctl", &["reboot".into(), "--no-block".into()], None, "update-tick").await;
    Ok(())
}
