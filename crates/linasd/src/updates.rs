use std::{
    collections::HashMap,
    path::Path,
    process::Stdio,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Connection, Row};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson,
        audit_action,
        bad_cmd_error,
        get_setting,
        iso_now,
        new_id,
        priv_docker_exec,
        priv_exec,
        priv_preserve_identity_files,
        priv_reset_inactive_slot,
        priv_virsh_exec,
        priv_write_file,
        priv_write_slot_image,
        put_setting,
        require_cap,
        row_str,
    },
    request_id::RequestId,
    update_bundle::{self, Artifact, UpdateManifest},
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}

fn boot_cmdline() -> String {
    std::fs::read_to_string("/proc/cmdline").unwrap_or_default()
}

fn slot_from_cmdline() -> (&'static str, String) {
    let cmd = boot_cmdline();
    let mut root_id = String::new();
    let mut legacy_partuuid = String::new();
    for token in cmd.split_whitespace() {
        if let Some(v) = token.strip_prefix("root=PARTLABEL=") {
            root_id = format!("PARTLABEL={v}");
            if v.eq_ignore_ascii_case("LINAS_ROOT_A") {
                return ("A", root_id);
            }
            if v.eq_ignore_ascii_case("LINAS_ROOT_B") {
                return ("B", root_id);
            }
        } else if let Some(v) = token.strip_prefix("root=PARTUUID=") {
            legacy_partuuid = v.to_string();
            if root_id.is_empty() {
                root_id = format!("PARTUUID={v}");
            }
        }
    }
    // Backward compatibility for systems installed before UKIs switched to PARTLABEL.
    let b = std::fs::read_link("/dev/disk/by-partlabel/LINAS_ROOT_B")
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_default();
    let slot = if !legacy_partuuid.is_empty() && legacy_partuuid == b {
        "B"
    } else {
        "A"
    };
    (slot, root_id)
}

fn current_version() -> String {
    std::fs::read_to_string("/etc/linas-release")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string())
}

async fn blkid_partuuid(state: &AppState, label: &str, trace: &str) -> String {
    let path = format!("/dev/disk/by-partlabel/{label}");
    let out = priv_exec(
        state,
        "blkid",
        &[
            "-s".into(),
            "PARTUUID".into(),
            "-o".into(),
            "value".into(),
            path,
        ],
        None,
        trace,
    )
    .await;
    out.ok()
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

const UPDATE_PENDING_PATH: &str = "/system-data/update-pending.json";
const UPDATE_LAST_SNAPSHOT_PATH: &str = "/system-data/update-last-snapshot.json";
const UPDATE_LAST_DB_SNAPSHOT_PATH: &str = "/system-data/update-last-db-snapshot.json";
const DB_RESTORE_MARKER_PATH: &str = "/system-data/update-db-restore.pending";
const DB_SNAPSHOT_DIR: &str = "/system-data/update-db-snapshots";
const UPDATE_ROOT_DIR: &str = "/system-data/updates";
const DOWNLOAD_STATE_PATH: &str = "/system-data/updates/download-state.json";
const UPDATE_MANAGED_MARKER: &str = ".linas-update-managed";

fn normalize_slot(slot: &str) -> &'static str {
    if slot.eq_ignore_ascii_case("B") {
        "B"
    } else {
        "A"
    }
}

fn slot_uki_candidates_on(root: &str, slot: &str) -> Vec<String> {
    let s = normalize_slot(slot).to_ascii_lowercase();
    let dir = format!("{root}/EFI/LINUX");
    let mut names = Vec::new();
    // Update candidates use the "linas-z-<slot>" prefix so systemd-boot's
    // descending ID sort always prefers the candidate slot over either active
    // plain slot (linas-a.efi / linas-b.efi). Once the candidate exhausts its
    // tries (+0-*), systemd-boot moves bad entries behind good entries and
    // falls back to the untouched active slot regardless of slot letter.
    for prefix in [format!("linas-{s}"), format!("linas-z-{s}")] {
        names.push(format!("{dir}/{prefix}.efi"));
        for left in 0..=3 {
            for done in 0..=3 {
                if left == 0 && done == 0 {
                    continue;
                }
                let n = format!("{dir}/{prefix}+{left}-{done}.efi");
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
    }
    names
}

fn existing_slot_uki_files_on(root: &str, slot: &str) -> Vec<String> {
    slot_uki_candidates_on(root, slot)
        .into_iter()
        .filter(|p| Path::new(p).is_file())
        .collect()
}

fn existing_slot_uki_files(slot: &str) -> Vec<String> {
    existing_slot_uki_files_on("/boot/efi", slot)
}

/// Both ESP partitions are mounted for every boot-metadata mutation so a
/// firmware that falls back from ESP_A to ESP_B sees the same loader.conf and UKIs.
struct EspRoots {
    paths: [String; 2],
    temp_mounted: [bool; 2],
}

async fn mount_esps(state: &AppState, trace: &str) -> ApiResult<EspRoots> {
    let mut roots = EspRoots {
        paths: ["/boot/efi".to_string(), "/run/linas/esp-b".to_string()],
        temp_mounted: [false, false],
    };
    if !Path::new("/boot/efi/EFI/BOOT/BOOTX64.EFI").is_file() {
        roots.paths[0] = "/run/linas/esp-a".to_string();
        priv_exec(
            state,
            "mkdir",
            &["-p".into(), roots.paths[0].clone()],
            None,
            trace,
        )
        .await?;
        let _ = priv_exec(state, "umount", &[roots.paths[0].clone()], None, trace).await;
        let m = priv_exec(
            state,
            "mount",
            &[
                "-t".into(),
                "vfat".into(),
                "-o".into(),
                "rw,umask=022".into(),
                "/dev/disk/by-partlabel/LINAS_ESP_A".into(),
                roots.paths[0].clone(),
            ],
            None,
            trace,
        )
        .await?;
        if !m.ok {
            return Err(bad_cmd_error(trace, "挂载 ESP A", &m));
        }
        roots.temp_mounted[0] = true;
    }
    priv_exec(
        state,
        "mkdir",
        &["-p".into(), roots.paths[1].clone()],
        None,
        trace,
    )
    .await?;
    let _ = priv_exec(state, "umount", &[roots.paths[1].clone()], None, trace).await;
    let m = priv_exec(
        state,
        "mount",
        &[
            "-t".into(),
            "vfat".into(),
            "-o".into(),
            "rw,umask=022".into(),
            "/dev/disk/by-partlabel/LINAS_ESP_B".into(),
            roots.paths[1].clone(),
        ],
        None,
        trace,
    )
    .await?;
    if !m.ok {
        if roots.temp_mounted[0] {
            let _ = priv_exec(state, "umount", &[roots.paths[0].clone()], None, trace).await;
        }
        return Err(bad_cmd_error(trace, "挂载 ESP B", &m));
    }
    roots.temp_mounted[1] = true;
    Ok(roots)
}

async fn unmount_esps(state: &AppState, roots: &EspRoots, trace: &str) {
    for i in 0..2 {
        if roots.temp_mounted[i] {
            let _ = priv_exec(state, "umount", &[roots.paths[i].clone()], None, trace).await;
        }
    }
    let _ = priv_exec(state, "sync", &[], None, trace).await;
}

async fn remove_slot_boot_files_on(
    state: &AppState,
    root: &str,
    slot: &str,
    trace: &str,
) -> ApiResult<()> {
    for path in existing_slot_uki_files_on(root, slot) {
        let out = priv_exec(state, "rm", &["-f".into(), path], None, trace).await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "清理槽位启动文件", &out));
        }
    }
    Ok(())
}

async fn bless_slot_on(state: &AppState, root: &str, slot: &str, trace: &str) -> ApiResult<()> {
    let s = normalize_slot(slot).to_ascii_lowercase();
    let plain = format!("{root}/EFI/LINUX/linas-{s}.efi");
    let counted = existing_slot_uki_files_on(root, slot)
        .into_iter()
        .filter(|p| p != &plain)
        .min_by_key(|p| {
            let name = Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let rest = name
                .rsplit_once('+')
                .map(|(_, r)| r.trim_end_matches(".efi"))
                .unwrap_or("");
            let mut parts = rest.split('-');
            let left = parts
                .next()
                .and_then(|x| x.parse::<i32>().ok())
                .unwrap_or(i32::MAX);
            let done = parts
                .next()
                .and_then(|x| x.parse::<i32>().ok())
                .unwrap_or(0);
            (left, -done)
        });
    if let Some(counted) = counted {
        let _ = priv_exec(state, "rm", &["-f".into(), plain.clone()], None, trace).await;
        let mv = priv_exec(state, "mv", &[counted.clone(), plain.clone()], None, trace).await?;
        if !mv.ok {
            return Err(bad_cmd_error(trace, "确认新槽位启动文件", &mv));
        }
    }
    if !Path::new(&plain).is_file() {
        return Err(ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-UPDATE-UKI",
            "未找到新槽位启动文件",
            format!("缺少 {plain}"),
        ));
    }
    Ok(())
}

async fn write_loader_conf_on(
    state: &AppState,
    root: &str,
    default_entry: &str,
    trace: &str,
) -> ApiResult<()> {
    if !matches!(default_entry, "linas-*.efi" | "linas-a.efi" | "linas-b.efi") {
        return Err(ApiError::field(trace, "default", "启动默认项不合法"));
    }
    let _ = priv_exec(
        state,
        "mkdir",
        &["-p".into(), format!("{root}/loader")],
        None,
        trace,
    )
    .await;
    let content = format!("default {default_entry}\ntimeout 3\nconsole-mode auto\n");
    let staged = "/run/linas/loader.conf";
    priv_write_file(state, staged, &content, 0o644, trace).await?;
    let cp = priv_exec(
        state,
        "cp",
        &[staged.into(), format!("{root}/loader/loader.conf")],
        None,
        trace,
    )
    .await?;
    if !cp.ok {
        return Err(bad_cmd_error(trace, "切换 systemd-boot 默认槽位", &cp));
    }
    let _ = priv_exec(state, "sync", &[], None, trace).await;
    Ok(())
}

async fn install_slot_uki_on(
    state: &AppState,
    root: &str,
    slot: &str,
    source: &str,
    expected_sha256: &str,
    trace: &str,
) -> ApiResult<()> {
    let s = normalize_slot(slot).to_ascii_lowercase();
    remove_slot_boot_files_on(state, root, slot, trace).await?;
    let _ = priv_exec(
        state,
        "mkdir",
        &["-p".into(), format!("{root}/EFI/LINUX")],
        None,
        trace,
    )
    .await;
    let dest = format!("{root}/EFI/LINUX/linas-z-{s}+3.efi");
    let cp = priv_exec(
        state,
        "cp",
        &[source.to_string(), dest.clone()],
        None,
        trace,
    )
    .await?;
    if !cp.ok {
        return Err(bad_cmd_error(trace, "写入目标槽位 EFI 启动文件", &cp));
    }
    let actual = file_sha256(&dest).await.map_err(|error| {
        tracing::error!(%error, dest, "hash installed UKI failed");
        ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-UPDATE-ESP",
            "无法校验 ESP 启动文件",
            "读取写入后的 UKI 失败",
        )
    })?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        let _ = priv_exec(state, "rm", &["-f".into(), dest], None, trace).await;
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-ESP",
            "ESP 启动文件校验失败",
            "写入后的 UKI SHA-256 与签名清单不一致",
        ));
    }
    Ok(())
}

async fn remove_slot_boot_files(state: &AppState, slot: &str, trace: &str) {
    if let Ok(roots) = mount_esps(state, trace).await {
        for root in &roots.paths {
            if let Err(e) = remove_slot_boot_files_on(state, root, slot, trace).await {
                tracing::error!(code = %e.code, slot, root, "清理槽位启动文件失败");
            }
        }
        unmount_esps(state, &roots, trace).await;
    }
}

async fn bless_slot(state: &AppState, slot: &str, trace: &str) -> ApiResult<()> {
    let roots = mount_esps(state, trace).await?;
    let mut result = Ok(());
    for root in &roots.paths {
        if let Err(e) = bless_slot_on(state, root, slot, trace).await {
            result = Err(e);
            break;
        }
    }
    unmount_esps(state, &roots, trace).await;
    result
}

async fn write_loader_conf(state: &AppState, default_entry: &str, trace: &str) -> ApiResult<()> {
    let roots = mount_esps(state, trace).await?;
    let mut result = Ok(());
    for root in &roots.paths {
        if let Err(e) = write_loader_conf_on(state, root, default_entry, trace).await {
            result = Err(e);
            break;
        }
    }
    unmount_esps(state, &roots, trace).await;
    result
}

fn backup_loader_conf(active_slot: &str) -> String {
    format!(
        "default linas-{}.efi\ntimeout 3\nconsole-mode auto\n",
        normalize_slot(active_slot).to_ascii_lowercase()
    )
}

/// Device identity (SSH host keys, self-signed HTTPS certificate) lives on the
/// persistent data partition for images built with this update. Copy legacy
/// root-slot identity into that persistent directory once, before replacing the
/// root filesystem, so an upgrade from an older build keeps the same keys.
async fn preserve_system_identity(state: &AppState, trace: &str) {
    // 专用特权方法：服务端硬编码白名单源与目标、O_CREAT|O_EXCL 不覆盖已存在身份、拒绝符号链接。
    // 替代原先多次 mkdir/chmod/chown 与 `cp -p -n`（-n 原本还会被参数守卫拦截导致静默失败）。
    match priv_preserve_identity_files(state, trace).await {
        Ok(v) => {
            if v["ok"].as_bool() != Some(true) {
                tracing::warn!(result = %v, "preserve identity reported partial errors");
            } else if let Some(copied) = v["copied"].as_u64().filter(|c| *c > 0) {
                tracing::info!(copied, "preserved device identity on /system-data");
            }
        }
        Err(e) => {
            tracing::error!(code = %e.code, error = %e.detail, "preserve device identity failed before slot update")
        }
    }
}

async fn write_json_file_quiet(path: &str, value: &Value) {
    if let Some(parent) = Path::new(path).parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let _ = tokio::fs::write(
        path,
        serde_json::to_string_pretty(value).unwrap_or_default(),
    )
    .await;
}

async fn file_sha256(path: &str) -> Result<String, std::io::Error> {
    let path = path.to_string();
    tokio::task::spawn_blocking(move || -> Result<String, std::io::Error> {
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
            .map(|b| format!("{:02x}", b))
            .collect())
    })
    .await
    .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
}

async fn verify_artifact_file(path: &str, artifact: &Artifact) -> Result<(), String> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("读取 {} 失败：{e}", artifact.file))?;
    if let Some(size) = artifact.size {
        if meta.len() != size {
            return Err(format!(
                "{} 大小不符（期望 {}，实际 {}）",
                artifact.file,
                size,
                meta.len()
            ));
        }
    }
    let actual = file_sha256(path)
        .await
        .map_err(|e| format!("计算 {} SHA-256 失败：{e}", artifact.file))?;
    if !actual.eq_ignore_ascii_case(&artifact.sha256) {
        return Err(format!("{} SHA-256 与签名清单不一致", artifact.file));
    }
    Ok(())
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    s.as_bytes()
        .chunks(2)
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).ok_or(())?;
            let lo = (c[1] as char).to_digit(16).ok_or(())?;
            Ok(((hi << 4) | lo) as u8)
        })
        .collect()
}

fn quote_sqlite_path(path: &str) -> String {
    format!("'{}'", path.replace('\'', "''"))
}

async fn create_db_snapshot(state: &AppState, trace: &str) -> ApiResult<(String, String)> {
    tokio::fs::create_dir_all(DB_SNAPSHOT_DIR)
        .await
        .map_err(|_| internal(trace))?;
    use std::os::unix::fs::PermissionsExt;
    let _ =
        tokio::fs::set_permissions(DB_SNAPSHOT_DIR, std::fs::Permissions::from_mode(0o700)).await;
    let id = new_id();
    let path = format!("{DB_SNAPSHOT_DIR}/{id}.db");
    let sql = format!("VACUUM INTO {}", quote_sqlite_path(&path));
    sqlx::query(&sql).execute(&state.pool).await.map_err(|e| {
        tracing::error!(%e, "create update database snapshot failed");
        ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-UPDATE-DB-SNAPSHOT",
            "创建更新前数据库快照失败",
            "未能冻结数据库一致性副本，更新已中止",
        )
    })?;
    let size = tokio::fs::metadata(&path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    if size == 0 {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-UPDATE-DB-SNAPSHOT",
            "数据库快照为空",
            "更新已中止",
        ));
    }
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .read_only(true);
    let check = async {
        let mut conn = sqlx::sqlite::SqliteConnection::connect_with(&opts)
            .await
            .map_err(|e| e.to_string())?;
        let result: String = sqlx::query_scalar("PRAGMA quick_check")
            .fetch_one(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<String, String>(result)
    }
    .await;
    match check {
        Ok(result) if result.eq_ignore_ascii_case("ok") => Ok((id, path)),
        Ok(result) => {
            let _ = tokio::fs::remove_file(&path).await;
            Err(ApiError::new(
                trace,
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-UPDATE-DB-SNAPSHOT",
                "数据库快照校验失败",
                format!("PRAGMA quick_check 返回 {result}"),
            ))
        }
        Err(error) => {
            let _ = tokio::fs::remove_file(&path).await;
            Err(ApiError::new(
                trace,
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-UPDATE-DB-SNAPSHOT",
                "无法打开数据库快照",
                error.chars().take(160).collect::<String>(),
            ))
        }
    }
}

async fn cleanup_db_snapshots(keep: usize) {
    let Ok(mut rd) = tokio::fs::read_dir(DB_SNAPSHOT_DIR).await else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, String)> = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("db") {
            continue;
        }
        if let Ok(meta) = entry.metadata().await {
            if let Some(name) = path.to_str() {
                files.push((
                    meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                    name.to_string(),
                ));
            }
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = tokio::fs::remove_file(&path).await;
    }
}

fn valid_snapshot_path(path: &str) -> bool {
    path.starts_with(&format!("{DB_SNAPSHOT_DIR}/"))
        && !path.contains("..")
        && !path.contains(['\n', '\r', '\0'])
        && path.len() <= 512
}

async fn arm_db_restore_marker(snapshot: &str) -> Result<(), String> {
    if !valid_snapshot_path(snapshot) || !Path::new(snapshot).is_file() {
        return Err("数据库快照不存在或路径非法".into());
    }
    tokio::fs::write(DB_RESTORE_MARKER_PATH, format!("{snapshot}\n"))
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Ask systemd to stop linasd, swap the SQLite database file, and reboot.
/// The helper script is also wired before linasd at boot as a second line of defense.
async fn schedule_rollback_finalize(state: &AppState, trace: &str) -> ApiResult<()> {
    let unit = format!(
        "linas-rollback-finalize-{}",
        &new_id().replace('-', "")[..8]
    );
    let out = priv_exec(
        state,
        "systemd-run",
        &[
            format!("--unit={unit}"),
            "--on-active=2".into(),
            "--collect".into(),
            "/usr/lib/linas/linas-rollback-finalize".into(),
            "--reboot".into(),
        ],
        None,
        trace,
    )
    .await?;
    if out.ok {
        return Ok(());
    }
    tracing::error!(stderr = %out.stderr, "systemd-run rollback finalize failed; trying direct helper");
    // Fallback: the helper runs under linasd-priv and stops linasd itself; the HTTP
    // response may be lost when linasd exits, but the rollback completes and reboots.
    let direct = priv_exec(
        state,
        "linas-rollback-finalize",
        &["--reboot".into()],
        None,
        trace,
    )
    .await?;
    if direct.ok {
        Ok(())
    } else {
        Err(bad_cmd_error(trace, "调度回滚收尾任务", &out))
    }
}

async fn cleanup_old_managed_bundles(keep_version: &str) {
    let Ok(mut rd) = tokio::fs::read_dir(UPDATE_ROOT_DIR).await else {
        return;
    };
    while let Ok(Some(entry)) = rd.next_entry().await {
        let path = entry.path();
        if !path.is_dir()
            || entry.file_name() == keep_version
            || entry.file_name() == "download-state.json"
        {
            continue;
        }
        if !path.join(UPDATE_MANAGED_MARKER).is_file() {
            continue;
        }
        let _ = tokio::fs::remove_dir_all(&path).await;
    }
}

async fn background_update_audit(
    state: &AppState,
    action: &str,
    resource_id: Option<&str>,
    metadata: Value,
) {
    if let Err(error) = crate::audit::record(
        &state.pool,
        &state.audit_lock,
        crate::audit::AuditEntry {
            actor_type: "system",
            actor_id: None,
            source_ip: None,
            user_agent: None,
            action,
            resource_type: "update",
            resource_id,
            outcome: "success",
            reason: None,
            metadata,
        },
    )
    .await
    {
        tracing::error!(%error, action, "写入后台审计失败");
    }
}

async fn http_get_https(
    url: &str,
    max_bytes: usize,
    timeout: Duration,
    trace: &str,
) -> ApiResult<Vec<u8>> {
    if !url.starts_with("https://")
        || url.len() > 2048
        || url.contains(char::is_whitespace)
        || url.contains('\0')
    {
        return Err(ApiError::field(
            trace,
            "url",
            "更新地址必须是合法的 https:// URL",
        ));
    }
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "20",
        "--max-filesize",
    ])
    .arg(max_bytes.to_string())
    .arg("--")
    .arg(url)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let out = match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(error)) => {
            return Err(ApiError::new(
                trace,
                StatusCode::BAD_GATEWAY,
                "LINAS-UPDATE-NETWORK",
                "无法下载更新信息",
                format!("启动 curl 失败：{error}"),
            ));
        }
        Err(_) => {
            return Err(ApiError::new(
                trace,
                StatusCode::GATEWAY_TIMEOUT,
                "LINAS-UPDATE-NETWORK",
                "下载更新信息超时",
                "请检查网络或更新地址",
            ));
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(240)
            .collect::<String>();
        return Err(ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPDATE-NETWORK",
            "下载更新信息失败",
            stderr,
        ));
    }
    if out.stdout.len() > max_bytes {
        return Err(ApiError::field(trace, "url", "更新文件超过大小限制"));
    }
    Ok(out.stdout)
}

async fn verify_manifest_signature(
    state: &AppState,
    manifest_text: &str,
    sig_text: &str,
    trace: &str,
) -> ApiResult<()> {
    let pubkey = "/etc/linas/update.pub";
    if !Path::new(pubkey).is_file() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-NO-KEY",
            "未配置更新签名公钥",
            "缺少 /etc/linas/update.pub，拒绝更新清单",
        ));
    }
    let sig_text = sig_text.trim();
    if sig_text.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-UNSIGNED",
            "更新清单未签名",
            "缺少 manifest.sig",
        ));
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_text)
        .or_else(|_| hex_decode(sig_text))
        .map_err(|_| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-SIGNATURE",
                "更新清单签名格式错误",
                "manifest.sig 不是合法 Base64/Hex",
            )
        })?;
    let nonce = new_id().replace('-', "");
    let manifest_path = format!("/run/linas/verify-{nonce}.manifest");
    let sig_path = format!("/run/linas/verify-{nonce}.sig");
    let tmp_sig = format!("/tmp/linas-verify-{nonce}.sig");
    priv_write_file(state, &manifest_path, manifest_text, 0o644, trace).await?;
    if tokio::fs::write(&tmp_sig, &sig_bytes).await.is_err() {
        let _ = priv_exec(
            state,
            "rm",
            &["-f".into(), manifest_path.clone()],
            None,
            trace,
        )
        .await;
        return Err(internal(trace));
    }
    let cp = priv_exec(
        state,
        "cp",
        &[tmp_sig.clone(), sig_path.clone()],
        None,
        trace,
    )
    .await;
    let _ = tokio::fs::remove_file(&tmp_sig).await;
    let cp = match cp {
        Ok(v) => v,
        Err(e) => {
            let _ = priv_exec(state, "rm", &["-f".into(), manifest_path], None, trace).await;
            return Err(e);
        }
    };
    if !cp.ok {
        let _ = priv_exec(
            state,
            "rm",
            &["-f".into(), manifest_path.clone(), sig_path.clone()],
            None,
            trace,
        )
        .await;
        return Err(bad_cmd_error(trace, "准备更新清单验签文件", &cp));
    }
    let _ = priv_exec(
        state,
        "chmod",
        &["0600".into(), sig_path.clone()],
        None,
        trace,
    )
    .await;
    let ed = priv_exec(
        state,
        "openssl",
        &[
            "pkeyutl".into(),
            "-verify".into(),
            "-pubin".into(),
            "-inkey".into(),
            pubkey.into(),
            "-rawin".into(),
            "-in".into(),
            manifest_path.clone(),
            "-sigfile".into(),
            sig_path.clone(),
        ],
        None,
        trace,
    )
    .await;
    let mut ok = matches!(&ed, Ok(o) if o.ok);
    if !ok {
        let dg = priv_exec(
            state,
            "openssl",
            &[
                "dgst".into(),
                "-sha256".into(),
                "-verify".into(),
                pubkey.into(),
                "-signature".into(),
                sig_path,
                "-in".into(),
                manifest_path.clone(),
            ],
            None,
            trace,
        )
        .await;
        ok = matches!(&dg, Ok(o) if o.ok);
    }
    let _ = priv_exec(
        state,
        "rm",
        &[
            "-f".into(),
            manifest_path,
            format!("/run/linas/verify-{nonce}.sig"),
        ],
        None,
        trace,
    )
    .await;
    if !ok {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-SIGNATURE",
            "更新清单签名校验失败",
            "manifest.sig 与内置更新公钥不匹配",
        ));
    }
    Ok(())
}

async fn fetch_signed_manifest(
    state: &AppState,
    manifest_url: &str,
    trace: &str,
) -> ApiResult<(String, String, UpdateManifest)> {
    let manifest_url = manifest_url.trim();
    if !update_bundle::validate_https_url(manifest_url) {
        return Err(ApiError::field(
            trace,
            "manifest_url",
            "更新清单地址必须是 https:// URL，且不能包含查询参数或片段",
        ));
    }
    let sig_url = update_bundle::sibling_signature_url(manifest_url)
        .map_err(|e| ApiError::field(trace, "manifest_url", e))?;
    let (manifest_bytes, sig_bytes) = tokio::join!(
        http_get_https(manifest_url, 256 * 1024, Duration::from_secs(25), trace),
        http_get_https(&sig_url, 16 * 1024, Duration::from_secs(25), trace),
    );
    let manifest_bytes = manifest_bytes?;
    let sig_bytes = sig_bytes?;
    let manifest_text = String::from_utf8(manifest_bytes).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPDATE-MANIFEST",
            "更新清单格式错误",
            "manifest.json 不是 UTF-8",
        )
    })?;
    let sig_text = String::from_utf8(sig_bytes).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPDATE-MANIFEST",
            "更新清单签名格式错误",
            "manifest.sig 不是 UTF-8",
        )
    })?;
    verify_manifest_signature(state, &manifest_text, &sig_text, trace).await?;
    let manifest = update_bundle::parse_manifest(&manifest_text).map_err(|e| {
        ApiError::new(
            trace,
            StatusCode::BAD_GATEWAY,
            "LINAS-UPDATE-MANIFEST",
            "更新清单内容不合法",
            e,
        )
    })?;
    Ok((manifest_text, sig_text, manifest))
}

async fn finalize_success(
    state: &AppState,
    pending: &Value,
    slot: &str,
    trace: &str,
) -> Result<(), ()> {
    let slot = normalize_slot(slot);
    bless_slot(state, slot, trace).await.map_err(|e| {
        tracing::error!(code = %e.code, "确认新槽启动文件失败");
    })?;
    write_loader_conf(
        state,
        &format!("linas-{}.efi", slot.to_ascii_lowercase()),
        trace,
    )
    .await
    .map_err(|_| ())?;
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let _ = std::fs::remove_file(DB_RESTORE_MARKER_PATH);
    if let Some(version) = pending["version"].as_str() {
        cleanup_old_managed_bundles(version).await;
    }
    cleanup_db_snapshots(2).await;
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'success', message = '新槽位健康检查通过，已自动确认', updated_at = ? WHERE target_slot = ? AND status IN ('installed', 'health_check')")
        .bind(&now).bind(slot).execute(&state.pool).await;
    background_update_audit(state, "system.update.succeeded", pending["id"].as_str(), json!({
        "slot": slot, "version": pending["version"], "from_version": pending["from_version"],
        "config_snapshot_id": pending["config_snapshot_id"], "db_snapshot": pending["db_snapshot"]
    })).await;
    let _ = state.event_tx.send(json!({"type": "update", "ts": now, "state": "succeeded", "slot": slot, "version": pending["version"]}));
    Ok(())
}

/// New slot boot attempts exhausted. Old slot is running; restore its database if
/// the boot-time restore unit did not run yet, then reboot once into a clean state.
async fn finalize_boot_fallback(
    state: &AppState,
    pending: &Value,
    old_slot: &str,
    target_slot: &str,
    trace: &str,
) {
    remove_slot_boot_files(state, target_slot, trace).await;
    let _ = write_loader_conf(
        state,
        &format!(
            "linas-{}.efi",
            normalize_slot(old_slot).to_ascii_lowercase()
        ),
        trace,
    )
    .await;
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = '新槽启动失败，启动器已自动回滚到旧槽', updated_at = ? WHERE target_slot = ? AND status IN ('installed', 'health_check')")
        .bind(&now).bind(normalize_slot(target_slot)).execute(&state.pool).await;
    background_update_audit(state, "system.update.auto_rollback", pending["id"].as_str(), json!({
        "from_slot": old_slot, "target_slot": target_slot, "reason": "boot_count_exhausted",
        "version": pending["version"], "boot_files": existing_slot_uki_files(old_slot), "db_snapshot": pending["db_snapshot"]
    })).await;
    crate::ops_ext::notify_event(
        state,
        "warning",
        "系统更新失败已自动回滚",
        &format!(
            "新槽 {} 启动失败，启动器已自动切回槽 {}，当前版本保持不变",
            target_slot, old_slot
        ),
    )
    .await;
    if Path::new(DB_RESTORE_MARKER_PATH).exists() {
        if let Err(e) = schedule_rollback_finalize(state, trace).await {
            tracing::error!(code = %e.code, "boot fallback database restore scheduling failed");
            let _ = priv_exec(
                state,
                "systemctl",
                &["reboot".into(), "--no-block".into()],
                None,
                trace,
            )
            .await;
        }
    }
}

fn download_state_summary() -> Value {
    std::fs::read_to_string(DOWNLOAD_STATE_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({"state": "idle"}))
}

pub async fn status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (active_slot, root_partuuid) = slot_from_cmdline();
    let version = current_version();
    let pending: Option<Value> = std::fs::read_to_string(UPDATE_PENDING_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let rows = sqlx::query("SELECT id, version, from_version, target_slot, status, payload_sha256, message, created_at, updated_at FROM update_history ORDER BY created_at DESC LIMIT 20").fetch_all(&state.pool).await.unwrap_or_default();
    let history: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "version": row_str(&r,"version"), "from_version": r.try_get::<Option<String>,_>("from_version").ok().flatten(), "target_slot": row_str(&r,"target_slot"), "status": row_str(&r,"status"), "payload_sha256": row_str(&r,"payload_sha256"), "message": r.try_get::<Option<String>,_>("message").ok().flatten(), "created_at": row_str(&r,"created_at"), "updated_at": row_str(&r,"updated_at")})).collect();
    let pubkey = Path::new("/etc/linas/update.pub").exists();
    let a_present = tokio::fs::metadata("/dev/disk/by-partlabel/LINAS_ROOT_A")
        .await
        .is_ok();
    let b_present = tokio::fs::metadata("/dev/disk/by-partlabel/LINAS_ROOT_B")
        .await
        .is_ok();
    let other_slot = if active_slot == "A" { "B" } else { "A" };
    let other_boot_files = existing_slot_uki_files(other_slot);
    let a_boot_files = existing_slot_uki_files("A")
        .into_iter()
        .filter_map(|p| {
            Path::new(&p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
        .collect::<Vec<_>>();
    let b_boot_files = existing_slot_uki_files("B")
        .into_iter()
        .filter_map(|p| {
            Path::new(&p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
        .collect::<Vec<_>>();
    let rollback_available = other_boot_files.iter().any(|p| !p.contains("+0-"));
    let last_check = get_setting(&state.pool, "security.auto_update_state")
        .await
        .unwrap_or_else(|| json!({}));
    let active_install = {
        let g = lock_m(&ACTIVE_INSTALL);
        g.as_ref().map(|a| json!({"id": a.id, "version": a.version, "target_slot": a.target_slot, "phase": lock_m(&a.phase).clone(), "cancellable": lock_m(&a.phase).as_str() == "writing", "cancel_requested": a.cancel.load(Ordering::SeqCst), "started_at": a.started_at}))
    };
    Ok(Json(json!({
        "version": version, "active_slot": active_slot,
        "slots": {"A": {"present": a_present, "partuuid": blkid_partuuid(&state, "LINAS_ROOT_A", trace).await}, "B": {"present": b_present, "partuuid": blkid_partuuid(&state, "LINAS_ROOT_B", trace).await}},
        "root_device": root_partuuid,
        "rollback_available": rollback_available, "rollback_slot": other_slot,
        "boot_files": {"A": a_boot_files, "B": b_boot_files},
        "update_channel": {"configured": pubkey, "signed": pubkey, "signature_algorithm": "ed25519-or-rsa-sha256-via-openssl", "public_key_path": "/etc/linas/update.pub", "bundle_dir": UPDATE_ROOT_DIR},
        "last_check": last_check,
        "download": download_state_summary(),
        "active_install": active_install,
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

struct PreflightEntry {
    user_id: String,
    bundle_dir: String,
    expires_ms: i64,
    version: String,
    manifest_sha256: String,
}
static PREFLIGHTS: LazyLock<Mutex<HashMap<String, PreflightEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
struct ActiveInstall {
    id: String,
    version: String,
    target_slot: String,
    schedule_id: Option<String>,
    phase: Arc<Mutex<String>>,
    cancel: Arc<AtomicBool>,
    started_at: String,
}
static ACTIVE_INSTALL: LazyLock<Mutex<Option<ActiveInstall>>> = LazyLock::new(|| Mutex::new(None));
struct ActiveGuard {
    id: String,
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let mut g = ACTIVE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|a| a.id == self.id) {
            *g = None;
        }
    }
}
fn lock_m<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
fn default_reboot() -> bool {
    true
}
fn valid_bundle_path(dir: &str) -> bool {
    !dir.is_empty()
        && (dir.starts_with("/system-data/updates/") || dir.starts_with("/mnt/"))
        && !dir.contains("..")
        && !dir.contains(['\n', '\r', '\0'])
        && dir.len() <= 512
}

async fn canonical_bundle_dir(dir: &str, trace: &str) -> ApiResult<String> {
    let trimmed = dir.trim().trim_end_matches('/');
    if !valid_bundle_path(trimmed) {
        return Err(ApiError::field(
            trace,
            "bundle_dir",
            "更新包目录必须位于 /system-data/updates/ 或 /mnt/",
        ));
    }
    let canonical = tokio::fs::canonicalize(trimmed)
        .await
        .map_err(|_| ApiError::field(trace, "bundle_dir", "更新包目录不存在"))?;
    let canonical = canonical.to_string_lossy().to_string();
    if !canonical.starts_with("/system-data/updates/") && !canonical.starts_with("/mnt/") {
        return Err(ApiError::field(
            trace,
            "bundle_dir",
            "更新包目录解析后不在允许目录内",
        ));
    }
    if canonical.contains(['\n', '\r', '\0']) || canonical.len() > 512 {
        return Err(ApiError::field(trace, "bundle_dir", "更新包目录路径非法"));
    }
    Ok(canonical)
}

async fn load_signed_bundle(
    state: &AppState,
    dir: &str,
    trace: &str,
) -> ApiResult<(String, String, UpdateManifest)> {
    let manifest_text = tokio::fs::read_to_string(format!("{dir}/manifest.json"))
        .await
        .map_err(|_| ApiError::field(trace, "bundle_dir", "更新包缺少 manifest.json"))?;
    let sig_text = tokio::fs::read_to_string(format!("{dir}/manifest.sig"))
        .await
        .map_err(|_| ApiError::field(trace, "bundle_dir", "更新包缺少 manifest.sig"))?;
    verify_manifest_signature(state, &manifest_text, &sig_text, trace).await?;
    let manifest = update_bundle::parse_manifest(&manifest_text)
        .map_err(|e| ApiError::field(trace, "manifest", e))?;
    Ok((manifest_text, sig_text, manifest))
}

async fn block_device_bytes(state: &AppState, dev: &str, trace: &str) -> Option<u64> {
    let out = priv_exec(
        state,
        "blockdev",
        &["--getsize64".into(), dev.to_string()],
        None,
        trace,
    )
    .await
    .ok()?;
    if !out.ok {
        return None;
    }
    out.stdout.trim().parse::<u64>().ok()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightReq {
    pub bundle_dir: String,
    pub current_password: String,
}
pub async fn preflight(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<PreflightReq>,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Admin | crate::auth::Role::Owner
    ) {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可执行更新前检查",
        ));
    }
    let hash = ctx.user.password_hash.as_deref().unwrap_or("");
    if hash.is_empty() || !crate::crypto::verify_password(&body.current_password, hash) {
        return Err(ApiError::new(
            t,
            StatusCode::FORBIDDEN,
            "LINAS-REAUTH-FAILED",
            "当前密码验证失败",
            "执行系统更新前必须输入当前账户密码确认",
        ));
    }
    let dir = canonical_bundle_dir(&body.bundle_dir, t).await?;
    let mut checks: Vec<Value> = Vec::new();
    let mut blockers: Vec<String> = Vec::new();
    let check = |name: &str,
                 ok: bool,
                 detail: String,
                 blockers: &mut Vec<String>,
                 checks: &mut Vec<Value>| {
        if !ok {
            blockers.push(detail.clone());
        }
        checks.push(json!({"name": name, "ok": ok, "detail": detail}));
    };
    if Path::new(UPDATE_PENDING_PATH).exists() {
        check(
            "无待确认更新",
            false,
            "已有待确认的更新任务".into(),
            &mut blockers,
            &mut checks,
        );
    } else {
        check(
            "无待确认更新",
            true,
            "无待确认更新".into(),
            &mut blockers,
            &mut checks,
        );
    }
    if Path::new("/run/linas/recovery-mode").exists() {
        check(
            "非恢复模式",
            false,
            "系统处于恢复模式".into(),
            &mut blockers,
            &mut checks,
        );
    } else {
        check(
            "非恢复模式",
            true,
            "正常系统模式".into(),
            &mut blockers,
            &mut checks,
        );
    }
    let active_install = lock_m(&ACTIVE_INSTALL).is_some();
    let active_download = lock_m(&ACTIVE_DOWNLOAD).is_some();
    check(
        "无并发安装或下载任务",
        !active_install && !active_download,
        if active_install {
            "已有安装任务正在执行".into()
        } else if active_download {
            "更新包仍在下载或校验".into()
        } else {
            "无进行中的安装/下载任务".into()
        },
        &mut blockers,
        &mut checks,
    );
    let running_tasks: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM scheduled_task_runs WHERE state='running'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    check(
        "无运行中计划任务",
        running_tasks == 0,
        if running_tasks > 0 {
            format!("有 {running_tasks} 个计划任务正在运行")
        } else {
            "无运行中计划任务".into()
        },
        &mut blockers,
        &mut checks,
    );
    let running_backups: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM backup_jobs WHERE state='running'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    check(
        "无运行中备份",
        running_backups == 0,
        if running_backups > 0 {
            format!("有 {running_backups} 个运行中备份")
        } else {
            "无运行中备份".into()
        },
        &mut blockers,
        &mut checks,
    );
    let battery = crate::p5::ups_on_battery();
    check(
        "UPS 供电状态",
        !battery,
        if battery {
            "UPS 正在电池供电".into()
        } else {
            "市电供电或未配置 UPS".into()
        },
        &mut blockers,
        &mut checks,
    );
    let snapshot_dir = state.config.data_dir.join("config-backups");
    let snapshot_ok = tokio::fs::create_dir_all(&snapshot_dir).await.is_ok();
    check(
        "更新前配置快照目录",
        snapshot_ok,
        if snapshot_ok {
            "配置快照目录可写".into()
        } else {
            format!("配置快照目录不可写：{}", snapshot_dir.display())
        },
        &mut blockers,
        &mut checks,
    );
    let snap_dir_ok = tokio::fs::create_dir_all(DB_SNAPSHOT_DIR).await.is_ok();
    check(
        "更新前数据库快照目录",
        snap_dir_ok,
        if snap_dir_ok {
            "数据库快照目录可写".into()
        } else {
            "数据库快照目录不可写".into()
        },
        &mut blockers,
        &mut checks,
    );
    let db_bytes = tokio::fs::metadata(state.config.db_path())
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let free_data = crate::p5::free_bytes("/system-data").unwrap_or(u64::MAX);
    let db_space_ok = free_data >= db_bytes.saturating_mul(2).saturating_add(256 * 1024 * 1024);
    check(
        "数据库快照空间",
        db_space_ok,
        if db_space_ok {
            format!("可写数据库快照，剩余 {} MiB", free_data / 1024 / 1024)
        } else {
            "数据分区剩余空间不足以保存数据库快照".into()
        },
        &mut blockers,
        &mut checks,
    );

    let bundle = load_signed_bundle(&state, &dir, t).await;
    let manifest_sha256 = match &bundle {
        Ok((text, _, _)) => file_sha256_bytes(text.as_bytes()),
        Err(_) => String::new(),
    };
    let mut signature_valid = false;
    let manifest: Option<UpdateManifest> = match bundle {
        Ok((text, _, m)) => {
            signature_valid = true;
            check(
                "更新清单签名",
                true,
                "manifest.sig 验签通过".into(),
                &mut blockers,
                &mut checks,
            );
            check(
                "更新清单格式",
                true,
                format!("format 2，版本 {}，通道 {}", m.version, m.channel),
                &mut blockers,
                &mut checks,
            );
            let _ = text;
            Some(m)
        }
        Err(e) => {
            check(
                "更新清单签名与格式",
                false,
                format!("{}：{}", e.code, e.detail),
                &mut blockers,
                &mut checks,
            );
            None
        }
    };
    let (active_slot, _) = slot_from_cmdline();
    let target_slot = if active_slot == "A" { "B" } else { "A" };
    let mut version = String::new();
    let mut root_size = 0u64;
    if let Some(m) = &manifest {
        version = m.version.clone();
        root_size = m.root_raw.size.unwrap_or(0);
        let root_path = format!("{dir}/{}", m.root_raw.file);
        match verify_artifact_file(&root_path, &m.root_raw).await {
            Ok(()) => check(
                "根镜像完整性",
                true,
                format!("{} SHA-256 与签名清单一致", m.root_raw.file),
                &mut blockers,
                &mut checks,
            ),
            Err(e) => check("根镜像完整性", false, e, &mut blockers, &mut checks),
        }
        for (label, artifact) in [("A", &m.uki_a), ("B", &m.uki_b)] {
            let path = format!("{dir}/{}", artifact.file);
            match verify_artifact_file(&path, artifact).await {
                Ok(()) => check(
                    &format!("槽位 {label} 启动镜像"),
                    true,
                    format!("{} SHA-256 与签名清单一致", artifact.file),
                    &mut blockers,
                    &mut checks,
                ),
                Err(e) => check(
                    &format!("槽位 {label} 启动镜像"),
                    false,
                    e,
                    &mut blockers,
                    &mut checks,
                ),
            }
        }
    }
    let target_dev = format!("/dev/disk/by-partlabel/LINAS_ROOT_{target_slot}");
    let slot_ok = Path::new(&target_dev).exists();
    check(
        "非活动槽位可用",
        slot_ok,
        if slot_ok {
            format!("目标槽位 {target_slot} 存在且非当前槽")
        } else {
            format!("目标槽位 {target_slot} 不存在")
        },
        &mut blockers,
        &mut checks,
    );
    if slot_ok && root_size > 0 {
        let cap = block_device_bytes(&state, &target_dev, t)
            .await
            .unwrap_or(0);
        check(
            "目标槽位容量",
            cap >= root_size,
            if cap >= root_size {
                format!(
                    "目标槽位 {} MiB 可容纳根镜像 {} MiB",
                    cap / 1024 / 1024,
                    root_size / 1024 / 1024
                )
            } else {
                format!("目标槽位容量 {} 字节小于根镜像 {} 字节", cap, root_size)
            },
            &mut blockers,
            &mut checks,
        );
    }
    let esp_ok = Path::new("/dev/disk/by-partlabel/LINAS_ESP_A").exists()
        && Path::new("/dev/disk/by-partlabel/LINAS_ESP_B").exists();
    check(
        "双 ESP 启动分区",
        esp_ok,
        if esp_ok {
            "ESP A/B 均存在，更新时同步写入双副本".into()
        } else {
            "缺少 ESP A 或 ESP B 启动分区".into()
        },
        &mut blockers,
        &mut checks,
    );
    if !blockers.is_empty() {
        return Err(ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-PREFLIGHT",
            "更新前检查未通过",
            blockers.join("；"),
        ));
    }
    let running_vms: Vec<String> =
        sqlx::query_scalar("SELECT name FROM vms WHERE state IN ('running','paused')")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    let running_apps: Vec<String> = sqlx::query_scalar("SELECT name FROM apps WHERE enabled=1")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    let token = new_id();
    let expires_ms = chrono::Utc::now().timestamp_millis() + 10 * 60 * 1000;
    {
        let mut p = lock_m(&PREFLIGHTS);
        p.retain(|_, v| v.expires_ms > chrono::Utc::now().timestamp_millis());
        p.insert(
            token.clone(),
            PreflightEntry {
                user_id: ctx.user.id.clone(),
                bundle_dir: dir.clone(),
                expires_ms,
                version: version.clone(),
                manifest_sha256,
            },
        );
        if p.len() > 16 {
            let oldest = p
                .iter()
                .min_by_key(|(_, v)| v.expires_ms)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                p.remove(&k);
            }
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.preflight",
        "update",
        None,
        json!({"version": version, "target_slot": target_slot, "blockers": 0}),
    )
    .await;
    Ok(Json(json!({
        "preflight_token": token, "expires_in_seconds": 600, "version": version, "from_version": current_version(), "bundle_dir": dir,
        "target_slot": target_slot, "requires_reboot": true, "stop_apps": running_apps, "stop_vms": running_vms, "estimated_downtime_seconds": 180,
        "checks": checks, "signature_valid": signature_valid, "note": "预检查已完成验签、双槽 UKI 哈希与根镜像 SHA-256 校验；安装时仍会再次校验"
    })))
}

fn file_sha256_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(Sha256::new(), |mut h, b| {
            h.update([*b]);
            h
        })
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub async fn install_job_active(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let g = lock_m(&ACTIVE_INSTALL);
    Ok(Json(match g.as_ref() {
        Some(a) => {
            json!({"active": true, "id": a.id, "version": a.version, "target_slot": a.target_slot, "phase": lock_m(&a.phase).clone(), "cancellable": lock_m(&a.phase).as_str() == "writing", "cancel_requested": a.cancel.load(Ordering::SeqCst), "started_at": a.started_at, "schedule_id": a.schedule_id})
        }
        None => json!({"active": false}),
    }))
}

pub fn cancel_active_install(schedule_id: Option<&str>, t: &str) -> ApiResult<Value> {
    let g = lock_m(&ACTIVE_INSTALL);
    let Some(a) = g.as_ref() else {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-NO-ACTIVE",
            "没有正在进行的安装任务",
            "当前没有可取消的更新写槽任务",
        ));
    };
    if let Some(sid) = schedule_id {
        if a.schedule_id.as_deref() != Some(sid) {
            return Err(ApiError::new(
                t,
                StatusCode::CONFLICT,
                "LINAS-UPDATE-NO-ACTIVE",
                "该预约当前未处于写入阶段",
                "未找到对应的进行中安装任务",
            ));
        }
    }
    let phase = lock_m(&a.phase).clone();
    if phase != "writing" {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-E09",
            "已进入启动切换阶段，不可取消",
            "仅阶段 1 写槽期间可以取消；已切换启动项时无法回退",
        ));
    }
    a.cancel.store(true, Ordering::SeqCst);
    Ok(json!({"cancelling": true, "id": a.id, "phase": phase}))
}

pub async fn cancel_install_job(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Admin | crate::auth::Role::Owner
    ) {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可取消安装",
        ));
    }
    let out = cancel_active_install(None, t)?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.install.cancel",
        "update",
        out["id"].as_str(),
        json!({"phase": out["phase"]}),
    )
    .await;
    Ok(Json(out))
}

async fn stop_runtime_services(state: &AppState, trace: &str) -> (Vec<String>, Vec<String>) {
    let mut containers: Vec<String> = Vec::new();
    if let Ok(out) = priv_docker_exec(
        state,
        &[
            "ps".into(),
            "--filter".into(),
            "label=io.linas.managed=true".into(),
            "--format".into(),
            "{{.Names}}".into(),
        ],
        None,
        trace,
    )
    .await
    {
        if out.ok {
            for name in out.stdout.lines().map(str::trim).filter(|n| !n.is_empty()) {
                match priv_docker_exec(
        state,
        &[
                        "stop".into(),
                        "--time".into(),
                        "20".into(),
                        name.to_string(),
                    ],
        None,
        trace,
    )
                .await
                {
                    Ok(o) if o.ok => containers.push(name.to_string()),
                    Ok(o) => {
                        tracing::warn!(container = name, stderr = %o.stderr, "停止应用容器失败，继续切换")
                    }
                    Err(error) => {
                        tracing::warn!(container = name, error = ?error, "停止应用容器调用失败，继续切换")
                    }
                }
            }
        }
    }
    let running_vms: Vec<String> =
        sqlx::query_scalar("SELECT name FROM vms WHERE state IN ('running','paused')")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    let mut vms: Vec<String> = Vec::new();
    for name in running_vms {
        let domain = format!("linas-{name}");
        match priv_virsh_exec(
        state,
        &[
                "-c".into(),
                "qemu:///system".into(),
                "shutdown".into(),
                domain.clone(),
            ],
        trace,
    )
        .await
        {
            Ok(o) if o.ok => {
                let mut off = false;
                for _ in 0..15 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if let Ok(st) = priv_virsh_exec(
        state,
        &[
                            "-c".into(),
                            "qemu:///system".into(),
                            "domstate".into(),
                            domain.clone(),
                        ],
        trace,
    )
                    .await
                    {
                        if st.ok && st.stdout.contains("shut off") {
                            off = true;
                            break;
                        }
                    }
                }
                if !off {
                    let _ = priv_virsh_exec(
        state,
        &[
                            "-c".into(),
                            "qemu:///system".into(),
                            "destroy".into(),
                            domain.clone(),
                        ],
        trace,
    )
                    .await;
                }
                vms.push(name);
            }
            Ok(o) => tracing::warn!(vm = %name, stderr = %o.stderr, "优雅关闭虚拟机失败，继续切换"),
            Err(error) => {
                tracing::warn!(vm = %name, error = ?error, "关闭虚拟机调用失败，继续切换")
            }
        }
    }
    (containers, vms)
}

async fn write_restore_manifest(path: &str, doc: &Value) -> Result<(), String> {
    let tmp = format!("{path}.tmp");
    let bytes = serde_json::to_vec_pretty(doc).map_err(|e| format!("序列化恢复清单失败: {e}"))?;
    tokio::fs::write(&tmp, &bytes)
        .await
        .map_err(|e| format!("写入恢复清单临时文件失败: {e}"))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| format!("原子替换恢复清单失败: {e}"))
}

async fn restore_items(
    state: &AppState,
    containers: &[String],
    vms: &[String],
    trace: &str,
) -> (Vec<String>, Vec<String>) {
    let mut failed_c = Vec::new();
    let mut failed_v = Vec::new();
    for name in containers {
        match priv_docker_exec(state, &["start".into(), name.clone()], None, trace).await {
            Ok(o) if o.ok => tracing::info!(container = %name, "已恢复应用容器"),
            Ok(o) => {
                tracing::warn!(container = %name, stderr = %o.stderr, "恢复应用容器失败");
                failed_c.push(name.clone());
            }
            Err(e) => {
                tracing::warn!(container = %name, error = %e.detail, "恢复应用容器调用异常");
                failed_c.push(name.clone());
            }
        }
    }
    for name in vms {
        let domain = format!("linas-{name}");
        match priv_virsh_exec(state, &["start".into(), domain], trace).await {
            Ok(o) if o.ok => tracing::info!(vm = %name, "已恢复虚拟机"),
            Ok(o) => {
                let st = priv_virsh_exec(state, &["domstate".into(), format!("linas-{name}")], trace).await;
                if st.map(|s| s.stdout.to_lowercase().contains("running")).unwrap_or(false) {
                    tracing::info!(vm = %name, "虚拟机已处于运行态");
                } else {
                    tracing::warn!(vm = %name, stderr = %o.stderr, "恢复虚拟机失败");
                    failed_v.push(name.clone());
                }
            }
            Err(e) => {
                tracing::warn!(vm = %name, error = %e.detail, "恢复虚拟机调用异常");
                failed_v.push(name.clone());
            }
        }
    }
    (failed_c, failed_v)
}

async fn restore_runtime_once(state: &AppState) -> Result<(), String> {
    let path = "/system-data/update-restore.json";
    let raw = match tokio::fs::read_to_string(path).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("读取恢复清单失败: {e}")),
    };
    let doc: Value = serde_json::from_str(&raw).map_err(|e| {
        tracing::error!(error = %e, "更新恢复清单 JSON 损坏，保留原文件待人工处理");
        format!("恢复清单 JSON 损坏: {e}")
    })?;
    let containers: Vec<String> = doc["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let vms: Vec<String> = doc["vms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let trace = new_id();
    let (failed_c, failed_v) = restore_items(state, &containers, &vms, &trace).await;
    if failed_c.is_empty() && failed_v.is_empty() {
        if let Err(e) = tokio::fs::remove_file(path).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("清理已完成恢复清单失败: {e}"));
        }
        return Ok(());
    }
    let remaining_doc = json!({
        "containers": failed_c,
        "vms": failed_v,
        "created_at": doc["created_at"],
        "version": doc["version"],
        "last_retry_at": iso_now(),
    });
    write_restore_manifest(path, &remaining_doc).await?;
    let msg = format!(
        "仍有 {} 个容器、{} 台虚拟机未恢复，已保留待重试清单",
        failed_c.len(),
        failed_v.len()
    );
    Err(msg)
}

async fn wipe_inactive_slot(
    state: &AppState,
    target_partlabel: &str,
    trace: &str,
) -> ApiResult<()> {
    let v = priv_reset_inactive_slot(state, target_partlabel, trace).await?;
    if v["ok"].as_bool() != Some(true) {
        return Err(ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-UPDATE-SLOT-CLEAN",
            "清理非活动槽位失败",
            "服务端清零首块返回失败",
        ));
    }
    Ok(())
}

async fn write_loader_default(state: &AppState, slot: &str, trace: &str) -> ApiResult<()> {
    let slot = match slot {
        "A" | "a" => "a",
        "B" | "b" => "b",
        _ => return Err(ApiError::field(trace, "slot", "启动槽位必须为 A 或 B")),
    };
    write_loader_conf(state, &format!("linas-{slot}.efi"), trace).await
}

async fn health_check_failures(state: &AppState, trace: &str) -> Vec<String> {
    let mut failures = Vec::new();
    for unit in ["linasd", "nginx", "systemd-networkd"] {
        match priv_exec(
            state,
            "systemctl",
            &["is-active".into(), unit.to_string()],
            None,
            trace,
        )
        .await
        {
            Ok(out) if out.ok && out.stdout.trim() == "active" => {}
            Ok(out) => failures.push(format!("{unit} 未处于 active（{}）", out.stdout.trim())),
            Err(e) => failures.push(format!("{unit} 状态检查失败：{} {}", e.code, e.detail)),
        }
    }
    match priv_exec(
        state,
        "zpool",
        &[
            "list".into(),
            "-H".into(),
            "-o".into(),
            "name,health".into(),
        ],
        None,
        trace,
    )
    .await
    {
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
        Ok(out)
            if out
                .stderr
                .to_ascii_lowercase()
                .contains("no pools available") => {}
        Ok(out) => failures.push(format!(
            "ZFS 池检查失败：{}",
            out.stderr.trim().chars().take(160).collect::<String>()
        )),
        Err(e) => failures.push(format!("ZFS 池检查失败：{} {}", e.code, e.detail)),
    }
    match priv_exec(
        state,
        "ip",
        &["-o".into(), "link".into(), "show".into(), "up".into()],
        None,
        trace,
    )
    .await
    {
        Ok(out) if out.ok => {
            let usable = out.stdout.lines().any(|line| {
                let mut parts = line.split(':');
                parts.next();
                let iface = parts.next().map(str::trim).unwrap_or("");
                iface != "lo" && !iface.is_empty()
            });
            if !usable {
                failures.push("网络接口未就绪（没有处于 UP 的非回环接口）".into());
            }
        }
        Ok(out) => failures.push(format!(
            "网络状态检查失败：{}",
            out.stderr.trim().chars().take(160).collect::<String>()
        )),
        Err(e) => failures.push(format!("网络状态检查失败：{} {}", e.code, e.detail)),
    }
    if let Err(error) = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        tracing::error!(%error, "update health check database query failed");
        failures.push("控制面数据库不可用".into());
    }
    failures
}

pub async fn apply(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ApplyReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if body.confirm != "UPDATE" && body.confirm != "APPLY UPDATE" {
        return Err(ApiError::field(
            trace,
            "confirm",
            "确认文本必须为 APPLY UPDATE",
        ));
    }
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Admin | crate::auth::Role::Owner
    ) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可执行系统更新",
        ));
    }
    if body.skip_config_snapshot && ctx.effective_role != crate::auth::Role::Owner {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅所有者可跳过更新前配置快照",
        ));
    }
    let bundle_raw = body.bundle_dir.as_deref().ok_or_else(|| {
        ApiError::field(
            trace,
            "bundle_dir",
            "仅支持签名的更新包目录，请先检查并下载更新",
        )
    })?;
    let bundle_dir = canonical_bundle_dir(bundle_raw, trace).await?;
    let (manifest_text, _sig, manifest) = load_signed_bundle(&state, &bundle_dir, trace).await?;
    let manifest_sha256 = file_sha256_bytes(manifest_text.as_bytes());
    let version = manifest.version.clone();
    if body
        .version
        .as_deref()
        .is_some_and(|v| !v.is_empty() && v != version)
    {
        return Err(ApiError::field(trace, "version", "版本与更新清单不一致"));
    }
    if !body.internal_bypass {
        let token = body.preflight_token.as_deref().unwrap_or("").trim();
        if token.is_empty() {
            return Err(ApiError::new(
                trace,
                StatusCode::PRECONDITION_REQUIRED,
                "LINAS-UPDATE-PREFLIGHT-REQUIRED",
                "需要先完成更新前检查",
                "请先调用更新前检查并凭预检查 token 在 10 分钟内确认安装",
            ));
        }
        let entry = {
            let mut p = lock_m(&PREFLIGHTS);
            p.remove(token)
        };
        let entry = entry.ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-PREFLIGHT-TOKEN",
                "更新前检查 token 无效或已使用",
                "请重新执行检查",
            )
        })?;
        if entry.expires_ms <= chrono::Utc::now().timestamp_millis() {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-PREFLIGHT-TOKEN",
                "更新前检查已过期",
                "预检查 token 有效期为 10 分钟，请重新执行检查",
            ));
        }
        if entry.user_id != ctx.user.id {
            return Err(ApiError::forbidden(
                trace,
                "LINAS-UPDATE-PREFLIGHT-TOKEN",
                "更新前检查 token 不属于当前用户",
            ));
        }
        if entry.bundle_dir != bundle_dir
            || entry.version != version
            || entry.manifest_sha256 != manifest_sha256
        {
            return Err(ApiError::field(
                trace,
                "bundle_dir",
                "更新包在预检查后发生变化，请重新检查",
            ));
        }
    }
    let root_path = format!("{bundle_dir}/{}", manifest.root_raw.file);
    let uki_a_path = format!("{bundle_dir}/{}", manifest.uki_a.file);
    let uki_b_path = format!("{bundle_dir}/{}", manifest.uki_b.file);
    verify_artifact_file(&root_path, &manifest.root_raw)
        .await
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-HASH",
                "根镜像完整性校验失败",
                e,
            )
        })?;
    verify_artifact_file(&uki_a_path, &manifest.uki_a)
        .await
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-HASH",
                "槽位 A 启动镜像校验失败",
                e,
            )
        })?;
    verify_artifact_file(&uki_b_path, &manifest.uki_b)
        .await
        .map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-HASH",
                "槽位 B 启动镜像校验失败",
                e,
            )
        })?;
    let actual_sha = manifest.root_raw.sha256.clone();
    let root_size = manifest.root_raw.size.unwrap_or(0);
    let (active_slot, _) = slot_from_cmdline();
    let target_slot = if active_slot == "A" { "B" } else { "A" };
    let target_dev = format!("/dev/disk/by-partlabel/LINAS_ROOT_{target_slot}");
    if !Path::new(&target_dev).exists() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-SLOT",
            "目标槽位不存在",
            target_dev,
        ));
    }
    let target_cap = block_device_bytes(&state, &target_dev, trace)
        .await
        .unwrap_or(0);
    if root_size == 0 || target_cap < root_size {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-CAPACITY",
            "目标槽位容量不足",
            format!("目标槽位 {} 字节小于根镜像 {} 字节", target_cap, root_size),
        ));
    }
    if !Path::new("/dev/disk/by-partlabel/LINAS_ESP_A").exists()
        || !Path::new("/dev/disk/by-partlabel/LINAS_ESP_B").exists()
    {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-ESP",
            "双 ESP 启动分区不完整",
            "更新要求 ESP A/B 同时存在并同步写入",
        ));
    }
    if Path::new(UPDATE_PENDING_PATH).exists() {
        return Err(ApiError::conflict(
            trace,
            "已有待确认的更新任务，请先重启进入新槽完成健康检查或回滚",
        ));
    }
    // 1) Config snapshot + mandatory full SQLite snapshot before any boot metadata changes.
    let snapshot = if body.skip_config_snapshot {
        None
    } else {
        match crate::config_backup::create_update_snapshot(&state, &ctx.user.id).await {
            Ok(v) => Some(v),
            Err(error) => {
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-UPDATE-SNAPSHOT",
                    "更新前配置快照失败",
                    format!(
                        "未创建系统配置快照，更新已阻止：{}",
                        error.chars().take(160).collect::<String>()
                    ),
                ));
            }
        }
    };
    let config_snapshot_id = snapshot
        .as_ref()
        .and_then(|v| v["id"].as_str())
        .map(str::to_string);
    let (db_snapshot_id, db_snapshot_path) = create_db_snapshot(&state, trace).await?;
    let backup_dir = "/system-data/update-rollback";
    tokio::fs::create_dir_all(backup_dir).await.ok();
    let _ = tokio::fs::write(
        format!("{backup_dir}/loader.conf"),
        backup_loader_conf(active_slot),
    )
    .await;
    preserve_system_identity(&state, trace).await;
    let job_id = new_id();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let phase = Arc::new(Mutex::new("writing".to_string()));
    {
        let mut g = lock_m(&ACTIVE_INSTALL);
        if g.is_some() {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-UPDATE-E09",
                "已有安装任务正在执行",
                "请等待当前安装任务完成或取消",
            ));
        }
        *g = Some(ActiveInstall {
            id: job_id.clone(),
            version: version.clone(),
            target_slot: target_slot.to_string(),
            schedule_id: body.schedule_id.clone(),
            phase: phase.clone(),
            cancel: cancel_flag.clone(),
            started_at: iso_now(),
        });
    }
    let _active_guard = ActiveGuard { id: job_id.clone() };
    // 2) Stop runtime workloads and record restoration metadata before writing.
    let (stopped_containers, stopped_vms) = stop_runtime_services(&state, trace).await;
    let restore_path = "/system-data/update-restore.json";
    let restore_doc = json!({"containers": stopped_containers.clone(), "vms": stopped_vms.clone(), "created_at": iso_now(), "version": version});
    if let Err(e) = write_restore_manifest(restore_path, &restore_doc).await {
        tracing::error!(error = %e, "写入更新恢复清单失败，立即恢复已停止工作负载并中止更新");
        let _ = restore_items(&state, &stopped_containers, &stopped_vms, trace).await;
        return Err(internal(trace));
    }

    let target_uki = manifest.uki_for_slot(target_slot).clone();
    let target_uki_path = if target_slot == "A" {
        uki_a_path.clone()
    } else {
        uki_b_path.clone()
    };
    let target_partlabel = format!("LINAS_ROOT_{target_slot}");
    let stage_result: ApiResult<()> = async {
        // 流式写入 + 源 SHA-256 + 块设备读回 SHA-256 均在 linasd-priv 内按 4 MiB 缓冲执行，
        // 通过 operation_id 与本地 cancel_flag 联动实现毫秒级取消，服务端失败/取消自动清零首 8 MiB。
        let write_op_id = format!("update-slot-{}", job_id.replace('-', ""));
        let cancel_watcher = {
            let st = state.clone();
            let flag = cancel_flag.clone();
            let op = write_op_id.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(300));
                loop {
                    tick.tick().await;
                    if flag.load(Ordering::SeqCst) {
                        crate::nas_common::priv_cancel_operation(&st, &op).await;
                        break;
                    }
                }
            })
        };
        let write_res = priv_write_slot_image(&state, &write_op_id, &root_path, &target_partlabel, &actual_sha, root_size, trace).await;
        cancel_watcher.abort();
        if cancel_flag.load(Ordering::SeqCst) {
            if let Err(e) = wipe_inactive_slot(&state, &target_partlabel, trace).await {
                tracing::error!(error = %e.detail, "清理已取消的非活动槽位失败");
            }
            audit_action(&state, &headers, &ctx, "updates.apply.cancelled", "update", Some(&job_id), json!({"target_slot": target_slot})).await;
            return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-CANCELLED", "更新已取消", "已停止写入并清理非活动槽位，当前系统槽保持不变"));
        }
        let write_res = write_res?;
        if write_res["ok"].as_bool() != Some(true) {
            let readback_sha = write_res["readback_sha256"].as_str().unwrap_or("").to_string();
            let _ = wipe_inactive_slot(&state, &target_partlabel, trace).await;
            if write_res["cancelled"].as_bool() == Some(true) {
                return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-UPDATE-CANCELLED", "更新已取消", "槽位写入被服务端取消并已清理非活动槽位"));
            }
            audit_action(&state, &headers, &ctx, "updates.apply.verify_failed", "update", Some(&job_id), json!({"target_slot": target_slot, "expected_sha256": actual_sha, "readback_sha256": readback_sha, "error": write_res["error"].as_str().unwrap_or("")})).await;
            return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-READBACK", "目标槽写入或读回校验失败", "写入内容与镜像 SHA-256 不一致，已清理非活动槽并保持当前系统槽运行"));
        }
        let _ = priv_exec(&state, "sync", &[], None, trace).await;
        // Give each slot a unique filesystem UUID and slot label. Root is mounted by
        // Root is mounted by PARTLABEL from the UKI, but duplicate ext4 UUIDs would confuse udev/by-uuid.
        let tune = priv_exec(&state, "tune2fs", &["-U".into(), "random".into(), "-L".into(), format!("LINAS_ROOT_{target_slot}"), target_dev.clone()], None, trace).await?;
        if !tune.ok { let _ = wipe_inactive_slot(&state, &target_partlabel, trace).await; return Err(bad_cmd_error(trace, "初始化目标槽位文件系统标识", &tune)); }
        let fsck = priv_exec(&state, "e2fsck", &["-f".into(), "-n".into(), target_dev.clone()], None, trace).await?;
        if !fsck.ok { let _ = wipe_inactive_slot(&state, &target_partlabel, trace).await; return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-UPDATE-FSCK", "目标槽位文件系统检查失败", fsck.stderr.chars().take(200).collect::<String>())); }
        { *lock_m(&phase) = "switching".into(); }
        let roots = mount_esps(&state, trace).await?;
        let esp_result: ApiResult<()> = async {
            for root in &roots.paths {
                install_slot_uki_on(&state, root, target_slot, &target_uki_path, &target_uki.sha256, trace).await?;
            }
            for root in &roots.paths {
                write_loader_conf_on(&state, root, "linas-*.efi", trace).await?;
            }
            Ok(())
        }.await;
        unmount_esps(&state, &roots, trace).await;
        esp_result?;
        let now = iso_now();
        let pending = json!({"id": job_id, "version": version, "from_version": current_version(), "from_slot": active_slot, "target_slot": target_slot, "backup_dir": backup_dir, "created_at": now, "attempts": 0, "boot_tries": 3, "config_snapshot_id": config_snapshot_id, "config_snapshot_skipped": body.skip_config_snapshot, "db_snapshot_id": db_snapshot_id, "db_snapshot": db_snapshot_path, "manifest_version": manifest.version, "manifest_format": manifest.format});
        sqlx::query("INSERT INTO update_history (id, version, from_version, target_slot, status, payload_sha256, message, created_at, updated_at) VALUES (?, ?, ?, ?, 'installed', ?, ?, ?, ?)")
            .bind(&job_id).bind(&version).bind(current_version()).bind(target_slot).bind(&actual_sha).bind("等待重启进入新槽位；启动计数 3 次，健康通过后自动确认").bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
        if let Some(sid) = &config_snapshot_id {
            let pointer = json!({"snapshot_id": sid, "version": version, "target_slot": target_slot, "created_at": iso_now()});
            let _ = tokio::fs::write(UPDATE_LAST_SNAPSHOT_PATH, serde_json::to_string_pretty(&pointer).unwrap_or_default()).await;
        }
        let db_pointer = json!({"snapshot_id": db_snapshot_id, "snapshot_path": db_snapshot_path, "version": version, "target_slot": target_slot, "created_at": iso_now()});
        let _ = tokio::fs::write(UPDATE_LAST_DB_SNAPSHOT_PATH, serde_json::to_string_pretty(&db_pointer).unwrap_or_default()).await;
        let tmp_pending = format!("{UPDATE_PENDING_PATH}.tmp");
        tokio::fs::write(&tmp_pending, serde_json::to_string_pretty(&pending).unwrap_or_default()).await.map_err(|_| internal(trace))?;
        tokio::fs::rename(&tmp_pending, UPDATE_PENDING_PATH).await.map_err(|_| internal(trace))?;
        Ok(())
    }.await;

    if let Err(e) = stage_result {
        // 启动项可能已经写入通配默认项；失败时恢复当前槽默认项并清理候选 UKI。
        if let Err(le) = write_loader_default(&state, active_slot, trace).await {
            tracing::error!(error = %le.detail, "回滚 loader 默认启动项失败");
        }
        remove_slot_boot_files(&state, target_slot, trace).await;
        let restore_note = match restore_runtime_once(&state).await {
            Ok(()) => String::new(),
            Err(re) => format!("；运行时恢复异常：{re}"),
        };
        if let Err(ue) = sqlx::query(
            "UPDATE update_history SET status = 'failed', message = ?, updated_at = ? WHERE id = ?",
        )
        .bind(format!("{}：{}{}", e.title, e.detail, restore_note))
        .bind(iso_now())
        .bind(&job_id)
        .execute(&state.pool)
        .await
        {
            tracing::error!(error = %ue, "更新失败历史落库失败");
        }
        cleanup_db_snapshots(2).await;
        return Err(e);
    }
    audit_action(&state, &headers, &ctx, "updates.apply", "update", Some(&job_id), json!({"version": version, "target_slot": target_slot, "stopped_containers": stopped_containers.len(), "stopped_vms": stopped_vms.len(), "config_snapshot_id": config_snapshot_id, "config_snapshot_skipped": body.skip_config_snapshot, "db_snapshot_id": db_snapshot_id, "dual_esp": true, "root_raw_sha256": actual_sha})).await;
    let _ = state.event_tx.send(json!({"type": "update", "ts": iso_now(), "state": "installed", "slot": target_slot, "version": version}));
    let mut reboot_requested = false;
    if body.reboot {
        match priv_exec(
            &state,
            "systemctl",
            &["reboot".into(), "--no-block".into()],
            None,
            trace,
        )
        .await
        {
            Ok(out) if out.ok => reboot_requested = true,
            Ok(out) => {
                tracing::error!(stderr = %out.stderr, "请求重启失败，更新已写槽但需手动重启")
            }
            Err(error) => {
                tracing::error!(error = ?error, "请求重启调用失败，更新已写槽但需手动重启")
            }
        }
    }
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": job_id, "version": version, "target_slot": target_slot, "restart_required": true, "reboot_requested": reboot_requested, "signed": true, "stopped_containers": stopped_containers, "stopped_vms": stopped_vms, "readback_verified": true, "dual_esp": true, "db_snapshot_id": db_snapshot_id}),
        ),
    ))
}

pub async fn confirm(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let Some(raw) = std::fs::read_to_string(UPDATE_PENDING_PATH).ok() else {
        return Err(ApiError::conflict(trace, "没有待确认的更新"));
    };
    let pending: Value = serde_json::from_str(&raw).unwrap_or(json!({}));
    let (slot, _) = slot_from_cmdline();
    if pending["target_slot"].as_str() != Some(slot) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-WRONG-SLOT",
            "尚未进入新系统槽位",
            format!("当前槽位 {slot} 与目标槽位不一致"),
        ));
    }
    let failures = health_check_failures(&state, trace).await;
    if !failures.is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-UNHEALTHY",
            "新槽位健康检查未通过",
            failures.join("；"),
        ));
    }
    finalize_success(&state, &pending, slot, trace)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.confirm",
        "update",
        pending["id"].as_str(),
        json!({"slot": slot, "version": pending["version"], "auto": false}),
    )
    .await;
    Ok(Json(
        json!({"confirmed": true, "active_slot": slot, "boot_blessed": true, "dual_esp": true}),
    ))
}

async fn db_snapshot_for_rollback(pending: &Value) -> Option<String> {
    if let Some(path) = pending["db_snapshot"].as_str() {
        if valid_snapshot_path(path) && Path::new(path).is_file() {
            return Some(path.to_string());
        }
    }
    let raw = tokio::fs::read_to_string(UPDATE_LAST_DB_SNAPSHOT_PATH)
        .await
        .ok()?;
    let doc: Value = serde_json::from_str(&raw).ok()?;
    let path = doc["snapshot_path"].as_str()?.to_string();
    if valid_snapshot_path(&path) && Path::new(&path).is_file() {
        Some(path)
    } else {
        None
    }
}

pub async fn rollback(
    State(state): State<AppState>,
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
            "仅所有者可执行回滚",
        ));
    }
    let pending: Value = std::fs::read_to_string(UPDATE_PENDING_PATH)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| json!({}));
    let from_slot = pending["from_slot"]
        .as_str()
        .map(str::to_string)
        .or_else(|| {
            std::fs::read_to_string("/system-data/update-rollback/loader.conf")
                .ok()
                .and_then(|conf| {
                    conf.lines().find_map(|line| {
                        line.trim()
                            .strip_prefix("default linas-")
                            .and_then(|rest| rest.strip_suffix(".efi"))
                            .and_then(|s| match s {
                                "a" => Some("A".into()),
                                "b" => Some("B".into()),
                                _ => None,
                            })
                    })
                })
        })
        .ok_or_else(|| ApiError::conflict(trace, "没有可用的启动回滚备份"))?;
    let from_slot = normalize_slot(&from_slot).to_string();
    let target_slot = pending["target_slot"]
        .as_str()
        .map(|s| normalize_slot(s).to_string())
        .or_else(|| {
            let (slot, _) = slot_from_cmdline();
            Some(if slot == "A" { "B".into() } else { "A".into() })
        })
        .unwrap_or_else(|| "A".into());
    if normalize_slot(&from_slot) == normalize_slot(&target_slot) {
        return Err(ApiError::conflict(
            trace,
            "回滚目标与目标槽位相同，拒绝切换",
        ));
    }
    let db_snapshot = db_snapshot_for_rollback(&pending).await;
    // Arm database restore before switching boot metadata; a failure aborts without touching boot entries.
    let mut db_snapshot_armed = false;
    if let Some(snapshot) = db_snapshot.as_deref() {
        arm_db_restore_marker(snapshot).await.map_err(|e| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-UPDATE-DB-RESTORE",
                "无法准备数据库回滚恢复",
                e,
            )
        })?;
        db_snapshot_armed = true;
    }
    let roots = mount_esps(&state, trace).await?;
    let boot_result: ApiResult<()> = async {
        for root in &roots.paths {
            if existing_slot_uki_files_on(root, &from_slot).is_empty() {
                return Err(ApiError::new(
                    trace,
                    StatusCode::CONFLICT,
                    "LINAS-UPDATE-NO-PREVIOUS",
                    "当前无可回滚版本",
                    format!("槽位 {from_slot} 在 {root} 缺少可启动的 UKI 文件"),
                ));
            }
        }
        for root in &roots.paths {
            remove_slot_boot_files_on(&state, root, &target_slot, trace).await?;
            write_loader_conf_on(
                &state,
                root,
                &format!("linas-{}.efi", from_slot.to_ascii_lowercase()),
                trace,
            )
            .await?;
        }
        Ok(())
    }
    .await;
    unmount_esps(&state, &roots, trace).await;
    if let Err(e) = boot_result {
        if db_snapshot_armed {
            let _ = std::fs::remove_file(DB_RESTORE_MARKER_PATH);
        }
        return Err(e);
    }
    // 仅当没有完整数据库快照（旧版本升级遗留）时，才退回逻辑配置快照。
    let snapshot_id: Option<String> = if db_snapshot.is_some() {
        None
    } else if let Some(sid) = pending["config_snapshot_id"].as_str() {
        Some(sid.to_string())
    } else if !pending.as_object().is_some_and(|o| !o.is_empty()) {
        std::fs::read_to_string(UPDATE_LAST_SNAPSHOT_PATH)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v["snapshot_id"].as_str().map(str::to_string))
    } else {
        None
    };
    let mut config_snapshot_restored: Option<Value> = None;
    if let Some(snapshot_id) = snapshot_id.as_deref() {
        match crate::config_backup::restore_update_snapshot(&state, snapshot_id).await {
            Ok(v) => {
                config_snapshot_restored = Some(v);
            }
            Err(error) => {
                if db_snapshot_armed {
                    let _ = std::fs::remove_file(DB_RESTORE_MARKER_PATH);
                }
                return Err(ApiError::new(
                    trace,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-UPDATE-SNAPSHOT-RESTORE",
                    "更新前配置快照恢复失败",
                    format!(
                        "已中止回滚，启动项已在切换前中止：{}",
                        error.chars().take(180).collect::<String>()
                    ),
                ));
            }
        }
    }
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let _ = std::fs::remove_file(UPDATE_LAST_SNAPSHOT_PATH);
    let _ = std::fs::remove_file(UPDATE_LAST_DB_SNAPSHOT_PATH);
    let now = iso_now();
    let message = if db_snapshot_armed {
        "已手动回滚：恢复更新前数据库快照与上一版双 ESP 启动文件"
    } else if config_snapshot_restored.is_some() {
        "已手动回滚：恢复配置快照与上一版双 ESP 启动文件"
    } else {
        "已手动回滚并恢复上一版双 ESP 启动文件（无更新前快照）"
    };
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = ?, updated_at = ? WHERE status IN ('installed', 'health_check', 'success')").bind(message).bind(&now).execute(&state.pool).await;
    audit_action(&state, &headers, &ctx, "updates.rollback", "update", pending["id"].as_str(), json!({"backup": "/system-data/update-rollback/loader.conf", "to_slot": from_slot, "target_slot": target_slot, "config_snapshot_id": snapshot_id, "config_snapshot_restored": config_snapshot_restored.is_some(), "db_snapshot_armed": db_snapshot_armed, "db_snapshot": db_snapshot})).await;
    let mut finalize_scheduled = false;
    if db_snapshot_armed {
        finalize_scheduled = schedule_rollback_finalize(&state, trace).await.is_ok();
        if !finalize_scheduled {
            tracing::error!(
                "rollback finalize scheduling failed; falling back to immediate reboot; boot-time restore unit will handle snapshot"
            );
            let _ = priv_exec(
                &state,
                "systemctl",
                &["reboot".into(), "--no-block".into()],
                None,
                trace,
            )
            .await;
        }
    } else {
        let _ = priv_exec(
            &state,
            "systemctl",
            &["reboot".into(), "--no-block".into()],
            None,
            trace,
        )
        .await;
    }
    Ok(Json(
        json!({"rolled_back": true, "reboot_requested": true, "to_slot": from_slot, "config_snapshot_id": snapshot_id, "config_snapshot_restored": config_snapshot_restored.is_some(), "db_snapshot_restored": db_snapshot_armed && finalize_scheduled, "db_snapshot_armed": db_snapshot_armed, "finalize_scheduled": finalize_scheduled}),
    ))
}

async fn rollback_from_background(state: &AppState) -> Result<(), ()> {
    let pending: Value = std::fs::read_to_string(UPDATE_PENDING_PATH)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| json!({}));
    let from_slot = normalize_slot(pending["from_slot"].as_str().ok_or(())?).to_string();
    let target_slot = pending["target_slot"]
        .as_str()
        .map(|s| normalize_slot(s).to_string())
        .unwrap_or_else(|| {
            if from_slot == "A" {
                "B".into()
            } else {
                "A".into()
            }
        });
    let db_snapshot = db_snapshot_for_rollback(&pending).await;
    if let Some(snapshot) = db_snapshot.as_deref() {
        if let Err(e) = arm_db_restore_marker(snapshot).await {
            tracing::error!(%e, "arm database restore marker failed during auto rollback");
            return Err(());
        }
    }
    let roots = match mount_esps(state, "update-tick").await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(code = %e.code, "mount ESPs failed during auto rollback");
            return Err(());
        }
    };
    let mut ok = true;
    for root in &roots.paths {
        if existing_slot_uki_files_on(root, &from_slot).is_empty() {
            tracing::error!(from_slot, root, "回滚失败：旧槽缺少 UKI 文件");
            ok = false;
        }
        if let Err(e) = remove_slot_boot_files_on(state, root, &target_slot, "update-tick").await {
            tracing::error!(code = %e.code, "清理失败槽 UKI 失败");
            ok = false;
        }
        if let Err(e) = write_loader_conf_on(
            state,
            root,
            &format!("linas-{}.efi", from_slot.to_ascii_lowercase()),
            "update-tick",
        )
        .await
        {
            tracing::error!(code = %e.code, "恢复旧槽默认启动项失败");
            ok = false;
        }
    }
    unmount_esps(state, &roots, "update-tick").await;
    if !ok {
        return Err(());
    }
    let _ = std::fs::remove_file(UPDATE_PENDING_PATH);
    let now = iso_now();
    let _ = sqlx::query("UPDATE update_history SET status = 'rolled_back', message = '新槽健康检查失败，已自动回滚到旧槽并恢复数据库快照', updated_at = ? WHERE status IN ('installed', 'health_check')").bind(&now).execute(&state.pool).await;
    background_update_audit(state, "system.update.auto_rollback", pending["id"].as_str(), json!({
        "from_slot": from_slot, "target_slot": target_slot, "reason": "health_check_failed",
        "health_failures": pending["health_failures"], "last_error": pending["health_last_error"], "version": pending["version"], "db_snapshot": db_snapshot
    })).await;
    crate::ops_ext::notify_event(
        state,
        "warning",
        "系统更新健康检查失败已自动回滚",
        &format!("新槽位健康检查连续失败，已切回槽 {} 并重启", from_slot),
    )
    .await;
    if db_snapshot.is_some() {
        if schedule_rollback_finalize(state, "update-tick")
            .await
            .is_err()
        {
            tracing::error!(
                "auto rollback finalize scheduling failed; falling back to immediate reboot"
            );
            let _ = priv_exec(
                state,
                "systemctl",
                &["reboot".into(), "--no-block".into()],
                None,
                "update-tick",
            )
            .await;
        }
    } else {
        let _ = priv_exec(
            state,
            "systemctl",
            &["reboot".into(), "--no-block".into()],
            None,
            "update-tick",
        )
        .await;
    }
    Ok(())
}

pub async fn tick(state: &AppState) {
    auto_update_tick(state).await;
    if let Err(e) = restore_runtime_once(state).await {
        tracing::warn!(error = %e, "更新前运行负载尚未完全恢复，将在下轮继续重试");
    }
    let Ok(raw) = std::fs::read_to_string(UPDATE_PENDING_PATH) else {
        return;
    };
    let Ok(mut pending) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let (slot, _) = slot_from_cmdline();
    let target = pending["target_slot"].as_str().unwrap_or("");
    let created = pending["created_at"].as_str().unwrap_or("").to_string();
    let created_at = chrono::DateTime::parse_from_rfc3339(&created)
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc));
    if slot == target && current_version() == pending["version"].as_str().unwrap_or("") {
        if pending["status"].as_str().is_none() {
            pending["status"] = json!("health_check");
            pending["health_started_at"] = json!(iso_now());
            let _ = tokio::fs::write(UPDATE_PENDING_PATH, pending.to_string()).await;
        }
        let health_started = pending["health_started_at"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| created.clone());
        let health_at = chrono::DateTime::parse_from_rfc3339(&health_started)
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc))
            .or(created_at);
        let now_utc = chrono::Utc::now();
        let expired =
            health_at.is_some_and(|t| now_utc.signed_duration_since(t).num_seconds() > 300);
        let grace_passed =
            health_at.is_some_and(|t| now_utc.signed_duration_since(t).num_seconds() >= 15);
        let last_check = pending["health_last_check_at"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc));
        let check_due = grace_passed
            && last_check.is_none_or(|t| now_utc.signed_duration_since(t).num_seconds() >= 10);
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
                if ok_checks >= 2 {
                    if finalize_success(state, &pending, slot, "update-tick")
                        .await
                        .is_ok()
                    {
                        return;
                    }
                }
            } else {
                pending["health_ok_checks"] = json!(0);
                let count = pending["health_failures"].as_i64().unwrap_or(0) + 1;
                pending["health_failures"] = json!(count);
                pending["health_last_error"] = json!(failures.join("；"));
                tracing::warn!(attempt = count, failures = %failures.join("；"), "新槽位健康检查失败");
                if count >= 3 {
                    let _ = rollback_from_background(state).await;
                    return;
                }
            }
            let _ = tokio::fs::write(UPDATE_PENDING_PATH, pending.to_string()).await;
        }
    } else if slot != target {
        // Check both ESPs: firmware may have fallen back through ESP_B.
        let mut attempted = false;
        if let Ok(roots) = mount_esps(state, "update-tick").await {
            for root in &roots.paths {
                if existing_slot_uki_files_on(root, target)
                    .iter()
                    .any(|p| !p.ends_with("+3.efi"))
                {
                    attempted = true;
                }
            }
            unmount_esps(state, &roots, "update-tick").await;
        }
        if attempted {
            finalize_boot_fallback(state, &pending, slot, target, "update-tick").await;
        }
    }
}

fn default_auto_config() -> Value {
    json!({"enabled": false, "manifest_url": "", "interval_hours": 24, "channel": "stable", "auto_download": false})
}

pub async fn get_auto_update(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let config = get_setting(&state.pool, "security.auto_update")
        .await
        .unwrap_or_else(default_auto_config);
    let last_state = get_setting(&state.pool, "security.auto_update_state")
        .await
        .unwrap_or(json!({}));
    Ok(Json(
        json!({"config": config, "last_check": last_state, "current_version": current_version(), "signature_required": true}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoUpdateReq {
    pub enabled: bool,
    #[serde(default)]
    pub manifest_url: String,
    #[serde(default = "auto_interval")]
    pub interval_hours: i64,
    #[serde(default = "auto_channel")]
    pub channel: String,
    #[serde(default)]
    pub auto_download: bool,
}
fn auto_interval() -> i64 {
    24
}
fn auto_channel() -> String {
    "stable".into()
}

pub async fn put_auto_update(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<AutoUpdateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !(1..=168).contains(&body.interval_hours) {
        return Err(ApiError::field(
            trace,
            "interval_hours",
            "检查间隔允许 1–168 小时",
        ));
    }
    if !matches!(body.channel.as_str(), "stable" | "beta") {
        return Err(ApiError::field(
            trace,
            "channel",
            "channel 允许 stable、beta",
        ));
    }
    let url = body.manifest_url.trim();
    if !url.is_empty() && !update_bundle::validate_https_url(url) {
        return Err(ApiError::field(
            trace,
            "manifest_url",
            "更新清单地址必须是 https:// URL，且不能包含查询参数或片段",
        ));
    }
    if body.enabled && url.is_empty() {
        return Err(ApiError::field(
            trace,
            "manifest_url",
            "启用自动更新检查必须配置 https:// 清单地址",
        ));
    }
    let value = json!({"enabled": body.enabled, "manifest_url": url, "interval_hours": body.interval_hours, "channel": body.channel, "auto_download": body.auto_download});
    put_setting(&state.pool, "security.auto_update", &value, &ctx.user.id)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.auto.update",
        "update",
        Some("auto"),
        value.clone(),
    )
    .await;
    Ok(Json(json!({"saved": true, "config": value})))
}

async fn check_and_store(state: &AppState, config: &Value, trace: &str) -> ApiResult<Value> {
    let url = config["manifest_url"].as_str().unwrap_or("").trim();
    if url.is_empty() {
        return Err(ApiError::field(
            trace,
            "manifest_url",
            "尚未配置更新清单地址",
        ));
    }
    let (_text, _sig, manifest) = fetch_signed_manifest(state, url, trace).await?;
    let configured_channel = config["channel"].as_str().unwrap_or("stable");
    if configured_channel == "stable" && manifest.channel != "stable" {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-CHANNEL",
            "更新通道不匹配",
            format!(
                "清单版本 {} 属于 {} 通道，当前配置为 stable；请改用稳定版清单位址或切换为 beta 通道",
                manifest.version, manifest.channel
            ),
        ));
    }
    let latest = manifest.version.clone();
    let current = current_version();
    let result = json!({
        "checked_at": iso_now(), "latest_version": latest, "update_available": update_bundle::version_newer(&latest, &current),
        "notes": manifest.notes, "published_at": manifest.published_at, "channel": manifest.channel,
        "manifest_url": url, "size_bytes": manifest.total_download_bytes(), "signature_verified": true
    });
    put_setting(&state.pool, "security.auto_update_state", &result, "system")
        .await
        .map_err(|_| internal(trace))?;
    Ok(result)
}

pub async fn check_update(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let mut config = get_setting(&state.pool, "security.auto_update")
        .await
        .unwrap_or_else(default_auto_config);
    if config["manifest_url"].as_str().unwrap_or("").is_empty() {
        return Err(ApiError::field(
            trace,
            "manifest_url",
            "尚未配置更新清单地址",
        ));
    }
    let result = check_and_store(&state, &config, trace).await?;
    config["last_checked_at"] = result["checked_at"].clone();
    let _ = put_setting(&state.pool, "security.auto_update", &config, &ctx.user.id).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.auto.check",
        "update",
        Some("auto"),
        result.clone(),
    )
    .await;
    Ok(Json(result))
}

async fn auto_update_tick(state: &AppState) {
    let config = get_setting(&state.pool, "security.auto_update")
        .await
        .unwrap_or_else(default_auto_config);
    if !config["enabled"].as_bool().unwrap_or(false) {
        return;
    }
    let interval = config["interval_hours"].as_i64().unwrap_or(24).max(1);
    let last = config["last_checked_at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&chrono::Utc));
    if last.is_some_and(|t| {
        chrono::Utc::now().signed_duration_since(t).num_seconds() < interval * 3600
    }) {
        return;
    }
    let mut updated = config.clone();
    match check_and_store(state, &config, "update-tick").await {
        Ok(result) => {
            updated["last_checked_at"] = result["checked_at"].clone();
            let _ = put_setting(&state.pool, "security.auto_update", &updated, "system").await;
            if result["update_available"].as_bool() == Some(true) {
                let latest = result["latest_version"].as_str().unwrap_or("").to_string();
                crate::incidents::record_security_event(
                    state,
                    "system.update.available",
                    "info",
                    &format!("发现新系统版本 {latest}"),
                    "update",
                    result.clone(),
                )
                .await;
                // 预下载只把签名更新包拉取并校验到数据分区，不写系统槽、不重启；安装仍由管理员确认。
                if config["auto_download"].as_bool().unwrap_or(false)
                    && !Path::new(UPDATE_PENDING_PATH).exists()
                    && lock_m(&ACTIVE_DOWNLOAD).is_none()
                    && lock_m(&ACTIVE_INSTALL).is_none()
                {
                    let dl_state = state.clone();
                    tokio::spawn(async move {
                        match begin_download(&dl_state, "system", Some(&latest), "update-tick")
                            .await
                        {
                            Ok(_) => tracing::info!(version = %latest, "自动预下载更新包已启动"),
                            Err(e) => tracing::warn!(code = %e.code, "自动预下载更新包未能启动"),
                        }
                    });
                }
            }
        }
        Err(e) => tracing::warn!(code = %e.code, "automatic update check failed"),
    }
}

struct DownloadJob {
    id: String,
    version: String,
    manifest_url: String,
    bundle_dir: String,
    phase: Arc<Mutex<String>>,
    file: Arc<Mutex<String>>,
    downloaded: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    started_at: String,
}
static ACTIVE_DOWNLOAD: LazyLock<Mutex<Option<Arc<DownloadJob>>>> =
    LazyLock::new(|| Mutex::new(None));
struct DownloadGuard {
    id: String,
}
impl Drop for DownloadGuard {
    fn drop(&mut self) {
        let mut g = lock_m(&ACTIVE_DOWNLOAD);
        if g.as_ref().is_some_and(|j| j.id == self.id) {
            *g = None;
        }
    }
}

fn download_snapshot(job: &DownloadJob) -> Value {
    let downloaded = job.downloaded.load(Ordering::SeqCst);
    let total = job.total.load(Ordering::SeqCst);
    let percent = if total > 0 {
        Some(((downloaded.min(total) as f64) * 100.0 / total as f64).round() as u64)
    } else {
        None
    };
    json!({
        "id": job.id, "version": job.version, "manifest_url": job.manifest_url, "bundle_dir": job.bundle_dir,
        "phase": lock_m(&job.phase).clone(), "file": lock_m(&job.file).clone(),
        "downloaded_bytes": downloaded, "total_bytes": total, "percent": percent,
        "started_at": job.started_at, "updated_at": iso_now()
    })
}

async fn persist_download_state(job: &DownloadJob, state: &str, error: Option<&str>) {
    let mut doc = download_snapshot(job);
    doc["state"] = json!(state);
    doc["active"] = json!(matches!(state, "downloading" | "verifying" | "extracting"));
    doc["error"] = json!(error);
    doc["finished_at"] = if matches!(state, "ready" | "failed" | "cancelled") {
        json!(iso_now())
    } else {
        Value::Null
    };
    write_json_file_quiet(DOWNLOAD_STATE_PATH, &doc).await;
}

pub async fn download_status(
    State(_state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "monitor.read")?;
    let active = lock_m(&ACTIVE_DOWNLOAD).clone();
    if let Some(job) = active {
        let mut doc = download_snapshot(&job);
        let phase = lock_m(&job.phase).clone();
        doc["state"] = json!(phase);
        doc["active"] = json!(true);
        doc["error"] = Value::Null;
        return Ok(Json(doc));
    }
    let mut doc = download_state_summary();
    if doc["state"].is_null() {
        doc = json!({"state": "idle", "active": false});
    }
    if doc["active"].as_bool() == Some(true)
        && matches!(
            doc["state"].as_str(),
            Some("downloading" | "verifying" | "extracting")
        )
    {
        doc["state"] = json!("failed");
        doc["active"] = json!(false);
        doc["error"] = json!("下载服务已重启，下载任务中断；已下载分片会保留，重新点击下载可续传");
    }
    Ok(Json(doc))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadReq {
    #[serde(default)]
    pub version: Option<String>,
}

async fn begin_download(
    state: &AppState,
    actor: &str,
    version: Option<&str>,
    t: &str,
) -> ApiResult<Json<Value>> {
    if Path::new(UPDATE_PENDING_PATH).exists() {
        return Err(ApiError::conflict(
            t,
            "已有待确认的更新任务，请先重启进入新槽或回滚",
        ));
    }
    if lock_m(&ACTIVE_INSTALL).is_some() {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-E09",
            "已有安装任务正在执行",
            "请等待安装完成或取消",
        ));
    }
    if lock_m(&ACTIVE_DOWNLOAD).is_some() {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-DOWNLOAD-ACTIVE",
            "已有更新包正在下载",
            "请等待当前下载完成或取消",
        ));
    }
    let config = get_setting(&state.pool, "security.auto_update")
        .await
        .unwrap_or_else(default_auto_config);
    let manifest_url = config["manifest_url"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    if manifest_url.is_empty() {
        return Err(ApiError::field(t, "manifest_url", "尚未配置更新清单地址"));
    }
    let (manifest_text, sig_text, manifest) =
        fetch_signed_manifest(&state, &manifest_url, t).await?;
    let configured_channel = config["channel"].as_str().unwrap_or("stable");
    if configured_channel == "stable" && manifest.channel != "stable" {
        return Err(ApiError::new(
            t,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-UPDATE-CHANNEL",
            "更新通道不匹配",
            format!(
                "清单版本 {} 属于 {} 通道，当前配置为 stable；请改用稳定版清单位址或切换为 beta 通道",
                manifest.version, manifest.channel
            ),
        ));
    }
    if let Some(want) = version.filter(|v| !v.is_empty()) {
        if want != manifest.version {
            return Err(ApiError::field(
                t,
                "version",
                "请求的版本与更新清单不一致，请重新检查更新",
            ));
        }
    }
    let current = current_version();
    if !update_bundle::version_newer(&manifest.version, &current) {
        return Err(ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-LATEST",
            "当前已是最新版本",
            format!("当前版本 {current}，更新清单版本 {}", manifest.version),
        ));
    }
    let total = manifest.total_download_bytes();
    let raw_size = manifest.root_raw.size.unwrap_or(0);
    let need: u64 = if manifest.root_compression.is_some() {
        manifest
            .root_image
            .size
            .unwrap_or(0)
            .saturating_add(raw_size)
            .saturating_add(manifest.uki_a.size.unwrap_or(0))
            .saturating_add(manifest.uki_b.size.unwrap_or(0))
            .saturating_add(128 * 1024 * 1024)
    } else {
        raw_size
            .saturating_add(manifest.uki_a.size.unwrap_or(0))
            .saturating_add(manifest.uki_b.size.unwrap_or(0))
            .saturating_add(64 * 1024 * 1024)
    };
    tokio::fs::create_dir_all(UPDATE_ROOT_DIR)
        .await
        .map_err(|_| internal(t))?;
    let free = crate::p5::free_bytes(UPDATE_ROOT_DIR).unwrap_or(0);
    if free < need {
        return Err(ApiError::new(
            t,
            StatusCode::INSUFFICIENT_STORAGE,
            "LINAS-UPDATE-DISK",
            "数据分区空间不足",
            format!(
                "下载并解压更新包需要约 {} MiB，当前仅剩 {} MiB",
                need / 1024 / 1024,
                free / 1024 / 1024
            ),
        ));
    }
    let bundle_dir = format!("{UPDATE_ROOT_DIR}/{}", manifest.version);
    tokio::fs::create_dir_all(&bundle_dir)
        .await
        .map_err(|_| internal(t))?;
    let _ = tokio::fs::write(
        format!("{bundle_dir}/{UPDATE_MANAGED_MARKER}"),
        b"managed by linasd\n",
    )
    .await;
    let job = Arc::new(DownloadJob {
        id: new_id(),
        version: manifest.version.clone(),
        manifest_url: manifest_url.clone(),
        bundle_dir: bundle_dir.clone(),
        phase: Arc::new(Mutex::new("downloading".to_string())),
        file: Arc::new(Mutex::new(String::new())),
        downloaded: Arc::new(AtomicU64::new(0)),
        total: Arc::new(AtomicU64::new(total)),
        cancel: Arc::new(AtomicBool::new(false)),
        started_at: iso_now(),
    });
    {
        *lock_m(&ACTIVE_DOWNLOAD) = Some(job.clone());
    }
    persist_download_state(&job, "downloading", None).await;
    background_update_audit(state, "updates.download.start", Some(&job.id), json!({"version": manifest.version, "url": manifest_url, "size_bytes": total, "actor_id": actor, "automatic": actor == "system"})).await;
    // 真正启动后台下载任务；此前把下载函数拆成 begin_download 时遗留了未 spawn 的问题，
    // 会导致任务永远停在 downloading 且没有进度。
    let spawn_state = state.clone();
    let spawn_job = job.clone();
    let spawn_actor = actor.to_string();
    let spawn_version = manifest.version.clone();
    let spawn_manifest_text = manifest_text;
    let spawn_sig_text = sig_text;
    let spawn_manifest = manifest;
    tokio::spawn(async move {
        let _guard = DownloadGuard {
            id: spawn_job.id.clone(),
        };
        let trace = new_id();
        let outcome = run_download_job(
            &spawn_state,
            &spawn_job,
            &spawn_manifest_text,
            &spawn_sig_text,
            &spawn_manifest,
            &trace,
        )
        .await;
        match outcome {
            Ok(()) => {
                *lock_m(&spawn_job.phase) = "ready".into();
                persist_download_state(&spawn_job, "ready", None).await;
                let now = iso_now();
                background_update_audit(&spawn_state, "updates.download.ready", Some(&spawn_job.id), json!({"version": spawn_job.version, "bundle_dir": spawn_job.bundle_dir, "actor_id": spawn_actor, "automatic": spawn_actor == "system"})).await;
                let _ = spawn_state.event_tx.send(json!({"type": "update", "ts": now, "state": "downloaded", "version": spawn_job.version}));
            }
            Err(JobError::Cancelled) => {
                cleanup_download_parts(&spawn_job.bundle_dir).await;
                *lock_m(&spawn_job.phase) = "cancelled".into();
                persist_download_state(&spawn_job, "cancelled", None).await;
            }
            Err(JobError::Failed(error)) => {
                *lock_m(&spawn_job.phase) = "failed".into();
                persist_download_state(&spawn_job, "failed", Some(&error)).await;
                background_update_audit(&spawn_state, "updates.download.failed", Some(&spawn_job.id), json!({"version": spawn_job.version, "error": error, "actor_id": spawn_actor, "automatic": spawn_actor == "system"})).await;
            }
        }
    });
    Ok(Json(
        json!({"started": true, "id": job.id, "version": spawn_version, "bundle_dir": bundle_dir, "size_bytes": total, "estimated_free_after_bytes": free.saturating_sub(need)}),
    ))
}

pub async fn start_download(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    _headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DownloadReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Admin | crate::auth::Role::Owner
    ) {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可下载系统更新",
        ));
    }
    let out = begin_download(&state, &ctx.user.id, body.version.as_deref(), t).await?;
    Ok((StatusCode::ACCEPTED, out))
}

pub async fn cancel_download(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let t = &req.0;
    require_cap(&ctx, t, "system.manage")?;
    if !matches!(
        ctx.effective_role,
        crate::auth::Role::Admin | crate::auth::Role::Owner
    ) {
        return Err(ApiError::forbidden(
            t,
            "LINAS-AUTHZ-001",
            "仅管理员或所有者可取消下载",
        ));
    }
    let job = lock_m(&ACTIVE_DOWNLOAD).clone().ok_or_else(|| {
        ApiError::new(
            t,
            StatusCode::CONFLICT,
            "LINAS-UPDATE-NO-DOWNLOAD",
            "没有正在进行的下载任务",
            "当前没有可取消的更新下载",
        )
    })?;
    job.cancel.store(true, Ordering::SeqCst);
    audit_action(
        &state,
        &headers,
        &ctx,
        "updates.download.cancel",
        "update",
        Some(&job.id),
        json!({"version": job.version, "phase": lock_m(&job.phase).clone()}),
    )
    .await;
    Ok(Json(
        json!({"cancelling": true, "id": job.id, "version": job.version}),
    ))
}

enum JobError {
    Cancelled,
    Failed(String),
}
fn job_failed<E: std::fmt::Display>(e: E) -> JobError {
    JobError::Failed(e.to_string())
}

fn check_job_cancel(job: &Arc<DownloadJob>) -> Result<(), JobError> {
    if job.cancel.load(Ordering::SeqCst) {
        Err(JobError::Cancelled)
    } else {
        Ok(())
    }
}

async fn cleanup_download_parts(bundle_dir: &str) {
    let Ok(mut rd) = tokio::fs::read_dir(bundle_dir).await else {
        return;
    };
    while let Ok(Some(entry)) = rd.next_entry().await {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".part") || name.ends_with(".tmp") {
            let _ = tokio::fs::remove_file(entry.path()).await;
        }
    }
}

async fn run_download_job(
    state: &AppState,
    job: &Arc<DownloadJob>,
    manifest_text: &str,
    sig_text: &str,
    manifest: &UpdateManifest,
    trace: &str,
) -> Result<(), JobError> {
    let dir = &job.bundle_dir;
    tokio::fs::create_dir_all(dir).await.map_err(job_failed)?;
    tokio::fs::write(format!("{dir}/manifest.json"), manifest_text)
        .await
        .map_err(job_failed)?;
    tokio::fs::write(format!("{dir}/manifest.sig"), sig_text)
        .await
        .map_err(job_failed)?;
    let mut completed: u64 = 0;
    let total: u64 = job.total.load(Ordering::SeqCst);
    // Keep already verified compressed/UKI artifacts so resuming after a failed
    // UKI download or extraction does not redownload the multi-hundred-MiB root
    // image; download_artifact re-verifies every existing file before reuse.
    // Only stale raw-image output from a previous extraction is discarded.
    let raw_dest = format!("{dir}/{}", manifest.root_raw.file);
    let _ = tokio::fs::remove_file(&raw_dest).await;
    let _ = tokio::fs::remove_file(format!("{raw_dest}.part")).await;

    let root_dest = format!("{dir}/{}", manifest.root_image.file);
    *lock_m(&job.file) = manifest.root_image.file.clone();
    completed += download_artifact(
        state,
        job,
        &job.manifest_url,
        &manifest.root_image,
        &root_dest,
        completed,
        total,
        trace,
    )
    .await?;
    for artifact in [&manifest.uki_a, &manifest.uki_b] {
        check_job_cancel(job)?;
        *lock_m(&job.file) = artifact.file.clone();
        completed += download_artifact(
            state,
            job,
            &job.manifest_url,
            artifact,
            &format!("{dir}/{}", artifact.file),
            completed,
            total,
            trace,
        )
        .await?;
    }
    check_job_cancel(job)?;
    if let Some(compression) = manifest.root_compression.as_deref() {
        *lock_m(&job.phase) = "extracting".into();
        *lock_m(&job.file) = manifest.root_raw.file.clone();
        let raw_total = manifest.root_raw.size.unwrap_or(0);
        job.total.store(raw_total, Ordering::SeqCst);
        job.downloaded.store(0, Ordering::SeqCst);
        persist_download_state(job, "extracting", None).await;
        let raw_part = format!("{raw_dest}.part");
        extract_root_image(
            job,
            &root_dest,
            &raw_part,
            compression,
            &manifest.root_raw,
            trace,
        )
        .await?;
        tokio::fs::rename(&raw_part, &raw_dest)
            .await
            .map_err(job_failed)?;
        let _ = tokio::fs::remove_file(&root_dest).await;
    } else {
        *lock_m(&job.phase) = "verifying".into();
        if root_dest != raw_dest {
            tokio::fs::rename(&root_dest, &raw_dest)
                .await
                .map_err(job_failed)?;
        }
        verify_artifact_file(&raw_dest, &manifest.root_raw)
            .await
            .map_err(JobError::Failed)?;
    }
    check_job_cancel(job)?;
    let raw_len = tokio::fs::metadata(&raw_dest)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    job.total.store(raw_len, Ordering::SeqCst);
    job.downloaded.store(raw_len, Ordering::SeqCst);
    let _ = (state, manifest_text, sig_text, trace);
    Ok(())
}

async fn download_artifact(
    _state: &AppState,
    job: &Arc<DownloadJob>,
    manifest_url: &str,
    artifact: &Artifact,
    dest: &str,
    completed: u64,
    total: u64,
    _trace: &str,
) -> Result<u64, JobError> {
    if Path::new(dest).is_file() {
        if let Ok(meta) = tokio::fs::metadata(dest).await {
            if verify_artifact_file(dest, artifact).await.is_ok() {
                let cur = completed.saturating_add(meta.len());
                job.downloaded.store(cur.min(total), Ordering::SeqCst);
                return Ok(meta.len());
            }
        }
        let _ = tokio::fs::remove_file(dest).await;
    }
    let url =
        update_bundle::resolve_asset_url(manifest_url, &artifact.file).map_err(JobError::Failed)?;
    let part = format!("{dest}.part");
    let mut last_error = String::new();
    for attempt in 0..2 {
        check_job_cancel(job)?;
        if let Ok(meta) = tokio::fs::metadata(&part).await {
            if artifact.size.is_some_and(|s| meta.len() >= s) {
                let _ = tokio::fs::remove_file(&part).await;
            }
        }
        let resume = tokio::fs::metadata(&part)
            .await
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "20",
            "--retry",
            "2",
            "--retry-delay",
            "2",
            "--speed-time",
            "60",
            "--speed-limit",
            "1024",
            "--max-time",
            "3600",
            "--output",
        ])
        .arg(&part);
        if let Some(size) = artifact.size {
            cmd.arg("--max-filesize").arg(size.to_string());
        }
        if resume {
            cmd.arg("-C").arg("-");
        }
        cmd.arg("--").arg(&url);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| JobError::Failed(format!("启动 curl 失败：{e}")))?;
        let mut stderr_text = String::new();
        let status = loop {
            if job.cancel.load(Ordering::SeqCst) {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(JobError::Cancelled);
            }
            match child.try_wait().map_err(job_failed)? {
                Some(status) => {
                    if let Some(mut se) = child.stderr.take() {
                        use tokio::io::AsyncReadExt;
                        let _ = se.read_to_string(&mut stderr_text).await;
                    }
                    break status;
                }
                None => {
                    let size = tokio::fs::metadata(&part)
                        .await
                        .map(|m| m.len())
                        .unwrap_or(0);
                    let cur = completed.saturating_add(size);
                    job.downloaded.store(
                        if total > 0 { cur.min(total) } else { cur },
                        Ordering::SeqCst,
                    );
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        };
        if status.success() {
            match verify_artifact_file(&part, artifact).await {
                Ok(()) => {
                    let len = tokio::fs::metadata(&part)
                        .await
                        .map(|m| m.len())
                        .unwrap_or(0);
                    tokio::fs::rename(&part, dest).await.map_err(job_failed)?;
                    let cur = completed.saturating_add(len);
                    job.downloaded.store(
                        if total > 0 { cur.min(total) } else { cur },
                        Ordering::SeqCst,
                    );
                    return Ok(len);
                }
                Err(e) => {
                    last_error = e;
                    let _ = tokio::fs::remove_file(&part).await;
                }
            }
        } else {
            last_error = format!(
                "curl 退出码 {:?}：{}",
                status.code(),
                stderr_text.trim().chars().take(220).collect::<String>()
            );
            if matches!(status.code(), Some(33) | Some(416))
                || stderr_text.contains("416")
                || stderr_text.contains("range")
            {
                let _ = tokio::fs::remove_file(&part).await;
            }
        }
        if attempt == 0 {
            continue;
        }
    }
    Err(JobError::Failed(format!(
        "下载 {} 失败：{}",
        artifact.file, last_error
    )))
}

async fn extract_root_image(
    job: &Arc<DownloadJob>,
    input: &str,
    output_part: &str,
    compression: &str,
    raw: &Artifact,
    trace: &str,
) -> Result<(), JobError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cmd = tokio::process::Command::new(if compression == "zstd" {
        "zstd"
    } else {
        "gzip"
    });
    if compression == "zstd" {
        cmd.args(["--threads=0", "-dc", input]);
    } else {
        cmd.args(["-dc", "--", input]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| JobError::Failed(format!("启动解压程序失败：{e}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| JobError::Failed("无法读取解压输出".into()))?;
    let mut file = tokio::fs::File::create(output_part)
        .await
        .map_err(job_failed)?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let max_size = raw.size.unwrap_or(u64::MAX);
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        check_job_cancel(job)?;
        let n = stdout.read(&mut buf).await.map_err(job_failed)?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(n as u64);
        if written > max_size {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = tokio::fs::remove_file(output_part).await;
            return Err(JobError::Failed(
                "解压后的根镜像超过签名清单声明的大小".into(),
            ));
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await.map_err(job_failed)?;
        job.downloaded
            .store(written.min(max_size), Ordering::SeqCst);
    }
    file.sync_all().await.map_err(job_failed)?;
    drop(file);
    let mut stderr_text = String::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_string(&mut stderr_text).await;
    }
    let status = child.wait().await.map_err(job_failed)?;
    if !status.success() {
        let _ = tokio::fs::remove_file(output_part).await;
        return Err(JobError::Failed(format!(
            "解压根镜像失败：{}",
            stderr_text.trim().chars().take(220).collect::<String>()
        )));
    }
    let digest: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    if !digest.eq_ignore_ascii_case(&raw.sha256) || raw.size.is_some_and(|s| written != s) {
        let _ = tokio::fs::remove_file(output_part).await;
        return Err(JobError::Failed(format!(
            "解压后的根镜像 SHA-256 或大小与签名清单不一致（{} 字节）",
            written
        )));
    }
    let _ = trace;
    Ok(())
}
