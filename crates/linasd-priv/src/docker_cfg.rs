//! Docker `data-root` 与镜像加速器配置的语义化管理。
//! 特权端直接原子写 `/etc/docker/daemon.json`（不暴露 `/etc/docker/` 给通用 WriteFile），
//! 迁移数据失败时恢复原配置并重启原 Docker，杜绝半迁移状态。

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool},
    },
    time::Duration,
};

use serde_json::{Map, Value, json};

use crate::{PrivError, PrivService, run_one_capture, write_atomic_mode};

pub const DOCKER_CONF_REL: &str = "etc/docker/daemon.json";
pub const DOCKER_DROPIN_REL: &str = "etc/systemd/system/docker.service.d/10-linas-data-root.conf";

pub fn validate_docker_data_root(path: &str) -> Result<(), PrivError> {
    if path.len() > 512 || !path.starts_with("/mnt/") || path.ends_with('/') || path.contains("//")
        || path.contains('\\') || path.contains('\'') || path.contains('"')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PrivError::InvalidArgument("Docker data-root 必须是 /mnt/<池>/<目录> 形式的干净路径".into()));
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() < 4 || parts[1] != "mnt" {
        return Err(PrivError::InvalidArgument("Docker data-root 不能直接放在池根或系统目录上".into()));
    }
    for seg in &parts[2..] {
        if seg.is_empty() || *seg == "." || *seg == ".."
            || !seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(PrivError::InvalidArgument("Docker data-root 包含非法路径段".into()));
        }
    }
    Ok(())
}

pub fn validate_docker_mirror(mirror: &str) -> Result<(), PrivError> {
    let rest = mirror.strip_prefix("https://").or_else(|| mirror.strip_prefix("http://"));
    let Some(rest) = rest else {
        return Err(PrivError::InvalidArgument("镜像加速器地址必须以 http:// 或 https:// 开头".into()));
    };
    if rest.is_empty() || rest.len() > 240 || rest.starts_with('/') || mirror.contains('\'')
        || mirror.contains('"') || mirror.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PrivError::InvalidArgument("镜像加速器地址非法".into()));
    }
    Ok(())
}

pub fn merge_daemon_json(
    existing: &str,
    data_root: Option<&str>,
    mirrors: Option<&[String]>,
    live_restore: Option<bool>,
) -> Result<String, PrivError> {
    let trimmed = existing.trim();
    let mut map: Map<String, Value> = if trimmed.is_empty() {
        Map::new()
    } else {
        let v: Value = serde_json::from_str(trimmed)
            .map_err(|e| PrivError::InvalidArgument(format!("现有 daemon.json 不是合法 JSON，拒绝覆盖: {e}")))?;
        v.as_object().cloned()
            .ok_or_else(|| PrivError::InvalidArgument("现有 daemon.json 顶层必须是 JSON 对象".into()))?
    };
    if let Some(root) = data_root {
        validate_docker_data_root(root)?;
        map.insert("data-root".into(), json!(root));
    }
    if let Some(m) = mirrors {
        if m.len() > 32 {
            return Err(PrivError::InvalidArgument("镜像加速器数量不能超过 32".into()));
        }
        for url in m {
            validate_docker_mirror(url)?;
        }
        map.insert("registry-mirrors".into(), json!(m));
        map.insert("log-driver".into(), json!("json-file"));
        map.insert("log-opts".into(), json!({"max-size": "10m", "max-file": "3"}));
    }
    if let Some(lr) = live_restore {
        map.insert("live-restore".into(), json!(lr));
    }
    serde_json::to_string_pretty(&Value::Object(map))
        .map(|mut s| {
            s.push('\n');
            s
        })
        .map_err(|e| PrivError::Io(format!("序列化 daemon.json 失败: {e}")))
}

pub fn data_root_dropin(data_root: &str) -> String {
    format!("# Managed by LINAS linasd-priv. Do not edit.\n[Unit]\nAfter=zfs-mount.service\nRequiresMountsFor={data_root}\n")
}

async fn restart_docker_rollback(
    systemctl: &Path,
    conf_path: &Path,
    dropin_path: &Path,
    old_conf: &Option<String>,
    old_dropin: &Option<Vec<u8>>,
) -> bool {
    let _ = restore_docker_files(conf_path, dropin_path, old_conf, old_dropin).await;
    let cancel = Arc::new(AtomicBool::new(false));
    run_one_capture(
        systemctl,
        &["start".to_string(), "docker.service".to_string()],
        None,
        120,
        &cancel,
    )
    .await
    .map(|r| r.ok)
    .unwrap_or(false)
}

fn mounted_pool_mountpoint(path: &str) -> Option<String> {
    let pool_part = path.strip_prefix("/mnt/")?.split('/').next()?;
    let pool_root = format!("/mnt/{pool_part}");
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best: Option<String> = None;
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mp = fields[4].replace("\\040", " ");
        if (mp == pool_root || mp.starts_with(&format!("{pool_root}/")) || pool_root.starts_with(&format!("{mp}/")) && mp != "/")
            && (path == mp || path.starts_with(&format!("{mp}/")))
        {
            if best.as_ref().map(|b| b.len()).unwrap_or(0) < mp.len() {
                best = Some(mp);
            }
        }
    }
    best
}

async fn restore_docker_files(
    conf_path: &Path,
    dropin_path: &Path,
    old_conf: &Option<String>,
    old_dropin: &Option<Vec<u8>>,
) -> Result<(), PrivError> {
    let conf_res: std::io::Result<()> = match old_conf {
        Some(text) => write_atomic_mode(conf_path, text.as_bytes(), 0o644),
        None => match std::fs::remove_file(conf_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    };
    conf_res.map_err(|e| PrivError::Io(format!("回滚 daemon.json 失败: {e}")))?;
    let dropin_res: std::io::Result<()> = match old_dropin {
        Some(bytes) => write_atomic_mode(dropin_path, bytes, 0o644),
        None => match std::fs::remove_file(dropin_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    };
    dropin_res.map_err(|e| PrivError::Io(format!("回滚 Docker drop-in 失败: {e}")))?;
    let cancel = Arc::new(AtomicBool::new(false));
    let _ = run_one_capture(Path::new("systemctl"), &["daemon-reload".to_string()], None, 30, &cancel).await;
    Ok(())
}

impl PrivService {
    pub async fn configure_docker_data_root(&self, data_root: &str) -> Result<String, PrivError> {
        validate_docker_data_root(data_root)?;
        let _guard = self.locks.lock("domain:docker-config").await;
        let prod_root = self.config.root == Path::new("/");
        if prod_root && mounted_pool_mountpoint(data_root).is_none() {
            return Err(PrivError::InvalidArgument(format!("Docker data-root 所在存储池未挂载，拒绝写入根盘目录: {data_root}")));
        }

        let conf_path = self.config.root.join(DOCKER_CONF_REL);
        let dropin_path = self.config.root.join(DOCKER_DROPIN_REL);
        let old_conf = match tokio::fs::read_to_string(&conf_path).await {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(PrivError::Io(format!("读取 daemon.json 失败: {e}"))),
        };
        let old_dropin = tokio::fs::read(&dropin_path).await.ok();
        let existing_str = old_conf.as_deref().unwrap_or("");
        let old_root = serde_json::from_str::<Value>(if existing_str.trim().is_empty() { "{}" } else { existing_str })
            .ok()
            .and_then(|v| v.get("data-root").and_then(|x| x.as_str()).map(str::to_string))
            .unwrap_or_else(|| "/var/lib/docker".into());
        let new_conf = merge_daemon_json(existing_str, Some(data_root), None, None)?;

        if !prod_root {
            write_atomic_mode(&conf_path, new_conf.as_bytes(), 0o644)
                .map_err(|e| PrivError::Io(format!("写入 daemon.json 失败: {e}")))?;
            write_atomic_mode(&dropin_path, data_root_dropin(data_root).as_bytes(), 0o644)
                .map_err(|e| PrivError::Io(format!("写入 Docker drop-in 失败: {e}")))?;
            return Ok(json!({"ok": true, "data_root": data_root, "previous_data_root": old_root, "migrated": false}).to_string());
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let systemctl = PathBuf::from("systemctl");
        let out = run_one_capture(
            &systemctl,
            &["stop".into(), "docker.service".into(), "docker.socket".into()],
            None,
            90,
            &cancel,
        )
        .await
        .map_err(|e| PrivError::Dependency(format!("停止 Docker 服务异常: {e}")))?;
        if !out.ok {
            return Err(PrivError::Dependency(format!("停止 Docker 服务失败: {}", out.stderr.chars().take(300).collect::<String>())));
        }

        let mut copied = false;
        if old_root != data_root && Path::new(&old_root).is_dir() {
            let src = format!("{}/.", old_root.trim_end_matches('/'));
            match run_one_capture(
                Path::new("cp"),
                &["-a".into(), "--reflink=auto".into(), src, data_root.to_string()],
                None,
                600,
                &cancel,
            ).await
            {
                Ok(cp) if cp.ok => copied = true,
                other => {
                    let detail = match &other {
                        Ok(o) => o.stderr.chars().take(300).collect::<String>(),
                        Err(e) => e.to_string(),
                    };
                    let _ = restore_docker_files(&conf_path, &dropin_path, &old_conf, &old_dropin).await;
                    let _ = run_one_capture(&systemctl, &["start".into(), "docker.service".into()], None, 90, &cancel).await;
                    return Err(PrivError::Dependency(format!("迁移 Docker 数据失败，已回滚配置并重启原 Docker: {detail}")));
                }
            }
        }

        let write_res = write_atomic_mode(&conf_path, new_conf.as_bytes(), 0o644)
            .and_then(|_| write_atomic_mode(&dropin_path, data_root_dropin(data_root).as_bytes(), 0o644));
        if let Err(e) = write_res {
            let _ = restore_docker_files(&conf_path, &dropin_path, &old_conf, &old_dropin).await;
            let _ = run_one_capture(&systemctl, &["start".into(), "docker.service".into()], None, 90, &cancel).await;
            return Err(PrivError::Io(format!("写入 Docker 配置失败，已回滚并重启原 Docker: {e}")));
        }
        let _ = run_one_capture(&systemctl, &["daemon-reload".into()], None, 30, &cancel).await;
        match run_one_capture(&systemctl, &["start".into(), "docker.service".into()], None, 120, &cancel).await {
            Ok(out) if out.ok => {}
            Ok(out) => {
                let detail = out.stderr.chars().take(300).collect::<String>();
                let recovered = restart_docker_rollback(&systemctl, &conf_path, &dropin_path, &old_conf, &old_dropin).await;
                return Err(PrivError::Dependency(format!("新 data-root 启动 Docker 失败，已回滚配置（原 Docker 重启成功={recovered}）: {detail}")));
            }
            Err(e) => {
                let recovered = restart_docker_rollback(&systemctl, &conf_path, &dropin_path, &old_conf, &old_dropin).await;
                return Err(PrivError::Dependency(format!("新 data-root 启动 Docker 异常，已回滚配置（原 Docker 重启成功={recovered}）: {e}")));
            }
        }
        // 原目录保留备份而不立即删除，避免不可逆数据丢失；由管理员确认业务正常后清理。
        Ok(json!({
            "ok": true,
            "data_root": data_root,
            "previous_data_root": old_root,
            "migrated": copied,
            "note": "原 Docker 数据目录已保留，确认业务正常后可由管理员清理"
        }).to_string())
    }

    pub async fn configure_docker_mirrors(&self, mirrors: Vec<String>, live_restore: bool) -> Result<String, PrivError> {
        for m in &mirrors {
            validate_docker_mirror(m)?;
        }
        let _guard = self.locks.lock("domain:docker-config").await;
        let conf_path = self.config.root.join(DOCKER_CONF_REL);
        let old_conf = match tokio::fs::read_to_string(&conf_path).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(PrivError::Io(format!("读取 daemon.json 失败: {e}"))),
        };
        let new_conf = merge_daemon_json(&old_conf, None, Some(&mirrors), Some(live_restore))?;
        if old_conf == new_conf {
            return Ok(json!({"ok": true, "reloaded": false}).to_string());
        }
        write_atomic_mode(&conf_path, new_conf.as_bytes(), 0o644)
            .map_err(|e| PrivError::Io(format!("写入 daemon.json 失败: {e}")))?;
        if self.config.root != Path::new("/") {
            return Ok(json!({"ok": true, "reloaded": false}).to_string());
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let reloaded = tokio::time::timeout(
            Duration::from_secs(30),
            run_one_capture(Path::new("systemctl"), &["reload".into(), "docker.service".into()], None, 25, &cancel),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .map(|r| r.ok)
        .unwrap_or(false);
        Ok(json!({"ok": true, "reloaded": reloaded}).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_data_root_validator_rejects_system_and_pool_root_paths() {
        for ok in ["/mnt/tank/docker", "/mnt/tank/main/docker-data"] {
            assert!(validate_docker_data_root(ok).is_ok(), "{ok}");
        }
        for bad in [
            "/mnt/tank",
            "/mnt/",
            "/mnt/tank/",
            "/mnt//docker",
            "/etc/docker",
            "/system-data/docker",
            "/mnt/tank/../etc",
            "/mnt/tank/./docker",
            "/mnt/tank/docker root",
            "/var/lib/docker",
        ] {
            assert!(validate_docker_data_root(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn merge_daemon_json_preserves_existing_and_rejects_corrupt_json() {
        let base = r#"{"data-root":"/system-data/docker","live-restore":true}"#;
        let merged = merge_daemon_json(base, Some("/mnt/tank/docker"), Some(&["https://mirror.example.com".into()]), Some(true)).unwrap();
        let v: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(v["data-root"], "/mnt/tank/docker");
        assert_eq!(v["registry-mirrors"][0], "https://mirror.example.com");
        assert_eq!(v["log-driver"], "json-file");
        assert!(merge_daemon_json("{broken", Some("/mnt/tank/docker"), None, None).is_err());
        assert!(merge_daemon_json(base, None, Some(&["javascript:alert(1)".into()]), None).is_err());
    }

    #[tokio::test]
    async fn sandbox_root_service_writes_daemon_json_and_dropin_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        #[cfg(unix)]
        let uid = unsafe { libc::getuid() };
        #[cfg(not(unix))]
        let uid = 1000;
        let cfg = crate::PrivConfig {
            chrony_conf_dir: root.join("etc/chrony/conf.d"),
            root: root.clone(),
            zoneinfo_dir: root.join("usr/share/zoneinfo"),
            allowed_uid: uid,
            chronyc_path: PathBuf::from("chronyc"),
            systemctl_path: PathBuf::from("systemctl"),
            date_path: PathBuf::from("date"),
            hwclock_path: PathBuf::from("hwclock"),
            zfs_arc_max_path: root.join("sys/module/zfs/parameters/zfs_arc_max"),
            meminfo_path: root.join("proc/meminfo"),
        };
        let svc = PrivService::new(cfg);
        let raw = svc.configure_docker_data_root("/mnt/tank/docker").await.unwrap();
        assert!(raw.contains("\"ok\":true"), "{raw}");
        let written = tokio::fs::read_to_string(dir.path().join(DOCKER_CONF_REL)).await.unwrap();
        assert!(written.contains("\"/mnt/tank/docker\""));
        let dropin = tokio::fs::read_to_string(dir.path().join(DOCKER_DROPIN_REL)).await.unwrap();
        assert!(dropin.contains("RequiresMountsFor=/mnt/tank/docker"));
        svc.configure_docker_mirrors(vec!["https://hub-mirror.example.com".into()], true).await.unwrap();
        let written = tokio::fs::read_to_string(dir.path().join(DOCKER_CONF_REL)).await.unwrap();
        let v: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(v["data-root"], "/mnt/tank/docker");
        assert_eq!(v["live-restore"], true);
    }
}
