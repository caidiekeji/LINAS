//! Docker / Virsh / 复制 SSH 的领域语义 D-Bus 实现。
//! 特权端固定解析系统二进制、固定 SSH `-o` 选项与 QEMU 连接 URI，禁止通用透传远端连接与管道注入。

use std::path::Path;

use serde_json::json;
use zbus::export::serde::Deserialize;

use crate::{
    CancelGuard, PrivError, PrivService, policy, resolve_system_program, run_one_capture,
};

#[derive(Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct ReplicationSiteSpec {
    pub host: String,
    pub port: i64,
    pub username: String,
    pub key_path: String,
    pub known_hosts_path: String,
}

fn parse_site(site_json: &str) -> Result<ReplicationSiteSpec, PrivError> {
    if site_json.len() > 16 * 1024 {
        return Err(PrivError::InvalidArgument("复制站点参数超长".into()));
    }
    serde_json::from_str(site_json)
        .map_err(|e| PrivError::InvalidArgument(format!("复制站点参数 JSON 不合法: {e}")))
}

fn docker_needs_write_lock(args: &[String]) -> bool {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "info" | "version" | "ps" | "images" | "inspect" | "logs" | "events" => false,
        "image" | "container" | "volume" => {
            !matches!(args.get(1).map(String::as_str).unwrap_or(""), "inspect" | "ls")
        }
        _ => true,
    }
}

fn virsh_needs_lock(sub_args: &[String]) -> bool {
    !matches!(
        sub_args.first().map(String::as_str).unwrap_or(""),
        "domstate" | "vncdisplay" | "list" | "dumpxml" | "dominfo" | "domid" | "snapshot-list" | "version"
    )
}

fn virsh_lock_key(full_args: &[String]) -> String {
    let sub = full_args.get(2).map(String::as_str).unwrap_or("");
    if sub == "define" {
        let stem = full_args
            .get(3)
            .and_then(|p| Path::new(p).file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "default".to_string());
        return format!("domain:virsh-xml:{stem}");
    }
    let dom = full_args.get(3).map(String::as_str).unwrap_or("default");
    format!("domain:virsh:{dom}")
}

impl PrivService {
    pub async fn docker_domain_exec(
        &self,
        args: Vec<String>,
        stdin: String,
        op_id: String,
    ) -> Result<String, PrivError> {
        policy::validate_docker_domain(&args)?;
        if stdin.len() > 1024 * 1024 {
            return Err(PrivError::InvalidArgument("docker stdin 超过 1 MiB 上限".into()));
        }
        if !stdin.is_empty()
            && !(args.first().map(String::as_str) == Some("login")
                && args.iter().any(|a| a == "--password-stdin"))
        {
            return Err(PrivError::InvalidArgument("仅 docker login --password-stdin 允许传入 stdin".into()));
        }
        let executable = resolve_system_program("docker")?;
        let timeout_secs = policy::docker_domain_timeout_secs(&args);
        let cancel_flag = self.cancels.register(&op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.clone(),
        };
        let lock_guard = if docker_needs_write_lock(&args) {
            Some(self.locks.lock("domain:docker-write").await)
        } else {
            None
        };
        let result = run_one_capture(
            &executable,
            &args,
            if stdin.is_empty() { None } else { Some(stdin.as_str()) },
            timeout_secs,
            &cancel_flag,
        )
        .await;
        drop(lock_guard);
        let run = result?;
        Ok(json!({
            "ok": run.ok, "status": run.status, "stdout": run.stdout, "stderr": run.stderr,
        })
        .to_string())
    }

    pub async fn virsh_domain_exec(
        &self,
        sub_args: Vec<String>,
        op_id: String,
    ) -> Result<String, PrivError> {
        let full = policy::validate_virsh_domain(&sub_args)?;
        let executable = resolve_system_program("virsh")?;
        let cancel_flag = self.cancels.register(&op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.clone(),
        };
        let lock_guard = if virsh_needs_lock(&sub_args) {
            Some(self.locks.lock(&virsh_lock_key(&full)).await)
        } else {
            None
        };
        let result = run_one_capture(
            &executable,
            &full,
            None,
            policy::VIRSH_DOMAIN_TIMEOUT_SECS,
            &cancel_flag,
        )
        .await;
        drop(lock_guard);
        let run = result?;
        Ok(json!({
            "ok": run.ok, "status": run.status, "stdout": run.stdout, "stderr": run.stderr,
        })
        .to_string())
    }

    pub async fn replication_ssh_run(
        &self,
        site_json: String,
        zfs_args: Vec<String>,
        op_id: String,
    ) -> Result<String, PrivError> {
        let site = parse_site(&site_json)?;
        let argv = policy::build_replication_ssh_argv(
            &site.host,
            site.port,
            &site.username,
            &site.key_path,
            &site.known_hosts_path,
            &zfs_args,
        )?;
        let executable = resolve_system_program("ssh")?;
        let cancel_flag = self.cancels.register(&op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.clone(),
        };
        let result = run_one_capture(
            &executable,
            &argv,
            None,
            policy::REPLICATION_SSH_TIMEOUT_SECS,
            &cancel_flag,
        )
        .await?;
        Ok(json!({
            "ok": result.ok, "status": result.status, "stdout": result.stdout, "stderr": result.stderr,
        })
        .to_string())
    }

    pub async fn replication_transfer(
        &self,
        direction: String,
        site_json: String,
        send_args: Vec<String>,
        recv_dataset: String,
        limit_kibps: i64,
        resume: bool,
        op_id: String,
    ) -> Result<String, PrivError> {
        if !(0..=100_000_000).contains(&limit_kibps) {
            return Err(PrivError::InvalidArgument("复制限速参数超出合理上限".into()));
        }
        if send_args.first().map(String::as_str) != Some("send") {
            return Err(PrivError::InvalidArgument("复制发送端仅允许 zfs send".into()));
        }
        policy::guard_zfs(&send_args, false)?;
        let recv_probe = if resume {
            vec!["receive".to_string(), "-F".to_string(), "-s".to_string(), recv_dataset.clone()]
        } else {
            vec!["receive".to_string(), "-F".to_string(), recv_dataset.clone()]
        };
        policy::guard_zfs(&recv_probe, true)?;

        let site = parse_site(&site_json)?;
        let mut stages: Vec<(String, Vec<String>)> = Vec::new();
        match direction.as_str() {
            "push" => {
                let mut remote = vec![
                    "zfs".to_string(),
                    "receive".to_string(),
                    "-F".to_string(),
                ];
                if resume {
                    remote.push("-s".to_string());
                }
                remote.push(recv_dataset.clone());
                let ssh_argv = policy::build_replication_ssh_argv(
                    &site.host,
                    site.port,
                    &site.username,
                    &site.key_path,
                    &site.known_hosts_path,
                    &remote,
                )?;
                stages.push(("zfs".to_string(), send_args));
                if limit_kibps > 0 {
                    stages.push((
                        "pv".to_string(),
                        vec!["-q".into(), "-L".into(), format!("{limit_kibps}k")],
                    ));
                }
                stages.push(("ssh".to_string(), ssh_argv));
            }
            "pull" => {
                let mut remote = vec!["zfs".to_string()];
                remote.extend(send_args.iter().cloned());
                let ssh_argv = policy::build_replication_ssh_argv(
                    &site.host,
                    site.port,
                    &site.username,
                    &site.key_path,
                    &site.known_hosts_path,
                    &remote,
                )?;
                stages.push(("ssh".to_string(), ssh_argv));
                if limit_kibps > 0 {
                    stages.push((
                        "pv".to_string(),
                        vec!["-q".into(), "-L".into(), format!("{limit_kibps}k")],
                    ));
                }
                stages.push(("zfs".to_string(), recv_probe));
            }
            _ => return Err(PrivError::InvalidArgument("复制方向仅允许 push 或 pull".into())),
        }

        // 非 SSH 阶段逐个复核本地守卫；SSH 阶段参数全部由上方结构化构造函数生成。
        for (program, args) in &stages {
            match program.as_str() {
                "zfs" => policy::guard_zfs(args, true)?,
                "pv" => policy::guard_pv(args)?,
                "ssh" => {
                    if !args.iter().any(|a| a == "StrictHostKeyChecking=yes") {
                        return Err(PrivError::InvalidArgument("复制 SSH 管道缺少固定主机密钥校验".into()));
                    }
                }
                _ => return Err(PrivError::InvalidArgument("复制管道包含非法程序".into())),
            }
        }
        self.run_validated_pipeline(stages, &op_id).await
    }
}
