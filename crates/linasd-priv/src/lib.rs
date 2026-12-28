use std::{
    ffi::{CStr, CString},
    fs,
    io::Write,
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::fs::{FileTypeExt, PermissionsExt, symlink},
    path::{Component, Path, PathBuf},
    sync::{Arc, atomic::{AtomicU64, Ordering}},
    time::Duration,
};

use serde_json::{Value as JsonValue, json};
use tokio::sync::Mutex;

use zbus::{
    Connection, fdo,
    interface,
    message::Header,
    names::BusName,
};

#[derive(Clone, Debug)]
pub struct PrivConfig {
    pub root: PathBuf,
    pub zoneinfo_dir: PathBuf,
    pub allowed_uid: u32,
    /// (DLNA 实例名, UID) 列表：媒体服务只能操作自己实例。
    pub media_apps: Vec<(String, u32)>,
    pub chrony_conf_dir: PathBuf,
    pub chronyc_path: PathBuf,
    pub systemctl_path: PathBuf,
    pub date_path: PathBuf,
    pub hwclock_path: PathBuf,
}

impl PrivConfig {
    pub fn from_env() -> Result<Self, PrivError> {
        let root = std::env::var_os("LINAS_PRIV_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let zoneinfo_dir = std::env::var_os("LINAS_PRIV_ZONEINFO")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/share/zoneinfo"));
        let allowed_uid = match std::env::var("LINAS_PRIV_ALLOWED_UID") {
            Ok(raw) => raw
                .parse::<u32>()
                .map_err(|_| PrivError::InvalidArgument("LINAS_PRIV_ALLOWED_UID 不是有效 UID".into()))?,
            Err(_) => lookup_uid(&root.join("etc/passwd"), "linas")?,
        };
        let chrony_conf_dir = std::env::var_os("LINAS_PRIV_CHRONY_CONF_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("etc/chrony/conf.d"));
        let chronyc_path = env_path("LINAS_PRIV_CHRONYC", "/usr/bin/chronyc");
        let systemctl_path = env_path("LINAS_PRIV_SYSTEMCTL", "/usr/bin/systemctl");
        let date_path = env_path("LINAS_PRIV_DATE", "/usr/bin/date");
        let hwclock_path = env_path("LINAS_PRIV_HWCLOCK", "/usr/sbin/hwclock");
        let media_apps = match std::env::var("LINAS_PRIV_MEDIA_ACCOUNTS") {
            Ok(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|item| {
                    let (app, uid) = item
                        .split_once('=')
                        .ok_or_else(|| PrivError::InvalidArgument("LINAS_PRIV_MEDIA_ACCOUNTS 需为 app=uid 列表".into()))?;
                    if !matches!(app.trim(), "cinema" | "photos" | "music") {
                        return Err(PrivError::InvalidArgument("LINAS_PRIV_MEDIA_ACCOUNTS 含未知应用".into()));
                    }
                    let uid = uid
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| PrivError::InvalidArgument("LINAS_PRIV_MEDIA_ACCOUNTS 包含无效 UID".into()))?;
                    Ok((app.trim().to_string(), uid))
                })
                .collect::<Result<Vec<_>, _>>()?,
            Err(_) => [("cinema", "linas-cinema"), ("photos", "linas-photos"), ("music", "linas-music")]
                .iter()
                .filter_map(|(app, user)| lookup_uid(&root.join("etc/passwd"), user).ok().map(|uid| ((*app).to_string(), uid)))
                .collect(),
        };
        Ok(Self {
            root,
            zoneinfo_dir,
            allowed_uid,
            media_apps,
            chrony_conf_dir,
            chronyc_path,
            systemctl_path,
            date_path,
            hwclock_path,
        })
    }
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn lookup_uid(passwd_path: &Path, user: &str) -> Result<u32, PrivError> {
    let content = fs::read_to_string(passwd_path)
        .map_err(|e| PrivError::Io(format!("读取 passwd 失败: {e}")))?;
    for line in content.lines() {
        let mut fields = line.split(':');
        if fields.next() == Some(user)
            && let Some(uid) = fields.nth(1)
            && let Ok(uid) = uid.parse::<u32>()
        {
            return Ok(uid);
        }
    }
    Err(PrivError::InvalidArgument(format!(
        "系统中不存在用户 {user}，且未设置 LINAS_PRIV_ALLOWED_UID"
    )))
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


const ALLOWED_PROGRAMS: &[&str] = &[
    "zpool", "zfs", "systemctl", "smbcontrol", "smbpasswd", "testparm", "exportfs", "nginx",
    "ssh", "ssh-keyscan", "pv", "iw", "wpa_cli",
    "nft", "ip", "networkctl", "wg", "wg-quick", "docker", "virsh", "efibootmgr", "blkid",
    "wipefs", "mkfs.ext4", "mkswap", "swapon", "swapoff", "partprobe", "blockdev", "chown",
    "tune2fs", "e2fsck", "linas-rollback-finalize",
    "chmod", "mkdir", "mv", "rm", "cp", "ln", "useradd", "usermod", "userdel", "ssh-keygen",
    "openssl", "smartctl", "upsc", "chattr", "lsattr", "dumpe2fs", "ping", "traceroute", "dig", "qemu-img", "curl", "journalctl", "sshd", "chpasswd", "setfacl",
    "smbstatus", "showmount", "targetcli", "mount", "umount", "findmnt", "lsblk", "blkdiscard", "ffmpeg", "clamscan", "clamdscan", "freshclam",
    "certbot", "ss", "dd", "sync", "rclone", "tc", "k3s", "rsync", "netatalk", "afpd", "vsftpd", "kubectl", "linas-package-install", "linas-dns-update",
    "hostnamectl", "hdparm", "nvme", "mkfs.exfat", "mkfs.ntfs", "systemd-run",
    "btrfs", "mkfs.btrfs", "mdadm",
];

const WRITE_PREFIXES: &[&str] = &[
    "/etc/linas/", "/etc/nut/", "/etc/netatalk/", "/etc/systemd/network/", "/etc/nginx/", "/etc/samba/linas/",
    "/etc/exports.d/", "/etc/wireguard/", "/etc/ssh/sshd_config.d/", "/etc/ssh/authorized_keys.d/", "/etc/nftables.conf",
    "/etc/systemd/system/", "/run/linas/",
    "/etc/sysctl.d/", "/var/lib/linas-samba/", "/etc/minidlna.conf", "/etc/mdadm/",
    "/etc/letsencrypt/", "/var/www/linas-acme/", "/etc/wpa_supplicant/",
    "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/systemd/resolved.conf.d/", "/etc/nfs.conf.d/",
    "/sys/class/enclosure/",
    "/sys/bus/pci/devices/",
    "/sys/bus/pci/drivers/vfio-pci/",
];

// 更新验签信任锚与特权库目录禁止由通用写文件接口触碰。
fn is_protected_write_target(path: &str) -> bool {
    path == "/etc/linas/update.pub"
        || path.starts_with("/usr/lib/linas/")
        || path.starts_with("/etc/sudoers")
}

fn validate_dd_args(args: &[String]) -> Result<(), PrivError> {
    validate_dd_args_with_root(args, Path::new("/system-data/updates"))
}

fn validate_dd_args_with_root(args: &[String], update_root: &Path) -> Result<(), PrivError> {
    if args.is_empty() || args.len() > 24 {
        return Err(PrivError::InvalidArgument("dd 参数数量不合法".into()));
    }
    let mut seen = std::collections::HashSet::new();
    for arg in args {
        let (key, value) = arg.split_once('=').ok_or_else(|| PrivError::InvalidArgument(format!("dd 参数必须使用 key=value 格式: {arg}")))?;
        if !seen.insert(key) || value.is_empty() {
            return Err(PrivError::InvalidArgument(format!("dd 参数重复或值为空: {key}")));
        }
        match key {
            "if" | "of" => {
                if value.contains('\0') || value.contains("..") || !value.starts_with('/') {
                    return Err(PrivError::InvalidArgument("dd 输入输出路径不合法".into()));
                }
            }
            "bs" | "count" | "skip" | "seek" => {
                let digits = value.strip_suffix(['K', 'M', 'G']).unwrap_or(value);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PrivError::InvalidArgument(format!("dd {key} 必须是正整数")));
                }
                let n: u64 = digits.parse().map_err(|_| PrivError::InvalidArgument(format!("dd {key} 超出范围")))?;
                if (key == "bs" || key == "count") && n == 0 {
                    return Err(PrivError::InvalidArgument(format!("dd {key} 必须大于 0")));
                }
                if key == "bs" && n > 1_073_741_824 {
                    return Err(PrivError::InvalidArgument(format!("dd {key} 超出允许范围")));
                }
            }
            "status" => {
                if !matches!(value, "none" | "progress" | "noxfer") {
                    return Err(PrivError::InvalidArgument("dd status 参数不合法".into()));
                }
            }
            "conv" | "iflag" | "oflag" => {
                for flag in value.split(',') {
                    if !matches!(flag, "fsync" | "sync" | "notrunc" | "direct" | "count_bytes" | "fullblock" | "sparse" | "nocache") {
                        return Err(PrivError::InvalidArgument(format!("dd 标志不允许: {flag}")));
                    }
                }
            }
            _ => return Err(PrivError::InvalidArgument(format!("不允许的 dd 参数: {key}"))),
        }
    }
    let get = |k: &str| args.iter().find_map(|a| a.strip_prefix(&format!("{k}=")));
    let input = get("if").ok_or_else(|| PrivError::InvalidArgument("dd 缺少 if= 输入".into()))?;
    let input_ok = if input == "/dev/zero" {
        true
    } else if let Ok(meta) = fs::metadata(input) {
        if meta.file_type().is_block_device() {
            true
        } else if meta.is_file() && !fs::symlink_metadata(input).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
            let canonical = fs::canonicalize(input).map_err(|_| PrivError::InvalidArgument("dd 输入路径无法解析".into()))?;
            let root_canon = fs::canonicalize(update_root).unwrap_or_else(|_| update_root.to_path_buf());
            canonical.starts_with(&root_canon)
        } else {
            false
        }
    } else {
        false
    };
    if !input_ok {
        return Err(PrivError::InvalidArgument("dd if= 仅允许 /dev/zero、块设备或系统更新目录内的普通镜像文件".into()));
    }
    if let Some(output) = get("of") {
        let output_ok = output == "/dev/null"
            || fs::metadata(output).map(|m| m.file_type().is_block_device()).unwrap_or(false);
        if !output_ok {
            return Err(PrivError::InvalidArgument("dd of= 仅允许块设备或 /dev/null，禁止覆盖普通文件".into()));
        }
    }
    Ok(())
}

fn validate_openssl_args(args: &[String]) -> Result<(), PrivError> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    if !matches!(sub, "x509" | "pkey" | "pkeyutl" | "dgst") {
        return Err(PrivError::InvalidArgument("openssl 子命令不在允许范围".into()));
    }
    if sub == "pkeyutl" && (!args.iter().any(|a| a == "-verify") || args.iter().any(|a| a == "-sign")) {
        return Err(PrivError::InvalidArgument("openssl pkeyutl 仅允许 -verify 验签".into()));
    }
    if sub == "dgst" && !args.iter().any(|a| a == "-verify") {
        return Err(PrivError::InvalidArgument("openssl dgst 仅允许 -verify 校验".into()));
    }
    for arg in args {
        if matches!(arg.as_str(), "-out" | "-keyout" | "-CAout" | "-config" | "-engine")
            || arg.starts_with("-provider") || arg.starts_with("-engine")
        {
            return Err(PrivError::InvalidArgument(format!("openssl 禁止参数: {arg}")));
        }
    }
    Ok(())
}

fn valid_url_arg(value: &str, allow_smtp: bool) -> bool {
    if value.len() > 2048 || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let rest = if let Some(r) = value.strip_prefix("https://").or_else(|| value.strip_prefix("http://")) {
        r
    } else if allow_smtp {
        value.strip_prefix("smtps://").or_else(|| value.strip_prefix("smtp://")).unwrap_or("")
    } else {
        ""
    };
    let authority = rest.split('/').next().unwrap_or("");
    !authority.is_empty() && !authority.starts_with('.') && !authority.starts_with('-')
}

fn valid_curl_local_file(path: &str, filename_prefixes: &[&str]) -> bool {
    if !path.starts_with("/run/linas/") || path.contains("..") || path.contains('\0') {
        return false;
    }
    let name = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or("");
    if !filename_prefixes.iter().any(|p| name.starts_with(p)) {
        return false;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    meta.is_file() && !meta.file_type().is_symlink()
}

fn validate_curl_args(args: &[String], stdin: Option<&str>) -> Result<(), PrivError> {
    // 先把短选项归一化为长选项，统一走单套规则，避免 -o / --output 双路径漂移。
    let mut norm = Vec::with_capacity(args.len());
    for arg in args {
        let mapped = match arg.as_str() {
            "-w" => Some("--write-out"), "-o" => Some("--output"), "-X" => Some("--request"),
            "-H" => Some("--header"), "-d" => Some("--data"), "-T" => Some("--upload-file"),
            "-K" => Some("--config"), "-s" | "-S" | "-f" | "-4" => Some("--short-flag"),
            _ => None,
        };
        if let Some(m) = mapped {
            norm.push(m.to_string());
        } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2
            && arg[1..].chars().all(|c| matches!(c, 's' | 'S' | 'f' | '4'))
        {
            norm.push("--short-flag".to_string());
        } else {
            norm.push(arg.clone());
        }
    }

    let mut i = 0;
    let mut saw_url = false;
    let smtp_mode = norm.iter().any(|a| a == "--mail-from");
    while i < norm.len() {
        let arg = norm[i].as_str();
        if arg == "--short-flag" || matches!(arg, "--fail" | "--fail-with-body" | "--ssl-reqd") {
            i += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            if !valid_url_arg(arg, smtp_mode) {
                return Err(PrivError::InvalidArgument("curl URL 仅允许合法的 http/https（SMTP 仅 smtp/smtps）地址".into()));
            }
            saw_url = true;
            i += 1;
            continue;
        }
        if !arg.starts_with("--") {
            return Err(PrivError::InvalidArgument(format!("禁止的 curl 短参数: {arg}")));
        }
        i += 1;
        let value = norm.get(i).map(String::as_str).ok_or_else(|| PrivError::InvalidArgument(format!("curl 参数缺少值: {arg}")))?;
        match arg {
            "--url" => {
                if !valid_url_arg(value, smtp_mode) {
                    return Err(PrivError::InvalidArgument("curl --url 地址不合法".into()));
                }
                saw_url = true;
            }
            "--max-time" | "--connect-timeout" => {
                let n: u64 = value.parse().map_err(|_| PrivError::InvalidArgument("curl 超时必须是整数秒".into()))?;
                if !(1..=300).contains(&n) { return Err(PrivError::InvalidArgument("curl 超时必须在 1–300 秒".into())); }
            }
            "--write-out" => {
                if value.len() > 256 || value.contains('\0') || value.contains('\r') { return Err(PrivError::InvalidArgument("curl -w 内容不合法".into())); }
            }
            "--output" => {
                if value != "/dev/null" { return Err(PrivError::InvalidArgument("curl --output 仅允许 /dev/null".into())); }
            }
            "--request" => {
                if !matches!(value, "GET" | "POST" | "PUT" | "HEAD" | "OPTIONS" | "DELETE" | "PROPFIND") { return Err(PrivError::InvalidArgument("curl HTTP 方法不合法".into())); }
            }
            "--header" => {
                if value.len() > 1024 || value.contains(['\r', '\n', '\0']) || !value.contains(':') { return Err(PrivError::InvalidArgument("curl 请求头包含非法字符".into())); }
            }
            "--data" | "--data-raw" => {
                if value.starts_with('@') { return Err(PrivError::InvalidArgument("curl --data 禁止从本地文件读取".into())); }
            }
            "--data-binary" => {
                if value.starts_with('@') && value != "@-" && !valid_curl_local_file(&value[1..], &["notify-", "mail-"]) {
                    return Err(PrivError::InvalidArgument("curl --data-binary 文件路径不在允许范围".into()));
                }
            }
            "--upload-file" => {
                if !valid_curl_local_file(value, &["mail-"]) { return Err(PrivError::InvalidArgument("curl --upload-file 文件路径不在允许范围".into())); }
            }
            "--config" => {
                let text = stdin.unwrap_or("");
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                if value != "-" || lines.len() != 1 || !lines[0].starts_with("user = \"") || !lines[0].ends_with('"') || text.contains('\0') {
                    return Err(PrivError::InvalidArgument("curl --config 仅允许标准输入中的单行 user 凭据".into()));
                }
            }
            "--user" => {
                if value.len() > 512 || value.contains(['\r', '\n', '\0']) { return Err(PrivError::InvalidArgument("curl --user 不合法".into())); }
            }
            "--mail-from" | "--mail-rcpt" => {
                if value.contains(['\r', '\n', '\0', ' ']) || !value.contains('@') { return Err(PrivError::InvalidArgument("curl 邮件地址不合法".into())); }
            }
            "--resolve" => {
                let parts: Vec<&str> = value.split(':').collect();
                if parts.len() < 3 || parts[0].is_empty() || parts[1].parse::<u16>().is_err() || value.chars().any(|c| c.is_whitespace()) {
                    return Err(PrivError::InvalidArgument("curl --resolve 参数不合法".into()));
                }
            }
            _ => return Err(PrivError::InvalidArgument(format!("禁止的 curl 选项: {arg}"))),
        }
        i += 1;
    }
    if !saw_url { return Err(PrivError::InvalidArgument("curl 缺少目标 URL".into())); }
    Ok(())
}

fn validate_program_args(program: &str, args: &[String], stdin: Option<&str>) -> Result<(), PrivError> {
    match program {
        "dd" => validate_dd_args(args),
        "curl" => validate_curl_args(args, stdin),
        "openssl" => validate_openssl_args(args),
        _ => Ok(()),
    }
}

impl PrivService {
    async fn execute_pipeline(&self, spec_json: &str) -> Result<String, PrivError> {
        let root: JsonValue = serde_json::from_str(spec_json).map_err(|e| PrivError::InvalidArgument(format!("管道参数不合法: {e}")))?;
        let stages_json = root.get("stages").and_then(|v| v.as_array()).ok_or_else(|| PrivError::InvalidArgument("缺少管道阶段".into()))?;
        struct Stage { program: String, args: Vec<String> }
        let mut spec = Vec::new();
        for item in stages_json {
            let program = item.get("program").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let args: Vec<String> = item.get("args").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            spec.push(Stage { program, args });
        }
        if spec.len() < 2 || spec.len() > 4 { return Err(PrivError::InvalidArgument("管道必须包含 2–4 个阶段".into())); }
        let n = spec.len();
        for (i, st) in spec.iter().enumerate() {
            let allowed = if i == 0 { matches!(st.program.as_str(), "zfs" | "tar" | "dd" | "ssh") }
                else if i == n - 1 { matches!(st.program.as_str(), "ssh" | "zfs" | "pv" | "sha256sum") }
                else { st.program == "pv" };
            if !allowed { return Err(PrivError::InvalidArgument(format!("管道阶段 {} 不允许程序 {}", i, st.program))); }
            if st.args.len() > 64 || st.args.iter().any(|a| a.len() > 4096 || a.contains('\0')) { return Err(PrivError::InvalidArgument("管道参数不合法".into())); }
            if st.program == "dd" { validate_dd_args(&st.args)?; }
        }
        if spec[n - 1].program == "pv" || spec[0].program == "pv" { return Err(PrivError::InvalidArgument("pv 只能位于管道中间".into())); }
        let resolve = |program: &str| -> Result<PathBuf, PrivError> {
            [format!("/usr/sbin/{program}"), format!("/usr/bin/{program}"), format!("/sbin/{program}"), format!("/bin/{program}")]
                .into_iter().map(PathBuf::from).find(|p| p.exists())
                .ok_or_else(|| PrivError::Dependency(format!("系统未安装 {program}")))
        };
        use std::process::Stdio; use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut children = Vec::with_capacity(n);
        let capture_last = spec[n - 1].program == "sha256sum";
        for (i, st) in spec.iter().enumerate() {
            let exe = resolve(&st.program)?;
            let mut cmd = tokio::process::Command::new(exe);
            cmd.args(&st.args).env("LC_ALL", "C").kill_on_drop(true)
                .stdin(if i == 0 { Stdio::null() } else { Stdio::piped() })
                .stdout(if i == n - 1 { if capture_last { Stdio::piped() } else { Stdio::null() } } else { Stdio::piped() })
                .stderr(Stdio::piped());
            children.push(cmd.spawn().map_err(|e| PrivError::Dependency(format!("无法启动 {}: {e}", st.program)))?);
        }
        let mut last_stdout = String::new();
        let mut links = Vec::new();
        for i in 0..n - 1 {
            let mut out = children[i].stdout.take().ok_or_else(|| PrivError::Io("缺少上游 stdout".into()))?;
            let mut inp = children[i + 1].stdin.take().ok_or_else(|| PrivError::Io("缺少下游 stdin".into()))?;
            links.push(tokio::spawn(async move { let _ = tokio::io::copy(&mut out, &mut inp).await; let _ = inp.shutdown().await; }));
        }
        let mut errs = Vec::new();
        for child in &mut children {
            let mut err = child.stderr.take().ok_or_else(|| PrivError::Io("缺少 stderr".into()))?;
            errs.push(tokio::spawn(async move { let mut buf = Vec::new(); let _ = err.read_to_end(&mut buf).await; String::from_utf8_lossy(&buf).into_owned() }));
        }
        let wait_all = async {
            let mut statuses = Vec::new();
            for child in &mut children { statuses.push(child.wait().await); }
            let mut codes = Vec::new();
            for st in statuses { codes.push(match st { Ok(s) => s.code().unwrap_or(-1), Err(_) => -1 }); }
            for l in links { let _ = l.await; }
            let mut err_texts = Vec::new();
            for e in errs { err_texts.push(e.await.unwrap_or_default()); }
            (codes, err_texts)
        };
        let (codes, err_texts) = tokio::time::timeout(Duration::from_secs(6 * 3600), wait_all).await.map_err(|_| PrivError::Dependency("管道执行超时".into()))?;
        if capture_last && let Some(mut out) = children[n - 1].stdout.take() { let mut buf = Vec::new(); let _ = out.read_to_end(&mut buf).await; last_stdout = String::from_utf8_lossy(&buf).trim().to_string(); }
        let ok = codes.iter().all(|c| *c == 0);
        // SSH 的退出码能反映远端结果；pv 可能被上游提前关闭，但上游失败时整体失败。
        let stderr = err_texts.into_iter().enumerate().filter(|(_, s)| !s.trim().is_empty()).map(|(i, s)| format!("[{}] {}", spec[i].program, s.trim())).collect::<Vec<_>>().join("\n");
        Ok(json!({"ok": ok, "status": if ok { 0 } else { 1 }, "codes": codes, "stdout": last_stdout, "stderr": stderr}).to_string())
    }

    async fn execute_program(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<String, PrivError> {
        if program.is_empty() || !ALLOWED_PROGRAMS.contains(&program) {
            return Err(PrivError::InvalidArgument(format!("程序 {program} 不在允许列表中")));
        }
        if args.len() > 64 || args.iter().any(|arg| arg.len() > 4096 || arg.contains('\0')) {
            return Err(PrivError::InvalidArgument("命令参数不合法".into()));
        }
        validate_program_args(program, args, stdin)?;
        let candidates = [
            format!("/usr/sbin/{program}"), format!("/usr/bin/{program}"),
            format!("/sbin/{program}"), format!("/bin/{program}"),
            format!("/usr/lib/linas/{program}"),
        ];
        let executable = candidates.iter().map(PathBuf::from).find(|path| path.exists())
            .ok_or_else(|| PrivError::Dependency(format!("系统未安装 {program}")))?;
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new(&executable)
            .args(args)
            .env("LC_ALL", "C")
            .stdin(if stdin.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| PrivError::Dependency(format!("无法执行 {program}: {e}")))?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes()).await
                .map_err(|e| PrivError::Io(format!("写入 {program} 标准输入失败: {e}")))?;
            drop(pipe);
        }
        let output = tokio::time::timeout(Duration::from_secs(1800), child.wait_with_output())
            .await
            .map_err(|_| PrivError::Dependency(format!("{program} 执行超时")))?
            .map_err(|e| PrivError::Dependency(format!("等待 {program} 失败: {e}")))?;
        Ok(json!({
            "ok": output.status.success(),
            "status": output.status.code(),
            "stdout": String::from_utf8_lossy(&output.stdout),
            "stderr": String::from_utf8_lossy(&output.stderr),
        }).to_string())
    }

    async fn execute_wipe(&self, program: &str, args: &[String]) -> Result<String, PrivError> {
        if !matches!(program, "dd" | "blkdiscard" | "hdparm" | "nvme") { return Err(PrivError::InvalidArgument("擦除程序仅允许 dd、blkdiscard、hdparm 或 nvme".into())); }
        if args.len() > 16 || args.iter().any(|a| a.len() > 512 || a.contains('\0')) { return Err(PrivError::InvalidArgument("擦除参数非法".into())); }
        let device_opt = args.iter().find_map(|a| a.strip_prefix("of=")).or_else(|| args.iter().rev().find(|a| a.starts_with("/dev/")).map(String::as_str));
        let device = device_opt.ok_or_else(|| PrivError::InvalidArgument("缺少目标块设备".into()))?;
        let valid = ["/dev/sd", "/dev/nvme", "/dev/vd", "/dev/hd", "/dev/mmcblk", "/dev/xvd"].iter().any(|p| device.starts_with(p))
            && !device.contains("..") && device[5..].chars().all(|c| c.is_ascii_alphanumeric());
        if !valid { return Err(PrivError::InvalidArgument("目标必须是整块 /dev 磁盘设备".into())); }
        match program {
            "dd" => {
                if !args.iter().any(|a| a == "if=/dev/zero") || !args.iter().any(|a| a == &format!("of={device}")) {
                    return Err(PrivError::InvalidArgument("dd 擦除只允许 if=/dev/zero 与 of=/dev/<disk>".into()));
                }
                for a in args {
                    if let Some(v) = a.strip_prefix("seek=").or_else(|| a.strip_prefix("count=")).or_else(|| a.strip_prefix("bs=")) {
                        if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit() || c == 'M' || c == 'G' || c == 'K') { return Err(PrivError::InvalidArgument("dd 参数值非法".into())); }
                    } else if !matches!(a.as_str(), "if=/dev/zero" | "conv=fsync" | "status=none" | "conv=notrunc,fsync") && !a.starts_with("of=") {
                        return Err(PrivError::InvalidArgument("dd 擦除参数白名单拒绝".into()));
                    }
                }
            }
            "blkdiscard" => {
                if args.iter().any(|a| !matches!(a.as_str(), "--secure" | "-f" | "-z" | "--zeroout") && a != device) {
                    return Err(PrivError::InvalidArgument("blkdiscard 仅允许 --secure 或设备路径".into()));
                }
            }
            "hdparm" => {
                if !args.iter().any(|a| a == "--security-erase") || !args.iter().any(|a| a == "--user-master") {
                    return Err(PrivError::InvalidArgument("hdparm 仅允许安全擦除命令".into()));
                }
            }
            "nvme" if args.first().map(String::as_str) != Some("format") => {
                return Err(PrivError::InvalidArgument("nvme 仅允许 format 命令".into()));
            }
            "nvme" => {}
            _ => {}
        }
        let exe = ["/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"].iter().map(|p| PathBuf::from(format!("{p}{program}"))).find(|p| p.exists())
            .ok_or_else(|| PrivError::Dependency(format!("系统未安装 {program}")))?;
        let child = tokio::process::Command::new(exe).args(args).env("LC_ALL", "C").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).kill_on_drop(true)
            .spawn().map_err(|e| PrivError::Dependency(format!("无法执行 {program}: {e}")))?;
        let waited = tokio::time::timeout(Duration::from_secs(12 * 3600), child.wait_with_output()).await
            .map_err(|_| PrivError::Dependency(format!("{program} 擦除超时")))?;
        let output = waited.map_err(|e| PrivError::Dependency(format!("等待 {program} 失败: {e}")))?;
        Ok(json!({"ok": output.status.success(), "status": output.status.code(), "stdout": "", "stderr": String::from_utf8_lossy(&output.stderr)}).to_string())
    }

    fn write_privileged_file(&self, path: &str, content: &str, mode: u32) -> Result<(), PrivError> {
        if path.starts_with("/sys/class/hwmon/") {
            let valid_hm = || -> bool {
                let rest = path.trim_start_matches("/sys/class/hwmon/");
                let mut parts = rest.split('/');
                let (Some(hm), Some(pwm), None) = (parts.next(), parts.next(), parts.next()) else { return false; };
                hm.strip_prefix("hwmon").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                    && pwm.strip_prefix("pwm").is_some_and(|n| {
                        let digits = n.strip_suffix("_enable").unwrap_or(n);
                        !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
                    })
            };
            if !valid_hm() { return Err(PrivError::InvalidArgument("PWM 路径不合法".into())); }
            if !content.trim().chars().all(|c| c.is_ascii_digit()) || content.trim().len() > 3 {
                return Err(PrivError::InvalidArgument("PWM 值必须是 0–255".into()));
            }
            return fs::write(path, content.trim().as_bytes()).map_err(|e| PrivError::Io(format!("写入 {path} 失败: {e}")));
        }
        if !path.starts_with('/') || path.contains("..") || path.contains('\0') || is_protected_write_target(path)
            || !WRITE_PREFIXES.iter().any(|prefix| path == prefix.trim_end_matches('/') || path.starts_with(prefix))
        {
            return Err(PrivError::InvalidArgument("写入路径不在允许范围".into()));
        }
        if content.len() > 4 * 1024 * 1024 {
            return Err(PrivError::InvalidArgument("配置文件过大".into()));
        }
        if !matches!(mode, 0o600 | 0o640 | 0o644 | 0o660 | 0o755) {
            return Err(PrivError::InvalidArgument("文件权限模式不合法".into()));
        }
        write_atomic_beneath(&self.config.root, Path::new(path), content.as_bytes(), mode)
            .map_err(|e| PrivError::Io(format!("写入 {path} 失败: {e}")))
    }

    fn root_target(&self, abs: &str) -> PathBuf {
        self.config.root.join(abs.trim_start_matches('/'))
    }

    async fn apply_dlna(
        &self,
        instance: &str,
        enabled: bool,
        port: u16,
        entries: &[(String, String)],
        inotify: bool,
        friendly_name: &str,
    ) -> Result<(), PrivError> {
        if !matches!(instance, "global" | "cinema" | "photos" | "music") {
            return Err(PrivError::InvalidArgument("DLNA 实例名不合法".into()));
        }
        if port == 0 || friendly_name.trim().is_empty() || friendly_name.chars().count() > 64 || friendly_name.chars().any(char::is_control) {
            return Err(PrivError::InvalidArgument("DLNA 名称或端口不合法".into()));
        }
        let inotify_text = if inotify { "yes" } else { "no" };
        let cache_dir = format!("/var/cache/minidlna-{instance}");
        let log_dir = format!("/var/log/minidlna-{instance}");
        let mut content = format!(
            "# Managed by linasd-priv. Do not edit.\nfriendly_name={friendly_name}\nexpand_wide=yes\ninotify={inotify_text}\nnotify_interval=60\nport={port}\ndb_dir={cache_dir}\nlog_dir={log_dir}\n"
        );
        if enabled {
            if entries.is_empty() || entries.len() > 192 {
                return Err(PrivError::InvalidArgument("DLNA 媒体目录条目数量必须为 1–192 个".into()));
            }
            for (kind, dir) in entries {
                if !matches!(kind.as_str(), "V" | "P" | "A") {
                    return Err(PrivError::InvalidArgument("DLNA 媒体类型必须是 V、P 或 A".into()));
                }
                let clean = dir.trim_end_matches('/');
                let valid = clean.len() >= 2 && clean.len() <= 512
                    && clean.starts_with('/')
                    && !clean.chars().any(char::is_control)
                    && Path::new(clean).components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
                if !valid {
                    return Err(PrivError::InvalidArgument(format!("DLNA 目录路径不合法: {dir}")));
                }
                content.push_str(&format!("media_dir={kind},{clean}\n"));
            }
        }
        let conf_path = format!("/etc/minidlna-{instance}.conf");
        write_atomic_beneath(&self.config.root, Path::new(&conf_path), content.as_bytes(), 0o644)
            .map_err(|e| PrivError::Io(format!("写入 {conf_path} 失败: {e}")))?;
        // 清理本实例索引缓存，促使 MiniDLNA 按新配置重建；global 实例同时清理旧版单实例路径。
        let mut caches = vec![self.root_target(&format!("{cache_dir}/files.db"))];
        if instance == "global" { caches.push(self.root_target("/var/cache/minidlna/files.db")); }
        for cache in caches {
            match fs::remove_file(&cache) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(PrivError::Io(format!("清理 minidlna 索引缓存失败: {e}"))),
            }
        }
        let unit = format!("linas-dlna@{instance}.service");
        let s = &self.config.systemctl_path;
        if enabled {
            let (ok, _, stderr) = Self::run(s, &["enable".into(), unit.clone()], 30).await?;
            if !ok { return Err(PrivError::Dependency(format!("启用 {unit} 失败: {stderr}"))); }
            let (ok, _, stderr) = Self::run(s, &["restart".into(), unit.clone()], 60).await?;
            if !ok { return Err(PrivError::Dependency(format!("重启 {unit} 失败: {stderr}"))); }
        } else {
            let (ok, _, stderr) = Self::run(s, &["disable".into(), "--now".into(), unit.clone()], 60).await?;
            if !ok { return Err(PrivError::Dependency(format!("停用 {unit} 失败: {stderr}"))); }
        }
        // 旧版单实例服务若曾启用，首轮应用新实例配置时停用，避免它抢占默认 8200 端口或覆盖新配置。
        if instance == "global" {
            let _ = Self::run(s, &["disable".into(), "--now".into(), "minidlna.service".into()], 30).await;
        }
        Ok(())
    }

    async fn get_dlna_status(&self, instance: &str) -> String {
        if !matches!(instance, "global" | "cinema" | "photos" | "music") {
            return "unknown".into();
        }
        let unit = format!("linas-dlna@{instance}.service");
        match Self::run(&self.config.systemctl_path, &["is-active".into(), unit], 10).await {
            Ok((ok, stdout, _)) => match stdout.trim() {
                "active" => "active".into(),
                "inactive" | "failed" | "activating" => stdout.trim().to_string(),
                _ => if ok { "active".into() } else { "inactive".into() },
            },
            Err(_) => "unknown".into(),
        }
    }
}

#[derive(Clone)]
pub struct PrivService {
    config: Arc<PrivConfig>,
    ops: Arc<Mutex<()>>,
}

impl PrivService {
    pub fn new(config: PrivConfig) -> Self {
        Self {
            config: Arc::new(config),
            ops: Arc::new(Mutex::new(())),
        }
    }

    fn etc_dir(&self) -> PathBuf {
        self.config.root.join("etc")
    }

    fn localtime_path(&self) -> PathBuf {
        self.etc_dir().join("localtime")
    }

    fn timezone_path(&self) -> PathBuf {
        self.etc_dir().join("timezone")
    }

    fn validate_timezone(&self, timezone: &str) -> Result<PathBuf, PrivError> {
        if timezone.is_empty()
            || timezone.len() > 64
            || timezone.starts_with('/')
            || timezone.contains("..")
            || timezone.contains('\\')
            || timezone.contains('\0')
        {
            return Err(PrivError::InvalidArgument("时区名称非法".into()));
        }
        let root = fs::canonicalize(&self.config.zoneinfo_dir)
            .map_err(|e| PrivError::InvalidArgument(format!("tzinfo 目录不可用: {e}")))?;
        let candidate = self.config.zoneinfo_dir.join(timezone);
        let canonical = fs::canonicalize(&candidate)
            .map_err(|_| PrivError::InvalidArgument("时区不存在于系统 tzdata".into()))?;
        if !canonical.starts_with(&root) || !canonical.is_file() {
            return Err(PrivError::InvalidArgument("时区路径越界或不是文件".into()));
        }
        Ok(candidate)
    }

    pub fn ping(&self) -> String {
        format!("linasd-priv {}", env!("CARGO_PKG_VERSION"))
    }

    pub fn get_timezone(&self) -> Result<String, PrivError> {
        let link = self.localtime_path();
        if let Ok(meta) = fs::symlink_metadata(&link)
            && meta.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&link)
        {
            let target_str = target.to_string_lossy();
            let zone_root = self.config.zoneinfo_dir.to_string_lossy();
            let prefix = format!("{}/", zone_root.trim_end_matches('/'));
            if let Some(tz) = target_str.strip_prefix(&prefix)
                && self.validate_timezone(tz).is_ok()
            {
                return Ok(tz.to_string());
            }
        }
        if let Ok(content) = fs::read_to_string(self.timezone_path()) {
            let tz = content.trim();
            if !tz.is_empty() && self.validate_timezone(tz).is_ok() {
                return Ok(tz.to_string());
            }
        }
        Ok("UTC".into())
    }

    pub fn set_timezone(&self, timezone: &str) -> Result<(), PrivError> {
        let target = self.validate_timezone(timezone)?;
        let etc = self.etc_dir();
        fs::create_dir_all(&etc).map_err(|e| PrivError::Io(format!("创建 /etc 失败: {e}")))?;
        let tmp_link = etc.join(format!(".localtime.tmp.{}", std::process::id()));
        match fs::remove_file(&tmp_link) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PrivError::Io(format!("清理临时链接失败: {e}"))),
        }
        symlink(&target, &tmp_link).map_err(|e| PrivError::Io(format!("创建时区链接失败: {e}")))?;
        if let Err(e) = fs::rename(&tmp_link, self.localtime_path()) {
            let _ = fs::remove_file(&tmp_link);
            return Err(PrivError::Io(format!("替换 /etc/localtime 失败: {e}")));
        }
        let tmp_tz = etc.join(format!(".timezone.tmp.{}", std::process::id()));
        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = fs::File::create(&tmp_tz)?;
            file.write_all(timezone.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::set_permissions(&tmp_tz, fs::Permissions::from_mode(0o644))?;
            fs::rename(&tmp_tz, self.timezone_path())?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_tz);
            return Err(PrivError::Io(format!("写入 /etc/timezone 失败: {e}")));
        }
        Ok(())
    }

    async fn run(
        program: &Path,
        args: &[String],
        timeout_secs: u64,
    ) -> Result<(bool, String, String), PrivError> {
        let output = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            tokio::process::Command::new(program)
                .args(args)
                .env("LC_ALL", "C")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| PrivError::Dependency(format!("{} 执行超时", program.display())))?
        .map_err(|e| PrivError::Dependency(format!("无法执行 {}: {e}", program.display())))?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }

    async fn set_ntp(&self, enabled: bool, servers: Vec<String>) -> Result<(), PrivError> {
        validate_ntp_servers(&servers)?;
        let _guard = self.ops.lock().await;
        let config = self.config.clone();
        let target = config.chrony_conf_dir.join("linas.sources");
        let previous = fs::read(&target).ok();
        tokio::task::spawn_blocking(move || write_chrony_config(&config, &servers))
            .await
            .map_err(|e| PrivError::Io(format!("写入 chrony 配置任务失败: {e}")))??;
        let args: Vec<String> = if enabled {
            let enable = match Self::run(&self.config.systemctl_path, &["enable".into(), "chrony".into()], 15).await {
                Ok(result) if result.0 => result,
                Ok(result) => {
                    restore_chrony_config(&self.config, previous);
                    return Err(PrivError::Dependency(format!("启用 chrony 服务失败: {}", command_error(&result))));
                }
                Err(error) => {
                    restore_chrony_config(&self.config, previous);
                    return Err(error);
                }
            };
            let _ = enable;
            vec!["restart".into(), "chrony".into()]
        } else {
            vec!["disable".into(), "--now".into(), "chrony".into()]
        };
        let result = match Self::run(&self.config.systemctl_path, &args, 15).await {
            Ok(result) if result.0 => result,
            Ok(result) => {
                restore_chrony_config(&self.config, previous);
                return Err(PrivError::Dependency(format!(
                    "{} chrony 服务失败: {}",
                    if enabled { "重启" } else { "停止" },
                    command_error(&result)
                )));
            }
            Err(error) => {
                restore_chrony_config(&self.config, previous);
                return Err(error);
            }
        };
        let _ = result;
        if enabled {
            // 保存后立即触发一次同步；服务器不可达不阻断配置保存，状态由后续查询反映。
            let _ = Self::run(&self.config.chronyc_path, &["-n".into(), "makestep".into()], 5).await;
        }
        Ok(())
    }

    async fn get_ntp_status(&self) -> String {
        let tracking = Self::run(&self.config.chronyc_path, &["-n".into(), "tracking".into()], 5).await;
        let (tracking_ok, leap_status, offset_seconds, ref_time, error) = match tracking {
            Ok((true, stdout, _)) => {
                let parsed = parse_tracking(&stdout);
                (true, parsed.0, parsed.1, parsed.2, None)
            }
            Ok((false, stdout, stderr)) => (
                false,
                None,
                None,
                None,
                Some(truncate(format!("{stdout} {stderr}").trim(), 300)),
            ),
            Err(e) => (false, None, None, None, Some(e.to_string())),
        };
        let (mut sources_total, mut sources_reachable) = (0i64, 0i64);
        if let Ok((true, stdout, _)) =
            Self::run(&self.config.chronyc_path, &["-n".into(), "sources".into()], 5).await
        {
            (sources_total, sources_reachable) = parse_sources(&stdout);
        }
        json!({
            "tracking_ok": tracking_ok,
            "leap_status": leap_status,
            "offset_seconds": offset_seconds,
            "ref_time": ref_time,
            "sources_total": sources_total,
            "sources_reachable": sources_reachable,
            "error": error,
        })
        .to_string()
    }

    async fn sync_ntp(&self) -> String {
        let _guard = self.ops.lock().await;
        let result = Self::run(&self.config.chronyc_path, &["-n".into(), "makestep".into()], 10).await;
        let (ok, message) = match &result {
            Ok((true, stdout, stderr)) => {
                let combined = format!("{stdout} {stderr}");
                if combined.contains("200") {
                    (true, None)
                } else {
                    (false, Some(truncate(combined.trim(), 300)))
                }
            }
            Ok((false, stdout, stderr)) => {
                (false, Some(truncate(format!("{stdout} {stderr}").trim(), 300)))
            }
            Err(e) => (false, Some(e.to_string())),
        };
        let mut offset_seconds = None;
        if ok
            && let Ok((true, stdout, _)) =
                Self::run(&self.config.chronyc_path, &["-n".into(), "tracking".into()], 5).await
        {
            offset_seconds = parse_tracking(&stdout).1;
        }
        json!({"ok": ok, "offset_seconds": offset_seconds, "message": message}).to_string()
    }

    async fn set_system_time(&self, unix_millis: i64) -> Result<String, PrivError> {
        if !(946_684_800_000..=4_102_444_800_000).contains(&unix_millis) {
            return Err(PrivError::InvalidArgument("时间超出允许范围".into()));
        }
        let _guard = self.ops.lock().await;
        let seconds = unix_millis / 1000;
        let millis = unix_millis.rem_euclid(1000);
        let stamp = format!("@{seconds}.{millis:03}");
        let result = Self::run(&self.config.date_path, &["-u".into(), format!("--set={stamp}")], 10).await?;
        if !result.0 {
            return Err(PrivError::Dependency(format!("设置系统时钟失败: {}", command_error(&result))));
        }
        let rtc_exists = ["dev/rtc0", "dev/rtc"]
            .iter()
            .any(|path| self.config.root.join(path).exists());
        if !rtc_exists {
            return Ok("未检测到 RTC 设备，仅更新系统时钟".into());
        }
        match Self::run(&self.config.hwclock_path, &["--systohc".into()], 10).await {
            Ok((true, _, _)) => Ok(String::new()),
            Ok((false, stdout, stderr)) => Ok(format!(
                "系统时钟已更新，写入 RTC 失败: {}",
                truncate(format!("{stdout} {stderr}").trim(), 200)
            )),
            Err(e) => Ok(format!("系统时钟已更新，写入 RTC 失败: {e}")),
        }
    }
}

#[derive(Clone)]
#[derive(Debug, serde::Deserialize, zbus::zvariant::Type)]
pub struct DlnaConfig {
    pub instance: String,
    pub enabled: bool,
    pub port: u16,
    pub entries: Vec<(String, String)>,
    pub inotify: bool,
    pub friendly_name: String,
}

pub struct PrivInterface {
    service: Arc<PrivService>,
}

impl PrivInterface {
    pub fn new(service: Arc<PrivService>) -> Self {
        Self { service }
    }
}

struct AuthorizedCaller;

impl AuthorizedCaller {
    async fn caller_uid(connection: &Connection, header: &Header<'_>) -> fdo::Result<u32> {
        let sender = header
            .sender()
            .ok_or_else(|| fdo::Error::AccessDenied("缺少调用方身份".into()))?;
        let bus_name = BusName::Unique(sender.to_owned());
        let dbus = zbus::fdo::DBusProxy::new(connection)
            .await
            .map_err(|e| fdo::Error::Failed(format!("D-Bus 代理初始化失败: {e}")))?;
        dbus.get_connection_unix_user(bus_name)
            .await
            .map_err(|e| fdo::Error::AccessDenied(format!("无法校验调用方 UID: {e}")))
    }

    async fn check(
        service: &PrivService,
        connection: &Connection,
        header: &Header<'_>,
    ) -> fdo::Result<()> {
        let uid = Self::caller_uid(connection, header).await?;
        if uid != service.config.allowed_uid {
            tracing::warn!(caller_uid = uid, allowed_uid = service.config.allowed_uid, "拒绝未授权 D-Bus 调用");
            return Err(fdo::Error::AccessDenied("调用方 UID 未被允许".into()));
        }
        Ok(())
    }

    /// 授权 DLNA 调用：主控可操作任意实例；媒体服务 UID 只能操作自身应用实例。
    fn authorize_dlna(service: &PrivService, uid: u32, instance: &str) -> fdo::Result<()> {
        if !matches!(instance, "global" | "cinema" | "photos" | "music") {
            return Err(fdo::Error::InvalidArgs("未知 DLNA 实例".into()));
        }
        if uid == service.config.allowed_uid {
            return Ok(());
        }
        match media_app_for_uid(&service.config, uid) {
            Some(app) if app == instance => Ok(()),
            Some(_) => {
                tracing::warn!(caller_uid = uid, instance, "拒绝媒体服务操作其他应用的 DLNA 实例");
                Err(fdo::Error::AccessDenied("媒体服务只能修改所属应用的 DLNA 实例".into()))
            }
            None => {
                tracing::warn!(caller_uid = uid, "拒绝非媒体服务 UID 调用受限 DLNA 接口");
                Err(fdo::Error::AccessDenied("调用方不是受信任媒体服务".into()))
            }
        }
    }
}

fn media_app_for_uid(config: &PrivConfig, uid: u32) -> Option<&str> {
    config.media_apps.iter().find(|(_, u)| *u == uid).map(|(app, _)| app.as_str())
}

#[interface(name = "org.linas.Priv1")]
impl PrivInterface {
    async fn ping(&self) -> String {
        self.service.ping()
    }

    async fn execute_pipeline(
        &self,
        spec: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let guard = service.ops.lock().await;
        let result = service.execute_pipeline(&spec).await;
        drop(guard);
        result.map_err(Into::into)
    }

    async fn get_timezone(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service.get_timezone().map_err(Into::into)
    }

    async fn set_timezone(
        &self,
        timezone: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let _guard = service.ops.lock().await;
        let worker = service.clone();
        tokio::task::spawn_blocking(move || worker.set_timezone(&timezone))
            .await
            .map_err(|e| fdo::Error::Failed(format!("时区设置任务失败: {e}")))?
            .map_err(Into::into)
    }

    async fn get_ntp_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        Ok(self.service.get_ntp_status().await)
    }

    async fn set_ntp(
        &self,
        enabled: bool,
        servers: Vec<String>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service.set_ntp(enabled, servers).await.map_err(Into::into)
    }

    async fn sync_ntp(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        Ok(self.service.sync_ntp().await)
    }

    async fn set_system_time(
        &self,
        unix_millis: i64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service.set_system_time(unix_millis).await.map_err(Into::into)
    }

    async fn execute(
        &self,
        program: String,
        args: Vec<String>,
        stdin: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let guard = service.ops.lock().await;
        let stdin = if stdin.is_empty() { None } else { Some(stdin.as_str()) };
        let result = service.execute_program(&program, &args, stdin).await;
        drop(guard);
        result.map_err(Into::into)
    }

    async fn wipe_device(
        &self,
        program: String,
        args: Vec<String>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let guard = service.ops.lock().await;
        let result = service.execute_wipe(&program, &args).await;
        drop(guard);
        result.map_err(Into::into)
    }

    async fn write_file(
        &self,
        path: String,
        content: String,
        mode: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let _guard = service.ops.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || service.write_privileged_file(&path, &content, mode))
            .await
            .map_err(|e| fdo::Error::Failed(format!("写入任务失败: {e}")))?
            .map_err(Into::into)
    }

    async fn get_dlna_status(
        &self,
        instance: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        let uid = AuthorizedCaller::caller_uid(connection, &header).await?;
        AuthorizedCaller::authorize_dlna(&self.service, uid, &instance)?;
        Ok(self.service.get_dlna_status(&instance).await)
    }

    async fn apply_dlna(
        &self,
        cfg: DlnaConfig,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        let uid = AuthorizedCaller::caller_uid(connection, &header).await?;
        AuthorizedCaller::authorize_dlna(&self.service, uid, &cfg.instance)?;
        let service = self.service.clone();
        let guard = service.ops.lock().await;
        let result = service.apply_dlna(&cfg.instance, cfg.enabled, cfg.port, &cfg.entries, cfg.inotify, &cfg.friendly_name).await;
        drop(guard);
        result.map_err(Into::into)
    }
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn command_error((_, stdout, stderr): &(bool, String, String)) -> String {
    let text = format!("{} {}", stdout.trim(), stderr.trim());
    let text = text.trim();
    if text.is_empty() {
        "命令退出状态非 0".into()
    } else {
        truncate(text, 300)
    }
}

fn validate_ntp_servers(servers: &[String]) -> Result<(), PrivError> {
    if servers.is_empty() || servers.len() > 4 {
        return Err(PrivError::InvalidArgument("NTP 服务器数量必须为 1–4 个".into()));
    }
    let mut all_loopback = true;
    for server in servers {
        let is_ip = server.parse::<IpAddr>().ok();
        let is_hostname = is_ip.is_none() && valid_ntp_hostname(server);
        if is_ip.is_none() && !is_hostname {
            return Err(PrivError::InvalidArgument("NTP 服务器必须是纯 IP 地址或域名".into()));
        }
        if let Some(ip) = is_ip {
            if !ip.is_loopback() {
                all_loopback = false;
            }
        } else if !matches!(server.to_ascii_lowercase().as_str(), "localhost" | "localhost.localdomain") {
            all_loopback = false;
        }
    }
    if all_loopback {
        return Err(PrivError::InvalidArgument("NTP 服务器不能全部为本机地址".into()));
    }
    Ok(())
}

fn valid_ntp_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || !value.contains('.') {
        return false;
    }
    if value.bytes().any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.')) {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
    }) {
        return false;
    }
    labels.last().is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn cvt_fd(fd: i32) -> std::io::Result<OwnedFd> {
    if fd < 0 { Err(std::io::Error::last_os_error()) } else {
        // SAFETY: fd 由上方 open/openat 成功返回且尚未交给其他所有者。
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn open_dir_at(parent: RawFd, name: &CStr) -> std::io::Result<OwnedFd> {
    // SAFETY: name 以 NUL 结尾，flags 不依赖外部可变状态。
    cvt_fd(unsafe { libc::openat(parent, name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) })
}

fn c_string(text: &str) -> std::io::Result<CString> {
    CString::new(text).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

/// 在 root 目录内逐级以 O_NOFOLLOW 打开目录并在同一目录 fd 中原子替换目标，防止父目录或目标符号链接逃逸。
fn write_atomic_beneath(root: &Path, abs_target: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let rel = abs_target.strip_prefix("/").map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_os_string()),
            _ => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }
    let file_name = parts.pop().ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let name_c = c_string(&file_name.to_string_lossy())?;
    let root_c = c_string(&root.as_os_str().to_string_lossy())?;
    // SAFETY: root_c 是有效 NUL 结尾路径。
    let root_fd = cvt_fd(unsafe { libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) })?;
    let mut dir = root_fd;
    for part in &parts {
        let comp = c_string(&part.to_string_lossy())?;
        let next = match open_dir_at(dir.as_raw_fd(), &comp) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                // SAFETY: dir 为已打开的目录 fd，comp 为单级目录名。
                let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), comp.as_ptr(), 0o755) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                    return Err(std::io::Error::last_os_error());
                }
                open_dir_at(dir.as_raw_fd(), &comp)?
            }
            Err(e) => return Err(e),
        };
        dir = next;
    }

    // SAFETY: fstatat 目标缓冲有效，仅读取元数据。
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir.as_raw_fd(), name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK || kind != libc::S_IFREG {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) { return Err(err); }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_c = c_string(&format!(".linas.tmp.{}.{}", std::process::id(), seq))?;
    // SAFETY: 在已锁定的目标父目录内创建唯一临时文件。
    let tmp_fd = cvt_fd(unsafe {
        libc::openat(dir.as_raw_fd(), tmp_c.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW, mode)
    })?;
    let mut file = fs::File::from(tmp_fd);
    let write_result = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_result {
        // SAFETY: tmp_c 位于 dir 目录内。
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp_c.as_ptr(), 0) };
        return Err(e);
    }
    // SAFETY: renameat 原子替换目录项本身，不解引用目标符号链接。
    let rc = unsafe { libc::renameat(dir.as_raw_fd(), tmp_c.as_ptr(), dir.as_raw_fd(), name_c.as_ptr()) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: 仅清理刚创建的临时文件。
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp_c.as_ptr(), 0) };
        return Err(err);
    }
    // SAFETY: dir 是已打开的目录 fd。
    unsafe { libc::fsync(dir.as_raw_fd()) };
    Ok(())
}

fn write_atomic_mode(target: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".linas.tmp.{}", std::process::id()));
    let result = (|| -> Result<(), std::io::Error> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, target)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_atomic(target: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic_mode(target, content, 0o644)
}

fn write_chrony_config(config: &PrivConfig, servers: &[String]) -> Result<(), PrivError> {
    let mut content = String::from("# Managed by LINAS linasd-priv. Do not edit.\n");
    for server in servers {
        content.push_str(&format!("server {server} iburst\n"));
    }
    write_atomic(&config.chrony_conf_dir.join("linas.sources"), content.as_bytes())
        .map_err(|e| PrivError::Io(format!("写入 chrony 配置失败: {e}")))
}

fn restore_chrony_config(config: &PrivConfig, previous: Option<Vec<u8>>) {
    let target = config.chrony_conf_dir.join("linas.sources");
    let result = match previous {
        Some(content) => write_atomic(&target, &content),
        None => match fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    };
    if let Err(error) = result {
        tracing::error!(%error, "恢复 chrony 配置失败");
    }
}

fn parse_tracking(output: &str) -> (Option<String>, Option<f64>, Option<String>) {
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
                let number = value.split_whitespace().next().and_then(|v| v.parse::<f64>().ok());
                offset = number.map(|v| if value.contains("slow of") { -v } else { v });
            }
            "Ref time (UTC)" => ref_time = Some(value.to_string()),
            _ => {}
        }
    }
    (leap, offset, ref_time)
}

fn parse_sources(output: &str) -> (i64, i64) {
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

pub async fn serve(
    config: PrivConfig,
    bus_address: Option<&str>,
) -> Result<Connection, Box<dyn std::error::Error + Send + Sync>> {
    let service = Arc::new(PrivService::new(config));
    let interface = PrivInterface::new(service);
    let builder = match bus_address {
        Some(address) => zbus::connection::Builder::address(address)?,
        None => zbus::connection::Builder::system()?,
    };
    let connection = builder
        .name("org.linas.Priv1")?
        .serve_at("/org/linas/Priv1", interface)?
        .build()
        .await?;
    Ok(connection)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn config(root: PathBuf) -> PrivConfig {
        PrivConfig {
            chrony_conf_dir: root.join("etc/chrony/conf.d"),
            root,
            zoneinfo_dir: PathBuf::from("/usr/share/zoneinfo"),
            allowed_uid: unsafe { libc::getuid() },
            media_apps: vec![("cinema".into(), 4242), ("photos".into(), 4243)],
            chronyc_path: PathBuf::from("/usr/bin/chronyc"),
            systemctl_path: PathBuf::from("/usr/bin/systemctl"),
            date_path: PathBuf::from("/usr/bin/date"),
            hwclock_path: PathBuf::from("/usr/sbin/hwclock"),
        }
    }

    #[test]
    fn timezone_set_get_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let service = PrivService::new(config(dir.path().to_path_buf()));
        assert_eq!(service.get_timezone().unwrap(), "UTC");

        service.set_timezone("Asia/Shanghai").unwrap();
        let link = dir.path().join("etc/localtime");
        let target = fs::read_link(&link).unwrap();
        assert!(target.ends_with("Asia/Shanghai"));
        assert_eq!(fs::read_to_string(dir.path().join("etc/timezone")).unwrap(), "Asia/Shanghai\n");
        assert_eq!(service.get_timezone().unwrap(), "Asia/Shanghai");

        for bad in ["", "../etc/passwd", "/etc/passwd", "Mars/Olympus", "Asia/..", "Asia\\Shanghai"] {
            assert!(service.set_timezone(bad).is_err(), "{bad} should be rejected");
        }
        assert_eq!(service.get_timezone().unwrap(), "Asia/Shanghai");

        service.set_timezone("America/New_York").unwrap();
        assert_eq!(service.get_timezone().unwrap(), "America/New_York");
    }

    #[test]
    fn ntp_validation_and_parsing() {
        assert!(validate_ntp_servers(&["pool.ntp.org".into()]).is_ok());
        assert!(validate_ntp_servers(&["192.0.2.10".into(), "time.example.com".into()]).is_ok());
        for bad in [
            vec![],
            vec!["localhost".into()],
            vec!["127.0.0.1".into(), "::1".into()],
            vec!["http://pool.ntp.org".into()],
            vec!["pool.ntp.org:123".into()],
            vec!["bad host".into()],
            vec!["a".into()],
            vec!["pool.ntp.org".into(), "a.example".into(), "b.example".into(), "c.example".into(), "d.example".into()],
        ] {
            assert!(validate_ntp_servers(&bad).is_err(), "{bad:?} should be rejected");
        }
        let tracking = "Reference ID    : 7F7F0101 (localhost)\nLeap status     : Normal\nSystem time     : 0.001500000 seconds fast of NTP time\nRef time (UTC)  : Mon Dec 21 08:00:00 2026\n";
        let (leap, offset, ref_time) = parse_tracking(tracking);
        assert_eq!(leap.as_deref(), Some("Normal"));
        assert_eq!(offset, Some(0.0015));
        assert_eq!(ref_time.as_deref(), Some("Mon Dec 21 08:00:00 2026"));
        let sources = "MS Name/IP address         Stratum Poll Reach LastRx Last sample\n===============================================================================\n^* 192.0.2.1  2 6 377 10 +1ms\n^? 192.0.2.2  0 6 0 - +0ns\n";
        assert_eq!(parse_sources(sources), (2, 1));
    }

    #[test]
    fn write_file_blocks_parent_symlink_and_protected_pubkey() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc/linas")).unwrap();
        symlink(outside.path(), dir.path().join("etc/linas/linkdir")).unwrap();
        let service = PrivService::new(config(dir.path().to_path_buf()));

        assert!(service.write_privileged_file("/etc/linas/linkdir/escape.conf", "x", 0o644).is_err());
        assert!(!outside.path().join("escape.conf").exists());

        let target_link = dir.path().join("etc/linas/target.conf");
        symlink(outside.path().join("victim"), &target_link).unwrap();
        assert!(service.write_privileged_file("/etc/linas/target.conf", "x", 0o644).is_err());
        assert!(!outside.path().join("victim").exists());

        assert!(service.write_privileged_file("/etc/linas/update.pub", "evil", 0o644).is_err());
        assert!(service.write_privileged_file("/etc/sudoers.d/linas", "x ALL=(ALL) NOPASSWD:ALL", 0o600).is_err());
        assert!(service.write_privileged_file("/etc/linas/normal.conf", "ok=1\n", 0o600).is_ok());
        assert_eq!(fs::read_to_string(dir.path().join("etc/linas/normal.conf")).unwrap(), "ok=1\n");
    }

    #[test]
    fn dd_args_block_regular_file_overwrite_and_shadow_read() {
        let dir = tempfile::tempdir().unwrap();
        let update_root = dir.path().join("updates");
        fs::create_dir_all(&update_root).unwrap();
        let image = update_root.join("rootfs.img");
        fs::write(&image, b"image").unwrap();
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        let args = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert!(validate_dd_args_with_root(&args(&["if=/dev/zero", &format!("of={}", victim.display())]), &update_root).is_err());
        assert!(validate_dd_args_with_root(&args(&["if=/etc/shadow", "of=/dev/null"]), &update_root).is_err());
        assert!(validate_dd_args_with_root(&args(&["if", "/dev/zero", "of=/dev/null"]), &update_root).is_err());
        assert!(validate_dd_args_with_root(&args(&["if=/dev/zero", "of=/dev/null", "iflag=direct", "bs=4096", "count=1"]), &update_root).is_ok());
        assert!(validate_dd_args_with_root(&args(&[&format!("if={}", image.display()), "of=/dev/null", "bs=64M"]), &update_root).is_ok());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[test]
    fn curl_and_openssl_validators_block_file_and_code_primitives() {
        let s = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(validate_curl_args(&s(&["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "Content-Type: application/json", "-d", "{\"a\":1}", "https://example.com/hook"]), None).is_ok());
        for bad in [
            vec!["-s", "-o", "/etc/cron.d/evil", "https://example.com"],
            vec!["-K", "/etc/passwd", "https://example.com"],
            vec!["--trace", "/tmp/trace", "https://example.com"],
            vec!["-T", "/etc/shadow", "smtp://smtp.example.com"],
            vec!["--data-binary", "@/etc/shadow", "https://example.com"],
            vec!["-H", "X-Test: a\r\nX-Evil: 1", "https://example.com"],
            vec!["file:///etc/shadow"],
            vec!["--data-urlencode", "x@/etc/shadow", "https://example.com"],
        ] {
            assert!(validate_curl_args(&s(&bad), None).is_err(), "curl must reject {bad:?}");
        }
        assert!(validate_curl_args(&s(&["-sS", "-K", "-", "https://registry.example.com/v2/"]), Some("user = \"u:p\"\n")).is_ok());
        assert!(validate_curl_args(&s(&["-sS", "-K", "-", "https://registry.example.com/v2/"]), Some("output = \"/tmp/x\"\n")).is_err());

        assert!(validate_openssl_args(&s(&["x509", "-in", "/etc/nginx/tls/linas.crt", "-noout", "-enddate"])).is_ok());
        assert!(validate_openssl_args(&s(&["pkeyutl", "-verify", "-pubin", "-inkey", "/pub", "-rawin", "-in", "/m", "-sigfile", "/s"])).is_ok());
        assert!(validate_openssl_args(&s(&["dgst", "-sha256", "-sign", "/root/key.pem"])).is_err());
        assert!(validate_openssl_args(&s(&["x509", "-in", "/c", "-out", "/usr/lib/linas/update.pub"])).is_err());
        assert!(validate_openssl_args(&s(&["pkeyutl", "-provider", "/tmp/evil.so", "-verify"])).is_err());
    }

    #[test]
    fn dlna_config_dbus_signature_matches_tuple_body() {
        use zbus::zvariant::Type;
        assert_eq!(DlnaConfig::SIGNATURE, <(String, bool, u16, Vec<(String, String)>, bool, String)>::SIGNATURE);
    }

    #[tokio::test]
    async fn dlna_apply_validates_and_media_uid_scope_is_isolated() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::create_dir_all(dir.path().join("bin")).unwrap();
        let script = dir.path().join("bin/fake-systemctl");
        fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$(dirname \"$0\")/calls.log\"\nexit 0\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = config(dir.path().to_path_buf());
        cfg.systemctl_path = script;
        let owner_uid = cfg.allowed_uid;
        assert!(AuthorizedCaller::authorize_dlna(&PrivService::new(cfg.clone()), 4242, "cinema").is_ok());
        assert!(AuthorizedCaller::authorize_dlna(&PrivService::new(cfg.clone()), 4242, "photos").is_err());
        assert!(AuthorizedCaller::authorize_dlna(&PrivService::new(cfg.clone()), 4242, "global").is_err());
        assert!(AuthorizedCaller::authorize_dlna(&PrivService::new(cfg.clone()), owner_uid, "global").is_ok());
        assert!(AuthorizedCaller::authorize_dlna(&PrivService::new(cfg.clone()), 999999, "cinema").is_err());
        assert!(AuthorizedCaller::authorize_dlna(&PrivService::new(cfg.clone()), owner_uid, "../etc").is_err());
        let service = PrivService::new(cfg);
        service.apply_dlna("global", true, 8200, &[("V".into(), "/srv/movies".into())], true, "LINAS NAS").await.unwrap();
        let conf = fs::read_to_string(dir.path().join("etc/minidlna-global.conf")).unwrap();
        assert!(conf.contains("media_dir=V,/srv/movies\n"));
        assert!(conf.contains("db_dir=/var/cache/minidlna-global\n"));
        assert!(conf.contains("port=8200\n"));
        assert!(!conf.contains(".."));
        service.apply_dlna("cinema", true, 8201, &[("V".into(), "/srv/movies".into())], true, "LINAS 影视").await.unwrap();
        let cinema = fs::read_to_string(dir.path().join("etc/minidlna-cinema.conf")).unwrap();
        assert!(cinema.contains("media_dir=V,/srv/movies\n"));
        assert!(cinema.contains("port=8201\n"));
        // 全局配置未被 cinema 实例覆盖
        assert_eq!(fs::read_to_string(dir.path().join("etc/minidlna-global.conf")).unwrap(), conf);
        assert_eq!(service.get_dlna_status("cinema").await, "active");
        assert_eq!(service.get_dlna_status("../bad").await, "unknown");
        let calls = fs::read_to_string(dir.path().join("bin/calls.log")).unwrap();
        assert!(calls.contains("enable linas-dlna@global.service"));
        assert!(calls.contains("restart linas-dlna@cinema.service"));
        assert!(calls.contains("disable --now minidlna.service"));

        assert!(service.apply_dlna("global", true, 8200, &[("V".into(), "/srv/../../etc/passwd".into())], true, "Bad").await.is_err());
        assert_eq!(fs::read_to_string(dir.path().join("etc/minidlna-global.conf")).unwrap(), conf);
        assert!(service.apply_dlna("unknown", true, 8200, &[("V".into(), "/srv/movies".into())], true, "Bad").await.is_err());
        service.apply_dlna("global", false, 8200, &[], true, "LINAS NAS").await.unwrap();
    }
}
