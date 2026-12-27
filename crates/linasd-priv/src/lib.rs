use std::{
    fs,
    io::Write,
    net::IpAddr,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::Arc,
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
        Ok(Self {
            root,
            zoneinfo_dir,
            allowed_uid,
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
    "/etc/systemd/system/", "/run/linas/", "/etc/sudoers.d/", "/usr/local/share/linas/",
    "/etc/sysctl.d/", "/var/lib/linas-samba/", "/etc/minidlna.conf", "/etc/target/", "/etc/mdadm/",
    "/etc/letsencrypt/", "/var/www/linas-acme/", "/etc/wpa_supplicant/",
    "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/systemd/resolved.conf.d/", "/etc/nfs.conf.d/",
    "/sys/class/enclosure/",
    "/sys/bus/pci/devices/",
    "/sys/bus/pci/drivers/vfio-pci/",
];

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
        if capture_last { if let Some(mut out) = children[n - 1].stdout.take() { let mut buf = Vec::new(); let _ = out.read_to_end(&mut buf).await; last_stdout = String::from_utf8_lossy(&buf).trim().to_string(); } }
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
            "nvme" => {
                if args.first().map(String::as_str) != Some("format") { return Err(PrivError::InvalidArgument("nvme 仅允许 format 命令".into())); }
            }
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
        if !path.starts_with('/') || path.contains("..") || path.contains('\0')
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
        let target = self.config.root.join(path.trim_start_matches('/'));
        if let Ok(meta) = fs::symlink_metadata(&target) && meta.file_type().is_symlink() {
            return Err(PrivError::InvalidArgument("拒绝写入符号链接".into()));
        }
        write_atomic_mode(&target, content.as_bytes(), mode)
            .map_err(|e| PrivError::Io(format!("写入 {path} 失败: {e}")))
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
                Some(truncate(&format!("{stdout} {stderr}").trim().to_string(), 300)),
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
    async fn check(
        service: &PrivService,
        connection: &Connection,
        header: &Header<'_>,
    ) -> fdo::Result<()> {
        let sender = header
            .sender()
            .ok_or_else(|| fdo::Error::AccessDenied("缺少调用方身份".into()))?;
        let bus_name = BusName::Unique(sender.to_owned());
        let dbus = zbus::fdo::DBusProxy::new(connection)
            .await
            .map_err(|e| fdo::Error::Failed(format!("D-Bus 代理初始化失败: {e}")))?;
        let uid = dbus
            .get_connection_unix_user(bus_name)
            .await
            .map_err(|e| fdo::Error::AccessDenied(format!("无法校验调用方 UID: {e}")))?;
        if uid != service.config.allowed_uid {
            tracing::warn!(caller_uid = uid, allowed_uid = service.config.allowed_uid, "拒绝未授权 D-Bus 调用");
            return Err(fdo::Error::AccessDenied("调用方 UID 未被允许".into()));
        }
        Ok(())
    }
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
}
