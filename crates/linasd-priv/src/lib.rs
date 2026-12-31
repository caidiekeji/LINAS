//! LINAS 特权代理（root，D-Bus `org.linas.Priv1`）。
//!
//! 架构原则：
//! - 所有命令/路径参数守卫集中在纯函数 `policy` 模块（跨平台可单测）。
//! - 不使用跨子进程的单一全局锁：按资源域/目标路径分键加锁，纯只读查询不加写锁；
//!   一个长时间杀毒扫描、ZFS 复制或整盘擦除不会阻塞时间、网络或配置写入。
//! - 服务端硬超时与客户端超时同源（`policy::exec_timeout_secs` + margin）；
//!   超时、取消（`CancelOperation`）均杀死**整个进程组**并回收子进程。
//! - stdin 写入与 stdout/stderr 读取全部并发执行，输出有界缓存，杜绝管道死锁。

pub mod docker_cfg;
pub mod runtime_domain;
pub mod policy;
pub mod posix;

use std::{
    collections::HashMap,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    sync::{Mutex, OwnedMutexGuard},
};
use zbus::{Connection, fdo, interface, message::Header, names::BusName};

pub use policy::PrivError;
use policy::{
    ARC_HARD_MIN_BYTES, PIPELINE_TIMEOUT_SECS, WIPE_TIMEOUT_SECS, exec_timeout_secs,
    guard_pipeline_stages, guard_program, guard_wipe_args, parse_sources, parse_tracking, truncate,
    validate_ntp_servers, validate_timezone_name, validate_write_request,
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
    /// 测试/镜像构建时可覆盖（默认 `/sys/module/zfs/parameters/zfs_arc_max`）。
    pub zfs_arc_max_path: PathBuf,
    /// 只读读取物理内存总量；默认读取真实 `/proc/meminfo`。
    pub meminfo_path: PathBuf,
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
            Ok(raw) => raw.parse::<u32>().map_err(|_| {
                PrivError::InvalidArgument("LINAS_PRIV_ALLOWED_UID 不是有效 UID".into())
            })?,
            Err(_) => lookup_uid(&root.join("etc/passwd"), "linas")?,
        };
        let chrony_conf_dir = std::env::var_os("LINAS_PRIV_CHRONY_CONF_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("etc/chrony/conf.d"));
        Ok(Self {
            root,
            zoneinfo_dir,
            allowed_uid,
            chrony_conf_dir,
            chronyc_path: env_path("LINAS_PRIV_CHRONYC", "/usr/bin/chronyc"),
            systemctl_path: env_path("LINAS_PRIV_SYSTEMCTL", "/usr/bin/systemctl"),
            date_path: env_path("LINAS_PRIV_DATE", "/usr/bin/date"),
            hwclock_path: env_path("LINAS_PRIV_HWCLOCK", "/usr/sbin/hwclock"),
            zfs_arc_max_path: env_path(
                "LINAS_PRIV_ARC_MAX_PATH",
                "/sys/module/zfs/parameters/zfs_arc_max",
            ),
            meminfo_path: env_path("LINAS_PRIV_MEMINFO", "/proc/meminfo"),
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

// ---------------------------------------------------------------------------
// 分键互斥锁与取消令牌注册表
// ---------------------------------------------------------------------------

#[derive(Default)]
struct KeyedMutex {
    map: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl KeyedMutex {
    async fn lock(&self, key: &str) -> OwnedMutexGuard<()> {
        let arc = {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 256 {
                map.retain(|_, v| Arc::strong_count(v) > 1);
            }
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        arc.lock_owned().await
    }
}

#[derive(Default)]
struct CancelRegistry {
    map: StdMutex<HashMap<String, Arc<AtomicBool>>>,
}

impl CancelRegistry {
    fn register(&self, op_id: &str) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        if !op_id.is_empty() {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 4096 {
                map.retain(|_, v| !v.load(Ordering::SeqCst));
            }
            map.insert(op_id.to_string(), flag.clone());
        }
        flag
    }

    fn cancel(&self, op_id: &str) -> bool {
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = map.get(op_id) {
            flag.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    fn remove(&self, op_id: &str) {
        if !op_id.is_empty() {
            self.map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(op_id);
        }
    }
}

struct CancelGuard<'a> {
    registry: &'a CancelRegistry,
    op_id: String,
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        self.registry.remove(&self.op_id);
    }
}

fn fresh_op_id(counter: &AtomicU64) -> String {
    let n = counter.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("srv-{nanos:x}-{n:x}")
}

/// 返回 `(lock_key, is_read_only)`：只读探测命令不拿写锁，不同资源域互不影响。
fn command_lock_domain(program: &str, args: &[String]) -> Option<String> {
    match program {
        "lsblk" | "blkid" | "findmnt" | "upsc" | "uname" | "sync" | "dumpe2fs" | "smartctl" => {
            if program == "smartctl"
                && args
                    .iter()
                    .any(|a| a.starts_with("-s") || a.starts_with("--smart="))
            {
                return Some("smart".to_string());
            }
            None
        }
        "systemctl" => {
            let sub = args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .unwrap_or("");
            if matches!(
                sub,
                "status"
                    | "is-active"
                    | "is-enabled"
                    | "is-failed"
                    | "list-units"
                    | "list-unit-files"
                    | "show"
            ) {
                None
            } else {
                Some("systemd".to_string())
            }
        }
        "zfs" => {
            let sub = args.first().map(String::as_str).unwrap_or("");
            if matches!(sub, "list" | "get") {
                None
            } else {
                Some("zfs-mut".to_string())
            }
        }
        "zpool" => {
            let sub = args.first().map(String::as_str).unwrap_or("");
            if matches!(sub, "status" | "list" | "iostat") {
                None
            } else {
                Some("pool-mut".to_string())
            }
        }
        "virsh" => {
            let sub = args
                .iter()
                .skip(2)
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .unwrap_or("");
            if matches!(
                sub,
                "domstate"
                    | "vncdisplay"
                    | "domid"
                    | "list"
                    | "dumpxml"
                    | "snapshot-list"
                    | "dominfo"
                    | "version"
            ) {
                None
            } else {
                Some("virsh".to_string())
            }
        }
        "docker" => {
            let sub = args.first().map(String::as_str).unwrap_or("");
            if matches!(sub, "ps" | "images" | "inspect" | "info" | "events") {
                None
            } else {
                Some("docker".to_string())
            }
        }
        "curl" | "dig" | "ping" | "traceroute" | "ss" | "chronyc" => None,
        _ => Some(format!("prog:{program}")),
    }
}

// ---------------------------------------------------------------------------
// 进程组管理与并发 IO 执行器
// ---------------------------------------------------------------------------

fn configure_new_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        CommandExt::process_group(cmd.as_std_mut(), 0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

fn kill_process_groups(pids: &[u32]) {
    #[cfg(unix)]
    for &pid in pids {
        if pid > 0 {
            unsafe {
                libc::killpg(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = pids;
}

async fn terminate_and_reap(children: &mut [Child]) {
    let pids: Vec<u32> = children.iter().filter_map(Child::id).collect();
    kill_process_groups(&pids);
    for child in children.iter_mut() {
        let _ = child.start_kill();
    }
    for child in children.iter_mut() {
        let _ = child.wait().await;
    }
}

async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    out
}

struct CapturedRun {
    ok: bool,
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

/// 执行单个子进程：stdin 写入与 stdout/stderr 读取并发；超时或取消时杀整个进程组并回收。
async fn run_one_capture(
    program: &Path,
    args: &[String],
    stdin: Option<&str>,
    timeout_secs: u64,
    cancel: &Arc<AtomicBool>,
) -> Result<CapturedRun, PrivError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .stdin(if stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    configure_new_process_group(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| PrivError::Dependency(format!("无法执行 {}: {e}", program.display())))?;
    let pgid = child.id().unwrap_or(0);

    let stdin_task = if let Some(text) = stdin.map(str::to_string)
        && let Some(mut pipe) = child.stdin.take()
    {
        Some(tokio::spawn(async move {
            let _ = pipe.write_all(text.as_bytes()).await;
            let _ = pipe.shutdown().await;
        }))
    } else {
        None
    };

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| PrivError::Io("缺少 stdout 管道".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| PrivError::Io("缺少 stderr 管道".into()))?;
    let stdout_task = tokio::spawn(read_capped(stdout_pipe, policy::MAX_CAPTURE_BYTES));
    let stderr_task = tokio::spawn(read_capped(stderr_pipe, policy::MAX_CAPTURE_BYTES));

    let outcome: Result<Result<std::process::ExitStatus, std::io::Error>, ()> =
        tokio::time::timeout(Duration::from_secs(timeout_secs), async {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    status = child.wait() => return Ok(status),
                    _ = ticker.tick() => {
                        if cancel.load(Ordering::SeqCst) {
                            return Err(());
                        }
                    }
                }
            }
        })
        .await
        .map(|inner| inner.map_err(|_| ()))
        .unwrap_or(Err(()));

    let status = match outcome {
        Ok(Ok(status)) => status,
        Ok(Err(_)) => {
            if pgid > 0 {
                kill_process_groups(&[pgid]);
            }
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(PrivError::Dependency(format!(
                "{} 已取消",
                program.display()
            )));
        }
        Err(_) => {
            if pgid > 0 {
                kill_process_groups(&[pgid]);
            }
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(PrivError::Dependency(format!(
                "{} 执行超时",
                program.display()
            )));
        }
    };

    if let Some(t) = stdin_task {
        t.abort();
        let _ = t.await;
    }
    let drain = async move {
        let (o, e) = tokio::join!(stdout_task, stderr_task);
        (o.unwrap_or_default(), e.unwrap_or_default())
    };
    let (stdout_bytes, stderr_bytes) = tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .unwrap_or_else(|_| {
            tracing::warn!("stdout/stderr 读取超时（可能有孙进程持有管道），返回已捕获部分");
            (Vec::new(), Vec::new())
        });

    Ok(CapturedRun {
        ok: status.success(),
        status: status.code(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

fn resolve_system_program(program: &str) -> Result<PathBuf, PrivError> {
    let candidates = [
        format!("/usr/sbin/{program}"),
        format!("/usr/bin/{program}"),
        format!("/sbin/{program}"),
        format!("/bin/{program}"),
        format!("/usr/lib/linas/{program}"),
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
        .ok_or_else(|| PrivError::Dependency(format!("系统未安装 {program}")))
}

#[cfg(unix)]
fn is_block_device(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_block_device()
}

#[cfg(not(unix))]
#[allow(dead_code)]
fn is_block_device(_meta: &fs::Metadata) -> bool {
    false
}

/// 从 `/proc/self/mountinfo` 解析所有挂载文件系统的 `major:minor` 集合。
fn parse_mountinfo_dev_numbers(content: &str) -> std::collections::HashSet<(u32, u32)> {
    let mut out = std::collections::HashSet::new();
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let (_id, _parent, maj_min, _root, mnt) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        );
        let (Some(maj_min), Some(mnt)) = (maj_min, mnt) else {
            continue;
        };
        if mnt.is_empty() {
            continue;
        }
        if let Some((ma, mi)) = maj_min.split_once(':')
            && let (Ok(ma), Ok(mi)) = (ma.parse::<u32>(), mi.parse::<u32>())
        {
            out.insert((ma, mi));
        }
    }
    out
}

/// 目标设备自身及其所有直接分区的 `(major, minor)`（用于拦截“整盘有分区已挂载”的危险擦除/格式化）。
#[cfg(target_os = "linux")]
fn linux_device_and_partition_numbers(
    path: &Path,
    rdev: u64,
) -> Result<Vec<(u32, u32)>, PrivError> {
    let _ = path;
    let mut nums = vec![(libc::major(rdev), libc::minor(rdev))];
    let sys_link = PathBuf::from(format!("/sys/dev/block/{}:{}", nums[0].0, nums[0].1));
    let sys_dir = fs::canonicalize(&sys_link)
        .map_err(|e| PrivError::Io(format!("解析 sysfs 块设备失败: {e}")))?;
    if !sys_dir.join("partition").exists() {
        let entries = fs::read_dir(&sys_dir)
            .map_err(|e| PrivError::Io(format!("读取块设备分区目录失败: {e}")))?;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join("partition").exists()
                && let Ok(dev_text) = fs::read_to_string(p.join("dev"))
                && let Some((ma, mi)) = dev_text.trim().split_once(':')
                && let (Ok(ma), Ok(mi)) = (ma.parse::<u32>(), mi.parse::<u32>())
            {
                nums.push((ma, mi));
            }
        }
    }
    Ok(nums)
}

/// 检查目标块设备（或整盘下任一分区）是否已挂载或用作 swap（基于 rdev，防符号链接别名绕过）。
#[cfg(target_os = "linux")]
fn is_block_device_mounted(path: &Path) -> Result<bool, PrivError> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).map_err(|e| PrivError::Io(format!("读取设备元数据失败: {e}")))?;
    if !is_block_device(&meta) {
        return Err(PrivError::InvalidArgument(format!(
            "目标不是块设备: {}",
            path.display()
        )));
    }
    let nums = linux_device_and_partition_numbers(path, meta.rdev())?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| PrivError::Io(format!("读取 mountinfo 失败: {e}")))?;
    let mounted = parse_mountinfo_dev_numbers(&mounts);
    if nums.iter().any(|n| mounted.contains(n)) {
        return Ok(true);
    }
    // swap 分区不出现在 mountinfo 中，必须查 /proc/swaps。
    if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
        for line in swaps.lines().skip(1) {
            let Some(src) = line.split_whitespace().next() else {
                continue;
            };
            if let Ok(m) = fs::metadata(src)
                && is_block_device(&m)
            {
                let n = (libc::major(m.rdev()), libc::minor(m.rdev()));
                if nums.contains(&n) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
fn is_block_device_mounted(_path: &Path) -> Result<bool, PrivError> {
    Ok(false)
}

#[cfg(target_os = "linux")]
fn linux_parent_disk_dir(major: u32, minor: u32) -> Option<PathBuf> {
    let sys_link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    let real = fs::canonicalize(&sys_link).ok()?;
    if real.join("partition").exists() {
        real.parent().map(Path::to_path_buf)
    } else {
        Some(real)
    }
}

/// 检查是否为承载当前根文件系统/启动/ESP 的系统盘（按 sysfs 整盘目录比较，避免 nvme0n1 前缀误配 nvme0n10）。
#[cfg(target_os = "linux")]
fn is_system_root_device(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::metadata(path) else {
        return true;
    };
    if !is_block_device(&meta) {
        return false;
    }
    let (maj, min) = (libc::major(meta.rdev()), libc::minor(meta.rdev()));
    let Some(target_disk) = linux_parent_disk_dir(maj, min) else {
        return true;
    };
    let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") else {
        return true;
    };
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        if !matches!(fields[4], "/" | "/boot" | "/boot/efi" | "/usr") {
            continue;
        }
        let Some((ma, mi)) = fields[2].split_once(':') else {
            continue;
        };
        if let (Ok(ma), Ok(mi)) = (ma.parse::<u32>(), mi.parse::<u32>())
            && linux_parent_disk_dir(ma, mi).as_ref() == Some(&target_disk)
        {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn is_system_root_device(_path: &Path) -> bool {
    false
}

// ---------------------------------------------------------------------------
// WebDAV bind 挂载视图（替代 `rm -rf` + 软链接；rclone local 后端不跟随软链接）
// ---------------------------------------------------------------------------

/// 纯函数：校验 WebDAV 绑定列表结构、名称、源路径前缀与名称唯一性（跨平台可单测）。
fn validate_webdav_binding_entries(
    bindings: &[(String, String, bool)],
) -> Result<Vec<(String, PathBuf, bool)>, PrivError> {
    if bindings.len() > 512 {
        return Err(PrivError::InvalidArgument(
            "WebDAV 绑定数量超过上限（512）".into(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(bindings.len());
    for (name, source, read_only) in bindings {
        policy::validate_webdav_binding_name(name)?;
        policy::validate_webdav_source_path(source)?;
        if !seen.insert(name.clone()) {
            return Err(PrivError::InvalidArgument(format!(
                "WebDAV 绑定名称重复: {name}"
            )));
        }
        out.push((name.clone(), PathBuf::from(source), *read_only));
    }
    Ok(out)
}

/// 纯函数：解析 `/proc/self/mountinfo` 的挂载点与挂载选项（字段 4 与 5）。
fn parse_mountinfo_mounts(mountinfo: &str) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        out.push((
            PathBuf::from(mountinfo_unescape(fields[4])),
            fields[5].to_string(),
        ));
    }
    out
}

/// 内核 mountinfo 使用八进制 `\040`/`\011`/`\012`/`\134` 转义空白与反斜杠。
fn mountinfo_unescape(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let (a, b, c) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if (b'0'..=b'7').contains(&a)
                && (b'0'..=b'7').contains(&b)
                && (b'0'..=b'7').contains(&c)
            {
                let value = ((a - b'0') as u32) << 6 | ((b - b'0') as u32) << 3 | (c - b'0') as u32;
                out.push(value as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
fn apply_webdav_bindings_linux(
    root: &Path,
    plan: &[(String, PathBuf, bool)],
) -> Result<usize, PrivError> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    // 挂载发生在真实宿主命名空间；禁止 LINAS_PRIV_ROOT 测试根触发真实 mount。
    if root != Path::new("/") {
        return Err(PrivError::Dependency(
            "WebDAV bind 挂载仅允许在系统真实根 (/) 下执行".into(),
        ));
    }
    let base = PathBuf::from("/run/linas/webdav");
    fs::create_dir_all(&base)
        .map_err(|e| PrivError::Io(format!("创建 WebDAV 视图目录失败: {e}")))?;
    set_file_mode(&base, 0o755)
        .map_err(|e| PrivError::Io(format!("设置 WebDAV 视图目录权限失败: {e}")))?;

    let read_mounts = || -> Result<Vec<(PathBuf, String)>, PrivError> {
        let text = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| PrivError::Io(format!("读取 mountinfo 失败: {e}")))?;
        Ok(parse_mountinfo_mounts(&text)
            .into_iter()
            .filter(|(p, _)| p.parent() == Some(base.as_path()))
            .collect())
    };
    let unmount = |path: &Path| -> Result<(), PrivError> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| PrivError::InvalidArgument("挂载点含 NUL".into()))?;
        if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(PrivError::Io(format!(
                    "卸载旧 WebDAV 视图 {} 失败: {err}",
                    path.display()
                )));
            }
        }
        Ok(())
    };

    let mut existing = read_mounts()?;
    existing.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (path, _) in &existing {
        unmount(path)?;
    }
    if !read_mounts()?.is_empty() {
        return Err(PrivError::Io("卸载旧 WebDAV 视图后仍有残留子挂载".into()));
    }

    let expected: std::collections::HashSet<&str> =
        plan.iter().map(|(n, _, _)| n.as_str()).collect();
    let entries =
        fs::read_dir(&base).map_err(|e| PrivError::Io(format!("读取 WebDAV 视图目录失败: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| PrivError::Io(format!("遍历视图目录失败: {e}")))?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| PrivError::Io(format!("读取视图项元数据失败: {e}")))?;
        if expected.contains(file_name.as_str())
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            continue;
        }
        if meta.file_type().is_symlink() || !meta.is_dir() {
            fs::remove_file(&path).map_err(|e| {
                PrivError::Io(format!("清理视图非目录项 {} 失败: {e}", path.display()))
            })?;
        } else {
            // 仅删除空目录：绝不递归删除，防止卸载后暴露或误删底层用户数据。
            fs::remove_dir(&path).map_err(|e| {
                PrivError::Io(format!(
                    "视图目录 {} 非空或无法移除（拒绝 rm -rf）: {e}",
                    path.display()
                ))
            })?;
        }
    }

    let mut mounted: Vec<PathBuf> = Vec::new();
    let rollback = |mounted: &mut Vec<PathBuf>| {
        for path in mounted.iter().rev() {
            if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
                unsafe {
                    libc::umount2(c.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
        mounted.clear();
    };
    for (name, src, read_only) in plan {
        let dst = base.join(name);
        fs::create_dir(&dst).map_err(|e| {
            rollback(&mut mounted);
            PrivError::Io(format!("创建 WebDAV 挂载点 {} 失败: {e}", dst.display()))
        })?;
        let dst_meta = fs::symlink_metadata(&dst).map_err(|e| {
            rollback(&mut mounted);
            PrivError::Io(format!("检查挂载点失败: {e}"))
        })?;
        if dst_meta.file_type().is_symlink() || !dst_meta.file_type().is_dir() {
            rollback(&mut mounted);
            return Err(PrivError::Io(format!(
                "WebDAV 挂载点 {} 不是安全目录",
                dst.display()
            )));
        }
        let src_c = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| PrivError::InvalidArgument("源路径含 NUL".into()))?;
        let dst_c = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| PrivError::InvalidArgument("挂载点含 NUL".into()))?;
        if unsafe {
            libc::mount(
                src_c.as_ptr(),
                dst_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null_mut(),
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            rollback(&mut mounted);
            return Err(PrivError::Io(format!(
                "bind 挂载 {} -> {} 失败: {err}",
                src.display(),
                dst.display()
            )));
        }
        mounted.push(dst.clone());
        if *read_only
            && unsafe {
                libc::mount(
                    std::ptr::null(),
                    dst_c.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
                    std::ptr::null_mut(),
                )
            } != 0
        {
            let err = std::io::Error::last_os_error();
            rollback(&mut mounted);
            return Err(PrivError::Io(format!(
                "WebDAV 视图 {} 重挂载为只读失败: {err}",
                dst.display()
            )));
        }
    }

    // 挂载后自检：内核实际挂载点集合与只读标志必须与计划完全一致，否则回滚。
    let actual = read_mounts()?;
    let actual_map: std::collections::HashMap<PathBuf, String> = actual.into_iter().collect();
    for (name, _, read_only) in plan {
        let dst = base.join(name);
        let Some(opts) = actual_map.get(&dst) else {
            rollback(&mut mounted);
            return Err(PrivError::Io(format!(
                "WebDAV 视图 {} 挂载后自检未在 mountinfo 中出现",
                dst.display()
            )));
        };
        if *read_only && !opts.split(',').any(|o| o == "ro") {
            rollback(&mut mounted);
            return Err(PrivError::Io(format!(
                "WebDAV 只读视图 {} 自检未处于 ro 状态",
                dst.display()
            )));
        }
    }
    if actual_map.len() != plan.len() {
        rollback(&mut mounted);
        return Err(PrivError::Io("WebDAV 挂载后存在计划外挂载点".into()));
    }
    Ok(mounted.len())
}

#[cfg(not(target_os = "linux"))]
fn apply_webdav_bindings_linux(
    _root: &Path,
    _plan: &[(String, PathBuf, bool)],
) -> Result<usize, PrivError> {
    Err(PrivError::Dependency(
        "WebDAV bind 挂载视图仅在 Linux 平台支持".into(),
    ))
}

// ---------------------------------------------------------------------------
// 安全原子写入（Linux 使用 openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS + dirfd renameat）
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn open_dir_beneath(
    parent_fd: libc::c_int,
    name: &std::ffi::CString,
) -> std::io::Result<libc::c_int> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent_fd,
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        ) as libc::c_int
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        // 内核不支持 openat2（ENOSYS）时交由调用方回退；其它错误（EXDEV/ELOOP/EACCES）一律上抛。
        Err(err)
    } else {
        Ok(fd)
    }
}

#[cfg(target_os = "linux")]
fn atomic_write_secure(
    root: &Path,
    abs_rel: &str,
    content: &[u8],
    mode: u32,
) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{FromRawFd, OwnedFd};
    let rel = abs_rel.trim_start_matches('/');
    let mut comps: Vec<&std::ffi::OsStr> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if comps.is_empty() || comps.len() != Path::new(rel).components().count() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "非法路径组件",
        ));
    }
    let leaf_os = comps.pop().unwrap_or_default();
    let leaf_c = std::ffi::CString::new(leaf_os.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"))?;

    let root_c = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"))?;
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let mut openat2_supported = true;

    for comp in &comps {
        let cname = std::ffi::CString::new(comp.as_bytes()).unwrap_or_default();
        match open_dir_beneath(std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd), &cname) {
            Ok(fd) => {
                dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
            }
            // 父目录尚未存在时按需创建，与非 Linux 回退实现保持同一语义。mkdirat 相对当前
            // dirfd，且随后的 open_dir_beneath 仍带 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS，
            // 创建出的目录不会越出 root，也不能借符号链接逃逸。
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                let parent_raw = std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd);
                if unsafe { libc::mkdirat(parent_raw, cname.as_ptr(), 0o755) } != 0 {
                    let mkdir_err = std::io::Error::last_os_error();
                    // 非并发场景下 EEXIST 表示目录已被其它路径创建，继续按目录打开即可。
                    if mkdir_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(mkdir_err);
                    }
                }
                let fd = open_dir_beneath(
                    std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd),
                    &cname,
                )?;
                dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                openat2_supported = false;
                break;
            }
            Err(e) => return Err(e),
        }
    }

    let tmp_name = format!(".linas.tmp.{}.{}", std::process::id(), fresh_tmp_counter());
    let tmp_c = std::ffi::CString::new(tmp_name.as_str()).unwrap_or_default();

    if !openat2_supported {
        // 回退：逐段 lstat 拒绝符号链接，并确认 canonicalize 仍在 root 下（写入仍用 dirfd rename 保证原子性）。
        let mut cur = root.to_path_buf();
        let root_canon = fs::canonicalize(root)?;
        for comp in &comps {
            cur.push(comp);
            let m = match fs::symlink_metadata(&cur) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // 与 openat2 主路径一致：父目录缺失时按需创建，创建后重新取元数据做类型校验。
                    fs::create_dir(&cur)?;
                    fs::symlink_metadata(&cur)?
                }
                Err(e) => return Err(e),
            };
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "父目录包含符号链接或非目录",
                ));
            }
            let dir_c = std::ffi::CString::new(comp.as_bytes()).unwrap_or_default();
            let fd = unsafe {
                libc::openat(
                    std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd),
                    dir_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        }
        let cur_canon = fs::canonicalize(&cur)?;
        if !cur_canon.starts_with(&root_canon) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "父目录越界",
            ));
        }
    } else {
        let _ = &dir_fd;
    }

    let dirfd_raw = std::os::unix::io::AsRawFd::as_raw_fd(&dir_fd);
    let fd = unsafe {
        libc::openat(
            dirfd_raw,
            tmp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        file.sync_all()?;
        // 若目标位置是符号链接，拒绝替换（不跟随、也不覆盖链接本身）。
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dirfd_raw,
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "拒绝覆盖符号链接",
            ));
        }
        if unsafe { libc::renameat(dirfd_raw, tmp_c.as_ptr(), dirfd_raw, leaf_c.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })();
    if write_res.is_err() {
        unsafe { libc::unlinkat(dirfd_raw, tmp_c.as_ptr(), 0) };
    } else if let Ok(dir_file) = fs::File::open(
        root.join(abs_rel.trim_start_matches('/'))
            .parent()
            .unwrap_or(root),
    ) {
        let _ = dir_file.sync_all();
    }
    write_res
}

fn fresh_tmp_counter() -> u64 {
    use std::sync::atomic::AtomicU64;
    static CTR: AtomicU64 = AtomicU64::new(1);
    CTR.fetch_add(1, Ordering::Relaxed)
}

fn set_file_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

fn fresh_counter(seq: &AtomicU64) -> u64 {
    seq.fetch_add(1, Ordering::Relaxed)
}

#[cfg(not(target_os = "linux"))]
fn atomic_write_secure(
    root: &Path,
    abs_rel: &str,
    content: &[u8],
    mode: u32,
) -> std::io::Result<()> {
    let target = root.join(abs_rel.trim_start_matches('/'));
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "拒绝写入符号链接",
        ));
    }
    let parent = target.parent().unwrap_or(root);
    fs::create_dir_all(parent)?;
    let root_canon = fs::canonicalize(root)?;
    let parent_canon = fs::canonicalize(parent)?;
    if !parent_canon.starts_with(&root_canon) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "父目录越界",
        ));
    }
    let tmp = parent.join(format!(
        ".linas.tmp.{}.{}",
        std::process::id(),
        fresh_tmp_counter()
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        set_file_mode(&tmp, mode)?;
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PrivService 业务实现
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct PrivService {
    config: Arc<PrivConfig>,
    locks: Arc<KeyedMutex>,
    cancels: Arc<CancelRegistry>,
    seq: Arc<AtomicU64>,
}

impl PrivService {
    pub fn new(config: PrivConfig) -> Self {
        Self {
            config: Arc::new(config),
            locks: Arc::new(KeyedMutex::default()),
            cancels: Arc::new(CancelRegistry::default()),
            seq: Arc::new(AtomicU64::new(1)),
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
        validate_timezone_name(timezone)?;
        let root = fs::canonicalize(&self.config.zoneinfo_dir)
            .map_err(|e| PrivError::InvalidArgument(format!("tzdata 目录不可用: {e}")))?;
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
        #[cfg(unix)]
        {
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
        let tmp_link = etc.join(format!(
            ".localtime.tmp.{}.{}",
            std::process::id(),
            fresh_counter(&self.seq)
        ));
        let _ = fs::remove_file(&tmp_link);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &tmp_link)
                .map_err(|e| PrivError::Io(format!("创建时区链接失败: {e}")))?;
        }
        #[cfg(not(unix))]
        {
            fs::write(&tmp_link, target.to_string_lossy().as_bytes())
                .map_err(|e| PrivError::Io(format!("写入时区文件失败: {e}")))?;
        }
        if let Err(e) = fs::rename(&tmp_link, self.localtime_path()) {
            let _ = fs::remove_file(&tmp_link);
            return Err(PrivError::Io(format!("替换 /etc/localtime 失败: {e}")));
        }
        let tz_tmp = etc.join(format!(
            ".timezone.tmp.{}.{}",
            std::process::id(),
            fresh_counter(&self.seq)
        ));
        let write_result = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tz_tmp)?;
            file.write_all(timezone.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            set_file_mode(&tz_tmp, 0o644)?;
            fs::rename(&tz_tmp, self.timezone_path())?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tz_tmp);
            return Err(PrivError::Io(format!("写入 /etc/timezone 失败: {e}")));
        }
        Ok(())
    }

    async fn run_simple(
        program: &Path,
        args: &[String],
        timeout_secs: u64,
    ) -> Result<(bool, String, String), PrivError> {
        let cancel = Arc::new(AtomicBool::new(false));
        run_one_capture(program, args, None, timeout_secs, &cancel)
            .await
            .map(|r| (r.ok, r.stdout, r.stderr))
    }

    pub async fn set_ntp(&self, enabled: bool, servers: Vec<String>) -> Result<(), PrivError> {
        validate_ntp_servers(&servers)?;
        let _guard = self.locks.lock("domain:time-ntp").await;
        let config = self.config.clone();
        let target = config.chrony_conf_dir.join("linas.sources");
        let previous = fs::read(&target).ok();
        tokio::task::spawn_blocking(move || write_chrony_config(&config, &servers))
            .await
            .map_err(|e| PrivError::Io(format!("写入 chrony 配置任务失败: {e}")))??;
        let args: Vec<String> = if enabled {
            let enable = Self::run_simple(
                &self.config.systemctl_path,
                &["enable".into(), "chrony".into()],
                15,
            )
            .await;
            match enable {
                Ok(r) if r.0 => r,
                Ok(r) => {
                    restore_chrony_config(&self.config, previous);
                    return Err(PrivError::Dependency(format!(
                        "启用 chrony 服务失败: {}",
                        command_error(&r)
                    )));
                }
                Err(e) => {
                    restore_chrony_config(&self.config, previous);
                    return Err(e);
                }
            };
            vec!["restart".into(), "chrony".into()]
        } else {
            vec!["disable".into(), "--now".into(), "chrony".into()]
        };
        match Self::run_simple(&self.config.systemctl_path, &args, 15).await {
            Ok(r) if r.0 => {}
            Ok(r) => {
                restore_chrony_config(&self.config, previous);
                return Err(PrivError::Dependency(format!(
                    "{} chrony 服务失败: {}",
                    if enabled { "重启" } else { "停止" },
                    command_error(&r)
                )));
            }
            Err(e) => {
                restore_chrony_config(&self.config, previous);
                return Err(e);
            }
        }
        if enabled {
            let _ = Self::run_simple(
                &self.config.chronyc_path,
                &["-n".into(), "makestep".into()],
                5,
            )
            .await;
        }
        Ok(())
    }

    async fn get_ntp_status(&self) -> String {
        let tracking = Self::run_simple(
            &self.config.chronyc_path,
            &["-n".into(), "tracking".into()],
            5,
        )
        .await;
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
                Some(truncate(&format!("{stdout} {stderr}"), 300)),
            ),
            Err(e) => (false, None, None, None, Some(e.to_string())),
        };
        let (mut sources_total, mut sources_reachable) = (0i64, 0i64);
        if let Ok((true, stdout, _)) = Self::run_simple(
            &self.config.chronyc_path,
            &["-n".into(), "sources".into()],
            5,
        )
        .await
        {
            (sources_total, sources_reachable) = parse_sources(&stdout);
        }
        json!({
            "tracking_ok": tracking_ok, "leap_status": leap_status, "offset_seconds": offset_seconds,
            "ref_time": ref_time, "sources_total": sources_total, "sources_reachable": sources_reachable, "error": error,
        }).to_string()
    }

    async fn sync_ntp(&self) -> String {
        let _guard = self.locks.lock("domain:time-ntp").await;
        let result = Self::run_simple(
            &self.config.chronyc_path,
            &["-n".into(), "makestep".into()],
            10,
        )
        .await;
        let (ok, message) = match &result {
            Ok((true, stdout, stderr)) => {
                let combined = format!("{stdout} {stderr}");
                if combined.contains("200") {
                    (true, None)
                } else {
                    (false, Some(truncate(combined.trim(), 300)))
                }
            }
            Ok((false, stdout, stderr)) => (
                false,
                Some(truncate(format!("{stdout} {stderr}").trim(), 300)),
            ),
            Err(e) => (false, Some(e.to_string())),
        };
        let mut offset_seconds = None;
        if ok
            && let Ok((true, stdout, _)) = Self::run_simple(
                &self.config.chronyc_path,
                &["-n".into(), "tracking".into()],
                5,
            )
            .await
        {
            offset_seconds = parse_tracking(&stdout).1;
        }
        json!({"ok": ok, "offset_seconds": offset_seconds, "message": message}).to_string()
    }

    async fn set_system_time(&self, unix_millis: i64) -> Result<String, PrivError> {
        if !(946_684_800_000..=4_102_444_800_000).contains(&unix_millis) {
            return Err(PrivError::InvalidArgument("时间超出允许范围".into()));
        }
        let _guard = self.locks.lock("domain:time-ntp").await;
        let seconds = unix_millis / 1000;
        let millis = unix_millis.rem_euclid(1000);
        let stamp = format!("@{seconds}.{millis:03}");
        let result = Self::run_simple(
            &self.config.date_path,
            &["-u".into(), format!("--set={stamp}")],
            10,
        )
        .await?;
        if !result.0 {
            return Err(PrivError::Dependency(format!(
                "设置系统时钟失败: {}",
                command_error(&result)
            )));
        }
        let rtc_exists = ["dev/rtc0", "dev/rtc"]
            .iter()
            .any(|p| self.config.root.join(p).exists());
        if !rtc_exists {
            return Ok("未检测到 RTC 设备，仅更新系统时钟".into());
        }
        match Self::run_simple(&self.config.hwclock_path, &["--systohc".into()], 10).await {
            Ok((true, _, _)) => Ok(String::new()),
            Ok((false, stdout, stderr)) => Ok(format!(
                "系统时钟已更新，写入 RTC 失败: {}",
                truncate(format!("{stdout} {stderr}").trim(), 200)
            )),
            Err(e) => Ok(format!("系统时钟已更新，写入 RTC 失败: {e}")),
        }
    }

    fn mem_total_bytes(&self) -> u64 {
        fs::read_to_string(&self.config.meminfo_path)
            .ok()
            .and_then(|raw| {
                raw.lines()
                    .find(|line| line.starts_with("MemTotal:"))
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .map(|kib| kib.saturating_mul(1024))
            .unwrap_or(1024 * 1024 * 1024)
    }

    pub fn set_zfs_arc_max(&self, bytes: u64) -> Result<u64, PrivError> {
        let total = self.mem_total_bytes();
        if bytes != 0 && (bytes < ARC_HARD_MIN_BYTES || bytes > total) {
            return Err(PrivError::InvalidArgument(format!(
                "zfs_arc_max 必须在 64 MiB 与物理内存（{total} 字节）之间"
            )));
        }
        let path = &self.config.zfs_arc_max_path;
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            return Err(PrivError::Dependency(format!(
                "ZFS ARC 参数路径不可用: {}（内核未加载 zfs 模块？）",
                path.display()
            )));
        }
        fs::write(path, bytes.to_string())
            .map_err(|e| PrivError::Io(format!("写入 {} 失败: {e}", path.display())))?;
        Ok(bytes)
    }

    pub async fn sync_webdav_bindings(
        &self,
        bindings: Vec<(String, String, bool)>,
    ) -> Result<String, PrivError> {
        let _guard = self.locks.lock("domain:webdav-bindings").await;
        let entries = validate_webdav_binding_entries(&bindings)?;
        let mut plan = Vec::with_capacity(entries.len());
        for (name, source, read_only) in entries {
            let canon = fs::canonicalize(&source).map_err(|e| {
                PrivError::InvalidArgument(format!(
                    "WebDAV 源目录 {} 不可访问: {e}",
                    source.display()
                ))
            })?;
            if !canon.is_dir() {
                return Err(PrivError::InvalidArgument(format!(
                    "WebDAV 源路径 {} 不是目录",
                    canon.display()
                )));
            }
            let canon_str = canon
                .to_str()
                .ok_or_else(|| PrivError::InvalidArgument("WebDAV 源路径非 UTF-8".into()))?;
            policy::validate_webdav_source_path(canon_str).map_err(|e| {
                PrivError::InvalidArgument(format!(
                    "WebDAV 源目录解析后越界 {}: {e}",
                    canon.display()
                ))
            })?;
            plan.push((name, canon, read_only));
        }
        let root = self.config.root.clone();
        let count = tokio::task::spawn_blocking(move || apply_webdav_bindings_linux(&root, &plan))
            .await
            .map_err(|e| PrivError::Io(format!("WebDAV 视图同步任务失败: {e}")))??;
        Ok(json!({ "ok": true, "mounted": count }).to_string())
    }

    fn write_privileged_file(&self, path: &str, content: &str, mode: u32) -> Result<(), PrivError> {
        let is_sysfs = validate_write_request(path, content, mode)?;
        if is_sysfs {
            let target = self.config.root.join(path.trim_start_matches('/'));
            let meta = fs::symlink_metadata(&target)
                .map_err(|e| PrivError::Io(format!("sysfs 属性不存在: {e}")))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PrivError::InvalidArgument(
                    "sysfs 目标不是普通属性文件".into(),
                ));
            }
            fs::write(&target, content.as_bytes())
                .map_err(|e| PrivError::Io(format!("写入 sysfs {path} 失败: {e}")))?;
            return Ok(());
        }
        atomic_write_secure(&self.config.root, path, content.as_bytes(), mode)
            .map_err(|e| PrivError::Io(format!("安全原子写入 {path} 失败: {e}")))
    }

    async fn execute_program(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
        op_id: &str,
    ) -> Result<String, PrivError> {
        if args.len() > 128 || args.iter().any(|a| a.len() > 32 * 1024) {
            return Err(PrivError::InvalidArgument(
                "命令参数数量或单参数长度超限".into(),
            ));
        }
        if stdin.map_or(0, str::len) > 1024 * 1024 {
            return Err(PrivError::InvalidArgument(
                "stdin 输入超过 1 MiB 上限".into(),
            ));
        }
        guard_program(program, args)?;
        if program == "blkdiscard" {
            return Err(PrivError::InvalidArgument(
                "blkdiscard 不允许经 Execute 调用（请使用 WipeDevice）".into(),
            ));
        }
        let executable = resolve_system_program(program)?;
        let zpool_mutating_dev = program == "zpool"
            && matches!(
                args.first().map(String::as_str),
                Some("create" | "add" | "replace")
            );
        if matches!(
            program,
            "mkfs.btrfs"
                | "mkfs.ext4"
                | "mkfs.exfat"
                | "mkfs.ntfs"
                | "mkfs.xfs"
                | "wipefs"
                | "mkswap"
        ) || zpool_mutating_dev
        {
            for dev in args
                .iter()
                .filter(|a| a.starts_with("/dev/") && !a.contains('='))
            {
                let dev_path = PathBuf::from(dev);
                if is_system_root_device(&dev_path) {
                    return Err(PrivError::InvalidArgument(format!(
                        "拒绝在系统根分区/启动盘上执行破坏性操作: {dev}"
                    )));
                }
                if is_block_device_mounted(&dev_path)? {
                    return Err(PrivError::InvalidArgument(format!(
                        "目标块设备处于挂载状态，拒绝格式化/擦除: {dev}"
                    )));
                }
            }
        }
        let cancel_flag = self.cancels.register(op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.to_string(),
        };
        let lock_guard = match command_lock_domain(program, args) {
            Some(domain) => Some(self.locks.lock(&domain).await),
            None => None,
        };
        let result = run_one_capture(
            &executable,
            args,
            stdin,
            exec_timeout_secs(program),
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

    async fn execute_pipeline(&self, spec_json: &str, op_id: &str) -> Result<String, PrivError> {
        let root: JsonValue = serde_json::from_str(spec_json)
            .map_err(|e| PrivError::InvalidArgument(format!("管道参数不合法: {e}")))?;
        let stages_json = root
            .get("stages")
            .and_then(|v| v.as_array())
            .ok_or_else(|| PrivError::InvalidArgument("缺少管道阶段".into()))?;
        let mut stages: Vec<(String, Vec<String>)> = Vec::new();
        for item in stages_json {
            let program = item
                .get("program")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args: Vec<String> = item
                .get("args")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if item
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().any(|x| !x.is_string()))
                .unwrap_or(true)
            {
                return Err(PrivError::InvalidArgument(
                    "管道阶段 args 必须全部为字符串".into(),
                ));
            }
            stages.push((program, args));
        }
        guard_pipeline_stages(&stages)?;
        self.run_validated_pipeline(stages, op_id).await
    }

    /// 执行已完成参数校验的管道阶段；通用入口必须先过 `guard_pipeline_stages`，
    /// 领域入口（如 `ReplicationTransfer`）则由特权端内部拼参后直接调用。
    async fn run_validated_pipeline(&self, stages: Vec<(String, Vec<String>)>, op_id: &str) -> Result<String, PrivError> {
        let resolve_one = |program: &str| -> Result<PathBuf, PrivError> {
            [
                format!("/usr/sbin/{program}"),
                format!("/usr/bin/{program}"),
                format!("/sbin/{program}"),
                format!("/bin/{program}"),
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .ok_or_else(|| PrivError::Dependency(format!("系统未安装 {program}")))
        };
        let mut exes = Vec::with_capacity(stages.len());
        for (p, _) in &stages {
            exes.push(resolve_one(p)?);
        }

        // 同一接收目标串行，不同复制目标允许并行。
        let lock_key = format!(
            "pipeline:{}",
            stages
                .last()
                .and_then(|s| s.1.last())
                .map(String::as_str)
                .unwrap_or("default")
        );
        let _guard = self.locks.lock(&lock_key).await;
        let cancel_flag = self.cancels.register(op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.to_string(),
        };

        use std::process::Stdio;
        let n = stages.len();
        let capture_last = stages[n - 1].0 == "sha256sum";
        let mut children: Vec<Child> = Vec::with_capacity(n);
        for (i, (st_program, args)) in stages.iter().enumerate() {
            let mut cmd = Command::new(&exes[i]);
            cmd.args(args)
                .env("LC_ALL", "C")
                .kill_on_drop(true)
                .stdin(if i == 0 {
                    Stdio::null()
                } else {
                    Stdio::piped()
                })
                .stdout(if i + 1 == n {
                    if capture_last {
                        Stdio::piped()
                    } else {
                        Stdio::null()
                    }
                } else {
                    Stdio::piped()
                })
                .stderr(Stdio::piped());
            configure_new_process_group(&mut cmd);
            match cmd.spawn() {
                Ok(c) => children.push(c),
                Err(e) => {
                    terminate_and_reap(&mut children).await;
                    return Err(PrivError::Dependency(format!("无法启动 {st_program}: {e}")));
                }
            }
        }

        let mut links = Vec::new();
        for i in 0..n - 1 {
            let Some(mut out) = children[i].stdout.take() else {
                terminate_and_reap(&mut children).await;
                return Err(PrivError::Io("缺少上游 stdout".into()));
            };
            let Some(mut inp) = children[i + 1].stdin.take() else {
                terminate_and_reap(&mut children).await;
                return Err(PrivError::Io("缺少下游 stdin".into()));
            };
            links.push(tokio::spawn(async move {
                let _ = tokio::io::copy(&mut out, &mut inp).await;
                let _ = inp.shutdown().await;
            }));
        }
        let mut errs = Vec::new();
        for child in &mut children {
            let Some(err_pipe) = child.stderr.take() else {
                terminate_and_reap(&mut children).await;
                return Err(PrivError::Io("缺少 stderr 管道".into()));
            };
            errs.push(tokio::spawn(read_capped(
                err_pipe,
                policy::MAX_CAPTURE_BYTES,
            )));
        }
        let last_out_handle = if capture_last {
            let out_pipe = children[n - 1]
                .stdout
                .take()
                .ok_or_else(|| PrivError::Io("缺少末级 stdout".into()))?;
            Some(tokio::spawn(read_capped(out_pipe, 64 * 1024)))
        } else {
            None
        };

        let deadline = std::time::Instant::now() + Duration::from_secs(PIPELINE_TIMEOUT_SECS);
        let mut codes: Vec<Option<i32>> = vec![None; n];
        let mut exited = 0usize;
        loop {
            for i in 0..n {
                if codes[i].is_none()
                    && let Ok(Some(st)) = children[i].try_wait()
                {
                    codes[i] = Some(st.code().unwrap_or(-1));
                    exited += 1;
                }
            }
            if exited == n {
                break;
            }
            if cancel_flag.load(Ordering::SeqCst) || std::time::Instant::now() >= deadline {
                let reason = if cancel_flag.load(Ordering::SeqCst) {
                    "管道已取消"
                } else {
                    "管道执行超时"
                };
                terminate_and_reap(&mut children).await;
                for l in links {
                    l.abort();
                }
                for e in &errs {
                    e.abort();
                }
                if let Some(h) = last_out_handle {
                    h.abort();
                }
                return Err(PrivError::Dependency(reason.to_string()));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        for l in links {
            let _ = tokio::time::timeout(Duration::from_secs(15), l).await;
        }
        let mut err_texts = Vec::new();
        for e in errs {
            let bytes = tokio::time::timeout(Duration::from_secs(10), e)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
            err_texts.push(String::from_utf8_lossy(&bytes).into_owned());
        }
        let mut last_stdout = String::new();
        if let Some(h) = last_out_handle {
            let bytes = tokio::time::timeout(Duration::from_secs(10), h)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
            last_stdout = String::from_utf8_lossy(&bytes).trim().to_string();
        }
        let codes: Vec<i32> = codes.into_iter().map(|c| c.unwrap_or(-1)).collect();
        let ok = codes.iter().all(|c| *c == 0);
        let stderr = err_texts
            .into_iter()
            .enumerate()
            .filter(|(_, s)| !s.trim().is_empty())
            .map(|(i, s)| format!("[{}] {}", stages[i].0, s.trim()))
            .collect::<Vec<_>>()
            .join("\n");
        Ok(json!({"ok": ok, "status": if ok { 0 } else { 1 }, "codes": codes, "stdout": last_stdout, "stderr": stderr}).to_string())
    }

    async fn execute_wipe(
        &self,
        program: &str,
        args: &[String],
        op_id: &str,
    ) -> Result<String, PrivError> {
        let device = guard_wipe_args(program, args)?;
        let device_path = PathBuf::from(&device);
        if is_system_root_device(&device_path) {
            return Err(PrivError::InvalidArgument(format!(
                "拒绝擦除系统根/启动盘: {device}"
            )));
        }
        if is_block_device_mounted(&device_path)? {
            return Err(PrivError::InvalidArgument(format!(
                "目标磁盘仍有挂载分区，拒绝擦除: {device}"
            )));
        }
        #[cfg(target_os = "linux")]
        {
            let name = device.trim_start_matches("/dev/");
            if Path::new(&format!("/sys/class/block/{name}/partition")).exists() {
                return Err(PrivError::InvalidArgument(format!(
                    "目标是分区而非整盘: {device}"
                )));
            }
        }
        let _guard = self.locks.lock(&format!("wipe:{device}")).await;
        let cancel_flag = self.cancels.register(op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.to_string(),
        };
        let exe = resolve_system_program(program)?;
        let run = run_one_capture(&exe, args, None, WIPE_TIMEOUT_SECS, &cancel_flag).await?;
        Ok(
            json!({"ok": run.ok, "status": run.status, "stdout": "", "stderr": run.stderr})
                .to_string(),
        )
    }

    /// 流式写入非活动 A/B 根槽位并在完成后做块设备读回 SHA-256 校验。
    /// 全程在 `spawn_blocking` 中按 4 MiB 块读写，响应取消令牌；失败/取消自动清零首 8 MiB 防止半成品启动。
    async fn write_slot_image(
        &self,
        op_id: &str,
        source_path: &str,
        target_partlabel: &str,
        expected_sha256: &str,
        expected_size: u64,
    ) -> Result<String, PrivError> {
        validate_slot_partlabel(target_partlabel)?;
        if !clean_source_image_path(source_path) {
            return Err(PrivError::InvalidArgument(
                "根镜像源路径必须位于 /system-data/ 更新目录下".into(),
            ));
        }
        if !expected_sha256.chars().all(|c| c.is_ascii_hexdigit())
            || expected_sha256.len() != 64
            || expected_size == 0
        {
            return Err(PrivError::InvalidArgument(
                "expected_sha256 或 expected_size 非法".into(),
            ));
        }
        let target_dev = format!("/dev/disk/by-partlabel/{target_partlabel}");
        let target_path = PathBuf::from(&target_dev);
        let canon = fs::canonicalize(&target_path)
            .map_err(|e| PrivError::Io(format!("目标槽位设备不存在: {e}")))?;
        if is_system_root_device(&canon) || is_block_device_mounted(&canon)? {
            return Err(PrivError::InvalidArgument(
                "目标槽位块设备处于挂载状态或为当前运行系统，拒绝覆写".into(),
            ));
        }
        let expected_sha = expected_sha256.to_ascii_lowercase();
        let cancel_flag = self.cancels.register(op_id);
        let _guard_op = CancelGuard {
            registry: &self.cancels,
            op_id: op_id.to_string(),
        };
        let _guard = self
            .locks
            .lock(&format!("slot-image:{target_partlabel}"))
            .await;
        let canon_src = fs::canonicalize(source_path)
            .map_err(|e| PrivError::Io(format!("源镜像规范化失败: {e}")))?;
        if !canon_src
            .to_string_lossy()
            .starts_with("/system-data/updates/")
            && !canon_src.to_string_lossy().starts_with("/mnt/")
        {
            return Err(PrivError::InvalidArgument(
                "源镜像规范化后越出更新包目录".into(),
            ));
        }
        let cancel_for_task = cancel_flag.clone();
        let expected_clone = expected_sha.clone();

        tokio::task::spawn_blocking(move || {
            write_slot_image_sync(
                &canon_src,
                &canon,
                expected_size,
                &expected_clone,
                &cancel_for_task,
                std::time::Instant::now() + Duration::from_secs(policy::SLOT_WRITE_TIMEOUT_SECS),
            )
        })
        .await
        .map_err(|e| PrivError::Io(format!("槽位写入任务 join 失败: {e}")))?
        .map(|s| s.to_string())
    }

    async fn reset_inactive_slot(&self, target_partlabel: &str) -> Result<String, PrivError> {
        validate_slot_partlabel(target_partlabel)?;
        let target_dev = format!("/dev/disk/by-partlabel/{target_partlabel}");
        let canon = fs::canonicalize(&target_dev)
            .map_err(|e| PrivError::Io(format!("目标槽位设备不存在: {e}")))?;
        if is_system_root_device(&canon) || is_block_device_mounted(&canon)? {
            return Err(PrivError::InvalidArgument(
                "目标槽位处于挂载状态或为当前运行系统，拒绝清理".into(),
            ));
        }
        let _guard = self
            .locks
            .lock(&format!("slot-image:{target_partlabel}"))
            .await;
        tokio::task::spawn_blocking(move || {
            zero_slot_header(&canon)
                .map(|_| json!({"ok": true}).to_string())
                .map_err(|e| PrivError::Io(format!("清理非活动槽首块失败: {e}")))
        })
        .await
        .map_err(|e| PrivError::Io(format!("清理任务 join 失败: {e}")))?
    }

    /// 将设备身份文件（SSH host key、TLS 自签证书）持久化到 `/system-data/system/`。
    /// 使用 `create_new`（O_CREAT|O_EXCL）实现绝不覆盖既有身份，替代外部 `cp -p -n` 进程。
    fn preserve_identity_files(&self) -> String {
        let root = &self.config.root;
        let join_root = |p: &str| {
            if root == Path::new("/") {
                PathBuf::from(p)
            } else {
                root.join(p.trim_start_matches('/'))
            }
        };
        let dirs = [
            "/system-data/system",
            "/system-data/system/nginx-tls",
            "/system-data/system/ssh",
        ];
        for d in dirs {
            let dir = join_root(d);
            if let Err(e) = fs::create_dir_all(&dir) {
                return json!({"ok": false, "copied": 0, "error": format!("创建目录失败 {d}: {e}")}).to_string();
            }
            let _ = set_file_mode(&dir, 0o700);
        }
        let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
        for name in ["linas.crt", "linas.key"] {
            pairs.push((
                join_root(&format!("/etc/nginx/tls/{name}")),
                join_root(&format!("/system-data/system/nginx-tls/{name}")),
            ));
        }
        if let Ok(rd) = fs::read_dir(join_root("/etc/ssh")) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("ssh_host_")
                    && (name.ends_with("_key") || name.ends_with("_key.pub"))
                {
                    let src = entry.path();
                    let dst = join_root(&format!("/system-data/system/ssh/{name}"));
                    pairs.push((src, dst));
                }
            }
        }
        let mut copied = 0usize;
        let mut errors: Vec<String> = Vec::new();
        for (src, dst) in pairs {
            let Ok(meta) = fs::symlink_metadata(&src) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let mut infile = match fs::File::open(&src) {
                Ok(f) => f,
                Err(e) => {
                    errors.push(format!("open {}: {e}", src.display()));
                    continue;
                }
            };
            let mut outfile = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    errors.push(format!("create {}: {e}", dst.display()));
                    continue;
                }
            };
            let mode = file_source_mode(&meta);
            let copy_res = (|| -> std::io::Result<()> {
                std::io::copy(&mut infile, &mut outfile)?;
                outfile.sync_all()?;
                set_file_mode(&dst, mode)?;
                Ok(())
            })();
            match copy_res {
                Ok(()) => copied += 1,
                Err(e) => {
                    errors.push(format!("copy {} -> {}: {e}", src.display(), dst.display()));
                }
            }
        }
        json!({"ok": errors.is_empty(), "copied": copied, "errors": errors}).to_string()
    }
}

fn file_source_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::mode(meta) & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o600
    }
}

fn validate_slot_partlabel(label: &str) -> Result<(), PrivError> {
    if matches!(label, "LINAS_ROOT_A" | "LINAS_ROOT_B") {
        Ok(())
    } else {
        Err(PrivError::InvalidArgument(
            "目标槽位标签仅允许 LINAS_ROOT_A 或 LINAS_ROOT_B".into(),
        ))
    }
}

fn clean_source_image_path(path: &str) -> bool {
    (path.starts_with("/system-data/updates/") || path.starts_with("/mnt/"))
        && !path.contains("..")
        && !path.contains('\0')
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn block_device_capacity(file: &fs::File) -> u64 {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let mut bytes: u64 = 0;
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                0x8008_1272 as libc::c_ulong,
                &mut bytes as *mut u64,
            )
        };
        if rc == 0 && bytes > 0 {
            return bytes;
        }
    }
    file.metadata().map(|m| m.len()).unwrap_or(0)
}

fn zero_slot_header(target: &Path) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).open(target)?;
    let zeros = vec![0u8; 1024 * 1024];
    for _ in 0..8 {
        f.write_all(&zeros)?;
    }
    f.sync_all()
}

fn write_slot_image_sync(
    src: &Path,
    dst: &Path,
    expected_size: u64,
    expected_sha: &str,
    cancel: &Arc<AtomicBool>,
    deadline: std::time::Instant,
) -> Result<JsonValue, PrivError> {
    let src_meta =
        fs::symlink_metadata(src).map_err(|e| PrivError::Io(format!("读取源镜像失败: {e}")))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        return Err(PrivError::InvalidArgument(
            "源根镜像必须是普通文件（非符号链接）".into(),
        ));
    }
    if src_meta.len() != expected_size {
        return Err(PrivError::InvalidArgument(format!(
            "源镜像大小 {} 与清单声明 {} 不一致",
            src_meta.len(),
            expected_size
        )));
    }
    let mut infile =
        fs::File::open(src).map_err(|e| PrivError::Io(format!("打开源镜像失败: {e}")))?;
    let mut outfile = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dst)
        .map_err(|e| PrivError::Io(format!("打开目标块设备失败: {e}")))?;
    let cap = block_device_capacity(&outfile);
    if cap > 0 && cap < expected_size {
        return Err(PrivError::InvalidArgument(format!(
            "目标槽位容量 {cap} 小于镜像 {expected_size}"
        )));
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut written: u64 = 0;
    let write_res: Result<(), String> = (|| {
        while written < expected_size {
            if cancel.load(Ordering::SeqCst) {
                return Err("cancelled".to_string());
            }
            if std::time::Instant::now() > deadline {
                return Err("写入超时（超过 2 小时）".to_string());
            }
            let want = ((expected_size - written).min(buf.len() as u64)) as usize;
            infile
                .read_exact(&mut buf[..want])
                .map_err(|e| format!("读取源镜像失败: {e}"))?;
            outfile
                .write_all(&buf[..want])
                .map_err(|e| format!("写入目标槽位失败: {e}"))?;
            hasher.update(&buf[..want]);
            written += want as u64;
        }
        outfile.sync_all().map_err(|e| format!("刷盘失败: {e}"))?;
        Ok(())
    })();
    if let Err(msg) = write_res {
        let _ = zero_slot_header(dst);
        return Ok(
            json!({"ok": false, "cancelled": msg == "cancelled", "error": msg, "bytes_written": written}),
        );
    }
    let sha_hex = hex_lower(&hasher.finalize());
    if !sha_hex.eq_ignore_ascii_case(expected_sha) {
        let _ = zero_slot_header(dst);
        return Ok(
            json!({"ok": false, "error": "源镜像写入内容 SHA-256 与预期不符", "sha256": sha_hex}),
        );
    }

    // 从块设备读回 expected_size 字节进行独立 SHA-256 校验。
    outfile
        .seek(SeekFrom::Start(0))
        .map_err(|e| PrivError::Io(format!("seek 目标块设备失败: {e}")))?;
    let mut read_hasher = Sha256::new();
    let mut read_done: u64 = 0;
    while read_done < expected_size {
        if cancel.load(Ordering::SeqCst) || std::time::Instant::now() > deadline {
            let _ = zero_slot_header(dst);
            return Ok(
                json!({"ok": false, "cancelled": cancel.load(Ordering::SeqCst), "error": "读回校验期间取消或超时", "bytes_written": written}),
            );
        }
        let want = ((expected_size - read_done).min(buf.len() as u64)) as usize;
        if outfile.read_exact(&mut buf[..want]).is_err() {
            let _ = zero_slot_header(dst);
            return Ok(
                json!({"ok": false, "error": "目标块设备读回失败", "bytes_written": written}),
            );
        }
        read_hasher.update(&buf[..want]);
        read_done += want as u64;
    }
    let readback = hex_lower(&read_hasher.finalize());
    let ok = readback.eq_ignore_ascii_case(expected_sha);
    if !ok {
        let _ = zero_slot_header(dst);
    }
    Ok(json!({"ok": ok, "bytes_written": written, "sha256": sha_hex, "readback_sha256": readback}))
}

fn command_error((ok, stdout, stderr): &(bool, String, String)) -> String {
    let text = format!("{} {}", stdout.trim(), stderr.trim());
    let text = text.trim();
    if text.is_empty() {
        if !ok {
            "命令退出状态非 0".into()
        } else {
            String::new()
        }
    } else {
        truncate(text, 300)
    }
}

fn write_atomic_mode(target: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".linas.tmp.{}.{}",
        std::process::id(),
        fresh_tmp_counter()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        set_file_mode(&tmp, mode)?;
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
    write_atomic(
        &config.chrony_conf_dir.join("linas.sources"),
        content.as_bytes(),
    )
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

// ---------------------------------------------------------------------------
// D-Bus 接口
// ---------------------------------------------------------------------------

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
            tracing::warn!(
                caller_uid = uid,
                allowed_uid = service.config.allowed_uid,
                "拒绝未授权 D-Bus 调用"
            );
            return Err(fdo::Error::AccessDenied("调用方 UID 未被允许".into()));
        }
        Ok(())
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
        let op_id = fresh_op_id(&self.service.seq);
        self.service
            .execute_pipeline(&spec, &op_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "ExecutePipelineCancelable")]
    async fn execute_pipeline_cancelable(
        &self,
        operation_id: String,
        spec: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .execute_pipeline(&spec, &operation_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "CancelOperation")]
    async fn cancel_operation(
        &self,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<()> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service.cancels.cancel(&operation_id);
        Ok(())
    }

    #[zbus(name = "DockerDomainExec")]
    async fn docker_domain_exec(
        &self,
        args: Vec<String>,
        stdin: String,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .docker_domain_exec(args, stdin, operation_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "VirshDomainExec")]
    async fn virsh_domain_exec(
        &self,
        args: Vec<String>,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .virsh_domain_exec(args, operation_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "ReplicationSshRun")]
    async fn replication_ssh_run(
        &self,
        site_json: String,
        zfs_args: Vec<String>,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .replication_ssh_run(site_json, zfs_args, operation_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "ReplicationTransfer")]
    async fn replication_transfer(
        &self,
        direction: String,
        site_json: String,
        send_args: Vec<String>,
        recv_dataset: String,
        limit_kibps: i64,
        resume: bool,
        operation_id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .replication_transfer(direction, site_json, send_args, recv_dataset, limit_kibps, resume, operation_id)
            .await
            .map_err(Into::into)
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
        let _guard = service.locks.lock("domain:time-ntp").await;
        tokio::task::spawn_blocking(move || service.set_timezone(&timezone))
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
        self.service
            .set_ntp(enabled, servers)
            .await
            .map_err(Into::into)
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
        self.service
            .set_system_time(unix_millis)
            .await
            .map_err(Into::into)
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
        let op_id = fresh_op_id(&self.service.seq);
        let stdin = if stdin.is_empty() {
            None
        } else {
            Some(stdin.as_str())
        };
        self.service
            .execute_program(&program, &args, stdin, &op_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "ExecuteCancelable")]
    async fn execute_cancelable(
        &self,
        operation_id: String,
        program: String,
        args: Vec<String>,
        stdin: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let stdin = if stdin.is_empty() {
            None
        } else {
            Some(stdin.as_str())
        };
        self.service
            .execute_program(&program, &args, stdin, &operation_id)
            .await
            .map_err(Into::into)
    }

    async fn wipe_device(
        &self,
        program: String,
        args: Vec<String>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let op_id = fresh_op_id(&self.service.seq);
        self.service
            .execute_wipe(&program, &args, &op_id)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "WipeDeviceCancelable")]
    async fn wipe_device_cancelable(
        &self,
        operation_id: String,
        program: String,
        args: Vec<String>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .execute_wipe(&program, &args, &operation_id)
            .await
            .map_err(Into::into)
    }

    async fn set_zfs_arc_max(
        &self,
        bytes: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<u64> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let _guard = service.locks.lock("domain:arc").await;
        tokio::task::spawn_blocking(move || service.set_zfs_arc_max(bytes))
            .await
            .map_err(|e| fdo::Error::Failed(format!("ARC 上限设置任务失败: {e}")))?
            .map_err(Into::into)
    }

    async fn sync_posix_groups(
        &self,
        req_json: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .sync_posix_groups(&req_json)
            .await
            .map_err(Into::into)
    }

    async fn ensure_posix_user(
        &self,
        spec_json: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .ensure_posix_user(&spec_json)
            .await
            .map_err(Into::into)
    }

    async fn delete_posix_group(
        &self,
        spec_json: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .delete_posix_group(&spec_json)
            .await
            .map_err(Into::into)
    }

    async fn delete_posix_user(
        &self,
        spec_json: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .delete_posix_user(&spec_json)
            .await
            .map_err(Into::into)
    }

    async fn configure_docker_data_root(
        &self,
        data_root: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service.configure_docker_data_root(&data_root).await.map_err(Into::into)
    }

    async fn configure_docker_mirrors(
        &self,
        mirrors: Vec<String>,
        live_restore: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service.configure_docker_mirrors(mirrors, live_restore).await.map_err(Into::into)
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
        let _guard = service.locks.lock(&format!("file:{path}")).await;
        tokio::task::spawn_blocking(move || service.write_privileged_file(&path, &content, mode))
            .await
            .map_err(|e| fdo::Error::Failed(format!("写入任务失败: {e}")))?
            .map_err(Into::into)
    }

    #[zbus(name = "WriteSlotImage")]
    async fn write_slot_image(
        &self,
        operation_id: String,
        source_path: String,
        target_partlabel: String,
        expected_sha256: String,
        expected_size: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .write_slot_image(
                &operation_id,
                &source_path,
                &target_partlabel,
                &expected_sha256,
                expected_size,
            )
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "ResetInactiveSlot")]
    async fn reset_inactive_slot(
        &self,
        target_partlabel: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .reset_inactive_slot(&target_partlabel)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "SyncWebdavBindings")]
    async fn sync_webdav_bindings(
        &self,
        bindings: Vec<(String, String, bool)>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        self.service
            .sync_webdav_bindings(bindings)
            .await
            .map_err(Into::into)
    }

    #[zbus(name = "PreserveIdentityFiles")]
    async fn preserve_identity_files(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<String> {
        AuthorizedCaller::check(&self.service, connection, &header).await?;
        let service = self.service.clone();
        let _guard = service.locks.lock("domain:preserve-identity").await;
        tokio::task::spawn_blocking(move || service.preserve_identity_files())
            .await
            .map_err(|e| fdo::Error::Failed(format!("身份保留任务失败: {e}")))
    }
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

// ---------------------------------------------------------------------------
// 跨平台原生单元测试（Windows 宿主可直接运行）
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn config(root: PathBuf) -> PrivConfig {
        fs::create_dir_all(root.join("proc")).unwrap();
        let zonedir = root.join("usr/share/zoneinfo");
        for tz in ["Asia/Shanghai", "America/New_York"] {
            let p = zonedir.join(tz);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"TZif-test").unwrap();
        }
        #[cfg(unix)]
        let uid = unsafe { libc::getuid() };
        #[cfg(not(unix))]
        let uid = 1000;
        PrivConfig {
            chrony_conf_dir: root.join("etc/chrony/conf.d"),
            root: root.clone(),
            zoneinfo_dir: zonedir,
            allowed_uid: uid,
            chronyc_path: PathBuf::from("chronyc"),
            systemctl_path: PathBuf::from("systemctl"),
            date_path: PathBuf::from("date"),
            hwclock_path: PathBuf::from("hwclock"),
            zfs_arc_max_path: root.join("sys/module/zfs/parameters/zfs_arc_max"),
            meminfo_path: root.join("proc/meminfo"),
        }
    }

    #[test]
    fn set_zfs_arc_max_validates_range_and_writes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path().to_path_buf());
        fs::create_dir_all(cfg.zfs_arc_max_path.parent().unwrap()).unwrap();
        fs::write(&cfg.meminfo_path, "MemTotal:       16384000 kB\n").unwrap();
        let service = PrivService::new(cfg.clone());
        let written = service.set_zfs_arc_max(8 * 1024 * 1024 * 1024).unwrap();
        assert_eq!(written, 8 * 1024 * 1024 * 1024);
        assert_eq!(
            fs::read_to_string(&cfg.zfs_arc_max_path).unwrap(),
            (8u64 * 1024 * 1024 * 1024).to_string()
        );
        assert_eq!(service.set_zfs_arc_max(0).unwrap(), 0);
        assert!(service.set_zfs_arc_max(1024).is_err());
        assert!(service.set_zfs_arc_max(64 * 1024 * 1024 * 1024).is_err());
    }

    #[test]
    fn timezone_set_get_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let service = PrivService::new(config(dir.path().to_path_buf()));
        assert_eq!(service.get_timezone().unwrap(), "UTC");
        service.set_timezone("Asia/Shanghai").unwrap();
        #[cfg(unix)]
        {
            let target = fs::read_link(dir.path().join("etc/localtime")).unwrap();
            assert!(target.ends_with("Asia/Shanghai"));
        }
        assert_eq!(
            fs::read_to_string(dir.path().join("etc/timezone")).unwrap(),
            "Asia/Shanghai\n"
        );
        assert_eq!(service.get_timezone().unwrap(), "Asia/Shanghai");

        for bad in [
            "",
            "../etc/passwd",
            "/etc/passwd",
            "Mars/Olympus",
            "Asia/..",
            "Asia\\Shanghai",
        ] {
            assert!(
                service.set_timezone(bad).is_err(),
                "{bad} should be rejected"
            );
        }
        assert_eq!(service.get_timezone().unwrap(), "Asia/Shanghai");
        service.set_timezone("America/New_York").unwrap();
        assert_eq!(service.get_timezone().unwrap(), "America/New_York");
    }

    #[test]
    fn preserve_identity_files_never_clobbers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::create_dir_all(root.join("etc/nginx/tls")).unwrap();
        fs::write(root.join("etc/ssh/ssh_host_test_key"), b"KEY-1").unwrap();
        fs::write(root.join("etc/ssh/ssh_host_test_key.pub"), b"PUB-1").unwrap();
        fs::write(root.join("etc/nginx/tls/linas.crt"), b"CERT-1").unwrap();
        let service = PrivService::new(config(root.clone()));
        let first: serde_json::Value =
            serde_json::from_str(&service.preserve_identity_files()).unwrap();
        assert_eq!(first["ok"], true);
        assert_eq!(first["copied"], 3);
        assert_eq!(
            fs::read(root.join("system-data/system/ssh/ssh_host_test_key")).unwrap(),
            b"KEY-1"
        );

        // 源变化后再次执行：已存在的身份文件绝不覆盖。
        fs::write(root.join("etc/ssh/ssh_host_test_key"), b"CHANGED").unwrap();
        let second: serde_json::Value =
            serde_json::from_str(&service.preserve_identity_files()).unwrap();
        assert_eq!(second["copied"], 0);
        assert_eq!(
            fs::read(root.join("system-data/system/ssh/ssh_host_test_key")).unwrap(),
            b"KEY-1"
        );
    }

    #[test]
    fn mountinfo_major_minor_colon_parsing_is_exact() {
        let sample = "36 25 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
                      37 36 0:5 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n\
                      38 25 259:1 / /boot/efi rw - vfat /dev/nvme0n1p1 rw\n";
        let set = parse_mountinfo_dev_numbers(sample);
        assert!(set.contains(&(8, 2)));
        assert!(set.contains(&(259, 1)));
        assert!(!set.contains(&(8, 3)));
    }

    #[test]
    fn cancel_registry_and_write_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let registry = CancelRegistry::default();
        let flag = registry.register("op-1");
        assert!(!flag.load(Ordering::SeqCst));
        assert!(registry.cancel("op-1"));
        assert!(flag.load(Ordering::SeqCst));
        assert!(!registry.cancel("nonexistent"));
        registry.remove("op-1");
        assert!(!registry.cancel("op-1"));

        let target = dir.path().join("sub/a.conf");
        atomic_write_secure(dir.path(), "sub/a.conf", b"hello", 0o640).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello");
        atomic_write_secure(dir.path(), "sub/a.conf", b"world", 0o640).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"world");
    }

    #[test]
    fn sysfs_direct_write_uses_no_rename() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path().to_path_buf());
        let service = PrivService::new(cfg.clone());
        let pwm = dir.path().join("sys/class/hwmon/hwmon0/pwm1");
        fs::create_dir_all(pwm.parent().unwrap()).unwrap();
        fs::write(&pwm, b"0").unwrap();
        service
            .write_privileged_file("/sys/class/hwmon/hwmon0/pwm1", "128", 0o644)
            .unwrap();
        assert_eq!(fs::read_to_string(&pwm).unwrap(), "128");
        // 不存在的 sysfs 属性不允许创建普通文件
        assert!(
            service
                .write_privileged_file("/sys/class/hwmon/hwmon0/pwm2", "1", 0o644)
                .is_err()
        );
    }

    #[tokio::test]
    async fn keyed_locks_allow_different_keys_concurrently() {
        let km = Arc::new(KeyedMutex::default());
        let g1 = km.lock("a").await;
        let km2 = km.clone();
        let other = tokio::spawn(async move { km2.lock("b").await });
        let g2 = tokio::time::timeout(Duration::from_secs(1), other)
            .await
            .expect("different lock key must not block")
            .unwrap();
        drop((g1, g2));
    }

    #[test]
    fn webdav_binding_entries_and_mountinfo_parsing() {
        let ok = vec![
            ("docs".into(), "/mnt/tank/docs".into(), true),
            ("share".into(), "/system-data/s".into(), false),
        ];
        assert_eq!(validate_webdav_binding_entries(&ok).unwrap().len(), 2);
        let dup = vec![
            ("a".into(), "/mnt/x".into(), false),
            ("a".into(), "/mnt/y".into(), false),
        ];
        assert!(validate_webdav_binding_entries(&dup).is_err());
        assert!(validate_webdav_binding_entries(&[("a".into(), "/etc".into(), false)]).is_err());
        assert!(validate_webdav_binding_entries(&[("..".into(), "/mnt/x".into(), false)]).is_err());

        let text = "100 1 8:2 /mnt/tank/a\\040b /run/linas/webdav/a\\040b rw,relatime - ext4 /dev/sda2 rw\n\
                    101 1 8:2 /mnt/tank/docs /run/linas/webdav/docs ro,relatime - ext4 /dev/sda2 rw\n\
                    102 1 8:2 / /run/linas/webdav/nested/extra rw - tmpfs tmpfs rw\n";
        assert_eq!(mountinfo_unescape("a\\040b\\134c\\011d"), "a b\\c\td");
        assert_eq!(mountinfo_unescape("keep\\zz9"), "keep\\zz9");
        let mounts = parse_mountinfo_mounts(text);
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].0, PathBuf::from("/run/linas/webdav/a b"));
        let base = Path::new("/run/linas/webdav");
        let direct: Vec<_> = mounts
            .iter()
            .filter(|(p, _)| p.parent() == Some(base))
            .collect();
        assert_eq!(direct.len(), 2);
        assert!(direct[1].1.starts_with("ro"));
    }

    #[tokio::test]
    async fn webdav_sync_refuses_non_root_test_root_without_mounting() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("mnt/tank/docs");
        fs::create_dir_all(&src).unwrap();
        // 非 "/" 的测试根不会触发真实宿主 mount；源 canonicalize 路径也非 /mnt/ 而被拒绝。
        let service = PrivService::new(config(dir.path().to_path_buf()));
        let res = service
            .sync_webdav_bindings(vec![(
                "docs".into(),
                src.to_string_lossy().into_owned(),
                true,
            )])
            .await;
        assert!(res.is_err());
    }
}
