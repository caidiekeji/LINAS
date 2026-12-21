use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::Arc,
};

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
        Ok(Self {
            root,
            zoneinfo_dir,
            allowed_uid,
        })
    }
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
}

impl std::fmt::Display for PrivError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message) | Self::Io(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PrivError {}

impl From<PrivError> for fdo::Error {
    fn from(value: PrivError) -> Self {
        match value {
            PrivError::InvalidArgument(message) => fdo::Error::InvalidArgs(message),
            PrivError::Io(message) => fdo::Error::Failed(message),
        }
    }
}

#[derive(Clone)]
pub struct PrivService {
    config: Arc<PrivConfig>,
}

impl PrivService {
    pub fn new(config: PrivConfig) -> Self {
        Self {
            config: Arc::new(config),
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
        tokio::task::spawn_blocking(move || service.set_timezone(&timezone))
            .await
            .map_err(|e| fdo::Error::Failed(format!("时区设置任务失败: {e}")))?
            .map_err(Into::into)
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


#[cfg(test)]
mod tests {
    use super::*;

    fn config(root: PathBuf) -> PrivConfig {
        PrivConfig {
            root,
            zoneinfo_dir: PathBuf::from("/usr/share/zoneinfo"),
            allowed_uid: unsafe { libc::getuid() },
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
}
