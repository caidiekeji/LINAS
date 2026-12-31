use std::{fs, net::SocketAddr, path::PathBuf};

#[derive(Clone, Debug)]
pub struct Config {
    pub addr: SocketAddr,
    pub data_dir: PathBuf,
    pub cookie_secure: bool,
    pub trust_proxy: bool,
    pub hostname: String,
    pub priv_bus_address: Option<String>,
    pub webauthn_rp_id: String,
    pub webauthn_origins: Vec<String>,
    /// 媒体桥接内部令牌文件。生产由 `LINAS_INTERNAL_TOKEN_FILE` 指定（默认
    /// `/run/linas/internal-api.token`，该目录由镜像 tmpfiles 授权给 linas 用户）；
    /// 测试由 `Config::for_test` 指向各自临时数据目录，避免非 root 进程触碰 /run。
    pub internal_token_file: PathBuf,
}

impl Config {
    pub fn from_env() -> Self {
        let addr = std::env::var("LINASD_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8443".into())
            .parse()
            .expect("LINASD_ADDR must be a socket address");
        let data_dir = std::env::var("LINAS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));
        let cookie_secure = std::env::var("LINAS_COOKIE_SECURE")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let trust_proxy = std::env::var("LINAS_TRUST_PROXY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let hostname = std::env::var("LINAS_HOSTNAME").unwrap_or_else(|_| {
            fs::read_to_string("/etc/hostname")
                .map(|s| s.trim().to_string())
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "linas".into())
        });
        let priv_bus_address = std::env::var("LINAS_PRIV_BUS_ADDRESS")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let webauthn_rp_id = std::env::var("LINAS_WEBAUTHN_RP_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "linas.local".into());
        let webauthn_origins = std::env::var("LINAS_WEBAUTHN_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|v| v.trim().trim_end_matches('/').to_string())
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|values| !values.is_empty())
            .unwrap_or_else(|| vec![format!("https://{webauthn_rp_id}")]);
        let internal_token_file = crate::media_bridge::internal_token_path();
        Self {
            addr,
            data_dir,
            cookie_secure,
            trust_proxy,
            hostname,
            priv_bus_address,
            webauthn_rp_id,
            webauthn_origins,
            internal_token_file,
        }
    }

    pub fn for_test(data_dir: PathBuf) -> Self {
        // 集成测试以非 root 运行，/run/linas 不可写：默认落到该测试自己的临时数据目录；
        // 若测试进程显式设置了 LINAS_INTERNAL_TOKEN_FILE（如 media_apps 需要主控与 appsd 共享
        // 同一令牌），仍以环境变量为准。
        let internal_token_file = std::env::var("LINAS_INTERNAL_TOKEN_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("run").join("internal-api.token"));
        Self {
            addr: "127.0.0.1:0".parse().expect("valid test address"),
            data_dir,
            cookie_secure: false,
            trust_proxy: false,
            hostname: "linas-test".into(),
            priv_bus_address: None,
            webauthn_rp_id: "linas.test".into(),
            webauthn_origins: vec!["https://linas.test".into()],
            internal_token_file,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("linas.db")
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.data_dir.join("keys").join("master.key")
    }
}
