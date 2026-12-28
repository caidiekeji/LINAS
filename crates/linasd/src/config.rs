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
    pub internal_socket: PathBuf,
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
        let internal_socket = std::env::var("LINAS_INTERNAL_SOCKET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/linas/internal.sock"));
        Self {
            addr,
            data_dir,
            cookie_secure,
            trust_proxy,
            hostname,
            priv_bus_address,
            webauthn_rp_id,
            webauthn_origins,
            internal_socket,
        }
    }

    pub fn for_test(data_dir: PathBuf) -> Self {
        let internal_socket = data_dir.join("internal.sock");
        Self {
            addr: "127.0.0.1:0".parse().expect("valid test address"),
            data_dir,
            cookie_secure: false,
            trust_proxy: false,
            hostname: "linas-test".into(),
            priv_bus_address: None,
            webauthn_rp_id: "linas.test".into(),
            webauthn_origins: vec!["https://linas.test".into()],
            internal_socket,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("linas.db")
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.data_dir.join("keys").join("master.key")
    }
}
