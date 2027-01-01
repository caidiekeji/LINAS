use std::{collections::HashSet, fs, path::Path, sync::OnceLock};

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{SaltString, rand_core::OsRng},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use rand::RngCore;
use sha2::{Digest, Sha256};

const RESERVED_USERNAMES: &[&str] = &[
    "root", "system", "admin0", "daemon", "bin", "sys", "sshd", "linas", "guest", "nobody",
];

pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn load_or_create(path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
        }
        if path.exists() {
            let bytes = fs::read(path)?;
            if bytes.len() != 32 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "master key 必须为 32 字节",
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(Self(key));
        }

        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options.open(path)?;
        file.write_all(&key)?;
        file.sync_all()?;
        Ok(Self(key))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn seal(&self, plaintext: &[u8]) -> Result<String, String> {
        let cipher = ChaCha20Poly1305::new((&self.0).into());
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: b"linas-v1",
                },
            )
            .map_err(|_| "加密失败".to_string())?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("v1:{}", URL_SAFE_NO_PAD.encode(combined)))
    }

    pub fn open(&self, sealed: &str) -> Result<Vec<u8>, String> {
        let raw = sealed
            .strip_prefix("v1:")
            .ok_or_else(|| "密文版本不支持".to_string())?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| "密文编码无效".to_string())?;
        if bytes.len() < 12 {
            return Err("密文长度无效".to_string());
        }
        let (nonce, ciphertext) = bytes.split_at(12);
        let cipher = ChaCha20Poly1305::new((&self.0).into());
        cipher
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad: b"linas-v1",
                },
            )
            .map_err(|_| "密文校验失败".to_string())
    }
}

pub fn random_token(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn argon2() -> Argon2<'static> {
    // 集成测试并行启动多个完整应用实例，每个实例会反复做密码哈希。
    // 生产参数（64 MiB / 3 轮）在 2 vCPU CI runner 上会造成 CPU 与内存饱和，表现为用例“卡住”。
    // 仅当显式设置 LINAS_TEST_ARGON2_LOW_COST=1 时降到低成本参数（仅 CI/本地测试使用，
    // 绝不可在生产环境设置）；哈希与校验共用同一套参数，PHC 串自带参数可跨环境校验。
    let low_cost = std::env::var("LINAS_TEST_ARGON2_LOW_COST")
        .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let params = if low_cost {
        Params::new(8 * 1024, 1, 1, Some(32)).expect("valid Argon2id params")
    } else {
        Params::new(64 * 1024, 3, 2, Some(32)).expect("valid Argon2id params")
    };
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| "密码哈希失败".to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .ok()
        .and_then(|parsed| argon2().verify_password(password.as_bytes(), &parsed).ok())
        .is_some()
}

pub fn generate_temp_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..20)
        .map(|_| {
            let idx = (rng.next_u32() as usize) % ALPHABET.len();
            ALPHABET[idx] as char
        })
        .collect()
}

pub fn generate_recovery_code() -> String {
    let mut bytes = [0u8; 5];
    OsRng.fill_bytes(&mut bytes);
    let raw = crate::totp::hex::encode(bytes).to_uppercase();
    format!("{}-{}", &raw[..5], &raw[5..])
}

pub fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(|c| c.to_uppercase())
        .collect()
}

fn weak_passwords() -> &'static HashSet<&'static str> {
    static WEAK: OnceLock<HashSet<&'static str>> = OnceLock::new();
    WEAK.get_or_init(|| {
        include_str!("../assets/weak-passwords.txt")
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .collect()
    })
}

pub fn validate_username(username: &str) -> Result<(), String> {
    let count = username.chars().count();
    if !(1..=32).contains(&count) {
        return Err("用户名长度必须为 1–32 个字符".into());
    }
    let mut chars = username.chars();
    let first = chars.next().expect("non-empty username");
    if !first.is_ascii_lowercase() {
        return Err("用户名必须以小写字母开头".into());
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
    {
        return Err("用户名只能包含小写字母、数字、下划线、点和连字符".into());
    }
    if RESERVED_USERNAMES.contains(&username) {
        return Err("该用户名为系统保留名".into());
    }
    Ok(())
}

pub fn validate_display_name(display_name: &str) -> Result<(), String> {
    let count = display_name.chars().count();
    if !(1..=64).contains(&count) || display_name.trim().is_empty() {
        return Err("显示名长度必须为 1–64 个字符且不能全为空白".into());
    }
    if display_name.chars().next().is_some_and(char::is_control) {
        return Err("显示名不得以控制字符开头".into());
    }
    Ok(())
}

pub fn validate_password(
    password: &str,
    username: &str,
    display_name: &str,
    hostname: &str,
) -> Result<(), String> {
    let count = password.chars().count();
    if !(10..=128).contains(&count) {
        return Err("密码长度必须为 10–128 个字符".into());
    }
    // 密码会写入操作系统账户与 Samba 凭据，禁止控制字符以防换行注入。
    if password.chars().any(char::is_control) {
        return Err("密码不得包含换行或其他控制字符".into());
    }
    let lower = password.to_lowercase();
    if lower == username.to_lowercase()
        || lower == display_name.to_lowercase()
        || lower == hostname.to_lowercase()
    {
        return Err("密码不得等于用户名、显示名或主机名".into());
    }
    if weak_passwords().contains(lower.as_str()) {
        return Err("密码位于常见弱密码列表中，请更换".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip_and_weak_list() {
        let hash = hash_password("Correct-Horse-Battery-9").unwrap();
        assert!(verify_password("Correct-Horse-Battery-9", &hash));
        assert!(!verify_password("wrong-password-123", &hash));
        assert!(validate_password("password", "alice", "Alice", "linas").is_err());
        assert!(validate_password("short", "alice", "Alice", "linas").is_err());
        assert!(validate_password("Alice", "alice", "Alice", "linas").is_err());
        assert!(
            validate_password("A-long-unique-passphrase-42", "alice", "Alice", "linas").is_ok()
        );
    }

    #[test]
    fn seal_roundtrip_and_tamper_rejection() {
        let key = MasterKey::from_bytes([7u8; 32]);
        let sealed = key.seal(b"top-secret").unwrap();
        assert_eq!(key.open(&sealed).unwrap(), b"top-secret");
        let mut tampered = sealed.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(key.open(std::str::from_utf8(&tampered).unwrap()).is_err());
    }
}
