use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

type HmacSha1 = Hmac<Sha1>;

pub fn generate_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    data_encoding::BASE32_NOPAD.encode(&bytes)
}

pub fn code_at(secret: &str, step: u64) -> Result<String, String> {
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.trim().as_bytes())
        .map_err(|_| "TOTP 密钥无法解码".to_string())?;
    let mut mac = HmacSha1::new_from_slice(&key).map_err(|_| "TOTP HMAC 初始化失败".to_string())?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let value = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    Ok(format!("{:06}", value % 1_000_000))
}

pub fn verify(secret: &str, code: &str, last_step: Option<u64>, now_secs: u64) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = now_secs / 30;
    for step in current.saturating_sub(1)..=current + 1 {
        if last_step.is_some_and(|last| step <= last) {
            continue;
        }
        if code_at(secret, step).ok().as_deref() == Some(code) {
            return Some(step);
        }
    }
    None
}

pub fn otpauth_uri(username: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/LINAS:{username}?secret={secret}&issuer=LINAS&algorithm=SHA1&digits=6&period=30"
    )
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        const TABLE: &[u8; 16] = b"0123456789abcdef";
        let bytes = bytes.as_ref();
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(TABLE[(b >> 4) as usize] as char);
            out.push(TABLE[(b & 0x0f) as usize] as char);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(code_at(&secret, 1).unwrap(), "287082");
        assert_eq!(code_at(&secret, 59 / 30).unwrap(), "287082");
    }
}
