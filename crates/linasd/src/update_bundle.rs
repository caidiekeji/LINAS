//! Signed online-update manifest parsing and validation.
//! The manifest format is intentionally strict: every artifact that can reach a
//! block device or the ESP must carry its own SHA-256, and the manifest itself is
//! authenticated by `manifest.sig` before any field is trusted.

use std::path::Path;

use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub file: String,
    pub sha256: String,
    pub size: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateManifest {
    pub format: u32,
    pub version: String,
    pub channel: String,
    pub notes: String,
    pub published_at: String,
    /// Artifact downloaded over HTTPS (compressed root image or raw ext4).
    pub root_image: Artifact,
    pub root_compression: Option<String>,
    /// Raw ext4 image that is actually written to the inactive root slot.
    pub root_raw: Artifact,
    pub uki_a: Artifact,
    pub uki_b: Artifact,
}

fn hex_sha(value: Option<&Value>, field: &str) -> Result<String, String> {
    let sha = value
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} 必须是 64 位 SHA-256"));
    }
    Ok(sha)
}

pub fn safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && Path::new(name).file_name().and_then(|n| n.to_str()) == Some(name)
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn artifact_from(value: &Value, field: &str) -> Result<Artifact, String> {
    let file = value
        .get("file")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !safe_asset_name(&file) {
        return Err(format!("{field}.file 不是合法文件名"));
    }
    let sha256 = hex_sha(value.get("sha256"), &format!("{field}.sha256"))?;
    let size = match value.get("size") {
        Some(v) if !v.is_null() => Some(
            v.as_u64()
                .ok_or_else(|| format!("{field}.size 必须是非负整数"))?,
        ),
        _ => None,
    };
    Ok(Artifact { file, sha256, size })
}

pub fn parse_manifest(text: &str) -> Result<UpdateManifest, String> {
    let doc: Value =
        serde_json::from_str(text).map_err(|e| format!("manifest.json 不是合法 JSON：{e}"))?;
    if !doc.is_object() {
        return Err("manifest.json 根节点必须是对象".into());
    }
    let format = doc.get("format").and_then(Value::as_u64).unwrap_or(1) as u32;
    if format != 2 {
        return Err(format!(
            "不支持的更新清单格式 {format}；仅支持签名的 format 2 更新包"
        ));
    }
    let version = doc
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err("manifest.version 缺失或包含非法字符".into());
    }
    let channel = doc
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or("stable")
        .to_string();
    if !matches!(channel.as_str(), "stable" | "beta") {
        return Err("manifest.channel 只允许 stable 或 beta".into());
    }
    let notes = doc
        .get("notes")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(4096)
        .collect();
    let published_at = doc
        .get("published_at")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let root_name = doc.get("root_image").and_then(Value::as_str).unwrap_or("");
    if !safe_asset_name(root_name) {
        return Err("manifest.root_image 不是合法文件名".into());
    }
    let root_image = Artifact {
        file: root_name.to_string(),
        sha256: hex_sha(doc.get("root_image_sha256"), "root_image_sha256")?,
        size: match doc.get("root_image_size") {
            Some(v) if !v.is_null() => Some(v.as_u64().ok_or("root_image_size 必须是非负整数")?),
            _ => None,
        },
    };
    let compression = match doc
        .get("root_image_compression")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "" | "none" => None,
        "zstd" => Some("zstd".to_string()),
        "gzip" => Some("gzip".to_string()),
        other => return Err(format!("不支持的根镜像压缩格式：{other}")),
    };

    let raw_name = doc
        .get("root_image_raw")
        .and_then(Value::as_str)
        .unwrap_or("rootfs.ext4");
    if !safe_asset_name(raw_name) {
        return Err("manifest.root_image_raw 不是合法文件名".into());
    }
    let raw_size = match doc.get("root_image_raw_size") {
        Some(v) if !v.is_null() => v
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("root_image_raw_size 必须是正整数")?,
        _ => return Err("manifest.root_image_raw_size 缺失".into()),
    };
    let root_raw = Artifact {
        file: raw_name.to_string(),
        sha256: hex_sha(doc.get("root_image_raw_sha256"), "root_image_raw_sha256")?,
        size: Some(raw_size),
    };
    if root_raw.file == root_image.file {
        return Err("root_image 与 root_image_raw 不能同名".into());
    }

    let uki = doc
        .get("uki")
        .and_then(Value::as_object)
        .ok_or("manifest.uki 必须是包含 A/B 的对象")?;
    let uki_a_doc = uki
        .get("A")
        .or_else(|| uki.get("a"))
        .ok_or("manifest.uki 缺少 A 槽 UKI")?;
    let uki_b_doc = uki
        .get("B")
        .or_else(|| uki.get("b"))
        .ok_or("manifest.uki 缺少 B 槽 UKI")?;
    let uki_a = artifact_from(uki_a_doc, "uki.A")?;
    let uki_b = artifact_from(uki_b_doc, "uki.B")?;
    if uki_a.file == uki_b.file {
        return Err("A/B 槽 UKI 不能共用同一个文件（各槽 UKI 启动自己的 root PARTLABEL）".into());
    }
    if uki_a.file == root_image.file
        || uki_b.file == root_image.file
        || uki_a.file == root_raw.file
        || uki_b.file == root_raw.file
    {
        return Err("UKI 与根镜像文件名冲突".into());
    }

    Ok(UpdateManifest {
        format,
        version,
        channel,
        notes,
        published_at,
        root_image,
        root_compression: compression,
        root_raw,
        uki_a,
        uki_b,
    })
}

impl UpdateManifest {
    pub fn uki_for_slot(&self, slot: &str) -> &Artifact {
        if slot.eq_ignore_ascii_case("B") {
            &self.uki_b
        } else {
            &self.uki_a
        }
    }

    pub fn artifacts(&self) -> Vec<&Artifact> {
        vec![&self.root_image, &self.uki_a, &self.uki_b]
    }

    pub fn total_download_bytes(&self) -> u64 {
        self.root_image
            .size
            .unwrap_or(0)
            .saturating_add(self.uki_a.size.unwrap_or(0))
            .saturating_add(self.uki_b.size.unwrap_or(0))
    }
}

pub fn validate_https_url(url: &str) -> bool {
    url.len() <= 2048
        && url.starts_with("https://")
        && !url.contains(char::is_whitespace)
        && !url.contains('?')
        && !url.contains('#')
        && !url.contains('\0')
}

pub fn sibling_signature_url(manifest_url: &str) -> Result<String, String> {
    if !validate_https_url(manifest_url) {
        return Err("更新清单地址必须是 https:// URL，且不能包含查询参数或片段".into());
    }
    let slash = manifest_url.rfind('/').ok_or("更新清单地址缺少文件名")?;
    if slash < "https://".len() || slash + 1 >= manifest_url.len() {
        return Err("更新清单地址缺少文件名".into());
    }
    Ok(format!("{}manifest.sig", &manifest_url[..=slash]))
}

pub fn resolve_asset_url(manifest_url: &str, file: &str) -> Result<String, String> {
    if !validate_https_url(manifest_url) {
        return Err("更新清单地址必须是 https:// URL，且不能包含查询参数或片段".into());
    }
    if !safe_asset_name(file) {
        return Err("更新包文件名不合法".into());
    }
    let slash = manifest_url.rfind('/').ok_or("更新清单地址缺少目录")?;
    if slash < "https://".len() {
        return Err("更新清单地址缺少目录".into());
    }
    let resolved = format!("{}{}", &manifest_url[..=slash], file);
    if !validate_https_url(&resolved) {
        return Err("更新包地址不合法".into());
    }
    Ok(resolved)
}

pub fn version_tuple(v: &str) -> Vec<u64> {
    v.trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(4)
        .filter_map(|s| s.parse().ok())
        .collect()
}

pub fn version_newer(candidate: &str, current: &str) -> bool {
    if candidate.trim().is_empty() {
        return false;
    }
    let a = version_tuple(candidate);
    let b = version_tuple(current);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest_json() -> String {
        json!({
            "format": 2,
            "version": "0.1.0.42",
            "channel": "beta",
            "notes": "test",
            "published_at": "2026-12-27T00:00:00Z",
            "root_image": "linas-rootfs-0.1.0.42.ext4.zst",
            "root_image_compression": "zstd",
            "root_image_sha256": "a".repeat(64),
            "root_image_size": 1234,
            "root_image_raw": "rootfs.ext4",
            "root_image_raw_sha256": "b".repeat(64),
            "root_image_raw_size": 4096,
            "uki": {
                "A": {"file": "linas-a-0.1.0.42.efi", "sha256": "c".repeat(64), "size": 10},
                "B": {"file": "linas-b-0.1.0.42.efi", "sha256": "d".repeat(64), "size": 11}
            }
        })
        .to_string()
    }

    #[test]
    fn parses_signed_v2_manifest_with_per_slot_uki() {
        let m = parse_manifest(&manifest_json()).unwrap();
        assert_eq!(m.version, "0.1.0.42");
        assert_eq!(m.root_compression.as_deref(), Some("zstd"));
        assert_eq!(m.root_raw.size, Some(4096));
        assert_eq!(m.uki_for_slot("A").file, "linas-a-0.1.0.42.efi");
        assert_eq!(m.uki_for_slot("b").file, "linas-b-0.1.0.42.efi");
        assert_eq!(m.total_download_bytes(), 1234 + 10 + 11);
    }

    #[test]
    fn rejects_legacy_and_traversal_manifests() {
        let legacy = json!({"version": "0.2.0", "root_image": "root.img", "sha256": "a".repeat(64), "uki": "linas-a.efi"}).to_string();
        assert!(parse_manifest(&legacy).unwrap_err().contains("format 2"));
        let mut doc: Value = serde_json::from_str(&manifest_json()).unwrap();
        doc["root_image"] = json!("../root.img");
        assert!(
            parse_manifest(&doc.to_string())
                .unwrap_err()
                .contains("root_image")
        );
        let mut doc: Value = serde_json::from_str(&manifest_json()).unwrap();
        doc["uki"]["B"]["file"] = json!("same.efi");
        doc["uki"]["A"]["file"] = json!("same.efi");
        assert!(
            parse_manifest(&doc.to_string())
                .unwrap_err()
                .contains("不能共用")
        );
    }

    #[test]
    fn resolves_assets_relative_to_manifest_and_rejects_non_https() {
        let base = "https://github.com/caidiekeji/LINAS/releases/download/latest/manifest.json";
        assert_eq!(
            sibling_signature_url(base).unwrap(),
            "https://github.com/caidiekeji/LINAS/releases/download/latest/manifest.sig"
        );
        assert_eq!(
            resolve_asset_url(base, "linas-a-1.efi").unwrap(),
            "https://github.com/caidiekeji/LINAS/releases/download/latest/linas-a-1.efi"
        );
        assert!(resolve_asset_url("http://example.com/manifest.json", "a.efi").is_err());
        assert!(resolve_asset_url(base, "../a.efi").is_err());
        assert!(resolve_asset_url("https://example.com/manifest.json?token=x", "a.efi").is_err());
    }

    #[test]
    fn compares_four_part_versions() {
        assert!(version_newer("0.1.0.42", "0.1.0"));
        assert!(version_newer("0.1.0.43", "0.1.0.42"));
        assert!(!version_newer("0.1.0.42", "0.1.0.42"));
        assert!(version_newer("v0.2.0", "0.1.0.42"));
        assert!(!version_newer("0.1.0", "0.1.0.42"));
    }
}
