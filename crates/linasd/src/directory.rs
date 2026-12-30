use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, iso_now, new_id, priv_exec, priv_write_file, require_cap,
        row_opt_str, row_str,
    },
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn nf(trace: &str, what: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        format!("{what}不存在"),
    )
}
fn dir_err(trace: &str, code: &str, title: &str, detail: impl Into<String>) -> ApiError {
    ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, code, title, detail)
}
fn dberr(trace: &str) -> ApiError {
    internal(trace)
}
fn escape_filter(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            c if c.is_control() => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("\\{b:02x}"))
                }
            }
            c => out.push(c),
        }
    }
    out
}
fn valid_dn(input: &str) -> bool {
    let s = input.trim();
    !s.is_empty()
        && s.len() <= 512
        && !s.contains('\0')
        && s.chars().all(|c| !c.is_control())
        && s.contains('=')
}
fn valid_filter(input: &str) -> bool {
    let s = input.trim();
    s.len() >= 3 && s.len() <= 1024 && s.starts_with('(') && s.ends_with(')') && !s.contains('\0')
}
fn valid_attr(input: &str) -> bool {
    !input.is_empty()
        && input.len() <= 64
        && input
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}
fn valid_uri(input: &str) -> Result<&'static str, String> {
    let uri = input.trim();
    if uri.starts_with("ldaps://") {
        return Ok("ldaps");
    }
    if uri.starts_with("ldap://") {
        return Ok("starttls");
    }
    Err("目录 URI 必须以 ldaps:// 或 ldap://（强制 StartTLS）开头".into())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfigReq {
    pub kind: Option<String>,
    pub uri: String,
    pub base_dn: String,
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub user_filter: Option<String>,
    #[serde(default)]
    pub group_filter: Option<String>,
    #[serde(default)]
    pub username_attr: Option<String>,
    #[serde(default)]
    pub display_name_attr: Option<String>,
    #[serde(default)]
    pub group_member_attr: Option<String>,
    #[serde(default)]
    pub role_mappings: Option<serde_json::Map<String, Value>>,
    #[serde(default)]
    pub owner_password: Option<String>,
}

struct DirCfg {
    id: Option<String>,
    kind: String,
    uri: String,
    base_dn: String,
    bind_dn: String,
    bind_password: String,
    ca_pem: String,
    user_filter: String,
    group_filter: String,
    username_attr: String,
    display_name_attr: String,
    group_member_attr: String,
    role_mappings: serde_json::Map<String, Value>,
    tls_mode: &'static str,
}
impl DirCfg {
    fn from_req(body: &DirectoryConfigReq, password: String, ca_pem: String) -> ApiResult<Self> {
        let tls_mode = valid_uri(&body.uri).map_err(|e| ApiError::field("directory", "uri", e))?;
        if !valid_dn(&body.base_dn) {
            return Err(ApiError::field(
                "directory",
                "base_dn",
                "Base DN 语法不合法",
            ));
        }
        if !valid_dn(&body.bind_dn) {
            return Err(ApiError::field(
                "directory",
                "bind_dn",
                "Bind DN 语法不合法",
            ));
        }
        let user_filter = body
            .user_filter
            .clone()
            .unwrap_or_else(|| "(uid={username})".into());
        let group_filter = body
            .group_filter
            .clone()
            .unwrap_or_else(|| "(objectClass=groupOfNames)".into());
        if !valid_filter(&user_filter) || !user_filter.contains("{username}") {
            return Err(ApiError::field(
                "directory",
                "user_filter",
                "用户过滤必须为合法 LDAP 过滤且包含 {username}",
            ));
        }
        if !valid_filter(&group_filter) {
            return Err(ApiError::field(
                "directory",
                "group_filter",
                "组过滤不是合法 LDAP 过滤",
            ));
        }
        let username_attr = body.username_attr.clone().unwrap_or_else(|| "uid".into());
        let display_name_attr = body
            .display_name_attr
            .clone()
            .unwrap_or_else(|| "displayName".into());
        let group_member_attr = body
            .group_member_attr
            .clone()
            .unwrap_or_else(|| "member".into());
        if !valid_attr(&username_attr)
            || !valid_attr(&display_name_attr)
            || !valid_attr(&group_member_attr)
        {
            return Err(ApiError::field(
                "directory",
                "username_attr",
                "属性名不合法",
            ));
        }
        let kind = body.kind.clone().unwrap_or_else(|| {
            if tls_mode == "ldaps" {
                "ad".into()
            } else {
                "ldap".into()
            }
        });
        if !matches!(kind.as_str(), "ldap" | "ad") {
            return Err(ApiError::field("directory", "kind", "kind 允许 ldap 或 ad"));
        }
        let role_mappings = body.role_mappings.clone().unwrap_or_default();
        for (_, v) in &role_mappings {
            if !matches!(v.as_str(), Some("operator" | "user")) {
                return Err(ApiError::field(
                    "directory",
                    "role_mappings",
                    "目录组只允许映射为 operator 或 user",
                ));
            }
        }
        Ok(Self {
            id: None,
            kind,
            uri: body.uri.trim().into(),
            base_dn: body.base_dn.trim().into(),
            bind_dn: body.bind_dn.trim().into(),
            bind_password: password,
            ca_pem,
            user_filter,
            group_filter,
            username_attr,
            display_name_attr,
            group_member_attr,
            role_mappings,
            tls_mode,
        })
    }
}

fn tls_config(ca_pem: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if !ca_pem.trim().is_empty() {
        let mut cursor = std::io::Cursor::new(ca_pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("CA 证书解析失败: {e}"))?;
        if certs.is_empty() {
            return Err("CA 证书必须是 PEM 格式的 X.509 证书".into());
        }
        for cert in certs {
            roots.add(cert).map_err(|e| format!("CA 证书无效: {e}"))?;
        }
    }
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

async fn ldap_connect(cfg: &DirCfg, trace: &str, timeout_secs: u64) -> ApiResult<ldap3::Ldap> {
    let tls = tls_config(&cfg.ca_pem)
        .map_err(|e| dir_err(trace, "LINAS-DIRECTORY-TLS", "目录 TLS 配置无效", e))?;
    let settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(timeout_secs))
        .set_starttls(cfg.tls_mode == "starttls")
        .set_config(tls);
    let conn_res = tokio::time::timeout(
        Duration::from_secs(timeout_secs + 2),
        LdapConnAsync::with_settings(settings, &cfg.uri),
    )
    .await;
    let (conn, mut ldap) = match conn_res {
        Err(_) => {
            return Err(ApiError::new(
                trace,
                StatusCode::GATEWAY_TIMEOUT,
                "LINAS-DIRECTORY-TIMEOUT",
                "目录服务超时",
                "连接目录服务器超时",
            ));
        }
        Ok(Err(e)) => {
            return Err(dir_err(
                trace,
                "LINAS-DIRECTORY-TLS",
                "目录 TLS 连接失败",
                redact_ldap_error(&e.to_string()),
            ));
        }
        Ok(Ok(pair)) => pair,
    };
    tokio::spawn(async move {
        if let Err(e) = conn.drive().await {
            tracing::debug!(error = %e, "ldap driver ended");
        }
    });
    ldap.with_timeout(Duration::from_secs(timeout_secs));
    Ok(ldap)
}
fn redact_ldap_error(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("unknown issuer")
        || lower.contains("handshake")
        || lower.contains("tls")
    {
        format!(
            "证书校验失败或 TLS 握手失败（未提供忽略证书选项，请上传正确的 CA 证书）：{}",
            msg.chars().take(220).collect::<String>()
        )
    } else {
        msg.chars().take(240).collect::<String>()
    }
}
async fn bind_and_search(
    cfg: &DirCfg,
    trace: &str,
    bound_dn: &str,
    password: &str,
    base: &str,
    filter: &str,
    attrs: Vec<&str>,
    limit: i64,
) -> ApiResult<(ldap3::Ldap, Vec<SearchEntry>)> {
    let mut ldap = ldap_connect(cfg, trace, 8).await?;
    let bind = tokio::time::timeout(Duration::from_secs(9), ldap.simple_bind(bound_dn, password))
        .await
        .map_err(|_| {
            ApiError::new(
                trace,
                StatusCode::GATEWAY_TIMEOUT,
                "LINAS-DIRECTORY-TIMEOUT",
                "目录服务超时",
                "绑定目录服务器超时",
            )
        })?
        .map_err(|e| {
            dir_err(
                trace,
                "LINAS-DIRECTORY-BIND",
                "目录连接失败",
                redact_ldap_error(&e.to_string()),
            )
        })?;
    if bind.rc != 0 {
        let s = format!("{} {}", bind.rc, bind.text);
        let code = if s.contains("49") || s.to_ascii_lowercase().contains("invalidcredential") {
            "LINAS-DIRECTORY-AUTH"
        } else {
            "LINAS-DIRECTORY-BIND"
        };
        return Err(dir_err(
            trace,
            code,
            "目录绑定失败",
            format!("LDAP 返回结果代码 {}：凭据或权限错误", bind.rc),
        ));
    }
    let search = tokio::time::timeout(
        Duration::from_secs(10),
        ldap.search(base, Scope::Subtree, filter, attrs),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::GATEWAY_TIMEOUT,
            "LINAS-DIRECTORY-TIMEOUT",
            "目录查询超时",
            "目录查询超时",
        )
    })?
    .map_err(|e| {
        dir_err(
            trace,
            "LINAS-DIRECTORY-QUERY",
            "目录查询失败",
            redact_ldap_error(&e.to_string()),
        )
    })?;
    let (entries, res) = search.success().map_err(|e| {
        dir_err(
            trace,
            "LINAS-DIRECTORY-QUERY",
            "目录查询失败",
            format!("{:?}", e),
        )
    })?;
    if res.rc != 0 {
        return Err(dir_err(
            trace,
            "LINAS-DIRECTORY-QUERY",
            "目录查询失败",
            format!("LDAP 返回结果代码 {}", res.rc),
        ));
    }
    let entries: Vec<SearchEntry> = entries
        .into_iter()
        .take(limit.max(1) as usize)
        .map(SearchEntry::construct)
        .collect();
    Ok((ldap, entries))
}
fn attrs_get(entry: &SearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .cloned()
}
fn mapping_for(cfg: &DirCfg, group_name: &str, group_dn: &str) -> Option<String> {
    for (k, v) in &cfg.role_mappings {
        if k.eq_ignore_ascii_case(group_name) || k.eq_ignore_ascii_case(group_dn) {
            return v.as_str().map(str::to_string);
        }
    }
    None
}

fn cfg_digest(cfg: &DirCfg) -> String {
    let mut h = Sha256::new();
    for part in [
        &cfg.kind,
        &cfg.uri,
        &cfg.base_dn,
        &cfg.bind_dn,
        &cfg.bind_password,
        &cfg.ca_pem,
        &cfg.user_filter,
        &cfg.group_filter,
        &cfg.username_attr,
        &cfg.display_name_attr,
        &cfg.group_member_attr,
    ] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    h.update(serde_json::to_vec(&cfg.role_mappings).unwrap_or_default());
    hex::encode(h.finalize())
}
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}

async fn load_binding_raw(
    state: &AppState,
    trace: &str,
) -> ApiResult<Option<sqlx::sqlite::SqliteRow>> {
    sqlx::query("SELECT id, kind, uri, base_dn, bind_dn, bind_password_enc, ca_pem_path, user_filter, group_filter, username_attr, display_name_attr, group_member_attr, role_mappings_json, enabled, status, last_test_at, last_test_result_json, last_sync_at, last_error, version, created_at, updated_at FROM directory_bindings LIMIT 1")
        .fetch_optional(&state.pool).await.map_err(|_| dberr(trace))
}
async fn binding_cfg(
    state: &AppState,
    row: &sqlx::sqlite::SqliteRow,
    trace: &str,
) -> ApiResult<DirCfg> {
    let password = state
        .master_key
        .open(&row_str(row, "bind_password_enc"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| internal(trace))?;
    let ca_path = row_str(row, "ca_pem_path");
    let ca_pem = if ca_path.starts_with("/etc/linas/") {
        tokio::fs::read_to_string(&ca_path)
            .await
            .unwrap_or_default()
    } else {
        String::new()
    };
    let role_mappings =
        serde_json::from_str::<serde_json::Map<String, Value>>(&row_str(row, "role_mappings_json"))
            .unwrap_or_default();
    let uri = row_str(row, "uri");
    Ok(DirCfg {
        id: Some(row_str(row, "id")),
        kind: row_str(row, "kind"),
        uri,
        base_dn: row_str(row, "base_dn"),
        bind_dn: row_str(row, "bind_dn"),
        bind_password: password,
        ca_pem,
        user_filter: row_str(row, "user_filter"),
        group_filter: row_str(row, "group_filter"),
        username_attr: row_str(row, "username_attr"),
        display_name_attr: row_str(row, "display_name_attr"),
        group_member_attr: row_str(row, "group_member_attr"),
        role_mappings,
        tls_mode: "ldaps",
    })
}

pub async fn get_directory(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let Some(row) = load_binding_raw(&state, trace).await? else {
        return Ok(Json(json!({"configured": false, "status": "disabled"})));
    };
    let users: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM directory_users WHERE binding_id = ? AND active = 1",
    )
    .bind(row_str(&row, "id"))
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let groups: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM directory_groups WHERE binding_id = ? AND active = 1",
    )
    .bind(row_str(&row, "id"))
    .fetch_one(&state.pool)
    .await
    .unwrap_or(0);
    let mappings: Value =
        serde_json::from_str(&row_str(&row, "role_mappings_json")).unwrap_or_else(|_| json!({}));
    Ok(Json(
        json!({"configured": true, "id": row_str(&row,"id"), "kind": row_str(&row,"kind"), "uri": row_str(&row,"uri"), "base_dn": row_str(&row,"base_dn"), "bind_dn": row_str(&row,"bind_dn"), "has_password": true, "has_ca": !row_str(&row,"ca_pem_path").is_empty(), "user_filter": row_str(&row,"user_filter"), "group_filter": row_str(&row,"group_filter"), "username_attr": row_str(&row,"username_attr"), "display_name_attr": row_str(&row,"display_name_attr"), "group_member_attr": row_str(&row,"group_member_attr"), "role_mappings": mappings, "enabled": row.try_get::<i64,_>("enabled").unwrap_or(0) != 0, "status": row_str(&row,"status"), "last_test_at": row_opt_str(&row,"last_test_at"), "last_sync_at": row_opt_str(&row,"last_sync_at"), "last_error": row_opt_str(&row,"last_error"), "synced_users": users, "synced_groups": groups}),
    ))
}

pub async fn test_directory(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DirectoryConfigReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(ctx.effective_role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以测试目录连接",
        ));
    }
    let password = match body.bind_password.clone() {
        Some(p) if !p.is_empty() => p,
        _ => {
            let Some(row) = load_binding_raw(&state, trace).await? else {
                return Err(ApiError::field(trace, "bind_password", "必须提供绑定密码"));
            };
            state
                .master_key
                .open(&row_str(&row, "bind_password_enc"))
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| internal(trace))?
        }
    };
    if password.len() > 512 {
        return Err(ApiError::field(trace, "bind_password", "密码过长"));
    }
    let ca_pem = match &body.ca_pem {
        Some(p) => p.clone(),
        None => {
            let row = load_binding_raw(&state, trace).await?;
            match row {
                Some(r) if row_str(&r, "ca_pem_path").starts_with("/etc/linas/") => {
                    tokio::fs::read_to_string(row_str(&r, "ca_pem_path"))
                        .await
                        .unwrap_or_default()
                }
                _ => String::new(),
            }
        }
    };
    if ca_pem.len() > 256 * 1024 {
        return Err(ApiError::field(trace, "ca_pem", "CA 证书文件过大"));
    }
    let cfg = DirCfg::from_req(&body, password, ca_pem).map_err(|mut e| {
        e.detail = format!("{}：{}", e.title, e.detail);
        e
    })?;
    let started = Instant::now();
    let user_list_filter = cfg.user_filter.replace("{username}", "*");
    let (mut ldap, users) = bind_and_search(
        &cfg,
        trace,
        &cfg.bind_dn,
        &cfg.bind_password,
        &cfg.base_dn,
        &user_list_filter,
        vec![&cfg.username_attr, &cfg.display_name_attr],
        100,
    )
    .await?;
    let groups = {
        let (mut l2, g) = bind_and_search(
            &cfg,
            trace,
            &cfg.bind_dn,
            &cfg.bind_password,
            &cfg.base_dn,
            &cfg.group_filter,
            vec!["cn", &cfg.group_member_attr],
            100,
        )
        .await?;
        let _ = l2.unbind().await;
        g
    };
    let _ = ldap.unbind().await;
    let examples: Vec<Value> = users.iter().take(3).map(|e| { let dn = e.dn.clone(); let parts: Vec<&str> = dn.split(',').collect(); let masked = parts.iter().skip(parts.len().saturating_sub(2)).cloned().collect::<Vec<_>>().join(","); json!({"dn_masked": masked, "username": attrs_get(e, &cfg.username_attr).unwrap_or_default()}) }).collect();
    let result = json!({"server_type": cfg.kind, "users_found": users.len(), "groups_found": groups.len(), "latency_ms": started.elapsed().as_millis(), "examples": examples});
    let now = iso_now();
    let digest = cfg_digest(&cfg);
    sqlx::query("INSERT INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version) VALUES (?, 'directory.test', ?, 1, ?, ?, 1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at, version = version + 1")
        .bind(new_id()).bind(json!({"digest": digest, "at": now, "passed": true, "result": result}).to_string()).bind(&ctx.user.id).bind(&now).execute(&state.pool).await.map_err(|_| dberr(trace))?;
    Ok(Json(
        json!({"ok": true, "tested_at": now, "result": result}),
    ))
}

pub async fn save_directory(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DirectoryConfigReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(ctx.effective_role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以配置目录绑定",
        ));
    }
    if body.role_mappings.as_ref().is_some_and(|m| !m.is_empty())
        && ctx.effective_role.as_str() != "owner"
    {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-OWNER-REQUIRED",
            "只有所有者可以配置目录组角色映射",
        ));
    }
    let existing = load_binding_raw(&state, trace).await?;
    let password = match body.bind_password.clone() {
        Some(p) if !p.is_empty() => p,
        _ => {
            let Some(row) = &existing else {
                return Err(ApiError::field(trace, "bind_password", "必须提供绑定密码"));
            };
            state
                .master_key
                .open(&row_str(row, "bind_password_enc"))
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| internal(trace))?
        }
    };
    let ca_pem = match &body.ca_pem {
        Some(p) if !p.trim().is_empty() => p.clone(),
        _ => match &existing {
            Some(r) if row_str(r, "ca_pem_path").starts_with("/etc/linas/") => {
                tokio::fs::read_to_string(row_str(r, "ca_pem_path"))
                    .await
                    .unwrap_or_default()
            }
            _ => String::new(),
        },
    };
    let cfg = DirCfg::from_req(&body, password.clone(), ca_pem.clone()).map_err(|mut e| {
        e.detail = format!("{}：{}", e.title, e.detail);
        e
    })?;
    let digest = cfg_digest(&cfg);
    let test_raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'directory.test'")
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
    let test: Value = test_raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    let recent = test["at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| {
            chrono::Utc::now()
                .signed_duration_since(d.with_timezone(&chrono::Utc))
                .num_seconds()
        })
        .unwrap_or(99999);
    if test["passed"].as_bool() != Some(true)
        || test["digest"].as_str() != Some(digest.as_str())
        || recent < 0
        || recent > 600
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DIRECTORY-TEST-REQUIRED",
            "请先测试连接",
            "保存前必须在 10 分钟内通过一次使用相同配置的连接测试",
        ));
    }
    let id = existing
        .as_ref()
        .map(|r| row_str(r, "id"))
        .unwrap_or_else(new_id);
    let now = iso_now();
    let ca_path = if ca_pem.trim().is_empty() {
        String::new()
    } else {
        let p = format!("/etc/linas/directory-ca-{id}.pem");
        priv_write_file(&state, &p, &format!("{ca_pem}\n"), 0o600, trace).await?;
        p
    };
    let encrypted = state
        .master_key
        .seal(password.as_bytes())
        .map_err(|_| internal(trace))?;
    let mappings = serde_json::to_string(&cfg.role_mappings).unwrap_or_else(|_| "{}".into());
    if existing.is_some() {
        sqlx::query("UPDATE directory_bindings SET kind = ?, uri = ?, base_dn = ?, bind_dn = ?, bind_password_enc = ?, ca_pem_path = ?, user_filter = ?, group_filter = ?, username_attr = ?, display_name_attr = ?, group_member_attr = ?, role_mappings_json = ?, enabled = 1, status = 'connected', last_test_at = ?, last_error = NULL, version = version + 1, updated_at = ? WHERE id = ?")
            .bind(&cfg.kind).bind(&cfg.uri).bind(&cfg.base_dn).bind(&cfg.bind_dn).bind(&encrypted).bind(&ca_path).bind(&cfg.user_filter).bind(&cfg.group_filter).bind(&cfg.username_attr).bind(&cfg.display_name_attr).bind(&cfg.group_member_attr).bind(&mappings).bind(&now).bind(&now).bind(&id)
            .execute(&state.pool).await.map_err(|_| dberr(trace))?;
    } else {
        sqlx::query("INSERT INTO directory_bindings (id, kind, uri, base_dn, bind_dn, bind_password_enc, ca_pem_path, user_filter, group_filter, username_attr, display_name_attr, group_member_attr, role_mappings_json, enabled, status, last_test_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'connected', ?, ?, ?)")
            .bind(&id).bind(&cfg.kind).bind(&cfg.uri).bind(&cfg.base_dn).bind(&cfg.bind_dn).bind(&encrypted).bind(&ca_path).bind(&cfg.user_filter).bind(&cfg.group_filter).bind(&cfg.username_attr).bind(&cfg.display_name_attr).bind(&cfg.group_member_attr).bind(&mappings).bind(&now).bind(&now).bind(&now)
            .execute(&state.pool).await.map_err(|_| dberr(trace))?;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "directory.save",
        "directory_binding",
        Some(&id),
        json!({"uri": cfg.uri, "base_dn": cfg.base_dn, "kind": cfg.kind}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "saved": true, "enabled": true, "status": "connected"}),
    ))
}

/// 目录用户不掌握本机密码：同步 POSIX/Samba 身份时写入随机密码，仅用于 SMB/NFS 共享的凭据映射，Web 登录仍走目录绑定。
async fn publish_directory_identity(
    state: &AppState,
    user_id: &str,
    trace: &str,
    sync_password: bool,
) -> Result<(), String> {
    crate::posix_sync::ensure_valid_gid(state, user_id, trace)
        .await
        .map_err(|e| format!("目录用户 GID 修复失败: {}", e.code))?;
    crate::posix_sync::sync_user_os_identity(state, user_id).await?;
    if sync_password {
        let username: Option<String> =
            sqlx::query_scalar("SELECT username FROM users WHERE id = ? AND status = 'active'")
                .bind(user_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| format!("读取目录用户失败: {e}"))?;
        if let Some(uname) = username {
            let temp = crate::crypto::random_token(32);
            if !crate::nas_common::publish_service_password(state, &uname, &temp, trace).await {
                return Err(format!("目录用户 {uname} 的 Samba 凭据同步失败"));
            }
        }
    }
    Ok(())
}

struct SyncOutcome {
    added: usize,
    updated: usize,
    disabled: usize,
    groups: usize,
    conflicts: Vec<String>,
}

async fn perform_sync(
    state: &AppState,
    cfg: &DirCfg,
    binding_id: &str,
    trace: &str,
) -> ApiResult<SyncOutcome> {
    let user_filter = cfg.user_filter.replace("{username}", "*");
    let (mut ldap, user_entries) = bind_and_search(
        cfg,
        trace,
        &cfg.bind_dn,
        &cfg.bind_password,
        &cfg.base_dn,
        &user_filter,
        vec![
            &cfg.username_attr,
            &cfg.display_name_attr,
            "entryUUID",
            "objectGUID",
        ],
        10_000,
    )
    .await?;
    let group_entries = {
        let (mut l2, g) = bind_and_search(
            cfg,
            trace,
            &cfg.bind_dn,
            &cfg.bind_password,
            &cfg.base_dn,
            &cfg.group_filter,
            vec!["cn", &cfg.group_member_attr],
            2_000,
        )
        .await?;
        let _ = l2.unbind().await;
        g
    };
    let now = iso_now();
    let mut outcome = SyncOutcome {
        added: 0,
        updated: 0,
        disabled: 0,
        groups: 0,
        conflicts: Vec::new(),
    };
    let mut dn_to_username = std::collections::HashMap::new();
    let mut external_ids = Vec::new();
    for entry in &user_entries {
        let Some(username) = attrs_get(entry, &cfg.username_attr) else {
            continue;
        };
        if crate::crypto::validate_username(&username).is_err()
            || !crate::posix_sync::valid_posix_username(&username)
        {
            continue;
        }
        let display_name =
            attrs_get(entry, &cfg.display_name_attr).unwrap_or_else(|| username.clone());
        let external_id = attrs_get(entry, "entryUUID")
            .or_else(|| attrs_get(entry, "objectGUID"))
            .unwrap_or_else(|| entry.dn.to_lowercase());
        external_ids.push(external_id.clone());
        dn_to_username.insert(entry.dn.to_lowercase(), username.clone());
        let mapped: Option<sqlx::sqlite::SqliteRow> = sqlx::query(
            "SELECT user_id FROM directory_users WHERE binding_id = ? AND external_id = ?",
        )
        .bind(binding_id)
        .bind(&external_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| dberr(trace))?;
        if let Some(row) = mapped {
            let uid = row_str(&row, "user_id");
            let _ = sqlx::query("UPDATE users SET display_name = ?, directory_binding_id = ?, status = CASE WHEN status = 'disabled' THEN 'active' ELSE status END, updated_at = ? WHERE id = ? AND auth_source = 'directory'").bind(&display_name).bind(binding_id).bind(&now).bind(&uid).execute(&state.pool).await;
            let _ = sqlx::query("UPDATE directory_users SET username = ?, display_name = ?, dn = ?, active = 1, last_synced_at = ? WHERE binding_id = ? AND external_id = ?").bind(&username).bind(&display_name).bind(&entry.dn).bind(&now).bind(binding_id).bind(&external_id).execute(&state.pool).await;
            outcome.updated += 1;
        } else {
            let conflict: Option<String> =
                sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
                    .bind(&username)
                    .fetch_optional(&state.pool)
                    .await
                    .unwrap_or(None);
            if conflict.is_some() {
                outcome.conflicts.push(username);
                continue;
            }
            let next_uid: i64 =
                sqlx::query_scalar("SELECT COALESCE(MAX(uid), 20000) + 1 FROM users")
                    .fetch_one(&state.pool)
                    .await
                    .unwrap_or(20001);
            let private_gid = match crate::posix_sync::allocate_private_gid(state, trace).await {
                Ok(g) => g,
                Err(e) => {
                    tracing::error!(code = %e.code, "目录用户私有 GID 分配失败");
                    outcome.conflicts.push(username);
                    continue;
                }
            };
            let uid = new_id();
            let res = sqlx::query("INSERT INTO users (id, username, display_name, role, auth_source, directory_binding_id, status, uid, gid, mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, version, created_at, updated_at) VALUES (?, ?, ?, 'user', 'directory', ?, 'active', ?, ?, 0, '[]', NULL, NULL, 0, 1, ?, ?)")
                .bind(&uid).bind(&username).bind(&display_name).bind(binding_id).bind(next_uid).bind(private_gid).bind(&now).bind(&now).execute(&state.pool).await;
            if res.is_err() {
                outcome.conflicts.push(username);
                continue;
            }
            let _ = sqlx::query("INSERT INTO directory_users (binding_id, external_id, user_id, username, display_name, dn, active, last_synced_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)").bind(binding_id).bind(&external_id).bind(&uid).bind(&username).bind(&display_name).bind(&entry.dn).bind(&now).execute(&state.pool).await;
            if let Err(e) = publish_directory_identity(state, &uid, trace, true).await {
                tracing::warn!(error = %e, user = %username, "目录用户新增后 POSIX/Samba 身份同步失败，将在下次修复");
            }
            outcome.added += 1;
        }
    }
    // Sync groups and memberships
    for entry in &group_entries {
        let Some(name) = attrs_get(entry, "cn") else {
            continue;
        };
        if name.is_empty() || name.len() > 32 {
            continue;
        }
        let external_id = entry.dn.to_lowercase();
        let members: Vec<String> = entry
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&cfg.group_member_attr))
            .map(|(_, vals)| vals.clone())
            .unwrap_or_default();
        let mut usernames = Vec::new();
        for m in &members {
            if cfg.group_member_attr.eq_ignore_ascii_case("memberUid") {
                usernames.push(m.clone());
            } else if let Some(u) = dn_to_username.get(&m.to_lowercase()) {
                usernames.push(u.clone());
            }
        }
        let mapped_role = mapping_for(cfg, &name, &entry.dn);
        let mapped_role_sql = mapped_role.clone().unwrap_or_default();
        let agg = mapped_role.unwrap_or_else(|| "user".into());
        let candidate_name = format!("dir-{}", name.to_lowercase());
        let existing_group: Option<(String,)> = sqlx::query_as(
            "SELECT group_id FROM directory_groups WHERE binding_id = ? AND external_id = ?",
        )
        .bind(binding_id)
        .bind(&external_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| dberr(trace))?;
        let group_id = if let Some((gid,)) = existing_group {
            gid
        } else {
            let existing_local: Option<String> =
                sqlx::query_scalar("SELECT id FROM groups WHERE name = ?")
                    .bind(&candidate_name)
                    .fetch_optional(&state.pool)
                    .await
                    .unwrap_or(None);
            if let Some(g) = existing_local {
                g
            } else {
                let next_gid: i64 = sqlx::query_scalar("SELECT COALESCE(MIN(gid), 60000) - 1 FROM groups WHERE gid >= 1000 AND gid < 60000").fetch_one(&state.pool).await.unwrap_or(59999);
                if next_gid < 1000 {
                    continue;
                }
                let gid = new_id();
                let res = sqlx::query("INSERT INTO groups (id, name, description, kind, gid, system_role, version, created_at, updated_at) VALUES (?, ?, ?, 'custom', ?, NULL, 1, ?, ?)").bind(&gid).bind(&candidate_name).bind(format!("目录同步组：{name}")).bind(next_gid).bind(&now).bind(&now).execute(&state.pool).await;
                if res.is_err() {
                    continue;
                }
                gid
            }
        };
        let _ = sqlx::query("INSERT INTO directory_groups (binding_id, external_id, group_id, name, dn, member_dns_json, active, last_synced_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?) ON CONFLICT(binding_id, external_id) DO UPDATE SET group_id = excluded.group_id, name = excluded.name, dn = excluded.dn, member_dns_json = excluded.member_dns_json, active = 1, last_synced_at = excluded.last_synced_at")
            .bind(binding_id).bind(&external_id).bind(&group_id).bind(&name).bind(&entry.dn).bind(json!(members).to_string()).bind(&now).execute(&state.pool).await;
        // role binding (operator/user only; user default needs no binding)
        let _ = sqlx::query(
            "DELETE FROM role_bindings WHERE subject_type = 'group' AND subject_id = ?",
        )
        .bind(&group_id)
        .execute(&state.pool)
        .await;
        if mapped_role_sql == "operator" {
            let _ = sqlx::query("INSERT INTO role_bindings (id, subject_type, subject_id, role, created_by, created_at) VALUES (?, 'group', ?, 'operator', 'directory', ?)").bind(new_id()).bind(&group_id).bind(&now).execute(&state.pool).await;
        }
        let _ = sqlx::query("DELETE FROM group_members WHERE group_id = ?")
            .bind(&group_id)
            .execute(&state.pool)
            .await;
        for uname in usernames {
            if let Ok(Some(uid)) = sqlx::query_scalar::<_, String>(
                "SELECT id FROM users WHERE username = ? AND auth_source = 'directory'",
            )
            .bind(&uname)
            .fetch_optional(&state.pool)
            .await
            {
                let _ = sqlx::query("INSERT OR IGNORE INTO group_members (group_id, user_id, created_at) VALUES (?, ?, ?)").bind(&group_id).bind(&uid).bind(&now).execute(&state.pool).await;
            }
        }
        let _ = agg;
        outcome.groups += 1;
    }
    // Disable directory users no longer present
    let active_maps: Vec<(String, String)> = sqlx::query_as(
        "SELECT external_id, user_id FROM directory_users WHERE binding_id = ? AND active = 1",
    )
    .bind(binding_id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    for (ext, uid) in active_maps {
        if !external_ids.contains(&ext) {
            let _ = sqlx::query("UPDATE directory_users SET active = 0, last_synced_at = ? WHERE binding_id = ? AND external_id = ?").bind(&now).bind(binding_id).bind(&ext).execute(&state.pool).await;
            let _ = sqlx::query("UPDATE users SET status = 'disabled', updated_at = ? WHERE id = ? AND auth_source = 'directory'").bind(&now).bind(&uid).execute(&state.pool).await;
            let _ = sqlx::query("UPDATE sessions SET state = 'revoked', revoked_reason = 'directory_removed', updated_at = ? WHERE user_id = ? AND state IN ('active','pending')").bind(&now).bind(&uid).execute(&state.pool).await;
            if let Err(e) = crate::posix_sync::sync_user_os_identity(state, &uid).await {
                tracing::warn!(error = %e, user_id = %uid, "目录用户禁用后 OS 账户锁定失败");
            }
            let _ = sqlx::query("DELETE FROM service_passwords WHERE username = (SELECT username FROM users WHERE id = ?)").bind(&uid).execute(&state.pool).await;
            outcome.disabled += 1;
        }
    }
    let _ = ldap.unbind().await;
    // 权限与组成员角色已写入 DB：统一收敛 POSIX 组/用户与 Samba 凭证（含被禁用用户的锁定、存量 gid=100 修复）。
    let directory_ids: Vec<(String, i64)> = sqlx::query_as(
        "SELECT u.id, EXISTS(SELECT 1 FROM service_passwords sp WHERE sp.username = u.username) FROM users u WHERE u.auth_source = 'directory' ORDER BY u.uid ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    if let Err(e) = crate::posix_sync::sync_posix_groups(state).await {
        tracing::warn!(error = %e, "目录同步后 POSIX 组同步失败");
    }
    for (uid, has_credentials) in &directory_ids {
        if let Err(e) = publish_directory_identity(state, uid, trace, *has_credentials == 0).await {
            tracing::warn!(error = %e, user_id = %uid, "目录用户 POSIX/Samba 身份同步失败");
        }
    }
    Ok(outcome)
}

pub async fn sync_directory(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(ctx.effective_role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以同步目录",
        ));
    }
    let row = load_binding_raw(&state, trace)
        .await?
        .ok_or_else(|| nf(trace, "目录绑定"))?;
    if row.try_get::<i64, _>("enabled").unwrap_or(0) == 0 {
        return Err(ApiError::conflict(trace, "目录绑定已停用"));
    }
    let id = row_str(&row, "id");
    let cfg = binding_cfg(&state, &row, trace).await?;
    match perform_sync(&state, &cfg, &id, trace).await {
        Ok(o) => {
            let now = iso_now();
            sqlx::query("UPDATE directory_bindings SET status = 'connected', last_sync_at = ?, last_error = NULL, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&id).execute(&state.pool).await.ok();
            audit_action(&state, &headers, &ctx, "directory.sync", "directory_binding", Some(&id), json!({"added": o.added, "updated": o.updated, "disabled": o.disabled, "groups": o.groups, "conflicts": o.conflicts.len()})).await;
            Ok(Json(
                json!({"synced": true, "added": o.added, "updated": o.updated, "disabled": o.disabled, "groups": o.groups, "conflicts": o.conflicts, "synced_at": now}),
            ))
        }
        Err(e) => {
            let now = iso_now();
            let status = if e.code == "LINAS-DIRECTORY-AUTH" {
                "error"
            } else {
                "degraded"
            };
            sqlx::query("UPDATE directory_bindings SET status = ?, last_error = ?, updated_at = ? WHERE id = ?").bind(status).bind(&e.detail).bind(&now).bind(&id).execute(&state.pool).await.ok();
            Err(e)
        }
    }
}

pub async fn disable_directory(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !matches!(ctx.effective_role.as_str(), "owner" | "admin") {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以停用目录绑定",
        ));
    }
    let row = load_binding_raw(&state, trace)
        .await?
        .ok_or_else(|| nf(trace, "目录绑定"))?;
    let id = row_str(&row, "id");
    let now = iso_now();
    let mut tx = state.pool.begin().await.map_err(|_| dberr(trace))?;
    sqlx::query("UPDATE directory_bindings SET enabled = 0, status = 'disabled', updated_at = ? WHERE id = ?").bind(&now).bind(&id).execute(&mut *tx).await.map_err(|_| dberr(trace))?;
    sqlx::query("UPDATE users SET status = 'disabled', updated_at = ? WHERE auth_source = 'directory' AND directory_binding_id = ?").bind(&now).bind(&id).execute(&mut *tx).await.map_err(|_| dberr(trace))?;
    sqlx::query("UPDATE sessions SET state = 'revoked', revoked_reason = 'directory_disabled', updated_at = ? WHERE user_id IN (SELECT id FROM users WHERE auth_source = 'directory' AND directory_binding_id = ?) AND state IN ('active','pending')").bind(&now).bind(&id).execute(&mut *tx).await.map_err(|_| dberr(trace))?;
    tx.commit().await.map_err(|_| dberr(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "directory.disable",
        "directory_binding",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"disabled": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbindReq {
    pub confirm: String,
    pub password: String,
    #[serde(default)]
    pub delete_directory_users: bool,
}

pub async fn delete_directory(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<UnbindReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if ctx.effective_role.as_str() != "owner" && ctx.effective_role.as_str() != "admin" {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "只有管理员可以解除目录绑定",
        ));
    }
    if body.confirm != "UNBIND" {
        return Err(ApiError::field(trace, "confirm", "确认文本必须为 UNBIND"));
    }
    let row = load_binding_raw(&state, trace)
        .await?
        .ok_or_else(|| nf(trace, "目录绑定"))?;
    if row.try_get::<i64, _>("enabled").unwrap_or(0) != 0 {
        return Err(ApiError::conflict(trace, "请先停用目录绑定再解除"));
    }
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(&ctx.user.id)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    if hash
        .as_deref()
        .map(|h| crate::crypto::verify_password(&body.password, h))
        .unwrap_or(false)
        == false
    {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-AUTH-001",
            "密码错误",
            "解除绑定前必须验证管理员密码",
        ));
    }
    let id = row_str(&row, "id");
    let now = iso_now();
    let cleanup_identities: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT id, username, uid, gid FROM users WHERE auth_source = 'directory' AND directory_binding_id = ?",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let mut tx = state.pool.begin().await.map_err(|_| dberr(trace))?;
    let mapped_groups: Vec<(String,)> =
        sqlx::query_as("SELECT group_id FROM directory_groups WHERE binding_id = ?")
            .bind(&id)
            .fetch_all(&mut *tx)
            .await
            .unwrap_or_default();
    for (gid,) in &mapped_groups {
        let _ = sqlx::query(
            "DELETE FROM role_bindings WHERE subject_type = 'group' AND subject_id = ?",
        )
        .bind(gid)
        .execute(&mut *tx)
        .await;
        let _ = sqlx::query("DELETE FROM group_members WHERE group_id = ?")
            .bind(gid)
            .execute(&mut *tx)
            .await;
    }
    if body.delete_directory_users {
        let user_ids: Vec<(String,)> =
            sqlx::query_as("SELECT user_id FROM directory_users WHERE binding_id = ?")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await
                .unwrap_or_default();
        for (uid,) in &user_ids {
            let _ = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(uid)
                .execute(&mut *tx)
                .await;
            let owned: i64 = sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM shares WHERE owner_id = ?) + (SELECT COUNT(*) FROM media_albums WHERE owner_id = ?)").bind(uid).bind(uid).fetch_one(&mut *tx).await.unwrap_or(0);
            if owned == 0 {
                let _ = sqlx::query("DELETE FROM users WHERE id = ? AND auth_source = 'directory' AND role != 'owner'").bind(uid).execute(&mut *tx).await;
            } else {
                let _ = sqlx::query(
                    "UPDATE users SET status = 'disabled', updated_at = ? WHERE id = ?",
                )
                .bind(&now)
                .bind(uid)
                .execute(&mut *tx)
                .await;
            }
        }
    } else {
        // keep as local non-loginable principals
        let user_ids: Vec<(String,)> =
            sqlx::query_as("SELECT user_id FROM directory_users WHERE binding_id = ?")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await
                .unwrap_or_default();
        for (uid,) in &user_ids {
            let _ = sqlx::query("UPDATE users SET auth_source = 'local', password_hash = NULL, directory_binding_id = NULL, status = 'disabled', updated_at = ? WHERE id = ?").bind(&now).bind(uid).execute(&mut *tx).await;
        }
    }
    for (gid,) in &mapped_groups {
        let _ = sqlx::query("DELETE FROM groups WHERE id = ? AND kind = 'custom'")
            .bind(gid)
            .execute(&mut *tx)
            .await;
    }
    let _ = sqlx::query("DELETE FROM directory_users WHERE binding_id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("DELETE FROM directory_groups WHERE binding_id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await;
    sqlx::query("DELETE FROM directory_bindings WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|_| dberr(trace))?;
    tx.commit().await.map_err(|_| dberr(trace))?;
    let ca_path = row_str(&row, "ca_pem_path");
    if ca_path.starts_with("/etc/linas/") {
        let _ = priv_exec(&state, "rm", &["-f".into(), ca_path], None, trace).await;
    }
    sqlx::query("DELETE FROM system_settings WHERE key = 'directory.test'")
        .execute(&state.pool)
        .await
        .ok();
    if body.delete_directory_users {
        for (_, username, os_uid, os_gid) in &cleanup_identities {
            let _ = priv_exec(
                &state,
                "smbpasswd",
                &["-x".into(), username.clone()],
                None,
                trace,
            )
            .await;
            if let Err(e) =
                crate::posix_sync::delete_posix_user_identity(&state, username, *os_uid, *os_gid)
                    .await
            {
                tracing::warn!(error = %e, "清理目录用户 POSIX 身份失败");
            }
        }
    } else {
        // 保留为本地不可登录账户时，OS 身份已被置为 disabled（nologin），仅移除其 Samba 凭据。
        for (_, username, _, _) in &cleanup_identities {
            let _ = priv_exec(
                &state,
                "smbpasswd",
                &["-x".into(), username.clone()],
                None,
                trace,
            )
            .await;
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "directory.delete",
        "directory_binding",
        Some(&id),
        json!({"delete_users": body.delete_directory_users}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

/// Authenticate a directory principal. Returns Ok(None) when no enabled binding exists; fail-closed errors otherwise.
pub async fn authenticate_directory(
    state: &AppState,
    username: &str,
    password: &str,
    trace: &str,
) -> ApiResult<Option<crate::auth::UserRow>> {
    let Some(row) = load_binding_raw(state, trace).await? else {
        return Ok(None);
    };
    if row.try_get::<i64, _>("enabled").unwrap_or(0) == 0 {
        return Ok(None);
    }
    let id = row_str(&row, "id");
    let cfg = binding_cfg(state, &row, trace).await?;
    let escaped = escape_filter(username);
    let filter = cfg.user_filter.replace("{username}", &escaped);
    if !valid_filter(&filter) {
        return Err(dir_err(
            trace,
            "LINAS-DIRECTORY-FILTER",
            "目录过滤无效",
            "用户过滤模板产生无效过滤器",
        ));
    }
    let (mut ldap, entries) = match bind_and_search(
        &cfg,
        trace,
        &cfg.bind_dn,
        &cfg.bind_password,
        &cfg.base_dn,
        &filter,
        vec![
            &cfg.username_attr,
            &cfg.display_name_attr,
            "entryUUID",
            "objectGUID",
        ],
        2,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            let now = iso_now();
            let _ = sqlx::query("UPDATE directory_bindings SET status = ?, last_error = ?, updated_at = ? WHERE id = ?").bind(if e.code == "LINAS-DIRECTORY-AUTH" { "error" } else { "degraded" }).bind(&e.detail).bind(&now).bind(&id).execute(&state.pool).await;
            return Err(ApiError::new(
                trace,
                StatusCode::SERVICE_UNAVAILABLE,
                "LINAS-DIRECTORY-UNAVAILABLE",
                "目录服务暂不可用",
                "目录服务暂时不可达，请稍后重试或联系管理员；本地 Owner 账户不受影响",
            ));
        }
    };
    let entry = entries.into_iter().find(|e| {
        attrs_get(e, &cfg.username_attr).is_some_and(|u| u.eq_ignore_ascii_case(username))
    });
    let Some(entry) = entry else {
        let _ = ldap.unbind().await;
        return Err(ApiError::auth_error(
            trace,
            "LINAS-AUTH-001",
            "用户名或密码错误",
        ));
    };
    let bind_res = ldap.simple_bind(&entry.dn, password).await;
    let _ = ldap.unbind().await;
    match bind_res {
        Ok(r) => {
            if r.rc != 0 {
                return Err(ApiError::auth_error(
                    trace,
                    "LINAS-AUTH-001",
                    "用户名或密码错误",
                ));
            }
        }
        Err(_) => {
            return Err(ApiError::auth_error(
                trace,
                "LINAS-AUTH-001",
                "用户名或密码错误",
            ));
        }
    }
    let external_id = attrs_get(&entry, "entryUUID")
        .or_else(|| attrs_get(&entry, "objectGUID"))
        .unwrap_or_else(|| entry.dn.to_lowercase());
    let display_name =
        attrs_get(&entry, &cfg.display_name_attr).unwrap_or_else(|| username.to_string());
    let mapped: Option<(String,)> = sqlx::query_as("SELECT user_id FROM directory_users WHERE binding_id = ? AND (external_id = ? OR username = ?)").bind(&id).bind(&external_id).bind(username).fetch_optional(&state.pool).await.unwrap_or(None);
    let uid = if let Some((uid,)) = mapped {
        // reactivate if present in directory; disabled status is controlled by sync/removal
        let _ = sqlx::query("UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?")
            .bind(&display_name)
            .bind(iso_now())
            .bind(&uid)
            .execute(&state.pool)
            .await;
        uid
    } else {
        // lazy provision (subject to conflict check)
        let conflict: Option<String> =
            sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
                .bind(username)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None);
        if conflict.is_some() {
            return Err(ApiError::conflict(
                trace,
                "目录用户名与本地用户名冲突，请联系管理员处理",
            ));
        }
        let next_uid: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(uid), 20000) + 1 FROM users")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(20001);
        let private_gid = crate::posix_sync::allocate_private_gid(state, trace).await?;
        let uid = new_id();
        let now = iso_now();
        sqlx::query("INSERT INTO users (id, username, display_name, role, auth_source, directory_binding_id, status, uid, gid, mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, version, created_at, updated_at) VALUES (?, ?, ?, 'user', 'directory', ?, 'active', ?, ?, 0, '[]', NULL, NULL, 0, 1, ?, ?)")
            .bind(&uid).bind(username).bind(&display_name).bind(&id).bind(next_uid).bind(private_gid).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| dberr(trace))?;
        let _ = sqlx::query("INSERT INTO directory_users (binding_id, external_id, user_id, username, display_name, dn, active, last_synced_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?) ON CONFLICT(binding_id, external_id) DO UPDATE SET user_id = excluded.user_id, username = excluded.username, display_name = excluded.display_name, active = 1, last_synced_at = excluded.last_synced_at")
            .bind(&id).bind(&external_id).bind(&uid).bind(username).bind(&display_name).bind(&entry.dn).bind(&now).execute(&state.pool).await.ok();
        uid
    };
    let user = crate::auth::load_user_by_id(&state.pool, &uid)
        .await
        .map_err(|_| dberr(trace))?
        .ok_or_else(|| ApiError::auth_error(trace, "LINAS-AUTH-001", "用户名或密码错误"))?;
    let now = iso_now();
    let _ = sqlx::query("UPDATE directory_bindings SET status = 'connected', last_error = NULL, updated_at = ? WHERE id = ?").bind(&now).bind(&id).execute(&state.pool).await;
    if user.status == "active" {
        if let Err(e) = publish_directory_identity(state, &user.id, trace, false).await {
            tracing::warn!(error = %e, user_id = %user.id, "目录用户登录后 POSIX/Samba 身份同步失败");
        }
    }
    Ok(Some(user))
}

/// Background periodic sync (every 15 minutes is enforced by the caller).
pub async fn directory_tick(state: &AppState) {
    let Ok(Some(row)) = load_binding_raw(state, "directory-tick").await else {
        return;
    };
    if row.try_get::<i64, _>("enabled").unwrap_or(0) == 0 {
        return;
    }
    let id = row_str(&row, "id");
    let last = row_opt_str(&row, "last_sync_at")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
        .map(|d| d.timestamp())
        .unwrap_or(0);
    if chrono::Utc::now().timestamp() - last < 900 {
        return;
    }
    let Ok(cfg) = binding_cfg(state, &row, "directory-tick").await else {
        return;
    };
    match perform_sync(state, &cfg, &id, "directory-tick").await {
        Ok(_) => {
            let now = iso_now();
            let _ = sqlx::query("UPDATE directory_bindings SET status = 'connected', last_sync_at = ?, last_error = NULL, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&id).execute(&state.pool).await;
        }
        Err(e) => {
            let now = iso_now();
            let _ = sqlx::query("UPDATE directory_bindings SET status = 'degraded', last_error = ?, updated_at = ? WHERE id = ?").bind(&e.detail).bind(&now).bind(&id).execute(&state.pool).await;
            tracing::warn!(code=%e.code, "directory sync failed");
        }
    }
}
