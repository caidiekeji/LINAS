use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::process::Command;

use crate::{
    AppState,
    crypto::random_token,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, iso_now, new_id, require_cap, row_opt_str, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn nf(trace: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::NOT_FOUND,
        "LINAS-NOT-FOUND",
        "目标不存在",
        "SSO 提供商不存在",
    )
}
fn bad_gateway(trace: &str, detail: String) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::BAD_GATEWAY,
        "LINAS-SSO-UPSTREAM",
        "身份提供商通信失败",
        detail,
    )
}

async fn curl_json(url: &str, trace: &str) -> ApiResult<Value> {
    let out = Command::new("curl")
        .args([
            "-sS",
            "--fail",
            "--max-time",
            "20",
            "--proto",
            "=https",
            url,
        ])
        .output()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "spawn curl failed");
            bad_gateway(trace, "无法启动 curl".into())
        })?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(bad_gateway(
            trace,
            format!(
                "请求身份提供商失败：{}",
                err.chars().take(240).collect::<String>()
            ),
        ));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| bad_gateway(trace, "身份提供商返回了无效 JSON".into()))
}

async fn curl_token(
    token_endpoint: &str,
    fields: &[(&str, String)],
    trace: &str,
) -> ApiResult<Value> {
    if !token_endpoint.starts_with("https://") {
        return Err(bad_gateway(trace, "令牌端点必须为 HTTPS 地址".into()));
    }
    // Pass every form field as its own argv entry; a curl --config stream would let a
    // newline inside `code` inject directives such as `url` or `upload-file`.
    let mut args: Vec<String> = vec![
        "-sS".into(),
        "--fail".into(),
        "--max-time".into(),
        "25".into(),
        "--proto".into(),
        "=https".into(),
        "-X".into(),
        "POST".into(),
        "-H".into(),
        "Content-Type: application/x-www-form-urlencoded".into(),
    ];
    for (key, value) in fields {
        if key.is_empty() || key.contains('=') || key.chars().any(char::is_control) {
            return Err(bad_gateway(trace, "令牌请求字段名不合法".into()));
        }
        args.push("--data-urlencode".into());
        args.push(format!("{key}={value}"));
    }
    args.push("--url".into());
    args.push(token_endpoint.to_string());
    let out = Command::new("curl")
        .args(&args)
        .output()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "spawn curl token failed");
            bad_gateway(trace, "无法启动 curl".into())
        })?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(bad_gateway(
            trace,
            format!(
                "令牌交换失败：{}",
                err.chars().take(240).collect::<String>()
            ),
        ));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| bad_gateway(trace, "令牌接口返回了无效 JSON".into()))
}

fn valid_issuer(raw: &str) -> bool {
    if !raw.starts_with("https://")
        || raw.len() > 512
        || raw.chars().any(|c| c.is_whitespace() || c == '@')
    {
        return false;
    }
    let remainder = &raw["https://".len()..];
    if remainder.is_empty() || remainder.starts_with('/') {
        return false;
    }
    let authority = remainder.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    }
    .to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host == "127.0.0.1"
        || host == "::1"
    {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        if ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() {
            return false;
        }
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        if ip.is_loopback()
            || ip.is_unique_local()
            || ip.is_unicast_link_local()
            || ip.is_unspecified()
        {
            return false;
        }
    }
    true
}

async fn discovery(issuer: &str, trace: &str) -> ApiResult<Value> {
    if !valid_issuer(issuer) {
        return Err(ApiError::field(
            trace,
            "issuer",
            "Issuer 必须为公网 HTTPS 地址，且不能指向本机、私网链路地址或 .local",
        ));
    }
    let base = issuer.trim_end_matches('/');
    let doc = curl_json(&format!("{base}/.well-known/openid-configuration"), trace).await?;
    for key in [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "issuer",
    ] {
        if doc[key].as_str().is_none_or(|s| s.is_empty()) {
            return Err(bad_gateway(trace, format!("发现文档缺少 {key}")));
        }
    }
    Ok(doc)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderReq {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub scopes: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_provision: bool,
    #[serde(default)]
    pub allowed_domains: String,
}
fn default_true() -> bool {
    true
}

fn normalize_domains(raw: &str) -> String {
    raw.split(',')
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub async fn list_providers(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let rows = sqlx::query("SELECT id, name, issuer, client_id, scopes, enabled, auto_provision, allowed_domains, created_at, updated_at FROM sso_providers ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r, "id"), "name": row_str(&r, "name"), "issuer": row_str(&r, "issuer"), "client_id": row_str(&r, "client_id"),
        "scopes": row_str(&r, "scopes"), "enabled": r.try_get::<i64, _>("enabled").unwrap_or(0) != 0,
        "auto_provision": r.try_get::<i64, _>("auto_provision").unwrap_or(0) != 0,
        "allowed_domains": row_str(&r, "allowed_domains"), "created_at": row_str(&r, "created_at"), "updated_at": row_str(&r, "updated_at")
    })).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn public_providers(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let rows =
        sqlx::query("SELECT id, name FROM sso_providers WHERE enabled = 1 ORDER BY created_at ASC")
            .fetch_all(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "start_url": format!("/api/v1/auth/sso/{}/start", row_str(&r, "id"))})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_provider(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ProviderReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "名称不能为空且最长 64 字符"));
    }
    let issuer = body.issuer.trim().trim_end_matches('/').to_string();
    if !valid_issuer(&issuer) {
        return Err(ApiError::field(
            trace,
            "issuer",
            "Issuer 必须为公网 HTTPS 地址",
        ));
    }
    if body.client_id.trim().is_empty() || body.client_id.len() > 256 {
        return Err(ApiError::field(
            trace,
            "client_id",
            "client_id 不能为空且最长 256 字符",
        ));
    }
    if body.client_secret.trim().is_empty() || body.client_secret.len() > 1024 {
        return Err(ApiError::field(
            trace,
            "client_secret",
            "client_secret 不能为空且最长 1024 字符",
        ));
    }
    let scopes = if body.scopes.trim().is_empty() {
        "openid profile email".to_string()
    } else {
        body.scopes.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    if !scopes.split_whitespace().any(|s| s == "openid") {
        return Err(ApiError::field(trace, "scopes", "scopes 必须包含 openid"));
    }
    let enc = state
        .master_key
        .seal(body.client_secret.trim().as_bytes())
        .map_err(|_| internal(trace))?;
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO sso_providers (id, name, issuer, client_id, client_secret_enc, scopes, enabled, auto_provision, allowed_domains, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(name).bind(&issuer).bind(body.client_id.trim()).bind(&enc).bind(&scopes).bind(i64::from(body.enabled)).bind(i64::from(body.auto_provision)).bind(normalize_domains(&body.allowed_domains)).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "insert sso provider failed"); internal(trace) })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "sso.provider.create",
        "sso_provider",
        Some(&id),
        json!({"name": name, "issuer": issuer}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "issuer": issuer})),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderUpdateReq {
    pub name: Option<String>,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scopes: Option<String>,
    pub enabled: Option<bool>,
    pub auto_provision: Option<bool>,
    pub allowed_domains: Option<String>,
}

pub async fn update_provider(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ProviderUpdateReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let row = sqlx::query("SELECT name, issuer, client_id, client_secret_enc, scopes, enabled, auto_provision, allowed_domains FROM sso_providers WHERE id = ?").bind(&id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace))?;
    let name = body
        .name
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| row_str(&row, "name"));
    let issuer = body
        .issuer
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| row_str(&row, "issuer"));
    if !valid_issuer(&issuer) {
        return Err(ApiError::field(
            trace,
            "issuer",
            "Issuer 必须为公网 HTTPS 地址",
        ));
    }
    let client_id = body
        .client_id
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| row_str(&row, "client_id"));
    let client_secret_enc = match body
        .client_secret
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        Some(secret) => state
            .master_key
            .seal(secret.as_bytes())
            .map_err(|_| internal(trace))?,
        None => row_str(&row, "client_secret_enc"),
    };
    let scopes = body
        .scopes
        .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| row_str(&row, "scopes"));
    if !scopes.split_whitespace().any(|s| s == "openid") {
        return Err(ApiError::field(trace, "scopes", "scopes 必须包含 openid"));
    }
    let enabled = body
        .enabled
        .unwrap_or_else(|| row.try_get::<i64, _>("enabled").unwrap_or(0) != 0);
    let auto = body
        .auto_provision
        .unwrap_or_else(|| row.try_get::<i64, _>("auto_provision").unwrap_or(0) != 0);
    let domains = body
        .allowed_domains
        .map(|v| normalize_domains(&v))
        .unwrap_or_else(|| row_str(&row, "allowed_domains"));
    let now = iso_now();
    sqlx::query("UPDATE sso_providers SET name = ?, issuer = ?, client_id = ?, client_secret_enc = ?, scopes = ?, enabled = ?, auto_provision = ?, allowed_domains = ?, updated_at = ? WHERE id = ?")
        .bind(&name).bind(&issuer).bind(&client_id).bind(&client_secret_enc).bind(&scopes).bind(i64::from(enabled)).bind(i64::from(auto)).bind(&domains).bind(&now).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "sso.provider.update",
        "sso_provider",
        Some(&id),
        json!({"enabled": enabled}),
    )
    .await;
    Ok(Json(json!({"updated": true, "id": id})))
}

pub async fn delete_provider(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let res = sqlx::query("DELETE FROM sso_providers WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace));
    }
    sqlx::query("DELETE FROM sso_states WHERE provider_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "sso.provider.delete",
        "sso_provider",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

pub async fn test_provider(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let issuer: Option<String> =
        sqlx::query_scalar("SELECT issuer FROM sso_providers WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let issuer = issuer.ok_or_else(|| nf(trace))?;
    let doc = discovery(&issuer, trace).await?;
    Ok(Json(
        json!({"ok": true, "issuer": doc["issuer"], "authorization_endpoint": doc["authorization_endpoint"], "token_endpoint": doc["token_endpoint"], "jwks_uri": doc["jwks_uri"]}),
    ))
}

fn url_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn request_origin(state: &AppState, headers: &HeaderMap) -> String {
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| *v == "https" || *v == "http")
        .unwrap_or(if state.config.cookie_secure {
            "https"
        } else {
            "http"
        })
        .to_string();
    let host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
        })
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}:{}", state.config.hostname, state.config.addr.port()));
    format!("{proto}://{host}")
}

pub async fn start(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let trace = &req.0;
    let row = sqlx::query(
        "SELECT id, issuer, client_id, scopes, enabled FROM sso_providers WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace))?;
    if row.try_get::<i64, _>("enabled").unwrap_or(0) == 0 {
        return Err(ApiError::conflict(trace, "SSO 提供商已停用"));
    }
    let issuer = row_str(&row, "issuer");
    let doc = discovery(&issuer, trace).await?;
    let redirect_uri = format!(
        "{}/api/v1/auth/sso/callback",
        request_origin(&state, &headers)
    );
    let state_token = random_token(32);
    let nonce = random_token(24);
    let verifier = random_token(48);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state_hash = Sha256::digest(state_token.as_bytes());
    let now = Utc::now();
    let id_state = new_id();
    sqlx::query("INSERT INTO sso_states (id, provider_id, state_hash, nonce, code_verifier, redirect_uri, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id_state).bind(&id).bind(state_hash.as_slice()).bind(&nonce).bind(&verifier).bind(&redirect_uri).bind((now + ChronoDuration::minutes(10)).to_rfc3339()).bind(now.to_rfc3339())
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    let client_type = match q.get("client_type").map(String::as_str) {
        Some("desktop") => "desktop",
        Some("pwa") => "pwa",
        _ => "web",
    };
    let auth_ep = doc["authorization_endpoint"].as_str().unwrap_or("");
    let sep = if auth_ep.contains('?') { '&' } else { '?' };
    let url = format!(
        "{auth_ep}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256&login_hint_client={}",
        url_encode(row_str(&row, "client_id").as_str()),
        url_encode(&redirect_uri),
        url_encode(&row_str(&row, "scopes")),
        url_encode(&state_token),
        url_encode(&nonce),
        url_encode(&challenge),
        url_encode(client_type)
    );
    Ok(Redirect::to(&url).into_response())
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.as_bytes()).ok()
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        return vec![n as u8];
    }
    let mut bytes = Vec::new();
    let mut v = n;
    while v > 0 {
        bytes.insert(0, (v & 0xff) as u8);
        v >>= 8;
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}
fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    let mut c = Vec::new();
    if b[0] & 0x80 != 0 {
        c.push(0);
    }
    c.extend_from_slice(b);
    der_tlv(0x02, &c)
}
fn rsa_spki_pem(n_bytes: &[u8], e_bytes: &[u8]) -> String {
    let mut rsa_pub = der_int(n_bytes);
    rsa_pub.extend(der_int(e_bytes));
    let rsa_seq = der_tlv(0x30, &rsa_pub);
    let mut alg_content = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    alg_content.extend(der_tlv(0x05, &[]));
    let alg = der_tlv(0x30, &alg_content);
    let mut bits = vec![0u8];
    bits.extend(rsa_seq);
    let bitstr = der_tlv(0x03, &bits);
    let mut spki_content = alg;
    spki_content.extend(bitstr);
    let spki = der_tlv(0x30, &spki_content);
    let b64 = STANDARD.encode(spki);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

async fn verify_id_token(
    id_token: &str,
    jwks: &Value,
    provider_issuer: &str,
    client_id: &str,
    expected_nonce: &str,
    trace: &str,
) -> ApiResult<Value> {
    let parts: Vec<&str> = id_token.split('.').collect();
    if parts.len() != 3 {
        return Err(bad_gateway(trace, "id_token 格式无效".into()));
    }
    let header: Value = serde_json::from_slice(
        &b64url_decode(parts[0])
            .ok_or_else(|| bad_gateway(trace, "id_token header 编码无效".into()))?,
    )
    .map_err(|_| bad_gateway(trace, "id_token header 无效".into()))?;
    if header["alg"].as_str() != Some("RS256") {
        return Err(bad_gateway(trace, "仅接受 RS256 签名的 id_token".into()));
    }
    let kid = header["kid"].as_str().unwrap_or("");
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| bad_gateway(trace, "JWKS 缺少 keys".into()))?;
    let jwk = keys
        .iter()
        .find(|k| {
            k["kty"].as_str() == Some("RSA") && (kid.is_empty() || k["kid"].as_str() == Some(kid))
        })
        .ok_or_else(|| bad_gateway(trace, "JWKS 中未找到匹配的 RSA 公钥".into()))?;
    let n = b64url_decode(jwk["n"].as_str().unwrap_or(""))
        .ok_or_else(|| bad_gateway(trace, "JWK n 非法".into()))?;
    let e = b64url_decode(jwk["e"].as_str().unwrap_or(""))
        .ok_or_else(|| bad_gateway(trace, "JWK e 非法".into()))?;
    let sig = b64url_decode(parts[2]).ok_or_else(|| bad_gateway(trace, "签名编码非法".into()))?;
    let dir = state_tmp_dir(trace)?;
    let tag = random_token(9);
    let pem_path = dir.join(format!("{tag}.pem"));
    let msg_path = dir.join(format!("{tag}.msg"));
    let sig_path = dir.join(format!("{tag}.sig"));
    let _ = tokio::fs::write(&pem_path, rsa_spki_pem(&n, &e)).await;
    let _ = tokio::fs::write(&msg_path, format!("{}.{}", parts[0], parts[1]).as_bytes()).await;
    let _ = tokio::fs::write(&sig_path, &sig).await;
    let out = Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-verify",
            pem_path.to_string_lossy().as_ref(),
            "-signature",
            sig_path.to_string_lossy().as_ref(),
            msg_path.to_string_lossy().as_ref(),
        ])
        .output()
        .await;
    let _ = tokio::fs::remove_file(&pem_path).await;
    let _ = tokio::fs::remove_file(&msg_path).await;
    let _ = tokio::fs::remove_file(&sig_path).await;
    let verified = matches!(&out, Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).contains("Verified OK"));
    if !verified {
        return Err(bad_gateway(trace, "id_token 签名校验失败".into()));
    }
    let claims: Value = serde_json::from_slice(
        &b64url_decode(parts[1])
            .ok_or_else(|| bad_gateway(trace, "id_token payload 编码无效".into()))?,
    )
    .map_err(|_| bad_gateway(trace, "id_token payload 无效".into()))?;
    let iss = claims["iss"].as_str().unwrap_or("");
    if iss.trim_end_matches('/') != provider_issuer.trim_end_matches('/') {
        return Err(bad_gateway(trace, "id_token issuer 不匹配".into()));
    }
    let aud_ok = match &claims["aud"] {
        Value::String(s) => s == client_id,
        Value::Array(a) => a.iter().any(|x| x.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(bad_gateway(trace, "id_token audience 不匹配".into()));
    }
    let now = Utc::now().timestamp();
    let exp = claims["exp"].as_i64().unwrap_or(0);
    if exp < now - 30 {
        return Err(bad_gateway(trace, "id_token 已过期".into()));
    }
    if let Some(iat) = claims["iat"].as_i64() {
        if iat > now + 120 {
            return Err(bad_gateway(trace, "id_token 签发时间异常".into()));
        }
    }
    if claims["nonce"].as_str() != Some(expected_nonce) {
        return Err(bad_gateway(trace, "id_token nonce 不匹配".into()));
    }
    if claims["sub"].as_str().is_none_or(|s| s.is_empty()) {
        return Err(bad_gateway(trace, "id_token 缺少 sub".into()));
    }
    Ok(claims)
}

fn state_tmp_dir(trace: &str) -> ApiResult<std::path::PathBuf> {
    let dir = std::env::temp_dir().join("linas-sso");
    std::fs::create_dir_all(&dir).map_err(|_| internal(trace))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn redirect_error(message: &str) -> Response {
    Redirect::to(&format!(
        "/?sso_error={}",
        url_encode(message.chars().take(180).collect::<String>().as_str())
    ))
    .into_response()
}

pub async fn callback(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    match callback_inner(&state, &req.0, &headers, &q).await {
        Ok(resp) => resp,
        Err(error) => {
            tracing::warn!(code = %error.code, detail = %error.detail, "sso callback rejected");
            redirect_error(&format!("单点登录失败：{}", error.title))
        }
    }
}

async fn callback_inner(
    state: &AppState,
    trace: &str,
    headers: &HeaderMap,
    q: &HashMap<String, String>,
) -> ApiResult<Response> {
    if let Some(err) = q.get("error") {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-SSO-DENIED",
            "身份提供商拒绝登录",
            q.get("error_description")
                .cloned()
                .unwrap_or_else(|| err.clone()),
        ));
    }
    let code = q
        .get("code")
        .ok_or_else(|| ApiError::field(trace, "code", "缺少授权码"))?
        .clone();
    let state_token = q
        .get("state")
        .ok_or_else(|| ApiError::field(trace, "state", "缺少 state"))?
        .clone();
    let state_hash = Sha256::digest(state_token.as_bytes());
    let row = sqlx::query("SELECT id, provider_id, nonce, code_verifier, redirect_uri, expires_at, used_at FROM sso_states WHERE state_hash = ?").bind(state_hash.as_slice())
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::new(trace, StatusCode::UNAUTHORIZED, "LINAS-SSO-STATE", "SSO 状态无效", "state 不存在或已被清理"))?;
    if row_opt_str(&row, "used_at").is_some() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-SSO-STATE",
            "SSO 状态已使用",
            "登录状态已被使用，请重新登录",
        ));
    }
    let expires_raw = row_str(&row, "expires_at");
    let expires = chrono::DateTime::parse_from_rfc3339(&expires_raw)
        .map_err(|_| internal(trace))?
        .with_timezone(&Utc);
    if Utc::now() > expires {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-SSO-STATE",
            "SSO 登录已超时",
            "请重新发起登录",
        ));
    }
    let consumed =
        sqlx::query("UPDATE sso_states SET used_at = ? WHERE id = ? AND used_at IS NULL")
            .bind(iso_now())
            .bind(row_str(&row, "id"))
            .execute(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    if consumed.rows_affected() == 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNAUTHORIZED,
            "LINAS-SSO-STATE",
            "SSO 状态已使用",
            "登录状态并发使用冲突，请重新登录",
        ));
    }
    let provider_id = row_str(&row, "provider_id");
    let prow = sqlx::query("SELECT id, name, issuer, client_id, client_secret_enc, auto_provision, allowed_domains, enabled FROM sso_providers WHERE id = ?").bind(&provider_id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace))?;
    if prow.try_get::<i64, _>("enabled").unwrap_or(0) == 0 {
        return Err(ApiError::conflict(trace, "SSO 提供商已停用"));
    }
    let issuer = row_str(&prow, "issuer");
    let client_id = row_str(&prow, "client_id");
    let secret = state
        .master_key
        .open(&row_str(&prow, "client_secret_enc"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| internal(trace))?;
    let doc = discovery(&issuer, trace).await?;
    let token_resp = curl_token(
        doc["token_endpoint"].as_str().unwrap_or(""),
        &[
            ("grant_type", "authorization_code".into()),
            ("code", code),
            ("redirect_uri", row_str(&row, "redirect_uri")),
            ("client_id", client_id.clone()),
            ("client_secret", secret),
            ("code_verifier", row_str(&row, "code_verifier")),
        ],
        trace,
    )
    .await?;
    let id_token = token_resp["id_token"]
        .as_str()
        .ok_or_else(|| bad_gateway(trace, "令牌响应缺少 id_token".into()))?;
    let jwks = curl_json(doc["jwks_uri"].as_str().unwrap_or(""), trace).await?;
    let claims = verify_id_token(
        id_token,
        &jwks,
        &issuer,
        &client_id,
        &row_str(&row, "nonce"),
        trace,
    )
    .await?;
    let sub = claims["sub"].as_str().unwrap_or("").to_string();
    let email = claims["email"].as_str().unwrap_or("").to_ascii_lowercase();
    if let Some(domains) = Some(row_str(&prow, "allowed_domains")).filter(|s| !s.is_empty()) {
        let domain = email.split('@').nth(1).unwrap_or("");
        if domain.is_empty() || !domains.split(',').any(|d| d.eq_ignore_ascii_case(domain)) {
            return Err(ApiError::new(
                trace,
                StatusCode::FORBIDDEN,
                "LINAS-SSO-DOMAIN",
                "邮箱域不在允许范围内",
                format!("仅允许 {} 域账户登录", domains),
            ));
        }
    }
    let user_row =
        sqlx::query("SELECT id, username FROM users WHERE sso_provider_id = ? AND sso_sub = ?")
            .bind(&provider_id)
            .bind(&sub)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    let user_id: String = if let Some(r) = user_row {
        row_str(&r, "id")
    } else {
        if prow.try_get::<i64, _>("auto_provision").unwrap_or(0) == 0 {
            return Err(ApiError::new(
                trace,
                StatusCode::FORBIDDEN,
                "LINAS-SSO-PROVISION",
                "账户未开通",
                "该 SSO 账户尚未关联本地用户，且未开启自动建户",
            ));
        }
        let base = claims["preferred_username"]
            .as_str()
            .or_else(|| email.split('@').next())
            .unwrap_or("sso");
        let mut uname: String = base
            .to_ascii_lowercase()
            .chars()
            .filter(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.')
            })
            .take(28)
            .collect();
        if uname.is_empty() || !uname.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
            uname = format!("sso{uname}");
        }
        let taken: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
            .bind(&uname)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);
        if taken.is_some() {
            let prefix: String = uname.chars().take(25).collect();
            uname = format!("{}-{}", prefix.trim_end_matches('-'), &new_id()[..6]);
        }
        let uid = crate::posix_sync::allocate_uid(state, trace).await?;
        let gid = crate::posix_sync::allocate_private_gid(state, trace).await?;
        let now = iso_now();
        let display = claims["name"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&uname)
            .chars()
            .take(64)
            .collect::<String>();
        let id = new_id();
        sqlx::query("INSERT INTO users (id, username, display_name, role, auth_source, status, uid, gid, mfa_required, mfa_methods, password_hash, password_changed_at, must_change_password, version, sso_provider_id, sso_sub, created_at, updated_at) VALUES (?, ?, ?, 'user', 'local', 'active', ?, ?, 0, '[\"sso\"]', NULL, ?, 0, 1, ?, ?, ?, ?)")
            .bind(&id).bind(&uname).bind(&display).bind(uid).bind(gid).bind(&now).bind(&provider_id).bind(&sub).bind(&now).bind(&now)
            .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "create sso user failed"); internal(trace) })?;
        if let Err(e) = crate::posix_sync::sync_user_os_identity(state, &id).await {
            tracing::error!(error = %e, "SSO 用户 POSIX 身份同步失败");
        }
        id
    };
    let user = crate::auth::load_user_by_id(&state.pool, &user_id)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace))?;
    if user.status != "active" {
        return Err(ApiError::forbidden(trace, "LINAS-SSO-USER", "账户已停用"));
    }
    let role = if user.role != crate::auth::Role::User {
        user.role
    } else {
        crate::auth::Role::User
    };
    let policy = crate::policy::load(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let ip = crate::auth::client_ip(headers, &state.config);
    let ua = crate::auth::user_agent(headers);
    let response = crate::auth::create_active_session(
        state,
        &user,
        role,
        "web",
        "SSO 单点登录",
        &ip,
        &ua,
        false,
        &policy,
        trace,
    )
    .await?;
    let cookie = response.headers().get(header::SET_COOKIE).cloned();
    let mut redirect = Redirect::to("/?sso=ok").into_response();
    if let Some(c) = cookie {
        redirect.headers_mut().append(header::SET_COOKIE, c);
    }
    Ok(redirect)
}

pub async fn cleanup_expired(state: &AppState) {
    let _ = sqlx::query("DELETE FROM sso_states WHERE expires_at < ? OR used_at IS NOT NULL")
        .bind(Utc::now().to_rfc3339())
        .execute(&state.pool)
        .await;
}
