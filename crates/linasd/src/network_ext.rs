//! A-35 hostname/DNS/default gateway/static routes with 120s confirmation and rollback.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, bad_cmd_error, iso_now, new_id, priv_exec, priv_write_file,
        require_cap, row_str,
    },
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
        "配置项不存在",
    )
}

async fn setting(state: &AppState, key: &str) -> Value {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&state.pool)
        .await
        .unwrap_or(None);
    raw.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}))
}
async fn put_setting(state: &AppState, key: &str, value: &Value, user: &str) -> ApiResult<()> {
    let now = iso_now();
    sqlx::query("INSERT INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version) VALUES (?, ?, ?, 0, ?, ?, 1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at, version = system_settings.version + 1")
        .bind(new_id()).bind(key).bind(value.to_string()).bind(user).bind(&now).execute(&state.pool).await.map_err(|_| internal("network-ext"))?;
    Ok(())
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = cidr.trim().split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    let p: u8 = prefix.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if p > max {
        return None;
    }
    Some((ip, p))
}
fn same_subnet(a: IpAddr, cidr: IpAddr, prefix: u8) -> bool {
    match (a, cidr) {
        (IpAddr::V4(a), IpAddr::V4(c)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            (u32::from(a) & mask) == (u32::from(c) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(c)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            (u128::from(a) & mask) == (u128::from(c) & mask)
        }
        _ => false,
    }
}
fn prefix_value(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

async fn interface_cidrs(iface: &str) -> Vec<(IpAddr, u8)> {
    let out = match tokio::process::Command::new("ip")
        .args(["-j", "addr", "show", "dev", iface])
        .output()
        .await
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let mut out_cidrs = Vec::new();
    for item in list {
        for a in item["addr_info"].as_array().into_iter().flatten() {
            if let Some(local) = a["local"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                out_cidrs.push((
                    local,
                    a["prefixlen"]
                        .as_u64()
                        .unwrap_or(prefix_value(local) as u64) as u8,
                ));
            }
        }
    }
    out_cidrs
}

async fn local_ipv4s() -> Vec<Ipv4Addr> {
    let out = match tokio::process::Command::new("ip")
        .args(["-j", "addr"])
        .output()
        .await
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let mut ips = Vec::new();
    for item in list {
        for a in item["addr_info"].as_array().into_iter().flatten() {
            if let Some(ip) = a["local"].as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                ips.push(ip);
            }
        }
    }
    ips
}

async fn mdns_conflict(hostname: &str) -> Option<String> {
    let target = format!("{hostname}.local");
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::process::Command::new("avahi-resolve-host-name")
            .arg(&target)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let ip: Ipv4Addr = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    if !local_ipv4s().await.contains(&ip) {
        Some(ip.to_string())
    } else {
        None
    }
}

fn valid_hostname(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 63
        || name.starts_with('-')
        || name.ends_with('-')
        || name.contains('.')
    {
        return false;
    }
    name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

async fn snapshot_network_config(state: &AppState) -> Value {
    let hostname = tokio::fs::read_to_string("/etc/hostname")
        .await
        .unwrap_or_default()
        .trim()
        .to_string();
    let rows = sqlx::query("SELECT id, destination, gateway, interface, metric, enabled FROM static_routes ORDER BY created_at ASC").fetch_all(&state.pool).await.unwrap_or_default();
    let routes: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "destination": row_str(r,"destination"), "gateway": row_str(r,"gateway"), "interface": row_str(r,"interface"), "metric": r.try_get::<i64,_>("metric").unwrap_or(100), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0})).collect();
    json!({"hostname": hostname, "dns": setting(state, "network.dns").await, "gateways": setting(state, "network.gateways").await, "static_routes": routes})
}

async fn create_change(
    state: &AppState,
    kind: &str,
    target: &str,
    previous: Value,
    new: Value,
    user: &str,
    trace: &str,
) -> ApiResult<Value> {
    let id = new_id();
    let now = Utc::now();
    let expires = (now + Duration::seconds(120)).to_rfc3339();
    sqlx::query("INSERT INTO network_config_changes (id, kind, target, previous_json, new_json, status, expires_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)")
        .bind(&id).bind(kind).bind(target).bind(previous.to_string()).bind(new.to_string()).bind(&expires).bind(user).bind(now.to_rfc3339()).bind(now.to_rfc3339())
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(json!({"trial_token": id, "expires_at": expires, "confirmation_timeout_seconds": 120}))
}

async fn apply_state(state: &AppState, prev: Value, target: Value, trace: &str) -> ApiResult<()> {
    let prev_host = prev["hostname"].as_str().unwrap_or("");
    let new_host = target["hostname"].as_str().unwrap_or(prev_host);
    if new_host != prev_host && !new_host.is_empty() {
        let hosts = tokio::fs::read_to_string("/etc/hosts")
            .await
            .unwrap_or_default();
        let mut lines: Vec<String> = hosts
            .lines()
            .filter(|l| !l.contains(prev_host))
            .map(str::to_string)
            .collect();
        lines.push(format!("127.0.1.1 {new_host}"));
        let content = format!("{}\n", lines.join("\n"));
        priv_write_file(
            state,
            "/etc/hostname",
            &format!("{new_host}\n"),
            0o644,
            trace,
        )
        .await?;
        priv_write_file(state, "/etc/hosts", &content, 0o644, trace).await?;
        let _ = priv_exec(
            state,
            "hostnamectl",
            &["set-hostname".into(), new_host.to_string()],
            None,
            trace,
        )
        .await;
    }
    let dns = &target["dns"];
    if dns.is_object() {
        let servers: Vec<String> = dns["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let searches: Vec<String> = dns["search_domains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        if servers.is_empty() {
            let _ = priv_exec(
                state,
                "rm",
                &[
                    "-f".into(),
                    "/etc/systemd/resolved.conf.d/90-linas.conf".into(),
                ],
                None,
                trace,
            )
            .await;
        } else {
            let mut conf = String::from("# Managed by LINAS\n[Resolve]\n");
            conf.push_str(&format!("DNS={}\n", servers.join(" ")));
            if !searches.is_empty() {
                conf.push_str(&format!("Domains={}\n", searches.join(" ")));
            }
            priv_write_file(
                state,
                "/etc/systemd/resolved.conf.d/90-linas.conf",
                &conf,
                0o644,
                trace,
            )
            .await?;
            let resolved = priv_exec(
                state,
                "systemctl",
                &["restart".into(), "systemd-resolved".into()],
                None,
                trace,
            )
            .await;
            if !resolved.as_ref().map(|o| o.ok).unwrap_or(false) {
                let mut resolv = String::new();
                for s in &servers {
                    resolv.push_str(&format!("nameserver {s}\n"));
                }
                if !searches.is_empty() {
                    resolv.push_str(&format!("search {}\n", searches.join(" ")));
                }
                priv_write_file(state, "/etc/resolv.conf", &resolv, 0o644, trace).await?;
            }
        }
        let _ = put_setting(state, "network.dns", dns, "network").await;
    }
    if let Some(gws) = target.get("gateways").filter(|v| v.is_object()) {
        for (iface, v) in gws.as_object().unwrap() {
            if let (Some(gw), Some(ip)) = (
                v["gateway"].as_str(),
                v["gateway"].as_str().and_then(|s| s.parse::<IpAddr>().ok()),
            ) {
                let metric = v["metric"].as_i64().unwrap_or(100);
                let args = if ip.is_ipv6() {
                    vec![
                        "-6".into(),
                        "route".into(),
                        "replace".into(),
                        "default".into(),
                        "via".into(),
                        gw.into(),
                        "dev".into(),
                        iface.clone(),
                        "metric".into(),
                        metric.to_string(),
                    ]
                } else {
                    vec![
                        "route".into(),
                        "replace".into(),
                        "default".into(),
                        "via".into(),
                        gw.into(),
                        "dev".into(),
                        iface.clone(),
                        "metric".into(),
                        metric.to_string(),
                    ]
                };
                let out = priv_exec(state, "ip", &args, None, trace).await?;
                if !out.ok {
                    return Err(bad_cmd_error(trace, "设置默认网关", &out));
                }
            }
        }
        let _ = put_setting(state, "network.gateways", gws, "network").await;
    }
    if let Some(routes) = target.get("static_routes").and_then(Value::as_array) {
        for r in routes {
            let dest = r["destination"].as_str().unwrap_or("");
            let gw = r["gateway"].as_str().unwrap_or("");
            let iface = r["interface"].as_str().unwrap_or("");
            let metric = r["metric"].as_i64().unwrap_or(100);
            let enabled = r["enabled"].as_bool().unwrap_or(true);
            if dest.is_empty() || gw.is_empty() || iface.is_empty() {
                continue;
            }
            let is_v6 = gw.contains(':');
            let mut args: Vec<String> = Vec::new();
            if is_v6 {
                args.push("-6".into());
            }
            args.extend([
                "route".into(),
                if enabled {
                    "replace".into()
                } else {
                    "del".into()
                },
                dest.into(),
                "via".into(),
                gw.into(),
                "dev".into(),
                iface.into(),
                "metric".into(),
                metric.to_string(),
            ]);
            let out = priv_exec(state, "ip", &args, None, trace).await?;
            if !out.ok && enabled {
                return Err(bad_cmd_error(trace, "应用静态路由", &out));
            }
        }
    }
    Ok(())
}

async fn restore_from(previous: &Value, state: &AppState, trace: &str) -> ApiResult<()> {
    let routes: Vec<Value> = previous["static_routes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let now = iso_now();
    sqlx::query("DELETE FROM static_routes")
        .execute(&state.pool)
        .await
        .ok();
    for r in routes {
        let _ = sqlx::query("INSERT INTO static_routes (id, destination, gateway, interface, metric, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(r["id"].as_str().unwrap_or("")).bind(r["destination"].as_str().unwrap_or("")).bind(r["gateway"].as_str().unwrap_or("")).bind(r["interface"].as_str().unwrap_or("")).bind(r["metric"].as_i64().unwrap_or(100)).bind(if r["enabled"].as_bool().unwrap_or(true) { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await;
    }
    apply_state(state, json!({}), previous.clone(), trace).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostnameReq {
    pub hostname: String,
}

pub async fn set_hostname(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<HostnameReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let hostname = body.hostname.trim().to_ascii_lowercase();
    if !valid_hostname(&hostname) {
        return Err(ApiError::field(
            trace,
            "hostname",
            "主机名仅允许 1–63 位字母、数字、连字符，且不能包含点号",
        ));
    }
    if let Some(ip) = mdns_conflict(&hostname).await {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-NET-MDNS-CONFLICT",
            "mDNS 主机名冲突",
            format!("{hostname}.local 已被 {ip} 占用，请更换主机名"),
        ));
    }
    let previous = snapshot_network_config(&state).await;
    let mut target = previous.clone();
    target["hostname"] = json!(hostname);
    apply_state(&state, previous.clone(), target.clone(), trace).await?;
    let change = create_change(
        &state,
        "hostname",
        &hostname,
        previous,
        target,
        &ctx.user.id,
        trace,
    )
    .await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.hostname.change",
        "network",
        Some("hostname"),
        json!({"hostname": hostname}),
    )
    .await;
    Ok(Json(json!({"hostname": hostname, "pending": change})))
}

pub async fn get_routing(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let hostname = tokio::fs::read_to_string("/etc/hostname")
        .await
        .unwrap_or_default()
        .trim()
        .to_string();
    let dns = setting(&state, "network.dns").await;
    let gateways = setting(&state, "network.gateways").await;
    let rows = sqlx::query("SELECT id, destination, gateway, interface, metric, enabled, created_at FROM static_routes ORDER BY metric ASC, created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let routes: Vec<Value> = rows.iter().map(|r| json!({"id": row_str(r,"id"), "destination": row_str(r,"destination"), "gateway": row_str(r,"gateway"), "interface": row_str(r,"interface"), "metric": r.try_get::<i64,_>("metric").unwrap_or(100), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "created_at": row_str(r,"created_at")})).collect();
    let pending = sqlx::query("SELECT id, kind, target, status, expires_at FROM network_config_changes WHERE status = 'active' AND expires_at > ? ORDER BY created_at DESC LIMIT 1").bind(iso_now()).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(Json(json!({
        "hostname": hostname,
        "dns": {"servers": dns["servers"].as_array().cloned().unwrap_or_default(), "search_domains": dns["search_domains"].as_array().cloned().unwrap_or_default()},
        "gateways": gateways, "static_routes": routes,
        "pending_change": pending.as_ref().map(|p| json!({"trial_token": row_str(p,"id"), "kind": row_str(p,"kind"), "target": row_str(p,"target"), "expires_at": row_str(p,"expires_at")})),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsReq {
    pub servers: Vec<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
}

fn valid_domain(d: &str) -> bool {
    let d = d.trim();
    !d.is_empty()
        && d.len() <= 253
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !d.starts_with('-')
        && !d.starts_with('.')
        && !d.contains("..")
}

pub async fn set_dns(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DnsReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.servers.is_empty() || body.servers.len() > 3 {
        return Err(ApiError::field(
            trace,
            "servers",
            "DNS 服务器数量必须为 1–3 个",
        ));
    }
    let mut servers = Vec::new();
    for s in &body.servers {
        let s = s.trim();
        if s.parse::<IpAddr>().is_err() {
            return Err(ApiError::field(
                trace,
                "servers",
                format!("DNS 服务器必须是纯 IP 地址：{s}"),
            ));
        }
        if !servers.iter().any(|x| x == s) {
            servers.push(s.to_string());
        }
    }
    if body.search_domains.len() > 6 {
        return Err(ApiError::field(trace, "search_domains", "搜索域最多 6 个"));
    }
    let mut domains = Vec::new();
    for d in &body.search_domains {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_domain(&d) {
            return Err(ApiError::field(
                trace,
                "search_domains",
                format!("搜索域非法：{d}"),
            ));
        }
        if !domains.iter().any(|x| x == &d) {
            domains.push(d);
        }
    }
    let previous = snapshot_network_config(&state).await;
    let dns = json!({"servers": servers, "search_domains": domains});
    let mut target = previous.clone();
    target["dns"] = dns.clone();
    apply_state(&state, previous.clone(), target.clone(), trace).await?;
    let change = create_change(&state, "dns", "dns", previous, target, &ctx.user.id, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.dns.update",
        "network",
        Some("dns"),
        dns.clone(),
    )
    .await;
    Ok(Json(json!({"dns": dns, "pending": change})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsTestReq {
    pub hostname: String,
}
pub async fn test_dns(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DnsTestReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let name = body.hostname.trim();
    if !valid_domain(name) {
        return Err(ApiError::field(trace, "hostname", "测试域名非法"));
    }
    let out = priv_exec(
        &state,
        "dig",
        &[
            "+short".into(),
            "+time=3".into(),
            "+tries=1".into(),
            name.to_string(),
        ],
        None,
        trace,
    )
    .await?;
    let addresses: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect();
    Ok(Json(
        json!({"hostname": name, "ok": out.ok && !addresses.is_empty(), "addresses": addresses, "detail": out.stderr.chars().take(300).collect::<String>()}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReq {
    pub gateway: String,
    #[serde(default = "default_metric")]
    pub metric: i64,
}
fn default_metric() -> i64 {
    100
}

pub async fn set_gateway(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(iface): AxPath<String>,
    NasJson(body): NasJson<GatewayReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !iface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || iface.len() > 15
    {
        return Err(ApiError::field(trace, "interface", "网络接口名非法"));
    }
    if body.metric < 1 || body.metric > 4294967295 {
        return Err(ApiError::field(
            trace,
            "metric",
            "metric 必须在 1–4294967295 之间",
        ));
    }
    let gw: IpAddr = body
        .gateway
        .trim()
        .parse()
        .map_err(|_| ApiError::field(trace, "gateway", "网关必须是 IP 地址"))?;
    let cidrs = interface_cidrs(&iface).await;
    if cidrs.is_empty() {
        return Err(ApiError::field(
            trace,
            "interface",
            "接口不存在或没有可用地址",
        ));
    }
    if !cidrs.iter().any(|(ip, p)| same_subnet(gw, *ip, *p)) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-NET-GATEWAY-SUBNET",
            "网关不在接口直连子网",
            "默认网关必须位于该接口直连子网内",
        ));
    }
    let previous = snapshot_network_config(&state).await;
    let mut gws = previous["gateways"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    gws.insert(
        iface.clone(),
        json!({"gateway": gw.to_string(), "metric": body.metric}),
    );
    let new_gws = Value::Object(gws);
    let mut target = previous.clone();
    target["gateways"] = new_gws.clone();
    apply_state(&state, previous.clone(), target.clone(), trace).await?;
    let change = create_change(
        &state,
        "gateway",
        &iface,
        previous,
        target,
        &ctx.user.id,
        trace,
    )
    .await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.gateway.set",
        "network",
        Some(&iface),
        json!({"gateway": gw.to_string(), "metric": body.metric}),
    )
    .await;
    Ok(Json(
        json!({"interface": iface, "gateway": gw.to_string(), "metric": body.metric, "pending": change}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRouteReq {
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    #[serde(default = "default_metric")]
    pub metric: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
fn default_true() -> bool {
    true
}

async fn validate_route(
    state: &AppState,
    body: &StaticRouteReq,
    trace: &str,
) -> ApiResult<(IpAddr, u8, IpAddr)> {
    let (dest, prefix) = parse_cidr(&body.destination)
        .ok_or_else(|| ApiError::field(trace, "destination", "目标必须是 CIDR，如 10.20.0.0/16"))?;
    if prefix == 0 {
        return Err(ApiError::field(
            trace,
            "destination",
            "禁止添加默认路由 0.0.0.0/0 或 ::/0，请使用默认网关配置",
        ));
    }
    let gw: IpAddr = body
        .gateway
        .trim()
        .parse()
        .map_err(|_| ApiError::field(trace, "gateway", "网关必须是 IP 地址"))?;
    if gw.is_ipv4() != dest.is_ipv4() {
        return Err(ApiError::field(
            trace,
            "gateway",
            "网关与目标 CIDR 地址族不一致",
        ));
    }
    if body.metric < 1 || body.metric > 4294967295 {
        return Err(ApiError::field(
            trace,
            "metric",
            "metric 必须在 1–4294967295 之间",
        ));
    }
    if !body
        .interface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || body.interface.len() > 15
    {
        return Err(ApiError::field(trace, "interface", "接口名非法"));
    }
    let cidrs = interface_cidrs(&body.interface).await;
    if cidrs.is_empty() {
        return Err(ApiError::field(
            trace,
            "interface",
            "接口不存在或没有可用地址",
        ));
    }
    if !cidrs.iter().any(|(ip, p)| same_subnet(gw, *ip, *p)) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-NET-GATEWAY-SUBNET",
            "网关不在接口直连子网",
            "静态路由网关必须位于所选接口的直连子网内",
        ));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM static_routes")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if count >= 64 {
        return Err(ApiError::conflict(trace, "静态路由最多 64 条"));
    }
    Ok((dest, prefix, gw))
}

pub async fn create_static_route(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<StaticRouteReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let _ = validate_route(&state, &body, trace).await?;
    let dup: Option<String> = sqlx::query_scalar(
        "SELECT id FROM static_routes WHERE destination = ? AND interface = ? AND metric = ?",
    )
    .bind(body.destination.trim())
    .bind(body.interface.trim())
    .bind(body.metric)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    if dup.is_some() {
        return Err(ApiError::conflict(
            trace,
            "相同目标、接口与 metric 的静态路由已存在",
        ));
    }
    let id = new_id();
    let now = iso_now();
    sqlx::query("INSERT INTO static_routes (id, destination, gateway, interface, metric, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(body.destination.trim()).bind(body.gateway.trim()).bind(body.interface.trim()).bind(body.metric).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let previous = snapshot_network_config(&state).await;
    if let Err(error) = apply_state(&state, json!({}), previous.clone(), trace).await {
        sqlx::query("DELETE FROM static_routes WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await
            .ok();
        return Err(error);
    }
    let change = create_change(
        &state,
        "static_route",
        &id,
        previous.clone(),
        previous,
        &ctx.user.id,
        trace,
    )
    .await?;
    audit_action(&state, &headers, &ctx, "network.static_route.create", "static_route", Some(&id), json!({"destination": body.destination, "gateway": body.gateway, "interface": body.interface, "metric": body.metric})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "destination": body.destination.trim(), "gateway": body.gateway.trim(), "interface": body.interface.trim(), "metric": body.metric, "enabled": body.enabled, "pending": change}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRoutePatch {
    pub destination: Option<String>,
    pub gateway: Option<String>,
    pub interface: Option<String>,
    pub metric: Option<i64>,
    pub enabled: Option<bool>,
}

pub async fn update_static_route(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<StaticRoutePatch>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let row = sqlx::query(
        "SELECT destination, gateway, interface, metric, enabled FROM static_routes WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .ok_or_else(|| nf(trace))?;
    let req_model = StaticRouteReq {
        destination: body
            .destination
            .unwrap_or_else(|| row_str(&row, "destination")),
        gateway: body.gateway.unwrap_or_else(|| row_str(&row, "gateway")),
        interface: body.interface.unwrap_or_else(|| row_str(&row, "interface")),
        metric: body
            .metric
            .unwrap_or_else(|| row.try_get::<i64, _>("metric").unwrap_or(100)),
        enabled: body
            .enabled
            .unwrap_or_else(|| row.try_get::<i64, _>("enabled").unwrap_or(1) != 0),
    };
    let _ = validate_route(&state, &req_model, trace).await?;
    let previous = snapshot_network_config(&state).await;
    sqlx::query("UPDATE static_routes SET destination = ?, gateway = ?, interface = ?, metric = ?, enabled = ?, updated_at = ? WHERE id = ?")
        .bind(req_model.destination.trim()).bind(req_model.gateway.trim()).bind(req_model.interface.trim()).bind(req_model.metric).bind(if req_model.enabled { 1 } else { 0 }).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let target = snapshot_network_config(&state).await;
    if let Err(error) = apply_state(&state, previous.clone(), target.clone(), trace).await {
        let _ = restore_from(&previous, &state, trace).await;
        return Err(error);
    }
    let change = create_change(
        &state,
        "static_route",
        &id,
        previous,
        target,
        &ctx.user.id,
        trace,
    )
    .await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.static_route.update",
        "static_route",
        Some(&id),
        json!({"enabled": req_model.enabled, "metric": req_model.metric}),
    )
    .await;
    Ok(Json(json!({"id": id, "updated": true, "pending": change})))
}

pub async fn delete_static_route(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let previous = snapshot_network_config(&state).await;
    let res = sqlx::query("DELETE FROM static_routes WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(nf(trace));
    }
    let target = snapshot_network_config(&state).await;
    if let Err(error) = apply_state(&state, previous.clone(), target.clone(), trace).await {
        let _ = restore_from(&previous, &state, trace).await;
        return Err(error);
    }
    let change = create_change(
        &state,
        "static_route_delete",
        &id,
        previous,
        target,
        &ctx.user.id,
        trace,
    )
    .await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.static_route.delete",
        "static_route",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id, "pending": change})))
}

pub async fn commit_change(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let row =
        sqlx::query("SELECT status, expires_at, kind FROM network_config_changes WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace))?;
    if row_str(&row, "status") != "active" {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-NET-CHANGE-DONE",
            "确认已结束",
            "该配置变更已确认或已回滚",
        ));
    }
    if row_str(&row, "expires_at") < iso_now() {
        rollback_change_inner(&state, &id, trace).await?;
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-NET-CHANGE-EXPIRED",
            "确认已超时并回滚",
            "超过 120 秒未确认，系统已恢复原配置",
        ));
    }
    sqlx::query("UPDATE network_config_changes SET status = 'committed', updated_at = ? WHERE id = ? AND status = 'active'").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.change.commit",
        "network_config_change",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"trial_token": id, "status": "committed"})))
}

pub async fn rollback_change(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    rollback_change_inner(&state, &id, trace).await?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.change.rollback",
        "network_config_change",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"trial_token": id, "status": "rolled_back"})))
}

async fn rollback_change_inner(state: &AppState, id: &str, trace: &str) -> ApiResult<()> {
    let row = sqlx::query("SELECT previous_json, status FROM network_config_changes WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| nf(trace))?;
    if row_str(&row, "status") != "active" {
        return Ok(());
    }
    let previous: Value =
        serde_json::from_str(&row_str(&row, "previous_json")).unwrap_or_else(|_| json!({}));
    restore_from(&previous, state, trace).await?;
    sqlx::query("UPDATE network_config_changes SET status = 'rolled_back', updated_at = ? WHERE id = ? AND status = 'active'").bind(iso_now()).bind(id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok(())
}

pub async fn network_change_tick(state: &AppState) {
    let rows = sqlx::query("SELECT id, previous_json FROM network_config_changes WHERE status = 'active' AND expires_at <= ?").bind(iso_now()).fetch_all(&state.pool).await.unwrap_or_default();
    for row in rows {
        let id = row_str(&row, "id");
        let previous: Value =
            serde_json::from_str(&row_str(&row, "previous_json")).unwrap_or_else(|_| json!({}));
        if restore_from(&previous, state, "network-change-tick")
            .await
            .is_ok()
        {
            let _ = sqlx::query("UPDATE network_config_changes SET status = 'rolled_back', updated_at = ? WHERE id = ? AND status = 'active'").bind(iso_now()).bind(&id).execute(&state.pool).await;
        }
    }
}
