use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, bad_cmd_error, get_setting, iso_now, new_id, priv_exec, priv_write_file, put_setting, require_cap, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError { ApiError::internal(trace) }

async fn local_exec(program: &str, args: &[&str]) -> Option<String> {
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::process::Command::new(program).args(args).output()).await.ok()?.ok()?;
    if !output.status.success() { return None; }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn read_trim(path: &str) -> String { std::fs::read_to_string(path).unwrap_or_default().trim().to_string() }

fn net_stats() -> HashMap<String, (u64, u64)> {
    let mut map = HashMap::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/net/dev") {
        for line in raw.lines().skip(2) {
            if let Some((name, rest)) = line.split_once(':') {
                let cols: Vec<&str> = rest.split_whitespace().collect();
                if cols.len() >= 9 {
                    map.insert(name.trim().to_string(), (cols[0].parse().unwrap_or(0), cols[8].parse().unwrap_or(0)));
                }
            }
        }
    }
    map
}

pub async fn overview(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let saved: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    let ip_json: Value = local_exec("ip", &["-j", "addr"]).await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!([]));
    let route_json: Value = local_exec("ip", &["-j", "route"]).await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!([]));
    let stats = net_stats();
    let mut interfaces = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let base = entry.path();
            let operstate = read_trim(&format!("{}/operstate", base.display()));
            let mac = read_trim(&format!("{}/address", base.display()));
            let mtu: u32 = read_trim(&format!("{}/mtu", base.display())).parse().unwrap_or(0);
            let carrier: u32 = read_trim(&format!("{}/carrier", base.display())).parse().unwrap_or(0);
            let speed: u32 = read_trim(&format!("{}/speed", base.display())).parse().unwrap_or(0);
            let is_wireless = base.join("wireless").exists();
            let addrs: Vec<Value> = ip_json.as_array().into_iter().flatten().filter(|i| i["ifname"].as_str() == Some(name.as_str()))
                .flat_map(|i| i["addr_info"].as_array().cloned().unwrap_or_default()).map(|a| json!({
                    "family": a["family"], "address": a["local"], "prefixlen": a["prefixlen"], "scope": a["scope"], "dynamic": a["dynamic"].as_bool().unwrap_or(false)
                })).collect();
            let routes: Vec<Value> = route_json.as_array().into_iter().flatten().filter(|r| r["dev"].as_str() == Some(name.as_str())).map(|r| json!({"destination": r["dst"], "gateway": r["gateway"], "metric": r["metric"]})).collect();
            let traffic = stats.get(&name).copied().unwrap_or((0, 0));
            let config = saved.get(&name).cloned().unwrap_or(json!({"mode": "dhcp"}));
            interfaces.push(json!({
                "name": name, "mac": mac, "mtu": mtu, "operstate": operstate, "carrier": carrier == 1,
                "speed_mbps": speed, "wireless": is_wireless, "addresses": addrs, "routes": routes,
                "rx_bytes": traffic.0, "tx_bytes": traffic.1, "config": config
            }));
        }
    }
    interfaces.sort_by(|a, b| {
        let rank = |n: &str| if n == "lo" { 2 } else if n.starts_with("e") { 0 } else { 1 };
        rank(a["name"].as_str().unwrap_or("")).cmp(&rank(b["name"].as_str().unwrap_or(""))).then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    let hostname = read_trim("/etc/hostname");
    let resolv = read_trim("/etc/resolv.conf");
    Ok(Json(json!({
        "hostname": hostname, "interfaces": interfaces,
        "dns": resolv.lines().filter_map(|l| l.strip_prefix("nameserver ").map(str::trim)).collect::<Vec<_>>(),
        "ip_forward": read_trim("/proc/sys/net/ipv4/ip_forward") == "1",
        "firewall_enabled": priv_exec(&state, "nft", &["list".into(), "chain".into(), "inet".into(), "linas".into(), "input".into()], None, trace).await.map(|o| o.ok && o.stdout.contains("policy drop")).unwrap_or(false),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceReq { pub mode: String, pub address: Option<String>, pub gateway: Option<String>, pub dns: Option<Vec<String>>, pub mtu: Option<u32> }

fn valid_ifname(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn valid_ip(value: &str) -> bool { value.parse::<std::net::IpAddr>().is_ok() }
fn valid_cidr(value: &str) -> bool {
    let Some((ip, prefix)) = value.split_once('/') else { return false; };
    let Ok(prefix) = prefix.parse::<u8>() else { return false; };
    match ip.parse::<std::net::IpAddr>() { Ok(std::net::IpAddr::V4(_)) => prefix <= 32, Ok(std::net::IpAddr::V6(_)) => prefix <= 128, _ => false }
}

pub async fn update_interface(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(name): AxPath<String>, NasJson(body): NasJson<InterfaceReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !valid_ifname(&name) || !std::path::Path::new("/sys/class/net").join(&name).exists() { return Err(ApiError::field(trace, "name", "网络接口不存在")); }
    if name == "lo" { return Err(ApiError::field(trace, "name", "不能修改回环接口")); }
    if !matches!(body.mode.as_str(), "dhcp" | "static" | "disabled") { return Err(ApiError::field(trace, "mode", "mode 允许 dhcp、static、disabled")); }
    if let Some(mtu) = body.mtu && !(576..=9000).contains(&mtu) { return Err(ApiError::field(trace, "mtu", "MTU 允许范围 576–9000")); }
    if body.mode == "static" {
        let addr = body.address.as_deref().unwrap_or("");
        if !valid_cidr(addr) { return Err(ApiError::field(trace, "address", "静态地址必须是 CIDR 格式（如 192.168.1.10/24）")); }
        let gw = body.gateway.as_deref().unwrap_or("");
        if !valid_ip(gw) { return Err(ApiError::field(trace, "gateway", "网关 IP 不合法")); }
    }
    let mut dns = Vec::new();
    for server in body.dns.clone().unwrap_or_default() { if !valid_ip(&server) { return Err(ApiError::field(trace, "dns", "DNS 服务器 IP 不合法")); } dns.push(server); }
    ensure_no_active_trial(&state, trace).await?;
    let trial_snapshot = snapshot_network(&state, trace).await?;
    let old_file_path = format!("/etc/systemd/network/10-linas-{name}.network");
    let old_config: Option<Value> = get_setting(&state.pool, "network.interfaces").await.and_then(|v| v.get(&name).cloned());
    let previous_file: Option<String> = if old_config.is_some() { Some(render_interface_file(&name, &old_config.unwrap_or_default())) } else { None };
    let new_config = json!({"mode": body.mode, "address": body.address, "gateway": body.gateway, "dns": dns, "mtu": body.mtu});
    let content = render_interface_file(&name, &new_config);
    priv_write_file(&state, &old_file_path, &content, 0o644, trace).await?;
    let reload = priv_exec(&state, "networkctl", &["reload".into()], None, trace).await?;
    if !reload.ok { if let Some(prev) = previous_file { let _ = priv_write_file(&state, &old_file_path, &prev, 0o644, trace).await; } return Err(bad_cmd_error(trace, "重载网络配置", &reload)); }
    let _ = priv_exec(&state, "networkctl", &["reconfigure".into(), name.clone()], None, trace).await;
    let mut all: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    if !all.is_object() { all = json!({}); }
    all[&name] = new_config.clone();
    put_setting(&state.pool, "network.interfaces", &all, &ctx.user.id).await.map_err(|_| internal(trace))?;
    let trial = insert_trial(&state, "interface.update", &name, trial_snapshot, &ctx.user.id, trace).await?;
    audit_action(&state, &headers, &ctx, "network.interface.update", "network_interface", Some(&name), json!({"config": new_config, "trial": trial.0})).await;
    Ok(Json(json!({"updated": true, "interface": name, "config": new_config, "trial_token": trial.0, "expires_at": trial.1, "trial_seconds": 120})))
}

fn render_interface_file(name: &str, config: &Value) -> String {
    let mode = config["mode"].as_str().unwrap_or("dhcp");
    let mut out = format!("# Managed by LINAS. Do not edit.\n[Match]\nName={name}\n\n[Network]\n");
    match mode {
        "dhcp" => out.push_str("DHCP=yes\n"),
        "disabled" => out.push_str("LinkLocalAddressing=no\nIPv6AcceptRA=no\n"),
        _ => {
            out.push_str("DHCP=no\nIPv6AcceptRA=no\n");
            if let Some(a) = config["address"].as_str() { out.push_str(&format!("Address={a}\n")); }
            if let Some(g) = config["gateway"].as_str() { out.push_str(&format!("Gateway={g}\n")); }
            for d in config["dns"].as_array().into_iter().flatten().filter_map(Value::as_str) { out.push_str(&format!("DNS={d}\n")); }
        }
    }
    if let Some(m) = config["mtu"].as_u64() { out.push_str(&format!("MTU={m}\n")); }
    out
}

// ---------- Firewall ----------

fn validate_port(port: i64, trace: &str, field: &str) -> ApiResult<()> {
    if !(1..=65535).contains(&port) { return Err(ApiError::field(trace, field, "端口范围必须为 1–65535")); }
    Ok(())
}

/// LINAS 影视、相册、音乐独立应用的专用 HTTPS 端口。
/// 与飞牛影视 8005、相册 8006 的独立应用入口保持一致；音乐使用独立端口 8007。
pub const MEDIA_APP_PORTS: [u16; 3] = [8005, 8006, 8007];

fn media_app_ports() -> Value {
    json!({"cinema": MEDIA_APP_PORTS[0], "photos": MEDIA_APP_PORTS[1], "music": MEDIA_APP_PORTS[2]})
}

pub async fn get_management_ports(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (http_port, https_port) = management_ports();
    Ok(Json(json!({"http_port": http_port, "https_port": https_port, "app_ports": media_app_ports()})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementPortsReq { pub http_port: u16, pub https_port: u16 }

fn ports_valid(http: u16, https: u16) -> Result<(), &'static str> {
    if !(1024..=65535).contains(&http) || !(1024..=65535).contains(&https) { return Err("端口必须在 1024–65535 之间"); }
    if http == https { return Err("HTTP 与 HTTPS 端口不能相同"); }
    if [8443u16, 8098].contains(&http) || [8443u16, 8098].contains(&https) || MEDIA_APP_PORTS.contains(&http) || MEDIA_APP_PORTS.contains(&https) { return Err("端口与系统服务或独立影音应用端口冲突"); }
    Ok(())
}

async fn write_port_config(state: &AppState, http: u16, https: u16, trace: &str) -> ApiResult<()> {
    priv_write_file(state, "/etc/nginx/linas/http-listen.inc", &format!("listen {http} default_server;\nlisten [::]:{http} default_server;\n"), 0o644, trace).await?;
    priv_write_file(state, "/etc/nginx/linas/https-listen.inc", &format!("listen {https} ssl default_server;\nlisten [::]:{https} ssl default_server;\n"), 0o644, trace).await?;
    priv_write_file(state, "/etc/nginx/linas/https-redirect.inc", &format!("return 308 https://$host:{https}$request_uri;\n"), 0o644, trace).await?;
    priv_write_file(state, "/etc/linas/ports.json", &json!({"http_port": http, "https_port": https, "app_ports": media_app_ports()}).to_string(), 0o600, trace).await?;
    Ok(())
}

pub async fn set_management_ports(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ManagementPortsReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let (old_http, old_https) = management_ports();
    ports_valid(body.http_port, body.https_port).map_err(|e| ApiError::field(trace, "https_port", e))?;
    let (http, https) = (body.http_port, body.https_port);
    let old_files: Vec<(&str, Option<String>)> = ["/etc/nginx/linas/http-listen.inc", "/etc/nginx/linas/https-listen.inc", "/etc/nginx/linas/https-redirect.inc"]
        .iter().map(|p| (*p, std::fs::read_to_string(p).ok())).collect();
    write_port_config(&state, http, https, trace).await?;
    let test = priv_exec(&state, "nginx", &["-t".into()], None, trace).await?;
    if !test.ok {
        for (path, old) in &old_files { if let Some(content) = old { let _ = priv_write_file(&state, path, content, 0o644, trace).await; } }
        let _ = write_port_config(&state, old_http, old_https, trace).await;
        return Err(bad_cmd_error(trace, "校验 Nginx 端口配置", &test));
    }
    let reload = priv_exec(&state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
    if !reload.as_ref().map(|o| o.ok).unwrap_or(false) {
        for (path, old) in &old_files { if let Some(content) = old { let _ = priv_write_file(&state, path, content, 0o644, trace).await; } }
        let _ = write_port_config(&state, old_http, old_https, trace).await;
        let _ = priv_exec(&state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
        return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-NGINX-RELOAD", "无法重载 Nginx", "新端口未生效，已恢复原配置"));
    }
    let firewall = apply_firewall(&state, trace).await;
    if let Err(error) = firewall {
        for (path, old) in &old_files { if let Some(content) = old { let _ = priv_write_file(&state, path, content, 0o644, trace).await; } }
        let _ = write_port_config(&state, old_http, old_https, trace).await;
        let _ = priv_exec(&state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
        let _ = apply_firewall(&state, trace).await;
        return Err(error);
    }
    audit_action(&state, &headers, &ctx, "network.ports.update", "system", None, json!({"http_port": http, "https_port": https})).await;
    Ok(Json(json!({"http_port": http, "https_port": https, "app_ports": media_app_ports(), "urls": {"http": format!("http://<host>:{http}"), "https": format!("https://<host>:{https}"), "apps": {"cinema": "https://<host>:8005", "photos": "https://<host>:8006", "music": "https://<host>:8007"}}})))
}

pub fn management_ports() -> (u16, u16) {
    let parsed = std::fs::read_to_string("/etc/linas/ports.json").ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let get = |key: &str, fallback: u16| parsed.as_ref().and_then(|v| v.get(key)).and_then(|v| v.as_u64())
        .filter(|p| (1024..=65535).contains(p)).map(|p| p as u16).unwrap_or(fallback);
    (get("http_port", 7666), get("https_port", 8666))
}

/// DLNA 外部客户端白名单：允许 CIDR 或单个 IP，拒绝前缀 0（不放行全网）与未指定地址。
pub fn valid_client_cidr(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() { return false; }
    if let Some((addr, prefix)) = value.split_once('/') {
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else { return false; };
        let Ok(p) = prefix.parse::<u8>() else { return false; };
        if p == 0 { return false; }
        return match ip { std::net::IpAddr::V4(_) => p <= 32, std::net::IpAddr::V6(_) => p <= 128 };
    }
    match value.parse::<std::net::IpAddr>() { Ok(ip) => !ip.is_unspecified(), Err(_) => false }
}

fn valid_cidr_any(value: &str) -> bool {
    let Some((addr, prefix)) = value.split_once('/') else { return value.parse::<std::net::IpAddr>().is_ok(); };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else { return false; };
    let Ok(p) = prefix.parse::<u8>() else { return false; };
    match ip { std::net::IpAddr::V4(_) => p <= 32, std::net::IpAddr::V6(_) => p <= 128 }
}

async fn management_access_config(state: &AppState) -> Value {
    let mut v = get_setting(&state.pool, "network.management_access").await.unwrap_or_else(|| json!({"mode":"private_only","cidrs":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","::1/128","fc00::/7","fe80::/10"]}));
    if v["mode"].as_str().is_none() { v["mode"] = json!("private_only"); }
    if !v["cidrs"].is_array() { v["cidrs"] = json!([]); }
    v
}

pub async fn get_management_access(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    Ok(Json(json!({"settings": management_access_config(&state).await})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementAccessReq { pub mode: String, #[serde(default)] pub cidrs: Vec<String> }

pub async fn set_management_access(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ManagementAccessReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    if !matches!(body.mode.as_str(), "private_only" | "allow_all") { return Err(ApiError::field(trace, "mode", "mode 允许 private_only、allow_all")); }
    if body.cidrs.len() > 64 { return Err(ApiError::field(trace, "cidrs", "最多 64 个管理网段")); }
    let mut cidrs: Vec<String> = Vec::new();
    for c in &body.cidrs {
        let c = c.trim();
        if !valid_cidr_any(c) { return Err(ApiError::field(trace, "cidrs", format!("非法 CIDR: {c}"))); }
        if !cidrs.iter().any(|x| x == c) { cidrs.push(c.to_string()); }
    }
    let value = json!({"mode": body.mode, "cidrs": cidrs});
    put_setting(&state.pool, "network.management_access", &value, &ctx.user.id).await.map_err(|_| internal(trace))?;
    apply_firewall(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.management_access.update", "network", Some("management_access"), value.clone()).await;
    Ok(Json(json!({"saved": true, "settings": value})))
}

async fn render_firewall_inner(state: &AppState, trace: &str) -> ApiResult<String> {
    let rules = sqlx::query("SELECT id, name, family, action, protocol, port_start, port_end, source, enabled, priority FROM firewall_rules WHERE enabled = 1 ORDER BY priority ASC, created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let forwards = sqlx::query("SELECT name, protocol, external_port, internal_ip, internal_port FROM port_forwards WHERE enabled = 1")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let (http_port, https_port) = management_ports();
    let app_ports = MEDIA_APP_PORTS.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    // 用户规则必须排在默认服务放行规则之前；否则封禁/拒绝管理端口的规则不会命中。
    // 单事务 add+delete 后重建 inet linas，兼容 nftables 1.0/1.1，绝不 flush ruleset。
    let mut conf = String::from("#!/usr/sbin/nft -f\n# Managed by LINAS. Do not edit.\nadd table inet linas\ndelete table inet linas\n\ntable inet linas {\n    chain input {\n        type filter hook input priority 0; policy drop;\n        iif lo accept\n");
    let mut prerouting = String::new();
    let mut postrouting = String::new();
    for row in rules {
        let family = row_str(&row, "family"); let action = row_str(&row, "action"); let proto = row_str(&row, "protocol");
        let start = row.try_get::<Option<i64>, _>("port_start").unwrap_or(None);
        let end = row.try_get::<Option<i64>, _>("port_end").unwrap_or(None).or(start);
        let source = row_str(&row, "source");
        let mut parts: Vec<String> = Vec::new();
        if !source.is_empty() { parts.push(format!("{} saddr {source}", if family == "inet6" { "ip6" } else { "ip" })); }
        if let Some(s) = start { if let Some(p) = proto_option(&proto) { parts.push(format!("{p} dport {}", match end { Some(e) if e != s => format!("{s}-{e}"), _ => s.to_string() })); } }
        if parts.is_empty() && proto.is_empty() { continue; }
        let fam_prefix = if family == "inet6" { "meta nfproto ipv6 " } else { "" };
        conf.push_str(&format!("        {fam_prefix}{} {action}\n", parts.join(" ")));
    }
    let mgmt_ports = format!("tcp dport {{ 22, {http_port}, {https_port}, {app_ports} }}");
    conf.push_str("        ct state established,related accept\n        ct state invalid drop\n        ip protocol icmp accept\n        meta l4proto ipv6-icmp accept\n");
    // F-48：DLNA 外部客户端按各实例白名单 CIDR 过滤（SSDP 发现 UDP 1900 + 媒体 HTTP 端口）。
    // 主控实例读取 media.dlna；影视/相册/音乐三个独立 DLNA 实例读取经内部 API 同步的 media.dlna.apps。
    let global_dlna = get_setting(&state.pool, "media.dlna").await.unwrap_or(Value::Null);
    let app_dlna = get_setting(&state.pool, "media.dlna.apps").await.unwrap_or(Value::Null);
    let mut dlna_instances: Vec<Value> = Vec::new();
    if global_dlna["enabled"].as_bool() == Some(true) { dlna_instances.push(global_dlna); }
    for key in ["cinema", "photos", "music"] {
        if app_dlna[key]["enabled"].as_bool() == Some(true) { dlna_instances.push(app_dlna[key].clone()); }
    }
    for dlna in dlna_instances {
        let port = dlna["port"].as_u64().filter(|p| (1..=65535).contains(p)).unwrap_or(8200);
        let configured: Vec<String> = dlna["allowed_clients"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
        let defaults = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"];
        let list: Vec<&str> = if configured.is_empty() { defaults.to_vec() } else { configured.iter().map(String::as_str).filter(|c| valid_client_cidr(c)).collect() };
        let v4: Vec<&str> = list.iter().copied().filter(|c| !c.contains(':')).collect();
        let v6: Vec<&str> = list.iter().copied().filter(|c| c.contains(':')).collect();
        if !v4.is_empty() {
            conf.push_str(&format!("        ip saddr {{ {} }} udp dport {{ 1900, {port} }} accept\n", v4.join(", ")));
            conf.push_str(&format!("        ip saddr {{ {} }} tcp dport {port} accept\n", v4.join(", ")));
        }
        if !v6.is_empty() {
            conf.push_str(&format!("        ip6 saddr {{ {} }} udp dport {{ 1900, {port} }} accept\n", v6.join(", ")));
            conf.push_str(&format!("        ip6 saddr {{ {} }} tcp dport {port} accept\n", v6.join(", ")));
        }
    }
    let access = management_access_config(state).await;
    if access["mode"].as_str() == Some("allow_all") {
        conf.push_str(&format!("        {mgmt_ports} accept\n"));
    } else {
        let cidrs: Vec<String> = access["cidrs"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
        let v4: Vec<&str> = cidrs.iter().map(String::as_str).filter(|c| c.contains(':') == false).collect();
        let v6: Vec<&str> = cidrs.iter().map(String::as_str).filter(|c| c.contains(':')).collect();
        if !v4.is_empty() { conf.push_str(&format!("        ip saddr {{ {} }} {mgmt_ports} accept\n", v4.join(", "))); }
        if !v6.is_empty() { conf.push_str(&format!("        ip6 saddr {{ {} }} {mgmt_ports} accept\n", v6.join(", "))); }
        if v4.is_empty() && v6.is_empty() { conf.push_str("        # 管理来源白名单为空：管理端口默认拒绝所有来源\n"); }
    }
    conf.push_str(&data_service_firewall_rules(state).await);
    conf.push_str("        udp dport 68 accept\n");
    // 转发链 policy accept 不跨基础链覆盖 Docker/libvirt 的 drop 规则，同时避免 DNAT 后内部端口被误判拦截。
    conf.push_str("    }\n    chain forward {\n        type filter hook forward priority 0; policy accept;\n    }\n");
    if !forwards.is_empty() {
        for row in &forwards {
            // inet 族 NAT 必须带地址族限定（dnat ip to），且 IP 必须解析为合法 IPv4 才写入配置，防止历史脏数据破坏整表语法。
            let Ok(ip4) = row_str(row, "internal_ip").parse::<std::net::Ipv4Addr>() else { continue };
            let proto = row_str(row, "protocol"); let p = proto_option(&proto).unwrap_or("tcp");
            let ext = row.try_get::<i64, _>("external_port").unwrap_or(0);
            let int_port = row.try_get::<i64, _>("internal_port").unwrap_or(0);
            prerouting.push_str(&format!("        iifname != \"lo\" {p} dport {ext} dnat ip to {ip4}:{int_port}\n"));
            postrouting.push_str(&format!("        ip daddr {ip4} {p} dport {int_port} masquerade\n"));
        }
        conf.push_str(&format!("    chain prerouting {{\n        type nat hook prerouting priority dstnat; policy accept;\n{prerouting}    }}\n    chain postrouting {{\n        type nat hook postrouting priority srcnat; policy accept;\n{postrouting}    }}\n"));
    }
    conf.push_str("}\n");
    Ok(conf)
}

const PRIVATE_V4_CIDRS: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"];
const PRIVATE_V6_CIDRS: &[&str] = &["fc00::/7", "fe80::/10"];

fn push_scoped_tcp(conf: &mut String, v4: &[String], v6: &[String], port: u16, comment: &str) {
    conf.push_str(&format!("        # {comment}\n"));
    if !v4.is_empty() { conf.push_str(&format!("        ip saddr {{ {} }} tcp dport {port} accept\n", v4.join(", "))); }
    if !v6.is_empty() { conf.push_str(&format!("        ip6 saddr {{ {} }} tcp dport {port} accept\n", v6.join(", "))); }
}

async fn data_service_firewall_rules(state: &AppState) -> String {
    let load = |key: &'static str| {
        let pool = state.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT value_json FROM protocol_settings WHERE key = ?")
                .bind(key).fetch_optional(&pool).await.ok().flatten()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok()).unwrap_or(Value::Null)
        }
    };
    let smb = load("smb").await;
    let smb_enabled = smb["enabled"].as_bool().unwrap_or(true);
    let smb_disc = smb["network_discovery"].as_bool().unwrap_or(true);
    let nfs = load("nfs").await;
    let nfs_enabled = nfs["enabled"].as_bool().unwrap_or(false);
    let nfs_v3 = nfs["nfsv3"].as_bool().unwrap_or(false);
    let iscsi_enabled = get_setting(&state.pool, "iscsi.service_enabled").await.and_then(|v| v.as_bool()).unwrap_or(true);

    let pv4: Vec<String> = PRIVATE_V4_CIDRS.iter().map(|s| s.to_string()).collect();
    let pv6: Vec<String> = PRIVATE_V6_CIDRS.iter().map(|s| s.to_string()).collect();
    let mut conf = String::new();
    if smb_enabled {
        push_scoped_tcp(&mut conf, &pv4, &pv6, 445, "SMB 文件共享（私网）");
        if smb_disc {
            if !pv4.is_empty() { conf.push_str(&format!("        ip saddr {{ {} }} udp dport 5353 accept\n", pv4.join(", "))); }
            if !pv6.is_empty() { conf.push_str(&format!("        ip6 saddr {{ {} }} udp dport 5353 accept\n", pv6.join(", "))); }
        }
    }
    if nfs_enabled {
        let custom: Vec<String> = nfs["allowed_cidrs"].as_array().into_iter().flatten()
            .filter_map(|v| v.as_str()).map(str::trim).filter(|c| valid_client_cidr(c)).map(str::to_string).collect();
        let nv4: Vec<String> = if custom.is_empty() { pv4.clone() } else { custom.iter().filter(|c| !c.contains(':')).cloned().collect() };
        let nv6: Vec<String> = if custom.is_empty() { pv6.clone() } else { custom.iter().filter(|c| c.contains(':')).cloned().collect() };
        push_scoped_tcp(&mut conf, &nv4, &nv6, 2049, "NFS 文件共享（限定来源）");
        if !nv4.is_empty() { conf.push_str(&format!("        ip saddr {{ {} }} udp dport 2049 accept\n", nv4.join(", "))); }
        if !nv6.is_empty() { conf.push_str(&format!("        ip6 saddr {{ {} }} udp dport 2049 accept\n", nv6.join(", "))); }
        if nfs_v3 {
            push_scoped_tcp(&mut conf, &nv4, &nv6, 111, "NFSv3 rpcbind（限定来源）");
            if !nv4.is_empty() { conf.push_str(&format!("        ip saddr {{ {} }} udp dport 111 accept\n", nv4.join(", "))); }
            if !nv6.is_empty() { conf.push_str(&format!("        ip6 saddr {{ {} }} udp dport 111 accept\n", nv6.join(", "))); }
        }
    }
    if iscsi_enabled {
        push_scoped_tcp(&mut conf, &pv4, &pv6, 3260, "iSCSI 块存储（私网）");
    }
    conf
}

pub async fn render_firewall(state: &AppState, trace: &str) -> ApiResult<String> { render_firewall_inner(state, trace).await }

fn proto_option(proto: &str) -> Option<&'static str> {
    match proto { "tcp" => Some("tcp"), "udp" => Some("udp"), _ => None }
}

pub async fn apply_firewall(state: &AppState, trace: &str) -> ApiResult<()> {
    let conf = render_firewall(state, trace).await?;
    // 先写候选配置并完成语法与内核原子加载，成功后才覆盖持久 /etc/nftables.conf，避免写坏持久文件后设备重启失联。
    let staging = "/run/linas/firewall-next.nft";
    priv_write_file(state, staging, &conf, 0o644, trace).await?;
    priv_write_file(state, "/etc/sysctl.d/90-linas-forward.conf", "net.ipv4.ip_forward=1\n", 0o644, trace).await?;
    let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "nftables.service".into()], None, trace).await;
    let check = priv_exec(state, "nft", &["-c".into(), "-f".into(), staging.into()], None, trace).await?;
    if !check.ok { return Err(bad_cmd_error(trace, "校验防火墙规则", &check)); }
    let out = priv_exec(state, "nft", &["-f".into(), staging.into()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "应用防火墙规则", &out)); }
    priv_write_file(state, "/etc/nftables.conf", &conf, 0o644, trace).await?;
    Ok(())
}

pub async fn list_firewall(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, family, action, protocol, port_start, port_end, source, enabled, priority, created_at FROM firewall_rules ORDER BY priority ASC, created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r, "id"), "name": row_str(&r, "name"), "family": row_str(&r, "family"), "action": row_str(&r, "action"),
        "protocol": row_str(&r, "protocol"), "port_start": r.try_get::<Option<i64>, _>("port_start").unwrap_or(None),
        "port_end": r.try_get::<Option<i64>, _>("port_end").unwrap_or(None), "source": row_str(&r, "source"),
        "enabled": r.try_get::<i64, _>("enabled").unwrap_or(0) != 0, "priority": r.try_get::<i64, _>("priority").unwrap_or(100), "created_at": row_str(&r, "created_at")
    })).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallReq { pub name: String, #[serde(default = "default_inet")] pub family: String, #[serde(default = "default_accept")] pub action: String, #[serde(default = "default_tcp")] pub protocol: String, pub port_start: Option<i64>, pub port_end: Option<i64>, #[serde(default)] pub source: String, #[serde(default = "default_true")] pub enabled: bool, #[serde(default = "default_priority")] pub priority: i64 }
fn default_inet() -> String { "inet".into() }
fn default_accept() -> String { "accept".into() }
fn default_tcp() -> String { "tcp".into() }
fn default_true() -> bool { true }
fn default_priority() -> i64 { 100 }

pub async fn create_firewall_rule(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<FirewallReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.name.trim().is_empty() || body.name.len() > 64 { return Err(ApiError::field(trace, "name", "规则名称长度必须为 1–64")); }
    if !matches!(body.family.as_str(), "inet" | "inet6") { return Err(ApiError::field(trace, "family", "family 允许 inet、inet6")); }
    if !matches!(body.action.as_str(), "accept" | "drop" | "reject") { return Err(ApiError::field(trace, "action", "action 允许 accept、drop、reject")); }
    if !matches!(body.protocol.as_str(), "tcp" | "udp" | "any") { return Err(ApiError::field(trace, "protocol", "protocol 允许 tcp、udp、any")); }
    if body.protocol == "any" && (body.port_start.is_some() || body.port_end.is_some()) { return Err(ApiError::field(trace, "protocol", "protocol=any 时不能指定端口")); }
    if let Some(p) = body.port_start { validate_port(p, trace, "port_start")?; }
    if let Some(p) = body.port_end { validate_port(p, trace, "port_end")?; }
    if let (Some(a), Some(b)) = (body.port_start, body.port_end) && b < a { return Err(ApiError::field(trace, "port_end", "port_end 不能小于 port_start")); }
    if !body.source.is_empty() && !valid_cidr(&body.source) { return Err(ApiError::field(trace, "source", "source 必须是 IP/CIDR，留空表示任意来源")); }
    if body.action != "accept" && body.protocol == "any" && body.source.is_empty() && body.port_start.is_none() {
        return Err(ApiError::field(trace, "action", "拒绝/丢弃规则必须指定来源 IP 或端口，禁止无条件丢弃全部入站流量"));
    }
    let id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO firewall_rules (id, name, family, action, protocol, port_start, port_end, source, enabled, priority, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(body.name.trim()).bind(&body.family).bind(&body.action).bind(&body.protocol).bind(body.port_start).bind(body.port_end).bind(&body.source).bind(if body.enabled { 1 } else { 0 }).bind(body.priority).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = apply_firewall(&state, trace).await { sqlx::query("DELETE FROM firewall_rules WHERE id = ?").bind(&id).execute(&state.pool).await.ok(); return Err(error); }
    audit_action(&state, &headers, &ctx, "network.firewall.create", "firewall_rule", Some(&id), json!({"name": body.name})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name}))))
}

pub async fn delete_firewall_rule(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("DELETE FROM firewall_rules WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "防火墙规则不存在")); }
    apply_firewall(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.firewall.delete", "firewall_rule", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallPatch { pub name: Option<String>, pub family: Option<String>, pub action: Option<String>, pub protocol: Option<String>, pub port_start: Option<i64>, pub port_end: Option<i64>, pub source: Option<String>, pub enabled: Option<bool>, pub priority: Option<i64> }

fn validate_firewall_fields(name: &str, family: &str, action: &str, protocol: &str, port_start: Option<i64>, port_end: Option<i64>, source: &str, trace: &str) -> ApiResult<()> {
    if name.trim().is_empty() || name.len() > 64 { return Err(ApiError::field(trace, "name", "规则名称长度必须为 1–64")); }
    if !matches!(family, "inet" | "inet6") { return Err(ApiError::field(trace, "family", "family 允许 inet、inet6")); }
    if !matches!(action, "accept" | "drop" | "reject") { return Err(ApiError::field(trace, "action", "action 允许 accept、drop、reject")); }
    if !matches!(protocol, "tcp" | "udp" | "any") { return Err(ApiError::field(trace, "protocol", "protocol 允许 tcp、udp、any")); }
    if protocol == "any" && (port_start.is_some() || port_end.is_some()) { return Err(ApiError::field(trace, "protocol", "protocol=any 时不能指定端口")); }
    if let Some(p) = port_start { validate_port(p, trace, "port_start")?; }
    if let Some(p) = port_end { validate_port(p, trace, "port_end")?; }
    if let (Some(a), Some(b)) = (port_start, port_end) && b < a { return Err(ApiError::field(trace, "port_end", "port_end 不能小于 port_start")); }
    if !source.is_empty() && !valid_cidr(source) { return Err(ApiError::field(trace, "source", "source 必须是 IP/CIDR，留空表示任意来源")); }
    if action != "accept" && protocol == "any" && source.is_empty() && port_start.is_none() {
        return Err(ApiError::field(trace, "action", "拒绝/丢弃规则必须指定来源 IP 或端口，禁止无条件丢弃全部入站流量"));
    }
    Ok(())
}

pub async fn update_firewall_rule(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<FirewallPatch>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let row = sqlx::query("SELECT name, family, action, protocol, port_start, port_end, source, enabled, priority FROM firewall_rules WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "防火墙规则不存在"))?;
    let name = body.name.unwrap_or_else(|| row_str(&row, "name"));
    let family = body.family.unwrap_or_else(|| row_str(&row, "family"));
    let action = body.action.unwrap_or_else(|| row_str(&row, "action"));
    let protocol = body.protocol.unwrap_or_else(|| row_str(&row, "protocol"));
    let port_start = body.port_start.or(row.try_get::<Option<i64>, _>("port_start").unwrap_or(None));
    let port_end = body.port_end.or(row.try_get::<Option<i64>, _>("port_end").unwrap_or(None));
    let source = body.source.unwrap_or_else(|| row_str(&row, "source"));
    let enabled = body.enabled.unwrap_or_else(|| row.try_get::<i64, _>("enabled").unwrap_or(1) != 0);
    let priority = body.priority.unwrap_or_else(|| row.try_get::<i64, _>("priority").unwrap_or(100));
    validate_firewall_fields(&name, &family, &action, &protocol, port_start, port_end, &source, trace)?;
    let before = sqlx::query("SELECT name, family, action, protocol, port_start, port_end, source, enabled, priority FROM firewall_rules WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.ok().flatten().map(|r| json!({"name": row_str(&r,"name"), "family": row_str(&r,"family"), "action": row_str(&r,"action"), "protocol": row_str(&r,"protocol"), "port_start": r.try_get::<Option<i64>,_>("port_start").unwrap_or(None), "port_end": r.try_get::<Option<i64>,_>("port_end").unwrap_or(None), "source": row_str(&r,"source"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "priority": r.try_get::<i64,_>("priority").unwrap_or(100)}));
    sqlx::query("UPDATE firewall_rules SET name = ?, family = ?, action = ?, protocol = ?, port_start = ?, port_end = ?, source = ?, enabled = ?, priority = ?, updated_at = ? WHERE id = ?")
        .bind(name.trim()).bind(&family).bind(&action).bind(&protocol).bind(port_start).bind(port_end).bind(&source).bind(if enabled { 1 } else { 0 }).bind(priority).bind(iso_now()).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = apply_firewall(&state, trace).await {
        if let Some(prev) = before {
            let _ = sqlx::query("UPDATE firewall_rules SET name = ?, family = ?, action = ?, protocol = ?, port_start = ?, port_end = ?, source = ?, enabled = ?, priority = ? WHERE id = ?")
                .bind(prev["name"].as_str().unwrap_or("")).bind(prev["family"].as_str().unwrap_or("inet")).bind(prev["action"].as_str().unwrap_or("accept")).bind(prev["protocol"].as_str().unwrap_or("tcp")).bind(prev["port_start"].as_i64()).bind(prev["port_end"].as_i64()).bind(prev["source"].as_str().unwrap_or("")).bind(if prev["enabled"].as_bool().unwrap_or(true) { 1 } else { 0 }).bind(prev["priority"].as_i64().unwrap_or(100)).bind(&id).execute(&state.pool).await;
            let _ = apply_firewall(&state, trace).await;
        }
        return Err(error);
    }
    audit_action(&state, &headers, &ctx, "network.firewall.update", "firewall_rule", Some(&id), json!({"name": name, "enabled": enabled, "priority": priority})).await;
    Ok(Json(json!({"id": id, "updated": true, "enabled": enabled, "priority": priority})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallReorder { pub ids: Vec<String> }
pub async fn reorder_firewall(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<FirewallReorder>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let existing: Vec<String> = sqlx::query_scalar("SELECT id FROM firewall_rules ORDER BY priority ASC, created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    if body.ids.len() != existing.len() || body.ids.iter().enumerate().any(|(i, id)| !existing.contains(id) || existing[..i].contains(id)) {
        return Err(ApiError::field(trace, "ids", "ids 必须完整且无重复地包含当前全部防火墙规则"));
    }
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    for (i, id) in body.ids.iter().enumerate() {
        sqlx::query("UPDATE firewall_rules SET priority = ?, updated_at = ? WHERE id = ?").bind(((i + 1) * 10) as i64).bind(iso_now()).bind(id).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    }
    tx.commit().await.map_err(|_| internal(trace))?;
    apply_firewall(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.firewall.reorder", "firewall_rule", None, json!({"order": body.ids})).await;
    Ok(Json(json!({"reordered": true, "ids": body.ids})))
}

pub async fn test_firewall(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let conf = render_firewall(&state, trace).await?;
    let out = priv_exec(&state, "nft", &["-c".into(), "-f".into(), "-".into()], Some(&conf), trace).await?;
    let access = management_access_config(&state).await;
    let (http_port, https_port) = management_ports();
    let mgmt_needle = format!("22, {http_port}, {https_port},");
    let mgmt_lines: Vec<&str> = conf.lines().filter(|l| l.contains("tcp dport") && l.contains(&mgmt_needle)).collect();
    let default_drop = conf.contains("type filter hook input priority 0; policy drop;") && !conf.contains("flush ruleset");
    let management_whitelist = !mgmt_lines.is_empty() && (access["mode"].as_str() == Some("allow_all") || mgmt_lines.iter().all(|l| l.contains("saddr")));
    let established_related = conf.contains("ct state established,related accept");
    let forward_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM port_forwards WHERE enabled = 1").fetch_one(&state.pool).await.unwrap_or(0);
    let port_forward = conf.matches(" dnat ip to ").count() as i64 == forward_count && (forward_count == 0 || conf.contains("chain postrouting"));
    let checks_all_ok = default_drop && management_whitelist && established_related && port_forward;
    Ok(Json(json!({
        "ok": out.ok && checks_all_ok,
        "syntax_ok": out.ok,
        "stderr": out.stderr.chars().take(1000).collect::<String>(),
        "checks": [
            {"name": "default_drop", "ok": default_drop},
            {"name": "management_whitelist", "ok": management_whitelist},
            {"name": "established_related", "ok": established_related},
            {"name": "port_forward", "ok": port_forward}
        ],
        "rules": conf.lines().filter(|l| l.trim_start().starts_with("tcp") || l.trim_start().starts_with("udp") || l.trim_start().starts_with("ip saddr")).count()
    })))
}

// ---------- Port forwards ----------

pub async fn list_forwards(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, protocol, external_port, internal_ip, internal_port, enabled, created_at FROM port_forwards ORDER BY created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "name": row_str(&r, "name"), "protocol": row_str(&r, "protocol"), "external_port": r.try_get::<i64, _>("external_port").unwrap_or(0), "internal_ip": row_str(&r, "internal_ip"), "internal_port": r.try_get::<i64, _>("internal_port").unwrap_or(0), "enabled": r.try_get::<i64, _>("enabled").unwrap_or(0) != 0, "created_at": row_str(&r, "created_at")})).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardReq { pub name: String, #[serde(default = "default_tcp")] pub protocol: String, pub external_port: i64, pub internal_ip: String, pub internal_port: i64, #[serde(default = "default_true")] pub enabled: bool }

pub async fn create_forward(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ForwardReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.name.trim().is_empty() || body.name.len() > 64 { return Err(ApiError::field(trace, "name", "名称长度必须为 1–64")); }
    if !matches!(body.protocol.as_str(), "tcp" | "udp") { return Err(ApiError::field(trace, "protocol", "protocol 允许 tcp、udp")); }
    validate_port(body.external_port, trace, "external_port")?; validate_port(body.internal_port, trace, "internal_port")?;
    if body.internal_ip.parse::<std::net::Ipv4Addr>().is_err() { return Err(ApiError::field(trace, "internal_ip", "internal_ip 必须是 IPv4 地址")); }
    let id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO port_forwards (id, name, protocol, external_port, internal_ip, internal_port, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(body.name.trim()).bind(&body.protocol).bind(body.external_port).bind(&body.internal_ip).bind(body.internal_port).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = apply_firewall(&state, trace).await { sqlx::query("DELETE FROM port_forwards WHERE id = ?").bind(&id).execute(&state.pool).await.ok(); return Err(error); }
    audit_action(&state, &headers, &ctx, "network.forward.create", "port_forward", Some(&id), json!({"external_port": body.external_port, "internal_ip": body.internal_ip})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "name": body.name}))))
}

pub async fn delete_forward(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("DELETE FROM port_forwards WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "端口转发规则不存在")); }
    apply_firewall(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.forward.delete", "port_forward", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

// ---------- Reverse proxy ----------

pub async fn list_proxies(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, hostname, upstream, tls, enabled, active, access_cidrs_json, custom_headers_json, last_test_at, last_test_ok, created_at FROM proxy_rules ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": row_str(&r, "id"), "hostname": row_str(&r, "hostname"), "upstream": row_str(&r, "upstream"),
        "tls": r.try_get::<i64, _>("tls").unwrap_or(0) != 0, "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0,
        "active": r.try_get::<i64, _>("active").unwrap_or(1) != 0,
        "access_cidrs": serde_json::from_str::<Value>(&row_str(&r, "access_cidrs_json")).unwrap_or_else(|_| json!([])),
        "custom_headers": serde_json::from_str::<Value>(&row_str(&r, "custom_headers_json")).unwrap_or_else(|_| json!({})),
        "last_test_at": r.try_get::<Option<String>, _>("last_test_at").ok().flatten(), "last_test_ok": r.try_get::<Option<i64>, _>("last_test_ok").unwrap_or(None).map(|v| v != 0),
        "created_at": row_str(&r, "created_at")
    })).collect();
    Ok(Json(json!({"items": items})))
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.contains('.') && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') && !host.starts_with('-') && !host.contains("..")
}

fn validate_upstream(url: &str) -> Result<String, &'static str> {
    let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) else { return Err("上游必须是 http:// 或 https:// URL"); };
    if rest.contains('@') || rest.chars().any(|c| c.is_whitespace() || c.is_control() || c == ';') { return Err("上游 URL 非法"); }
    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') { authority.split(']').next().unwrap_or("").trim_start_matches('[').to_string() } else { authority.split(':').next().unwrap_or("").to_string() };
    if host.eq_ignore_ascii_case("169.254.169.254") || host.to_ascii_lowercase().starts_with("169.254.") || host == "metadata.google.internal" || host == "100.100.100.200" {
        return Err("禁止代理到云元数据地址");
    }
    if host.is_empty() { return Err("上游主机不能为空"); }
    Ok(url.trim_end_matches('/').to_string())
}

fn sanitize_headers(headers: &Value) -> ApiResult<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    if headers.is_null() { return Ok(out); }
    let obj = headers.as_object().ok_or_else(|| ApiError::field("proxy", "custom_headers", "自定义头必须是 JSON 对象"))?;
    if obj.len() > 32 { return Err(ApiError::field("proxy", "custom_headers", "自定义头最多 32 个")); }
    for (k, v) in obj {
        let key = k.trim(); let val = v.as_str().ok_or_else(|| ApiError::field("proxy", "custom_headers", "自定义头值必须是字符串"))?;
        if key.is_empty() || key.len() > 128 || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') { return Err(ApiError::field("proxy", "custom_headers", format!("自定义头名称非法：{key}"))); }
        if matches!(key.to_ascii_lowercase().as_str(), "host" | "content-length" | "transfer-encoding" | "connection" | "upgrade") { return Err(ApiError::field("proxy", "custom_headers", format!("禁止覆盖关键代理头：{key}"))); }
        if val.len() > 1024 || val.chars().any(|c| c == '\r' || c == '\n' || c == '\0') { return Err(ApiError::field("proxy", "custom_headers", "自定义头值包含非法字符")); }
        out.insert(key.to_string(), val.to_string());
    }
    Ok(out)
}

fn sanitize_cidrs(cidrs: &[String], trace: &str) -> ApiResult<Vec<String>> {
    if cidrs.len() > 64 { return Err(ApiError::field(trace, "access_cidrs", "访问控制网段最多 64 个")); }
    let mut out: Vec<String> = Vec::new();
    for c in cidrs {
        let c = c.trim();
        if !valid_cidr_any(c) { return Err(ApiError::field(trace, "access_cidrs", format!("非法 CIDR：{c}"))); }
        if c == "0.0.0.0/0" || c == "::/0" { return Err(ApiError::field(trace, "access_cidrs", "禁止允许全部公网来源 0.0.0.0/0 或 ::/0")); }
        out.push(c.to_string());
    }
    out.sort(); out.dedup(); Ok(out)
}

async fn apply_proxies(state: &AppState, trace: &str) -> ApiResult<()> {
    let rows = sqlx::query("SELECT hostname, upstream, tls, enabled, active, access_cidrs_json, custom_headers_json FROM proxy_rules ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut conf = String::from("# Managed by LINAS. Do not edit.\n");
    for r in rows {
        if r.try_get::<i64, _>("enabled").unwrap_or(1) == 0 || r.try_get::<i64, _>("active").unwrap_or(1) == 0 { continue; }
        let host = row_str(&r, "hostname"); let upstream = row_str(&r, "upstream"); let tls = r.try_get::<i64, _>("tls").unwrap_or(1) != 0;
        let cidrs: Vec<String> = serde_json::from_str(&row_str(&r, "access_cidrs_json")).unwrap_or_default();
        let custom: std::collections::BTreeMap<String, String> = serde_json::from_str(&row_str(&r, "custom_headers_json")).unwrap_or_default();
        let mut headers = String::new();
        for (k, v) in custom { headers.push_str(&format!("        proxy_set_header {k} \"{}\";\n", v.replace('"', "\\\""))); }
        let listen = if tls { "    listen 443 ssl;\n    ssl_certificate /etc/nginx/tls/linas.crt;\n    ssl_certificate_key /etc/nginx/tls/linas.key;\n" } else { "    listen 80;\n" };
        let scheme = if tls { "https" } else { "http" };
        let mut access = String::new();
        if !cidrs.is_empty() {
            for c in &cidrs { access.push_str(&format!("        allow {c};\n")); }
            access.push_str("        deny all;\n");
        }
        conf.push_str(&format!("server {{\n{listen}    server_name {host};\n    client_max_body_size 20g;\n    location / {{\n{access}        proxy_pass {upstream};\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto {scheme};\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n{headers}        proxy_read_timeout 3600s;\n    }}\n}}\n"));
    }
    priv_write_file(state, "/etc/nginx/conf.d/linas-proxy.conf", &conf, 0o644, trace).await?;
    let test = priv_exec(state, "nginx", &["-t".into()], None, trace).await?;
    if !test.ok { return Err(bad_cmd_error(trace, "校验 Nginx 配置", &test)); }
    let _ = priv_exec(state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyReq {
    pub hostname: String, pub upstream: String,
    #[serde(default = "default_true")] pub tls: bool,
    #[serde(default = "default_true")] pub enabled: bool,
    #[serde(default = "default_true")] pub active: bool,
    #[serde(default)] pub access_cidrs: Vec<String>,
    #[serde(default)] pub custom_headers: Value,
}

pub async fn create_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ProxyReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let hostname = body.hostname.trim().to_ascii_lowercase();
    if !valid_hostname(&hostname) { return Err(ApiError::field(trace, "hostname", "主机名必须是合法域名，如 app.example.com")); }
    let upstream = validate_upstream(body.upstream.trim()).map_err(|e| ApiError::field(trace, "upstream", e))?;
    let cidrs = sanitize_cidrs(&body.access_cidrs, trace)?;
    let custom = sanitize_headers(&body.custom_headers)?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM proxy_rules WHERE hostname = ?").bind(&hostname).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "该主机名的反向代理已存在")); }
    let id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO proxy_rules (id, hostname, upstream, tls, enabled, active, access_cidrs_json, custom_headers_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&hostname).bind(&upstream).bind(if body.tls { 1 } else { 0 }).bind(if body.enabled { 1 } else { 0 }).bind(if body.active && body.enabled { 1 } else { 0 })
        .bind(json!(cidrs).to_string()).bind(json!(custom).to_string()).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = apply_proxies(&state, trace).await { sqlx::query("DELETE FROM proxy_rules WHERE id = ?").bind(&id).execute(&state.pool).await.ok(); let _ = apply_proxies(&state, trace).await; return Err(error); }
    audit_action(&state, &headers, &ctx, "network.proxy.create", "proxy_rule", Some(&id), json!({"hostname": hostname, "upstream": upstream, "active": body.active})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "hostname": hostname, "upstream": upstream, "active": body.active && body.enabled}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyPatch {
    pub hostname: Option<String>, pub upstream: Option<String>, pub tls: Option<bool>, pub enabled: Option<bool>, pub active: Option<bool>,
    pub access_cidrs: Option<Vec<String>>, pub custom_headers: Option<Value>,
}

pub async fn update_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>, NasJson(body): NasJson<ProxyPatch>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let row = sqlx::query("SELECT hostname, upstream, tls, enabled, active, access_cidrs_json, custom_headers_json FROM proxy_rules WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "反向代理规则不存在"))?;
    let hostname = body.hostname.map(|h| h.trim().to_ascii_lowercase()).unwrap_or_else(|| row_str(&row, "hostname"));
    if !valid_hostname(&hostname) { return Err(ApiError::field(trace, "hostname", "主机名必须是合法域名")); }
    let upstream = validate_upstream(body.upstream.as_deref().unwrap_or(&row_str(&row, "upstream"))).map_err(|e| ApiError::field(trace, "upstream", e))?;
    let tls = body.tls.unwrap_or_else(|| row.try_get::<i64,_>("tls").unwrap_or(1) != 0);
    let enabled = body.enabled.unwrap_or_else(|| row.try_get::<i64,_>("enabled").unwrap_or(1) != 0);
    let active = body.active.unwrap_or_else(|| row.try_get::<i64,_>("active").unwrap_or(1) != 0);
    let cidrs_json = row_str(&row, "access_cidrs_json"); let cidrs: Vec<String> = body.access_cidrs.unwrap_or_else(|| serde_json::from_str(&cidrs_json).unwrap_or_default());
    let cidrs = sanitize_cidrs(&cidrs, trace)?;
    let headers_json = row_str(&row, "custom_headers_json");
    let custom_in = body.custom_headers.unwrap_or_else(|| serde_json::from_str(&headers_json).unwrap_or_else(|_| json!({})));
    let custom = sanitize_headers(&custom_in)?;
    let dup: Option<String> = sqlx::query_scalar("SELECT id FROM proxy_rules WHERE hostname = ? AND id != ?").bind(&hostname).bind(&id).fetch_optional(&state.pool).await.unwrap_or(None);
    if dup.is_some() { return Err(ApiError::conflict(trace, "该主机名的反向代理已存在")); }
    sqlx::query("UPDATE proxy_rules SET hostname = ?, upstream = ?, tls = ?, enabled = ?, active = ?, access_cidrs_json = ?, custom_headers_json = ?, updated_at = ? WHERE id = ?")
        .bind(&hostname).bind(&upstream).bind(if tls { 1 } else { 0 }).bind(if enabled { 1 } else { 0 }).bind(if active && enabled { 1 } else { 0 }).bind(json!(cidrs).to_string()).bind(json!(custom).to_string()).bind(iso_now()).bind(&id)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    apply_proxies(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.proxy.update", "proxy_rule", Some(&id), json!({"hostname": hostname, "enabled": enabled, "active": active})).await;
    Ok(Json(json!({"id": id, "updated": true, "hostname": hostname, "upstream": upstream, "tls": tls, "enabled": enabled, "active": active && enabled})))
}

pub async fn test_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let row = sqlx::query("SELECT hostname, upstream FROM proxy_rules WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "反向代理规则不存在"))?;
    let host = row_str(&row, "hostname"); let upstream = row_str(&row, "upstream");
    let probe_url = format!("{upstream}/");
    let out = priv_exec(&state, "curl", &["-sS".into(), "-o".into(), "/dev/null".into(), "-w".into(), "%{http_code}".into(), "--max-time".into(), "5".into(), "--resolve".into(), format!("{host}:443:127.0.0.1"), probe_url.clone()], None, trace).await;
    let (ok, detail) = match &out { Ok(o) => (o.ok && o.stdout.trim() != "000" && !o.stdout.trim().is_empty(), format!("HTTP {} {}", o.stdout.trim(), o.stderr.chars().take(300).collect::<String>())), Err(e) => (false, e.detail.chars().take(300).collect::<String>()) };
    sqlx::query("UPDATE proxy_rules SET last_test_at = ?, last_test_ok = ?, updated_at = ? WHERE id = ?").bind(iso_now()).bind(if ok { 1 } else { 0 }).bind(iso_now()).bind(&id).execute(&state.pool).await.ok();
    audit_action(&state, &headers, &ctx, "network.proxy.test", "proxy_rule", Some(&id), json!({"ok": ok})).await;
    let mut resp = json!({"id": id, "ok": ok, "detail": detail, "tested_url": probe_url});
    if ok {
        // Test activation: enable+activate only after nginx accepts the generated config with this rule active.
        let was = sqlx::query("SELECT enabled, active FROM proxy_rules WHERE id = ?").bind(&id).fetch_optional(&state.pool).await.ok().flatten();
        let prev_enabled = was.as_ref().map(|r| r.try_get::<i64,_>("enabled").unwrap_or(1) != 0).unwrap_or(true);
        let prev_active = was.as_ref().map(|r| r.try_get::<i64,_>("active").unwrap_or(1) != 0).unwrap_or(true);
        sqlx::query("UPDATE proxy_rules SET enabled = 1, active = 1, updated_at = ? WHERE id = ?").bind(iso_now()).bind(&id).execute(&state.pool).await.ok();
        match apply_proxies(&state, trace).await {
            Ok(_) => { resp["activated"] = json!(true); }
            Err(error) => { sqlx::query("UPDATE proxy_rules SET enabled = ?, active = ? WHERE id = ?").bind(if prev_enabled {1} else {0}).bind(if prev_active {1} else {0}).bind(&id).execute(&state.pool).await.ok(); resp["activated"] = json!(false); resp["activation_error"] = json!(error.detail); }
        }
    }
    Ok(Json(resp))
}

pub async fn activate_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("UPDATE proxy_rules SET enabled = 1, active = 1, updated_at = ? WHERE id = ?").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "反向代理规则不存在")); }
    apply_proxies(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.proxy.activate", "proxy_rule", Some(&id), json!({})).await;
    Ok(Json(json!({"id": id, "active": true})))
}

pub async fn deactivate_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("UPDATE proxy_rules SET active = 0, updated_at = ? WHERE id = ?").bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "反向代理规则不存在")); }
    apply_proxies(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.proxy.deactivate", "proxy_rule", Some(&id), json!({})).await;
    Ok(Json(json!({"id": id, "active": false})))
}

pub async fn delete_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("DELETE FROM proxy_rules WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "反向代理规则不存在")); }
    apply_proxies(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.proxy.delete", "proxy_rule", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

// ---------- WireGuard ----------

pub async fn wireguard_status(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let saved: Value = get_setting(&state.pool, "network.wireguard").await.unwrap_or_else(|| json!({"enabled": false, "address": "10.66.66.1/24", "listen_port": 51820, "peers": []}));
    let out = priv_exec(&state, "wg", &["show".into(), "wg0".into(), "dump".into()], None, trace).await.ok().filter(|o| o.ok);
    let live = out.map(|o| {
        let mut lines = o.stdout.lines();
        let iface: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
        let peers: Vec<Value> = lines.map(|l| { let c: Vec<&str> = l.split('\t').collect(); json!({"public_key": c.get(0).copied().unwrap_or(""), "endpoint": c.get(2).copied().unwrap_or("(none)"), "allowed_ips": c.get(3).copied().unwrap_or(""), "latest_handshake": c.get(4).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0), "rx_bytes": c.get(5).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0), "tx_bytes": c.get(6).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)}) }).collect::<Vec<_>>();
        json!({"interface": {"public_key": iface.get(2).copied().unwrap_or(""), "listen_port": iface.get(3).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0)}, "peers": peers})
    });
    let mut public = saved.clone();
    if let Some(obj) = public.as_object_mut() { obj.remove("private_key"); obj.remove("private_key_enc"); }
    Ok(Json(json!({"config": public, "live": live})))
}

pub async fn wireguard_keygen(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let private = priv_exec(&state, "wg", &["genkey".into()], None, trace).await?;
    if !private.ok { return Err(bad_cmd_error(trace, "生成 WireGuard 密钥", &private)); }
    let key = private.stdout.trim().to_string();
    let public = priv_exec(&state, "wg", &["pubkey".into()], Some(&format!("{key}\n")), trace).await?;
    if !public.ok { return Err(bad_cmd_error(trace, "推导 WireGuard 公钥", &public)); }
    Ok(Json(json!({"private_key": key, "public_key": public.stdout.trim()})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgReq { pub enabled: bool, pub address: String, pub listen_port: u16, pub private_key: Option<String>, pub peers: Vec<WgPeerReq> }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgPeerReq { pub name: String, pub public_key: String, pub preshared_key: Option<String>, pub allowed_ips: String, pub endpoint: Option<String>, pub keepalive: Option<u16> }

fn valid_wg_key(key: &str) -> bool {
    key.len() == 44 && base64::engine::general_purpose::STANDARD.decode(key).map(|b| b.len() == 32).unwrap_or(false)
}

pub async fn wireguard_save(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<WgReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !valid_cidr(&body.address) { return Err(ApiError::field(trace, "address", "address 必须是 CIDR 格式")); }
    if body.listen_port < 1024 { return Err(ApiError::field(trace, "listen_port", "监听端口必须 >= 1024")); }
    if let Some(k) = &body.private_key && !valid_wg_key(k) { return Err(ApiError::field(trace, "private_key", "WireGuard 私钥格式不正确")); }
    for peer in &body.peers { if !valid_wg_key(&peer.public_key) { return Err(ApiError::field(trace, "peers", "Peer 公钥格式不正确")); } if peer.allowed_ips.trim().is_empty() { return Err(ApiError::field(trace, "peers", "Peer 必须设置 AllowedIPs")); } }
    let private_key_plain = if let Some(k) = &body.private_key { Some(k.clone()) } else {
        let existing: Value = get_setting(&state.pool, "network.wireguard").await.unwrap_or_else(|| json!({}));
        existing.get("private_key_enc").and_then(Value::as_str).and_then(|enc| state.master_key.open(enc).ok()).and_then(|b| String::from_utf8(b).ok())
    };
    let mut conf = format!("# Managed by LINAS. Do not edit.\n[Interface]\nAddress = {}\nListenPort = {}\n", body.address, body.listen_port);
    let public_key = if let Some(key) = &private_key_plain {
        let derived = priv_exec(&state, "wg", &["pubkey".into()], Some(&format!("{key}\n")), trace).await.map_err(|_| internal(trace))?;
        conf.push_str(&format!("PrivateKey = {key}\n"));
        derived.stdout.trim().to_string()
    } else { String::new() };
    for peer in &body.peers {
        conf.push_str(&format!("\n[Peer]\n# {}\nPublicKey = {}\nAllowedIPs = {}\n", peer.name.replace(['\n', '\r'], " "), peer.public_key, peer.allowed_ips));
        if let Some(psk) = &peer.preshared_key { if !valid_wg_key(psk) { return Err(ApiError::field(trace, "peers", "PresharedKey 格式不正确")); } conf.push_str(&format!("PresharedKey = {psk}\n")); }
        if let Some(ep) = &peer.endpoint { if ep.contains(['\n', '\r', ' ']) { return Err(ApiError::field(trace, "peers", "Endpoint 非法")); } conf.push_str(&format!("Endpoint = {ep}\n")); }
        if let Some(ka) = peer.keepalive { conf.push_str(&format!("PersistentKeepalive = {ka}\n")); }
    }
    let stored = json!({"enabled": body.enabled, "address": body.address, "listen_port": body.listen_port, "private_key_enc": private_key_plain.as_deref().and_then(|k| state.master_key.seal(k.as_bytes()).ok()), "public_key": public_key, "peers": body.peers.iter().map(|p| json!({"name": p.name, "public_key": p.public_key, "allowed_ips": p.allowed_ips, "endpoint": p.endpoint, "keepalive": p.keepalive})).collect::<Vec<_>>()});
    if body.enabled && private_key_plain.is_none() { return Err(ApiError::field(trace, "private_key", "启用 WireGuard 前必须提供私钥")); }
    if body.enabled {
        priv_write_file(&state, "/etc/wireguard/wg0.conf", &conf, 0o600, trace).await?;
        let _ = priv_exec(&state, "systemctl", &["enable".into(), "wg-quick@wg0.service".into()], None, trace).await;
        let restart = priv_exec(&state, "systemctl", &["restart".into(), "wg-quick@wg0.service".into()], None, trace).await?;
        if !restart.ok { return Err(bad_cmd_error(trace, "启动 WireGuard", &restart)); }
    } else {
        let _ = priv_exec(&state, "systemctl", &["disable".into(), "--now".into(), "wg-quick@wg0.service".into()], None, trace).await;
        priv_write_file(&state, "/etc/wireguard/wg0.conf", "# disabled\n", 0o600, trace).await?;
    }
    put_setting(&state.pool, "network.wireguard", &stored, &ctx.user.id).await.map_err(|_| internal(trace))?;
    audit_action(&state, &headers, &ctx, "network.wireguard.save", "wireguard", Some("wg0"), json!({"enabled": body.enabled, "peers": body.peers.len()})).await;
    Ok(Json(json!({"saved": true, "enabled": body.enabled, "public_key": public_key})))
}

// ---------- Diagnostics & TLS ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnoseReq { pub tool: String, pub target: String }

fn valid_target(target: &str) -> bool {
    !target.is_empty() && target.len() <= 253 && !target.starts_with('-') && target.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
}

pub async fn diagnostics(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext, NasJson(body): NasJson<DiagnoseReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if !valid_target(&body.target) { return Err(ApiError::field(trace, "target", "目标必须是合法主机名或 IP")); }
    let args: Vec<String> = match body.tool.as_str() {
        "ping" => vec!["-c".into(), "4".into(), "-W".into(), "2".into(), body.target.clone()],
        "traceroute" => vec!["-n".into(), "-m".into(), "16".into(), "-w".into(), "2".into(), body.target.clone()],
        "dig" => vec!["+time=3".into(), "+tries=1".into(), body.target.clone()],
        _ => return Err(ApiError::field(trace, "tool", "tool 允许 ping、traceroute、dig")),
    };
    let out = priv_exec(&state, &body.tool, &args, None, trace).await?;
    Ok(Json(json!({"tool": body.tool, "target": body.target, "ok": out.ok, "stdout": out.stdout.chars().take(20_000).collect::<String>(), "stderr": out.stderr.chars().take(4_000).collect::<String>()})))
}

pub async fn certificate_info(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let out = priv_exec(&state, "openssl", &["x509".into(), "-in".into(), "/etc/nginx/tls/linas.crt".into(), "-noout".into(), "-subject".into(), "-issuer".into(), "-dates".into(), "-fingerprint".into(), "-sha256".into(), "-ext".into(), "subjectAltName".into()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "读取 TLS 证书", &out)); }
    Ok(Json(json!({"certificate": out.stdout, "managed": "linas-tls-init"})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertReq { pub cert: String, pub key: String }

pub async fn install_certificate(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<CertReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.cert.len() > 512 * 1024 || body.key.len() > 256 * 1024 || !body.cert.contains("-----BEGIN CERTIFICATE-----") || !body.key.contains("-----PRIVATE KEY-----") {
        return Err(ApiError::field(trace, "cert", "证书或私钥 PEM 格式不正确"));
    }
    const CERT: &str = "/etc/nginx/tls/linas.crt";
    const KEY: &str = "/etc/nginx/tls/linas.key";
    const CERT_NEW: &str = "/etc/nginx/tls/linas.crt.new";
    const KEY_NEW: &str = "/etc/nginx/tls/linas.key.new";
    const CERT_BAK: &str = "/etc/nginx/tls/linas.crt.linas-bak";
    const KEY_BAK: &str = "/etc/nginx/tls/linas.key.linas-bak";
    priv_write_file(&state, CERT_NEW, &body.cert, 0o644, trace).await?;
    priv_write_file(&state, KEY_NEW, &body.key, 0o600, trace).await?;
    let cleanup_new = || async { let _ = priv_exec(&state, "rm".into(), &["-f".into(), CERT_NEW.into(), KEY_NEW.into()], None, trace).await; };
    let check = priv_exec(&state, "openssl", &["x509".into(), "-in".into(), CERT_NEW.into(), "-noout".into(), "-checkend".into(), "0".into()], None, trace).await?;
    if !check.ok { cleanup_new().await; return Err(ApiError::field(trace, "cert", "证书无法解析或已过期")); }
    let cert_pub = priv_exec(&state, "openssl", &["x509".into(), "-in".into(), CERT_NEW.into(), "-noout".into(), "-pubkey".into()], None, trace).await?;
    let key_pub = priv_exec(&state, "openssl", &["pkey".into(), "-in".into(), KEY_NEW.into(), "-noout".into(), "-pubout".into()], None, trace).await?;
    if !cert_pub.ok || !key_pub.ok || cert_pub.stdout.trim() != key_pub.stdout.trim() {
        cleanup_new().await;
        return Err(ApiError::field(trace, "key", "私钥与证书不匹配或私钥无法解析"));
    }
    let old_cert = priv_exec(&state, "test".into(), &["-f".into(), CERT.into()], None, trace).await.map(|o| o.ok).unwrap_or(false);
    let old_key = priv_exec(&state, "test".into(), &["-f".into(), KEY.into()], None, trace).await.map(|o| o.ok).unwrap_or(false);
    if old_cert { let _ = priv_exec(&state, "cp".into(), &["-a".into(), CERT.into(), CERT_BAK.into()], None, trace).await; }
    if old_key { let _ = priv_exec(&state, "cp".into(), &["-a".into(), KEY.into(), KEY_BAK.into()], None, trace).await; }
    let chown = priv_exec(&state, "chown".into(), &["root:www-data".into(), KEY_NEW.into()], None, trace).await?;
    if !chown.ok { cleanup_new().await; return Err(bad_cmd_error(trace, "设置 TLS 私钥权限", &chown)); }
    let mv_cert = priv_exec(&state, "mv".into(), &["-f".into(), CERT_NEW.into(), CERT.into()], None, trace).await?;
    let mv_key = priv_exec(&state, "mv".into(), &["-f".into(), KEY_NEW.into(), KEY.into()], None, trace).await?;
    if !mv_cert.ok || !mv_key.ok {
        if old_cert { let _ = priv_exec(&state, "mv".into(), &["-f".into(), CERT_BAK.into(), CERT.into()], None, trace).await; } else { let _ = priv_exec(&state, "rm".into(), &["-f".into(), CERT.into()], None, trace).await; }
        if old_key { let _ = priv_exec(&state, "mv".into(), &["-f".into(), KEY_BAK.into(), KEY.into()], None, trace).await; } else { let _ = priv_exec(&state, "rm".into(), &["-f".into(), KEY.into()], None, trace).await; }
        cleanup_new().await;
        return Err(bad_cmd_error(trace, "安装 TLS 证书", if !mv_cert.ok { &mv_cert } else { &mv_key }));
    }
    let rollback = || async {
        if old_cert { let _ = priv_exec(&state, "mv".into(), &["-f".into(), CERT_BAK.into(), CERT.into()], None, trace).await; } else { let _ = priv_exec(&state, "rm".into(), &["-f".into(), CERT.into()], None, trace).await; }
        if old_key { let _ = priv_exec(&state, "mv".into(), &["-f".into(), KEY_BAK.into(), KEY.into()], None, trace).await; } else { let _ = priv_exec(&state, "rm".into(), &["-f".into(), KEY.into()], None, trace).await; }
    };
    let test = priv_exec(&state, "nginx", &["-t".into()], None, trace).await?;
    if !test.ok { rollback().await; return Err(bad_cmd_error(trace, "应用 TLS 证书", &test)); }
    let reload = priv_exec(&state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await?;
    if !reload.ok { rollback().await; let _ = priv_exec(&state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await; return Err(bad_cmd_error(trace, "重载 Nginx", &reload)); }
    let _ = priv_exec(&state, "rm".into(), &["-f".into(), CERT_BAK.into(), KEY_BAK.into()], None, trace).await;
    audit_action(&state, &headers, &ctx, "network.tls.install", "certificate", Some("linas.crt"), json!({})).await;
    Ok(Json(json!({"installed": true})))
}

pub async fn webdav_auth(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap) -> axum::response::Response {
    use axum::response::IntoResponse;
    let trace = &req.0;
    let unauthorized = || (StatusCode::UNAUTHORIZED, [(axum::http::header::WWW_AUTHENTICATE, "Basic realm=\"LINAS WebDAV\"")], "").into_response();
    let Some(raw) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic ")) else { return unauthorized(); };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(raw.trim()) else { return unauthorized(); };
    let Ok(text) = String::from_utf8(decoded) else { return unauthorized(); };
    let Some((username, password)) = text.split_once(':') else { return unauthorized(); };
    let user = match sqlx::query("SELECT id, status FROM users WHERE username = ?").bind(username).fetch_optional(&state.pool).await { Ok(v) => v, Err(_) => return ApiError::internal(trace).into_response() };
    let Some(user) = user else { return unauthorized(); };
    if user.try_get::<String, _>("status").unwrap_or_default() != "active" { return unauthorized(); }
    let user_id = user.try_get::<String, _>("id").unwrap_or_default();
    // WebDAV 只接受“用户名 + API Token（files.use）”，不传输账户密码。
    let policy = match crate::policy::load(&state.pool).await { Ok(p) => p, Err(_) => return ApiError::internal(trace).into_response() };
    if !policy.api_token_enabled { return (StatusCode::FORBIDDEN, "管理员已禁用 API 令牌").into_response(); }
    let token_hash = crate::crypto::sha256(password.as_bytes());
    let token = match sqlx::query("SELECT id, scopes_json, expires_at FROM api_tokens WHERE user_id = ? AND token_hash = ? AND revoked_at IS NULL")
        .bind(&user_id).bind(token_hash.as_slice()).fetch_optional(&state.pool).await {
        Ok(Some(row)) => row, Ok(None) => return unauthorized(), Err(_) => return ApiError::internal(trace).into_response(),
    };
    let scopes: Vec<String> = serde_json::from_str(&token.try_get::<String, _>("scopes_json").unwrap_or_else(|_| "[]".into())).unwrap_or_default();
    if !scopes.iter().any(|s| s == "files.use") { return (StatusCode::FORBIDDEN, "API Token 缺少 files.use 权限").into_response(); }
    if let Some(exp) = token.try_get::<Option<String>, _>("expires_at").unwrap_or(None) {
        if chrono::DateTime::parse_from_rfc3339(&exp).map(|d| d.with_timezone(&chrono::Utc) <= chrono::Utc::now()).unwrap_or(true) { return unauthorized(); }
    }
    let token_id = token.try_get::<String, _>("id").unwrap_or_default();
    let now = iso_now();
    let _ = sqlx::query("UPDATE api_tokens SET last_used_at = ?, updated_at = ? WHERE id = ?").bind(&now).bind(&now).bind(&token_id).execute(&state.pool).await;
    let uri = headers.get("x-original-uri").and_then(|v| v.to_str().ok()).unwrap_or("");
    let path = uri.split('?').next().unwrap_or("").trim_start_matches("/webdav/");
    let share_name = path.split('/').next().unwrap_or("");
    if share_name.is_empty() { return unauthorized(); }
    let share = match sqlx::query("SELECT s.id, s.dataset_id, s.read_only, s.worm FROM shares s JOIN storage_datasets d ON d.id = s.dataset_id WHERE s.protocol = 'webdav' AND s.enabled = 1 AND s.name = ? LIMIT 1")
        .bind(share_name).fetch_optional(&state.pool).await {
        Ok(Some(row)) => row, Ok(None) => return unauthorized(), Err(_) => return ApiError::internal(trace).into_response(),
    };
    let share_id = share.try_get::<String, _>("id").unwrap_or_default();
    let webdav_cfg: Value = sqlx::query_scalar::<_, String>("SELECT value_json FROM protocol_settings WHERE key = 'webdav'").fetch_optional(&state.pool).await.ok().flatten().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_else(|| json!({}));
    let global_read_only = webdav_cfg["read_only"].as_bool().unwrap_or(false);
    let read_only = share.try_get::<i64, _>("read_only").unwrap_or(0) != 0 || share.try_get::<i64, _>("worm").unwrap_or(0) != 0 || global_read_only;
    let method = headers.get("x-original-method").and_then(|v| v.to_str().ok()).unwrap_or("GET").to_ascii_uppercase();
    let is_write = matches!(method.as_str(), "PUT" | "POST" | "DELETE" | "MKCOL" | "MOVE" | "COPY" | "PROPPATCH" | "LOCK" | "UNLOCK" | "PATCH");
    let acls = match sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(&share_id).fetch_all(&state.pool).await {
        Ok(rows) => rows, Err(_) => return ApiError::internal(trace).into_response(),
    };
    if acls.is_empty() {
        return (StatusCode::FORBIDDEN, "该 WebDAV 共享尚未配置 ACL，默认禁止访问").into_response();
    }
    let mut matched_permission: Option<String> = None;
    {
        for acl in &acls {
            let kind = acl.try_get::<String, _>("subject_type").unwrap_or_default();
            let subject = acl.try_get::<String, _>("subject_id").unwrap_or_default();
            let permission = acl.try_get::<String, _>("permission").unwrap_or_default();
            let matched = match kind.as_str() {
                "user" => subject == username || subject == user_id,
                "group" => sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ? AND (g.id = ? OR g.name = ?))")
                    .bind(&user_id).bind(&subject).bind(&subject).fetch_one(&state.pool).await.unwrap_or(false),
                _ => false,
            };
            if matched {
                if permission == "rw" { matched_permission = Some("rw".into()); break; }
                matched_permission = Some(permission);
            }
        }
        if matched_permission.is_none() {
            return (StatusCode::FORBIDDEN, "该账户未被授予此 WebDAV 共享的访问权限").into_response();
        }
    }
    if is_write && (read_only || matched_permission.as_deref() == Some("ro")) {
        return (StatusCode::FORBIDDEN, "此 WebDAV 共享为只读").into_response();
    }
    if is_write {
        let dataset_id = share.try_get::<String, _>("dataset_id").unwrap_or_default();
        let restore_locked: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM backup_restore_jobs WHERE dataset_id = ? AND status = 'running'")
            .bind(&dataset_id).fetch_one(&state.pool).await.unwrap_or(0);
        if restore_locked > 0 {
            return (StatusCode::FORBIDDEN, "目标数据集正在恢复，暂时只读").into_response();
        }
    }
    let client_ip = crate::nas_common::trusted_client_ip(&headers, &state.config);
    let ua: String = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(512).collect();
    {
        let _guard = state.audit_lock.lock().await;
        let write_result = async {
            let mut tx = state.pool.begin().await?;
            crate::audit::append_tx(&mut tx, crate::audit::AuditEntry {
                actor_type: "user", actor_id: Some(&user_id), source_ip: Some(&client_ip), user_agent: Some(&ua),
                action: "webdav.access", resource_type: "share", resource_id: Some(&share_name), outcome: "success", reason: None,
                metadata: json!({"method": method, "path": path}),
            }).await?;
            tx.commit().await
        }.await;
        if let Err(error) = write_result { tracing::warn!(%error, "write webdav audit failed"); }
    }
    crate::syslog::forward_event(&state.pool, "webdav.access", Some(&user_id), Some(&client_ip), "success", "share", Some(&share_name), &json!({"method": method, "path": path})).await;
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str(username) { response.headers_mut().insert("X-Linas-User", v); }
    response
}

pub async fn reload_network(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let saved: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    let reload = priv_exec(&state, "networkctl", &["reload".into()], None, trace).await?;
    if !reload.ok { return Err(bad_cmd_error(trace, "重载网络配置", &reload)); }
    for name in saved.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default() {
        let _ = priv_exec(&state, "networkctl", &["reconfigure".into(), name], None, trace).await;
    }
    audit_action(&state, &headers, &ctx, "network.reload", "network", Some("all"), json!({})).await;
    Ok(Json(json!({"reloaded": true})))
}


// ---------------- Network 120s trial, logical interfaces, Wi-Fi ----------------

async fn ensure_no_active_trial(state: &AppState, trace: &str) -> ApiResult<()> {
    let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM network_trials WHERE status = 'active' AND expires_at > ?").bind(iso_now()).fetch_one(&state.pool).await.unwrap_or(0);
    if active > 0 { return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-NET-TRIAL-ACTIVE", "存在未确认的网络试运行配置", "请先在 120 秒倒计时内点击“保留此配置”或“回滚”，再继续修改网络")); }
    Ok(())
}

async fn snapshot_network(state: &AppState, trace: &str) -> ApiResult<Value> {
    let interfaces: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    let logical: Value = get_setting(&state.pool, "network.logical").await.unwrap_or_else(|| json!([]));
    let mut files = serde_json::Map::new();
    if let Ok(rd) = std::fs::read_dir("/etc/systemd/network") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("10-linas-") || name.starts_with("20-linas-") {
                if let Ok(text) = tokio::fs::read_to_string(e.path()).await { files.insert(format!("/etc/systemd/network/{name}"), Value::String(text)); }
            }
        }
    }
    let _ = trace;
    Ok(json!({"interfaces": interfaces, "logical": logical, "files": files}))
}

async fn restore_network_snapshot(state: &AppState, snapshot: &Value, trace: &str) -> ApiResult<()> {
    let prev_interfaces = snapshot.get("interfaces").cloned().unwrap_or_else(|| json!({}));
    let prev_logical = snapshot.get("logical").cloned().unwrap_or_else(|| json!([]));
    let prev_files = snapshot.get("files").and_then(Value::as_object).cloned().unwrap_or_default();
    // Remove files that did not exist in the snapshot.
    if let Ok(rd) = std::fs::read_dir("/etc/systemd/network") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let path = format!("/etc/systemd/network/{name}");
            if (name.starts_with("10-linas-") || name.starts_with("20-linas-")) && !prev_files.contains_key(&path) {
                let _ = priv_exec(state, "rm", &["-f".into(), path], None, trace).await;
            }
        }
    }
    for (path, content) in &prev_files {
        if path.starts_with("/etc/systemd/network/") {
            if let Some(text) = content.as_str() { priv_write_file(state, path, text, 0o644, trace).await?; }
        }
    }
    put_setting(&state.pool, "network.interfaces", &prev_interfaces, "network-trial").await.map_err(|_| internal(trace))?;
    put_setting(&state.pool, "network.logical", &prev_logical, "network-trial").await.map_err(|_| internal(trace))?;
    let reload = priv_exec(state, "networkctl", &["reload".into()], None, trace).await?;
    if !reload.ok { return Err(bad_cmd_error(trace, "重载网络配置", &reload)); }
    let mut names: Vec<String> = prev_interfaces.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
    for l in prev_logical.as_array().into_iter().flatten() { if let Some(n) = l["name"].as_str() { names.push(n.to_string()); } }
    names.sort(); names.dedup();
    for n in names { let _ = priv_exec(state, "networkctl", &["reconfigure".into(), n], None, trace).await; }
    Ok(())
}

async fn insert_trial(state: &AppState, action: &str, target: &str, snapshot: Value, user_id: &str, trace: &str) -> ApiResult<(String, String)> {
    let id = new_id(); let now = chrono::Utc::now();
    let expires = (now + chrono::Duration::seconds(120)).to_rfc3339();
    sqlx::query("INSERT INTO network_trials (id, action, target, previous_json, status, expires_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)")
        .bind(&id).bind(action).bind(target).bind(snapshot.to_string()).bind(&expires).bind(user_id).bind(now.to_rfc3339()).bind(now.to_rfc3339())
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    Ok((id, expires))
}

pub async fn active_network_trial(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let row = sqlx::query("SELECT id, action, target, status, expires_at, created_at FROM network_trials WHERE status = 'active' AND expires_at > ? ORDER BY created_at DESC LIMIT 1").bind(iso_now()).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
    match row { Some(r) => Ok(Json(json!({"active": true, "trial_token": row_str(&r,"id"), "action": row_str(&r,"action"), "target": row_str(&r,"target"), "expires_at": row_str(&r,"expires_at"), "created_at": row_str(&r,"created_at")}))), None => Ok(Json(json!({"active": false}))) }
}

async fn finish_trial(state: &AppState, id: &str, commit: bool, trace: &str) -> ApiResult<Value> {
    let row = sqlx::query("SELECT id, action, target, previous_json, status, expires_at FROM network_trials WHERE id = ?").bind(id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "试运行配置不存在", "试运行令牌无效或已被清理"))?;
    if row_str(&row, "status") != "active" { return Err(ApiError::new(trace, StatusCode::GONE, "LINAS-NET-TRIAL-DONE", "试运行已结束", format!("该试运行状态为 {}", row_str(&row, "status")))); }
    let expired = row_str(&row, "expires_at") < iso_now();
    let now = iso_now();
    if commit && expired {
        let snapshot: Value = serde_json::from_str(&row_str(&row, "previous_json")).unwrap_or_else(|_| json!({}));
        restore_network_snapshot(state, &snapshot, trace).await?;
        sqlx::query("UPDATE network_trials SET status = 'rolled_back', updated_at = ? WHERE id = ?").bind(&now).bind(id).execute(&state.pool).await.map_err(|_| internal(trace))?;
        return Err(ApiError::new(trace, StatusCode::GONE, "LINAS-NET-TRIAL-EXPIRED", "试运行已过期并回滚", "超过 120 秒未保留配置，系统已恢复原网络配置，请重新配置"));
    }
    if commit {
        sqlx::query("UPDATE network_trials SET status = 'committed', updated_at = ? WHERE id = ?").bind(&now).bind(id).execute(&state.pool).await.map_err(|_| internal(trace))?;
        Ok(json!({"trial_token": id, "status": "committed"}))
    } else {
        let snapshot: Value = serde_json::from_str(&row_str(&row, "previous_json")).unwrap_or_else(|_| json!({}));
        restore_network_snapshot(state, &snapshot, trace).await?;
        sqlx::query("UPDATE network_trials SET status = 'rolled_back', updated_at = ? WHERE id = ?").bind(&now).bind(id).execute(&state.pool).await.map_err(|_| internal(trace))?;
        Ok(json!({"trial_token": id, "status": "rolled_back"}))
    }
}

pub async fn commit_network_trial(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let r = finish_trial(&state, &id, true, trace).await?;
    audit_action(&state, &headers, &ctx, "network.trial.commit", "network_trial", Some(&id), json!({})).await;
    Ok(Json(r))
}
pub async fn rollback_network_trial(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    let r = finish_trial(&state, &id, false, trace).await?;
    audit_action(&state, &headers, &ctx, "network.trial.rollback", "network_trial", Some(&id), json!({})).await;
    Ok(Json(r))
}

pub async fn network_trial_tick(state: &AppState) {
    let rows = sqlx::query("SELECT id, previous_json FROM network_trials WHERE status = 'active' AND expires_at <= ?").bind(iso_now()).fetch_all(&state.pool).await.unwrap_or_default();
    for row in rows {
        let id = row_str(&row, "id");
        let snapshot: Value = serde_json::from_str(&row_str(&row, "previous_json")).unwrap_or_else(|_| json!({}));
        if restore_network_snapshot(state, &snapshot, "network-trial-tick").await.is_ok() {
            let _ = sqlx::query("UPDATE network_trials SET status = 'rolled_back', updated_at = ? WHERE id = ? AND status = 'active'").bind(iso_now()).bind(&id).execute(&state.pool).await;
            tracing::warn!(trial = %id, "network trial expired and was rolled back");
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalIfaceReq { pub kind: String, #[serde(default)] pub parent: Option<String>, #[serde(default)] pub vlan_id: Option<u32>, #[serde(default)] pub members: Vec<String>, #[serde(default)] pub mode: Option<String>, #[serde(default)] pub name: Option<String> }

fn render_netdev(name: &str, kind: &str, req: &LogicalIfaceReq) -> String {
    match kind {
        "vlan" => format!("# Managed by LINAS\n[NetDev]\nName={name}\nKind=vlan\n\n[VLAN]\nId={}\n", req.vlan_id.unwrap_or(0)),
        "bond" => format!("# Managed by LINAS\n[NetDev]\nName={name}\nKind=bond\n\n[Bond]\nMode={}\nMIIMonitorSec=1s\nUpDelaySec=200ms\nDownDelaySec=200ms\n", if req.mode.as_deref() == Some("active-backup") { "active-backup" } else { "802.3ad" }),
        _ => format!("# Managed by LINAS\n[NetDev]\nName={name}\nKind=bridge\n\n[Bridge]\nSTP=false\n"),
    }
}

pub async fn create_logical_interface(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<LogicalIfaceReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    ensure_no_active_trial(&state, trace).await?;
    if !matches!(body.kind.as_str(), "vlan" | "bond" | "bridge") { return Err(ApiError::field(trace, "kind", "kind 允许 vlan、bond、bridge")); }
    let physical: Vec<String> = ["/sys/class/net"].iter().flat_map(|p| std::fs::read_dir(p).ok()).flatten().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n != "lo").collect();
    let mut logical: Vec<Value> = get_setting(&state.pool, "network.logical").await.and_then(|v| v.as_array().cloned()).unwrap_or_default();
    let used: Vec<String> = logical.iter().filter_map(|l| { let mut v = vec![l["parent"].as_str().unwrap_or("").to_string(), l["name"].as_str().unwrap_or("").to_string()]; if let Some(ms) = l["members"].as_array() { v.extend(ms.iter().filter_map(Value::as_str).map(str::to_string)); } Some(v) }).flatten().filter(|s| !s.is_empty()).collect();
    let is_used = |name: &str| used.iter().any(|u| u == name);
    let snapshot = snapshot_network(&state, trace).await?;
    let mut interfaces: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    if !interfaces.is_object() { interfaces = json!({}); }
    let (name, members): (String, Vec<String>) = match body.kind.as_str() {
        "vlan" => {
            let parent = body.parent.clone().unwrap_or_default();
            if !physical.contains(&parent) || parent.contains('.') { return Err(ApiError::field(trace, "parent", "VLAN 父接口必须为存在的物理/逻辑接口")); }
            if is_used(&parent) && parent.starts_with("bond") == false && parent.starts_with("br") == false && !parent.contains('.') { return Err(ApiError::conflict(trace, "父接口已被逻辑接口占用")); }
            let vid = body.vlan_id.unwrap_or(0);
            if !(1..=4094).contains(&vid) { return Err(ApiError::field(trace, "vlan_id", "VLAN ID 允许 1–4094")); }
            let name = format!("{parent}.{vid}");
            if physical.contains(&name) || logical.iter().any(|l| l["name"] == name) { return Err(ApiError::conflict(trace, "VLAN 接口已存在")); }
            if logical.iter().filter(|l| l["kind"] == "vlan").count() >= 64 { return Err(ApiError::conflict(trace, "VLAN 数量已达 64 个上限")); }
            (name, vec![parent])
        }
        "bond" => {
            if !matches!(body.mode.as_deref().unwrap_or("lacp"), "lacp" | "active-backup") { return Err(ApiError::field(trace, "mode", "Bond 模式允许 lacp 或 active-backup")); }
            if body.members.len() < 2 { return Err(ApiError::field(trace, "members", "创建 Bond 至少需要 2 个以太网成员")); }
            let mut ms = Vec::new();
            for m in &body.members {
                let base = format!("/sys/class/net/{m}");
                if !physical.contains(m) || m.starts_with("bond") || m.starts_with("br") || m.contains('.') || std::path::Path::new(&base).join("wireless").exists() { return Err(ApiError::field(trace, "members", format!("{m} 不是可用的空闲以太网口"))); }
                if is_used(m) || ms.contains(m) { return Err(ApiError::conflict(trace, format!("成员 {m} 已被逻辑接口使用"))); }
                ms.push(m.clone());
            }
            let name = (0..32).map(|i| format!("bond{i}")).find(|n| !physical.contains(n) && !logical.iter().any(|l| l["name"] == n.as_str())).ok_or_else(|| ApiError::conflict(trace, "没有可用 Bond 名称"))?;
            (name, ms)
        }
        _ => {
            if body.members.is_empty() || body.members.len() > 16 { return Err(ApiError::field(trace, "members", "桥接成员数量允许 1–16 个")); }
            for m in &body.members { if !physical.contains(m) || m.starts_with("bond") && false || m.contains('.') && !physical.contains(m) || is_used(m) { return Err(ApiError::conflict(trace, format!("成员 {m} 已被其他逻辑接口使用或不存在"))); } }
            let name = (0..32).map(|i| if i == 0 { "br0".to_string() } else { format!("br{i}") }).find(|n| !physical.contains(n) && !logical.iter().any(|l| l["name"] == n.as_str())).ok_or_else(|| ApiError::conflict(trace, "没有可用网桥名称"))?;
            (name, body.members.clone())
        }
    };
    if !valid_ifname(&name) { return Err(ApiError::field(trace, "name", "生成的接口名不合法")); }
    let netdev = render_netdev(&name, &body.kind, &body);
    priv_write_file(&state, &format!("/etc/systemd/network/20-linas-{name}.netdev"), &netdev, 0o644, trace).await?;
    let mut ipt = interfaces.clone();
    ipt[&name] = json!({"mode": "dhcp", "dns": [], "mtu": null, "metric": 100});
    priv_write_file(&state, &format!("/etc/systemd/network/10-linas-{name}.network"), &render_interface_file(&name, &ipt[&name]), 0o644, trace).await?;
    for m in &members {
        let existing: String = tokio::fs::read_to_string(format!("/etc/systemd/network/10-linas-{m}.network")).await.unwrap_or_else(|_| render_interface_file(m, &interfaces.get(m).cloned().unwrap_or_else(|| json!({"mode": "dhcp"}))));
        let base: String = existing.lines().filter(|l| !l.trim_start().starts_with("Bond=") && !l.trim_start().starts_with("Bridge=")).collect::<Vec<_>>().join("\n");
        let mut updated = base;
        if body.kind == "bond" { updated.push_str(&format!("\nBond={name}\n")); }
        if body.kind == "bridge" { updated.push_str(&format!("\nBridge={name}\n")); }
        priv_write_file(&state, &format!("/etc/systemd/network/10-linas-{m}.network"), &format!("{updated}\n"), 0o644, trace).await?;
    }
    let reload = priv_exec(&state, "networkctl", &["reload".into()], None, trace).await?;
    if !reload.ok { let _ = restore_network_snapshot(&state, &snapshot, trace).await; return Err(bad_cmd_error(trace, "重载网络配置", &reload)); }
    for n in [&name].into_iter().chain(members.iter()) { let _ = priv_exec(&state, "networkctl", &["reconfigure".into(), n.clone()], None, trace).await; }
    let logical_entry = json!({"name": name, "kind": body.kind, "parent": body.parent, "vlan_id": body.vlan_id, "members": members, "mode": body.mode, "created_at": iso_now()});
    logical.push(logical_entry.clone());
    put_setting(&state.pool, "network.interfaces", &ipt, &ctx.user.id).await.map_err(|_| internal(trace))?;
    put_setting(&state.pool, "network.logical", &json!(logical), &ctx.user.id).await.map_err(|_| internal(trace))?;
    let trial = insert_trial(&state, "logical.create", &name, snapshot, &ctx.user.id, trace).await?;
    audit_action(&state, &headers, &ctx, "network.logical.create", "network_interface", Some(&name), json!({"kind": body.kind, "members": members, "vlan_id": body.vlan_id, "mode": body.mode, "trial": trial.0})).await;
    Ok((StatusCode::CREATED, Json(json!({"name": name, "kind": body.kind, "members": members, "config": ipt[&name], "trial_token": trial.0, "expires_at": trial.1, "trial_seconds": 120}))))
}

pub async fn delete_logical_interface(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(name): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    ensure_no_active_trial(&state, trace).await?;
    let mut logical: Vec<Value> = get_setting(&state.pool, "network.logical").await.and_then(|v| v.as_array().cloned()).unwrap_or_default();
    let Some(pos) = logical.iter().position(|l| l["name"] == name) else { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "逻辑接口不存在", "该接口不是由 LINAS 创建的 VLAN/Bond/Bridge")); };
    let entry = logical[pos].clone();
    let mut refs: Vec<String> = logical.iter().filter(|l| l["name"] != name && l["parent"] == name).filter_map(|l| l["name"].as_str().map(str::to_string)).collect();
    let mut vms: Vec<String> = Vec::new();
    if let Ok(rows) = sqlx::query("SELECT name FROM vms WHERE network = ?").bind(&name).fetch_all(&state.pool).await { for r in rows { vms.push(r.try_get::<String,_>(0).unwrap_or_default()); } }
    if !vms.is_empty() { refs.extend(vms); }
    if !refs.is_empty() { return Err(ApiError::new(trace, StatusCode::CONFLICT, "LINAS-NET-INUSE", "接口仍被引用，无法删除", format!("引用者：{}", refs.join("、")))); }
    let snapshot = snapshot_network(&state, trace).await?;
    let physical: Vec<String> = std::fs::read_dir("/sys/class/net").ok().into_iter().flat_map(|rd| rd.flatten()).map(|e| e.file_name().to_string_lossy().to_string()).collect();
    if !physical.contains(&name) { let _ = priv_exec(&state, "ip", &["link".into(), "del".into(), "dev".into(), name.clone()], None, trace).await; }
    let _ = priv_exec(&state, "rm", &["-f".into(), format!("/etc/systemd/network/20-linas-{name}.netdev"), format!("/etc/systemd/network/10-linas-{name}.network")], None, trace).await;
    let mut interfaces: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    if let Some(obj) = interfaces.as_object_mut() { obj.remove(&name); }
    // restore member files from interface config
    if let Some(ms) = entry["members"].as_array() {
        for m in ms.iter().filter_map(Value::as_str) {
            if !physical.iter().any(|x| x == m) && !logical.iter().any(|l| l["name"] == m && l["name"] != name) { continue; }
            let cfg = interfaces.get(m).cloned().unwrap_or_else(|| json!({"mode": "dhcp"}));
            let _ = priv_write_file(&state, &format!("/etc/systemd/network/10-linas-{m}.network"), &render_interface_file(m, &cfg), 0o644, trace).await;
            let _ = priv_exec(&state, "networkctl", &["reconfigure".into(), m.to_string()], None, trace).await;
        }
    }
    logical.remove(pos);
    put_setting(&state.pool, "network.interfaces", &interfaces, &ctx.user.id).await.map_err(|_| internal(trace))?;
    put_setting(&state.pool, "network.logical", &json!(logical), &ctx.user.id).await.map_err(|_| internal(trace))?;
    let reload = priv_exec(&state, "networkctl", &["reload".into()], None, trace).await?;
    if !reload.ok { let _ = restore_network_snapshot(&state, &snapshot, trace).await; return Err(bad_cmd_error(trace, "重载网络配置", &reload)); }
    audit_action(&state, &headers, &ctx, "network.logical.delete", "network_interface", Some(&name), json!({})).await;
    Ok(Json(json!({"deleted": true, "name": name})))
}

/// 列出物理网络接口（供带宽绑定、网络设置使用）。
pub async fn list_physical_interfaces(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let mut items: Vec<Value> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        let mut names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        names.sort();
        for name in names {
            if name == "lo" { continue; }
            let base = format!("/sys/class/net/{name}");
            let read = |f: &str| std::fs::read_to_string(format!("{base}/{f}")).map(|v| v.trim().to_string()).unwrap_or_default();
            let mac = read("address");
            let oper = read("operstate");
            let speed = read("speed").parse::<i64>().unwrap_or(0);
            items.push(json!({"name": name, "mac": mac, "mac_address": mac, "state": oper, "operstate": oper, "speed_mbps": speed, "kind": if name.starts_with("wl") {"wifi"} else if name.starts_with("br") || name.starts_with("bond") || name.starts_with("vlan") { "logical" } else { "ethernet" }}));
        }
    }
    Ok(Json(json!({"items": items})))
}

pub async fn list_logical_interfaces(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let logical: Value = get_setting(&state.pool, "network.logical").await.unwrap_or_else(|| json!([]));
    Ok(Json(json!({"items": logical})))
}

pub async fn wifi_scan(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "monitor.read")?;
    let mut ifaces = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() { if e.path().join("wireless").exists() || e.path().join("phy80211").exists() { ifaces.push(e.file_name().to_string_lossy().to_string()); } }
    }
    if ifaces.is_empty() { return Ok(Json(json!({"interfaces": [], "networks": [], "supported": false, "message": "未发现受支持的无线网卡，仅显示以太网"}))); }
    let mut networks = Vec::new();
    for iface in &ifaces {
        let out = priv_exec(&state, "iw", &["dev".into(), iface.clone(), "scan".into()], None, trace).await;
        let Ok(out) = out else { continue; };
        if !out.ok { continue; }
        let mut current: Option<Value> = None;
        for raw in out.stdout.lines() {
            let line = raw.trim();
            if let Some(rest) = line.strip_prefix("BSS ") {
                if let Some(v) = current.take() { networks.push(v); }
                current = Some(json!({"ssid": "", "bssid": rest.split('(').next().unwrap_or("").trim(), "signal": null, "freq_mhz": null, "security": []}));
            } else if let Some(v) = current.as_mut() {
                if let Some(s) = line.strip_prefix("SSID:") { v["ssid"] = Value::String(s.trim().to_string()); }
                else if let Some(s) = line.strip_prefix("signal:") { v["signal"] = json!(s.trim().split(' ').next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(-100)); }
                else if let Some(s) = line.strip_prefix("freq:") { v["freq_mhz"] = json!(s.trim().split(' ').next().and_then(|x| x.parse::<u64>().ok())); }
                else if line.starts_with("RSN:") { if !v["security"].as_array().unwrap().iter().any(|x| x=="WPA2/WPA3") { v["security"].as_array_mut().unwrap().push(json!("WPA2")); } }
                else if line.starts_with("WPA:") && !v["security"].as_array().unwrap().iter().any(|x| x=="WPA3") { v["security"].as_array_mut().unwrap().push(json!("WPA")); }
            }
        }
        if let Some(v) = current.take() { networks.push(v); }
    }
    networks.sort_by(|a,b| b["signal"].as_i64().unwrap_or(-100).cmp(&a["signal"].as_i64().unwrap_or(-100)));
    networks.dedup_by(|a,b| a["ssid"] == b["ssid"] && !a["ssid"].as_str().unwrap_or("").is_empty());
    Ok(Json(json!({"interfaces": ifaces, "networks": networks, "supported": true})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiConnectReq { pub interface: String, pub ssid: String, pub security: String, pub password: String, #[serde(default)] pub hidden: bool }

pub async fn wifi_connect(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<WifiConnectReq>) -> ApiResult<Json<Value>> {
    let trace = &req.0; require_cap(&ctx, trace, "network.manage")?;
    ensure_no_active_trial(&state, trace).await?;
    if !valid_ifname(&body.interface) || !std::path::Path::new(&format!("/sys/class/net/{}/wireless", body.interface)).exists() { return Err(ApiError::field(trace, "interface", "无线接口不存在或不受支持")); }
    if body.ssid.is_empty() || body.ssid.len() > 32 || body.ssid.contains('\0') { return Err(ApiError::field(trace, "ssid", "SSID 长度允许 1–32 字节")); }
    if !matches!(body.security.as_str(), "WPA2" | "WPA3" | "WPA2-WPA3") { return Err(ApiError::field(trace, "security", "安全类型允许 WPA2、WPA3 或 WPA2-WPA3")); }
    let pw_len = body.password.len();
    let is_hex64 = pw_len == 64 && body.password.chars().all(|c| c.is_ascii_hexdigit());
    if !is_hex64 && !(8..=63).contains(&pw_len) || body.password.chars().any(|c| !c.is_ascii() || c.is_control()) { return Err(ApiError::field(trace, "password", "Wi-Fi 密码必须为 8–63 位 ASCII 或 64 位十六进制")); }
    let snapshot = snapshot_network(&state, trace).await?;
    let escaped_ssid = body.ssid.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped_psk = body.password.replace('\\', "\\\\").replace('"', "\\\"");
    let key_mgmt = match body.security.as_str() { "WPA2" => "WPA-PSK", "WPA3" => "SAE", _ => "WPA-PSK SAE" };
    let controlled = "ctrl_interface=DIR=/run/wpa_supplicant GROUP=netdev\nupdate_config=0\ncountry=CN\n";
    let mut lines = String::from("# Managed by LINAS\n");
    lines.push_str("ctrl_interface=DIR=/run/wpa_supplicant GROUP=netdev\ncountry=CN\n");
    let _ = controlled;
    lines.push_str("network={\n");
    lines.push_str(&format!("  ssid=\"{escaped_ssid}\"\n"));
    lines.push_str(&format!("  psk=\"{escaped_psk}\"\n"));
    lines.push_str(&format!("  key_mgmt={key_mgmt}\n"));
    if body.security == "WPA3" { lines.push_str("  ieee80211w=2\n"); } else { lines.push_str("  ieee80211w=1\n"); }
    if body.hidden { lines.push_str("  scan_ssid=1\n"); }
    lines.push_str("}\n");
    let conf_path = format!("/etc/wpa_supplicant/wpa_supplicant-{}.conf", body.interface);
    priv_write_file(&state, &conf_path, &lines, 0o600, trace).await?;
    let mut interfaces: Value = get_setting(&state.pool, "network.interfaces").await.unwrap_or_else(|| json!({}));
    if !interfaces.is_object() { interfaces = json!({}); }
    let mut cfg = interfaces.get(&body.interface).cloned().unwrap_or_else(|| json!({"mode": "dhcp"}));
    cfg["wifi_ssid"] = json!(body.ssid); cfg["wifi_security"] = json!(body.security);
    interfaces[&body.interface] = cfg.clone();
    let mut net = render_interface_file(&body.interface, &cfg);
    net.push_str("\n[DHCPv4]\nRouteMetric=200\n");
    priv_write_file(&state, &format!("/etc/systemd/network/10-linas-{}.network", body.interface), &net, 0o644, trace).await?;
    let unit = format!("wpa_supplicant@{}", body.interface);
    let _ = priv_exec(&state, "systemctl", &["unmask".into(), format!("{unit}.service")], None, trace).await;
    let start = priv_exec(&state, "systemctl", &["enable".into(), "--now".into(), format!("{unit}.service")], None, trace).await?;
    if !start.ok { let _ = restore_network_snapshot(&state, &snapshot, trace).await; return Err(ApiError::new(trace, StatusCode::UNPROCESSABLE_ENTITY, "LINAS-NET-WIFI", "Wi-Fi 关联失败", start.stderr.chars().take(300).collect::<String>())); }
    let _ = priv_exec(&state, "systemctl", &["restart".into(), format!("{unit}.service")], None, trace).await;
    let _ = priv_exec(&state, "networkctl", &["reload".into()], None, trace).await;
    let _ = priv_exec(&state, "networkctl", &["reconfigure".into(), body.interface.clone()], None, trace).await;
    put_setting(&state.pool, "network.interfaces", &interfaces, &ctx.user.id).await.map_err(|_| internal(trace))?;
    let trial = insert_trial(&state, "wifi.connect", &body.interface, snapshot, &ctx.user.id, trace).await?;
    audit_action(&state, &headers, &ctx, "network.wifi.connect", "network_interface", Some(&body.interface), json!({"ssid": body.ssid, "security": body.security, "hidden": body.hidden, "trial": trial.0})).await;
    Ok(Json(json!({"connected": true, "interface": body.interface, "ssid": body.ssid, "metric": 200, "trial_token": trial.0, "expires_at": trial.1, "trial_seconds": 120})))
}
