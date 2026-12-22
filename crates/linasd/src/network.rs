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
        "firewall_enabled": tokio::fs::metadata("/etc/nftables.conf").await.is_ok(),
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

pub async fn get_management_ports(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let (http_port, https_port) = management_ports();
    Ok(Json(json!({"http_port": http_port, "https_port": https_port})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementPortsReq { pub http_port: u16, pub https_port: u16 }

fn ports_valid(http: u16, https: u16) -> Result<(), &'static str> {
    if !(1024..=65535).contains(&http) || !(1024..=65535).contains(&https) { return Err("端口必须在 1024–65535 之间"); }
    if http == https { return Err("HTTP 与 HTTPS 端口不能相同"); }
    if [8443u16, 8098].contains(&http) || [8443u16, 8098].contains(&https) { return Err("端口与系统内部服务冲突"); }
    Ok(())
}

async fn write_port_config(state: &AppState, http: u16, https: u16, trace: &str) -> ApiResult<()> {
    priv_write_file(state, "/etc/nginx/linas/http-listen.inc", &format!("listen {http} default_server;\nlisten [::]:{http} default_server;\n"), 0o644, trace).await?;
    priv_write_file(state, "/etc/nginx/linas/https-listen.inc", &format!("listen {https} ssl default_server;\nlisten [::]:{https} ssl default_server;\n"), 0o644, trace).await?;
    priv_write_file(state, "/etc/nginx/linas/https-redirect.inc", &format!("return 308 https://$host:{https}$request_uri;\n"), 0o644, trace).await?;
    priv_write_file(state, "/etc/linas/ports.json", &json!({"http_port": http, "https_port": https}).to_string(), 0o600, trace).await?;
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
    Ok(Json(json!({"http_port": http, "https_port": https, "urls": {"http": format!("http://<host>:{http}"), "https": format!("https://<host>:{https}")}})))
}

pub fn management_ports() -> (u16, u16) {
    let parsed = std::fs::read_to_string("/etc/linas/ports.json").ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let get = |key: &str, fallback: u16| parsed.as_ref().and_then(|v| v.get(key)).and_then(|v| v.as_u64())
        .filter(|p| (1024..=65535).contains(p)).map(|p| p as u16).unwrap_or(fallback);
    (get("http_port", 7666), get("https_port", 8666))
}

async fn render_firewall(state: &AppState, trace: &str) -> ApiResult<String> {
    let rules = sqlx::query("SELECT id, name, family, action, protocol, port_start, port_end, source, enabled, priority FROM firewall_rules WHERE enabled = 1 ORDER BY priority ASC, created_at ASC")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let forwards = sqlx::query("SELECT name, protocol, external_port, internal_ip, internal_port FROM port_forwards WHERE enabled = 1")
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let (http_port, https_port) = management_ports();
    let mut conf = format!("#!/usr/sbin/nft -f\n# Managed by LINAS. Do not edit.\nflush ruleset\n\ntable inet linas {{\n    chain input {{\n        type filter hook input priority 0; policy drop;\n        ct state established,related accept\n        iif lo accept\n        ip protocol icmp accept\n        ip6 nexthdr icmpv6 accept\n        tcp dport {{ 22, {http_port}, {https_port} }} accept\n        udp dport 68 accept\n");
    let mut prerouting = String::new();
    let mut postrouting = String::new();
    for row in rules {
        let family = row_str(&row, "family"); let action = row_str(&row, "action"); let proto = row_str(&row, "protocol");
        let start = row.try_get::<Option<i64>, _>("port_start").unwrap_or(None);
        let end = row.try_get::<Option<i64>, _>("port_end").unwrap_or(None).or(start);
        let source = row_str(&row, "source");
        let mut parts: Vec<String> = Vec::new();
        if !source.is_empty() { parts.push(format!("ip saddr {source}")); }
        if let Some(s) = start { if let Some(p) = proto_option(&proto) { parts.push(format!("{p} dport {}", match end { Some(e) if e != s => format!("{s}-{e}"), _ => s.to_string() })); } }
        if parts.is_empty() && proto.is_empty() { continue; }
        let fam_prefix = if family == "inet6" { "meta nfproto ipv6 " } else { "" };
        conf.push_str(&format!("        {fam_prefix}{} {action}\n", parts.join(" ")));
    }
    conf.push_str("    }\n    chain forward {\n        type filter hook forward priority 0; policy drop;\n        ct state established,related accept\n        iif lo accept\n        oif lo accept\n");
    if !forwards.is_empty() {
        for row in &forwards {
            let proto = row_str(row, "protocol"); let p = proto_option(&proto).unwrap_or("tcp");
            let ext = row.try_get::<i64, _>("external_port").unwrap_or(0);
            prerouting.push_str(&format!("        iifname != \"lo\" {p} dport {ext} dnat to {}:{}\n", row_str(row, "internal_ip"), row.try_get::<i64, _>("internal_port").unwrap_or(0)));
            conf.push_str(&format!("        {p} dport {ext} accept\n"));
            postrouting.push_str(&format!("        ip daddr {} {p} dport {} masquerade\n", row_str(row, "internal_ip"), row.try_get::<i64, _>("internal_port").unwrap_or(0)));
        }
        conf.push_str(&format!("    }}\n    chain prerouting {{\n        type nat hook prerouting priority dstnat; policy accept;\n{prerouting}    }}\n    chain postrouting {{\n        type nat hook postrouting priority srcnat; policy accept;\n{postrouting}    }}\n"));
    } else {
        conf.push_str("    }\n");
    }
    conf.push_str("}\n");
    Ok(conf)
}

fn proto_option(proto: &str) -> Option<&'static str> {
    match proto { "tcp" => Some("tcp"), "udp" => Some("udp"), _ => None }
}

pub async fn apply_firewall(state: &AppState, trace: &str) -> ApiResult<()> {
    let conf = render_firewall(state, trace).await?;
    priv_write_file(state, "/etc/nftables.conf", &conf, 0o755, trace).await?;
    priv_write_file(state, "/etc/sysctl.d/90-linas-forward.conf", "net.ipv4.ip_forward=1\n", 0o644, trace).await?;
    let _ = priv_exec(state, "systemctl", &["enable".into(), "--now".into(), "nftables.service".into()], None, trace).await;
    let check = priv_exec(state, "nft", &["-c".into(), "-f".into(), "/etc/nftables.conf".into()], None, trace).await?;
    if !check.ok { return Err(bad_cmd_error(trace, "校验防火墙规则", &check)); }
    let out = priv_exec(state, "nft", &["-f".into(), "/etc/nftables.conf".into()], None, trace).await?;
    if !out.ok { return Err(bad_cmd_error(trace, "应用防火墙规则", &out)); }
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
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", "防火墙规则不存在")); }
    apply_firewall(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.firewall.delete", "firewall_rule", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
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
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", "端口转发规则不存在")); }
    apply_firewall(&state, trace).await?;
    audit_action(&state, &headers, &ctx, "network.forward.delete", "port_forward", Some(&id), json!({})).await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

// ---------- Reverse proxy ----------

pub async fn list_proxies(State(state): State<AppState>, Extension(req): Extension<RequestId>, ctx: crate::auth::AuthContext) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, hostname, upstream, tls, enabled, created_at FROM proxy_rules ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r, "id"), "hostname": row_str(&r, "hostname"), "upstream": row_str(&r, "upstream"), "tls": r.try_get::<i64, _>("tls").unwrap_or(0) != 0, "enabled": r.try_get::<i64, _>("enabled").unwrap_or(1) != 0, "created_at": row_str(&r, "created_at")})).collect();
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

async fn apply_proxies(state: &AppState, trace: &str) -> ApiResult<()> {
    let rows = sqlx::query("SELECT hostname, upstream, tls, enabled FROM proxy_rules ORDER BY created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut conf = String::from("# Managed by LINAS. Do not edit.\n");
    for r in rows {
        if r.try_get::<i64, _>("enabled").unwrap_or(1) == 0 { continue; }
        let host = row_str(&r, "hostname"); let upstream = row_str(&r, "upstream"); let tls = r.try_get::<i64, _>("tls").unwrap_or(1) != 0;
        if tls {
            conf.push_str(&format!("server {{\n    listen 443 ssl;\n    server_name {host};\n    ssl_certificate /etc/nginx/tls/linas.crt;\n    ssl_certificate_key /etc/nginx/tls/linas.key;\n    client_max_body_size 20g;\n    location / {{\n        proxy_pass {upstream};\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto https;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 3600s;\n    }}\n}}\n"));
        } else {
            conf.push_str(&format!("server {{\n    listen 80;\n    server_name {host};\n    client_max_body_size 20g;\n    location / {{\n        proxy_pass {upstream};\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto http;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 3600s;\n    }}\n}}\n"));
        }
    }
    priv_write_file(state, "/etc/nginx/conf.d/linas-proxy.conf", &conf, 0o644, trace).await?;
    let test = priv_exec(state, "nginx", &["-t".into()], None, trace).await?;
    if !test.ok { return Err(bad_cmd_error(trace, "校验 Nginx 配置", &test)); }
    let _ = priv_exec(state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyReq { pub hostname: String, pub upstream: String, #[serde(default = "default_true")] pub tls: bool, #[serde(default = "default_true")] pub enabled: bool }

pub async fn create_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, NasJson(body): NasJson<ProxyReq>) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let hostname = body.hostname.trim().to_ascii_lowercase();
    if !valid_hostname(&hostname) { return Err(ApiError::field(trace, "hostname", "主机名必须是合法域名，如 app.example.com")); }
    let upstream = validate_upstream(body.upstream.trim()).map_err(|e| ApiError::field(trace, "upstream", e))?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM proxy_rules WHERE hostname = ?").bind(&hostname).fetch_optional(&state.pool).await.unwrap_or(None);
    if exists.is_some() { return Err(ApiError::conflict(trace, "该主机名的反向代理已存在")); }
    let id = new_id(); let now = iso_now();
    sqlx::query("INSERT INTO proxy_rules (id, hostname, upstream, tls, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&hostname).bind(&upstream).bind(if body.tls { 1 } else { 0 }).bind(if body.enabled { 1 } else { 0 }).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(error) = apply_proxies(&state, trace).await { sqlx::query("DELETE FROM proxy_rules WHERE id = ?").bind(&id).execute(&state.pool).await.ok(); let _ = apply_proxies(&state, trace).await; return Err(error); }
    audit_action(&state, &headers, &ctx, "network.proxy.create", "proxy_rule", Some(&id), json!({"hostname": hostname, "upstream": upstream})).await;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "hostname": hostname, "upstream": upstream}))))
}

pub async fn delete_proxy(State(state): State<AppState>, Extension(req): Extension<RequestId>, headers: HeaderMap, ctx: crate::auth::AuthContext, AxPath(id): AxPath<String>) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    let res = sqlx::query("DELETE FROM proxy_rules WHERE id = ?").bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 { return Err(ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "对象不存在", "反向代理规则不存在")); }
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
    priv_write_file(&state, "/etc/nginx/tls/linas.crt.new", &body.cert, 0o644, trace).await?;
    priv_write_file(&state, "/etc/nginx/tls/linas.key.new", &body.key, 0o600, trace).await?;
    let check = priv_exec(&state, "openssl", &["x509".into(), "-in".into(), "/etc/nginx/tls/linas.crt.new".into(), "-noout".into(), "-checkend".into(), "0".into()], None, trace).await?;
    if !check.ok {
        let _ = priv_exec(&state, "rm".into(), &["-f".into(), "/etc/nginx/tls/linas.crt.new".into(), "/etc/nginx/tls/linas.key.new".into()], None, trace).await;
        return Err(ApiError::field(trace, "cert", "证书无法解析或已过期"));
    }
    let _ = priv_exec(&state, "chown".into(), &["root:www-data".into(), "/etc/nginx/tls/linas.key.new".into()], None, trace).await;
    let _ = priv_exec(&state, "mv".into(), &["-f".into(), "/etc/nginx/tls/linas.crt.new".into(), "/etc/nginx/tls/linas.crt".into()], None, trace).await;
    let _ = priv_exec(&state, "mv".into(), &["-f".into(), "/etc/nginx/tls/linas.key.new".into(), "/etc/nginx/tls/linas.key".into()], None, trace).await;
    let test = priv_exec(&state, "nginx", &["-t".into()], None, trace).await?;
    if !test.ok { return Err(bad_cmd_error(trace, "应用 TLS 证书", &test)); }
    let _ = priv_exec(&state, "systemctl", &["reload".into(), "nginx".into()], None, trace).await;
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
    let user = match sqlx::query("SELECT id, password_hash, status FROM users WHERE username = ?").bind(username).fetch_optional(&state.pool).await { Ok(v) => v, Err(_) => return ApiError::internal(trace).into_response() };
    let Some(user) = user else { return unauthorized(); };
    if user.try_get::<String, _>("status").unwrap_or_default() != "active" { return unauthorized(); }
    let Some(hash) = user.try_get::<Option<String>, _>("password_hash").unwrap_or(None) else { return unauthorized(); };
    if !crate::crypto::verify_password(password, &hash) { return unauthorized(); }
    let user_id = user.try_get::<String, _>("id").unwrap_or_default();
    let uri = headers.get("x-original-uri").and_then(|v| v.to_str().ok()).unwrap_or("");
    let path = uri.split('?').next().unwrap_or("").trim_start_matches("/webdav/");
    let share_name = path.split('/').next().unwrap_or("");
    if share_name.is_empty() { return unauthorized(); }
    let share = match sqlx::query("SELECT s.id, s.read_only FROM shares s JOIN storage_datasets d ON d.id = s.dataset_id WHERE s.protocol = 'webdav' AND s.enabled = 1 AND s.name = ? LIMIT 1")
        .bind(share_name).fetch_optional(&state.pool).await {
        Ok(Some(row)) => row, Ok(None) => return unauthorized(), Err(_) => return ApiError::internal(trace).into_response(),
    };
    let share_id = share.try_get::<String, _>("id").unwrap_or_default();
    let read_only = share.try_get::<i64, _>("read_only").unwrap_or(0) != 0;
    let method = headers.get("x-original-method").and_then(|v| v.to_str().ok()).unwrap_or("GET").to_ascii_uppercase();
    let is_write = matches!(method.as_str(), "PUT" | "POST" | "DELETE" | "MKCOL" | "MOVE" | "COPY" | "PROPPATCH" | "LOCK" | "UNLOCK" | "PATCH");
    let acls = match sqlx::query("SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?").bind(&share_id).fetch_all(&state.pool).await {
        Ok(rows) => rows, Err(_) => return ApiError::internal(trace).into_response(),
    };
    let mut matched_permission: Option<String> = None;
    if !acls.is_empty() {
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
    if !is_hex64 && !(8..=63).contains(&pw_len) || body.password.chars().any(|c| !c.is_ascii() || c.is_control()) { return Err(ApiError::field(trace, "password", "Wi-Fi 口令必须为 8–63 位 ASCII 或 64 位十六进制")); }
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
