use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{NasJson, audit_action, bad_cmd_error, iso_now, priv_exec, require_cap},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
const SETTINGS_KEY: &str = "network.bandwidth";

fn valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "lo"
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn burst_bytes(kbps: u32) -> u32 {
    ((kbps as u64 * 1000 / 8 / 100).max(32_768)).min(64 * 1024 * 1024) as u32
}

async fn read_policies(state: &AppState, trace: &str) -> ApiResult<HashMap<String, Value>> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(SETTINGS_KEY)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(raw
        .and_then(|s| serde_json::from_str::<HashMap<String, Value>>(&s).ok())
        .unwrap_or_default())
}

pub async fn list_bandwidth(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let policies = read_policies(&state, trace).await?;
    let mut interfaces = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| valid_iface(n))
            .collect();
        names.sort();
        for name in names {
            let sys = format!("/sys/class/net/{name}");
            let operstate = std::fs::read_to_string(format!("{sys}/operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".into());
            let address = std::fs::read_to_string(format!("{sys}/address"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let speed: Option<i64> = std::fs::read_to_string(format!("{sys}/speed"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .filter(|v| *v > 0);
            let mtu: Option<i64> = std::fs::read_to_string(format!("{sys}/mtu"))
                .ok()
                .and_then(|s| s.trim().parse().ok());
            let qdisc = tokio::process::Command::new("tc")
                .args(["qdisc", "show", "dev", &name])
                .output()
                .await
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            let policy = policies
                .get(&name)
                .cloned()
                .unwrap_or(json!({"egress_kbps": 0, "ingress_kbps": 0}));
            let applied = qdisc.contains("tbf") || qdisc.contains("police");
            interfaces.push(json!({"name": name, "operstate": operstate, "address": address, "speed_mbps": speed, "mtu": mtu,
                "egress_kbps": policy["egress_kbps"].as_u64().unwrap_or(0), "ingress_kbps": policy["ingress_kbps"].as_u64().unwrap_or(0),
                "applied": applied, "qdisc": qdisc.chars().take(500).collect::<String>()}));
        }
    }
    Ok(Json(
        json!({"interfaces": interfaces, "updated_at": iso_now()}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthReq {
    #[serde(default)]
    pub egress_kbps: u32,
    #[serde(default)]
    pub ingress_kbps: u32,
}

async fn apply_interface(
    state: &AppState,
    iface: &str,
    egress: u32,
    ingress: u32,
    trace: &str,
) -> ApiResult<()> {
    // Egress shaping via tbf root qdisc.
    if egress == 0 {
        let _ = priv_exec(
            state,
            "tc",
            &[
                "qdisc".into(),
                "del".into(),
                "dev".into(),
                iface.into(),
                "root".into(),
            ],
            None,
            trace,
        )
        .await;
    } else {
        let burst = burst_bytes(egress).to_string();
        let rate = format!("{egress}kbit");
        let out = priv_exec(
            state,
            "tc",
            &[
                "qdisc".into(),
                "replace".into(),
                "dev".into(),
                iface.into(),
                "root".into(),
                "tbf".into(),
                "rate".into(),
                rate,
                "burst".into(),
                burst,
                "latency".into(),
                "50ms".into(),
            ],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(bad_cmd_error(trace, "配置出方向限速", &out));
        }
    }
    // Ingress policing via ingress qdisc + u32 police filter.
    let _ = priv_exec(
        state,
        "tc",
        &[
            "filter".into(),
            "del".into(),
            "dev".into(),
            iface.into(),
            "parent".into(),
            "ffff:".into(),
        ],
        None,
        trace,
    )
    .await;
    if ingress == 0 {
        let _ = priv_exec(
            state,
            "tc",
            &[
                "qdisc".into(),
                "del".into(),
                "dev".into(),
                iface.into(),
                "ingress".into(),
            ],
            None,
            trace,
        )
        .await;
    } else {
        let add = priv_exec(
            state,
            "tc",
            &[
                "qdisc".into(),
                "replace".into(),
                "dev".into(),
                iface.into(),
                "handle".into(),
                "ffff:".into(),
                "ingress".into(),
            ],
            None,
            trace,
        )
        .await?;
        if !add.ok {
            return Err(bad_cmd_error(trace, "配置入方向限速队列", &add));
        }
        let burst = burst_bytes(ingress).to_string();
        let rate = format!("{ingress}kbit");
        let filter = priv_exec(
            state,
            "tc",
            &[
                "filter".into(),
                "add".into(),
                "dev".into(),
                iface.into(),
                "parent".into(),
                "ffff:".into(),
                "protocol".into(),
                "all".into(),
                "u32".into(),
                "match".into(),
                "u32".into(),
                "0".into(),
                "0".into(),
                "police".into(),
                "rate".into(),
                rate,
                "burst".into(),
                burst,
                "drop".into(),
                "flowid".into(),
                ":1".into(),
            ],
            None,
            trace,
        )
        .await?;
        if !filter.ok {
            return Err(bad_cmd_error(trace, "配置入方向限速规则", &filter));
        }
    }
    Ok(())
}

pub async fn set_bandwidth(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(iface): AxPath<String>,
    NasJson(body): NasJson<BandwidthReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if !valid_iface(&iface) {
        return Err(ApiError::field(trace, "iface", "网络接口名称不合法"));
    }
    if !std::path::Path::new(&format!("/sys/class/net/{iface}")).exists() {
        return Err(ApiError::field(trace, "iface", "网络接口不存在"));
    }
    for (name, value) in [
        ("egress_kbps", body.egress_kbps),
        ("ingress_kbps", body.ingress_kbps),
    ] {
        if value > 0 && !(64..=1_000_000).contains(&value) {
            return Err(ApiError::field(
                trace,
                name,
                "限速值允许 0（不限速）或 64–1000000 kbps",
            ));
        }
    }
    apply_interface(&state, &iface, body.egress_kbps, body.ingress_kbps, trace).await?;
    let mut policies = read_policies(&state, trace).await?;
    policies.insert(iface.clone(), json!({"egress_kbps": body.egress_kbps, "ingress_kbps": body.ingress_kbps, "updated_at": iso_now()}));
    let value = serde_json::to_string(&policies).unwrap_or_else(|_| "{}".into());
    let now = iso_now();
    sqlx::query("INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at")
        .bind(SETTINGS_KEY).bind(&value).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "network.bandwidth.set",
        "network_interface",
        Some(&iface),
        json!({"egress_kbps": body.egress_kbps, "ingress_kbps": body.ingress_kbps}),
    )
    .await;
    Ok(Json(
        json!({"iface": iface, "egress_kbps": body.egress_kbps, "ingress_kbps": body.ingress_kbps, "applied": true}),
    ))
}

pub async fn reset_bandwidth(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(iface): AxPath<String>,
) -> ApiResult<Json<Value>> {
    set_bandwidth(
        State(state),
        Extension(req),
        headers,
        ctx,
        AxPath(iface),
        NasJson(BandwidthReq {
            egress_kbps: 0,
            ingress_kbps: 0,
        }),
    )
    .await
}
pub async fn ensure_applied(state: &AppState) {
    let Ok(policies) = read_policies(state, "bandwidth-tick").await else {
        return;
    };
    for (iface, policy) in policies {
        if !valid_iface(&iface)
            || !std::path::Path::new(&format!("/sys/class/net/{iface}")).exists()
        {
            continue;
        }
        let egress = policy["egress_kbps"].as_u64().unwrap_or(0) as u32;
        let ingress = policy["ingress_kbps"].as_u64().unwrap_or(0) as u32;
        if egress == 0 && ingress == 0 {
            continue;
        }
        let out = tokio::process::Command::new("tc")
            .args(["qdisc", "show", "dev", &iface])
            .output()
            .await
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let egress_ok = egress == 0 || out.contains("tbf");
        let ingress_ok = ingress == 0 || out.contains("ingress");
        if egress_ok && ingress_ok {
            continue;
        }
        if let Err(error) = apply_interface(state, &iface, egress, ingress, "bandwidth-tick").await
        {
            tracing::warn!(%iface, error = ?error, "reapply bandwidth policy failed");
        }
    }
}
