//! F-06: unauthenticated (but local-console-token gated) emergency panel.
//! Deliberately exposes only network status/restart, safe shutdown, recovery mode
//! and a storage-health summary. No account, firewall or volume-unlock actions.
use std::time::Duration;

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        iso_now,
        priv_exec,
        priv_virsh_exec,
        row_opt_str,
        row_str,
    },
    request_id::RequestId,
};

fn local_only(trace: &str, headers: &HeaderMap) -> ApiResult<()> {
    Ok(())
        .and_then(|_| {
            let expected =
                std::fs::read_to_string("/run/linas-desktop/console-token").unwrap_or_default();
            let supplied = headers
                .get("x-linas-console")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let e = expected.trim().as_bytes();
            let s = supplied.as_bytes();
            let mut diff = e.len() ^ s.len();
            for i in 0..e.len().max(s.len()) {
                diff |= *e.get(i).unwrap_or(&0) as usize ^ *s.get(i).unwrap_or(&0) as usize;
            }
            if e.is_empty() || diff != 0 {
                Err(())
            } else {
                Ok(())
            }
        })
        .map_err(|_| ApiError::forbidden(trace, "LINAS-LOCAL-ONLY", "应急面板仅限本地控制台访问"))
}

async fn network_summary(state: &AppState) -> Vec<Value> {
    let mut items = Vec::new();
    if let Ok(out) = tokio::process::Command::new("ip")
        .args(["-j", "addr"])
        .output()
        .await
    {
        if let Ok(list) = serde_json::from_slice::<Vec<Value>>(&out.stdout) {
            for iface in list {
                let name = iface["ifname"].as_str().unwrap_or("").to_string();
                if name.is_empty() || name == "lo" {
                    continue;
                }
                let up = iface["operstate"].as_str() == Some("UP");
                let addrs: Vec<String> = iface["addr_info"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|a| {
                        let local = a["local"].as_str()?;
                        let prefix = a["prefixlen"].as_i64().unwrap_or(24);
                        Some(format!("{local}/{prefix}"))
                    })
                    .collect();
                items.push(json!({"name": name, "up": up, "addresses": addrs}));
            }
        }
    }
    items
}

pub async fn status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    local_only(trace, &headers)?;
    let hostname = tokio::fs::read_to_string("/etc/hostname")
        .await
        .unwrap_or_default()
        .trim()
        .to_string();
    let network = network_summary(&state).await;
    let storage = match sqlx::query(
        "SELECT id, name, health, status FROM storage_pools ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => {
            let pools: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "id": row_str(r, "id"), "name": row_str(r, "name"),
                        "health": row_str(r, "health"), "status": row_str(r, "status"),
                    })
                })
                .collect();
            let degraded = pools.iter().any(|p| p["health"].as_str() != Some("ONLINE"));
            json!({"reachable": true, "pools": pools, "degraded": degraded, "checked_at": iso_now()})
        }
        Err(_) => json!({"reachable": false, "message": "存储服务不可达"}),
    };
    let vms: Vec<Value> =
        sqlx::query("SELECT id, name, state FROM vms WHERE state = 'running' ORDER BY name ASC")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| json!({"id": row_str(r,"id"), "name": row_str(r,"name")}))
            .collect();
    Ok(Json(
        json!({"hostname": hostname, "network": network, "storage": storage, "running_vms": vms, "limits": ["restart_network","safe_shutdown","recovery_mode"], "forbidden": ["create_account","firewall","unlock_volume"]}),
    ))
}

pub async fn restart_network(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    local_only(trace, &headers)?;
    let out = priv_exec(
        &state,
        "systemctl",
        &["restart".into(), "NetworkManager".into()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        // Fallback: bring interfaces down/up through systemd-networkd if NM is absent.
        let fb = priv_exec(
            &state,
            "systemctl",
            &["restart".into(), "systemd-networkd".into()],
            None,
            trace,
        )
        .await?;
        if !fb.ok {
            return Err(ApiError::new(
                trace,
                StatusCode::INTERNAL_SERVER_ERROR,
                "LINAS-EMERGENCY-NETWORK",
                "重启网络失败",
                fb.stderr.chars().take(300).collect::<String>(),
            ));
        }
    }
    Ok(Json(json!({"restarted": true, "at": iso_now()})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownReq {
    #[serde(default)]
    pub force: bool,
}

async fn running_vms(state: &AppState) -> Vec<(String, String)> {
    sqlx::query("SELECT id, name FROM vms WHERE state = 'running' ORDER BY name ASC")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| (row_str(r, "id"), row_str(r, "name")))
        .collect()
}

pub async fn shutdown(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Json(body): Json<ShutdownReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    local_only(trace, &headers)?;
    let vms = running_vms(&state).await;
    if !vms.is_empty() {
        for (_, name) in &vms {
            let _ = priv_virsh_exec(
        &state,
        &["shutdown".into(), name.clone()],
        trace,
    )
            .await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let remaining = running_vms(&state).await;
            if remaining.is_empty() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                if !body.force {
                    let names: Vec<String> = remaining.iter().map(|(_, n)| n.clone()).collect();
                    return Err(ApiError::new(
                        trace,
                        StatusCode::CONFLICT,
                        "LINAS-EMERGENCY-VM-RUNNING",
                        "仍有虚拟机未停止",
                        format!(
                            "等待 120 秒后仍在运行：{}；请确认是否仍然关机",
                            names.join(", ")
                        ),
                    ));
                }
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            if body.force {
                break;
            }
        }
    }
    let out = priv_exec(
        &state,
        "systemctl",
        &["poweroff".into(), "--no-block".into()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-EMERGENCY-SHUTDOWN",
            "安全关机失败",
            out.stderr.chars().take(300).collect::<String>(),
        ));
    }
    crate::security::SHUTTING_DOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(Json(
        json!({"shutting_down": true, "forced": body.force, "at": iso_now()}),
    ))
}

pub async fn recovery_mode(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    local_only(trace, &headers)?;
    let out = priv_exec(
        &state,
        "systemctl",
        &[
            "isolate".into(),
            "rescue.target".into(),
            "--no-block".into(),
        ],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-EMERGENCY-RECOVERY",
            "进入恢复模式失败",
            out.stderr.chars().take(300).collect::<String>(),
        ));
    }
    Ok(Json(json!({"recovery_mode": true, "at": iso_now()})))
}

pub async fn clear_suppressed(state: &AppState) {
    let _ = state;
}
