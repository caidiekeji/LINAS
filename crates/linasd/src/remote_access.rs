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
        NasJson, audit_action, bad_cmd_error, iso_now, priv_exec, priv_write_file, require_cap,
    },
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
const KEY: &str = "network.remote_access";

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && !user.starts_with('-')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn default_port() -> u16 {
    22
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteAccessReq {
    pub enabled: bool,
    pub relay_host: String,
    pub relay_user: String,
    #[serde(default = "default_port")]
    pub relay_port: u16,
    pub relay_remote_port: u16,
    pub local_port: u16,
    #[serde(default)]
    pub enable_relay: bool,
}

async fn load_config(state: &AppState, trace: &str) -> ApiResult<Value> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(KEY)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    Ok(raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()).unwrap_or_else(|| json!({
        "enabled": false, "relay_host": "", "relay_user": "", "relay_port": 22, "relay_remote_port": 0, "local_port": 8666, "enable_relay": false, "p2p": {"upnp": true, "ddns": true}
    })))
}

pub async fn get_remote_access(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let config = load_config(&state, trace).await?;
    let upnp: Option<i64> = sqlx::query("SELECT COUNT(1) AS c FROM port_forwards")
        .fetch_one(&state.pool)
        .await
        .ok()
        .and_then(|r| r.try_get::<i64, _>("c").ok());
    let ddns: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM ddns_configs")
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    let active = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "linas-remote-relay.service".into()],
        None,
        trace,
    )
    .await
    .ok()
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|| "unknown".into());
    let pubkey = tokio::fs::read_to_string("/etc/linas/relay_ed25519.pub")
        .await
        .ok()
        .map(|s| s.trim().to_string());
    Ok(Json(
        json!({"config": config, "service": active, "public_key": pubkey, "port_forwards": upnp.unwrap_or(0), "ddns_records": ddns,
        "direct": {"upnp": upnp.unwrap_or(0) > 0, "ddns": ddns > 0}, "relay": {"protocol": "ssh-reverse-tunnel", "service": "linas-remote-relay.service"}}),
    ))
}

pub async fn set_remote_access(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<RemoteAccessReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if body.enabled {
        if !valid_host(body.relay_host.trim()) {
            return Err(ApiError::field(
                trace,
                "relay_host",
                "中继服务器地址必须是合法主机名或 IP",
            ));
        }
        if !valid_user(body.relay_user.trim()) {
            return Err(ApiError::field(trace, "relay_user", "中继账户名不合法"));
        }
        if body.relay_port == 0 {
            return Err(ApiError::field(trace, "relay_port", "SSH 端口允许 1–65535"));
        }
        if body.relay_remote_port == 0 {
            return Err(ApiError::field(
                trace,
                "relay_remote_port",
                "中继远端端口允许 1–65535",
            ));
        }
        if body.local_port == 0 {
            return Err(ApiError::field(
                trace,
                "local_port",
                "本机转发端口允许 1–65535",
            ));
        }
        if body.relay_remote_port == 22
            || body.relay_remote_port == body.relay_port && body.relay_host.starts_with("127.")
        {
            return Err(ApiError::field(
                trace,
                "relay_remote_port",
                "远端端口不能占用中继服务器的 SSH 管理端口",
            ));
        }
    }
    let now = iso_now();
    let config = json!({"enabled": body.enabled, "relay_host": body.relay_host.trim(), "relay_user": body.relay_user.trim(), "relay_port": body.relay_port, "relay_remote_port": body.relay_remote_port, "local_port": body.local_port, "enable_relay": body.enable_relay, "updated_at": now, "p2p": {"upnp": true, "ddns": true}});
    let value = serde_json::to_string(&config).unwrap_or_else(|_| "{}".into());
    sqlx::query("INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").bind(KEY).bind(&value).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let key_path = "/etc/linas/relay_ed25519";
    if !std::path::Path::new(key_path).exists() {
        let keygen = priv_exec(
            &state,
            "ssh-keygen",
            &[
                "-t".into(),
                "ed25519".into(),
                "-N".into(),
                String::new(),
                "-C".into(),
                "linas-relay".into(),
                "-f".into(),
                key_path.into(),
            ],
            None,
            trace,
        )
        .await?;
        if !keygen.ok {
            return Err(bad_cmd_error(trace, "生成中继 SSH 密钥", &keygen));
        }
    }
    let _ = priv_exec(
        &state,
        "chmod",
        &["0600".into(), key_path.into()],
        None,
        trace,
    )
    .await;
    let unit = if body.enabled {
        let host = body.relay_host.trim();
        let user = body.relay_user.trim();
        format!(
            "[Unit]\nDescription=LINAS Remote Relay (SSH reverse tunnel)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=/usr/bin/ssh -N -T -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=accept-new -i {key_path} -p {} -R 127.0.0.1:{}:127.0.0.1:{} {user}@{host}\nRestart=always\nRestartSec=10\n\n[Install]\nWantedBy=multi-user.target\n",
            body.relay_port, body.relay_remote_port, body.local_port
        )
    } else {
        "[Unit]\nDescription=LINAS Remote Relay (disabled)\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n".to_string()
    };
    priv_write_file(
        &state,
        "/etc/systemd/system/linas-remote-relay.service",
        &unit,
        0o644,
        trace,
    )
    .await?;
    let _ = priv_exec(&state, "systemctl", &["daemon-reload".into()], None, trace).await;
    if body.enabled {
        let out = priv_exec(
            &state,
            "systemctl",
            &[
                "enable".into(),
                "--now".into(),
                "linas-remote-relay.service".into(),
            ],
            None,
            trace,
        )
        .await?;
        if !out.ok {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-RELAY-001",
                "启动远程中继失败",
                out.stderr.trim().chars().take(300).collect::<String>(),
            ));
        }
        let _ = priv_exec(
            &state,
            "systemctl",
            &["restart".into(), "linas-remote-relay.service".into()],
            None,
            trace,
        )
        .await;
    } else {
        let _ = priv_exec(
            &state,
            "systemctl",
            &[
                "disable".into(),
                "--now".into(),
                "linas-remote-relay.service".into(),
            ],
            None,
            trace,
        )
        .await;
    }
    let pubkey = tokio::fs::read_to_string("/etc/linas/relay_ed25519.pub")
        .await
        .ok()
        .map(|s| s.trim().to_string());
    audit_action(&state, &headers, &ctx, "network.remote_access.set", "remote_access", None, json!({"enabled": body.enabled, "relay_host": body.relay_host, "relay_port": body.relay_port, "relay_remote_port": body.relay_remote_port, "local_port": body.local_port})).await;
    Ok(Json(
        json!({"updated": true, "config": config, "public_key": pubkey, "relay": {"protocol": "ssh-reverse-tunnel", "service": "linas-remote-relay.service"}}),
    ))
}

pub async fn remote_access_status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let config = load_config(&state, trace).await?;
    let active = priv_exec(
        &state,
        "systemctl",
        &["is-active".into(), "linas-remote-relay.service".into()],
        None,
        trace,
    )
    .await
    .ok()
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|| "unknown".into());
    let pubkey = tokio::fs::read_to_string("/etc/linas/relay_ed25519.pub")
        .await
        .ok()
        .map(|s| s.trim().to_string());
    Ok(Json(
        json!({"service": active, "public_key": pubkey, "enabled": config["enabled"], "relay_host": config["relay_host"], "relay_port": config["relay_port"], "relay_remote_port": config["relay_remote_port"]}),
    ))
}
