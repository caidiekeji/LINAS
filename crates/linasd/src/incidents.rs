use std::{collections::HashMap, net::IpAddr};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    auth::Role,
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
        "事件不存在",
        "安全事件不存在",
    )
}

fn incident_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({"id": row_str(r,"id"), "rule_id": row_str(r,"rule_id"), "severity": row_str(r,"severity"), "state": row_str(r,"state"), "resource_type": row_str(r,"resource_type"), "resource_id": row_str(r,"resource_id"), "summary": row_str(r,"summary"), "details": serde_json::from_str::<Value>(&row_str(r,"details")).unwrap_or(Value::Null), "occurrence_count": r.try_get::<i64,_>("occurrence_count").unwrap_or(0), "first_seen_at": row_str(r,"first_seen_at"), "last_seen_at": row_str(r,"last_seen_at"), "acknowledged_by": row_opt_str(r,"acknowledged_by"), "resolved_at": row_opt_str(r,"resolved_at"), "incident_note": row_opt_str(r,"incident_note"), "created_at": row_str(r,"created_at")})
}

pub async fn list_incidents(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, acknowledged_by, resolved_at, incident_note, created_at FROM alerts WHERE resource_type = 'security_event' ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, last_seen_at DESC LIMIT 300").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let mut items = Vec::new();
    for row in &rows {
        let v = incident_json(row);
        if let Some(s) = q.get("state") {
            if v["state"].as_str() != Some(s.as_str()) {
                continue;
            }
        }
        if let Some(s) = q.get("severity") {
            if v["severity"].as_str() != Some(s.as_str()) {
                continue;
            }
        }
        items.push(v);
    }
    let bans = sqlx::query("SELECT id, incident_id, ip, firewall_rule_id, expires_at, created_by, created_at FROM security_bans ORDER BY created_at DESC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let bans: Vec<Value> = bans.into_iter().map(|r| json!({"id": row_str(&r,"id"), "incident_id": row_str(&r,"incident_id"), "ip": row_str(&r,"ip"), "firewall_rule_id": row_str(&r,"firewall_rule_id"), "expires_at": row_str(&r,"expires_at"), "created_by": row_str(&r,"created_by"), "created_at": row_str(&r,"created_at")})).collect();
    Ok(Json(json!({"items": items, "bans": bans})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckReq {
    #[serde(default)]
    pub note: String,
}
pub async fn ack_incident(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<AckReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    if body.note.chars().count() > 256 {
        return Err(ApiError::field(trace, "note", "确认说明不能超过 256 字"));
    }
    let res = sqlx::query("UPDATE alerts SET state = 'acknowledged', acknowledged_by = ?, incident_note = ?, updated_at = ? WHERE id = ? AND resource_type = 'security_event' AND state = 'active'").bind(&ctx.user.id).bind(body.note.trim()).bind(iso_now()).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::conflict(trace, "事件不存在或已确认/已解决"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.incident.ack",
        "security_event",
        Some(&id),
        json!({"note": body.note.trim()}),
    )
    .await;
    Ok(Json(json!({"acknowledged": true, "id": id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveReq {
    pub note: String,
    #[serde(default)]
    pub false_positive: bool,
}
pub async fn resolve_incident(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<ResolveReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if ctx.effective_role.rank() < Role::Admin.rank() {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅 Owner/Admin 可解决安全事件",
        ));
    }
    let note = body.note.trim();
    if note.is_empty() || note.chars().count() > 512 {
        return Err(ApiError::field(trace, "note", "处理说明长度必须为 1–512"));
    }
    let row =
        sqlx::query("SELECT details FROM alerts WHERE id = ? AND resource_type = 'security_event'")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace))?;
    let mut details: Value =
        serde_json::from_str(&row_str(&row, "details")).unwrap_or_else(|_| json!({}));
    details["resolution_note"] = json!(note);
    details["false_positive"] = json!(body.false_positive);
    let now = iso_now();
    let res = sqlx::query("UPDATE alerts SET state = 'resolved', resolved_at = ?, details = ?, incident_note = ?, updated_at = ? WHERE id = ? AND state IN ('active','acknowledged')").bind(&now).bind(details.to_string()).bind(note).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::conflict(trace, "事件不存在或已解决"));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.incident.resolve",
        "security_event",
        Some(&id),
        json!({"false_positive": body.false_positive}),
    )
    .await;
    Ok(Json(
        json!({"resolved": true, "id": id, "false_positive": body.false_positive}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanReq {
    pub ip: String,
    pub duration_hours: i64,
}
pub async fn ban_ip(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<BanReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if ctx.effective_role.rank() < Role::Admin.rank() {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅 Owner/Admin 可封禁来源 IP",
        ));
    }
    if !matches!(body.duration_hours, 1 | 24 | 168) {
        return Err(ApiError::field(
            trace,
            "duration_hours",
            "封禁时长只允许 1、24、168 小时",
        ));
    }
    let ip: IpAddr = body
        .ip
        .trim()
        .parse()
        .map_err(|_| ApiError::field(trace, "ip", "必须输入单个合法 IPv4/IPv6 地址"))?;
    let incident: Option<String> = sqlx::query_scalar(
        "SELECT details FROM alerts WHERE id = ? AND resource_type = 'security_event'",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let details: Value = incident
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));
    let source_ip = details["source_ip"]
        .as_str()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-BAN-NO-SOURCE",
                "事件没有可用的来源 IP",
                "仅含来源 IP 的事件支持按来源封禁；缺少来源时请人工处理",
            )
        })?;
    if source_ip != ip {
        return Err(ApiError::field(
            trace,
            "ip",
            "封禁 IP 必须与事件来源 IP 一致",
        ));
    }
    let current = crate::nas_common::trusted_client_ip(&headers, &state.config)
        .parse::<IpAddr>()
        .ok();
    if current == Some(ip) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-BAN-SELF",
            "不能封禁当前管理会话来源",
            "请从其他管理入口执行封禁",
        ));
    }
    if ip.is_loopback() || ip.is_unspecified() {
        return Err(ApiError::field(
            trace,
            "ip",
            "不能封禁回环、未指定或本机地址",
        ));
    }
    let family = if ip.is_ipv4() { "inet" } else { "inet6" };
    let source = if ip.is_ipv4() {
        format!("{ip}/32")
    } else {
        format!("{ip}/128")
    };
    let expires = (Utc::now() + Duration::hours(body.duration_hours)).to_rfc3339();
    let rule_id = new_id();
    let now = iso_now();
    let name = format!("security-ban-{ip}-{}", expires.replace(':', "-"));
    sqlx::query("INSERT INTO firewall_rules (id, name, family, action, protocol, port_start, port_end, source, enabled, priority, created_at, updated_at) VALUES (?, ?, ?, 'drop', 'any', NULL, NULL, ?, 1, 1, ?, ?)")
        .bind(&rule_id).bind(&name).bind(family).bind(&source).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if let Err(e) = crate::network::apply_firewall(&state, trace).await {
        sqlx::query("DELETE FROM firewall_rules WHERE id = ?")
            .bind(&rule_id)
            .execute(&state.pool)
            .await
            .ok();
        return Err(e);
    }
    let ban_id = new_id();
    sqlx::query("INSERT INTO security_bans (id, incident_id, ip, firewall_rule_id, expires_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET incident_id = excluded.incident_id, firewall_rule_id = excluded.firewall_rule_id, expires_at = excluded.expires_at, updated_at = excluded.updated_at")
        .bind(&ban_id).bind(&id).bind(ip.to_string()).bind(&rule_id).bind(&expires).bind(&ctx.user.id).bind(&now).bind(&now).execute(&state.pool).await.map_err(|_| internal(trace))?;
    let mut details: Value =
        serde_json::from_str(&details.to_string()).unwrap_or_else(|_| json!({}));
    details["ban"] =
        json!({"ip": ip.to_string(), "rule_id": rule_id, "expires_at": expires, "incident_id": id});
    sqlx::query("UPDATE alerts SET details = ?, updated_at = ? WHERE id = ?")
        .bind(details.to_string())
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await
        .ok();
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.ban.create",
        "security_ban",
        Some(&ban_id),
        json!({"ip": ip.to_string(), "expires_at": expires, "incident_id": id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": ban_id, "ip": ip.to_string(), "rule_id": rule_id, "expires_at": expires}),
        ),
    ))
}

pub async fn unban_ip(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(ban_id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "network.manage")?;
    if ctx.effective_role.rank() < Role::Admin.rank() {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "仅 Owner/Admin 可解除封禁",
        ));
    }
    let row = sqlx::query("SELECT ip, firewall_rule_id FROM security_bans WHERE id = ?")
        .bind(&ban_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "封禁不存在",
                "封禁记录不存在",
            )
        })?;
    let rule_id = row_str(&row, "firewall_rule_id");
    let ip = row_str(&row, "ip");
    sqlx::query("DELETE FROM firewall_rules WHERE id = ?")
        .bind(&rule_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    if let Err(e) = crate::network::apply_firewall(&state, trace).await {
        sqlx::query("INSERT OR IGNORE INTO firewall_rules (id, name, family, action, protocol, source, enabled, priority, created_at, updated_at) VALUES (?, ?, ?, 'drop', 'any', ?, 1, 1, ?, ?)").bind(&rule_id).bind(format!("security-ban-{ip}-restore")).bind(if ip.contains(':') {"inet6"} else {"inet"}).bind(if ip.contains(':') {format!("{ip}/128")} else {format!("{ip}/32")}).bind(iso_now()).bind(iso_now()).execute(&state.pool).await.ok();
        return Err(e);
    }
    sqlx::query("DELETE FROM security_bans WHERE id = ?")
        .bind(&ban_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.ban.remove",
        "security_ban",
        Some(&ban_id),
        json!({"ip": ip}),
    )
    .await;
    Ok(Json(json!({"unbanned": true, "id": ban_id})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeUserReq {
    pub user_id: String,
}
pub async fn revoke_user_sessions(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(_id): AxPath<String>,
    NasJson(body): NasJson<RevokeUserReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "users.manage")?;
    let row = sqlx::query("SELECT username, role FROM users WHERE id = ?")
        .bind(&body.user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::field(trace, "user_id", "用户不存在"))?;
    let role = Role::parse(&row_str(&row, "role"));
    if ctx.effective_role.rank() <= role.rank() && role.rank() >= Role::Admin.rank() {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "不能撤销同级或更高权限用户会话",
        ));
    }
    let res = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(&body.user_id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "security.sessions.revoke",
        "user",
        Some(&body.user_id),
        json!({"revoked": res.rows_affected()}),
    )
    .await;
    Ok(Json(json!({"revoked": res.rows_affected()})))
}

pub async fn incident_tick(state: &AppState) {
    let now = iso_now();
    let Ok(rows) =
        sqlx::query("SELECT id, firewall_rule_id FROM security_bans WHERE expires_at <= ?")
            .bind(&now)
            .fetch_all(&state.pool)
            .await
    else {
        return;
    };
    for row in rows {
        let id = row_str(&row, "id");
        let rule_id = row_str(&row, "firewall_rule_id");
        if sqlx::query("DELETE FROM firewall_rules WHERE id = ?")
            .bind(&rule_id)
            .execute(&state.pool)
            .await
            .is_err()
        {
            continue;
        }
        if crate::network::apply_firewall(state, "security-ban-expiry")
            .await
            .is_ok()
        {
            let _ = sqlx::query("DELETE FROM security_bans WHERE id = ?")
                .bind(&id)
                .execute(&state.pool)
                .await;
        }
    }
}

pub async fn record_security_event(
    state: &AppState,
    event_type: &str,
    severity: &str,
    summary: &str,
    resource_key: &str,
    details: Value,
) {
    if !matches!(severity, "warning" | "critical") {
        return;
    }
    let now = iso_now();
    let rule_id = format!("security:{event_type}");
    let existing: Option<String> = sqlx::query_scalar("SELECT id FROM alerts WHERE rule_id = ? AND resource_type = 'security_event' AND resource_id = ? AND state IN ('active','acknowledged') AND last_seen_at >= strftime('%Y-%m-%dT%H:%M:%fZ','now','-15 minutes') ORDER BY created_at DESC LIMIT 1")
        .bind(&rule_id).bind(resource_key).fetch_optional(&state.pool).await.ok().flatten();
    if let Some(id) = existing {
        let _ = sqlx::query("UPDATE alerts SET occurrence_count = occurrence_count + 1, last_seen_at = ?, details = ?, updated_at = ? WHERE id = ?").bind(&now).bind(details.to_string()).bind(&now).bind(&id).execute(&state.pool).await;
        return;
    }
    let id = new_id();
    let mut details = details;
    if let Value::Object(ref mut map) = details {
        map.insert("event_type".into(), json!(event_type));
    }
    let _ = sqlx::query("INSERT INTO alerts (id, rule_id, severity, state, resource_type, resource_id, summary, details, occurrence_count, first_seen_at, last_seen_at, created_at, updated_at) VALUES (?, ?, ?, 'active', 'security_event', ?, ?, ?, 1, ?, ?, ?, ?)")
        .bind(&id).bind(&rule_id).bind(severity).bind(resource_key).bind(summary).bind(details.to_string()).bind(&now).bind(&now).bind(&now).bind(&now).execute(&state.pool).await;
    crate::ops_ext::notify_event_categorized(
        state,
        severity,
        "security",
        Some(&format!("security:{event_type}:{resource_key}")),
        Some("security_event"),
        Some(resource_key),
        summary,
        &details.to_string(),
    )
    .await;
}

pub async fn detect_auth_failure(state: &AppState, user_id: Option<&str>, source_ip: &str) {
    let since5 = (Utc::now() - Duration::minutes(5)).to_rfc3339();
    let since10 = (Utc::now() - Duration::minutes(10)).to_rfc3339();
    let ip_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM audit_events WHERE action = 'auth.login.failure' AND source_ip = ? AND ts >= ?").bind(source_ip).bind(&since10).fetch_one(&state.pool).await.unwrap_or(0);
    if ip_count >= 20 {
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM audit_events WHERE action = 'auth.login.failure' AND source_ip = ? AND ts >= ? ORDER BY ts DESC LIMIT 50").bind(source_ip).bind(&since10).fetch_all(&state.pool).await.unwrap_or_default();
        record_security_event(state, "AUTH_SPRAY", "critical", "同一来源 IP 在 10 分钟内发生大量登录失败", source_ip, json!({"source_ip": source_ip, "failure_count": ip_count, "window_seconds": 600, "audit_event_ids": ids, "suggested_action": "封禁来源 IP 并核查目标账户"})).await;
    }
    if let Some(uid) = user_id {
        let user_count: i64 = sqlx::query_scalar("SELECT COUNT(1) FROM audit_events WHERE action = 'auth.login.failure' AND actor_id = ? AND ts >= ?").bind(uid).bind(&since5).fetch_one(&state.pool).await.unwrap_or(0);
        if user_count >= 5 {
            let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM audit_events WHERE action = 'auth.login.failure' AND actor_id = ? AND ts >= ? ORDER BY ts DESC LIMIT 50").bind(uid).bind(&since5).fetch_all(&state.pool).await.unwrap_or_default();
            record_security_event(state, "AUTH_BRUTEFORCE", "warning", "同一账户在 5 分钟内连续登录失败", uid, json!({"source_ip": source_ip, "affected_user_id": uid, "failure_count": user_count, "window_seconds": 300, "audit_event_ids": ids, "suggested_action": "确认账户已自动锁定并核查来源"})).await;
        }
    }
}
