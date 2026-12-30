use axum::{
    Extension, Json,
    extract::State,
    response::sse::{Event, Sse},
};
use futures_util::{Stream, stream};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::time::Duration;

use crate::{AppState, auth::AuthContext, error::ApiResult, request_id::RequestId};

fn event_payload(item: &Value) -> String {
    item.to_string()
}

/// 实时事件流（SSE）。普通用户只接收与本人相关的审计事件，Operator 及以上接收全部。
pub async fn stream(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    crate::auth::ensure_enrolled(&ctx, &req.0)?;
    let rx = state.event_tx.subscribe();
    let privileged = ctx.effective_role.rank() >= crate::auth::Role::Operator.rank();
    let uid = ctx.user.id.clone();
    let hello = json!({"type":"hello","actor_id":uid,"server_time":crate::nas_common::iso_now(),"privileged":privileged});
    let first = stream::once(async move {
        Ok::<Event, Infallible>(Event::default().event("linas").data(event_payload(&hello)))
    });
    let uid_inner = uid.clone();
    let rest = stream::unfold(rx, move |mut rx| {
        let uid = uid_inner.clone();
        async move {
            let item = match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
                Ok(Ok(v)) => {
                    let actor_ok = privileged
                        || v.get("actor_id").and_then(Value::as_str) == Some(uid.as_str());
                    if actor_ok {
                        Some(Ok(Event::default().event("linas").data(event_payload(&v))))
                    } else {
                        Some(Ok(Event::default().comment("")))
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    Some(Ok(Event::default().comment("lagged")))
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => return None,
                Err(_) => Some(Ok(Event::default().comment("ping"))),
            };
            item.map(|ev| (ev, rx))
        }
    });
    Ok(Sse::new(stream::select(first, rest)).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("keepalive"),
    ))
}

/// 最近事件快照（重连补偿，不含敏感 metadata）。
pub async fn recent(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: AuthContext,
) -> ApiResult<Json<Value>> {
    crate::auth::ensure_enrolled(&ctx, &req.0)?;
    let privileged = ctx.effective_role.rank() >= crate::auth::Role::Operator.rank();
    let rows = sqlx::query("SELECT ts, action, resource_type, resource_id, outcome, actor_id FROM audit_events ORDER BY rowid DESC LIMIT 60")
        .fetch_all(&state.pool).await.map_err(|_| crate::error::ApiError::internal(&req.0))?;
    let mut items = Vec::new();
    for r in rows {
        use sqlx::Row;
        let actor_id: Option<String> = r.try_get("actor_id").ok().flatten();
        if !privileged && actor_id.as_deref() != Some(ctx.user.id.as_str()) {
            continue;
        }
        items.push(json!({
            "type":"audit", "ts": r.try_get::<String, _>("ts").unwrap_or_default(), "actor_id": actor_id,
            "action": r.try_get::<String, _>("action").unwrap_or_default(), "resource_type": r.try_get::<String, _>("resource_type").unwrap_or_default(),
            "resource_id": r.try_get::<Option<String>, _>("resource_id").ok().flatten(), "outcome": r.try_get::<String, _>("outcome").unwrap_or_default()
        }));
    }
    Ok(Json(json!({"items": items})))
}
