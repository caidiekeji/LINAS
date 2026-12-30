//! 后台任务队列的 HTTP 端点：列表、详情、取消。
//!
//! 访问控制：
//! - `system.manage` / `backup.manage` 持有者（管理员、运维）可查看并取消全部任务。
//! - 普通用户仅能查看和取消**自己提交**的任务（`owner_user_id == ctx.user.id`），
//!   不能凭 `monitor.read` 读取他人或系统定时任务的文件路径与参数（修复 P1-3 越权）。

use axum::{
    Extension, Json,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{audit_action, require_cap},
    request_id::RequestId,
};

#[derive(Debug, Deserialize)]
pub struct TaskQuery {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

fn is_task_privileged(ctx: &crate::auth::AuthContext) -> bool {
    ctx.capabilities.contains(&"system.manage") || ctx.capabilities.contains(&"backup.manage")
}

/// GET /api/v1/tasks?kind=&limit=
pub async fn list_tasks(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    // 普通登录用户可读自己的文件类任务；管理员/备份运维可读全部任务。
    require_cap(&ctx, trace, "files.use")?;
    let privileged = is_task_privileged(&ctx);
    let rows = crate::task_queue::list_recent(
        &state,
        q.kind.as_deref(),
        q.limit.unwrap_or(50),
        Some((&ctx.user.id, privileged)),
    )
    .await;
    let items: Vec<Value> = rows.iter().map(|t| t.to_json()).collect();
    Ok(Json(json!({ "items": items })))
}

/// GET /api/v1/tasks/{id}
pub async fn get_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    match crate::task_queue::get(&state, &id).await {
        Some(task)
            if crate::task_queue::can_view_task(
                is_task_privileged(&ctx),
                task.owner_user_id.as_deref(),
                &ctx.user.id,
            ) =>
        {
            Ok(Json(task.to_json()))
        }
        _ => Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-TASK-NOT-FOUND",
            "任务不存在",
            "",
        )),
    }
}

/// POST /api/v1/tasks/{id}/cancel
/// 普通用户可取消自己提交的任务；全局运维可取消任意任务。
pub async fn cancel_task(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let Some(task) = crate::task_queue::get(&state, &id).await else {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-TASK-NOT-FOUND",
            "任务不存在",
            "",
        ));
    };
    if !crate::task_queue::can_view_task(
        is_task_privileged(&ctx),
        task.owner_user_id.as_deref(),
        &ctx.user.id,
    ) {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-TASK-NOT-FOUND",
            "任务不存在",
            "",
        ));
    }
    if task.state != "queued" && task.state != "running" {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-TASK-STATE",
            "任务已结束，无法取消",
            format!("当前状态：{}", task.state),
        ));
    }
    crate::task_queue::cancel(&state, &id)
        .await
        .map_err(|error| {
            ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-TASK-CANCEL",
                "取消失败",
                error,
            )
        })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "tasks.cancel",
        "durable_task",
        Some(&id),
        json!({"kind": task.kind, "state": task.state}),
    )
    .await;
    Ok(Json(json!({ "id": id, "state": "cancelled" })))
}
