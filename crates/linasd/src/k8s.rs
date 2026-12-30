use std::collections::HashMap;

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
    nas_common::{NasJson, audit_action, bad_cmd_error, priv_exec, require_cap},
    request_id::RequestId,
};

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn valid_dns_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}
fn valid_image(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= 256
        && !image.starts_with('-')
        && image
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/' | '@'))
}

async fn kube(
    state: &AppState,
    args: &[String],
    trace: &str,
) -> Result<(bool, String, String), ApiError> {
    let mut full = vec!["kubectl".to_string()];
    full.extend(args.iter().cloned());
    match priv_exec(state, "k3s", &full, None, trace).await {
        Ok(o) => Ok((o.ok, o.stdout, o.stderr)),
        Err(e) => Err(e),
    }
}

async fn cluster_snapshot(state: &AppState, trace: &str) -> Value {
    let service = match priv_exec(
        state,
        "systemctl",
        &["is-active".into(), "k3s".into()],
        None,
        trace,
    )
    .await
    {
        Ok(o) => o.stdout.trim().to_string(),
        Err(e) => return json!({"available": false, "service": "unknown", "message": e.detail}),
    };
    if service != "active" {
        return json!({"available": false, "service": service, "message": "k3s 服务未运行；请先安装 k3s 软件包并启动服务", "nodes": [], "namespaces": [], "deployments": [], "pods": []});
    }
    let nodes_out = match kube(
        state,
        &["get".into(), "nodes".into(), "-o".into(), "json".into()],
        trace,
    )
    .await
    {
        Ok((true, out, _)) => out,
        Ok((false, _, err)) => {
            return json!({"available": false, "service": service, "message": format!("kubectl 执行失败：{}", err.lines().last().unwrap_or("未知错误"))});
        }
        Err(e) => return json!({"available": false, "service": service, "message": e.detail}),
    };
    let parse_items = |raw: &str| -> Vec<Value> {
        serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v["items"].as_array().cloned())
            .unwrap_or_default()
    };
    let nodes: Vec<Value> = parse_items(&nodes_out).into_iter().map(|n| {
        let conditions = n["status"]["conditions"].as_array().cloned().unwrap_or_default();
        let ready = conditions.iter().any(|c| c["type"].as_str() == Some("Ready") && c["status"].as_str() == Some("True"));
        json!({"name": n["metadata"]["name"], "ready": ready, "version": n["status"]["nodeInfo"]["kubeletVersion"], "os": n["status"]["nodeInfo"]["osImage"], "cpu": n["status"]["capacity"]["cpu"], "memory": n["status"]["capacity"]["memory"]})
    }).collect();
    let namespaces_raw = kube(
        state,
        &[
            "get".into(),
            "namespaces".into(),
            "-o".into(),
            "json".into(),
        ],
        trace,
    )
    .await
    .ok()
    .filter(|o| o.0)
    .map(|o| o.1)
    .unwrap_or_default();
    let namespaces: Vec<String> = parse_items(&namespaces_raw)
        .into_iter()
        .filter_map(|n| n["metadata"]["name"].as_str().map(str::to_string))
        .collect();
    let deploy_raw = kube(
        state,
        &[
            "get".into(),
            "deployments".into(),
            "--all-namespaces".into(),
            "-o".into(),
            "json".into(),
        ],
        trace,
    )
    .await
    .ok()
    .filter(|o| o.0)
    .map(|o| o.1)
    .unwrap_or_default();
    let deployments: Vec<Value> = parse_items(&deploy_raw).into_iter().map(|d| json!({
        "namespace": d["metadata"]["namespace"], "name": d["metadata"]["name"], "replicas": d["spec"]["replicas"].as_i64().unwrap_or(0),
        "ready": d["status"]["readyReplicas"].as_i64().unwrap_or(0), "available": d["status"]["availableReplicas"].as_i64().unwrap_or(0),
        "images": d["spec"]["template"]["spec"]["containers"].as_array().map(|arr| arr.iter().filter_map(|c| c["image"].as_str().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default()
    })).collect();
    let pod_raw = kube(
        state,
        &[
            "get".into(),
            "pods".into(),
            "--all-namespaces".into(),
            "-o".into(),
            "json".into(),
        ],
        trace,
    )
    .await
    .ok()
    .filter(|o| o.0)
    .map(|o| o.1)
    .unwrap_or_default();
    let pods: Vec<Value> = parse_items(&pod_raw).into_iter().take(200).map(|p| json!({
        "namespace": p["metadata"]["namespace"], "name": p["metadata"]["name"], "phase": p["status"]["phase"], "node": p["spec"]["nodeName"],
        "restarts": p["status"]["containerStatuses"].as_array().map(|arr| arr.iter().filter_map(|c| c["restartCount"].as_i64()).sum::<i64>()).unwrap_or(0)
    })).collect();
    json!({"available": true, "service": service, "nodes": nodes, "namespaces": namespaces, "deployments": deployments, "pods": pods})
}

pub async fn status(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    Ok(Json(cluster_snapshot(&state, trace).await))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sServiceReq {
    pub action: String,
}

pub async fn service_action(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<K8sServiceReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let args: Vec<String> = match body.action.as_str() {
        "start" => vec!["enable".into(), "--now".into(), "k3s".into()],
        "stop" => vec!["disable".into(), "--now".into(), "k3s".into()],
        "restart" => vec!["restart".into(), "k3s".into()],
        _ => {
            return Err(ApiError::field(
                trace,
                "action",
                "action 允许 start、stop、restart",
            ));
        }
    };
    let out = priv_exec(&state, "systemctl", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(
            trace,
            &format!("k3s 服务 {}", body.action),
            &out,
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "k8s.service",
        "k8s_cluster",
        None,
        json!({"action": body.action}),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    Ok(Json(cluster_snapshot(&state, trace).await))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentReq {
    pub namespace: String,
    pub name: String,
    pub image: String,
    #[serde(default = "default_replicas")]
    pub replicas: i64,
}
fn default_replicas() -> i64 {
    1
}

pub async fn create_deployment(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<DeploymentReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    if !valid_dns_label(&body.name) {
        return Err(ApiError::field(
            trace,
            "name",
            "Deployment 名称必须是小写 DNS 标签",
        ));
    }
    if !valid_dns_label(&body.namespace) {
        return Err(ApiError::field(
            trace,
            "namespace",
            "Namespace 名称必须是小写 DNS 标签",
        ));
    }
    if !valid_image(&body.image) {
        return Err(ApiError::field(trace, "image", "镜像引用格式不正确"));
    }
    if !(1..=50).contains(&body.replicas) {
        return Err(ApiError::field(trace, "replicas", "副本数允许 1–50"));
    }
    let ns_exists = kube(
        &state,
        &["get".into(), "namespace".into(), body.namespace.clone()],
        trace,
    )
    .await?;
    if !ns_exists.0 {
        let create_ns = kube(
            &state,
            &["create".into(), "namespace".into(), body.namespace.clone()],
            trace,
        )
        .await?;
        if !create_ns.0 {
            return Err(ApiError::new(
                trace,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LINAS-K8S-NS",
                "创建 Namespace 失败",
                create_ns.2.trim().chars().take(300).collect::<String>(),
            ));
        }
    }
    let out = kube(
        &state,
        &[
            "-n".into(),
            body.namespace.clone(),
            "create".into(),
            "deployment".into(),
            body.name.clone(),
            "--image".into(),
            body.image.clone(),
            "--replicas".into(),
            body.replicas.to_string(),
        ],
        trace,
    )
    .await?;
    if !out.0 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-K8S-DEPLOY",
            "创建 Deployment 失败",
            out.2.trim().chars().take(300).collect::<String>(),
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "k8s.deployment.create",
        "k8s_deployment",
        Some(&format!("{}/{}", body.namespace, body.name)),
        json!({"image": body.image, "replicas": body.replicas}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"namespace": body.namespace, "name": body.name, "image": body.image, "replicas": body.replicas, "created": true}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaleReq {
    pub replicas: i64,
}

pub async fn scale_deployment(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((namespace, name)): AxPath<(String, String)>,
    NasJson(body): NasJson<ScaleReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.operate")?;
    if !valid_dns_label(&namespace) || !valid_dns_label(&name) {
        return Err(ApiError::field(trace, "name", "namespace 或 name 非法"));
    }
    if !(0..=50).contains(&body.replicas) {
        return Err(ApiError::field(trace, "replicas", "副本数允许 0–50"));
    }
    let out = kube(
        &state,
        &[
            "-n".into(),
            namespace.clone(),
            "scale".into(),
            "deployment".into(),
            name.clone(),
            "--replicas".into(),
            body.replicas.to_string(),
        ],
        trace,
    )
    .await?;
    if !out.0 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-K8S-SCALE",
            "扩缩容失败",
            out.2.trim().chars().take(300).collect::<String>(),
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "k8s.deployment.scale",
        "k8s_deployment",
        Some(&format!("{namespace}/{name}")),
        json!({"replicas": body.replicas}),
    )
    .await;
    Ok(Json(
        json!({"namespace": namespace, "name": name, "replicas": body.replicas}),
    ))
}

pub async fn delete_deployment(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath((namespace, name)): AxPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    if !valid_dns_label(&namespace) || !valid_dns_label(&name) {
        return Err(ApiError::field(trace, "name", "namespace 或 name 非法"));
    }
    let out = kube(
        &state,
        &[
            "-n".into(),
            namespace.clone(),
            "delete".into(),
            "deployment".into(),
            name.clone(),
            "--ignore-not-found".into(),
        ],
        trace,
    )
    .await?;
    if !out.0 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-K8S-DELETE",
            "删除 Deployment 失败",
            out.2.trim().chars().take(300).collect::<String>(),
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "k8s.deployment.delete",
        "k8s_deployment",
        Some(&format!("{namespace}/{name}")),
        json!({}),
    )
    .await;
    Ok(Json(
        json!({"deleted": true, "namespace": namespace, "name": name}),
    ))
}

pub async fn logs(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let namespace = q
        .get("namespace")
        .cloned()
        .unwrap_or_else(|| "default".into());
    let pod = q.get("pod").cloned().unwrap_or_default();
    if !valid_dns_label(&namespace) || !valid_dns_label(&pod) {
        return Err(ApiError::field(trace, "pod", "namespace 或 pod 名称非法"));
    }
    let out = kube(
        &state,
        &[
            "-n".into(),
            namespace,
            "logs".into(),
            pod,
            "--tail".into(),
            "200".into(),
        ],
        trace,
    )
    .await?;
    if !out.0 {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-K8S-LOGS",
            "读取 Pod 日志失败",
            out.2.trim().chars().take(300).collect::<String>(),
        ));
    }
    Ok(Json(
        json!({"logs": out.1.chars().take(100_000).collect::<String>()}),
    ))
}

pub async fn cleanup_stale(_state: &AppState) {
    // Reserved for future cleanup; no persistent state is stored by this module.
}
