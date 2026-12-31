//! 系统资源策略：ZFS ARC 上限联动、cgroup slice 状态与资源总览。
//!
//! 设计依据（TrueNAS/Proxmox 实践）：
//! - ZFS ARC 默认最多使用物理内存的 50%；当虚拟机/容器占用大块内存时，ARC 必须让出，
//!   否则 Linux 分配器会在 ARC 之上出现碎片化内存压力（TrueNAS 在 VM 启动时自动下调
//!   `zfs_arc_max`，VM 停止后恢复）。
//! - ARC 上限采用分层水位模型（见 `compute_arc_max`）：基础系统预留（≥1 GiB 或 1/8 内存）+
//!   VM/容器登记预留 + MemAvailable 压力约束，下限为 GiB 级（max(1 GiB, 物理内存/16)），
//!   绝不把元数据缓存压到 256 MiB。支持手动覆盖模式，管理员接管后不自动回写覆盖。
//! - 内存/CPU 限制：`linasd` 以 `linas` 用户运行、无 root 权限，不能直接写
//!   `/sys/module/zfs/parameters/zfs_arc_max`；统一通过 linasd-priv 的 `SetZfsArcMax`
//!   语义化方法下发，并把转换前后的字节数写入审计。

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        audit_action, get_setting, iso_now, new_id, put_setting, require_cap, row_opt_str, row_str,
    },
    request_id::RequestId,
};

const MIB: i64 = 1024 * 1024;
const GIB: i64 = 1024 * MIB;
const ARC_MODE_KEY: &str = "resource.arc.mode";
const METRIC_KEY: &str = "resource.metrics";
const LAST_TARGET_KEY: &str = "resource.arc.last_target";
const LAST_RESERVED_KEY: &str = "resource.arc.last_reserved";

fn mib(value: i64) -> i64 {
    value * MIB
}

/// 读取物理内存总量（字节）。`/proc/meminfo` 的 MemTotal 为 KiB。
pub fn total_memory_bytes() -> i64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .map(str::to_string)
        })
        .and_then(|line| {
            line.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<i64>().ok())
        })
        .map(|kib| kib * 1024)
        .unwrap_or(0)
}

/// 从 `/proc/meminfo` 读取 `MemAvailable`（内核估算的可分配内存，含可回收 ARC），读不到返回 None。
pub fn available_memory_bytes() -> Option<i64> {
    let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
    raw.lines()
        .find(|l| l.starts_with("MemAvailable:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|v| v.parse::<i64>().ok())
        .map(|kib| kib * 1024)
}

/// 计算目标 ARC 上限（分层水位模型，替代旧的“折半再减、256MiB 触底”公式）：
/// - `ceiling` = 物理内存 / 2（不超过 ZFS 默认 50% 上限）；
/// - `floor` = min(ceiling, max(1 GiB, 物理内存 / 16))：保证元数据缓存不被压垮；
/// - 系统基础预留 `system_reserve` = max(1 GiB, 物理内存 / 8)：覆盖内核、Samba/NFS、linasd、
///   worker、容器额外开销与非 ARC page cache（不再只算填了 memory_mb 的 VM）；
/// - 按总量计算：`total - system_reserve - reserved`，夹在 `[floor, ceiling]`；
/// - 按当前可用内存压力约束：若提供了 `mem_available_bytes`（>0），目标不超过 `MemAvailable * 75%`
///   （同样夹在 `[floor, ceiling]`），避免在内存紧张时继续扩 ARC 触发 swap 抖动；
/// - 最终目标为两者较小值。返回 0 表示无法确定物理内存。
pub fn compute_arc_max(
    total_mem_bytes: i64,
    reserved_bytes: i64,
    mem_available_bytes: Option<i64>,
) -> i64 {
    if total_mem_bytes <= 0 {
        return 0;
    }
    let ceiling = total_mem_bytes / 2;
    let floor = GIB.max(total_mem_bytes / 16).min(ceiling);
    let system_reserve = GIB.max(total_mem_bytes / 8);
    let by_total = (total_mem_bytes - system_reserve - reserved_bytes.max(0)).clamp(floor, ceiling);
    let target = match mem_available_bytes.filter(|a| *a > 0) {
        Some(avail) => by_total.min((avail * 3 / 4).clamp(floor, ceiling)),
        None => by_total,
    };
    target.clamp(floor, ceiling)
}

/// 未显式配置内存上限的容器按 512 MiB 下限计入预留，避免“0 预留”导致 ARC 过度扩张挤压容器。
pub fn app_reservation_bytes(enabled: bool, memory_mb: i64) -> i64 {
    if !enabled {
        return 0;
    }
    if memory_mb > 0 {
        memory_mb * MIB
    } else {
        512 * MIB
    }
}

/// VM 除登记内存外，额外计入 QEMU 进程开销（5%，最低 256 MiB）。
pub fn vm_reservation_bytes(memory_mb: i64) -> i64 {
    if memory_mb <= 0 {
        return 0;
    }
    let base = memory_mb * MIB;
    base + (base * 5 / 100).max(256 * MIB)
}

/// 写入/更新一条内存预留（VM 启动、容器启动时调用，值为 0 时删除）。
pub async fn set_reservation(
    state: &AppState,
    kind: &str,
    ref_id: &str,
    mem_bytes: i64,
) -> Result<(), String> {
    if !matches!(kind, "vm" | "app" | "manual") {
        return Err(format!("未知预留类型: {kind}"));
    }
    let now = iso_now();
    if mem_bytes <= 0 {
        sqlx::query("DELETE FROM zfs_arc_overrides WHERE kind = ? AND ref_id = ?")
            .bind(kind)
            .bind(ref_id)
            .execute(&state.pool)
            .await
            .map_err(|e| e.to_string())?;
    } else {
        sqlx::query("INSERT INTO zfs_arc_overrides (id, kind, ref_id, mem_bytes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(kind, ref_id) DO UPDATE SET mem_bytes = excluded.mem_bytes, updated_at = excluded.updated_at")
            .bind(new_id()).bind(kind).bind(ref_id).bind(mem_bytes).bind(&now).bind(&now)
            .execute(&state.pool).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn reserved_bytes(state: &AppState) -> Result<i64, String> {
    sqlx::query_scalar::<_, i64>("SELECT COALESCE(SUM(mem_bytes), 0) FROM zfs_arc_overrides")
        .fetch_one(&state.pool)
        .await
        .map_err(|e| format!("读取 ARC 内存预留失败: {e}"))
}

/// 重新计算并下发 zfs_arc_max。返回 (旧上限, 新上限, 是否下发成功)。
/// 当物理内存不可读（如容器）时跳过下发，避免误把 ARC 限死。
pub async fn apply_arc_max(state: &AppState) -> Result<(i64, i64, bool), String> {
    let total = total_memory_bytes();
    if total <= 0 {
        return Ok((0, 0, false));
    }
    // 管理员显式接管（manual 模式）时自动控制器不覆写 sysctl 参数。
    let mode: Value = get_setting(&state.pool, ARC_MODE_KEY)
        .await
        .unwrap_or(Value::String("auto".into()));
    if mode.as_str() == Some("manual") {
        let current = read_arc_max().unwrap_or(0);
        return Ok((current, current, false));
    }
    let reserved = reserved_bytes(state).await?;
    let target = compute_arc_max(total, reserved, available_memory_bytes());
    let current = read_arc_max().unwrap_or(0);
    if current == target {
        return Ok((current, target, true));
    }
    // 若系统未启用 ARC（/sys/module/zfs 不存在），记录状态但不视为错误。
    if !std::path::Path::new("/sys/module/zfs/parameters/zfs_arc_max").exists() {
        return Ok((current, target, false));
    }
    let last_target = get_setting(&state.pool, LAST_TARGET_KEY)
        .await
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let last_reserved = get_setting(&state.pool, LAST_RESERVED_KEY)
        .await
        .and_then(|v| v.as_i64())
        .unwrap_or(reserved);
    if last_target > 0 && current > 0 && current != last_target && reserved == last_reserved {
        // 外部 sysctl 手动调整了 zfs_arc_max 且业务预留未变：auto 模式同样不与管理员争抢。
        tracing::debug!(current, target, "外部手动修改了 zfs_arc_max，跳过本轮自动覆写");
        return Ok((current, current, false));
    }
    // linasd-priv 侧 SetZfsArcMax 的参数为 u64；compute_arc_max 返回 i64 且不低于计算下限（>=1 GiB）。
    let bytes = u64::try_from(target.max(0)).unwrap_or(0);
    crate::nas_common::priv_set_zfs_arc_max(state, bytes, "arc-controller")
        .await
        .map_err(|e| format!("下发 zfs_arc_max 失败: {}", e.detail))?;
    if let Err(e) = put_setting(&state.pool, LAST_TARGET_KEY, &json!(target), "arc-controller").await {
        tracing::warn!(error = %e, "记录 ARC last_target 失败");
    }
    if let Err(e) = put_setting(&state.pool, LAST_RESERVED_KEY, &json!(reserved), "arc-controller").await {
        tracing::warn!(error = %e, "记录 ARC last_reserved 失败");
    }
    let _ = crate::audit::record(&state.pool, &state.audit_lock, crate::audit::AuditEntry {
        actor_type: "system", actor_id: Some("arc-controller"), source_ip: None, user_agent: None,
        action: "storage.arc.max.adjust", resource_type: "zfs_arc", resource_id: None,
        outcome: "success", reason: None,
        metadata: json!({"from": current, "to": target, "reserved_bytes": reserved, "total_memory_bytes": total}),
    }).await;
    Ok((current, target, true))
}

/// `/sys/module/zfs/parameters/zfs_arc_max` 当前值；0 表示"自动"。
pub fn read_arc_max() -> Option<i64> {
    std::fs::read_to_string("/sys/module/zfs/parameters/zfs_arc_max")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
}

/// 当前环境是否启用了 ZFS ARC 参数（非 ZFS 系统上不应下发也不应告警）。
pub fn zfs_arc_available() -> bool {
    std::path::Path::new("/sys/module/zfs/parameters/zfs_arc_max").exists()
}

fn current_arc_usage() -> Option<(i64, i64)> {
    // arcstats: size 与 c 为字节；不可读时返回 None。
    let content = std::fs::read_to_string("/proc/spl/kstat/zfs/arcstats").ok()?;
    let mut size = None;
    let mut c = None;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() == 3 && cols[0] == "size" {
            size = cols[2].parse::<i64>().ok();
        }
        if cols.len() == 3 && cols[0] == "c" {
            c = cols[2].parse::<i64>().ok();
        }
    }
    size.map(|s| (s, c.unwrap_or(0)))
}

/// 周期运行：重新评估 ARC 上限，并把当前资源使用写入指标（供总览接口与告警使用）。
pub async fn arc_tick(state: &AppState) {
    match apply_arc_max(state).await {
        Ok((from, to, applied)) if from != to => {
            tracing::info!(from, to, applied, "zfs arc max evaluated")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(error = %error, "zfs arc max evaluation failed"),
    }
    let total = total_memory_bytes();
    let reserved = reserved_bytes(state).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "读取 ARC 预留失败，指标展示为 0");
        0
    });
    let available = available_memory_bytes();
    let arc_max = read_arc_max().unwrap_or(0);
    let (arc_size, arc_c) = current_arc_usage().unzip();
    let metrics = json!({
        "total_memory_bytes": total,
        "reserved_bytes": reserved,
        "available_memory_bytes": available,
        "arc_max": arc_max,
        "arc_target": compute_arc_max(total, reserved, available),
        "arc_size": arc_size,
        "arc_c": arc_c,
        "updated_at": iso_now(),
    });
    let _ = put_setting(&state.pool, METRIC_KEY, &metrics, "system").await;
}

#[derive(Debug, Deserialize)]
pub struct ReserveReq {
    pub kind: String,
    pub ref_id: String,
    pub mem_mb: i64,
}

/// POST /api/v1/system/resource/arc/reserve
/// 手动登记/清除一条内存预留（如计划启动的大内存服务），随后立即重算 ARC 上限。
pub async fn set_arc_reservation(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    crate::nas_common::NasJson(body): crate::nas_common::NasJson<ReserveReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    if body.ref_id.trim().is_empty() || body.ref_id.len() > 128 {
        return Err(ApiError::field(
            trace,
            "ref_id",
            "ref_id 不能为空且不超过 128 字符",
        ));
    }
    if body.mem_mb < 0 || body.mem_mb > 16 * 1024 * 1024 {
        return Err(ApiError::field(
            trace,
            "mem_mb",
            "mem_mb 必须在 0–16777216 之间",
        ));
    }
    set_reservation(&state, &body.kind, &body.ref_id, mib(body.mem_mb))
        .await
        .map_err(|error| ApiError::field(trace, "kind", error))?;
    let (from, to, applied) = apply_arc_max(&state).await.map_err(|error| {
        ApiError::new(
            trace,
            StatusCode::SERVICE_UNAVAILABLE,
            "LINAS-ARC-APPLY",
            "ARC 上限下发失败",
            error,
        )
    })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "system.resource.arc.reserve",
        "zfs_arc",
        Some(&body.ref_id),
        json!({"kind": body.kind, "mem_mb": body.mem_mb, "from": from, "to": to}),
    )
    .await;
    Ok(Json(
        json!({"kind": body.kind, "ref_id": body.ref_id, "mem_mb": body.mem_mb, "arc_max": to, "applied": applied}),
    ))
}

/// GET /api/v1/system/resource/arc
pub async fn get_arc_state(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "storage.manage")?;
    let metrics: Value = get_setting(&state.pool, METRIC_KEY)
        .await
        .unwrap_or(Value::Null);
    let rows = sqlx::query("SELECT kind, ref_id, mem_bytes, updated_at FROM zfs_arc_overrides ORDER BY updated_at DESC")
        .fetch_all(&state.pool).await.unwrap_or_default();
    let reservations: Vec<Value> = rows.iter().map(|r| json!({
        "kind": row_str(r, "kind"), "ref_id": row_str(r, "ref_id"),
        "mem_bytes": r.try_get::<i64, _>("mem_bytes").unwrap_or(0), "updated_at": row_opt_str(r, "updated_at"),
    })).collect();
    let total = total_memory_bytes();
    let reserved = reserved_bytes(&state).await.map_err(|error| {
        tracing::warn!(error = %error, "读取 ARC 预留失败");
        ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-ARC-STATE",
            "读取 ARC 预留失败",
            error,
        )
    })?;
    let available = available_memory_bytes();
    Ok(Json(json!({
        "total_memory_bytes": total,
        "reserved_bytes": reserved,
        "available_memory_bytes": available,
        "arc_max": read_arc_max().unwrap_or(0),
        "arc_target": compute_arc_max(total, reserved, available),
        "arc_size": current_arc_usage().map(|(s, _)| s),
        "reservations": reservations,
        "metrics": metrics,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SliceQuery {
    #[serde(default)]
    pub name: Option<String>,
}

/// GET /api/v1/system/resource/slices
/// 读取 cgroup v2 下各 LINAS slice 的当前内存/CPU 用量（只读，依赖 /sys/fs/cgroup）。
#[allow(unused_variables)]
pub async fn list_slices(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<SliceQuery>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "system.manage")?;
    let slices = [
        "linas.slice",
        "linas-core.slice",
        "linas-media.slice",
        "linas-backup.slice",
        "linas-jobs.slice",
        "linas-apps.slice",
    ];
    let mut items = Vec::new();
    for name in slices {
        if let Some(filter) = &q.name {
            if filter != name {
                continue;
            }
        }
        let base = format!("/sys/fs/cgroup/{name}");
        if !std::path::Path::new(&base).exists() {
            continue;
        }
        let read = |file: &str| {
            std::fs::read_to_string(format!("{base}/{file}"))
                .map(|v| v.trim().to_string())
                .ok()
        };
        items.push(json!({
            "name": name,
            "memory_current": read("memory.current"),
            "memory_max": read("memory.max"),
            "memory_high": read("memory.high"),
            "cpu_stat_usec": read("cpu.stat").and_then(|s| s.lines().find_map(|l| l.strip_prefix("usage_usec ").map(str::to_string))),
            "pids_current": read("pids.current"),
        }));
    }
    if items.is_empty() {
        return Ok(Json(
            json!({"items": [], "available": false, "reason": "cgroup v2 slice 不存在或 systemd 未创建 linas.slice"}),
        ));
    }
    Ok(Json(json!({"items": items, "available": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc_never_drops_to_256mib_under_heavy_vm_reservation() {
        // 16 GiB RAM，其中 12 GiB 被 VM 预留：目标 = 16 - max(1,16/8=2) 系统预留 - 12 = 2 GiB，
        // 仍高于 floor = max(1 GiB, 16/16) = 1 GiB，不会退化到旧的 256 MiB 触底值。
        let t = 16 * GIB;
        let v = compute_arc_max(t, 12 * GIB, None);
        assert_eq!(v, 2 * GIB, "expected 2 GiB after system reserve, got {v}");
    }

    #[test]
    fn arc_scales_with_system_reserve_and_memory_pressure() {
        // 32 GiB RAM, 8 GiB reserved -> total/2 ceiling = 16 GiB; base reserve 4 GiB -> 20 GiB -> clamp 16 GiB.
        let t = 32 * GIB;
        assert_eq!(compute_arc_max(t, 8 * GIB, None), 16 * GIB);
        // Low MemAvailable (2 GiB) clamps to floor instead of pushing into swap thrash.
        assert_eq!(compute_arc_max(t, 0, Some(2 * GIB)), 2 * GIB);
        // Floor for 32 GiB is max(1 GiB, 2 GiB) = 2 GiB, so very low available hits 2 GiB floor.
        assert_eq!(compute_arc_max(t, 0, Some(1 * GIB)), 2 * GIB);
        assert_eq!(compute_arc_max(0, 0, None), 0);
    }
}
