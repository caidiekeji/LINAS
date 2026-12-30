use axum::{Extension, Json, extract::State};
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    error::ApiResult,
    nas_common::{iso_now, new_id, priv_exec, require_cap, row_opt_str, row_str},
    request_id::RequestId,
};

fn internal(trace: &str) -> crate::error::ApiError {
    crate::error::ApiError::internal(trace)
}

fn mount_device(mount: &str) -> Option<String> {
    let raw = std::fs::read_to_string("/proc/mounts").ok()?;
    raw.lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let (dev, mp, fstype) = (it.next()?, it.next()?, it.next()?);
            (mp == mount && matches!(fstype, "ext4" | "ext3" | "ext2")).then(|| dev.to_string())
        })
        .next()
}

fn parse_dumpe2fs_state(output: &str) -> &'static str {
    for line in output.lines() {
        if let Some(v) = line.strip_prefix("Filesystem state:") {
            let v = v.trim().to_ascii_lowercase();
            if v == "clean" {
                return "clean";
            }
            if v.contains("error") {
                return "error";
            }
            return "dirty";
        }
    }
    "unknown"
}

pub async fn check_one(state: &AppState, trace: &str, target: &str, mount: &str) -> Value {
    let now = iso_now();
    let device = mount_device(mount).unwrap_or_default();
    let (state_str, needs_fsck, message) = if device.is_empty() {
        (
            "unknown",
            false,
            format!("未找到 {mount} 的 ext2/3/4 挂载设备；ZFS/其他文件系统由池级 scrub 负责"),
        )
    } else {
        match priv_exec(
            state,
            "dumpe2fs",
            &["-h".into(), device.clone()],
            None,
            trace,
        )
        .await
        {
            Ok(out) => {
                let s = parse_dumpe2fs_state(&out.stdout);
                let msg = if s == "clean" {
                    format!("{device} 文件系统状态 clean")
                } else {
                    format!("{device} 文件系统状态 {s}，需要离线 fsck")
                };
                (s, s != "clean", msg)
            }
            Err(e) => (
                "unknown",
                false,
                format!("读取 {device} 超级块失败: {}", e.detail),
            ),
        }
    };
    let id = new_id();
    let _ = sqlx::query("INSERT INTO filesystem_health (id, target, device, state, needs_fsck, message, checked_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(format!("{target}-{}", uuid::Uuid::now_v7())).bind(target).bind(&device).bind(state_str).bind(if needs_fsck {1} else {0}).bind(&message).bind(&now).bind(&now).bind(&now)
        .execute(&state.pool).await;
    let _ = id;
    json!({"target": target, "mount": mount, "device": device, "state": state_str, "needs_fsck": needs_fsck, "message": message, "checked_at": now})
}

pub async fn check_all(state: &AppState, trace: &str) -> ApiResult<Vec<Value>> {
    let mut out = Vec::new();
    let r = check_one(state, trace, "system-data", "/system-data").await;
    if r["needs_fsck"].as_bool().unwrap_or(false) {
        crate::incidents::record_security_event(
            state,
            "storage.filesystem_dirty",
            "critical",
            "检测到系统数据文件系统非 clean，需要离线 fsck",
            "system-data",
            json!({"target": "system-data", "message": r["message"]}),
        )
        .await;
    }
    out.push(r);
    Ok(out)
}

pub async fn tick(state: &AppState) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 每 10 分钟才重新探测一次，避免频繁打开块设备；首次启动立即执行。
    let last: Option<String> = sqlx::query_scalar("SELECT checked_at FROM filesystem_health WHERE target = 'system-data' ORDER BY rowid DESC LIMIT 1").fetch_optional(&state.pool).await.ok().flatten();
    let due = match last
        .as_deref()
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
    {
        Some(dt) => {
            (chrono::Utc::now() - dt.with_timezone(&chrono::Utc))
                .num_seconds()
                .abs()
                >= 600
        }
        None => true,
    };
    let _ = now;
    if due {
        let _ = check_all(state, "fshealth-tick").await;
    }
}

pub async fn list_health(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let mut targets = Vec::new();
    for target in ["system-data"] {
        let row = sqlx::query("SELECT id, target, device, state, needs_fsck, message, checked_at FROM filesystem_health WHERE target = ? ORDER BY rowid DESC LIMIT 1").bind(target).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?;
        if let Some(r) = row {
            targets.push(json!({"id": row_str(&r,"id"), "target": row_str(&r,"target"), "device": row_str(&r,"device"), "state": row_str(&r,"state"), "needs_fsck": r.try_get::<i64,_>("needs_fsck").unwrap_or(0) != 0, "message": row_str(&r,"message"), "checked_at": row_str(&r,"checked_at")}));
        }
    }
    // 当前挂载信息直接实时补充，避免只展示旧记录。
    let device = mount_device("/system-data").unwrap_or_default();
    let info = mount_device("/system-data").map(|_| json!({"mount": "/system-data", "device": device, "remount_policy": "errors=remount-ro"})).unwrap_or(Value::Null);
    let history = sqlx::query("SELECT id, target, device, state, needs_fsck, message, checked_at FROM filesystem_health ORDER BY rowid DESC LIMIT 30").fetch_all(&state.pool).await.unwrap_or_default();
    let items: Vec<Value> = history.into_iter().map(|r| json!({"id": row_str(&r,"id"), "target": row_str(&r,"target"), "device": row_str(&r,"device"), "state": row_str(&r,"state"), "needs_fsck": r.try_get::<i64,_>("needs_fsck").unwrap_or(0) != 0, "message": row_str(&r,"message"), "checked_at": row_str(&r,"checked_at")})).collect();
    Ok(Json(
        json!({"latest": targets, "current_mount": info, "items": items}),
    ))
}

pub async fn run_check(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "security.manage")?;
    let items = check_all(&state, trace).await?;
    Ok(Json(
        json!({"items": items, "boot_note": "systemd-fsck 在 fstab pass=2 时自动检查；检测到 dirty 时应在维护窗口卸载后执行 fsck /system-data"}),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_dumpe2fs_state;

    #[test]
    fn dumpe2fs_state_three_values() {
        assert_eq!(parse_dumpe2fs_state("Filesystem state: clean\n"), "clean");
        assert_eq!(
            parse_dumpe2fs_state("Filesystem state: not clean\n"),
            "dirty"
        );
        assert_eq!(
            parse_dumpe2fs_state("Filesystem state: clean with errors\n"),
            "error"
        );
        assert_eq!(parse_dumpe2fs_state(""), "unknown");
    }
}
