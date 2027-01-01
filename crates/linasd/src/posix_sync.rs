//! LINAS DB 用户/组到 Linux POSIX 账户与组的收敛层。
//! 所有特权操作均通过 `linasd-priv` 的专用 D-Bus 接口（SyncPosixGroups/EnsurePosixUser 等）执行，
//! 不经过通用命令白名单，也不在执行期间持有审计锁。

use std::collections::BTreeMap;

use serde_json::json;
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
};

pub const LINAS_USERS_GROUP: &str = "linas-users";
pub const LINAS_USERS_GID: i64 = 60999;
pub const PRIVATE_GID_MIN: i64 = 61000;
pub const PRIVATE_GID_MAX: i64 = 64999;
pub const MIN_USER_UID: i64 = 10000;
pub const MAX_USER_UID: i64 = 60000;

fn valid_posix_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !name.is_ascii() || name.len() > 32 || !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub(crate) fn valid_posix_username(name: &str) -> bool {
    valid_posix_name(name) && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
}

pub async fn allocate_uid(state: &AppState, trace: &str) -> ApiResult<i64> {
    let max_uid: Option<i64> = sqlx::query_scalar("SELECT MAX(uid) FROM users")
        .fetch_one(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "allocate uid failed");
            ApiError::internal(trace)
        })?;
    let uid = max_uid.unwrap_or(10000).max(10000) + 1;
    if uid > MAX_USER_UID {
        return Err(ApiError::conflict(trace, "本地 UID 已用尽"));
    }
    Ok(uid)
}

pub async fn allocate_private_gid(state: &AppState, trace: &str) -> ApiResult<i64> {
    let max_gid: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(gid), 60999) + 1 FROM users WHERE gid >= 61000")
            .fetch_one(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "allocate private gid failed");
                ApiError::internal(trace)
            })?;
    if max_gid > PRIVATE_GID_MAX {
        return Err(ApiError::conflict(trace, "私有 GID 已用尽"));
    }
    Ok(max_gid)
}

/// 保证用户的 GID 落在 POSIX 可收敛区间（20000..=64999）；历史目录同步写入的 100/65534 在调用点自动迁到私有 GID。
pub(crate) async fn ensure_valid_gid(
    state: &AppState,
    user_id: &str,
    trace: &str,
) -> ApiResult<i64> {
    let current: Option<i64> = sqlx::query_scalar("SELECT gid FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "read user gid failed");
            ApiError::internal(trace)
        })?;
    let Some(gid) = current else {
        return Err(ApiError::conflict(trace, "用户不存在"));
    };
    if (20000..=PRIVATE_GID_MAX).contains(&gid) {
        return Ok(gid);
    }
    let new_gid = allocate_private_gid(state, trace).await?;
    let res = sqlx::query(
        "UPDATE users SET gid = ?, updated_at = ? WHERE id = ? AND (gid < 20000 OR gid > 64999)",
    )
    .bind(new_gid)
    .bind(crate::nas_common::iso_now())
    .bind(user_id)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "repair legacy user gid failed");
        ApiError::internal(trace)
    })?;
    if res.rows_affected() == 0 {
        // 并发请求已修复该用户 GID，以数据库当前值为准，避免分配器结果被覆盖。
        let latest: Option<i64> = sqlx::query_scalar("SELECT gid FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| ApiError::internal(trace))?;
        if let Some(g) = latest {
            if (20000..=PRIVATE_GID_MAX).contains(&g) {
                return Ok(g);
            }
        }
    }
    Ok(new_gid)
}

async fn call_priv_string(
    state: &AppState,
    method: &'static str,
    req_json: String,
) -> Result<(), String> {
    crate::nas_common::priv_call_reply_at::<String, _>(
        &state.config.priv_bus_address,
        method,
        &(req_json,),
        45,
    )
    .await
    .map(|_| ())
    .map_err(|e| format!("{method} D-Bus 调用失败: {e:?}"))
}

/// 全量收敛组定义与组成员差量：linas-users、DB 组、以及每个非 Owner 用户的私有组 ug-{uid}。
pub async fn sync_posix_groups(state: &AppState) -> Result<(), String> {
    sync_posix_groups_inner(state, None).await
}

pub async fn sync_posix_groups_renaming(
    state: &AppState,
    old_name: &str,
    new_name: &str,
) -> Result<(), String> {
    if old_name == new_name {
        return sync_posix_groups(state).await;
    }
    sync_posix_groups_inner(state, Some((old_name.to_string(), new_name.to_string()))).await
}

async fn sync_posix_groups_inner(
    state: &AppState,
    rename: Option<(String, String)>,
) -> Result<(), String> {
    let all_groups = sqlx::query("SELECT id, name, gid FROM groups ORDER BY gid ASC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| format!("读取用户组失败: {e}"))?;
    let active_members = sqlx::query(
        "SELECT gm.group_id AS group_id, u.username AS username \
         FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE u.status = 'active'",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| format!("读取组成员失败: {e}"))?;
    let all_active_users: Vec<String> = sqlx::query_scalar(
        "SELECT username FROM users WHERE status = 'active' ORDER BY username ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| format!("读取活动用户失败: {e}"))?;

    let mut members_by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &active_members {
        let gid_key: String = row.try_get::<String, _>("group_id").unwrap_or_default();
        let uname: String = row.try_get::<String, _>("username").unwrap_or_default();
        if valid_posix_username(&uname) {
            members_by_group.entry(gid_key).or_default().push(uname);
        }
    }

    let mut out_groups: Vec<serde_json::Value> = Vec::new();
    out_groups.push(json!({
        "name": LINAS_USERS_GROUP,
        "gid": LINAS_USERS_GID,
        "members": all_active_users,
    }));
    for row in &all_groups {
        let name: String = row.try_get("name").unwrap_or_default();
        let gid: i64 = row.try_get("gid").unwrap_or(0);
        if !valid_posix_name(&name) || name == LINAS_USERS_GROUP || !(20000..=60998).contains(&gid)
        {
            continue;
        }
        let group_id: String = row.try_get("id").unwrap_or_default();
        let members = members_by_group.get(&group_id).cloned().unwrap_or_default();
        let rename_from = match &rename {
            Some((old_name, new_name)) if new_name == &name => Some(old_name.clone()),
            _ => None,
        };
        out_groups.push(
            json!({"name": name, "gid": gid, "members": members, "rename_from": rename_from}),
        );
    }

    let private_rows = sqlx::query(
        "SELECT uid, gid FROM users WHERE gid >= 61000 AND gid <= 64999 ORDER BY uid ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| format!("读取私有组映射失败: {e}"))?;
    for row in &private_rows {
        let uid: i64 = row.try_get("uid").unwrap_or(0);
        let gid: i64 = row.try_get("gid").unwrap_or(0);
        out_groups.push(json!({"name": format!("ug-{uid}"), "gid": gid, "members": []}));
    }

    let payload = serde_json::to_string(&json!({"groups": out_groups}))
        .map_err(|e| format!("序列化组同步请求失败: {e}"))?;
    call_priv_string(state, "SyncPosixGroups", payload).await
}

/// 收敛单个用户的 OS 账户主组、辅助组与密码锁定状态；DB 已提交后在审计锁外调用。
pub async fn sync_user_os_identity(state: &AppState, user_id: &str) -> Result<(), String> {
    let row =
        sqlx::query("SELECT username, display_name, status, uid, gid FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| format!("读取用户身份失败: {e}"))?
            .ok_or_else(|| "用户不存在".to_string())?;
    let username: String = row.try_get("username").map_err(|e| e.to_string())?;
    let display_name: String = row.try_get("display_name").unwrap_or_default();
    let status: String = row.try_get("status").unwrap_or_default();
    let uid: i64 = row.try_get("uid").unwrap_or(0);
    let gid: i64 = row.try_get("gid").unwrap_or(0);
    if !valid_posix_username(&username)
        || !(MIN_USER_UID..=MAX_USER_UID).contains(&uid)
        || !(20000..=PRIVATE_GID_MAX).contains(&gid)
    {
        return Err(format!(
            "用户 {username} 的 UID/GID/名称不满足 POSIX 收敛约束"
        ));
    }

    let db_primary: Option<(String,)> = sqlx::query_as("SELECT name FROM groups WHERE gid = ?")
        .bind(gid)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| format!("查询主组名称失败: {e}"))?;
    let primary_group = match db_primary {
        Some((name,)) if valid_posix_name(&name) => name,
        _ => format!("ug-{uid}"),
    };

    let is_active = status == "active";
    let mut extras: BTreeMap<String, i64> = BTreeMap::new();
    if is_active {
        extras.insert(LINAS_USERS_GROUP.to_string(), LINAS_USERS_GID);
        let group_rows = sqlx::query(
            "SELECT g.name AS name, g.gid AS gid FROM group_members gm \
             JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?",
        )
        .bind(user_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| format!("查询辅助组失败: {e}"))?;
        for g in &group_rows {
            let name: String = g.try_get("name").unwrap_or_default();
            let ggid: i64 = g.try_get("gid").unwrap_or(0);
            if valid_posix_name(&name) && (20000..=60998).contains(&ggid) {
                extras.insert(name, ggid);
            }
        }
    }
    extras.remove(&primary_group);
    let extra_groups: Vec<serde_json::Value> = extras
        .into_iter()
        .map(|(name, ggid)| json!({"name": name, "gid": ggid}))
        .collect();

    let spec = json!({
        "username": username,
        "uid": uid,
        "primary_gid": gid,
        "primary_group": primary_group,
        "extra_groups": extra_groups,
        "comment": display_name,
        "lock_password": !is_active,
    });
    let payload = serde_json::to_string(&spec).map_err(|e| format!("序列化用户请求失败: {e}"))?;
    call_priv_string(state, "EnsurePosixUser", payload).await
}

pub async fn delete_posix_user_identity(
    state: &AppState,
    username: &str,
    uid: i64,
    gid: i64,
) -> Result<(), String> {
    if valid_posix_name(username) && (MIN_USER_UID..=MAX_USER_UID).contains(&uid) {
        let payload = serde_json::to_string(&json!({"username": username, "uid": uid}))
            .map_err(|e| e.to_string())?;
        call_priv_string(state, "DeletePosixUser", payload).await?;
    }
    if (PRIVATE_GID_MIN..=PRIVATE_GID_MAX).contains(&gid) && uid > 0 {
        let payload = serde_json::to_string(&json!({"name": format!("ug-{uid}"), "gid": gid}))
            .map_err(|e| e.to_string())?;
        call_priv_string(state, "DeletePosixGroup", payload).await?;
    }
    Ok(())
}

pub async fn delete_posix_group_identity(
    state: &AppState,
    name: &str,
    gid: i64,
) -> Result<(), String> {
    if !valid_posix_name(name) || !(20000..=59999).contains(&gid) || name == LINAS_USERS_GROUP {
        return Ok(());
    }
    let payload =
        serde_json::to_string(&json!({"name": name, "gid": gid})).map_err(|e| e.to_string())?;
    call_priv_string(state, "DeletePosixGroup", payload).await
}

/// 启动与周期性自愈：先组后用户，使迁移后的存量用户自动脱离 nobody 组并补齐 OS 组。
pub async fn reconcile_all_posix(state: &AppState) {
    if let Err(e) = sync_posix_groups(state).await {
        tracing::error!(error = %e, "POSIX 组同步失败");
    }
    let user_ids: Vec<String> = match sqlx::query_scalar("SELECT id FROM users ORDER BY uid ASC")
        .fetch_all(&state.pool)
        .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "读取用户列表失败，跳过 POSIX 全量收敛");
            return;
        }
    };
    for uid_str in user_ids {
        if let Err(e) = sync_user_os_identity(state, &uid_str).await {
            tracing::error!(error = %e, user_id = %uid_str, "POSIX 用户身份收敛失败");
        }
    }
}
