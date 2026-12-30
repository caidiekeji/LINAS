//! POSIX 身份与组的声明式收敛：DB 为唯一真相源，特权端按差量调用 groupadd/usermod/gpasswd/useradd。
//! 纯规划函数与系统表解析分离，便于无 root 跨平台单测。

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Stdio,
    time::Duration,
};

use tokio::process::Command;
use zbus::export::serde::Deserialize;

use crate::{PrivError, PrivService};

pub const LINAS_USERS_GROUP: &str = "linas-users";
pub const LINAS_USERS_GID: u32 = 60999;
const MIN_USER_UID: u32 = 10000;
const MAX_USER_UID: u32 = 60000;
const MIN_GROUP_GID: u32 = 20000;
const MAX_GROUP_GID: u32 = 65000;

#[derive(Clone, Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct GroupSpec {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
    #[serde(default)]
    pub rename_from: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct GroupBatchSpec {
    pub groups: Vec<GroupSpec>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct ExtraGroup {
    pub name: String,
    pub gid: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct UserSpec {
    pub username: String,
    pub uid: u32,
    pub primary_gid: u32,
    pub primary_group: String,
    pub extra_groups: Vec<ExtraGroup>,
    pub comment: String,
    pub lock_password: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct DeleteGroupSpec {
    pub name: String,
    pub gid: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(crate = "zbus::export::serde", deny_unknown_fields)]
pub struct DeleteUserSpec {
    pub username: String,
    pub uid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: BTreeSet<String>,
}

pub fn valid_posix_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !name.is_ascii() || name.len() > 32 {
        return false;
    }
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn valid_posix_username(name: &str) -> bool {
    valid_posix_name(name) && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
}

fn valid_gid(gid: u32) -> bool {
    (MIN_GROUP_GID..=MAX_GROUP_GID).contains(&gid)
}

fn valid_uid(uid: u32) -> bool {
    (MIN_USER_UID..=MAX_USER_UID).contains(&uid)
}

fn clean_comment(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != ':')
        .take(64)
        .collect()
}

pub fn parse_passwd(content: &str) -> Vec<(String, u32)> {
    content
        .lines()
        .filter_map(|line| {
            let mut parts = line.split(':');
            let name = parts.next()?.trim();
            let _pw = parts.next()?;
            let uid: u32 = parts.next()?.trim().parse().ok()?;
            if name.is_empty() {
                None
            } else {
                Some((name.to_string(), uid))
            }
        })
        .collect()
}

pub fn parse_group_table(content: &str) -> Vec<GroupEntry> {
    content
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 4 {
                return None;
            }
            let gid: u32 = parts[2].trim().parse().ok()?;
            let members = parts[3]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            Some(GroupEntry {
                name: parts[0].trim().to_string(),
                gid,
                members,
            })
        })
        .collect()
}

fn ensure_group_exists_cmds(
    name: &str,
    gid: u32,
    sim: &mut BTreeMap<String, GroupEntry>,
    by_gid: &BTreeMap<u32, String>,
) -> Result<Vec<Vec<String>>, PrivError> {
    if let Some(existing) = sim.get(name) {
        if existing.gid != gid {
            return Err(PrivError::InvalidArgument(format!(
                "组 {name} 已存在且 GID {} 与请求 {gid} 冲突",
                existing.gid
            )));
        }
        return Ok(Vec::new());
    }
    if let Some(other_name) = by_gid.get(&gid) {
        return Err(PrivError::InvalidArgument(format!(
            "GID {gid} 已被系统组 {other_name} 占用"
        )));
    }
    Ok(vec![vec![
        "groupadd".into(),
        "-g".into(),
        gid.to_string(),
        name.to_string(),
    ]])
}

fn register_new_group(
    name: &str,
    gid: u32,
    sim: &mut BTreeMap<String, GroupEntry>,
    by_gid: &mut BTreeMap<u32, String>,
) {
    sim.insert(
        name.to_string(),
        GroupEntry {
            name: name.to_string(),
            gid,
            members: BTreeSet::new(),
        },
    );
    by_gid.insert(gid, name.to_string());
}

fn plan_group_batch(
    req: &GroupBatchSpec,
    os_groups: &[GroupEntry],
) -> Result<Vec<Vec<String>>, PrivError> {
    if req.groups.len() > 4096 {
        return Err(PrivError::InvalidArgument("组批次过大".into()));
    }
    let mut seen_names = BTreeSet::new();
    let mut seen_gids = BTreeSet::new();
    let mut sim: BTreeMap<String, GroupEntry> = os_groups
        .iter()
        .map(|g| (g.name.clone(), g.clone()))
        .collect();
    let mut by_gid: BTreeMap<u32, String> =
        os_groups.iter().map(|g| (g.gid, g.name.clone())).collect();
    for g in &req.groups {
        if !valid_posix_name(&g.name) || !valid_gid(g.gid) {
            return Err(PrivError::InvalidArgument(format!(
                "组名或 GID 非法: {}",
                g.name
            )));
        }
        if !seen_names.insert(g.name.clone()) {
            return Err(PrivError::InvalidArgument(format!(
                "批次内组名重复: {}",
                g.name
            )));
        }
        if !seen_gids.insert(g.gid) {
            return Err(PrivError::InvalidArgument(format!(
                "批次内 GID 重复: {}",
                g.gid
            )));
        }
        for m in &g.members {
            if !valid_posix_username(m) {
                return Err(PrivError::InvalidArgument(format!("组成员用户名非法: {m}")));
            }
        }
    }

    let mut cmds: Vec<Vec<String>> = Vec::new();
    let mut renamed_from = BTreeSet::new();
    for g in &req.groups {
        if !sim.contains_key(&g.name)
            && let Some(old_name) = &g.rename_from
        {
            if !valid_posix_name(old_name)
                || old_name == g.name.as_str()
                || old_name == LINAS_USERS_GROUP
                || seen_names.contains(old_name)
                || renamed_from.contains(old_name)
            {
                return Err(PrivError::InvalidArgument(format!(
                    "组改名来源非法: {old_name}"
                )));
            }
            if let Some(entry) = sim.get(old_name) {
                if entry.gid != g.gid {
                    return Err(PrivError::InvalidArgument(format!(
                        "组改名前后 GID 不一致: {old_name}"
                    )));
                }
                cmds.push(vec![
                    "groupmod".into(),
                    "-n".into(),
                    g.name.clone(),
                    old_name.clone(),
                ]);
                if let Some(mut moved) = sim.remove(old_name) {
                    moved.name = g.name.clone();
                    sim.insert(g.name.clone(), moved);
                }
                by_gid.insert(g.gid, g.name.clone());
                renamed_from.insert(old_name.clone());
            }
        }
        let ensure = ensure_group_exists_cmds(&g.name, g.gid, &mut sim, &by_gid)?;
        if !ensure.is_empty() {
            register_new_group(&g.name, g.gid, &mut sim, &mut by_gid);
            cmds.extend(ensure);
        }
        let desired: BTreeSet<String> = g.members.iter().cloned().collect();
        let current = sim
            .get(&g.name)
            .map(|e| e.members.clone())
            .unwrap_or_default();
        for u in desired.difference(&current) {
            cmds.push(vec![
                "gpasswd".into(),
                "-a".into(),
                u.clone(),
                g.name.clone(),
            ]);
        }
        for u in current.difference(&desired) {
            cmds.push(vec![
                "gpasswd".into(),
                "-d".into(),
                u.clone(),
                g.name.clone(),
            ]);
        }
        if let Some(entry) = sim.get_mut(&g.name) {
            entry.members = desired;
        }
    }
    Ok(cmds)
}

fn plan_ensure_user(
    spec: &UserSpec,
    os_users: &[(String, u32)],
    os_groups: &[GroupEntry],
) -> Result<Vec<Vec<String>>, PrivError> {
    if !valid_posix_username(&spec.username) || !valid_uid(spec.uid) {
        return Err(PrivError::InvalidArgument(
            "用户名或 UID 不在允许范围".into(),
        ));
    }
    if !valid_posix_name(&spec.primary_group) || !valid_gid(spec.primary_gid) {
        return Err(PrivError::InvalidArgument("主组名称或 GID 非法".into()));
    }
    for u in os_users {
        if u.0 == spec.username && u.1 != spec.uid {
            return Err(PrivError::InvalidArgument(format!(
                "账户 {} 已存在且 UID {} 与期望 {} 不符，拒绝覆盖系统账户",
                spec.username, u.1, spec.uid
            )));
        }
        if u.1 == spec.uid && u.0 != spec.username {
            return Err(PrivError::InvalidArgument(format!(
                "UID {} 已被账户 {} 占用",
                spec.uid, u.0
            )));
        }
    }

    // 主组与辅助组仅确保存在，绝不改动其它已有成员；辅助组列表去重并按名排序。
    let mut group_list: Vec<GroupSpec> = Vec::new();
    group_list.push(GroupSpec {
        name: spec.primary_group.clone(),
        gid: spec.primary_gid,
        members: Vec::new(),
        rename_from: None,
    });
    let mut seen_extra = BTreeMap::new();
    for eg in &spec.extra_groups {
        if !valid_posix_name(&eg.name) || !valid_gid(eg.gid) {
            return Err(PrivError::InvalidArgument(format!(
                "辅助组名称或 GID 非法: {}",
                eg.name
            )));
        }
        if let Some(prev_gid) = seen_extra.insert(eg.name.clone(), eg.gid) {
            if prev_gid != eg.gid {
                return Err(PrivError::InvalidArgument(format!(
                    "辅助组 {} 的 GID 声明不一致",
                    eg.name
                )));
            }
        }
    }
    let mut extra_names: Vec<String> = seen_extra.keys().cloned().collect();
    extra_names.sort();
    for name in &extra_names {
        group_list.push(GroupSpec {
            name: name.clone(),
            gid: seen_extra[name],
            members: Vec::new(),
            rename_from: None,
        });
    }

    let mut sim: BTreeMap<String, GroupEntry> = os_groups
        .iter()
        .map(|g| (g.name.clone(), g.clone()))
        .collect();
    let mut by_gid: BTreeMap<u32, String> =
        os_groups.iter().map(|g| (g.gid, g.name.clone())).collect();
    let mut cmds = Vec::new();
    for g in &group_list {
        let ensure = ensure_group_exists_cmds(&g.name, g.gid, &mut sim, &by_gid)?;
        if !ensure.is_empty() {
            register_new_group(&g.name, g.gid, &mut sim, &mut by_gid);
            cmds.extend(ensure);
        }
    }

    let exists = os_users.iter().any(|u| u.0 == spec.username);
    let comment = clean_comment(&spec.comment);
    let gid_s = spec.primary_gid.to_string();
    let csv = extra_names.join(",");
    let mut base: Vec<String> = if exists {
        vec!["usermod".into(), "-g".into(), gid_s]
    } else {
        vec![
            "useradd".into(),
            "-M".into(),
            "-N".into(),
            "-u".into(),
            spec.uid.to_string(),
            "-g".into(),
            gid_s,
        ]
    };
    if !csv.is_empty() {
        base.push("-G".into());
        base.push(csv);
    } else if exists {
        base.push("-G".into());
        base.push(String::new());
    }
    base.extend([
        "-s".into(),
        "/usr/sbin/nologin".into(),
        "-c".into(),
        comment,
        spec.username.clone(),
    ]);
    cmds.push(base);
    if spec.lock_password {
        cmds.push(vec!["usermod".into(), "-L".into(), spec.username.clone()]);
    }
    Ok(cmds)
}

fn plan_delete_group(
    spec: &DeleteGroupSpec,
    os_groups: &[GroupEntry],
) -> Result<Vec<Vec<String>>, PrivError> {
    if !valid_posix_name(&spec.name) || !valid_gid(spec.gid) || spec.name == LINAS_USERS_GROUP {
        return Err(PrivError::InvalidArgument(
            "禁止删除保留组或组参数非法".into(),
        ));
    }
    let Some(existing) = os_groups.iter().find(|g| g.name == spec.name) else {
        return Ok(Vec::new());
    };
    if existing.gid != spec.gid {
        return Err(PrivError::InvalidArgument(
            "系统组 GID 与请求不一致，拒绝删除".into(),
        ));
    }
    Ok(vec![vec!["groupdel".into(), spec.name.clone()]])
}

fn plan_delete_user(
    spec: &DeleteUserSpec,
    os_users: &[(String, u32)],
) -> Result<Vec<Vec<String>>, PrivError> {
    if !valid_posix_username(&spec.username) || !valid_uid(spec.uid) {
        return Err(PrivError::InvalidArgument("删除用户参数非法".into()));
    }
    match os_users.iter().find(|u| u.0 == spec.username) {
        None => Ok(Vec::new()),
        Some((_, existing_uid)) if *existing_uid == spec.uid => {
            Ok(vec![vec!["userdel".into(), spec.username.clone()]])
        }
        Some(_) => Err(PrivError::InvalidArgument(
            "系统账户 UID 与请求不一致，拒绝删除".into(),
        )),
    }
}

async fn run_cmds(cmds: &[Vec<String>]) -> Result<(), PrivError> {
    for argv in cmds {
        let Some((program, rest)) = argv.split_first() else {
            continue;
        };
        let mut cmd = Command::new(program);
        cmd.args(rest)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(20), cmd.output())
            .await
            .map_err(|_| PrivError::Dependency(format!("执行 {program} 超时")))?
            .map_err(|e| PrivError::Dependency(format!("启动 {program} 失败: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let tail: String = stderr.chars().take(300).collect();
            return Err(PrivError::Dependency(format!(
                "{program} 执行失败（{:?}）: {tail}",
                out.status.code()
            )));
        }
    }
    Ok(())
}

fn root_join(root: &Path, rel: &str) -> std::path::PathBuf {
    if root.as_os_str().is_empty() || root == Path::new("/") {
        std::path::PathBuf::from(rel)
    } else {
        root.join(rel.trim_start_matches('/'))
    }
}

fn read_system_tables(root: &Path) -> (Vec<(String, u32)>, Vec<GroupEntry>) {
    // 非默认 root（测试沙箱）下无 /etc 文件时按空表处理。
    let users = std::fs::read_to_string(root_join(root, "/etc/passwd"))
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let groups = std::fs::read_to_string(root_join(root, "/etc/group"))
        .map(|s| parse_group_table(&s))
        .unwrap_or_default();
    (users, groups)
}

impl PrivService {
    pub async fn sync_posix_groups(&self, req_json: &str) -> Result<String, PrivError> {
        let req: GroupBatchSpec = serde_json::from_str(req_json)
            .map_err(|e| PrivError::InvalidArgument(format!("组同步请求 JSON 非法: {e}")))?;
        let _guard = self.locks.lock("domain:posix").await;
        let (_, os_groups) = read_system_tables(&self.config.root);
        let cmds = plan_group_batch(&req, &os_groups)?;
        run_cmds(&cmds).await?;
        Ok(serde_json::to_string(
            &serde_json::json!({"ok": true, "groups": req.groups.len(), "commands": cmds.len()}),
        )
        .unwrap_or_else(|_| "{\"ok\":true}".into()))
    }

    pub async fn ensure_posix_user(&self, spec_json: &str) -> Result<String, PrivError> {
        let spec: UserSpec = serde_json::from_str(spec_json)
            .map_err(|e| PrivError::InvalidArgument(format!("用户同步请求 JSON 非法: {e}")))?;
        let username = spec.username.clone();
        let _guard = self.locks.lock("domain:posix").await;
        let (os_users, os_groups) = read_system_tables(&self.config.root);
        let cmds = plan_ensure_user(&spec, &os_users, &os_groups)?;
        run_cmds(&cmds).await?;
        Ok(serde_json::to_string(
            &serde_json::json!({"ok": true, "username": username, "commands": cmds.len()}),
        )
        .unwrap_or_else(|_| "{\"ok\":true}".into()))
    }

    pub async fn delete_posix_group(&self, spec_json: &str) -> Result<String, PrivError> {
        let spec: DeleteGroupSpec = serde_json::from_str(spec_json)
            .map_err(|e| PrivError::InvalidArgument(format!("组删除请求 JSON 非法: {e}")))?;
        let _guard = self.locks.lock("domain:posix").await;
        let (_, os_groups) = read_system_tables(&self.config.root);
        let cmds = plan_delete_group(&spec, &os_groups)?;
        run_cmds(&cmds).await?;
        Ok("{\"ok\":true}".into())
    }

    pub async fn delete_posix_user(&self, spec_json: &str) -> Result<String, PrivError> {
        let spec: DeleteUserSpec = serde_json::from_str(spec_json)
            .map_err(|e| PrivError::InvalidArgument(format!("用户删除请求 JSON 非法: {e}")))?;
        let _guard = self.locks.lock("domain:posix").await;
        let (os_users, _) = read_system_tables(&self.config.root);
        let cmds = plan_delete_user(&spec, &os_users)?;
        run_cmds(&cmds).await?;
        Ok("{\"ok\":true}".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups() -> Vec<GroupEntry> {
        parse_group_table("root:x:0:\nlinas:x:985:\nowner:x:20000:bob\nug-10001:x:61000:\n")
    }

    #[test]
    fn group_batch_creates_missing_and_applies_member_delta_only() {
        let req = GroupBatchSpec {
            groups: vec![
                GroupSpec {
                    name: "owner".into(),
                    gid: 20000,
                    members: vec!["alice".into(), "bob".into()],
                    rename_from: None,
                },
                GroupSpec {
                    name: "family".into(),
                    gid: 20010,
                    members: vec!["alice".into()],
                    rename_from: None,
                },
            ],
        };
        let cmds = plan_group_batch(&req, &groups()).unwrap();
        assert_eq!(cmds[0], vec!["gpasswd", "-a", "alice", "owner"]);
        // owner 当前成员 bob 已保留，差量只新增 alice、补建 family 并加入 alice，不执行删除。
        assert_eq!(cmds.len(), 3, "{cmds:?}");
        assert!(
            cmds.iter().all(|c| c[0] != "gpasswd" || c[1] != "-d"),
            "{cmds:?}"
        );
    }

    #[test]
    fn group_batch_removes_revoked_member_and_rejects_gid_collision() {
        let req = GroupBatchSpec {
            groups: vec![GroupSpec {
                name: "owner".into(),
                gid: 20000,
                members: vec![],
                rename_from: None,
            }],
        };
        let cmds = plan_group_batch(&req, &groups()).unwrap();
        assert_eq!(cmds, vec![vec!["gpasswd", "-d", "bob", "owner"]]);

        let bad = GroupBatchSpec {
            groups: vec![GroupSpec {
                name: "evil".into(),
                gid: 20000,
                members: vec![],
                rename_from: None,
            }],
        };
        assert!(plan_group_batch(&bad, &groups()).is_err());
        let renum = GroupBatchSpec {
            groups: vec![GroupSpec {
                name: "owner".into(),
                gid: 20009,
                members: vec![],
                rename_from: None,
            }],
        };
        assert!(plan_group_batch(&renum, &groups()).is_err());

        let rename = GroupBatchSpec {
            groups: vec![GroupSpec {
                name: "OpsTeam".into(),
                gid: 20010,
                members: vec!["alice".into()],
                rename_from: Some("family".into()),
            }],
        };
        let mut os_gs = groups();
        os_gs.push(GroupEntry {
            name: "family".into(),
            gid: 20010,
            members: ["alice".to_string(), "bob".to_string()]
                .into_iter()
                .collect(),
        });
        let rcmds = plan_group_batch(&rename, &os_gs).unwrap();
        assert_eq!(
            rcmds[0],
            vec!["groupmod", "-n", "OpsTeam", "family"],
            "{rcmds:?}"
        );
        assert!(
            rcmds
                .iter()
                .any(|c| c == &["gpasswd", "-d", "bob", "OpsTeam"]),
            "{rcmds:?}"
        );
        assert!(rcmds.iter().all(|c| c[0] != "groupadd"), "{rcmds:?}");
    }

    #[test]
    fn ensure_user_plans_useradd_for_new_and_usermod_for_existing_and_protects_uid() {
        let spec = UserSpec {
            username: "alice".into(),
            uid: 10000,
            primary_gid: 61001,
            primary_group: "ug-10000".into(),
            extra_groups: vec![
                ExtraGroup {
                    name: "linas-users".into(),
                    gid: 60999,
                },
                ExtraGroup {
                    name: "family".into(),
                    gid: 20010,
                },
            ],
            comment: "Alice: Admin\n".into(),
            lock_password: false,
        };
        let cmds = plan_ensure_user(&spec, &[], &groups()).unwrap();
        assert_eq!(cmds[0], vec!["groupadd", "-g", "61001", "ug-10000"]);
        assert_eq!(cmds[1], vec!["groupadd", "-g", "20010", "family"]);
        assert_eq!(cmds[2], vec!["groupadd", "-g", "60999", "linas-users"]);
        let user_cmd = &cmds[3];
        assert_eq!(user_cmd[0], "useradd");
        assert!(
            user_cmd
                .windows(2)
                .any(|w| w[0] == "-G" && w[1] == "family,linas-users"),
            "{user_cmd:?}"
        );
        assert!(
            user_cmd
                .windows(2)
                .any(|w| w[0] == "-c" && w[1] == "Alice Admin"),
            "{user_cmd:?}"
        );

        // 已存在同名同 UID 账户走 usermod，不重复 useradd；GID 冲突仍拒绝。
        let cmds2 = plan_ensure_user(&spec, &[("alice".into(), 10000)], &groups()).unwrap();
        assert!(cmds2.iter().any(|c| c[0] == "usermod"));
        assert!(cmds2.iter().all(|c| c[0] != "useradd"));

        let mut conflict_uid = spec.clone();
        conflict_uid.username = "root".into();
        conflict_uid.uid = 0;
        assert!(
            plan_ensure_user(
                &conflict_uid,
                &parse_passwd("root:x:0:0:root:/root:/bin/bash\n"),
                &groups()
            )
            .is_err()
        );
        let mut wrong_uid = spec.clone();
        wrong_uid.uid = 10002;
        assert!(plan_ensure_user(&wrong_uid, &[("alice".into(), 10001)], &groups()).is_err());
    }

    #[test]
    fn delete_plans_are_uid_gid_bound_and_idempotent() {
        assert!(
            plan_delete_group(
                &DeleteGroupSpec {
                    name: "linas-users".into(),
                    gid: 60999
                },
                &groups()
            )
            .is_err()
        );
        assert!(
            plan_delete_group(
                &DeleteGroupSpec {
                    name: "ug-10001".into(),
                    gid: 61002
                },
                &groups()
            )
            .is_err()
        );
        assert_eq!(
            plan_delete_group(
                &DeleteGroupSpec {
                    name: "ug-10001".into(),
                    gid: 61000
                },
                &groups()
            )
            .unwrap()[0],
            vec!["groupdel", "ug-10001"]
        );
        assert!(
            plan_delete_group(
                &DeleteGroupSpec {
                    name: "gone".into(),
                    gid: 61005
                },
                &groups()
            )
            .unwrap()
            .is_empty()
        );

        let users = parse_passwd("alice:x:10001:61001::/mnt/a:/usr/sbin/nologin\n");
        assert_eq!(
            plan_delete_user(
                &DeleteUserSpec {
                    username: "alice".into(),
                    uid: 10001
                },
                &users
            )
            .unwrap()[0],
            vec!["userdel", "alice"]
        );
        assert!(
            plan_delete_user(
                &DeleteUserSpec {
                    username: "alice".into(),
                    uid: 10002
                },
                &users
            )
            .is_err()
        );
        assert!(
            plan_delete_user(
                &DeleteUserSpec {
                    username: "missing".into(),
                    uid: 10009
                },
                &users
            )
            .unwrap()
            .is_empty()
        );
    }
}
