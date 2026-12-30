use std::{
    collections::HashMap,
    io::Read,
    path::{Path as StdPath, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path as AxPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use crate::{
    AppState,
    crypto::{hash_password, random_token, verify_password},
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, bad_cmd_error, clean_relative, iso_now, new_id, priv_exec,
        require_cap, row_opt_str, row_str, valid_name,
    },
    request_id::RequestId,
};

const TRASH_DIR: &str = ".linas-trash";

fn internal(trace: &str) -> ApiError {
    ApiError::internal(trace)
}
fn bad_request(trace: &str, msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(trace, msg)
}

async fn dataset_info(
    state: &AppState,
    id: &str,
    trace: &str,
) -> ApiResult<(String, PathBuf, bool)> {
    let row =
        sqlx::query("SELECT name, mount_path, readonly, locked FROM storage_datasets WHERE id = ?")
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "load dataset for files failed");
                internal(trace)
            })?
            .ok_or_else(|| {
                ApiError::new(
                    trace,
                    StatusCode::NOT_FOUND,
                    "LINAS-NOT-FOUND",
                    "目标不存在",
                    "数据集不存在",
                )
            })?;
    let name = row_str(&row, "name");
    let root = PathBuf::from(row_str(&row, "mount_path"));
    let readonly = row.try_get::<i64, _>("readonly").unwrap_or(0) != 0;
    if row.try_get::<i64, _>("locked").unwrap_or(0) != 0 {
        return Err(ApiError::new(
            trace,
            StatusCode::LOCKED,
            "LINAS-STORAGE-LOCKED",
            "数据集已锁定",
            "该加密数据集尚未解锁，请先在存储管理中加载密钥",
        ));
    }
    let meta = tokio::fs::metadata(&root).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集未挂载",
            "数据集挂载路径当前不可用",
        )
    })?;
    if !meta.is_dir() {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-UNAVAILABLE",
            "数据集不可用",
            "数据集挂载路径不是目录",
        ));
    }
    let root = tokio::fs::canonicalize(&root)
        .await
        .map_err(|_| internal(trace))?;
    Ok((name, root, readonly))
}

/// 判断相对路径是否落在该数据集的 WORM 共享范围内（空 subpath 表示整个数据集）。
pub(crate) async fn worm_protected(
    state: &AppState,
    dataset_id: &str,
    rel: &str,
    trace: &str,
) -> ApiResult<bool> {
    let subpaths: Vec<String> =
        sqlx::query_scalar("SELECT subpath FROM shares WHERE dataset_id = ? AND worm = 1")
            .bind(dataset_id)
            .fetch_all(&state.pool)
            .await
            .map_err(|_| internal(trace))?;
    Ok(subpaths.iter().any(|sub| {
        let sub = clean_relative(sub).unwrap_or_default();
        sub.is_empty()
            || rel == sub
            || rel.starts_with(&format!("{sub}/"))
            || rel.starts_with(&format!(".trash/{sub}"))
    }))
}

fn clean_rel(path: &str) -> ApiResult<String> {
    let clean = clean_relative(path).map_err(|e| bad_request("path", e))?;
    if clean
        .split('/')
        .any(|p| p == TRASH_DIR || p.starts_with(".linas-"))
    {
        return Err(bad_request("path", "路径包含保留名称"));
    }
    Ok(clean)
}

fn c_str(s: &str) -> std::io::Result<std::ffi::CString> {
    std::ffi::CString::new(s)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "路径含 NUL"))
}

fn open_root_fd(root: &StdPath) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let c_root = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "根路径含 NUL"))?;
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

fn openat_child_dir(
    parent: &std::os::unix::io::OwnedFd,
    name: &str,
) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let c_name = c_str(name)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

fn openat_file_at(
    parent: &std::os::unix::io::OwnedFd,
    name: &str,
    flags: i32,
    mode: u32,
) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let c_name = c_str(name)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

/// 基于 openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) 在内核单次路径解析中拒绝越界与符号链接；
/// 内核不支持（ENOSYS）时退回逐级 openat(O_NOFOLLOW|O_DIRECTORY) dirfd 链，绝不退回裸字符串 open。
fn open_beneath_fd(
    root_fd: &std::os::unix::io::OwnedFd,
    rel: &str,
    flags: i32,
    mode: u32,
) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    let clean_parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if clean_parts.is_empty() || clean_parts.iter().any(|s| *s == "." || *s == "..") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "空路径或特殊段",
        ));
    }
    let clean_rel = clean_parts.join("/");
    let c_rel = c_str(&clean_rel)?;
    let how = OpenHow {
        flags: (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        mode: mode as u64,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd.as_raw_fd(),
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        ) as i64
    };
    if fd >= 0 {
        return Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd as i32) });
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOSYS) {
        return Err(err);
    }

    let mut cur = openat_child_dir_dup(root_fd)?;
    for part in &clean_parts[..clean_parts.len() - 1] {
        cur = openat_child_dir(&cur, part)?;
    }
    openat_file_at(&cur, clean_parts[clean_parts.len() - 1], flags, mode)
}

fn openat_child_dir_dup(
    fd: &std::os::unix::io::OwnedFd,
) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let new_fd = unsafe { libc::dup(fd.as_raw_fd()) };
    if new_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(new_fd) })
}

fn open_parent_beneath(
    root: &StdPath,
    rel: &str,
) -> Result<(std::os::unix::io::OwnedFd, String, PathBuf), ApiError> {
    let root_fd = open_root_fd(root).map_err(|_| bad_request("path", "数据集根目录不可用"))?;
    let clean = clean_rel(rel)?;
    let mut parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    let Some(leaf) = parts.pop() else {
        return Err(bad_request("path", "目标路径必须指向具体文件或目录"));
    };
    let mut cur = root_fd;
    for part in &parts {
        cur = openat_child_dir(&cur, part).map_err(|e| {
            if e.raw_os_error() == Some(libc::ENOENT) {
                ApiError::new(
                    "path",
                    StatusCode::NOT_FOUND,
                    "LINAS-NOT-FOUND",
                    "目标不存在",
                    "父目录不存在",
                )
            } else {
                bad_request("path", "父路径包含符号链接或不可访问")
            }
        })?;
    }
    let full = root.join(&clean);
    Ok((cur, leaf.to_string(), full))
}

fn open_file_beneath(
    root: &StdPath,
    rel: &str,
    flags: i32,
    mode: u32,
) -> Result<std::fs::File, std::io::Error> {
    let root_fd = open_root_fd(root)?;
    let owned = open_beneath_fd(&root_fd, rel, flags, mode)?;
    Ok(std::fs::File::from(owned))
}

fn unlink_at(parent: &std::os::unix::io::OwnedFd, name: &str, flags: i32) {
    use std::os::unix::io::AsRawFd;
    if let Ok(c_name) = c_str(name) {
        let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), c_name.as_ptr(), flags) };
        if rc != 0 {
            tracing::warn!(name = %name, error = %std::io::Error::last_os_error(), "清理临时文件失败");
        }
    }
}

fn rename_at_dirfd(
    old_dir: &std::os::unix::io::OwnedFd,
    old_name: &str,
    new_dir: &std::os::unix::io::OwnedFd,
    new_name: &str,
) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let c_old = c_str(old_name)?;
    let c_new = c_str(new_name)?;
    let rc = unsafe {
        libc::renameat(
            old_dir.as_raw_fd(),
            c_old.as_ptr(),
            new_dir.as_raw_fd(),
            c_new.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn rename_noreplace_at(
    old_dir: &std::os::unix::io::OwnedFd,
    old_name: &str,
    new_dir: &std::os::unix::io::OwnedFd,
    new_name: &str,
) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let c_old = c_str(old_name)?;
    let c_new = c_str(new_name)?;
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_dir.as_raw_fd(),
            c_old.as_ptr(),
            new_dir.as_raw_fd(),
            c_new.as_ptr(),
            1u64,
        )
    };
    if r == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::ENOSYS || code == libc::EINVAL || code == libc::EOPNOTSUPP => {
            let linked = unsafe {
                libc::linkat(
                    old_dir.as_raw_fd(),
                    c_old.as_ptr(),
                    new_dir.as_raw_fd(),
                    c_new.as_ptr(),
                    0,
                )
            };
            if linked != 0 {
                return Err(std::io::Error::last_os_error());
            }
            unsafe { libc::unlinkat(old_dir.as_raw_fd(), c_old.as_ptr(), 0) };
            Ok(())
        }
        _ => Err(err),
    }
}

async fn chown_path_owner(
    state: &AppState,
    path_str: &str,
    uid: i64,
    gid: i64,
    trace: &str,
) -> ApiResult<()> {
    let out = priv_exec(
        state,
        "chown",
        &["-h".into(), format!("{uid}:{gid}"), path_str.to_string()],
        None,
        trace,
    )
    .await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "设置属主", &out));
    }
    Ok(())
}

async fn grant_linas_file_acl(
    state: &AppState,
    path_str: &str,
    is_dir: bool,
    trace: &str,
) -> ApiResult<()> {
    let specs: Vec<&str> = if is_dir {
        vec!["-m", "u:linas:rwx", "-m", "m::rwx", "-m", "d:u:linas:rwx"]
    } else {
        vec!["-m", "u:linas:rw-"]
    };
    let mut args: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
    args.push(path_str.to_string());
    let out = priv_exec(state, "setfacl", &args, None, trace).await?;
    if !out.ok {
        return Err(bad_cmd_error(trace, "授予服务账户访问 ACL", &out));
    }
    Ok(())
}

fn safe_join(root: &StdPath, rel: &str) -> ApiResult<PathBuf> {
    let clean = clean_rel(rel)?;
    let mut current = root.to_path_buf();
    for part in clean.split('/').filter(|p| !p.is_empty()) {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(bad_request("path", "路径包含符号链接，已拒绝"));
            }
            _ => {}
        }
    }
    if current != root {
        let parent = current.parent().unwrap_or(root);
        let canonical_parent = std::fs::canonicalize(parent).map_err(|_| {
            ApiError::new(
                "path",
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "目标不存在",
                "父目录不存在",
            )
        })?;
        if !canonical_parent.starts_with(root) {
            return Err(bad_request("path", "路径越界"));
        }
        if current.exists() {
            let canonical =
                std::fs::canonicalize(&current).map_err(|_| bad_request("path", "无效路径"))?;
            if !canonical.starts_with(root) {
                return Err(bad_request("path", "路径越界"));
            }
        }
    }
    Ok(current)
}

fn require_write_rights(
    ctx: &crate::auth::AuthContext,
    trace: &str,
    readonly: bool,
) -> ApiResult<()> {
    require_cap(ctx, trace, "files.use")?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-STORAGE-READONLY",
            "数据集只读",
            "该数据集当前为只读，无法修改文件",
        ));
    }
    Ok(())
}

fn acl_forbidden(trace: &str) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::FORBIDDEN,
        "LINAS-AUTHZ-001",
        "无权限访问该目录或文件",
        "当前账户没有此路径的访问或写入权限，请检查共享权限设置",
    )
}

#[derive(Clone)]
pub(crate) struct DatasetAcl {
    pub(crate) privileged: bool,
    scopes: Vec<(String, bool, bool)>,
}

fn share_prefix_match(rel: &str, sub: &str) -> bool {
    sub.is_empty() || rel == sub || rel.starts_with(&format!("{sub}/"))
}

impl DatasetAcl {
    pub(crate) fn can_read(&self, rel: &str) -> bool {
        if self.privileged {
            return true;
        }
        self.scopes
            .iter()
            .any(|(sub, r, _)| *r && share_prefix_match(rel, sub))
            || self.scopes.iter().any(|(sub, r, _)| {
                *r && !sub.is_empty() && (rel.is_empty() || sub.starts_with(&format!("{rel}/")))
            })
    }
    pub(crate) fn can_write(&self, rel: &str) -> bool {
        self.privileged
            || self
                .scopes
                .iter()
                .any(|(sub, _, w)| *w && share_prefix_match(rel, sub))
    }
    pub(crate) fn can_browse_root(&self) -> bool {
        self.privileged || self.scopes.iter().any(|(_, r, _)| *r)
    }
    pub(crate) fn visible_in_listing(&self, child_rel: &str) -> bool {
        self.privileged || self.can_read(child_rel)
    }
}

pub(crate) async fn dataset_acl(
    state: &AppState,
    ctx: &crate::auth::AuthContext,
    dataset_id: &str,
    trace: &str,
) -> ApiResult<DatasetAcl> {
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    if privileged {
        return Ok(DatasetAcl {
            privileged: true,
            scopes: Vec::new(),
        });
    }
    let share_rows = sqlx::query(
        "SELECT id, subpath, read_only, worm FROM shares WHERE dataset_id = ? AND enabled = 1",
    )
    .bind(dataset_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|_| internal(trace))?;
    let group_ids: Vec<String> = sqlx::query_scalar("SELECT g.id FROM groups g JOIN group_members gm ON gm.group_id = g.id WHERE gm.user_id = ?")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.unwrap_or_default();
    let group_names: Vec<String> = sqlx::query_scalar("SELECT g.name FROM groups g JOIN group_members gm ON gm.group_id = g.id WHERE gm.user_id = ?")
        .bind(&ctx.user.id).fetch_all(&state.pool).await.unwrap_or_default();
    let mut scopes = Vec::new();
    for row in &share_rows {
        let sid = row_str(row, "id");
        let sub = clean_relative(&row_str(row, "subpath")).unwrap_or_default();
        let ro = row.try_get::<i64, _>("read_only").unwrap_or(0) != 0
            || row.try_get::<i64, _>("worm").unwrap_or(0) != 0;
        let acls = sqlx::query(
            "SELECT subject_type, subject_id, permission FROM share_acls WHERE share_id = ?",
        )
        .bind(&sid)
        .fetch_all(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
        // 共享目录默认仅对 Owner/Admin 以及显式 ACL 授权的用户开放；无 ACL 时不授予任何权限。
        if acls.is_empty() {
            continue;
        }
        let mut can_read = false;
        let mut can_write = false;
        for acl in &acls {
            let st = row_str(acl, "subject_type");
            let sid_sub = row_str(acl, "subject_id");
            let matched = if st == "user" {
                sid_sub == ctx.user.id || sid_sub == ctx.user.username
            } else {
                group_ids.contains(&sid_sub) || group_names.contains(&sid_sub)
            };
            if !matched {
                continue;
            }
            let perm = row_str(acl, "permission");
            if perm == "rw" {
                can_read = true;
                can_write = true;
            } else if perm == "ro" {
                can_read = true;
            }
        }
        scopes.push((sub, can_read, can_write && !ro));
    }
    Ok(DatasetAcl { privileged, scopes })
}

pub(crate) async fn require_dataset_access(
    state: &AppState,
    ctx: &crate::auth::AuthContext,
    dataset_id: &str,
    rel: &str,
    write: bool,
    trace: &str,
) -> ApiResult<DatasetAcl> {
    require_cap(ctx, trace, "files.use")?;
    let acl = dataset_acl(state, ctx, dataset_id, trace).await?;
    let ok = if write {
        acl.can_write(rel)
    } else {
        acl.can_read(rel)
    };
    if !ok {
        return Err(acl_forbidden(trace));
    }
    Ok(acl)
}

pub(crate) fn rename_noreplace(from: &StdPath, to: &StdPath) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_from = std::ffi::CString::new(from.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let c_to = std::ffi::CString::new(to.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_from.as_ptr(),
            libc::AT_FDCWD,
            c_to.as_ptr(),
            1u64,
        )
    };
    if r == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::ENOSYS || code == libc::EINVAL || code == libc::EOPNOTSUPP => {
            if to.exists() {
                return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
            }
            std::fs::rename(from, to)
        }
        _ => Err(err),
    }
}

pub(crate) async fn ensure_quota_space(
    state: &AppState,
    dataset_id: &str,
    root: &StdPath,
    needed: u64,
    exclude_upload: Option<&str>,
    trace: &str,
) -> ApiResult<()> {
    let quota: Option<i64> = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT quota_bytes FROM storage_datasets WHERE id = ?",
    )
    .bind(dataset_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal(trace))?
    .flatten();
    crate::transfer::check_quota(
        state,
        dataset_id,
        root,
        quota,
        needed,
        exclude_upload,
        trace,
    )
    .await
}

struct CleanupStream {
    inner: ReaderStream<tokio::io::Take<tokio::fs::File>>,
    path: PathBuf,
    remove_after: bool,
}
impl futures_util::Stream for CleanupStream {
    type Item = Result<axum::body::Bytes, std::io::Error>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut self.inner).poll_next(cx)
    }
}
impl Drop for CleanupStream {
    fn drop(&mut self) {
        if self.remove_after {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// 同一外链 + 同一来源 IP 10 分钟内最多允许 5 次密码错误（PRD E-43）。
fn link_rate_check(link_id: &str, client: &str, record_failure: bool) -> bool {
    static FAILS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Vec<std::time::Instant>>>> =
        std::sync::OnceLock::new();
    let map = FAILS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if guard.len() > 10_000 {
        guard.retain(|_, v| {
            v.iter()
                .any(|t| now.duration_since(*t) < Duration::from_secs(600))
        });
    }
    let key = format!("{link_id}:{client}");
    let entry = guard.entry(key).or_default();
    entry.retain(|t| now.duration_since(*t) < Duration::from_secs(600));
    if !record_failure {
        return entry.len() < 5;
    }
    if entry.len() >= 5 {
        return false;
    }
    entry.push(now);
    true
}

fn mime_for(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "md" | "log" | "conf" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        "iso" => "application/x-iso9660-image",
        _ => "application/octet-stream",
    }
}

fn system_time_iso(t: SystemTime) -> String {
    DateTime::<Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn dir_entry_json(name: String, path: String, meta: &std::fs::Metadata) -> Value {
    let kind = if meta.is_dir() {
        "directory"
    } else if meta.is_file() {
        "file"
    } else {
        "other"
    };
    json!({
        "name": name, "path": path, "kind": kind, "size": if meta.is_dir() { 0 } else { meta.len() },
        "modified_at": meta.modified().map(system_time_iso).ok(),
        "readonly": meta.permissions().readonly(),
    })
}

pub async fn list_datasets(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let rows = sqlx::query("SELECT d.id, d.name, d.pool_id, d.mount_path, d.readonly, d.quota_bytes, d.comment, p.status FROM storage_datasets d LEFT JOIN storage_pools p ON p.name = d.pool_id ORDER BY d.created_at ASC")
        .fetch_all(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "list datasets for files failed"); internal(trace) })?;
    let mut items: Vec<Value> = Vec::new();
    for row in rows {
        let id = row_str(&row, "id");
        let acl = dataset_acl(&state, &ctx, &id, trace).await?;
        if !acl.can_browse_root() {
            continue;
        }
        let root = row_str(&row, "mount_path");
        items.push(json!({"id": id, "name": row_str(&row, "name"), "pool": row_str(&row, "pool_id"),
            "mount_path": root, "readonly": row.try_get::<i64, _>("readonly").unwrap_or(0) != 0 || !acl.can_write(""),
            "quota_bytes": row.try_get::<Option<i64>, _>("quota_bytes").unwrap_or(None), "comment": row_str(&row, "comment")}));
    }
    Ok(Json(json!({"items": items})))
}

pub async fn list_dir(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let rel = q.get("path").map(String::as_str).unwrap_or("");
    let show_hidden = matches!(q.get("show_hidden").map(String::as_str), Some("1" | "true"));
    let (_, root, readonly) = dataset_info(&state, ds, trace).await?;
    let path = safe_join(&root, rel)?;
    let rel_clean = clean_rel(rel)?;
    let acl = require_dataset_access(&state, &ctx, ds, &rel_clean, false, trace).await?;
    let meta = tokio::fs::metadata(&path).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "目录不存在",
        )
    })?;
    if !meta.is_dir() {
        return Err(bad_request(trace, "目标不是目录"));
    }
    let display_path = path.clone();
    let rel_for_task = rel_clean.clone();
    let items = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<Value>> {
        let mut items = Vec::new();
        for entry in std::fs::read_dir(&display_path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name == TRASH_DIR || name.starts_with(".linas-") {
                continue;
            }
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            let meta = std::fs::symlink_metadata(entry.path())?;
            let child_rel = if rel_for_task.is_empty() {
                name.clone()
            } else {
                format!("{rel_for_task}/{name}")
            };
            let mut v = dir_entry_json(name.clone(), child_rel, &meta);
            if meta.file_type().is_symlink() {
                v["kind"] = json!("symlink");
            }
            items.push(v);
        }
        items.sort_by(|a, b| {
            let da = a["kind"] == "directory";
            let db = b["kind"] == "directory";
            db.cmp(&da).then_with(|| {
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
            })
        });
        Ok(items)
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "list dir task failed");
        internal(trace)
    })?
    .map_err(|e| {
        tracing::error!(error = %e, "list dir failed");
        internal(trace)
    })?;
    let mut items = items;
    items.retain(|v| acl.visible_in_listing(v["path"].as_str().unwrap_or("")));
    let trash_count = if acl.can_write("") {
        std::fs::read_dir(root.join(TRASH_DIR))
            .map(|d| {
                d.flatten()
                    .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
                    .count()
            })
            .unwrap_or(0)
    } else {
        0
    };
    let effective_ro = readonly || !acl.can_write(&rel_clean);
    Ok(Json(
        json!({"dataset_id": ds, "path": rel_clean, "parent": parent_path(&rel_clean), "readonly": effective_ro, "items": items, "trash_count": trash_count}),
    ))
}

fn parent_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    match path.rsplit_once('/') {
        Some((p, _)) => Some(p.to_string()),
        None => Some(String::new()),
    }
}

pub async fn stat_path(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let rel = clean_rel(q.get("path").map(String::as_str).unwrap_or(""))?;
    require_dataset_access(&state, &ctx, ds, &rel, false, trace).await?;
    let (_, root, _) = dataset_info(&state, ds, trace).await?;
    let path = safe_join(&root, &rel)?;
    let meta = tokio::fs::metadata(&path).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "文件或目录不存在",
        )
    })?;
    let mut value = dir_entry_json(
        rel.rsplit('/').next().unwrap_or("").to_string(),
        rel.clone(),
        &meta,
    );
    value["dataset_id"] = json!(ds);
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MkdirReq {
    pub dataset_id: String,
    pub path: String,
    pub name: String,
}

pub async fn mkdir(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<MkdirReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    if !valid_name(&body.name, 255) {
        return Err(ApiError::field(trace, "name", "目录名不合法"));
    }
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    require_write_rights(&ctx, trace, readonly)?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let target_rel = if body.path.trim_matches('/').is_empty() {
        body.name.clone()
    } else {
        format!("{}/{}", body.path.trim_matches('/'), body.name)
    };
    require_dataset_access(&state, &ctx, &body.dataset_id, &target_rel, true, trace).await?;
    if worm_protected(&state, &body.dataset_id, &target_rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "WORM 保护范围内请通过文件上传一次性写入，不支持新建可变目录",
        ));
    }
    let (parent_fd, leaf_name, target) = open_parent_beneath(&root, &target_rel)?;
    if leaf_name.is_empty() || leaf_name == "." || leaf_name == ".." {
        return Err(bad_request(trace, "目录名不合法"));
    }
    let c_leaf = c_str(&leaf_name).map_err(|_| bad_request(trace, "目录名不合法"))?;
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0o770) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(ApiError::conflict(trace, "同名文件或目录已存在"));
        }
        tracing::error!(error = %err, "mkdirat failed");
        return Err(internal(trace));
    }
    let target_str = target.to_string_lossy().to_string();
    if let Err(e) = async {
        chown_path_owner(&state, &target_str, ctx.user.uid, ctx.user.gid, trace).await?;
        grant_linas_file_acl(&state, &target_str, true, trace).await
    }
    .await
    {
        unlink_at(&parent_fd, &leaf_name, libc::AT_REMOVEDIR);
        return Err(e);
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.mkdir",
        "file",
        Some(&target_rel),
        json!({"dataset_id": body.dataset_id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"path": target_rel, "kind": "directory"})),
    ))
}

pub async fn upload_file(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let rel = clean_rel(
        q.get("path")
            .ok_or_else(|| ApiError::field(trace, "path", "缺少 path"))?,
    )?;
    if rel.is_empty() {
        return Err(ApiError::field(trace, "path", "上传目标不能是数据集根目录"));
    }
    let overwrite = matches!(q.get("overwrite").map(String::as_str), Some("1" | "true"));
    let (_, root, readonly) = dataset_info(&state, ds, trace).await?;
    require_write_rights(&ctx, trace, readonly)?;
    require_dataset_access(&state, &ctx, ds, &rel, true, trace).await?;
    crate::backup::ensure_dataset_writable(&state, ds, trace).await?;
    let target = safe_join(&root, &rel)?;
    let worm = worm_protected(&state, ds, &rel, trace).await?;
    if worm {
        if target.exists() {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-WORM-EXISTS",
                "WORM 文件不可覆盖",
                "WORM 共享只允许一次性写入，目标已存在且不可修改/删除",
            ));
        }
        if overwrite {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-WORM-IMMUTABLE",
                "WORM 文件不可覆盖",
                "WORM 共享禁止 overwrite，即使上传同名文件也会被拒绝",
            ));
        }
    }
    if target.exists() && !overwrite {
        return Err(ApiError::conflict(
            trace,
            "目标文件已存在，追加 overwrite=true 可覆盖",
        ));
    }
    if target.is_dir() {
        return Err(ApiError::conflict(trace, "目标是目录"));
    }
    let parent = target
        .parent()
        .ok_or_else(|| bad_request(trace, "目标路径非法"))?;
    if !parent.is_dir() {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "父目录不存在",
        ));
    }
    let (up_parent_fd, up_leaf) = {
        let rel_clean = clean_rel(&rel)?;
        let mut segs: Vec<&str> = rel_clean.split('/').filter(|s| !s.is_empty()).collect();
        let leaf = segs.pop().unwrap_or("").to_string();
        let root_fd = open_root_fd(&root).map_err(|_| internal(trace))?;
        let mut dirfd = root_fd;
        for part in &segs {
            dirfd = openat_child_dir(&dirfd, part).map_err(|_| internal(trace))?;
        }
        (dirfd, leaf)
    };
    let tmp_name = format!(".linas-upload-{}", Uuid::new_v4());
    let tmp_fd = openat_file_at(
        &up_parent_fd,
        &tmp_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o660,
    )
    .map_err(|e| {
        tracing::error!(error = %e, "openat create upload temp failed");
        internal(trace)
    })?;
    let tmp = parent.join(&tmp_name);
    let mut file = tokio::fs::File::from_std(std::fs::File::from(tmp_fd));
    let mut stream = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    let bytes = match tokio::io::copy(&mut stream, &mut file).await {
        Ok(n) => n,
        Err(e) => {
            unlink_at(&up_parent_fd, &tmp_name, 0);
            tracing::error!(error = %e, "upload stream failed");
            return Err(bad_request(trace, "上传数据流中断"));
        }
    };
    file.flush().await.map_err(|_| internal(trace))?;
    drop(file);
    if let Err(e) = ensure_quota_space(&state, ds, &root, bytes, None, trace).await {
        unlink_at(&up_parent_fd, &tmp_name, 0);
        return Err(e);
    }
    if target.is_file() {
        let _ = crate::advanced::snapshot_existing(&state, ds, &rel, &target, &ctx.user.id, trace)
            .await;
    }
    let tmp_str = tmp.to_string_lossy().to_string();
    if let Err(e) = async {
        chown_path_owner(&state, &tmp_str, ctx.user.uid, ctx.user.gid, trace).await?;
        grant_linas_file_acl(&state, &tmp_str, false, trace).await
    }
    .await
    {
        unlink_at(&up_parent_fd, &tmp_name, 0);
        return Err(e);
    }
    if worm {
        if let Err(e) = rename_noreplace_at(&up_parent_fd, &tmp_name, &up_parent_fd, &up_leaf) {
            unlink_at(&up_parent_fd, &tmp_name, 0);
            if e.raw_os_error() == Some(libc::EEXIST) {
                return Err(ApiError::conflict(trace, "目标文件已存在，WORM 不允许覆盖"));
            }
            tracing::error!(error = %e, "WORM rename failed");
            return Err(internal(trace));
        }
    } else if let Err(e) = rename_at_dirfd(&up_parent_fd, &tmp_name, &up_parent_fd, &up_leaf) {
        unlink_at(&up_parent_fd, &tmp_name, 0);
        tracing::error!(error = %e, "renameat upload failed");
        return Err(internal(trace));
    }
    if worm {
        // chattr +i 让文件在内核层也不能被普通写入/截断/删除，覆盖 SMB/NFS 只读之外的本地绕过路径。
        let locked = priv_exec(
            &state,
            "chattr",
            &["+i".into(), target.to_string_lossy().to_string()],
            None,
            trace,
        )
        .await;
        match locked {
            Ok(out) if out.ok => {}
            other => {
                let _ = tokio::fs::remove_file(&target).await;
                let detail = match other {
                    Ok(o) => o.stderr,
                    Err(e) => e.detail,
                };
                return Err(ApiError::new(
                    trace,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-WORM-LOCK-FAILED",
                    "WORM 文件锁定失败",
                    format!(
                        "已回滚上传，无法设置不可变属性: {}",
                        detail.trim().chars().take(160).collect::<String>()
                    ),
                ));
            }
        }
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.upload",
        "file",
        Some(&rel),
        json!({"dataset_id": ds, "bytes": bytes, "worm": worm}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"path": rel, "size": bytes, "immutable": worm})),
    ))
}

fn parse_range(raw: &str, len: u64) -> Option<(u64, u64)> {
    let spec = raw.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    if a.is_empty() {
        let suffix: u64 = b.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = len.saturating_sub(suffix);
        Some((start, len.saturating_sub(1)))
    } else {
        let start: u64 = a.parse().ok()?;
        if start >= len {
            return None;
        }
        let end = if b.is_empty() {
            len - 1
        } else {
            b.parse::<u64>().ok()?.min(len - 1)
        };
        if end < start {
            return None;
        }
        Some((start, end))
    }
}

fn open_stream_std_file(path: &StdPath) -> ApiResult<std::fs::File> {
    std::fs::File::open(path).map_err(|_| {
        ApiError::new(
            "path",
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "文件不存在",
        )
    })
}

async fn stream_file(
    std_file: std::fs::File,
    path: PathBuf,
    headers: &HeaderMap,
    filename: &str,
    inline: bool,
    remove_after: bool,
    trace: &str,
) -> ApiResult<Response> {
    let mut file = tokio::fs::File::from_std(std_file);
    let meta = file.metadata().await.map_err(|_| internal(trace))?;
    if meta.is_dir() {
        return Err(bad_request(trace, "目标是目录，不能直接下载"));
    }
    let len = meta.len();
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_range(v, len));
    let (status, start, end) = if headers.contains_key(header::RANGE) {
        match range {
            Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
            None if len == 0 => (StatusCode::OK, 0, 0),
            None => {
                let mut response = (StatusCode::RANGE_NOT_SATISFIABLE, "").into_response();
                response.headers_mut().insert(
                    header::CONTENT_RANGE,
                    format!("bytes */{len}").parse().unwrap(),
                );
                return Ok(response);
            }
        }
    } else if len == 0 {
        (StatusCode::OK, 0, 0)
    } else {
        (StatusCode::OK, 0, len - 1)
    };
    let content_len = if len == 0 { 0 } else { end - start + 1 };
    if start > 0 {
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|_| internal(trace))?;
    }
    let stream = CleanupStream {
        inner: ReaderStream::with_capacity(
            tokio::io::AsyncReadExt::take(file, content_len),
            128 * 1024,
        ),
        path: path.clone(),
        remove_after,
    };
    let safe_name: String = filename
        .chars()
        .map(|c| {
            if c == '"' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let disposition = format!(
        "{}; filename=\"{}\"",
        if inline { "inline" } else { "attachment" },
        safe_name
    );
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime_for(filename))
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    if inline {
        builder = builder.header(
            "Content-Security-Policy",
            "sandbox; default-src 'none'; media-src 'self'",
        );
    }
    builder
        .body(Body::from_stream(stream))
        .map_err(|_| internal(trace))
}

pub async fn download_file(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let rel = clean_rel(
        q.get("path")
            .ok_or_else(|| ApiError::field(trace, "path", "缺少 path"))?,
    )?;
    if rel.is_empty() {
        return Err(bad_request(trace, "不能下载整个数据集根目录"));
    }
    require_dataset_access(&state, &ctx, ds, &rel, false, trace).await?;
    let (_, root, _) = dataset_info(&state, ds, trace).await?;
    let target = safe_join(&root, &rel)?;
    let inline = matches!(q.get("inline").map(String::as_str), Some("1" | "true"));
    let filename = rel.rsplit('/').next().unwrap_or("download").to_string();
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.download",
        "file",
        Some(&rel),
        json!({"dataset_id": ds, "inline": inline}),
    )
    .await;
    let opened = open_file_beneath(&root, &rel, libc::O_RDONLY, 0).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "目标不存在",
                "文件不存在",
            )
        } else {
            bad_request(trace, "文件路径不可访问或包含符号链接")
        }
    })?;
    stream_file(opened, target, &headers, &filename, inline, false, trace).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathReq {
    pub dataset_id: String,
    pub path: String,
}

pub async fn delete_path(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<PathReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let rel = clean_rel(&body.path)?;
    if rel.is_empty() {
        return Err(ApiError::field(trace, "path", "不能删除数据集根目录"));
    }
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    if worm_protected(&state, &body.dataset_id, &rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 文件不可删除",
            "WORM 共享内的文件在保留策略外禁止删除或移入回收站",
        ));
    }
    require_write_rights(&ctx, trace, readonly)?;
    require_dataset_access(&state, &ctx, &body.dataset_id, &rel, true, trace).await?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let target = safe_join(&root, &rel)?;
    let meta = std::fs::symlink_metadata(&target).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "路径不存在",
        )
    })?;
    let trash = root.join(TRASH_DIR);
    std::fs::create_dir_all(&trash).map_err(|_| internal(trace))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&trash, std::fs::Permissions::from_mode(0o700));
    }
    let trash_id = new_id();
    let data_path = trash.join(&trash_id);
    std::fs::rename(&target, &data_path).map_err(|e| {
        tracing::error!(error = %e, "move to trash failed");
        internal(trace)
    })?;
    let meta_json = json!({"id": trash_id, "original_path": rel, "name": target.file_name().and_then(|n| n.to_str()).unwrap_or(""), "deleted_at": iso_now(), "kind": if meta.is_dir() { "directory" } else { "file" }, "size": if meta.is_dir() { 0 } else { meta.len() }});
    std::fs::write(
        trash.join(format!("{trash_id}.json")),
        serde_json::to_vec(&meta_json).unwrap_or_default(),
    )
    .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.delete",
        "file",
        Some(&rel),
        json!({"dataset_id": body.dataset_id, "trash_id": trash_id}),
    )
    .await;
    Ok(Json(
        json!({"trashed": true, "trash_id": trash_id, "path": rel}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveReq {
    pub dataset_id: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub overwrite: bool,
}

pub async fn move_path(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<MoveReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let from_rel = clean_rel(&body.from)?;
    let to_rel = clean_rel(&body.to)?;
    if from_rel.is_empty() || to_rel.is_empty() {
        return Err(bad_request(trace, "源路径和目标路径不能为空"));
    }
    if to_rel == from_rel || to_rel.starts_with(&format!("{from_rel}/")) {
        return Err(bad_request(trace, "不能移动到自身或子目录"));
    }
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    if worm_protected(&state, &body.dataset_id, &from_rel, trace).await?
        || worm_protected(&state, &body.dataset_id, &to_rel, trace).await?
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 文件不可移动",
            "WORM 共享内文件禁止移动/重命名，且不能向 WORM 目录移动内容",
        ));
    }
    require_write_rights(&ctx, trace, readonly)?;
    require_dataset_access(&state, &ctx, &body.dataset_id, &from_rel, true, trace).await?;
    require_dataset_access(&state, &ctx, &body.dataset_id, &to_rel, true, trace).await?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let source = safe_join(&root, &from_rel)?;
    let target = safe_join(&root, &to_rel)?;
    let source_meta = std::fs::symlink_metadata(&source).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "源路径不存在",
        )
    })?;
    if target.exists() && !body.overwrite {
        return Err(ApiError::conflict(trace, "目标已存在"));
    }
    if target.parent().is_none_or(|p| !p.is_dir()) {
        return Err(bad_request(trace, "目标父目录不存在"));
    }
    if target.exists() {
        let tmeta = std::fs::symlink_metadata(&target).map_err(|_| internal(trace))?;
        if tmeta.file_type().is_symlink()
            || source_meta.is_dir()
            || tmeta.is_dir()
            || source_meta.file_type().is_symlink()
        {
            return Err(ApiError::conflict(
                trace,
                "为防止误删目录或非普通文件数据，覆盖目标必须是普通文件",
            ));
        }
        let _ = crate::advanced::snapshot_existing(
            &state,
            &body.dataset_id,
            &to_rel,
            &target,
            &ctx.user.id,
            trace,
        )
        .await;
    }
    tokio::fs::rename(&source, &target).await.map_err(|e| {
        tracing::error!(error = %e, "move failed");
        internal(trace)
    })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.move",
        "file",
        Some(&from_rel),
        json!({"to": to_rel, "dataset_id": body.dataset_id}),
    )
    .await;
    Ok(Json(json!({"moved": true, "from": from_rel, "to": to_rel})))
}

fn copy_recursive(src: &StdPath, dst: &StdPath) -> std::io::Result<u64> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "拒绝复制符号链接",
        ));
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        let mut total = 0;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            total += copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(total)
    } else {
        std::fs::copy(src, dst)
    }
}

pub async fn copy_path(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<MoveReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let from_rel = clean_rel(&body.from)?;
    let to_rel = clean_rel(&body.to)?;
    if from_rel.is_empty() || to_rel.is_empty() {
        return Err(bad_request(trace, "源路径和目标路径不能为空"));
    }
    if to_rel == from_rel || to_rel.starts_with(&format!("{from_rel}/")) {
        return Err(bad_request(trace, "不能复制到自身或子目录"));
    }
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    if worm_protected(&state, &body.dataset_id, &from_rel, trace).await?
        || worm_protected(&state, &body.dataset_id, &to_rel, trace).await?
    {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 文件不可复制覆盖",
            "WORM 共享内文件禁止复制/修改，且不能向 WORM 目录复制内容；请使用一次性上传",
        ));
    }
    require_write_rights(&ctx, trace, readonly)?;
    require_dataset_access(&state, &ctx, &body.dataset_id, &from_rel, true, trace).await?;
    require_dataset_access(&state, &ctx, &body.dataset_id, &to_rel, true, trace).await?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let source = safe_join(&root, &from_rel)?;
    let target = safe_join(&root, &to_rel)?;
    let source_meta = std::fs::symlink_metadata(&source).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "源路径不存在",
        )
    })?;
    if target.exists() && !body.overwrite {
        return Err(ApiError::conflict(trace, "目标已存在"));
    }
    if target.exists() {
        let tmeta = std::fs::symlink_metadata(&target).map_err(|_| internal(trace))?;
        if tmeta.file_type().is_symlink()
            || source_meta.is_dir()
            || tmeta.is_dir()
            || source_meta.file_type().is_symlink()
        {
            return Err(ApiError::conflict(
                trace,
                "为防止误删目录数据，覆盖目标必须是普通文件",
            ));
        }
        let _ = crate::advanced::snapshot_existing(
            &state,
            &body.dataset_id,
            &to_rel,
            &target,
            &ctx.user.id,
            trace,
        )
        .await;
        let tmp_copy = target
            .parent()
            .unwrap_or(&root)
            .join(format!(".linas-copy-{}", Uuid::new_v4()));
        let tmp_for_task = tmp_copy.clone();
        let src_for_task = source.clone();
        tokio::task::spawn_blocking(move || copy_recursive(&src_for_task, &tmp_for_task))
            .await
            .map_err(|_| internal(trace))?
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp_copy);
                bad_cmd_error_io(trace, "复制", &e)
            })?;
        tokio::fs::rename(&tmp_copy, &target).await.map_err(|e| {
            let _ = std::fs::remove_file(&tmp_copy);
            tracing::error!(error = %e, "atomic copy replace failed");
            internal(trace)
        })?;
        let bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
        audit_action(
            &state,
            &headers,
            &ctx,
            "files.copy",
            "file",
            Some(&from_rel),
            json!({"to": to_rel, "dataset_id": body.dataset_id, "bytes": bytes}),
        )
        .await;
        return Ok(Json(
            json!({"copied": true, "from": from_rel, "to": to_rel, "bytes": bytes}),
        ));
    }
    let bytes = tokio::task::spawn_blocking(move || copy_recursive(&source, &target))
        .await
        .map_err(|_| internal(trace))?
        .map_err(|e| {
            tracing::error!(error = %e, "copy failed");
            bad_cmd_error_io(trace, "复制", &e)
        })?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.copy",
        "file",
        Some(&from_rel),
        json!({"to": to_rel, "dataset_id": body.dataset_id, "bytes": bytes}),
    )
    .await;
    Ok(Json(
        json!({"copied": true, "from": from_rel, "to": to_rel, "bytes": bytes}),
    ))
}

fn bad_cmd_error_io(trace: &str, what: &str, error: &std::io::Error) -> ApiError {
    ApiError::new(
        trace,
        StatusCode::UNPROCESSABLE_ENTITY,
        "LINAS-SYS-OP-001",
        "系统操作失败",
        format!("{what}失败: {error}"),
    )
}

pub async fn list_trash(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let acl = require_dataset_access(&state, &ctx, ds, "", false, trace).await?;
    let (_, root, _) = dataset_info(&state, ds, trace).await?;
    let trash = root.join(TRASH_DIR);
    let mut items = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&trash) {
        for entry in entries.flatten() {
            if entry.path().extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(entry.path())
                && let Ok(mut v) = serde_json::from_str::<Value>(&raw)
            {
                let id = v["id"].as_str().unwrap_or("").to_string();
                if !trash.join(&id).exists() {
                    continue;
                }
                v["dataset_id"] = json!(ds);
                items.push(v);
            }
        }
    }
    if !acl.privileged {
        items.retain(|v| {
            v["original_path"]
                .as_str()
                .map(|o| acl.can_write(o))
                .unwrap_or(false)
        });
    }
    items.sort_by(|a, b| {
        b["deleted_at"]
            .as_str()
            .unwrap_or("")
            .cmp(a["deleted_at"].as_str().unwrap_or(""))
    });
    Ok(Json(json!({"items": items, "dataset_id": ds})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrashReq {
    pub dataset_id: String,
    pub trash_id: String,
}

pub async fn restore_trash(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<TrashReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    if body.trash_id.contains('/') || body.trash_id.contains("..") {
        return Err(bad_request(trace, "trash_id 非法"));
    }
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    require_write_rights(&ctx, trace, readonly)?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    let trash = root.join(TRASH_DIR);
    let meta_path = trash.join(format!("{}.json", body.trash_id));
    let meta: Value = serde_json::from_str(&std::fs::read_to_string(&meta_path).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "回收站条目不存在",
        )
    })?)
    .map_err(|_| internal(trace))?;
    let original = meta["original_path"].as_str().unwrap_or("").to_string();
    if original.is_empty() {
        return Err(internal(trace));
    }
    require_dataset_access(&state, &ctx, &body.dataset_id, &original, true, trace).await?;
    let target = safe_join(&root, &original)?;
    // WORM 保护范围内不允许通过回收站恢复/覆盖原路径，避免绕过不可变写入边界。
    if worm_protected(&state, &body.dataset_id, &original, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "目标路径位于 WORM 不可变范围内，不能恢复覆盖",
        ));
    }
    if target.exists() {
        return Err(ApiError::conflict(trace, "原路径已存在同名对象"));
    }
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|_| internal(trace))?;
    }
    let src_trash = trash.join(&body.trash_id);
    let t2 = target.clone();
    tokio::task::spawn_blocking(move || rename_noreplace(&src_trash, &t2))
        .await
        .map_err(|_| internal(trace))?
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::EEXIST) {
                ApiError::conflict(trace, "原路径已存在同名对象")
            } else {
                internal(trace)
            }
        })?;
    let _ = tokio::fs::remove_file(&meta_path).await;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.trash.restore",
        "file",
        Some(&original),
        json!({"dataset_id": body.dataset_id}),
    )
    .await;
    Ok(Json(json!({"restored": true, "path": original})))
}

pub async fn purge_trash(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<TrashReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    if body.trash_id.contains('/') || body.trash_id.contains("..") {
        return Err(bad_request(trace, "trash_id 非法"));
    }
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    require_write_rights(&ctx, trace, readonly)?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    require_dataset_access(&state, &ctx, &body.dataset_id, "", false, trace).await?;
    let trash = root.join(TRASH_DIR);
    let acl = dataset_acl(&state, &ctx, &body.dataset_id, trace).await?;
    if body.trash_id == "*" {
        if !acl.can_write("") {
            return Err(acl_forbidden(trace));
        }
        // 清空回收站前逐项检查原始路径，WORM 保护范围内条目不得被批量清除。
        if let Ok(mut entries) = tokio::fs::read_dir(&trash).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = tokio::fs::read_to_string(&path).await {
                    if let Ok(meta) = serde_json::from_str::<Value>(&raw) {
                        if let Some(orig) = meta["original_path"].as_str() {
                            if !acl.can_write(orig) {
                                return Err(acl_forbidden(trace));
                            }
                            if worm_protected(&state, &body.dataset_id, orig, trace).await? {
                                return Err(ApiError::new(
                                    trace,
                                    StatusCode::CONFLICT,
                                    "LINAS-WORM-IMMUTABLE",
                                    "WORM 保护",
                                    "回收站包含 WORM 保护条目，不能批量清除",
                                ));
                            }
                        }
                    }
                }
            }
        }
        let _ = tokio::fs::remove_dir_all(&trash).await;
    } else {
        if let Ok(raw) =
            tokio::fs::read_to_string(trash.join(format!("{}.json", body.trash_id))).await
        {
            if let Ok(meta) = serde_json::from_str::<Value>(&raw) {
                if let Some(orig) = meta["original_path"].as_str() {
                    if !acl.can_write(orig) {
                        return Err(acl_forbidden(trace));
                    }
                    if worm_protected(&state, &body.dataset_id, orig, trace).await? {
                        return Err(ApiError::new(
                            trace,
                            StatusCode::CONFLICT,
                            "LINAS-WORM-IMMUTABLE",
                            "WORM 保护",
                            "该回收站条目位于 WORM 保护范围内，不能永久删除",
                        ));
                    }
                }
            }
        }
        match tokio::fs::remove_dir_all(trash.join(&body.trash_id)).await {
            Ok(_) => {}
            Err(_) => {
                let _ = tokio::fs::remove_file(trash.join(&body.trash_id)).await;
            }
        }
        let _ = tokio::fs::remove_file(trash.join(format!("{}.json", body.trash_id))).await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.trash.purge",
        "file",
        Some(&body.trash_id),
        json!({"dataset_id": body.dataset_id}),
    )
    .await;
    Ok(Json(json!({"purged": true})))
}

pub async fn search_files(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let query = q
        .get("q")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    if query.is_empty() || query.len() > 128 {
        return Err(ApiError::field(trace, "q", "搜索关键词长度必须为 1–128"));
    }
    let limit: usize = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .clamp(1, 200);
    let acl = require_dataset_access(&state, &ctx, ds, "", false, trace).await?;
    let (_, root, _) = dataset_info(&state, ds, trace).await?;
    let results = tokio::task::spawn_blocking(move || -> Vec<Value> {
        let mut out = Vec::new();
        let mut stack = vec![root.clone()];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            if out.len() >= limit || visited > 100_000 {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                visited += 1;
                let name = entry.file_name().to_string_lossy().to_string();
                if name == TRASH_DIR || name.starts_with(".linas-") {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                let rel = entry
                    .path()
                    .strip_prefix(&root)
                    .unwrap_or(&entry.path())
                    .to_string_lossy()
                    .to_string();
                if name.to_lowercase().contains(&query) && acl.visible_in_listing(&rel) {
                    out.push(dir_entry_json(name, rel, &meta));
                    if out.len() >= limit {
                        break;
                    }
                }
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    stack.push(entry.path());
                }
            }
        }
        out
    })
    .await
    .map_err(|_| internal(trace))?;
    Ok(Json(
        json!({"items": results, "query": q.get("q"), "truncated": results.len() >= limit}),
    ))
}

fn add_zip_recursive(
    zip: &mut zip::ZipWriter<std::fs::File>,
    root: &StdPath,
    src: &StdPath,
    prefix: &str,
) -> Result<(), String> {
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    let meta = std::fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name == TRASH_DIR || name.starts_with(".linas-") {
                continue;
            }
            let child = format!("{prefix}/{name}");
            add_zip_recursive(zip, root, &entry.path(), &child)?;
        }
    } else if meta.is_file() {
        let name = if prefix.is_empty() {
            src.strip_prefix(root)
                .unwrap_or(src)
                .to_string_lossy()
                .to_string()
        } else {
            prefix.trim_start_matches('/').to_string()
        };
        zip.start_file(name, options).map_err(|e| e.to_string())?;
        let mut file = std::fs::File::open(src).map_err(|e| e.to_string())?;
        std::io::copy(&mut file, zip).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn download_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    Query(pairs): Query<Vec<(String, String)>>,
) -> ApiResult<Response> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let map: HashMap<String, String> = pairs.iter().cloned().collect();
    let ds = map
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    let paths: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "path")
        .map(|(_, v)| v.clone())
        .collect();
    if paths.is_empty() || paths.len() > 100 {
        return Err(ApiError::field(trace, "path", "需要 1–100 个待打包路径"));
    }
    let acl = require_dataset_access(&state, &ctx, ds, "", false, trace).await?;
    let (_, root, _) = dataset_info(&state, ds, trace).await?;
    let mut safe_paths = Vec::new();
    for p in &paths {
        let rel = clean_rel(p)?;
        if rel.is_empty() {
            return Err(bad_request(trace, "不能打包整个数据集根目录"));
        }
        if !acl.can_read(&rel) {
            return Err(acl_forbidden(trace));
        }
        safe_paths.push((rel.clone(), safe_join(&root, &rel)?));
    }
    let tmp_dir = state.config.data_dir.join("tmp");
    std::fs::create_dir_all(&tmp_dir).ok();
    let tmp_path = tmp_dir.join(format!("archive-{}.zip", Uuid::new_v4()));
    let tmp_for_task = tmp_path.clone();
    let root_for_task = root.clone();
    let packed = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let file = std::fs::File::create(&tmp_for_task).map_err(|e| e.to_string())?;
        let mut zip = zip::ZipWriter::new(file);
        for (rel, full) in safe_paths {
            if !full.exists() {
                return Err(format!("路径不存在: {rel}"));
            }
            add_zip_recursive(&mut zip, &root_for_task, &full, &rel)?;
        }
        zip.finish().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|_| internal(trace))?;
    if let Err(msg) = packed {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-ARCHIVE-001",
            "打包失败",
            msg,
        ));
    }
    stream_file(
        open_stream_std_file(&tmp_path)?,
        tmp_path,
        &headers,
        "linas-archive.zip",
        false,
        true,
        trace,
    )
    .await
}

// ---------- Share links ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateLinkReq {
    pub dataset_id: String,
    #[serde(default)]
    pub subpath: String,
    #[serde(default)]
    pub title: String,
    pub password: Option<String>,
    pub expires_at: Option<String>,
    pub max_downloads: Option<i64>,
    #[serde(default)]
    pub allow_upload: bool,
    pub permission: Option<String>,
}

fn validate_link_title(raw: &str, fallback: &str, trace: &str) -> ApiResult<String> {
    let title = if raw.trim().is_empty() {
        fallback.to_string()
    } else {
        raw.trim().to_string()
    };
    let count = title.chars().count();
    if !(1..=128).contains(&count) || title.chars().any(char::is_control) {
        return Err(ApiError::field(
            trace,
            "title",
            "标题长度必须为 1–128 个字符且不含控制字符",
        ));
    }
    Ok(title)
}

fn validate_link_expiry(
    raw: &str,
    created_at: DateTime<Utc>,
    trace: &str,
) -> ApiResult<DateTime<Utc>> {
    let exp = DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| ApiError::field(trace, "expires_at", "过期时间必须是 RFC3339 时间"))?;
    if exp <= created_at {
        return Err(ApiError::field(
            trace,
            "expires_at",
            "过期时间必须晚于当前时间",
        ));
    }
    if exp > created_at + chrono::Duration::days(90) {
        return Err(ApiError::field(trace, "expires_at", "有效期最长 90 天"));
    }
    Ok(exp)
}

pub async fn create_link(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<CreateLinkReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let (_, root, _) = dataset_info(&state, &body.dataset_id, trace).await?;
    let rel = clean_rel(&body.subpath)?;
    let acl = require_dataset_access(&state, &ctx, &body.dataset_id, &rel, false, trace).await?;
    let permission = match body.permission.as_deref().unwrap_or(if body.allow_upload {
        "upload"
    } else {
        "download"
    }) {
        "download" => "download",
        "upload" => "upload",
        other => {
            return Err(ApiError::field(
                trace,
                "permission",
                &format!("不支持的外链权限: {other}"),
            ));
        }
    };
    if !acl.privileged && !acl.can_write(&rel) {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-AUTHZ-001",
            "创建外链需要该目录的管理权限",
        ));
    }
    if permission == "upload" {
        if !acl.can_write(&rel) {
            return Err(acl_forbidden(trace));
        }
        if worm_protected(&state, &body.dataset_id, &rel, trace).await? {
            return Err(ApiError::new(
                trace,
                StatusCode::CONFLICT,
                "LINAS-WORM-IMMUTABLE",
                "WORM 保护",
                "WORM 保护路径不能创建允许上传的公开链接",
            ));
        }
    }
    let target = safe_join(&root, &rel)?;
    let meta = tokio::fs::metadata(&target).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "分享路径不存在",
        )
    })?;
    if permission == "upload" && !meta.is_dir() {
        return Err(ApiError::field(
            trace,
            "permission",
            "仅上传外链只能指向文件夹",
        ));
    }
    let fallback_title = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("外部分享");
    let title = validate_link_title(&body.title, fallback_title, trace)?;
    let current = Utc::now();
    if let Some(exp) = &body.expires_at {
        validate_link_expiry(exp, current, trace)?;
    }
    if let Some(m) = body.max_downloads
        && !(1..=100000).contains(&m)
    {
        return Err(ApiError::field(
            trace,
            "max_downloads",
            "最大下载次数必须在 1–100000 之间",
        ));
    }
    let active_links: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM share_links WHERE created_by = ? AND dataset_id = ? AND subpath = ? AND state = 'active'")
        .bind(&ctx.user.id).bind(&body.dataset_id).bind(&rel).fetch_one(&state.pool).await.map_err(|_| internal(trace))?;
    if active_links >= 20 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-LINK-LIMIT",
            "活动外链数量已达上限",
            "同一资源最多保留 20 条有效外链，请先撤销不再使用的外链",
        ));
    }
    let password_hash = match body.password.as_deref() {
        Some(p) if !p.is_empty() => {
            if p.chars().count() < 6 || p.chars().count() > 128 {
                return Err(ApiError::field(
                    trace,
                    "password",
                    "分享密码长度必须为 6–128",
                ));
            }
            if p.chars().any(char::is_control) {
                return Err(ApiError::field(
                    trace,
                    "password",
                    "分享密码不得包含控制字符",
                ));
            }
            let owned = p.to_string();
            let hashed = tokio::task::spawn_blocking(move || hash_password(&owned))
                .await
                .map_err(|_| internal(trace))?;
            Some(hashed.map_err(|_| internal(trace))?)
        }
        _ => None,
    };
    let token = random_token(16);
    let id = new_id();
    let now = current.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("INSERT INTO share_links (id, token, dataset_id, subpath, title, password_hash, expires_at, max_downloads, download_count, allow_upload, state, version, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'active', 1, ?, ?, ?)")
        .bind(&id).bind(&token).bind(&body.dataset_id).bind(&rel).bind(&title).bind(&password_hash).bind(&body.expires_at).bind(body.max_downloads)
        .bind(if permission == "upload" { 1 } else { 0 }).bind(&ctx.user.id).bind(&now).bind(&now)
        .execute(&state.pool).await.map_err(|e| { tracing::error!(error = %e, "create share link failed"); internal(trace) })?;
    audit_action(&state, &headers, &ctx, "files.link.create", "share_link", Some(&id), json!({"dataset_id": body.dataset_id, "subpath": rel, "title": title, "permission": permission})).await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "token": token, "url": format!("/s/{token}"), "dataset_id": body.dataset_id, "subpath": rel, "title": title, "permission": permission, "state": "active", "expires_at": body.expires_at, "max_downloads": body.max_downloads, "allow_upload": permission == "upload", "version": 1}),
        ),
    ))
}

pub async fn list_links(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    let rows = sqlx::query("SELECT id, token, dataset_id, subpath, title, expires_at, max_downloads, download_count, allow_upload, state, revoked_at, version, created_by, created_at FROM share_links WHERE (? = 1 OR created_by = ?) ORDER BY created_at DESC")
        .bind(if privileged { 1 } else { 0 }).bind(&ctx.user.id)
        .fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|row| json!({
        "id": row_str(&row, "id"), "token": row_str(&row, "token"), "url": format!("/s/{}", row_str(&row, "token")),
        "dataset_id": row_str(&row, "dataset_id"), "subpath": row_str(&row, "subpath"), "title": row_str(&row, "title"),
        "permission": if row.try_get::<i64, _>("allow_upload").unwrap_or(0) != 0 { "upload" } else { "download" },
        "state": row_str(&row, "state"), "revoked_at": row_opt_str(&row, "revoked_at"),
        "expires_at": row_opt_str(&row, "expires_at"), "max_downloads": row.try_get::<Option<i64>, _>("max_downloads").unwrap_or(None),
        "download_count": row.try_get::<i64, _>("download_count").unwrap_or(0), "allow_upload": row.try_get::<i64, _>("allow_upload").unwrap_or(0) != 0,
        "version": row.try_get::<i64, _>("version").unwrap_or(1),
        "created_by": row_str(&row, "created_by"), "created_at": row_str(&row, "created_at")
    })).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn delete_link(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    let row = sqlx::query("SELECT created_by, state FROM share_links WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "目标不存在",
                "分享链接不存在",
            )
        })?;
    if !privileged && row_str(&row, "created_by") != ctx.user.id {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "分享链接不存在",
        ));
    }
    let now = iso_now();
    let res = sqlx::query("UPDATE share_links SET state = 'revoked', revoked_at = ?, version = version + 1, updated_at = ? WHERE id = ? AND state <> 'revoked'")
        .bind(&now).bind(&now).bind(&id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() > 0 {
        audit_action(
            &state,
            &headers,
            &ctx,
            "files.link.revoke",
            "share_link",
            Some(&id),
            json!({}),
        )
        .await;
    }
    Ok(Json(
        json!({"deleted": true, "id": id, "state": "revoked", "revoked_at": now}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateLinkReq {
    pub title: Option<String>,
    pub expires_at: Option<String>,
    pub max_downloads: Option<i64>,
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
}

pub async fn update_link(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<UpdateLinkReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let privileged = matches!(
        ctx.effective_role,
        crate::auth::Role::Owner | crate::auth::Role::Admin
    );
    let row = sqlx::query("SELECT created_by, state, title, password_hash, expires_at, max_downloads, version, created_at FROM share_links WHERE id = ?").bind(&id)
        .fetch_optional(&state.pool).await.map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "分享链接不存在"))?;
    if !privileged && row_str(&row, "created_by") != ctx.user.id {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "分享链接不存在",
        ));
    }
    if row_str(&row, "state") != "active" {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-GONE",
            "链接已失效",
            "仅有效状态的外链可以修改",
        ));
    }
    let version = row.try_get::<i64, _>("version").unwrap_or(1);
    let raw = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                trace,
                StatusCode::PRECONDITION_REQUIRED,
                "LINAS-VERSION-001",
                "缺少版本号",
                "修改外链必须携带 If-Match 版本号",
            )
        })?;
    let wanted = raw.trim().trim_start_matches("W/").trim_matches('"').trim();
    if wanted.parse::<i64>().ok() != Some(version) {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            format!("外链已被其他操作修改（当前版本 {version}），请刷新后重试"),
        ));
    }
    let created = DateTime::parse_from_rfc3339(&row_str(&row, "created_at"))
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let title = match body.title.as_deref() {
        Some(t) => validate_link_title(t, &row_str(&row, "title"), trace)?,
        None => row_str(&row, "title"),
    };
    let expires_at = match body.expires_at.as_deref() {
        Some(exp) => {
            let e = DateTime::parse_from_rfc3339(exp)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| ApiError::field(trace, "expires_at", "过期时间必须是 RFC3339 时间"))?;
            if e > created + chrono::Duration::days(90) {
                return Err(ApiError::field(trace, "expires_at", "有效期最长 90 天"));
            }
            Some(e.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        }
        None => row_opt_str(&row, "expires_at"),
    };
    let max_downloads = match body.max_downloads {
        Some(m) => {
            if !(1..=100000).contains(&m) {
                return Err(ApiError::field(
                    trace,
                    "max_downloads",
                    "最大下载次数必须在 1–100000 之间",
                ));
            }
            Some(m)
        }
        None => row
            .try_get::<Option<i64>, _>("max_downloads")
            .unwrap_or(None),
    };
    let password_hash = if body.clear_password {
        None
    } else if let Some(p) = body.password.as_deref().filter(|p| !p.is_empty()) {
        if p.chars().count() < 6 || p.chars().count() > 128 {
            return Err(ApiError::field(
                trace,
                "password",
                "分享密码长度必须为 6–128",
            ));
        }
        if p.chars().any(char::is_control) {
            return Err(ApiError::field(
                trace,
                "password",
                "分享密码不得包含控制字符",
            ));
        }
        let owned = p.to_string();
        let hashed = tokio::task::spawn_blocking(move || hash_password(&owned))
            .await
            .map_err(|_| internal(trace))?;
        Some(hashed.map_err(|_| internal(trace))?)
    } else {
        row_opt_str(&row, "password_hash")
    };
    let now = iso_now();
    let res = sqlx::query("UPDATE share_links SET title = ?, expires_at = ?, max_downloads = ?, password_hash = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?")
        .bind(&title).bind(&expires_at).bind(max_downloads).bind(&password_hash).bind(&now).bind(&id).bind(version)
        .execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() != 1 {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-VERSION-001",
            "版本冲突",
            format!("外链已被其他操作修改（当前版本 {version}），请刷新后重试"),
        ));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.link.update",
        "share_link",
        Some(&id),
        json!({"title": title}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "title": title, "expires_at": expires_at, "max_downloads": max_downloads, "password_set": password_hash.is_some(), "version": version + 1}),
    ))
}

struct LinkRow {
    id: String,
    dataset_id: String,
    subpath: String,
    title: String,
    password_hash: Option<String>,
    expires_at: Option<String>,
    max_downloads: Option<i64>,
    download_count: i64,
    allow_upload: bool,
    state: String,
    revoked_at: Option<String>,
}

async fn resolve_link(state: &AppState, token: &str, trace: &str) -> ApiResult<LinkRow> {
    let row = sqlx::query("SELECT id, dataset_id, subpath, title, password_hash, expires_at, max_downloads, download_count, allow_upload, state, revoked_at FROM share_links WHERE token = ?")
        .bind(token).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?
        .ok_or_else(|| ApiError::new(trace, StatusCode::NOT_FOUND, "LINAS-NOT-FOUND", "目标不存在", "链接已失效或不存在"))?;
    let link = LinkRow {
        id: row_str(&row, "id"),
        dataset_id: row_str(&row, "dataset_id"),
        subpath: row_str(&row, "subpath"),
        title: row_str(&row, "title"),
        password_hash: row_opt_str(&row, "password_hash"),
        expires_at: row_opt_str(&row, "expires_at"),
        max_downloads: row
            .try_get::<Option<i64>, _>("max_downloads")
            .unwrap_or(None),
        download_count: row.try_get::<i64, _>("download_count").unwrap_or(0),
        allow_upload: row.try_get::<i64, _>("allow_upload").unwrap_or(0) != 0,
        state: row_str(&row, "state"),
        revoked_at: row_opt_str(&row, "revoked_at"),
    };
    if link.state == "revoked" || link.revoked_at.is_some() {
        return Err(ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "链接已失效或不存在",
            "链接已撤销",
        ));
    }
    if link.state == "expired"
        || (link.expires_at.as_deref().is_some_and(|exp| {
            DateTime::parse_from_rfc3339(exp)
                .map(|d| d.with_timezone(&Utc) <= Utc::now())
                .unwrap_or(true)
        }))
    {
        let _ = sqlx::query("UPDATE share_links SET state = 'expired', updated_at = ? WHERE id = ? AND state = 'active'").bind(iso_now()).bind(&link.id).execute(&state.pool).await;
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-LINK-EXPIRED",
            "链接已失效或不存在",
            "分享链接已过期",
        ));
    }
    if link.state == "exhausted"
        || (link
            .max_downloads
            .is_some_and(|max| link.download_count >= max))
    {
        let _ = sqlx::query("UPDATE share_links SET state = 'exhausted', updated_at = ? WHERE id = ? AND state = 'active'").bind(iso_now()).bind(&link.id).execute(&state.pool).await;
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-LINK-EXHAUSTED",
            "链接已失效或不存在",
            "分享链接下载次数已达上限",
        ));
    }
    Ok(link)
}

fn link_password(headers: &HeaderMap, q: &HashMap<String, String>) -> Option<String> {
    headers
        .get("x-link-password")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| q.get("password").cloned())
}

async fn check_link_password(
    state: &AppState,
    link: &LinkRow,
    headers: &HeaderMap,
    q: &HashMap<String, String>,
    trace: &str,
) -> ApiResult<()> {
    if let Some(hash) = &link.password_hash {
        let client = crate::nas_common::trusted_client_ip(headers, &state.config);
        if !link_rate_check(&link.id, &client, false) {
            return Err(ApiError::new(
                trace,
                StatusCode::TOO_MANY_REQUESTS,
                "LINAS-RATE-001",
                "尝试次数过多",
                "分享密码错误次数过多，请 10 分钟后再试",
            ));
        }
        let supplied = link_password(headers, q).unwrap_or_default();
        let hash_owned = hash.clone();
        let ok = tokio::task::spawn_blocking(move || verify_password(&supplied, &hash_owned))
            .await
            .unwrap_or(false);
        if !ok {
            link_rate_check(&link.id, &client, true);
            return Err(ApiError::new(
                trace,
                StatusCode::UNAUTHORIZED,
                "LINAS-SHARE-002",
                "需要分享密码",
                "分享密码错误或未提供",
            ));
        }
    }
    Ok(())
}

pub async fn public_link_info(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    AxPath(token): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    let link = resolve_link(&state, &token, trace).await?;
    let (_, root, _) = dataset_info(&state, &link.dataset_id, trace).await?;
    let target = safe_join(&root, &link.subpath)?;
    let meta = tokio::fs::metadata(&target).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "链接已失效或不存在",
        )
    })?;
    if link.password_hash.is_some() {
        return Ok(Json(
            json!({"requires_password": true, "title": link.title, "allow_upload": link.allow_upload, "permission": if link.allow_upload { "upload" } else { "download" }, "expires_at": link.expires_at}),
        ));
    }
    if link.allow_upload {
        // 仅上传链接不暴露目录内容。
        return Ok(Json(
            json!({"requires_password": false, "title": link.title, "kind": "upload", "name": "", "size": 0, "allow_upload": true, "permission": "upload", "expires_at": link.expires_at}),
        ));
    }
    Ok(Json(
        json!({"requires_password": false, "title": link.title, "kind": if meta.is_dir() { "directory" } else { "file" }, "name": target.file_name().and_then(|n| n.to_str()).unwrap_or(""), "size": if meta.is_dir() { 0 } else { meta.len() }, "allow_upload": link.allow_upload, "permission": "download", "expires_at": link.expires_at}),
    ))
}

pub async fn public_link_download(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    AxPath(token): AxPath<String>,
) -> ApiResult<Response> {
    let trace = &req.0;
    let link = resolve_link(&state, &token, trace).await?;
    check_link_password(&state, &link, &headers, &q, trace).await?;
    if link.allow_upload {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-SHARE-003",
            "该分享仅允许上传，不提供下载",
        ));
    }
    let (_, root, _) = dataset_info(&state, &link.dataset_id, trace).await?;
    let target = safe_join(&root, &link.subpath)?;
    let meta = tokio::fs::metadata(&target).await.map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "分享内容不存在",
        )
    })?;
    let res = sqlx::query("UPDATE share_links SET download_count = download_count + 1, updated_at = ? WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)")
        .bind(iso_now()).bind(&link.id).execute(&state.pool).await.map_err(|_| internal(trace))?;
    if res.rows_affected() != 1 {
        return Err(ApiError::new(
            trace,
            StatusCode::GONE,
            "LINAS-LINK-EXHAUSTED",
            "分享次数已用尽",
            "分享链接下载次数已达上限",
        ));
    }
    if meta.is_dir() {
        let tmp_dir = state.config.data_dir.join("tmp");
        std::fs::create_dir_all(&tmp_dir).ok();
        let tmp_path = tmp_dir.join(format!("link-{}.zip", Uuid::new_v4()));
        let root2 = root.clone();
        let target2 = target.clone();
        let tmp2 = tmp_path.clone();
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("share")
            .to_string();
        let packed = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let file = std::fs::File::create(&tmp2).map_err(|e| e.to_string())?;
            let mut zip = zip::ZipWriter::new(file);
            add_zip_recursive(&mut zip, &root2, &target2, &name)?;
            zip.finish().map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
        .map_err(|_| internal(trace))?;
        if let Err(e) = packed {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(bad_request(trace, e));
        }
        return stream_file(
            open_stream_std_file(&tmp_path)?,
            tmp_path,
            &headers,
            "share.zip",
            false,
            true,
            trace,
        )
        .await;
    }
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download")
        .to_string();
    let opened = open_file_beneath(&root, &link.subpath, libc::O_RDONLY, 0).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "文件不存在",
        )
    })?;
    stream_file(opened, target, &headers, &name, false, false, trace).await
}

pub async fn public_link_upload(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    AxPath(token): AxPath<String>,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    let link = resolve_link(&state, &token, trace).await?;
    check_link_password(&state, &link, &headers, &q, trace).await?;
    if !link.allow_upload {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-LINK-UPLOAD",
            "该分享不允许上传",
        ));
    }
    let name = q
        .get("name")
        .or_else(|| q.get("filename"))
        .map(String::as_str)
        .unwrap_or("");
    if !valid_name(name, 255) {
        return Err(ApiError::field(trace, "name", "文件名不合法"));
    }
    let (_, root, readonly) = dataset_info(&state, &link.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "该分享所在数据集当前为只读",
        ));
    }
    crate::backup::ensure_dataset_writable(&state, &link.dataset_id, trace).await?;
    let base = safe_join(&root, &link.subpath)?;
    if !base.is_dir() {
        return Err(ApiError::conflict(trace, "分享目标不是目录，无法接收上传"));
    }
    // 上传文件统一落入“上传收件箱/<链接 ID>/”，避免访客直接污染共享目录顶层。
    let inbox_sub = format!("{}/上传收件箱/{}", link.subpath.trim_matches('/'), link.id)
        .trim_start_matches('/')
        .to_string();
    let inbox = safe_join(&root, &inbox_sub)?;
    tokio::fs::create_dir_all(&inbox)
        .await
        .map_err(|_| internal(trace))?;
    // 重名自动加序号（PRD F-21），并检查 WORM 保护。
    let mut target_name = name.to_string();
    let mut target = inbox.join(&target_name);
    if target.exists() {
        let mut chosen = None;
        for i in 1..=999u32 {
            let candidate_name = name
                .rsplit_once('.')
                .map(|(s, e)| format!("{s} ({i}).{e}"))
                .unwrap_or_else(|| format!("{name} ({i})"));
            let candidate = inbox.join(&candidate_name);
            if !candidate.exists() {
                chosen = Some((candidate_name, candidate));
                break;
            }
        }
        match chosen {
            Some((n, p)) => {
                target_name = n;
                target = p;
            }
            None => return Err(ApiError::conflict(trace, "同名文件已存在")),
        }
    }
    let target_rel = format!("{inbox_sub}/{target_name}");
    if worm_protected(&state, &link.dataset_id, &target_rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "WORM 路径不通过公开链接接收上传",
        ));
    }
    let tmp = inbox.join(format!(".linas-upload-{}", Uuid::new_v4()));
    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|_| internal(trace))?;
    const PUBLIC_UPLOAD_MAX: u64 = 50 * 1024 * 1024 * 1024;
    let stream = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    // 读取上限多 1 字节即可判定超限，避免恶意超长上传写满磁盘。
    let mut limited = tokio::io::AsyncReadExt::take(stream, PUBLIC_UPLOAD_MAX + 1);
    let bytes = tokio::io::copy(&mut limited, &mut file)
        .await
        .map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            bad_request(trace, "上传数据流中断")
        })?;
    file.flush().await.map_err(|_| internal(trace))?;
    drop(file);
    if bytes > PUBLIC_UPLOAD_MAX {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(ApiError::new(
            trace,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-QUOTA-001",
            "文件超过上限",
            "公开上传单文件最大 50 GiB",
        ));
    }
    if let Err(e) = ensure_quota_space(&state, &link.dataset_id, &root, bytes, None, trace).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    let tmp_for_job = tmp.clone();
    let target_for_job = target.clone();
    let moved =
        tokio::task::spawn_blocking(move || rename_noreplace(&tmp_for_job, &target_for_job))
            .await
            .map_err(|_| internal(trace))?;
    if let Err(e) = moved {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(if e.raw_os_error() == Some(libc::EEXIST) {
            ApiError::conflict(trace, "同名文件已存在")
        } else {
            internal(trace)
        });
    }
    let _ = sqlx::query(
        "UPDATE share_links SET upload_count = upload_count + 1, updated_at = ? WHERE id = ?",
    )
    .bind(iso_now())
    .bind(&link.id)
    .execute(&state.pool)
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"uploaded": true, "name": target_name, "size": bytes})),
    ))
}

pub async fn storage_usage(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let ds = q
        .get("dataset_id")
        .ok_or_else(|| ApiError::field(trace, "dataset_id", "缺少 dataset_id"))?;
    require_dataset_access(&state, &ctx, ds, "", false, trace).await?;
    let (_, root, _) = dataset_info(&state, ds, trace).await?;
    let root2 = root.clone();
    let (files, dirs, bytes) = tokio::task::spawn_blocking(move || -> (u64, u64, u64) {
        let mut files = 0u64;
        let mut dirs = 0u64;
        let mut bytes = 0u64;
        let mut stack = vec![root2];
        while let Some(dir) = stack.pop() {
            dirs += 1;
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == TRASH_DIR || name.starts_with(".linas-") {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if meta.is_dir() {
                    stack.push(entry.path());
                } else if meta.is_file() {
                    files += 1;
                    bytes += meta.len();
                }
            }
        }
        (files, dirs, bytes)
    })
    .await
    .map_err(|_| internal(trace))?;
    let _ = priv_exec(
        &state,
        "zfs",
        &[
            "list".into(),
            "-Hp".into(),
            "-o".into(),
            "used,avail,refer".into(),
            root.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_string())
                .unwrap_or_default(),
        ],
        None,
        trace,
    )
    .await;
    Ok(Json(
        json!({"files": files, "directories": dirs, "bytes": bytes, "trash_bytes": 0}),
    ))
}

// ---------- Archive extraction (ZIP) ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractArchiveReq {
    pub dataset_id: String,
    pub path: String,
    pub dest: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

const EXTRACT_MAX_ENTRIES: usize = 20_000;
const EXTRACT_MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const EXTRACT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

pub async fn extract_archive(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<ExtractArchiveReq>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "files.use")?;
    let (_, root, readonly) = dataset_info(&state, &body.dataset_id, trace).await?;
    require_write_rights(&ctx, trace, readonly)?;
    crate::backup::ensure_dataset_writable(&state, &body.dataset_id, trace).await?;
    if readonly {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-DS-READONLY",
            "数据集只读",
            "只读数据集不能解压文件",
        ));
    }
    let rel = clean_rel(&body.path)?;
    if rel.is_empty() {
        return Err(bad_request("path", "不能解压整个数据集根目录"));
    }
    require_dataset_access(&state, &ctx, &body.dataset_id, &rel, false, trace).await?;
    let archive_full = safe_join(&root, &rel)?;
    let dest_rel = clean_rel(body.dest.as_deref().unwrap_or(""))?;
    require_dataset_access(&state, &ctx, &body.dataset_id, &dest_rel, true, trace).await?;
    if worm_protected(&state, &body.dataset_id, &dest_rel, trace).await? {
        return Err(ApiError::new(
            trace,
            StatusCode::CONFLICT,
            "LINAS-WORM-IMMUTABLE",
            "WORM 保护",
            "解压出的文件未设置不可变属性，不能写入 WORM 保护目录",
        ));
    }
    let dest_full = safe_join(&root, &dest_rel)?;
    if !archive_full.is_file() {
        if !archive_full.exists() {
            return Err(ApiError::new(
                trace,
                StatusCode::NOT_FOUND,
                "LINAS-NOT-FOUND",
                "目标不存在",
                "压缩包不存在",
            ));
        }
        return Err(bad_request("path", "待解压路径不是文件"));
    }
    if !rel.to_ascii_lowercase().ends_with(".zip") {
        return Err(ApiError::new(
            trace,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "LINAS-EXTRACT-FORMAT",
            "暂不支持该压缩格式",
            "当前仅支持 .zip 压缩包解压",
        ));
    }
    let archive_len = std::fs::metadata(&archive_full)
        .map(|m| m.len())
        .unwrap_or(0);
    if archive_len > 2 * 1024 * 1024 * 1024 {
        return Err(ApiError::new(
            trace,
            StatusCode::PAYLOAD_TOO_LARGE,
            "LINAS-EXTRACT-TOO-LARGE",
            "压缩包过大",
            "单个压缩包最大 2 GiB",
        ));
    }
    let overwrite = body.overwrite;
    let root_task = root.clone();
    let dest_task = dest_full.clone();
    let trace_s = trace.to_string();
    let result = tokio::task::spawn_blocking(
        move || -> Result<(usize, u64), (StatusCode, &'static str, String)> {
            let file = std::fs::File::open(&archive_full).map_err(|e| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-EXTRACT-READ",
                    e.to_string(),
                )
            })?;
            let mut zip = zip::ZipArchive::new(file).map_err(|e| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LINAS-EXTRACT-CORRUPT",
                    format!("不是有效的 ZIP 文件: {e}"),
                )
            })?;
            if zip.len() > EXTRACT_MAX_ENTRIES {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "LINAS-EXTRACT-LIMIT",
                    format!("压缩包条目超过上限 {EXTRACT_MAX_ENTRIES}"),
                ));
            }
            std::fs::create_dir_all(&dest_task).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-EXTRACT-IO",
                    e.to_string(),
                )
            })?;
            let dest_canon = std::fs::canonicalize(&dest_task).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LINAS-EXTRACT-IO",
                    e.to_string(),
                )
            })?;
            if !dest_canon.starts_with(&root_task) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "LINAS-EXTRACT-PATH",
                    "目标目录越界".into(),
                ));
            }
            let mut total: u64 = 0;
            let mut count = 0usize;
            for i in 0..zip.len() {
                let mut entry = zip.by_index(i).map_err(|e| {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "LINAS-EXTRACT-CORRUPT",
                        e.to_string(),
                    )
                })?;
                let Some(rel) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "LINAS-EXTRACT-PATH",
                        "压缩包含越界路径".into(),
                    ));
                };
                if rel.as_os_str().is_empty() {
                    continue;
                }
                if rel.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir
                            | std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                    )
                }) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "LINAS-EXTRACT-PATH",
                        "压缩包含越界路径".into(),
                    ));
                }
                let target = dest_task.join(&rel);
                if let Some(mode) = entry.unix_mode() {
                    let ft = mode & 0o170000;
                    if ft == 0o120000 {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "LINAS-EXTRACT-SYMLINK",
                            format!("压缩包包含符号链接: {}", rel.display()),
                        ));
                    }
                }
                use std::os::unix::fs::OpenOptionsExt;
                let rel_str = rel.to_string_lossy().to_string();
                let mut check_cur = dest_task.clone();
                let parts: Vec<&str> = rel_str
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .collect();
                for part in parts
                    .iter()
                    .take(
                        parts
                            .len()
                            .saturating_sub(if entry.is_dir() { 0 } else { 1 }),
                    )
                {
                    check_cur.push(part);
                    match std::fs::symlink_metadata(&check_cur) {
                        Ok(m) if m.file_type().is_symlink() => {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "LINAS-EXTRACT-PATH",
                                format!("解压路径经过已存在的符号链接，已拒绝: {}", rel_str),
                            ));
                        }
                        Ok(m) if !m.is_dir() => {
                            return Err((
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "LINAS-EXTRACT-PATH",
                                format!("父路径不是目录: {}", rel_str),
                            ));
                        }
                        _ => {}
                    }
                }
                if entry.is_dir() {
                    std::fs::create_dir_all(&target).map_err(|e| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-EXTRACT-IO",
                            e.to_string(),
                        )
                    })?;
                    continue;
                }
                let size = entry.size();
                if size > EXTRACT_MAX_FILE_BYTES {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "LINAS-EXTRACT-LIMIT",
                        format!("单文件解压后超过限制: {}", rel.display()),
                    ));
                }
                total = total.saturating_add(size);
                if total > EXTRACT_MAX_TOTAL_BYTES {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "LINAS-EXTRACT-LIMIT",
                        "解压总大小超过 8 GiB 限制".into(),
                    ));
                }
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-EXTRACT-IO",
                            e.to_string(),
                        )
                    })?;
                }
                if let Ok(m) = std::fs::symlink_metadata(&target) {
                    if m.file_type().is_symlink() || m.is_dir() {
                        return Err((
                            StatusCode::CONFLICT,
                            "LINAS-EXTRACT-CONFLICT",
                            format!("目标为符号链接或目录，拒绝覆盖: {}", rel_str),
                        ));
                    }
                }
                if target.exists() && !overwrite {
                    return Err((
                        StatusCode::CONFLICT,
                        "LINAS-EXTRACT-EXISTS",
                        format!("目标文件已存在: {}", rel.display()),
                    ));
                }
                let tmp_out = target
                    .parent()
                    .unwrap_or(&dest_task)
                    .join(format!(".linas-extract-out-{}", Uuid::new_v4()));
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp_out)
                    .map_err(|e| {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "LINAS-EXTRACT-IO",
                            e.to_string(),
                        )
                    })?;
                let copied = std::io::copy(&mut entry, &mut out).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_out);
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "LINAS-EXTRACT-IO",
                        e.to_string(),
                    )
                })?;
                drop(out);
                if copied > EXTRACT_MAX_FILE_BYTES
                    || total.saturating_add(copied.saturating_sub(size)) > EXTRACT_MAX_TOTAL_BYTES
                {
                    let _ = std::fs::remove_file(&tmp_out);
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "LINAS-EXTRACT-LIMIT",
                        "解压数据量超过限制".into(),
                    ));
                }
                if let Err(e) = rename_noreplace(&tmp_out, &target) {
                    if e.raw_os_error() == Some(libc::EEXIST) && overwrite {
                        if let Err(re) = std::fs::rename(&tmp_out, &target) {
                            let _ = std::fs::remove_file(&tmp_out);
                            return Err((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "LINAS-EXTRACT-IO",
                                re.to_string(),
                            ));
                        }
                    } else {
                        let _ = std::fs::remove_file(&tmp_out);
                        return Err((
                            StatusCode::CONFLICT,
                            "LINAS-EXTRACT-EXISTS",
                            format!("目标已存在或无法原子写入: {}", rel_str),
                        ));
                    }
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Some(mode) = entry.unix_mode() {
                        let _ = std::fs::set_permissions(
                            &target,
                            std::fs::Permissions::from_mode(mode & 0o777),
                        );
                    }
                }
                count += 1;
            }
            if !dest_canon.starts_with(&root_task) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "LINAS-EXTRACT-PATH",
                    "目标目录越界".into(),
                ));
            }
            Ok((count, total))
        },
    )
    .await
    .map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-INTERNAL",
            "服务内部错误",
            format!("解压任务异常: {trace_s}"),
        )
    })?;
    let (entries, bytes) = result
        .map_err(|(status, code, msg)| ApiError::new(trace, status, code, "解压失败", msg))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "files.extract",
        "file",
        Some(&format!("{}:{}", body.dataset_id, rel)),
        json!({"dest": dest_rel, "entries": entries, "bytes": bytes}),
    )
    .await;
    Ok(Json(
        json!({"dataset_id": body.dataset_id, "archive": rel, "dest": dest_rel, "entries": entries, "bytes": bytes}),
    ))
}

// Narrow helpers reused by file-request uploads so path validation stays identical to the file manager.
pub async fn request_dataset_dir(
    state: &AppState,
    id: &str,
    trace: &str,
) -> ApiResult<(String, PathBuf, bool)> {
    dataset_info(state, id, trace).await
}
pub fn request_clean_rel(path: &str) -> ApiResult<String> {
    clean_rel(path)
}
pub fn request_safe_join(root: &StdPath, rel: &str) -> ApiResult<PathBuf> {
    safe_join(root, rel)
}
