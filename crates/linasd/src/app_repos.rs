use std::{path::PathBuf, process::Command};

use axum::{
    Extension, Json,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::{
    AppState,
    error::{ApiError, ApiResult},
    nas_common::{
        NasJson, audit_action, iso_now, new_id, priv_write_file, require_cap, row_opt_str, row_str,
    },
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
        "目标不存在",
        "仓库或应用不存在",
    )
}

fn fingerprint(pem: &str) -> String {
    let mut h = Sha256::new();
    h.update(
        pem.split_whitespace()
            .collect::<Vec<_>>()
            .join("\n")
            .as_bytes(),
    );
    let out = h.finalize();
    out.iter()
        .enumerate()
        .map(|(i, b)| {
            if i < 16 {
                format!("{b:02X}")
            } else if i == 16 {
                ":".into()
            } else if (i - 16) % 2 == 0 && i > 16 {
                format!("{b:02X}")
            } else {
                format!("{b:02X}")
            }
        })
        .collect::<Vec<_>>()
        .join("")
}

fn valid_pubkey(pem: &str) -> bool {
    let p = pem.trim();
    if p.len() > 16_384 {
        return false;
    }
    let begin = p.starts_with("-----BEGIN PUBLIC KEY-----")
        || p.starts_with("-----BEGIN RSA PUBLIC KEY-----")
        || p.starts_with("-----BEGIN ED25519 PUBLIC KEY-----");
    let end = p.ends_with("-----END PUBLIC KEY-----")
        || p.ends_with("-----END RSA PUBLIC KEY-----")
        || p.ends_with("-----END ED25519 PUBLIC KEY-----");
    begin && end
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoReq {
    pub name: String,
    pub url: String,
    pub pubkey_pem: String,
    pub confirmed_fingerprint: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

pub async fn list_repositories(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT id, name, kind, url, fingerprint, enabled, app_count, index_version, last_refresh_at, status, error, created_at, updated_at FROM app_repositories ORDER BY CASE kind WHEN 'official' THEN 0 ELSE 1 END, created_at ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| json!({"id": row_str(&r,"id"), "name": row_str(&r,"name"), "kind": row_str(&r,"kind"), "url": row_str(&r,"url"), "fingerprint": row_str(&r,"fingerprint"), "enabled": r.try_get::<i64,_>("enabled").unwrap_or(1) != 0, "app_count": r.try_get::<i64,_>("app_count").unwrap_or(0), "index_version": row_opt_str(&r,"index_version"), "last_refresh_at": row_opt_str(&r,"last_refresh_at"), "status": row_str(&r,"status"), "error": row_opt_str(&r,"error"), "deletable": row_str(&r,"kind") != "official"})).collect();
    Ok(Json(json!({"items": items})))
}

pub async fn create_repository(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    NasJson(body): NasJson<RepoReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::field(trace, "name", "仓库名称长度必须为 1–64"));
    }
    let url = body.url.trim();
    if url.len() > 512 || !url.starts_with("https://") || url.contains('@') {
        return Err(ApiError::field(
            trace,
            "url",
            "仓库 URL 必须为 HTTPS 且不得包含用户凭据",
        ));
    }
    if !valid_pubkey(&body.pubkey_pem) {
        return Err(ApiError::field(
            trace,
            "pubkey_pem",
            "公钥必须是 PEM 格式 PUBLIC KEY",
        ));
    }
    let fp = fingerprint(&body.pubkey_pem);
    if body.confirmed_fingerprint.as_deref() != Some(fp.as_str()) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPO-FINGERPRINT",
            "公钥指纹未确认",
            format!("请确认签名公钥指纹 {fp}"),
        ));
    }
    let custom_count: i64 =
        sqlx::query_scalar("SELECT COUNT(1) FROM app_repositories WHERE kind = 'custom'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if custom_count >= 10 {
        return Err(ApiError::conflict(trace, "自定义仓库最多 10 个"));
    }
    let id = new_id();
    let now = iso_now();
    let res = sqlx::query("INSERT INTO app_repositories (id, name, kind, url, pubkey_pem, fingerprint, enabled, app_count, status, created_at, updated_at) VALUES (?, ?, 'custom', ?, ?, ?, 1, 0, 'never', ?, ?)")
        .bind(&id).bind(name).bind(url).bind(body.pubkey_pem.trim()).bind(&fp).bind(&now).bind(&now).execute(&state.pool).await;
    if let Err(e) = res {
        if e.to_string().contains("UNIQUE") {
            return Err(ApiError::conflict(trace, "仓库名称或 URL 已存在"));
        }
        return Err(internal(trace));
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.repository.create",
        "app_repository",
        Some(&id),
        json!({"name": name, "url": url, "fingerprint": fp}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "kind": "custom", "fingerprint": fp, "untrusted": true, "notice": "自定义仓库未受 LINAS 官方审核"}),
        ),
    ))
}

pub async fn delete_repository(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM app_repositories WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    let kind = kind.ok_or_else(|| nf(trace))?;
    if kind == "official" {
        return Err(ApiError::forbidden(
            trace,
            "LINAS-REPO-OFFICIAL",
            "官方仓库不可删除",
        ));
    }
    sqlx::query("DELETE FROM app_repositories WHERE id = ? AND kind = 'custom'")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.repository.delete",
        "app_repository",
        Some(&id),
        json!({}),
    )
    .await;
    Ok(Json(json!({"deleted": true, "id": id})))
}

fn fetch_and_verify(url: &str, pubkey: &str) -> Result<(String, Vec<u8>), String> {
    let dir = std::env::temp_dir().join(format!("linas-repo-{}", new_id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let index_path = dir.join("index.json");
    let sig_path = dir.join("index.sig");
    let key_path = dir.join("key.pem");
    std::fs::write(&key_path, pubkey).map_err(|e| e.to_string())?;
    let fetch = |u: &str, dest: &PathBuf| -> Result<(), String> {
        let out = Command::new("/usr/bin/curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--max-time",
                "30",
                "--max-filesize",
                "20971520",
                "-o",
            ])
            .arg(dest)
            .arg(u)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "下载失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let len = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
        if len == 0 || len > 20 * 1024 * 1024 {
            return Err("索引为空或超过 20 MiB".into());
        }
        Ok(())
    };
    let result = (|| -> Result<(String, Vec<u8>), String> {
        fetch(url, &index_path)?;
        fetch(&format!("{url}.sig"), &sig_path)?;
        let index = std::fs::read_to_string(&index_path).map_err(|e| e.to_string())?;
        let out = Command::new("/usr/bin/openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(&key_path)
            .arg("-signature")
            .arg(&sig_path)
            .arg(&index_path)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "索引签名校验失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok((index, Vec::new()))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

pub async fn refresh_repository(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.operate")?;
    let row =
        sqlx::query("SELECT url, pubkey_pem, fingerprint, kind FROM app_repositories WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| internal(trace))?
            .ok_or_else(|| nf(trace))?;
    let url = row_str(&row, "url");
    let pubkey = row_str(&row, "pubkey_pem");
    let signer_fp = row_str(&row, "fingerprint");
    let fetched = tokio::task::spawn_blocking(move || fetch_and_verify(&url, &pubkey))
        .await
        .map_err(|_| internal(trace))?;
    if let Err(err) = fetched {
        let now = iso_now();
        let _ = sqlx::query(
            "UPDATE app_repositories SET status = 'error', error = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&err)
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await;
        audit_action(
            &state,
            &headers,
            &ctx,
            "apps.repository.refresh_failed",
            "app_repository",
            Some(&id),
            json!({"error": err}),
        )
        .await;
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPO-SIGNATURE",
            "仓库刷新失败，已保留旧缓存",
            err,
        ));
    }
    let (index_text, _) = fetched.unwrap();
    let index: Value = serde_json::from_str(&index_text).map_err(|_| {
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPO-SCHEMA",
            "仓库索引格式无效",
            "index.json 不是合法 JSON",
        )
    })?;
    let apps = index["apps"].as_array().ok_or_else(|| {
        ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPO-SCHEMA",
            "索引缺少 apps 数组",
            "index.json 必须包含 apps",
        )
    })?;
    let version = index["version"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(64)
        .collect::<String>();
    let now = iso_now();
    let mut tx = state.pool.begin().await.map_err(|_| internal(trace))?;
    let mut accepted = 0usize;
    let mut quarantined = 0usize;
    for app in apps {
        let key = app["app_key"].as_str().unwrap_or("").trim();
        let name = app["name"].as_str().unwrap_or("").trim();
        let version = app["version"].as_str().unwrap_or("").trim();
        if key.is_empty() || key.len() > 128 || name.is_empty() || version.is_empty() {
            continue;
        }
        let existing = sqlx::query(
            "SELECT id, signer_fingerprint FROM app_catalog WHERE repo_id = ? AND app_key = ?",
        )
        .bind(&id)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| internal(trace))?;
        let signer_changed = existing
            .as_ref()
            .is_some_and(|r| row_str(r, "signer_fingerprint") != signer_fp);
        let desc = app["description"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(500)
            .collect::<String>();
        let image = app["image"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(300)
            .collect::<String>();
        let compose = app["compose"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(200_000)
            .collect::<String>();
        let breaking = app["breaking"].as_bool().unwrap_or(false);
        let quarantined_flag = signer_changed || app["quarantined"].as_bool().unwrap_or(false);
        let reason = if signer_changed {
            Some("签名者与首次索引不一致，已隔离".to_string())
        } else {
            None
        };
        if quarantined_flag {
            quarantined += 1;
        } else {
            accepted += 1;
        }
        if existing.is_some() {
            sqlx::query("UPDATE app_catalog SET name = ?, version = CASE WHEN ? THEN version ELSE ? END, description = ?, image = ?, compose_yaml = ?, breaking = ?, quarantined = ?, quarantine_reason = ?, updated_at = ? WHERE repo_id = ? AND app_key = ?")
                .bind(name).bind(if quarantined_flag {1} else {0}).bind(version).bind(&desc).bind(&image).bind(&compose).bind(if breaking {1} else {0}).bind(&quarantined_flag).bind(&reason).bind(&now).bind(&id).bind(key).execute(&mut *tx).await.map_err(|_| internal(trace))?;
        } else {
            sqlx::query("INSERT INTO app_catalog (id, repo_id, app_key, name, version, description, image, compose_yaml, breaking, signer_fingerprint, quarantined, quarantine_reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(new_id()).bind(&id).bind(key).bind(name).bind(version).bind(&desc).bind(&image).bind(&compose).bind(if breaking {1} else {0}).bind(&signer_fp).bind(if quarantined_flag {1} else {0}).bind(&reason).bind(&now).bind(&now).execute(&mut *tx).await.map_err(|_| internal(trace))?;
        }
    }
    sqlx::query("UPDATE app_repositories SET enabled = 1, app_count = ?, index_version = ?, last_refresh_at = ?, status = 'ok', error = NULL, updated_at = ? WHERE id = ?")
        .bind((accepted + quarantined) as i64).bind(&version).bind(&now).bind(&now).bind(&id).execute(&mut *tx).await.map_err(|_| internal(trace))?;
    tx.commit().await.map_err(|_| internal(trace))?;
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.repository.refresh",
        "app_repository",
        Some(&id),
        json!({"accepted": accepted, "quarantined": quarantined, "index_version": version}),
    )
    .await;
    Ok(Json(
        json!({"refreshed": true, "accepted": accepted, "quarantined": quarantined, "index_version": version}),
    ))
}

pub async fn list_catalog(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    ctx: crate::auth::AuthContext,
) -> ApiResult<Json<Value>> {
    let trace = &req.0;
    require_cap(&ctx, trace, "monitor.read")?;
    let rows = sqlx::query("SELECT c.id, c.repo_id, c.app_key, c.name, c.version, c.description, c.image, c.breaking, c.quarantined, c.quarantine_reason, c.updated_at, r.name AS repo_name, r.kind AS repo_kind, p.id AS project_id, p.status AS project_status, p.catalog_version AS installed_version FROM app_catalog c JOIN app_repositories r ON r.id = c.repo_id LEFT JOIN compose_projects p ON p.name = c.app_key WHERE r.enabled = 1 ORDER BY c.name ASC").fetch_all(&state.pool).await.map_err(|_| internal(trace))?;
    let items: Vec<Value> = rows.into_iter().map(|r| {
        let version = row_str(&r,"version"); let installed = row_opt_str(&r,"installed_version");
        json!({"id": row_str(&r,"id"), "repo_id": row_str(&r,"repo_id"), "repo_name": row_str(&r,"repo_name"), "repo_kind": row_str(&r,"repo_kind"), "app_key": row_str(&r,"app_key"), "name": row_str(&r,"name"), "version": version, "installed_version": installed, "installed": r.try_get::<Option<String>,_>("project_id").unwrap_or(None).is_some(), "project_status": row_opt_str(&r,"project_status"), "update_available": installed.as_deref().is_some_and(|v| v != version), "description": row_str(&r,"description"), "image": row_str(&r,"image"), "breaking": r.try_get::<i64,_>("breaking").unwrap_or(0) != 0, "quarantined": r.try_get::<i64,_>("quarantined").unwrap_or(0) != 0, "quarantine_reason": row_opt_str(&r,"quarantine_reason"), "updated_at": row_str(&r,"updated_at")})
    }).collect();
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallReq {
    pub confirm: String,
}

pub async fn install_catalog_app(
    State(state): State<AppState>,
    Extension(req): Extension<RequestId>,
    headers: HeaderMap,
    ctx: crate::auth::AuthContext,
    AxPath(id): AxPath<String>,
    NasJson(body): NasJson<InstallReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let trace = &req.0;
    require_cap(&ctx, trace, "apps.manage")?;
    let row = sqlx::query("SELECT c.app_key, c.name, c.version, c.compose_yaml, c.image, c.breaking, c.quarantined FROM app_catalog c JOIN app_repositories r ON r.id = c.repo_id WHERE c.id = ? AND r.enabled = 1").bind(&id).fetch_optional(&state.pool).await.map_err(|_| internal(trace))?.ok_or_else(|| nf(trace))?;
    if row.try_get::<i64, _>("quarantined").unwrap_or(0) != 0 {
        return Err(ApiError::conflict(trace, "该应用已被隔离，不能安装或升级"));
    }
    if row.try_get::<i64, _>("breaking").unwrap_or(0) != 0 && body.confirm != "BREAKING" {
        return Err(ApiError::field(
            trace,
            "confirm",
            "破坏性升级需输入 BREAKING 确认",
        ));
    }
    let yaml = row_str(&row, "compose_yaml");
    let name = row_str(&row, "app_key");
    let catalog_version = row_str(&row, "version");
    let exists: Option<(String, String)> =
        sqlx::query("SELECT id, status FROM compose_projects WHERE name = ?")
            .bind(&name)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .map(|r| (row_str(&r, "id"), row_str(&r, "status")));
    if yaml.trim().is_empty() {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPO-APP",
            "仓库条目缺少 Compose 定义",
            "不能安装没有 compose 定义的应用",
        ));
    }
    if let Some(reason) = crate::apps_ext::compose_policy_violation(&yaml) {
        return Err(ApiError::new(
            trace,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-REPO-APP",
            "仓库应用定义不符合安全策略",
            reason,
        ));
    }
    if let Some((project_id, project_status)) = exists {
        let installed_version: Option<String> =
            sqlx::query_scalar("SELECT catalog_version FROM compose_projects WHERE id = ?")
                .bind(&project_id)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None)
                .flatten();
        if installed_version.as_deref() == Some(catalog_version.as_str()) {
            return Err(ApiError::conflict(trace, "该版本应用已安装"));
        }
        let dir = format!("/system-data/compose/{project_id}");
        priv_write_file(
            &state,
            &format!("{dir}/docker-compose.yml"),
            &yaml,
            0o600,
            trace,
        )
        .await?;
        let now = iso_now();
        sqlx::query("UPDATE compose_projects SET yaml = ?, catalog_key = ?, catalog_version = ?, updated_at = ? WHERE id = ?")
            .bind(&yaml).bind(&name).bind(&catalog_version).bind(&now).bind(&project_id).execute(&state.pool).await.map_err(|_| internal(trace))?;
        if project_status == "running" {
            let _ = crate::apps_ext::compose_action(
                State(state.clone()),
                Extension(req),
                headers.clone(),
                ctx.clone(),
                AxPath((project_id.clone(), "up".into())),
            )
            .await;
        }
        audit_action(&state, &headers, &ctx, "apps.catalog.upgrade", "compose_project", Some(&project_id), json!({"app_key": name, "from_version": installed_version, "to_version": catalog_version})).await;
        return Ok((
            StatusCode::OK,
            Json(
                json!({"id": project_id, "name": name, "upgraded": true, "version": catalog_version, "previous_version": installed_version}),
            ),
        ));
    }
    let res = super::apps_ext::create_compose(
        State(state.clone()),
        Extension(req),
        headers.clone(),
        ctx.clone(),
        NasJson(super::apps_ext::ComposeReq {
            name: name.clone(),
            yaml,
        }),
    )
    .await?;
    let project_id = res
        .1
        .0
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !project_id.is_empty() {
        let _ = sqlx::query(
            "UPDATE compose_projects SET catalog_key = ?, catalog_version = ? WHERE id = ?",
        )
        .bind(&name)
        .bind(&catalog_version)
        .bind(&project_id)
        .execute(&state.pool)
        .await;
    }
    audit_action(
        &state,
        &headers,
        &ctx,
        "apps.catalog.install",
        "compose_project",
        Some(&project_id),
        json!({"app_key": name, "version": catalog_version}),
    )
    .await;
    Ok((res.0, res.1))
}
