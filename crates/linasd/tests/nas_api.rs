use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, init_app, totp};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct T {
    _dir: TempDir,
    app: Router,
    state: AppState,
}
async fn boot() -> T {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let (app, state) = init_app(Config::for_test(data)).await.unwrap();
    T {
        _dir: dir,
        app,
        state,
    }
}

/// 测试环境没有常驻 linas-worker：模拟 worker 领取并执行队列中的 extract 任务。
async fn drain_extract_tasks(state: &AppState) {
    for _ in 0..4 {
        let claimed =
            linasd::task_queue::claim_next(state, "test-worker", Some(&["extract".to_string()]))
                .await
                .unwrap();
        let Some(task) = claimed else {
            break;
        };
        let _ = linasd::transfer::run_extract_public(state.clone(), &task.payload).await;
        linasd::task_queue::finish(state, &task.id, "completed", None)
            .await
            .unwrap();
    }
}
async fn req(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("linas_session={c}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let r = b
        .header(header::CONTENT_TYPE, "application/json")
        .body(match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("linas_session="))
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw":String::from_utf8_lossy(&bytes)}))
    };
    (status, v, cookie)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nas_core_api_smoke() {
    let t = boot().await;
    let (s,_,_c)=req(&t.app,Method::POST,"/api/v1/setup/owner",None,&[],Some(json!({"username":"alice","display_name":"Alice Owner","password":"Owner-Strong-Pass-2026"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, c) = req(
        &t.app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({"username":"alice","password":"Owner-Strong-Pass-2026","client_type":"web"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let cookie = c.unwrap();
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/setup",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let secret = b["secret"].as_str().unwrap();
    let step = (chrono::Utc::now().timestamp() as u64) / 30;
    let code = totp::code_at(secret, step).unwrap();
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/auth/mfa/totp/enable",
        Some(&cookie),
        &[],
        Some(json!({"code":code})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);

    for uri in [
        "/api/v1/dashboard/overview",
        "/api/v1/monitor/metrics",
        "/api/v1/alerts",
        "/api/v1/storage/overview",
        "/api/v1/storage/disks",
        "/api/v1/storage/disks/health",
        "/api/v1/storage/filesystem-health",
        "/api/v1/network/overview",
        "/api/v1/network/firewall",
        "/api/v1/network/management-access",
        "/api/v1/shares/protocol/status",
        "/api/v1/security/syslog",
        "/api/v1/updates/auto",
        "/api/v1/settings/auth-policy",
        "/api/v1/backup/targets",
        "/api/v1/backup/jobs",
        "/api/v1/security/overview",
        "/api/v1/security/tokens",
        "/api/v1/security/webhooks",
        "/api/v1/audit/events",
        "/api/v1/audit/verify",
        "/api/v1/system/tasks",
        "/api/v1/updates/status",
        "/api/v1/apps",
        "/api/v1/vms",
        "/api/v1/users",
    ] {
        let (s, b, _) = req(&t.app, Method::GET, uri, Some(&cookie), &[], None).await;
        assert_eq!(s, StatusCode::OK, "GET {uri} failed: {b}");
    }

    // 直接写入一个数据集用于文件操作测试（正常由 ZFS 模块创建）
    let ds_id = "019a0000-0000-7000-8000-000000000901";
    let mount = t._dir.path().join("dataset");
    std::fs::create_dir_all(&mount).unwrap();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES ('019a0000-0000-7000-8000-000000000900','tank','single','[\"/dev/vdb\"]','/mnt/tank','online',datetime('now'),datetime('now'))").execute(&t.state.pool).await.unwrap();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, compression, recordsize, sync_mode, atime, readonly, created_at, updated_at) VALUES (?, 'tank', 'docs', ?, 'lz4', '128K', 'standard', 0, 0, datetime('now'), datetime('now'))").bind(ds_id).bind(mount.to_string_lossy().to_string()).execute(&t.state.pool).await.unwrap();

    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/files/datasets",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"].as_array().unwrap().len(), 1);
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/mkdir",
        Some(&cookie),
        &[],
        Some(json!({"dataset_id":ds_id,"path":"","name":"photos"})),
    )
    .await;
    // POSIX 属主/ACL 同步依赖 linasd-priv 特权 D-Bus；CI 通用宿主未部署该服务时，
    // 明确跳过后续依赖特权的文件读写链路，而不是将其误报为业务代码回归。
    if s == StatusCode::SERVICE_UNAVAILABLE && b["code"] == "LINAS-DEP-001" {
        eprintln!("SKIP POSIX file assertions: linasd-priv D-Bus service unavailable on this host");
        return;
    }
    assert_eq!(s, StatusCode::CREATED, "{}", b);
    let upload = Request::builder()
        .method(Method::PUT)
        .uri(format!(
            "/api/v1/files/content?dataset_id={ds_id}&path=photos/hello.txt"
        ))
        .header(header::COOKIE, format!("linas_session={cookie}"))
        .body(Body::from("hello linas"))
        .unwrap();
    let resp = t.app.clone().oneshot(upload).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/files?dataset_id={ds_id}&path=photos"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"][0]["name"], "hello.txt");
    let dl = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/files/content?dataset_id={ds_id}&path=photos/hello.txt"
        ))
        .header(header::COOKIE, format!("linas_session={cookie}"))
        .header(header::RANGE, "bytes=0-4")
        .body(Body::empty())
        .unwrap();
    let resp = t.app.clone().oneshot(dl).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"hello");
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/delete",
        Some(&cookie),
        &[],
        Some(json!({"dataset_id":ds_id,"path":"photos/hello.txt"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/files/trash?dataset_id={ds_id}"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"].as_array().unwrap().len(), 1);
    let tid = b["items"][0]["id"].as_str().unwrap().to_string();
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/trash/restore",
        Some(&cookie),
        &[],
        Some(json!({"dataset_id":ds_id,"trash_id":tid})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert!(mount.join("photos/hello.txt").exists());

    // 文件请求：创建 → 公开信息 → 扩展名拦截 → 重名自动改名 → 配额用尽
    let (s,b,_)=req(&t.app,Method::POST,"/api/v1/file-requests",Some(&cookie),&[],Some(json!({
        "dataset_id":ds_id,"subpath":"photos","inbox":"收件箱","title":"收集文档","description":"请上传纯文本",
        "password":"Request-Pass-123","expires_in_days":7,"max_files":2,"max_total_bytes":1048576,"allowed_extensions":["txt"]
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{}", b);
    let fr_id = b["id"].as_str().unwrap().to_string();
    let slug = b["slug"].as_str().unwrap().to_string();
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/public/file-requests/{slug}"),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["item"]["remaining_files"], 2);
    assert_eq!(b["active"], true);
    let mk_upload = |name: &str, data: &str, pass: Option<&str>| {
        let mut r = Request::builder().method(Method::POST).uri(format!(
            "/api/v1/public/file-requests/{slug}/files?name={name}"
        ));
        if let Some(p) = pass {
            r = r.header("x-request-password", p);
        }
        r.header(header::CONTENT_LENGTH, data.len().to_string())
            .body(Body::from(data.to_string()))
            .unwrap()
    };
    let resp = t
        .app
        .clone()
        .oneshot(mk_upload("report.exe", "bad", Some("Request-Pass-123")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let resp = t
        .app
        .clone()
        .oneshot(mk_upload("note.txt", "first", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = t
        .app
        .clone()
        .oneshot(mk_upload("note.txt", "first", Some("Request-Pass-123")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let resp = t
        .app
        .clone()
        .oneshot(mk_upload("note.txt", "second", Some("Request-Pass-123")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert!(mount.join("photos/收件箱/note.txt").exists());
    assert!(mount.join("photos/收件箱/note (1).txt").exists());
    let resp = t
        .app
        .clone()
        .oneshot(mk_upload("third.txt", "third", Some("Request-Pass-123")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::GONE);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/file-requests",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"][0]["received_files"], 2);
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/file-requests/{fr_id}/revoke"),
        Some(&cookie),
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/public/file-requests/{slug}"),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["active"], false);
    assert_eq!(b["item"]["state"], "revoked");

    // ZIP 安全解压：正常解压 + 拒绝越界条目
    let zip_path = mount.join("photos/bundle.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut z = zip::ZipWriter::new(f);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        z.start_file("inside/ok.txt", opt).unwrap();
        std::io::Write::write_all(&mut z, b"zip-content").unwrap();
        z.finish().unwrap();
    }
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/files/extract",
        Some(&cookie),
        &[],
        Some(json!({"dataset_id":ds_id,"path":"photos/bundle.zip","dest":"photos/unzipped"})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{}", b);
    drain_extract_tasks(&t.state).await;
    assert_eq!(
        std::fs::read(mount.join("photos/unzipped/inside/ok.txt")).unwrap(),
        b"zip-content"
    );

    // 诊断包：脱敏、记录、列表、下载与删除
    let red = linasd::security::redact_diagnostic_text(
        "password=hunter2 Authorization: Bearer eyJhbGciOi phone=13812345678 id=330702199001011234 mail=alice@example.com",
    );
    assert!(!red.contains("hunter2"), "{red}");
    assert!(!red.contains("eyJhbGciOi"), "{red}");
    assert!(!red.contains("13812345678"), "{red}");
    assert!(!red.contains("330702199001011234"), "{red}");
    assert!(!red.contains("alice@"), "{red}");
    let resp = t
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/system/diagnostics")
                .header(header::COOKIE, format!("linas_session={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let pkg = resp
        .headers()
        .get("x-linas-package-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let _ = resp.into_body().collect().await.unwrap();
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/system/diagnostics/packages",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"].as_array().unwrap().len(), 1);
    let dl = t
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/system/diagnostics/packages/{pkg}/download"
                ))
                .header(header::COOKIE, format!("linas_session={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    let (s, b, _) = req(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/system/diagnostics/packages/{pkg}"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/system/diagnostics/packages",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"].as_array().unwrap().len(), 0);

    // API 令牌：默认策略要求有效期；创建后可无 Cookie 访问
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/security/tokens",
        Some(&cookie),
        &[],
        Some(json!({"name":"no-expiry"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{}", b);
    let exp = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/security/tokens",
        Some(&cookie),
        &[],
        Some(json!({"name":"smoke","expires_at":exp})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", b);
    let token = b["token"].as_str().unwrap().to_string();
    let auth = format!("Bearer {token}");
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/dashboard/overview",
        None,
        &[("authorization", auth.as_str())],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    // 审计哈希链在写入新事件后仍然完整
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["valid"], true, "{}", b);
    assert_eq!(b["hmac_enabled"], true, "{}", b);

    // 防火墙：封禁/拒绝规则必须早于默认服务放行，IPv6 来源必须使用 ip6 saddr
    sqlx::query("INSERT INTO firewall_rules (id,name,family,action,protocol,port_start,port_end,source,enabled,priority,created_at,updated_at) VALUES ('019a0000-0000-7000-8000-000000000970','ban','inet','drop','any',NULL,NULL,'203.0.113.9',1,1,datetime('now'),datetime('now')),('019a0000-0000-7000-8000-000000000971','v6','inet6','accept','tcp',443,NULL,'2001:db8::/32',1,50,datetime('now'),datetime('now'))").execute(&t.state.pool).await.unwrap();
    let fw = linasd::network::render_firewall(&t.state, "test")
        .await
        .unwrap();
    let drop_pos = fw
        .find("ip saddr 203.0.113.9 drop")
        .expect("ban rule missing");
    let service_pos = fw.find("tcp dport { 22,").expect("service accept missing");
    assert!(
        drop_pos < service_pos,
        "firewall user rules must render before default service accepts"
    );
    assert!(
        fw.contains("meta nfproto ipv6 ip6 saddr 2001:db8::/32 tcp dport 443 accept"),
        "IPv6 source rule must use ip6 saddr"
    );

    // F-48：DLNA 客户端白名单校验与 nftables 暴露规则
    assert!(!linasd::network::valid_client_cidr("0.0.0.0/0"));
    assert!(linasd::network::valid_client_cidr("192.168.50.0/24"));
    sqlx::query("INSERT INTO system_settings (id,key,value,sensitive,updated_by,updated_at,version) VALUES ('019a0000-0000-7000-8000-000000000980','media.dlna',?,0,'alice',datetime('now'),1) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(json!({"enabled":true,"port":8200,"library_ids":["l"],"user_groups":["g"],"allowed_clients":["192.168.50.0/24"]}).to_string()).execute(&t.state.pool).await.unwrap();
    let fw_dlna = linasd::network::render_firewall(&t.state, "test")
        .await
        .unwrap();
    assert!(
        fw_dlna.contains("ip saddr { 192.168.50.0/24 } udp dport { 1900, 8200 } accept"),
        "DLNA SSDP/HTTP UDP rule missing"
    );
    assert!(
        fw_dlna.contains("ip saddr { 192.168.50.0/24 } tcp dport 8200 accept"),
        "DLNA HTTP TCP rule missing"
    );
    sqlx::query("DELETE FROM system_settings WHERE key='media.dlna'")
        .execute(&t.state.pool)
        .await
        .unwrap();

    // A-98：更新状态暴露回滚可用性；更新前自动配置快照保留最近 3 份且不含敏感列
    let (s, upd, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/updates/status",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", upd);
    assert_eq!(upd["rollback_available"], false);
    assert!(upd["boot_files"]["A"].is_array());
    let mut latest_snap = "".to_string();
    for _ in 0..4 {
        let snap = linasd::config_backup::create_update_snapshot(&t.state, "alice")
            .await
            .unwrap();
        assert_eq!(snap["include_sensitive"], false);
        latest_snap = snap["id"].as_str().unwrap().to_string();
    }
    let active_snaps: i64 = sqlx::query_scalar(
        "SELECT COUNT(1) FROM config_backups WHERE kind='update' AND status!='deleted'",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert_eq!(active_snaps, 3);
    let meta: String = sqlx::query_scalar(
        "SELECT meta_json FROM config_backups WHERE kind='update' AND status!='deleted' LIMIT 1",
    )
    .fetch_one(&t.state.pool)
    .await
    .unwrap();
    assert!(meta.contains("\"include_sensitive\":false"));
    // 手动更新回滚回灌非敏感快照：恢复非敏感配置，同时必须保留当前密码哈希等敏感列。
    let pw_before: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE username='alice'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert!(pw_before.as_deref().unwrap_or("").len() > 10);
    sqlx::query("UPDATE users SET display_name='Changed After Snapshot' WHERE username='alice'")
        .execute(&t.state.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO system_settings (id,key,value,sensitive,updated_by,updated_at,version) VALUES ('019a0000-0000-7000-8000-000000000990','smoke.temp','changed',0,'alice',datetime('now'),1)").execute(&t.state.pool).await.unwrap();
    let restored = linasd::config_backup::restore_update_snapshot(&t.state, &latest_snap)
        .await
        .unwrap();
    assert_eq!(restored["snapshot_id"], latest_snap);
    assert_eq!(restored["sensitive_columns_preserved"], true);
    let pw_after: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE username='alice'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(
        pw_before, pw_after,
        "非敏感配置快照回灌不得清空用户密码哈希"
    );
    let display: String =
        sqlx::query_scalar("SELECT display_name FROM users WHERE username='alice'")
            .fetch_one(&t.state.pool)
            .await
            .unwrap();
    assert_eq!(display, "Alice Owner");
    let temp: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key='smoke.temp'")
            .fetch_optional(&t.state.pool)
            .await
            .unwrap();
    assert!(temp.is_none(), "快照回灌应恢复 system_settings 到快照时点");

    // 快照策略能通过池名关联到数据集（修复前 join p.id=d.pool_id 会误报数据集不存在）
    let (s,b,_)=req(&t.app,Method::POST,"/api/v1/storage/snapshot-policies",Some(&cookie),&[],Some(json!({"dataset_id":ds_id,"name_prefix":"auto","schedule":"daily","keep":7,"enabled":true}))).await;
    assert_eq!(s, StatusCode::CREATED, "{}", b);

    // 本地用户创建（测试环境无 D-Bus 特权代理，DB 记录应创建成功并如实返回未同步）
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/users",
        Some(&cookie),
        &[],
        Some(json!({"username":"bob","display_name":"Bob User","role":"user"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", b);
    assert_eq!(b["username"], "bob");
    let bob_id = b["id"].as_str().unwrap().to_string();
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        &format!("/api/v1/users/{bob_id}"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let ver = b["version"].as_i64().unwrap();
    let (s, b, _) = req(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{bob_id}"),
        Some(&cookie),
        &[("If-Match", &ver.to_string())],
        Some(json!({"quota_bytes":10737418240i64})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["quota_bytes"], 10737418240i64);
    assert_eq!(b["display_name"], "Bob User");
    let (s, b, _) = req(
        &t.app,
        Method::PATCH,
        &format!("/api/v1/users/{bob_id}"),
        Some(&cookie),
        &[("If-Match", &(ver + 1).to_string())],
        Some(json!({"quota_bytes":-1i64})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{}", b);

    // 媒体业务已收敛到独立媒体应用（media_apps.rs 覆盖歌单/收藏/进度/相册/外链）；主进程旧双栈路由必须全部 404
    for (method, uri) in [
        (Method::GET, "/api/v1/media/photos?favorite=1"),
        (Method::POST, "/api/v1/media/playlists"),
        (Method::POST, "/api/v1/media/libraries"),
        (Method::GET, "/api/v1/media/duplicates?threshold=90"),
        (Method::GET, "/api/v1/media/albums"),
    ] {
        let body = if method == Method::GET {
            None
        } else {
            Some(json!({}))
        };
        let (s, _, _) = req(&t.app, method, uri, Some(&cookie), &[], body).await;
        assert_eq!(
            s,
            StatusCode::NOT_FOUND,
            "legacy main media route must be removed: {uri}"
        );
    }

    // 安全事件去重、确认/解决与远程介质退役拒绝
    linasd::incidents::record_security_event(
        &t.state,
        "AUTH_SPRAY",
        "critical",
        "测试事件",
        "198.51.100.20",
        json!({"source_ip":"198.51.100.20","audit_event_ids":[]}),
    )
    .await;
    linasd::incidents::record_security_event(
        &t.state,
        "AUTH_SPRAY",
        "critical",
        "测试事件",
        "198.51.100.20",
        json!({"source_ip":"198.51.100.20","audit_event_ids":["e1"]}),
    )
    .await;
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/security/incidents",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["items"].as_array().unwrap().len(), 1);
    assert_eq!(b["items"][0]["occurrence_count"], 2);
    let inc = b["items"][0]["id"].as_str().unwrap().to_string();
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/security/incidents/{inc}/ack"),
        Some(&cookie),
        &[],
        Some(json!({"note":"正在核查"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        &format!("/api/v1/security/incidents/{inc}/resolve"),
        Some(&cookie),
        &[],
        Some(json!({"note":"已确认来源","false_positive":false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s,b,_)=req(&t.app,Method::POST,"/api/v1/system/retire",Some(&cookie),&[],Some(json!({"disk":"sdz","method":"overwrite","password":"Owner-Strong-Pass-2026","confirm":"RETIRE sdz"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{}", b);
    assert_eq!(b["code"], "LINAS-LOCAL-ONLY");

    // A-93/D-21：维护窗口多窗口、站内通知落库、维护静音与安全事件穿透
    let now_utc = chrono::Utc::now();
    let (s,b,_)=req(&t.app,Method::POST,"/api/v1/system/maintenance/windows",Some(&cookie),&[],Some(json!({
        "name":"存储维护","start_at":(now_utc-chrono::Duration::minutes(5)).to_rfc3339(),"end_at":(now_utc+chrono::Duration::minutes(40)).to_rfc3339(),"scope":"storage","reason":"磁盘维护"
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{}", b);
    let mw_id = b["id"].as_str().unwrap().to_string();
    linasd::ops_ext::notify_event_categorized(
        &t.state,
        "warning",
        "storage",
        Some("smoke:storage-maint"),
        Some("system"),
        Some("rootfs"),
        "存储告警测试",
        "维护窗口内的存储告警",
    )
    .await;
    linasd::ops_ext::notify_event_categorized(
        &t.state,
        "warning",
        "storage",
        Some("smoke:storage-maint"),
        Some("system"),
        Some("rootfs"),
        "存储告警测试",
        "重复事件",
    )
    .await;
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/notifications/messages?limit=50",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let items = b["items"].as_array().unwrap();
    assert_eq!(
        items
            .iter()
            .filter(|n| n["title"] == "存储告警测试")
            .count(),
        1,
        "同 dedupe_key 15 分钟内应合并"
    );
    let muted = items.iter().find(|n| n["title"] == "存储告警测试").unwrap();
    assert_eq!(muted["muted_by_maintenance"], mw_id);
    let (s,b,_)=req(&t.app,Method::POST,"/api/v1/system/maintenance/windows",Some(&cookie),&[],Some(json!({
        "name":"全量维护","start_at":(now_utc-chrono::Duration::minutes(2)).to_rfc3339(),"end_at":(now_utc+chrono::Duration::minutes(35)).to_rfc3339(),"scope":"all","reason":"全量演练"
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{}", b);
    assert!(
        (b["warnings"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)),
        "重叠维护窗口应给出提示"
    );
    let mw_all = b["id"].as_str().unwrap().to_string();
    linasd::incidents::record_security_event(
        &t.state,
        "AUTH_SPRAY",
        "critical",
        "维护期间安全事件穿透",
        "198.51.100.77",
        json!({"source_ip":"198.51.100.77","audit_event_ids":["e9"]}),
    )
    .await;
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/notifications/messages?limit=50",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let sec = b["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["title"] == "维护期间安全事件穿透")
        .cloned()
        .expect("安全事件站内通知缺失");
    assert!(
        sec["muted_by_maintenance"].is_null(),
        "critical 安全事件必须穿透维护窗口"
    );
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/system/modes",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert!(
        b["maintenance_windows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["id"] == mw_all.as_str())
    );
    assert_eq!(b["active_maintenance"]["id"], mw_id);
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/system/maintenance/emergency-mute",
        Some(&cookie),
        &[],
        Some(json!({"reason":"故障处置"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::POST,
        "/api/v1/notifications/messages/read-all",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/notifications/messages?unread=1",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["unread_count"], 0);
    let (s, b, _) = req(
        &t.app,
        Method::DELETE,
        &format!("/api/v1/system/maintenance/windows/{mw_id}"),
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);

    // 签名仓库校验与审计链仍完整
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/apps/repositories",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    let (s,b,_)=req(&t.app,Method::POST,"/api/v1/apps/repositories",Some(&cookie),&[],Some(json!({"name":"bad","url":"https://user:pass@example.com/index.json","pubkey_pem":"x","confirmed_fingerprint":"x"}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{}", b);
    let (s, b, _) = req(
        &t.app,
        Method::GET,
        "/api/v1/audit/verify",
        Some(&cookie),
        &[],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", b);
    assert_eq!(b["valid"], true, "{}", b);
    assert_eq!(b["hmac_enabled"], true, "{}", b);
}
