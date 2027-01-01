//! 核心用户旅程端到端门禁。
//!
//! 单一事实源是 `journeys_manifest.json`：本文件按清单逐条驱动控制面 API，
//! 断言每一步的状态码、跨旅程不变量，并对标了 `perf.budget_ms` 的步骤做性能门禁。
//!
//! 设计约束：
//! - 只走真实 HTTP 契约（`init_app` 出来的 Router + `oneshot`），不 mock 业务层；
//! - 密码哈希主导的步骤不设性能预算（生产 Argon2 64MiB/3 轮，CI 低成本 8MiB/1 轮，不可比）；
//! - 依赖 `linasd-priv` 特权服务、宿主未部署的链路按清单 `degrade_on` 降级，不误报为业务回归；
//! - 每一步都有 120s 墙钟上限：卡住的步骤记为一条可定位的失败，不会把整条旅程拖成整体挂死；
//! - 性能硬预算来自清单（评审可见），漂移基线来自 `journey_perf_baseline.json`（仅本地比对）。

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use linasd::{AppState, config::Config, init_app, totp};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tower::ServiceExt;

const MANIFEST: &str = include_str!("journeys_manifest.json");
const BASELINE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/journey_perf_baseline.json");

/// 单个步骤的墙钟上限。远高于任何一步的性能预算（最大 2500ms），
/// 但远低于整个二进制 420s 的 CI 上限：卡住的步骤必须变成一条可定位的失败，
/// 而不是把整条旅程拖成"整体挂死"。
///
/// 取 120s 是因为最慢的一步是 J01 的 setup/owner：它会在事务提交后串行同步
/// POSIX 身份、OS 口令与组定义，三段都要过特权代理。当宿主没有 linasd-priv 时，
/// 首次调用会等满单次超时（45s），后续调用被快速失败窗口短路，因此该步最坏
/// 约 45s——120s 留足了 2.7 倍余量，同时仍远低于二进制级 420s 上限。
const STEP_TIMEOUT_SECS: u64 = 120;

const OWNER_USER: &str = "alice";
const OWNER_PASS: &str = "Owner-Strong-Pass-2026";
const MEMBER_USER: &str = "bob";
const MEMBER_PASS: &str = "Member-Strong-Pass-2026";
const GROUP_NAME: &str = "journey-team";
const DS_ID: &str = "019a0000-0000-7000-8000-000000000901";
const WORKDIR: &str = "photos";

// ---------------------------------------------------------------- 清单结构

#[derive(Debug, Deserialize)]
struct Manifest {
    version: u32,
    journeys: Vec<Journey>,
}

#[derive(Debug, Deserialize)]
struct Journey {
    id: String,
    title: String,
    intent: String,
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize, Clone)]
struct Step {
    op: String,
    method: String,
    path: String,
    /// 期望状态码：数字（精确）或字符串（"2xx" 前缀匹配）。
    expect: Value,
    /// "owner"（默认）/ "none" / "pending"（MFA 待验证的临时会话）。
    #[serde(default = "default_auth")]
    auth: String,
    /// 性能门禁预算；缺省表示该步骤不参与性能门禁。
    #[serde(default)]
    perf: Option<Perf>,
    /// 命中这些错误码即把本旅程标记为降级并跳过其余步骤。
    #[serde(default)]
    degrade_on: Vec<String>,
}

fn default_auth() -> String {
    "owner".into()
}

#[derive(Debug, Deserialize, Clone)]
struct Perf {
    budget_ms: u64,
}

#[derive(Debug, Deserialize)]
struct Baseline {
    #[serde(default)]
    tolerance_ratio: f64,
    /// 漂移判定的绝对下限（毫秒）。控制面读接口在 CI runner 上实测只有 0–60ms，
    /// 纯倍率阈值会紧到必然误报；加上绝对下限后，仍能抓住"从 30ms 劣化到 500ms"
    /// 这类真实回归，又不会被毫秒级噪声打穿。
    #[serde(default = "default_min_slack_ms")]
    min_slack_ms: u64,
    #[serde(default)]
    steps: BTreeMap<String, u64>,
}

fn default_min_slack_ms() -> u64 {
    250
}

fn manifest() -> Manifest {
    serde_json::from_str(MANIFEST).expect("journeys_manifest.json must be valid JSON")
}

// ---------------------------------------------------------------- 测试装置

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

/// 造一个可用数据集：真实部署里由 ZFS 模块创建，测试环境直接落库。
async fn seed_dataset(t: &T) {
    let mount = t._dir.path().join("dataset");
    std::fs::create_dir_all(&mount).unwrap();
    sqlx::query("INSERT INTO storage_pools (id, name, topology, devices_json, mountpoint, status, created_at, updated_at) VALUES ('019a0000-0000-7000-8000-000000000900','tank','single','[\"/dev/vdb\"]','/mnt/tank','online',datetime('now'),datetime('now'))")
        .execute(&t.state.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO storage_datasets (id, pool_id, name, mount_path, compression, recordsize, sync_mode, atime, readonly, created_at, updated_at) VALUES (?, 'tank', 'docs', ?, 'lz4', '128K', 'standard', 0, 0, datetime('now'), datetime('now'))")
        .bind(DS_ID)
        .bind(mount.to_string_lossy().to_string())
        .execute(&t.state.pool)
        .await
        .unwrap();
}

/// 请求体形态：GET 不带体，写接口走 JSON，文件写入走原始字节。
enum Payload {
    None,
    Json(Value),
    Text(String),
}

async fn req(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    payload: Payload,
) -> (StatusCode, Value, Option<String>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("linas_session={c}"));
    }
    let body = match payload {
        Payload::None => Body::empty(),
        Payload::Json(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        Payload::Text(t) => {
            b = b.header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
            Body::from(t)
        }
    };
    let r = b.body(body).unwrap();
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
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, v, cookie)
}

// ---------------------------------------------------------------- 运行上下文

#[derive(Default)]
struct Ctx {
    owner_cookie: Option<String>,
    pending_cookie: Option<String>,
    user_id: Option<String>,
    group_id: Option<String>,
    totp_secret: Option<String>,
    totp_enroll_step: u64,
    trash_id: Option<String>,
    responses: BTreeMap<String, Value>,
}

impl Ctx {
    fn resp(&self, op: &str) -> &Value {
        static NULL: Value = Value::Null;
        self.responses.get(op).unwrap_or(&NULL)
    }
}

/// 把清单里的抽象步骤翻译成具体 URI 与请求体，并把上一步的产物注入下一步。
fn build(step: &Step, ctx: &mut Ctx) -> (String, Payload) {
    let path = step
        .path
        .replace("{group_id}", ctx.group_id.as_deref().unwrap_or(""))
        .replace("{user_id}", ctx.user_id.as_deref().unwrap_or(""));
    let payload = match step.op.as_str() {
        "setup_owner" => Payload::Json(json!({
            "username": OWNER_USER,
            "display_name": "Alice Owner",
            "password": OWNER_PASS,
        })),
        "login" | "login_mfa" => Payload::Json(json!({
            "username": OWNER_USER,
            "password": OWNER_PASS,
            "client_type": "web",
        })),
        "totp_enable" => {
            let secret = ctx.totp_secret.clone().expect("totp secret captured");
            // 用当前时间步的前一步完成注册：服务端允许 ±1 窗口，但会把 last_step 记为注册步，
            // 后续验证用更大的时间步即可，避免测试耗时跨 30 秒边界导致偶发失败。
            let step_no = ((chrono::Utc::now().timestamp() as u64) / 30).saturating_sub(1);
            ctx.totp_enroll_step = step_no;
            let code = totp::code_at(&secret, step_no).unwrap();
            Payload::Json(json!({ "code": code }))
        }
        "mfa_verify" => {
            let secret = ctx.totp_secret.clone().expect("totp secret captured");
            let now_step = (chrono::Utc::now().timestamp() as u64) / 30;
            let step_no = now_step.max(ctx.totp_enroll_step + 1);
            let code = totp::code_at(&secret, step_no).unwrap();
            Payload::Json(json!({ "code": code }))
        }
        "reverify" => Payload::Json(json!({ "password": OWNER_PASS })),
        "user_create" => Payload::Json(json!({
            "username": MEMBER_USER,
            "display_name": "Bob Member",
            "password": MEMBER_PASS,
            "role": "user",
        })),
        "group_create" => Payload::Json(json!({
            "name": GROUP_NAME,
            "description": "核心用户旅程测试组",
        })),
        "group_add_member" => Payload::Json(json!({
            "user_id": ctx.user_id.clone().unwrap_or_default(),
        })),
        "files_mkdir" => Payload::Json(json!({
            "dataset_id": DS_ID,
            "path": "",
            "name": WORKDIR,
        })),
        "files_write" => Payload::Text("hello linas".to_string()),
        "files_delete" => Payload::Json(json!({
            "dataset_id": DS_ID,
            "path": format!("{WORKDIR}/hello.txt"),
        })),
        "files_trash_restore" => Payload::Json(json!({
            "dataset_id": DS_ID,
            "trash_id": ctx.trash_id.clone().unwrap_or_default(),
        })),
        _ => Payload::None,
    };
    // 带查询串的读接口与文件内容写入
    let uri = match step.op.as_str() {
        "files_write" => format!("/api/v1/files/content?dataset_id={DS_ID}&path={WORKDIR}/hello.txt"),
        "files_list" => format!("/api/v1/files?dataset_id={DS_ID}&path={WORKDIR}"),
        "files_trash" => format!("/api/v1/files/trash?dataset_id={DS_ID}"),
        _ => path,
    };
    (uri, payload)
}

/// 从响应里提取下一步需要的产物。
fn capture(step: &Step, body: &Value, cookie: Option<String>, ctx: &mut Ctx) {
    ctx.responses.insert(step.op.clone(), body.clone());
    match step.op.as_str() {
        "login" => {
            if let Some(c) = cookie {
                ctx.owner_cookie = Some(c);
            }
        }
        "login_mfa" => {
            if let Some(c) = cookie {
                ctx.pending_cookie = Some(c);
            }
        }
        "mfa_verify" => {
            if let Some(c) = cookie {
                ctx.owner_cookie = Some(c);
                ctx.pending_cookie = None;
            }
        }
        "logout" => {
            ctx.owner_cookie = None;
        }
        "totp_setup" => {
            if let Some(s) = body["secret"].as_str() {
                ctx.totp_secret = Some(s.to_string());
            }
        }
        "user_create" => {
            if let Some(id) = body["id"].as_str() {
                ctx.user_id = Some(id.to_string());
            }
        }
        "group_create" => {
            if let Some(id) = body["id"].as_str() {
                ctx.group_id = Some(id.to_string());
            }
        }
        "files_trash" => {
            if let Some(items) = body["items"].as_array() {
                if let Some(first) = items.first() {
                    if let Some(id) = first["id"].as_str() {
                        ctx.trash_id = Some(id.to_string());
                    }
                }
            }
        }
        _ => {}
    }
}

fn expect_matches(expect: &Value, status: StatusCode) -> bool {
    match expect {
        Value::Number(n) => n
            .as_u64()
            .map(|want| want == status.as_u16() as u64)
            .unwrap_or(false),
        Value::String(s) => s
            .strip_suffix("xx")
            .map(|prefix| status.as_u16().to_string().starts_with(prefix))
            .unwrap_or(false),
        _ => false,
    }
}

fn err_code(body: &Value) -> Option<&str> {
    body["code"].as_str()
}

// ---------------------------------------------------------------- 门禁主体

struct Failure {
    scope: String,
    detail: String,
}

struct PerfRecord {
    key: String,
    op: String,
    path: String,
    ms: u128,
    budget_ms: u64,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_user_journeys() {
    let m = manifest();
    let t = boot().await;
    seed_dataset(&t).await;

    let mut ctx = Ctx::default();
    let mut failures: Vec<Failure> = Vec::new();
    let mut perf: Vec<PerfRecord> = Vec::new();
    let mut degraded: Vec<String> = Vec::new();
    let mut ran_steps = 0usize;

    for journey in &m.journeys {
        let mut skip_rest = false;
        for step in &journey.steps {
            if skip_rest {
                continue;
            }
            let method = Method::from_bytes(step.method.as_bytes())
                .unwrap_or_else(|_| panic!("bad method {}", step.method));
            let (uri, payload) = build(step, &mut ctx);
            let cookie = match step.auth.as_str() {
                "none" => None,
                "pending" => ctx.pending_cookie.clone(),
                _ => ctx.owner_cookie.clone(),
            };

            let started = Instant::now();
            // 单步超时：卡住的步骤记为一次可定位的失败，而不是让整条旅程挂到二进制超时。
            let (status, resp_body, new_cookie) = match tokio::time::timeout(
                Duration::from_secs(STEP_TIMEOUT_SECS),
                req(&t.app, method, &uri, cookie.as_deref(), payload),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    ran_steps += 1;
                    failures.push(Failure {
                        scope: format!("{}/{}", journey.id, step.op),
                        detail: format!(
                            "{} {} 在 {}s 内没有返回（步骤超时，疑似外部依赖阻塞）",
                            step.method, uri, STEP_TIMEOUT_SECS
                        ),
                    });
                    continue;
                }
            };
            let ms = started.elapsed().as_millis();

            // 降级判定：命中清单允许的错误码即跳过本旅程余下步骤，不算业务回归。
            let code = err_code(&resp_body);
            let allow_degrade = code
                .map(|c| step.degrade_on.iter().any(|d| d == c))
                .unwrap_or(false);
            if allow_degrade {
                skip_rest = true;
                degraded.push(format!(
                    "{}/{} ({})",
                    journey.id,
                    step.op,
                    code.unwrap_or("unknown")
                ));
                continue;
            }

            ran_steps += 1;
            capture(step, &resp_body, new_cookie, &mut ctx);

            if !expect_matches(&step.expect, status) {
                failures.push(Failure {
                    scope: format!("{}/{}", journey.id, step.op),
                    detail: format!(
                        "{} {} -> HTTP {}（期望 {}），响应：{}",
                        step.method,
                        uri,
                        status.as_u16(),
                        step.expect,
                        truncate(&resp_body.to_string(), 400)
                    ),
                });
                continue;
            }

            if let Some(p) = &step.perf {
                perf.push(PerfRecord {
                    key: format!("{}/{}", journey.id, step.op),
                    op: step.op.clone(),
                    path: uri.clone(),
                    ms,
                    budget_ms: p.budget_ms,
                });
            }
        }
    }

    // ---- 跨旅程不变量 ----
    check_invariants(&ctx, &degraded, &mut failures);

    // ---- 性能硬预算（清单驱动，任何环境都生效）----
    for r in &perf {
        if r.ms > r.budget_ms as u128 {
            failures.push(Failure {
                scope: format!("perf/{}", r.key),
                detail: format!(
                    "{} {} 耗时 {}ms，超出预算 {}ms",
                    r.op, r.path, r.ms, r.budget_ms
                ),
            });
        }
    }

    // ---- 性能漂移基线（仅本地比对；CI 负载噪声大，只看硬预算）----
    let baseline_path = std::path::Path::new(BASELINE_PATH);
    let baseline: Option<Baseline> = std::fs::read_to_string(baseline_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let in_ci = std::env::var("CI").is_ok_and(|v| !v.is_empty() && v != "0");
    if let Some(b) = &baseline {
        if !in_ci {
            let ratio = if b.tolerance_ratio > 0.0 {
                b.tolerance_ratio
            } else {
                4.0
            };
            for r in &perf {
                if let Some(base) = b.steps.get(&r.key) {
                    let slack = b.min_slack_ms as u128;
                    let limit = ((*base as f64 * ratio) as u128).max(*base as u128 + slack);
                    if r.ms > limit {
                        failures.push(Failure {
                            scope: format!("perf-drift/{}", r.key),
                            detail: format!(
                                "{} {} 耗时 {}ms，超过基线 {}ms 的 {:.1} 倍与 {}ms 绝对下限中的较大者（{}ms）",
                                r.op, r.path, r.ms, base, ratio, slack, limit
                            ),
                        });
                    }
                }
            }
        }
    }
    if std::env::var("LINAS_UPDATE_PERF_BASELINE").is_ok_and(|v| v == "1") {
        let mut steps = BTreeMap::new();
        for r in &perf {
            steps.insert(r.key.clone(), r.ms as u64);
        }
        let out = json!({
            "version": 1,
            "updated_at": chrono::Utc::now().to_rfc3339(),
            "tolerance_ratio": 4.0,
            "min_slack_ms": default_min_slack_ms(),
            "steps": steps,
        });
        if let Err(e) = std::fs::write(baseline_path, format!("{}\n", pretty(&out))) {
            eprintln!("写入性能基线失败：{e}");
        } else {
            eprintln!("已更新性能基线：{}", baseline_path.display());
        }
    }

    eprintln!(
        "核心用户旅程：{} 个旅程 / {} 步执行 / {} 步降级跳过 / {} 个性能采样",
        m.journeys.len(),
        ran_steps,
        degraded.len(),
        perf.len()
    );
    for d in &degraded {
        eprintln!("DEGRADED {d}");
    }
    for r in &perf {
        eprintln!("PERF {:<24} {:>6}ms (预算 {}ms)", r.key, r.ms, r.budget_ms);
    }

    if !failures.is_empty() {
        let mut msg = format!("核心用户旅程门禁失败（{} 项）：\n", failures.len());
        for f in &failures {
            msg.push_str(&format!("  - [{}] {}\n", f.scope, f.detail));
        }
        panic!("{msg}");
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n).collect();
        out.push('…');
        out
    }
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

/// 记一条不变量失败。用普通函数而不是闭包，避免闭包捕获 `&mut Vec` 带来的借用歧义。
fn fail(failures: &mut Vec<Failure>, name: &str, cond: bool, detail: String) {
    if !cond {
        failures.push(Failure {
            scope: format!("invariant/{name}"),
            detail,
        });
    }
}

/// 跨旅程不变量：旅程之间的状态传递必须真的成立。
fn check_invariants(ctx: &Ctx, degraded: &[String], failures: &mut Vec<Failure>) {
    let journey_degraded = |id: &str| {
        degraded
            .iter()
            .any(|d| d.split('/').next() == Some(id))
    };

    // J01：装机后属主存在，登录拿到的是属主会话
    // account/profile 与 auth/me 都把用户信息嵌在 "user" 对象里。
    let profile = ctx.resp("account_profile");
    fail(
        failures,
        "owner_profile",
        profile["user"]["username"].as_str() == Some(OWNER_USER),
        format!("account/profile 用户名应为 {OWNER_USER}，实际 {profile}"),
    );

    // J02：开启 MFA 后，登录必须停在 mfa_required，验证后才拿到可用会话
    let pending = ctx.resp("login_mfa");
    fail(
        failures,
        "mfa_required",
        pending["status"].as_str() == Some("mfa_required"),
        format!("开启 MFA 后登录应返回 mfa_required，实际 {pending}"),
    );
    let methods = pending["mfa_methods"].as_array().cloned().unwrap_or_default();
    fail(
        failures,
        "mfa_methods",
        methods.iter().any(|m| m.as_str() == Some("totp")),
        format!("mfa_methods 应包含 totp，实际 {methods:?}"),
    );
    let verified = ctx.resp("mfa_verify");
    fail(
        failures,
        "mfa_active",
        verified["status"].as_str() == Some("active"),
        format!("MFA 验证后状态应为 active，实际 {verified}"),
    );
    let me = ctx.resp("me");
    fail(
        failures,
        "me_after_mfa",
        me["user"]["username"].as_str() == Some(OWNER_USER),
        format!("MFA 验证后 auth/me 应为属主，实际 {me}"),
    );

    // J04：新建的用户与组必须出现在随后的列表里，停用后再恢复应回到 active
    let users = ctx.resp("users_list_after");
    let user_id = ctx.user_id.clone().unwrap_or_default();
    fail(
        failures,
        "member_user_listed",
        users["items"]
            .as_array()
            .map(|items| items.iter().any(|u| u["id"].as_str() == Some(user_id.as_str())))
            .unwrap_or(false),
        format!("新建用户 {user_id} 应出现在 users 列表，实际 {users}"),
    );
    fail(
        failures,
        "member_user_active",
        users["items"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .find(|u| u["id"].as_str() == Some(user_id.as_str()))
                    .map(|u| u["status"].as_str().unwrap_or("").to_string())
                    .unwrap_or_default()
                    == "active"
            })
            .unwrap_or(false),
        format!("停用后恢复的用户 {user_id} 应回到 active，实际 {users}"),
    );
    let groups = ctx.resp("groups_list_after");
    let group_id = ctx.group_id.clone().unwrap_or_default();
    fail(
        failures,
        "group_listed",
        groups["items"]
            .as_array()
            .map(|items| items.iter().any(|g| g["id"].as_str() == Some(group_id.as_str())))
            .unwrap_or(false),
        format!("新建组 {group_id} 应出现在 groups 列表，实际 {groups}"),
    );

    // J05：删除后进回收站。宿主未部署 linasd-priv 时该旅程整体降级，此时不检查文件不变量。
    if !journey_degraded("J05") {
        let trash = ctx.resp("files_trash");
        let trash_items = trash["items"].as_array().cloned().unwrap_or_default();
        fail(
            failures,
            "trash_has_item",
            !trash_items.is_empty(),
            format!("删除后回收站应有条目，实际 {trash}"),
        );
        let listed = ctx.resp("files_list");
        fail(
            failures,
            "file_listed",
            listed["items"]
                .as_array()
                .map(|items| items.iter().any(|f| f["name"].as_str() == Some("hello.txt")))
                .unwrap_or(false),
            format!("写入的文件应出现在目录列表，实际 {listed}"),
        );
    }

    // J10：审计哈希链必须完整——所有旅程产生的写操作都应留在链上
    let verify = ctx.resp("audit_verify");
    fail(
        failures,
        "audit_chain_valid",
        verify["valid"].as_bool() == Some(true),
        format!("审计哈希链应完整，实际 {verify}"),
    );
    let audit = ctx.resp("audit_events");
    fail(
        failures,
        "audit_not_empty",
        audit["items"]
            .as_array()
            .map(|i| !i.is_empty())
            .unwrap_or(false),
        format!("旅程产生的写操作应留下审计事件，实际 {audit}"),
    );
}

// ---------------------------------------------------------------- 静态一致性

#[test]
fn manifest_is_consistent() {
    let m = manifest();
    assert_eq!(m.version, 2, "清单版本应为 2");
    assert_eq!(
        m.journeys.len(),
        10,
        "核心用户旅程必须恰好 10 条，实际 {}",
        m.journeys.len()
    );

    let mut ids = std::collections::BTreeSet::new();
    let mut ops = std::collections::BTreeSet::new();
    for j in &m.journeys {
        assert!(!j.id.is_empty(), "旅程缺少 id");
        assert!(!j.title.is_empty(), "{} 缺少标题", j.id);
        assert!(!j.intent.is_empty(), "{} 缺少意图说明", j.id);
        assert!(ids.insert(j.id.clone()), "旅程 id 重复：{}", j.id);
        assert!(!j.steps.is_empty(), "{} 没有步骤", j.id);
        for s in &j.steps {
            assert!(!s.op.is_empty(), "{} 存在缺少 op 的步骤", j.id);
            assert!(
                s.path.starts_with("/api/v1/"),
                "{}/{} 的路径必须走版本化 API：{}",
                j.id,
                s.op,
                s.path
            );
            assert!(
                matches!(s.auth.as_str(), "owner" | "none" | "pending"),
                "{}/{} 的 auth 非法：{}",
                j.id,
                s.op,
                s.auth
            );
            assert!(
                ops.insert(s.op.clone()),
                "op 重复：{}（每步 op 必须唯一，便于定位）",
                s.op
            );
            if let Some(p) = &s.perf {
                assert!(
                    p.budget_ms >= 200,
                    "{}/{} 的性能预算过小（{}ms），不足以覆盖共享 CI runner 的抖动",
                    j.id,
                    s.op,
                    p.budget_ms
                );
            }
        }
    }

    // 密码哈希主导的步骤不得设性能预算：生产与 CI 的 Argon2 参数不同，耗时不可比。
    for j in &m.journeys {
        for s in &j.steps {
            if matches!(
                s.op.as_str(),
                "setup_owner" | "login" | "login_mfa" | "totp_enable" | "mfa_verify" | "reverify" | "user_create"
            ) {
                assert!(
                    s.perf.is_none(),
                    "{}/{} 由密码哈希主导，不应设性能预算",
                    j.id,
                    s.op
                );
            }
        }
    }
}
