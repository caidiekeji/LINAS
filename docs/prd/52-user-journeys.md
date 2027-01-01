> 加载时机：编写或调整端到端旅程用例、性能预算与门禁、排查"接口能调通但用户链路走不通"时加载 ｜ 依赖：01-conventions、30-states、40-exceptions ｜ 本文件编号范围：J-01..J-10（核心用户旅程）与 Q-01..Q-08（性能基线门禁）

# 52 核心用户旅程与性能基线门禁

## 1. 目的与边界

单元测试证明"函数对"，分用例集成测试证明"接口对"，但用户遇到的是"一条链路走不通"：装机后登不进去、开了二次验证就再也进不来、文件删了找不回、审计链断了。本文件把 LINAS 的核心用户价值链固化成可执行的门禁。

| 项 | 规则 |
| --- | --- |
| 覆盖对象 | 浏览器 Web 桌面 + 控制面 REST `/api/v1` 的真实 HTTP 契约；不覆盖本地物理桌面（K-10 延后）与独立媒体应用（独立进程，由 `media_apps.rs` 覆盖） |
| 单一事实源 | `crates/linasd/tests/journeys_manifest.json`；新增或调整旅程必须先改清单，测试代码不得内置另一份旅程表 |
| 执行方式 | `crates/linasd/tests/user_journeys.rs` 按清单逐条驱动，一个应用实例内跑完全部旅程 |
| 门禁位置 | CI 独立作业 `core-user-journeys`（作业名 "core user journeys and performance baseline gate"），与分用例集成测试（分片作业 `integration-tests`）完全分离，失败原因可直接区分 |
| 不做 | 不做浏览器 UI 自动化（无 headless 浏览器门禁）、不做压测、不做长稳测试；前端 DOM 层由独立的 `frontend/tests/` 三层门禁覆盖（见 §6） |

## 2. 核心用户旅程（J-01..J-10）

| 编号 | 旅程 | 用户意图 | 关键步骤 | 断链即视为的回归 |
| --- | --- | --- | --- | --- |
| J-01 | 首次装机到可用桌面 | 拿到设备后自助完成属主初始化并进入桌面 | setup/status → setup/owner → auth/login → dashboard/overview | 装机流程走不通，或装机后进不去桌面 |
| J-02 | 登录、MFA 与会话闭环 | 开启二次验证后先过 MFA 才拿到可用会话 | mfa/totp/setup → mfa/totp/enable → logout → login → auth/me(401) → mfa/verify → auth/me | 开启 MFA 后要么登不进，要么未验证就拿到可用会话 |
| J-03 | 个人资料、偏好与敏感操作二次验证 | 改资料与认证策略前必须完成二次验证 | account/profile → account/preferences → settings/auth-policy → auth/reverify → settings/auth-policy | 敏感操作门禁失效，或资料读取报错 |
| J-04 | 用户与群组治理 | 建用户、建组、加成员、停用与恢复 | users → create user → groups → create group → add member → disable → enable → users → groups | 治理动作无效，或新建对象不出现在列表、停用后恢复不回到 active |
| J-05 | 文件浏览与回收站 | 建目录、写入文件、看到内容、删除后能找回 | files/datasets → files/mkdir → files/content(PUT) → files → files/delete → files/trash → files/trash/restore | 文件链路断，或删除后回收站无条目 |
| J-06 | 共享文件夹与协议服务状态 | 看到共享文件夹与 SMB/NFS/WebDAV 是否真的在跑 | shares → shares/protocol/status → shares/protocol/sessions | 共享与协议服务状态不可见 |
| J-07 | 应用中心与容器运行时 | 看到已装应用、仓库来源；容器引擎缺失时看到明确的未就绪状态 | apps → apps/repositories → containers/runtime | 应用信息不可见，或容器引擎缺失时没有降级说明 |
| J-08 | 备份目标与任务 | 看到备份覆盖度、目标连通性与任务列表 | backup/overview → backup/targets → backup/jobs | 备份视图不可用，用户无从判断备份是否在跑 |
| J-09 | 监控、告警与通知 | 拿到指标、告警与未读通知 | monitor/metrics → alerts → alerts/rules → notifications/messages | 运维可视性缺失 |
| J-10 | 审计链与安全态势 | 操作留痕且哈希链完整，安全态势可用 | audit/events → audit/verify → security/overview → security/tokens | 审计链断裂（`valid=false`）或安全态势不可用 |

**跨旅程不变量**：J-02 验证后的会话必须能继续执行 J-03..J-10；J-04 新建的用户与组必须出现在随后的列表中；J-10 的审计链必须覆盖前面所有旅程产生的写操作。任何一条不成立即判定为链路回归，不允许以"单个接口 200"结案。

## 3. 旅程执行契约

| 项 | 规则 |
| --- | --- |
| 步骤定义 | 每步声明 `op`、`method`、`path`、`expect`（精确状态码或 `2xx` 前缀）、可选 `auth`（owner/none/pending）、可选 `perf.budget_ms`、可选 `degrade_on` |
| 步骤唯一 | `op` 全局唯一，失败报告按 `{旅程}/{op}` 定位 |
| 会话传递 | `owner` 用当前属主会话；`none` 不带凭据；`pending` 用 MFA 待验证的临时会话，用于验证"未过二次验证不得放行" |
| 降级规则 | 命中清单 `degrade_on` 的错误码时，该旅程标记为降级并跳过后续步骤，同时跳过其对应的不变量断言。**只有依赖 `linasd-priv` 特权服务、宿主未部署的链路允许降级**，业务错误不得降级 |
| 性能预算排除 | 由密码哈希主导的步骤（setup_owner、login、mfa_verify、reverify、user_create 等）不设性能预算：生产 Argon2 为 64MiB/3 轮、CI 低成本模式为 8MiB/1 轮，两者耗时不可比 |
| 报告 | 全部步骤跑完后统一汇总失败项（状态码不符、响应体片段、耗时对比），不因首个失败即中断，便于一次定位多条断链 |
| 步骤超时 | 每一步有 120s 墙钟上限（远高于最大 2500ms 的性能预算，远低于二进制 420s 上限）。超时的步骤记为一条 `{旅程}/{op}` 失败并继续后续步骤，**不允许**把"卡住"退化成"整体挂死"。取 120s 是因为最慢的一步是 J01 的 `setup/owner`：它在事务提交后串行同步 POSIX 身份、OS 口令与组定义，宿主缺少 `linasd-priv` 时首次调用会等满单次超时（45s），后续调用被快速失败窗口短路 |
| CI 编排 | 分用例集成测试拆成 5 个分片作业并行执行（`integration-tests`，每片 3 个用例、单例 420s 上限），旅程门禁独立成作业；串行执行时 15 × 420s 的最坏耗时已超过作业超时上限，会把门禁整体饿死，因此并行是门禁可靠性的前提 |
| 测试运行时 | 旅程与集成测试统一使用 `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`，与生产 `linasd` 的 `#[tokio::main]`（多线程）一致；默认的 current_thread 运行时下一次阻塞调用会冻结整个被测应用，连 tokio 计时器都停摆，`tokio::time::timeout` 永不触发，"外部依赖慢"会退化为"永久挂死"而不是"有界失败" |

## 4. 性能基线门禁（Q-01..Q-08）

| 编号 | 规则 |
| --- | --- |
| Q-01 | 性能预算写在旅程清单的 `perf.budget_ms` 里，与旅程步骤同源、可评审；不把阈值散落在测试代码中 |
| Q-02 | 硬预算门禁在所有环境生效：实测耗时超过 `budget_ms` 即失败。预算分档：单集合读 1200ms、聚合读 2000ms、写 2500ms；预算不得低于 200ms（共享 runner 抖动） |
| Q-03 | 漂移基线记录在 `crates/linasd/tests/journey_perf_baseline.json`，键为 `{旅程}/{op}`，由 `LINAS_UPDATE_PERF_BASELINE=1` 显式重写；基线来自 CI runner 实测采样（当前 30 个采样，0–63ms） |
| Q-04 | 漂移检查只在本地执行（检测到 `CI` 环境变量即跳过）：CI runner 为 2 vCPU 共享资源，噪声大，比对基线只会产生假失败 |
| Q-05 | 漂移容忍倍率为基线文件中的 `tolerance_ratio`，默认 4.0；判定阈值为 `max(基线 × 倍率, 基线 + min_slack_ms)`，`min_slack_ms` 默认 250。绝对下限是必需的：控制面读接口在 CI runner 上实测仅 0–63ms，纯倍率阈值（如 63ms → 252ms）紧到必然在开发机上误报；加上绝对下限后，"30ms 劣化到 500ms"这类真实回归仍会被抓住 |
| Q-06 | 性能门禁只覆盖控制面数据库路径；依赖外部系统（D-Bus 特权代理、Docker、真实存储）的步骤不设预算，避免把环境就绪度记成产品性能 |
| Q-07 | 性能门禁不替代功能门禁：步骤先判状态码，再判耗时，两者互不替代 |
| Q-08 | 预算与基线的调整必须与实际改动同一次提交说明；不得为了让门禁变绿而单独放宽预算 |

## 5. 维护规则

1. 新增用户可见能力时，先判断它是否属于既有旅程的步骤；不属于则新增旅程并在清单登记，`J` 编号在尾部追加，不得插入中间。
2. 旅程步骤只允许指向 `/api/v1` 版本化端点；直连数据库造测试数据的部分属于装置，不得进入清单。
3. 清单改动后必须通过 `manifest_is_consistent` 静态校验：旅程恰好 10 条、`op` 唯一、路径版本化、预算不小于 200ms、密码哈希主导步骤不得设预算。
4. 旅程覆盖到独立进程（如媒体应用）时，在对应独立测试文件覆盖，本文件不重复登记。
5. 门禁失败时先看失败项的 `{旅程}/{op}` 与响应片段；确认是产品缺陷则修产品，确认是清单过期则改清单，两种情况都必须在同一提交里说明。

## 6. 前端 DOM 层门禁（与 J/Q 互补，不占 J/Q 编号）

J-01..J-10 走的是**控制面 HTTP 契约**（`/api/v1` 真实请求），不覆盖浏览器 DOM 与前端渲染。文件管理器的高频交互（右键菜单、多选、拖拽、视图、详情预览、剪贴板）由独立三层门禁覆盖，不进 `journeys_manifest.json`，也不占 `J`/`Q` 编号：

| 层 | 文件 | 覆盖对象 | 命令 |
| --- | --- | --- | --- |
| 内核行为 | `frontend/tests/fm-core.test.js` | 排序、选择语义、剪贴板、粘贴冲突、菜单规格（纯函数） | `npm run test:frontend` |
| 静态契约 | `frontend/tests/fm-contract.test.js` | 导出存在、后端路由存在、图标存在、栅格列数一致、窄屏 stretch、未转义插值 | 同上 |
| DOM 交互 | `frontend/tests/fm-dom.test.js` | linkedom 真实 DOM 下的事件链与 API 调用参数 | 同上 |

约束：三层测试只依赖 `linkedom` 一个 devDependency；测试与 `node_modules` 不进镜像（`/node_modules` 已忽略，测试位于 `frontend/` 而非 `web/`）；CI 在 `web/*.js` 语法门禁之后执行 `npm run test:frontend`。
