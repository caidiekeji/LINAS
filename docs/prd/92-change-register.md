# 92 PRD 变更、替代与差距登记

> 本文件是 PRD 的结构性变更登记表，随 `00-index.md` 一起读取。用于解决“代码已变更但 PRD 未同步、旧决策未标废弃、PRD 外功能无编号”的问题。  
> 规则：不删除历史编号；被替代的决策保留原文并标 `【已废弃/已替代】`；PRD 外实现只登记为“实验/范围外”，不计入 102 个 F/A 能力项验收；未实现项必须如实标“未实现/待验收”，不得写成已完成。

## 1. 状态定义

| 状态 | 含义 |
| --- | --- |
| 已实现 | 代码、接口、界面与基础单测/构建闭环；仍需真实硬件验收的另行注明 |
| 部分实现 | 主路径可运行，但验收断言或边界能力未全部完成 |
| 已替代 | 原 PRD 决策/选型已被新决策替代，原编号保留并可追溯 |
| 延后 | 当前发布基线不交付，但保留需求编号，不宣称已实现 |
| 未实现/阻塞 | 明确缺失，必须登记为发布前或后续能力包待办 |
| PRD 外实验 | 代码中存在但未纳入原始 PRD 编号，不得计入 PRD 完成率 |

## 2. 结构性变更记录（v1.1，2026-12-28）

| 项 | 原 PRD | 当前事实 | 登记状态 |
| --- | --- | --- | --- |
| 系统启动链 | K-04 / T-23：UEFI 直接引导 + RAUC EFI 后端，明确不使用 systemd-boot | systemd-boot + 双 ESP + UKI；候选启动项 `linas-z-{slot}+3.efi` 优先，`root=PARTLABEL=LINAS_ROOT_A/B` | 已替代（K-09 替代 K-04） |
| 系统更新器 | K-04 / T-24：RAUC 签名 bundle + `linas-updated` | 自研 format 2 签名清单 + HTTPS 断点续传 + 压缩/原始 SHA-256 双重校验 + 双 ESP 同步 + 健康确认/自动回滚 + `VACUUM INTO` 数据库快照 + 配置/设备身份恢复 | 已替代（K-09）；A-98 主路径已实现，真实 UEFI 虚拟机/硬件端到端验收未完成 |
| 根分区只读与完整性 | K-04 / 25-admin-system：只读根 + dm-verity | 当前发布根分区以 `rw` 启动，未启用 dm-verity 或只读 overlay | **未实现/阻塞正式版安全加固**；不在界面或文档宣称只读根已完成（O-13） |
| 安装器 | T-25：Calamares（Qt 6/QML 品牌定制） | 自研 `image/installer/installer.py`，直接写 GPT/双 ESP/A/B 槽/`system-data` 并生成安装清单 | 已替代（K-09 附项） |
| 前端技术栈 | T-40：Vue 3 + TypeScript + Vite + Pinia + Vue Router | 原生 DOM/CSS/JS：`web/index.html`、`web/desktop.css`、`web/desktop.js`、`web/app.js`、`web/pages.js` 等，无 Vue 构建链 | 已替代；i18n 资源层仍未实现（O-08 部分未实现） |
| 本地物理桌面 | 10-front-desktop、F-01..F-07 与 P0 验收要求 greetd/本地图形桌面 | 当前镜像按浏览器 Web 桌面交付，不注入 `linas-desktop.service` / cage / chromium；`packaging/linas-desktop` 与 `linas-desktop.service` 仅保留为非发布组件 | **延后**（K-10）；本地物理登录/本地应急面板/恢复模式入口中的物理部分未交付，F-01..F-07 保留编号，不计为已完成 |
| 前端工程目录 | 50-stack §5.3：`apps/web/src`、TypeScript 生成客户端、`packages/api-types` | 实际为扁平 `web/` 原生 JS/CSS，无 TypeScript 生成链 | 已同步为实际目录（见 §3） |
| 国际化 | O-08/G-08：中文 + 英文两套 i18n 资源 | 当前界面以中文硬编码为主，无完整 i18n 资源层 | 未实现/待补；不宣称已满足 O-08 |
| DDNS 厂商 | D-47：`cloudflare, alidns, duckdns, custom` | 已支持 `cloudflare, alidns, dnspod, duckdns, dynv6, noip, custom`；国内公网 IP 探测增加 `4.ipw.cn`、`ip.3322.net`；失败按 1/5/15/30 分钟退避；Cloudflare 改为按 Zone ID + API Token 先查询 A 记录再 PATCH/POST | 已实现并完成同步；未内置华为云 DNS/花生壳（O-15） |
| ACME 证书 | A-39：HTTP-01 与 DNS-01（Cloudflare/AliDNS/DuckDNS），以及上传/自签/默认证书管理 | 已实现 Let's Encrypt HTTP-01（webroot）与 DNS-01（Cloudflare/阿里云/DNSPod/DuckDNS 手动钩子，凭据加密保存，自动续期任务到期前 30 天续期）；**证书上传、自签、默认证书绑定与到期 30/7/1 天通知未实现** | 部分实现（DNS-01 已补；上传/自签/默认证书为未实现） |
| 通知渠道 | A-93：邮件/Webhook/桌面 | 已扩展企业微信群机器人、钉钉机器人（支持加签）、飞书机器人、Bark、Server 酱；保留 Webhook 签名与 SMTP | 已实现并同步 A-93；短信渠道未实现 |
| 应用模板 | 模板仅 5 个（Jellyfin/Nextcloud/Immich/Vaultwarden/Home Assistant） | 新增 qBittorrent、AList、Transmission、Syncthing，共 9 个内置模板；均通过 Compose 安全策略（不挂 Docker Socket、不 privileged、不挂敏感宿主路径） | 已实现并同步 |
| 在线更新体验 | 自动检查只提示、不自动下载 | 新增 `auto_download` 配置：发现新版本后可后台预下载并校验到数据分区，不写槽、不重启；安装仍需管理员确认 | 已实现；全量压缩镜像策略保持（O-14） |
| 操作体验 | 多处原始 JSON 弹窗与浏览器原生对话框 | 全部原始 JSON 编辑表单替换为字段化表单、动态行编辑、键值行或勾选列表（账户偏好、LDAP/AD、SSO、SSH、Syslog、UPS、磁盘电源、外接自动挂载、计划任务、认证策略、云端远端/任务、同步文件夹、PC 备份、K8s、Seek、SMB/NFS/WebDAV 参数、反向代理请求头、应用策略/治理/下载策略、VM 网卡/磁盘/PCI、风扇曲线）；原生 `confirm`/`prompt`/`alert` 全部替换为站内模态框 `uiConfirm`/`uiPrompt`；外接存储改为按挂载点行内开关，修复原 UI 调用不存在的 GET `/storage/external/auto-mount` 与 PUT 请求体不符问题；修复偏好 PUT 请求体形状与 SSO 列表域名字段展示 | 已完成前端替换并通过语法检查；尚未做真实浏览器端到端验收 |
| 端到端回归门禁 | 仅有分用例集成测试（15 个测试文件），无"用户链路"级门禁与性能基线 | 新增 `52-user-journeys.md`：10 条核心用户旅程（J-01..J-10）由 `crates/linasd/tests/journeys_manifest.json` 单一事实源驱动，`crates/linasd/tests/user_journeys.rs` 在一个应用实例内跑完全部旅程并断言跨旅程不变量；清单内 `perf.budget_ms` 构成性能硬预算门禁（Q-01..Q-08）；CI 新增独立作业 `core-user-journeys` | 已实现并同步 J-01..J-10、Q-01..Q-08；已实测转绿（43 步全过，2.61s）；浏览器 UI 自动化仍缺（见 §5 第 10 条） |
| CI 作业编排 | 单一 `gates-and-build` 作业串行执行全部质量门禁：静态门禁 → clippy → 单元测试 → 15 个集成测试（每例 420s 上限）→ 旅程门禁 → 发布构建 | 拆成 3 类作业：`gates-and-build`（静态门禁、clippy、单元测试、发布构建、产物上传，60 分钟上限）、`integration-tests`（5 个分片并行，每片 3 个集成用例，60 分钟上限）、`core-user-journeys`（旅程与性能门禁独立作业，45 分钟上限） | 已实现；实测串行执行 15 个集成用例耗时超过 25 分钟，最坏 15 × 420s 已超过原 90 分钟作业上限，会导致旅程门禁被饿死；分片后单片最坏约 35 分钟，且用例清单仍只有脚本内一处 |
| 集成测试运行时 | 16 个集成测试文件用默认 `#[tokio::test]`（current_thread 单线程运行时），与生产 `linasd` 的 `#[tokio::main]`（多线程运行时）不一致 | 全部改为 `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`，与生产运行时语义对齐 | 已实现；单线程运行时下一次阻塞调用会冻结整个被测应用，连 tokio 计时器都停摆，`tokio::time::timeout` 永不触发，"一次外部调用慢"被放大为"测试永久挂死"。实测：改造后 `audit_chain`、`auth_flow`、`posix_identity` 由超时转为通过（`posix_identity` 单用例 272s 转为通过） |
| 特权代理调用快速失败 | 特权代理 `linasd-priv` 的每次 D-Bus 调用各自等满自身超时（POSIX 同步 90s、通用调用 45s），调用方普遍是"连续多次调用"（建用户要同步身份、改口令、收敛组，各一次）。宿主未部署特权代理时三段串行即 270s，单个 HTTP 请求被外部依赖的缺失放大成分钟级阻塞 | `nas_common` 增加"代理不可用"快速失败窗口：调用因不可用/超时失败后进入 300s 冷却，窗口内的后续调用立即返回不可用，任一次成功即解除；POSIX 同步单次超时由 90s 降到 45s | 已实现；把"外部依赖缺失"从分钟级阻塞压到单次超时（实测用例 270s → 45s），且不改变特权代理健康时的行为 |
| 文件管理器七项交互（对标 fnOS） | 11-front-files 的 F-20..F-27 有验收断言，但实际前端只有"表格 + 行内重命名/删除"，无右键菜单、无多选批量、无拖拽、无视图切换、无详情预览、无剪贴板；`web/app.js` 里 `doSearch`/`renameItem`/`deleteFile` 三套旧函数零散实现 | 新增 `web/fm-core.js`（纯逻辑内核：路径、排序、多选、剪贴板、粘贴冲突、右键菜单规格）与 `web/fm.js`（DOM 交互层）+ `web/fm.css`；`web/app.js` 改为 `FM.mount()` 统一接管并删除旧函数。落地：①右键菜单（条目/空白两套、危险态、禁态）②Ctrl/Shift 多选、框选、全选、批量条 ③拖拽到目录移动 + 落点高亮 ④列表/图标切换 + 列头排序 ⑤右侧详情与图片/文本预览 ⑥复制/剪切/粘贴剪贴板（同目录剪切为无操作、冲突自动 `name (1).ext`、禁止粘贴到自身或子目录） | 已实现；全部前端交互均为**图标按钮 + title/aria-label**（用户要求"能图标化的不用文字"）；`web/icons.svg` 补齐 `i-scissors`/`i-x` 两个缺失图标。真实渲染验收中发现并修复 3 个真实缺陷（见 §6.3） |
| 文件管理器前端回归门禁 | 无前端自动化，`web/` 改动只能靠人工点击；与 `52-user-journeys.md` 的接口级旅程门禁之间没有覆盖层 | 三层门禁：`frontend/tests/fm-core.test.js`（内核行为）、`fm-contract.test.js`（静态契约：导出存在、路由存在、图标存在、栅格列数一致、窄屏 stretch）、`fm-dom.test.js`（linkedom 真实 DOM 级交互）；`package.json` 只含 `linkedom` 一个 devDependency，`/node_modules` 已忽略，测试不进镜像；CI 增加 `web/*.js` 语法门禁后执行 `npm ci && npm run test:frontend` | 已实现；76 项全绿（内核 30 + 契约 21 + DOM 25） |

## 3. 实际目录与进程（覆盖 50-stack 旧描述）

| 路径/进程 | 当前实现 |
| --- | --- |
| 控制面 | `crates/linasd/src/*.rs`（Rust，61 个模块文件，约 3.94 万行）；`crates/linasd-priv` 特权代理（允许列表参数化执行） |
| 前端 | `web/index.html`、`web/app.js`、`web/desktop.js`、`web/pages.js`、`web/gap_ext.js`、`web/fnoss-settings.js`、`web/media-apps.js` 等原生 JS/CSS/HTML；约 1.25 万行；无 Vue/TypeScript 构建产物 |
| 镜像/安装/更新 | `image/build.py`（Debian 13 根、systemd-boot/UKI、双 ESP、A/B 槽、format 2 更新包与签名）、`image/installer/installer.py`、`packaging/linas-slot-sync`、`packaging/linas-rollback-finalize`、`packaging/linas-dns-update`、`packaging/systemd/*` |
| 系统服务 | `linasd`、`linasd-priv`、`nginx`、`systemd-boot`（启动器）、`smbd`、`ganesha.nfsd`、`sshd`、`dockerd`、`libvirtd`、`prometheus`、`clamd`、`chronyd` 等；无 RAUC 进程；当前发布镜像不注入本地 kiosk 服务 |
| 根分区 | 当前根分区为 ext4 可写挂载（PARTLABEL `LINAS_ROOT_A/B`），未启用 dm-verity；只读+dm-verity 列为安全加固未实现项 |

## 4. PRD 外新增能力登记（实验/范围外，不计入 102 项能力验收）

| 代码位置 | 功能 | 状态 | 处置 |
| --- | --- | --- | --- |
| `crates/linasd/src/k8s.rs`、`web/pages.js`（K8s/K3s 页面） | 轻量 Kubernetes/K3s 服务与 Deployment 管理 | PRD 外实验 | 不夸大为 PRD A/F 能力；若要正式保留，需在 22-admin-apps 新增编号并补权限/异常/验收；否则后续评估下线 |
| `crates/linasd/src/client_sync.rs`、`web/pages.js` | 客户端同步文件夹与 PC 备份计划 | PRD 外实验 | 同上；PRD 产品边界未定义原生客户端，保留为实验入口并标注，不计入 P0/P1 |
| `crates/linasd/src/ai.rs`、`web/pages.js` | 设备内 AI 助手入口 | PRD 外实验（与 O-07 保守处理“无对话入口”冲突） | 不宣称已实现 F-07 帮助；需产品确认是否转正，未确认前视为预览功能 |
| `crates/linasd/src/seek.rs`、`web/pages.js` | Seek 个人空间项目 | PRD 外实验 | 补 PRD 编号前不计入文件协作/账户能力验收 |

## 5. 未实现/待补差距（发布前必须持续跟踪，不得静默忽略）

1. **UEFI 端到端验收未完成**：已有签名产物与 CI 构建，但真实 UEFI 虚拟机/硬件上的 A→B→A、启动 3 次失败自动回滚、断电/杀 linasd 回滚、数据库快照恢复仍待验收（V-02 未通过）。
2. **dm-verity/只读根未实现**：当前根为 ext4 rw；这是 25-admin-system 与 K-04 原安全要求的真实缺口（O-13）。
3. **本地物理桌面与本地应急/恢复控制台部分未实现**：当前按浏览器桌面交付；F-01 本地锁屏/恢复入口、F-02 图形安装器、F-06 本地应急面板的实际物理入口需按 K-10 延后并在后续能力包补齐。
4. **ACME/A-39 部分能力未实现**：仅实现 Let's Encrypt HTTP-01/DNS-01；证书上传、自签、默认证书绑定、到期 30/7/1 天通知未实现。
5. **DDNS 国内厂商未全覆盖**：已实现阿里云、腾讯云 DNSPod；华为云 DNS、花生壳需在后续补（可暂用 `custom` 更新 URL，但 UI 必须如实说明）；Cloudflare 需要 Zone ID 而不是域名。
6. **通知渠道未覆盖短信**：已支持企业微信/钉钉/飞书/Bark/Server 酱；短信与更多企业 IM 机器人后续按需补。
7. **国内网盘原生备份未集成**：备份目标仍为标准本地/USB/S3/SFTP/WebDAV/LINAS；百度网盘、阿里云盘无原生集成（PRD 以标准协议为边界，不宣称已支持）。
8. **i18n 未完成**：O-08 要求中英文资源，实际以中文硬编码为主。
9. **系统盘物理损坏恢复**：A/B 只防升级失败，不防系统盘硬件损坏；多盘系统冗余/恢复介质制作器仍未实现（O-09/O-13）。
10. **操作体验遗留**：全量原始 JSON 编辑表单及浏览器原生 `confirm`/`prompt`/`alert` 已清理；仍存在只读 JSON 诊断折叠（`PRE` 组件，仅用于查看日志/属性/事件详情）和由后端路径校验决定的手填服务器绝对路径字段（后续可增加目录选择器）。控制面 API 层面已有 10 条核心用户旅程端到端门禁（`52-user-journeys.md`，J-01..J-10），文件管理器另有内核/契约/DOM 三层前端门禁（§2、§6.3）。**仍缺真实浏览器 UI 自动化**（当前 DOM 级测试基于 linkedom，无真实渲染与真实视口的截图门禁）。结果型 JSON 展示已全部改为可视化（§6.4），不再直接吐裸 JSON。
11. **集成用例超时已闭环（2027-01-01 验证）**：此前 15 个集成二进制中 5 个在 CI 上超时（`audit_chain`、`auth_flow`、`passkeys_mfa`、`prd_ops`、`security_adversarial`），表现为 Rust 测试框架只报一次 "has been running for over 60 seconds" 且 `tokio::time::timeout` 从不触发——说明**计时器被阻塞**：单线程运行时下一次阻塞调用即冻结整个被测应用。定位到的量化机制：`posix_identity` 单用例耗时 272s 恰为 **3 × 90s**，即三次特权代理调用各自等满 90s 超时（宿主无 `linasd-priv`）；且**是否超时取决于 runner 上系统总线是否可用**，因此表现为间歇性失败。处置：① 全部集成测试改为多线程运行时（与生产 `#[tokio::main]` 对齐）；② 集成测试拆 5 片并行、旅程门禁独立作业；③ `nas_common` 增加特权代理"不可用快速失败"窗口、POSIX 同步单次超时降到 45s；④ 旅程执行器单步 120s 上限。**验证结果（提交 b3a7e93）**：CI Build 全绿，7 个作业全部 success，墙钟 10 分钟（原 41 分钟且失败），15 个集成二进制全部通过，核心用户旅程门禁 43 步全过（2.61s）。

## 6. 本轮验证记录（v1.1）

- `cargo check -p linasd` 通过（65+ 既有警告未清理，非本轮引入错误）。
- `python3 packaging/tests/test_linas_dns_update.py -v`：7 项通过（Cloudflare zone/record、失败响应、阿里云签名与更新、DNSPod TC3 与创建、ACME DNS-01 钩子、DuckDNS、域名候选区域）。
- `node --check web/pages.js`、`node --check web/gap_ext.js` 通过。
- `image/build.py` 已将 `linas-dns-update` 注入镜像并生成 `/usr/bin/linas-dns-update`；`linasd-priv` 允许列表已加入 `linas-dns-update`。
- 迁移 `0046_dns_notifications_domestic.sql` 将纳入签发构建；旧库升级必须执行迁移后再启动新版 `linasd`。

## 6.1 本轮补充验证（前端表单与对话框清理）

- `node --check web/app.js web/desktop.js web/fnos-settings.js web/gap_ext.js web/media-apps.js web/music-app.js web/pages.js` 全部通过。
- `web/*.js` 中已无 `pgJsonModal` 调用；无原生 `confirm()`/`prompt()`/`alert()` 可执行调用（仅保留说明注释）；无 `<textarea>` 预填 `JSON.stringify` 的编辑表单。
- 逐项核对后端请求结构：偏好 PUT 为扁平对象；目录测试返回 `result`；外接存储列表返回 `devices/mounts` 且自动挂载仅 PUT；SSO `allowed_domains` 为字符串；VM 宿主桥为 `{bridges:[]}`；下载/应用策略与权限字段范围按 `crates/linasd/src/p4.rs`、`storage_ext.rs`、`p4.rs` VM 校验实现。
- 无头 Chromium 冒烟（API 使用 Mock）：20 个新表单弹窗全部可打开并提交，校验了 29 个写请求的请求体字段；`uiPrompt` 提交/取消与 `uiConfirm` 确认/取消均正确 resolve；83 个已注册页面全部渲染无模板异常。
- 未执行：真实后端联调与硬件/Libvirt 外设验收（当前云主机未运行完整 LINAS 服务与真实存储/UPS/虚拟机环境）。

## 6.2 本轮验证（核心用户旅程门禁与 CI 编排，2027-01-01）

- 核心用户旅程门禁首次真正执行并转绿：提交 b3a7e93 的 `core user journeys and performance baseline gate` 作业 success，10 条旅程 / 43 步执行 / 1 步降级（J05 `files_mkdir` 命中 `LINAS-DEP-001`，宿主无 `linasd-priv`，属设计内降级）/ 30 个性能采样，耗时 2.61s。
- 性能硬预算全部满足：最大采样 55ms（`J01/dashboard`，预算 2000ms），其余均在 0–4ms 区间（预算 1200–2500ms）。
- 性能漂移基线 `crates/linasd/tests/journey_perf_baseline.json` 取自 CI runner 实测 30 个采样，漂移阈值 `max(基线 × 4.0, 基线 + 250ms)`。
- CI Build 全绿：7 个作业（`gates-and-build` + 5 个集成分片 + 独立旅程门禁）全部 success，墙钟 10 分钟；此前为 41 分钟且失败。
- `latest` Release 滚动发布验证：14 个资产全部为当前版本，旧版本安装介质被清理；上传成功后再清理的顺序保证发布失败时不会留下无介质的 Release。
- 前端交付复核：`--glass-rim`（1px 白边）与 `--glass-gloss`（白色内阴影 + 顶部高光）令牌已落地到面板/窗口/小组件/Dock；Dock 背景为深色渐变（`--dock-rgb: 24,34,46`）无白底；DDNS 厂商以阿里云 DNS、腾讯云 DNSPod 优先并做了中文字段适配；网络设置已拆为网络接口/防火墙/端口转发/反向代理/WireGuard/TLS 证书 6 个独立子页。

## 6.3 本轮验证（文件管理器七项交互 + 图标化，2027-01-01）

**三层门禁**：`npm run test:frontend` 76 项全绿（`fm-core` 30 / 契约 21 / DOM 25），`web/*.js` 与 `frontend/tests/*.js` 全部 `node --check` 通过。

**真实渲染验收**（无头浏览器加载真实 `web/` 资源，本地 mock API，不改动产品代码）：

- 右键菜单：条目菜单含打开/下载/复制/剪切/粘贴/新建文件夹/重命名/共享/复制到/移动到/删除，剪贴板为空时"粘贴到此处"为禁用态，删除为危险态；空白处菜单提供目录级操作。
- 批量操作条：选中后出现"已选 N 项"与复制/剪切/粘贴/下载/共享/删除/取消图标按钮。
- 详情面板：双击文件打开，含标题、预览区、类型/大小/修改时间/只读/路径元信息、下载/共享/版本历史/重命名/删除图标按钮。
- 图标视图：窄屏为 3 列网格，图标与名称对齐。
- 工具栏：搜索/排序/排序方向/视图切换/回收站/分享链接/文件请求均为图标按钮，带 `title` 与 `aria-label`。

**本轮由真实渲染发现并修复的 3 个缺陷**（三者 DOM 测试与语法检查都抓不到，已各自补门禁）：

1. **行内按钮用 `opacity` 隐藏导致布局塌陷**：`opacity:0` 不影响布局，名称列被挤掉约 102px，且动态插入 DOM 时过渡被节流使按钮停在可见态。改为 `display: none`，行内只保留一个"更多"图标入口，完整操作走右键菜单。
2. **列头时间列类名与选择器不匹配**：`.fm-h-blank` 占位替代了时间列，窄屏只收条目 6 列→5 列，导致数字与列头错位。改为 `.fm-h-time` 并在窄屏同步隐藏。
3. **窄屏 `align-items: flex-start` 使条目区按内容宽度塌缩**：`.fm-main` 切 column 后 `.fm-items` 只有 162px（应为 327px），图标视图退化为单列。窄屏补 `align-items: stretch`；并给图标视图 `minmax(96px,1fr)` 以在 320px 宽度下仍排两列。

**其它同步**：`web/icons.svg` 补齐 `i-scissors`（剪切）与 `i-x`（关闭）两个缺失图标（按同一 Lucide 规范：24 网格 / 2 描边 / 圆头圆角），真实渲染中剪刀按钮此前为空白；`web/fm-core.js` 文件头注释里的测试路径由不存在的 `web/tests/fm-core.test.mjs` 更正为 `frontend/tests/fm-core.test.js`。

**验收环境限制（不影响产品）**：本机无头浏览器视口固定 399×606 且 `innerWidth` 首次布局报 0，桌面宽度（≥860px）的多列栅格无法在浏览器里直接复现，改由契约测试断言宽屏 6 列 / 窄屏 5 列的结构一致性；生产桌面端为宽视口，不受该限制。

## 6.4 本轮验证（结果型 JSON 全部可视化，2027-01-01）

用户要求"所有的 JSON 都要做成可视化操作"。

- 新增 `web/gap_ext.js` 的 `geViz(v)` 通用渲染器：对象 → 键值字段表（`.kv`）；标量数组 → 标签；对象数组 → 表格；深层嵌套（depth≥2）→ 缩进树；状态类字段按 `state/status/result/active/...` 自动上色标签；时间自动格式化；长哈希截断。保留"查看原始 JSON"折叠入口（排障用）。
- 替换的结果型裸 JSON 展示：防火墙测试、Docker 事件、悬空镜像筛查/清理、备份导入预检 tables、恢复前保护状态、已保存查询条件（改为 `geQuerySummary` 可读摘要）；toast 内的 `JSON.stringify` 改为摘要文案（测试结果/仓库凭据/降采样/清理输出）；WebSocket 监控面板的负载与内存改为 `geLoadText`/`geMemText`。
- `web/pages.js` 新增 `V()` 可视化包装（优先 `geViz`，缺失降级为键值表），替换 4 处 `J()`/`pre` 展示（运行模式、出站隐私、区域与语言、NTP 服务、PRE 折叠组件）；重置密码改为单个字段展示；恢复码改为列表；`pgOpenLogs`/`pgK8sLogs`/最近系统日志仅在返回日志文本时用 `<pre>`，否则走可视化，不再回退裸 JSON。
- 真实渲染验证（无头浏览器，深色主题）：字段表、对象数组表格、标签数组、深嵌套缩进树、空对象均渲染正确；表格修复了在 `.kv` 1fr 列中被压扁的问题（`.v.ge-wide` 整行 + `.ge-table` 样式）。
- 门禁：`fm-contract.test.js` 新增"结果渲染不直接吐裸 JSON"断言，前端测试 77/77 通过。


## 6.5 本轮验证（一功能一页面精确归属、全局安全响应头、CSS 统一 token，2027-01-02）

- **一功能一页面（禁止多功能塞一页）**：定位根因为 `gap_ext.js` 靠中文标题匹配裁剪卡片（`pruneGapPage`），而部分 keep 与 section 标题带编号不一致（如 `恢复模式与紧急密码重置` vs `（A-100）`），导致卡片删不掉、跨页混入。改为每个功能卡片带稳定 `data-gap-key`（等于 `GAP_PAGES` 的页面 id），`keep` 统一存页面 id，按 id 精确匹配（保留标题兜底兼容）。46 个页面 id 与全部卡片 key 双向一一对应；用 linkedom 验证多卡片页裁剪后只剩该功能卡片。
- **新增安全响应头中间件**（`security::security_headers`，挂载于 `init_app` 全局最外层）：所有响应默认带 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: same-origin`、`Permissions-Policy`（关闭 camera/mic/geolocation/payment）；仅当响应 `Content-Type: text/html` 且未自带 CSP 时附加完整 CSP（`object-src 'none'`、`base-uri 'self'`、`frame-ancestors 'none'` 等；因前端存在内联 onclick/style，`script-src`/`style-src` 暂含 `'unsafe-inline'`，待后续改事件委托后收紧）。附 Rust 单元测试。
- **CSS 禁止硬编码，统一 token 管理**：清理 `style.css`、`fm.css`、`desktop.css`、`fnos.css`、`liquid-glass.css`、`media-apps.css` 的全部颜色字面量（`#hex`/`rgb()`/`hsl()`）与 JS 内联样式中的硬编码色值（含 `var(--danger, #xxx)` 这类兜底硬编码）；白色/黑色透明度统一映射到 `--c-white-aXX` / `--c-black-aXX`；新增语义令牌 `--menubar-pill-bg`、`--menubar-dot-glow`、`--dock-tip-ink`、`--warning-solid`、`--maint-banner-bg`、`--c-black` 等，并将 fnos.css 深色私有令牌块上移至 `tokens.css` 深色块统一收口。
- **防回归门禁**：`fm-contract.test.js` 新增「一功能一页面，卡片靠 data-gap-key 精确归属」与「CSS 禁止硬编码颜色，必须统一走 tokens.css 令牌」两条契约测试（含对新增令牌的定义断言）。前端测试 79/79 通过。


## 6.6 自研内核工程 Phase 1（fork Linux 内核源码，2027-01-02）

用户明确选择「自己 fork 内核源码自研」。本阶段交付可运行的内核源码工程与 CI 真实编译流水线：

- 新建 `kernel/` 工程：基线为上游 **Linux 6.12.123 LTS**（`kernel/version.env` 固定官方 kernel.org 下载 URL 与 SHA256 `392e4f76…d37d5`）。
- 补丁集 `kernel/patches/`（quilt 风格 `series` 管理，构建时强制 `patch -p1 --fuzz=0` 零模糊应用，已应用则幂等跳过）：
  - `0001-linas-release-and-banner.patch`：`EXTRAVERSION = -linas1`（`uname -r` 与 `/lib/modules` 目录与 Debian 原厂隔离，回滚不冲突）+ `/proc/version` 带 `LINAS-NAS` 标识；
  - `0002-linas-proc-info.patch`：新增 `/proc/linas` 只读节点（`linas_info.c`），输出 product/release/arch。
  - 两补丁均基于下载的上游 v6.12.123 真实源码用 `diff -u` 生成，本机 `patch` 实测零 fuzz 应用且与预期文件字节级一致。
- NAS 配置 fragment `kernel/config/linas-nas.config`：panic/oops 5 秒自动重启自愈、EXT4/BTRFS/XFS/F2FS、MD 阵列与设备映射、AES-NI/DM-Crypt 加密、Docker/K3s 完整 cgroup/namespace/nftables、主流 1G/2.5G/10G 网卡与可选 BBR。`build.py` 在 `merge_config.sh` + `olddefconfig` 后校验 fragment 内所有符号在 `.config` 中存在，防止 Kconfig 拼写漂移。
- 构建器 `kernel/build.py`：支持完整编译（bzImage + modules + modules_install + depmod + Module.symvers 打包 `vmlinuz-<release>`、`modules-<release>.tar.gz`、`build-info.json`）与 `--prepare-only`。
- CI：新增 `.github/workflows/kernel.yml`（`kernel/**` 变更或手动触发），真实编译内核、校验产物并上传 artifact，并在 `debian:trixie` 容器内对自研内核源码编译 `zfs-dkms`（OpenZFS）验证 ZFS 模块兼容；主 `ci.yml` 门禁也纳入 `kernel/tests` 单元测试（7/7 本地通过）。
- 新增 `.gitattributes` 强制 `*.patch` 与 `kernel/**` 保持 LF，防止 Windows checkout CRLF 导致补丁失败。
- **当前边界**（Phase 1 结束时）：`image/build.py` 当时仍默认用 Debian 原厂内核；该边界已由 §6.7 接续完成整机镜像接入。

## 6.7 自研内核接入整机镜像与安装介质（Phase 2，2027-01-02）

- **内核配置补齐与严格校验**：`kernel/config/linas-nas.config` 新增 `EXFAT_FS`/`NTFS3_FS`（含 `NTFS3_FS_POSIX_ACL`）、`WIREGUARD`、`MACVLAN`/`IPVLAN`、`INET_DIAG`/`INET_UDP_DIAG`/`UNIX_DIAG`/`NETLINK_DIAG`；`kernel/build.py` 的 `verify_fragment_symbols` 从"符号存在"升级为"值生效"（`=y` 必须最终 `y`、`=m` 必须最终 `m` 或 `y`，整数/字符串精确一致），依赖不满足被 Kconfig 静默关闭会在 CI 编译前直接失败。`package_modules` 打包前剥离 `modules_install` 生成的 `build`/`source` 绝对路径符号链接，避免污染目标 rootfs。
- **缓存准备链**（`image/prepare-ci-cache.sh`）：移除原 Debian 6.12.123 内核头文件快照下载；改为在 `debian:trixie` 容器内安装内核/DKMS/initramfs-tools 构建依赖，运行 `python3 kernel/build.py` 编译 `6.12.123-linas1` 到 `image/.cache/linas-kernel/`；安装模块树与 `config` 后执行 `update-initramfs -c -k <release>` 生成匹配 initramfs；随后用 DKMS 针对自研内核源码编译 OpenZFS 并把 `zfs.ko`/`spl.ko` 写入 `image/.cache/zfs-modules/<release>/`；缓存就绪判据全部改为自研 release 产物。
- **镜像构建接入**（`image/build.py`）：新增 `--kernel {linas,debian}`（默认 `linas`）与 `select_kernel()`，校验缓存内 `build-info.json`/`vmlinuz`/`modules-<release>.tar.gz`/`initrd.img` 完整后解析 release；自研模式下 UKI 使用自研 vmlinuz+initrd，`verify_uki` 额外断言 `.uname` 段包含自研 release；rootfs overlay 注入完整 `usr/lib/modules/<release>/` 模块树（含 `modules.dep`/`modules.builtin` 并纳入 `verify_disk`）与对应 release 的 `extra/zfs.ko`、`extra/spl.ko`；安装器 busybox initrd 的模块规划重构为 `plan_installer_modules`/`read_installer_module`，兼容 `.ko` 与 `.ko.xz` 并直接从自研模块树取模块；磁盘 manifest 新增 `kernel_mode`、`kernel_release`。`--kernel debian` 保留原厂路径可回退。
- **CI 门禁**：`.github/workflows/image.yml` 缓存纳入 `image/.cache/linas-kernel` 且缓存键包含 `kernel/version.env`、`kernel/series`、`kernel/config/linas-nas.config`、`kernel/patches/**`、`kernel/build.py` 指纹；构建后新增校验步骤断言 manifest 的 `kernel_mode=linas`、`kernel_release` 与 `build-info.json` 一致且 ZFS/内核产物非空。`kernel/tests` 增至 10 项（严格 fragment 校验、符号链接剥离、安装器启动能力校验），新增 `image/tests/test_kernel_selection.py` 10 项（缓存缺失可操作报错、release/路径解析、不完整缓存拒绝、配置缺失/能力缺失拒绝、两份启动符号表同步契约、回退路径、模块包解压读取、`.ko`/`.ko.xz` 依赖规划、CLI/manifest 契约）。
- **安装器启动能力防回归**：核对自研内核产物确认安装器所需 `ISO9660_FS`/`VFAT_FS`/`MSDOS_FS`/`BLK_DEV_SR`/`CDROM`/`NLS_*`/`USB_XHCI_HCD`/`USB_EHCI_HCD` 均为内置 `=y`（因此 busybox initrd 只需 14 个外围模块）；新增 `kernel/build.py::INSTALLER_BOOT_SYMBOLS` 与 `verify_installer_boot_symbols()` 在构建期强制这些能力为 `y`/`m`，`image/build.py::select_kernel()` 对缓存内 `config` 再复核一次（缺失即拒绝构建），`prepare-ci-cache.sh` 就绪判据新增 `config`。
- **发布自愈**：`.github/workflows/image.yml` 发布步骤对 GitHub Release API 的 5xx 增加指数退避重试（`gh_retry`，最多 5 次），并把资产上传改为逐个上传 + `--clobber`，单个大资产失败只重试该资产；2027-01-02 `0.1.0.97`（提交 `58a5f06`）发布成功，latest 资产已切换至自研内核镜像（含 `linas-0.1.0.97-amd64-installer.iso.gz` 与两个分卷）。

- **QEMU/OVMF UEFI 冷启动冒烟验收**（2027-01-02）：新增 `image/boot_smoke.py`（定位 qemu/OVMF 固件、构造 q35+pflash+串口落文件命令、轮询串口日志、致命错误快速失败、超时/退出码兜底）与 11 项单元测试（版本匹配、原厂内核拒绝、无用户态不算通过、panic/根挂载失败/UEFI 失败识别、disk/iso 命令、OVMF 成对校验、假 qemu 进程轮询终止）。`.github/workflows/image.yml` 安装 `qemu-system-x86`/`ovmf`，在镜像校验后冷启动 16 GiB 原始 `linas.img` 并断言 `Linux version 6.12.123-linas1` + systemd 用户态，串口日志作为 artifact 上传。提交 `71c1a04` 运行 53307698800 实测通过（TCG 模式，内核开机 6.3s 进入 systemd），`0.1.0.99` 已发布。

## 7. 维护规则

1. 任何 PRD 外新增能力必须先在 `00-index.md` 编号反查表中登记或明确标“实验/范围外”；禁止只写代码不更新 PRD。
2. 任何替代/废弃决策必须同步更新本文件、`90-open.md`（原 K 保留并标已替代）和 `50-stack.md` 对应条目。
3. 任何“已完成/已实现”声明必须有代码、接口、界面、测试证据；仅构建通过不能写成端到端验收通过。