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
10. **操作体验遗留**：全量原始 JSON 编辑表单及浏览器原生 `confirm`/`prompt`/`alert` 已清理；仍存在只读 JSON 诊断折叠（`PRE` 组件，仅用于查看日志/属性/事件详情）和由后端路径校验决定的手填服务器绝对路径字段（后续可增加目录选择器）；尚无浏览器自动化回归测试。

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

## 6.2 本轮补充验证（特权边界、媒体隔离、防火墙与资源安全基线）

- 详细设计与未决边界见 `docs/architecture-service-boundaries.md` 与根目录 `SECURITY.md`。
- **已实测通过**：
  - `cargo test -p linasd-priv --locked`：7 项全部通过（含 `DlnaConfig` D-Bus 签名一致性、DLNA 路径/数量/类型校验与媒体 UID 作用域隔离、防父目录符号链接写公钥）。
  - `cargo clippy -p linasd-priv --all-targets --locked -- -D warnings`：exit 0。注意 `linasd` 主 crate 基线仍有约 1,478 条 clippy 风格告警与 86 条 rustc 告警，本轮未做全仓格式化或全量 clippy `-D warnings`（避免上万行无关格式化改动掩盖安全修复）；CI 仅在 `linasd-priv` 开启 `-D warnings`。
  - `linasd` 集成测试（2 核 4 GiB 无 Swap VM，低内存单线程链接参数）：`task_security` 1 通过（Admin 对 shell 增改复制运行删查日志 403、危险 env 422、列表脱敏、Owner root 运行密码再认证与错误密码拒绝）、`media_apps` 3 通过、`nas_api` 1 通过（含既有 `render_firewall` 断言）、`firewall_nft` 1 通过（4 种配置组合经真实 Debian 12 nftables 1.0.6 在隔离 network namespace 中 `nft -c` 语法检查与连续两次 `nft -f` 加载）；`system_ntp`/`system_timezone` 与 `--bin linasd` 均编译通过（`EXIT=0`）。
  - 本轮真实 nft 验证抓到并修复了一个真实缺陷：`table inet` 下 DNAT 裸写 `dnat to <ip>` 被 nftables 拒绝（`ip or ip6 must be specified`），已改为 `dnat ip to` 并对 `internal_ip` 做 IPv4 解析后输出；`destroy table` 在 nftables 1.0.6 不支持，已改为单事务 `add table`+`delete table` 兼容写法。
  - `image/tests` Python 测试 12 项通过（新增 3 项：ZFS ARC 上限计算边界、媒体 UID 固定分配与冲突报错、媒体 unit 沙箱/D-Bus 策略/update.pub 路径）；`packaging/tests` DNS 测试 7 项通过；`web/*.js` 全部 `node --check` 通过；`scripts/check_code_quality.py` 本地输出 `QUALITY_GUARDRAILS_OK`。
  - systemd 4 个 service 与 2 个 slice 经 `systemd-analyze verify` 解析无指令错误；Nginx 配置（含共享安全响应头 include）经本地 `nginx -t` 验证通过（本地 nginx 1.18 测试副本临时将 `http2 on` 转写为旧 listen 语法，仓库目标配置仍为 Debian 13 指令）；无头 Chromium 实测 `linasRunShellTask` 密码掩码、403 重输与取消不发请求（`UI_SHELL_FLOW_OK`）。
  - 静态默认配置 `packaging/nftables.conf` 在命名空间内通过 `nft -c -f` 与两次连续 `nft -f` 实际加载（`STATIC_NFT_IDEMPOTENT_APPLY_OK`）。
- **明确未执行/未完成（不得当作已验收）**：
  - 未构建新 ISO/镜像、未做 UEFI/QEMU 真机或虚拟机端到端验收（按用户要求先完成代码层闭环）。
  - `scripts/zfs_resilience_drill.sh` 仅做 `bash -n` 与权限跳过测试：当前非 root 无 ZFS 模块环境实测返回 `77` 跳过，未执行真实池快照回滚/崩溃注入演练。
  - MiniDLNA 仍为共享单实例配置（`minidlna@<app>` 多实例未实现）；跨进程 GPU 转码租约主控 API 仲裁未实现（已修复伪租约与吞错）；未一次性拆 6 个领域守护进程；严格 CSP（`script-src 'unsafe-inline'`/`onclick` 收敛）未上线。
  - `cargo fmt --all` 未全仓执行；`cargo audit` 未接入 CI。

## 6.3 本轮补充验证（跨进程租约仲裁、DLNA 多实例、危险操作确认与 CI 门禁）

- **GPU 转码租约主控仲裁**：新增迁移 `0047_transcode_leases.sql`、`crates/linasd/src/internal_api.rs`、媒体侧 Unix HTTP 客户端 `media_app/internal.rs`；`gpu.rs` 删除进程内 `CPU_ACTIVE`，CPU 并发/GPU 占用从 `transcode_leases` 统一判定；`security.rs` 30 秒循环回收过期租约；三个媒体 unit 增加 `LINAS_INTERNAL_SOCKET=/run/linas/internal.sock`。
- **MiniDLNA 实例隔离**：新增 `packaging/systemd/linas-dlna@.service`；`linasd-priv` 的 `PrivConfig` 改为 `media_apps: Vec<(String,u32)>`，`ApplyDlna`/`GetDlnaStatus` 增加实例名并按 UID 限定媒体服务只能操作自身实例；镜像生成 4 个 `/etc/minidlna-*.conf`、缓存/日志目录并 mask 自带 `minidlna.service`；主控 `media.rs` 校验全局端口冲突并在失败时回滚 MiniDLNA 配置；媒体应用保存后经内部 API 同步端口并重渲染防火墙（`network.rs` 同时放行启用实例的 1900/端口）；任一失败按旧配置回滚。
- **危险存储操作收口**：核查 `start_erase`（序列号 + 密码）、`retire_pool_member`/`format_external`/`replace_pool_device`（确认文本）、`delete_pool`/`delete_dataset`/`rollback_snapshot`/`release`（确认文本 + 保护检查）；补齐 `delete_snapshot` 确认文本校验（`confirm == 快照名`）并更新前端 `uiPrompt` 与 `prd_backend` 测试。
- **CI 门禁**：`.github/workflows/ci.yml` 新增 `cargo-audit`（漏洞门禁）与 `zfs-drill`（`ubuntu-24.04` 安装 ZFS 模块后以 `LINAS_ZFS_DRILL_REQUIRED=1` 运行 `scripts/zfs_resilience_drill.sh`，任何跳过都判失败）。
- **本轮实测**：
  - `cargo test -p linasd-priv --locked` 7 项通过；`cargo clippy -p linasd-priv --all-targets --locked -- -D warnings` 通过（含 D-Bus 六元组签名、实例隔离、跨实例/跨 UID 拒绝、实例配置互不覆盖与 systemctl 调用断言）。
  - 新增 `crates/linasd/tests/gpu_lease.rs` 3 项通过：双 UID 共享全局 CPU 配额与 429、跨应用续期/释放拒绝、重复释放幂等、过期租约 sweep 回收、DLNA 端口冲突 409 与多实例防火墙渲染、真实 Unix 套接字内核 `SO_PEERCRED` 识别与 0660 权限。
  - `scripts/check_code_quality.py` 输出 `QUALITY_GUARDRAILS_OK`；`image/tests` 13 项通过（新增 DLNA 实例 unit/镜像配置/mask 断言）；`packaging/tests` 7 项通过；`web/*.js` 全部 `node --check` 通过。
  - `scripts/zfs_resilience_drill.sh`：非 root 默认返回 77；`LINAS_ZFS_DRILL_REQUIRED=1` 时返回 1（门禁不可跳过）。GitHub 托管 runner 上真实 ZFS 演练结果以 Actions `zfs-drill` job 为准，本地无特权环境未执行真实池创建。
  - `cargo check --workspace --all-targets --locked` 最终 exit 0（lib 既有告警未清理）；受影响集成测试全部通过：`firewall_nft` 1、`gpu_lease` 3、`media_apps` 3、`nas_api` 1、`prd_backend` 2（含删除快照缺少确认 400、确认文本错误 422、确认正确后不再被确认校验拦截、保护快照 409）。
  - `cargo audit` 与 `zfs-drill` 的 CI 结果需推送后由 GitHub Actions 实测确认；本轮未在本地执行 `cargo audit`（需联网拉取 advisory DB）。
- **仍未完成/不宣称的项**：未拆分六领域进程；主 crate clippy 基线告警未全量清理；前端 `innerHTML`/内联 `onclick` 未收敛故未启用严格 CSP；未重建镜像、未做 UEFI/QEMU/真机 systemd 多实例与真实 GPU 转码演练。

## 7. 维护规则

1. 任何 PRD 外新增能力必须先在 `00-index.md` 编号反查表中登记或明确标“实验/范围外”；禁止只写代码不更新 PRD。
2. 任何替代/废弃决策必须同步更新本文件、`90-open.md`（原 K 保留并标已替代）和 `50-stack.md` 对应条目。
3. 任何“已完成/已实现”声明必须有代码、接口、界面、测试证据；仅构建通过不能写成端到端验收通过。