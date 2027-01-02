# LINAS PRD 唯一入口（00-index）

> 本文件是 LINAS PRD 的唯一索引入口。任何读者或开发代理先读本文件，再按“任务路由”只加载本次任务需要的文件与编号定义。禁止跳过本文件直接通读全部文档。

## 1. 阅读规则

1. 第一轮固定读：`00-index.md` → `01-conventions.md` → `02-derivation.md`；随后按任务路由加载目标模块。
2. 每个任务的首读文件不超过 3 个；需要核对状态机、异常码、数据字段或技术选型时，按第 4 节编号反查定位到具体文件与小节，不整篇加载无关文档。
3. 实现以本文档树为唯一规格来源；代码、测试、接口描述与 UI 文案出现冲突时，优先级为：用户本轮明确要求 > `01-conventions.md` > `02-derivation.md` > `F-*` 前台模块 > `A-*` 后台模块 > `30-states.md` / `40-exceptions.md` > `50-stack.md` > `90-open.md`；`51-benchmark.md` 只作事实依据，不直接产生需求；`92-change-register.md` 记录已发生的替代、延后与未实现差距，凡与旧正文冲突以 `92-change-register.md` 的登记状态为准。
4. 本 PRD 是给 LLM 开发直接消费的规格：动作表、权限、验收断言、状态机、异常判定与数据字典具有约束力；叙述性段落只用于解释来源和边界。
5. 本 PRD 不含开发周期、日期、工期、季度节奏与人员排期；`91-scope.md` 的 P0..P5 只表达能力包与依赖顺序。

## 2. 文件总览

| 文件 | 角色 | 编号范围 | 何时加载 |
| --- | --- | --- | --- |
| v1.11 | 00-index、92、image/*、.github/workflows/image.yml | CI 增加 QEMU/OVMF UEFI 冷启动冒烟验收（`image/boot_smoke.py`），真实冷启动 16 GiB 自研内核镜像并断言内核版本与 systemd 用户态 | 无新增编号 |
| v1.10 | 00-index、92、kernel/*、image/*、.github/workflows/image.yml | 安装器启动能力防回归（`INSTALLER_BOOT_SYMBOLS` 双重校验 + 缓存 config 就绪判据）；镜像发布步骤对 GitHub 5xx 重试并逐资产上传，0.1.0.97 自研内核镜像已发布至 latest | 无新增编号 |
| `00-index.md` | 唯一入口、任务路由、编号反查、更新规则 | 无 | 每次任务开始 |
| `01-conventions.md` | 产品边界、术语、全局规则 G、数据字典 D、能力 Key、校验顺序 | G-01..G-15、D-01..D-55 | 每次任务 |
| `02-derivation.md` | 形态推导、角色 M、推导编号 R、前后台对照 | R-01..R-24、M-01..M-09 | 每次任务；评审需求来源与缺口时 |
| `10-front-desktop.md` | 本地桌面：登录、安装首启、桌面壳、启动器、通知任务、控制中心、帮助 | F-01..F-07 | 桌面、登录、首启、全局搜索、电源与应急面板任务 |
| `11-front-files.md` | 前台文件：文件管理器、分享链接、文件请求、回收站、版本、搜索、压缩、预览 | F-20..F-27 | 文件、分享、上传收集、回收站、版本与全文检索任务 |
| `12-front-media.md` | 前台媒体：照片图库、相册人物、AI 索引、上传、影视音乐、播放转码、DLNA | F-40..F-48 | 相册、AI 检索、媒体库、播放器、音乐、DLNA 任务 |
| `13-front-apps.md` | 前台应用与虚拟化：应用中心、已安装应用、配置权限、容器、Compose、镜像、虚拟机、下载 | F-60..F-68 | 应用、容器、Compose、虚拟机、下载任务 |
| `14-front-account.md` | 前台个人账户：资料偏好、密码 MFA、会话令牌、配额与活动 | F-80..F-83 | 个人账户、安全凭据、会话与个人配额任务 |
| `15-front-backup.md` | 前台备份：覆盖度、任务向导、恢复向导、校验演练 | F-90..F-93 | 备份、恢复、恢复演练任务 |
| `20-admin-storage.md` | 后台存储：磁盘、Pool、Dataset、快照、复制、缓存、加密、外接、iSCSI、协议服务 | A-01..A-16 | 存储、共享协议、加密、快照、复制、iSCSI 任务 |
| `21-admin-identity-network.md` | 后台身份与网络：用户、组角色、目录、认证策略、接口、路由、防火墙、远程、反代、证书、诊断 | A-30..A-40 | 用户组、登录策略、AD/LDAP、网络、防火墙、DDNS、WireGuard、反代、证书任务 |
| `22-admin-apps.md` | 后台应用：仓库信任、生命周期、权限资源、容器运行时、虚拟化宿主机、镜像、GPU、下载、媒体治理 | A-50..A-58 | 应用仓库、容器引擎、虚拟机宿主机、GPU 直通、下载与媒体服务治理任务 |
| `23-admin-backup.md` | 后台备份：备份目标、任务保留、ZFS 复制站点、配置备份、恢复安全、完整性覆盖度 | A-70..A-75 | 备份目标与任务、跨站点复制、配置备份、恢复安全任务 |
| `24-admin-security.md` | 后台安全：态势、防病毒、基线、审计、SSH/SFTP、事件响应、API 与 Webhook | A-80..A-86 | 安全基线、杀毒隔离、审计、SSH/SFTP、安全事件、集成密钥任务 |
| `25-admin-system.md` | 后台系统：看板、指标、告警、通知、计划任务、时间、传感器风扇、UPS、更新、日志诊断、重置退役、隐私离线 | A-90..A-101 | 监控告警、计划任务、硬件传感、UPS、系统更新回滚、日志诊断、重置退役任务 |
| `30-states.md` | 状态机 S 与通用规则 | S-01..S-24 | 涉及对象状态迁移、按钮可用性、并发冲突时 |
| `40-exceptions.md` | 异常目录 E、错误响应、重试补偿、前端呈现 | E-01..E-60 | 设计错误分支、重试、提示与异常测试时 |
| `50-stack.md` | 技术决策矩阵、选型 T-20..T-55、目录进程、验证前置 V-01..V-07 | T-20..T-55、V-01..V-07 | 搭建骨架、依赖、进程边界、协议与选型评审时 |
| `51-benchmark.md` | 竞品事实 B、对照结论 C、来源 S-01..S-21 | B-01..B-12、C-01..C-12 | 核对竞品事实、解释范围取舍、避免功能漂移时 |
| `52-user-journeys.md` | 核心用户旅程 J、性能基线门禁 Q | J-01..J-10、Q-01..Q-08 | 编写或调整端到端旅程用例、性能预算与门禁、排查用户链路断点时 |
| `90-open.md` | 开放问题 O 与已关闭决策 K | O-01..O-15、K-01..K-10 | 触及未定边界时；按保守处理执行 |
| `91-scope.md` | 能力包 P0..P5、依赖关系、归属核对、能力包验收 | P0..P5 | 需要确定实现顺序和前置依赖时 |
| `92-change-register.md` | 结构性变更、已替代/延后/未实现差距、PRD 外实验能力、验证记录 | 无新增 C 编号 | 每次任务开始、核对实现状态、修改 PRD 或宣称完成度时 |

## 3. 任务路由（每个任务首读 ≤3 个文件）

| 任务 | 首读文件（≤3） | 完成判据 |
| --- | --- | --- |
| 明确产品边界、角色、对象与需求来源 | `00-index.md`、`01-conventions.md`、`02-derivation.md` | 能定位能力 Key、角色权限与推导依据 |
| 设计统一 API、错误响应、分页、幂等、审计 | `01-conventions.md`、`40-exceptions.md`、`50-stack.md` | 符合 G-03/G-05/G-11 与 E 编号 |
| 实现桌面壳、登录、安装首启与电源入口 | `01-conventions.md`、`10-front-desktop.md`、`30-states.md` | F-01..F-07 动作与权限通过，S-01/S-02/S-06 合法 |
| 实现文件管理器、分享链接、文件请求、回收站、搜索、压缩预览 | `01-conventions.md`、`11-front-files.md`、`30-states.md` | F-20..F-27 验收断言通过，权限与配额正确 |
| 实现照片图库、AI 索引、相册人物 | `01-conventions.md`、`12-front-media.md`、`30-states.md` | F-40..F-43 验收断言通过，索引任务可观测 |
| 实现媒体库、播放转码、音乐与 DLNA | `01-conventions.md`、`12-front-media.md`、`40-exceptions.md` | F-44..F-48 的失败分支与降级符合 E 定义 |
| 实现应用中心、已安装应用、配置权限 | `01-conventions.md`、`13-front-apps.md`、`22-admin-apps.md` | F-60..F-62 与 A-50..A-52 对齐，签名与权限生效 |
| 实现容器管理、Compose、镜像 | `01-conventions.md`、`13-front-apps.md`、`22-admin-apps.md` | F-63..F-65 与 A-53 对齐，禁止 Docker Socket 暴露 |
| 实现虚拟机与下载中心 | `01-conventions.md`、`13-front-apps.md`、`30-states.md` | F-66..F-68 验收通过，S-11/S-16 迁移合法 |
| 实现个人账户、MFA、会话、令牌与配额 | `01-conventions.md`、`14-front-account.md`、`21-admin-identity-network.md` | F-80..F-83 与 A-30/A-33 认证策略一致 |
| 实现备份中心、恢复向导、校验演练 | `01-conventions.md`、`15-front-backup.md`、`23-admin-backup.md` | F-90..F-93 与 A-70..A-75 对齐，恢复安全约束满足 |
| 实现磁盘、Pool、Dataset、快照、复制 | `01-conventions.md`、`20-admin-storage.md`、`30-states.md` | A-01..A-10 验收通过，危险操作二次确认生效 |
| 实现缓存、加密、外接存储、iSCSI | `01-conventions.md`、`20-admin-storage.md`、`40-exceptions.md` | A-11..A-14 验收通过，密钥与导出安全满足 |
| 实现 SMB/NFS/WebDAV/SFTP 协议服务与全局设置 | `01-conventions.md`、`20-admin-storage.md`、`24-admin-security.md` | A-16 默认安全策略生效，协议配置可回滚 |
| 实现用户、组角色、目录绑定与认证策略 | `01-conventions.md`、`21-admin-identity-network.md`、`30-states.md` | A-30..A-33 权限矩阵与 S-01/S-20 通过 |
| 实现网络接口、路由 DNS、防火墙、远程访问、反代、证书 | `01-conventions.md`、`21-admin-identity-network.md`、`40-exceptions.md` | A-34..A-40 的确认、超时回滚与诊断输出满足 |
| 实现应用仓库、生命周期、升级治理与 GPU 分配 | `01-conventions.md`、`22-admin-apps.md`、`50-stack.md` | A-50/A-51/A-56 签名与回滚策略通过 |
| 实现媒体服务治理与下载服务治理 | `01-conventions.md`、`22-admin-apps.md`、`50-stack.md` | A-57/A-58 转码、索引与配置约束生效 |
| 实现备份目标、任务保留、ZFS 复制、配置备份与恢复安全 | `01-conventions.md`、`23-admin-backup.md`、`30-states.md` | A-70..A-75 与 S-08/S-21 验收通过 |
| 实现安全态势、杀毒隔离、基线加固、事件响应、API/Webhook | `01-conventions.md`、`24-admin-security.md`、`30-states.md` | A-80..A-86 中安全默认值与审计要求满足 |
| 实现审计、SSH/SFTP 与命令行访问 | `01-conventions.md`、`24-admin-security.md`、`21-admin-identity-network.md` | A-83/A-84 权限、允许组与审计脱敏通过 |
| 实现仪表盘、指标、告警、通知与计划任务 | `01-conventions.md`、`25-admin-system.md`、`40-exceptions.md` | A-90..A-94 阈值、状态与通知失败分支符合 E 定义 |
| 实现时间、传感器、风扇、UPS、更新回滚、日志诊断、重置退役 | `01-conventions.md`、`25-admin-system.md`、`30-states.md` | A-95..A-101 验收通过，A/B 槽与本地兜底生效 |
| 编写异常与恢复测试、故障注入 | `40-exceptions.md`、`30-states.md`、对应 `F-*` 或 `A-*` 模块 | 每个 E 编号有触发条件、响应与用户可见结果 |
| 搭建工程骨架、选型依赖、进程与目录 | `50-stack.md`、`01-conventions.md`、`90-open.md` | 技术验证 V-01..V-07 前置项明确，决策与许可风险有记录 |
| 核对竞品事实与范围取舍 | `51-benchmark.md`、`90-open.md`、`91-scope.md` | 不把竞品计划功能写成已上线，C/B 结论与范围一致 |
| 编写或调整核心用户旅程用例与性能门禁 | `52-user-journeys.md`、`01-conventions.md`、`30-states.md` | J-01..J-10 步骤在清单登记且状态码可断言，Q 预算可评审、无假失败 |
| 安排实现顺序与依赖 | `91-scope.md`、`00-index.md`、`02-derivation.md` | P0..P5 依赖与编号归属核对一致 |
| 修改 PRD 或新增功能 | `00-index.md`、`01-conventions.md`、目标模块 | 编号、引用、字典、状态机、异常码、索引同步更新 |

## 4. 编号反查

编号按域连续分配；未在本表出现的段内数字为保留编号，不表示缺失能力，也不得被引用或实现。B-01..B-04 位于 `51-benchmark.md` 第 2 节竞品画像小节标题内，B-05..B-12 位于第 3 节表格。

| 编号 | 定义文件 | 说明 |
| --- | --- | --- |
| F-01..F-07 | `10-front-desktop.md` | 本地桌面、登录、安装首启、窗口、搜索、通知任务、控制中心、帮助 |
| F-20..F-27 | `11-front-files.md` | 文件管理器、外链、文件请求、回收站、版本、搜索、压缩、预览 |
| F-40..F-48 | `12-front-media.md` | 图库、相册人物、AI 索引、照片上传、影视库、播放、进度、音乐、DLNA |
| F-60..F-68 | `13-front-apps.md` | 应用中心、已安装、配置、容器、Compose、镜像、虚拟机列表、创建快照、下载 |
| F-80..F-83 | `14-front-account.md` | 个人资料、密码 MFA、会话令牌、个人配额活动 |
| F-90..F-93 | `15-front-backup.md` | 备份总览、任务向导、恢复向导、校验演练 |
| A-01..A-16 | `20-admin-storage.md` | 存储总览、磁盘、Pool、Dataset、快照、复制、缓存、加密、外接、iSCSI、协议服务 |
| A-30..A-40 | `21-admin-identity-network.md` | 用户、组角色、目录、认证策略、接口、路由 DNS、防火墙、远程、反代、证书、诊断 |
| A-50..A-58 | `22-admin-apps.md` | 仓库、生命周期、权限资源、容器、虚拟化、镜像、GPU、下载、媒体治理 |
| A-70..A-75 | `23-admin-backup.md` | 目标、任务保留、ZFS 复制、配置备份、恢复安全、完整性覆盖度 |
| A-80..A-86 | `24-admin-security.md` | 安全态势、杀毒、基线、审计、SSH/SFTP、事件、API/Webhook |
| A-90..A-101 | `25-admin-system.md` | 看板、指标、告警、通知、计划任务、时间、传感风扇、UPS、更新、日志诊断、重置退役、隐私离线 |
| G-01..G-15 | `01-conventions.md` §3 | 全局规则 |
| D-01..D-55 | `01-conventions.md` §4 | 数据字典对象 |
| R-01..R-24 | `02-derivation.md` §3 | 推导编号 |
| M-01..M-09 | `02-derivation.md` §2.1 | 角色 |
| S-01..S-16 | `30-states.md` 主状态机 | 核心对象状态机 |
| S-17..S-24 | `30-states.md` 补充状态机 | Pool、隔离项、UPS、目录绑定、备份目标、远程挂载、反代规则、VM 快照 |
| E-01..E-60 | `40-exceptions.md` | 异常码与错误目录 |
| T-20..T-55 | `50-stack.md` §3–§4 | 技术选型条目；起始编号之前的区间为保留编号，不存在 |
| V-01..V-07 | `50-stack.md` §8 | 技术验证前置条件 |
| B-01..B-12 | `51-benchmark.md` §2–§3 | 竞品调研结论 |
| C-01..C-12 | `51-benchmark.md` §4 | 竞品对照结论 |
| J-01..J-10 | `52-user-journeys.md` §2 | 核心用户旅程：装机、登录/MFA、资料、用户组、文件、共享、应用、备份、监控、审计 |
| Q-01..Q-08 | `52-user-journeys.md` §4 | 性能基线门禁：预算来源、硬预算、漂移基线、降级与适用范围 |
| S-01..S-21 | `51-benchmark.md` §5 | 竞品来源；与前缀 S 状态机同名不同域，按文件上下文区分 |
| O-01..O-15 | `90-open.md` | 开放问题与保守处理 |
| K-01..K-10 | `90-open.md` | 已关闭决策（K-04 已被 K-09 替代，历史保留） |
| P0..P5 | `91-scope.md` | 能力包与依赖顺序 |

### 4.1 关键词快速反查

| 关键词 | 首选编号 | 定义文件 |
| --- | --- | --- |
| 登录/MFA/会话/锁定 | F-01、F-81、A-33、S-01/S-02 | `10-front-desktop.md`、`14-front-account.md`、`21-admin-identity-network.md`、`30-states.md` |
| 安装/首启/恢复模式 | F-02、F-03、F-06、A-98、A-100 | `10-front-desktop.md`、`25-admin-system.md` |
| 全局搜索/通知/任务 | F-04、F-05、F-07、D-20、D-21、S-06 | `10-front-desktop.md`、`01-conventions.md`、`30-states.md` |
| 文件/外链/文件请求/回收站/版本 | F-20..F-27、D-25、D-26、A-07 | `11-front-files.md`、`20-admin-storage.md` |
| 图库/人物/相册/AI 索引 | F-40..F-43、D-37..D-39 | `12-front-media.md` |
| 媒体库/播放转码/音乐/DLNA | F-44..F-48、D-40..D-44 | `12-front-media.md`、`22-admin-apps.md` |
| 应用/容器/Compose/虚拟机/下载 | F-60..F-68、A-50..A-58、S-09..S-11/S-16 | `13-front-apps.md`、`22-admin-apps.md`、`30-states.md` |
| 备份/恢复/校验/复制 | F-90..F-93、A-70..A-75、A-10、S-08/S-21 | `15-front-backup.md`、`23-admin-backup.md`、`20-admin-storage.md` |
| 磁盘/存储池/数据集/快照/缓存/加密 | A-01..A-12、A-15、S-03..S-05/S-17 | `20-admin-storage.md`、`30-states.md` |
| 外接/远程挂载/iSCSI/SMB/NFS/WebDAV | A-13、A-14、A-16、S-22 | `20-admin-storage.md`、`30-states.md` |
| 用户/组角色/AD/LDAP | A-30..A-33、D-01..D-03、D-50、S-20 | `21-admin-identity-network.md`、`01-conventions.md`、`30-states.md` |
| 网络/防火墙/WireGuard/DDNS/反代/证书 | A-34..A-40、D-45..D-49、S-12/S-15/S-23 | `21-admin-identity-network.md`、`30-states.md` |
| 安全基线/杀毒/隔离/审计/SSH/SFTP/安全事件/API/Webhook | A-80..A-86、S-18 | `24-admin-security.md`、`30-states.md` |
| 看板/指标/告警/通知/计划任务 | A-90..A-94、D-21..D-24、D-54 | `25-admin-system.md` |
| 时间/传感器/风扇/UPS/更新/日志诊断/重置退役/隐私 | A-95..A-101、S-13/S-19 | `25-admin-system.md`、`30-states.md` |
| 选型/进程/目录/技术验证 | T-20..T-55、V-01..V-07 | `50-stack.md` |
| 竞品事实与对照 | B-01..B-12、C-01..C-12、S-01..S-21 | `51-benchmark.md` |
| 核心用户旅程/端到端门禁/性能预算 | J-01..J-10、Q-01..Q-08 | `52-user-journeys.md` |
| 开放项与已关闭决策 | O-01..O-15、K-01..K-10 | `90-open.md` |
| 变更登记/替代/差距 | 见 §2 文件总览 | `92-change-register.md` |
| 能力包与依赖 | P0..P5 | `91-scope.md` |

## 5. 更新规则

1. **单一事实源**：同一字段、枚举、阈值只在 `01-conventions.md` 或唯一拥有该能力的 `F-*`/`A-*` 模块定义一次；其他文件只引用编号，不复制定义正文。
2. **编号不可复用**：已分配编号不改含义、不复用；删除功能时保留空号并在此处标注“已废弃”；新增功能只能在所属域尾部追加新编号，不能插入已有编号中间。
3. **跨文件同步清单**：改动一个功能必须同步检查并更新：所属 `F-*`/`A-*` 动作表与验收断言 → `01-conventions.md` 中涉及的 D 字段与 G 规则 → `30-states.md` 状态机 → `40-exceptions.md` 异常码 → `02-derivation.md` 的 R/M 映射 → 本文件任务路由与编号反查。任一项不适用时在变更说明中写明理由。
4. **新增编号**：新增 F/A/S/E/D/R/M/T/B/C/O/K/P 编号前先查第 4 节确认未占用；写入定义文件后在 `00-index.md` 第 4 节登记，并更新文件头“本文件编号范围”。
5. **文件头一致性**：每个文档第一行的“本文件编号范围”必须与实际定义范围一致；`00-index.md` 第 2 节与第 4 节必须与实际文件清单一致。
6. **禁止占位**：不得写入未决占位符、问号占位、未完成标记或省略式引用；真实未决事项必须登记为 `90-open.md` 的 O 编号，并给出保守处理与决策方。
7. **禁止开发时间表**：不得新增日期、工期、里程碑周期、季度节奏；需要排序时只更新 `91-scope.md` 的 P0..P5 依赖关系。
8. **竞品证据等级**：新增或修改竞品声明时必须附来源 URL 并落在 `51-benchmark.md` 的 B/C/S 编号内；官方“计划”“即将推出”必须标注为未上线，不得改写成既有能力。
9. **验证顺序**：修改后按 `01-conventions.md` 第 6 节校验顺序复核；执行编号交叉检查时须确认所有被引用编号都有定义、无重复定义、无悬空引用。
10. **变更记录**：每次结构性变更在本节末尾追加一行“版本｜变更文件｜变更摘要｜影响编号”。

### 变更记录

| 版本 | 变更文件 | 变更摘要 | 影响编号 |
| --- | --- | --- | --- |
| v1.0 | 全量 PRD | 初始基线：入口、约定、推导、前台、后台、状态、异常、选型、竞品、开放项、范围包 | 全部 |
| v1.1 | 00-index、01-conventions、02-derivation、21、25、50、51、90、91、92 | 同步已落地的 systemd-boot/UKI 自研 A/B 更新、原生 Web 桌面、自研安装器；新增国内 DDNS/ACME DNS-01/通知渠道/应用模板/更新预下载；将 RAUC、Vue、Calamares、本地物理桌面标为已替代/延后；登记 dm-verity、真实 UEFI 验收、i18n、证书上传等未实现差距及 PRD 外实验功能 | K-04/K-09/K-10、T-23..T-25、T-40/T-41、A-37/A-39/A-93/A-98、O-13..O-15、F-01..F-07 |
| v1.2 | 00-index、52、92 | 新增核心用户旅程与性能基线门禁章节（J-01..J-10、Q-01..Q-08），把"接口对"补到"链路通" | J-01..J-10、Q-01..Q-08 |
| v1.3 | 00-index、52、92 | CI 作业编排拆分：集成测试 5 分片并行、旅程门禁独立作业，消除"作业超时把门禁饿死"的结构性风险 | J-01..J-10、Q-01..Q-08 |
| v1.4 | 00-index、52、92 | 集成测试运行时对齐生产多线程运行时；特权代理调用增加"不可用快速失败"窗口与更短单次超时，把"外部依赖缺失"从分钟级阻塞压到单次超时 | J-01..J-10、Q-01..Q-08 |
| v1.8 | 00-index、92、ci.yml | 新增 `kernel/` 自研内核工程（Linux 6.12.123 源码基线 + 补丁集 + NAS 配置 fragment + build.py）与独立 CI 编译/ZFS 联编流水线 | 无新增编号 |
| v1.9 | 00-index、92、kernel/*、image/*、.github/workflows/image.yml | 自研内核接入整机镜像与安装介质：默认 `--kernel linas`（`--kernel debian` 回退），prepare-ci-cache 编译内核/生成匹配 initramfs/重编 ZFS 模块，UKI uname 与 manifest 内核版本门禁 | 无新增编号 |
| v1.7 | 00-index、92 | 一功能一页面按 data-gap-key 精确归属；全局安全响应头（CSP/nosniff/frame/referrer/permissions）；CSS 颜色字面量清零并统一 token 管理，附契约门禁 | 无新增编号 |
| v1.6 | 00-index、92 | 结果型 JSON 全部改为可视化（geViz 字段表/标签/表格/缩进树 + 原始折叠），替换 gap_ext/pages 的裸 JSON 弹窗与 toast；新增防回归契约门禁 | 无新增编号 |
| v1.5 | 00-index、52、92 | 文件管理器七项交互落地（右键菜单/多选批量/拖拽/视图排序/详情预览/剪贴板），按钮统一图标化；新增内核/契约/DOM 三层前端门禁（76 项）与图标存在性、栅格列数、窄屏 stretch 门禁；登记真实渲染验收发现并修复的 3 个布局缺陷 | F-20..F-27（实现侧）、J-05（补充前端覆盖）、Q 不适用 |