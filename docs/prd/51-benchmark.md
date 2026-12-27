> 加载时机：需要核对竞品事实、解释某能力为什么存在、避免功能范围跑偏或对外表述失实时加载 ｜ 依赖：01-conventions、02-derivation、50-stack ｜ 本文件编号范围：B-01..B-12（调研结论）与 C-01..C-12（对照表）

# 51 竞品基准与事实核验

## 1. 调研边界

| 项 | 规则 |
| --- | --- |
| 调研日期 | 2026-12-20；所有“官方明确”只代表调研日公开页面可核实的内容 |
| 证据等级 | A=官方产品页/官方帮助/官方技术文档明确写出；B=官方新闻稿明确写出但带可用时间或条件；C=第三方评测/截图；D=未核实，不进入结论 |
| 使用原则 | C 级只用于理解界面布局与交互风格，不用于功能有无判断；B 级不得写成“已上线”或“稳定可用”；官方文档没有提到的能力不写“不支持”，统一写“官方材料未提及” |
| 不比较的内容 | 价格、硬件销量、商业市场份额、未公开的内部架构、性能数字；不以截图外观推断内部实现 |
| 竞品版本 | 飞牛 fnOS（官方站点与帮助中心 v1）；群晖 DSM 7.4（2026-06-16 官方发布稿与规格页）；TrueNAS 27（官方文档站标注 Early Release Documentation，页面最后修改 2026-10-01）；Unraid 官方文档（unraid-os 与 Connect 文档） |

## 2. 竞品事实卡

### 2.1 飞牛 fnOS（B-01）

| 维度 | 官方事实（A 级除注明外） | 来源 |
| --- | --- | --- |
| 系统基础 | 基于 Debian 发行版深度开发；支持 x86 硬件；官网首页称正版免费（个人免费使用，商业用途需购买授权） | fnOS 官网首页、`fnnas.com/purchase/enterprise` |
| 平台 | 官网下载页存在手机/电视相关入口；帮助中心有 fnOS V1 文档；官网首页称 FN Connect 支持 P2P 远程访问，页面宣传新版本 40Mbps 带宽 | fnOS 官网、下载页、帮助中心 |
| 存储 | 创建存储空间帮助页与公开截图显示可选择 ext4、Btrfs、ZFS；官网首页称支持 7 种 RAID 模式；帮助页有 SSD 缓存、硬盘休眠说明 | `help.fnnas.com/articles/v1/volume/create`、官网首页 |
| 文件协议 | 官方资料列出 SMB 3 多通道、NFS、WebDAV、DLNA；官网首页称文件管理支持外链分享；帮助中心另有跨设备同步、网盘挂载相关文章 | fnOS 官网、帮助中心索引 |
| iSCSI | 帮助文档列出创建 iSCSI、LUN、Target、IQN 访问权限、CHAP 单向与相互认证；截图显示 LUN 容量与置备类型 | `help.fnnas.com/articles/v1/iscsi/iscsi-create.md`、`/v1/iscsi/iscsi-group`、`/fnosV1/iscsi/iscsi-chap.md` |
| 虚拟机 | 帮助中心有虚拟机文档；官方资料称 VM 支持硬件直通 | `help.fnnas.com/articles/fnosV1/virtual-machine/index.md` |
| 应用 | 官网首页应用中心列出 Docker、Portainer、Jellyfin、qBittorrent、AList、transmission；开发文档入口 `developer.fnnas.com` | fnOS 官网首页 |
| 影视 | 官网首页列出自动刮削、海报墙、多端同步播放进度、实时转码与多格式播放；下载页有播放器 App | fnOS 官网、`fnnas.com/download?key=media_app` |
| 相册 | 官网首页列出以文搜图、本地人脸识别、苹果实况/安卓动态照片/RAW 预览、时间轴与文件夹视图；合作页有 AI 相册功能拼图 | fnOS 官网、`fnnas.com/alliance/beelink` |
| 备份 | 帮助文档有加密备份；资料列出备份到百度网盘、阿里云盘、加密与文件名混淆 `.fot` | `help.fnnas.com/articles/v1/backup/encrypted` |
| 版本信息 | 官网首页截图中出现 fnOS 版本号 v0.8.10；不据此推断正式版本路线 | 官网截图（B 级：截图可含时间差） |

**fnOS 可借鉴点（进入 LINAS 需求）**：Web 桌面降低首次使用门槛；iSCSI 的 IQN 访问组与 CHAP 配置粒度；影视自动刮削、多端进度与实时转码；AI 相册的以文搜图、人脸、RAW/实况照片支持；备份加密与文件名混淆；手机/TV 多端触达。**不照搬点**：FN Connect 中心化远程访问（LINAS 限定 WireGuard、DDNS、反向代理）；未公开源码授权条款允许的二次分发（LINAS 不依赖 fnOS 任何代码或二进制）；v0.x 版本号与迭代节奏（LINAS 不写开发周期，按能力依赖交付）。

### 2.2 群晖 DSM 7.4（B-02）

| 维度 | 官方事实 | 来源 |
| --- | --- | --- |
| 版本与定位 | DSM 7.4 于 2026-06-16 官方发布；定位 AI 辅助管理、协作与存储效率 | Synology 新闻稿 `synology.com/en-us/company/news/article/dsm74` |
| 套件与规格范围 | DSM 7.4 技术规范列出：账户与群组、Storage Manager、共享文件夹、SMB/AFP/FTP/NFS/Rsync、File Station、搜索索引、网络与外部访问、安全登录、系统监控、Cloud Sync、WebDAV、Synology Drive、Office、Photos、Hyper Backup、Snapshot Replication、Active Backup、VMM、SAN Manager、High Availability、Directory/SSO/OAuth/LDAP/RADIUS、Surveillance Station、AI Console | DSM 7.4 技术规范 `synology.com/en-global/dsm/7.4/software_spec` |
| File Station | DSM 7.2 File Station 规格页列出回收站、ACL、Windows ACL、外链有效期/访问时间/密码、文件请求、外链中心、远程/云挂载、ISO 虚拟盘、上传队列 1,000、共享文件夹 512、本地用户 16,000 的限制 | File Station 规格 `synology.com/en-eu/dsm/7.2/software_spec/dsm`（版本为 7.2，引用时未当作 7.4 新增） |
| AI 管理（官方新闻稿，带计划时间） | DSM Agent 为内置 AI 顾问；新闻稿写明 DSM Agent 计划在 2026 Q3 可用，DSM Agent 2.0 的自动化工作流为后续更新；AI Search、ChatPlus、Meet 计划在 2026 Q4 可用 | 同上新闻稿及脚注 |
| Drive AI Search | 需 GPU 支持；用自然语言描述查找文件，端侧嵌入模型识别图片与文档内容 | 同上新闻稿 |
| 存储效率 | HDD 后处理去重与压缩；官方脚注注明需要 Synology 硬盘 | 同上新闻稿及脚注 |
| 隐私/账户边界 | 新闻稿宣传本地部署与数据隐私控制；DSM Agent 截图中出现“On-Screen Awareness”开关与数据收集提示 | 同上新闻稿截图（B 级） |

**判定说明**：DSM 7.4 发布稿中的 DSM Agent 可用时间与 AI Search/ChatPlus/Meet 可用时间以脚注形式给出，截至调研日未以“已上线稳定功能”计入比较；LINAS 的本地 AI 相册与运维助手定位于本机可关闭、可离线、不向厂商上传内容的实现，避免把计划功能当作卖点对比。**LINAS 不覆盖的 DSM 能力**：Office 文档套件、Surveillance Station 视频监控、High Availability 双机、完整 Directory/SSO/OAuth 身份提供商（LINAS 仅做目录成员加入，不像 AD 域控或 IdP 那样对外提供认证服务）、商业套件的硬件绑定能力。

### 2.3 TrueNAS 27（B-03）

| 维度 | 官方事实 | 来源 |
| --- | --- | --- |
| 文档状态 | TrueNAS 文档站该页标注 Early Release Documentation，跟随 TrueNAS 27 releases，页面最后修改 2026-10-01；部分能力为 Early Access | `truenas.com/docs/scale/27/` |
| 发布节奏 | 年度发布节奏与简化版本编号 27.0；年内提供功能包、安全更新与热修复 | 同上 |
| WebShare 与 TrueSearch | WebShare 提供浏览器文件访问（不要求 SMB/NFS 挂载）：浏览、上传、下载、管理文件、文件夹创建、筛选、快照时间线、可分享链接、隐藏文件切换；通过 TrueNAS Connect 配置，需要 Dataset 与至少一个启用 WebShare 访问的本地用户；TrueSearch 索引文件名、内容、文件类型，加密 Dataset 不索引；SMB Spotlight 搜索使用 TrueSearch，需连接 TrueNAS Connect 或 TrueNAS Enterprise 的等价许可 | 同上 |
| 对象存储 | TrueNAS Object Interface（S3 API）为 Early Access；bucket 为 ZFS Dataset；支持快照、配额、复制、完整性；27-RC.1 覆盖分片上传、对象标签、ACL、版本与不可变；版本与 Object Lock 需 Connect Plus 许可或 Enterprise | 同上 |
| 容器 | 25.04 实验引入，27 正式支持；企业 HA 支持容器故障切换（需静态 IP） | 同上 |
| 企业 HA | Enterprise HA 系统支持有状态 SMB 故障切换 | 同上 |
| Fusion Pools | 存储分层为 Enterprise 功能，热/冷层之间迁移数据，访问路径不变 | 同上 |
| 数据面 | OpenZFS 2.4（混合池、物理块重写、默认用户/组/项目配额、scrub 时间窗口）；Linux 内核 6.18 | 同上 |
| API | 移除已弃用 REST API；现代化 JSON-RPC 2.0 WebSocket API，支持 SCRAM-SHA-512 API Key 双向认证 | 同上 |

**说明**：KEY_FACTS 中“WebShare MCP Server Early Access”未在本次重取的官方页面片段中出现，可能是另一页内容，本文不引用该条。**LINAS 取舍**：采用 OpenZFS 2.4 与强快照/复制语义；对外 API 保留 REST/JSON + WebSocket 事件并生成 OpenAPI，不照搬移除 REST；S3 对象存储不入首发范围；企业双控 HA、Fusion 分层、MCP Server 不入范围。TrueNAS 对 API 的严格契约、授权与可脚本化值得对标。

### 2.4 Unraid（B-04）

| 维度 | 官方事实 | 来源 |
| --- | --- | --- |
| 系统形态 | 安装并启动于 USB 闪存；根文件系统载入内存；系统配置数据保存在启动盘；x86_64 | `docs.unraid.net/unraid-os/getting-started/what-is-unraid/` |
| 阵列与奇偶校验 | 支持不同容量磁盘；可逐盘增加磁盘而不重整现有数据；最多 2 块奇偶校验盘；实时更新奇偶校验；由奇偶校验重建故障盘 | 同上 |
| 缓存 | cache 盘加速写入，Mover 将数据迁移到主阵列；cache pool 可用 Btrfs/ZFS 提供冗余 | 同上 |
| 应用与虚拟机 | Docker 容器与 Community Applications；KVM/QEMU/libvirt；VFIO 直通；VirtIO/VirtFS；OVMF（UEFI 与 Secure Boot）；CPU 绑核、内存隔离、PCI/USB 直通（含 GPU）；i440fx 与 Q35；Intel VT-x/AMD-V | 同上 |
| Unraid Connect | 官方文档列出云端仪表盘、通知、Flash 备份与可选远程访问 | `docs.unraid.net/zh/unraid-connect/overview-and-setup/` |

**LINAS 取舍**：借鉴 Docker + KVM/VFIO 的开箱即用组合与清晰的硬件直通说明；不采用 USB 闪存启动与根文件系统载入内存的形态（LINAS 用内置系统盘 A/B 槽与只读根）；不实现“不同容量磁盘混合在单一奇偶校验阵列中逐盘扩容”的阵列，LINAS 用 ZFS mirror/raidz 拓扑并要求同一 vdev 内磁盘容量按最小盘计（扩容通过替换更大盘或添加新 vdev，具体操作以 A-05 为准）；不提供官方中心化 Connect 服务。

## 3. 能力对照矩阵

图例：● 官方明确支持；◐ 官方明确但带条件、Early Access 或附计划时间；○ 官方材料未提及或本次未核实；— 不在 LINAS 范围。**本表“LINAS 设计”列已按 92-change-register 同步当前实际交付：浏览器 Web 桌面、systemd-boot/UKI/自研更新器；本地物理 Qt 桌面与 RAUC 为已替代的 v1.0 规划，仅保留作对照依据。**

| 能力 | LINAS 设计 | 飞牛 fnOS | 群晖 DSM 7.4 | TrueNAS 27 | Unraid | LINAS 依据 |
| --- | --- | --- | --- | --- | --- | --- |
| 本地物理显示器桌面 | 当前不交付（浏览器 Web 桌面；本地物理 kiosk 延后，K-10/O-13） | ○（官方页面展示 Web 桌面） | ○（官方页面展示 DSM Web 桌面） | ○（Web 界面） | ○（WebGUI） | F-01..F-07（本地部分延后）、K-10 |
| 浏览器/PWA 管理台 | 原生 HTML/CSS/JS Web 桌面宿主，响应式布局（完整 PWA 离线能力按验收为准） | ● Web 桌面 | ● DSM Web 桌面 | ● Web 管理界面 | ● WebGUI | F-01..F-07、K-09 |
| 存储文件系统 | OpenZFS 2.4 唯一托管数据池 | ● ext4/Btrfs/ZFS | ● Storage Manager（官方规格列出） | ● OpenZFS 2.4 | ● 奇偶校验阵列 + Btrfs/ZFS cache pool | A-04、A-07、T-21 |
| 快照/时间线 | ZFS 快照、自动方案、保护 hold | ○（官方材料未在本次核实） | ● Snapshot Replication | ● ZFS 快照与复制 | ○（本次材料未核实） | A-08、A-09 |
| ZFS 整 Dataset 复制 | ZFS send/receive 异机、原始加密 | ○ | ◐ Snapshot Replication 官方规格列出 | ● OpenZFS 复制基础 | ○ | A-10、A-72 |
| 外部/远程文件协议 | SMB 2.1+/3、NFSv4.1（v3 可选）、WebDAV、SFTP | ● SMB/NFS/WebDAV/DLNA，SMB3 多通道 | ● SMB/AFP/FTP/NFS/WebDAV | ● SMB/NFS（官方规格） | ○（本次材料未逐条列出协议） | A-07、A-16、A-84 |
| iSCSI + CHAP | LUN/Target/IQN ACL/单向与相互 CHAP | ● | ● SAN Manager | ●（官方规格体系含块存储） | ○ | A-14 |
| 外链分享、文件请求 | 外链（密码/有效期/次数）、文件请求、回收站、版本 | ● 外链分享（官网首页） | ● File Station 规格列外链与文件请求 | ● WebShare 可分享链接、快照时间线 | ○ | F-21..F-24 |
| 文件全文/内容搜索 | 文件名 + 可选 OCR/字幕全文；照片语义搜索 | ● 相册以文搜图 | ◐ TrueSearch 与 Drive AI Search（Drive AI Search 带 Q4 计划时间） | ● TrueSearch（需 Connect）；加密 Dataset 不索引 | ○ | F-25、F-42 |
| 影视媒体中心 | 刮削、海报墙、多端进度、实时转码、字幕、音乐 | ● | ○（本次官方规格未逐条核对媒体套件功能） | ○（非核心定位） | ○（应用中心可装第三方媒体） | F-44..F-47 |
| 本地 AI 相册 | 人脸聚类、以文搜图、重复检测、OCR；可关、离线运行 | ● | ◐ Photos/AI 相关功能（DSM 7.4 发布稿列 AI 能力，部分带计划时间） | ○（本次材料未列相册 AI） | ○ | F-41、F-42、A-58 |
| 应用中心 + Docker/Compose | 签名仓库、应用生命周期、Docker/Compose、原始容器 | ● 应用中心 + Docker/Compose | ● Package Center 与套件生态（容器管理具体未在本次规格逐条核对） | ● Containers 正式支持 | ● Docker + Community Applications | A-50..A-53、F-60..F-65 |
| 虚拟机 + 硬件直通 | KVM/QEMU/libvirt，PCI/USB 直通，VNC Web 控制台 | ● 硬件直通 | ● VMM | ●（虚拟化在 TrueNAS 体系中，本次未逐条核对直通） | ● VFIO、OVMF、CPU 绑核、PCI/USB/GPU 直通 | A-54、F-66..F-67 |
| 远程访问 | WireGuard + DDNS + 反向代理 + 认证网关，无厂商中继 | ● FN Connect P2P（免费，页面宣传 40Mbps） | ● 外部访问/DDNS 类能力在规格中列出 | ◐ WebShare 经 TrueNAS Connect 配置；可选远程访问 | ◐ Unraid Connect 可选远程访问 | A-37、A-38 |
| 备份与加密 | restic 文件级加密 + ZFS 复制 + 系统配置备份 + 演练 | ● 加密备份到百度网盘/阿里云盘（`.fot` 混淆） | ● Hyper Backup、Active Backup、Cloud Sync、Snapshot Replication | ● ZFS 复制与快照 | ○（本次材料未列全量备份套件；Connect 列 Flash 备份） | F-90..F-93、A-70..A-75 |
| 企业双机/HA | —（单机） | ○ | ● High Availability | ◐ Enterprise HA 与 SMB Stateful Failover | ○ | 范围外 |
| S3 对象存储 | — | ○ | ○（本次材料未列） | ◐ Early Access | ○ | 范围外 |
| 对外 API | REST `/api/v1` + WebSocket 事件 + Webhook + API Token | ○（公开 API 未在本次官方材料核实） | ○（开发接口需另行核实） | ● JSON-RPC 2.0 WebSocket（REST 已移除） | ○ | A-86、T-26 |
| 桌面原生客户端 | —（不提供原生 Android/iOS/TV；PWA + 浏览器） | ◐ 提供手机端/电视端入口（官网与下载页） | ○（本次材料未核对） | ○ | ○ | 范围外；PWA 替代 |
| 官方中继云 | —（无） | ● FN Connect | ○（本次材料未核对） | ◐ TrueNAS Connect 用于 WebShare 功能 | ◐ Unraid Connect | 范围外 |

**关于“○”的解读**：只表示本次选取的官方材料没有列出该能力，不代表竞品确定没有；例如 SMB 多通道、快照、备份套件可能在未纳入本次调研的页面。后续若要把“○”用于销售对比，必须先补充官方来源并升级证据等级。

## 4. 从竞品事实到 LINAS 设计的映射

| 编号 | 竞品事实 | 吸收方式 | LINAS 对应 | 不照搬的原因 |
| --- | --- | --- | --- | --- |
| C-01 | fnOS Web 桌面把应用、文件、设置集中在浏览器；多端 App 覆盖手机与电视 | 桌面壳 + 单 Web 工程 + PWA；核心管理不依赖另一台设备 | F-01..F-07、T-40、T-41 | 不复制其皮肤；不自研手机/电视原生客户端，PWA 兼顾 |
| C-02 | fnOS SMB 3 多通道、iSCSI CHAP 双方向、VM 硬件直通 | 服务级 SMB 多通道开关；LUN IQN 访问控制与双方向 CHAP；VFIO 直通 | A-16、A-14、A-54 | 全部经自研控制面与参数化特权代理实现，不复用其配置脚本 |
| C-03 | fnOS 影视多端进度与实时转码；AI 相册以文搜图、人脸、RAW/实况 | 媒体库、播放进度、HLS 转码与字幕；本地 CLIP/人脸/OCR 索引 | F-40..F-48、A-58 | 不内置第三方影视 App 作为系统组件；模型可关可清；媒体索引只读源文件 |
| C-04 | fnOS 加密备份到网盘并混淆文件名 | restic 原生加密仓库 + 通用目标（SFTP/S3/WebDAV/本机/USB/LINAS 设备），不绑定特定网盘 | F-90..F-93、A-70..A-75 | 不实现特定网盘私有 SDK；使用标准协议降低锁定 |
| C-05 | DSM File Station 的外链有效期/密码、文件请求、回收站、上传限额与用户规模 | 外链中心、文件请求、回收站、配额、游标分页、限流 | F-21..F-24、A-07、D-25、D-26、G-03 | 不照搬其套件生态与许可绑定；LINAS 外链密码加失败锁定，文件请求独立限额 |
| C-06 | DSM Agent 由 AI 提供系统管理建议并提示对话数据收集 | 当前不做云端或对话式 AI 顾问；帮助与安全基线以确定性规则实现；预留本地诊断知识库属于开放项 O-07 | F-07、A-82 | 不引入数据出站的对话式顾问；避免无依据的风险评分 |
| C-07 | TrueNAS 27 年度发布、OpenZFS 2.4、默认用户/组/项目配额、scoped scrub | OpenZFS 2.4 基线；用户主目录 Dataset 配额；scrub 时间窗口 | T-21、A-30、A-15 | 不绑定年度版本号；LINAS 版本号只做语义化，不写日历节奏 |
| C-08 | TrueNAS 27 移除 REST、强化 JSON-RPC WebSocket 与 SCRAM 认证 | REST 保持公开并对 OpenAPI 做契约测试；WebSocket 仅做事件流；API Token 仅存哈希并可 IP 限制 | G-03、A-86 | 不采用纯 JSON-RPC，因为浏览器与第三方脚本接入成本高；不因竞品移除 REST 而跟风 |
| C-09 | TrueNAS WebShare 浏览器文件访问、分享链接、快照时间线、TrueSearch 需 Connect；加密 Dataset 不索引 | 浏览器文件访问与快照/版本时间线、分享链接；加密 Dataset 仅索引文件名与路径，不索引全文（O-04） | F-20、F-24、F-25、O-04 | 不要求外部云账号或 Connect 才能用 WebShare；不自动索引加密 Dataset 内容 |
| C-10 | Unraid USB 启动、内存根、不同容量盘 + 奇偶校验、逐盘扩容、cache pool Btrfs/ZFS | 采用 Docker/KVM/VFIO 的硬件直通体验；不采用 USB/内存根；用 ZFS vdev 规则替代混合容量单一阵列 | T-23、A-04..A-07、A-54、A-56 | 系统盘 A/B 槽更易做完整性与回滚；ZFS 提供端到端校验和、快照与复制；混合容量需求用不同 vdev 表达并明确空间利用率提示 |
| C-11 | Unraid Connect 云端仪表盘、通知、Flash 备份、可选远程访问 | 不做官方云；通知走用户自配 SMTP/Webhook；远程走 WireGuard/DDNS/反向代理；系统配置备份做本地与用户目标 | A-37、A-93、A-73 | 避免账号依赖与厂商侧元数据；用户自行掌控凭据 |
| C-12 | 四家均把应用与虚拟机作为平台能力；群晖强调套件与 HA，TrueNAS 强调 ZFS 与企业存储，fnOS 强调中文易用与 AI 相册 | LINAS 定位：本地桌面 + 隐私优先 + ZFS 完整数据生命周期 + 标准协议 + 中文优先 + 单一控制面；不追求套件数量与双机 HA | 01 产品边界、02 推导 | 资源集中在数据安全、文件协作、媒体、AI 相册、应用/虚拟机与可验证的系统更新 |

## 5. 竞品能力缺口与 LINAS 的差异化结论

| 编号 | 结论 | 证据/说明 |
| --- | --- | --- |
| B-05 | 本地物理桌面原为 LINAS v1.0 规划的形态差异，但当前发布基线已改为浏览器 Web 桌面（K-10 延后本地 kiosk） | 四家官方公开资料均以 Web 界面为主；LINAS 当前同样以浏览器桌面交付，本地物理显示器恢复/应急入口尚未交付；后续若补 kiosk 再恢复此差异说明，不能把规划写成已具备 |
| B-06 | 数据面统一到 OpenZFS 2.4 是 LINAS 的简化优势也是约束 | 与 TrueNAS 同源；相较 fnOS 多文件系统并存，LINAS 只维护一套快照/复制/配额/加密语义；代价是不支持 Btrfs 与 ext4 作为 Pool 主数据系统（外接卷仍支持 ext4/XFS/exFAT 只读或读写挂载） |
| B-07 | 隐私默认是无厂商云账号、无中继、无遥测 | 对照 fnOS FN Connect、Unraid Connect、TrueNAS Connect 的云/远程入口；LINAS 把这些能力改成 WireGuard、DDNS、用户自配反向代理与通知渠道，用户承担公网可达性的配置责任 |
| B-08 | 可验证的更新与回滚是功能不是口号，但当前真实 UEFI 端到端验收尚未完成 | 当前已替换为 systemd-boot/UKI 双 ESP + 自研 format 2 签名更新器 + A/B 槽 + S-13 boot_ok 三次健康检查与断电回滚写进验收断言（K-09）；RAUC 为已废弃方案。竞品公开材料未在本次调研中逐条核对启动失败自动回滚机制；LINAS 需完成 V-02 真实 UEFI 验收后才能宣称该能力通过 |
| B-09 | 本地 AI 只在用户选择启用时运行，且可清除 | fnOS 的 AI 相册功能是官方卖点；LINAS 同样提供以文搜图与人脸，但模型包需签名验证、可关、清除只清派生索引不删原图；不提供云端 AI 顾问 |
| B-10 | 不拼套件数量，拼协议兼容与数据可搬走 | DSM 套件范围显著更广；LINAS 只覆盖 01 定义范围，所有用户数据在 ZFS Dataset 中，可通过标准协议、ZFS send/receive 与 restic 仓库迁出；不提供专有数据格式 |
| B-11 | 远程访问是责任边界而非产品短板 | 不提供官方中心化中继意味着用户需要自行处理公网 IP、端口、DDNS 或 WireGuard；A-37/A-38 提供可验证配置、UPnP 白名单与失败提示，但不在文档中承诺“无需配置即可远程” |
| B-12 | 竞品“计划中的 AI”不作为 LINAS 的落后点 | DSM 7.4 发布稿脚注把 DSM Agent 2.0、AI Search、ChatPlus、Meet 标注为计划可用；LINAS 不将未发布功能列入对比，自己的范围表也不使用未经验证的模型能力声明 |

## 6. 来源清单

| 编号 | 来源 | URL | 用途 |
| --- | --- | --- | --- |
| S-01 | 飞牛 fnOS 官网 | https://www.fnnas.com | 产品定位、应用中心、影视、AI 相册、FN Connect、外链分享、存储与 RAID |
| S-02 | 飞牛帮助中心：虚拟机 | https://help.fnnas.com/articles/fnosV1/virtual-machine/index.md | 虚拟机能力入口 |
| S-03 | 飞牛帮助中心：创建存储空间 | https://help.fnnas.com/articles/v1/volume/create | ext4/Btrfs/ZFS 选项 |
| S-04 | 飞牛帮助中心：iSCSI 创建 | https://help.fnnas.com/articles/v1/iscsi/iscsi-create.md | iSCSI/LUN/Target |
| S-05 | 飞牛帮助中心：iSCSI 用户组 | https://help.fnnas.com/articles/v1/iscsi/iscsi-group | IQN 权限 |
| S-06 | 飞牛帮助中心：iSCSI CHAP | https://help.fnnas.com/articles/fnosV1/iscsi/iscsi-chap.md | 单向与相互 CHAP |
| S-07 | 飞牛帮助中心：加密备份 | https://help.fnnas.com/articles/v1/backup/encrypted | 加密备份 |
| S-08 | 飞牛官方下载页 | https://fnnas.com/download?key=tv | 多端入口（下载页） |
| S-09 | 飞牛 × 零刻合作页 | https://fnnas.com/alliance/beelink | AI 相册与全闪硬件宣传 |
| S-10 | 群晖 DSM 7.4 技术规范 | https://www.synology.com/en-global/dsm/7.4/software_spec | DSM 功能与套件列表 |
| S-11 | 群晖 DSM 7.4 官方新闻稿 | https://www.synology.com/en-us/company/news/article/dsm74 | DSM Agent、AI Search、ChatPlus/Meet、HDD 去重压缩与脚注可用时间 |
| S-12 | 群晖 File Station 规格 | https://www.synology.com/en-eu/dsm/7.2/software_spec/dsm | File Station 与 DSM 7.2 规格数字 |
| S-13 | TrueNAS 文档入口 | https://www.truenas.com/docs/ | TrueNAS 文档体系 |
| S-14 | TrueNAS 27 文档 | https://www.truenas.com/docs/scale/27/ | WebShare、TrueSearch、S3 Early Access、Containers、HA、OpenZFS 2.4、Linux 6.18、API 变化 |
| S-15 | Unraid 官方文档：What is Unraid | https://docs.unraid.net/unraid-os/getting-started/what-is-unraid/ | USB 启动、内存根、阵列与奇偶校验、cache pool、Docker、KVM/VFIO |
| S-16 | Unraid 官方文档：FAQ | https://docs.unraid.net/unraid-os/troubleshooting/faq/ | 产品常见问题（补充核验） |
| S-17 | Unraid Connect 概览（中文） | https://docs.unraid.net/zh/unraid-connect/overview-and-setup/ | 云端仪表盘、通知、Flash 备份、可选远程访问 |
| S-18 | RAUC 集成文档（EFI，历史选型来源；RAUC 已由 K-09 替代为 systemd-boot/UKI/自研更新器，仅保留追溯） | https://rauc.readthedocs.io/en/v1.10.1/integration.html | EFI 后端、BootNext/BootOrder 与双槽引导；不再作为当前实现依赖 |
| S-19 | RAUC 参考（bootloader/EFI 流程，历史选型来源；已替代） | https://rauc.readthedocs.io/en/latest/reference.html | EFI 后端状态切换；仅在追溯历史方案时参考 |
| S-20 | OpenZFS on Linux 发布页 | https://zfsonlinux.org/index.html | OpenZFS 2.4.5、2.3.9 发布信息 |
| S-21 | OpenZFS 官方文档构建页 | https://openzfs.github.io/openzfs-docs/Developer%20Resources/Building%20ZFS.html | OpenZFS 2.4 构建说明 |

## 7. 维护规则

- 任何竞品能力表述必须能追溯到 S-xx 官方来源；没有来源的写成“待核实”，不得进入对照矩阵的 ●/◐。
- 竞品发布计划功能时，按发布日重新核对官方页面；只有官方确认可用后才把 ◐ 改为 ●，并在 B 结论中更新说明。
- 若后续新增 S3 对象存储、企业 HA、云端中继、原生移动客户端，先改 01 产品边界，再改本文件对照矩阵与 91-scope，不得在实现文档中先行暗增。