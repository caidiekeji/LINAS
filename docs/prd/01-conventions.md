> 加载时机：新成员进入项目、开发 API/数据模型/全局校验前必读 ｜ 依赖：无 ｜ 本文件编号范围：G-01..G-15、D-01..D-55

# 01 全局约定与数据字典

## 1. 产品边界

| 项目 | 定义 |
| --- | --- |
| 产品名 | LINAS |
| 产品形态 | 独立安装的 x86_64 Linux NAS 操作系统，提供浏览器 Web 桌面管理台与响应式布局（本地物理图形桌面按 K-10 延后，当前不交付）、NAS 核心服务与容器/虚拟机运行时 |
| 部署单元 | 单机；一台设备内可有多存储池、多共享文件夹、多应用、多虚拟机 |
| 首要场景 | 家庭与 1–50 人小团队的文件集中存储、照片视频管理、影音播放、应用托管、虚拟机、备份容灾 |
| 设备入口 | 物理显示器 + 键盘鼠标；局域网浏览器；通过 WireGuard 或反向代理访问的浏览器；SMB/NFS/WebDAV/SFTP/iSCSI/DLNA 协议客户端 |
| 不在本 PRD 范围 | ARM64 发行版、多节点 HA 集群、在线迁移、AD 域控制器、官方中心化中继云、原生 Android/iOS/TV 客户端、公有云多租户控制台、付费计费系统 |
| 默认语言 | zh-CN；可选 en-US；术语与错误码不随语言变化 |
| 默认时区 | 安装向导选择；候选来自 IANA tzdata；未选择时使用 UTC |

## 2. 术语

| 术语 | 定义 |
| --- | --- |
| 数据池 Pool | 由一块或多块磁盘通过 ZFS 管理的存储池，是冗余与容错边界 |
| VDEV | Pool 内的虚拟设备，类型为 mirror、raidz1、raidz2、raidz3、single、cache、log、spare |
| 数据集 Dataset | Pool 内可独立设置配额、快照、压缩、加密的 ZFS 数据集；用户可见的共享文件夹是一类 Dataset |
| 共享文件夹 Shared Folder | 绑定一个 Dataset、拥有 ACL 与协议开关的用户可见目录；UI 继续使用该名称 |
| 逻辑容量 | 新建 Dataset 时显示的可写字节上限；quota=0 表示只受 Pool 可用空间限制 |
| 保护快照 | 设置 hold 且带截止时间的快照；截止前 LINAS 业务接口拒绝删除与回滚清理 |
| 外部共享链接 | 面向未登录访客的限时 URL；可设密码、下载次数、只读或上传 |
| 文件请求 | 用户创建的上传入口，访客只能上传，不可浏览目录 |
| 任务 Job | 耗时操作实例；所有创建/修改/复制/校验/恢复任务可追踪、可取消或可恢复 |
| 应用 App | 由 LINAS 应用清单描述的 OCI 容器工作负载集合，可包含一个或多个容器 |
| 原始容器 Container | 用户在容器管理中直接创建的 Docker 容器；不受应用级升级与回滚管理 |
| 系统槽 Slot | A/B 双根分区之一；同一时刻仅一个槽为 active |
| 配置版本 Version | 控制面记录的乐观锁版本号；每次成功修改递增 1 |

## 3. 全局规则

### G-01 身份、角色与权限判定

| 项 | 规则 |
| --- | --- |
| 访问者类型 | `user`、`external_guest`、`app_workload`、`scheduled_job`、`remote_system` |
| 系统角色 | `owner` 唯一且不可停用；`admin`；`operator`；`user` |
| 角色默认能力 | owner=全部；admin=全部，但不能停用/删除 owner、不能关闭 owner 本地解锁（`owner_local_unlock`）、不能修改 owner 角色；operator=查看系统、启停任务、处理告警、管理备份运行，不能修改账户/存储拓扑/防火墙/更新；user=仅个人与获授权数据 |
| 数据权限 | 独立于系统角色；通过用户/组 ACL 授予共享文件夹与文件路径权限 |
| 有效角色 | 用户有效角色 = `max(D-01.role, 通过 D-03 绑定的组角色)`，优先级 `owner > admin > operator > user`；D-03 角色只允许 `admin`、`operator`，不得产生 owner；`owner` 仅通过本地直接角色持有，且 owner 组不参与组角色绑定；每次请求按有效角色重新计算，角色变更在下一次请求生效并撤销超出新角色的会话能力 |
| 判定顺序 | 认证 → 账户 active → 会话有效 → MFA 完成 → 系统能力权限 → 数据 ACL → 字段级脱敏 → 审计 |
| 拒绝响应 | 未认证 `401 LINAS-AUTH-001`；已认证无能力 `403 LINAS-AUTHZ-001`；对象不可见与不存在统一返回 `404 LINAS-NOT-FOUND`，防止枚举 |
| 数据范围 | 授权路径默认继承到子路径；显式 deny 优先于 allow；所有者可收回授权；移动跨共享文件夹时重新校验目标 ACL |
| 字段脱敏 | 密码、密钥、恢复码、Token、私钥永不返回；SMTP/备份/目录绑定凭据返回 `********` 与 `configured=true` |

### G-02 凭据、密码与多因素认证

| 项 | 规则 |
| --- | --- |
| 用户名 | 1–32 字符，表达式 `^[a-z][a-z0-9_.-]{0,31}$`；保留名 `root,system,admin0,daemon,bin,sys,sshd,linas,guest,nobody` 不允许；创建后不可修改用户名，可修改显示名 |
| 显示名 | 1–64 个 Unicode 字符；允许空格；不得以控制字符开头 |
| 密码 | 10–128 个 Unicode 字符；不强制大小写/数字/符号组合；必须与原密码不同；不得等于用户名、主机名、显示名；比对包内前 10,000 条弱密码；服务端使用 Argon2id（memory=64 MiB, iterations=3, parallelism=2） |
| 密码重置 | 管理员重置生成 20 字符一次性临时密码；用户下次登录必须改密；临时密码 24 小时失效 |
| MFA | TOTP（SHA-1, 30 秒, 6 位）与 WebAuthn；**默认对所有角色可选、不强制绑定**，安装向导不要求配置 MFA；Owner/Admin 可在认证策略 A-33 中按需开启角色级强制开关（`admin_mfa_required`、`operator_mfa_required`、`user_mfa_required` 均默认 `false`）；用户也可在 F-81 自行开启或关闭（受强制策略约束时除外）；首次开启 TOTP 提供 10 个一次性恢复码，Argon2id 哈希存储，仅显示一次 |
| 会话 | 浏览器空闲 30 分钟锁定、绝对有效期 12 小时；勾选“记住此设备”后绝对有效期 30 天；本地桌面会话空闲 10 分钟锁屏；同一账户最多 32 个并发会话，超出时淘汰最久未使用会话 |
| API Token | 前缀 `linas_pat_`；仅创建时显示一次；数据库存 SHA-256 哈希与末 6 位；有效期 1–365 天或永不过期；权限取创建者权限与 token scopes 的交集 |
| 恢复 | 物理本地会话验证密码后可重置 MFA；owner 遗失全部因素时，使用恢复码或恢复模式 U 盘重置；禁用设备加密前必须验证对应解锁凭据 |

### G-03 API、错误与实时事件

| 项 | 规则 |
| --- | --- |
| 基础路径 | `/api/v1`；桌面与 Web 前端使用同一 API；外部集成仅使用公开 `/api/v1` 与 `/api/v1/events` |
| 编码 | 请求与响应 `application/json; charset=utf-8`；时间戳 ISO 8601 带偏移或 `Z`；ID 使用 UUIDv7 字符串 |
| 错误格式 | `application/problem+json`：`{type,title,status,code,detail,field_errors[],trace_id,retryable}` |
| 通用错误码 | 参数 `LINAS-VALID-001`；认证 `LINAS-AUTH-001`；MFA `LINAS-AUTH-002`；锁定 `LINAS-AUTH-003`；权限 `LINAS-AUTHZ-001`；不存在 `LINAS-NOT-FOUND`；冲突 `LINAS-CONFLICT`；配额 `LINAS-QUOTA-001`；忙 `LINAS-BUSY`；依赖不可用 `LINAS-DEPENDENCY`；版本过期 `LINAS-VERSION-001`；限流 `LINAS-RATE-001`；内部错误 `LINAS-INTERNAL-001` |
| 长任务 | 预计超过 2 秒且有副作用的操作返回 `202 {job_id, resource_id}`；前端跳转任务中心；幂等键重复提交返回同一任务 |
| 实时事件 | WebSocket `/api/v1/events`；事件 `{type, ts, resource, resource_id, version, payload}`；客户端重连携带 `Last-Event-ID`，补发最近 1,000 条或 10 分钟事件，超出则返回 `resync=true` 并重新拉取列表 |
| 请求超时 | 普通 API 服务端 15 秒；同步健康检查 3 秒；前端 30 秒超时；文件传输使用独立上传会话，不受该超时限制 |
| 限流 | 登录：同一账户默认 5 次失败/10 分钟 → 锁 15 分钟（失败阈值 3–10、锁定 5–60 分钟由 A-33 策略调整，默认值见 A-33）；同一源 IP 20 次失败/10 分钟 → 锁 30 分钟；API：每 Token 600 次/分钟；外部分享下载：每链接 60 次/分钟 |

### G-04 列表、分页、筛选与排序

| 项 | 规则 |
| --- | --- |
| 分页 | 游标分页；查询参数 `page_size` 默认 50、范围 1–200；响应 `{items,next_cursor,total?}`；`total` 仅在耗时可控的配置列表返回 |
| 排序 | 查询参数 `sort=field:asc|desc`；默认按 `created_at:desc`；允许字段在端点 schema 声明；非法字段返回 `LINAS-VALID-001` |
| 筛选 | 多值用逗号；区间用 `from,to`；时间区间为左闭右开 `[from,to)`；未知筛选参数返回 `LINAS-VALID-001` |
| 文件列表 | 默认按名称升序、目录优先；支持名称、修改时间、大小、类型排序；10,000 条以上分页批次 200；搜索接口使用游标 |
| 空态 | 每个列表必须区分：从未创建（展示创建按钮）、筛选无结果（展示清除筛选）、无权查看（不提示对象存在）、加载失败（展示重试） |

### G-05 并发、幂等与事务

| 项 | 规则 |
| --- | --- |
| 乐观锁 | 可编辑配置对象带 `version`；修改请求必须携带 `If-Match: <version>`；不匹配返回 `409 LINAS-VERSION-001` 与 `current` 快照 |
| 幂等键 | 创建任务、创建备份、创建分享链接、提交订单类接口要求 `Idempotency-Key`（UUID）；服务端保留 24 小时；同键同载荷返回首次结果；同键不同载荷返回 `409 LINAS-CONFLICT` |
| 单对象写互斥 | Pool/Dataset/Disk/Interface/VM 生命周期写操作使用对象级租约；租约 30 秒续期；冲突返回 `409 LINAS-BUSY`，响应含 `holder_job_id` |
| 状态写保护 | 后端状态机为唯一真相；前端禁用仅作提示，不能替代后端校验 |
| 跨资源事务 | 使用 Outbox 表；资源写入与事件/任务投递同事务；任务执行失败不回滚已提交的不可逆数据操作，必须记录补偿动作或可恢复状态 |
| 文件操作 | 文件管理器复制先写临时名 `.linas-part-<uuid>`，完成后原子重命名；跨 Dataset 移动按“复制 → 校验大小与摘要 → 删除源”，删除源失败则保留两份并标记 `partial` |

### G-06 时间、容量与精度

| 项 | 规则 |
| --- | --- |
| 存储 | 后端统一 UTC 微秒时间戳；展示按用户时区；计划任务按系统时区，夏令时重复时刻只执行首次，缺失时刻顺延 1 小时 |
| 容量单位 | 存储内部使用字节整数；界面使用 IEC：KiB、MiB、GiB、TiB、PiB，保留 1 位小数；磁盘厂商标称值不换算成营销单位 |
| 百分比 | 0.0–100.0，保留 1 位小数；容量告警阈值默认 warning=80.0%，critical=90.0%，full=100.0% |
| 速率 | 字节/秒内部值；界面按 B/s、KiB/s、MiB/s、GiB/s；网络链路速率按 bit/s |
| 时间显示 | 小于 60 秒显示秒；小于 24 小时显示“时:分”；更早显示 `YYYY-MM-DD HH:mm`；悬停显示秒与时区 |
| 硬件温度 | 摄氏度，整数显示；告警阈值以 A-92 内置规则为准（磁盘 55°C 警告、65°C 严重；主板/CPU 95°C 严重）；风扇控制温度曲线与安全上限见 A-96；G-06 不另设全局温度阈值 |

### G-07 命名、路径与文件约束

| 项 | 规则 |
| --- | --- |
| 主机名 | 1–63 字符，`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`；默认 `linas`；mDNS 名 `hostname.local`；重名时追加 `-2` 至 `-99` |
| 共享文件夹名 | 1–32 字符，`^[A-Za-z][A-Za-z0-9_.-]{0,31}$`；不区分大小写判重；不能为 `.`、`..`；全设备最多 512 个 |
| 共享链接/上传请求 | 公开 slug 为 22 字符 base62；不可枚举；修改标题不修改 slug |
| 文件系统非法名 | 禁止包含 NUL、`/`；共享文件夹内禁止名 `.linas-trash`、`.linas-versions`、`.linas-meta`；SMB 客户端发送 `:`、`*`、`?`、`"`、`<`、`>`、`|` 时由 Samba 映射，原文件不改名 |
| 路径长度 | 共享内相对路径 ≤ 4,096 字节；单段文件名 ≤ 255 字节；超限操作返回 `LINAS-VALID-002` |
| 隐藏文件 | 以 `.` 开头且不是系统保留目录的文件默认不展示；用户开启“显示隐藏文件”后展示；系统保留目录始终不展示 |
| 符号链接 | 文件管理器与外部分享解析符号链接时以共享根为边界；目标越界视为不可访问，返回 `LINAS-FS-003` |

### G-08 删除、回收站与保留

| 项 | 规则 |
| --- | --- |
| 配置对象删除 | 立即删除并可恢复仅限快照中的配置备份；所有删除写审计；被依赖引用的对象拒绝删除并列出引用者 |
| 文件删除入口 | 文件管理器、WebDAV、SMB 删除进入该共享文件夹回收站；NFS 与 SFTP 删除立即生效且不进入回收站，删除前 UI 与协议说明必须告知 |
| 回收站 | 每共享文件夹独立；默认开启，容量 50 GiB；可设 1–1,024 GiB；达上限先清除删除时间最早的条目；保留默认 30 天，范围 1–365 天；到期任务每日 03:00 清理 |
| 清空回收站 | 需要共享文件夹管理权限；二次确认输入共享文件夹名；清空动作不可撤销 |
| 永久删除 | 管理员在存储清理中可绕过回收站；需输入管理员密码与对象名；写审计并触发通知 |
| 快照删除 | 普通快照可删；保护快照在 `hold_until` 前拒绝删除与被动清理；删除 Pool/Dataset 时保护快照同样阻止操作直到过期或先显式解除保护 |

### G-09 上传、下载与预览限制

| 项 | 规则 |
| --- | --- |
| Web 上传 | 分片 8 MiB；单文件上限 100 GiB；单批次 10,000 个文件；断点续传保留 24 小时；超过单文件上限提示改用 SMB/SFTP |
| 上传会话 | 创建后返回 `upload_id`、已收字节、分片校验；15 分钟无分片写入则过期；过期清理临时文件 |
| 下载 | 单文件支持 Range；文件夹打包前检查压缩后估算大小 ≤ 可用临时空间 90%，否则拒绝并提示按目录分批 |
| 压缩格式 | 创建 zip、tar.gz、7z；解压 zip、tar、tar.gz、tgz、7z；加密压缩仅支持 zip（AES-256）与 7z（AES-256）；拒绝绝对路径与 `..` 穿越成员 |
| 预览 | 图片：JPEG、PNG、WebP、GIF、BMP、TIFF、HEIC、HEIF、AVIF；音频：MP3、AAC/M4A、FLAC、WAV、OGG、Opus；视频：MP4、MOV、MKV、WebM（H.264/HEVC/VP9/AV1 + AAC/Opus/MP3/FLAC，取决于浏览器解码）；文档：PDF、TXT、MD、CSV、DOCX、XLSX、PPTX、ODT、ODS、ODP（服务端转 PDF 预览，上限 50 MiB） |
| 转码 | 浏览器无法解码时按需转码；同一媒体同时转码数受硬件探测结果限制；无硬件编码器时使用 CPU，默认最多 2 路 1080p，超限排队 |
| 外部分享上传 | 单链接上传上限 50 GiB/文件；默认上传后进入 `上传收件箱` 子目录；不进入公开浏览 |

### G-10 任务与调度

| 项 | 规则 |
| --- | --- |
| 任务字段 | `id,type,title,state,progress 0–100,phase,resource,resource_id,created_by,started_at,ended_at,error,can_pause,can_cancel,resumable` |
| 状态语义 | 排队、运行、暂停、成功、失败、已取消、已中断；不可暂停任务 `can_pause=false`；取消只在安全点生效，取消中展示“正在安全停止” |
| 进度 | 阶段内单调递增；回滚/重试导致阶段回退时必须改变 `phase` 与 `attempt`，不使进度条倒退 |
| 重启恢复 | 标记 `resumable=true` 的任务在服务重启后回到排队；其余运行中任务标记 `interrupted` 并失败，错误码 `LINAS-JOB-001`；用户可重试并生成新任务 |
| 资源串行 | Pool 拓扑变更、Dataset 删除、Pool 导出同一 Pool 串行；备份与快照可并发；转码受流数上限控制 |
| 调度器 | 使用系统时区；任务错过触发时间 ≤ 15 分钟则立即补跑一次；超过 15 分钟跳过本次并写审计；重叠触发时已有实例运行中则跳过并记 `SKIPPED_OVERLAP` |
| 任务取消 | 删除类任务进入不可取消阶段后 `can_cancel=false`；前端隐藏取消按钮并说明当前阶段 |

### G-11 审计、日志与可观测

| 项 | 规则 |
| --- | --- |
| 审计事件 | 登录成功/失败、MFA 变更、账户/角色变更、ACL 变更、分享创建/撤销、文件删除/永久删除/恢复、Pool/Dataset 变更、快照删除/回滚、备份恢复、应用安装/权限变更、防火墙/远程访问变更、更新安装、恢复模式操作 |
| 审计字段 | `id,ts,actor_type,actor_id,source_ip,user_agent,action,resource_type,resource_id,outcome,reason,metadata,prev_hash,hash` |
| 防篡改 | 事件按日分片并形成哈希链；业务接口不提供修改/删除；每日 00:05 写入只读归档分片并记录 SHA-256；管理员可导出并校验哈希链 |
| 保留 | 默认 180 天，可设 30–3,650 天；到期前 7 天提醒；外部 Syslog 转发不替代本地保留 |
| 运行日志 | systemd-journald 保留 14 天或 1 GiB，先到先清理；应用日志按容器 3 个文件 × 10 MiB；系统日志导出时脱敏 |
| 指标采样 | 核心指标 10 秒采样保留 24 小时，1 分钟采样保留 30 天，5 分钟采样保留 365 天；采样失败不阻断业务 |

### G-12 通知与告警

| 项 | 规则 |
| --- | --- |
| 级别 | info、warning、critical；critical 同时写仪表盘、桌面通知与全部启用渠道 |
| 渠道 | 站内、本地桌面、邮件 SMTP、Webhook；Webhook 超时 5 秒，2 次重试，指数退避 1 秒/4 秒；HMAC-SHA256 签名头 `X-Linas-Signature` |
| 去重 | 同 `dedupe_key` 在 15 分钟窗口内合并计数；恢复后发送一条 resolved 通知 |
| 告警生命周期 | active → acknowledged → resolved；acknowledged 后在恢复前不再弹桌面通知；自动恢复条件满足时系统置 resolved |
| 静默 | 维护窗口 1–24 小时；静默期间事件仍记录，不发外部通知；critical 中“数据丢失风险”不可静默 |

### G-13 安全与隐私默认值

| 项 | 规则 |
| --- | --- |
| 默认拒绝入站 | 防火墙默认仅允许 LAN 网段访问桌面/管理端口 443；其余入站拒绝；UPnP 默认关闭 |
| 默认关闭 | SSH、SFTP、NFSv3、FTP（不提供）、iSCSI、DLNA、外部直连、遥测；由管理员显式开启 |
| 默认开启 | HTTPS 管理、SMB3（含签名、最低 SMB2.1）、自动安全更新检查、审计、SMART 监控、容量告警 |
| 云依赖 | 核心文件、存储、账户、备份、更新离线可用；仅元数据刮削、证书签发、时间同步、可选诊断上传需要外网 |
| 遥测 | 默认关闭；开启前展示字段清单；不采集文件名、路径、照片、文档、账户名、IP 完整值 |
| 出厂密钥 | 首次启动生成设备身份密钥与 TLS 私钥；每台设备唯一；不硬编码 |

### G-14 本地化与文案

| 项 | 规则 |
| --- | --- |
| 支持语言 | zh-CN、en-US；日期、数字、文件大小随语言；错误码与 API 字段不翻译 |
| 文案要求 | 错误文案由“发生了什么 + 当前数据状态 + 下一步动作”组成；禁止仅显示“操作失败” |
| 确认文案 | 不可逆操作必须写明对象名、影响范围、是否可恢复；破坏性确认要求输入对象名或管理员密码 |
| 无障碍 | 桌面与 Web 满足 WCAG 2.2 AA：键盘可达、焦点可见、对比度 ≥ 4.5:1、表单错误与字段关联、屏幕阅读器语义 |

### G-15 前后台与能力来源标记

| 项 | 规则 |
| --- | --- |
| 标记 | 【原始】来自用户明确要求；【推导:R-xx】来自 02-derivation 的推演行；【竞品参考:B-xx】来自 51-benchmark，仅作为参考，不作为需求成立依据 |
| 前后台成对 | 每个前台对象都有管理入口或规则配置入口；对照表在 `02-derivation.md` 第 4 节 |
| 缺省值 | 所有枚举有默认值；未声明的可选字段为 `null`，不得用空字符串代替 |
| 兼容性 | 数据池不因应用升级改变 ZFS feature flags；系统升级只允许提升到当前版本已支持的 feature flags；降级前检查不兼容标记并阻止 |

## 4. 数据字典

> 类型记号：`uuid`、`str(n)`、`text`、`int`、`bool`、`enum{...}`、`datetime`、`json`、`bytes`。`id` 均为 UUIDv7；`created_at/updated_at` 均为 UTC datetime；`version` 为 int 且默认 1。下列字段为全 PRD 唯一定义，功能文件只引用编号。

| 编号 | 实体 | 字段（类型，约束/说明） |
| --- | --- | --- |
| D-01 | User 用户 | `id uuid`；`username str(1..32)` 唯一；`display_name str(1..64)`；`role enum{owner,admin,operator,user}` 直接角色（有效角色按 G-01 与组角色取最高）；`auth_source enum{local,directory}`；`directory_binding_id uuid?`；`status enum{active,disabled,deleting}`；`uid int` 10000–59999 唯一；`gid int` 主组；`home_dataset_id uuid?` 指向自动创建的独立主目录 Dataset（D-08，name=`home-<username>`，purpose=user_data，ACL 仅本人 manage 与 Owner 组 manage；目录用户为空）；`quota_bytes int` 0=不限；`used_bytes int` 只读；`mfa_required bool`；`mfa_methods enum[]`；`password_hash bytes`（目录用户可空）；`password_changed_at datetime?`；`must_change_password bool=false`；`temp_password_expires_at datetime?`（临时密码创建后 24 小时）；`failed_login_count int`；`locked_until datetime?`；`last_login_at datetime?`；`version int` |
| D-02 | Group 组 | `id`；`name str(1..32)` 唯一；`description str(0..128)`；`kind enum{builtin,custom}`；`gid int` 20000–59999 唯一；`member_user_ids uuid[]`；`system_role enum{owner,admin,operator,user}?`；`version` |
| D-03 | RoleBinding 角色绑定 | `id`；`subject_type enum{user,group}`；`subject_id uuid`；`role enum{admin,operator}`；`created_by uuid`；`created_at` |
| D-04 | Session 会话 | `id`；`user_id`；`client_type enum{web,desktop,pwa,api}`；`device_name str(0..64)`；`ip str(0..45)`；`user_agent str(0..512)`；`mfa_state enum{pending,passed}`；`state enum{pending,active,expired,revoked}`；`created_at`；`last_seen_at`；`expires_at`；`revoked_reason str?` |
| D-05 | ApiToken 令牌 | `id`；`user_id`；`name str(1..64)`；`prefix str(8)`；`token_hash bytes`；`scopes str[]`；`expires_at datetime?`；`last_used_at datetime?`；`revoked_at datetime?`；`created_at` |
| D-06 | Disk 磁盘 | `id`；`serial str(1..64)` 唯一；`wwn str?`；`device_path str`；`model str`；`firmware str`；`media enum{hdd,ssd,nvme,usb,virtual}`；`size_bytes int`；`sector_bytes int`；`state enum{detected,unassigned,assigned,missing,retired,erasing}`；`health enum{unknown,healthy,warning,critical}`；`temperature_c int?`；`smart_attrs json`；`pool_id uuid?`；`vdev_id uuid?`；`power_on_hours int?`；`data_written_bytes int?`；`last_seen_at` |
| D-07 | Pool 存储池 | `id`；`name str(1..32)` 唯一，`^[a-z][a-z0-9_-]*$`；`state enum{creating,online,degraded,faulted,unavailable,exporting,exported,offline,destroying}`；`health enum{healthy,degraded,critical}`；`topology enum{single,mirror,raidz1,raidz2,raidz3,stripe}`；`size_bytes int`；`alloc_bytes int`；`free_bytes int`；`threshold_warn int=80`；`threshold_crit int=90`；`auto_scrub bool=true`；`auto_trim bool=true`；`autotrim bool=false`；`comment str(0..256)`；`version` |
| D-08 | Dataset 共享文件夹 | `id`；`pool_id`；`name str(1..32)`；`zfs_name str` 唯一；`mount_path str`；`purpose enum{user_data,app_data,vm_storage,block_storage,backup_target,system}`；`state enum{active,locked,deleting,deleted}`；`quota_bytes int` 0=不限；`reservation_bytes int=0`；`used_bytes int`；`compression enum{lz4,zstd,off}` 默认 lz4；`record_size int` 默认 131072；`atime enum{relatime,off,on}` 默认 off；`encrypted bool`；`key_state enum{none,available,locked}`；`recycle_enabled bool=true`；`recycle_quota_bytes int=53687091200`；`recycle_retention_days int=30`；`acl_mode enum{posix,smb}`；`snapshot_policy_id uuid?`；`version` |
| D-09 | Snapshot 快照 | `id`；`dataset_id`；`name str(1..128)` 唯一于 Dataset；`kind enum{manual,auto,pre_upgrade,pre_restore,backup}`；`created_by uuid?`；`created_at`；`logical_size_bytes int`；`referenced_bytes int`；`hold bool=false`；`hold_until datetime?`；`hold_reason str(0..128)?`；`state enum{creating,available,deleting,deleted}` |
| D-10 | SnapshotPolicy 快照方案 | `id`；`dataset_id`；`enabled bool=true`；`interval enum{hourly,every6h,every12h,daily,weekly}`；`at_minute int 0..59=0`；`at_hour int 0..23=2`；`weekday int 0..6=0`；`retention_count int 1..365=30`；`include_app_quiesce bool=false`；`last_run_at datetime?`；`next_run_at datetime`；`version` |
| D-11 | ReplicationJob 复制任务 | `id`；`name str(1..64)`；`dataset_id`；`direction enum{push,pull}`；`target_type enum{linas,ssh_zfs}`；`target_host str`；`target_dataset str`；`credential_id uuid?`；`schedule_cron str`；`enabled bool`；`bandwidth_limit_kbps int` 0=不限；`encrypted_raw bool=true`；`keep_source_hold bool=false`；`last_success_at datetime?`；`last_run_job_id uuid?`；`state enum{enabled,paused,deleting}`；`version` |
| D-12 | ExternalVolume 外部卷 | `id`；`disk_id`；`label str(0..64)`；`filesystem enum{ext4,xfs,btrfs,exfat,ntfs,fat32,hfsplus}`；`mount_path str`；`size_bytes int`；`free_bytes int`；`mounted bool`；`read_only bool`；`auto_mount bool=false`；`last_mounted_at datetime?` |
| D-13 | RemoteMount 远程挂载 | `id`；`name str(1..64)`；`protocol enum{smb,webdav,sftp}`；`host str`；`port int`；`remote_path str`；`username str`；`credential_id uuid`；`mount_path str`；`read_only bool=false`；`auto_mount bool=true`；`state enum{unmounted,mounting,mounted,error}`；`last_error str?`；`version` |
| D-14 | IscsiTarget 目标 | `id`；`name str(1..64)`；`iqn str` 唯一；`alias str(0..128)`；`enabled bool`；`auth enum{none,chap,chap_mutual}`；`chap_user str?`；`chap_secret_enc bytes?`；`mutual_user str?`；`mutual_secret_enc bytes?`；`port int=3260`；`version` |
| D-15 | IscsiLun 逻辑单元 | `id`；`name str(1..64)`；`dataset_id`；`target_id`；`zvol_name str`；`size_bytes int` ≥ 5 GiB；`provisioning enum{thick,thin}` 默认 thick；`block_size int=16384`；`state enum{creating,ready,deleting,error}`；`access_entries json[{initiator_iqn,permission:rw|ro|deny}]` 默认 deny；`version` |
| D-16 | KeyEnvelope 密钥封套 | `id`；`dataset_id`；`format enum{passphrase,keyfile}`；`kdf enum{argon2id,raw}`；`salt bytes`；`wrapped_key bytes`；`key_check bytes`；`auto_unlock bool=false`；`created_at`；`rotated_at`；`version` |
| D-17 | BackupTarget 备份目标 | `id`；`name str(1..64)`；`kind enum{linas_remote,local_path,usb,sftp,s3,webdav}`；`endpoint str`；`bucket_or_path str`；`credential_id uuid?`；`encryption enum{none,password,keyfile}`；`repo_password_enc bytes?`；`verify_after_write bool=true`；`state enum{untested,ready,error}`；`last_test_at datetime?`；`last_error str?`；`version` |
| D-18 | BackupJob 备份任务 | `id`；`name str(1..64)`；`source_type enum{dataset,path,app_config,system_config}`；`source_ids uuid[]` 或 `source_paths str[]`；`exclude_patterns str[]`；`target_id uuid`；`schedule_cron str`；`enabled bool=true`；`retention_keep_last int=14`；`retention_keep_daily int=7`；`retention_keep_weekly int=4`；`retention_keep_monthly int=6`；`bandwidth_limit_kbps int=0`；`pre_command str?` 仅管理员；`post_command str?` 仅管理员；`last_run_at datetime?`；`last_success_at datetime?`；`last_run_state enum{never,success,failed,running}?`；`next_run_at datetime?`；`version` |
| D-19 | RestoreJob 恢复任务 | `id`；`backup_job_id`；`target_snapshot_id str` 备份快照 ID；`mode enum{full,selective}`；`entries str[]`；`destination enum{original,alternate}`；`destination_path str?`；`conflict enum{skip,overwrite,rename}` 默认 rename；`state enum{queued,running,verifying,succeeded,failed,canceled}`；`restored_files int`；`restored_bytes int`；`error_code str?` |
| D-20 | Job 任务 | `id`；`type str(1..64)`；`title str(1..128)`；`state enum{queued,running,paused,succeeded,failed,canceled,interrupted}`；`progress int 0..100`；`phase str`；`resource_type str`；`resource_id uuid`；`created_by uuid?`；`created_at`；`started_at datetime?`；`ended_at datetime?`；`error json?`；`can_pause bool`；`can_cancel bool`；`resumable bool`；`attempt int=1`；`payload json` 敏感字段加密；`idempotency_key str?` |
| D-21 | Notification 通知 | `id`；`level enum{info,warning,critical}`；`title str(1..128)`；`body str(1..1024)`；`resource_type str?`；`resource_id uuid?`；`dedupe_key str?`；`state enum{unread,read}`；`created_at`；`read_at datetime?` |
| D-22 | Alert 告警 | `id`；`rule_id uuid`；`severity enum{warning,critical}`；`state enum{active,acknowledged,resolved}`；`resource_type str`；`resource_id uuid`；`summary str(1..200)`；`details json`；`occurrence_count int=1`；`first_seen_at`；`last_seen_at`；`acknowledged_by uuid?`；`resolved_at datetime?` |
| D-23 | AlertRule 告警规则 | `id`；`builtin_key str?`；`name str(1..64)`；`metric str`；`operator enum{gt,gte,lt,lte,eq,ne}`；`threshold number`；`duration_seconds int`；`severity enum{warning,critical}`；`enabled bool=true`；`mute_window_minutes int=15`；`version` |
| D-24 | NotificationChannel 通知渠道 | `id`；`kind enum{email,webhook,desktop}`；`name str(1..64)`；`enabled bool=true`；`config json`（密码/密钥加密）；`min_level enum{info,warning,critical}=warning`；`last_test_at datetime?`；`last_test_result enum{success,failed,never}`；`version` |
| D-25 | ShareLink 外部分享链接 | `id`；`slug str(22)` 唯一；`resource_type enum{file,folder,album,media}`；`resource_path str`；`title str(1..128)`；`created_by uuid`；`permission enum{download,upload}`（`media` 与 `album` 只允许 `download`）；`password_hash bytes?`；`expires_at datetime?`；`max_downloads int?` 1..100000；`download_count int=0`；`upload_count int=0`；`state enum{active,expired,exhausted,revoked}`；`created_at`；`revoked_at datetime?`；`version` |
| D-26 | FileRequest 文件请求 | `id`；`slug str(22)` 唯一；`target_dataset_id uuid`；`target_subpath str=上传收件箱`；`title str(1..128)`；`description str(0..1024)`；`created_by uuid`；`password_hash bytes?`；`expires_at datetime?`；`max_files int?` 1..10000；`max_total_bytes int?`；`received_files int=0`；`received_bytes int=0`；`allowed_extensions str[]` 空=全部允许；`state enum{active,expired,full,revoked}`；`version` |
| D-27 | AclEntry 访问控制项 | `id`；`dataset_id`；`path str` 相对共享根，空串=根；`subject_type enum{user,group,everyone}`；`subject_id uuid?`；`permission enum{read,write,manage,deny}`；`inherited bool`；`apply_to enum{this,children,all}`；`created_by uuid?`；`created_at` |
| D-28 | AuditEvent 审计事件 | `id`；`ts`；`actor_type enum{user,external_guest,app_workload,scheduled_job,remote_system,system}`；`actor_id uuid?`；`source_ip str?`；`user_agent str?`；`action str`；`resource_type str`；`resource_id str?`；`outcome enum{success,denied,failure}`；`reason str?`；`metadata json`（脱敏）；`prev_hash str(64)`；`hash str(64)` |
| D-29 | AppRepository 应用仓库 | `id`；`name str(1..64)`；`url str`；`kind enum{official,custom}`；`signing_key_fingerprint str(64)`；`enabled bool=true`；`trusted_at datetime`；`last_refresh_at datetime?`；`last_error str?`；`version` |
| D-30 | AppInstallation 应用实例 | `id`；`app_key str`；`name str(1..64)`；`display_name str(1..128)`；`version str` 语义化版本；`repository_id uuid`；`manifest json`；`state enum{installing,starting,running,stopping,stopped,updating,removing,failed,needs_attention}`；`health enum{unknown,healthy,unhealthy,starting}`；`auto_start bool=true`；`auto_update bool=false`；`pinned_version str?`；`config json`（含密文）；`resource_limits json`；`ports json[{container_port,host_port,protocol}]`；`ingress_host str?`；`previous_version str?`；`rollback_supported bool=false`；`last_error str?`；`version` |
| D-31 | Container 容器 | `id`；`docker_id str(64)`；`name str(1..128)`；`image str`；`image_digest str`；`state enum{created,running,paused,restarting,exited,removing,dead}`；`health enum{none,starting,healthy,unhealthy}`；`owner_app_id uuid?`；`ports json`；`mounts json`；`networks str[]`；`limits json`；`restart_policy enum{no,on-failure,unless-stopped,always}`；`exit_code int?`；`started_at datetime?`；`managed_by_linas bool` |
| D-32 | ComposeProject 编排项目 | `id`；`name str(1..64)`；`project_key str`；`compose_yaml text` 加密存储敏感值；`env_file_enc bytes?`；`state enum{stopped,starting,running,partial,stopping,failed}`；`container_ids uuid[]`；`working_dir_dataset_id uuid?`；`created_by uuid`；`version` |
| D-33 | Vm 虚拟机 | `id`；`name str(1..64)`；`uuid str(36)`；`state enum{defined,starting,running,pausing,paused,stopping,stopped,rebooting,error}`；`vcpus int` 1–宿主机逻辑核数；`memory_mb int` 256–宿主机可用 MiB；`machine enum{q35,i440fx}`；`firmware enum{uefi,uefi_secure_boot,bios}`；`cpu_mode enum{host,emulated}`；`cpu_pinning int[]`；`disks json[{id,bus:virtio|sata|scsi,dataset_id,volume_name,size_bytes,format:raw|qcow2,boot_order}]`；`nics json[{id,model:virtio|e1000,bridge|network, mac}]`；`iso_ids uuid[]`；`boot_order str[]`；`tpm_enabled bool=false`；`passthrough json[{kind:pci|usb,address,description}]`；`autostart enum{off,on_boot,last_state}`；`vnc_port int?`；`vnc_password_enc bytes?`；`guest_agent bool=true`；`state_error str?`；`version` |
| D-34 | VmSnapshot 虚拟机快照 | `id`；`vm_id`；`name str(1..64)`；`kind enum{manual,pre_update,pre_restore}`；`created_by uuid?`；`created_at`；`state enum{creating,available,reverting,deleting,failed}`；`includes_disks bool`；`includes_memory bool=false`；`quiesced bool=false`；`size_bytes int`；`parent_id uuid?` |
| D-35 | IsoAsset 镜像资产 | `id`；`name str(1..128)`；`filename str(1..255)`；`dataset_id`；`path str`；`size_bytes int`；`sha256 str(64)`；`os_hint enum{linux,windows,bsd,other,unknown}`；`verified bool`；`uploaded_by uuid`；`created_at` |
| D-36 | DownloadTask 下载任务 | `id`；`kind enum{http,magnet,torrent}`；`source_url str` 或 `torrent_blob_id uuid`；`name str(1..256)`；`target_dataset_id`；`target_subpath str`；`state enum{queued,downloading,seeding,paused,completed,failed,canceled}`；`progress int 0..100`；`downloaded_bytes int`；`total_bytes int?`；`down_speed_bps int`；`up_speed_bps int`；`seed_ratio float`；`peer_count int`；`error str?`；`created_by uuid`；`created_at` |
| D-37 | PhotoAsset 照片资产 | `id`；`dataset_id`；`path str`；`filename str`；`media_type enum{image,video,live_photo}`；`mime str`；`size_bytes int`；`sha256 str(64)`；`width int?`；`height int?`；`duration_ms int?`；`taken_at datetime?`；`camera_make str?`；`camera_model str?`；`gps_lat float?`；`gps_lon float?`；`orientation int`；`favorite bool=false`；`rating int` 0–5；`index_state enum{pending,indexing,ready,failed,unsupported}`；`ai_index_state enum{disabled,pending,indexing,ready,failed}`；`thumbnail_status enum{pending,ready,failed}`；`deleted_at datetime?` |
| D-38 | Person 人物 | `id`；`display_name str(0..64)`；`cover_asset_id uuid?`；`asset_count int`；`state enum{active,hidden,merged}`；`merged_into uuid?`；`created_at`；`updated_at` |
| D-39 | Album 相册 | `id`；`name str(1..64)`；`description str(0..512)`；`owner_id uuid`；`kind enum{manual,smart,shared,person}`；`cover_asset_id uuid?`；`smart_rules json?`；`shared_user_ids uuid[]`；`share_link_id uuid?`；`item_count int`；`created_at`；`updated_at` |
| D-40 | MediaLibrary 媒体库 | `id`；`name str(1..64)`；`kind enum{movie,tv,music,home_video}`；`dataset_ids uuid[]`；`paths str[]`；`scraper_order str[]`；`language str(2)=zh`；`nfo_enabled bool=true`；`transcode_enabled bool=true`；`allowed_user_ids uuid[]`；`scan_schedule_cron str?`；`last_scan_at datetime?`；`item_count int`；`version` |
| D-41 | MediaItem 媒体条目 | `id`；`library_id`；`kind enum{movie,series,season,episode,music_artist,music_album,track,home_video}`；`parent_id uuid?`；`title str(1..256)`；`original_title str?`；`year int?`；`overview text?`；`poster_asset_id uuid?`；`backdrop_asset_id uuid?`；`genres str[]`；`runtime_seconds int?`；`provider_ids json`（tmdb/tvdb/nfo）；`file_paths str[]`；`matched_state enum{auto,manual,unmatched,conflict}`；`user_rating float?`；`indexed_at datetime?` |
| D-42 | PlaybackProgress 播放进度 | `id`；`user_id`；`media_item_id`；`position_ms int`；`duration_ms int`；`played bool=false`；`updated_at`；`client_type enum{web,pwa,dlna}`；唯一键 `(user_id,media_item_id)` |
| D-43 | MusicTrack 曲目 | `id`；`library_id`；`file_path str`；`title str(1..256)`；`artist str?`；`album str?`；`album_artist str?`；`track_no int?`；`disc_no int?`；`year int?`；`genre str?`；`duration_ms int?`；`bitrate_kbps int?`；`sample_rate_hz int?`；`codec str?`；`cover_asset_id uuid?`；`lyrics_path str?`；`indexed_at` |
| D-44 | Playlist 歌单 | `id`；`name str(1..64)`；`owner_id uuid`；`track_ids uuid[]`；`is_public bool=false`；`created_at`；`updated_at` |
| D-45 | NetworkInterface 网络接口 | `id`；`logical_name str(1..15)`；`kind enum{ethernet,wifi,vlan,bond,bridge,virtual}`；`parent_name str?`；`mac str(17)`；`state enum{up,down,connecting,error,unmanaged}`；`method enum{dhcp,static,disabled}`；`addresses json[{family:ipv4|ipv6,address,prefix,gateway?}]`；`dns str[]`；`mtu int=1500`；`wifi_ssid str?`；`wifi_security enum{open,wpa2,wpa3,wpa2_wpa3}?`；`wifi_secret_enc bytes?`；`bond_mode enum{lacp,active_backup}?`；`bond_members str[]?`；`vlan_id int?`；`default_route_metric int=100`；`last_error str?`；`version` |
| D-46 | FirewallRule 防火墙规则 | `id`；`name str(1..64)`；`action enum{allow,deny}`；`direction enum{in,out}` 默认 in；`interface_id uuid?` 空=全部；`source_cidr str`；`destination_port str`（单端口、范围或逗号列表）；`protocol enum{tcp,udp,icmp,both}`；`enabled bool=true`；`priority int` 1–9999，小值优先；`builtin bool=false`；`version` |
| D-47 | RemoteAccessConfig 远程访问配置 | `id`；`wireguard_enabled bool=false`；`wireguard_port int=51820`；`wireguard_address_pool str=10.88.0.0/24`；`wireguard_public_key str?`；`wireguard_private_key_enc bytes?`；`ddns_enabled bool=false`；`ddns_provider enum{cloudflare,alidns,dnspod,duckdns,dynv6,noip,custom}?`；`ddns_hostname str?`；`ddns_credential_id uuid?`；`ddns_last_ip str?`；`ddns_last_update_at datetime?`；`upnp_enabled bool=false`；`version` |
| D-48 | ReverseProxyRule 反向代理规则 | `id`；`name str(1..64)`；`listen_port int` 443/自定义 1024–65535；`hostnames str[]`；`upstream_url str` `http://` 或 `https://`；`websocket bool=true`；`tls_certificate_id uuid?`；`access enum{public,authenticated,groups}`；`allowed_group_ids uuid[]?`；`strip_prefix str?`；`custom_headers json`；`enabled bool=true`；`state enum{pending,active,error}`；`last_error str?`；`version` |
| D-49 | Certificate 证书 | `id`；`name str(1..64)`；`domains str[]`；`issuer enum{self_signed,lets_encrypt,uploaded}`（当前仅实现 lets_encrypt）；`key_enc bytes`；`cert_pem text`；`chain_pem text?`；`fingerprint_sha256 str(64)`；`state enum{pending,valid,expiring,expired,renewal_failed,revoked}`；`valid_from datetime`；`valid_to datetime`；`auto_renew bool=true`；`acme_challenge enum{http01,dns01}?`；`dns_provider enum{cloudflare,alidns,dnspod,duckdns}?`；`last_renew_at datetime?`；`last_error str?`；`version` |
| D-50 | DirectoryBinding 目录绑定 | `id`；`kind enum{ldap,active_directory}`；`server_uri str`；`base_dn str`；`bind_dn str`；`bind_password_enc bytes`；`tls required`；`ca_cert_pem text?`；`enabled bool=false`；`state enum{disabled,connected,error,degraded}`；`user_filter str`；`group_filter str`；`group_role_mappings json[{group_dn,role}]`（role 仅 `admin`、`operator`、`user`）；`last_sync_at datetime?`；`last_error str?`；`version` |
| D-51 | UpdateRelease 系统更新 | `id`；`version str` 语义化版本；`channel enum{stable,security}`；`build_id str`；`release_notes_url str`；`size_bytes int`；`sha256 str(64)`；`min_current_version str`；`requires_reboot bool=true`；`slot_target enum{a,b}`；`expires_at datetime?`；`signature_key_id str`；`downloaded bool`；`staged bool` |
| D-52 | UpsDevice UPS | `id`；`name str(1..64)`；`driver enum{usb_hid}`；`model str?`；`serial str?`；`battery_percent int?`；`runtime_seconds int?`；`load_percent int?`；`input_voltage float?`；`state enum{unknown,online,on_battery,low_battery,charging,replace_battery,disabled}；`shutdown_on_battery bool=true`；`shutdown_after_minutes int=5`；`shutdown_at_battery_percent int=30`；`shutdown_at_runtime_seconds int=300`；`last_event_at datetime?` |
| D-53 | QuarantineItem 隔离项 | `id`；`scan_job_id uuid`；`dataset_id`；`source_path str`；`sha256 str(64)`；`threat_name str`；`file_size_bytes int`；`quarantined_at datetime`；`state enum{quarantined,restored,deleted}`；`expires_at datetime?` |
| D-54 | ScheduledTask 计划任务 | `id`；`name str(1..64)`；`kind enum{builtin,shell}`；`builtin_key str?`；`command str?`（仅 shell）；`cron str`；`timezone str`；`enabled bool=true`；`run_as enum{root,owner}`；`timeout_seconds int=3600`；`last_run_job_id uuid?`；`last_run_at datetime?`；`last_result enum{never,success,failed}?`；`version` |
| D-55 | SystemSetting 系统设置 | `id`；`key str(1..128)` 唯一（命名空间前缀：`auth.*` 存 A-33 认证策略，`metrics.*`、`audit.*`、`network.*`、`update.*`、`user.<id>.*` 存个人偏好）；`value json`；`sensitive bool=false`；`updated_by uuid?`；`updated_at`；`version` |

## 5. 统一能力 Key

| 能力 Key | 含义 | owner | admin | operator | user |
| --- | --- | --- | --- | --- | --- |
| `system.manage` | 账户、角色、系统设置、恢复出厂 | 允许 | 允许 | 拒绝 | 拒绝 |
| `storage.manage` | 磁盘、Pool、Dataset、快照方案、加密、iSCSI | 允许 | 允许 | 拒绝 | 拒绝 |
| `storage.operate` | 启停快照/Scrub/SMART 任务、处理告警 | 允许 | 允许 | 允许 | 拒绝 |
| `shares.manage` | 所有共享文件夹 ACL、协议、外链策略 | 允许 | 允许 | 拒绝 | 拒绝 |
| `network.manage` | 接口、路由、防火墙、远程访问、证书 | 允许 | 允许 | 拒绝 | 拒绝 |
| `apps.manage` | 安装、升级、卸载应用与原始容器 | 允许 | 允许 | 拒绝 | 拒绝 |
| `apps.operate` | 启停已安装应用与容器 | 允许 | 允许 | 允许 | 拒绝 |
| `vms.manage` | 创建、修改、删除虚拟机 | 允许 | 允许 | 拒绝 | 拒绝 |
| `vms.operate` | 启停、暂停、开关控制台 | 允许 | 允许 | 允许 | 拒绝 |
| `backup.manage` | 创建/修改/删除备份与恢复任务 | 允许 | 允许 | 允许 | 拒绝 |
| `security.manage` | 防火墙、杀毒、SSH、审计保留、加固 | 允许 | 允许 | 拒绝 | 拒绝 |
| `updates.manage` | 检查、安装、回滚系统更新 | 允许 | 允许 | 只读 | 拒绝 |
| `monitor.read` | 查看仪表盘、日志、任务、告警 | 允许 | 允许 | 允许 | 仅本人任务与通知 |
| `files.use` | 使用文件管理器浏览授权路径 | 允许 | 允许 | 允许 | 允许 |
| `media.use` | 使用本人有权访问的相册与媒体库 | 允许 | 允许 | 允许 | 允许 |
| `account.self` | 管理本人密码、MFA、会话、偏好 | 允许 | 允许 | 允许 | 允许 |

## 6. 校验顺序与错误优先级

| 顺序 | 校验 | 失败错误码 |
| --- | --- | --- |
| 1 | 请求体大小、JSON Schema、字段类型、长度、枚举 | `LINAS-VALID-001` |
| 2 | 会话或 Token 有效性与 MFA 状态 | `LINAS-AUTH-001` / `LINAS-AUTH-002` |
| 3 | 对象存在与可见性 | `LINAS-NOT-FOUND` |
| 4 | 系统能力权限 | `LINAS-AUTHZ-001` |
| 5 | 版本号与幂等键 | `LINAS-VERSION-001` / `LINAS-CONFLICT` |
| 6 | 对象状态机与资源租约 | `LINAS-STATE-001` / `LINAS-BUSY` |
| 7 | 业务依赖、容量、硬件能力 | `LINAS-DEPENDENCY` / `LINAS-QUOTA-001` |
| 8 | 持久化写入与事件投递 | `LINAS-INTERNAL-001` |