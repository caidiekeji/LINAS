# LINAS 服务边界、资源隔离与数据韧性设计基线

本文回应“按专业 NAS 拆掉巨无霸 `linasd`、服务故障不相互拖垮、存储变更可回滚可审计、更新自动回滚配健康检查”的架构要求。原则：**先建立经过测试的真实边界，再按领域迁移进程边界**；不在未具备跨进程契约测试与集成验证条件时一次性把紧耦合单体拆成多个半成品特权进程。

## 1. 当前代码基线与信任边界（已落地、可检查）

| 层 | 身份与权限 | 边界机制 |
| --- | --- | --- |
| `linasd` 主控 | Unix 用户 `linas`（UID 985），非 root | HTTP API、RBAC、SQLite 主库（目录 0750，DB/WAL/SHM 0640）；需要特权时通过 D-Bus 调用 `linasd-priv` |
| `linasd-priv` | root，单实例串行操作锁 | 调用方 UID 强制校验（通用接口仅允许 `allowed_uid`）；命令白名单与逐参数校验（curl/openssl/dd/systemctl 等）；防符号链接原子写与保护路径（含 update.pub、`/usr/lib/linas/`）；DLNA 收敛为窄接口 `ApplyDlna`/`GetDlnaStatus` |
| `linas-cinema` / `linas-photos` / `linas-music` | 各自独立用户与主组（UID/GID 973、972、971），仅附加组 `linas` 用于只读主库 | 三个独立 systemd 服务；`ProtectSystem=strict` + `ReadWritePaths` 仅限各自应用数据目录；`PrivateTmp=true`；`RestrictAddressFamilies`；D-Bus 只允许调用窄 DLNA 接口（通用 `Execute`/`WriteFile` 拒绝媒体 UID） |
| 后台 Shell 任务 | 仅 Owner 可创建/修改/复制/运行/取消/删除/看完整日志；非 Owner 列表脱敏；root 手动运行需密码再认证 | 危险环境变量（`LD_PRELOAD`、`BASH_ENV` 等）入库拒绝与执行时复查；`linas-tasks.slice` 隔离 CPU/IO/进程数；运行前切到 `linas-tasks.slice` |
| 网络防火墙 | `inet linas` 独立命名表 | 单事务 `add table` + `delete table` 后重建，兼容 nftables 1.0/1.1，**绝不 `flush ruleset`**；先写 `/run/linas/firewall-next.nft` 执行 `nft -c` 与 `nft -f` 成功后，才覆盖 `/etc/nftables.conf`；启动 2 秒后自动应用一次；管理来源默认 `private_only`；`forward` 链 `policy accept` 避免拦截 DNAT 与容器转发 |

### 必须如实说明的边界上限

1. **主控 RCE 仍近似 root**：Owner 可以运行 root 权限脚本与管理 Docker。任何允许 Owner 创建特权容器的 NAS 系统（群晖、威联通、TrueNAS 等）都有此性质。我们的隔离主要保护**非 Owner 角色**和**非主控媒体服务**不被轻易横向提权；不能宣传成“主控被打穿也无法 root”。
2. **MiniDLNA 已按应用实例隔离（代码层完成，真机待演练）**：主控 `global`、`cinema`、`photos`、`music` 各自使用 `/etc/minidlna-{实例}.conf`、`linas-dlna@{实例}.service`（独立 `minidlna` 身份、`linas-media.slice`、内存/CPU/IO 限额）、`/var/cache/minidlna-{实例}` 与 `/var/log/minidlna-{实例}`，默认端口 8200/8201/8202/8203。镜像通过 `/etc/systemd/system/minidlna.service -> /dev/null` 屏蔽 Debian 自带单实例服务。`linasd-priv` 的 D-Bus 接口新增实例参数，并按 `SO_PEERCRED` UID 限制媒体服务只能修改自身实例（`global` 仅主控可改）；媒体应用保存后通过主控内部 API `POST /internal/v1/media/dlna-state` 校验端口冲突、写入 `media.dlna.apps` 并重渲染防火墙；任一步失败回滚旧配置。真机多实例并发、systemd 模板实例启动与客户端发现仍需在镜像上验证。
3. **跨进程 GPU 转码租约已收归主控内部 API 仲裁（代码层完成，真机待演练）**：新增 `/run/linas/internal.sock`（`linas:linas 0660`），主控 `internal_api.rs` 用内核 `SO_PEERCRED` 识别 `linas-cinema/linas-photos/linas-music`，提供 `POST /internal/v1/transcode/leases`、`POST .../{id}/renew`、`DELETE .../{id}`。租约持久化在 `transcode_leases`（迁移 `0047`），CPU 并发上限与 GPU 独占检查由主控单写者统一判定，TTL 90 秒、后台 30 秒 `lease_sweep` 回收崩溃进程租约；`assign_accelerator` 等接口拒绝正在转码的 GPU。媒体应用每 20 秒续期，续期失败自动终止转码会话，硬件转码失败回退 CPU 时先释放硬件租约再申请 CPU 租约。真机仍需验证 NVENC/VAAPI 实际转码会话、GPU 分配竞争与主控重启时租约回收。

## 2. 资源隔离与 ZFS ARC 上限

- `linas-media.slice`：`CPUWeight=50`、`IOWeight=50`、`TasksMax=1024`；三个媒体单元各自 `MemoryHigh=1G`、`MemoryMax=2G`、`TasksMax=512`、`OOMScoreAdjust=300`。媒体扫描或转码失控时，优先在媒体 cgroup 内触发回收/OOM，而不是拖死存储与鉴权管理面。
- `linas-tasks.slice`：`CPUWeight=20`、`IOWeight=20`、`TasksMax=256`。
- `linasd.service`：`CPUWeight=200`、`IOWeight=200`、`OOMScoreAdjust=-500`，提高核心控制面调度优先级并降低全局 OOM 时的被杀优先级。
- ZFS ARC 默认不吃满内存（OpenZFS 默认上限约为物理内存 50%，会与 Docker/KVM/转码争用）。安装器按目标机物理内存计算 `zfs_arc_max`（纯函数 `compute_zfs_arc_max`，有单元测试）：
  - `< 8 GiB`：`max(512 MiB, RAM / 4)`；
  - `>= 8 GiB`：`min(32 GiB, RAM / 3)`。
  写入目标根 `/etc/modprobe.d/zfs-arc.conf` 持久化；若安装时 ZFS 模块已加载，同时写入 `/sys/module/zfs/parameters/zfs_arc_max` 立即生效。

## 3. 目标领域架构（拆进程路线图与接口契约）

### 3.1 为什么现在不直接拆成 6 个独立二进制

当前 `crates/linasd/src` 顶层约 3.7 万行，存储、权限、任务调度、系统设置与 SQLite 连接池/中间件共享大量内部状态；本轮开发/验证 VM 只有 2 核、4 GiB 内存、无 Swap。若一次性拆为 `storaged/authd/appsd/vmd/netd/mediad` 六个特权守护进程：

- 共享 SQLite 写事务会跨进程撕裂，必须重设计为单写者或显式 RPC 事务边界；
- 鉴权中间件与 RBAC 上下文跨进程传递若没有完整契约测试，极易制造水平越权；
- 4 GiB 无 Swap 环境下调试 6 个进程联调失败率高，无法在本环境给出“已验证可用”的结果（违背不降级、不虚假谎报原则）。

因此策略是：**先在模块边界与最小特权接口上收口，按可验证单元逐个拆出；每拆一个领域，必须先有契约测试、故障注入测试和回滚路径。**

### 3.2 目标拓扑与现有模块映射

保留薄核心 `linasd`（认证会话入口、API 网关、RBAC 决策、审计聚合、事件路由、任务编排状态机）和唯一特权执行代理 `linasd-priv`（持续收缩命令/路径白名单，最终只保留不可纯用户态完成的极少数 root 动作）。领域服务按以下顺序剥离：

| 领域进程 | 对应现有代码 | 非特权/特权属性 | 建议剥离顺序与准入条件 |
| --- | --- | --- | --- |
| `netd` | `network.rs`、DDNS/ACME（`security.rs`/`ops_ext.rs` 相关段） | 普通网络只读接口非特权；防火墙/网卡配置走 `linasd-priv` 窄接口 | 第 1 批：防火墙渲染器已是纯函数式输出，易配 `nft -c` 契约测试 |
| `storaged` | `storage.rs`、`disk_ops.rs`、`backup.rs` 快照部分 | ZFS/block 管理经窄接口或受限 helper | 第 2 批：先拆只读状态/健康扫描，再拆池/数据集变更（要求全量幂等与回滚测试） |
| `appsd`（编排） | `apps.rs`、Docker/Compose、签名运行时组件包 | Docker socket 访问收敛在此服务；应用可插拔走已实现的验签组件包体系 | 第 3 批：包安装/升级/回滚契约测试通过后拆出 |
| `mediad` | `media.rs`（主控侧 DLNA 设置）+ 各媒体独立进程 | 媒体进程已独立 UID/进程；后续将 MiniDLNA 改为 `minidlna@<app>` 实例消除共享覆盖 | 第 4 批：先完成 MiniDLNA 多实例化与媒体库隔离测试 |
| `vmd` | `vm*.rs`、libvirt/QEMU 管理 | libvirt socket / QEMU cgroup | 第 5 批：依赖 libvirt 连接隔离与 VM 磁盘路径白名单测试 |
| `authd` | `auth.rs`、`sso.rs`、TOTP/Passkey | 高度敏感；密码哈希、会话密钥独立保护 | 最后拆：必须先完成跨服务身份令牌/会话撤销一致性测试，避免拆出鉴权缝隙 |

### 3.3 进程间 API 与事件总线规范（约定，未实现部分明确标注）

- **同步控制 API**：同机 Unix Domain Socket（`/run/linas/<domain>.sock`，目录 `0750`、按服务组授权）承载 HTTP/gRPC；请求头强制携带 `trace_id` 与调用方身份（通过 `SO_PEERCRED` 获取真实 Unix UID，禁止信任客户端自报 `user_id` 头）。所有外部调用设超时（默认 5 秒，长任务改为提交 job_id 后轮询/订阅进度），重试仅限幂等读或带幂等键写，最多 3 次指数退避。
- **异步事件**：不引入重型外部 MQ。采用“SQLite 事务内写 `domain_events` outbox 表（与业务数据同一事务提交）+ 薄核心 outbox relay 发布到 Unix socket 订阅端”的事务性发件箱模式，保证“数据库提交成功但事件丢失”不会发生，消费者用事件 ID 幂等去重。事件载荷统一 `{ event_id, type, version, occurred_at, trace_id, payload }`。
- **故障隔离**：某领域进程崩溃时 systemd 自动拉起；薄核心对该领域 API 返回 RFC 7807 `503` + `retryable: true`（复用项目既有 `ApiError` 结构），而不是阻塞整个事件循环或拖垮其它领域路由。

## 4. 存储变更、数据安全与韧性验证

### 4.1 存储变更的幂等、回滚与审计

- 所有 SQL 参数化；数据库迁移脚本 `IF NOT EXISTS` 可重复执行（`migrations/`）。
- 配置类写操作失败回滚已有代码路径（例如 `save_dlna` 在 DB 更新失败时恢复旧 `media.dlna` 设置；`create_forward` 应用防火墙失败删除刚插入的行）。
- 敏感操作审计通过 `audit_action` 落审计表并校验哈希链；`linasd-priv` 写文件采用临时文件 + `rename` 原子替换并拒绝符号链接目标。
- 危险操作确认级别现状：Shell root 手动运行要求密码再认证；系统更新要求显式确认文本与预检令牌；磁盘擦除要求磁盘序列号 + 当前账户密码并禁止系统盘/在线池成员盘；成员盘退役、外接盘格式化、存储池删除/替换、数据集删除、快照回滚均要求与目标名称一致的确认文本；**快照永久删除自本轮起也要求确认文本等于快照名称**（前端使用站内 `uiPrompt`，后端在保护快照检查后校验），并审计落表。禁止裸 `dd` 传非白名单参数。

### 4.2 ZFS 版本兼容矩阵原则

现代 OpenZFS 池使用 **feature flags** 而非单纯递增 `version` 数值。规则：

1. 升级或回退系统槽位前，读取 `zpool get -H -o property,value 'feature@*' <pool>` 并落盘存档。
2. 新根槽若启用了旧根槽内核模块不支持的新特性标志，旧槽将**无法导入池**。因此禁止在系统自动更新流程中静默执行 `zpool upgrade` 开启新特性；需升级池特性时必须要求 Owner 显式确认并检查当前备用槽模块兼容性。
3. 跨版本回滚验收以“旧槽模块能导入当前池并完成 `zpool scrub` 无错误”为硬标准。

### 4.3 崩溃一致性、快照复制与回滚演练脚本

仓库提供可执行脚本 `scripts/zfs_resilience_drill.sh`：

- 只在 `/var/tmp` 下 `mktemp -d` 临时目录内创建 4 个普通文件 vdev 组成的一次性 raidz1 测试池，退出自动清理，**绝不触碰任何现有池或块设备**。
- 四步真实断言：① 快照回滚后文件 SHA-256 字节级一致；② `zfs send | zfs recv` 到目标数据集后 SHA-256 一致；③ 并发 `dd conv=fsync` 写进程 `SIGKILL` 崩溃注入后 `zpool scrub -w` 完成且 `zpool status -x` 报告健康；④ export/import 前后 `feature@*` 特性矩阵不漂移。
- 退出码：`0` 全部通过；`77` 非 root 或无 zpool/内核模块而显式跳过；其它码表示真实失败（`2` 回滚哈希不一致、`3` 复制哈希不一致、`4` scrub 不健康、`5` 特性矩阵漂移）。
- **本轮实测状态**：开发 VM 为非 root 且无 ZFS 内核模块权限，脚本已做 `bash -n` 语法验证并实测返回 `77`（正确拒绝假跑）；真实池演练必须在装有 OpenZFS 的测试机/真机执行并记录输出。

### 4.4 A/B 更新的健康检查与自动回滚（代码核验结果）

该链路在代码中是真实逻辑而非清单文字（`crates/linasd/src/updates.rs`、`packaging/linas-rollback-finalize`、`packaging/systemd/linas-restore-db.service`）：

- 更新写入非活动根槽，记录待确认状态 `UPDATE_PENDING_PATH` 与更新前数据库快照（SQLite `VACUUM INTO` 一致性快照）。
- 新槽启动后 `health_check_failures` 检查：`linasd`/`nginx`/`systemd-networkd` 均 `active`、所有 ZFS 池状态不得为 `UNAVAIL`/`FAULTED`/`REMOVED`（`zpool` 命令异常也判失败）、至少一个非回环网卡处于 UP、主控数据库 `SELECT 1` 可执行。
- 健康检查未通过时拒绝 `confirm`；启动次数耗尽时执行 `finalize_boot_fallback`：移除新槽启动文件、切回旧槽 `loader.conf`、必要时通过 `linas-rollback-finalize --reboot` 原子恢复更新前数据库快照并重启。
- 仍需真机/UEFI 验证的部分：断电发生在写根槽/写 DB 恢复标记中途的故障注入测试，以及 systemd-boot/EFI 引导计数在真实固件上的行为。
