> 加载时机：搭建构建体系、工程骨架、依赖清单、进程边界与协议前加载 ｜ 依赖：01-conventions、02-derivation、20–25 后台模块 ｜ 本文件编号范围：第 3–4 节决策矩阵与 T-20..T-55（技术选型条目）

# 50 技术选型与架构决策

## 1. 选型原则与评分方法

| 项 | 规则 |
| --- | --- |
| 硬件基线 | x86_64，UEFI 启动，支持 VT-x/AMD-V（虚拟机可选开启），推荐 4 核 CPU、8 GiB 内存起，系统盘 ≥32 GiB，数据盘通过 SATA/NVMe/USB 接入；无 UEFI 的纯 Legacy BIOS 不在首发支持范围 |
| 评分 | 1–5 分整数；5=完全满足且有多项生产验证；4=满足且有少量自研补齐；3=部分满足需显著改造；2=仅概念验证；1=不满足 |
| 权重 | 功能匹配 30%、稳定性与可验证性 25%、生态与维护 15%、资源占用 15%、许可与可分发 15% |
| 硬门槛 | 不满足以下任一条即淘汰，不进入加权：开源许可允许再分发；可离线构建镜像；可在 Linux 上无专有云依赖运行；支持 x86_64；具备明确安全更新渠道 |
| 精确版本 | 文中的主版本为决策基线；具体小版本、补丁号与哈希记录在构建系统的 `manifest.lock`，构建时锁定并不自动漂移 |

## 2. 总体架构

```text
┌─────────────────────────────────────────────────────────────────────┐
│ 表现层                                                              │
│  浏览器桌面宿主（桌面壳 + 同源应用窗口）│  Nginx 静态/反代入口      │
├─────────────────────────────────────────────────────────────────────┤
│ 接入层（仅本机回环）                                                │
│  Axum HTTP/1.1+WebSocket `/api/v1`、`/api/v1/ws`、静态资源          │
│  Nginx：443 系统入口（SNI）+ 反向代理规则 + auth_request 网关        │
├─────────────────────────────────────────────────────────────────────┤
│ 控制面（Rust + Tokio，单进程 `linasd`）                              │
│  身份会话 │ ACL │ 存储编排 │ 共享协议适配 │ 应用/VM │ 备份 │ 安全     │
│  审计 │ 告警 │ 调度器 │ 媒体索引 │ 任务引擎（SQLite 持久化队列）     │
├─────────────────────────────────────────────────────────────────────┤
│ 特权代理 `linasd-priv`（最小 D-Bus 接口，polkit 校验调用方）         │
│  ZFS send/receive、zpool、nftables、网络配置、PAM、挂载、PWM、固件   │
├─────────────────────────────────────────────────────────────────────┤
│ 平台服务（systemd 管理，独立故障域）                                 │
│  Samba │ NFS-Ganesha │ iSCSI（targetcli/LIO）│ OpenSSH │ Docker      │
│  libvirt/QEMU │ Nginx │ RAUC │ Prometheus │ FFmpeg/转码器 │ DLNA     │
│  ClamAV │ chrony │ CUPS/扫描不包含                                    │
├─────────────────────────────────────────────────────────────────────┤
│ 操作系统底座                                                        │
│  Debian 13（trixie）用户态 + Linux 6.12 LTS 内核 + OpenZFS 2.4 模块  │
│  A/B 只读 dm-verity 根 + UEFI ESP + `system-data` 持久分区            │
├─────────────────────────────────────────────────────────────────────┤
│ 数据面：Pool（mirror / raidz1 / raidz2 / raidz3 / single）           │
│  Dataset：用户数据、应用数据、虚拟机卷、备份暂存、系统保留            │
└─────────────────────────────────────────────────────────────────────┘
```

**信任边界**：

- 浏览器与桌面 UI 都只调用本机回环上的 `/api/v1`；API 不直接监听 LAN，LAN 访问由 Nginx 443 终结 TLS 后反代到回环，桌面与浏览器权限判定完全相同。
- `linasd` 以专用用户 `linas` 运行，不直接持有 root；所有需要特权内核操作的调用经 D-Bus 到 `linasd-priv`，后者只暴露参数化、白名单化的方法，不接受整段 shell 命令。
- 应用容器以非 root 用户运行，默认无宿主目录、无 Docker Socket、无主机网络；原始容器与 shell 任务属于管理员显式开启的高权限功能。
- 文件协议（SMB/NFS/iSCSI）由独立系统服务直接访问 ZFS 挂载点与 ACL；其身份映射与 `/api/v1` 共用同一套用户、组、ACL 数据，数据库是唯一配置源，服务配置由 `linasd` 渲染与重载。

## 3. 关键决策矩阵

### 3.1 基础发行版与内核

候选：Debian 13 stable（trixie）+ 6.12 LTS；Ubuntu Server LTS；Fedora Server；NixOS；Buildroot/Yocto 自建。

| 候选 | 功能匹配 30% | 稳定性 25% | 生态维护 15% | 资源占用 15% | 许可分发 15% | 加权分 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Debian 13 stable + 6.12 LTS | 5 | 5 | 5 | 4 | 5 | 4.90 | 采用：包版本保守、systemd/安全更新成熟、ZFS 与 Samba/NFS/KVM/Docker 均有一手包，长周期稳定；桌面另建小镜像 |
| Ubuntu Server LTS | 4 | 5 | 5 | 4 | 4 | 4.50 | 淘汰：Snap 与 Netplan 加重控制面替换成本，桌面依赖与 NAS 最小系统目标不一致 |
| Fedora Server | 4 | 3 | 4 | 4 | 4 | 3.75 | 淘汰：更新节奏快，长期稳定基线不符合存储设备预期 |
| NixOS | 4 | 4 | 3 | 4 | 4 | 3.80 | 淘汰：可复现优势明显，但运维团队与社区教程少，设备驱动与闭源固件接入成本高 |
| Buildroot/Yocto | 3 | 3 | 2 | 5 | 5 | 3.35 | 淘汰：镜像最小但桌面栈、容器、虚拟机与社区安全更新需自行长期维护 |

**结论**：Debian 13 stable 作为用户态基线。内核选择 Debian 13 提供的 Linux 6.12 LTS 系列，不自行追新；OpenZFS 2.4 系列（官方发布页 2026-12-03 当前版本 2.4.5）以 DKMS 方式针对所选精确内核构建并回归测试，若需要回退则锁定 2.3.9 LTS 并保持池 `compatibility` 特性不高于 2.3，此回退方案记录在构建清单。Debian 基础系统不安装本地图形桌面、cage/kiosk 或 Qt/Wayland 组件；桌面通过浏览器访问 Nginx 暴露的端口提供。

### 3.2 数据文件系统与卷管理

候选：OpenZFS 2.4；Btrfs + LVM；mdadm/ext4 + LVM；Stratis。

| 候选 | 功能匹配 30% | 稳定性 25% | 生态维护 15% | 资源占用 15% | 许可分发 15% | 加权分 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OpenZFS 2.4 | 5 | 5 | 4 | 4 | 3 | 4.45 | 采用：校验和、RAIDZ、快照、发送接收、配额、原生加密、压缩、ARC 缓存、zvol 与 iSCSI 全在本 PRD 范围内 |
| Btrfs + LVM | 4 | 3 | 4 | 5 | 5 | 4.05 | 淘汰：RAID5/6 写入洞与重建可靠性不适合主数据池；缺少原生块复制协议 |
| mdadm/ext4 + LVM | 3 | 5 | 5 | 5 | 5 | 4.25 | 淘汰：无校验和自愈、无快照、无 Dataset 配额，PRD 的快照/复制/加密能力需外挂大量组件 |
| Stratis | 2 | 3 | 2 | 4 | 4 | 2.75 | 淘汰：功能与社区成熟度不足，快照与复制能力弱 |

**结论**：OpenZFS 2.4 是唯一托管数据池文件系统；系统槽只读根使用 ext4 + dm-verity（非数据面），`system-data` 使用 ext4（控制库、日志、指标、审计锚点），两者不承载用户数据。ZFS 内核模块采用 DKMS 随内核版本构建；**许可注意**：OpenZFS 为 CDDL，Linux 内核为 GPLv2，二者作为独立模块分发与再分发的法律意见需在发布前由专业法务确认；Debian 自身将 ZFS 放在 contrib/non-free 相关组件中，镜像分发时须遵守其许可与固件许可要求。ZFS 池默认 `compatibility` 设为 OpenZFS 2.2 或按构建清单声明，禁止自动启用 `feature@...` 中会阻断回滚的新特性；具体 `compatibility` 版本由发布配置固定并在升级前检查。

### 3.3 控制面实现语言与运行时

候选：Rust + Tokio + Axum；Go + net/http；Python + FastAPI；C++ + Boost.Asio。

| 候选 | 功能匹配 30% | 稳定性 25% | 生态维护 15% | 资源占用 15% | 许可分发 15% | 加权分 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rust + Tokio + Axum | 5 | 4 | 4 | 5 | 5 | 4.65 | 采用：内存安全、单二进制、强类型校验、与 SQLite/DBus/nftables 库绑定成熟，Tokio 支持 WebSocket 与流式上传 |
| Go | 4 | 5 | 5 | 4 | 5 | 4.60 | 淘汰：开发更快但依赖库类型安全弱，GC 与运行时开销在长驻控制面更高；团队统一 Rust 工具链降低维护面 |
| Python + FastAPI | 4 | 3 | 5 | 3 | 4 | 3.85 | 淘汰：运行时依赖与打包体积大，GIL 与长任务稳定性差，权限边界实现不占优 |
| C++ | 4 | 4 | 3 | 5 | 4 | 4.00 | 淘汰：内存安全成本高，开发与审阅负担大 |

**结论**：控制面为单个 Rust 二进制 `linasd` 加特权代理 `linasd-priv`；异步模型 Tokio；HTTP 框架 Axum + Tower 中间件；序列化 serde；校验 `validator` 风格自研与 JSON Schema 生成；错误类型 `thiserror`；OpenAPI 3.1 文档由代码注解决定并做契约测试。禁止把业务逻辑卸载到 Python/Node 运行时；媒体推理通过 ONNX Runtime C API 与 FFmpeg 命令行白名单参数调用。

### 3.4 桌面与前端

候选：浏览器访问的 Web 桌面宿主；本地 Qt/Wayland 桌面壳；Electron 桌面壳。

| 候选 | 功能匹配 30% | 稳定性 25% | 生态维护 15% | 资源占用 15% | 许可分发 15% | 加权分 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 浏览器 Web 桌面宿主 | 5 | 5 | 5 | 5 | 5 | 5.00 | 采用：顶栏、Dock、桌面图标、小组件、浮动窗口、启动器、通知/控制中心、锁屏与独立登录全部由浏览器端口提供，免本地合成器与 kiosk |
| Qt 6/QML + labwc + QtWebEngine | 3 | 4 | 4 | 4 | 4 | 3.65 | 淘汰：需要本地图形会话与额外系统组件，且用户在需求澄清中明确要求浏览器端口访问桌面，不采用本地 Qt 壳或 cage kiosk |
| Electron 自建 | 3 | 3 | 4 | 2 | 5 | 3.25 | 淘汰：与浏览器桌面宿主重复，常驻资源高，仍需处理跨平台打包与更新 |

**结论**：桌面采用浏览器端口访问的完整 Web 桌面系统（macOS 启发的空间模型 + LINAS 浅色青色视觉）。`web/index.html` 作为桌面宿主，`web/desktop.css` 定义桌面、窗口、Dock、启动器、面板、登录与锁屏样式，`web/desktop.js` 实现窗口管理（移动、8 向缩放、最小化/最大化、左右分屏、z-order、Alt+Tab、几何与会话恢复）、桌面图标、四类真实数据小组件、初始化清单、启动器/全局搜索、通知中心、控制中心、用户菜单、任务中心、帮助与诊断、独立登录/MFA/锁屏。每个业务应用以同源 `<iframe src="/desktop?app=<id>#/<id>">` 载入，保留已有 30 个左右管理视图和自带工具栏；`web/app.js` 在 `APP_MODE` 下隐藏传统侧栏，通过 `postMessage` 与父窗口同步主题、路由标题、断线重同步、文件定位高亮、告警定位与会话失效。静态资源通过 Nginx `try_files` 回退到 `index.html`，壁纸从 `web/wallpapers/` 随 `copy_tree(web)` 进入镜像；镜像构建不再注入 `linas-desktop` 或 `linas-desktop.service`。移动端在同一桌面内切换单列全屏应用、44px 触控目标、16px 输入与 safe-area 底部 Dock。本轮为桌面壳与窗口化应用实现，PRD 中通用任务队列、用户通知模型、应用升级治理等尚未闭环的条目继续按 91-scope/90-open 跟踪，不因桌面壳完成而宣称 PRD 全量完成。

### 3.5 虚拟化与容器运行时

候选：Docker Engine + Compose v2 与 Podman；KVM/QEMU + libvirt 与纯 QEMU、LXC/Incus。

| 候选 | 功能匹配 30% | 稳定性 25% | 生态维护 15% | 资源占用 15% | 许可分发 15% | 加权分 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Docker Engine + Compose v2 | 5 | 5 | 5 | 4 | 5 | 4.90 | 采用：应用生态兼容性最高，Compose 文件与 OCI 镜像开箱可用；由 linasd 管理后台服务，仅本机 socket |
| Podman + Quadlet | 4 | 4 | 4 | 4 | 5 | 4.10 | 淘汰：rootless 网络与 Compose 兼容差异带来迁移成本，用户排障资料少于 Docker |
| KVM + QEMU + libvirt | 5 | 5 | 5 | 4 | 5 | 4.90 | 采用：成熟 API（libvirt XML 与事件）、快照、USB/PCI 直通、VNC 与 guest agent 完整 |
| 纯 QEMU 管理面自研 | 3 | 3 | 3 | 4 | 5 | 3.40 | 淘汰：需重造生命周期、网络、快照、事件状态机，风险大 |
| Incus/LXC 系统容器 | 4 | 4 | 3 | 5 | 4 | 3.95 | 淘汰：与 Docker 重叠，PRD 的虚拟机与容器边界清晰，减少第二套运行时维护负担 |

**结论**：容器运行时为 Docker Engine + Compose v2（`docker compose` 插件），仅监听本机 `/run/linas/docker.sock`；Docker 数据根为专用 Dataset `docker`，日志驱动 json-file 并限制 3×10 MiB；应用中心通过 Compose 文件模板与 OCI 镜像摘要锁定部署。虚拟机为 libvirt + QEMU/KVM，默认机器 `q35`，UEFI（OVMF）或 BIOS 按 VM 配置，默认 `virtio` 磁盘与网卡；网络默认 NAT（`linas-nat`），可选桥接（A-34 创建的 bridge 作为 libvirt 共享网络）。VNC 只绑定回环并由 Nginx / WebSocket 代理接入。

### 3.6 备份与远程复制

候选：restic + rclone + ZFS send/receive；BorgBackup + SSH；Kopia + rclone；rsync；Duplicati。

| 候选 | 功能匹配 30% | 稳定性 25% | 生态维护 15% | 资源占用 15% | 许可分发 15% | 加权分 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| restic + rclone + ZFS send/receive | 5 | 5 | 5 | 4 | 5 | 4.90 | 采用：restic 负责文件级加密、去重、保留与校验；rclone 补齐 S3/WebDAV/SFTP 后端；ZFS send/receive 负责整 Dataset 块级异机复制与加密原始流 |
| BorgBackup + SSH | 4 | 5 | 4 | 4 | 5 | 4.40 | 淘汰：仅 SSH 仓库，S3/WebDAV 支持弱，iOS/Windows 扩展不纳入 |
| Kopia + rclone | 4 | 4 | 4 | 4 | 5 | 4.15 | 淘汰：功能相当但生态部署与恢复工具链成熟度较低，校验与远程仓库排障资料少于 restic |
| rsync | 3 | 5 | 5 | 5 | 5 | 4.40 | 淘汰：无加密仓库、无去重、无保留策略与完整性校验，删除传播风险高 |
| Duplicati | 2 | 2 | 3 | 3 | 4 | 2.60 | 淘汰：历史稳定性不足，不适合作为唯一备份引擎 |

**结论**：文件级备份任务使用 restic 库作为核心（通过子进程调用固定版本 restic，不通过 HTTP 服务暴露 restic REST 接口），远端类型为 SFTP、S3、WebDAV、本机目录、USB、LINAS 设备（对端运行 restic receiver 本地目录，经 SSH 传输）；本地与远端保留策略由 linasd 计算后传给 restic `forget --keep-*`。ZFS 复制的 SSH 目标使用强制命令白名单帐号；加密原始流使用 `zfs send -w`。系统配置备份用 SQLite 在线备份 + JSON + AES-256-GCM 加密，不交给 restic 直接读库文件。

## 4. 其余组件选型

| 编号 | 层次 | 选型 | 用途与理由 | 备选与淘汰理由 |
| --- | --- | --- | --- | --- |
| T-20 | 内核 | Linux 6.12 LTS（Debian 13 安全更新） | 硬件支持成熟、OpenZFS 2.4 官方支持 6.12 LTS；不自编主线 RC 内核 | 6.18/7.x 过新，设备驱动外设回归风险；不采用 |
| T-21 | 数据面 | OpenZFS 2.4（构建时锁定，当前 2.4.5） | 校验和、快照、复制、原生加密、quota、zvol；见 3.2 | Btrfs 见 3.2 |
| T-22 | 初始化与服务 | systemd 257（Debian 13 自带） + 自写 unit | 服务依赖、sandbox 指令（ProtectSystem/PrivateTmp/NoNewPrivileges）、计时器与 socket 激活 | 不用 SysV init/OpenRC，系统服务已按 systemd 编程 |
| T-23 | 启动链 | UEFI 直接引导内核 EFI stub（bzImage EFI stub 或统一内核镜像 UKI）+ RAUC EFI 后端，锁定方案，不使用 systemd-boot | RAUC 官方 EFI 后端通过 efibootmgr 管理启动项与 BootNext/BootOrder，适配 A/B 槽；安装器创建两个 ESP 分区项与两个 rootfs 槽；主板兼容性在硬件清单中验证，EFI 实现差异由 V-02 实测 | GRUB 功能多但配置复杂、启动输出冗长；systemd-boot 与 RAUC EFI 后端无现成集成，需要自写 bootloader 后端，增加风险，不采用 |
| T-24 | 更新 | RAUC（EFI 后端，签名 bundle） + 自写 `linas-updated`（调用 RAUC 并实现健康检查与 S-13 编排） | RAUC 提供签名验证、槽写入、BootNext/BootOrder 切换；`linas-updated` 负责更新前配置快照、应用/VM 停止、`boot_ok` 健康确认与自动回滚通知 | 自研全部更新器风险高；`ostree` 面向容器/不可变镜像且与 dm-verity 双槽模式需额外适配；Mender 面向设备云且商业组件不选 |
| T-25 | 镜像与构建 | Debian 13 最小根 + debootstrap/live-build + Calamares 安装器（Qt 6 + QML 品牌定制） | 复用 Debian 安全更新与包管理；Calamares 提供分区、目标盘选择、安装进度，自定义模块调用 `linas-install` 写 A/B 槽与引导 | 自研安装器成本高；直接复用 Debian Installer 的交互与 ZFS 菜单不易满足双槽布局 |
| T-26 | 控制面进程 | Rust 2024 edition + Tokio + Axum + Tower + hyper + rustls | 单二进制、异步、低内存；OpenAPI 3.1 契约；Unix socket 仅回环 | 见 3.3 |
| T-27 | 特权代理 | Rust `linasd-priv` + zbus（D-Bus system bus）+ polkit | 所有 zfs/zpool/nft/ethtool/挂载/PWM/RAUC 调用封装为参数化方法，禁止 shell 拼接；调用方 subject 校验为 `linas` 用户 | 直接在 linasd 内 setuid 违背最小权限；sudo 脚本白名单不可审计且脆弱 |
| T-28 | 本地 IPC | D-Bus（systemd 总线，`org.linas.Control1`），不引入 varlink | D-Bus 用于 linasd 与特权代理、systemd 交互；前端只走 HTTP/WebSocket | 不引入 gRPC，减少二进制/依赖 |
| T-29 | 控制数据库 | SQLite 3（WAL，synchronous=NORMAL，foreign_keys=ON，busy_timeout=5000） | 单机配置、任务、ACL、备份元数据、告警、审计索引头；事务与在线备份成熟；读写由 linasd 串行化写事务 | PostgreSQL 运维重、资源高；etcd/嵌入 KV 不适合复杂关系查询与报表；不选 |
| T-30 | 密钥与凭据 | Linux keyring（`systemd-creds` 加密凭据）+ SQLite 加密字段（XChaCha20-Poly1305，密钥经 machine-key 封装存于 TPM 或 `/system-data/keys` 限制 0600） | 目标：非明文落盘；Credential 字段只写；恢复密钥包独立导出；加密 Dataset 密钥封套见 A-12 | 不以环境变量与配置文件承载密钥；不引入外部 Vault 服务 |
| T-31 | 认证与密码 | Argon2id（params=A-33/G-02）；`totp-rs`；`webauthn-rs`；不透明随机会话 ID + HttpOnly SameSite=Lax 安全 Cookie + CSRF 双提交 | 会话不采用 JWT 自包含令牌，撤销即时生效；API Token 仅存 SHA-256 | 不用可离线校验 JWT 作为浏览器会话；不自研密码哈希与 FIDO 协议 |
| T-32 | 审计 | 追加写 SQLite 表 + 每日分段 JSONL 归档 + SHA-256 哈希链 + Ed25519 每日锚点 | 写锁短事务；可独立校验；外部 syslog 异步转发 | 不依赖单一日志文件；不使用区块链 |
| T-33 | 文件协议 SMB | Samba（Debian 安全更新） | 成熟 SMB2/3、多通道、ACL、回收站由 vfs_recycle 与 linasd 协调；配置由 linasd 生成并经 `testparm` 后重载 | 自研 SMB 不现实；只读网关不满足需求 |
| T-34 | 文件协议 NFS | NFS-Ganesha（NFSv3/v4.1） | 用户态、支持动态导出与 DBus 管理，便于按 Dataset ACL 生成导出；Pynfs 测试套件验证 | 内核 nfsd 导出重载耦合高；不选 |
| T-35 | 文件协议 iSCSI | LIO（内核 target）+ `targetcli`/configfs，由特权代理封装 | 内核态性能与稳定；LUN 为 ZFS zvol、CHAP、initiator IQN ACL 由 linasd 映射 | 不采用用户态 tgt（维护与多路径特性弱） |
| T-36 | 文件协议 SFTP/SSH | OpenSSH（公钥认证、ForceCommand internal-sftp、ChrootDirectory） | 安全成熟；普通用户仅 SFTP 且 chroot 主目录；管理员 shell 仍经 OpenSSH 但默认关需 Owner 开启 | 不采用自研 SSH；不启用密码认证 |
| T-37 | 文件协议 WebDAV | Nginx 443 入口反向代理 + 回环 `rclone serve webdav`（127.0.0.1:8098）+ linasd 鉴权子请求 | 复用 443 与 TLS；rclone 提供完整 WebDAV 方法；Nginx auth_request 校验用户名与具备 `files.use` 权限的 API Token，rclone 仅绑定回环 | Apache httpd 单独反代过重；Nginx `ngx_http_dav_module` 仅支持有限方法，不采用 |
| T-38 | 反向代理 | Nginx（stable 分支，Debian 安全更新） | SNI 分流、TLS 终结、`auth_request` 转发到 linasd 内部鉴权接口、WebSocket、自定义头、配置 `nginx -t` 校验后热重载 | Caddy 自动 HTTPS 方便但动态权限网关需插件；Envoy 运维复杂；不选 |
| T-39 | 指标与监控 | Prometheus（本机回环，TSDB 保留由 linasd 配置与降采样查询层补充）+ node_exporter + 自写 `linas-exporter` | Prometheus 负责原始采集与查询；node_exporter 采主机指标；`linas-exporter` 暴露 ZFS 池/Dataset、SMART、任务、服务与 UPS 自定义指标；历史保留与导出由 linasd 的 `metrics` 服务实现 TSDB 管理 | VictoriaMetrics 资源更低但引入第二查询语言与打包面；自研 TSDB 风险高；不选 |
| T-40 | 前端框架 | Vue 3 + TypeScript + Vite + Pinia + Vue Router；CSS 变量设计令牌；ECharts 绘图；video.js + hls.js 播放 HLS；Monaco Editor 编辑 Compose YAML；Workbox PWA | 与桌面 QtWebEngine（Chromium）与主流浏览器兼容；组件自建避免重型 UI 库锁定 | React 同样可行但团队选定 Vue；不使用 Next.js/SSR（NAS 本地无 Node SSR 需求）；不选 |
| T-41 | 桌面壳 | 浏览器 Web 桌面宿主：原生 DOM/CSS/JS（`web/index.html`、`web/desktop.css`、`web/desktop.js`），业务视图通过同源 iframe 隔离窗口 | macOS 启发空间模型：顶栏、Dock、桌面图标、小组件、浮动窗口、启动器、通知/控制中心、登录/锁屏；不依赖本地图形会话与 kiosk，浏览器端口即完整桌面 | Qt/labwc 需本地图形组件且不符合浏览器端口要求；Electron 重；不选 |
| T-42 | 图片处理 | libvips + libheif + libraw + ExifTool（只读 EXIF 元数据） | libvips 低内存缩略图与 AVIF/HEIC 解码；libraw 解 RAW 预览；ExifTool 提取 EXIF/XMP 元数据 | ImageMagick 内存与安全面大；不选 |
| T-43 | 视频与转码 | FFmpeg + FFprobe（系统安全更新） + Intel VAAPI/QSV、AMD VAAPI、NVIDIA NVENC/NVDEC（驱动可选） | 全格式探测、转码、HLS 分片；硬件编码按设备探测启用；CPU x264/x265 回退 | GStreamer 管线调试复杂；不选 |
| T-44 | 本地 AI | ONNX Runtime（CPU 与可选 CUDA、ROCm；不使用 DirectML）；OpenCLIP/SigLIP 图像文本向量模型；SCRFD + ArcFace 人脸检测与特征；Tesseract 5 OCR | 本地离线推理，不依赖云端；模型包由应用仓库签名分发；向量索引使用 `sqlite-vec`（嵌入 SQLite） | 不选云端视觉 API；不选 PyTorch 运行时（体积大、依赖 GPU 栈复杂）；模型统一 ONNX 导出并校验哈希 |
| T-45 | 全文检索 | SQLite FTS5（文件名、OCR 文本、字幕、曲名） + `tantivy`（可选，用于大索引全文与中文分词 `jieba-rs`） | FTS5 简单可靠；Tantivy 嵌入式支持 BM25；中文分词用 `jieba-rs` 词典索引；语义检索独立向量表 | Elasticsearch/Meilisearch 额外常驻进程重、资源高；不选 |
| T-46 | 媒体服务与 DLNA | 自写 `linas-media`（Rust）：FFmpeg 转码编排、HLS 分片、元数据刮削、NFO 解析；`gupnp`/GSSDP 或 `libupnp` 绑定实现 SSDP/HTTP 只读媒体目录 | 现有 miniDLNA 无法按用户组与媒体库映射动态暴露，Gerbera 配置与权限模型重；自写可控且复用媒体索引 | 不自研编解码；不选 Plex/Jellyfin 作为核心（外部项目、权限模型与应用中心重叠） |
| T-47 | 下载引擎 | `aria2`（支持 HTTP、HTTPS、FTP、BitTorrent 与磁力链接）+ 直接调用 RPC 经回环；BT 做种控制与限速由 linasd 下发配置 | aria2 成熟、支持 HTTP/FTP/BT/磁力、RPC 限速与最大活动任务；不暴露 RPC 到 LAN；metalink 不启用 | `transmission` 对 HTTP 下载弱；`qBittorrent` 内置 WebUI 安全面大；rqbit 较新；选择 aria2 并只启用必需功能 |
| T-48 | 防病毒 | ClamAV（`clamd` 本地 socket + `freshclam` 病毒库，每日更新） | 成熟签名库；扫描与隔离由 linasd 编排；隔离区由特权代理移动 | 不自研病毒引擎；不选商业引擎闭源组件 |
| T-49 | 打印/扫描 | 不在范围 | PRD 未定义打印管理，避免引入 CUPS 攻击面 | — |
| T-50 | 时间同步 | chrony | 默认 NTP、手动模式、状态查询成熟 | systemd-timesyncd 可控性弱；不选 |
| T-51 | 音频元数据 | `lofty`（Rust）读取 FLAC/MP3/M4A/OGG 标签与封面；Symphonia 解码不用于转码（转码统一 FFmpeg） | 无需引入 Python mutagen；封面写入缓存缩略图 | 不自研标签解析 |
| T-52 | SMTP/通知 | `lettre`（Rust SMTP，STARTTLS/隐式 TLS 必须）；`reqwest` + rustls 发 Webhook | 无 OpenSSL 依赖路径统一 rustls；证书校验使用系统 CA 或上传 CA | 不引入 Exim/Postfix 仅发信（过重） |
| T-53 | 诊断与打包 | `tracing` + `tracing-subscriber` 输出到 journald；`sysinfo`/`procfs` 只读采进程；诊断包收集用 Rust 编排 + zip；日志查询走 journald D-Bus/HTTP API | 少依赖；Journald 原生轮转；诊断包脱敏在内存流式处理 | 不引入 ELK；不选 7z 作为系统日志归档 |
| T-54 | 测试与质量 | Rust：cargo test + nextest + proptest + insta 快照 + cargo-deny 许可审计 + clippy -D warnings；前端：Vitest + Playwright；API 契约：OpenAPI 请求校验 + Schemathesis 模糊测试；系统：Bats/Pytest 风格 shell 集成测试在 QEMU VM 中跑安装/更新/断电/回滚；ZFS 测试用 `zfs-tests` 子集 | 可复现、可在 CI 中运行；故障注入用 QEMU `-no-reboot` + 虚拟断电与 dm-flakey | 不依赖人工点测作为唯一验收；不选纯单元测试 |
| T-55 | CI 与构建 | Debian 官方仓库镜像 + `reprotest` 可选；容器化构建 `debian:13`；生成 `manifest.lock` 与 SBOM（SPDX/CycloneDX）；产物签名用 Minisign/Ed25519（应用仓库与更新包）与 X.509（TLS 不参与） | 构建可重复、依赖可审计；镜像与安装器分产物；离线构建缓存 | 不自建包仓库管理器；不选直接 curl 安装依赖 |

## 5. 目录与进程清单

### 5.1 运行时进程

| 进程/服务 | 运行身份 | 监听 | 说明 |
| --- | --- | --- | --- |
| `linasd` | `linas` | `127.0.0.1:8443`（HTTP API 内部，Nginx 反代）、Unix socket `/run/linas/linasd.sock` | 控制面主进程；WebSocket 也走回环由 Nginx 升级 |
| `linasd-priv` | `root` | D-Bus system bus `org.linas.Priv1` | 特权代理，仅接受 linas 用户调用并校验 polkit/peer credentials |
| `nginx` | `www-data`/`proxy` | `0.0.0.0:443`、`:80`（仅 ACME HTTP-01 与跳转 HTTPS） | 系统入口、反向代理、WebDAV 代理、VNC WebSocket 代理 |
| `linas-media` | `linas-media` | `127.0.0.1:8090`（HLS/图片转码控制）、SSDP 1900 UDP（DLNA 启用时） | 媒体索引、转码会话、DLNA HTTP `:8200` 可配置 |
| `linas-dl` 工作进程 | `linas-dl` | 无入站，仅出站随机高位端口（BT 如需） | aria2 封装与下载任务执行 |
| `smbd`/`nmbd` 不启用 | `root`→降权 | 445/139（139 关闭） | Samba 文件共享；NetBIOS 可选仅名称解析，不启用 139 |
| `ganesha.nfsd` | `root`（导出受限） | 2049 TCP/UDP，rpcbind 关闭 | NFSv3/v4.1 服务 |
| `targetcli`/LIO | 内核 | 3260/TCP | iSCSI 目标，仅启用时监听 |
| `sshd` | `root` | 22/TCP（可改 1024–65535） | 默认关闭，启用后仅公钥；SFTP chroot + Admin shell（默认关） |
| `dockerd`/`containerd` | `root` | `/run/linas/docker.sock` 仅本机 | 容器运行时 |
| `libvirtd` + QEMU | `root`/`libvirt-qemu` | VNC 回环端口池 5900–5999 | 虚拟机 |
| `prometheus` + exporters | `prometheus`/`linas` | `127.0.0.1:9090`、exporter 回环端口 | 指标采集；不暴露到 LAN |
| `rauc`/`linas-updated` | root（按需 D-Bus 激活） | 无 | 更新安装 |
| `linas-upsd`、`linas-fand` | root 或专用用户 | 无 | UPS 与风扇控制；仅硬件存在时运行 |
| `clamd`/`freshclam` | `clamav` | `/run/clamav/clamd.ctl` | 防病毒 |
| `chronyd` | `chrony` | 123/UDP（客户端可设本地） | 时间同步 |

### 5.2 关键文件系统布局

| 路径 | 内容 | 备注 |
| --- | --- | --- |
| `/`（槽 A 或 B） | 只读 dm-verity ext4 根，约 8–12 GiB | erofs 也可，选 ext4 以简化工具链；`ro` 挂载，overlayfs 的 tmpfs 放 `/run`、`/var/tmp`、`/tmp` |
| `/system-data` | 持久可写 ext4：`/system-data/linas.db`、`keys/`、`update/`、`metrics/`、`logs/`、`audit-anchors/`、`config-backups/` | 不随槽切换；数据库在线备份与迁移 |
| `/var/lib/linas` → `/system-data/var` | 挂载绑定 | 保持服务默认路径兼容 |
| `/mnt/<pool>/<dataset>` | ZFS Dataset 挂载路径 | 用户可见共享由 Dataset 挂载；不暴露原始路径到外部分享链接 |
| `/run/linas` | 运行时 socket 与状态文件 | 每次启动重建 |
| `/usr/lib/linas/` | 只读程序、默认配置、模型接口 | 随槽更新 |
| `/etc/linas/` | 系统默认只读模板 | 运行配置全部由 `/system-data/linas.db` 渲染到 `/run/linas/render/` 后挂载或软链到服务期望路径；`/etc` 内服务配置不手改 |

### 5.3 前端工程结构

| 目录 | 内容 |
| --- | --- |
| `apps/web/src/api` | OpenAPI 生成类型客户端；统一错误映射 E 编号 |
| `apps/web/src/design` | 设计令牌（颜色、间距、圆角、排版、动效时长）与基础组件 |
| `apps/web/src/shell` | 登录后壳层：顶栏、侧边导航、全局搜索、任务中心、通知抽屉、控制中心 |
| `apps/web/src/modules/files` | F-20..F-27 文件管理、外链、文件请求、回收站、版本、搜索、压缩、预览 |
| `apps/web/src/modules/media` | F-40..F-48 相册、人物、AI 检索、媒体库、播放、音乐、DLNA 管理 |
| `apps/web/src/modules/apps` | F-60..F-68 应用中心、容器、Compose、镜像、虚拟机、下载 |
| `apps/web/src/modules/backup` | F-90..F-93 备份总览、任务、恢复、校验演练 |
| `apps/web/src/modules/account` | F-80..F-83 个人资料、安全、会话、配额与活动 |
| `apps/web/src/modules/admin` | F-01..F-07 中桌面壳对应的系统设置入口；后台 A-01..A-101 的页面全部在此，按路由懒加载 |
| `apps/web/src/platform` | PWA 安装、Service Worker、推送（站内 Web Notification）、离线页、存储配额提示 |
| `web/desktop.*` | 浏览器桌面宿主：顶栏、Dock、桌面图标、小组件、窗口管理、启动器/全局搜索、通知/控制中心、任务中心、帮助、登录与锁屏；业务应用在同源 iframe 中加载并经由 `postMessage` 同步主题、路由与定位 |
| `packages/api-types` | 由 `linasd` 导出的 OpenAPI 3.1 生成的 TypeScript 类型；CI 校验无漂移 |
| `packages/error-catalog` | E-01..E-60 的 code、i18n key、HTTP 状态生成文件 |

## 6. 协议与接口约定补充

| 项 | 决策 |
| --- | --- |
| 内部 API | 仅回环 `127.0.0.1:8443` 的 HTTP/1.1 + WebSocket（`/api/v1`）；Nginx 负责 TLS 与外部端口。桌面壳直接加载本机地址，浏览器 LAN 访问统一经 Nginx 443 |
| D-Bus 接口 | `org.linas.Priv1` 方法名与参数在 `linasd-priv` 的接口 XML 中定义；每个方法做参数范围校验与并发租约；日志写 journald |
| 媒体流 | 直放走 Nginx 内部 `X-Accel-Redirect` 到 Dataset 文件（支持 Range）；转码 HLS 由 `linas-media` 输出到 `_transcode` 临时目录，播放列表经签名短时令牌访问；会话空闲 10 分钟回收 |
| 上传 | 前端直传 `linasd` 分片会话（8 MiB 分片，带 SHA-256 校验），临时文件 `.linas-part-<uuid>` 同目录，完成后原子重命名；断点 24 小时 |
| 文件锁 | SMB/NFS 锁由协议服务管理；文件管理器与 API 写操作使用 OFD 锁和数据库协调；跨协议一致性以 POSIX 锁为基准 |
| 事务边界 | SQLite 写事务只包裹控制面元数据与 Outbox；ZFS 命令、Docker、libvirt 调用先写任务/意图，执行后写结果；任何跨系统操作按“意图 → 执行 → 对账”补偿，不假设分布式事务 |
| 错误码 | 见 40-exceptions；HTTP 层只映射 `code`、`status`、`retryable` 与 `field_errors`，前端不解析 `detail` |
| 国际化 | 前端 `vue-i18n`，后端文案键 `errors.<code>`，语言包随应用发布；错误码不翻译；所有 UI 字符串进入 msgid 目录 |

## 7. 被明确拒绝的方案与理由

| 方案 | 拒绝理由 |
| --- | --- |
| 把 Web 前端做成 Electron 桌面应用 | 双份 Chromium、内存占用高、Wayland 集成弱，无法复用 QtWebEngine 的系统能力；与“桌面壳 + 单一 Web 工程”方向冲突 |
| 使用外部中心化账号或官方中继云 | 与隐私优先、无厂商云依赖范围冲突；远程访问限定 WireGuard、DDNS 与反向代理 |
| 使用 Btrfs 作为唯一数据文件系统 | RAID5/6 可靠性问题与缺少原生块级复制；用户快照/复制/iSCSI 需求只能靠 ZFS 完整覆盖 |
| 全盘托管给 TrueNAS、Jellyfin、Plex 这些上游项目做二次打包 | 无法满足 LINAS 的统一权限模型、中文优先体验、单一控制面与统一任务/告警/审计；本 PRD 要求自研控制面与跨模块状态机 |
| 用 Python 写控制面 | 打包膨胀、运行时依赖与并发模型不适合长驻特权编排；Rust 在权限与内存安全上更可控 |
| 应用容器允许挂载 Docker Socket 或默认 privileged | 取得宿主 root 等价权限，破坏应用沙箱边界与审计一致性；只允许显式 Owner 开启 privileged 且不允许 Docker Socket |
| 在 SQLite 外再引入 PostgreSQL/Redis | 单机产品无需多进程数据库与内存缓存服务；SQLite WAL + 进程内缓存 + Outbox 足够，减少备份与升级负担 |
| 使用自研 SMB/NFS/iSCSI 实现 | 协议兼容性与安全审计成本不可接受；坚持 Samba、NFS-Ganesha、LIO 并通过统一控制面渲染配置 |
| 默认开启 UPnP 自动映射全部端口 | 直接把 SMB/NFS/iSCSI/数据库暴露到公网；仅允许显式白名单服务且默认关闭 |
| 用 JWT 做浏览器会话令牌 | 无法即时撤销；A-33 的“撤销会话立即生效”与可配置 MFA 策略需要服务端不透明会话 |
| 默认开启 shell 计划任务供 Admin 使用 | 等价于远程 root 执行；仅 Owner 可创建并强制审计，常规维护走内置任务 |
| 自研浏览器内核或媒体编解码 | 与产品核心价值无关；浏览器内核采用 QtWebEngine（Chromium），编解码采用 FFmpeg 与硬件驱动 |
| 采用 Btrfs 快照或 LVM 快照替代 ZFS 快照 | 跨 Dataset 一致性、发送接收与原生加密无法等价实现 |

## 8. 技术验证前置条件（实现前必须可复现）

| 编号 | 验证项 | 通过标准 | 失败时的处置 |
| --- | --- | --- | --- |
| V-01 | Debian 13 + 6.12 LTS + OpenZFS 2.4 构建与启动 | 在无网络环境下可启动；`zpool create`、快照、`zfs send -w`、zvol 全通过；重启后池自动导入 | 锁定低一小版本或 2.3.9 LTS，并在 `manifest.lock` 记录 |
| V-02 | RAUC EFI A/B 更新与断电回滚 | 在 UEFI 虚拟机与至少 2 款目标主板完成：更新中强制断电不破坏当前槽；新槽 3 次启动失败后自动回滚；BootNext/BootOrder 符合预期 | 替换为自研 `linas-slotctl` + EFI 启动项管理，仍按 S-13 状态机验收 |
| V-03 | 容器与虚拟机硬件能力探测 | Docker、libvirt、KVM、IOMMU 组枚举、GPU 透传、vfio 绑定、VNC WebSocket 代理在目标硬件验证 | 无 IOMMU 设备在 UI 标不支持，不阻塞发布；KVM 不可用则禁用 VM 功能并提示 BIOS 设置 |
| V-04 | 文件协议一致性 | SMB、NFSv4.1、WebDAV、SFTP、iSCSI 对同一 Dataset 的读写与 ACL 结果符合桌面端预期；SMB 回收站与版本历史不丢文件 | 修复配置渲染层；不通过降低协议安全性绕过 |
| V-05 | 备份与恢复校验 | restic 仓库在 SFTP、S3、WebDAV、本机目录、USB 五类目标完成备份、保留、恢复、抽样校验；损坏 pack 被检出且禁止 prune | 仅保留已验证的后端进入发布；未验证后端标实验 |
| V-06 | 媒体与 AI 能力 | FFmpeg 硬件转码在 Intel QSV/VAAPI 与 NVIDIA 各 1 款设备通过；无硬件时 CPU 转码可用；CLIP、人脸与 OCR 在 2,000 张混合照片样本上建立索引并支持重建 | 某硬件失败则对应加速卡标不可用并回退 CPU，不阻塞图片基础相册 |
| V-07 | 安全与权限回归 | 权限矩阵用例、越权路径、压缩包穿越、Webhook SSRF、外链绕过、SFTP chroot、证书不匹配全部由自动化测试覆盖 | 未通过不得进入构建候选；禁止以功能开关掩盖 |

以上验证项属于发布门槛，不是开发排期；每项在 CI 或硬件实验室有可重复脚本与结果记录。