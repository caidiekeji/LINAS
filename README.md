# LINAS

LINAS 是基于 Linux 的自研 NAS 操作系统：单机 x86_64 UEFI，提供本地桌面控制台、浏览器管理台与统一 OpenZFS 2.4 数据面，覆盖文件、相册、影视音乐、应用容器、虚拟机、备份恢复、网络远程访问与系统运维。

本仓库包含供 LLM 直接消费的完整 PRD（不含开发周期、工期、日期与排期），以及按 PRD 落地的实现代码：Rust/Tokio/Axum 控制面 `linasd`、D-Bus 特权代理 `linasd-priv`、浏览器管理台与桌面壳前端 `web/`，以及可构建 32 GiB x86_64 UEFI 整机镜像的 `image/build.py`。当前完成度与真机待验证项见 [doc/架构评估与完成度-2026-12-23.md](doc/架构评估与完成度-2026-12-23.md)。

## 立即阅读

- PRD 唯一入口：[doc/prd/00-index.md](doc/prd/00-index.md)
- 先读 `00-index.md`，按其中“任务路由”加载不超过 3 个文件；编号、字段、状态机、异常码与验收断言以 PRD 为准。

## 目录

```text
LINAS/
├── crates/
│   ├── linasd/                       Rust 控制面后端（P0 控制面 API）
│   └── linasd-priv/                  D-Bus 特权代理（org.linas.Priv1）
└── doc/
    └── prd/
        ├── 00-index.md                  唯一入口、任务路由、编号反查、更新规则
        ├── 01-conventions.md            全局规则、数据字典、能力 Key、校验顺序
        ├── 02-derivation.md             形态推导、角色、推导编号、前后台对照
        ├── 10-front-desktop.md          本地桌面 F-01..F-07
        ├── 11-front-files.md            文件 F-20..F-27
        ├── 12-front-media.md            相册与媒体 F-40..F-48
        ├── 13-front-apps.md             应用、容器、虚拟机、下载 F-60..F-68
        ├── 14-front-account.md          个人账户 F-80..F-83
        ├── 15-front-backup.md           备份 F-90..F-93
        ├── 20-admin-storage.md          存储与共享协议 A-01..A-16
        ├── 21-admin-identity-network.md 身份与网络 A-30..A-40
        ├── 22-admin-apps.md             应用与虚拟化后台 A-50..A-58
        ├── 23-admin-backup.md           备份后台 A-70..A-75
        ├── 24-admin-security.md         安全、审计、SSH、API/Webhook A-80..A-86
        ├── 25-admin-system.md           监控、告警、电源、更新、重置 A-90..A-101
        ├── 30-states.md                 状态机 S-01..S-24
        ├── 40-exceptions.md             异常目录 E-01..E-60
        ├── 50-stack.md                  技术选型 T-20..T-55、验证 V-01..V-07
        ├── 51-benchmark.md              竞品事实 B、对照 C、来源 S
        ├── 90-open.md                   开放问题 O、已关闭决策 K
        └── 91-scope.md                  能力包 P0..P5 与依赖
```

## 范围边界

- 首发：单机 x86_64 UEFI；本地桌面 + 浏览器管理台 + PWA。
- 存储：OpenZFS 2.4 唯一数据面；SMB、NFS、WebDAV、SFTP、iSCSI。
- 应用：应用仓库、Docker 容器、Compose 子集、KVM 虚拟机、下载中心。
- 备份：restic、rclone、ZFS send/receive、配置备份与恢复演练。
- 不含：ARM64 首发、多节点 HA、在线迁移、AD 域控制器、官方中心化中继云、原生移动/TV 客户端、多租户计费、Office 套件、视频监控、S3 对象存储。
## 刷机镜像

可直接写入 U 盘/系统盘并经 x86_64 UEFI 启动的镜像构建脚本、产物校验值、写入步骤与已验证范围见
[image/README.md](image/README.md)。主流 NAS 设计调研与本轮精简整改记录见
[doc/NAS主流设计调研与整改方案-2026-12-23.md](doc/NAS主流设计调研与整改方案-2026-12-23.md)。

**默认由 GitHub Actions 构建镜像，不在开发云主机上构建。** 每次推送 `main` 后，
`.github/workflows/image.yml` 会自动准备 Debian 包缓存与 ZFS 模块、构建精简 8 GiB 刷机镜像，
并在该次 Actions 运行的 Artifacts 中提供 `linas-0.1.0-amd64-minimal-8g` 下载（含 `.img.gz`、校验和与分区清单）。
也可在 GitHub 仓库 Actions 页面手动触发 `Build LINAS Image`。

本地仅在需要调试构建脚本时运行：

```bash
python3 image/build.py
# 产物：image/out/linas-0.1.0-amd64-minimal-8g.img.gz
```

需要包含 Docker/QEMU/k3s/OCR/媒体/杀毒等离线组件的工厂整机测试镜像时使用：

```bash
python3 image/build.py --profile full --layout factory --size-gib 32
# 产物：image/out/linas-0.1.0-amd64-32g.img.gz
```

## 影视 / 相册 / 音乐独立应用

影视、相册、音乐不是桌面单页里的三个菜单项，而是三个独立入口页面与独立 HTTPS 端口（Nginx 分别监听 8005、8006、8007，防火墙默认放行）：

| 应用 | 主入口快捷路径 | 独立应用入口 | 前端入口文件 |
| --- | --- | --- | --- |
| 影视 | `https://<主机>:8666/v` | `https://<主机>:8005/` | `web/apps/cinema/index.html` |
| 相册 | `https://<主机>:8666/p` | `https://<主机>:8006/` | `web/apps/photos/index.html` |
| 音乐 | `https://<主机>:8666/music` | `https://<主机>:8007/` | `web/apps/music/index.html` |

三个应用各自运行独立的 `linas-appsd` 后端进程（`LINAS_APP_KIND=cinema|photos|music`，systemd 单元 `linas-cinema.service`、`linas-photos.service`、`linas-music.service`），监听本机回环地址 8455 / 8456 / 8457，Nginx 将 8005 / 8006 / 8007 的 `/api/` 分别反代到对应进程：

| 应用 | 独立后端进程 | 应用数据库 | 应用会话 Cookie | 媒体类型 |
| --- | --- | --- | --- | --- |
| 影视 | `linas-appsd` cinema `127.0.0.1:8455` | `/system-data/apps/cinema/app.db` | `linas_cinema_session` | 仅视频 |
| 相册 | `linas-appsd` photos `127.0.0.1:8456` | `/system-data/apps/photos/app.db` | `linas_photos_session` | 仅照片 |
| 音乐 | `linas-appsd` music `127.0.0.1:8457` | `/system-data/apps/music/app.db` | `linas_music_session` | 仅音频 |

- **独立账号体系**：每个应用有独立的 `users` / `sessions` 表，首次打开独立入口时由该应用自己的所有者账户初始化；应用账户不能登录主系统或其他应用，退出/改密只影响当前应用。
- **独立媒体库索引**：每个应用有自己的 `media_libraries` 与 `media_photos` 等表；绑定同一个宿主数据集目录后，影视只扫描视频、相册只扫描照片、音乐只扫描音频，重复项、相册、歌单、人物、播放进度、DLNA 配置也各自独立。
- **宿主存储只读依赖**：独立应用以只读方式读取 `/system-data/linas.db` 中的 `storage_datasets` 来解析数据集挂载路径；宿主库不可用时 `/files/datasets` 返回 503，不会伪造空列表。
- 桌面窗口打开这三个应用时，iframe 加载各自的独立 HTTPS 端口，而不是 `/desktop?app=...` 单页入口。独立端口只暴露当前应用页面与 `/api/`（`/apps/` 在独立端口返回 404）；主入口 `/v`、`/p`、`/music` 与旧 `/apps/...` 路径会 302 到对应独立端口。

本地运行单个独立应用后端示例：

```bash
LINAS_APP_KIND=cinema LINAS_APP_ADDR=127.0.0.1:8455 LINAS_APP_DATA_DIR=./data/apps/cinema \
LINAS_HOST_DB_PATH=./data/linas.db LINAS_COOKIE_SECURE=0 cargo run -p linasd --bin linas-appsd
```

调研依据：飞牛影视是应用中心独立安装的应用，官方帮助文档确认 Infuse 连接端口为 8005，论坛产品同学确认 8005 可脱离 NAS 主入口独立访问，且影视有独立账号体系；飞牛相册 8006 为社区实测端口（官方文档未列出），飞牛音乐官方通过 `/music/` 子路径提供服务（社区实测无独立端口）。群晖 Synology Photos、Audio Station 是独立套件，但官方端口文档中二者仍使用 DSM 的 5000/5001。LINAS 按要求为三个应用都提供独立端口，同时保留主入口快捷路径。

## 开发与运行

要求 Rust stable 工具链与 Cargo（见 `rust-toolchain.toml`）。

```bash
# 编译检查与测试
cargo check --workspace
cargo test -p linasd

# 启动本地控制面（默认监听 127.0.0.1:8443，数据目录 ./data）
LINAS_DATA_DIR=./data LINAS_COOKIE_SECURE=0 cargo run -p linasd
curl http://127.0.0.1:8443/api/v1/health
```

已实现的 P0 接口均位于 `/api/v1`：
- 初始化与认证：`/setup/status`、`/setup/owner`、`/auth/login`、`/auth/mfa/verify`、`/auth/mfa/recovery`、`/auth/logout`、`/auth/me`、`/auth/reverify`。
- TOTP 与恢复码（F-81）：`/auth/mfa/totp/setup`、`/auth/mfa/totp/enable`、`/auth/mfa/recovery-codes/regenerate`、`POST /account/mfa/totp/disable`（凭当前口令或当前 TOTP 验证码二选一确认；删除 TOTP 密钥与恢复码、保留通行密钥；若为最后一种 MFA 且策略强制返回 409 `LINAS-AUTHZ-001`）。
- 通行密钥（F-81）：`GET /account/passkeys`（名称、创建时间、最近使用时间与上限 8）、`POST /account/passkeys/registration/start` → 浏览器 `navigator.credentials.create` → `POST /account/passkeys/registration/finish`（服务端保存 WebAuthn Passkey/公钥/签名计数；同凭证唯一；写 `auth.mfa.passkey.registered` 审计）、`POST /account/passkeys/{id}/remove`（当前口令或 TOTP 验证码确认；受强制 MFA 保护不可移除最后一种方式；不撤销其他密钥）；登录返回 `mfa_required` 且 `mfa_methods` 含 `passkey` 时调用 `POST /auth/mfa/passkey/start` → `navigator.credentials.get` → `POST /auth/mfa/passkey/finish` 完成登录。挑战 5 分钟有效且一次性消费；`passkey_enabled=false` 时阻止新注册与通行密钥登录，但保留现有会话。
- 个人账户（F-80/F-81）：`/account/profile`、`/account/preferences`、`/account/avatar`、`/account/password`、`/account/sessions*`。
- 认证策略（A-33）：`GET/PUT /settings/auth-policy`（`If-Match` 乐观锁、固定项保护、15 分钟 MFA 重验）。
- 用户组与角色（A-31）：`GET/POST /groups`、`GET/PATCH/DELETE /groups/{id}`、`PUT/DELETE /groups/{id}/role`、`POST/DELETE /groups/{id}/members*`（禁止移除用户主组或最后一个组）。
- 用户管理（A-30，身份与权限部分）：`GET /users`（状态/角色/认证源筛选、游标分页）、`GET /users/{id}`、`PATCH /users/{id}`（显示名，`If-Match`）、`PUT /users/{id}/role`、`POST /users/{id}/reset-password`、`POST /users/{id}/disable`、`POST /users/{id}/enable`、`POST /users/{id}/revoke-sessions`。Owner 管理全部账户；Admin 仅能管理非 Admin/Owner 的有效角色账户，不能授予/撤销 admin；Operator 只读；重置口令生成 20 字符一次性临时口令（24 小时有效）并撤销全部会话；停用/启用与强制下线均记录审计哈希链。
- 时间与系统标识（A-95）：`GET/PUT /settings/locale`（系统默认语言，个人显式语言优先；`If-Match` 乐观锁）、`GET/PATCH /settings/device-name`（设备显示名，1–64 字符且不含控制字符，不改主机名）、`GET /system/identity`（产品名/版本/二进制 SHA-256 构建标识/设备名/主机名/DMI 序列号派生值/machine-id/持久化安装 UUID）、`GET/PUT /settings/timezone`（IANA 时区、`If-Match` 乐观锁，经 `linasd-priv` 原子更新 `/etc/localtime` 与 `/etc/timezone`，失败返回 503 且不改库）、`GET/PUT /settings/ntp`（1–4 个合法 IP/域名服务器、默认启用 `pool.ntp.org`，经 `linasd-priv` 写 chrony drop-in 并启用/重启或禁用服务，返回 synchronized/syncing/unsynchronized/error 状态与上次同步信息）、`POST /system/ntp/sync`（Operator+ 立即同步，5 秒防抖返回 `LINAS-BUSY`，失败返回 503 `LINAS-DEPENDENCY`）、`GET/PUT /system/time`（查询当前时间、时区与 NTP 状态；关闭 NTP 后 Admin 可凭当前口令手动调时，跳变超过 5 分钟需 `confirm=true`，写 critical 审计并尽量同步 RTC）、`GET /system/time` 状态进入 error 时记录 `NTP_UNSYNCED` warning 告警并在恢复后自动解决；Operator 只读系统时间与 NTP，Admin/Owner 修改并写审计。
- 特权代理 `linasd-priv`：`org.linas.Priv1`（`/org/linas/Priv1`）提供 `Ping`、`GetTimezone`、`SetTimezone`、`GetNtpStatus`、`SetNtp`、`SyncNtp`、`SetSystemTime`；通过 D-Bus 校验调用方 Unix UID，时区名 canonicalize 限制在 tzdata 目录内，原子替换 `/etc/localtime` 符号链接并写入 `/etc/timezone`；NTP 配置写入 `/etc/chrony/conf.d/linas.sources`（失败恢复旧文件），通过 `systemctl` 持久启用/停用 `chrony`，通过 `chronyc` 触发同步并解析 tracking/sources；手动时间通过 GNU `date -u --set=@…` 设置系统时钟，存在 RTC 时调用 `hwclock --systohc`，RTC 失败仅返回警告。仓库提供 `packaging/systemd/linasd-priv.service` 与 `packaging/dbus/org.linas.Priv1.conf`。
- 测试说明：`tests/passkeys_mfa.rs` 使用 `webauthn-authenticator-rs` 的 `SoftPasskey` 软令牌端到端验证通行密钥注册/登录、挑战重放拒绝、8 个上限、TOTP 关闭（口令或 TOTP 码确认）、强制 MFA 保护与策略开关；`tests/system_ntp.rs` 使用私有 D-Bus 与隔离的 `chronyc`/`systemctl`/`date`/`hwclock` 测试桩验证配置渲染、命令参数、状态解析、失败回滚、防抖、口令/二次确认与审计；真实 chrony/root 时钟写入与真实浏览器/认证器需在目标镜像集成阶段验证。
- 真机待验证与剩余项：本地用户创建/删除的 ZFS home Dataset 链路、调度任务时区重算、系统更新/恢复进行中检查、A-92 告警规则/通知渠道联动、A-34/A-35 完整网络配置，以及 ZFS/restic/k3s/Samba/AFP/FTP/rsync 等依赖真实系统服务的端到端链路；详见 [doc/架构评估与完成度-2026-12-23.md](doc/架构评估与完成度-2026-12-23.md)。

环境变量：`LINASD_ADDR`（监听地址，默认 `127.0.0.1:8443`）、`LINAS_DATA_DIR`（默认 `./data`）、`LINAS_COOKIE_SECURE`（默认 `true`，本地 HTTP 调试可设 `0`）、`LINAS_TRUST_PROXY`（默认 `false`）、`LINAS_HOSTNAME`（默认读 `/etc/hostname`）、`LINAS_PRIV_BUS_ADDRESS`（可选，覆盖默认 D-Bus system bus）、`LINAS_WEBAUTHN_RP_ID`（WebAuthn Relying Party ID，默认 `linas.local`）、`LINAS_WEBAUTHN_ORIGINS`（允许的来源，逗号分隔，默认 `https://<RP ID>`；生产必须与浏览器访问地址一致且为 HTTPS）。`linasd-priv` 使用 `LINAS_PRIV_ROOT`（默认 `/`）、`LINAS_PRIV_ZONEINFO`（默认 `/usr/share/zoneinfo`）、`LINAS_PRIV_ALLOWED_UID`（默认读取 `<root>/etc/passwd` 的 `linas` 用户 UID）、`LINAS_PRIV_BUS_ADDRESS`（可选）、`LINAS_PRIV_CHRONY_CONF_DIR`（默认 `<root>/etc/chrony/conf.d`）、`LINAS_PRIV_CHRONYC`（默认 `/usr/bin/chronyc`）、`LINAS_PRIV_SYSTEMCTL`（默认 `/usr/bin/systemctl`）、`LINAS_PRIV_DATE`（默认 `/usr/bin/date`）、`LINAS_PRIV_HWCLOCK`（默认 `/usr/sbin/hwclock`）。
