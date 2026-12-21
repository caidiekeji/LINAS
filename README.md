# LINAS

LINAS 是基于 Linux 的自研 NAS 操作系统：单机 x86_64 UEFI，提供本地桌面控制台、浏览器管理台与统一 OpenZFS 2.4 数据面，覆盖文件、相册、影视音乐、应用容器、虚拟机、备份恢复、网络远程访问与系统运维。

本仓库包含供 LLM 直接消费的完整 PRD（不含开发周期、工期、日期与排期），以及按 PRD 落地的实现代码。当前已实现 P0 身份认证与会话后端 `linasd`。

## 立即阅读

- PRD 唯一入口：[doc/prd/00-index.md](doc/prd/00-index.md)
- 先读 `00-index.md`，按其中“任务路由”加载不超过 3 个文件；编号、字段、状态机、异常码与验收断言以 PRD 为准。

## 目录

```text
LINAS/
├── crates/
│   └── linasd/                       Rust 控制面后端（P0 认证与会话）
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
- TOTP 与恢复码：`/auth/mfa/totp/setup`、`/auth/mfa/totp/enable`、`/auth/mfa/recovery-codes/regenerate`。
- 个人账户（F-80/F-81）：`/account/profile`、`/account/preferences`、`/account/avatar`、`/account/password`、`/account/sessions*`。
- 认证策略（A-33）：`GET/PUT /settings/auth-policy`（`If-Match` 乐观锁、固定项保护、15 分钟 MFA 重验）。
- 用户组与角色（A-31）：`GET/POST /groups`、`GET/PATCH/DELETE /groups/{id}`、`PUT/DELETE /groups/{id}/role`、`POST/DELETE /groups/{id}/members*`（禁止移除用户主组或最后一个组）。
- 用户管理（A-30，身份与权限部分）：`GET /users`（状态/角色/认证源筛选、游标分页）、`GET /users/{id}`、`PATCH /users/{id}`（显示名，`If-Match`）、`PUT /users/{id}/role`、`POST /users/{id}/reset-password`、`POST /users/{id}/disable`、`POST /users/{id}/enable`、`POST /users/{id}/revoke-sessions`。Owner 管理全部账户；Admin 仅能管理非 Admin/Owner 的有效角色账户，不能授予/撤销 admin；Operator 只读；重置口令生成 20 字符一次性临时口令（24 小时有效）并撤销全部会话；停用/启用与强制下线均记录审计哈希链。
- 时间与系统标识（A-95，非特权部分）：`GET/PUT /settings/locale`（系统默认语言，个人显式语言优先；`If-Match` 乐观锁）、`GET/PATCH /settings/device-name`（设备显示名，1–64 字符且不含控制字符，不改主机名）、`GET /system/identity`（产品名/版本/二进制 SHA-256 构建标识/设备名/主机名/DMI 序列号派生值/machine-id/持久化安装 UUID）；Operator 只读，Admin/Owner 修改并写审计。
- 尚未实现：本地用户创建/删除（原子创建 `home-<username>` ZFS Dataset 依赖 P1 存储 A-07 与特权代理 `linasd-priv`）、A-95 的 NTP 配置/立即同步/手动设置时间/系统时区落盘（依赖 chrony、 `/etc/localtime` 写权限与 `linasd-priv`）、A-34/A-35 网络配置、WebAuthn、Web 前端与桌面壳。

环境变量：`LINASD_ADDR`（监听地址，默认 `127.0.0.1:8443`）、`LINAS_DATA_DIR`（默认 `./data`）、`LINAS_COOKIE_SECURE`（默认 `true`，本地 HTTP 调试可设 `0`）、`LINAS_TRUST_PROXY`（默认 `false`）、`LINAS_HOSTNAME`（默认读 `/etc/hostname`）。
