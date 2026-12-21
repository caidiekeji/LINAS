# LINAS 0.1.0 amd64 刷机镜像

本目录提供可直接写入 U 盘 / 系统盘、通过 x86_64 UEFI 启动的完整磁盘镜像构建脚本与产物。

## 交付物

| 文件 | 说明 |
| --- | --- |
| `out/linas-0.1.0-amd64-32g.img.gz` | 压缩刷机镜像，解压后为 32 GiB 原始磁盘镜像（34,359,738,368 字节） |
| `out/linas-0.1.0-amd64-32g.img.gz.sha256` | 压缩文件 SHA-256 |
| `out/linas-0.1.0-amd64-32g.img.sha256` | 解压后 raw 镜像 SHA-256 |
| `out/linas-0.1.0-amd64-32g.manifest.txt` | 分区表、PARTUUID、文件系统 UUID 清单 |

当前产物校验值：

- `linas-0.1.0-amd64-32g.img.gz`：`755,107,527` 字节，
  SHA-256 `a3219ab9186e45ff2b01189b696de596f4d34c92b33febe7c28c7fcc2ac07ad2`
- 解压后的 raw：`34,359,738,368` 字节，
  SHA-256 `3eff57c033684457e452bd4dfd09f468dbba437e9793703878b4fa1f3ce0a436`

> `image/out/` 与 `image/.cache/` 已被 `.gitignore` 忽略，避免大文件进入 Git；产物保留在工作区磁盘上。

## 写入 U 盘 / 系统盘

目标介质必须不小于 32 GiB（镜像逻辑大小 32 GiB）；写入会**清空目标介质全部数据**，务必确认设备路径。

### Linux

```bash
cd image/out
sha256sum -c linas-0.1.0-amd64-32g.img.gz.sha256
gzip -dc linas-0.1.0-amd64-32g.img.gz \
  | sudo dd of=/dev/sdX bs=4M iflag=fullblock oflag=direct conv=fsync status=progress
```

把 `/dev/sdX` 换成目标 U 盘或系统盘整盘设备（不要写分区，如 `/dev/sdb1`）。写入后用 `lsblk` 确认出现
`LINAS_ESP_A`、`LINAS_ESP_B`、`LINAS_ROOT_A`、`LINAS_ROOT_B`、`LINAS_SWAP`、`LINAS_DATA` 六个分区。

### Windows / macOS

- 使用 balenaEtcher 直接选择 `.img.gz` 写入目标盘；或先解压 `.gz` 得到 `.img`，再用 Rufus（Windows，DD 模式）或 Etcher 写入。
- 写入后可用 `Get-FileHash`（PowerShell）校验压缩包 SHA-256。

## 首次启动

- 固件要求：x86_64 UEFI，至少 2 GiB 内存；**必须关闭 Secure Boot**（当前 UKI 未签名）。
- 启动路径：OVMF/UEFI 回退加载 ESP 上的 `\EFI\BOOT\BOOTX64.EFI`（与 `\EFI\LINUX\linas-a.efi` 相同），UKI 内嵌 Linux 6.12.122 内核、initramfs 与 `root=PARTUUID=<LINAS_ROOT_A>` 命令行。
- 串口控制台：`ttyS0`，`115200n8`；本地控制台 `tty0`。
- 网络：`systemd-networkd` 默认 DHCP 获取地址；主机名 `linas`，`/etc/hosts` 含 `linas.local`。
- 默认没有可用密码：`root` 无口令登录，`linas` 为 `nologin` 系统账户（UID/GID 985）。管理入口只有 HTTPS API。
- 首次启动由 `linas-tls-init.service` 生成自签 EC P-256 证书（CN `linas.local`，SAN：`linas.local`、`linas`、`127.0.0.1`、`::1`），之后 `nginx` 才启动并反向代理到 `http://127.0.0.1:8443`。
- 80 端口返回 308 跳转到 HTTPS；443 端口由 nginx 终止 TLS 并转发给 `linasd`。

### 访问 API

在客户端 hosts 中加入 `<NAS-IP> linas.local`（或直接用 IP 访问并忽略自签证书告警）：

```bash
# 健康检查
curl -k https://linas.local/api/v1/health
# 初始化状态（首次启动 owner_exists=false）
curl -k https://linas.local/api/v1/setup/status
# 创建首个 Owner（密码需满足后端口令策略；请自行替换）
curl -k -X POST https://linas.local/api/v1/setup/owner \
  -H 'Content-Type: application/json' \
  -d '{"username":"owner","display_name":"LINAS Owner","password":"<强口令>"}'
# 登录（返回会话 Cookie；首次登录需完成 TOTP/通行密钥 MFA 绑定）
curl -k -i -c cookies.txt -X POST https://linas.local/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"owner","password":"<强口令>","client_type":"web","device_name":"laptop"}'
```

当前镜像只打包了控制面 API，没有打包浏览器管理台前端；直接访问 `https://linas.local/` 会返回 JSON
404（`application/problem+json`），属于预期行为。

## 分区布局

| 分区名 | 大小 | 内容 |
| --- | --- | --- |
| `LINAS_ESP_A` | 1 GiB FAT32 | `/EFI/BOOT/BOOTX64.EFI`、`/EFI/LINUX/linas-a.efi`（UKI）；挂载 `/boot/efi` 只读 |
| `LINAS_ESP_B` | 1 GiB FAT32 | 与 ESP_A 相同的 UKI 副本（为后续 A/B 更新预留） |
| `LINAS_ROOT_A` | 8 GiB ext4 | Debian 13（trixie）基础根文件系统 + LINAS 二进制/服务；挂载 `/`（rw） |
| `LINAS_ROOT_B` | 8 GiB ext4 | 空 ext4（为后续 A/B 更新预留） |
| `LINAS_SWAP` | 2 GiB swap | Linux swap |
| `LINAS_DATA` | 约 12 GiB ext4 | 持久数据分区，挂载 `/system-data`，含 `/keys`（0700）与 `/avatars`（0750），属主 `linas:985` |

精确分区 LBA、PARTUUID 与文件系统 UUID 见 `out/linas-0.1.0-amd64-32g.manifest.txt`。

## 镜像内运行的服务

- `linasd.service`：Rust 控制面后端，`User=linas`，监听 `127.0.0.1:8443`，数据目录 `/system-data`，带 `ProtectSystem=strict`、`NoNewPrivileges` 等沙箱。
- `linasd-priv.service`：root 特权代理，D-Bus 系统总线名 `org.linas.Priv1`（对象 `/org/linas/Priv1`），由 `Type=dbus` 单元托管；通过调用方 Unix UID 校验，仅允许 `linas`（985）调用；提供时区与 NTP/系统时间写入。
- `linas-tls-init.service`：首次启动生成自签 TLS 证书到 `/etc/nginx/tls/`。
- `nginx.service`：80→HTTPS 重定向，443 TLS 反向代理到 `127.0.0.1:8443`。
- `chrony.service`：NTP 客户端/服务端，默认配置来自 Debian，`linasd-priv` 可写 `/etc/chrony/conf.d/linas.sources`。
- `dbus.service`、`systemd-networkd.service`、`systemd-resolved.service`、`systemd-logind.service`、`systemd-journald.service` 等基础系统单元。

镜像根文件系统注入时已屏蔽 `systemd-firstboot.service`、清空 `/etc/machine-id`（首次启动由 systemd 随机生成唯一 ID），并移除
`systemd-timesyncd`、`unattended-upgrades`、`apt-daily*` 的默认启用链接。

## 已验证项（2026-12-21）

在 QEMU 5.2 + OVMF 2020.11（关闭 Secure Boot，`-machine q35 -m 2048 -smp 2 -cpu max`，virtio-blk/virtio-net）
中从最终构建出的原始镜像冷启动验证通过：

- UEFI 回退加载 `\EFI\BOOT\BOOTX64.EFI`，UKI 成功引导 Linux 6.12.122 与 initramfs，按 PARTUUID 以 rw 挂载 `LINAS_ROOT_A`；
- 首次启动自动生成 machine-id，无 `systemd-firstboot` 阻塞，无 ext4 错误、无单元失败；
- `chrony`、`dbus`、`linasd-priv`、`linasd`、`nginx` 依次启动并保持 active；`linasd-priv` 在 systemd 中保持 active 且持有 `org.linas.Priv1`；
- 串口/HTTPS 验证：`GET /api/v1/health` 200；`GET /api/v1/setup/status` 首次为 `owner_exists=false`；80 端口 308 跳转；TLS 443 反代返回后端 JSON；
- 端到端验证：`POST /api/v1/setup/owner` 201 → `POST /api/v1/auth/login` 200 → TOTP setup/enable 200 → `PUT /api/v1/settings/timezone`（`If-Match: "1"`，`Asia/Shanghai` → `Asia/Tokyo`）200，且 `GET` 返回 version=2、`Asia/Tokyo`，证明 `linasd` 经 D-Bus 成功调用 `linasd-priv` 原子改写 `/etc/localtime` 与 `/etc/timezone`；
- `linasd-priv` D-Bus 鉴权：root 调用被拒绝（Access denied），UID 985 的 `linas` 调用成功；
- `gzip -t` 与压缩包 SHA-256 校验通过；raw 镜像与 `gzip -dc` 流内容一致（raw SHA-256 与 manifest 一致）。

## 已知限制（尚未达到完整 PRD 全部功能）

当前镜像是**可刷写、可 UEFI 启动、控制面 P0 后端可用的最小完整系统镜像**，不是 PRD 全量功能镜像。镜像内**尚未包含**：

- 本地桌面壳（Qt/Greetd）、浏览器管理台前端 `apps/web`、安装器 Calamares；
- OpenZFS 2.4 数据面、存储池/Dataset、SMB/NFS/WebDAV/SFTP/iSCSI 共享；
- 应用中心/Docker 容器、KVM 虚拟机、下载中心、备份恢复中心；
- A-34/A-35 网络配置（VLAN/Bond/Bridge/静态 IP/防火墙/DDNS 等），当前仅有 systemd-networkd 默认 DHCP；
- A/B 更新与健康回滚（RAUC）、`LINAS_ROOT_B` 业务切换、ESP 更新切换逻辑；当前双 ESP 内容相同，`LINAS_ROOT_B` 为空 ext4；
- 内核/UKI 签名、UEFI Secure Boot 支持、dm-verity 只读根；当前 root-A 为普通可写 ext4；
- 创建/删除本地用户及其 home Dataset（依赖 ZFS 数据面）、A-92 完整告警规则与通知渠道、调度任务时区重算等；
- SSH 服务与图形登录（`root` 无口令、`linas` 为 nologin），当前只能通过 HTTPS API 管理；如需串口/本地排障请在测试环境单独注入凭据；
- `linasd-priv.service` 为支持在 `/etc` 下创建临时文件并原子替换 `/etc/localtime`，当前 `ReadWritePaths=/etc`（比逐文件白名单宽），后续可收紧为专用 helper 子目录加只写目标文件。

后端已实现并通过测试的范围见仓库根 `README.md`（P0 身份认证/通行密钥/用户组/用户管理/个人账户/认证策略/时区/NTP/系统时间与标识）。

## 重新构建

```bash
# 需要联网下载 Debian 13 基础镜像与工具包（首次），之后使用 image/.cache 缓存
python3 image/build.py --size-gib 32
```

- 默认构建目录为 `/tmp/linas-image-build`（可用环境变量 `LINAS_BUILD_DIR` 覆盖），因为工作区文件系统可能不支持稀疏文件，32 GiB raw 放在 `/tmp` 稀疏文件上实际只占约 3 GiB。
- 脚本会：编译 `linasd`/`linasd-priv` release 二进制 → 生成 Debian 13 rootfs 并注入服务/账户/配置 → 构建 UKI → 生成 ESP_A/ESP_B、root-B、swap、data → 写 GPT 六分区 → 校验 GPT/文件系统/PARTUUID/关键路径 → 生成 `image/out/*.img.gz`、`.sha256`、manifest。
- 构建脚本会清除基础 rootfs 的 ext4 `orphan_file` 特性并清零超级块 `s_orphan_file_inum`（Ubuntu 22.04 的 e2fsprogs 1.46.5 不支持该特性；清零后 Linux 6.12 不会因 inode 12 复用报 `iget: illegal inode #` 并只读重挂根分区）。