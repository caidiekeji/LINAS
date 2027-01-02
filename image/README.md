# LINAS 0.1.0 amd64 刷机镜像

本目录提供可直接写入 U 盘 / 系统盘、通过 x86_64 UEFI 启动的完整磁盘镜像构建脚本与产物。

## 构建配置（2026-12-23 整改）

本项目现在有两套镜像配置，来源为 `image/profiles.json`：

| 配置 | 命令 | 布局 | 用途 |
| --- | --- | --- | --- |
| `minimal`（默认） | `python3 image/build.py` | 8 GiB compact：ESP 256M×2 + ROOT 3G×2 + SWAP 256M + DATA 约 1.28G | 精简 NAS 基础系统，可写入 8GB 级系统盘 |
| `full` | `python3 image/build.py --profile full --layout factory --size-gib 32` | 32 GiB factory：ESP 1G×2 + ROOT 8G×2 + SWAP 2G + DATA 12G | 工厂整机测试/离线全功能镜像 |

- `minimal` 只注入 Debian 13 基础镜像缺少的 71 个核心 NAS 包（Nginx、Chrony、ZFS、Samba、NFS、SSH、Avahi、nftables、rsync、iSCSI 等），根文件系统实际占用约 **890 MiB**。
- Docker、libvirt/QEMU、k3s、tesseract/vision、ffmpeg、ClamAV、aria2、minidlna、certbot、restic/rclone 等重组件仅保留在 `full`；后续应改为按需安装到数据池。
- 现已提供 UEFI ISO 安装器（GitHub Actions 自动构建发布）并支持首启剩余空间自动建池；设计调研参考 [doc/NAS主流设计调研与整改方案-2026-12-23.md](../doc/NAS主流设计调研与整改方案-2026-12-23.md)。

### 精简 8 GiB 镜像示例校验值（历史构建记录，最新值以 Release 页 `.sha256` 为准）

- `out/linas-0.1.0-amd64-minimal-8g.img.gz`：`683,593,591` 字节，
  SHA-256 `92af9800ab33efaa1d07d7a886b131188a1f1dc24744ff7b835fa01d2a1d0d79`
- 解压后 raw：`8,589,934,592` 字节（8 GiB），
  SHA-256 `80bb0e29af1c20e4a71190abe598bf8100c555f219f0298d703d3025e90a95ac`

写入目标盘只需不小于 **8 GiB**（会清空目标盘）；压缩包 652 MiB，不必先解压，建议 Etcher 直接写 `.img.gz`。

## 交付物

| 文件 | 说明 |
| --- | --- |
| `out/linas-0.1.0-amd64-32g.img.gz` | 压缩刷机镜像，解压后为 32 GiB 原始磁盘镜像（34,359,738,368 字节） |
| `out/linas-0.1.0-amd64-32g.img.gz.sha256` | 压缩文件 SHA-256 |
| `out/linas-0.1.0-amd64-32g.img.sha256` | 解压后 raw 镜像 SHA-256 |
| `out/linas-0.1.0-amd64-32g.manifest.txt` | 分区表、PARTUUID、文件系统 UUID 清单 |

早期 32 GiB factory 产物校验值（历史记录，非 CI 当前输出）：

- `linas-0.1.0-amd64-32g.img.gz`：`2,001,478,032` 字节，
  SHA-256 `00227570d16919e85e53d2c1730fd50df12e8032785914dede48b03c9fb62602`
- 解压后的 raw：`34,359,738,368` 字节，
  SHA-256 `a25c5ac85e5b61eac53c3c6431dd336ea3a50ee8e7db943a933fbcb570b9ef7b`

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
- 启动路径：OVMF/UEFI 回退加载 ESP 上的 `\EFI\BOOT\BOOTX64.EFI`（与 `\EFI\LINUX\linas-a.efi` 相同），UKI 内嵌 Linux 6.12.123 内核、initramfs 与 `root=PARTUUID=<LINAS_ROOT_A>` 命令行。
- 串口控制台：`ttyS0`，`115200n8`；本地控制台 `tty0`。
- 网络：`systemd-networkd` 默认 DHCP 获取地址；主机名 `linas`，`/etc/hosts` 含 `linas.local`。
- 默认没有可用密码：`root` 无密码登录，`linas` 为 `nologin` 系统账户（UID/GID 985）。管理入口只有 HTTPS API。
- 首次启动由 `linas-tls-init.service` 生成自签 EC P-256 证书（CN `linas.local`，SAN：`linas.local`、`linas`、`127.0.0.1`、`::1`），之后 `nginx` 才启动并反向代理到 `http://127.0.0.1:8443`。
- 80 端口返回 308 跳转到 HTTPS；443 端口由 nginx 终止 TLS 并转发给 `linasd`。

### 访问 API

在客户端 hosts 中加入 `<NAS-IP> linas.local`（或直接用 IP 访问并忽略自签证书告警）：

```bash
# 健康检查
curl -k https://linas.local/api/v1/health
# 初始化状态（首次启动 owner_exists=false）
curl -k https://linas.local/api/v1/setup/status
# 创建首个 Owner（密码需满足后端密码策略；请自行替换）
curl -k -X POST https://linas.local/api/v1/setup/owner \
  -H 'Content-Type: application/json' \
  -d '{"username":"owner","display_name":"LINAS Owner","password":"<强密码>"}'
# 登录（返回会话 Cookie；双因素认证默认关闭，首次登录无需绑定 MFA）
curl -k -i -c cookies.txt -X POST https://linas.local/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"owner","password":"<强密码>","client_type":"web","device_name":"laptop"}'
```

镜像已打包浏览器管理台与桌面前端（`/usr/share/linas/web`），由 Nginx 提供静态页面并反向代理 `/api/v1`。
直接访问 `https://linas.local/` 可打开管理台/桌面入口；SSE 事件流 `/api/v1/events` 已关闭 Nginx 代理缓冲。
双因素认证（TOTP / 通行密钥）默认为可选项：首启创建 Owner 后不弹出绑定页；用户可在“账户 → 通行密钥与 MFA”自行开启，或由具备 `system.manage` 权限的管理员在“系统设置 → 设备、时间与认证策略”中按角色开启强制开关（保存需携带 `If-Match`，已绑定 MFA 的账户需近 15 分钟内完成密码或动态码二次验证）。

## 安装 ISO 构建（GitHub Actions 自动构建并发布）

GitHub Actions workflow `.github/workflows/image.yml` 在每次推送 `main`、`v*` 标签或手动触发时同时构建：

1. `linas-0.1.0-amd64-minimal-8g.img.gz`：8 GiB 压缩磁盘镜像（可直接 DD / Etcher 写入 ≥8 GiB 目标盘）。
2. `linas-0.1.0-amd64-installer.iso`：UEFI 安装 ISO（El Torito 启动 UKI + 1.5 GiB 只读 Live 根文件系统 + GPT `LAYOUT.DAT` + 已签名的 Docker/K3s 离线运行时组件仓库）。

构建前需要仓库 Actions Secret `LINAS_UPDATE_SIGNING_KEY`（与 `image/keys/update.pub` 匹配的 Ed25519 私钥，用于签名离线运行时包，公钥内嵌到目标系统 `/etc/linas/update.pub` 验签）。

本地构建 ISO（在 full 或 minimal profile 均可指定 `--iso`，full 必须配 factory）：

```bash
python3 image/prepare-ci-cache.sh
python3 image/build_runtime_packages.py   # 需要 image/keys/update.key 与 K3s/docker 缓存
python3 image/build.py --profile minimal --layout compact --size-gib 8 --iso
```

产物位于 `image/out/linas-0.1.0-amd64-installer.iso` 与 `.iso.sha256`。GitHub Actions 除上传 ZIP 形式的 Actions artifact 外，还会把 `.iso`、`.iso.sha256`、`.img.gz` 直接发布到 GitHub Releases（`main` 分支自动更新 `latest` 预发布版本，推送 `v*` 标签则创建对应正式版本），可在 Releases 页面直接下载 `.iso` 文件。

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

## 已验证项（2026-12-23 新构建）

本次在开发环境完成了构建与静态校验，**尚未在 QEMU/真机上做新镜像的冷启动验收**：

- `image/build.py --size-gib 32 --skip-build` 全流程成功：release 二进制注入、Debian 13 rootfs 8 GiB、UKI、ESP_A/ESP_B、ROOT_B、SWAP、DATA 12 GiB、GPT 六分区写盘与验证；
- `verify_disk` 校验 GPT 主/备头、分区边界、六个文件系统类型/标签/PARTUUID、以及关键路径（`linasd`、Nginx、ZFS/SPL 模块、Samba/AFP/FTP/NFS/iSCSI、Docker、libvirt/QEMU、k3s、tesseract、前端文件、桌面壁纸等）；
- 独立 `sha256sum -c` 与 `gzip -t` 通过；
- 从 `rootfs.ext4` 抽取的 `web/app.js`、`desktop.js`、`style.css`、`desktop.css`、`index.html` 及 `/usr/lib/linas/linasd` 与工作区产物逐字节一致；
- 本轮新增的个人账户中心（F-80..F-83）、备份与恢复中心（F-90..F-93）、SSE 实时事件及备份取消/恢复/校验报告，已在前一阶段通过临时实例 API 与桌面/移动端浏览器验收。

2027-01-02 CI 已自动执行 QEMU/OVMF UEFI 冷启动冒烟验收（`image/boot_smoke.py`，`.github/workflows/image.yml` 步骤「UEFI cold boot smoke test」）：OVMF 4M 固件 + q35 + virtio 磁盘 headless 启动 `/tmp/linas-image-build/linas.img`，串口日志确认自研内核 `Linux version 6.12.123-linas1` 加载并进入 systemd 用户态（`Reached target paths.target - Path Units.` 等），无 panic/根挂载失败；串口日志作为 `linas-<version>-uefi-boot-log` artifact 保留。运行器无 KVM 时自动退回多线程 TCG（本次实测 TCG 下 6.3s 进入 systemd）。Secure Boot 签名 UKI、安装 ISO 冷启动与整机硬件驱动兼容性仍未在此冒烟范围内。

历史 2026-12-21 的最小镜像曾在 QEMU 5.2 + OVMF 2020.11 中验证 UEFI UKI 引导、systemd 服务、TLS/Nginx 和 D-Bus 提权链路。

## 当前镜像范围与已知限制

镜像已包含 Web 管理台前端、桌面壳资源、OpenZFS 2.4 内核模块、Samba/NFS/WebDAV/FTP/AFP/rsync/iSCSI、Docker、libvirt/QEMU、k3s、tesseract、备份（restic/rclone）及 LINAS 后端服务。**仍未完成逐条 PRD 41F/61A 签收**，且以下依赖真机/特权环境的行为尚未在本次开发环境实测：

- 真实 ZFS 池/Dataset、快照、共享、iSCSI target 与容器/虚拟机运行；
- restic/rclone 的真实远端备份、恢复演练与校验；
- k3s、tesseract OCR、Samba/AFP/FTP/NFS 的真实服务联通；
- A-34/A-35 完整网络配置（VLAN/Bond/Bridge/静态 IP/防火墙/DDNS）；
- A/B 更新与健康回滚（RAUC）、ESP 切换、内核/UKI 签名与 Secure Boot；
- 创建/删除本地用户及其 home Dataset、A-92 告警规则与通知渠道、调度任务时区重算；
- `linasd-priv.service` 当前 `ReadWritePaths=/etc` 仍宽于最终目标。

## 重新构建

项目默认在 **GitHub Actions** 构建镜像（`.github/workflows/image.yml`）：每次推送到 `main` 自动构建精简 8 GiB 镜像，
产物上传到对应 Actions 运行的 Artifacts；也可在 Actions 页面手动触发 `Build LINAS Image`。
CI 通过 `image/prepare-ci-cache.sh` 准备 Debian 13 包缓存，并在 `debian:trixie` 容器内编译自研内核
`6.12.123-linas1`（`kernel/build.py`）、生成版本匹配的 `initramfs` 以及针对自研内核源码编译的 OpenZFS
`zfs.ko`/`spl.ko`。`image/build.py` 默认 `--kernel linas` 使用自研内核打包 rootfs 模块、UKI 与安装器；
需要临时回退 Debian 原厂内核时显式传入 `--kernel debian`（并保留原厂内核的构建缓存）。

本地调试时再执行（默认使用自研内核；首次需要先运行 `image/prepare-ci-cache.sh` 生成内核/initrd/ZFS 模块）：

```bash
# 默认自研内核 + 精简 8 GiB 精简布局（回退原厂内核追加 --kernel debian）
python3 image/build.py --kernel linas --layout compact --size-gib 16

# 完整工厂测试 32 GiB
python3 image/build.py --profile full --layout factory --size-gib 32
```

- 默认构建目录为 `/tmp/linas-image-build`（可用环境变量 `LINAS_BUILD_DIR` 覆盖），因为工作区文件系统可能不支持稀疏文件，32 GiB raw 放在 `/tmp` 稀疏文件上实际只占约 3 GiB。
- 脚本会：编译 `linasd`/`linasd-priv` release 二进制 → 生成 Debian 13 rootfs 并注入服务/账户/配置 → 构建 UKI → 生成 ESP_A/ESP_B、root-B、swap、data → 写 GPT 六分区 → 校验 GPT/文件系统/PARTUUID/关键路径 → 生成 `image/out/*.img.gz`、`.sha256`、manifest。
- 构建脚本会清除基础 rootfs 的 ext4 `orphan_file` 特性并清零超级块 `s_orphan_file_inum`（Ubuntu 22.04 的 e2fsprogs 1.46.5 不支持该特性；清零后 Linux 6.12 不会因 inode 12 复用报 `iget: illegal inode #` 并只读重挂根分区）。