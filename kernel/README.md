# LINAS 自研内核工程（`kernel/`）

本目录是 LINAS fork 自研 Linux 内核的单一入口。当前基线为 **上游 Linux 6.12.123 LTS**
（与 LINAS 当前使用的 Debian 13 内核 6.12 系列同源，便于平滑替换与 ZFS 2.3.9 兼容）。

## 目录结构

```
kernel/
├── version.env              # 基线版本、官方 tarball URL 与 kernel.org SHA256
├── series                   # 补丁应用顺序清单（quilt 风格）
├── patches/                 # 自研内核源码补丁
│   ├── 0001-linas-release-and-banner.patch  # release 后缀 -linas1 与 /proc/version 品牌
│   └── 0002-linas-proc-info.patch           # 新增 /proc/linas 只读身份节点
├── config/
│   └── linas-nas.config     # NAS 内核配置 fragment（merge_config.sh 合并）
├── build.py                 # 下载校验源码 → 打补丁 → 合并配置 → 编译与打包产物
└── tests/                   # 不依赖 gcc 的内核工程测试（patch 流程/配置/符号校验）
```

## 自研内核相对原厂内核的改动

1. **版本标识**：`uname -r` 变为 `6.12.123-linas1`，`/lib/modules/6.12.123-linas1` 与 Debian 原厂
   `6.12.123+deb13-amd64` 模块目录隔离，回滚原厂内核不冲突；`/proc/version` 带 `LINAS-NAS` 标识。
2. **故障自愈（NAS 7×24 无头）**：`CONFIG_PANIC_TIMEOUT=5`、`CONFIG_PANIC_ON_OOPS=y`，内核致命异常
   5 秒自动重启恢复，而非挂死等待人工现场断电。
3. **身份节点**：`/proc/linas` 输出 `product/release/arch`，供监控、安装器、支持诊断读取。
4. **NAS 配置调优**（`config/linas-nas.config`）：启用 EXT4/BTRFS/XFS/F2FS、MD 阵列与 LVM 设备映射、
   加密栈（AES-NI、DM-Crypt）、Docker/K3s 完整 cgroup/namespace/nftables 配置、主流 1G/2.5G/10G 网卡
   （Intel IGB/IGC/IXGBE/I40E、Realtek R8169/R8125、Mellanox MLX4/MLX5）以及 BBR 拥塞控制可选模块。

## 本地命令

只运行工程测试（任何平台，无需 gcc）：

```bash
python3 -m unittest discover -s kernel/tests -v
```

准备源码、应用补丁并生成 `.config`（不编译，Linux 环境）：

```bash
python3 kernel/build.py --prepare-only --out /tmp/linas-kernel-prepare
```

完整编译 `bzImage` + `modules` 并生成可分发产物（Linux amd64，需安装内核编译依赖）：

```bash
sudo apt-get install -y build-essential bc bison flex libssl-dev libelf-dev dwarves \
  zlib1g-dev zstd xz-utils curl patch kmod
python3 kernel/build.py --out kernel/out --jobs "$(nproc)"
```

产物位于 `kernel/out/`：
- `vmlinuz-<release>`：内核镜像
- `modules-<release>.tar.gz`：模块树（`lib/modules/<release>`，含 depmod 索引）
- `Module.symvers`：out-of-tree 模块（如 OpenZFS）联编所需符号表
- `config`：最终 `.config`
- `build-info.json`：版本、补丁哈希、配置哈希与产物 SHA256

## 新增补丁规范

1. 在 `kernel/` 外准备干净内核源码树，`git init && git add . && git commit` 后用 `git format-patch`
   或基于修改前后的 `diff -u` 生成标准 unified diff（`patch -p1` 可用）。
2. 文件名以四位序号开头（如 `0003-...patch`），加入 `kernel/series`，按顺序应用。
3. 补丁必须基于 `version.env` 的基线版本通过 `patch -p1 --fuzz=0` 零模糊匹配（本仓库构建脚本强制此约束，
   避免上下文漂移后悄悄打错位置）。
4. 运行 `python3 -m unittest discover -s kernel/tests` 确认测试通过，并补充补丁测试样本。

## CI

`.github/workflows/kernel.yml` 在 `kernel/**` 变更或手动触发时：
1. 运行 `kernel/tests` 单元测试；
2. 下载官方内核源码 tarball（按 `version.env` SHA256 校验）并编译 `bzImage` + `modules`；
3. 上传内核产物 artifact（保留 14 天）；
4. 在 `debian:trixie` 容器内针对自研内核源码编译 `zfs-dkms`（OpenZFS 2.3.9），验证 ZFS 模块兼容。

## 镜像集成（Phase 2，已接入）

整机镜像默认使用自研内核：`image/build.py --kernel linas`（默认值），`--kernel debian` 仅作原厂内核回退：

1. `image/prepare-ci-cache.sh` 在 `debian:trixie` 容器内执行 `python3 kernel/build.py` 编译自研内核，
   将 `vmlinuz`、`modules-<release>.tar.gz`、`config` 与 `build-info.json` 输出到 `image/.cache/linas-kernel/`；
   随后安装模块树、用 `update-initramfs` 生成与自研内核匹配的 `initrd.img-<release>`，并用 DKMS 针对
   自研内核源码编译 OpenZFS 得到 `zfs.ko`/`spl.ko`（缓存到 `image/.cache/zfs-modules/<release>/`）。
2. `image/build.py` 校验缓存并完成：自研内核 vmlinuz/initrd 打成 A/B 双槽 UKI（`verify_uki` 断言
   `.uname` 等于自研 release）、完整模块树与 ZFS 模块注入 rootfs `/usr/lib/modules/<release>/`、
   安装器 busybox initrd 从自研模块树提取 `ext4/overlay/loop/ahci/virtio/nvme` 等模块、
   磁盘 manifest 写入 `kernel_mode=linas` 与 `kernel_release=<release>`。
   缓存中的 `.config` 会按 `INSTALLER_BOOT_SYMBOLS`（iso9660/vfat/cdrom/sr_mod/loop/ext4/overlay 等
   安装器启动必需能力）复核，`kernel/build.py` 构建期与 `image/build.py` 选核期各校验一次，缺失直接失败。
3. `.github/workflows/image.yml` 缓存键纳入 `kernel/**` 指纹，并在构建后断言镜像 manifest 记录的
   `kernel_release` 与 `build-info.json` 一致。

4. `.github/workflows/image.yml` 在镜像构建后执行 `image/boot_smoke.py`：QEMU（q35）+ OVMF 4M 固件
   headless 冷启动 `/tmp/linas-image-build/linas.img`（virtio 磁盘），从串口日志断言
   `Linux version 6.12.123-linas1` 与 systemd 用户态（`Reached target` / `Startup finished in`），
   并识别 kernel panic / 根挂载失败 / UEFI 引导失败等致命错误；串口日志作为 artifact 上传。

尚未覆盖的后续项：
- 在线更新从自研内核槽回滚到原厂内核槽的跨版本场景演练（两者 `/lib/modules` 目录已隔离）；
- 安装 ISO（`--iso` 参数已支持）与 Secure Boot 签名 UKI 的 QEMU 启动回归（当前冒烟覆盖未签名 A 槽磁盘镜像）。
