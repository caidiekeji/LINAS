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

## 镜像集成与后续阶段

当前镜像构建 `image/build.py` 默认仍使用 Debian 原厂 `6.12.123+deb13-amd64` 内核（稳定路径）。
自研内核接入整机镜像需要完成两件事（下一阶段）：
1. 用自研内核产物替换 rootfs 中的 `vmlinuz` 与 `/lib/modules/<release>`，重编或注入针对
   `6.12.123-linas1` 编译的 `zfs.ko`/`spl.ko`；
2. 在 UKI 打包前执行 `depmod`，并用 ukify 生成 `uname`/`osrel` 匹配的 UKI（支持 A/B 双槽回滚到原厂内核）。
