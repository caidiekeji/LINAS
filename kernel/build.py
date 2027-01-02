#!/usr/bin/env python3
"""LINAS 自研内核构建器。

流程：
  1. 读取 kernel/version.env（上游 LTS 基线 + 官方 SHA256）
  2. 下载/复用内核源码 tarball，或直接使用 --source-dir 指定的源码目录
  3. 按 kernel/series 顺序以 `patch -p1 --fuzz=0` 应用补丁（已应用则幂等跳过）
  4. `make defconfig` + merge_config.sh 合并 config/linas-nas.config + `make olddefconfig`
  5. （非 --prepare-only）编译 bzImage 与 modules，安装模块并打包产物与 build-info.json

产物目录结构（--out 指定）：
  <out>/vmlinuz-<release>      内核 bzImage
  <out>/modules-<release>.tar.gz  内核模块树（含 modules.dep 等 depmod 索引）
  <out>/config                 最终内核 .config
  <out>/Module.symvers         供 ZFS 等 out-of-tree 模块联编的符号表
  <out>/build-info.json        可审计的构建元数据（基线、release、补丁哈希、配置哈希）
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KERNEL_DIR = ROOT
SERIES_FILE = KERNEL_DIR / "series"
CONFIG_FRAGMENT = KERNEL_DIR / "config" / "linas-nas.config"
VERSION_ENV = KERNEL_DIR / "version.env"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_version_env(path: Path = VERSION_ENV) -> dict[str, str]:
    cfg: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip().strip('"').strip("'")
    for required in ("KERNEL_BASE_VERSION", "KERNEL_TARBALL_URL", "KERNEL_TARBALL_SHA256"):
        if not cfg.get(required):
            raise RuntimeError(f"version.env 缺少必填项 {required}")
    if len(cfg["KERNEL_TARBALL_SHA256"]) != 64:
        raise RuntimeError("KERNEL_TARBALL_SHA256 不是合法的 SHA256")
    return cfg


def read_series(series_file: Path = SERIES_FILE) -> list[str]:
    names: list[str] = []
    for raw in series_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "/" in line or "\\" in line or line.startswith(".."):
            raise RuntimeError(f"补丁条目不允许包含路径：{line}")
        if not line.endswith(".patch"):
            raise RuntimeError(f"补丁条目必须以 .patch 结尾：{line}")
        names.append(line)
    if not names:
        raise RuntimeError("kernel/series 为空，自研内核至少包含一个补丁")
    for n in names:
        if not (KERNEL_DIR / "patches" / n).is_file():
            raise RuntimeError(f"series 中的补丁不存在：kernel/patches/{n}")
    return names


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        tail = "\n".join(proc.stdout.splitlines()[-40:])
        raise RuntimeError(f"命令失败（exit={proc.returncode}）：{' '.join(cmd)}\n{tail}")
    return proc


def apply_patches(source_dir: Path, patch_names: list[str], patch_bin: str = "patch") -> list[str]:
    """按 series 应用补丁；已应用的补丁幂等跳过；上下文不匹配立即失败。"""
    applied: list[str] = []
    for name in patch_names:
        pfile = KERNEL_DIR / "patches" / name
        fwd = run_cmd([patch_bin, "-p1", "--dry-run", "--forward", "--batch", "--fuzz=0", "-i", str(pfile)], cwd=source_dir, check=False)
        if fwd.returncode == 0:
            run_cmd([patch_bin, "-p1", "--forward", "--batch", "--fuzz=0", "-i", str(pfile)], cwd=source_dir)
            applied.append(name)
            print(f"[patch] applied {name}", flush=True)
            continue
        rev = run_cmd([patch_bin, "-R", "-p1", "--dry-run", "--batch", "--fuzz=0", "-i", str(pfile)], cwd=source_dir, check=False)
        if rev.returncode == 0:
            applied.append(name)
            print(f"[patch] already applied, skip {name}", flush=True)
            continue
        raise RuntimeError(f"补丁 {name} 无法干净应用到源码树（非全新且非已应用状态）：\n{fwd.stdout}")
    return applied


def prepare_source(cfg: dict[str, str], work_dir: Path) -> Path:
    """下载（带 sha256 校验）并解压官方内核源码，返回源码目录。"""
    work_dir.mkdir(parents=True, exist_ok=True)
    tarball = work_dir / f"linux-{cfg['KERNEL_BASE_VERSION']}.tar.xz"
    expected = cfg["KERNEL_TARBALL_SHA256"].lower()
    if tarball.exists() and sha256_file(tarball).lower() == expected:
        print(f"[source] 复用已校验 tarball: {tarball}", flush=True)
    else:
        if tarball.exists():
            tarball.unlink()
        print(f"[source] 下载 {cfg['KERNEL_TARBALL_URL']}", flush=True)
        run_cmd(["curl", "-fsSL", "--retry", "5", "--retry-all-errors", "--connect-timeout", "20", "-o", str(tarball), cfg["KERNEL_TARBALL_URL"]])
        actual = sha256_file(tarball).lower()
        if actual != expected:
            tarball.unlink()
            raise RuntimeError(f"内核源码 sha256 不匹配：expected {expected}, actual {actual}")
        print(f"[source] sha256 校验通过: {actual}", flush=True)
    src = work_dir / f"linux-{cfg['KERNEL_BASE_VERSION']}"
    if src.exists():
        shutil.rmtree(src)
    run_cmd(["tar", "-xJf", str(tarball), "-C", str(work_dir)])
    if not (src / "Makefile").is_file():
        raise RuntimeError(f"解压后未找到内核源码目录：{src}")
    return src


def parse_config_values(config_path: Path) -> dict[str, str]:
    """把 .config 解析为 {CONFIG_X: value}，未启用符号统一记为 n。"""
    values: dict[str, str] = {}
    for raw in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.startswith("# CONFIG_") and line.endswith(" is not set"):
            values[line.split()[1].rstrip()] = "n"
        elif line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


# 安装器（busybox initrd）启动链必需的内核能力。这些符号不写在 fragment 里、继承自
# x86_64 defconfig，一旦上游 defconfig 或 fragment 改动把它们关掉，安装介质将无法挂载
# 且 CI 的静态校验发现不了（只能等真机/虚拟机安装时黑屏）。因此构建期强制校验。
INSTALLER_BOOT_SYMBOLS = {
    "CONFIG_ISO9660_FS": "挂载安装 ISO（iso9660）",
    "CONFIG_BLK_DEV_SR": "识别光驱 /dev/sr*",
    "CONFIG_CDROM": "光驱通用层",
    "CONFIG_VFAT_FS": "挂载 FAT 安装 U 盘",
    "CONFIG_MSDOS_FS": "FAT 基础支持",
    "CONFIG_NLS_CODEPAGE_437": "FAT 短文件名代码页",
    "CONFIG_NLS_UTF8": "FAT/ISO 长文件名",
    "CONFIG_BLK_DEV_LOOP": "losetup 挂载 LIVE.IMG",
    "CONFIG_EXT4_FS": "挂载 LIVE.IMG（ext4）",
    "CONFIG_OVERLAY_FS": "overlay 合并根文件系统",
    "CONFIG_BLK_DEV_SD": "SATA/USB 磁盘设备",
    "CONFIG_SCSI": "SCSI 子系统",
}


def verify_installer_boot_symbols(config_path: Path) -> list[str]:
    """返回最终 .config 中缺失/未启用的安装器启动必需符号（y 或 m 均可）。"""
    values = parse_config_values(config_path)
    missing: list[str] = []
    for sym, why in INSTALLER_BOOT_SYMBOLS.items():
        if values.get(sym) not in ("y", "m"):
            missing.append(f"{sym}={values.get(sym, 'n')}（{why}）")
    return missing


def verify_fragment_symbols(config_path: Path, fragment: Path) -> list[str]:
    """校验 fragment 中每个 CONFIG_ 符号都进入最终 .config 且确实生效。

    - 符号未出现在 .config（拼错或当前内核不存在）→ 报错。
    - 请求 =y 但最终不是 y，或请求 =m 但最终是 n（依赖不满足或被覆盖）→ 报错；
      请求 =m 最终为 y 视为满足（更强）。
    - 其他值（整数/字符串）必须与 .config 完全一致。

    返回最终 .config 中存在的全部符号（供审计）。
    """
    values = parse_config_values(config_path)
    missing: list[str] = []
    unsatisfied: list[str] = []
    for raw in fragment.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, want = (part.strip() for part in line.split("=", 1))
        if key not in values:
            missing.append(key)
            continue
        got = values[key]
        if want == "m":
            if got not in ("y", "m"):
                unsatisfied.append(f"{key}: 请求 =m，最终 ={got}")
        elif got != want:
            unsatisfied.append(f"{key}: 请求 ={want}，最终 ={got}")
    if missing:
        raise RuntimeError("内核 fragment 中存在不被当前内核版本识别的配置符号：" + ", ".join(missing))
    if unsatisfied:
        raise RuntimeError("内核 fragment 配置项未生效（依赖不满足或被 Kconfig 覆盖）：" + "; ".join(unsatisfied))
    return sorted(values)


def strip_dev_symlinks(module_root: Path) -> None:
    """删除 modules_install 生成的 build/source 绝对路径符号链接。

    它们指向构建机上的临时内核源码目录，不能进入可分发模块包，否则安装到
    目标 rootfs 后会留下悬空链接（或覆盖目标主机的 /lib/modules/<rel>/build）。
    """
    for name in ("build", "source"):
        link = module_root / name
        if link.is_symlink():
            link.unlink()


def build_config(source_dir: Path, fragment: Path = CONFIG_FRAGMENT) -> None:
    merge = source_dir / "scripts" / "kconfig" / "merge_config.sh"
    if not merge.is_file():
        raise RuntimeError(f"内核源码缺少 merge_config.sh：{merge}")
    run_cmd(["make", "defconfig"], cwd=source_dir)
    run_cmd(["bash", str(merge), "-m", str(source_dir / ".config"), str(fragment)], cwd=source_dir)
    run_cmd(["make", "olddefconfig"], cwd=source_dir)
    verify_fragment_symbols(source_dir / ".config", fragment)
    missing_boot = verify_installer_boot_symbols(source_dir / ".config")
    if missing_boot:
        raise RuntimeError("内核缺少安装器启动必需能力（会被编成 n/不存在）：" + "; ".join(missing_boot))


def kernel_release(source_dir: Path) -> str:
    out = run_cmd(["make", "-s", "kernelrelease"], cwd=source_dir).stdout.strip().splitlines()
    rel = out[-1].strip() if out else ""
    if not rel:
        raise RuntimeError("make kernelrelease 未输出有效版本号")
    return rel


def package_modules(source_dir: Path, out_dir: Path, release: str, jobs: int) -> Path:
    # make 在源码树目录作为 cwd 执行，INSTALL_MOD_PATH 必须是绝对路径，
    # 否则相对 --out 会把模块装进源码树里的同名目录并导致打包找不到文件。
    out_dir = Path(out_dir).resolve()
    staging = out_dir / "modules-staging"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    env = dict(os.environ, INSTALL_MOD_STRIP="1")
    run_cmd(["make", f"-j{jobs}", f"INSTALL_MOD_PATH={staging}", "modules_install"], cwd=source_dir, env=env)
    # 生成 modules.dep / modules.alias，安装器与 initramfs 依赖它定位模块
    if shutil.which("depmod"):
        run_cmd(["depmod", "-b", str(staging), "-a", release], check=False)
    else:
        print("[warn] 未找到 depmod，跳过模块依赖索引生成（需 kmod 包）", flush=True)
    mod_root = staging / "lib" / "modules" / release
    strip_dev_symlinks(mod_root)
    archive = out_dir / f"modules-{release}.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(mod_root, arcname=f"lib/modules/{release}")
    shutil.rmtree(staging)
    return archive


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="构建 LINAS 自研 Linux 内核")
    ap.add_argument("--work-dir", type=Path, default=Path("/tmp/linas-kernel-build"), help="源码下载与解压目录")
    ap.add_argument("--out", type=Path, default=KERNEL_DIR / "out", help="产物输出目录")
    ap.add_argument("--source-dir", type=Path, default=None, help="直接使用指定内核源码目录（跳过下载解压）")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4, help="并行编译线程数")
    ap.add_argument("--prepare-only", action="store_true", help="仅准备源码、应用补丁并生成 .config，不编译")
    args = ap.parse_args(argv)
    args.out = args.out.resolve()
    args.work_dir = args.work_dir.resolve()

    cfg = load_version_env()
    names = read_series()
    if args.source_dir:
        source = args.source_dir.resolve()
        if not (source / "Makefile").is_file():
            raise SystemExit(f"--source-dir 不是有效内核源码目录：{source}")
    else:
        source = prepare_source(cfg, args.work_dir)

    applied = apply_patches(source, names)
    build_config(source, CONFIG_FRAGMENT)
    release = kernel_release(source)
    print(f"[kernel] release = {release}", flush=True)

    args.out.mkdir(parents=True, exist_ok=True)
    info = {
        "base_version": cfg["KERNEL_BASE_VERSION"],
        "release": release,
        "extraversion_suffix": cfg.get("KERNEL_LINAS_SUFFIX", ""),
        "patches": applied,
        "patch_sha256": {n: sha256_file(KERNEL_DIR / "patches" / n) for n in names},
        "config_sha256": sha256_file(CONFIG_FRAGMENT),
        "prepare_only": bool(args.prepare_only),
        "built_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }

    if not args.prepare_only:
        run_cmd(["make", f"-j{args.jobs}", "bzImage", "modules"], cwd=source)
        vmlinuz_src = source / "arch" / "x86" / "boot" / "bzImage"
        if not vmlinuz_src.is_file():
            raise SystemExit(f"编译完成但未找到 bzImage：{vmlinuz_src}")
        vmlinuz_dst = args.out / f"vmlinuz-{release}"
        shutil.copy2(vmlinuz_src, vmlinuz_dst)
        info["vmlinuz"] = vmlinuz_dst.name
        info["vmlinuz_sha256"] = sha256_file(vmlinuz_dst)
        archive = package_modules(source, args.out, release, args.jobs)
        info["modules_tarball"] = archive.name
        info["modules_sha256"] = sha256_file(archive)
        # 供 out-of-tree 模块（ZFS 2.3.9）联编
        if (source / "Module.symvers").is_file():
            shutil.copy2(source / "Module.symvers", args.out / "Module.symvers")
        # 内核头文件 prepare 供 DKMS 使用
        run_cmd(["make", "modules_prepare"], cwd=source, check=False)
    else:
        shutil.copy2(source / ".config", args.out / "config")
        info["config"] = "config"

    if (source / ".config").is_file():
        shutil.copy2(source / ".config", args.out / "config")
    (args.out / "build-info.json").write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[done] 产物已写入 {args.out} (release={release}, prepare_only={args.prepare_only})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
