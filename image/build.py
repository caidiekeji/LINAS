#!/usr/bin/env python3
"""Build a flashable LINAS x86_64 disk image (GPT + ESP + A/B ext4 + data + swap).

The build runs unprivileged: filesystems are populated with debugfs/mke2fs and
FAT images with mtools, then written into a sparse raw disk with a GPT written
in pure Python. Output: image/out/linas-<version>-amd64-<size>g.img.gz
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE_DIR = ROOT / "image"
CACHE = IMAGE_DIR / ".cache"
BUILD = Path(os.environ.get("LINAS_BUILD_DIR", "/tmp/linas-image-build"))
OUT = IMAGE_DIR / "out"
PROFILES_FILE = IMAGE_DIR / "profiles.json"
TOOLS = CACHE / "tools"
PKG = TOOLS / "pkgroot"
EXTRACT = CACHE / "extract"
TRIXIE_DEBS = CACHE / "trixie-debs"
# 原厂 Debian 内核（--kernel debian 回退路径）与自研内核（默认路径，由 kernel/build.py 产出）
STOCK_KERNEL_VERSION = "6.12.123+deb13-amd64"
LINAS_KERNEL_CACHE = CACHE / "linas-kernel"
KERNEL_MODE = "debian"
KERNEL_VERSION = STOCK_KERNEL_VERSION
ZFS_MODULES = CACHE / "zfs-modules" / STOCK_KERNEL_VERSION
LINAS_KERNEL_INFO: dict = {}
# 固定到带日期的不可变快照：Debian 的 `latest` 目录每次刷新内容都会变，写死的 sha256 会立刻失效
# 并中断镜像构建（2026-12-31 上游刷新即触发过一次）。升级基础镜像时同时改 URL 与 sha256。
DEBIAN_TAR_URL = "https://cloud.debian.org/images/cloud/trixie/20261231-2709/debian-13-nocloud-amd64-20261231-2709.tar.xz"
DEBIAN_TAR_SHA256 = "c1a6ea3270885a22fc3b3d10326fa073ea0a201ffee56a7759866adaeb55d6cc"
K3S_VERSION = "v1.37.4+k3s1"
K3S_URL = "https://github.com/k3s-io/k3s/releases/download/v1.37.4%2Bk3s1/k3s"
K3S_SHA256 = "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107"

LINAS_UID = 985
LINAS_GID = 985
CHRONY_UID = 984
CHRONY_GID = 984
AVAHI_UID = 983
AVAHI_GID = 983
STATD_UID = 982
STATD_GID = 982
RPC_UID = 981
RPC_GID = 981
CLAMAV_UID = 975
CLAMAV_GID = 975
MINIDLNA_UID = 974
MINIDLNA_GID = 974
NUT_UID = 973
NUT_GID = 973
LIBVIRT_QEMU_UID = 980
LIBVIRT_GID = 976
SSHD_UID = 979
DOCKER_GID = 978
SAMBASHARE_GID = 977
WWW_GID = 33
SHADOW_GID = 42

MIB = 1024 * 1024
GIB = 1024 * MIB

DEBS = [
    ("systemd-boot-efi_257.13-1~deb13u1_amd64.deb",
     "https://deb.debian.org/debian/pool/main/s/systemd/systemd-boot-efi_257.13-1~deb13u1_amd64.deb"),
    ("systemd-ukify_257.13-1~deb13u1_all.deb",
     "https://deb.debian.org/debian/pool/main/s/systemd/systemd-ukify_257.13-1~deb13u1_all.deb"),
    ("dosfstools_4.2-1build3_amd64.deb",
     "https://mirrors.aliyun.com/ubuntu/pool/main/d/dosfstools/dosfstools_4.2-1build3_amd64.deb"),
    ("mtools_4.0.33-1+really4.0.32-1build1_amd64.deb",
     "https://mirrors.aliyun.com/ubuntu/pool/main/m/mtools/mtools_4.0.33-1+really4.0.32-1build1_amd64.deb"),
    ("nginx_1.26.3-3+deb13u12_amd64.deb",
     "https://deb.debian.org/debian/pool/main/n/nginx/nginx_1.26.3-3+deb13u12_amd64.deb"),
    ("nginx-common_1.26.3-3+deb13u12_all.deb",
     "https://deb.debian.org/debian/pool/main/n/nginx/nginx-common_1.26.3-3+deb13u12_all.deb"),
    ("chrony_4.6.1-3+deb13u2_amd64.deb",
     "https://deb.debian.org/debian/pool/main/c/chrony/chrony_4.6.1-3+deb13u2_amd64.deb"),
    ("libedit2_3.1-20260512-1_amd64.deb",
     "https://deb.debian.org/debian/pool/main/libe/libedit/libedit2_3.1-20260512-1_amd64.deb"),
    ("busybox-static_1.37.0-6+b9_amd64.deb",
     "https://deb.debian.org/debian/pool/main/b/busybox/busybox-static_1.37.0-6+b9_amd64.deb"),
]

ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX_FS_TYPE = "0fc63daf-8483-4772-8e79-3d69d8477de4"
SWAP_TYPE = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"


def run(cmd: list[str], *, env: dict | None = None, capture: bool = False) -> str:
    shown = " ".join(str(c) for c in cmd)
    print(f"+ {shown}", flush=True)
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    result = subprocess.run([str(c) for c in cmd], env=full_env,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None,
                            text=True, check=True)
    return result.stdout or ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * MIB), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_download(url: str, dest: Path, expected_sha256: str | None = None) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        if expected_sha256 is None or sha256_file(dest) == expected_sha256:
            return
        dest.unlink()
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    run(["curl", "-fL", "--retry", "4", "--retry-delay", "2", "-C", "-", "--max-time", "900",
         "-o", part, url])
    if expected_sha256 and sha256_file(part) != expected_sha256:
        raise RuntimeError(f"sha256 mismatch for {url}")
    os.replace(part, dest)


# 安装器 busybox initrd 启动链必需的符号，必须与 kernel/build.py 的 INSTALLER_BOOT_SYMBOLS 一致
# （image/tests/test_kernel_selection.py 有同步契约测试）。y/m 均可。
INSTALLER_BOOT_SYMBOLS = (
    "CONFIG_ISO9660_FS",
    "CONFIG_BLK_DEV_SR",
    "CONFIG_CDROM",
    "CONFIG_VFAT_FS",
    "CONFIG_MSDOS_FS",
    "CONFIG_NLS_CODEPAGE_437",
    "CONFIG_NLS_UTF8",
    "CONFIG_BLK_DEV_LOOP",
    "CONFIG_EXT4_FS",
    "CONFIG_OVERLAY_FS",
    "CONFIG_BLK_DEV_SD",
    "CONFIG_SCSI",
)


def verify_linas_kernel_config(config_path: Path) -> None:
    """在镜像构建期复核自研内核 .config 具备安装器启动必需能力，避免缓存了残缺内核。"""
    values: dict[str, str] = {}
    for raw in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.startswith("# CONFIG_") and line.endswith(" is not set"):
            values[line.split()[1]] = "n"
        elif line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    missing = [f"{sym}={values.get(sym, 'n')}" for sym in INSTALLER_BOOT_SYMBOLS
               if values.get(sym) not in ("y", "m")]
    if missing:
        raise RuntimeError(
            "自研内核缺少安装器启动必需符号：" + ", ".join(missing)
            + "。请重新运行 image/prepare-ci-cache.sh 生成完整内核缓存，或临时使用 --kernel debian。")


def select_kernel(mode: str) -> None:
    """选择镜像使用的内核：linas（自研，默认）或 debian（原厂回退）。"""
    global KERNEL_MODE, KERNEL_VERSION, ZFS_MODULES, LINAS_KERNEL_INFO
    if mode == "debian":
        KERNEL_MODE = "debian"
        KERNEL_VERSION = STOCK_KERNEL_VERSION
        ZFS_MODULES = CACHE / "zfs-modules" / KERNEL_VERSION
        LINAS_KERNEL_INFO = {}
        return
    if mode != "linas":
        raise ValueError(f"unknown kernel mode: {mode}")
    info_path = LINAS_KERNEL_CACHE / "build-info.json"
    if not info_path.is_file():
        raise RuntimeError(
            f"自研内核缓存缺失：{info_path}。请先运行 image/prepare-ci-cache.sh 生成自研内核与 ZFS 模块，"
            "或临时使用 --kernel debian 回退到 Debian 原厂内核。")
    info = json.loads(info_path.read_text(encoding="utf-8"))
    release = str(info.get("release", "")).strip()
    if not release:
        raise RuntimeError(f"自研内核 build-info.json 缺少 release：{info_path}")
    required = [
        LINAS_KERNEL_CACHE / f"vmlinuz-{release}",
        LINAS_KERNEL_CACHE / f"modules-{release}.tar.gz",
        LINAS_KERNEL_CACHE / f"initrd.img-{release}",
        LINAS_KERNEL_CACHE / "config",
    ]
    missing = [str(p) for p in required if not p.is_file() or p.stat().st_size == 0]
    if missing:
        raise RuntimeError(
            "自研内核缓存不完整，缺少：" + ", ".join(missing)
            + "。请重新运行 image/prepare-ci-cache.sh，或临时使用 --kernel debian。")
    verify_linas_kernel_config(LINAS_KERNEL_CACHE / "config")
    KERNEL_MODE = "linas"
    KERNEL_VERSION = release
    LINAS_KERNEL_INFO = info
    ZFS_MODULES = CACHE / "zfs-modules" / release


def kernel_vmlinuz() -> Path:
    if KERNEL_MODE == "linas":
        return LINAS_KERNEL_CACHE / f"vmlinuz-{KERNEL_VERSION}"
    return EXTRACT / f"_boot_vmlinuz-{KERNEL_VERSION}"


def kernel_initrd() -> Path:
    if KERNEL_MODE == "linas":
        return LINAS_KERNEL_CACHE / f"initrd.img-{KERNEL_VERSION}"
    return EXTRACT / f"_boot_initrd.img-{KERNEL_VERSION}"


def linas_modules_root() -> Path:
    """解压自研内核模块包到构建目录，返回包含 lib/modules/<release> 的根目录。"""
    root = BUILD / "kernel-modules"
    rel = root / "lib" / "modules" / KERNEL_VERSION
    if not (rel / "modules.dep").is_file():
        if root.exists():
            shutil.rmtree(root)
        root.mkdir(parents=True)
        archive = LINAS_KERNEL_CACHE / f"modules-{KERNEL_VERSION}.tar.gz"
        if not archive.is_file():
            raise RuntimeError(f"自研内核模块包缺失：{archive}")
        run(["tar", "-xzf", str(archive), "-C", str(root)])
        if not (rel / "modules.dep").is_file():
            raise RuntimeError(f"自研内核模块包缺少 modules.dep：{archive}")
    return root


def ensure_base() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    tar = CACHE / "debian-13-nocloud-amd64.tar.xz"
    ensure_download(DEBIAN_TAR_URL, tar, DEBIAN_TAR_SHA256)
    disk_raw = CACHE / "disk.raw"
    if not disk_raw.exists():
        run(["tar", "-xJf", tar, "-C", CACHE])
    rootfs = CACHE / "debian-rootfs.ext4"
    if not rootfs.exists():
        with disk_raw.open("rb") as handle:
            handle.seek(512)
            header = handle.read(92)
            assert header[:8] == b"EFI PART", "disk.raw is not GPT"
            entry_lba, num_entries, entry_size = struct.unpack_from("<QII", header, 72)
            handle.seek(entry_lba * 512)
            entry = handle.read(entry_size)
            first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        skip_mib = first_lba * 512 // MIB
        count_mib = ((last_lba - first_lba + 1) * 512 + MIB - 1) // MIB
        run(["dd", f"if={disk_raw}", f"of={rootfs}", "bs=1M", f"skip={skip_mib}",
             f"count={count_mib}", "status=none"])
    EXTRACT.mkdir(parents=True, exist_ok=True)
    artifacts = {
        "os-release": "/usr/lib/os-release",
        "_etc_passwd": "/etc/passwd",
        "_etc_group": "/etc/group",
        "_etc_shadow": "/etc/shadow",
        "_etc_gshadow": "/etc/gshadow",
    }
    if KERNEL_MODE == "debian":
        # 自研内核的 vmlinuz/initrd 来自 image/.cache/linas-kernel，不需要从原厂 rootfs 抽取
        artifacts = {
            f"_boot_vmlinuz-{KERNEL_VERSION}": f"/boot/vmlinuz-{KERNEL_VERSION}",
            f"_boot_initrd.img-{KERNEL_VERSION}": f"/boot/initrd.img-{KERNEL_VERSION}",
            **artifacts,
        }
    for name, target in artifacts.items():
        dest = EXTRACT / name
        if not dest.exists() or dest.stat().st_size == 0:
            if dest.exists():
                dest.unlink()
            run(["debugfs", "-R", f"dump {target} {dest}", rootfs])


def ensure_tools() -> None:
    debs = CACHE / "debs"
    debs.mkdir(parents=True, exist_ok=True)
    for filename, url in DEBS:
        ensure_download(url, debs / filename)
    if (not (PKG / "usr/bin/ukify").exists() or not (PKG / "sbin/mkfs.vfat").exists()
            or not (PKG / "usr/bin/busybox").exists()):
        if PKG.exists():
            shutil.rmtree(PKG)
        PKG.mkdir(parents=True)
        for filename, _ in DEBS:
            run(["dpkg-deb", "-x", debs / filename, PKG])
    for required in ["usr/bin/ukify", "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
                     "sbin/mkfs.vfat", "usr/bin/mcopy", "usr/bin/mdir", "sbin/fsck.fat",
                     "usr/bin/busybox"]:
        if not (PKG / required).exists():
            raise RuntimeError(f"missing build tool after extraction: {required}")


def load_profile(name: str) -> dict:
    data = json.loads(PROFILES_FILE.read_text())
    if name not in data:
        raise RuntimeError(f"unknown image profile: {name}")
    return data[name]


def _deb_metadata(path: Path) -> dict:
    out = subprocess.check_output(
        ["dpkg-deb", "-f", str(path), "Package", "Depends", "Pre-Depends", "Provides"],
        text=True, errors="replace")
    fields: dict[str, str] = {}
    for line in out.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            fields[key.strip()] = value.strip()
    return fields


def minimal_package_files(profile: dict) -> list[Path]:
    """Resolve the minimal profile against both the Debian cloud base and cached debs.

    Debian's nocloud rootfs already contains the essential libc/systemd layer. Only
    packages that add NAS services (or are missing from the base) need to be injected,
    which keeps the appliance root small enough for an 8 GiB system disk.
    """
    base_status = EXTRACT / "base-package-status"
    if not base_status.exists() or base_status.stat().st_size == 0:
        base_status.parent.mkdir(parents=True, exist_ok=True)
        with base_status.open("w") as out:
            subprocess.run(["debugfs", "-R", "cat /var/lib/dpkg/status",
                            str(CACHE / "debian-rootfs.ext4")], stdout=out, check=True)
    base_pkgs: set[str] = set()
    provides: dict[str, list[str]] = {}
    for block in base_status.read_text().split("\n\n"):
        m = re.search(r"^Package: (.+)$", block, re.M)
        if not m:
            continue
        name = m.group(1).strip()
        base_pkgs.add(name)
        pm = re.search(r"^Provides: (.+)$", block, re.M)
        if pm:
            for item in pm.group(1).split(","):
                virtual = item.strip().split(" ")[0]
                if virtual:
                    provides.setdefault(virtual, []).append(name)

    cached: dict[str, tuple[Path, dict]] = {}
    for deb in sorted(TRIXIE_DEBS.glob("*.deb")):
        meta = _deb_metadata(deb)
        pkg = meta.get("Package")
        if pkg:
            cached[pkg] = (deb, meta)
    for pkg, (_, meta) in cached.items():
        for item in (meta.get("Provides") or "").split(","):
            virtual = item.strip().split(" ")[0]
            if virtual:
                provides.setdefault(virtual, []).append(pkg)

    selected: set[str] = set()
    queue = list(profile.get("packages", []))
    def resolve(dep: str) -> str | None:
        name = re.split(r"[\s(:]", dep.strip())[0]
        if name in base_pkgs or name in selected:
            return "ok"
        if name in cached:
            return name
        for provider in provides.get(name, []):
            if provider in base_pkgs or provider in selected:
                return "ok"
            if provider in cached:
                return provider
        return None
    while queue:
        name = queue.pop()
        if name in selected or name not in cached:
            continue
        selected.add(name)
        meta = cached[name][1]
        deps = (meta.get("Pre-Depends", "") + ", " + meta.get("Depends", "")).strip(", ")
        for alt in deps.split(","):
            alt = alt.strip()
            if not alt:
                continue
            picked = None
            for choice in alt.split("|"):
                picked = resolve(choice)
                if picked:
                    break
            if picked and picked != "ok":
                queue.append(picked)
    missing_top = [p for p in profile.get("packages", []) if p not in base_pkgs and p not in cached]
    if missing_top:
        raise RuntimeError(f"minimal profile packages missing from cache: {missing_top}")
    return [cached[name][0] for name in sorted(selected)]


def extract_packages(overlay: Path, profile: dict) -> None:
    """Populate the root filesystem with the selected Debian 13 package set."""
    debs = sorted(TRIXIE_DEBS.glob("*.deb")) if TRIXIE_DEBS.exists() else []
    if not debs:
        raise RuntimeError(
            f"package cache is missing: {TRIXIE_DEBS}. Run image/fetch-packages.sh first.")
    if not profile.get("all_packages"):
        debs = minimal_package_files(profile)
    for deb in debs:
        proc = subprocess.run(["dpkg-deb", "-x", str(deb), str(overlay)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"dpkg-deb -x failed for {deb.name}:\n{proc.stdout[-1000:]}")
    prune_paths = [
        "usr/share/doc", "usr/share/man", "usr/share/locale", "usr/share/info",
        "usr/share/lintian", "usr/share/bug", "usr/share/doc-base",
        "etc/passwd", "etc/group", "etc/shadow", "etc/gshadow", "etc/hostname",
        "etc/hosts", "etc/machine-id", "etc/fstab", "etc/resolv.conf",
        "etc/timezone", "etc/localtime",
        "etc/nginx/nginx.conf", "etc/nginx/sites-enabled", "etc/samba/smb.conf",
    ]
    for rel in prune_paths:
        target = overlay / rel
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
    print(f"extracted {len(debs)} Debian 13 runtime packages into rootfs overlay")


def build_release() -> None:
    env = {}
    if Path("/home/user/.cargo/bin/cargo").exists():
        env = {
            "CARGO_HOME": "/home/user/.cargo",
            "RUSTUP_HOME": "/home/user/.rustup",
            "PATH": "/home/user/.cargo/bin:" + os.environ.get("PATH", ""),
        }
    run(["cargo", "build", "--release", "-p", "linasd", "-p", "linasd-priv"], env=env or None)
    for binary in ["linasd", "linas-appsd", "linas-worker", "linasd-priv"]:
        if not (ROOT / "target/release" / binary).exists():
            raise RuntimeError(f"release binary missing: {binary}")


class Layout:
    def __init__(self, size_gib: int, preset: str = "factory"):
        self.total_bytes = size_gib * GIB
        self.total_sectors = self.total_bytes // 512
        self.preset = preset
        if preset == "compact":
            if size_gib < 14:
                raise SystemExit("compact layout requires at least 14 GiB (install target >= 16GB)")
            esp_size, root_size, swap_size = 256 * MIB, 3 * GIB, 512 * MIB
        else:
            if size_gib < 24:
                raise SystemExit("factory layout requires at least 24 GiB")
            esp_size, root_size, swap_size = 1 * GIB, 8 * GIB, 2 * GIB
        self.first_usable = 34
        self.last_usable = self.total_sectors - 34
        start = 2048
        def take(name: str, ptype: str, size_bytes: int, fs_role: str) -> dict:
            nonlocal start
            sectors = size_bytes // 512
            part = {"name": name, "type": ptype, "start": start, "end": start + sectors - 1,
                    "role": fs_role, "unique": str(uuid.uuid4())}
            start += sectors
            return part
        self.parts = [
            take("LINAS_ESP_A", ESP_TYPE, esp_size, "esp_a"),
            take("LINAS_ESP_B", ESP_TYPE, esp_size, "esp_b"),
            take("LINAS_ROOT_A", LINUX_FS_TYPE, root_size, "root_a"),
            take("LINAS_ROOT_B", LINUX_FS_TYPE, root_size, "root_b"),
            take("LINAS_SWAP", SWAP_TYPE, swap_size, "swap"),
        ]
        # Keep the data partition MiB-aligned so it maps cleanly onto block writes.
        data_sectors = ((self.last_usable - start + 1) // 2048) * 2048
        minimum = (512 * 1024 * 1024 // 512) if preset == "compact" else (2 * 1024 * 1024)
        if data_sectors < minimum:
            raise SystemExit("data partition is too small for the selected layout")
        self.parts.append({"name": "LINAS_DATA", "type": LINUX_FS_TYPE, "start": start,
                           "end": start + data_sectors - 1, "role": "data", "unique": str(uuid.uuid4())})
        self.disk_guid = str(uuid.uuid4())
        self.by_role = {p["role"]: p for p in self.parts}

    def bytes_of(self, role: str) -> int:
        part = self.by_role[role]
        return (part["end"] - part["start"] + 1) * 512


def gpt_entry_bytes(part: dict) -> bytes:
    raw = bytearray(128)
    raw[0:16] = uuid.UUID(part["type"]).bytes_le
    raw[16:32] = uuid.UUID(part["unique"]).bytes_le
    struct.pack_into("<QQQ", raw, 32, part["start"], part["end"], 0)
    name = part["name"].encode("utf-16le")[:72]
    raw[56:56 + len(name)] = name
    return bytes(raw)


def write_gpt(disk_path: Path, layout: Layout) -> None:
    mode = "r+b" if disk_path.exists() else "w+b"
    with disk_path.open(mode) as handle:
        handle.truncate(layout.total_bytes)
        entries = b"".join(gpt_entry_bytes(p) for p in layout.parts)
        entries += b"\0" * (128 * 128 - len(entries))
        entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
        disk_guid = uuid.UUID(layout.disk_guid).bytes_le
        def header(current: int, backup: int, entry_lba: int) -> bytes:
            h = bytearray(512)
            h[0:8] = b"EFI PART"
            struct.pack_into("<IIIIQQQQ16sQIII", h, 8, 0x00010000, 92, 0, 0,
                             current, backup, layout.first_usable, layout.last_usable,
                             disk_guid, entry_lba, 128, 128, entries_crc)
            crc = zlib.crc32(h[:92]) & 0xFFFFFFFF
            struct.pack_into("<I", h, 16, crc)
            return bytes(h)
        mbr = bytearray(512)
        mbr[446] = 0x00
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, min(layout.total_sectors - 1, 0xFFFFFFFF))
        mbr[510:512] = b"\x55\xaa"
        handle.seek(0); handle.write(mbr)
        handle.seek(512); handle.write(header(1, layout.total_sectors - 1, 2))
        handle.seek(2 * 512); handle.write(entries)
        handle.seek((layout.total_sectors - 33) * 512); handle.write(entries)
        handle.seek((layout.total_sectors - 1) * 512)
        handle.write(header(layout.total_sectors - 1, 1, layout.total_sectors - 33))


def validate_gpt(disk_path: Path, layout: Layout) -> None:
    with disk_path.open("rb") as handle:
        handle.seek(512); h = handle.read(92)
        assert h[:8] == b"EFI PART"
        stored_crc = struct.unpack_from("<I", h, 16)[0]
        check = bytearray(h); check[16:20] = b"\0\0\0\0"
        assert zlib.crc32(check) & 0xFFFFFFFF == stored_crc, "primary GPT header CRC mismatch"
        cur, backup, first, last = struct.unpack_from("<QQQQ", h, 24)
        entry_lba, count, esize, ecrc = struct.unpack_from("<QIII", h, 72)
        assert cur == 1 and backup == layout.total_sectors - 1
        assert first == 34 and last == layout.total_sectors - 34
        handle.seek(entry_lba * 512); entries = handle.read(count * esize)
        assert zlib.crc32(entries) & 0xFFFFFFFF == ecrc, "primary GPT entries CRC mismatch"
        handle.seek((layout.total_sectors - 1) * 512); hb = handle.read(92)
        assert hb[:8] == b"EFI PART"
        cb = struct.unpack_from("<I", hb, 16)[0]
        chk = bytearray(hb); chk[16:20] = b"\0\0\0\0"
        assert zlib.crc32(chk) & 0xFFFFFFFF == cb, "backup GPT header CRC mismatch"
        for idx, part in enumerate(layout.parts):
            e = entries[idx * esize:(idx + 1) * esize]
            assert e[0:16] == uuid.UUID(part["type"]).bytes_le
            assert e[16:32] == uuid.UUID(part["unique"]).bytes_le
            s, en = struct.unpack_from("<QQ", e, 32)
            assert (s, en) == (part["start"], part["end"]), f"partition {part['name']} bounds mismatch"
    print("GPT validation ok")


def read_file(path: Path) -> str:
    return path.read_text()


def append_users() -> None:
    passwd = read_file(EXTRACT / "_etc_passwd")
    group = read_file(EXTRACT / "_etc_group")
    shadow = read_file(EXTRACT / "_etc_shadow")
    gshadow = read_file(EXTRACT / "_etc_gshadow")

    def ensure_line(text: str, key: str, line: str) -> str:
        names = {ln.split(":", 1)[0] for ln in text.splitlines() if ln and not ln.startswith("#")}
        if key in names:
            return text
        if not text.endswith("\n"):
            text += "\n"
        return text + line + "\n"

    # Groups before users so primary gids resolve consistently.
    group = ensure_line(group, "sambashare", f"sambashare:x:{SAMBASHARE_GID}:")
    group = ensure_line(group, "docker", f"docker:x:{DOCKER_GID}:")
    group = ensure_line(group, "libvirt", f"libvirt:x:{LIBVIRT_GID}:")
    group = ensure_line(group, "libvirt-qemu", f"libvirt-qemu:x:{LIBVIRT_QEMU_UID}:")
    group = ensure_line(group, "avahi", f"avahi:x:{AVAHI_GID}:")
    group = ensure_line(group, "statd", f"statd:x:{STATD_GID}:")
    group = ensure_line(group, "_rpc", f"_rpc:x:{RPC_GID}:")
    group = ensure_line(group, "linas", f"linas:x:{LINAS_GID}:")
    group = ensure_line(group, "_chrony", f"_chrony:x:{CHRONY_GID}:")
    group = ensure_line(group, "clamav", f"clamav:x:{CLAMAV_GID}:")
    group = ensure_line(group, "minidlna", f"minidlna:x:{MINIDLNA_GID}:")
    group = ensure_line(group, "nut", f"nut:x:{NUT_GID}:")
    # minidlna must read media directories owned by the linas service group.
    group = group.replace(f"linas:x:{LINAS_GID}:", f"linas:x:{LINAS_GID}:minidlna") if "linas:x:" in group and "minidlna" not in group.split("linas:x:")[1].split("\n")[0] else group
    passwd = ensure_line(passwd, "linas",
        f"linas:x:{LINAS_UID}:{LINAS_GID}:LINAS Control Plane:/nonexistent:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "_chrony",
        f"_chrony:x:{CHRONY_UID}:{CHRONY_GID}:Chrony daemon:/var/lib/chrony:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "avahi",
        f"avahi:x:{AVAHI_UID}:{AVAHI_GID}:Avahi mDNS daemon:/run/avahi-daemon:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "statd",
        f"statd:x:{STATD_UID}:{STATD_GID}:NFS status monitor:/var/lib/nfs:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "_rpc",
        f"_rpc:x:{RPC_UID}:{RPC_GID}:RPC bind:/run/rpcbind:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "libvirt-qemu",
        f"libvirt-qemu:x:{LIBVIRT_QEMU_UID}:{LIBVIRT_GID}:Libvirt QEMU user:/var/lib/libvirt:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "sshd",
        f"sshd:x:{SSHD_UID}:65534:OpenSSH privsep user:/run/sshd:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "clamav",
        f"clamav:x:{CLAMAV_UID}:{CLAMAV_GID}:ClamAV daemon:/var/lib/clamav:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "minidlna",
        f"minidlna:x:{MINIDLNA_UID}:{MINIDLNA_GID}:MiniDLNA server:/var/lib/minidlna:/usr/sbin/nologin")
    passwd = ensure_line(passwd, "nut",
        f"nut:x:{NUT_UID}:{NUT_GID}:Network UPS Tools daemon:/var/lib/nut:/usr/sbin/nologin")
    for user in ["linas", "_chrony", "avahi", "statd", "_rpc", "libvirt-qemu", "sshd", "clamav", "minidlna", "nut"]:
        shadow = ensure_line(shadow, user, f"{user}:*:20000:0:99999:7:::")
        gshadow = ensure_line(gshadow, user, f"{user}:!::")
    for gname in ["sambashare", "docker", "libvirt", "libvirt-qemu", "avahi", "statd", "_rpc", "linas", "_chrony", "clamav", "minidlna", "nut"]:
        gshadow = ensure_line(gshadow, gname, f"{gname}:!::")
    for name, content in [("passwd", passwd), ("group", group), ("shadow", shadow), ("gshadow", gshadow)]:
        (BUILD / f"overlay_etc_{name}").write_text(content)


def copy_file(src: Path, dst: Path, mode: int | None = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if mode is not None:
        dst.chmod(mode)


def copy_tree(src: Path, dst: Path, *, skip: set[str] | None = None) -> None:
    skip = skip or set()
    for path in src.rglob("*"):
        rel = path.relative_to(src)
        if any(part in skip for part in rel.parts):
            continue
        target = dst / rel
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif path.is_symlink():
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(os.readlink(path))
        elif path.is_file():
            copy_file(path, target)


TARGET_MIN_BYTES = 14 * GIB + 512 * MIB  # 14.5 GiB: accepts nominal 16GB drives (~14.9 GiB)


def target_fstab_text(layout: Layout) -> str:
    # Root is mounted by the kernel from the slot-specific UKI cmdline
    # (root=PARTLABEL=LINAS_ROOT_A/B), so fstab must not pin a root slot: the same
    # root image is written to slot A and slot B across independent builds.
    # Data/swap/ESP are also referenced by GPT PARTLABEL rather than build-time
    # random PARTUUID; otherwise an online update built by a later CI run would
    # point at UUIDs that do not exist on the installed disk.
    # /boot/efi mounts ESP_A only for operator convenience; the update pipeline
    # mounts both ESP partitions by PARTLABEL explicitly so boot redundancy does
    # not depend on fstab.
    return (
        "PARTLABEL=LINAS_DATA /system-data ext4 rw,noatime,errors=remount-ro 0 2\n"
        "PARTLABEL=LINAS_SWAP none swap sw 0 0\n"
        "PARTLABEL=LINAS_ESP_A /boot/efi vfat rw,umask=077,nofail,x-systemd.device-timeout=5s 0 2\n"
    )


def target_wants(overlay: Path) -> list[dict[str, str]]:
    out = []
    for target_dir in ("multi-user.target.wants", "sockets.target.wants"):
        d = overlay / "etc/systemd/system" / target_dir
        if not d.is_dir():
            continue
        for link in sorted(d.iterdir()):
            if link.is_symlink():
                out.append({"dir": target_dir, "unit": link.name, "target": os.readlink(link)})
    return out


def stage_overlay(layout: Layout, fs_uuids: dict[str, str], profile: dict, version: str) -> tuple[Path, dict, dict]:
    overlay = BUILD / "overlay"
    if overlay.exists():
        shutil.rmtree(overlay)
    overlay.mkdir(parents=True)

    features = profile.get("features", {})
    extract_packages(overlay, profile)

    # Binaries and systemd/dbus integration.
    for name, src, mode in [
        ("linasd", ROOT / "target/release/linasd", 0o755),
        ("linas-appsd", ROOT / "target/release/linas-appsd", 0o755),
        ("linas-worker", ROOT / "target/release/linas-worker", 0o755),
        ("linasd-priv", ROOT / "target/release/linasd-priv", 0o755),
        ("linas-tls-init", ROOT / "packaging/linas-tls-init", 0o755),
        ("linas-webdav", ROOT / "packaging/linas-webdav", 0o755),
        ("linas-ups-shutdown", ROOT / "packaging/linas-ups-shutdown", 0o755),
        ("linas-iscsi-init", ROOT / "packaging/linas-iscsi-init", 0o755),
        ("linas-firstboot", ROOT / "packaging/linas-firstboot", 0o755),
        ("linas-slot-sync", ROOT / "packaging/linas-slot-sync", 0o755),
        ("linas-rollback-finalize", ROOT / "packaging/linas-rollback-finalize", 0o755),
        ("linas-package-install", ROOT / "packaging/linas-package-install", 0o755),
        ("linas-dns-update", ROOT / "packaging/linas-dns-update", 0o755),
        ("linas-aria2-start", ROOT / "packaging/linas-aria2-start", 0o755),
        ("linas-edac-monitor", ROOT / "packaging/linas-edac-monitor", 0o755),
        ("linas", ROOT / "packaging/linas", 0o755),
    ]:
        copy_file(src, overlay / "usr/lib/linas" / name, mode)
    # linasd-priv resolves commands only from /usr/{s,}bin; expose the rollback
    # finalizer there while systemd units keep using the canonical /usr/lib path.
    rollback_link = overlay / "usr/bin/linas-rollback-finalize"
    rollback_link.parent.mkdir(parents=True, exist_ok=True)
    if rollback_link.is_symlink() or rollback_link.exists():
        rollback_link.unlink()
    rollback_link.symlink_to("../lib/linas/linas-rollback-finalize")
    dns_link = overlay / "usr/bin/linas-dns-update"
    if dns_link.is_symlink() or dns_link.exists():
        dns_link.unlink()
    dns_link.symlink_to("../lib/linas/linas-dns-update")
    for unit, src in [
        ("linasd.service", ROOT / "packaging/systemd/linasd.service"),
        ("linas-cinema.service", ROOT / "packaging/systemd/linas-cinema.service"),
        ("linas-photos.service", ROOT / "packaging/systemd/linas-photos.service"),
        ("linas-music.service", ROOT / "packaging/systemd/linas-music.service"),
        ("linasd-priv.service", ROOT / "packaging/systemd/linasd-priv.service"),
        ("linas-worker-backup.service", ROOT / "packaging/systemd/linas-worker-backup.service"),
        ("linas-worker-io.service", ROOT / "packaging/systemd/linas-worker-io.service"),
        ("linas-tls-init.service", ROOT / "packaging/systemd/linas-tls-init.service"),
        ("linas-zfs-load.service", ROOT / "packaging/systemd/linas-zfs-load.service"),
        ("linas-webdav.service", ROOT / "packaging/systemd/linas-webdav.service"),
        ("aria2-linas.service", ROOT / "packaging/systemd/aria2-linas.service"),
        ("linas-iscsi-load.service", ROOT / "packaging/systemd/linas-iscsi-load.service"),
        ("linas-firstboot.service", ROOT / "packaging/systemd/linas-firstboot.service"),
        ("linas-slot-sync.service", ROOT / "packaging/systemd/linas-slot-sync.service"),
        ("linas-edac-monitor.service", ROOT / "packaging/systemd/linas-edac-monitor.service"),
        ("linas-restore-db.service", ROOT / "packaging/systemd/linas-restore-db.service"),
    ]:
        copy_file(src, overlay / "usr/lib/systemd/system" / unit, 0o644)
    copy_file(ROOT / "packaging/etc/systemd/system.conf.d/10-linas-watchdog.conf",
              overlay / "etc/systemd/system.conf.d/10-linas-watchdog.conf", 0o644)
    copy_file(ROOT / "packaging/dbus/org.linas.Priv1.conf",
              overlay / "etc/dbus-1/system.d/org.linas.Priv1.conf", 0o644)
    stale_dropin = overlay / "etc/systemd/system/linas.slice.d/linas-slices.conf"
    if stale_dropin.exists():
        stale_dropin.unlink()
    for slice_unit in ("linas-core.slice", "linas-media.slice", "linas-backup.slice", "linas-jobs.slice", "linas-apps.slice"):
        copy_file(ROOT / "packaging/systemd" / slice_unit,
                  overlay / "usr/lib/systemd/system" / slice_unit, 0o644)

    # Kubernetes (k3s): optional heavy component, kept out of the minimal base image.
    if features.get("k3s", True):
        k3s_cache = TOOLS / "k3s"
        ensure_download(K3S_URL, k3s_cache, K3S_SHA256)
        copy_file(k3s_cache, overlay / "usr/local/bin/k3s", 0o755)
        k3s_unit = overlay / "usr/lib/systemd/system/k3s.service"
        k3s_unit.parent.mkdir(parents=True, exist_ok=True)
        k3s_unit.write_text("""[Unit]
Description=Lightweight Kubernetes (k3s)
Documentation=https://docs.k3s.io/
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/k3s server --disable traefik --disable servicelb --write-kubeconfig-mode 644
Restart=always
RestartSec=5
LimitNOFILE=1048576
KillMode=process
Delegate=yes
TasksMax=infinity

[Install]
WantedBy=multi-user.target
""")
        os.chmod(k3s_unit, 0o644)

    # 自研内核（--kernel linas）注入完整模块树；原厂回退路径复用基础 rootfs 自带模块。
    if KERNEL_MODE == "linas":
        modules_src = linas_modules_root() / "lib" / "modules" / KERNEL_VERSION
        copy_tree(modules_src, overlay / "usr/lib/modules" / KERNEL_VERSION)

    # OpenZFS 2.3.9 modules compiled against the exact image kernel.
    zfs_dir = overlay / "usr/lib/modules" / KERNEL_VERSION / "extra"
    zfs_dir.mkdir(parents=True, exist_ok=True)
    for module in ["spl.ko", "zfs.ko"]:
        src = ZFS_MODULES / module
        if not src.exists():
            raise RuntimeError(f"ZFS kernel module cache missing: {src}")
        copy_file(src, zfs_dir / module, 0o644)

    # Chroot documentation for the privileged helper.
    docs = overlay / "usr/share/doc/linas"
    docs.mkdir(parents=True, exist_ok=True)
    copy_file(ROOT / "README.md", docs / "README.md", 0o644)

    # Web management console static frontend.
    web_dst = overlay / "usr/share/linas/web"
    web_dst.mkdir(parents=True, exist_ok=True)
    copy_tree(ROOT / "web", web_dst)
    wall_dst = overlay / "usr/share/backgrounds/linas"
    wall_dst.mkdir(parents=True, exist_ok=True)
    for src in sorted((ROOT / "branding/wallpapers").glob("*.jpg")):
        copy_file(src, wall_dst / src.name, 0o644)

    # Local vision models and worker (F-41 / F-43): optional OCR runtime.
    if features.get("vision", True):
        vision_dst = overlay / "usr/share/linas/vision"
        vision_dst.mkdir(parents=True, exist_ok=True)
        copy_tree(ROOT / "image/vision", vision_dst)
        copy_file(ROOT / "image/vision_index.py", overlay / "usr/lib/linas/vision_index.py", 0o755)

    # Nginx reverse proxy and TLS.
    (overlay / "etc/nginx/nginx.conf").write_text(
        "user www-data;\n"
        "worker_processes auto;\n"
        "pid /run/nginx.pid;\n"
        "error_log /var/log/nginx/error.log notice;\n"
        "include /etc/nginx/modules-enabled/*.conf;\n"
        "events { worker_connections 1024; }\n"
        "http {\n"
        "    include /etc/nginx/mime.types;\n"
        "    default_type application/octet-stream;\n"
        "    sendfile on;\n"
        "    tcp_nopush on;\n"
        "    keepalive_timeout 65;\n"
        "    gzip on;\n"
        # SSL 会话缓存是 http 级共享内存区，只能在 http{} 声明一次；放到 server 块里会因
        # 同名区重复声明被 nginx 拒绝启动。
        "    ssl_session_cache shared:LINAS_SSL:10m;\n"
        "    access_log /var/log/nginx/access.log;\n"
        "    client_body_temp_path /var/lib/nginx/body;\n"
        "    proxy_temp_path /var/lib/nginx/proxy;\n"
        "    fastcgi_temp_path /var/lib/nginx/fastcgi;\n"
        "    uwsgi_temp_path /var/lib/nginx/uwsgi;\n"
        "    scgi_temp_path /var/lib/nginx/scgi;\n"
        "    include /etc/nginx/conf.d/linas.conf;\n"
        "    include /etc/nginx/conf.d/linas-proxy.conf;\n"
        "    include /etc/nginx/conf.d/linas-apps.conf;\n"
        "}\n"
    )
    (overlay / "etc/nginx/nginx.conf").chmod(0o644)
    copy_file(ROOT / "packaging/nginx/linas.conf", overlay / "etc/nginx/conf.d/linas.conf", 0o644)
    copy_file(ROOT / "packaging/nginx/linas-apps.conf", overlay / "etc/nginx/conf.d/linas-apps.conf", 0o644)
    (overlay / "etc/nginx/linas").mkdir(parents=True, exist_ok=True)
    (overlay / "etc/nginx/linas/http-listen.inc").write_text("listen 7666 default_server;\nlisten [::]:7666 default_server;\n")
    (overlay / "etc/nginx/linas/https-listen.inc").write_text("listen 8666 ssl default_server;\nlisten [::]:8666 ssl default_server;\n")
    (overlay / "etc/nginx/linas/https-redirect.inc").write_text("return 308 https://$host:8666$request_uri;\n")
    for inc in ["http-listen.inc", "https-listen.inc", "https-redirect.inc"]:
        (overlay / "etc/nginx/linas" / inc).chmod(0o644)
    (overlay / "etc/linas").mkdir(parents=True, exist_ok=True)
    (overlay / "etc/linas/ports.json").write_text('{"http_port":7666,"https_port":8666,"app_ports":{"cinema":8005,"photos":8006,"music":8007}}')
    (overlay / "etc/linas/ports.json").chmod(0o600)
    copy_file(ROOT / "packaging/nginx/linas-proxy.conf",
              overlay / "etc/nginx/conf.d/linas-proxy.conf", 0o644)
    copy_file(ROOT / "packaging/nginx/linas-webdav.conf",
              overlay / "etc/nginx/conf.d/linas-webdav.conf", 0o644)
    copy_file(ROOT / "packaging/nginx/nginx.service.d-linas.conf",
              overlay / "etc/systemd/system/nginx.service.d/linas.conf", 0o644)

    # Chrony configuration installed from the package's /usr/share defaults.
    for src_rel, dst_rel, mode in [
        ("usr/share/chrony/chrony.conf", "etc/chrony/chrony.conf", 0o644),
        ("usr/share/chrony/chrony.keys", "etc/chrony/chrony.keys", 0o640),
    ]:
        src = overlay / src_rel
        dst = overlay / dst_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        dst.chmod(mode)

    # Samba / NFS / Docker / Avahi / SSH / Libvirt service configuration.
    copy_file(ROOT / "packaging/samba/smb.conf", overlay / "etc/samba/smb.conf", 0o644)
    copy_file(ROOT / "packaging/samba/linas.conf", overlay / "etc/samba/linas/linas.conf", 0o644)
    copy_file(ROOT / "packaging/nfs/exports", overlay / "etc/exports", 0o644)
    copy_file(ROOT / "packaging/nfs/linas.exports",
              overlay / "etc/exports.d/linas.exports", 0o644)
    if features.get("docker", True):
        copy_file(ROOT / "packaging/docker/daemon.json", overlay / "etc/docker/daemon.json", 0o644)
    copy_file(ROOT / "packaging/avahi/linas.service",
              overlay / "etc/avahi/services/linas.service", 0o644)
    apparmor_local = overlay / "etc/apparmor.d/local"
    apparmor_local.mkdir(parents=True, exist_ok=True)
    (apparmor_local / "usr.sbin.chronyd").write_text("# Managed by LINAS\n")
    (apparmor_local / "usr.sbin.chronyd").chmod(0o644)
    if features.get("clamav", True):
        # ClamAV profiles confine scans to package paths; NAS scanning needs /mnt.
        for profile in ["usr.sbin.clamd", "usr.bin.freshclam"]:
            target = overlay / "etc/apparmor.d" / profile
            if target.exists():
                target.unlink()
        (overlay / "etc/clamav").mkdir(parents=True, exist_ok=True)
        (overlay / "etc/clamav/clamd.conf").write_text(
            "# Managed by LINAS\n"
            "LocalSocket /run/clamav/clamd.ctl\n"
            "LocalSocketGroup clamav\n"
            "LocalSocketMode 660\n"
            "User clamav\n"
            "DatabaseDirectory /var/lib/clamav\n"
            "LogFile /var/log/clamav/clamd.log\n"
            "Foreground true\n"
            "StreamMaxLength 256M\n"
        )
        (overlay / "etc/clamav/clamd.conf").chmod(0o644)
        (overlay / "etc/clamav/freshclam.conf").write_text(
            "# Managed by LINAS\n"
            "DatabaseDirectory /var/lib/clamav\n"
            "UpdateLogFile /var/log/clamav/freshclam.log\n"
            "DatabaseOwner clamav\n"
            "DatabaseMirror database.clamav.net\n"
            "NotifyClamd /etc/clamav/clamd.conf\n"
        )
        (overlay / "etc/clamav/freshclam.conf").chmod(0o644)
    (overlay / "etc/linas").mkdir(parents=True, exist_ok=True)
    (overlay / "etc/linas-release").write_text(version + "\n")
    (overlay / "etc/linas-release").chmod(0o644)
    update_pub = ROOT / "image/keys/update.pub"
    if not update_pub.exists():
        raise RuntimeError(f"update signing public key missing: {update_pub}")
    copy_file(update_pub, overlay / "etc/linas/update.pub", 0o644)
    (overlay / "etc/minidlna.conf").write_text(
        "# Managed by LINAS. Runtime configuration is written by linasd.\n"
        "friendly_name=LINAS NAS\nport=8200\n")
    (overlay / "etc/minidlna.conf").chmod(0o644)
    (overlay / "etc/tmpfiles.d").mkdir(parents=True, exist_ok=True)
    (overlay / "etc/tmpfiles.d/linas.conf").write_text(
        f"d /run/linas 0750 {LINAS_UID} {LINAS_GID} -\nd /run/sshd 0755 0 0 -\n")
    (overlay / "etc/tmpfiles.d/linas.conf").chmod(0o644)
    sshd_default = overlay / "usr/share/openssh/sshd_config"
    copy_file(sshd_default, overlay / "etc/ssh/sshd_config", 0o644)
    (overlay / "etc/ssh/sshd_config.d/linas.conf").write_text(
        "# Managed by LINAS. Do not edit.\nPermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nX11Forwarding no\nMaxAuthTries 5\n")
    (overlay / "etc/ssh/sshd_config.d/linas.conf").chmod(0o644)
    if features.get("libvirt", True):
        libvirt_net = overlay / "etc/libvirt/qemu/networks/default.xml"
        libvirt_net.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(overlay / "usr/share/libvirt/networks/default.xml", libvirt_net)
        libvirt_autostart = overlay / "etc/libvirt/qemu/networks/autostart"
        libvirt_autostart.mkdir(parents=True, exist_ok=True)

    # Account database, host identity, mounts and timezone.
    append_users()
    for name in ["passwd", "group", "shadow", "gshadow"]:
        copy_file(BUILD / f"overlay_etc_{name}", overlay / "etc" / name,
                  0o640 if name in ("shadow", "gshadow") else 0o644)
    (overlay / "etc/hostname").write_text("linas\n")
    (overlay / "etc/hosts").write_text(
        "127.0.0.1 localhost linas.local linas\n"
        "::1 localhost ip6-localhost ip6-loopback\n"
        "127.0.1.1 linas.local linas\n"
    )
    # Empty machine-id makes systemd generate a unique ID per installation on
    # first boot; the paired unit mask below prevents systemd-firstboot from
    # blocking the console with an interactive configuration wizard.
    (overlay / "etc/machine-id").write_text("")
    (overlay / "etc/timezone").write_text("Etc/UTC\n")
    (overlay / "etc/fstab").write_text(target_fstab_text(layout))
    for name, mode in [
        ("etc/hostname", 0o644), ("etc/hosts", 0o644), ("etc/machine-id", 0o444),
        ("etc/timezone", 0o644), ("etc/fstab", 0o644),
    ]:
        (overlay / name).chmod(mode)

    # Runtime directories and enablement symlinks.
    for d in [
        "system-data", "system-data/apps", "system-data/apps/cinema", "system-data/apps/photos", "system-data/apps/music", "etc/nginx/tls", "var/log/nginx", "var/lib/nginx/body",
        "var/lib/nginx/proxy", "var/lib/nginx/fastcgi", "var/lib/nginx/uwsgi",
        "var/lib/nginx/scgi", "var/lib/chrony", "var/log/chrony",
        "etc/wireguard", "etc/systemd/network", "etc/systemd/system.conf.d", "etc/samba/linas", "var/lib/linas-samba/private",
        "var/lib/linas-samba/state", "var/lib/linas-samba/cache",
        "var/lib/linas-samba/lock", "var/log/samba", "etc/exports.d",
        "etc/docker", "etc/avahi/services", "etc/ssh/sshd_config.d",
        "etc/systemd/system/multi-user.target.wants",
        "etc/systemd/system/sockets.target.wants",
        "etc/clamav", "etc/linas", "etc/target", "var/lib/clamav", "var/log/clamav",
        "var/lib/minidlna", "var/cache/minidlna", "var/www/linas-acme/.well-known/acme-challenge",
        "run/linas", "var/lib/nut",
    ]:
        (overlay / d).mkdir(parents=True, exist_ok=True)
    # smartd 默认配置不唤醒休眠盘（-n standby,q），由 linasd 启动时确保守护进程启用。
    (overlay / "etc/smartd.conf").write_text("# Managed by LINAS. Standby-aware SMART monitoring.\nDEVICESCAN -a -n standby,q\n")
    (overlay / "etc/smartd.conf").chmod(0o644)
    (overlay / "etc/systemd/network/10-linas-dhcp.network").write_text(
        "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\nIPv6AcceptRA=yes\n")
    (overlay / "etc/systemd/network/10-linas-dhcp.network").chmod(0o644)

    # systemd drop-in：高写入目录迁移成软链后，chrony 的 StateDirectory/LogsDirectory
    # 会因 O_NOFOLLOW 报 ELOOP；nginx 必须在首启自签证书生成后才能通过 nginx -t。
    for unit_name, text in [
        ("chrony.service.d/10-linas-highwrite.conf",
         "# Managed by LINAS. /var/lib/chrony and /var/log/chrony are symlinked to /system-data on first boot;\n"
         "# systemd refuses O_NOFOLLOW on StateDirectory/LogsDirectory symlinks (ELOOP), so use the paths directly.\n"
         "[Service]\nStateDirectory=\nLogsDirectory=\n"),
        ("nginx.service.d/10-linas-tls.conf",
         "# Managed by LINAS. Never start nginx before the first-boot self-signed certificate exists.\n"
         "[Unit]\nWants=linas-tls-init.service\nAfter=linas-tls-init.service\n"),
        ("docker.service.d/10-linas-data.conf",
         "# Managed by LINAS. Docker data-root lives on /system-data/docker; start only after first boot mounts it.\n"
         "[Unit]\nWants=linas-firstboot.service\nAfter=linas-firstboot.service\nRequiresMountsFor=/system-data/docker\n"),
    ]:
        if unit_name.startswith("docker.service.d/") and not features.get("docker", False):
            continue
        path = overlay / "etc/systemd/system" / unit_name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o755)
        path.write_text(text)
        path.chmod(0o644)
    wants = overlay / "etc/systemd/system/multi-user.target.wants"
    optional_units = {
        "docker.service": "docker", "docker.socket": "docker", "containerd.service": "docker",
        "libvirtd.service": "libvirt", "aria2-linas.service": "aria2",
        "clamav-daemon.service": "clamav",
    }
    base_units = [
        "linasd.service", "linas-cinema.service", "linas-photos.service", "linas-music.service", "linasd-priv.service", "linas-worker-backup.service", "linas-worker-io.service", "linas-tls-init.service",
        "linas-zfs-load.service", "nginx.service",
        "chrony.service", "nftables.service",
        "linas-iscsi-load.service", "linas-firstboot.service", "linas-slot-sync.service",
        "linas-edac-monitor.service", "smartmontools.service",
    ]
    for unit in base_units:
        if not (overlay / "usr/lib/systemd/system" / unit).exists():
            continue
        link = wants / unit
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(f"/usr/lib/systemd/system/{unit}")
    for unit, feature in optional_units.items():
        if not features.get(feature, False):
            continue
        if not (overlay / "usr/lib/systemd/system" / unit).exists():
            continue
        link = wants / unit
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(f"/usr/lib/systemd/system/{unit}")
    sockets = overlay / "etc/systemd/system/sockets.target.wants"
    for unit in ["docker.socket", "rpcbind.socket"]:
        feature = optional_units.get(unit)
        if feature and not features.get(feature, True):
            continue
        if not (overlay / "usr/lib/systemd/system" / unit).exists():
            continue
        link = sockets / unit
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(f"/usr/lib/systemd/system/{unit}")
    symlinks = {
        "/etc/localtime": "/usr/share/zoneinfo/Etc/UTC",
        "/etc/systemd/system/systemd-firstboot.service": "/dev/null",
        "/etc/systemd/system/multi-user.target.wants/systemd-networkd.service":
            "/usr/lib/systemd/system/systemd-networkd.service",
    }
    if features.get("libvirt", True):
        symlinks["/var/lib/libvirt/images"] = "/system-data/libvirt/images"
        symlinks["/etc/libvirt/qemu/networks/autostart/default.xml"] = "/etc/libvirt/qemu/networks/default.xml"
    # Explicit owner/mode metadata for directories and selected files.
    attrs = {
        "/etc": (0, 0, 0o755),
        "/etc/chrony": (0, 0, 0o755),
        "/etc/chrony/conf.d": (0, 0, 0o755),
        "/etc/chrony/sources.d": (0, 0, 0o755),
        "/etc/chrony/chrony.keys": (0, CHRONY_GID, 0o640),
        "/etc/shadow": (0, SHADOW_GID, 0o640),
        "/etc/gshadow": (0, SHADOW_GID, 0o640),
        "/etc/nginx": (0, 0, 0o755),
        "/etc/nginx/conf.d": (0, 0, 0o755),
        "/etc/nginx/modules-enabled": (0, 0, 0o755),
        "/etc/nginx/sites-enabled": (0, 0, 0o755),
        "/etc/nginx/linas": (0, 0, 0o755),
        "/etc/nginx/linas/http-listen.inc": (0, 0, 0o644),
        "/etc/nginx/linas/https-listen.inc": (0, 0, 0o644),
        "/etc/nginx/linas/https-redirect.inc": (0, 0, 0o644),
        "/usr/share/backgrounds/linas": (0, 0, 0o755),
        "/etc/nginx/tls": (0, 0, 0o700),
        "/etc/systemd/system/nginx.service.d": (0, 0, 0o755),
        "/etc/systemd/system/multi-user.target.wants": (0, 0, 0o755),
        "/etc/systemd/system/sockets.target.wants": (0, 0, 0o755),
        "/etc/dbus-1/system.d": (0, 0, 0o755),
        "/etc/wireguard": (0, 0, 0o700),
        "/etc/exports": (0, 0, 0o644),
        "/etc/exports.d": (0, 0, 0o755),
        "/etc/exports.d/linas.exports": (0, 0, 0o644),
        "/etc/samba": (0, 0, 0o755),
        "/etc/samba/linas": (0, 0, 0o755),
        "/etc/samba/smb.conf": (0, 0, 0o644),
        "/etc/samba/linas/linas.conf": (0, 0, 0o644),
        "/var/lib/linas-samba": (0, 0, 0o700),
        "/var/lib/linas-samba/private": (0, 0, 0o700),
        "/var/lib/linas-samba/state": (0, 0, 0o700),
        "/var/lib/linas-samba/cache": (0, 0, 0o700),
        "/var/lib/linas-samba/lock": (0, 0, 0o700),
        "/var/log/samba": (0, 4, 0o750),
        "/etc/ssh": (0, 0, 0o755),
        "/etc/ssh/sshd_config": (0, 0, 0o644),
        "/etc/ssh/sshd_config.d": (0, 0, 0o755),
        "/etc/ssh/sshd_config.d/linas.conf": (0, 0, 0o644),
        "/etc/docker": (0, 0, 0o755),
        "/etc/docker/daemon.json": (0, 0, 0o644),
        "/etc/avahi/services": (0, 0, 0o755),
        "/etc/avahi/services/linas.service": (0, 0, 0o644),
        "/usr/lib/linas": (0, 0, 0o755),
        "/usr/share/linas/web": (0, 0, 0o755),
        "/usr/share/linas/vision": (0, 0, 0o755),
        "/var/log/nginx": (0, 0, 0o755),
        "/var/lib/nginx": (0, 0, 0o755),
        "/var/lib/nginx/body": (WWW_GID, WWW_GID, 0o700),
        "/var/lib/nginx/proxy": (WWW_GID, WWW_GID, 0o700),
        "/var/lib/nginx/fastcgi": (WWW_GID, WWW_GID, 0o700),
        "/var/lib/nginx/uwsgi": (WWW_GID, WWW_GID, 0o700),
        "/var/lib/nginx/scgi": (WWW_GID, WWW_GID, 0o700),
        "/var/lib/chrony": (CHRONY_UID, CHRONY_GID, 0o750),
        "/var/log/chrony": (CHRONY_UID, CHRONY_GID, 0o750),
        "/system-data": (0, 0, 0o755),
        "/system-data/apps": (LINAS_UID, LINAS_GID, 0o750),
        "/system-data/apps/cinema": (LINAS_UID, LINAS_GID, 0o750),
        "/system-data/apps/photos": (LINAS_UID, LINAS_GID, 0o750),
        "/system-data/apps/music": (LINAS_UID, LINAS_GID, 0o750),
        "/etc/clamav": (0, 0, 0o755),
        "/etc/clamav/clamd.conf": (0, 0, 0o644),
        "/etc/clamav/freshclam.conf": (0, 0, 0o644),
        "/etc/systemd/network": (0, 0, 0o755),
        "/etc/systemd/network/10-linas-dhcp.network": (0, 0, 0o644),
        "/etc/linas": (0, 0, 0o755),
        "/etc/linas/update.pub": (0, 0, 0o644),
        "/etc/linas-release": (0, 0, 0o644),
        "/etc/linas/ports.json": (0, 0, 0o600),
        "/etc/target": (0, 0, 0o700),
        "/var/lib/clamav": (CLAMAV_UID, CLAMAV_GID, 0o750),
        "/var/log/clamav": (CLAMAV_UID, CLAMAV_GID, 0o750),
        "/var/lib/minidlna": (MINIDLNA_UID, MINIDLNA_GID, 0o750),
        "/var/cache/minidlna": (MINIDLNA_UID, MINIDLNA_GID, 0o750),
        "/var/lib/nut": (NUT_UID, NUT_GID, 0o750),
        "/etc/smartd.conf": (0, 0, 0o644),
        "/var/www/linas-acme": (0, 0, 0o755),
        "/var/www/linas-acme/.well-known": (0, 0, 0o755),
        "/var/www/linas-acme/.well-known/acme-challenge": (0, 0, 0o755),
        "/etc/minidlna.conf": (0, 0, 0o644),
        "/usr/share/novnc": (0, 0, 0o755),
        "/run/linas": (LINAS_UID, LINAS_GID, 0o750),
    }
    delete_paths = [
        "/etc/systemd/system/multi-user.target.wants/unattended-upgrades.service",
        "/etc/systemd/system/sysinit.target.wants/systemd-timesyncd.service",
        "/etc/systemd/system/timers.target.wants/apt-daily.timer",
        "/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer",
    ]
    return overlay, attrs, {"symlinks": symlinks, "delete": delete_paths}


def verify_staged_systemd_units(overlay: Path) -> None:
    """Fail image build if LINAS unit files or staged drop-ins fail unit/systemd verification."""
    staged_root = overlay / "usr/lib/systemd/system"
    cmd = [
        sys.executable,
        str(ROOT / "scripts/verify_systemd_units.py"),
        "--unit-dir", str(ROOT / "packaging/systemd"),
    ]
    staged_units: list[Path] = []
    for unit_path in sorted((ROOT / "packaging/systemd").glob("*")):
        staged = staged_root / unit_path.name
        if staged.is_file():
            staged_units.append(staged)
            cmd.append(str(staged))
    etc_systemd = overlay / "etc/systemd/system"
    if etc_systemd.is_dir():
        for dropin in sorted(etc_systemd.glob("*/*.conf")):
            if dropin.is_file() and not dropin.is_symlink():
                cmd.append(str(dropin))
    cmd.append(str(ROOT / "packaging/nginx/nginx.service.d-linas.conf"))
    if shutil.which("systemd-analyze"):
        cmd.append("--systemd-analyze")
    if not staged_units:
        raise RuntimeError("staged LINAS systemd units missing in overlay")
    run(cmd)


def debugfs_quote(path: str) -> str:
    if any(c.isspace() for c in path):
        raise ValueError(f"unsupported whitespace in image path: {path}")
    return path


def inject_overlay(rootfs: Path, overlay: Path, attrs: dict, extra: dict) -> None:
    lines: list[str] = []
    for path in extra["delete"]:
        lines.append(f"rm {debugfs_quote(path)}")
    for target in extra["symlinks"]:
        lines.append(f"rm {debugfs_quote(target)}")
    made_dirs: set[str] = set()
    def ensure_dir(rel_path: Path) -> None:
        acc = ""
        for part in rel_path.parts:
            if part in ("/", ""):
                continue
            acc += "/" + part
            if acc in made_dirs:
                continue
            made_dirs.add(acc)
            lines.append(f"mkdir {debugfs_quote(acc)}")
    # Create all directories in sorted order; set attrs only for explicit entries.
    for path in sorted(overlay.rglob("*"), key=lambda p: str(p)):
        relative = path.relative_to(overlay)
        rel = "/" + str(relative)
        if path.is_dir():
            ensure_dir(relative)
            if rel in attrs:
                uid, gid, mode = attrs[rel]
                lines += [f"sif {rel} mode 0{0o40000 | mode:o}", f"sif {rel} uid {uid}", f"sif {rel} gid {gid}"]
        elif path.is_symlink():
            ensure_dir(relative.parent)
            target = extra["symlinks"].get(rel, os.readlink(path))
            lines += [f"rm {rel}", f"symlink {rel} {target}"]
        elif path.is_file():
            ensure_dir(relative.parent)
            uid, gid = 0, 0
            mode = path.stat().st_mode & 0o7777
            if rel in attrs:
                uid, gid, mode = attrs[rel]
            lines += [f"rm {rel}", f"write {path} {rel}",
                      f"sif {rel} mode 0{0o100000 | mode:o}",
                      f"sif {rel} uid {uid}", f"sif {rel} gid {gid}"]
    for target, link_target in extra["symlinks"].items():
        ensure_dir(Path(target).parent)
        lines += [f"rm {target}", f"symlink {target} {link_target}"]
    cmds = BUILD / "debugfs-inject.cmds"
    cmds.write_text("\n".join(lines) + "\n")
    proc = subprocess.run(["debugfs", "-w", "-f", str(cmds), str(rootfs)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = proc.stdout
    (BUILD / "debugfs-inject.log").write_text(output)
    if proc.returncode != 0:
        raise RuntimeError("debugfs injection failed:\n" + output[-2000:])
    bad = [ln for ln in output.splitlines()
           if not ln.startswith("debugfs: ")
           and ("error" in ln.lower() or "failed" in ln.lower())
           and "file exists" not in ln.lower() and "file not found" not in ln.lower()]
    if bad:
        raise RuntimeError("debugfs reported errors:\n" + "\n".join(bad[:20]))


def e2fsck_fix(path: Path) -> None:
    print(f"+ e2fsck -f -y {path}", flush=True)
    proc = subprocess.run(["e2fsck", "-f", "-y", str(path)], text=True)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"e2fsck -y failed for {path} (exit {proc.returncode})")


def drop_orphan_file_feature(rootfs: Path) -> None:
    """Make Debian 13's ext4 readable by Ubuntu 22.04 e2fsprogs (1.46.5).

    The cloud rootfs enables the ext4 orphan_file compat feature (bit 12).
    Clearing it, zeroing s_orphan_file_inum and dropping the orphan inode
    keeps the filesystem fully mountable by Linux 6.12 and usable by Ubuntu
    22.04 e2fsprogs (1.46.5) until the image is rebuilt from a newer host.
    """
    with rootfs.open("r+b") as handle:
        handle.seek(1024)
        sb = bytearray(handle.read(1024))
        compat = struct.unpack_from("<I", sb, 92)[0]
        orphan_inum = struct.unpack_from("<I", sb, 640)[0]
        if not (compat & 0x1000) and orphan_inum == 0:
            return
        # Clearing the feature alone is not enough: ext4_iget() unconditionally
        # rejects any non-special inode whose number equals s_orphan_file_inum,
        # even after the feature bit is gone. Reused inode 12 would later make
        # lookups fail with "iget: illegal inode #" and remount the fs read-only.
        struct.pack_into("<I", sb, 92, compat & ~0x1000)
        struct.pack_into("<I", sb, 640, 0)
        sb[1020:1024] = b"\0\0\0\0"
        table = []
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
            table.append(c)
        crc = 0xFFFFFFFF
        for byte in sb[:1020]:
            crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
        struct.pack_into("<I", sb, 1020, crc)
        handle.seek(1024)
        handle.write(sb)
    print(f"cleared orphan_file feature on {rootfs.name}")


def build_rootfs(layout: Layout, overlay: Path, attrs: dict, extra: dict, root_uuid: str) -> Path:
    rootfs = BUILD / "rootfs.ext4"
    if rootfs.exists():
        rootfs.unlink()
    run(["cp", "--sparse=always", CACHE / "debian-rootfs.ext4", rootfs])
    drop_orphan_file_feature(rootfs)
    e2fsck_fix(rootfs)
    out = run(["debugfs", "-R", "stat /lost+found/#12", rootfs], capture=True)
    if "Inode:" in out:
        run(["debugfs", "-w", "-R", "rm /lost+found/#12", rootfs])
    run(["e2fsck", "-f", "-n", rootfs])
    root_bytes = layout.bytes_of("root_a")
    run(["truncate", "-s", str(root_bytes), rootfs])
    run(["resize2fs", rootfs])
    run(["tune2fs", "-U", root_uuid, "-L", "LINAS_ROOT_A", rootfs])
    inject_overlay(rootfs, overlay, attrs, extra)
    e2fsck_fix(rootfs)
    run(["e2fsck", "-f", "-n", rootfs])
    stats = run(["debugfs", "-R", "stats", rootfs], capture=True)
    block_count = int(re.search(r"Block count:\s+(\d+)", stats).group(1))
    free_blocks = int(re.search(r"Free blocks:\s+(\d+)", stats).group(1))
    block_size = int(re.search(r"Block size:\s+(\d+)", stats).group(1))
    used_mib = (block_count - free_blocks) * block_size // MIB
    print(f"rootfs data usage: {used_mib} MiB / {root_bytes // MIB} MiB", flush=True)
    if used_mib * MIB > root_bytes * 0.92:
        raise RuntimeError("rootfs exceeds safe capacity of ROOT_A; use a larger layout or smaller profile")
    return rootfs


def build_data_fs(layout: Layout, data_uuid: str) -> Path:
    data_img = BUILD / "data.ext4"
    if data_img.exists():
        data_img.unlink()
    data_bytes = (layout.by_role['data']['end'] - layout.by_role['data']['start'] + 1) * 512
    run(["truncate", "-s", str(data_bytes), data_img])
    run(["mke2fs", "-q", "-t", "ext4", "-F", "-L", "LINAS_DATA", "-U", data_uuid, data_img])
    # Root directory is owned by linas so the unprivileged daemon can create
    # linas.db, keys/master.key and avatars. 0750 blocks world access.
    lines: list[str] = [
        f"sif / mode 040750\nsif / uid {LINAS_UID}\nsif / gid {LINAS_GID}\n",
    ]
    def add_dir(name: str, mode: int, uid: int, gid: int) -> None:
        lines.append(f"mkdir {name}\nsif {name} mode 0{mode:o}\nsif {name} uid {uid}\nsif {name} gid {gid}\n")
    add_dir("/keys", 0o40700, LINAS_UID, LINAS_GID)
    # Device-local identity survives A/B rootfs updates because it lives on the
    # persistent data partition instead of the replaceable root slot.
    add_dir("/system", 0o40700, 0, 0)
    add_dir("/system/nginx-tls", 0o40700, 0, 0)
    add_dir("/system/ssh", 0o40700, 0, 0)
    for name in ["avatars", "backups", "cache", "downloads", "updates", "compose", "isos",
                 "quarantine", "iscsi"]:
        add_dir("/" + name, 0o40750, LINAS_UID, LINAS_GID)
    add_dir("/docker", 0o40711, 0, 0)
    add_dir("/overlay", 0o40755, 0, 0)
    add_dir("/overlay-work", 0o40700, 0, 0)
    for tag in ["etc", "var", "usr-local", "usr-lib-linas"]:
        add_dir(f"/overlay/{tag}", 0o40755, 0, 0)
        add_dir(f"/overlay/{tag}/upper", 0o40755, 0, 0)
        add_dir(f"/overlay-work/{tag}", 0o40700, 0, 0)
    add_dir("/libvirt", 0o40755, 0, 0)
    add_dir("/libvirt/images", 0o40755, 0, 0)
    add_dir("/libvirt/images/isos", 0o40755, 0, 0)
    pkg_dir = OUT / "packages"
    if (pkg_dir / "index.json").is_file():
        add_dir("/packages", 0o40750, LINAS_UID, LINAS_GID)
        add_dir("/packages/repo", 0o40750, LINAS_UID, LINAS_GID)
        add_dir("/packages/cache", 0o40750, LINAS_UID, LINAS_GID)
        add_dir("/packages/installed", 0o40750, LINAS_UID, LINAS_GID)
        for item in ["index.json", "index.json.sig"] + [q.name for q in sorted(pkg_dir.glob("*.tar.gz"))]:
            src = pkg_dir / item
            if " " in str(src):
                raise RuntimeError(f"package path with whitespace unsupported by debugfs: {src}")
            lines.append(f"write {src} /packages/repo/{item}\n")
            lines.append(f"sif /packages/repo/{item} mode 0100644\n")
            lines.append(f"sif /packages/repo/{item} uid {LINAS_UID}\n")
            lines.append(f"sif /packages/repo/{item} gid {LINAS_GID}\n")
    cmds = BUILD / "debugfs-data.cmds"
    cmds.write_text("".join(lines))
    run(["debugfs", "-w", "-f", cmds, data_img])
    run(["e2fsck", "-f", "-n", data_img])
    return data_img


def build_other_fs(layout: Layout, fs_uuids: dict[str, str]) -> dict[str, Path]:
    result: dict[str, Path] = {}
    # Empty B slot: ready for RAUC/offline slot writes later.
    root_b = BUILD / "root_b.ext4"
    if root_b.exists():
        root_b.unlink()
    run(["truncate", "-s", str(layout.bytes_of("root_b")), root_b])
    run(["mke2fs", "-q", "-t", "ext4", "-F", "-L", "LINAS_ROOT_B", "-U", fs_uuids["root_b"], root_b])
    run(["e2fsck", "-f", "-n", root_b])
    result["root_b"] = root_b

    swap = BUILD / "swap.img"
    if swap.exists():
        swap.unlink()
    run(["truncate", "-s", str(layout.bytes_of("swap")), swap])
    run(["mkswap", "-L", "LINAS_SWAP", "-U", fs_uuids["swap"], swap])

    esp_a = BUILD / "esp_a.fat"
    esp_b = BUILD / "esp_b.fat"
    for img, label, volid in [(esp_a, "LINAS_ESP_A", fs_uuids["esp_a_bit"]),
                              (esp_b, "LINAS_ESP_B", fs_uuids["esp_b_bit"])]:
        if img.exists():
            img.unlink()
        run(["truncate", "-s", str(layout.bytes_of("esp_a")), img])
        run([PKG / "sbin/mkfs.vfat", "-F", "32", "-n", label, "-i", volid, img])
    return {"root_b": root_b, "swap": swap, "esp_a": esp_a, "esp_b": esp_b}


def build_esp_tree(layout: Layout, efi_a: Path, efi_b: Path) -> Path:
    tree = BUILD / "esp-tree"
    if tree.exists():
        shutil.rmtree(tree)
    (tree / "EFI/BOOT").mkdir(parents=True)
    (tree / "EFI/LINUX").mkdir(parents=True)
    (tree / "loader").mkdir(parents=True)
    # systemd-boot provides a real boot menu and lets A/B slots be switched by
    # loader.conf; each UKI boots its slot by stable GPT PARTLABEL.
    boot_efi = PKG / "usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    if not boot_efi.exists():
        raise RuntimeError(f"systemd-boot binary missing: {boot_efi}")
    copy_file(boot_efi, tree / "EFI/BOOT/BOOTX64.EFI", 0o644)
    copy_file(efi_a, tree / "EFI/LINUX/linas-a.efi", 0o644)
    copy_file(efi_b, tree / "EFI/LINUX/linas-b.efi", 0o644)
    (tree / "loader/loader.conf").write_text(
        "default linas-a.efi\ntimeout 3\nconsole-mode auto\n")
    (tree / "loader/loader.conf").chmod(0o644)
    return tree


IMMUTABLE_OVERLAY_HOOK = r"""#!/bin/sh
# Managed by LINAS image build. Mounts persistent overlays on the read-only root slot
# from local-bottom (after root is mounted, before switch_root and systemd starts).
set -u

ROOT_TARGET="${rootmnt:-/root}"
DATA_DEV="$(blkid -l -o device -t PARTLABEL=LINAS_DATA 2>/dev/null || true)"
if [ -z "$DATA_DEV" ] || [ ! -b "$DATA_DEV" ]; then
    echo "linas-overlays: LINAS_DATA device missing; root remains read-only without overlays" >&2
    exit 1
fi

EARLY_MNT="/tmp/linas-overlay-data"
mkdir -p "$EARLY_MNT"
if ! mount -t ext4 -o rw,noatime "$DATA_DEV" "$EARLY_MNT"; then
    echo "linas-overlays: failed to mount LINAS_DATA early at $EARLY_MNT" >&2
    rmdir "$EARLY_MNT" 2>/dev/null || true
    exit 1
fi

rc=0
for item in "etc:etc" "var:var" "usr/local:usr-local" "usr/lib/linas:usr-lib-linas"; do
    mp="${item%%:*}"
    tag="${item##*:}"
    upper="$EARLY_MNT/overlay/$tag/upper"
    work="$EARLY_MNT/overlay-work/$tag"
    target="$ROOT_TARGET/$mp"
    mkdir -p "$upper" "$work" "$target"
    chmod 0755 "$upper" "$target" 2>/dev/null || true
    chmod 0700 "$work"
    if mount -t overlay overlay -o "rw,relatime,index=off,lowerdir=$target,upperdir=$upper,workdir=$work" "$target"; then
        echo "linas-overlays: mounted overlay on $target"
    else
        echo "linas-overlays: overlay mount failed on $target" >&2
        rc=1
    fi
done

sync
umount "$EARLY_MNT" || rc=1
rmdir "$EARLY_MNT" 2>/dev/null || true
exit "$rc"
"""


def immutable_initrd(base_initrd: Path) -> Path:
    """Append the local-bottom overlay hook as a self-contained gzip cpio segment.

    Existing installations upgraded via A/B update also get the hook without
    reformatting LINAS_DATA, because the hook creates missing upper/work dirs.
    """
    script_bytes = IMMUTABLE_OVERLAY_HOOK.encode("utf-8")
    archive = (
        _cpio_entry("scripts/local-bottom/linas-overlays", script_bytes, mode=0o100755, ino=1, mtime=0)
        + _cpio_entry("TRAILER!!!", mode=0, ino=0, nlink=1, mtime=0)
    )
    blob = Path(base_initrd).read_bytes() + gzip.compress(archive, compresslevel=9, mtime=0)
    out = BUILD / f"linas-immutable-initrd-{KERNEL_VERSION}.img"
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists() or out.read_bytes() != blob:
        out.write_bytes(blob)
    return out


def build_uki(layout: Layout, slot: str = "a") -> Path:
    role = "root_a" if slot == "a" else "root_b"
    efi = BUILD / f"linas-{slot}.efi"
    # The GPT partition name (PARTLABEL) is stable across every build and install,
    # so this UKI can be published in an online update bundle and booted against an
    # existing disk whose random PARTUUIDs came from an older build. Debian
    # initramfs-tools resolves PARTLABEL=* through blkid (scripts/functions).
    # Root slot is mounted read-only; mutable state lives on /system-data and overlays.
    partlabel = layout.by_role[role]["name"]
    cmdline = (f"root=PARTLABEL={partlabel} rootfstype=ext4 "
               "rootwait ro console=tty0 console=ttyS0,115200n8")
    vmlinuz = kernel_vmlinuz()
    initrd = immutable_initrd(kernel_initrd())
    run(["python3", PKG / "usr/bin/ukify", "build",
         "--stub", PKG / "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
         "--linux", vmlinuz, "--initrd", initrd,
         "--cmdline", cmdline, "--os-release", f"@{EXTRACT / 'os-release'}",
         "--uname", KERNEL_VERSION, "--output", efi])
    # 可选 Secure Boot 签名：提供 db 签名密钥（PEM + 私钥）且 sbsign 可用时自动签名 UKI；未提供时保持未签名行为。
    sb_sign = ROOT / "image" / "keys" / "secureboot"
    sb_cert = sb_sign / "db.crt"
    sb_key = sb_sign / "db.key"
    if sb_cert.is_file() and sb_key.is_file() and shutil.which("sbsign"):
        signed = efi.with_suffix(".signed.efi")
        run(["sbsign", "--key", sb_key, "--cert", sb_cert, "--output", signed, efi])
        signed.replace(efi)
    elif sb_cert.is_file() or sb_key.is_file():
        raise RuntimeError("Secure Boot 证书/私钥必须成对提供")
    return efi


def verify_uki(efi: Path) -> None:
    code = f"""
import pefile, sys
pe = pefile.PE({str(efi)!r})
assert pe.FILE_HEADER.Machine == 0x8664
assert pe.OPTIONAL_HEADER.Subsystem == 10
sections = {{s.Name.rstrip(b'\\0').decode(): s.SizeOfRawData for s in pe.sections}}
for need in ('.linux', '.initrd', '.cmdline', '.osrel', '.uname'):
    assert need in sections and sections[need] > 0, (need, sections)
expected_uname = {KERNEL_VERSION!r}
uname_sections = [s for s in pe.sections if s.Name.rstrip(b'\\0').decode() == '.uname']
assert uname_sections, 'UKI missing .uname section'
uname_raw = uname_sections[0].get_data().rstrip(b'\\0').decode(errors='replace')
assert expected_uname in uname_raw, (expected_uname, uname_raw)
print('UKI sections:', sections)
print('UKI uname:', uname_raw)
"""
    out = run(["python3", "-c", code], capture=True)
    print(out.strip())


def populate_fat(img: Path, tree: Path) -> None:
    env = {"MTOOLS_SKIP_CHECK": "1"}
    # EFI/ 放 systemd-boot 与 A/B 两个 UKI，loader/loader.conf 决定默认启动槽位；
    # 漏拷 loader/ 时 systemd-boot 会在两个 UKI 里自选（实测会选到 linas-b.efi，导致从空 root_b 启动）。
    for sub in ("EFI", "loader"):
        src = tree / sub
        if not src.exists():
            raise RuntimeError(f"ESP tree 缺少目录: {src}")
        run([PKG / "usr/bin/mcopy", "-i", img, "-s", "-p", "-m", str(src), "::/"], env=env)
    out = run([PKG / "usr/bin/mdir", "-i", img, "::/EFI/BOOT", "::/EFI/LINUX", "::/loader"], env=env, capture=True)
    print(out.strip())
    conf = run([PKG / "usr/bin/mtype", "-i", img, "::/loader/loader.conf"], env=env, capture=True)
    if "default linas-a.efi" not in conf:
        raise RuntimeError(f"ESP 缺少默认启动槽位配置 loader/loader.conf: {conf!r}")
    run([PKG / "sbin/fsck.fat", "-n", img])


def write_partition(disk: Path, part: dict, source: Path) -> None:
    offset_mib = part["start"] * 512 // MIB
    size_mib = (part["end"] - part["start"] + 1) * 512 // MIB
    run(["dd", f"if={source}", f"of={disk}", "bs=1M", f"seek={offset_mib}",
         f"count={size_mib}", "conv=notrunc,sparse", "status=none"])


def blkid_at(disk: Path, part: dict, tag: str) -> str:
    offset = part["start"] * 512
    out = run(["blkid", "-p", "-O", str(offset), "-o", "value", "-s", tag, disk], capture=True)
    return out.strip()


def verify_disk(disk: Path, layout: Layout, profile: dict) -> dict:
    validate_gpt(disk, layout)
    report = {}
    expected = {"esp_a": ("vfat", "LINAS_ESP_A"), "esp_b": ("vfat", "LINAS_ESP_B"),
                "root_a": ("ext4", "LINAS_ROOT_A"), "root_b": ("ext4", "LINAS_ROOT_B"),
                "swap": ("swap", "LINAS_SWAP"), "data": ("ext4", "LINAS_DATA")}
    for role, (fstype, label) in expected.items():
        part = layout.by_role[role]
        got_type = blkid_at(disk, part, "TYPE")
        got_label = blkid_at(disk, part, "LABEL")
        if got_type != fstype:
            raise RuntimeError(f"{role}: expected fs {fstype}, got {got_type!r}")
        if got_label != label:
            raise RuntimeError(f"{role}: expected label {label}, got {got_label!r}")
        report[role] = (fstype, label, part["unique"])
        print(f"verified {role}: {fstype} label={label} PARTUUID={part['unique']}")
    partx = run(["partx", "-s", "-g", disk], capture=True)
    for part in layout.parts:
        if part["unique"] not in partx or part["name"] not in partx:
            raise RuntimeError(f"partx did not report partition {part['name']} {part['unique']}:\n{partx}")
    whole = run(["blkid", "-p", "-o", "value", "-s", "PTTYPE", disk], capture=True).strip()
    if whole != "gpt":
        raise RuntimeError(f"whole-disk PTTYPE expected gpt, got {whole!r}")
    required = [
        "/usr/lib/linas/linasd", "/usr/lib/linas/linas-worker", "/usr/lib/linas/linasd-priv", "/usr/lib/linas/linas-tls-init",
        "/usr/lib/linas/linas-firstboot", "/usr/lib/linas/linas-slot-sync",
        "/usr/lib/linas/linas-ups-shutdown", "/etc/smartd.conf",
        "/usr/lib/linas/linas-package-install", "/usr/lib/linas/linas-rollback-finalize",
        "/usr/lib/linas/linas-dns-update", "/usr/bin/linas-dns-update",
        "/usr/bin/linas-rollback-finalize",
        "/usr/lib/systemd/system/linasd.service", "/usr/lib/systemd/system/linasd-priv.service",
        "/usr/lib/systemd/system/linas-worker-backup.service", "/usr/lib/systemd/system/linas-worker-io.service",
        "/usr/lib/systemd/system/linas-core.slice", "/usr/lib/systemd/system/linas-media.slice",
        "/usr/lib/systemd/system/linas-backup.slice", "/usr/lib/systemd/system/linas-jobs.slice", "/usr/lib/systemd/system/linas-apps.slice",
        "/usr/lib/systemd/system/linas-tls-init.service",
        "/usr/lib/systemd/system/linas-firstboot.service",
        "/usr/lib/systemd/system/linas-slot-sync.service",
        "/usr/lib/systemd/system/linas-restore-db.service",
        "/etc/systemd/system/multi-user.target.wants/linas-edac-monitor.service",
        "/etc/systemd/system/multi-user.target.wants/linas-firstboot.service",
        "/etc/systemd/system/multi-user.target.wants/linas-slot-sync.service",
        "/etc/systemd/system/multi-user.target.wants/linasd.service",
        "/etc/systemd/system/multi-user.target.wants/linasd-priv.service",
        "/etc/systemd/system/multi-user.target.wants/linas-worker-backup.service",
        "/etc/systemd/system/multi-user.target.wants/linas-worker-io.service",
        "/etc/systemd/system/multi-user.target.wants/linas-tls-init.service",
        "/etc/systemd/system/multi-user.target.wants/nginx.service",
        "/etc/systemd/system/chrony.service.d/10-linas-highwrite.conf",
        "/etc/systemd/system/nginx.service.d/10-linas-tls.conf",
        "/etc/systemd/system/multi-user.target.wants/chrony.service",
        "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/linas.conf",
        "/etc/nginx/conf.d/linas-apps.conf",
        "/etc/chrony/chrony.conf", "/etc/chrony/chrony.keys",
        "/usr/sbin/chronyd", "/usr/bin/chronyc", "/usr/sbin/nginx",
        "/etc/fstab",
        f"/usr/lib/modules/{KERNEL_VERSION}/extra/zfs.ko",
        f"/usr/lib/modules/{KERNEL_VERSION}/extra/spl.ko",
        "/usr/share/linas/web/index.html", "/usr/share/linas/web/app.js",
        "/usr/share/linas/web/style.css", "/usr/share/linas/web/desktop.js",
        "/usr/share/linas/web/desktop.css",
        "/usr/share/linas/web/media-apps.js", "/usr/share/linas/web/music-app.js",
        "/usr/share/linas/web/media-apps.css",
        "/usr/share/linas/web/fnos.css", "/usr/share/linas/web/fnos-settings.js",
        "/usr/share/linas/web/apps/cinema/index.html",
        "/usr/share/linas/web/apps/photos/index.html",
        "/usr/share/linas/web/apps/music/index.html",
        "/usr/sbin/smbd", "/usr/sbin/exportfs", "/usr/sbin/rpc.nfsd",
        "/usr/sbin/nft", "/usr/sbin/sshd", "/usr/sbin/avahi-daemon",
        "/usr/bin/setfacl", "/usr/bin/rsync", "/usr/bin/targetcli",
        "/usr/lib/systemd/system/linas-webdav.service",
        "/usr/lib/systemd/system/linas-zfs-load.service",
        "/usr/lib/systemd/system/linas-iscsi-load.service",
        "/etc/nginx/conf.d/linas-webdav.conf",
        "/etc/nginx/linas/http-listen.inc", "/etc/nginx/linas/https-listen.inc",
        "/etc/nginx/linas/https-redirect.inc", "/etc/linas/ports.json",
        "/usr/share/backgrounds/linas/linas-night-peaks.jpg",
        "/etc/samba/smb.conf", "/etc/samba/linas/linas.conf",
        "/etc/exports", "/etc/ssh/sshd_config",
        "/etc/dbus-1/system.d/org.linas.Priv1.conf",
        "/etc/linas/update.pub", "/etc/tmpfiles.d/linas.conf",
        "/etc/systemd/system/multi-user.target.wants/linas-iscsi-load.service",
    ]
    if KERNEL_MODE == "linas":
        # 自研内核必须带完整模块树与 depmod 索引（原厂路径由基础 rootfs 自带）
        required.extend([
            f"/usr/lib/modules/{KERNEL_VERSION}/modules.dep",
            f"/usr/lib/modules/{KERNEL_VERSION}/modules.builtin",
        ])
    features = profile.get("features", {})
    optional = {
        "docker": ["/usr/bin/docker", "/usr/sbin/dockerd", "/usr/bin/containerd", "/usr/sbin/runc",
                   "/usr/bin/docker-compose", "/etc/docker/daemon.json",
                   "/etc/systemd/system/multi-user.target.wants/docker.service",
                   "/etc/systemd/system/multi-user.target.wants/containerd.service"],
        "libvirt": ["/usr/sbin/libvirtd", "/usr/bin/qemu-system-x86_64", "/usr/bin/virsh",
                    "/etc/systemd/system/multi-user.target.wants/libvirtd.service"],
        "k3s": ["/usr/local/bin/k3s", "/usr/lib/systemd/system/k3s.service"],
        "vision": ["/usr/bin/tesseract", "/usr/share/tesseract-ocr/5/tessdata/chi_sim.traineddata",
                   "/usr/share/tesseract-ocr/5/tessdata/eng.traineddata"],
        "ffmpeg": ["/usr/bin/ffmpeg"],
        "clamav": ["/usr/sbin/clamd", "/usr/bin/clamscan", "/usr/bin/freshclam",
                   "/etc/clamav/clamd.conf", "/etc/clamav/freshclam.conf",
                   "/etc/systemd/system/multi-user.target.wants/clamav-daemon.service"],
        "aria2": ["/usr/bin/aria2c", "/usr/lib/systemd/system/aria2-linas.service"],
        "minidlna": ["/usr/sbin/minidlnad", "/etc/minidlna.conf"],
        "certbot": ["/usr/bin/certbot", "/usr/share/novnc/vnc.html"],
    }
    for feature, paths in optional.items():
        if features.get(feature, True):
            required.extend(paths)
    # Optional extra daemons installed by the full factory image.
    if profile.get("all_packages"):
        required.extend(["/usr/bin/rclone", "/usr/bin/restic", "/usr/sbin/vsftpd",
                         "/usr/sbin/netatalk", "/usr/sbin/afpd", "/usr/lib/x86_64-linux-gnu/libedit.so.2"])
    for path in required:
        code = f"stat {path}"
        out = run(["debugfs", "-R", code, BUILD / "rootfs.ext4"], capture=True)
        if "Inode:" not in out:
            raise RuntimeError(f"rootfs check missing {path}: {out}")
    return report


def _cpio_entry(name: str, data: bytes = b"", mode: int = 0o100644,
                ino: int = 0, nlink: int = 1, rdevmajor: int = 0, rdevminor: int = 0,
                mtime: int = 0) -> bytes:
    raw = name.encode() + b"\x00"
    header = (b"070701" + b"".join(f"{v:08x}".encode() for v in [
        ino, mode, 0, 0, nlink, mtime, len(data), 0, 0, rdevmajor, rdevminor, len(raw), 0]))
    out = bytearray(header)
    out += raw
    out += b"\x00" * ((-len(out)) % 4)
    out += data
    out += b"\x00" * ((-len(out)) % 4)
    return bytes(out)


INSTALLER_WANTED_MODULES = [
    "loop", "cdrom", "isofs", "overlay", "sr_mod", "sd_mod", "libata", "ata_piix",
    "virtio_pci", "ahci", "libahci", "virtio_scsi", "virtio_blk",
    "nvme", "nvme-core", "usb-common", "usbcore",
    "xhci-hcd", "xhci-pci", "xhci-pci-renesas", "ehci-hcd", "ehci-pci",
    "usb-storage", "uas", "vfat", "fat", "nls_cp437", "nls_ascii", "nls_utf8",
    # LIVE.IMG 是 ext4；缺少 ext4（及其依赖 jbd2/mbcache）时 mount /lower 报 ENODEV；
    # ext4 开启 metadata_csum 时还要通过 crypto API 加载 crc32c 实现，否则报 "Cannot load crc32c driver"。
    "ext4", "crc32c_generic",
]


def plan_installer_modules(dep_text: str, wanted: list[str] | None = None) -> list[str]:
    """由 modules.dep 计算安装器 initrd 需要的模块路径（依赖优先、去重）。

    兼容原厂内核的 .ko.xz 与自研内核的未压缩 .ko。
    """
    wanted = INSTALLER_WANTED_MODULES if wanted is None else wanted
    dep_map: dict[str, list[str]] = {}
    for line in dep_text.splitlines():
        if ":" not in line:
            continue
        mod, deps = line.split(":", 1)
        dep_map[mod.strip()] = [d.strip() for d in deps.split() if d.strip()]
    by_name: dict[str, str] = {}
    for path in dep_map:
        name = Path(path).name
        if name.endswith(".xz"):
            name = name[:-3]
        if name.endswith(".ko"):
            name = name[:-3]
        by_name.setdefault(name, path)
    ordered: list[str] = []
    seen: set[str] = set()

    def add(mod: str) -> None:
        if mod in seen or mod not in dep_map:
            return
        seen.add(mod)
        for dep in dep_map[mod]:
            add(dep)
        ordered.append(mod)

    for name in wanted:
        if name in by_name:
            add(by_name[name])
    return ordered


def read_installer_module(rel_path: str, dump_dir: Path) -> bytes | None:
    """读取单个内核模块内容（.xz 自动解压）；模块不存在返回 None。"""
    if KERNEL_MODE == "linas":
        src = linas_modules_root() / "lib" / "modules" / KERNEL_VERSION / rel_path
        if not src.is_file():
            return None
        raw = src.read_bytes()
    else:
        dump = dump_dir / ("stock-" + Path(rel_path).name)
        if dump.exists():
            dump.unlink()
        subprocess.run(["debugfs", "-R", f"dump /lib/modules/{KERNEL_VERSION}/{rel_path} {dump}",
                        str(CACHE / "debian-rootfs.ext4")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        if not dump.exists() or dump.stat().st_size == 0:
            return None
        raw = dump.read_bytes()
    if rel_path.endswith(".xz"):
        try:
            return lzma.decompress(raw)
        except lzma.LZMAError:
            return raw
    return raw


def build_installer_initrd(dest: Path) -> tuple[Path, list[str]]:
    """Build a tiny busybox initrd that mounts the ISO and switches to the live rootfs."""
    if KERNEL_MODE == "linas":
        modules_dep = (linas_modules_root() / "lib" / "modules" / KERNEL_VERSION
                       / "modules.dep").read_text(encoding="utf-8")
    else:
        modules_dep = subprocess.check_output(
            ["debugfs", "-R", f"cat /lib/modules/{KERNEL_VERSION}/modules.dep",
             str(CACHE / "debian-rootfs.ext4")], text=True, stderr=subprocess.DEVNULL)
    ordered = plan_installer_modules(modules_dep)
    mod_dir = BUILD / "installer-modules"
    if mod_dir.exists():
        shutil.rmtree(mod_dir)
    mod_dir.mkdir(parents=True)
    module_files: list[tuple[str, bytes]] = []
    for mod in ordered:
        content = read_installer_module(mod, mod_dir)
        if content is None:
            continue
        name = Path(mod).name
        if name.endswith(".xz"):
            name = name[:-3]
        module_files.append((name, content))
    insmod_lines = "\n".join(f"/bin/busybox insmod /modules/{name} 2>/dev/null || true"
                             for name, _ in module_files)
    init = f"""#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
{insmod_lines}
i=0
/bin/busybox mkdir -p /cdrom /newroot /lower /overlay /overlay/upper /overlay/work
SRC_DEV=""
try_media() {{
  for dev in /dev/sr* /dev/sd[a-z] /dev/sd[a-z][0-9] /dev/nvme*n1 /dev/nvme*n*p* /dev/vd[a-z] /dev/vd[a-z][0-9] /dev/mmcblk[0-9] /dev/mmcblk[0-9]p*; do
    [ -b "$dev" ] || continue
    if /bin/busybox mount -t iso9660 -o ro "$dev" /cdrom 2>/dev/null || /bin/busybox mount -t vfat -o ro "$dev" /cdrom 2>/dev/null; then
      if [ -f /cdrom/INSTALL/LAYOUT.DAT ]; then
        SRC_DEV="$dev"
        return 0
      fi
      /bin/busybox umount /cdrom 2>/dev/null || true
    fi
  done
  return 1
}}
while ! try_media; do
  i=$((i+1))
  if [ $i -ge 30 ]; then
    /bin/busybox echo "LINAS installer: installation media not found" > /dev/console
    /bin/busybox sh
  fi
  /bin/busybox sleep 1
done
/bin/busybox losetup /dev/loop0 /cdrom/INSTALL/LIVE.IMG
/bin/busybox mount -t ext4 -o ro /dev/loop0 /lower
/bin/busybox mount -t tmpfs -o mode=0755,size=1024m tmpfs /overlay
/bin/busybox mkdir -p /overlay/upper /overlay/work
if ! /bin/busybox mount -t overlay overlay -o lowerdir=/lower,upperdir=/overlay/upper,workdir=/overlay/work /newroot; then
  /bin/busybox echo "LINAS installer: overlay mount failed" > /dev/console
  /bin/busybox mount -t ext4 -o rw /dev/loop0 /newroot
fi
/bin/busybox mkdir -p /newroot/dev /newroot/proc /newroot/sys /newroot/mnt/linas-iso
/bin/busybox mount --bind /cdrom /newroot/mnt/linas-iso
/bin/busybox mount --move /dev /newroot/dev
/bin/busybox mount --move /proc /newroot/proc
/bin/busybox mount --move /sys /newroot/sys
exec /bin/busybox switch_root /newroot /lib/systemd/systemd
"""
    entries: list[bytes] = []
    ino = 1
    for d in ["", "bin", "modules", "dev", "proc", "sys", "cdrom", "newroot", "lower", "overlay"]:
        entries.append(_cpio_entry("." if d == "" else d, mode=0o040755, ino=ino, nlink=2, mtime=0))
        ino += 1
    for n in ["console", "null"]:
        entries.append(_cpio_entry(f"dev/{n}", mode=0o020600, ino=ino, nlink=1,
                                   rdevmajor=5 if n == "console" else 1,
                                   rdevminor=1 if n == "console" else 3, mtime=0))
        ino += 1
    entries.append(_cpio_entry("bin/busybox", (PKG / "usr/bin/busybox").read_bytes(),
                               mode=0o100755, ino=ino, mtime=0)); ino += 1
    entries.append(_cpio_entry("init", init.encode(), mode=0o100755, ino=ino, mtime=0)); ino += 1
    for name, content in module_files:
        entries.append(_cpio_entry(f"modules/{name}", content, mode=0o100644, ino=ino, mtime=0)); ino += 1
    entries.append(_cpio_entry("TRAILER!!!", mode=0, ino=0, nlink=1, mtime=0))
    blob = gzip.compress(b"".join(entries), compresslevel=9, mtime=0)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(blob)
    print(f"installer initrd: {dest.stat().st_size} bytes, {len(module_files)} modules", flush=True)
    return dest, [name for name, _ in module_files]


def build_installer_uki(layout: Layout, initrd: Path) -> Path:
    efi = BUILD / "linas-installer.efi"
    cmdline = "linas.installer=1 console=tty0 console=ttyS0,115200n8"
    run(["python3", PKG / "usr/bin/ukify", "build",
         "--stub", PKG / "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
         "--linux", kernel_vmlinuz(), "--initrd", initrd,
         "--cmdline", cmdline, "--os-release", f"@{EXTRACT / 'os-release'}",
         "--uname", KERNEL_VERSION, "--output", efi])
    verify_uki(efi)
    return efi


def build_live_rootfs(rootfs: Path) -> Path:
    live = BUILD / "live-rootfs.ext4"
    if live.exists():
        live.unlink()
    run(["cp", "--sparse=always", rootfs, live])
    lines: list[str] = []
    for d in ["/opt", "/opt/linas-installer", "/opt/linas-installer/repo"]:
        lines.append(f"mkdir {d}")
    for unit in ["linasd.service", "linas-cinema.service", "linas-photos.service", "linas-music.service", "linasd-priv.service", "linas-worker-backup.service", "linas-worker-io.service", "linas-tls-init.service",
                 "linas-firstboot.service", "linas-slot-sync.service", "linas-zfs-load.service",
                 "linas-webdav.service", "linas-iscsi-load.service", "nginx.service",
                 "chrony.service", "smbd.service", "nmbd.service", "nfs-server.service",
                 "avahi-daemon.service", "ssh.service", "nftables.service"]:
        lines.append(f"rm /etc/systemd/system/multi-user.target.wants/{unit}")
    live_fstab = BUILD / "live-fstab"
    live_fstab.write_text("# LINAS live installer root; target fstab is written by the installer.\n")
    lines += ["rm /etc/fstab", f"write {live_fstab} /etc/fstab",
              "sif /etc/fstab mode 0100644", "sif /etc/fstab uid 0", "sif /etc/fstab gid 0"]
    def add_file(src: Path, dst: str, mode: int) -> None:
        lines.extend([f"write {src} {dst}", f"sif {dst} mode 0{mode:o}", f"sif {dst} uid 0", f"sif {dst} gid 0"])
    add_file(IMAGE_DIR / "installer/installer.py", "/opt/linas-installer/installer.py", 0o100755)
    add_file(IMAGE_DIR / "installer/ui.html", "/opt/linas-installer/ui.html", 0o100644)
    add_file(IMAGE_DIR / "installer/mount-source.sh",
             "/opt/linas-installer/mount-source.sh", 0o100755)
    add_file(IMAGE_DIR / "installer/linas-installer.service",
             "/usr/lib/systemd/system/linas-installer.service", 0o100644)
    lines += ["symlink /etc/systemd/system/multi-user.target.wants/linas-installer.service /usr/lib/systemd/system/linas-installer.service"]
    pkg_dir = OUT / "packages"
    if not (pkg_dir / "index.json").is_file():
        raise RuntimeError("signed runtime package repo missing; run image/build_runtime_packages.py first")
    for item in pkg_dir.iterdir():
        if item.is_file():
            dst = f"/opt/linas-installer/repo/{item.name}"
            add_file(item, dst, 0o100644)
    cmds = BUILD / "debugfs-live.cmds"
    cmds.write_text("\n".join(lines) + "\n")
    proc = subprocess.run(["debugfs", "-w", "-f", str(cmds), str(live)], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (BUILD / "debugfs-live.log").write_text(proc.stdout)
    if proc.returncode != 0:
        raise RuntimeError("live rootfs injection failed:\n" + proc.stdout[-2000:])
    e2fsck_fix(live)
    # 默认 1664M 给离线组件仓库留余量；内置 Docker 后根分区按需扩到最小可用尺寸，
    # LIVE.IMG 以原始 ext4 计入 ISO（不再受 2 GiB 单文件上限约束）。
    import re as _re
    size_mib = 1664
    for _ in range(3):
        proc = subprocess.run(["resize2fs", str(live), f"{size_mib}M"], capture_output=True, text=True)
        if proc.returncode == 0:
            break
        m = _re.search(r"minimum \((\d+)\)", (proc.stderr or "") + (proc.stdout or ""))
        if not m:
            raise RuntimeError(f"live rootfs resize2fs failed: {proc.stderr or proc.stdout}")
        size_mib = (int(m.group(1)) * 4) // 1024 + 64
    run(["resize2fs", str(live), f"{size_mib}M"])
    run(["truncate", "-s", f"{size_mib}M", live])
    e2fsck_fix(live)
    print(f"live rootfs ready: {live.stat().st_size // MIB} MiB", flush=True)
    return live


def verify_installer_iso(iso: Path, expected: dict[str, int]) -> None:
    """ISO 目录项必须把每个载荷写成文件记录（不能退化成指向父目录的目录项）。"""
    import sys
    sys.path.insert(0, str(IMAGE_DIR))
    from iso9660 import list_iso_files
    entries = list_iso_files(iso)
    for path, size in expected.items():
        ent = entries.get(path)
        if ent is None or ent["is_dir"] or ent["size"] != size:
            raise RuntimeError(f"ISO 目录项校验失败: {path} -> {ent}，期望文件大小 {size}")
    extents = [entries[p]["extent"] for p in expected]
    if len(set(extents)) != len(extents) or 0 in extents:
        raise RuntimeError(f"ISO 文件数据区 LBA 异常: {extents}")


def build_installer_iso(layout: Layout, fs_uuids: dict, rootfs: Path, esp_a: Path, overlay: Path, version: str = "0.1.0") -> Path:
    import sys
    sys.path.insert(0, str(IMAGE_DIR))
    from iso9660 import build_iso
    initrd, modules = build_installer_initrd(BUILD / "installer-initrd.img.gz")
    installer_uki = build_installer_uki(layout, initrd)
    print("installer UKI bytes:", installer_uki.stat().st_size, "modules:", ",".join(modules), flush=True)
    if installer_uki.stat().st_size > 0xFFFF * 512:
        raise RuntimeError("installer UKI exceeds El Torito 16-bit sector count limit")
    live = build_live_rootfs(rootfs)
    layout_doc = {
        "version": 2, "disk_guid": layout.disk_guid, "total_bytes": layout.total_bytes,
        "parts": [{"name": p["name"], "role": p["role"], "start": p["start"],
                   "end": p["end"], "unique": p["unique"], "type": p["type"]} for p in layout.parts],
        "fs_uuids": fs_uuids, "min_bytes": TARGET_MIN_BYTES,
        "target_fstab": target_fstab_text(layout),
        "target_wants": target_wants(overlay),
    }
    # UEFI El Torito 引导映像必须是 FAT 文件系统映像（不能直接用裸 PE UKI，否则 OVMF 报 Not Found）。
    efiboot_fat = BUILD / "installer-efiboot.fat"
    efiboot_tree = BUILD / "installer-efiboot-tree"
    if efiboot_tree.exists():
        shutil.rmtree(efiboot_tree)
    (efiboot_tree / "EFI" / "BOOT").mkdir(parents=True)
    shutil.copyfile(installer_uki, efiboot_tree / "EFI" / "BOOT" / "BOOTX64.EFI")
    if efiboot_fat.exists():
        efiboot_fat.unlink()
    run(["truncate", "-s", "24M", efiboot_fat])
    mkfs_fat = shutil.which("mkfs.fat") or str(PKG / "sbin/mkfs.vfat")
    # UEFI El Torito 无仿真模式以光驱 2048 字节块读取，FAT 逻辑扇区必须为 2048
    run([mkfs_fat, "-F", "16", "-S", "2048", "-s", "1", "-n", "EFIBOOT", str(efiboot_fat)])
    run([PKG / "usr/bin/mcopy", "-i", efiboot_fat, "-s", "-p", "-m",
         efiboot_tree / "EFI", "::/"], env={"MTOOLS_SKIP_CHECK": "1"})
    run([PKG / "sbin/fsck.fat", "-n", efiboot_fat])

    iso = OUT / f"linas-{version}-amd64-installer.iso"
    if iso.exists():
        iso.unlink()
    layout_bytes = json.dumps(layout_doc, indent=2).encode()
    build_iso(iso, {
        "/EFI/BOOT/BOOTX64.EFI": installer_uki,
        "/INSTALL/LIVE.IMG": live,
        "/INSTALL/ESP.FAT": esp_a,
        "/INSTALL/LAYOUT.DAT": layout_bytes,
    }, boot_image=efiboot_fat)
    verify_installer_iso(iso, {
        "/EFI/BOOT/BOOTX64.EFI": installer_uki.stat().st_size,
        "/INSTALL/LIVE.IMG": live.stat().st_size,
        "/INSTALL/ESP.FAT": esp_a.stat().st_size,
        "/INSTALL/LAYOUT.DAT": len(layout_bytes),
    })
    sha = sha256_file(iso)
    (OUT / f"linas-{version}-amd64-installer.iso.sha256").write_text(f"{sha}  {iso.name}\n")
    print("INSTALLER ISO:", iso, iso.stat().st_size, "bytes")
    print("INSTALLER ISO SHA256:", sha)
    return iso


def build_update_bundle(rootfs: Path, efi_a: Path, efi_b: Path, version: str,
                         channel: str = "stable", notes: str = "") -> Path:
    """Create the signed online-update payload consumed by /api/v1/updates/download."""
    bundle = OUT / "updates" / version
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True)
    key = ROOT / "image/keys/update.key"
    pub = ROOT / "image/keys/update.pub"
    if not key.is_file() or not pub.is_file():
        raise RuntimeError(f"update signing keys missing: {key} / {pub}")
    root_zst = bundle / f"linas-rootfs-{version}.ext4.zst"
    run(["zstd", "-T0", "-12", "-q", "-f", "-o", str(root_zst), str(rootfs)])
    uki_a_name = f"linas-a-{version}.efi"
    uki_b_name = f"linas-b-{version}.efi"
    copy_file(efi_a, bundle / uki_a_name, 0o644)
    copy_file(efi_b, bundle / uki_b_name, 0o644)
    manifest = {
        "format": 2,
        "version": version,
        "channel": channel,
        "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "notes": notes,
        "root_image": root_zst.name,
        "root_image_compression": "zstd",
        "root_image_sha256": sha256_file(root_zst),
        "root_image_size": root_zst.stat().st_size,
        "root_image_raw": "rootfs.ext4",
        "root_image_raw_sha256": sha256_file(rootfs),
        "root_image_raw_size": rootfs.stat().st_size,
        "uki": {
            "A": {"file": uki_a_name, "sha256": sha256_file(bundle / uki_a_name),
                  "size": (bundle / uki_a_name).stat().st_size},
            "B": {"file": uki_b_name, "sha256": sha256_file(bundle / uki_b_name),
                  "size": (bundle / uki_b_name).stat().st_size},
        },
    }
    manifest_path = bundle / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    raw_sig = bundle / "manifest.sig.raw"
    run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin",
         "-in", str(manifest_path), "-out", str(raw_sig)])
    run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin",
         "-in", str(manifest_path), "-sigfile", str(raw_sig)])
    (bundle / "manifest.sig").write_text(base64.b64encode(raw_sig.read_bytes()).decode() + "\n")
    raw_sig.unlink()
    print("UPDATE BUNDLE:", bundle, "size", root_zst.stat().st_size, "bytes raw", rootfs.stat().st_size)
    print("UPDATE MANIFEST SHA256:", sha256_file(manifest_path))
    return bundle


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["minimal", "full"], default="minimal",
                        help="minimal = lean NAS system (default, 16 GiB compact layout); full = offline factory image")
    parser.add_argument("--layout", choices=["compact", "factory"], default=None,
                        help="compact = small system disk (16 GiB default, target >=16GB); factory = 32 GiB six-partition test image")
    parser.add_argument("--size-gib", type=int, default=None,
                        help="raw layout size in GiB (compact >= 14, factory >= 24; installer fits nominal 16GB disks)")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--no-compress", action="store_true")
    parser.add_argument("--iso", action="store_true",
                        help="also build the UEFI ISO installer image (live environment + disk selection UI)")
    parser.add_argument("--version", default=None,
                        help="release version written to /etc/linas-release and output filenames")
    parser.add_argument("--channel", default="stable", choices=["stable", "beta"],
                        help="update manifest channel when --update-bundle is used")
    parser.add_argument("--update-bundle", action="store_true",
                        help="also build the signed A/B online update bundle under image/out/updates/<version>")
    parser.add_argument("--release-notes", default="")
    parser.add_argument("--kernel", choices=["linas", "debian"], default="linas",
                        help="linas = self-maintained kernel from kernel/ (default); debian = stock Debian kernel fallback")
    args = parser.parse_args()
    select_kernel(args.kernel)
    print(f"kernel mode={KERNEL_MODE} release={KERNEL_VERSION}", flush=True)
    version = args.version
    if not version:
        cargo = (ROOT / "Cargo.toml").read_text()
        m = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
        version = m.group(1) if m else "0.1.0"
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}", version):
        raise SystemExit(f"invalid version: {version}")
    profile = load_profile(args.profile)
    layout_mode = args.layout or ("factory" if args.profile == "full" else "compact")
    if args.profile == "full" and layout_mode != "factory":
        raise SystemExit("full profile requires --layout factory (8 GiB reserved root slots)")
    size_gib = args.size_gib if args.size_gib is not None else (32 if layout_mode == "factory" else 16)
    BUILD.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    ensure_base()
    ensure_tools()
    if not args.skip_build:
        build_release()

    layout = Layout(size_gib, layout_mode)
    fs_uuids = {
        "root_a": str(uuid.uuid4()),
        "root_b": str(uuid.uuid4()),
        "data": str(uuid.uuid4()),
        "swap": str(uuid.uuid4()),
        "esp_a_bit": uuid.uuid4().hex[:8].upper(),
        "esp_b_bit": uuid.uuid4().hex[:8].upper(),
    }
    # Persist the chosen identities for auditability.
    (BUILD / "layout.txt").write_text(
        f"disk_guid={layout.disk_guid}\n" +
        "".join(f"{p['name']} start={p['start']} end={p['end']} unique={p['unique']} type={p['type']}\n"
                for p in layout.parts) +
        "".join(f"fs_{k}={v}\n" for k, v in fs_uuids.items())
    )
    efi_a = build_uki(layout, "a")
    efi_b = build_uki(layout, "b")
    verify_uki(efi_a)
    verify_uki(efi_b)
    overlay, attrs, extra = stage_overlay(layout, fs_uuids, profile, version)
    verify_staged_systemd_units(overlay)
    rootfs = build_rootfs(layout, overlay, attrs, extra, fs_uuids["root_a"])
    data_fs = build_data_fs(layout, fs_uuids["data"])
    others = build_other_fs(layout, fs_uuids)
    esp_tree = build_esp_tree(layout, efi_a, efi_b)
    populate_fat(others["esp_a"], esp_tree)
    populate_fat(others["esp_b"], esp_tree)

    disk = BUILD / "linas.img"
    if disk.exists():
        disk.unlink()
    write_gpt(disk, layout)
    parts = layout.by_role
    write_partition(disk, parts["esp_a"], others["esp_a"])
    write_partition(disk, parts["esp_b"], others["esp_b"])
    write_partition(disk, parts["root_a"], rootfs)
    write_partition(disk, parts["root_b"], others["root_b"])
    write_partition(disk, parts["swap"], others["swap"])
    write_partition(disk, parts["data"], data_fs)
    report = verify_disk(disk, layout, profile)

    suffix = f"{args.profile}-{size_gib}g" if args.profile != "full" or layout_mode != "factory" else f"{size_gib}g"
    out_base = OUT / f"linas-{version}-amd64-{suffix}"
    raw_sha = sha256_file(disk)
    lines = [f"raw_sha256={raw_sha}", f"raw_bytes={layout.total_bytes}", f"disk_guid={layout.disk_guid}",
             f"kernel_mode={KERNEL_MODE}", f"kernel_release={KERNEL_VERSION}"]
    for p in layout.parts:
        lines.append(f"partition {p['name']} start_lba={p['start']} end_lba={p['end']} "
                     f"partuuid={p['unique']} role={p['role']}")
    lines += [f"filesystem {k}={v}" for k, v in fs_uuids.items()]
    (OUT / (out_base.name + ".manifest.txt")).write_text("\n".join(lines) + "\n")
    print("RAW SHA256:", raw_sha)
    if not args.no_compress:
        gz = OUT / f"{out_base.name}.img.gz"
        if gz.exists():
            gz.unlink()
        print("+ gzip -1 raw image -> " + str(gz), flush=True)
        with gz.open("wb") as out_handle:
            subprocess.run(["gzip", "-1", "-c", str(disk)], stdout=out_handle, check=True)
        gz_sha = sha256_file(gz)
        (OUT / (out_base.name + ".img.gz.sha256")).write_text(f"{gz_sha}  {gz.name}\n")
        (OUT / (out_base.name + ".img.sha256")).write_text(f"{raw_sha}  {out_base.name}.img\n")
        print("IMAGE:", gz, gz.stat().st_size, "bytes")
        print("IMAGE SHA256:", gz_sha)
    else:
        raw_out = OUT / f"{out_base.name}.img"
        if raw_out.exists():
            raw_out.unlink()
        run(["cp", "--sparse=always", disk, raw_out])
        (OUT / (out_base.name + ".img.sha256")).write_text(f"{raw_sha}  {out_base.name}.img\n")
        print("IMAGE:", raw_out, raw_out.stat().st_size, "bytes")
    if args.iso:
        build_installer_iso(layout, fs_uuids, rootfs, others["esp_a"], overlay, version)
    if args.update_bundle:
        build_update_bundle(rootfs, efi_a, efi_b, version, args.channel, args.release_notes)
    print("DONE")


if __name__ == "__main__":
    main()
