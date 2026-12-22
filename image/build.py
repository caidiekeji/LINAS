#!/usr/bin/env python3
"""Build a flashable LINAS x86_64 disk image (GPT + ESP + A/B ext4 + data + swap).

The build runs unprivileged: filesystems are populated with debugfs/mke2fs and
FAT images with mtools, then written into a sparse raw disk with a GPT written
in pure Python. Output: image/out/linas-<version>-amd64-<size>g.img.gz
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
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
KERNEL_VERSION = "6.12.122+deb13-amd64"
ZFS_MODULES = CACHE / "zfs-modules" / KERNEL_VERSION
DEBIAN_TAR_URL = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-amd64.tar.xz"
DEBIAN_TAR_SHA256 = "2de70a363af2782c9cf20dc27ac7c21260093ae7f1bbddd8bd08a06104f21e54"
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
        run(["dd", "if", disk_raw, "of", rootfs, "bs=1M", f"skip={skip_mib}",
             f"count={count_mib}", "status=none"])
    EXTRACT.mkdir(parents=True, exist_ok=True)
    artifacts = {
        f"_boot_vmlinuz-{KERNEL_VERSION}": f"/boot/vmlinuz-{KERNEL_VERSION}",
        f"_boot_initrd.img-{KERNEL_VERSION}": f"/boot/initrd.img-{KERNEL_VERSION}",
        "os-release": "/usr/lib/os-release",
        "_etc_passwd": "/etc/passwd",
        "_etc_group": "/etc/group",
        "_etc_shadow": "/etc/shadow",
        "_etc_gshadow": "/etc/gshadow",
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
    if not (PKG / "usr/bin/ukify").exists() or not (PKG / "sbin/mkfs.vfat").exists():
        if PKG.exists():
            shutil.rmtree(PKG)
        PKG.mkdir(parents=True)
        for filename, _ in DEBS:
            run(["dpkg-deb", "-x", debs / filename, PKG])
    for required in ["usr/bin/ukify", "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
                     "sbin/mkfs.vfat", "usr/bin/mcopy", "usr/bin/mdir", "sbin/fsck.fat"]:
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
    env = {
        "CARGO_HOME": "/home/user/.cargo",
        "RUSTUP_HOME": "/home/user/.rustup",
        "PATH": "/home/user/.cargo/bin:" + os.environ.get("PATH", ""),
    }
    run(["cargo", "build", "--release", "-p", "linasd", "-p", "linasd-priv"], env=env)
    for binary in ["linasd", "linasd-priv"]:
        if not (ROOT / "target/release" / binary).exists():
            raise RuntimeError(f"release binary missing: {binary}")


class Layout:
    def __init__(self, size_gib: int, preset: str = "factory"):
        self.total_bytes = size_gib * GIB
        self.total_sectors = self.total_bytes // 512
        self.preset = preset
        if preset == "compact":
            if size_gib < 8:
                raise SystemExit("compact layout requires at least 8 GiB")
            esp_size, root_size, swap_size = 256 * MIB, 3 * GIB, 256 * MIB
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
    for user in ["linas", "_chrony", "avahi", "statd", "_rpc", "libvirt-qemu", "sshd", "clamav", "minidlna"]:
        shadow = ensure_line(shadow, user, f"{user}:*:20000:0:99999:7:::")
        gshadow = ensure_line(gshadow, user, f"{user}:!::")
    for gname in ["sambashare", "docker", "libvirt", "libvirt-qemu", "avahi", "statd", "_rpc", "linas", "_chrony", "clamav", "minidlna"]:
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


def stage_overlay(layout: Layout, fs_uuids: dict[str, str], profile: dict) -> tuple[Path, dict, dict]:
    overlay = BUILD / "overlay"
    if overlay.exists():
        shutil.rmtree(overlay)
    overlay.mkdir(parents=True)

    features = profile.get("features", {})
    extract_packages(overlay, profile)

    # Binaries and systemd/dbus integration.
    for name, src, mode in [
        ("linasd", ROOT / "target/release/linasd", 0o755),
        ("linasd-priv", ROOT / "target/release/linasd-priv", 0o755),
        ("linas-tls-init", ROOT / "packaging/linas-tls-init", 0o755),
        ("linas-webdav", ROOT / "packaging/linas-webdav", 0o755),
        ("linas-iscsi-init", ROOT / "packaging/linas-iscsi-init", 0o755),
    ]:
        copy_file(src, overlay / "usr/lib/linas" / name, mode)
    for unit, src in [
        ("linasd.service", ROOT / "packaging/systemd/linasd.service"),
        ("linasd-priv.service", ROOT / "packaging/systemd/linasd-priv.service"),
        ("linas-tls-init.service", ROOT / "packaging/systemd/linas-tls-init.service"),
        ("linas-zfs-load.service", ROOT / "packaging/systemd/linas-zfs-load.service"),
        ("linas-webdav.service", ROOT / "packaging/systemd/linas-webdav.service"),
        ("aria2-linas.service", ROOT / "packaging/systemd/aria2-linas.service"),
        ("linas-iscsi-load.service", ROOT / "packaging/systemd/linas-iscsi-load.service"),
    ]:
        copy_file(src, overlay / "usr/lib/systemd/system" / unit, 0o644)
    copy_file(ROOT / "packaging/dbus/org.linas.Priv1.conf",
              overlay / "etc/dbus-1/system.d/org.linas.Priv1.conf", 0o644)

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
        "    access_log /var/log/nginx/access.log;\n"
        "    client_body_temp_path /var/lib/nginx/body;\n"
        "    proxy_temp_path /var/lib/nginx/proxy;\n"
        "    fastcgi_temp_path /var/lib/nginx/fastcgi;\n"
        "    uwsgi_temp_path /var/lib/nginx/uwsgi;\n"
        "    scgi_temp_path /var/lib/nginx/scgi;\n"
        "    include /etc/nginx/conf.d/linas.conf;\n"
        "    include /etc/nginx/conf.d/linas-proxy.conf;\n"
        "}\n"
    )
    (overlay / "etc/nginx/nginx.conf").chmod(0o644)
    copy_file(ROOT / "packaging/nginx/linas.conf", overlay / "etc/nginx/conf.d/linas.conf", 0o644)
    (overlay / "etc/nginx/linas").mkdir(parents=True, exist_ok=True)
    (overlay / "etc/nginx/linas/http-listen.inc").write_text("listen 7666 default_server;\nlisten [::]:7666 default_server;\n")
    (overlay / "etc/nginx/linas/https-listen.inc").write_text("listen 8666 ssl default_server;\nlisten [::]:8666 ssl default_server;\n")
    (overlay / "etc/nginx/linas/https-redirect.inc").write_text("return 308 https://$host:8666$request_uri;\n")
    for inc in ["http-listen.inc", "https-listen.inc", "https-redirect.inc"]:
        (overlay / "etc/nginx/linas" / inc).chmod(0o644)
    (overlay / "etc/linas").mkdir(parents=True, exist_ok=True)
    (overlay / "etc/linas/ports.json").write_text('{"http_port":7666,"https_port":8666}')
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
        f"d /run/linas 0750 {LINAS_UID} {LINAS_GID} -\n")
    (overlay / "etc/tmpfiles.d/linas.conf").chmod(0o644)
    sshd_default = overlay / "usr/share/openssh/sshd_config"
    copy_file(sshd_default, overlay / "etc/ssh/sshd_config", 0o644)
    (overlay / "etc/ssh/sshd_config.d/linas.conf").write_text(
        "# Managed by LINAS. Do not edit.\n")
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
    (overlay / "etc/fstab").write_text(
        f"PARTUUID={layout.by_role['root_a']['unique']} / ext4 rw,noatime,errors=remount-ro 0 1\n"
        f"PARTUUID={layout.by_role['data']['unique']} /system-data ext4 rw,noatime 0 2\n"
        f"PARTUUID={layout.by_role['swap']['unique']} none swap sw 0 0\n"
        f"PARTUUID={layout.by_role['esp_a']['unique']} /boot/efi vfat rw,umask=077 0 2\n"
    )
    for name, mode in [
        ("etc/hostname", 0o644), ("etc/hosts", 0o644), ("etc/machine-id", 0o444),
        ("etc/timezone", 0o644), ("etc/fstab", 0o644),
    ]:
        (overlay / name).chmod(mode)

    # Runtime directories and enablement symlinks.
    for d in [
        "system-data", "etc/nginx/tls", "var/log/nginx", "var/lib/nginx/body",
        "var/lib/nginx/proxy", "var/lib/nginx/fastcgi", "var/lib/nginx/uwsgi",
        "var/lib/nginx/scgi", "var/lib/chrony", "var/log/chrony",
        "etc/wireguard", "etc/samba/linas", "var/lib/linas-samba/private",
        "var/lib/linas-samba/state", "var/lib/linas-samba/cache",
        "var/lib/linas-samba/lock", "var/log/samba", "etc/exports.d",
        "etc/docker", "etc/avahi/services", "etc/ssh/sshd_config.d",
        "etc/systemd/system/multi-user.target.wants",
        "etc/systemd/system/sockets.target.wants",
        "etc/clamav", "etc/linas", "etc/target", "var/lib/clamav", "var/log/clamav",
        "var/lib/minidlna", "var/cache/minidlna", "var/www/linas-acme/.well-known/acme-challenge",
        "run/linas",
    ]:
        (overlay / d).mkdir(parents=True, exist_ok=True)
    wants = overlay / "etc/systemd/system/multi-user.target.wants"
    optional_units = {
        "docker.service": "docker", "docker.socket": "docker",
        "libvirtd.service": "libvirt", "aria2-linas.service": "aria2",
        "clamav-daemon.service": "clamav",
    }
    base_units = [
        "linasd.service", "linasd-priv.service", "linas-tls-init.service",
        "linas-zfs-load.service", "linas-webdav.service", "nginx.service",
        "chrony.service", "smbd.service", "nmbd.service", "nfs-server.service",
        "avahi-daemon.service", "ssh.service", "nftables.service",
        "linas-iscsi-load.service",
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
        "/etc/clamav": (0, 0, 0o755),
        "/etc/clamav/clamd.conf": (0, 0, 0o644),
        "/etc/clamav/freshclam.conf": (0, 0, 0o644),
        "/etc/linas": (0, 0, 0o755),
        "/etc/linas/update.pub": (0, 0, 0o644),
        "/etc/linas/ports.json": (0, 0, 0o600),
        "/etc/target": (0, 0, 0o700),
        "/var/lib/clamav": (CLAMAV_UID, CLAMAV_GID, 0o750),
        "/var/log/clamav": (CLAMAV_UID, CLAMAV_GID, 0o750),
        "/var/lib/minidlna": (MINIDLNA_UID, MINIDLNA_GID, 0o750),
        "/var/cache/minidlna": (MINIDLNA_UID, MINIDLNA_GID, 0o750),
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
    cmds = BUILD / "debugfs-data.cmds"
    cmds.write_text(
        f"sif / mode 040750\nsif / uid {LINAS_UID}\nsif / gid {LINAS_GID}\n"
        f"mkdir /keys\nsif /keys mode 040700\nsif /keys uid {LINAS_UID}\nsif /keys gid {LINAS_GID}\n"
        f"mkdir /avatars\nsif /avatars mode 040750\nsif /avatars uid {LINAS_UID}\nsif /avatars gid {LINAS_GID}\n"
        f"mkdir /backups\nsif /backups mode 040750\nsif /backups uid {LINAS_UID}\nsif /backups gid {LINAS_GID}\n"
        "mkdir /docker\nsif /docker mode 040711\nsif /docker uid 0\nsif /docker gid 0\n"
        "mkdir /libvirt\nsif /libvirt mode 040755\nsif /libvirt uid 0\nsif /libvirt gid 0\n"
        "mkdir /libvirt/images\nsif /libvirt/images mode 040755\nsif /libvirt/images uid 0\nsif /libvirt/images gid 0\n"
        f"mkdir /cache\nsif /cache mode 040750\nsif /cache uid {LINAS_UID}\nsif /cache gid {LINAS_GID}\n"
        f"mkdir /downloads\nsif /downloads mode 040750\nsif /downloads uid {LINAS_UID}\nsif /downloads gid {LINAS_GID}\n"
        f"mkdir /updates\nsif /updates mode 040750\nsif /updates uid {LINAS_UID}\nsif /updates gid {LINAS_GID}\n"
        f"mkdir /compose\nsif /compose mode 040750\nsif /compose uid {LINAS_UID}\nsif /compose gid {LINAS_GID}\n"
        f"mkdir /isos\nsif /isos mode 040750\nsif /isos uid {LINAS_UID}\nsif /isos gid {LINAS_GID}\n"
        f"mkdir /quarantine\nsif /quarantine mode 040750\nsif /quarantine uid {LINAS_UID}\nsif /quarantine gid {LINAS_GID}\n"
        f"mkdir /iscsi\nsif /iscsi mode 040750\nsif /iscsi uid {LINAS_UID}\nsif /iscsi gid {LINAS_GID}\n"
        "mkdir /libvirt/images/isos\nsif /libvirt/images/isos mode 040755\nsif /libvirt/images/isos uid 0\nsif /libvirt/images/isos gid 0\n"
    )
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


def build_esp_tree(layout: Layout, efi: Path) -> Path:
    tree = BUILD / "esp-tree"
    if tree.exists():
        shutil.rmtree(tree)
    (tree / "EFI/BOOT").mkdir(parents=True)
    (tree / "EFI/LINUX").mkdir(parents=True)
    copy_file(efi, tree / "EFI/BOOT/BOOTX64.EFI", 0o644)
    copy_file(efi, tree / "EFI/LINUX/linas-a.efi", 0o644)
    return tree


def build_uki(layout: Layout) -> Path:
    efi = BUILD / "linas.efi"
    cmdline = (f"root=PARTUUID={layout.by_role['root_a']['unique']} rootfstype=ext4 "
               "rootwait rw console=tty0 console=ttyS0,115200n8")
    vmlinuz = EXTRACT / f"_boot_vmlinuz-{KERNEL_VERSION}"
    initrd = EXTRACT / f"_boot_initrd.img-{KERNEL_VERSION}"
    run(["python3", PKG / "usr/bin/ukify", "build",
         "--stub", PKG / "usr/lib/systemd/boot/efi/linuxx64.efi.stub",
         "--linux", vmlinuz, "--initrd", initrd,
         "--cmdline", cmdline, "--os-release", f"@{EXTRACT / 'os-release'}",
         "--uname", KERNEL_VERSION, "--output", efi])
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
print('UKI sections:', sections)
"""
    out = run(["python3", "-c", code], capture=True)
    print(out.strip())


def populate_fat(img: Path, tree: Path) -> None:
    env = {"MTOOLS_SKIP_CHECK": "1"}
    run([PKG / "usr/bin/mcopy", "-i", img, "-s", "-p", "-m", tree / "EFI", "::/"], env=env)
    out = run([PKG / "usr/bin/mdir", "-i", img, "::/EFI/BOOT", "::/EFI/LINUX"], env=env, capture=True)
    print(out.strip())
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
        "/usr/lib/linas/linasd", "/usr/lib/linas/linasd-priv", "/usr/lib/linas/linas-tls-init",
        "/usr/lib/systemd/system/linasd.service", "/usr/lib/systemd/system/linasd-priv.service",
        "/usr/lib/systemd/system/linas-tls-init.service",
        "/etc/systemd/system/multi-user.target.wants/linasd.service",
        "/etc/systemd/system/multi-user.target.wants/linasd-priv.service",
        "/etc/systemd/system/multi-user.target.wants/linas-tls-init.service",
        "/etc/systemd/system/multi-user.target.wants/nginx.service",
        "/etc/systemd/system/multi-user.target.wants/chrony.service",
        "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/linas.conf",
        "/etc/chrony/chrony.conf", "/etc/chrony/chrony.keys",
        "/usr/sbin/chronyd", "/usr/bin/chronyc", "/usr/sbin/nginx",
        "/etc/fstab",
        "/usr/lib/modules/6.12.122+deb13-amd64/extra/zfs.ko",
        "/usr/lib/modules/6.12.122+deb13-amd64/extra/spl.ko",
        "/usr/share/linas/web/index.html", "/usr/share/linas/web/app.js",
        "/usr/share/linas/web/style.css", "/usr/share/linas/web/desktop.js",
        "/usr/share/linas/web/desktop.css",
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
    features = profile.get("features", {})
    optional = {
        "docker": ["/usr/bin/docker", "/usr/sbin/dockerd", "/usr/bin/docker-compose", "/etc/docker/daemon.json",
                   "/etc/systemd/system/multi-user.target.wants/docker.service"],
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["minimal", "full"], default="minimal",
                        help="minimal = lean NAS system (default, 8 GiB compact); full = offline factory image")
    parser.add_argument("--layout", choices=["compact", "factory"], default=None,
                        help="compact = small system disk; factory = 32 GiB six-partition test image")
    parser.add_argument("--size-gib", type=int, default=None)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--no-compress", action="store_true")
    args = parser.parse_args()
    profile = load_profile(args.profile)
    layout_mode = args.layout or ("factory" if args.profile == "full" else "compact")
    if args.profile == "full" and layout_mode != "factory":
        raise SystemExit("full profile requires --layout factory (8 GiB reserved root slots)")
    size_gib = args.size_gib if args.size_gib is not None else (32 if layout_mode == "factory" else 8)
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
    efi = build_uki(layout)
    verify_uki(efi)
    overlay, attrs, extra = stage_overlay(layout, fs_uuids, profile)
    rootfs = build_rootfs(layout, overlay, attrs, extra, fs_uuids["root_a"])
    data_fs = build_data_fs(layout, fs_uuids["data"])
    others = build_other_fs(layout, fs_uuids)
    esp_tree = build_esp_tree(layout, efi)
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
    out_base = OUT / f"linas-0.1.0-amd64-{suffix}"
    raw_sha = sha256_file(disk)
    lines = [f"raw_sha256={raw_sha}", f"raw_bytes={layout.total_bytes}", f"disk_guid={layout.disk_guid}"]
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
    print("DONE")


if __name__ == "__main__":
    main()
