#!/usr/bin/env python3
"""Build a flashable LINAS x86_64 disk image (GPT + ESP + A/B ext4 + data + swap).

The build runs unprivileged: filesystems are populated with debugfs/mke2fs and
FAT images with mtools, then written into a sparse raw disk with a GPT written
in pure Python. Output: image/out/linas-<version>-amd64-<size>g.img.gz
"""
from __future__ import annotations

import argparse
import hashlib
import os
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
TOOLS = CACHE / "tools"
PKG = TOOLS / "pkgroot"
EXTRACT = CACHE / "extract"

KERNEL_VERSION = "6.12.122+deb13-amd64"
DEBIAN_TAR_URL = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-amd64.tar.xz"
DEBIAN_TAR_SHA256 = "2de70a363af2782c9cf20dc27ac7c21260093ae7f1bbddd8bd08a06104f21e54"

LINAS_UID = 985
LINAS_GID = 985
CHRONY_UID = 984
CHRONY_GID = 984
WWW_GID = 33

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
                     "sbin/mkfs.vfat", "usr/bin/mcopy", "usr/sbin/nginx",
                     "usr/sbin/chronyd", "usr/bin/chronyc", "usr/lib/x86_64-linux-gnu/libedit.so.2"]:
        if not (PKG / required).exists():
            raise RuntimeError(f"missing build tool after extraction: {required}")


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
    def __init__(self, size_gib: int):
        self.total_bytes = size_gib * GIB
        self.total_sectors = self.total_bytes // 512
        if size_gib < 24:
            raise SystemExit("size must be at least 24 GiB (data partition needs space)")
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
            take("LINAS_ESP_A", ESP_TYPE, 1 * GIB, "esp_a"),
            take("LINAS_ESP_B", ESP_TYPE, 1 * GIB, "esp_b"),
            take("LINAS_ROOT_A", LINUX_FS_TYPE, 8 * GIB, "root_a"),
            take("LINAS_ROOT_B", LINUX_FS_TYPE, 8 * GIB, "root_b"),
            take("LINAS_SWAP", SWAP_TYPE, 2 * GIB, "swap"),
        ]
        # Keep the data partition MiB-aligned so it maps cleanly onto block writes.
        data_sectors = ((self.last_usable - start + 1) // 2048) * 2048
        if data_sectors < 2 * 1024 * 1024:
            raise SystemExit("data partition would be smaller than 1 GiB")
        self.parts.append({"name": "LINAS_DATA", "type": LINUX_FS_TYPE, "start": start,
                           "end": start + data_sectors - 1, "role": "data", "unique": str(uuid.uuid4())})
        self.disk_guid = str(uuid.uuid4())
        self.by_role = {p["role"]: p for p in self.parts}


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
    if "linas:" not in passwd:
        if not passwd.endswith("\n"):
            passwd += "\n"
        passwd += f"linas:x:{LINAS_UID}:{LINAS_GID}:LINAS Control Plane:/nonexistent:/usr/sbin/nologin\n"
    if "_chrony:" not in passwd:
        if not passwd.endswith("\n"):
            passwd += "\n"
        passwd += f"_chrony:x:{CHRONY_UID}:{CHRONY_GID}:Chrony daemon:/var/lib/chrony:/usr/sbin/nologin\n"
    if "linas:x:" not in group:
        if not group.endswith("\n"):
            group += "\n"
        group += f"linas:x:{LINAS_GID}:\n"
    if "_chrony:x:" not in group:
        if not group.endswith("\n"):
            group += "\n"
        group += f"_chrony:x:{CHRONY_GID}:\n"
    if "linas:" not in shadow:
        if not shadow.endswith("\n"):
            shadow += "\n"
        shadow += "linas:*:20000:0:99999:7:::\n"
    if "_chrony:" not in shadow:
        if not shadow.endswith("\n"):
            shadow += "\n"
        shadow += "_chrony:*:20000:0:99999:7:::\n"
    if "linas:" not in gshadow:
        if not gshadow.endswith("\n"):
            gshadow += "\n"
        gshadow += "linas:!::\n"
    if "_chrony:" not in gshadow:
        if not gshadow.endswith("\n"):
            gshadow += "\n"
        gshadow += "_chrony:!::\n"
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


def stage_overlay(layout: Layout, fs_uuids: dict[str, str]) -> tuple[Path, dict, dict]:
    overlay = BUILD / "overlay"
    if overlay.exists():
        shutil.rmtree(overlay)
    overlay.mkdir(parents=True)

    # Binaries and systemd/dbus integration.
    copy_file(ROOT / "target/release/linasd", overlay / "usr/lib/linas/linasd", 0o755)
    copy_file(ROOT / "target/release/linasd-priv", overlay / "usr/lib/linas/linasd-priv", 0o755)
    copy_file(ROOT / "packaging/linas-tls-init", overlay / "usr/lib/linas/linas-tls-init", 0o755)
    copy_file(ROOT / "packaging/systemd/linasd.service", overlay / "usr/lib/systemd/system/linasd.service", 0o644)
    copy_file(ROOT / "packaging/systemd/linasd-priv.service", overlay / "usr/lib/systemd/system/linasd-priv.service", 0o644)
    copy_file(ROOT / "packaging/systemd/linas-tls-init.service", overlay / "usr/lib/systemd/system/linas-tls-init.service", 0o644)
    copy_file(ROOT / "packaging/dbus/org.linas.Priv1.conf",
              overlay / "etc/dbus-1/system.d/org.linas.Priv1.conf", 0o644)

    # Chroot documentation for the privileged helper.
    docs = overlay / "usr/share/doc/linas"
    docs.mkdir(parents=True, exist_ok=True)
    copy_file(ROOT / "README.md", docs / "README.md", 0o644)

    # nginx + TLS reverse proxy.
    copy_tree(PKG / "etc/nginx", overlay / "etc/nginx")
    for src, dst in [
        (PKG / "usr/sbin/nginx", overlay / "usr/sbin/nginx"),
        (PKG / "usr/lib/systemd/system/nginx.service", overlay / "usr/lib/systemd/system/nginx.service"),
    ]:
        copy_file(src, dst, 0o755 if dst.suffix == "" else 0o644)
    (overlay / "etc/nginx/nginx.conf").write_text(
        "user www-data;\n"
        "worker_processes auto;\n"
        "pid /run/nginx.pid;\n"
        "error_log /var/log/nginx/error.log notice;\n"
        "include /etc/nginx/modules-enabled/*.conf;\n"
        "events { worker_connections 768; }\n"
        "http {\n"
        "    include /etc/nginx/mime.types;\n"
        "    default_type application/octet-stream;\n"
        "    sendfile on;\n"
        "    keepalive_timeout 65;\n"
        "    access_log /var/log/nginx/access.log;\n"
        "    include /etc/nginx/conf.d/*.conf;\n"
        "}\n"
    )
    (overlay / "etc/nginx/nginx.conf").chmod(0o644)
    copy_file(ROOT / "packaging/nginx/linas.conf", overlay / "etc/nginx/conf.d/linas.conf", 0o644)
    copy_file(ROOT / "packaging/nginx/nginx.service.d-linas.conf",
              overlay / "etc/systemd/system/nginx.service.d/linas.conf", 0o644)

    # chrony for the A-95 NTP control path.
    for src, dst, mode in [
        (PKG / "usr/sbin/chronyd", overlay / "usr/sbin/chronyd", 0o755),
        (PKG / "usr/bin/chronyc", overlay / "usr/bin/chronyc", 0o755),
        (PKG / "usr/share/chrony/chrony.conf", overlay / "etc/chrony/chrony.conf", 0o644),
        (PKG / "usr/share/chrony/chrony.keys", overlay / "etc/chrony/chrony.keys", 0o640),
        (PKG / "etc/chrony/conf.d/README", overlay / "etc/chrony/conf.d/README", 0o644),
        (PKG / "etc/chrony/sources.d/README", overlay / "etc/chrony/sources.d/README", 0o644),
        (PKG / "etc/default/chrony", overlay / "etc/default/chrony", 0o644),
        (PKG / "usr/lib/systemd/ntp-units.d/50-chrony.list",
         overlay / "usr/lib/systemd/ntp-units.d/50-chrony.list", 0o644),
    ]:
        copy_file(src, dst, mode)
    for unit in (PKG / "usr/lib/systemd/system").glob("chrony*"):
        copy_file(unit, overlay / "usr/lib/systemd/system" / unit.name, 0o644)
    libedit_dir = overlay / "usr/lib/x86_64-linux-gnu"
    libedit_dir.mkdir(parents=True, exist_ok=True)
    copy_file(PKG / "usr/lib/x86_64-linux-gnu/libedit.so.2.0.78",
              libedit_dir / "libedit.so.2.0.78", 0o644)
    (libedit_dir / "libedit.so.2").symlink_to("libedit.so.2.0.78")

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
        f"PARTUUID={layout.by_role['esp_a']['unique']} /boot/efi vfat ro,umask=077 0 2\n"
    )
    for name, mode, content in [
        ("etc/hostname", 0o644, None), ("etc/hosts", 0o644, None),
        ("etc/machine-id", 0o444, None), ("etc/timezone", 0o644, None), ("etc/fstab", 0o644, None),
    ]:
        (overlay / name).chmod(mode)

    # Runtime directories and enablement symlinks.
    for d in ["system-data", "etc/nginx/tls", "var/log/nginx", "var/lib/nginx/body",
              "var/lib/chrony", "var/log/chrony", "etc/systemd/system/multi-user.target.wants"]:
        (overlay / d).mkdir(parents=True, exist_ok=True)
    wants = overlay / "etc/systemd/system/multi-user.target.wants"
    for unit in ["linasd.service", "linasd-priv.service", "linas-tls-init.service",
                 "nginx.service", "chrony.service"]:
        link = wants / unit
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(f"/usr/lib/systemd/system/{unit}")
    # /etc/localtime symlink is materialized by the injector from symlink specs.
    symlinks = {
        "/etc/localtime": "/usr/share/zoneinfo/Etc/UTC",
        "/etc/systemd/system/systemd-firstboot.service": "/dev/null",
    }
    # Explicit owner/mode metadata for directories and selected files.
    attrs = {
        "/etc": (0, 0, 0o755),
        "/etc/chrony": (0, 0, 0o755),
        "/etc/chrony/conf.d": (0, 0, 0o755),
        "/etc/chrony/sources.d": (0, 0, 0o755),
        "/etc/chrony/chrony.keys": (0, CHRONY_GID, 0o640),
        "/etc/shadow": (0, 42, 0o640),
        "/etc/gshadow": (0, 42, 0o640),
        "/etc/nginx/tls": (0, 0, 0o700),
        "/etc/nginx": (0, 0, 0o755),
        "/etc/nginx/conf.d": (0, 0, 0o755),
        "/etc/nginx/modules-enabled": (0, 0, 0o755),
        "/etc/nginx/sites-enabled": (0, 0, 0o755),
        "/etc/systemd/system/nginx.service.d": (0, 0, 0o755),
        "/etc/systemd/system/multi-user.target.wants": (0, 0, 0o755),
        "/etc/dbus-1/system.d": (0, 0, 0o755),
        "/usr/lib/linas": (0, 0, 0o755),
        "/var/log/nginx": (0, 0, 0o755),
        "/var/lib/nginx": (0, 0, 0o755),
        "/var/lib/nginx/body": (WWW_GID, WWW_GID, 0o750),
        "/var/lib/chrony": (CHRONY_UID, CHRONY_GID, 0o750),
        "/var/log/chrony": (CHRONY_UID, CHRONY_GID, 0o750),
        "/system-data": (0, 0, 0o755),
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
           if ("error" in ln.lower() or "failed" in ln.lower())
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
    run(["truncate", "-s", "8G", rootfs])
    run(["resize2fs", rootfs])
    run(["tune2fs", "-U", root_uuid, "-L", "LINAS_ROOT_A", rootfs])
    inject_overlay(rootfs, overlay, attrs, extra)
    e2fsck_fix(rootfs)
    run(["e2fsck", "-f", "-n", rootfs])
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
    run(["truncate", "-s", "8G", root_b])
    run(["mke2fs", "-q", "-t", "ext4", "-F", "-L", "LINAS_ROOT_B", "-U", fs_uuids["root_b"], root_b])
    run(["e2fsck", "-f", "-n", root_b])
    result["root_b"] = root_b

    swap = BUILD / "swap.img"
    if swap.exists():
        swap.unlink()
    run(["truncate", "-s", "2G", swap])
    run(["mkswap", "-L", "LINAS_SWAP", "-U", fs_uuids["swap"], swap])

    esp_a = BUILD / "esp_a.fat"
    esp_b = BUILD / "esp_b.fat"
    for img, label, volid in [(esp_a, "LINAS_ESP_A", fs_uuids["esp_a_bit"]),
                              (esp_b, "LINAS_ESP_B", fs_uuids["esp_b_bit"])]:
        if img.exists():
            img.unlink()
        run(["truncate", "-s", "1G", img])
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


def verify_disk(disk: Path, layout: Layout) -> dict:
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
    # Confirm critical rootfs paths exist after injection.
    for path in ["/usr/lib/linas/linasd", "/usr/lib/linas/linasd-priv", "/usr/lib/linas/linas-tls-init",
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
                 "/usr/lib/x86_64-linux-gnu/libedit.so.2", "/etc/fstab",
                 "/etc/dbus-1/system.d/org.linas.Priv1.conf"]:
        code = f"stat {path}"
        out = run(["debugfs", "-R", code, BUILD / "rootfs.ext4"], capture=True)
        if "Inode:" not in out:
            raise RuntimeError(f"rootfs check missing {path}: {out}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-gib", type=int, default=32)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--no-compress", action="store_true")
    args = parser.parse_args()
    BUILD.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    ensure_base()
    ensure_tools()
    if not args.skip_build:
        build_release()

    layout = Layout(args.size_gib)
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
    overlay, attrs, extra = stage_overlay(layout, fs_uuids)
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
    report = verify_disk(disk, layout)

    out_base = OUT / f"linas-0.1.0-amd64-{args.size_gib}g"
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
