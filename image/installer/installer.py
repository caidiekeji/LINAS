#!/usr/bin/python3
"""LINAS NAS live installer service: disk selection web UI + provisioning progress."""
from __future__ import annotations

import ctypes
import fcntl
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

SECTOR = 512
MIB = 1024 * 1024
GIB = 1024 * MIB
SOURCE_DIR = Path(os.environ.get("LINAS_INSTALL_SOURCE", "/mnt/linas-iso/INSTALL"))
LIVE_ROOT_SOURCE = "/opt/linas-installer"
INSTALL_DIR = Path(LIVE_ROOT_SOURCE)
# 14.5 GiB accepts nominal 16GB drives (~14.9 GiB after unit conversion) while rejecting 8GB drives.
MIN_BYTES = 14 * GIB + 512 * MIB
TARGET_MOUNT = Path("/run/linas-target-root")
BLKGETSIZE64 = 0x80081272
BLKRRPART = 0x125F
LINAS_UID = 985
LINAS_GID = 985
CINEMA_UID = 973
PHOTOS_UID = 972
MUSIC_UID = 971


def compute_zfs_arc_max(total_ram_bytes: int) -> int:
    """为存储管理、Docker、KVM 与媒体转码预留内存后的 ZFS ARC 上限（字节）。

    <8 GiB 内存给 ARC 四分之一（下限 512 MiB）；>=8 GiB 给三分之一（上限 32 GiB）。
    显式上限避免 OpenZFS 默认吃掉一半以上物理内存，引发管理面与容器 OOM。
    """
    if total_ram_bytes <= 0:
        raise ValueError("内存总量必须大于 0")
    if total_ram_bytes < 8 * GIB:
        return max(512 * MIB, total_ram_bytes // 4)
    return min(32 * GIB, total_ram_bytes // 3)

LOCK = threading.Lock()
AUTO_REBOOT_DELAY = 8.0
_REBOOT_STARTED = False

STATE: dict = {
    "phase": "idle", "percent": 0, "message": "等待选择系统盘", "logs": [],
    "device": None, "started_at": None, "finished_at": None, "error": None,
    "steps": [], "auto_reboot_at": None, "reboot_cancelled": False, "rebooting": False,
}


def log(message: str) -> None:
    line = time.strftime("%H:%M:%S") + " " + message
    print(line, flush=True)
    with LOCK:
        STATE["logs"].append(line)
        STATE["logs"] = STATE["logs"][-120:]
        STATE["message"] = message


def set_progress(percent: int, message: str) -> None:
    with LOCK:
        STATE["percent"] = max(0, min(100, percent))
        STATE["message"] = message
    log(message)


def block_size(device: str) -> int:
    with open(device, "rb") as fd:
        buf = ctypes.c_ulonglong()
        fcntl.ioctl(fd.fileno(), BLKGETSIZE64, buf)
        return int(buf.value)


def read_text(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return default


def list_disks() -> list[dict]:
    mounted = set()
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if parts and parts[0].startswith("/dev/"):
            try:
                mounted.add(os.path.realpath(parts[0]))
            except OSError:
                pass
    result = []
    for entry in sorted(Path("/sys/block").iterdir()):
        name = entry.name
        if name.startswith(("loop", "ram", "sr", "dm-", "md", "zram", "fd", "nbd")):
            continue
        size = int(read_text(str(entry / "size"), "0") or 0) * SECTOR
        if size <= 0:
            continue
        model = read_text(str(entry / "device/model")) or read_text(str(entry / "device/name")) or name
        serial = read_text(str(entry / "device/serial"))
        removable = read_text(str(entry / "removable"), "0") == "1"
        dev = f"/dev/{name}"
        parts = []
        used = False
        for child in sorted(entry.glob(f"{name}*")):
            if not child.is_dir() or child.name == name:
                continue
            child_dev = f"/dev/{child.name}"
            if os.path.realpath(child_dev) in mounted:
                used = True
            parts.append(child.name)
        if os.path.realpath(dev) in mounted:
            used = True
        if size < MIN_BYTES:
            reason = f"容量不足 16GB（目标盘至少需 16GB；当前 {size / GIB:.2f} GiB）"
        elif used:
            reason = "磁盘或分区正在使用 / 挂载中"
        else:
            reason = ""
        result.append({
            "device": dev, "name": name, "size_bytes": size,
            "size_text": f"{size / GIB:.1f} GiB", "model": model, "serial": serial,
            "removable": removable, "partitions": parts, "eligible": not reason,
            "reason": reason,
        })
    return result


def gpt_header(current: int, backup: int, entry_lba: int, first_usable: int, last_usable: int,
               disk_guid: bytes, num_entries: int, entry_size: int, entries_crc: int) -> bytes:
    header = bytearray(512)
    header[0:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ16sQIII", header, 8, 0x00010000, 92, 0, 0,
                     current, backup, first_usable, last_usable, disk_guid,
                     entry_lba, num_entries, entry_size, entries_crc)
    crc = zlib.crc32(header[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", header, 16, crc)
    return bytes(header)


def entry_bytes(type_guid: str, unique_guid: str, start: int, end: int, name: str) -> bytes:
    raw = bytearray(128)
    raw[0:16] = uuid.UUID(type_guid).bytes_le
    raw[16:32] = uuid.UUID(unique_guid).bytes_le
    struct.pack_into("<QQQ", raw, 32, start, end, 0)
    encoded = name.encode("utf-16le")[:72]
    raw[56:56 + len(encoded)] = encoded
    return bytes(raw)


def plan_target_partitions(layout: dict, total_bytes: int) -> dict:
    if total_bytes < MIN_BYTES:
        raise ValueError(f"目标磁盘小于 16GB（当前 {total_bytes / GIB:.2f} GiB）")
    total_sectors = total_bytes // SECTOR
    last_usable = total_sectors - 34
    first_usable = 34
    parts = {p["role"]: dict(p) for p in layout["parts"]}
    roles = ["esp_a", "esp_b", "root_a", "root_b", "swap", "data"]
    missing = [r for r in roles if r not in parts]
    if missing:
        raise ValueError(f"布局缺少分区角色: {missing}")
    data = parts["data"]
    span = last_usable - data["start"] + 1
    data_sectors = (span // 2048) * 2048
    if data_sectors < 1024 * 1024:
        raise ValueError("磁盘剩余空间不足以创建数据分区")
    prev_end = None
    ordered = []
    for role in roles:
        p = dict(parts[role])
        if role == "data":
            p["end"] = data["start"] + data_sectors - 1
        if p["start"] <= first_usable or p["end"] < p["start"]:
            raise ValueError(f"分区 {role} LBA 范围非法")
        if prev_end is not None and p["start"] <= prev_end:
            raise ValueError(f"分区 {role} 与前一分区重叠")
        if p["end"] >= last_usable:
            raise ValueError(f"分区 {role} 超出目标盘可用范围")
        prev_end = p["end"]
        ordered.append(p)
    return {p["role"]: p for p in ordered}


def write_layout_gpt(device: str, layout: dict, total_bytes: int) -> dict:
    parts = plan_target_partitions(layout, total_bytes)
    total_sectors = total_bytes // SECTOR
    last_usable = total_sectors - 34
    first_usable = 34
    ordered = [parts[r] for r in ["esp_a", "esp_b", "root_a", "root_b", "swap", "data"]]
    entries = bytearray(128 * 128)
    for i, p in enumerate(ordered):
        unique = p.get("unique") or str(uuid.uuid4())
        p["unique"] = unique
        ptype = p.get("type") or ("0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" if p["role"] == "swap" else
                                  "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" if p["role"].startswith("esp") else
                                  "0fc63daf-8483-4772-8e79-3d69d8477de4")
        entries[i*128:(i+1)*128] = entry_bytes(ptype, unique, p["start"], p["end"], p["name"])
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = uuid.UUID(layout["disk_guid"]).bytes_le
    with open(device, "r+b") as fd:
        mbr = bytearray(512)
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, min(total_sectors - 1, 0xFFFFFFFF))
        mbr[510:512] = b"\x55\xaa"
        fd.seek(0); fd.write(mbr)
        fd.seek(SECTOR); fd.write(gpt_header(1, total_sectors - 1, 2, first_usable, last_usable,
                                              disk_guid, 128, 128, entries_crc))
        fd.seek(2 * SECTOR); fd.write(entries)
        fd.seek((total_sectors - 33) * SECTOR); fd.write(entries)
        fd.seek((total_sectors - 1) * SECTOR)
        fd.write(gpt_header(total_sectors - 1, 1, total_sectors - 33, first_usable, last_usable,
                            disk_guid, 128, 128, entries_crc))
        fd.flush(); os.fsync(fd.fileno())
    return parts


def wait_for(path: Path, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return True
        time.sleep(0.25)
    return path.exists()


def run(cmd: list[str], *, allow_fail: bool = False) -> subprocess.CompletedProcess:
    out = subprocess.run(cmd, text=True, capture_output=True)
    if out.returncode != 0 and not allow_fail:
        raise RuntimeError(f"{' '.join(cmd)} 失败: {(out.stderr or out.stdout).strip()[:400]}")
    return out


def ensure_partitions_visible(device: str) -> None:
    with open(device, "rb") as fd:
        try:
            fcntl.ioctl(fd.fileno(), BLKRRPART, 1)
        except OSError:
            pass
    run(["udevadm", "settle"], allow_fail=True)
    for label in ["LINAS_ESP_A", "LINAS_ESP_B", "LINAS_ROOT_A", "LINAS_ROOT_B", "LINAS_SWAP", "LINAS_DATA"]:
        p = Path("/dev/disk/by-partlabel") / label
        if p.exists():
            wait_for(p, 5)


def restore_target_root(target_root: Path, layout: dict) -> None:
    """Undo the live-only rootfs changes so a boot from disk runs the NAS, not the installer."""
    fstab_text = layout.get("target_fstab", "")
    # Root is mounted from the slot-specific UKI cmdline; fstab must not pin root_a.
    if " /system-data ext4 " not in fstab_text or "PARTLABEL=" not in fstab_text or " / ext4 " in fstab_text:
        raise ValueError("LAYOUT.DAT 缺少有效的目标系统 fstab")
    opt_installer = target_root / "opt/linas-installer"
    if opt_installer.is_dir() and not opt_installer.is_symlink():
        shutil.rmtree(opt_installer)
    for rel in (
        "usr/lib/systemd/system/linas-installer.service",
        "etc/systemd/system/multi-user.target.wants/linas-installer.service",
        "etc/systemd/system/multi-user.target.wants/linas-installer.mount",
    ):
        p = target_root / rel
        if p.is_symlink() or p.is_file():
            p.unlink()
    fstab = target_root / "etc/fstab"
    fstab.write_text(fstab_text)
    os.chmod(fstab, 0o644)
    allowed_dirs = {"multi-user.target.wants", "sockets.target.wants"}
    unit_re = re.compile(r"^[A-Za-z0-9@_.-]+\.(service|socket)$")
    for item in layout.get("target_wants", []):
        wdir, unit, target = item.get("dir"), item.get("unit"), item.get("target")
        if wdir not in allowed_dirs or not isinstance(unit, str) or not unit_re.fullmatch(unit):
            raise ValueError(f"非法自启动单元条目: {item}")
        if not isinstance(target, str) or ".." in target or not (
            target.startswith("/usr/lib/systemd/system/") or target.startswith("/lib/systemd/system/")
        ):
            raise ValueError(f"非法自启动链接目标: {target}")
        wants_dir = target_root / "etc/systemd/system" / wdir
        wants_dir.mkdir(parents=True, exist_ok=True)
        link = wants_dir / unit
        if link.is_symlink() or link.exists():
            if link.is_dir() and not link.is_symlink():
                raise ValueError(f"自启动路径被目录占用: {link}")
            link.unlink()
        link.symlink_to(target)
    machine_id = target_root / "etc/machine-id"
    machine_id.parent.mkdir(parents=True, exist_ok=True)
    if machine_id.is_symlink():
        machine_id.unlink()
    machine_id.write_text("")
    os.chmod(machine_id, 0o444)


def prepare_data_partition(part_dev: Path, data_uuid: str) -> None:
    run(["mkfs.ext4", "-q", "-F", "-L", "LINAS_DATA", "-U", data_uuid, str(part_dev)])
    mount_dir = Path("/run/linas-target-data")
    mount_dir.mkdir(parents=True, exist_ok=True)
    run(["mount", str(part_dev), str(mount_dir)])
    try:
        dirs = [
            "keys", "avatars", "backups", "docker", "libvirt/images", "cache",
            "downloads", "updates", "compose", "isos", "quarantine", "iscsi",
            "packages/cache", "packages/installed", "packages/repo",
            "system", "system/nginx-tls", "system/ssh",
        ]
        os.chmod(mount_dir, 0o750)
        shutil.chown(mount_dir, user=LINAS_UID, group=LINAS_GID)
        for rel in dirs:
            target = mount_dir / rel
            target.mkdir(parents=True, exist_ok=True)
            if rel.startswith("docker") or rel.startswith("libvirt"):
                os.chmod(target, 0o755)
                shutil.chown(target, user=0, group=0)
            elif rel.startswith("system"):
                os.chmod(target, 0o700)
                shutil.chown(target, user=0, group=0)
            else:
                os.chmod(target, 0o750)
                shutil.chown(target, user=LINAS_UID, group=LINAS_GID)
        apps_dir = mount_dir / "apps"
        apps_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(apps_dir, 0o755)
        os.chown(apps_dir, 0, 0)
        for sub, uid in [("cinema", CINEMA_UID), ("photos", PHOTOS_UID), ("music", MUSIC_UID)]:
            sub_dir = apps_dir / sub
            sub_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(sub_dir, 0o750)
            os.chown(sub_dir, uid, uid)
        repo_src = INSTALL_DIR / "repo"
        if repo_src.is_dir():
            dest = mount_dir / "packages" / "repo"
            for item in repo_src.iterdir():
                if item.is_file():
                    shutil.copyfile(item, dest / item.name)
                    os.chmod(dest / item.name, 0o644)
                    shutil.chown(dest / item.name, user=LINAS_UID, group=LINAS_GID)
    finally:
        run(["umount", str(mount_dir)], allow_fail=True)


def write_and_verify_image(src: Path, dst: Path, expected_bytes_min: int = 0) -> None:
    if not src.is_file():
        raise RuntimeError(f"缺少安装映像: {src}")
    image_size = src.stat().st_size
    part_size = block_size(str(dst))
    if image_size > part_size:
        raise RuntimeError(f"映像 {src.name} ({image_size} B) 超过目标分区 ({part_size} B)，拒绝写入")
    run(["dd", f"if={src}", f"of={dst}", "bs=4M", "conv=fsync", "status=none"])
    if expected_bytes_min and part_size < expected_bytes_min:
        raise RuntimeError(f"目标分区容量异常: {dst}")


def _find_part_number(part: Path) -> int | None:
    try:
        name = os.path.basename(os.path.realpath(part))
    except OSError:
        return None
    raw = read_text(f"/sys/class/block/{name}/partition")
    return int(raw) if raw.isdigit() else None


def _efi_boot_entry(lines: list[str], label: str) -> str | None:
    entry = None
    for raw in lines:
        line = raw.strip()
        m = re.match(r"^Boot([0-9A-Fa-f]{4})\*?\s+(.*)$", line)
        if not m:
            continue
        desc = m.group(2).split("\t", 1)[0].strip()
        if desc.split(" ", 1)[0] == label:
            entry = m.group(1)
    return entry


def _efi_boot_order(lines: list[str]) -> list[str]:
    for raw in lines:
        line = raw.strip()
        if line.startswith("BootOrder:"):
            return [x.strip() for x in line.split(":", 1)[1].split(",") if x.strip()]
    return []


def prefer_target_boot(device: str) -> None:
    """让固件从已安装磁盘启动：ESP_A/ESP_B 各建一个启动项，A 优先、B 作为后备。"""
    if not device or not Path("/sys/firmware/efi").exists():
        return
    tool = shutil.which("efibootmgr")
    if not tool:
        log("警告：安装环境缺少 efibootmgr，无法自动调整 UEFI 启动顺序；请在虚拟机设置中把硬盘设为第一启动项")
        return
    created: list[tuple[str, str]] = []
    for label, part_label in [("LINAS", "esp_a"), ("LINAS-B", "esp_b")]:
        part = _find_part_number(Path("/dev/disk/by-partlabel") / part_label)
        if not part:
            log(f"警告：未找到目标盘 {part_label} 分区号，跳过对应 UEFI 启动项")
            continue
        out = run([tool, "-c", "-d", device, "-p", str(part), "-L", label, "-l", r"\EFI\BOOT\BOOTX64.EFI"], allow_fail=True)
        lines = ((out.stdout or "") + "\n" + (out.stderr or "")).splitlines()
        entry = _efi_boot_entry(lines, label)
        if out.returncode != 0 or not entry:
            log(f"创建 UEFI 启动项 {label} 失败（忽略）：{(out.stderr or out.stdout).strip()[:200]}")
            continue
        created.append((label, entry))
    if not created:
        return
    primary = created[0][1]
    run([tool, "-n", primary], allow_fail=True)
    listed = run([tool], allow_fail=True)
    order = _efi_boot_order(((listed.stdout or "") + "\n" + (listed.stderr or "")).splitlines())
    new_entries = [entry for _, entry in created]
    new_order = new_entries + [x for x in order if x.upper() not in {e.upper() for e in new_entries}]
    order_ok = False
    if new_order:
        ordered = run([tool, "-o", ",".join(new_order)], allow_fail=True)
        order_ok = ordered.returncode == 0
    if order_ok:
        log(f"已设置从 {device} 启动（BootNext {primary}，BootOrder 首位为 ESP_A/ESP_B）")
    else:
        log(f"已设置下次从 {device} 启动（BootNext {primary}）")


def _start_reboot(delay: float) -> bool:
    global _REBOOT_STARTED
    with LOCK:
        if _REBOOT_STARTED or STATE.get("phase") != "done":
            return False
        _REBOOT_STARTED = True
        STATE["rebooting"] = True
        STATE["auto_reboot_at"] = None
        device = STATE.get("device") or ""

    def worker() -> None:
        if delay > 0:
            time.sleep(delay)
        os.sync()
        try:
            prefer_target_boot(device)
        except Exception as exc:
            log(f"设置启动顺序失败（忽略）：{exc}")
        subprocess.run(["sync"], capture_output=True)
        subprocess.Popen(["reboot", "-f"])

    threading.Thread(target=worker, daemon=True).start()
    return True


def schedule_auto_reboot(delay: float = AUTO_REBOOT_DELAY) -> None:
    global _REBOOT_STARTED
    with LOCK:
        if _REBOOT_STARTED or STATE.get("phase") != "done" or STATE.get("reboot_cancelled"):
            return
        STATE["auto_reboot_at"] = time.time() + delay
        STATE["rebooting"] = False
    deadline = time.time() + delay

    def waiter() -> None:
        while time.time() < deadline:
            with LOCK:
                if STATE.get("reboot_cancelled") or _REBOOT_STARTED:
                    return
            time.sleep(0.2)
        with LOCK:
            if STATE.get("reboot_cancelled") or STATE.get("phase") != "done":
                return
        _start_reboot(0)

    threading.Thread(target=waiter, daemon=True).start()


def cancel_auto_reboot() -> bool:
    with LOCK:
        if _REBOOT_STARTED or STATE.get("phase") != "done":
            return False
        STATE["reboot_cancelled"] = True
        STATE["auto_reboot_at"] = None
    log("已取消自动重启，可点击“立即重启”进入 LINAS 初始设置")
    return True


def install_disk(device_arg: str) -> None:
    try:
        with LOCK:
            STATE.update({"phase": "running", "percent": 0, "message": "准备安装", "logs": [],
                          "device": device_arg, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          "finished_at": None, "error": None, "steps": [],
                          "auto_reboot_at": None, "reboot_cancelled": False, "rebooting": False})
        layout = json.loads((SOURCE_DIR / "LAYOUT.DAT").read_text())
        device = os.path.realpath(device_arg)
        if not device.startswith("/dev/"):
            raise RuntimeError("目标设备必须是整块磁盘")
        disks = {d["device"]: d for d in list_disks()}
        if device not in disks:
            raise RuntimeError("目标磁盘不存在或不是可安装磁盘")
        if not disks[device]["eligible"]:
            raise RuntimeError(disks[device]["reason"])
        total = block_size(device)
        if total < MIN_BYTES:
            raise RuntimeError("目标磁盘容量不足 16GB")
        # Ensure swap is not active on target partitions before overwriting them.
        for line in read_text("/proc/swaps").splitlines()[1:]:
            swap_dev = os.path.realpath(line.split()[0])
            if swap_dev.startswith(device):
                run(["swapoff", swap_dev], allow_fail=True)
        set_progress(5, f"写入 GPT 分区表到 {device}")
        parts = write_layout_gpt(device, layout, total)
        ensure_partitions_visible(device)
        bylabel = Path("/dev/disk/by-partlabel")
        for role in ["esp_a", "esp_b", "root_a", "root_b", "swap", "data"]:
            if not wait_for(bylabel / parts[role]["name"], 10):
                raise RuntimeError(f"分区 {role} 未出现")
        set_progress(15, "写入 EFI 启动分区 A/B")
        for role in ["esp_a", "esp_b"]:
            part = bylabel / parts[role]["name"]
            write_and_verify_image(SOURCE_DIR / "ESP.FAT", part)
        set_progress(28, "写入系统根分区 A")
        root_a = bylabel / parts["root_a"]["name"]
        write_and_verify_image(SOURCE_DIR / "LIVE.IMG", root_a)
        run(["e2fsck", "-f", "-y", str(root_a)], allow_fail=True)
        run(["resize2fs", str(root_a)])
        run(["tune2fs", "-U", layout["fs_uuids"]["root_a"], "-L", "LINAS_ROOT_A", str(root_a)])
        set_progress(56, "恢复目标系统启动配置并清理安装器环境")
        TARGET_MOUNT.mkdir(parents=True, exist_ok=True)
        run(["mount", str(root_a), str(TARGET_MOUNT)])
        try:
            restore_target_root(TARGET_MOUNT, layout)
            total_ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
            arc_max = compute_zfs_arc_max(total_ram)
            modprobe_dir = TARGET_MOUNT / "etc/modprobe.d"
            modprobe_dir.mkdir(parents=True, exist_ok=True)
            arc_conf = modprobe_dir / "zfs-arc.conf"
            arc_conf.write_text(f"# LINAS 自动生成：预留物理内存给管理面、容器与虚拟机\noptions zfs zfs_arc_max={arc_max}\n")
            os.chmod(arc_conf, 0o644)
            sys_param = Path("/sys/module/zfs/parameters/zfs_arc_max")
            if sys_param.exists():
                sys_param.write_text(f"{arc_max}\n")
            os.sync()
        finally:
            run(["umount", str(TARGET_MOUNT)], allow_fail=True)
        set_progress(68, "初始化备用根分区 B（A/B 冗余）")
        root_b = bylabel / parts["root_b"]["name"]
        run(["mkfs.ext4", "-q", "-F", "-L", "LINAS_ROOT_B", "-U", layout["fs_uuids"]["root_b"], str(root_b)])
        set_progress(75, "初始化交换分区")
        run(["mkswap", "-L", "LINAS_SWAP", "-U", layout["fs_uuids"]["swap"], str(bylabel / parts["swap"]["name"])])
        set_progress(82, "初始化系统数据分区与组件仓库")
        prepare_data_partition(bylabel / parts["data"]["name"], layout["fs_uuids"]["data"])
        set_progress(97, "卸载检查并同步磁盘")
        run(["udevadm", "settle"], allow_fail=True)
        run(["sync"])
        set_progress(100, "安装完成：即将自动重启并进入 LINAS 初始设置")
        with LOCK:
            STATE["phase"] = "done"
            STATE["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # 默认自动重启（提示移除安装介质，支持在倒计时内取消）。
        schedule_auto_reboot()
    except Exception as exc:
        log(f"安装失败：{exc}")
        run(["umount", str(TARGET_MOUNT)], allow_fail=True)
        with LOCK:
            STATE["phase"] = "error"
            STATE["error"] = str(exc)
            STATE["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def start_install(device: str) -> tuple[bool, str]:
    with LOCK:
        if STATE["phase"] in ("running", "done"):
            return False, "安装任务已在运行或已完成"
        STATE["phase"] = "running"
        STATE["message"] = "正在启动安装任务"
    threading.Thread(target=install_disk, args=(device,), daemon=True).start()
    return True, "started"


class Handler(BaseHTTPRequestHandler):
    server_version = "LINAS-Installer/1.0"

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.close_connection = True

    def _json(self, code: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return

    def _same_origin(self) -> bool:
        if self.headers.get("Sec-Fetch-Site", "") == "cross-site":
            return False
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return True
        parsed = urlparse(origin)
        host = (self.headers.get("Host") or "").lower()
        return parsed.scheme in ("http", "https") and parsed.netloc.lower() == host

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            body = (INSTALL_DIR / "ui.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/disks":
            self._json(200, {"items": list_disks(), "min_bytes": MIN_BYTES})
        elif path == "/api/status":
            with LOCK:
                self._json(200, dict(STATE))
        elif path == "/api/health":
            self._json(200, {"ok": True, "service": "linas-installer"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._same_origin():
            self._json(403, {"error": "拒绝跨站来源的安装器请求"}); return
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._json(415, {"error": "仅接受 application/json 请求"}); return
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._json(400, {"error": "Content-Length 非法"}); return
        if length < 0 or length > 65536:
            self._json(413, {"error": "请求体过大"}); return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode() or "{}")
            if not isinstance(payload, dict):
                raise ValueError("expected object")
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "请求体不是合法 JSON 对象"}); return
        path = urlparse(self.path).path
        if path == "/api/install":
            device = str(payload.get("device", "")).strip()
            confirm = str(payload.get("confirm", "")).strip()
            disks = {d["device"]: d for d in list_disks()}
            real = os.path.realpath(device) if device.startswith("/dev/") else device
            if real not in disks:
                self._json(400, {"error": "目标磁盘不存在或不可作为安装目标"}); return
            if not disks[real]["eligible"]:
                self._json(409, {"error": disks[real]["reason"]}); return
            if confirm != f"ERASE {real}":
                self._json(400, {"error": f"确认文本必须为 ERASE {real}"}); return
            ok, msg = start_install(real)
            self._json(202 if ok else 409, {"ok": ok, "message": msg})
        elif path == "/api/reboot":
            with LOCK:
                phase = STATE["phase"]
            if phase != "done":
                self._json(409, {"error": "安装尚未完成"}); return
            with LOCK:
                STATE["reboot_cancelled"] = True  # 阻止自动定时器重复触发
            started = _start_reboot(0.5)
            if not started:
                self._json(409, {"error": "系统正在重启"}); return
            self._json(200, {"ok": True, "rebooting": True})
        elif path == "/api/cancel-reboot":
            if not cancel_auto_reboot():
                self._json(409, {"error": "自动重启已开始或不可取消"}); return
            self._json(200, {"ok": True, "auto_reboot_at": None})
        else:
            self._json(404, {"error": "not found"})


def main() -> int:
    args = sys.argv[1:]
    if "--list" in args:
        print(json.dumps(list_disks(), ensure_ascii=False, indent=2))
        return 0
    if "--auto" in args:
        idx = args.index("--auto")
        device = args[idx + 1] if idx + 1 < len(args) else ""
        install_disk(device)
        return 0 if STATE["phase"] == "done" else 1
    host = "0.0.0.0"
    port = 8080
    if "--web" in args:
        value = args[args.index("--web") + 1]
        host, _, port_s = value.partition(":")
        port = int(port_s or 8080)
    server = ThreadingHTTPServer((host, port), Handler)
    log(f"LINAS 安装器已启动：http://{host}:{port}")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
