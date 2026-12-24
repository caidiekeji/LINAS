#!/usr/bin/python3
"""LINAS NAS live installer service: disk selection web UI + provisioning progress."""
from __future__ import annotations

import ctypes
import fcntl
import hashlib
import json
import os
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
SOURCE_DIR = Path(os.environ.get("LINAS_INSTALL_SOURCE", "/run/linas-live/iso/INSTALL"))
LIVE_ROOT_SOURCE = "/opt/linas-installer"
INSTALL_DIR = Path(LIVE_ROOT_SOURCE)
# compact 布局固定占约 6.75 GiB，再加约 512 MiB 最小数据分区；这样标称 8GB（约 7.45 GiB）的盘也能安装。
MIN_BYTES = 7 * GIB + 256 * MIB
POOL_SPLIT_BYTES = 16 * GIB
DATA_TARGET_BYTES = 8 * GIB
BLKGETSIZE64 = 0x80081272
BLKRRPART = 0x125F
LINAS_UID = 985
LINAS_GID = 985

LOCK = threading.Lock()
STATE: dict = {
    "phase": "idle", "percent": 0, "message": "等待选择系统盘", "logs": [],
    "device": None, "started_at": None, "finished_at": None, "error": None,
    "steps": [],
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
    layouts = []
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
        part_dir = entry / f"{name}*"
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
            reason = f"容量不足 7.25 GiB（标称 8GB 盘可用；当前 {size / GIB:.2f} GiB）"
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


def write_layout_gpt(device: str, layout: dict, total_bytes: int) -> dict:
    total_sectors = total_bytes // SECTOR
    last_usable = total_sectors - 34
    first_usable = 34
    parts = {p["role"]: dict(p) for p in layout["parts"]}
    data = parts["data"]
    pool_part = None
    if total_bytes > POOL_SPLIT_BYTES:
        data_end = data["start"] + DATA_TARGET_BYTES // SECTOR - 1
        if data_end < last_usable:
            pool_start = data_end + 1
            pool_part = {"name": "LINAS_POOL", "role": "pool", "start": pool_start, "end": last_usable}
    else:
        data_end = last_usable
    ordered = []
    for role in ["esp_a", "esp_b", "root_a", "root_b", "swap", "data"]:
        p = dict(parts[role])
        if role == "data":
            p["end"] = data_end
        ordered.append(p)
    if pool_part:
        ordered.append(pool_part)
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
        fd.seek(0)
        fd.write(b"\0" * (SECTOR * 2))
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
    return {p["role"]: p for p in ordered}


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
    for label in ["LINAS_ESP_A", "LINAS_ESP_B", "LINAS_ROOT_A", "LINAS_ROOT_B", "LINAS_SWAP", "LINAS_DATA", "LINAS_POOL"]:
        p = Path("/dev/disk/by-partlabel") / label
        if p.exists():
            wait_for(p, 5)


def prepare_data_partition(part_dev: Path) -> None:
    run(["mkfs.ext4", "-q", "-F", "-L", "LINAS_DATA", "-U", DATA_UUID, str(part_dev)])
    mount_dir = Path("/run/linas-target-data")
    mount_dir.mkdir(parents=True, exist_ok=True)
    run(["mount", str(part_dev), str(mount_dir)])
    try:
        dirs = [
            "keys", "avatars", "backups", "docker", "libvirt/images", "cache",
            "downloads", "updates", "compose", "isos", "quarantine", "iscsi",
            "packages/cache", "packages/installed", "packages/repo",
        ]
        os.chmod(mount_dir, 0o750)
        shutil.chown(mount_dir, user=LINAS_UID, group=LINAS_GID)
        for rel in dirs:
            target = mount_dir / rel
            target.mkdir(parents=True, exist_ok=True)
            if rel.startswith("docker") or rel.startswith("libvirt"):
                os.chmod(target, 0o755)
                shutil.chown(target, user=0, group=0)
            elif rel.startswith("libvirt/"):
                os.chmod(target, 0o755)
                shutil.chown(target, user=0, group=0)
            else:
                os.chmod(target, 0o750)
                shutil.chown(target, user=LINAS_UID, group=LINAS_GID)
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


DATA_UUID = ""


def install_disk(device_arg: str) -> None:
    global DATA_UUID
    with LOCK:
        STATE.update({"phase": "running", "percent": 0, "message": "准备安装", "logs": [],
                      "device": device_arg, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "finished_at": None, "error": None, "steps": []})
    try:
        layout = json.loads((SOURCE_DIR / "LAYOUT.DAT").read_text())
        DATA_UUID = layout["fs_uuids"]["data"]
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
            raise RuntimeError("目标磁盘小于 7.25 GiB")
        set_progress(5, f"写入 GPT 分区表到 {device}")
        parts = write_layout_gpt(device, layout, total)
        ensure_partitions_visible(device)
        bylabel = Path("/dev/disk/by-partlabel")
        set_progress(15, "写入 EFI 启动分区 A/B")
        esp_src = SOURCE_DIR / "ESP.FAT"
        for role in ["esp_a", "esp_b"]:
            part = bylabel / parts[role]["name"]
            if not wait_for(part, 10):
                raise RuntimeError(f"分区 {role} 未出现")
            run(["dd", f"if={esp_src}", f"of={part}", "bs=4M", "conv=fsync", "status=none"])
        set_progress(28, "写入系统根分区 A")
        root_a = bylabel / "LINAS_ROOT_A"
        run(["dd", f"if={SOURCE_DIR / 'LIVE.IMG'}", f"of={root_a}", "bs=4M", "conv=fsync", "status=none"])
        set_progress(55, "扩展系统根分区 A 到 3 GiB")
        run(["e2fsck", "-f", "-y", str(root_a)], allow_fail=True)
        run(["resize2fs", str(root_a)])
        set_progress(65, "初始化备用根分区 B（A/B 冗余）")
        root_b = bylabel / "LINAS_ROOT_B"
        run(["mkfs.ext4", "-q", "-F", "-L", "LINAS_ROOT_B", "-U", layout["fs_uuids"]["root_b"], str(root_b)])
        set_progress(72, "初始化交换分区")
        run(["mkswap", "-L", "LINAS_SWAP", "-U", layout["fs_uuids"]["swap"], str(bylabel / "LINAS_SWAP")])
        set_progress(78, "初始化系统数据分区与签名组件仓库")
        prepare_data_partition(bylabel / "LINAS_DATA")
        set_progress(98, "同步磁盘")
        run(["sync"])
        pool_note = "，并已预留 LINAS_POOL 数据池分区（首次启动自动创建 ZFS 池）" if "pool" in parts else ""
        set_progress(100, f"安装完成：请移除安装介质并重启{pool_note}")
        with LOCK:
            STATE["phase"] = "done"
            STATE["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    except Exception as exc:
        log(f"安装失败：{exc}")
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

    def _json(self, code: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            body = (INSTALL_DIR / "ui.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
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
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(min(length, 65536)) if length else b"{}"
        try:
            payload = json.loads(raw.decode() or "{}")
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "请求体不是合法 JSON"}); return
        if path == "/api/install":
            device = str(payload.get("device", "")).strip()
            confirm = str(payload.get("confirm", "")).strip()
            disks = {d["device"]: d for d in list_disks()}
            real = os.path.realpath(device) if device.startswith("/dev/") else device
            if real not in disks:
                self._json(400, {"error": "目标磁盘不存在"}); return
            if not disks[real]["eligible"]:
                self._json(409, {"error": disks[real]["reason"]}); return
            if confirm not in (real, f"ERASE {real}"):
                self._json(400, {"error": f"确认文本必须为 ERASE {real}"}); return
            ok, msg = start_install(real)
            self._json(202 if ok else 409, {"ok": ok, "message": msg})
        elif path == "/api/reboot":
            with LOCK:
                phase = STATE["phase"]
            if phase != "done":
                self._json(409, {"error": "安装尚未完成"}); return
            self._json(200, {"ok": True, "rebooting": True})
            threading.Thread(target=lambda: (time.sleep(0.5), os.system("sync; reboot -f")), daemon=True).start()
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
