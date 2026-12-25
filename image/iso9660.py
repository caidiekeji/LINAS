#!/usr/bin/env python3
"""Minimal ISO9660 + El Torito (UEFI) image builder using only the Python standard library."""
from __future__ import annotations

import struct
import time
import zlib
from pathlib import Path
from typing import Dict, Union

SECTOR = 2048


def _both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def _iso_date(ts: float | None = None) -> bytes:
    t = time.gmtime(ts if ts is not None else time.time())
    return (time.strftime("%Y%m%d%H%M%S", t) + "00").encode() + b"\x00"


def _padded(text: str, length: int) -> bytes:
    raw = text.encode("ascii", "replace")[:length]
    return raw + b" " * (length - len(raw))


def _check_iso_name(part: str, is_dir: bool) -> str:
    base = part.upper()
    if is_dir:
        if not (1 <= len(base) <= 8) or not all(c.isalnum() or c == "_" for c in base):
            raise ValueError(f"目录名不符合 ISO9660 8 字符限制: {part}")
        return base
    if "." in base:
        stem, ext = base.rsplit(".", 1)
    else:
        stem, ext = base, ""
    if not (1 <= len(stem) <= 8) or len(ext) > 3 or not all(c.isalnum() or c == "_" for c in stem + ext):
        raise ValueError(f"文件名不符合 ISO9660 8.3 限制: {part}")
    return f"{stem}.{ext};1" if ext else f"{stem};1"


def build_iso(output: Path, files: Dict[str, Union[Path, bytes]], volume_id: str = "LINAS_INSTALLER",
              boot_image: Union[Path, bytes, None] = None) -> None:
    """Build a bootable UEFI ISO. boot_image must be a FAT ESP image; defaults to legacy files[/EFI/BOOT/BOOTX64.EFI]."""
    dirs: Dict[str, dict] = {"": {"children": {}, "files": {}}}
    for iso_path, source in files.items():
        parts = [p for p in iso_path.strip("/").split("/") if p]
        if not parts:
            raise ValueError("invalid ISO path")
        cur = ""
        for part in parts[:-1]:
            name = _check_iso_name(part, True)
            nxt = f"{cur}/{name}" if cur else name
            if nxt not in dirs:
                dirs[nxt] = {"children": {}, "files": {}}
                if name not in dirs[cur]["children"]:
                    dirs[cur]["children"][name] = nxt
            cur = nxt
        leaf = _check_iso_name(parts[-1], False)
        size = len(source) if isinstance(source, (bytes, bytearray)) else Path(source).stat().st_size
        dirs[cur]["files"][leaf] = {"source": source, "size": size}
    if "/EFI/BOOT/BOOTX64.EFI" not in files:
        raise ValueError("缺少 UEFI 引导文件 /EFI/BOOT/BOOTX64.EFI")

    def walk(path: str) -> list[str]:
        out = [path]
        for name in sorted(dirs[path]["children"]):
            out.extend(walk(dirs[path]["children"][name]))
        return out

    paths = walk("")  # breadth-ish depth-first; parent always before child
    index = {p: i + 1 for i, p in enumerate(paths)}

    def rr_px(is_dir: bool) -> bytes:
        mode = 0o040755 if is_dir else 0o100644
        return (b"PX" + bytes([36, 1]) + _both32(mode) + _both32(1) +
                _both32(0) + _both32(0))

    def rr_nm(name: str) -> bytes:
        raw = name.encode("ascii")
        return b"NM" + bytes([5 + len(raw), 1, 0]) + raw

    rr_sp = b"SP" + bytes([7, 1, 0xBE, 0xEF, 0])
    rr_er = b"ER" + bytes([8 + 10 + 5 + 5, 1, 10, 5, 5, 1]) + b"RRIP_1991A" + b"LINAS" + b"LINAS"

    def dir_record(identifier: bytes, extent: int, size: int, is_dir: bool,
                   rr: bytes = b"") -> bytes:
        rec = bytearray(33 + len(identifier))
        rec[0] = 0
        rec[1] = 0
        struct.pack_into("<I", rec, 2, extent)
        struct.pack_into(">I", rec, 6, extent)
        struct.pack_into("<I", rec, 10, size)
        struct.pack_into(">I", rec, 14, size)
        rec[18:25] = bytes([126, 1, 1, 0, 0, 0, 0])
        rec[25] = 2 if is_dir else 0
        struct.pack_into("<H", rec, 28, 1)
        rec[32] = len(identifier)
        rec[33:] = identifier
        if len(rec) % 2:
            rec.append(0)
        rec += rr
        if len(rec) % 2:
            rec.append(0)
        rec[0] = len(rec)
        if len(rec) > 255:
            raise ValueError("ISO directory record exceeds 255 bytes")
        return bytes(rec)

    def directory_entries(path: str) -> list[tuple[bytes, int | None, int, bool, str]]:
        entries = [(b"\x00", None, 2048, True, ""), (b"\x01", None, 2048, True, "")]
        for name, child in sorted(dirs[path]["children"].items()):
            entries.append((name.encode(), child, 0, True, name))
        for name, meta in sorted(dirs[path]["files"].items()):
            display = name.rsplit(";", 1)[0]
            entries.append((name.encode(), None, meta["size"], False, display))
        return entries

    # Directory sizes don't depend on extent values.
    dir_sizes: Dict[str, int] = {}
    for p in paths:
        total = 0
        for ident, _child, _size, is_dir, _disp in directory_entries(p):
            if ident in (b"\x00", b"\x01"):
                rr_len = len(rr_px(is_dir)) + (len(rr_sp) + len(rr_er) if p == "" and ident == b"\x00" else 0)
            else:
                rr_len = len(rr_px(is_dir)) + len(rr_nm(_disp))
            rec_len = 33 + len(ident)
            if rec_len % 2:
                rec_len += 1
            rec_len += rr_len
            if rec_len % 2:
                rec_len += 1
            total += rec_len
        dir_sizes[p] = ((total + SECTOR - 1) // SECTOR) * SECTOR

    def path_table_record(name: bytes, parent_idx: int, extent: int, big_endian: bool) -> bytes:
        rec = bytearray()
        rec.append(len(name))
        rec.append(0)
        rec += struct.pack(">I" if big_endian else "<I", extent)
        rec += struct.pack(">H" if big_endian else "<H", parent_idx)
        rec += name
        if len(name) % 2:
            rec.append(0)
        return bytes(rec)

    def path_table(big_endian: bool) -> bytes:
        out = bytearray()
        for p in paths:
            name = b"\x00" if not p else p.rsplit("/", 1)[-1].encode()
            parent_idx = 1
            if p:
                parent = p.rsplit("/", 1)[0] if "/" in p else ""
                parent_idx = index[parent]
            out += path_table_record(name, parent_idx, 0, big_endian)
        return bytes(out)

    pt_size = len(path_table(False))
    pt_lba = 19
    pt_sectors = max(1, (pt_size + SECTOR - 1) // SECTOR)
    pt_m_lba = pt_lba + pt_sectors
    dir_lba = pt_m_lba + pt_sectors
    dir_lbas: Dict[str, int] = {}
    cursor = dir_lba
    for p in paths:
        dir_lbas[p] = cursor
        cursor += dir_sizes[p] // SECTOR

    file_lbas: Dict[tuple[str, str], int] = {}
    for p in paths:
        for name, meta in sorted(dirs[p]["files"].items()):
            file_lbas[(p, name)] = cursor
            cursor += max(1, (meta["size"] + SECTOR - 1) // SECTOR)
    catalog_lba = cursor
    boot_src = boot_image if boot_image is not None else files["/EFI/BOOT/BOOTX64.EFI"]
    boot_lba = catalog_lba + 1
    boot_size = len(boot_src) if isinstance(boot_src, (bytes, bytearray)) else Path(boot_src).stat().st_size
    total_sectors = boot_lba + max(1, (boot_size + SECTOR - 1) // SECTOR)

    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = _padded("LINAS", 32)
    pvd[40:72] = _padded(volume_id, 32)
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(SECTOR)
    pvd[132:140] = _both32(pt_size)
    struct.pack_into("<I", pvd, 140, pt_lba)
    struct.pack_into(">I", pvd, 148, pt_m_lba)
    root_record = dir_record(b"\x00", dir_lbas[""], dir_sizes[""], True)
    pvd[156:156 + len(root_record)] = root_record
    pvd[190:318] = _padded("LINAS", 128)
    pvd[318:446] = _padded("LINAS INSTALLER", 128)
    pvd[446:574] = _padded("LINAS INSTALLER", 128)
    pvd[574:702] = _padded("", 128)
    pvd[702:739] = _padded("", 37)
    pvd[739:776] = _padded("", 37)
    pvd[776:813] = _padded("", 37)
    created = _iso_date()
    pvd[813:830] = created
    pvd[830:847] = created
    pvd[847:864] = b"0" * 16 + b"\x00"
    pvd[864:881] = b"0" * 16 + b"\x00"
    pvd[881] = 1
    pvd[882:1395] = b" " * 513

    boot_record = bytearray(SECTOR)
    boot_record[0] = 0
    boot_record[1:6] = b"CD001"
    boot_record[6] = 1
    boot_record[7:39] = _padded("EL TORITO SPECIFICATION", 32)
    boot_record[39:71] = b"\x00" * 32
    struct.pack_into("<I", boot_record, 71, catalog_lba)

    terminator = bytearray(SECTOR)
    terminator[0] = 255
    terminator[1:6] = b"CD001"
    terminator[6] = 1

    catalog = bytearray(SECTOR)
    validation = bytearray(32)
    validation[0] = 1
    validation[1] = 0xEF  # EFI platform
    ident = b"LINAS NAS INSTALLER"
    validation[4:4 + len(ident)] = ident
    # EDK2 IndustryStandard/ElTorito.h layout: Checksum at bytes 28-29, Id55AA (0x55, 0xAA) at bytes 30-31.
    validation[28:30] = b"\x00\x00"
    validation[30:32] = b"\x55\xaa"
    checksum = (-sum(struct.unpack("<16H", validation))) & 0xFFFF
    struct.pack_into("<H", validation, 28, checksum)
    assert sum(struct.unpack("<16H", validation)) & 0xFFFF == 0
    assert validation[30:32] == b"\x55\xaa"
    catalog[0:32] = validation
    entry = bytearray(32)
    entry[0] = 0x88
    entry[1] = 0x00
    entry[2:4] = b"\x00\x00"
    entry[4] = 0
    entry[5] = 0
    # 无仿真 EFI 启动项在 EDK2 中按 2048 字节块换算分区大小
    sector_count = max(1, (boot_size + 2047) // 2048)
    assert sector_count <= 0xFFFF, f"El Torito image too large ({sector_count} sectors > 65535)"
    struct.pack_into("<H", entry, 6, sector_count)
    struct.pack_into("<I", entry, 8, boot_lba)
    catalog[32:64] = entry

    with open(output, "wb") as out:
        start_time = output.stat().st_mtime if output.exists() else time.time()
        out.truncate(total_sectors * SECTOR)
        out.seek(16 * SECTOR)
        out.write(pvd); out.write(boot_record); out.write(terminator)
        out.seek(pt_lba * SECTOR); out.write(path_table(False))
        out.seek(pt_m_lba * SECTOR); out.write(path_table(True))
        for p in paths:
            buf = bytearray()
            for ident, target, size, is_dir, display in directory_entries(p):
                if ident == b"\x00":
                    rr = (rr_sp + rr_er if p == "" else b"") + rr_px(True)
                    buf += dir_record(ident, dir_lbas[p], dir_sizes[p], True, rr)
                elif ident == b"\x01":
                    parent = p.rsplit("/", 1)[0] if p and "/" in p else ""
                    buf += dir_record(ident, dir_lbas[parent], dir_sizes[parent], True, rr_px(True))
                elif is_dir:
                    assert target is not None
                    buf += dir_record(ident, dir_lbas[target], dir_sizes[target], True,
                                      rr_px(True) + rr_nm(display))
                else:
                    buf += dir_record(ident, file_lbas[(p, ident.decode())], size, False,
                                      rr_px(False) + rr_nm(display))
            out.seek(dir_lbas[p] * SECTOR)
            out.write(buf)
            if len(buf) < dir_sizes[p]:
                out.write(b"\x00" * (dir_sizes[p] - len(buf)))
        for p in paths:
            for name, meta in sorted(dirs[p]["files"].items()):
                out.seek(file_lbas[(p, name)] * SECTOR)
                src = meta["source"]
                if isinstance(src, (bytes, bytearray)):
                    out.write(src)
                else:
                    with open(src, "rb") as fd:
                        while True:
                            chunk = fd.read(4 * 1024 * 1024)
                            if not chunk:
                                break
                            out.write(chunk)
                end = out.tell()
                pad = (-end) % SECTOR
                if pad:
                    out.write(b"\x00" * pad)
        out.seek(catalog_lba * SECTOR)
        out.write(catalog)
        out.seek(boot_lba * SECTOR)
        if isinstance(boot_src, (bytes, bytearray)):
            out.write(boot_src)
        else:
            with open(boot_src, "rb") as fd:
                while True:
                    chunk = fd.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
        pad = (-out.tell()) % SECTOR
        if pad:
            out.write(b"\x00" * pad)
        out.flush()


def list_iso_files(path: Path) -> dict[str, dict]:
    """Parse an ISO9660 image and return {"/path": {"is_dir", "size", "extent"}}.

    Uses Rock Ridge NM names when present (so names match what build_iso was given)
    and falls back to the plain ISO identifier without the ";1" version suffix.
    """
    with open(path, "rb") as f:
        f.seek(16 * SECTOR)
        pvd = f.read(SECTOR)
        if pvd[0] != 1 or pvd[1:6] != b"CD001":
            raise ValueError("missing ISO9660 primary volume descriptor")
        root = pvd[156:156 + 34]
        root_lba = struct.unpack_from("<I", root, 2)[0]
        root_size = struct.unpack_from("<I", root, 10)[0]
        out: dict[str, dict] = {}
        stack = [("", root_lba, root_size)]
        while stack:
            base, lba, size = stack.pop()
            f.seek(lba * SECTOR)
            data = f.read(size)
            off = 0
            while off < len(data):
                rec_len = data[off]
                if rec_len == 0:
                    off = (off // SECTOR + 1) * SECTOR
                    continue
                rec = data[off:off + rec_len]
                off += rec_len
                if len(rec) < 33:
                    break
                extent = struct.unpack_from("<I", rec, 2)[0]
                length = struct.unpack_from("<I", rec, 10)[0]
                is_dir = bool(rec[25] & 2)
                name_len = rec[32]
                ident = rec[33:33 + name_len]
                if ident in (b"\x00", b"\x01"):
                    continue
                display = None
                pos = 33 + name_len + (name_len % 2)
                while pos + 4 <= len(rec):
                    sig = rec[pos:pos + 2]
                    ent_len = rec[pos + 2]
                    if ent_len < 4 or pos + ent_len > len(rec):
                        break
                    if sig == b"NM" and ent_len > 5:
                        display = rec[pos + 5:pos + ent_len].decode("ascii", "replace")
                    pos += ent_len
                if display is None:
                    display = ident.decode("ascii", "replace").rsplit(";", 1)[0]
                full = f"{base}/{display}" if base else f"/{display}"
                out[full] = {"is_dir": is_dir, "size": length, "extent": extent}
                if is_dir:
                    stack.append((full, extent, length))
        return out
