#!/usr/bin/env python3
"""Validate LINAS systemd units and drop-ins (pure Python + optional systemd-analyze verify).

Pure-Python checks run on any platform (including Windows developer hosts); when
`systemd-analyze` is available and `--systemd-analyze` is requested, units are also
verified inside a hermetic staging root via `systemd-analyze verify --root=...`.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

UNIT_EXTS = {
    ".service", ".slice", ".socket", ".timer", ".target", ".path",
    ".mount", ".automount", ".scope", ".device", ".swap",
}
STANDARD_SECTIONS = {
    "Unit", "Install", "Service", "Slice", "Socket", "Timer", "Target",
    "Path", "Mount", "Automount", "Swap",
}
SECTION_RE = re.compile(r"^\[([A-Za-z][A-Za-z0-9]{0,31})\]$")
KEY_VALUE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]{0,63})=(.*)$")
SLICE_RE = re.compile(r"^[A-Za-z0-9@._:-]+\.slice$")
MEMORY_RE = re.compile(r"^(infinity|[0-9]+(\.[0-9]+)?%?|[0-9]+[KMGTPE](i?B)?)$")
BUILTIN_SLICES = {"-.slice", "system.slice", "user.slice", "machine.slice"}


def section_allowed(section: str, file_kind: str, is_dropin: bool) -> bool:
    if section not in STANDARD_SECTIONS:
        return False
    if is_dropin:
        return True
    if section in ("Unit", "Install"):
        return True
    expected = {
        ".service": "Service", ".slice": "Slice", ".socket": "Socket",
        ".timer": "Timer", ".target": "Target", ".path": "Path",
        ".mount": "Mount", ".automount": "Automount", ".swap": "Swap",
    }.get(file_kind)
    return section == expected


def parse_directives(text: str, file_kind: str, is_dropin: bool) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Return (directives [(section, key, value)], errors)."""
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    pending_no = 0
    pending = ""
    for idx, raw in enumerate(raw_lines, 1):
        if "\x00" in raw:
            return [], [f"line {idx}: contains NUL byte"]
        if idx == 1 and raw.startswith("\ufeff"):
            raw = raw[1:]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            if pending:
                pending += " "
                continue
            continue
        if raw.rstrip().endswith("\\") and not raw.rstrip().endswith("\\\\"):
            if not pending:
                pending_no = idx
            pending += raw.rstrip()[:-1] + " "
            continue
        if pending:
            lines.append((pending_no, pending + stripped))
            pending = ""
        else:
            lines.append((idx, raw))
    if pending:
        lines.append((pending_no, pending))

    directives: list[tuple[str, str, str]] = []
    errors: list[str] = []
    current_section = ""
    for no, raw in lines:
        stripped = raw.strip()
        if stripped.startswith("["):
            m = SECTION_RE.fullmatch(stripped)
            if not m or " " in stripped:
                errors.append(f"line {no}: invalid section header {stripped!r} (sections must not take arguments)")
                current_section = ""
                continue
            current_section = m.group(1)
            if not section_allowed(current_section, file_kind, is_dropin):
                errors.append(f"line {no}: section [{current_section}] is not valid in this unit file type")
            continue
        m = KEY_VALUE_RE.match(raw.lstrip())
        if not m:
            errors.append(f"line {no}: expected Key=Value directive, got {stripped[:80]!r}")
            continue
        if not current_section:
            errors.append(f"line {no}: directive {m.group(1)} appears before any [Section]")
            continue
        directives.append((current_section, m.group(1), m.group(2)))
    return directives, errors


def first_exec_token(cmd: str) -> str:
    s = cmd.strip()
    while s and s[0] in "@-:+!":
        s = s[1:]
    parts = s.split()
    return parts[0] if parts else ""


def verify_unit_file(path: Path, known_slices: set[str]) -> list[str]:
    name = path.name
    is_dropin = name.endswith(".conf")
    file_kind = path.parent.name.rsplit(".", 1)[1] if is_dropin and "." in path.parent.name else path.suffix
    try:
        text = path.read_text(encoding="utf-8")
    except Exception as exc:
        return [f"{path}: cannot read as UTF-8: {exc}"]
    directives, errors = parse_directives(text, file_kind, is_dropin)
    out = [f"{path}: {e}" for e in errors]
    values: dict[str, list[str]] = {}
    sections = set()
    for sec, k, v in directives:
        sections.add(sec)
        values.setdefault(k, []).append(v)

    if not is_dropin:
        if name.endswith(".service"):
            execs = values.get("ExecStart", [])
            svc_type = (values.get("Type") or ["simple"])[0]
            if not execs:
                out.append(f"{path}: service unit is missing ExecStart=")
            if len(execs) > 1 and svc_type != "oneshot":
                out.append(f"{path}: multiple ExecStart= only allowed for Type=oneshot (got {svc_type})")
            if svc_type == "dbus" and not values.get("BusName"):
                out.append(f"{path}: Type=dbus requires BusName=")
            for ex in execs:
                token = first_exec_token(ex)
                if not token or not (token.startswith("/") or re.fullmatch(r"[A-Za-z0-9._+-]+", token)):
                    out.append(f"{path}: ExecStart executable token {token!r} is invalid")
        if name.endswith(".slice") and "Slice" not in sections:
            out.append(f"{path}: slice unit is missing [Slice] section")

    for sl in values.get("Slice", []):
        if sl and (not SLICE_RE.fullmatch(sl) or not (sl in known_slices or sl in BUILTIN_SLICES or sl.startswith("user-"))):
            out.append(f"{path}: Slice={sl} does not reference an existing .slice unit")
    for key in ("MemoryMax", "MemoryHigh", "MemoryMin", "MemoryLow"):
        for val in values.get(key, []):
            if val and not MEMORY_RE.fullmatch(val):
                out.append(f"{path}: {key}={val} has invalid byte/percentage syntax")
    return out


def is_dropin_path(p: Path) -> bool:
    return p.name.endswith(".conf") and p.parent.name.endswith(".d")


def collect_unit_files(dirs: list[Path], explicit: list[Path]) -> tuple[list[Path], list[Path], set[str]]:
    bases: list[Path] = []
    dropins: list[Path] = []
    slices: set[str] = set(BUILTIN_SLICES)
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            if p.suffix in UNIT_EXTS:
                bases.append(p)
                if p.suffix == ".slice":
                    slices.add(p.name)
            elif is_dropin_path(p):
                dropins.append(p)
    for p in explicit:
        if p.is_symlink() or not p.is_file():
            continue
        if is_dropin_path(p) or p.suffix == ".conf":
            dropins.append(p)
        elif p.suffix in UNIT_EXTS:
            bases.append(p)
            if p.suffix == ".slice":
                slices.add(p.name)
    return sorted(set(bases)), sorted(set(dropins)), slices


def verify_with_systemd_analyze(bases: list[Path], dropins: list[Path]) -> tuple[bool, str]:
    tool = shutil.which("systemd-analyze")
    if not tool:
        return False, "systemd-analyze not found on PATH"
    with tempfile.TemporaryDirectory(prefix="linas-sd-verify-") as tmp:
        root = Path(tmp)
        sys_units = root / "usr/lib/systemd/system"
        etc_units = root / "etc/systemd/system"
        sys_units.mkdir(parents=True)
        etc_units.mkdir(parents=True)
        # Mirror host system units so Wants/After/Requires resolve against real targets/services.
        for host_dir in (Path("/usr/lib/systemd/system"), Path("/lib/systemd/system")):
            if not host_dir.is_dir():
                continue
            for item in host_dir.iterdir():
                if item.suffix in UNIT_EXTS and item.resolve().is_file():
                    dst = sys_units / item.name
                    if not dst.exists():
                        try:
                            shutil.copyfile(item.resolve(), dst)
                        except OSError:
                            pass
        staged_targets: list[Path] = []
        all_slices = set(BUILTIN_SLICES) | {p.name for p in bases if p.suffix == ".slice"}
        for b in bases:
            dst = sys_units / b.name
            shutil.copyfile(b, dst)
            staged_targets.append(dst)
            # Provide dummy executable files in staging root for ExecStart checks.
            directives, _ = parse_directives(b.read_text(encoding="utf-8"), b.suffix, False)
            for _, k, v in directives:
                if k in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop") and v:
                    tok = first_exec_token(v)
                    if tok.startswith("/"):
                        exe = root / tok.lstrip("/")
                        exe.parent.mkdir(parents=True, exist_ok=True)
                        if not exe.exists():
                            exe.write_text("#!/bin/sh\nexit 0\n")
                            exe.chmod(0o755)
        for d in dropins:
            parent_unit = d.parent.name[:-2] if d.parent.name.endswith(".d") else ""
            dd = etc_units / (parent_unit + ".d")
            dd.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(d, dd / d.name)
        # Ensure core target units always exist even on minimal containers.
        for req in ("multi-user.target", "sysinit.target", "sockets.target", "network.target", "network-online.target", "local-fs.target"):
            p = sys_units / req
            if not p.exists():
                p.write_text("[Unit]\nDescription=staged target\n")
        cmd = [tool, "verify", f"--root={root}"] + [str(p) for p in staged_targets]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        return proc.returncode == 0, proc.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="explicit unit or drop-in files, or directories")
    parser.add_argument("--unit-dir", action="append", default=[], help="additional unit search directory")
    parser.add_argument("--systemd-analyze", action="store_true", help="also run systemd-analyze verify in a staging root")
    args = parser.parse_args(argv)

    repo = Path(__file__).resolve().parents[1]
    dirs = [Path(d) for d in args.unit_dir]
    explicit: list[Path] = []
    for item in args.paths:
        p = Path(item)
        if p.is_dir():
            dirs.append(p)
        else:
            explicit.append(p)
    if not dirs and not explicit:
        dirs.append(repo / "packaging/systemd")
        explicit.append(repo / "packaging/nginx/nginx.service.d-linas.conf")

    bases, dropins, slices = collect_unit_files(dirs, explicit)
    errors: list[str] = []
    for f in bases + dropins:
        errors.extend(verify_unit_file(f, slices))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Pure-Python systemd unit check passed: {len(bases)} units, {len(dropins)} drop-ins")
    if args.systemd_analyze:
        ok, output = verify_with_systemd_analyze(bases, dropins)
        if not ok:
            print(output, file=sys.stderr)
            return 1
        print("systemd-analyze verify passed in hermetic staging root")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
