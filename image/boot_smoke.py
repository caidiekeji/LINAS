#!/usr/bin/env python3
"""QEMU + OVMF（UEFI）冷启动冒烟验收。

用途：在无图形界面的 CI 运行器上真实冷启动 LINAS 磁盘镜像/安装 ISO，
从串口日志确认：
  1. UEFI 固件 -> systemd-boot -> A 槽 UKI 确实加载了自研内核（`Linux version <release>`）；
  2. 内核能挂载 root 并进入 systemd 用户态（`Reached target` / `Startup finished in`）；
  3. 没有出现内核 panic / 根挂载失败 / UEFI 引导失败等致命错误。

用法：
    python3 image/boot_smoke.py --disk /tmp/linas-image-build/linas.img \
        --release 6.12.123-linas1 --log out/uefi-boot-serial.log --timeout 480

依赖：qemu-system-x86_64、OVMF（Ubuntu: `apt-get install qemu-system-x86 ovmf`）。
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OVMF_CANDIDATES = [
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
    ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
    ("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
    ("/usr/share/edk2-ovmf/x64/OVMF_CODE.fd", "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"),
]

FATAL_PATTERNS = [
    (r"Kernel panic - not syncing", "kernel panic"),
    (r"Failed to mount.*root|Unable to mount root fs|VFS: Cannot open root device", "root mount failed"),
    (r"Timed out waiting for device", "root device timeout"),
    (r"BdsDxe: failed to load|no bootable option|Failed to start .*Boot Manager", "UEFI boot failed"),
    (r"systemd\[1\]: Failed to mount /|Dependency failed for /", "systemd mount failure"),
]

KERNEL_BANNER_RE = re.compile(r"Linux version ([0-9][^\s(]*)")
USERSPACE_RE = re.compile(r"Startup finished in|Reached target|linas login:")


def find_ovmf(code: str | None = None, variables: str | None = None) -> tuple[str, str]:
    """定位 OVMF 代码/变量固件。显式传入时要求两者都存在。"""
    if code or variables:
        if not (code and variables):
            raise RuntimeError("OVMF_CODE 与 OVMF_VARS 必须成对指定")
        for path in (code, variables):
            if not Path(path).is_file():
                raise RuntimeError(f"OVMF 固件文件不存在：{path}")
        return code, variables
    for code_path, vars_path in OVMF_CANDIDATES:
        if Path(code_path).is_file() and Path(vars_path).is_file():
            return code_path, vars_path
    raise RuntimeError(
        "未找到 OVMF 固件，请安装 ovmf 包（/usr/share/OVMF/OVMF_CODE_4M.fd）"
        "或通过 --ovmf-code/--ovmf-vars 指定")


def choose_accel() -> str:
    """有 KVM 用 KVM，否则退回多线程 TCG（慢但可用）。"""
    kvm = Path("/dev/kvm")
    if kvm.exists() and os.access(kvm, os.R_OK | os.W_OK):
        return "kvm"
    return "tcg,thread=multi"


def build_qemu_command(
    qemu: str,
    ovmf_code: str,
    ovmf_vars: str,
    *,
    serial_log: str | os.PathLike[str],
    disk: str | os.PathLike[str] | None = None,
    iso: str | os.PathLike[str] | None = None,
    mem_mb: int = 2048,
    smp: int = 2,
    accel: str | None = None,
) -> list[str]:
    """构造 headless QEMU 启动命令：pflash 固件 + 串口落文件 + 磁盘/光驱。"""
    if not disk and not iso:
        raise ValueError("必须指定 disk 或 iso")
    cmd = [
        qemu,
        "-machine", "q35",
        "-m", str(mem_mb),
        "-smp", str(smp),
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-nic", "none",
        "-serial", f"file:{serial_log}",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
    ]
    if accel:
        cmd += ["-accel", accel]
        if accel == "kvm":
            cmd += ["-cpu", "host"]
    if disk:
        cmd += ["-drive", f"file={disk},format=raw,if=virtio,cache=unsafe"]
    if iso:
        cmd += ["-drive", f"file={iso},media=cdrom,readonly=on"]
    return cmd


def evaluate_serial(text: str, release: str) -> dict:
    """解析串口日志，返回内核/用户态/致命错误判定。"""
    banner = KERNEL_BANNER_RE.search(text)
    verdict: dict = {
        "kernel_seen": banner.group(1) if banner else None,
        "kernel": bool(banner and banner.group(1) == release),
        "userspace": bool(USERSPACE_RE.search(text)),
        "fatal": None,
    }
    for pattern, reason in FATAL_PATTERNS:
        if re.search(pattern, text):
            verdict["fatal"] = reason
            break
    return verdict


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def tail_lines(text: str, count: int = 100) -> str:
    lines = text.splitlines()
    return "\n".join(lines[-count:])


def terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def wait_for_boot(cmd: list[str], log_path: Path, release: str,
                  timeout: float, poll: float = 2.0) -> tuple[bool, dict, str, int | None]:
    """启动 QEMU 并轮询串口日志，直到通过、致命错误、进程退出或超时。"""
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    deadline = time.time() + timeout
    try:
        while True:
            text = read_text(log_path)
            verdict = evaluate_serial(text, release)
            if verdict["fatal"]:
                return False, verdict, text, None
            if verdict["kernel"] and verdict["userspace"]:
                return True, verdict, text, None
            rc = proc.poll()
            if rc is not None:
                # 进程退出前最后再读一次，避免刚好命中标记却判失败
                text = read_text(log_path)
                verdict = evaluate_serial(text, release)
                ok = bool(verdict["kernel"] and verdict["userspace"] and not verdict["fatal"])
                return ok, verdict, text, rc
            if time.time() > deadline:
                return False, verdict, text, None
            time.sleep(poll)
    finally:
        terminate(proc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LINAS QEMU/OVMF UEFI 冷启动冒烟验收")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--disk", help="raw 磁盘镜像路径（16 GiB 稀疏 linas.img）")
    src.add_argument("--iso", help="UEFI 安装 ISO 路径")
    parser.add_argument("--release", required=True, help="期望的内核版本（如 6.12.123-linas1）")
    parser.add_argument("--log", default=None, help="串口日志输出路径")
    parser.add_argument("--timeout", type=float, default=480.0, help="等待启动完成的秒数")
    parser.add_argument("--mem-mb", type=int, default=2048)
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--qemu", default=None, help="qemu-system-x86_64 可执行文件路径")
    parser.add_argument("--ovmf-code", default=None)
    parser.add_argument("--ovmf-vars", default=None)
    parser.add_argument("--accel", default=None, help="强制加速方式（kvm / tcg,thread=multi）")
    args = parser.parse_args(argv)

    qemu = args.qemu or shutil.which("qemu-system-x86_64")
    if not qemu:
        print("ERROR: 未找到 qemu-system-x86_64，请安装 qemu-system-x86", file=sys.stderr)
        return 2
    try:
        ovmf_code, ovmf_vars = find_ovmf(args.ovmf_code, args.ovmf_vars)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    source = Path(args.disk or args.iso)
    if not source.is_file():
        print(f"ERROR: 启动介质不存在：{source}", file=sys.stderr)
        return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="linas-boot-smoke-"))
    log_path = Path(args.log) if args.log else tmpdir / "serial.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if log_path.exists():
        log_path.unlink()  # `-serial file:` 会截断，但预先清理避免读到旧日志
    # OVMF 会写回变量区，必须用副本，不能污染系统固件文件
    vars_copy = tmpdir / "OVMF_VARS.fd"
    shutil.copyfile(ovmf_vars, vars_copy)

    accel = args.accel or choose_accel()
    cmd = build_qemu_command(
        qemu, ovmf_code, str(vars_copy), serial_log=log_path,
        disk=args.disk, iso=args.iso, mem_mb=args.mem_mb, smp=args.smp, accel=accel)
    print(f"boot-smoke: accel={accel} source={source} release={args.release} timeout={args.timeout}s")
    print("boot-smoke: cmd=" + " ".join(cmd))

    ok, verdict, text, rc = wait_for_boot(cmd, log_path, args.release, args.timeout)
    print(f"boot-smoke: verdict={verdict} (qemu rc={rc})")
    if ok:
        for line in text.splitlines():
            if "Linux version" in line or "Startup finished in" in line or "Reached target" in line:
                print("  " + line.strip()[:200])
        print(f"boot-smoke: PASS kernel={verdict['kernel_seen']} userspace=yes log={log_path}")
        return 0
    if verdict["kernel_seen"] and not verdict["kernel"]:
        print(f"ERROR: 串口日志里的内核版本是 {verdict['kernel_seen']}，不是期望的 {args.release}",
              file=sys.stderr)
    else:
        print(f"ERROR: UEFI 冷启动未在 {args.timeout}s 内完成（fatal={verdict['fatal']}）",
              file=sys.stderr)
    print("---- serial tail ----", file=sys.stderr)
    print(tail_lines(text, 120), file=sys.stderr)
    print(f"---- full log: {log_path} ----", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
