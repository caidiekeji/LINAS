#!/usr/bin/env python3
"""快速、确定性的代码与架构护栏检查（可在本地与 CI 中秒级执行）。"""
from __future__ import annotations

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(condition: bool, message: str) -> None:
    if not condition:
        print(f"FAIL: {message}", file=sys.stderr)
        raise SystemExit(1)


def main() -> None:
    # 1. 前端语法与原生弹窗收敛
    js_files = sorted((ROOT / "web").glob("*.js"))
    check(bool(js_files), "未找到 web/*.js")
    for js in js_files:
        subprocess.run(["node", "--check", str(js)], check=True)
        for lineno, line in enumerate(js.read_text().splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            code = line if "://" in line else line.split("//", 1)[0]
            for m in re.finditer(r"\b(alert|confirm|prompt)\s*\(", code):
                # 排除 uiPrompt/uiConfirm 等自定义封装（名称不同）与显式对象方法调用（如 this.prompt）
                prev = code[m.start() - 1] if m.start() > 0 else " "
                check(prev not in (".", "$"), f"{js.name}:{lineno} 调用原生 {m.group(0)}")

    # 2. 防火墙渲染：禁止 flush ruleset 清空 Docker/libvirt 表；禁止旧版 nftables 不支持的 destroy table
    static_nft = (ROOT / "packaging/nftables.conf").read_text()
    net_rs = (ROOT / "crates/linasd/src/network.rs").read_text()
    for name, text in [("packaging/nftables.conf", static_nft), ("network.rs", net_rs)]:
        for ln in text.splitlines():
            if "flush ruleset" not in ln:
                continue
            # network.rs 中“// 单事务...绝不 flush ruleset”注释允许出现该字样；字符串字面量与 nft 配置行不允许。
            is_comment = ln.strip().startswith(("#", "//", "check(")) or "!conf.contains(\"flush ruleset\")" in ln
            check(is_comment, f"{name} 可执行内容含 flush ruleset: {ln.strip()[:90]}")
        check("destroy table" not in text, f"{name} 含旧版不兼容的 destroy table")
    apply_body = net_rs.split("pub async fn apply_firewall", 1)[1].split("\npub async fn", 1)[0]
    check(apply_body.index('"-c"') < apply_body.index('"/etc/nftables.conf"'), "apply_firewall 必须先 nft -c 校验再写持久配置")

    # 3. 媒体服务独立 Unix 身份与 cgroup 沙箱不可回退
    for kind in ["cinema", "photos", "music"]:
        unit = (ROOT / f"packaging/systemd/linas-{kind}.service").read_text()
        check(f"User=linas-{kind}\n" in unit and "\nUser=linas\n" not in unit, f"linas-{kind} 回退共享 linas 用户")
        check("PrivateTmp=true" in unit and "ProtectSystem=strict" in unit, f"linas-{kind} 缺少文件系统沙箱")
        check("Environment=LINAS_INTERNAL_SOCKET=/run/linas/internal.sock" in unit, f"linas-{kind} 未指定主控内部 socket")
    slice_unit = (ROOT / "packaging/systemd/linas-tasks.slice").read_text()
    check("IOWeight=" in slice_unit and "TasksMax=" in slice_unit, "linas-tasks.slice 缺少资源限额")

    # 4. DLNA 特权写入只能经窄接口 ApplyDlna（D-Bus XML 与 media 代码一致）
    priv_rs = (ROOT / "crates/linasd-priv/src/lib.rs").read_text()
    check("async fn apply_dlna(" in priv_rs, "linasd-priv 缺少 apply_dlna 接口")
    for f in ["media.rs", "media_app/media.rs"]:
        check('"ApplyDlna"' in (ROOT / "crates/linasd/src" / f).read_text(), f"{f} 未调用窄接口 ApplyDlna")
    check('"/etc/minidlna.conf"' not in (ROOT / "crates/linasd/src/media.rs").read_text(), "media.rs 不得直写 /etc/minidlna.conf")
    for inst in ["global", "cinema", "photos", "music"]:
        check(f'"{inst}"' in priv_rs, f"linasd-priv 未覆盖 DLNA 实例 {inst}")
    check("authorize_dlna" in priv_rs and "media_app_for_uid" in priv_rs, "linasd-priv 缺少 DLNA 实例调用方授权隔离")
    dlna_unit = (ROOT / "packaging/systemd/linas-dlna@.service").read_text()
    check("User=minidlna\n" in dlna_unit and "ProtectSystem=strict" in dlna_unit and "MemoryMax=512M" in dlna_unit, "linas-dlna@.service 缺少独立身份或沙箱限额")
    check("CONFIGFILE=/etc/minidlna-%i.conf" in dlna_unit, "linas-dlna@.service 未按实例读取配置")
    internal_rs = (ROOT / "crates/linasd/src/internal_api.rs").read_text()
    check("peer_cred()" in internal_rs and "internal.sock" in (ROOT / "crates/linasd/src/config.rs").read_text(), "主控内部 API 必须使用内核凭据并监听 /run/linas/internal.sock")
    check('"/internal/v1/media/dlna-state"' in internal_rs, "主控内部 API 缺少 DLNA 端口同步路由")
    check("media.dlna.apps" in (ROOT / "crates/linasd/src/network.rs").read_text(), "防火墙渲染未纳入各应用 DLNA 实例端口")
    priv_tests = (ROOT / "crates/linasd-priv/src/lib.rs").read_text()
    check("AuthorizedCaller::authorize_dlna" in priv_tests, "linasd-priv 缺少 DLNA 跨实例拒绝测试")
    root = ET.parse(ROOT / "packaging/dbus/org.linas.Priv1.conf").getroot()
    policy_users = {p.attrib.get("user") for p in root.findall("policy")}
    check({"linas", "linas-cinema", "linas-photos", "linas-music"}.issubset(policy_users), "D-Bus 策略未覆盖媒体独立用户")

    # 5. 更新签名公钥必须放在非 linasd 可写的 /usr/lib/linas 下
    for src in ["crates/linasd/src/updates.rs", "crates/linasd/src/runtime_packages.rs", "crates/linasd/src/ops_ext.rs", "image/build.py"]:
        check("/etc/linas/update.pub" not in (ROOT / src).read_text(), f"{src} 仍引用可写 /etc/linas/update.pub")

    # 6. 运维脚本可解析
    subprocess.run(["bash", "-n", str(ROOT / "scripts/zfs_resilience_drill.sh")], check=True)
    print("QUALITY_GUARDRAILS_OK")


if __name__ == "__main__":
    main()
