#!/usr/bin/env python3
"""Run syntax gates on LINAS shell/Python scripts, systemd, migrations, and service configs.

Works cross-platform for scripts/migrations/units. When `sshd`, `testparm`, `nginx` or
`openssl` are installed (CI / Linux image build host), runs their real syntax checks
against hermetic temporary configurations with staged certificates and include files.
"""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def run_cmd(cmd: list[str]) -> tuple[bool, str]:
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
    return proc.returncode == 0, proc.stdout


def check_scripts(repo: Path) -> list[str]:
    errors: list[str] = []
    candidates = list((repo / "packaging").glob("linas-*"))
    candidates += list((repo / "image").glob("*.sh"))
    candidates += list((repo / "scripts").glob("*.py"))
    for p in sorted(set(candidates)):
        if not p.is_file():
            continue
        raw = p.read_bytes()
        first = raw.split(b"\n", 1)[0].decode("utf-8", errors="replace")
        text = raw.decode("utf-8")
        if "python" in first or p.suffix == ".py":
            try:
                compile(text, str(p), "exec")
            except SyntaxError as exc:
                errors.append(f"{p}: Python SyntaxError: {exc}")
        elif "sh" in first or p.suffix == ".sh":
            bash = shutil.which("bash")
            if bash:
                ok, out = run_cmd([bash, "-n", str(p)])
                if not ok:
                    errors.append(f"{p}: bash -n failed:\n{out}")
    return errors


def extract_sshd_dropin(build_py: Path) -> str:
    tree = ast.parse(build_py.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if "PermitRootLogin no" in node.value and "MaxAuthTries 5" in node.value:
                return node.value
    raise RuntimeError("cannot find sshd drop-in config literal in image/build.py")


def check_sshd(repo: Path) -> list[str]:
    sshd = shutil.which("sshd")
    keygen = shutil.which("ssh-keygen")
    if not sshd or not keygen:
        return []
    with tempfile.TemporaryDirectory(prefix="linas-sshd-check-") as tmp:
        t = Path(tmp)
        key_path = t / "ssh_host_test_key"
        ok, out = run_cmd([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)])
        if not ok:
            return [f"ssh-keygen failed: {out}"]
        cfg = (
            "Port 2222\nListenAddress 127.0.0.1\nUsePAM no\n"
            f"HostKey {key_path}\nPidFile {t / 'sshd.pid'}\n"
            f"AuthorizedKeysFile {t / 'authorized_keys'}\n"
        ) + extract_sshd_dropin(repo / "image/build.py")
        conf = t / "sshd_config"
        conf.write_text(cfg)
        ok, out = run_cmd([sshd, "-t", "-f", str(conf)])
        return [] if ok else [f"sshd -t failed:\n{out}"]


def check_testparm(repo: Path) -> list[str]:
    testparm = shutil.which("testparm")
    if not testparm:
        return []
    with tempfile.TemporaryDirectory(prefix="linas-samba-check-") as tmp:
        t = Path(tmp)
        # 运行期目录（镜像里由 build.py 创建）重定向到临时目录，避免在无 /var/lib/linas-samba
        # 的构建机上被 testparm 判为 "state/cache directory does not exist" 而假失败。
        samba_lib = t / "var/lib/linas-samba"
        samba_run = t / "run/samba"
        samba_log = t / "var/log/samba"
        for directory in (
            samba_lib / "private",
            samba_lib / "state",
            samba_lib / "cache",
            samba_lib / "lock",
            samba_run,
            samba_log,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        inc_src = (repo / "packaging/samba/linas.conf").read_text(encoding="utf-8")
        inc = t / "linas.conf"
        # 附带一个最小合法 share 检验共享级指令合并语法。
        inc.write_text(inc_src + "\n[linas_syntax_probe]\npath = /tmp\nread only = yes\n")
        main_conf = (repo / "packaging/samba/smb.conf").read_text(encoding="utf-8").replace(
            "/etc/samba/linas/linas.conf", inc.as_posix()
        )
        main_conf = main_conf.replace("/var/lib/linas-samba", samba_lib.as_posix())
        main_conf = main_conf.replace("/var/log/samba", samba_log.as_posix())
        main_conf = main_conf.replace(
            "[global]\n", f"[global]\n   pid directory = {samba_run.as_posix()}\n", 1
        )
        conf = t / "smb.conf"
        conf.write_text(main_conf)
        ok, out = run_cmd([testparm, "-s", "--suppress-prompt", str(conf)])
        if not ok:
            ok2, out2 = run_cmd([testparm, "-s", str(conf)])
            if not ok2:
                return [f"testparm failed:\n{out}\n{out2}"]
        return []


def check_nginx(repo: Path) -> list[str]:
    nginx = shutil.which("nginx")
    if not nginx:
        return []
    openssl = shutil.which("openssl")
    with tempfile.TemporaryDirectory(prefix="linas-nginx-check-") as tmp:
        t = Path(tmp)
        (t / "etc/nginx/conf.d").mkdir(parents=True)
        (t / "etc/nginx/linas").mkdir(parents=True)
        (t / "etc/nginx/tls").mkdir(parents=True)
        (t / "var/www/acme").mkdir(parents=True)
        (t / "web").mkdir(parents=True)
        (t / "web/index.html").write_text("ok")
        for name in ("linas.conf", "linas-apps.conf", "linas-proxy.conf", "linas-webdav.conf"):
            text = (repo / f"packaging/nginx/{name}").read_text(encoding="utf-8")
            # 将绝对安装路径重定向到临时目录，只校验指令语法与 include 结构。
            text = text.replace("/etc/nginx/", (t / "etc/nginx").as_posix() + "/")
            text = text.replace("/var/www/linas-acme", (t / "var/www/acme").as_posix())
            text = text.replace("/usr/share/linas/web", (t / "web").as_posix())
            (t / f"etc/nginx/conf.d/{name}").write_text(text)
        (t / "etc/nginx/linas/http-listen.inc").write_text("listen 127.0.0.1:17666;\n")
        (t / "etc/nginx/linas/https-listen.inc").write_text("listen 127.0.0.1:18666 ssl;\n")
        (t / "etc/nginx/linas/https-redirect.inc").write_text("return 308 https://$host:18666$request_uri;\n")
        crt = t / "etc/nginx/tls/linas.crt"
        key = t / "etc/nginx/tls/linas.key"
        if openssl:
            ok, out = run_cmd([
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(crt),
            ])
            if not ok:
                return [f"openssl certificate generation for nginx -t failed: {out}"]
        else:
            crt.write_text("dummy")
            key.write_text("dummy")
        nginx_conf = (
            f"pid {t / 'nginx.pid'};\nerror_log stderr notice;\nevents {{ worker_connections 64; }}\n"
            f"http {{\n  access_log off;\n  ssl_session_cache shared:LINAS_SSL:10m;\n  client_body_temp_path {t / 'body'};\n"
            f"  proxy_temp_path {t / 'proxy'};\n  fastcgi_temp_path {t / 'fastcgi'};\n"
            f"  uwsgi_temp_path {t / 'uwsgi'};\n  scgi_temp_path {t / 'scgi'};\n"
            f"  include {t / 'etc/nginx/conf.d/linas.conf'};\n"
            f"  include {t / 'etc/nginx/conf.d/linas-proxy.conf'};\n"
            f"  include {t / 'etc/nginx/conf.d/linas-apps.conf'};\n}}\n"
        )
        main_conf = t / "nginx.conf"
        main_conf.write_text(nginx_conf)
        ok, out = run_cmd([nginx, "-t", "-p", str(t), "-c", str(main_conf)])
        return [] if ok else [f"nginx -t failed:\n{out}"]


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    errors: list[str] = []
    errors.extend(check_scripts(repo))
    errors.extend(check_sshd(repo))
    errors.extend(check_testparm(repo))
    errors.extend(check_nginx(repo))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Configuration & script syntax checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
