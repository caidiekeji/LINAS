#!/usr/bin/env python3
"""Build signed optional runtime bundles for LINAS (Docker engine and K3s).

All payloads come from the offline package cache under image/.cache/trixie-debs
or the pinned tool cache. The resulting archives stay on the data pool; only
whitelisted links and systemd units are registered by linas-package-install.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = ROOT / "image"
OUT = IMAGE / "out" / "packages"
K3S = IMAGE / ".cache" / "tools" / "k3s"
DEBS = IMAGE / ".cache" / "trixie-debs"
KEY = IMAGE / "keys" / "update.key"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fd:
        for chunk in iter(lambda: fd.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_archive(archive: Path, stage: Path, rels: list[str]) -> None:
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(stage / "package.json", arcname="package.json", recursive=False)
        for rel in rels:
            src = stage / rel
            info = tf.gettarinfo(str(src), arcname=rel)
            info.uid = info.gid = 0
            info.mtime = int(time.time())
            with src.open("rb") as fd:
                tf.addfile(info, fd)


def deb_path(prefix: str) -> Path:
    hits = sorted(DEBS.glob(prefix + "_*.deb"))
    if not hits:
        raise RuntimeError(f"Debian package cache missing {prefix}: {DEBS}")
    return hits[-1]


def extract_deb_files(prefix: str, files: list[str], dest: Path, mode: int = 0o755) -> None:
    """Copy selected payload files out of a cached .deb into the staging tree."""
    deb = deb_path(prefix)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="linas-deb-") as tmp:
        subprocess.run(["dpkg-deb", "-x", str(deb), tmp], check=True)
        for rel in files:
            src = Path(tmp) / rel.lstrip("/")
            if not src.is_file():
                raise RuntimeError(f"{deb.name} does not contain {rel}")
            dst = dest / Path(rel).name
            shutil.copyfile(src, dst)
            os.chmod(dst, mode)


def build_k3s() -> dict:
    if not K3S.is_file():
        raise RuntimeError(f"k3s cache missing: {K3S}")
    version = "v1.37.4+k3s1"
    stage = OUT / ".stage-k3s"
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "rootfs/bin").mkdir(parents=True)
    (stage / "rootfs/units").mkdir(parents=True)
    shutil.copyfile(K3S, stage / "rootfs/bin/k3s")
    os.chmod(stage / "rootfs/bin/k3s", 0o755)
    # priv_exec resolves allowed commands from /usr/lib/linas; kubectl is k3s' built-in client.
    wrapper = stage / "rootfs/bin/kubectl"
    wrapper.write_text("#!/bin/sh\nexec /usr/lib/linas/k3s kubectl \"$@\"\n")
    os.chmod(wrapper, 0o755)
    (stage / "rootfs/units/k3s.service").write_text("""[Unit]
Description=Lightweight Kubernetes (LINAS signed runtime package)
Documentation=https://docs.k3s.io/
After=network-online.target local-fs.target linas-zfs-load.service
Wants=network-online.target linas-zfs-load.service

[Service]
Type=notify
Environment=PATH=/usr/lib/linas:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/lib/linas/k3s server --disable traefik --disable servicelb --write-kubeconfig-mode 644
Restart=always
RestartSec=5
LimitNOFILE=1048576
KillMode=process
Delegate=yes
TasksMax=infinity

[Install]
WantedBy=multi-user.target
""")
    manifest = {
        "id": "k3s", "name": "K3s 轻量 Kubernetes", "version": version,
        "description": "按需安装到数据池的 K3s 运行时；包含签名校验后的二进制与 systemd 单元。",
        "service": "k3s",
        "links": [
            {"from": "rootfs/bin/k3s", "to": "/usr/lib/linas/k3s"},
            {"from": "rootfs/bin/kubectl", "to": "/usr/lib/linas/kubectl"},
        ],
        "units": [{"source": "rootfs/units/k3s.service", "name": "k3s.service", "enable": True, "start": True}],
        "requires_restart": False,
    }
    (stage / "package.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    archive = OUT / f"k3s-{version}.tar.gz"
    write_archive(archive, stage, ["rootfs/bin/k3s", "rootfs/bin/kubectl", "rootfs/units/k3s.service"])
    shutil.rmtree(stage)
    return {
        "id": "k3s", "name": "K3s 轻量 Kubernetes", "version": version, "category": "kubernetes",
        "description": "轻量 Kubernetes 运行时，按需安装到数据池。",
        "archive": archive.name, "sha256": sha256(archive), "size_bytes": archive.stat().st_size,
        "service": "k3s", "restart_required": False,
    }


def build_docker() -> dict:
    version = "26.1.5"
    stage = OUT / ".stage-docker"
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "rootfs/bin").mkdir(parents=True)
    (stage / "rootfs/units").mkdir(parents=True)

    extract_deb_files("docker.io", ["/usr/sbin/dockerd", "/usr/sbin/docker-proxy"], stage / "rootfs/bin")
    extract_deb_files("docker-cli", ["/usr/bin/docker"], stage / "rootfs/bin")
    extract_deb_files("containerd", [
        "/usr/bin/containerd", "/usr/bin/containerd-shim",
        "/usr/bin/containerd-shim-runc-v1", "/usr/bin/containerd-shim-runc-v2",
        "/usr/bin/ctr",
    ], stage / "rootfs/bin")
    extract_deb_files("runc", ["/usr/sbin/runc"], stage / "rootfs/bin")
    extract_deb_files("tini", ["/usr/bin/tini-static"], stage / "rootfs/bin")

    # The Debian base rootfs already provides libc, libsystemd0, libseccomp2 and iptables.
    binaries = [
        "docker", "dockerd", "docker-proxy", "containerd", "containerd-shim",
        "containerd-shim-runc-v1", "containerd-shim-runc-v2", "ctr", "runc",
        "tini-static",
    ]
    (stage / "rootfs/units/containerd.service").write_text("""[Unit]
Description=containerd container runtime (LINAS signed runtime package)
Documentation=https://containerd.io
After=network.target local-fs.target linas-zfs-load.service
Wants=linas-zfs-load.service

[Service]
Type=notify
Environment=PATH=/usr/lib/linas:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/lib/linas/containerd
Delegate=yes
KillMode=process
Restart=always
RestartSec=5
LimitNOFILE=infinity
TasksMax=infinity
OOMScoreAdjust=-999

[Install]
WantedBy=multi-user.target
""")
    (stage / "rootfs/units/docker.service").write_text("""[Unit]
Description=Docker Application Container Engine (LINAS signed runtime package)
Documentation=https://docs.docker.com
After=network-online.target local-fs.target linas-zfs-load.service containerd.service
Wants=network-online.target linas-zfs-load.service
Requires=containerd.service

[Service]
Type=notify
Environment=PATH=/usr/lib/linas:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStartPre=-/sbin/modprobe br_netfilter
ExecStart=/usr/lib/linas/dockerd --containerd=/run/containerd/containerd.sock --userland-proxy-path=/usr/lib/linas/docker-proxy
ExecReload=/bin/kill -s HUP $MAINPID
TimeoutStartSec=0
Restart=always
RestartSec=3
LimitNPROC=infinity
LimitCORE=infinity
LimitNOFILE=infinity
TasksMax=infinity
Delegate=yes
KillMode=process
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
""")
    manifest = {
        "id": "docker", "name": "Docker 引擎", "version": version,
        "description": "按需安装到数据池的 Docker Engine、containerd 与 CLI；未预装时由应用页引导安装并启动服务。",
        "service": "docker",
        "links": [{"from": f"rootfs/bin/{name}", "to": f"/usr/lib/linas/{name}"} for name in binaries],
        "units": [
            {"source": "rootfs/units/containerd.service", "name": "containerd.service", "enable": True, "start": True},
            {"source": "rootfs/units/docker.service", "name": "docker.service", "enable": True, "start": True},
        ],
        "requires_restart": False,
    }
    (stage / "package.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    archive = OUT / f"docker-{version}.tar.gz"
    write_archive(archive, stage, ["rootfs/bin/" + name for name in binaries] + [
        "rootfs/units/containerd.service", "rootfs/units/docker.service",
    ])
    shutil.rmtree(stage)
    return {
        "id": "docker", "name": "Docker 引擎", "version": version, "category": "container",
        "description": "Docker Engine / containerd / docker CLI，按需安装到数据池并注册系统服务。",
        "archive": archive.name, "sha256": sha256(archive), "size_bytes": archive.stat().st_size,
        "service": "docker", "restart_required": False,
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    packages = [build_k3s(), build_docker()]
    index = {"version": time.strftime("%Y.%m.%d"), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "packages": packages}
    index_path = OUT / "index.json"
    index_path.write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n")
    if not KEY.is_file():
        raise RuntimeError(f"signing key missing: {KEY}")
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(KEY), "-rawin", "-in", str(index_path), "-out", str(OUT / "index.json.sig")], check=True)
    print("signed runtime package index:", index_path)
    for pkg in packages:
        print(f"  {pkg['id']} {pkg['version']} {pkg['size_bytes']} bytes sha256={pkg['sha256']}")


if __name__ == "__main__":
    main()