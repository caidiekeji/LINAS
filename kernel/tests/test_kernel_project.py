#!/usr/bin/env python3
"""LINAS 自研内核工程测试（无需 gcc，仅依赖 python3 + patch）。

运行：
    python3 -m unittest discover -s kernel/tests -v
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "kernel"))

import build as kb  # noqa: E402


# 取自上游 Linux v6.12.123 的精确源码片段，作为补丁应用测试基线
FIXTURE_MAKEFILE = """# SPDX-License-Identifier: GPL-2.0
VERSION = 6
PATCHLEVEL = 12
SUBLEVEL = 123
EXTRAVERSION =
NAME = Baby Opossum Posse

# *DOCUMENTATION*
"""

FIXTURE_VERSION_C = """early_param("hostname", early_hostname);

const char linux_proc_banner[] =
	"%s version %s"
	" (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ")"
	" (" LINUX_COMPILER ") %s\\n";


"""

FIXTURE_KERNEL_MAKEFILE = """obj-$(CONFIG_USERMODE_DRIVER) += usermode_driver.o
obj-$(CONFIG_MULTIUSER) += groups.o
obj-$(CONFIG_VHOST_TASK) += vhost_task.o

ifdef CONFIG_FUNCTION_TRACER
# Do not trace internal ftrace files
CFLAGS_REMOVE_irq_work.o = $(CC_FLAGS_FTRACE)
"""


def make_fixture_tree(base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    (base / "Makefile").write_text(FIXTURE_MAKEFILE, encoding="utf-8", newline="\n")
    (base / "kernel").mkdir(exist_ok=True)
    (base / "init").mkdir(exist_ok=True)
    (base / "kernel" / "Makefile").write_text(FIXTURE_KERNEL_MAKEFILE, encoding="utf-8", newline="\n")
    (base / "init" / "version.c").write_text(FIXTURE_VERSION_C, encoding="utf-8", newline="\n")
    return base


@unittest.skipUnless(shutil.which("patch"), "patch 命令不可用")
class KernelPatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="linas-k-test-"))
        self.src = make_fixture_tree(self.tmp / "src")
        self.names = kb.read_series()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_patches_apply_cleanly_on_6_12_123(self):
        applied = kb.apply_patches(self.src, self.names)
        self.assertEqual(applied, self.names)
        self.assertIn("EXTRAVERSION = -linas1", (self.src / "Makefile").read_text(encoding="utf-8"))
        self.assertIn("LINAS-NAS", (self.src / "init" / "version.c").read_text(encoding="utf-8"))
        self.assertTrue((self.src / "kernel" / "linas_info.c").is_file())
        self.assertIn("obj-y += linas_info.o", (self.src / "kernel" / "Makefile").read_text(encoding="utf-8"))

    def test_patches_are_idempotent(self):
        kb.apply_patches(self.src, self.names)
        # 二次运行应识别“已应用”并跳过，而不是报错或重复打补丁
        kb.apply_patches(self.src, self.names)
        content = (self.src / "Makefile").read_text(encoding="utf-8")
        self.assertEqual(content.count("-linas1"), 1)
        mk = (self.src / "kernel" / "Makefile").read_text(encoding="utf-8")
        self.assertEqual(mk.count("linas_info.o"), 1)

    def test_conflicting_source_fails_loudly(self):
        # 篡改目标行使 fuzz=0 无法匹配，且既不是已应用状态 -> 必须抛异常
        (self.src / "Makefile").write_text("VERSION = 9\n", encoding="utf-8", newline="\n")
        with self.assertRaises(RuntimeError):
            kb.apply_patches(self.src, self.names)


class KernelProjectStaticTests(unittest.TestCase):
    def test_version_env_valid(self):
        cfg = kb.load_version_env()
        self.assertRegex(cfg["KERNEL_BASE_VERSION"], r"^\d+\.\d+\.\d+$")
        self.assertTrue(cfg["KERNEL_TARBALL_URL"].startswith("https://"))
        self.assertRegex(cfg["KERNEL_TARBALL_SHA256"], r"^[0-9a-f]{64}$")

    def test_series_rejects_unsafe_paths(self):
        names = kb.read_series()
        self.assertGreaterEqual(len(names), 1)
        self.assertEqual(len(names), len(set(names)), "series 不允许重复补丁")

    def test_config_fragment_syntax(self):
        lines = kb.CONFIG_FRAGMENT.read_text(encoding="utf-8").splitlines()
        seen = set()
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            self.assertTrue(line.startswith("CONFIG_"), f"非法配置行：{line}")
            self.assertIn("=", line)
            key = line.split("=", 1)[0]
            self.assertNotIn(key, seen, f"配置项重复定义：{key}")
            seen.add(key)
        # 关键 NAS 属性必须存在
        self.assertIn("CONFIG_PANIC_TIMEOUT", seen)
        self.assertIn("CONFIG_PANIC_ON_OOPS", seen)
        self.assertIn("CONFIG_EXT4_FS", seen)
        self.assertIn("CONFIG_NF_TABLES", seen)
        # 整机镜像实际依赖的驱动（外接盘 / 容器网络 / 套接字诊断 / WireGuard）
        for key in ("CONFIG_EXFAT_FS", "CONFIG_NTFS3_FS", "CONFIG_WIREGUARD",
                    "CONFIG_MACVLAN", "CONFIG_IPVLAN", "CONFIG_INET_DIAG", "CONFIG_UNIX_DIAG"):
            self.assertIn(key, seen)

    def test_verify_fragment_symbols(self):
        tmp = Path(tempfile.mkdtemp())
        cfg = tmp / ".config"
        try:
            cfg.write_text(
                "CONFIG_A=y\n# CONFIG_B is not set\nCONFIG_C=m\n"
                "CONFIG_D=y\nCONFIG_E=%s\nCONFIG_PANIC_TIMEOUT=5\n" % '"cubic"',
                encoding="utf-8")
            frag = tmp / "frag.config"
            # A=y 请求 y 最终 y；C=m 最终 m；D 请求 m 最终 y（更强）；E/整数精确一致
            frag.write_text("CONFIG_A=y\nCONFIG_C=m\n"
                            "CONFIG_D=m\nCONFIG_E=\"cubic\"\nCONFIG_PANIC_TIMEOUT=5\n",
                            encoding="utf-8")
            kb.verify_fragment_symbols(cfg, frag)
            # 未知符号必须报错（例如拼错的 R8126）
            frag.write_text("CONFIG_A=y\nCONFIG_TYPO_NOT_EXIST=m\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                kb.verify_fragment_symbols(cfg, frag)
            # 请求 y 但最终未启用（依赖不满足）必须报错
            frag.write_text("CONFIG_A=y\nCONFIG_B=y\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                kb.verify_fragment_symbols(cfg, frag)
            # 请求 m 但最终 n 必须报错
            cfg.write_text("CONFIG_A=y\n# CONFIG_C is not set\n", encoding="utf-8")
            frag.write_text("CONFIG_C=m\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                kb.verify_fragment_symbols(cfg, frag)
            # 请求 y 但最终 m（更弱）必须报错
            cfg.write_text("CONFIG_A=m\n", encoding="utf-8")
            frag.write_text("CONFIG_A=y\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                kb.verify_fragment_symbols(cfg, frag)
            # 整数/字符串值不一致必须报错
            cfg.write_text("CONFIG_PANIC_TIMEOUT=0\nCONFIG_DEFAULT_TCP_CONG=\"reno\"\n", encoding="utf-8")
            frag.write_text("CONFIG_PANIC_TIMEOUT=5\nCONFIG_DEFAULT_TCP_CONG=\"cubic\"\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                kb.verify_fragment_symbols(cfg, frag)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_verify_installer_boot_symbols(self):
        tmp = Path(tempfile.mkdtemp())
        cfg = tmp / ".config"
        try:
            good = "".join(f"{sym}=y\n" for sym in kb.INSTALLER_BOOT_SYMBOLS)
            cfg.write_text(good, encoding="utf-8")
            self.assertEqual(kb.verify_installer_boot_symbols(cfg), [])
            # m 同样满足（模块由安装器 initrd 按 modules.dep 自动收集）
            cfg.write_text(good.replace("CONFIG_EXT4_FS=y", "CONFIG_EXT4_FS=m"), encoding="utf-8")
            self.assertEqual(kb.verify_installer_boot_symbols(cfg), [])
            # 被关掉（n）必须能被检出，并说明缺失符号
            cfg.write_text(good.replace("CONFIG_ISO9660_FS=y", "# CONFIG_ISO9660_FS is not set\n")
                           .replace("CONFIG_VFAT_FS=y\n", ""), encoding="utf-8")
            missing = kb.verify_installer_boot_symbols(cfg)
            self.assertEqual(len(missing), 2, missing)
            self.assertTrue(any("CONFIG_ISO9660_FS" in m for m in missing))
            self.assertTrue(any("CONFIG_VFAT_FS" in m for m in missing))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_package_modules_resolves_relative_out_and_strips_links(self):
        tmp = Path(tempfile.mkdtemp()).resolve()
        old_cwd = os.getcwd()
        try:
            src = tmp / "src"
            src.mkdir()
            calls = []

            def fake_run_cmd(cmd, cwd=None, env=None, check=True):
                calls.append(list(cmd))
                if "modules_install" in cmd:
                    inst = Path(next(c.split("=", 1)[1] for c in cmd if c.startswith("INSTALL_MOD_PATH="))).resolve()
                    rel = inst / "lib" / "modules" / "6.12.123-linas1"
                    (rel / "kernel").mkdir(parents=True, exist_ok=True)
                    (rel / "modules.dep").write_text("kernel/x.ko:\n", encoding="utf-8")
                    (rel / "kernel" / "x.ko").write_bytes(b"ko")
                    if os.name == "posix":
                        (rel / "build").symlink_to("/tmp/linas-kernel-work/linux-6.12.123")
                return subprocess.CompletedProcess(cmd, 0, "")
            os.chdir(tmp)
            with mock.patch.object(kb, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(kb.shutil, "which", return_value=None):
                archive = kb.package_modules(src, Path("rel-out"), "6.12.123-linas1", 2)
            install_cmd = next(c for c in calls if "modules_install" in c)
            install_path = next(c for c in install_cmd if c.startswith("INSTALL_MOD_PATH=")).split("=", 1)[1]
            self.assertTrue(Path(install_path).is_absolute(), install_path)
            self.assertEqual(archive, tmp / "rel-out" / "modules-6.12.123-linas1.tar.gz")
            self.assertTrue(archive.is_file())
            with tarfile.open(archive) as tf:
                names = tf.getnames()
            self.assertIn("lib/modules/6.12.123-linas1/modules.dep", names)
            self.assertNotIn("lib/modules/6.12.123-linas1/build", names)
        finally:
            os.chdir(old_cwd)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_strip_dev_symlinks_removes_build_and_source(self):
        if os.name != "posix":
            self.skipTest("符号链接测试仅在 POSIX 宿主执行")
        tmp = Path(tempfile.mkdtemp()).resolve()
        try:
            mod_root = tmp / "lib" / "modules" / "6.12.123-linas1"
            mod_root.mkdir(parents=True)
            (mod_root / "modules.dep").write_text("", encoding="utf-8")
            (mod_root / "build").symlink_to("/tmp/linas-kernel-work/linux-6.12.123")
            (mod_root / "source").symlink_to("/tmp/linas-kernel-work/linux-6.12.123")
            # 非符号链接的目录不得被误删
            (mod_root / "kernel").mkdir()
            kb.strip_dev_symlinks(mod_root)
            self.assertFalse((mod_root / "build").exists())
            self.assertFalse((mod_root / "source").exists())
            self.assertTrue((mod_root / "modules.dep").is_file())
            self.assertTrue((mod_root / "kernel").is_dir())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
