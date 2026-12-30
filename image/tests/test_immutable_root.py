from __future__ import annotations

import gzip
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class ImmutableRootBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_env = os.environ.get("LINAS_BUILD_DIR")
        os.environ["LINAS_BUILD_DIR"] = str(Path(self.tmp.name) / "build")
        self.build = load_module(f"linas_build_{os.getpid()}", ROOT / "image" / "build.py")

    def tearDown(self):
        self.tmp.cleanup()
        if self.old_env is None:
            os.environ.pop("LINAS_BUILD_DIR", None)
        else:
            os.environ["LINAS_BUILD_DIR"] = self.old_env

    def test_initrd_hook_appended_as_valid_cpio_segment(self):
        base = Path(self.tmp.name) / "base.img"
        base_bytes = gzip.compress(b"fake-base-initrd")
        base.write_bytes(base_bytes)
        out = self.build.immutable_initrd(base)
        raw1 = out.read_bytes()
        self.assertEqual(out, self.build.immutable_initrd(base), "重复构建必须复用缓存文件")
        self.assertEqual(out.read_bytes(), raw1)
        # 再次写不同内容时应更新缓存
        base.write_bytes(base_bytes + b"changed")
        out2 = self.build.immutable_initrd(base)
        raw = out2.read_bytes()
        self.assertNotEqual(raw, raw1)
        self.assertTrue(raw.startswith(base.read_bytes()), "保留原始 initrd 字节前缀")
        appended = gzip.decompress(raw[len(base.read_bytes()):])
        self.assertTrue(appended.startswith(b"070701"))
        self.assertIn(b"scripts/local-bottom/linas-overlays\x00", appended)
        self.assertIn(b"TRAILER!!!\x00", appended)
        self.assertIn(self.build.IMMUTABLE_OVERLAY_HOOK.encode(), appended)
        src = (ROOT / "image" / "build.py").read_text(encoding="utf-8")
        self.assertIn("rootwait ro", src)
        self.assertNotIn("rootwait rw", src)

    def test_target_fstab_satisfies_installer_invariant_without_root_pin(self):
        fstab = self.build.target_fstab_text(None)
        self.assertIn("PARTLABEL=LINAS_DATA /system-data ext4", fstab)
        self.assertNotIn(" / ext4 ", fstab, "installer.py 拒绝带根 / ext4 行的 fstab")

    def test_overlay_hook_shell_syntax_valid(self):
        if os.name != "posix":
            self.skipTest("sh -n 仅在 POSIX 宿主执行")
        script = Path(self.tmp.name) / "linas-overlays"
        script.write_text(self.build.IMMUTABLE_OVERLAY_HOOK)
        proc = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class Aria2LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.launcher = load_module(
            f"linas_aria2_start_{os.getpid()}",
            ROOT / "packaging" / "linas-aria2-start",
        )
        base = Path(self.tmp.name)
        self.launcher.SECRET_PATH = base / "keys" / "aria2-rpc-secret"
        self.launcher.DEFAULT_DIR_FILE = base / "aria2-default-dir"
        self.launcher.RUNTIME_DIR = base / "run"

    def tearDown(self):
        self.tmp.cleanup()

    def test_secret_created_once_0600_and_reused(self):
        s1 = self.launcher.load_or_create_secret()
        s2 = self.launcher.load_or_create_secret()
        self.assertEqual(s1, s2)
        self.assertGreaterEqual(len(s1), 32)
        if os.name == "posix":
            self.assertEqual(oct(self.launcher.SECRET_PATH.stat().st_mode & 0o777), "0o600")

    def test_symlink_secret_rejected(self):
        if os.name != "posix":
            self.skipTest("symlink 测试在 POSIX 执行")
        real = Path(self.tmp.name) / "other"
        real.write_text("a" * 64)
        self.launcher.SECRET_PATH.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(real, self.launcher.SECRET_PATH)
        with self.assertRaises(RuntimeError):
            self.launcher.load_or_create_secret()

    def test_download_dir_validation(self):
        self.assertIsNone(self.launcher.valid_download_dir("/mnt/tank/../etc"))
        self.assertIsNone(self.launcher.valid_download_dir("/etc"))
        self.assertIsNone(self.launcher.valid_download_dir("mnt/tank/dl"))
        self.assertIsNone(self.launcher.valid_download_dir("/mnt/tank/"))
        with mock.patch.object(Path, "is_symlink", return_value=False), \
             mock.patch.object(Path, "is_dir", return_value=True), \
             mock.patch.object(os, "access", return_value=True):
            self.assertEqual(self.launcher.valid_download_dir("/mnt/tank/downloads"), "/mnt/tank/downloads")
            self.assertEqual(self.launcher.valid_download_dir("/system-data/downloads"), "/system-data/downloads")


if __name__ == "__main__":
    unittest.main()
