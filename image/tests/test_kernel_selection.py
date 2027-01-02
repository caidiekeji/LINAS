from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = "6.12.123-linas1"


def load_build(tmp: str):
    loader = importlib.machinery.SourceFileLoader(f"linas_build_kernel_{os.getpid()}", str(ROOT / "image" / "build.py"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    old = os.environ.get("LINAS_BUILD_DIR")
    os.environ["LINAS_BUILD_DIR"] = str(Path(tmp) / "build")
    try:
        loader.exec_module(mod)
    finally:
        if old is None:
            os.environ.pop("LINAS_BUILD_DIR", None)
        else:
            os.environ["LINAS_BUILD_DIR"] = old
    return mod


def make_cache(root: Path, *, with_initrd: bool = True, with_config: bool = True,
               boot_symbols_on: bool = True) -> Path:
    cache = root / "linas-kernel"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "build-info.json").write_text(json.dumps({"release": RELEASE}), encoding="utf-8")
    (cache / f"vmlinuz-{RELEASE}").write_bytes(b"bzImage")
    (cache / f"modules-{RELEASE}.tar.gz").write_bytes(b"modules")
    if with_initrd:
        (cache / f"initrd.img-{RELEASE}").write_bytes(b"initrd")
    if with_config:
        symbols = [
            "CONFIG_ISO9660_FS", "CONFIG_BLK_DEV_SR", "CONFIG_CDROM", "CONFIG_VFAT_FS",
            "CONFIG_MSDOS_FS", "CONFIG_NLS_CODEPAGE_437", "CONFIG_NLS_UTF8",
            "CONFIG_BLK_DEV_LOOP", "CONFIG_EXT4_FS", "CONFIG_OVERLAY_FS",
            "CONFIG_BLK_DEV_SD", "CONFIG_SCSI",
        ]
        lines = [f"{s}=y" for s in symbols]
        if not boot_symbols_on:
            lines = [f"{s}=y" for s in symbols[1:]] + ["# CONFIG_ISO9660_FS is not set"]
        (cache / "config").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return cache


class KernelSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.build = load_build(self.tmp_obj.name)
        self.build.CACHE = self.tmp / "cache"
        self.build.BUILD = self.tmp / "build"
        self.build.EXTRACT = self.tmp / "extract"
        self.build.LINAS_KERNEL_CACHE = self.tmp / "linas-kernel"

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_linas_requires_prepared_cache_with_actionable_error(self):
        with self.assertRaises(RuntimeError) as ctx:
            self.build.select_kernel("linas")
        msg = str(ctx.exception)
        self.assertIn("prepare-ci-cache.sh", msg)
        self.assertIn("--kernel debian", msg)

    def test_linas_resolves_release_and_kernel_paths(self):
        cache = make_cache(self.tmp)
        self.build.LINAS_KERNEL_CACHE = cache
        self.build.select_kernel("linas")
        self.assertEqual(self.build.KERNEL_MODE, "linas")
        self.assertEqual(self.build.KERNEL_VERSION, RELEASE)
        self.assertEqual(self.build.kernel_vmlinuz(), cache / f"vmlinuz-{RELEASE}")
        self.assertEqual(self.build.kernel_initrd(), cache / f"initrd.img-{RELEASE}")
        self.assertEqual(self.build.ZFS_MODULES, self.build.CACHE / "zfs-modules" / RELEASE)

    def test_linas_rejects_incomplete_cache(self):
        cache = make_cache(self.tmp, with_initrd=False)
        self.build.LINAS_KERNEL_CACHE = cache
        with self.assertRaises(RuntimeError) as ctx:
            self.build.select_kernel("linas")
        self.assertIn("initrd.img", str(ctx.exception))

    def test_linas_requires_kernel_config_in_cache(self):
        cache = make_cache(self.tmp, with_config=False)
        self.build.LINAS_KERNEL_CACHE = cache
        with self.assertRaises(RuntimeError) as ctx:
            self.build.select_kernel("linas")
        self.assertIn("config", str(ctx.exception))

    def test_linas_rejects_kernel_without_installer_boot_capabilities(self):
        cache = make_cache(self.tmp, boot_symbols_on=False)
        self.build.LINAS_KERNEL_CACHE = cache
        with self.assertRaises(RuntimeError) as ctx:
            self.build.select_kernel("linas")
        msg = str(ctx.exception)
        self.assertIn("CONFIG_ISO9660_FS", msg)
        self.assertIn("prepare-ci-cache.sh", msg)

    def test_installer_boot_symbol_list_matches_kernel_builder(self):
        import importlib.machinery as machinery
        import importlib.util as util

        loader = machinery.SourceFileLoader("linas_kernel_build_for_sync", str(ROOT / "kernel" / "build.py"))
        spec = util.spec_from_loader(loader.name, loader)
        assert spec is not None
        kb = util.module_from_spec(spec)
        loader.exec_module(kb)
        self.assertEqual(tuple(kb.INSTALLER_BOOT_SYMBOLS.keys()), tuple(self.build.INSTALLER_BOOT_SYMBOLS))

    def test_debian_fallback_uses_stock_kernel_paths(self):
        self.build.LINAS_KERNEL_CACHE = make_cache(self.tmp)
        self.build.select_kernel("linas")
        self.build.select_kernel("debian")
        stock = self.build.STOCK_KERNEL_VERSION
        self.assertEqual(self.build.KERNEL_MODE, "debian")
        self.assertEqual(self.build.KERNEL_VERSION, stock)
        self.assertEqual(self.build.kernel_vmlinuz(), self.build.EXTRACT / f"_boot_vmlinuz-{stock}")
        self.assertEqual(self.build.kernel_initrd(), self.build.EXTRACT / f"_boot_initrd.img-{stock}")
        self.assertEqual(self.build.ZFS_MODULES, self.build.CACHE / "zfs-modules" / stock)

    def test_linas_modules_root_extracts_tarball(self):
        cache = make_cache(self.tmp)
        self.build.LINAS_KERNEL_CACHE = cache
        self.build.select_kernel("linas")
        tar_path = cache / f"modules-{RELEASE}.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            for name, data in [
                (f"lib/modules/{RELEASE}/modules.dep", b"kernel/fs/ext4/ext4.ko: kernel/fs/jbd2/jbd2.ko\n"),
                (f"lib/modules/{RELEASE}/kernel/fs/ext4/ext4.ko", b"ext4-module"),
                (f"lib/modules/{RELEASE}/kernel/fs/jbd2/jbd2.ko", b"jbd2-module"),
            ]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        root = self.build.linas_modules_root()
        self.assertEqual(root, self.build.BUILD / "kernel-modules")
        self.assertTrue((root / "lib" / "modules" / RELEASE / "modules.dep").is_file())
        content = self.build.read_installer_module("kernel/fs/ext4/ext4.ko", self.build.BUILD / "dump")
        self.assertEqual(content, b"ext4-module")
        self.assertIsNone(self.build.read_installer_module("kernel/missing.ko", self.build.BUILD / "dump"))

    def test_plan_installer_modules_resolves_deps_for_ko_and_xz(self):
        dep_text = "\n".join([
            "kernel/fs/ext4/ext4.ko: kernel/fs/jbd2/jbd2.ko kernel/fs/mbcache.ko",
            "kernel/fs/jbd2/jbd2.ko:",
            "kernel/fs/mbcache.ko:",
            "kernel/fs/overlayfs/overlay.ko:",
            "kernel/drivers/block/loop.ko:",
        ]) + "\n"
        ordered = self.build.plan_installer_modules(dep_text)
        self.assertIn("kernel/fs/overlayfs/overlay.ko", ordered)
        self.assertIn("kernel/drivers/block/loop.ko", ordered)
        idx = ordered.index("kernel/fs/ext4/ext4.ko")
        self.assertLess(ordered.index("kernel/fs/jbd2/jbd2.ko"), idx)
        self.assertLess(ordered.index("kernel/fs/mbcache.ko"), idx)
        # 原厂内核的 .ko.xz 命名同样可以匹配并去重
        xz_text = (
            "kernel/fs/ext4/ext4.ko.xz: kernel/fs/jbd2/jbd2.ko.xz\n"
            "kernel/fs/jbd2/jbd2.ko.xz:\n"
        )
        xz_ordered = self.build.plan_installer_modules(xz_text, ["ext4"])
        self.assertEqual(xz_ordered, ["kernel/fs/jbd2/jbd2.ko.xz", "kernel/fs/ext4/ext4.ko.xz"])

    def test_cli_defaults_to_linas_and_manifest_records_kernel(self):
        src = (ROOT / "image" / "build.py").read_text(encoding="utf-8")
        self.assertIn('"--kernel", choices=["linas", "debian"], default="linas"', src)
        self.assertIn("kernel_release={KERNEL_VERSION}", src)
        self.assertIn("expected_uname", src)


if __name__ == "__main__":
    unittest.main()
