from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = "6.12.123-linas1"


def load_smoke():
    loader = importlib.machinery.SourceFileLoader(
        f"linas_boot_smoke_{os.getpid()}", str(ROOT / "image" / "boot_smoke.py"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


GOOD_LOG = textwrap.dedent(f"""\
    BdsDxe: loading Boot0001 "UEFI QEMU HARDDISK"
    EFI stub: Loaded initrd from LINUX_EFI_INITRD_MEDIA_GUID device path
    Linux version {RELEASE} (builder@runner) (gcc 14.2.0) #1 SMP PREEMPT_DYNAMIC
    systemd[1]: systemd 257 running in system mode.
    [  OK  ] Reached target multi-user.target - Multi-User System.
    [  OK  ] Startup finished in 2.134s.
""")


class EvaluateSerialTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_smoke()

    def test_good_log_passes(self):
        v = self.mod.evaluate_serial(GOOD_LOG, RELEASE)
        self.assertTrue(v["kernel"])
        self.assertEqual(v["kernel_seen"], RELEASE)
        self.assertTrue(v["userspace"])
        self.assertIsNone(v["fatal"])

    def test_stock_kernel_version_is_not_accepted(self):
        text = GOOD_LOG.replace(RELEASE, "6.12.123+deb13-amd64")
        v = self.mod.evaluate_serial(text, RELEASE)
        self.assertFalse(v["kernel"])
        self.assertEqual(v["kernel_seen"], "6.12.123+deb13-amd64")

    def test_kernel_boot_without_userspace_not_enough(self):
        text = f"Linux version {RELEASE} (builder@runner) #1 SMP\n"
        v = self.mod.evaluate_serial(text, RELEASE)
        self.assertTrue(v["kernel"])
        self.assertFalse(v["userspace"])

    def test_fatal_patterns_are_detected(self):
        cases = {
            "Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)": None,
            "VFS: Cannot open root device": None,
            "Timed out waiting for device /dev/disk/by-partlabel/LINAS_ROOT_A": None,
            "BdsDxe: failed to load Boot0002": None,
        }
        for line in cases:
            v = self.mod.evaluate_serial(GOOD_LOG + "\n" + line + "\n", RELEASE)
            self.assertIsNotNone(v["fatal"], line)


class QemuCommandTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_smoke()

    def test_disk_command_uses_pflash_and_virtio(self):
        cmd = self.mod.build_qemu_command(
            "qemu-system-x86_64", "/fw/CODE.fd", "/fw/VARS.fd",
            serial_log="/tmp/serial.log", disk="/tmp/linas.img", accel="kvm")
        joined = " ".join(cmd)
        self.assertIn("-machine q35", joined)
        self.assertIn("-display none", joined)
        self.assertIn("-serial file:/tmp/serial.log", joined)
        self.assertIn("if=pflash,format=raw,readonly=on,file=/fw/CODE.fd", joined)
        self.assertIn("if=pflash,format=raw,file=/fw/VARS.fd", joined)
        self.assertIn("file=/tmp/linas.img,format=raw,if=virtio", joined)
        self.assertIn("-accel kvm -cpu host", joined)

    def test_iso_command_attaches_cdrom(self):
        cmd = self.mod.build_qemu_command(
            "qemu-system-x86_64", "/fw/CODE.fd", "/fw/VARS.fd",
            serial_log="/tmp/s.log", iso="/tmp/installer.iso", accel="tcg,thread=multi")
        joined = " ".join(cmd)
        self.assertIn("file=/tmp/installer.iso,media=cdrom,readonly=on", joined)
        self.assertNotIn("if=virtio", joined)
        self.assertNotIn("-cpu host", joined)

    def test_requires_some_boot_medium(self):
        with self.assertRaises(ValueError):
            self.mod.build_qemu_command("qemu", "/fw/C", "/fw/V", serial_log="/tmp/s.log")

    def test_find_ovmf_requires_pairs_and_existing_files(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            code = Path(tmp.name) / "CODE.fd"
            vars_ = Path(tmp.name) / "VARS.fd"
            code.write_bytes(b"code")
            vars_.write_bytes(b"vars")
            self.assertEqual(self.mod.find_ovmf(str(code), str(vars_)), (str(code), str(vars_)))
            with self.assertRaises(RuntimeError):
                self.mod.find_ovmf(str(code), None)
            with self.assertRaises(RuntimeError):
                self.mod.find_ovmf(str(code), str(vars_) + ".missing")
        finally:
            tmp.cleanup()


class WaitForBootTests(unittest.TestCase):
    """用假 qemu 进程（写串口日志）验证轮询、终止与致命错误提前退出。"""

    def setUp(self):
        self.mod = load_smoke()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _fake_qemu(self, serial_body: str) -> tuple[list[str], Path]:
        log = self.dir / "serial.log"
        script = self.dir / "fake_qemu.py"
        script.write_text(textwrap.dedent(f"""\
            import sys, time
            from pathlib import Path
            Path({str(log)!r}).write_text({serial_body!r}, encoding="utf-8")
            time.sleep(60)
        """), encoding="utf-8")
        return [sys.executable, str(script)], log

    def test_passes_when_markers_appear_and_kills_process(self):
        cmd, log = self._fake_qemu(GOOD_LOG)
        ok, verdict, _text, _rc = self.mod.wait_for_boot(cmd, log, RELEASE, timeout=20, poll=0.2)
        self.assertTrue(ok)
        self.assertTrue(verdict["kernel"] and verdict["userspace"])

    def test_fatal_panics_fail_fast(self):
        cmd, log = self._fake_qemu(
            f"Linux version {RELEASE} (b@r) #1\nKernel panic - not syncing: boom\n")
        ok, verdict, _text, _rc = self.mod.wait_for_boot(cmd, log, RELEASE, timeout=20, poll=0.2)
        self.assertFalse(ok)
        self.assertEqual(verdict["fatal"], "kernel panic")

    def test_wrong_kernel_times_out(self):
        cmd, log = self._fake_qemu(
            "Linux version 6.12.123+deb13-amd64 (b@r) #1\nReached target multi-user.target\n")
        ok, verdict, _text, _rc = self.mod.wait_for_boot(cmd, log, RELEASE, timeout=1.5, poll=0.2)
        self.assertFalse(ok)
        self.assertFalse(verdict["kernel"])


if __name__ == "__main__":
    unittest.main()
