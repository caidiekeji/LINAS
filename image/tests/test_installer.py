import importlib.util
import os
import struct
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


installer = load_module("linas_installer", HERE.parent / "installer" / "installer.py")
iso9660 = load_module("linas_iso9660", HERE.parent / "iso9660.py")


def sample_layout():
    roles = [("LINAS_ESP_A", "esp_a"), ("LINAS_ESP_B", "esp_b"), ("LINAS_ROOT_A", "root_a"),
             ("LINAS_ROOT_B", "root_b"), ("LINAS_SWAP", "swap"), ("LINAS_DATA", "data")]
    parts = []
    start = 2048
    for name, role in roles:
        sectors = (256 * 1024**2 // 512) if role.startswith("esp") else (3 * 1024**3 // 512)
        if role == "swap":
            sectors = 512 * 1024**2 // 512
        if role == "data":
            sectors = 7 * 1024**3 // 512
        parts.append({"name": name, "role": role, "start": start, "end": start + sectors - 1,
                      "unique": str(uuid.uuid4()),
                      "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" if role.startswith("esp") else "0fc63daf-8483-4772-8e79-3d69d8477de4"})
        start += sectors
    return {
        "version": 2, "disk_guid": str(uuid.uuid4()), "parts": parts,
        "fs_uuids": {r: str(uuid.uuid4()) for _, r in roles},
        "min_bytes": installer.MIN_BYTES,
        "target_fstab": (
            "PARTLABEL=LINAS_DATA /system-data ext4 rw 0 2\n"
            "PARTLABEL=LINAS_SWAP none swap sw 0 0\n"
        ),
        "target_wants": [
            {"dir": "multi-user.target.wants", "unit": "linasd.service", "target": "/usr/lib/systemd/system/linasd.service"},
            {"dir": "sockets.target.wants", "unit": "docker.socket", "target": "/usr/lib/systemd/system/docker.socket"},
        ],
    }


class InstallerTests(unittest.TestCase):
    def test_min_bytes_accepts_nominal_16gb_rejects_12gb(self):
        self.assertLess(installer.MIN_BYTES, 16_000_000_000)
        self.assertGreater(installer.MIN_BYTES, 12 * 1024**3)

    def test_plan_expands_data_without_pool_partition(self):
        layout = sample_layout()
        planned = installer.plan_target_partitions(layout, 16_000_000_000)
        self.assertNotIn("pool", planned)
        self.assertNotIn("pool", {p["role"] for p in planned.values()})
        last_usable = (16_000_000_000 // 512) - 34
        self.assertGreaterEqual(planned["data"]["end"], last_usable - 2048)
        self.assertGreaterEqual(planned["data"]["end"], planned["data"]["start"])
        # LBA order strictly ascending and non-overlapping
        roles = ["esp_a", "esp_b", "root_a", "root_b", "swap", "data"]
        for a, b in zip(roles, roles[1:]):
            self.assertLess(planned[a]["end"], planned[b]["start"])

    def test_gpt_written_to_file_and_checksums_valid(self):
        layout = sample_layout()
        with tempfile.TemporaryDirectory() as td:
            fake_disk = Path(td) / "disk.raw"
            total = 16 * 1024**3
            with fake_disk.open("wb") as f:
                f.truncate(total)
            installer.write_layout_gpt(str(fake_disk), layout, total)
            with fake_disk.open("rb") as f:
                f.seek(512)
                hdr = f.read(512)
            self.assertEqual(hdr[:8], b"EFI PART")
            hdr_csum = struct.unpack_from("<I", hdr, 16)[0]
            buf = bytearray(hdr)
            struct.pack_into("<I", buf, 16, 0)
            self.assertEqual(zlib.crc32(buf[:92]) & 0xFFFFFFFF, hdr_csum)

    def test_restore_target_root_restores_boot_units_and_removes_installer(self):
        layout = sample_layout()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "opt/linas-installer/repo").mkdir(parents=True)
            (root / "opt/linas-installer/installer.py").write_text("x")
            (root / "usr/lib/systemd/system").mkdir(parents=True)
            (root / "usr/lib/systemd/system/linas-installer.service").write_text("[Unit]")
            (root / "usr/lib/systemd/system/linasd.service").write_text("[Unit]")
            wants = root / "etc/systemd/system/multi-user.target.wants"
            wants.mkdir(parents=True)
            (wants / "linas-installer.service").symlink_to("/usr/lib/systemd/system/linas-installer.service")
            (root / "etc").mkdir(parents=True, exist_ok=True)
            (root / "etc/fstab").write_text("")
            (root / "etc/machine-id").write_text("deadbeef\n")
            installer.restore_target_root(root, layout)
            self.assertFalse((root / "opt/linas-installer").exists())
            self.assertFalse((root / "usr/lib/systemd/system/linas-installer.service").exists())
            self.assertFalse((wants / "linas-installer.service").is_symlink())
            self.assertEqual((root / "etc/fstab").read_text(), layout["target_fstab"])
            self.assertEqual(os.readlink(wants / "linasd.service"), "/usr/lib/systemd/system/linasd.service")
            self.assertEqual(os.readlink(root / "etc/systemd/system/sockets.target.wants/docker.socket"),
                             "/usr/lib/systemd/system/docker.socket")
            self.assertEqual((root / "etc/machine-id").read_text(), "")

    def test_el_torito_catalog_uses_edk2_field_order(self):
        # Build minimal ISO in memory-backed temp file and verify catalog signature + sum.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            esp = td_path / "BOOT.EFI"
            esp.write_bytes(b"MZ" + b"\0" * 4094)
            iso_path = td_path / "t.iso"
            iso9660.build_iso(iso_path, {"/EFI/BOOT/BOOTX64.EFI": esp})
            with iso_path.open("rb") as f:
                f.seek(17 * 2048)
                boot = f.read(2048)
                cat_lba = struct.unpack_from("<I", boot, 71)[0]
                f.seek(cat_lba * 2048)
                cat = f.read(64)
            val = cat[:32]
            self.assertEqual(val[30:32], b"\x55\xaa")
            self.assertEqual(sum(struct.unpack("<16H", val)) & 0xFFFF, 0)


if __name__ == "__main__":
    unittest.main()


class FirstbootGrowOnlyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        fb_path = Path(__file__).resolve().parents[2] / "packaging" / "linas-firstboot"
        import importlib.machinery
        loader = importlib.machinery.SourceFileLoader("linas_firstboot", str(fb_path))
        spec = importlib.util.spec_from_loader("linas_firstboot", loader)
        cls.fb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.fb)

    def test_nominal_16gb_grows_to_last_usable(self):
        total = 16_000_000_000
        last_usable = total // 512 - 34
        data = {"end": last_usable - 1024, "start": 14_680_000}
        gpt = {"entries": [data]}
        self.assertEqual(self.fb.compute_data_end(gpt, total, data), last_usable)

    def test_large_32g_disk_never_shrinks_to_8gib(self):
        total = 32 * 1024**3
        last_usable = total // 512 - 34
        data = {"end": last_usable, "start": 14_680_000}
        gpt = {"entries": [data]}
        new_end = self.fb.compute_data_end(gpt, total, data)
        self.assertEqual(new_end, last_usable)
        self.assertGreater((new_end - data["start"]) * 512, 8 * 1024**3)

    def test_non_last_partition_not_extended(self):
        total = 32 * 1024**3
        last_usable = total // 512 - 34
        data = {"end": last_usable - 2048, "start": 1000}
        other = {"end": last_usable}
        gpt = {"entries": [data, other]}
        with self.assertRaises(RuntimeError):
            self.fb.compute_data_end(gpt, total, data)
