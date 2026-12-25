import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("linas_iso9660", HERE.parent / "iso9660.py")
iso9660 = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(iso9660)


class IsoDirectoryEntryTests(unittest.TestCase):
    def test_files_in_subdirectories_keep_their_own_extent_size_and_file_flag(self):
        """INSTALL/LAYOUT.DAT 这类子目录文件必须是文件记录，不能退化成指向父目录的目录项。"""
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "t.iso"
            payloads = {
                "/EFI/BOOT/BOOTX64.EFI": b"E" * 3000,
                "/INSTALL/LIVE.IMG": b"L" * 4096,
                "/INSTALL/ESP.FAT": b"F" * 1024,
                "/INSTALL/LAYOUT.DAT": b'{"version": 2}',
            }
            iso9660.build_iso(out, payloads, boot_image=b"B" * 2048)
            entries = iso9660.list_iso_files(out)
            for path, data in payloads.items():
                self.assertIn(path, entries, f"missing {path}: {sorted(entries)}")
                ent = entries[path]
                self.assertFalse(ent["is_dir"], f"{path} 被写成了目录项")
                self.assertEqual(ent["size"], len(data), path)
                with open(out, "rb") as f:
                    f.seek(ent["extent"] * 2048)
                    self.assertEqual(f.read(len(data)), data, path)
            self.assertTrue(entries["/INSTALL"]["is_dir"])
            self.assertTrue(entries["/EFI"]["is_dir"])
            extents = [entries[p]["extent"] for p in payloads]
            self.assertEqual(len(set(extents)), len(extents))


if __name__ == "__main__":
    unittest.main()