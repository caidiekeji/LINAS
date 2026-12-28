import importlib.util
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD_PY = ROOT / "image" / "build.py"
INSTALLER_PY = ROOT / "image" / "installer" / "installer.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


build_mod = load("linas_build", BUILD_PY)
installer_mod = load("linas_installer_arc", INSTALLER_PY)


class SecurityBaselineTests(unittest.TestCase):
    def run_append_users(self, passwd_seed: str | None = None):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            extract, build = base / "extract", base / "build"
            extract.mkdir()
            build.mkdir()
            (extract / "_etc_passwd").write_text(passwd_seed if passwd_seed is not None else "root:x:0:0:root:/root:/bin/bash\n")
            (extract / "_etc_group").write_text("root:x:0:\nusers:x:100:\n")
            (extract / "_etc_shadow").write_text("root:*:20000:0:99999:7:::\n")
            (extract / "_etc_gshadow").write_text("root:!::\n")
            old_b, old_e = build_mod.BUILD, build_mod.EXTRACT
            build_mod.BUILD, build_mod.EXTRACT = build, extract
            try:
                build_mod.append_users()
            finally:
                build_mod.BUILD, build_mod.EXTRACT = old_b, old_e
            files = {name: (build / f"overlay_etc_{name}").read_text() for name in ("passwd", "group", "shadow", "gshadow")}
            return files

    def test_zfs_arc_max_bounds(self):
        gib = 1024 ** 3
        mib = 1024 ** 2
        self.assertEqual(installer_mod.compute_zfs_arc_max(2 * gib), 512 * mib)
        self.assertEqual(installer_mod.compute_zfs_arc_max(4 * gib), 1 * gib)
        self.assertEqual(installer_mod.compute_zfs_arc_max(16 * gib), 16 * gib // 3)
        self.assertEqual(installer_mod.compute_zfs_arc_max(128 * gib), 32 * gib)
        with self.assertRaises(ValueError):
            installer_mod.compute_zfs_arc_max(0)

    def test_append_users_media_uids_distinct_and_collision_fails(self):
        files = self.run_append_users()
        passwd_lines = [l for l in files["passwd"].splitlines() if l]
        uids = [l.split(":")[2] for l in passwd_lines]
        self.assertEqual(len(uids), len(set(uids)), "UID 不得重复")
        by_name = {l.split(":")[0]: l.split(":") for l in passwd_lines}
        for name, uid in [("linas-cinema", "973"), ("linas-photos", "972"), ("linas-music", "971")]:
            self.assertIn(name, by_name)
            self.assertEqual(by_name[name][2], uid)
            self.assertEqual(by_name[name][3], uid)
            self.assertEqual(by_name[name][6], "/usr/sbin/nologin")
            self.assertIn(f"{name}:*:", files["shadow"])
            self.assertIn(f"{name}:!::", files["gshadow"])

        seed = "root:x:0:0:root:/root:/bin/bash\ncollider:x:973:973:other:/tmp:/bin/sh\n"
        with self.assertRaises(RuntimeError):
            self.run_append_users(seed)

    def test_media_units_and_dbus_and_update_pubkey_paths(self):
        for kind, uname in [("cinema", "linas-cinema"), ("photos", "linas-photos"), ("music", "linas-music")]:
            text = (ROOT / "packaging" / "systemd" / f"{uname}.service").read_text()
            for expected in [
                f"User={uname}", f"Group={uname}", "SupplementaryGroups=linas",
                "Slice=linas-media.slice", "PrivateTmp=true", "ProtectSystem=strict",
                f"ReadWritePaths=/system-data/apps/{kind}", "MemoryMax=2G",
            ]:
                self.assertIn(expected, text, f"{uname}.service missing {expected}")
        root = ET.parse(ROOT / "packaging" / "dbus" / "org.linas.Priv1.conf").getroot()
        policy_users = {p.attrib.get("user") for p in root.findall("policy")}
        self.assertTrue({"linas", "linas-cinema", "linas-photos", "linas-music"}.issubset(policy_users))
        build_src = BUILD_PY.read_text()
        self.assertIn('"/usr/lib/linas/update.pub": (0, 0, 0o644)', build_src)
        self.assertNotIn('"/etc/linas/update.pub"', build_src)

    def test_dlna_instances_are_isolated_in_image_and_units(self):
        unit = (ROOT / "packaging" / "systemd" / "linas-dlna@.service").read_text()
        for expected in [
            "User=minidlna", "Group=minidlna", "Environment=CONFIGFILE=/etc/minidlna-%i.conf",
            "RuntimeDirectory=minidlna-%i", "CacheDirectory=minidlna-%i", "LogsDirectory=minidlna-%i",
            "Slice=linas-media.slice", "ProtectSystem=strict", "MemoryMax=512M",
            "ExecStart=/usr/sbin/minidlnad -f $CONFIGFILE -P /run/minidlna-%i/minidlna.pid -S",
        ]:
            self.assertIn(expected, unit, f"linas-dlna@.service missing {expected}")
        self.assertNotIn("SupplementaryGroups=linas", unit, "DLNA 实例不应加入 linas 组读取主控数据库")
        build_src = BUILD_PY.read_text()
        self.assertIn('("linas-dlna@.service", ROOT / "packaging/systemd/linas-dlna@.service")', build_src)
        self.assertIn('overlay / f"etc/minidlna-{name}.conf"', build_src)
        self.assertIn('for n in ("global", "cinema", "photos", "music")', build_src)
        self.assertIn('f"var/cache/minidlna-{n}"', build_src)
        self.assertIn('f"var/log/minidlna-{n}"', build_src)
        self.assertIn("db_dir=/var/cache/minidlna-{name}", build_src)
        self.assertIn("log_dir=/var/log/minidlna-{name}", build_src)
        self.assertIn('"/etc/systemd/system/minidlna.service": "/dev/null"', build_src)
        for kind in ["cinema", "photos", "music"]:
            media_unit = (ROOT / "packaging" / "systemd" / f"linas-{kind}.service").read_text()
            self.assertIn("Environment=LINAS_INTERNAL_SOCKET=/run/linas/internal.sock", media_unit)


if __name__ == "__main__":
    unittest.main()
