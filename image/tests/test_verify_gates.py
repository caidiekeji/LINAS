from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


units_mod = load_script("verify_systemd_units")
mig_mod = load_script("verify_migrations")
cfg_mod = load_script("verify_config_syntax")


class SystemdVerifierTests(unittest.TestCase):
    def verify_text(self, filename: str, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / filename
            if filename.endswith(".conf"):
                d = Path(tmp) / "linas-test.service.d"
                d.mkdir()
                p = d / filename
            p.write_text(text, encoding="utf-8")
            return units_mod.verify_unit_file(p, units_mod.BUILTIN_SLICES | {"linas-core.slice"})

    def test_valid_service_and_slice_accepted(self):
        self.assertEqual(self.verify_text(
            "linas-test.service",
            "[Unit]\nDescription=x\n[Service]\nSlice=linas-core.slice\nType=simple\nExecStart=/usr/lib/linas/linasd\n",
        ), [])
        self.assertEqual(self.verify_text(
            "linas-test.slice",
            "[Unit]\nDescription=x\n[Slice]\nMemoryMax=1G\n",
        ), [])

    def test_section_with_argument_rejected(self):
        errors = self.verify_text("linas-test.service", "[Unit]\n[Slice bad]\nMemoryMax=1G\n[Service]\nExecStart=/bin/true\n")
        self.assertTrue(any("section header" in e for e in errors), errors)

    def test_missing_slice_and_multiple_execstart_rejected(self):
        errors = self.verify_text(
            "linas-test.service",
            "[Service]\nSlice=does-not-exist.slice\nExecStart=/bin/a\nExecStart=/bin/b\n",
        )
        self.assertTrue(any("Slice=does-not-exist.slice" in e for e in errors), errors)
        self.assertTrue(any("multiple ExecStart" in e for e in errors), errors)

    def test_dbus_without_busname_and_missing_directive_equals_rejected(self):
        self.assertTrue(self.verify_text("linas-test.service", "[Service]\nType=dbus\nExecStart=/bin/a\n"))
        self.assertTrue(self.verify_text("linas-test.service", "[Service]\nType simple\nExecStart=/bin/a\n"))

    def test_real_packaging_units_pass(self):
        proc = subprocess.run([sys.executable, str(ROOT / "scripts/verify_systemd_units.py")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class MigrationVerifierTests(unittest.TestCase):
    def test_duplicate_version_and_broken_sql_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "0001_a.sql").write_text("CREATE TABLE t(id INTEGER PRIMARY KEY);")
            (d / "0001_b.sql").write_text("CREATE TABLE u(id INTEGER PRIMARY KEY);")
            errs = mig_mod.verify_migrations(d)
            self.assertTrue(any("duplicate migration version" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "0001_a.sql").write_text("CREATE TABLE t(id INTEGER PRIMARY KEY);")
            (d / "0002_b.sql").write_text("CREATE TABLE broken (id INTEGER PRIMARY KEY, bad syntax here;")
            errs = mig_mod.verify_migrations(d)
            self.assertTrue(any("failed to apply" in e for e in errs), errs)

    def test_repository_migrations_pass(self):
        self.assertEqual(mig_mod.verify_migrations(ROOT / "crates/linasd/migrations"), [])


class ConfigSyntaxTests(unittest.TestCase):
    def test_shell_syntax_error_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "packaging").mkdir()
            (repo / "image").mkdir()
            (repo / "scripts").mkdir()
            bad = repo / "packaging" / "linas-bad"
            bad.write_text("#!/bin/sh\nif [ 1 = 1 ]; then\necho unclosed\n")
            errors = cfg_mod.check_scripts(repo)
            self.assertTrue(errors, "bash -n should reject unclosed if block")


if __name__ == "__main__":
    unittest.main()
