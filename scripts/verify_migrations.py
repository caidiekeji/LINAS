#!/usr/bin/env python3
"""Apply all sqlx SQLite migrations in numeric order into an isolated DB and verify integrity."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sqlite3
import sys

NAME_RE = re.compile(r"^(\d{4,})_[A-Za-z0-9_]+\.sql$")


def verify_migrations(migrations_dir: Path) -> list[str]:
    errors: list[str] = []
    files = sorted(migrations_dir.glob("*.sql"), key=lambda p: p.name)
    if not files:
        return [f"no migration files found in {migrations_dir}"]
    seen_versions: set[int] = set()
    last_version = -1
    for f in files:
        m = NAME_RE.match(f.name)
        if not m:
            errors.append(f"{f.name}: filename must match NNNN_description.sql")
            continue
        version = int(m.group(1))
        if version in seen_versions:
            errors.append(f"{f.name}: duplicate migration version {version}")
        if version <= last_version:
            errors.append(f"{f.name}: migration version order regression after {last_version}")
        seen_versions.add(version)
        last_version = version
        sql = f.read_text(encoding="utf-8").strip()
        if not sql:
            errors.append(f"{f.name}: migration is empty")
    if errors:
        return errors

    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        for f in files:
            sql = f.read_text(encoding="utf-8")
            try:
                # sqlx 对每个迁移文件在独立事务中执行；用脚本内 BEGIN/COMMIT 保持一致的约束语义。
                conn.executescript("BEGIN IMMEDIATE;\n" + sql + "\nCOMMIT;")
            except Exception as exc:
                return [f"{f.name}: failed to apply: {exc}"]
        fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk_violations:
            errors.append(f"foreign_key_check found {len(fk_violations)} violations after all migrations: {fk_violations[:5]}")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            errors.append(f"integrity_check failed: {integrity}")

        # 核心表与本轮新增列必须存在，防止迁移重命名意外丢失。
        cols = {r[1] for r in conn.execute("PRAGMA table_info(durable_tasks)").fetchall()}
        for required in ("id", "kind", "state", "owner_user_id", "lease_expires_at"):
            if required not in cols:
                errors.append(f"durable_tasks missing expected column {required} (present: {sorted(cols)})")
    finally:
        conn.close()
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_dir = Path(__file__).resolve().parents[1] / "crates/linasd/migrations"
    parser.add_argument("--migrations-dir", default=str(default_dir))
    args = parser.parse_args()
    errors = verify_migrations(Path(args.migrations_dir))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    count = len(list(Path(args.migrations_dir).glob("*.sql")))
    print(f"SQLite migration verification passed: {count} migrations applied with foreign_keys=ON")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
