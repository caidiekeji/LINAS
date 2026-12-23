-- 补齐审计 HMAC、外部锚定、备份不可变/离线标记与文件系统健康记录。
ALTER TABLE audit_events ADD COLUMN hmac TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS audit_anchors (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    anchor_path TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_at, version)
VALUES ('019a0000-0000-7000-8000-000000000130', 'security.audit_hmac_key', '""', 0, strftime('%Y-%m-%dT%H:%M:%fZ','now'), 1);

ALTER TABLE backup_targets ADD COLUMN immutable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_targets ADD COLUMN offline INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS filesystem_health (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    device TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN ('clean', 'dirty', 'error', 'unknown')),
    needs_fsck INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
