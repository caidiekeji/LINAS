-- F-39: local-console-only media retirement / erase audit records.
CREATE TABLE IF NOT EXISTS retire_records (
    id TEXT PRIMARY KEY,
    disk TEXT NOT NULL,
    serial TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL CHECK (method IN ('overwrite','sed-crypto')),
    state TEXT NOT NULL CHECK (state IN ('running','completed','failed')),
    bytes_written INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    started_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retire_started ON retire_records(started_at);
