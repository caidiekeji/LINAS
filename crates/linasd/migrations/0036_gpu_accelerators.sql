-- A-56 GPU 与加速器：支持会话级共享租约、占用历史、自检结果与应用 GPU 声明。
CREATE TABLE gpu_assignments_v2 (
    id TEXT PRIMARY KEY,
    pci_address TEXT NOT NULL,
    assigned_type TEXT NOT NULL CHECK (assigned_type IN ('vm', 'app', 'transcode')),
    assigned_id TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'exclusive' CHECK (mode IN ('exclusive', 'shared', 'session')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'missing', 'error', 'stopped')),
    detail TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
INSERT INTO gpu_assignments_v2 (id, pci_address, assigned_type, assigned_id, mode, status, started_at, created_at, updated_at)
    SELECT id, pci_address, assigned_type, assigned_id, 'exclusive', 'active', created_at, created_at, updated_at FROM gpu_assignments;
DROP TABLE gpu_assignments;
ALTER TABLE gpu_assignments_v2 RENAME TO gpu_assignments;
CREATE INDEX IF NOT EXISTS idx_gpu_assignments_pci ON gpu_assignments(pci_address, status);

CREATE TABLE IF NOT EXISTS gpu_events (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    pci_address TEXT NOT NULL DEFAULT '',
    assigned_type TEXT NOT NULL DEFAULT '',
    assigned_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gpu_events_created ON gpu_events(created_at DESC);

ALTER TABLE apps ADD COLUMN gpu_pci TEXT NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN manifest_json TEXT NOT NULL DEFAULT '{}';
