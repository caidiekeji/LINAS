-- 持久化后台任务队列：重后台任务不再直接用 tokio::spawn 挂在 linasd 进程内，
-- 统一写入 durable_tasks 表，由独立 linas-worker 进程领取执行。kind 决定由哪个 worker 处理。
CREATE TABLE IF NOT EXISTS durable_tasks (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','completed','failed','cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    priority INTEGER NOT NULL DEFAULT 0,
    worker TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    updated_at TEXT NOT NULL,
    lease_expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_durable_tasks_state ON durable_tasks(state, priority DESC, created_at);
CREATE INDEX IF NOT EXISTS idx_durable_tasks_kind ON durable_tasks(kind, state);
CREATE TABLE IF NOT EXISTS zfs_arc_overrides (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('vm','app','manual')),
    ref_id TEXT NOT NULL,
    mem_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(kind, ref_id)
);
