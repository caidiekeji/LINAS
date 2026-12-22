CREATE TABLE IF NOT EXISTS notification_events (
    id TEXT PRIMARY KEY,
    notification_id TEXT,
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    error TEXT,
    created_at TEXT NOT NULL,
    sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notification_events_time ON notification_events(created_at);
CREATE TABLE IF NOT EXISTS baseline_runs (
    id TEXT PRIMARY KEY,
    passed INTEGER NOT NULL DEFAULT 0,
    checks_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
