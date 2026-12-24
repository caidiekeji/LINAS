ALTER TABLE notification_events ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notifications ADD COLUMN last_test_ok INTEGER;
ALTER TABLE notifications ADD COLUMN last_test_error TEXT;
ALTER TABLE notifications ADD COLUMN last_test_ms INTEGER;
CREATE TABLE IF NOT EXISTS notification_rate_queue (
    id TEXT PRIMARY KEY,
    notification_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notification_rate_queue_channel_time ON notification_rate_queue(notification_id, created_at);
INSERT INTO notifications (id, kind, name, config_json, secret_enc, min_severity, enabled, created_at, updated_at)
SELECT '019a0000-0000-7000-8000-000000000901', 'inapp', '桌面与站内通知', '{}', NULL, 'info', 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'
WHERE NOT EXISTS (SELECT 1 FROM notifications WHERE kind = 'inapp');
