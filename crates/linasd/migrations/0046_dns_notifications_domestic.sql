-- DDNS/ACME 国内厂商适配与通知渠道扩展。
-- notifications 旧表的 CHECK 约束只允许 webhook/email/inapp，SQLite 无法直接删除
-- CHECK，只能重建表；保留全部列与历史数据。

PRAGMA foreign_keys=OFF;

CREATE TABLE IF NOT EXISTS notifications_new (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'webhook',
    name TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    secret_enc TEXT,
    min_severity TEXT NOT NULL DEFAULT 'warning',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_test_at TEXT,
    last_test_ok INTEGER,
    last_test_error TEXT,
    last_test_ms INTEGER
);

INSERT INTO notifications_new
    (id, kind, name, config_json, secret_enc, min_severity, enabled, created_at, updated_at,
     last_test_at, last_test_ok, last_test_error, last_test_ms)
SELECT id, kind, name, config_json, secret_enc, min_severity, enabled, created_at, updated_at,
       last_test_at, last_test_ok, last_test_error, last_test_ms
FROM notifications;

DROP TABLE notifications;
ALTER TABLE notifications_new RENAME TO notifications;

PRAGMA foreign_keys=ON;

ALTER TABLE dns_acme ADD COLUMN challenge TEXT NOT NULL DEFAULT 'http01';
ALTER TABLE dns_acme ADD COLUMN dns_provider TEXT NOT NULL DEFAULT '';
ALTER TABLE dns_acme ADD COLUMN last_renew_at TEXT;

ALTER TABLE ddns_configs ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ddns_configs ADD COLUMN next_retry_at TEXT;

CREATE INDEX IF NOT EXISTS idx_ddns_enabled_retry ON ddns_configs(enabled, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_dns_acme_auto_renew ON dns_acme(auto_renew, status, expires_at);
