-- 存储健康、WORM 共享、UPS NUT、不可变快照策略与安全基线设置。
CREATE TABLE IF NOT EXISTS disk_health (
    device TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'unknown' CHECK (state IN ('passed','failed','unknown')),
    model TEXT NOT NULL DEFAULT '',
    serial TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    temperature_c INTEGER,
    power_on_hours INTEGER,
    reallocated_sectors INTEGER,
    pending_sectors INTEGER,
    media_errors INTEGER,
    critical_warning INTEGER,
    percentage_used INTEGER,
    message TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

ALTER TABLE storage_pools ADD COLUMN ssd_reserve_percent INTEGER NOT NULL DEFAULT 0;
ALTER TABLE storage_datasets ADD COLUMN reservation_bytes INTEGER;
ALTER TABLE storage_datasets ADD COLUMN refquota_bytes INTEGER;
ALTER TABLE snapshot_policies ADD COLUMN immutable_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE shares ADD COLUMN worm INTEGER NOT NULL DEFAULT 0;
ALTER TABLE compose_projects ADD COLUMN catalog_key TEXT;
ALTER TABLE compose_projects ADD COLUMN catalog_version TEXT;
ALTER TABLE ups_devices ADD COLUMN source TEXT NOT NULL DEFAULT 'sysfs';
ALTER TABLE ups_devices ADD COLUMN nut_name TEXT;
ALTER TABLE ups_devices ADD COLUMN nut_driver TEXT NOT NULL DEFAULT 'usbhid-ups';
ALTER TABLE ups_devices ADD COLUMN on_battery_since TEXT;
ALTER TABLE ups_devices ADD COLUMN last_action TEXT;

UPDATE system_settings SET value = json_set(value, '$.admin_mfa_required', json('true')) WHERE key = 'auth.policy';
UPDATE system_settings SET value = json_set(value, '$.lock_minutes', 30) WHERE key = 'auth.policy' AND json_extract(value, '$.lock_minutes') = 15;

INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version)
VALUES ('019a0000-0000-7000-8000-000000000120', 'security.syslog', '{"enabled":false,"host":"","port":514,"protocol":"udp","facility":"local0","format":"rfc5424"}', 0, NULL, '2026-01-01T00:00:00.000Z', 1);
INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version)
VALUES ('019a0000-0000-7000-8000-000000000121', 'network.management_access', '{"mode":"private_only","cidrs":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","::1/128","fc00::/7","fe80::/10"]}', 0, NULL, '2026-01-01T00:00:00.000Z', 1);
INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version)
VALUES ('019a0000-0000-7000-8000-000000000122', 'security.auto_update', '{"enabled":false,"manifest_url":"","interval_hours":24,"channel":"stable"}', 0, NULL, '2026-01-01T00:00:00.000Z', 1);