INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version)
VALUES ('019a0000-0000-7000-8000-000000000014', 'system.ntp', '{"enabled":true,"servers":["pool.ntp.org"]}', 0, NULL, '2026-01-01T00:00:00.000Z', 1);

INSERT OR IGNORE INTO system_settings (id, key, value, sensitive, updated_by, updated_at, version)
VALUES ('019a0000-0000-7000-8000-000000000015', 'system.ntp.runtime', '{"last_attempt_at":null,"last_sync_at":null,"last_sync_offset_seconds":null,"last_result":null,"last_error":null}', 0, NULL, '2026-01-01T00:00:00.000Z', 1);
