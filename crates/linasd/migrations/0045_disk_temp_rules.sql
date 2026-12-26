INSERT OR IGNORE INTO alert_rules (id, name, metric, operator, threshold, duration_seconds, severity, enabled, builtin, enforce_enabled, threshold_min, threshold_max, description, created_at, updated_at) VALUES
('019a0000-0000-7000-8000-000000000105', 'DISK_TEMP_WARN', 'disk_temperature_c', '>', 55, 0, 'warning', 1, 1, 0, 40, 70, '磁盘温度过高提醒（默认 55°C）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000106', 'DISK_TEMP_CRIT', 'disk_temperature_c', '>', 65, 0, 'critical', 1, 1, 0, 50, 85, '磁盘温度严重过高（默认 65°C）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
