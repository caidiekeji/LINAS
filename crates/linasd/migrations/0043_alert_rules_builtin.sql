-- A-92 内置告警规则、强制停用策略与阈值范围；A-07/池阈值（threshold_warn/threshold_crit）
ALTER TABLE alert_rules ADD COLUMN builtin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alert_rules ADD COLUMN enforce_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alert_rules ADD COLUMN threshold_min REAL;
ALTER TABLE alert_rules ADD COLUMN threshold_max REAL;
ALTER TABLE alert_rules ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE storage_pools ADD COLUMN threshold_warn INTEGER NOT NULL DEFAULT 80;
ALTER TABLE storage_pools ADD COLUMN threshold_crit INTEGER NOT NULL DEFAULT 90;

INSERT OR IGNORE INTO alert_rules (id, name, metric, operator, threshold, duration_seconds, severity, enabled, builtin, enforce_enabled, threshold_min, threshold_max, description, created_at, updated_at) VALUES
('019a0000-0000-7000-8000-000000000101', 'MEM_UTIL_HIGH', 'mem_pct', '>', 92, 180, 'warning', 1, 1, 0, 80, 99, '内存使用率过高（持续 180 秒，阈值可调 80–99）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000102', 'ROOTFS_USAGE_HIGH', 'disk_pct', '>', 85, 0, 'warning', 1, 1, 0, 75, 95, '系统盘使用率过高（阈值可调 75–95）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000103', 'TEMPERATURE_CRIT', 'temperature_c', '>', 95, 60, 'critical', 1, 1, 0, 85, 105, '主板/CPU 温度过高（持续 60 秒，阈值可调 85–105）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000104', 'DISK_SMART_FAIL', 'smart_status', '=', 1, 0, 'critical', 1, 1, 1, NULL, NULL, '磁盘 SMART 健康自检失败（强制规则，不可停用）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000201', 'SERVICE_DOWN', 'service', '=', 1, 0, 'critical', 1, 1, 0, NULL, NULL, '核心服务非 active；linasd 自身检测强制生效', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000301', 'POOL_FAULTED', 'pool_health', '=', 1, 0, 'critical', 1, 1, 1, NULL, NULL, '存储池 faulted/unavailable（强制规则，不可停用）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000302', 'POOL_USAGE_WARN', 'pool_usage_pct', '>', 80, 0, 'warning', 1, 1, 0, 60, 95, '存储池使用率超过池阈值（默认 80%，按池 threshold_warn 评估）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000303', 'POOL_USAGE_CRIT', 'pool_usage_pct', '>', 90, 0, 'critical', 1, 1, 0, 80, 99, '存储池使用率告急（默认 90%，按池 threshold_crit 评估）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000304', 'DATASET_QUOTA_WARN', 'quota_pct', '>', 85, 0, 'warning', 1, 1, 0, 70, 95, '数据集配额使用率预警（阈值可调 70–95）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000305', 'DATASET_QUOTA_CRIT', 'quota_pct', '>', 95, 0, 'critical', 1, 1, 0, 85, 99, '数据集配额接近上限（阈值可调 85–99）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('019a0000-0000-7000-8000-000000000306', 'POOL_DEGRADED', 'pool_health', '=', 1, 0, 'warning', 1, 1, 0, NULL, NULL, '存储池健康状态 degraded', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('fan-sensor-lost', 'FAN_SENSOR_LOST', 'temperature_sensor', '=', 1, 0, 'critical', 1, 1, 1, NULL, NULL, '温度传感器读取失败，风扇回退 100%（强制规则，不可停用）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
('fan-stopped', 'FAN_STOPPED', 'fan_rpm', '=', 0, 0, 'warning', 1, 1, 0, NULL, NULL, '风扇停转超过 10 秒', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');