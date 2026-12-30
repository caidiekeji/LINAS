-- P0 修复：
-- 1) 加密数据集自动解锁策略（prompt=必须人工输入；auto=由 master.key 解封的持久密钥文件自动 load-key）。
ALTER TABLE storage_datasets ADD COLUMN keylocation_mode TEXT NOT NULL DEFAULT 'prompt';

-- P0 告警：ECC/EDAC 未纠正错误的强制内置规则（不可停用）。
INSERT OR IGNORE INTO alert_rules (id, name, metric, operator, threshold, duration_seconds, severity, enabled, builtin, enforce_enabled, threshold_min, threshold_max, description, created_at, updated_at) VALUES
('019a0000-0000-7000-8000-0000000001a7', 'RAM_ECC_UNCORRECTED', 'ecc_ue', '>', 0, 0, 'critical', 1, 1, 1, NULL, NULL, '内存 ECC/EDAC 检测到未纠正错误（强制规则，不可停用）', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
