-- P1 ZFS/复制增强：
-- 1) zfs send -s 断点续传开关（默认关闭，开启后失败重传可复用 partial receive 状态）。
ALTER TABLE replication_jobs ADD COLUMN resume INTEGER NOT NULL DEFAULT 0;
-- 2) 快照策略 GFS 分层保留（小时/日/周/月/年，0 表示不启用）。
ALTER TABLE snapshot_policies ADD COLUMN keep_hourly INTEGER NOT NULL DEFAULT 0;
ALTER TABLE snapshot_policies ADD COLUMN keep_daily INTEGER NOT NULL DEFAULT 0;
ALTER TABLE snapshot_policies ADD COLUMN keep_weekly INTEGER NOT NULL DEFAULT 0;
ALTER TABLE snapshot_policies ADD COLUMN keep_monthly INTEGER NOT NULL DEFAULT 0;
ALTER TABLE snapshot_policies ADD COLUMN keep_yearly INTEGER NOT NULL DEFAULT 0;
ALTER TABLE snapshot_policies ADD COLUMN gfs_enabled INTEGER NOT NULL DEFAULT 0;
-- 3) 默认每月全池 scrub 计划（payload 空 pool 表示遍历所有 ZFS 池）；同一分钟防重由 scheduler_tick 以 last_run_at 控制。
INSERT OR IGNORE INTO scheduled_tasks (id, name, schedule, action, payload_json, enabled, created_at, updated_at) VALUES
('linas-default-monthly-scrub', '默认每月全池 Scrub', '0 3 1 * *', 'scrub', '{}', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
