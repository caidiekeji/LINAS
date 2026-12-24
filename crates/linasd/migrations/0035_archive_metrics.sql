-- 压缩/解压任务：启动时间、格式与字节级进度/速度（前端任务表与 PRD F-26 要求）。
ALTER TABLE archive_jobs ADD COLUMN started_at TEXT;
ALTER TABLE archive_jobs ADD COLUMN format TEXT NOT NULL DEFAULT '';
ALTER TABLE archive_jobs ADD COLUMN total_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE archive_jobs ADD COLUMN processed_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE archive_jobs ADD COLUMN speed_bps INTEGER NOT NULL DEFAULT 0;
