-- 备份恢复中心：运行取消/进度、完整恢复作业、校验与恢复演练报告
ALTER TABLE backup_runs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_runs ADD COLUMN files_scanned INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_runs ADD COLUMN bytes_processed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_targets ADD COLUMN offsite INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_targets ADD COLUMN last_test_at TEXT;
ALTER TABLE backup_targets ADD COLUMN last_test_status TEXT;
ALTER TABLE backup_targets ADD COLUMN last_test_message TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS backup_restore_jobs (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  snapshot_id TEXT NOT NULL,
  dataset_id TEXT NOT NULL,
  target_subpath TEXT NOT NULL DEFAULT '',
  include_json TEXT NOT NULL DEFAULT '[]',
  conflict_policy TEXT NOT NULL DEFAULT 'rename' CHECK (conflict_policy IN ('skip', 'overwrite', 'rename')),
  verify_checksum INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'success', 'failed', 'canceled')),
  restored_files INTEGER NOT NULL DEFAULT 0,
  restored_bytes INTEGER NOT NULL DEFAULT 0,
  skipped_files INTEGER NOT NULL DEFAULT 0,
  failed_files INTEGER NOT NULL DEFAULT 0,
  failed_json TEXT NOT NULL DEFAULT '[]',
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  attempt INTEGER NOT NULL DEFAULT 1,
  error TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_restore_jobs_job ON backup_restore_jobs(job_id, created_at DESC);

CREATE TABLE IF NOT EXISTS backup_verify_reports (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('quick', 'subset5', 'full', 'drill')),
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'success', 'warning', 'failed')),
  snapshot_id TEXT,
  checked_objects INTEGER NOT NULL DEFAULT 0,
  data_read_pct REAL NOT NULL DEFAULT 0,
  missing_blobs INTEGER NOT NULL DEFAULT 0,
  hash_errors INTEGER NOT NULL DEFAULT 0,
  restored_ok INTEGER NOT NULL DEFAULT 0,
  restored_failed INTEGER NOT NULL DEFAULT 0,
  failed_files_json TEXT NOT NULL DEFAULT '[]',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '',
  operator_id TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_verify_job ON backup_verify_reports(job_id, created_at DESC);
