ALTER TABLE backup_restore_jobs ADD COLUMN precheck_token TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_restore_jobs ADD COLUMN precheck_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE backup_restore_jobs ADD COLUMN pre_restore_snapshot TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_restore_jobs ADD COLUMN target_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_restore_jobs ADD COLUMN owner_remapped INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_restore_jobs ADD COLUMN acl_stripped INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_backup_restore_jobs_status ON backup_restore_jobs(status, dataset_id);
CREATE INDEX IF NOT EXISTS idx_backup_restore_jobs_created ON backup_restore_jobs(created_at);