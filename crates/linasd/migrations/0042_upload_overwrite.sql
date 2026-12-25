ALTER TABLE upload_sessions ADD COLUMN overwrite INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_archive_jobs_created_by ON archive_jobs(created_by);
