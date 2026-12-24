ALTER TABLE storage_snapshots ADD COLUMN hold INTEGER NOT NULL DEFAULT 0;
ALTER TABLE storage_snapshots ADD COLUMN hold_until TEXT;
ALTER TABLE storage_snapshots ADD COLUMN hold_reason TEXT;
ALTER TABLE storage_snapshots ADD COLUMN hold_created_by TEXT;
CREATE INDEX IF NOT EXISTS idx_snapshots_hold ON storage_snapshots(hold, hold_until);
