ALTER TABLE storage_snapshots ADD COLUMN immutable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE storage_snapshots ADD COLUMN immutable_until TEXT;
ALTER TABLE storage_snapshots ADD COLUMN immutable_set_at TEXT;