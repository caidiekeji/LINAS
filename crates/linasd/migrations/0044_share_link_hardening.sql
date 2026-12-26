ALTER TABLE share_links ADD COLUMN title TEXT NOT NULL DEFAULT '';
ALTER TABLE share_links ADD COLUMN state TEXT NOT NULL DEFAULT 'active';
ALTER TABLE share_links ADD COLUMN revoked_at TEXT;
ALTER TABLE share_links ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE share_links ADD COLUMN upload_count INTEGER NOT NULL DEFAULT 0;
UPDATE share_links SET title = COALESCE(NULLIF(subpath, ''), dataset_id) WHERE title = '';
