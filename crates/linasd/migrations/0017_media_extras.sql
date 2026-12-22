-- F-40..F-47: favorites, real media metadata/dedup hashes, playlists, playback progress, media shares, album sharing and per-user people labels.
ALTER TABLE media_photos ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0;
ALTER TABLE media_photos ADD COLUMN rating INTEGER NOT NULL DEFAULT 0;
ALTER TABLE media_photos ADD COLUMN title TEXT NOT NULL DEFAULT '';
ALTER TABLE media_photos ADD COLUMN duration_seconds REAL;
ALTER TABLE media_photos ADD COLUMN year INTEGER;
ALTER TABLE media_photos ADD COLUMN artist TEXT NOT NULL DEFAULT '';
ALTER TABLE media_photos ADD COLUMN album TEXT NOT NULL DEFAULT '';
ALTER TABLE media_photos ADD COLUMN sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE media_photos ADD COLUMN phash TEXT NOT NULL DEFAULT '';
ALTER TABLE media_libraries ADD COLUMN kind TEXT NOT NULL DEFAULT 'mixed';
ALTER TABLE media_albums ADD COLUMN owner_id TEXT NOT NULL DEFAULT '';
ALTER TABLE media_albums ADD COLUMN smart_rules_json TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_media_photos_sha256 ON media_photos(sha256);
CREATE INDEX IF NOT EXISTS idx_media_photos_kind ON media_photos(media_type, favorite);

CREATE TABLE IF NOT EXISTS media_playlists (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(owner_id, name)
);
CREATE TABLE IF NOT EXISTS media_playlist_items (
    playlist_id TEXT NOT NULL REFERENCES media_playlists(id) ON DELETE CASCADE,
    photo_id TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY(playlist_id, photo_id)
);
CREATE INDEX IF NOT EXISTS idx_media_playlist_items_pos ON media_playlist_items(playlist_id, position);

CREATE TABLE IF NOT EXISTS media_progress (
    user_id TEXT NOT NULL,
    photo_id TEXT NOT NULL,
    position_seconds REAL NOT NULL DEFAULT 0,
    duration_seconds REAL NOT NULL DEFAULT 0,
    played INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(user_id, photo_id)
);

CREATE TABLE IF NOT EXISTS media_album_shares (
    id TEXT PRIMARY KEY,
    album_id TEXT NOT NULL REFERENCES media_albums(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user','group')),
    subject_id TEXT NOT NULL,
    permission TEXT NOT NULL CHECK (permission IN ('view','edit')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(album_id, subject_type, subject_id)
);

CREATE TABLE IF NOT EXISTS media_media_links (
    id TEXT PRIMARY KEY,
    photo_id TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    expires_at TEXT,
    max_downloads INTEGER,
    download_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS media_people (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','hidden','merged')),
    merged_into TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_people_user ON media_people(user_id, state);
