-- Independent per-application database for LINAS Cinema / Photos / Music.
-- Each app process owns its accounts, sessions, libraries and media index.

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    device_name TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked'))
);
CREATE INDEX idx_app_sessions_user ON sessions(user_id, state);
CREATE INDEX idx_app_sessions_expires ON sessions(expires_at);

CREATE TABLE media_libraries (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    dataset_id TEXT NOT NULL,
    dataset_name TEXT NOT NULL DEFAULT '',
    mount_path TEXT NOT NULL,
    subpath TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE media_photos (
    id TEXT PRIMARY KEY,
    library_id TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    path TEXT NOT NULL,
    filename TEXT NOT NULL,
    media_type TEXT NOT NULL,
    mime TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    width INTEGER,
    height INTEGER,
    duration_seconds REAL,
    taken_at TEXT,
    camera TEXT,
    favorite INTEGER NOT NULL DEFAULT 0,
    rating INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    year INTEGER,
    artist TEXT NOT NULL DEFAULT '',
    album TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    phash TEXT NOT NULL DEFAULT '',
    ai_tags_json TEXT NOT NULL DEFAULT '[]',
    people_json TEXT NOT NULL DEFAULT '[]',
    ai_model TEXT NOT NULL DEFAULT '',
    indexed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(library_id, path)
);
CREATE INDEX idx_app_photos_kind ON media_photos(media_type, favorite);
CREATE INDEX idx_app_photos_library ON media_photos(library_id);
CREATE INDEX idx_app_photos_sha ON media_photos(sha256);

CREATE TABLE media_albums (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    owner_id TEXT NOT NULL DEFAULT '',
    cover_photo_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE media_album_items (
    album_id TEXT NOT NULL REFERENCES media_albums(id) ON DELETE CASCADE,
    photo_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(album_id, photo_id)
);
CREATE INDEX idx_app_album_items_photo ON media_album_items(photo_id);

CREATE TABLE media_album_shares (
    id TEXT PRIMARY KEY,
    album_id TEXT NOT NULL REFERENCES media_albums(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'group')),
    subject_id TEXT NOT NULL,
    permission TEXT NOT NULL CHECK (permission IN ('view', 'edit')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(album_id, subject_type, subject_id)
);

CREATE TABLE media_playlists (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(owner_id, name)
);

CREATE TABLE media_playlist_items (
    playlist_id TEXT NOT NULL REFERENCES media_playlists(id) ON DELETE CASCADE,
    photo_id TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY(playlist_id, photo_id)
);
CREATE INDEX idx_app_playlist_items_pos ON media_playlist_items(playlist_id, position);

CREATE TABLE media_progress (
    user_id TEXT NOT NULL,
    photo_id TEXT NOT NULL,
    position_seconds REAL NOT NULL DEFAULT 0,
    duration_seconds REAL NOT NULL DEFAULT 0,
    played INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(user_id, photo_id)
);

CREATE TABLE media_media_links (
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

CREATE TABLE media_people (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'hidden', 'merged')),
    merged_into TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE media_faces (
    id TEXT PRIMARY KEY,
    photo_id TEXT NOT NULL REFERENCES media_photos(id) ON DELETE CASCADE,
    face_index INTEGER NOT NULL,
    bbox_json TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(photo_id, face_index)
);
CREATE INDEX idx_app_faces_cluster ON media_faces(cluster_id);

CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
