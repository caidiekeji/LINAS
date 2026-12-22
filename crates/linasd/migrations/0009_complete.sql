ALTER TABLE storage_datasets ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE storage_datasets ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE storage_datasets ADD COLUMN encryption_key_enc TEXT;

CREATE TABLE IF NOT EXISTS media_libraries (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    dataset_id TEXT NOT NULL,
    subpath TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS media_photos (
    id TEXT PRIMARY KEY,
    library_id TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    path TEXT NOT NULL,
    filename TEXT NOT NULL,
    media_type TEXT NOT NULL DEFAULT 'photo',
    mime TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    width INTEGER,
    height INTEGER,
    taken_at TEXT,
    camera TEXT,
    ai_tags_json TEXT NOT NULL DEFAULT '[]',
    people_json TEXT NOT NULL DEFAULT '[]',
    indexed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(dataset_id, path)
);

CREATE TABLE IF NOT EXISTS media_albums (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    cover_photo_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS media_album_items (
    album_id TEXT NOT NULL,
    photo_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (album_id, photo_id)
);

CREATE TABLE IF NOT EXISTS iscsi_targets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    iqn TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iscsi_luns (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    name TEXT NOT NULL,
    dataset_id TEXT,
    backing_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    lun INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iscsi_initiators (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    iqn TEXT NOT NULL,
    chap_user TEXT,
    chap_password_enc TEXT,
    mutual_user TEXT,
    mutual_password_enc TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(target_id, iqn)
);

CREATE TABLE IF NOT EXISTS external_mounts (
    id TEXT PRIMARY KEY,
    device TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    fs_type TEXT NOT NULL DEFAULT '',
    mount_path TEXT NOT NULL UNIQUE,
    readonly INTEGER NOT NULL DEFAULT 0,
    mounted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS remote_mounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    protocol TEXT NOT NULL CHECK (protocol IN ('smb', 'nfs')),
    source TEXT NOT NULL,
    mount_path TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL DEFAULT '',
    password_enc TEXT,
    options TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    mounted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ddns_configs (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    domain TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    password_enc TEXT,
    update_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_ip TEXT,
    last_status TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_scans (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    files_scanned INTEGER NOT NULL DEFAULT 0,
    infected INTEGER NOT NULL DEFAULT 0,
    threats_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    started_at TEXT,
    finished_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine_items (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    signature TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS compose_projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    yaml TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'stopped',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshot_policies (
    id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    name_prefix TEXT NOT NULL DEFAULT 'auto',
    schedule TEXT NOT NULL,
    keep INTEGER NOT NULL DEFAULT 7,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(dataset_id, schedule)
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'webhook' CHECK (kind IN ('webhook', 'email', 'inapp')),
    name TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    secret_enc TEXT,
    min_severity TEXT NOT NULL DEFAULT 'warning',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
    id TEXT PRIMARY KEY,
    metric TEXT NOT NULL,
    operator TEXT NOT NULL DEFAULT '>',
    threshold REAL NOT NULL,
    duration_seconds INTEGER NOT NULL DEFAULT 60,
    severity TEXT NOT NULL DEFAULT 'warning',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS update_history (
    id TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    from_version TEXT,
    target_slot TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL DEFAULT '',
    message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gpu_assignments (
    id TEXT PRIMARY KEY,
    pci_address TEXT NOT NULL UNIQUE,
    assigned_type TEXT NOT NULL CHECK (assigned_type IN ('vm', 'app')),
    assigned_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vnc_sessions (
    token TEXT PRIMARY KEY,
    vm_id TEXT NOT NULL,
    port INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_acme (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT 'manual',
    credentials_enc TEXT,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'requested',
    cert_path TEXT NOT NULL DEFAULT '',
    key_path TEXT NOT NULL DEFAULT '',
    expires_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_photos_library ON media_photos(library_id);
CREATE INDEX IF NOT EXISTS idx_album_items_album ON media_album_items(album_id);
CREATE INDEX IF NOT EXISTS idx_iscsi_luns_target ON iscsi_luns(target_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON security_scans(status);
CREATE INDEX IF NOT EXISTS idx_update_history_time ON update_history(created_at);
