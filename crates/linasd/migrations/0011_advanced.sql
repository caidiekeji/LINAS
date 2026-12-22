-- File version history, sync jobs, Seek projects, disk power/SSD cache and hardware telemetry.

CREATE TABLE IF NOT EXISTS file_versions (
    id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_versions_lookup ON file_versions(dataset_id, path, version DESC);

CREATE TABLE IF NOT EXISTS sync_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    direction TEXT NOT NULL DEFAULT 'push',
    source_path TEXT NOT NULL,
    target_path TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'manual',
    schedule TEXT NOT NULL DEFAULT '',
    delete_extra INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_status TEXT,
    last_message TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seek_projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    allowed_folders_json TEXT NOT NULL DEFAULT '[]',
    allowed_extensions_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seek_project_members (
    project_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    permission TEXT NOT NULL DEFAULT 'read',
    created_at TEXT NOT NULL,
    PRIMARY KEY (project_id, user_id)
);

CREATE TABLE IF NOT EXISTS disk_power_policies (
    disk_id TEXT PRIMARY KEY,
    spindown_minutes INTEGER NOT NULL DEFAULT 30,
    apm_level INTEGER,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ups_devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    sysfs_path TEXT NOT NULL,
    shutdown_on_battery INTEGER NOT NULL DEFAULT 1,
    shutdown_after_minutes INTEGER NOT NULL DEFAULT 5,
    shutdown_at_percent INTEGER NOT NULL DEFAULT 30,
    last_event_at TEXT,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS upnp_mappings (
    id TEXT PRIMARY KEY,
    protocol TEXT NOT NULL,
    external_port INTEGER NOT NULL,
    internal_ip TEXT NOT NULL,
    internal_port INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(protocol, external_port)
);
