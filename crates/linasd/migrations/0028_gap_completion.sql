-- P0-P5 completion: network routing, disk operations, protocols, search, uploads/archives.
CREATE TABLE IF NOT EXISTS static_routes (
    id TEXT PRIMARY KEY,
    destination TEXT NOT NULL,
    gateway TEXT NOT NULL,
    interface TEXT NOT NULL,
    metric INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(destination, interface, metric)
);
CREATE INDEX IF NOT EXISTS idx_static_routes_enabled ON static_routes(enabled, metric);

CREATE TABLE IF NOT EXISTS disk_erase_jobs (
    id TEXT PRIMARY KEY,
    disk TEXT NOT NULL,
    serial TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL CHECK (method IN ('overwrite','ata-secure-erase','nvme-format','trim','quick')),
    state TEXT NOT NULL CHECK (state IN ('queued','running','cancelling','cancelled','completed','failed')),
    can_cancel INTEGER NOT NULL DEFAULT 1,
    progress_pct REAL NOT NULL DEFAULT 0,
    bytes_written INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    started_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_disk_erase_jobs_disk ON disk_erase_jobs(disk, created_at);
CREATE TABLE IF NOT EXISTS disk_retire_requests (
    id TEXT PRIMARY KEY,
    pool_id TEXT NOT NULL,
    disk TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','detached','retired','failed')),
    message TEXT,
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protocol_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS saved_searches (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    query_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, name)
);
CREATE TABLE IF NOT EXISTS search_index_state (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS upload_sessions (
    id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    reserved_bytes INTEGER NOT NULL,
    mime TEXT NOT NULL DEFAULT 'application/octet-stream',
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open','completed','cancelled','expired')),
    upload_ttl_seconds INTEGER NOT NULL DEFAULT 900,
    reservation_ttl_seconds INTEGER NOT NULL DEFAULT 86400,
    reservation_expires_at TEXT NOT NULL DEFAULT '',
    received_bytes INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_state ON upload_sessions(state, expires_at);
CREATE TABLE IF NOT EXISTS archive_jobs (
    id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('compress','extract')),
    source_json TEXT NOT NULL DEFAULT '[]',
    dest_path TEXT NOT NULL DEFAULT '',
    options_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','cancelling','cancelled','completed','failed')),
    can_cancel INTEGER NOT NULL DEFAULT 1,
    progress_pct REAL NOT NULL DEFAULT 0,
    output_path TEXT,
    error TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    updated_at TEXT NOT NULL
);

-- P2: configuration backups, restore protection, verification plans.
CREATE TABLE IF NOT EXISTS config_backups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'full',
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('ready','verified','corrupt','deleted')),
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verified_at TEXT
);
CREATE TABLE IF NOT EXISTS config_restore_jobs (
    id TEXT PRIMARY KEY,
    backup_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'preflight' CHECK (state IN ('preflight','protection_pending','applying','completed','failed')),
    preflight_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    protection_released INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    applied_at TEXT
);
CREATE TABLE IF NOT EXISTS backup_verify_plans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_id TEXT,
    schedule TEXT NOT NULL DEFAULT '0 3 * * 0',
    ignore_protection INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_status TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_integrity_actions (
    id TEXT PRIMARY KEY,
    verify_report_id TEXT,
    target_id TEXT,
    action TEXT NOT NULL CHECK (action IN ('mark_corrupt','quarantine','repair','restore_from_snapshot')),
    note TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- P3: audit retention, SSH/SFTP, proxy/firewall enhancements.
CREATE TABLE IF NOT EXISTS sftp_group_policies (
    id TEXT PRIMARY KEY,
    group_name TEXT NOT NULL UNIQUE,
    path TEXT NOT NULL DEFAULT '/mnt',
    chroot INTEGER NOT NULL DEFAULT 1,
    writable INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ssh_authorized_keys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(user_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS ssh_access_rules (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('allow','deny')),
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(kind, value)
);

-- P4: app governance, media extras, models, registry, VM configs.
CREATE TABLE IF NOT EXISTS app_governance (
    app_id TEXT PRIMARY KEY,
    pinned_version TEXT,
    permissions_json TEXT NOT NULL DEFAULT '{}',
    runtime_json TEXT NOT NULL DEFAULT '{}',
    upgrade_window_json TEXT NOT NULL DEFAULT '{}',
    auto_update INTEGER NOT NULL DEFAULT 0,
    source_kind TEXT NOT NULL DEFAULT 'container',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_upgrade_jobs (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    from_version TEXT NOT NULL DEFAULT '',
    to_version TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN ('queued','blocked','running','completed','failed','cancelled')),
    blocking_reason TEXT,
    scheduled_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS model_packages (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '1.0.0',
    task TEXT NOT NULL DEFAULT 'generic',
    format TEXT NOT NULL DEFAULT 'gguf',
    path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('ready','indexing','paused','error')),
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS media_subtitles (
    id TEXT PRIMARY KEY,
    media_path TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'zh',
    label TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'vtt',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS media_lyrics (
    media_path TEXT PRIMARY KEY,
    language TEXT NOT NULL DEFAULT 'zh',
    content TEXT NOT NULL,
    synced INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dlna_renderers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    device_type TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL UNIQUE,
    control_url TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS registry_credentials (
    id TEXT PRIMARY KEY,
    registry TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL,
    password_enc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vm_runtime_configs (
    vm_id TEXT PRIMARY KEY,
    machine TEXT NOT NULL DEFAULT 'q35',
    firmware TEXT NOT NULL DEFAULT 'uefi',
    cpu_mode TEXT NOT NULL DEFAULT 'host-model',
    nics_json TEXT NOT NULL DEFAULT '[]',
    disks_json TEXT NOT NULL DEFAULT '[]',
    passthrough_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

-- P5: monitoring rollups, task runs, fan policies, install schedules.
CREATE TABLE IF NOT EXISTS metric_rollups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric TEXT NOT NULL,
    bucket_start TEXT NOT NULL,
    bucket_seconds INTEGER NOT NULL,
    avg_value REAL NOT NULL,
    min_value REAL NOT NULL,
    max_value REAL NOT NULL,
    samples INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(metric, bucket_start, bucket_seconds)
);
CREATE TABLE IF NOT EXISTS scheduled_task_runs (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running','completed','failed','cancelled')),
    output TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT,
    cancelled_at TEXT
);
CREATE TABLE IF NOT EXISTS fan_policies (
    id TEXT PRIMARY KEY,
    chip TEXT NOT NULL,
    fan TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'auto' CHECK (mode IN ('auto','manual','curve')),
    preset TEXT NOT NULL DEFAULT 'balanced' CHECK (preset IN ('silent','balanced','performance','custom')),
    curve_json TEXT NOT NULL DEFAULT '[]',
    min_pwm INTEGER NOT NULL DEFAULT 0,
    max_pwm INTEGER NOT NULL DEFAULT 255,
    temp_threshold_c INTEGER NOT NULL DEFAULT 75,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(chip, fan)
);
CREATE TABLE IF NOT EXISTS install_schedules (
    id TEXT PRIMARY KEY,
    package_id TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL CHECK (action IN ('install','upgrade','reinstall')),
    scheduled_at TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('scheduled','running','completed','cancelled','failed')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    cancelled_at TEXT,
    error TEXT
);

-- Enhancements to existing tables (migration runs once; SQLite cannot add IF NOT EXISTS columns).
ALTER TABLE proxy_rules ADD COLUMN active INTEGER NOT NULL DEFAULT 1;
ALTER TABLE proxy_rules ADD COLUMN access_cidrs_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE proxy_rules ADD COLUMN custom_headers_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE proxy_rules ADD COLUMN last_test_at TEXT;
ALTER TABLE proxy_rules ADD COLUMN last_test_ok INTEGER;
ALTER TABLE alert_rules ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_rules ADD COLUMN muted_until TEXT;
ALTER TABLE notifications ADD COLUMN last_test_at TEXT;
CREATE TABLE IF NOT EXISTS network_config_changes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    previous_json TEXT NOT NULL DEFAULT '{}',
    new_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','committed','rolled_back')),
    expires_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_network_changes_active ON network_config_changes(status, expires_at);
ALTER TABLE storage_datasets ADD COLUMN purpose TEXT NOT NULL DEFAULT 'filesystem';
ALTER TABLE iscsi_luns ADD COLUMN blocksize INTEGER NOT NULL DEFAULT 16384;
ALTER TABLE iscsi_luns ADD COLUMN provisioning TEXT NOT NULL DEFAULT 'thin';
ALTER TABLE iscsi_initiators ADD COLUMN access TEXT NOT NULL DEFAULT 'rw';
CREATE TABLE IF NOT EXISTS search_index_entries (
    dataset_id TEXT NOT NULL,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'file',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    modified_at TEXT,
    content_text TEXT NOT NULL DEFAULT '',
    mime TEXT NOT NULL DEFAULT '',
    indexed_at TEXT NOT NULL,
    PRIMARY KEY(dataset_id, path)
);
CREATE INDEX IF NOT EXISTS idx_search_index_name ON search_index_entries(dataset_id, name);
CREATE TABLE IF NOT EXISTS search_index_jobs (
    id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued','running','completed','failed','cancelled')),
    files_indexed INTEGER NOT NULL DEFAULT 0,
    files_skipped INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT
);
CREATE TABLE IF NOT EXISTS upload_parts (
    upload_id TEXT NOT NULL,
    part_no INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY(upload_id, part_no)
);
