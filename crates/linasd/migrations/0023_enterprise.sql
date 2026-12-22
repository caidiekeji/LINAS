CREATE TABLE IF NOT EXISTS sso_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_enc TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT 'openid profile email',
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_provision INTEGER NOT NULL DEFAULT 1,
    allowed_domains TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sso_states (
    id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    state_hash BLOB NOT NULL UNIQUE,
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_passwords (
    username TEXT PRIMARY KEY,
    secret_enc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloud_remotes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    config_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_test_at TEXT,
    last_test_status TEXT,
    last_test_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloud_sync_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    remote_id TEXT NOT NULL,
    remote_path TEXT NOT NULL,
    local_path TEXT NOT NULL,
    direction TEXT NOT NULL DEFAULT 'push',
    schedule TEXT NOT NULL DEFAULT '',
    delete_extra INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_status TEXT,
    last_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_folders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    local_path TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    folder_id TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    paired_at TEXT NOT NULL,
    last_seen_at TEXT,
    last_sync_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_pairings (
    id TEXT PRIMARY KEY,
    folder_id TEXT NOT NULL,
    code_hash BLOB NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mobile_backups (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    directory TEXT NOT NULL,
    filename TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    media_type TEXT NOT NULL DEFAULT 'file',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pc_backup_plans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_id TEXT NOT NULL,
    include_paths_json TEXT NOT NULL DEFAULT '[]',
    exclude_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_ocr_results (
    id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL DEFAULT 'media',
    source_id TEXT NOT NULL,
    source_path TEXT NOT NULL DEFAULT '',
    language TEXT NOT NULL DEFAULT 'eng',
    text TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(source_type, source_id)
);

CREATE TABLE IF NOT EXISTS ai_vectors (
    id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL DEFAULT '',
    embedding_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(source_type, source_id)
);

CREATE TABLE IF NOT EXISTS ai_messages (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vm_backups (
    id TEXT PRIMARY KEY,
    vm_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running',
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_sso_states_expiry ON sso_states(expires_at);
CREATE INDEX IF NOT EXISTS idx_sync_devices_folder ON sync_devices(folder_id);
CREATE INDEX IF NOT EXISTS idx_mobile_backups_user ON mobile_backups(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ai_vectors_type ON ai_vectors(source_type);
CREATE INDEX IF NOT EXISTS idx_vm_backups_vm ON vm_backups(vm_id, created_at);

ALTER TABLE apps ADD COLUMN sandbox_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE apps ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN pids_limit INTEGER NOT NULL DEFAULT 256;
ALTER TABLE apps ADD COLUMN memory_mb INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN cpu_limit TEXT NOT NULL DEFAULT '';

ALTER TABLE users ADD COLUMN sso_provider_id TEXT;
ALTER TABLE users ADD COLUMN sso_sub TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_sso ON users(sso_provider_id, sso_sub) WHERE sso_provider_id IS NOT NULL;