-- A-50/A-51: signed application repositories and cached catalog entries.
CREATE TABLE IF NOT EXISTS app_repositories (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('official','custom')),
    url TEXT NOT NULL UNIQUE,
    pubkey_pem TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    app_count INTEGER NOT NULL DEFAULT 0,
    index_version TEXT,
    last_refresh_at TEXT,
    status TEXT NOT NULL DEFAULT 'never',
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_catalog (
    id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL REFERENCES app_repositories(id) ON DELETE CASCADE,
    app_key TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    image TEXT NOT NULL DEFAULT '',
    compose_yaml TEXT NOT NULL DEFAULT '',
    breaking INTEGER NOT NULL DEFAULT 0,
    signer_fingerprint TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 0,
    quarantine_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(repo_id, app_key)
);
CREATE INDEX IF NOT EXISTS idx_app_catalog_key ON app_catalog(app_key);
