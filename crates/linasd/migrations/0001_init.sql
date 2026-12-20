CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'user')),
    auth_source TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'directory')),
    directory_binding_id TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleting')),
    uid INTEGER NOT NULL UNIQUE,
    gid INTEGER NOT NULL,
    home_dataset_id TEXT,
    quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0,
    mfa_required INTEGER NOT NULL DEFAULT 0,
    mfa_methods TEXT NOT NULL DEFAULT '[]',
    password_hash TEXT,
    password_changed_at TEXT,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    temp_password_expires_at TEXT,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    totp_secret_enc TEXT,
    totp_pending_secret_enc TEXT,
    totp_pending_expires_at TEXT,
    totp_last_step INTEGER,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_users_single_owner ON users(role) WHERE role = 'owner';

CREATE TABLE groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL CHECK (kind IN ('builtin', 'custom')),
    gid INTEGER NOT NULL UNIQUE,
    system_role TEXT CHECK (system_role IN ('owner', 'admin', 'operator', 'user')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE role_bindings (
    id TEXT PRIMARY KEY,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'group')),
    subject_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (subject_type, subject_id)
);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    client_type TEXT NOT NULL CHECK (client_type IN ('web', 'desktop', 'pwa', 'api')),
    device_name TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    mfa_state TEXT NOT NULL CHECK (mfa_state IN ('pending', 'passed')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'expired', 'revoked')),
    failed_mfa_count INTEGER NOT NULL DEFAULT 0,
    remember_device INTEGER NOT NULL DEFAULT 0,
    mfa_expires_at TEXT,
    mfa_verified_at TEXT,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_sessions_user_state ON sessions(user_id, state);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE recovery_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_recovery_codes_user ON recovery_codes(user_id, used_at);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'external_guest', 'app_workload', 'scheduled_job', 'remote_system', 'system')),
    actor_id TEXT,
    source_ip TEXT,
    user_agent TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    reason TEXT,
    metadata TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE INDEX idx_audit_events_ts ON audit_events(ts);
CREATE INDEX idx_audit_events_resource ON audit_events(resource_type, resource_id);

CREATE TABLE system_settings (
    id TEXT PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    value TEXT NOT NULL,
    sensitive INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT,
    updated_at TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1
);

INSERT INTO groups (id, name, description, kind, gid, system_role, created_at, updated_at) VALUES
    ('019a0000-0000-7000-8000-000000000001', 'owner', '设备所有者组', 'builtin', 20000, 'owner', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
    ('019a0000-0000-7000-8000-000000000002', 'administrators', '管理员组', 'builtin', 20001, 'admin', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
    ('019a0000-0000-7000-8000-000000000003', 'operators', '运维员组', 'builtin', 20002, 'operator', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
    ('019a0000-0000-7000-8000-000000000004', 'users', '普通用户组', 'builtin', 20003, 'user', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');

INSERT INTO system_settings (id, key, value, sensitive, updated_at, version) VALUES (
    '019a0000-0000-7000-8000-000000000010',
    'auth.policy',
    '{"login_failure_threshold":5,"lock_minutes":15,"operator_mfa_required":false,"user_mfa_required":false,"passkey_enabled":true,"web_idle_minutes":30,"desktop_idle_minutes":10,"session_absolute_hours":12,"remember_device_days":30,"max_concurrent_sessions":32,"api_token_enabled":true,"api_token_max_validity_days":365,"api_token_allow_never_expire":false}',
    0,
    '2026-01-01T00:00:00.000Z',
    1
);