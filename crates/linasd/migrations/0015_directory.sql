CREATE TABLE IF NOT EXISTS directory_bindings (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'ldap' CHECK (kind IN ('ldap','ad')),
  uri TEXT NOT NULL,
  base_dn TEXT NOT NULL,
  bind_dn TEXT NOT NULL,
  bind_password_enc TEXT NOT NULL,
  ca_pem_path TEXT NOT NULL DEFAULT '',
  user_filter TEXT NOT NULL DEFAULT '(uid={username})',
  group_filter TEXT NOT NULL DEFAULT '(objectClass=groupOfNames)',
  username_attr TEXT NOT NULL DEFAULT 'uid',
  display_name_attr TEXT NOT NULL DEFAULT 'displayName',
  group_member_attr TEXT NOT NULL DEFAULT 'member',
  role_mappings_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'disabled' CHECK (status IN ('disabled','connected','error','degraded')),
  last_test_at TEXT,
  last_test_result_json TEXT,
  last_sync_at TEXT,
  last_error TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS directory_users (
  binding_id TEXT NOT NULL,
  external_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL,
  dn TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  last_synced_at TEXT NOT NULL,
  PRIMARY KEY (binding_id, external_id),
  UNIQUE (binding_id, username)
);
CREATE TABLE IF NOT EXISTS directory_groups (
  binding_id TEXT NOT NULL,
  external_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  name TEXT NOT NULL,
  dn TEXT NOT NULL DEFAULT '',
  member_dns_json TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  last_synced_at TEXT NOT NULL,
  PRIMARY KEY (binding_id, external_id)
);
