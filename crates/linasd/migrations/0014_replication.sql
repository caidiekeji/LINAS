CREATE TABLE IF NOT EXISTS replication_sites (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'ssh_zfs' CHECK (kind IN ('linas','ssh_zfs')),
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  username TEXT NOT NULL,
  key_path TEXT NOT NULL,
  known_hosts_path TEXT NOT NULL,
  host_key_fingerprint TEXT NOT NULL,
  host_key_line TEXT NOT NULL,
  remote_root TEXT NOT NULL DEFAULT '',
  last_test_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS replication_jobs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  dataset_id TEXT NOT NULL,
  direction TEXT NOT NULL DEFAULT 'push' CHECK (direction IN ('push','pull')),
  site_id TEXT NOT NULL,
  remote_dataset TEXT NOT NULL,
  schedule TEXT NOT NULL DEFAULT 'manual',
  enabled INTEGER NOT NULL DEFAULT 1,
  paused INTEGER NOT NULL DEFAULT 0,
  running INTEGER NOT NULL DEFAULT 0,
  bandwidth_limit_kbps INTEGER NOT NULL DEFAULT 0,
  encrypted_raw INTEGER NOT NULL DEFAULT 1,
  keep_source_snapshots INTEGER NOT NULL DEFAULT 14,
  auto_create_target INTEGER NOT NULL DEFAULT 1,
  last_success_at TEXT,
  last_run_at TEXT,
  last_status TEXT,
  last_error TEXT,
  last_bytes INTEGER NOT NULL DEFAULT 0,
  last_duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replication_jobs_site ON replication_jobs(site_id);
CREATE TABLE IF NOT EXISTS replication_runs (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  snapshot TEXT,
  base_snapshot TEXT,
  bytes_sent INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replication_runs_job ON replication_runs(job_id, started_at);
