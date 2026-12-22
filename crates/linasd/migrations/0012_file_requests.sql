CREATE TABLE IF NOT EXISTS file_requests (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  dataset_id TEXT NOT NULL,
  subpath TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  password_hash TEXT,
  expires_at TEXT NOT NULL,
  max_files INTEGER NOT NULL,
  max_total_bytes INTEGER NOT NULL,
  max_file_bytes INTEGER NOT NULL,
  allowed_extensions_json TEXT NOT NULL DEFAULT '[]',
  received_files INTEGER NOT NULL DEFAULT 0,
  received_bytes INTEGER NOT NULL DEFAULT 0,
  reserved_files INTEGER NOT NULL DEFAULT 0,
  reserved_bytes INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_requests_created_by ON file_requests(created_by);
CREATE INDEX IF NOT EXISTS idx_file_requests_dataset ON file_requests(dataset_id);
CREATE TABLE IF NOT EXISTS file_request_uploads (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  original_name TEXT NOT NULL,
  reserved_bytes INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'completed', 'cancelled')),
  expires_at TEXT NOT NULL,
  source_hash TEXT,
  completed_name TEXT,
  completed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_request_uploads_request ON file_request_uploads(request_id, status);
