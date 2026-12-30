-- 应用级媒体库扫描的持久化任务队列。
-- linas-appsd（cinema/photos/music HTTP 进程）不再同步执行长扫描，只把任务写进这张表；
-- 独立 linas-worker 进程（--app-kind cinema|photos|music）轮询领取并执行，扫描过程不阻塞 app 的请求响应。
CREATE TABLE IF NOT EXISTS media_scan_jobs (
  id TEXT PRIMARY KEY,
  library_id TEXT NOT NULL,
  kind_key TEXT NOT NULL DEFAULT 'cinema',
  state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','completed','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  worker TEXT,
  error TEXT,
  result_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_scan_jobs_state ON media_scan_jobs(state, created_at);
CREATE INDEX IF NOT EXISTS idx_media_scan_jobs_library ON media_scan_jobs(library_id, created_at);
