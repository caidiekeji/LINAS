CREATE TABLE IF NOT EXISTS media_app_subtitles (
  id TEXT PRIMARY KEY,
  media_id TEXT NOT NULL,
  uploader_id TEXT NOT NULL,
  language TEXT NOT NULL,
  label TEXT NOT NULL,
  format TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_app_subtitles_media ON media_app_subtitles(media_id, uploader_id);
