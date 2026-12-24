-- F-13/F-44..F-47: persisted ffprobe metadata (codec, HDR/Dolby Vision, audio tracks, Blu-ray).
ALTER TABLE media_photos ADD COLUMN probe_json TEXT NOT NULL DEFAULT '{}';
