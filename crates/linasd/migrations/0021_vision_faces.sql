-- F-41/F-43: local ONNX vision model tags and face embeddings/clusters.
ALTER TABLE media_photos ADD COLUMN ai_model TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS media_faces (
    id TEXT PRIMARY KEY,
    photo_id TEXT NOT NULL REFERENCES media_photos(id) ON DELETE CASCADE,
    face_index INTEGER NOT NULL,
    bbox_json TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(photo_id, face_index)
);
CREATE INDEX IF NOT EXISTS idx_media_faces_cluster ON media_faces(cluster_id);
