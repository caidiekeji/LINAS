-- Durable task ownership and business-state atomic reconciliation.
-- owner_user_id: NULL means a system/scheduler initiated task (visible to system.manage
-- or backup.manage holders only). Regular users only see tasks they submitted.
ALTER TABLE durable_tasks ADD COLUMN owner_user_id TEXT;
CREATE INDEX IF NOT EXISTS idx_durable_tasks_owner ON durable_tasks(owner_user_id, created_at DESC);
