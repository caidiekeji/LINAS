-- A-85: security event response state and temporary IP bans.
ALTER TABLE alerts ADD COLUMN incident_note TEXT;
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(resource_type, last_seen_at);
CREATE TABLE IF NOT EXISTS security_bans (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    firewall_rule_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(ip)
);
CREATE INDEX IF NOT EXISTS idx_security_bans_expiry ON security_bans(expires_at);
