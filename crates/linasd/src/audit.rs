use chrono::{SecondsFormat, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Sqlite, SqlitePool, Transaction};
use tokio::sync::Mutex;
use uuid::Uuid;

pub struct AuditEntry<'a> {
    pub actor_type: &'a str,
    pub actor_id: Option<&'a str>,
    pub source_ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: Option<&'a str>,
    pub outcome: &'a str,
    pub reason: Option<&'a str>,
    pub metadata: Value,
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn compute_hash(
    prev_hash: &str,
    id: &str,
    ts: &str,
    entry: &AuditEntry<'_>,
    metadata: &str,
) -> String {
    let canonical = [
        prev_hash,
        id,
        ts,
        entry.actor_type,
        entry.actor_id.unwrap_or(""),
        entry.source_ip.unwrap_or(""),
        entry.user_agent.unwrap_or(""),
        entry.action,
        entry.resource_type,
        entry.resource_id.unwrap_or(""),
        entry.outcome,
        entry.reason.unwrap_or(""),
        metadata,
    ]
    .join("\u{1f}");
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub async fn append_tx(
    tx: &mut Transaction<'_, Sqlite>,
    entry: AuditEntry<'_>,
) -> Result<(), sqlx::Error> {
    let prev_hash: Option<String> =
        sqlx::query_scalar("SELECT hash FROM audit_events ORDER BY rowid DESC LIMIT 1")
            .fetch_optional(&mut **tx)
            .await?;
    let prev_hash = prev_hash.unwrap_or_else(|| "0".repeat(64));
    let id = Uuid::now_v7().to_string();
    let ts = now_iso();
    let metadata = serde_json::to_string(&entry.metadata).unwrap_or_else(|_| "{}".into());
    let hash = compute_hash(&prev_hash, &id, &ts, &entry, &metadata);
    sqlx::query(
        "INSERT INTO audit_events \
         (id, ts, actor_type, actor_id, source_ip, user_agent, action, resource_type, resource_id, outcome, reason, metadata, prev_hash, hash) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ts)
    .bind(entry.actor_type)
    .bind(entry.actor_id)
    .bind(entry.source_ip)
    .bind(entry.user_agent)
    .bind(entry.action)
    .bind(entry.resource_type)
    .bind(entry.resource_id)
    .bind(entry.outcome)
    .bind(entry.reason)
    .bind(&metadata)
    .bind(&prev_hash)
    .bind(&hash)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn record(
    pool: &SqlitePool,
    lock: &Mutex<()>,
    entry: AuditEntry<'_>,
) -> Result<(), sqlx::Error> {
    let _guard = lock.lock().await;
    let mut tx = pool.begin().await?;
    append_tx(&mut tx, entry).await?;
    tx.commit().await
}
