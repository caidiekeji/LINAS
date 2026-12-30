use chrono::{SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Sqlite, SqlitePool, Transaction};
use tokio::sync::Mutex;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

async fn hmac_key(tx: &mut Transaction<'_, Sqlite>) -> Result<String, sqlx::Error> {
    let current: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'security.audit_hmac_key'",
    )
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(raw) = current {
        if let Ok(Value::String(key)) = serde_json::from_str::<Value>(&raw) {
            if key.len() >= 32 {
                return Ok(key);
            }
        }
    }
    // 每个数据库独立生成审计 HMAC 密钥；密钥与哈希链分离存储，篡改事件行无法重算 HMAC。
    let key = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("INSERT INTO system_settings (id, key, value, sensitive, updated_at, version) VALUES (?, 'security.audit_hmac_key', ?, 0, ?, 1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at")
        .bind(format!("hmac-{}", Uuid::new_v4())).bind(serde_json::to_string(&key).unwrap_or_else(|_| "\"\"".into())).bind(&now).execute(&mut **tx).await?;
    Ok(key)
}

fn compute_hmac(key: &str, hash: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    mac.update(hash.as_bytes());
    format!("{:x}", mac.finalize().into_bytes())
}

#[derive(Clone)]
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

/// 审计链写锁的编译期凭证：只有持有 `AuditLockGuard` 才能调用 `append_tx`，杜绝无锁追加造成哈希链分叉。
pub struct AuditLockGuard<'a> {
    _guard: tokio::sync::MutexGuard<'a, ()>,
}

impl<'a> AuditLockGuard<'a> {
    pub async fn acquire(lock: &'a Mutex<()>) -> Self {
        Self {
            _guard: lock.lock().await,
        }
    }
}

async fn chain_floor(tx: &mut Transaction<'_, Sqlite>) -> Result<Option<String>, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT value FROM system_settings WHERE key = 'security.audit_chain_floor'",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(raw
        .and_then(|v| serde_json::from_str::<String>(&v).ok().or(Some(v)))
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())))
}

pub async fn append_tx(
    _lock: &AuditLockGuard<'_>,
    tx: &mut Transaction<'_, Sqlite>,
    entry: AuditEntry<'_>,
) -> Result<(), sqlx::Error> {
    let prev_hash: Option<String> =
        sqlx::query_scalar("SELECT hash FROM audit_events ORDER BY rowid DESC LIMIT 1")
            .fetch_optional(&mut **tx)
            .await?;
    // 在线保留清理删空表后，下一条事件必须从链锚点 floor 接续，而不是从全零重新开始。
    let prev_hash = match prev_hash {
        Some(h) => h,
        None => chain_floor(tx).await?.unwrap_or_else(|| "0".repeat(64)),
    };
    let id = Uuid::now_v7().to_string();
    let ts = now_iso();
    let metadata = serde_json::to_string(&entry.metadata).unwrap_or_else(|_| "{}".into());
    let hash = compute_hash(&prev_hash, &id, &ts, &entry, &metadata);
    let key = hmac_key(tx).await?;
    let hmac = compute_hmac(&key, &hash);
    sqlx::query(
        "INSERT INTO audit_events \
         (id, ts, actor_type, actor_id, source_ip, user_agent, action, resource_type, resource_id, outcome, reason, metadata, prev_hash, hash, hmac) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
    .bind(&hmac)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn record(
    pool: &SqlitePool,
    lock: &Mutex<()>,
    entry: AuditEntry<'_>,
) -> Result<(), sqlx::Error> {
    let forward = entry.clone();
    let guard = AuditLockGuard::acquire(lock).await;
    let mut tx = pool.begin().await?;
    append_tx(&guard, &mut tx, entry).await?;
    tx.commit().await?;
    drop(guard);
    crate::syslog::forward_event(
        pool,
        forward.action,
        forward.actor_id,
        forward.source_ip,
        forward.outcome,
        forward.resource_type,
        forward.resource_id,
        &forward.metadata,
    )
    .await;
    Ok(())
}
