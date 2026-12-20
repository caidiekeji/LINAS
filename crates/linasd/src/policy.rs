use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthPolicy {
    pub login_failure_threshold: i64,
    pub lock_minutes: i64,
    pub operator_mfa_required: bool,
    pub user_mfa_required: bool,
    pub passkey_enabled: bool,
    pub web_idle_minutes: i64,
    pub desktop_idle_minutes: i64,
    pub session_absolute_hours: i64,
    pub remember_device_days: i64,
    pub max_concurrent_sessions: i64,
    pub api_token_enabled: bool,
    pub api_token_max_validity_days: i64,
    pub api_token_allow_never_expire: bool,
}

impl AuthPolicy {
    pub fn default_policy() -> Self {
        Self {
            login_failure_threshold: 5,
            lock_minutes: 15,
            operator_mfa_required: false,
            user_mfa_required: false,
            passkey_enabled: true,
            web_idle_minutes: 30,
            desktop_idle_minutes: 10,
            session_absolute_hours: 12,
            remember_device_days: 30,
            max_concurrent_sessions: 32,
            api_token_enabled: true,
            api_token_max_validity_days: 365,
            api_token_allow_never_expire: false,
        }
    }
}

pub async fn load(pool: &SqlitePool) -> Result<AuthPolicy, sqlx::Error> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'auth.policy'")
            .fetch_optional(pool)
            .await?;
    match value {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| sqlx::Error::Decode(Box::new(e))),
        None => Ok(AuthPolicy::default_policy()),
    }
}
