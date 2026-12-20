use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    pub login_failure_threshold: i64,
    pub lock_minutes: i64,
    #[serde(default = "default_true")]
    pub owner_local_unlock: bool,
    #[serde(default = "default_true")]
    pub admin_mfa_required: bool,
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
            owner_local_unlock: true,
            admin_mfa_required: true,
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

    /// 返回所有违反约束的字段；上限/下限与 A-33 保持一致。
    pub fn validate(&self) -> Vec<(&'static str, String)> {
        let mut errors = Vec::new();
        let mut range = |field: &'static str, value: i64, min: i64, max: i64| {
            if !(min..=max).contains(&value) {
                errors.push((field, format!("允许范围为 {min}–{max}")));
            }
        };
        range(
            "login_failure_threshold",
            self.login_failure_threshold,
            3,
            10,
        );
        range("lock_minutes", self.lock_minutes, 5, 60);
        range("web_idle_minutes", self.web_idle_minutes, 10, 120);
        range("desktop_idle_minutes", self.desktop_idle_minutes, 1, 120);
        range("session_absolute_hours", self.session_absolute_hours, 4, 24);
        range("remember_device_days", self.remember_device_days, 1, 30);
        range(
            "max_concurrent_sessions",
            self.max_concurrent_sessions,
            1,
            32,
        );
        range(
            "api_token_max_validity_days",
            self.api_token_max_validity_days,
            30,
            365,
        );
        if (4..=24).contains(&self.session_absolute_hours)
            && self.session_absolute_hours * 60 < self.web_idle_minutes
        {
            errors.push((
                "web_idle_minutes",
                "Web 空闲超时不得超过会话绝对有效期".into(),
            ));
        }
        if (4..=24).contains(&self.session_absolute_hours)
            && self.session_absolute_hours * 60 < self.desktop_idle_minutes
        {
            errors.push((
                "desktop_idle_minutes",
                "桌面空闲超时不得超过会话绝对有效期".into(),
            ));
        }
        errors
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
