pub mod account;
pub mod admin;
pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod groups;
pub mod passkeys;
pub mod policy;
pub mod request_id;
pub mod system;
pub mod totp;
pub mod users;

use std::sync::Arc;

use sqlx::SqlitePool;
use tokio::sync::Mutex;

use crate::{config::Config, crypto::MasterKey};

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<Config>,
    pub master_key: Arc<MasterKey>,
    pub audit_lock: Arc<Mutex<()>>,
    pub webauthn: Arc<webauthn_rs::Webauthn>,
}

pub use auth::init_app;
