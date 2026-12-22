pub mod account;
pub mod ai;
pub mod advanced;
pub mod completion;
pub mod directory;
pub mod replication;
pub mod admin;
pub mod apps;
pub mod app_repos;
pub mod apps_ext;
pub mod audit;
pub mod backup;
pub mod bandwidth;
pub mod client_sync;
pub mod k8s;
pub mod remote_access;
pub mod sso;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod events;
pub mod files;
pub mod groups;
pub mod monitor;
pub mod media;
pub mod media_ext;
pub mod incidents;
pub mod iscsi;
pub mod ops_ext;
pub mod nas_common;
pub mod network;
pub mod passkeys;
pub mod policy;
pub mod request_id;
pub mod security;
pub mod shares;
pub mod storage;
pub mod storage_ext;
pub mod updates;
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
    pub event_tx: tokio::sync::broadcast::Sender<serde_json::Value>,
    pub webauthn: Arc<webauthn_rs::Webauthn>,
}

pub use auth::init_app;
