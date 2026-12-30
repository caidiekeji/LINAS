pub mod account;
pub mod admin;
pub mod advanced;
pub mod ai;
pub mod app_repos;
pub mod apps;
pub mod apps_ext;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod bandwidth;
pub mod client_sync;
pub mod completion;
pub mod config;
pub mod cron;
pub mod crypto;
pub mod db;
pub mod directory;
pub mod emergency;
pub mod error;
pub mod events;
pub mod files;
pub mod fshealth;
pub mod gpu;
pub mod groups;
pub mod incidents;
pub mod iscsi;
pub mod k8s;
pub mod media_app;
pub mod media_bridge;
pub mod media_dlna;
pub mod monitor;
pub mod nas_common;
pub mod network;
pub mod network_ext;
pub mod ops_ext;
pub mod passkeys;
pub mod policy;
pub mod posix_sync;
pub mod remote_access;
pub mod replication;
pub mod request_id;
pub mod runtime_packages;
pub mod security;
pub mod shares;
pub mod smart;
pub mod sso;
pub mod storage;
pub mod storage_ext;
pub mod syslog;
pub mod system;
pub mod totp;
pub mod update_bundle;
pub mod updates;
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

pub mod disk_ops;

pub mod search_ext;

pub mod transfer;

pub mod config_backup;
pub mod security_ext;

pub mod p4;
pub mod p5;
pub mod resource;
pub mod task_api;
pub mod task_queue;
