//! amo-vault — self-hosted encrypted media management and streaming platform.

pub mod api;
pub mod auth;
pub mod config;
pub mod consistency;
pub mod crypto;
pub mod db;
pub mod error;
pub mod fsops;
pub mod inplace;
pub mod libraries;
pub mod library;
pub mod libraryfs;
pub mod limit;
pub mod media;
pub mod media_open;
pub mod models;
pub mod pipeline;
pub mod provision;
pub mod secret;
pub mod state;
pub mod storage;
pub mod stream;
pub mod upload_staging;
pub mod util;
pub mod vault;
