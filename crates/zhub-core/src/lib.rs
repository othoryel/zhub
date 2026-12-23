pub mod classic;
pub mod catalog;
mod combined;
mod live_routes;
pub mod engine;
pub mod error;
pub mod game_fixes;
pub mod linux_fw;
pub mod manager;
#[cfg(windows)]
mod direct_relay;
pub mod platform;
pub mod probe;
pub mod tele2drive;
pub mod tg_proxy;
pub mod theme;
pub mod twitch_1080p;
pub mod types;
pub mod updater;
pub mod app_update;
pub mod components;
pub mod vpn;
pub mod warp;
pub mod warp_relay;
pub mod zapret_config;

pub use error::{ZhubError, ZhubResult};
pub use manager::AppManager;
pub use types::*;

/// Install the pure-Rust `ring` crypto provider for rustls once per process.
pub fn init_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
