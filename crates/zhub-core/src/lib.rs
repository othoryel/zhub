#[cfg(verus_only)]
mod verus_specs;

pub mod classic;
pub mod catalog;
mod combined;
mod live_routes;
pub mod engine;
pub mod error;
pub mod game_fixes;
pub mod transfer_check;
pub mod linux_fw;
pub mod manager;
#[cfg(windows)]
mod direct_relay;
pub mod platform;
pub mod probe;
pub mod sub_proxy;
pub mod tele2drive;
pub mod tg_proxy;
pub mod theme;
pub mod twitch_1080p;
pub mod types;
pub mod updater;
pub mod app_update;
pub mod components;
pub mod vpn;
mod masque;
pub mod warp;
pub mod warp_relay;
pub mod zapret_config;

pub use error::{ZhubError, ZhubResult};
pub use manager::AppManager;
pub use types::*;

/// Largest accepted local daemon request, including JSON framing and the trailing newline.
pub const DAEMON_RPC_MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Return the shared pure-Rust `ring` crypto provider for rustls.
#[allow(deprecated)]
pub(crate) fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<std::sync::Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    std::sync::Arc::clone(
        PROVIDER.get_or_init(|| std::sync::Arc::new(rustls::crypto::ring::default_provider())),
    )
}

/// Install the pure-Rust `ring` crypto provider for rustls once per process.
#[allow(deprecated)]
pub fn init_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
