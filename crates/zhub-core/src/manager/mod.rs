use crate::catalog;
use crate::engine::{self, StrategyApplier};
use crate::error::{ZhubError, ZhubResult};
use crate::game_fixes;
use crate::platform::{self, AppPaths, VpnProcessGuard, WinwsProcessGuard};
use crate::probe;
use crate::tg_proxy::{self, TgProxyRuntime};
use crate::theme;
use crate::types::*;
use crate::updater;
use crate::vpn;
use crate::zapret_config;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;

const MAX_HISTORY_ENTRIES: usize = 200;
const MAX_STABILITY_SAMPLES: usize = 288;
const MIN_CHECK_INTERVAL: u32 = 5;
const MAX_CHECK_INTERVAL: u32 = 1440;
const VPN_PING_TIMEOUT_SECS: u64 = 2;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clamp_interval(minutes: u32) -> u32 {
    minutes.clamp(MIN_CHECK_INTERVAL, MAX_CHECK_INTERVAL)
}

mod watchlist;
mod persistence;
use watchlist::*;
use persistence::*;

fn push_history(state: &mut AppState, event: impl Into<String>, detail: impl Into<String>, ok: bool) {
    state.history.insert(
        0,
        HistoryEntry {
            ts: now_unix_secs(),
            event: event.into(),
            detail: detail.into(),
            ok,
            watch_id: None,
            domain: None,
            route: None,
        },
    );
    if state.history.len() > MAX_HISTORY_ENTRIES {
        state.history.truncate(MAX_HISTORY_ENTRIES);
    }
}

fn push_stability_sample(state: &mut AppState, ok: u32, total: u32, avg_ms: u32) {
    state.stability_history.push(StabilitySample {
        ts: now_unix_secs(),
        ok,
        total,
        avg_ms,
        mode: state.mode.clone(),
        strategy: state.active_strategy.clone(),
    });
    if state.stability_history.len() > MAX_STABILITY_SAMPLES {
        let excess = state.stability_history.len() - MAX_STABILITY_SAMPLES;
        state.stability_history.drain(0..excess);
    }
}

fn slugify_imported_strategy(suggested: &str, content: &str) -> String {
    if let Ok(slug) = zapret_config::validate_strategy_slug(suggested) {
        return slug;
    }

    let mut raw = String::with_capacity(suggested.len());
    let mut prev_dash = false;
    for ch in suggested.chars() {
        if ch.is_ascii_alphanumeric() {
            raw.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch == '_' {
            raw.push('_');
            prev_dash = false;
        } else if !prev_dash && !raw.is_empty() {
            raw.push('-');
            prev_dash = true;
        }
    }
    let cleaned = raw.trim_matches(|c| c == '-' || c == '_');
    let truncated: String = cleaned.chars().take(64).collect();
    let trimmed = truncated.trim_matches('-');
    if let Ok(slug) = zapret_config::validate_strategy_slug(trimmed) {
        return slug;
    }

    let digest = Sha256::digest(content.as_bytes());
    let short_hash = hex::encode(&digest[..4]);
    format!("imported-{short_hash}")
}

fn compute_next_check(auto_check: bool, interval_minutes: u32, existing: Option<u64>) -> Option<u64> {
    if !auto_check {
        return None;
    }
    let now = now_unix_secs();
    let span = u64::from(clamp_interval(interval_minutes)) * 60;
    if let Some(ts) = existing {
        if ts > now && ts <= now.saturating_add(span) {
            return Some(ts);
        }
    }
    Some(now.saturating_add(span))
}

fn default_zapret_engine_str() -> String {
    "zapret2".to_string()
}

fn default_true() -> bool {
    true
}

fn default_strategy_for_engine(strategies: &[StrategyItem], engine: &str) -> Option<String> {
    if engine == "zapret2" {
        strategies
            .iter()
            .find(|s| s.engine == "zapret2" && s.name == "Flowseal: general (ALT6)")
            .or_else(|| strategies.iter().find(|s| s.engine == "zapret2"))
            .map(|s| s.id.clone())
    } else {
        strategies
            .iter()
            .find(|s| s.engine == "zapret1" && s.original)
            .or_else(|| strategies.iter().find(|s| s.engine == "zapret1"))
            .map(|s| s.id.clone())
    }
}

fn best_or_default_strategy_for_engine(
    strategies: &[StrategyItem],
    ratings: &HashMap<String, StrategyRating>,
    engine: &str,
) -> Option<String> {
    let best_rated = strategies
        .iter()
        .filter(|s| s.engine == engine)
        .filter_map(|s| {
            let r = ratings.get(&s.id)?;
            if r.score > 0 {
                Some((r.score, std::cmp::Reverse(r.avg_ms), s.id.clone()))
            } else {
                None
            }
        })
        .max_by_key(|(score, rev_ms, _)| (*score, *rev_ms))
        .map(|(_, _, id)| id);

    best_rated.or_else(|| default_strategy_for_engine(strategies, engine))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootDecision {
    Rise,
    SuppressedManualOff,
    Disabled,
    NotInstalled,
}

fn zapret_boot_decision(
    setting: bool,
    boot_id: &str,
    suppression: Option<&BootSuppression>,
    zapret_installed: bool,
) -> BootDecision {
    if !setting {
        return BootDecision::Disabled;
    }
    if let Some(suppression) = suppression {
        if suppression.manual_off && suppression.boot_id == boot_id {
            return BootDecision::SuppressedManualOff;
        }
    }
    if !zapret_installed {
        return BootDecision::NotInstalled;
    }
    BootDecision::Rise
}

fn normalize_boot_suppression(
    suppression: Option<BootSuppression>,
    boot_id: &str,
) -> Option<BootSuppression> {
    suppression.filter(|suppression| suppression.manual_off && suppression.boot_id == boot_id)
}

fn zapret_boot_retry_delays() -> Vec<Duration> {
    [2, 5, 10, 20]
        .into_iter()
        .map(Duration::from_secs)
        .collect()
}

fn current_boot_id() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let boot_id = raw.trim();
            if !boot_id.is_empty() {
                return boot_id.to_string();
            }
        }
    }
    #[cfg(windows)]
    {
        let uptime_ms = u128::from(unsafe {
            windows_sys::Win32::System::SystemInformation::GetTickCount64()
        });
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis())
            .unwrap_or(0);
        format!("win-{}", now_ms.saturating_sub(uptime_ms) / 10_000)
    }
    #[cfg(not(windows))]
    {
        "unknown-boot".to_string()
    }
}

enum ZapretStart {
    V1(ZapretConfig, String, String, GameSettings),
    V2(String, GameSettings),
}

struct VpnStart {
    scan_proxy: Option<String>,
    route_check_proxy: Option<String>,
    id: String,
    name: String,
    kind: String,
    path: std::path::PathBuf,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    scope: Option<crate::combined::CaptureScope>,
    live_routes: Option<crate::live_routes::LiveRoutes>,
    masque: Option<crate::masque::Tunnel>,
    _warp_relay: Option<Arc<crate::warp_relay::WarpRelay>>,
    domains: Vec<DomainRouteRule>,
}

fn clear_session(st: &mut AppState) {
    st.mode = "off".into();
    st.masque_status = None;
    st.zapret_active = false;
    st.zapret_install.service_active = platform::has_foreign_zapret(None);
    st.active_profile = None;
    st.combined_pending = false;
    st.tunnel_started_at = None;
}

pub struct AppManager {
    #[cfg(test)]
    test_singbox_for_native_awg: bool,
    running_vpn: RwLock<Option<Arc<VpnStart>>>,
    paths: AppPaths,
    state: RwLock<AppState>,
    secrets: RwLock<Vec<VpnProfileSecret>>,
    // Sticky until restart: a recovered store must be reloaded, not overwritten with stale memory.
    profile_store_error: Option<&'static str>,
    state_load_error: Option<&'static str>,
    op_lock: AsyncMutex<()>,
    masque_reg_lock: AsyncMutex<()>,
    save_lock: StdMutex<()>,
    schedule_notify: Arc<Notify>,
    scan_cancel: AsyncMutex<Option<CancellationToken>>,
    winws_guard: AsyncMutex<Option<WinwsProcessGuard>>,
    vpn_guard: AsyncMutex<Option<VpnProcessGuard>>,
    tg_proxy: Arc<TgProxyRuntime>,
    sub_proxy: Arc<crate::sub_proxy::SubProxyManager>,
    undo_snapshot: RwLock<Option<(String, String)>>,
    subscription_gen_seq: AtomicU64,
    subscription_generations: RwLock<HashMap<String, u64>>,
    switch_epoch: AtomicU64,
    events: broadcast::Sender<AppEvent>,
}

impl AppManager {
    pub fn new(paths: AppPaths) -> Arc<Self> {
        let _ = paths.ensure_dirs();
        let _ = catalog::ensure_fake_bins_extracted(&paths.fake_dir);
        let _ = catalog::ensure_zapret2_assets_extracted(
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
        );

        let ((mut state, migrated_secrets, profile_pings), state_load_error) = match load_initial_state(&paths) {
            Ok(loaded) => (loaded, None),
            Err(message) => ((AppState::default(), Vec::new(), HashMap::new()), Some(message)),
        };
        let (mut secrets, mut profile_store_error) = match load_secrets_file(&paths) {
            Ok(Some(profiles)) => (profiles, None),
            Ok(None) if has_unresolved_profile_refs(&state, &migrated_secrets, &profile_pings) => (
                Vec::new(), Some("VPN profile store secrets.json is missing but saved settings refer to profiles. Restore it and restart ZHub; settings and profiles are read-only."),
            ),
            Ok(None) => (Vec::new(), None),
            Err(ZhubError::Serde(_) | ZhubError::Validation { .. }) => (
                Vec::new(), Some("VPN profile store secrets.json is invalid. Restore a valid copy and restart ZHub; settings and profiles are read-only."),
            ),
            Err(_) => (
                Vec::new(), Some("Cannot read VPN profile store secrets.json. Check file access and restart ZHub; settings and profiles are read-only."),
            ),
        };

        let mut secrets_changed = false;
        if !migrated_secrets.is_empty() {
            let existing: HashMap<_, _> = secrets.iter().map(|p| (p.id.as_str(), p)).collect();
            let conflict = migrated_secrets.iter().any(|legacy| {
                existing.get(legacy.id.as_str()).is_some_and(|present| *present != legacy)
            });
            if conflict {
                // Both files contain the same ID but disagree about the saved
                // profile. Do not mix the files or log their contents.
                profile_store_error = Some("VPN profiles conflict between legacy state.json and secrets.json. Preserve both files, resolve the conflicting profile IDs, and restart ZHub; settings and profiles are read-only.");
            } else {
                let mut existing_ids: HashSet<String> = secrets.iter().map(|s| s.id.clone()).collect();
                for secret in migrated_secrets {
                    if existing_ids.insert(secret.id.clone()) {
                        secrets.push(secret);
                        secrets_changed = true;
                    }
                }
            }
        }

        // Never discard the only copy of legacy credentials by saving a normalized state
        // before the migration to the separate profile store has actually succeeded.
        if secrets_changed && profile_store_error.is_none() && state_load_error.is_none()
            && write_secrets_file(&paths, &secrets).is_err()
        {
            profile_store_error = Some("Cannot migrate VPN profiles to secrets.json. Check file access and restart ZHub; settings and profiles are read-only.");
        }
        if let Some(message) = profile_store_error {
            push_history(&mut state, "vpn", message, false);
        }
        if let Some(message) = state_load_error {
            push_history(&mut state, "settings", message, false);
        }

        // Populate live fields
        state.version = ZHUB_VERSION.to_string();
        state.updates.zhub_current = ZHUB_VERSION.to_string();
        // Discovery may survive restart; a cached tag never authorizes a package
        // on this running host until its release metadata has been checked.
        state.updates.zhub_installable_tag = None;
        state.updates.zhub_update_available = state.updates.zhub_latest.as_deref()
            .is_some_and(|tag| updater::newer_stable_app_tag(ZHUB_VERSION, tag));
        state.platform = if cfg!(windows) {
            "windows".to_string()
        } else {
            "linux".to_string()
        };
        let (distro, distro_pretty) = platform::detect_linux_distro();
        state.distro = distro;
        state.distro_pretty = distro_pretty;
        if state.zapret_engine != "zapret2" && state.zapret_engine != "zapret1" {
            state.zapret_engine = "zapret2".to_string();
        }
        state.busy = String::new();
        state.scan = ScanProgress::default();
        state.undo_available = false;
        state.catalog = catalog::builtin_catalog();
        state.strategies = catalog::list_strategies(Some(&paths.custom_strategies_dir));
        Self::remap_synced_strategies(&mut state);
        state.game_fixes_catalog = game_fixes::builtin_game_fixes();
        state.available_fakes = game_fixes::list_available_fakes(&paths.fake_dir);
        // Fallback defaults are for display only until the original file is recovered.
        if state_load_error.is_none() {
            if let Ok(loaded_cnt) = game_fixes::try_read_user_excludes(&paths).and_then(|exclude_existing| game_fixes::apply_game_settings_to_disk(
                &paths,
                &state.game_settings,
                &state.custom_domains,
                &exclude_existing,
            )) {
                state.game_settings.ipset_entries_count = loaded_cnt;
            }
        }
        let active_matches_engine = state
            .strategies
            .iter()
            .find(|s| s.id == state.active_strategy)
            .map(|s| s.engine == state.zapret_engine)
            .unwrap_or(false);
        if state.active_strategy.is_empty() || !active_matches_engine {
            if let Some(default_id) =
                default_strategy_for_engine(&state.strategies, &state.zapret_engine)
            {
                state.active_strategy = default_id;
            }
        }
        state.zapret_install =
            platform::detect_zapret_install_for_engine(&paths, &state.zapret_engine);
        state.capabilities = platform::detect_capabilities(&paths);
        state.capabilities.firewall_backend = crate::linux_fw::detect_firewall_backend();
        // A Zapret process found at startup belongs to someone else until
        // this manager launches and owns its own guard. Attributing it to
        // ZHub hid the conflict and made boot rise claim it was already on.
        state.zapret_active = false;
        state.detected_theme = theme::resolve_theme(&state.ui_prefs, &theme::detect_system_theme());
        state.profiles = secrets
            .iter()
            .map(|s| s.to_summary(profile_pings.get(&s.id).cloned()))
            .collect();
        let live_subscriptions: HashSet<String> = state
            .profiles
            .iter()
            .filter_map(|profile| profile.subscription_id.clone())
            .collect();
        state
            .subscriptions
            .retain(|id, _| live_subscriptions.contains(id));
        let subscription_now = now_unix_secs();
        for id in live_subscriptions {
            state.subscriptions.entry(id.clone()).or_insert_with(|| {
                SubscriptionMeta {
                    subscription_id: id,
                    next_refresh_at: Some(subscription_now.saturating_add(60 * 60)),
                    ..Default::default()
                }
            });
        }
        state.check_interval_minutes = clamp_interval(state.check_interval_minutes);
        state.next_check_at =
            compute_next_check(state.auto_check, state.check_interval_minutes, state.next_check_at);
        normalize_site_state(&mut state);
        state.active_profile = None;
        state.combined_profile = state.combined_profile.take()
            .filter(|id| state.profiles.iter().any(|p| &p.id == id));
        if matches!(state.mode.as_str(), "vpn" | "combined") || (state.mode == "zapret" && !state.zapret_active) {
            // VPN processes are not persisted across daemon/app restarts.
            state.mode = "off".to_string();
        }
        if state.mode != "zapret" && state.mode != "vpn" && state.mode != "off" {
            state.mode = "off".to_string();
        }
        state.boot_suppression =
            normalize_boot_suppression(state.boot_suppression.take(), &current_boot_id());
        if state.default_route != "vpn" && state.default_route != "direct" {
            state.default_route = "vpn".to_string();
        }
        if state.revision == 0 {
            state.revision = 1;
        }
        #[cfg(not(test))]
        {
            let (os_autostart, os_minimized) = platform::get_autostart_status();
            state.autostart = os_autostart;
            if os_autostart {
                state.start_minimized = os_minimized;
            }
            state.autostart_report = platform::autostart_report();
            // Only the unprivileged GUI process may write into the user home;
            // the root daemon must never reconcile desktop autostart entries.
            if state_load_error.is_none() && !platform::is_elevated() && state.autostart {
                if let Ok(report) =
                    platform::reconcile_autostart(true, state.start_minimized)
                {
                    state.autostart_report = report;
                }
            }
        }

        let tg_proxy = Arc::new(TgProxyRuntime::new());
        tg_proxy.enable_helper_supervision();
        let mut tg_settings_changed = false;
        if tg_proxy::validate_and_normalize_secret(&state.tg_proxy.settings.secret).is_err() {
            state.tg_proxy.settings.secret = tg_proxy::generate_secret_hex();
            tg_settings_changed = true;
        }
        if tg_proxy::validate_bind_host(&state.tg_proxy.settings.host).is_err() {
            state.tg_proxy.settings.host = "127.0.0.1".to_string();
            tg_settings_changed = true;
        }
        if state.tg_proxy.settings.port == 0 {
            state.tg_proxy.settings.port = 1443;
            tg_settings_changed = true;
        }
        if state.tg_proxy.settings.enabled && state.tg_proxy.settings.tele2drive_bridge {
            tg_proxy.set_tele2drive_status(Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Tele2Drive config has not been published by the GUI yet".to_string(),
            });
        }
        #[cfg(not(test))]
        if state_load_error.is_none() {
            if state.game_settings.twitch_1080p_mode == "off"
                || state.game_settings.twitch_1080p_mode == "vpn"
            {
                let _ = crate::twitch_1080p::remove_hosts_entry();
            } else if state.game_settings.twitch_1080p_mode == "sni_proxy" {
                let _ = crate::twitch_1080p::remove_hosts_entry();
                state.game_settings.twitch_1080p_mode = "off".to_string();
                state.game_settings.twitch_sni_active_ip = None;
                state.game_settings.twitch_sni_last_ms = None;
            }
        }
        let tg_autostart = state.tg_proxy.settings.enabled;
        state.tg_proxy = tg_proxy.status(&state.tg_proxy.settings);
        let sub_proxy = crate::sub_proxy::SubProxyManager::new(paths.config_dir.join("sub_proxies.json"));

        let (events, _) = broadcast::channel(128);
        let mgr = Arc::new(Self {
            #[cfg(test)]
            test_singbox_for_native_awg: true,
            paths,
            state: RwLock::new(state),
            secrets: RwLock::new(secrets),
            profile_store_error,
            state_load_error,
            op_lock: AsyncMutex::new(()),
            masque_reg_lock: AsyncMutex::new(()),
            save_lock: StdMutex::new(()),
            schedule_notify: Arc::new(Notify::new()),
            scan_cancel: AsyncMutex::new(None),
            winws_guard: AsyncMutex::new(None),
            vpn_guard: AsyncMutex::new(None),
            running_vpn: RwLock::new(None),
            tg_proxy,
            sub_proxy,
            undo_snapshot: RwLock::new(None),
            subscription_gen_seq: AtomicU64::new(0),
            subscription_generations: RwLock::new(HashMap::new()),
            switch_epoch: AtomicU64::new(0),
            events,
        });

        if profile_store_error.is_none() && state_load_error.is_none() && (secrets_changed || tg_settings_changed) {
            let snapshot = mgr.get_state();
            let _ = mgr.persist_state(&snapshot);
        }

        if tg_autostart {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let mgr_tg = Arc::clone(&mgr);
                handle.spawn(async move {
                    mgr_tg.start_tg_proxy_if_enabled().await;
                });
            }
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let sp = Arc::clone(&mgr.sub_proxy);
            handle.spawn(async move {
                if sp.has_entries().await {
                    let _ = sp.ensure_running().await;
                }
            });
        }

        mgr
    }

    pub async fn sub_proxy_status(&self) -> crate::sub_proxy::SubProxyStatus {
        self.sub_proxy.status().await
    }

    pub async fn sub_proxy_create(
        &self,
        url: String,
        custom_hwid: Option<String>,
        name: Option<String>,
    ) -> ZhubResult<crate::sub_proxy::SubProxyCreateResult> {
        self.sub_proxy.create_proxy(url, custom_hwid, name).await
    }

    pub async fn sub_proxy_update_hwid(
        &self,
        id: String,
        custom_hwid: Option<String>,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.update_hwid(id, custom_hwid).await
    }

    pub async fn sub_proxy_delete(&self, id: String) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.delete_proxy(id).await
    }

    pub async fn sub_proxy_set_allow_lan(
        &self,
        allow_lan: bool,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.set_allow_lan(allow_lan).await
    }

    pub async fn sub_proxy_sync_payload(
        &self,
        id: String,
    ) -> ZhubResult<crate::sub_proxy::SubProxySyncPayload> {
        self.sub_proxy.sync_payload(id).await
    }

    pub async fn sub_proxy_start_capture(
        &self,
    ) -> ZhubResult<crate::sub_proxy::CaptureSessionStatus> {
        self.sub_proxy.start_capture().await
    }

    pub async fn sub_proxy_capture_status(&self) -> crate::sub_proxy::CaptureSessionStatus {
        self.sub_proxy.capture_status().await
    }

    pub async fn sub_proxy_stop_capture(&self) -> crate::sub_proxy::CaptureSessionStatus {
        self.sub_proxy.stop_capture().await
    }

    pub async fn sub_proxy_set_spoof_identity(
        &self,
        identity: crate::sub_proxy::DeviceIdentity,
        enabled: bool,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.set_spoof_identity(identity, enabled).await
    }

    pub async fn sub_proxy_set_spoof_enabled(
        &self,
        enabled: bool,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.set_spoof_enabled(enabled).await
    }

    pub async fn sub_proxy_clear_spoof_identity(
        &self,
    ) -> ZhubResult<crate::sub_proxy::SubProxyStatus> {
        self.sub_proxy.clear_spoof_identity().await
    }

    async fn start_tg_proxy_if_enabled(&self) {
        let settings = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        if !settings.enabled || self.tg_proxy.is_running() {
            return;
        }
        if let Err(err) = self.tg_proxy.start(&settings).await {
            tracing::warn!("TG WS Proxy auto-start failed: {err}");
        }
        self.refresh_tele2drive_status(&settings);
        self.emit_ephemeral(|st| {
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
        });
    }

    pub async fn stop_tg_proxy(&self) {
        self.tg_proxy.stop().await;
        self.emit_ephemeral(|st| {
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
        });
    }

    fn refresh_tele2drive_status(&self, settings: &TgProxySettings) {
        if !settings.enabled || !settings.tele2drive_bridge {
            self.tg_proxy.set_tele2drive_status(Tele2DriveStatus {
                state: "off".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: if settings.enabled {
                    "Tele2Drive bridge is disabled".to_string()
                } else {
                    "TG WS Proxy is disabled".to_string()
                },
            });
            return;
        }
        let current = self.tg_proxy.tele2drive_status();
        if current.state == "published" || current.state == "conflict" {
            let mut next = current;
            next.listener_ok = next.listener_ok && self.tg_proxy.helper_running();
            self.tg_proxy.set_tele2drive_status(next);
        } else {
            self.tg_proxy.set_tele2drive_status(Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Tele2Drive config has not been published by the GUI yet".to_string(),
            });
        }
    }

    /// Publishes or removes the Tele2Drive bridge config in the user's home.
    /// Only the unprivileged GUI process may call this; the root daemon
    /// supervises the helper but never writes into the user home.
    pub fn sync_tele2drive_bridge_for(
        &self,
        settings: &TgProxySettings,
        listener_ok: bool,
    ) -> Tele2DriveStatus {
        #[cfg(unix)]
        {
            if platform::is_elevated() {
                let status = Tele2DriveStatus {
                    state: "error".to_string(),
                    config_path: String::new(),
                    listener_ok: false,
                    detail: "Tele2Drive config is published by the GUI, not the daemon"
                        .to_string(),
                };
                self.tg_proxy.set_tele2drive_status(status.clone());
                return status;
            }
        }
        let status = match tg_proxy::tele2drive_config_root(&self.paths.data_dir) {
            Some(root) => match tg_proxy::sync_tele2drive_config(&root, settings, listener_ok) {
                Ok(status) => status,
                Err(err) => Tele2DriveStatus {
                    state: "error".to_string(),
                    config_path: String::new(),
                    listener_ok: false,
                    detail: format!("Failed to publish Tele2Drive config: {err}"),
                },
            },
            None => Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Unable to determine the user config directory".to_string(),
            },
        };
        self.tg_proxy.set_tele2drive_status(status.clone());
        status
    }

    /// Explicitly replaces a foreign Tele2Drive config after backing it up.
    /// Like ordinary sync, this is GUI-only on Linux: the root daemon never
    /// writes into the user home.
    pub fn replace_tele2drive_config_for(
        &self,
        settings: &TgProxySettings,
        listener_ok: bool,
    ) -> Tele2DriveStatus {
        #[cfg(unix)]
        {
            if platform::is_elevated() {
                let status = Tele2DriveStatus {
                    state: "error".to_string(),
                    config_path: String::new(),
                    listener_ok: false,
                    detail: "Tele2Drive config is published by the GUI, not the daemon"
                        .to_string(),
                };
                self.tg_proxy.set_tele2drive_status(status.clone());
                return status;
            }
        }
        let status = match tg_proxy::tele2drive_config_root(&self.paths.data_dir) {
            Some(root) => {
                match tg_proxy::replace_foreign_tele2drive_config(&root, settings, listener_ok) {
                    Ok(status) => status,
                    Err(err) => Tele2DriveStatus {
                        state: "error".to_string(),
                        config_path: String::new(),
                        listener_ok: false,
                        detail: format!("Failed to replace Tele2Drive config: {err}"),
                    },
                }
            }
            None => Tele2DriveStatus {
                state: "error".to_string(),
                config_path: String::new(),
                listener_ok: false,
                detail: "Unable to determine the user config directory".to_string(),
            },
        };
        self.tg_proxy.set_tele2drive_status(status.clone());
        status
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn start_scheduler(self: &Arc<Self>) {
        // Ensure TG WS Proxy starts if persisted enabled == true and wasn't started yet.
        let mgr_tg = Arc::clone(self);
        tokio::spawn(async move {
            mgr_tg.start_tg_proxy_if_enabled().await;
        });

        // Zapret on boot belongs to the privileged daemon on Linux (the GUI
        // process is gated out inside run_zapret_boot_rise) and to the single
        // GUI process on Windows.
        let mgr_boot = Arc::clone(self);
        tokio::spawn(async move {
            mgr_boot.run_zapret_boot_rise().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            mgr_boot.record_boot_report();
        });

        let weak_subscriptions = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            loop {
                let Some(manager) = weak_subscriptions.upgrade() else {
                    break;
                };
                manager.refresh_due_subscriptions().await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });

        // A single task owns both timers, so a full check and a lightweight
        // release poll never run concurrently or catch up in bursts after sleep.
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let mut full_due = Instant::now();
            let mut failures = 0u32;
            loop {
                let Some(manager) = weak.upgrade() else { break };
                let mut delay = updater::RELEASE_POLL;
                if Instant::now() >= full_due {
                    match manager.check_updates().await {
                        Ok(st) => {
                            if st.updates.singbox_update_available
                                && st.tunnel_started_at.is_none()
                                && st.busy.is_empty()
                            {
                                if let Err(err) = manager.install_singbox().await {
                                    tracing::debug!("auto-update sing-box failed: {err}");
                                }
                            }
                        }
                        Err(err) => {
                            tracing::debug!("scheduled check_updates failed: {err}");
                        }
                    }
                    full_due = Instant::now() + Duration::from_secs(6 * 3600);
                } else {
                    let current = manager.state.read().expect("state lock").updates.zhub_latest.clone();
                    match updater::poll_release(current.as_deref()).await {
                        Ok(release) => {
                            failures = 0;
                            if let Some(tag) = release {
                                let url = format!("https://github.com/othoryel/zhub/releases/tag/{tag}");
                                if manager.publish_release(current, tag.clone(), url, String::new())
                                    && updater::newer_stable_app_tag(ZHUB_VERSION, &tag)
                                    && updater::polled_package_is_available(&tag).await
                                {
                                    manager.confirm_polled_package(&tag);
                                }
                            }
                        }
                        Err(wait) => {
                            delay = wait.max(updater::RELEASE_POLL * (1 << failures));
                            failures = (failures + 1).min(3);
                        }
                    }
                }
                drop(manager);
                tokio::time::sleep(delay.min(full_due.saturating_duration_since(Instant::now()))).await;
            }
        });

        // A combined status is only valid while both managed children live.
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let Some(manager) = weak.upgrade() else { break };
                if let Err(e) = manager.reconcile_combined_session().await {
                    tracing::warn!("Failed to update combined session: {e}");
                }
            }
        });

        // Reactive auto-check scheduler loop.
        let weak = Arc::downgrade(self);
        let schedule_notify = Arc::clone(&self.schedule_notify);
        tokio::spawn(async move {
            loop {
                let (auto_check, next_check_at) = {
                    let Some(mgr) = weak.upgrade() else { break };
                    let st = mgr.state.read().expect("state lock");
                    (st.auto_check, st.next_check_at)
                };

                if !auto_check || next_check_at.is_none() {
                    tokio::select! {
                        _ = schedule_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                    continue;
                }

                let target_ts = next_check_at.expect("checked above");
                let now = now_unix_secs();
                let wait_secs = target_ts.saturating_sub(now);
                if wait_secs > 0 {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(wait_secs.min(60))) => {
                            if wait_secs > 60 {
                                continue;
                            }
                        }
                        _ = schedule_notify.notified() => {
                            continue;
                        }
                    }
                }

                let Some(mgr) = weak.upgrade() else { break };
                // Re-check flag in case it was disabled right as the timer elapsed.
                let still_enabled = mgr.state.read().expect("state lock").auto_check;
                if !still_enabled {
                    continue;
                }

                match mgr.run_check(None, false).await {
                    Ok(st) => {
                        let mut auto_fix_acted = false;
                        if st.auto_fix_sites {
                            if let Some(entry) = mgr.next_auto_fix_entry(&st) {
                                auto_fix_acted = true;
                                if let Err(err) = mgr.auto_fix_site(&entry).await {
                                    tracing::warn!("scheduled auto-fix failed: {err}");
                                    auto_fix_acted = false;
                                }
                            }
                        }
                        if should_run_scheduled_failover(&st, auto_fix_acted) {
                            if let Err(err) = mgr.run_failover(None, false, true).await {
                                tracing::warn!("scheduled failover failed: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!("scheduled check failed: {err}");
                    }
                }

                if mgr.mutate_and_persist(|st| {
                    if !st.auto_check {
                        st.next_check_at = None;
                        return;
                    }
                    let now = now_unix_secs();
                    let normal = site_next_check_at(now, st.check_interval_minutes, false);
                    st.next_check_at = Some(match st.next_check_at {
                        Some(existing) if existing > now && existing < normal => existing,
                        _ => normal,
                    });
                }).is_err() {
                    mgr.emit_ephemeral(|st| {
                        st.next_check_at = compute_next_check(st.auto_check, st.check_interval_minutes, None);
                    });
                }
            }
        });
    }

    async fn run_zapret_boot_rise(self: &Arc<Self>) {
        #[cfg(not(windows))]
        {
            if !platform::is_elevated() {
                return;
            }
        }
        let boot_id = current_boot_id();
        if !self.get_state().startup_vpn_profile.is_empty() {
            let _op = self.op_lock.lock().await;
            let state = self.get_state();
            let Some(mode) = vpn_startup_mode(&state, &boot_id) else { return };
            let id = &state.startup_vpn_profile;
            if let Err(err) = self.switch_unlocked(mode, Some(id)).await {
                let _ = self.mutate_and_persist(|st| {
                    push_history(st, "startup", format!("{mode}: {err}"), false);
                });
            }
            return;
        }
        let (setting, suppression, installed, marker, mode) = {
            let st = self.state.read().expect("state lock");
            let installed = if st.zapret_engine == "zapret1" {
                st.zapret_install.v1_installed
            } else {
                st.zapret_install.v2_installed
            };
            (
                st.zapret_on_boot,
                st.boot_suppression.clone(),
                installed,
                st.boot_rise_done_boot_id.clone(),
                st.mode.clone(),
            )
        };
        let decision = zapret_boot_decision(setting, &boot_id, suppression.as_ref(), installed);
        if marker.as_deref() == Some(boot_id.as_str()) {
            // Reapply the user's current startup choice on relaunch. Active
            // sessions and explicit stops take precedence over this preference.
            if decision == BootDecision::Rise && mode == "off" {
                self.run_zapret_boot_rise_for_boot_internal(&boot_id, installed, true)
                    .await;
            }
            return;
        }
        if decision == BootDecision::Rise && mode == "off" {
            // Bounded network-ready wait; Zapret itself is local, so after the
            // window we still attempt the rise instead of giving up offline.
            for delay in zapret_boot_retry_delays() {
                if probe::probe_control().await.ok {
                    break;
                }
                tokio::time::sleep(delay).await;
                let st = self.state.read().expect("state lock");
                if !st.zapret_on_boot || !st.startup_vpn_profile.is_empty() || st.mode != "off" {
                    return;
                }
                if normalize_boot_suppression(st.boot_suppression.clone(), &boot_id).is_some() {
                    return;
                }
            }
        }
        self.run_zapret_boot_rise_for_boot(&boot_id, installed).await;
    }

    async fn run_zapret_boot_rise_for_boot(
        &self,
        boot_id: &str,
        zapret_installed: bool,
    ) -> BootDecision {
        self.run_zapret_boot_rise_for_boot_internal(boot_id, zapret_installed, false)
            .await
    }

    async fn run_zapret_boot_rise_for_boot_internal(
        &self,
        boot_id: &str,
        zapret_installed: bool,
        allow_repeat: bool,
    ) -> BootDecision {
        let (setting, suppression, marker, mode, zapret_active) = {
            let st = self.state.read().expect("state lock");
            (
                st.zapret_on_boot,
                st.boot_suppression.clone(),
                st.boot_rise_done_boot_id.clone(),
                st.mode.clone(),
                st.zapret_active,
            )
        };
        let decision = zapret_boot_decision(setting, boot_id, suppression.as_ref(), zapret_installed);
        if marker.as_deref() == Some(boot_id) && !allow_repeat {
            return decision;
        }
        let boot_id_owned = boot_id.to_string();
        match decision {
            BootDecision::Disabled => {
                let _ = self.mutate_and_persist(|st| {
                    st.boot_rise_done_boot_id = Some(boot_id_owned);
                    push_history(st, "boot", "Zapret on boot is disabled", true);
                });
                return decision;
            }
            BootDecision::SuppressedManualOff => {
                let _ = self.mutate_and_persist(|st| {
                    st.boot_rise_done_boot_id = Some(boot_id_owned);
                    push_history(
                        st,
                        "boot",
                        "Zapret on boot skipped: protection was turned off manually in this boot",
                        true,
                    );
                });
                return decision;
            }
            BootDecision::NotInstalled => {
                let _ = self.mutate_and_persist(|st| {
                    st.boot_rise_done_boot_id = Some(boot_id_owned);
                    push_history(
                        st,
                        "boot",
                        "Zapret on boot skipped: Zapret is not installed",
                        false,
                    );
                });
                return decision;
            }
            BootDecision::Rise => {}
        }
        if mode == "zapret" && zapret_active {
            let _ = self.mutate_and_persist(|st| {
                st.boot_rise_done_boot_id = Some(boot_id_owned);
                push_history(st, "boot", "Zapret is already active on boot", true);
            });
            return BootDecision::Rise;
        }
        if mode != "off" {
            let _ = self.mutate_and_persist(|st| {
                st.boot_rise_done_boot_id = Some(boot_id_owned);
                push_history(
                    st,
                    "boot",
                    "Zapret on boot skipped: another protection mode is active",
                    true,
                );
            });
            return BootDecision::Rise;
        }
        if platform::has_foreign_zapret(None) {
            let _ = self.mutate_and_persist(|st| {
                st.boot_rise_done_boot_id = Some(boot_id_owned);
                st.zapret_install.service_active = true;
                push_history(
                    st,
                    "boot",
                    "Zapret on boot skipped: another Zapret is already running outside ZHub",
                    false,
                );
            });
            return BootDecision::Rise;
        }
        // Mark before attempting so a repeated scheduler start cannot race a
        // second rise; failures stay bounded to this boot.
        let _ = self.mutate_and_persist(|st| {
            st.boot_rise_done_boot_id = Some(boot_id_owned);
        });
        let delays = zapret_boot_retry_delays();
        let mut last_error = String::new();
        for attempt in 0..=delays.len() {
            let (setting_now, suppression_now, mode_now) = {
                let st = self.state.read().expect("state lock");
                (st.zapret_on_boot, st.boot_suppression.clone(), st.mode.clone())
            };
            if !setting_now {
                return BootDecision::Disabled;
            }
            if normalize_boot_suppression(suppression_now, boot_id).is_some() {
                return BootDecision::SuppressedManualOff;
            }
            if mode_now != "off" {
                return BootDecision::Rise;
            }
            let result = {
                let _op = self.op_lock.lock().await;
                if self.state.read().expect("state lock").mode != "off" {
                    Ok(self.get_state())
                } else {
                    self.switch_unlocked("zapret", None).await
                }
            };
            match result {
                Ok(_) => {
                    if self.get_state().mode == "zapret" {
                        let _ = self.mutate_and_persist(|st| {
                            push_history(st, "boot", "Zapret started on boot", true);
                        });
                    }
                    return BootDecision::Rise;
                }
                Err(err) => {
                    let is_conflict = err.is_zapret_conflict();
                    last_error = err.to_string();
                    if is_conflict {
                        let _ = self.mutate_and_persist(|st| {
                            st.zapret_install.service_active = true;
                            push_history(
                                st,
                                "boot",
                                "Zapret on boot skipped: another Zapret is already running outside ZHub",
                                false,
                            );
                        });
                        return BootDecision::Rise;
                    }
                    if attempt < delays.len() {
                        tokio::time::sleep(delays[attempt]).await;
                    }
                }
            }
        }
        let _ = self.mutate_and_persist(|st| {
            push_history(
                st,
                "boot",
                format!("Zapret on boot failed after bounded attempts: {last_error}"),
                false,
            );
        });
        BootDecision::Rise
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.events.subscribe()
    }

    pub fn get_state(&self) -> AppState {
        let mut snap = self.state.read().expect("state lock").clone();
        snap.tg_proxy = self.tg_proxy.status(&snap.tg_proxy.settings);
        snap
    }

    pub fn window_prefs(&self) -> (bool, bool, String) {
        let st = self.state.read().expect("state lock");
        (
            st.close_to_tray,
            st.minimize_to_tray,
            st.detected_theme.mode.clone(),
        )
    }

    fn require_profile_store_ready(&self) -> ZhubResult<()> {
        match (self.state_load_error, self.profile_store_error) {
            (Some(state), Some(profiles)) => Err(ZhubError::Config(format!("{state} {profiles}"))),
            (Some(message), None) | (None, Some(message)) => Err(ZhubError::Config(message.into())),
            (None, None) => Ok(()),
        }
    }

    fn write_persisted_state_unlocked(&self, state: &AppState) -> ZhubResult<()> {
        let persisted = PersistedState::from_app_state(state);
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        // PersistedState contains the TG WS Proxy secret, so state.json must
        // never be group/world-readable.
        platform::atomic_write_bytes(&self.paths.state_file, &bytes, true)
    }

    fn persist_state(&self, state: &AppState) -> ZhubResult<()> {
        self.require_profile_store_ready()?;
        let _guard = self.save_lock.lock().expect("save lock");
        // Parallel ping replies may reach the save lock out of revision order.
        let current = self.state.read().expect("state lock");
        let target = if current.revision > state.revision {
            current.clone()
        } else {
            state.clone()
        };
        drop(current);
        self.write_persisted_state_unlocked(&target)
    }

    // Configuration edits can be abandoned on write failure, unlike runtime
    // observations (for example a stopped child) in mutate_and_persist.
    fn commit_config_state(&self, edit: impl FnOnce(&mut AppState)) -> ZhubResult<AppState> {
        self.require_profile_store_ready()?;
        let _save = self.save_lock.lock().expect("save lock");
        let mut current = self.state.write().expect("state lock");
        let mut next = current.clone();
        edit(&mut next);
        normalize_site_state(&mut next);
        next.tg_proxy = self.tg_proxy.status(&next.tg_proxy.settings);
        next.revision = next.revision.saturating_add(1);
        self.write_persisted_state_unlocked(&next)?;
        *current = next.clone();
        drop(current);
        let _ = self.events.send(AppEvent::StateChanged(Box::new(next.clone())));
        Ok(next)
    }

    fn mutate_and_persist<F>(&self, f: F) -> ZhubResult<AppState>
    where
        F: FnOnce(&mut AppState),
    {
        self.require_profile_store_ready()?;
        let _save = self.save_lock.lock().expect("save lock");
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            f(&mut st);
            normalize_site_state(&mut st);
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        self.write_persisted_state_unlocked(&snapshot)?;
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot.clone())));
        Ok(snapshot)
    }

    fn emit_ephemeral<F>(&self, f: F) -> AppState
    where
        F: FnOnce(&mut AppState),
    {
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            f(&mut st);
            normalize_site_state(&mut st);
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot.clone())));
        snapshot
    }

    fn current_config_path(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("zapret.config")
    }

    fn current_zapret2_preset_path(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("zapret2.preset")
    }

    fn strategy_engine_for(&self, strategy_id: &str, raw: &str) -> &'static str {
        let from_catalog = {
            let st = self.state.read().expect("state lock");
            st.strategies
                .iter()
                .find(|s| s.id == strategy_id)
                .map(|s| s.engine.clone())
        };
        match from_catalog.as_deref() {
            Some("zapret2") => "zapret2",
            Some("zapret1") => "zapret1",
            _ => {
                if zapret_config::is_zapret2_text(raw) {
                    "zapret2"
                } else {
                    "zapret1"
                }
            }
        }
    }

    fn read_current_raw_config(&self, strategy_id: Option<&str>) -> ZhubResult<String> {
        if let Some(id) = strategy_id {
            return catalog::read_strategy_text(id, Some(&self.paths.custom_strategies_dir));
        }
        let (active_id, active_engine) = {
            let st = self.state.read().expect("state lock");
            (st.active_strategy.clone(), st.zapret_engine.clone())
        };
        if active_engine == "zapret2" {
            if !active_id.is_empty() {
                if let Ok(text) = catalog::read_strategy_text(
                    &active_id,
                    Some(&self.paths.custom_strategies_dir),
                ) {
                    return Ok(text);
                }
            }
            let z2_path = self.current_zapret2_preset_path();
            if z2_path.is_file() {
                if let Ok(text) = std::fs::read_to_string(&z2_path) {
                    if !text.trim().is_empty() {
                        return Ok(text);
                    }
                }
            }
        }
        let live_path = self.current_config_path();
        if live_path.is_file() {
            if let Ok(text) = std::fs::read_to_string(&live_path) {
                if !text.trim().is_empty() {
                    #[cfg(windows)]
                    if active_engine == "zapret1" {
                        return catalog::upgrade_saved_classic(&active_id, text);
                    }
                    return Ok(text);
                }
            }
        }
        if !active_id.is_empty() {
            if let Ok(text) =
                catalog::read_strategy_text(&active_id, Some(&self.paths.custom_strategies_dir))
            {
                return Ok(text);
            }
        }
        render_strategy_config(&ZapretConfig::default(), &self.paths)
    }

    async fn stop_zapret_internal(&self) -> ZhubResult<()> {
        let mut guard = self.winws_guard.lock().await;
        platform::stop_zapret_process(&mut guard, &self.paths)
    }

    async fn ensure_no_foreign_zapret(&self) -> ZhubResult<()> {
        let own_pid = self
            .winws_guard
            .lock()
            .await
            .as_ref()
            .and_then(|guard| guard.pid());
        platform::ensure_no_foreign_zapret(own_pid)
    }

    pub(super) fn cleanup_runtime_vpn_configs(&self) {
        for name in ["sing-box.json", "zhub-awg.conf"] {
            let _ = std::fs::remove_file(self.paths.config_dir.join(name));
        }
    }

    async fn stop_vpn_internal(&self) -> ZhubResult<()> {
        let guard = self.vpn_guard.lock().await.take();
        if let Some(g) = guard {
            let mut slot = Some(g);
            tokio::task::spawn_blocking(move || platform::stop_vpn_process(&mut slot))
                .await
                .map_err(|e| ZhubError::Platform(format!("VPN stop task panicked: {e}")))??;
        }
        self.cleanup_runtime_vpn_configs();
        Ok(())
    }

    async fn drop_vpn_guard_async(&self) {
        if let Some(guard) = self.vpn_guard.lock().await.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let mut slot = Some(guard);
                let _ = platform::stop_vpn_process(&mut slot);
                // `stop_vpn_process` consumes the guard even when native AWG
                // teardown fails, so the child cannot survive rollback.
            }).await;
        }
        // Wintun may release asynchronously after the child exits.  Wait for
        // it before the next launch and remove only a disconnected stale
        // adapter.  This prevents the next attempt from inheriting a live
        // `zh-tun` left by a failed startup.
        #[cfg(windows)]
        {
            platform::wait_for_interface_removed("zh-tun", std::time::Duration::from_secs(5));
            platform::remove_stale_tun_adapter("zh-tun");
        }
    }

    fn prepare_zapret(&self) -> ZhubResult<ZapretStart> {
        let state = self.get_state();
        let raw = self.read_current_raw_config(None)?;
        let engine = self.strategy_engine_for(&state.active_strategy, &raw);
        let install = platform::detect_zapret_install_for_engine(&self.paths, engine);
        if !install.installed {
            let _ = self.mutate_and_persist(|st| st.zapret_install = install);
            return Err(ZhubError::NotFound(format!("Install {engine} before enabling Zapret")));
        }
        let exclude = game_fixes::try_read_user_excludes(&self.paths)?;
        game_fixes::apply_game_settings_to_disk(&self.paths, &state.game_settings, &state.custom_domains, &exclude)?;
        if engine == "zapret2" {
            zapret_config::compile_zapret2_args_with_options(
                &raw, &self.paths.lua_dir, &self.paths.lists_dir, &self.paths.fake_dir,
                cfg!(windows), &state.game_settings,
            )?;
            Ok(ZapretStart::V2(raw, state.game_settings))
        } else {
            let (cfg, _) = zapret_config::parse_config(&raw)?;
            zapret_config::validate_config(&cfg)?;
            let rendered = render_strategy_config(&cfg, &self.paths)?;
            Ok(ZapretStart::V1(cfg, rendered, state.active_strategy, state.game_settings))
        }
    }

    async fn prepare_vpn(&self, id: Option<&str>, mode: &str) -> ZhubResult<VpnStart> {
        let st = self.get_state();
        let combined = mode != "vpn";
        let mut profile = if mode == "zapret" { crate::combined::local_profile() } else {
            let secrets = self.secrets.read().expect("secrets lock");
            let pick = id.or(st.active_profile.as_deref()).or(st.combined_profile.as_deref());
            let selected = match pick {
                Some(id) => secrets.iter().find(|p| p.id == id),
                None => secrets.iter().find(|p| {
                    !combined
                        || match p.kind.as_str() {
                            "amneziawg" => p
                                .awg_config
                                .as_deref()
                                .and_then(crate::warp_relay::parse_awg_for_singbox)
                                .is_some(),
                            _ => true,
                        }
                }),
            };
            selected.cloned().ok_or_else(|| ZhubError::NotFound("Select a compatible VPN profile first".into()))?
        };
        vpn::validate_saved_profile_secret(&profile)?;
        let awg_plan = if profile.kind == "amneziawg" {
            #[cfg(test)]
            let singbox_ok = self.test_singbox_for_native_awg;
            #[cfg(not(test))]
            let singbox_ok = platform::find_singbox(&self.paths).is_some();
            if singbox_ok {
                profile
                    .awg_config
                    .as_deref()
                    .and_then(crate::warp_relay::parse_awg_for_singbox)
            } else {
                None
            }
        } else {
            None
        };
        let (fallback, rules, domains) = crate::combined::effective(
            mode,
            &st.combined_default_route,
            &st.combined_rules,
            &st.domain_rules,
        );
        let is_native_only = profile.kind == "amneziawg" && awg_plan.is_none();
        if is_native_only {
            let ru = st.ui_prefs.language == "ru";
            let mut reasons = Vec::new();
            if combined {
                reasons.push(if ru { "совместный режим не поддерживается нативным профилем" } else { "combined mode is unsupported by this native profile" }.to_owned());
            }
            let full = profile.kind == "amneziawg" && profile.awg_config.as_deref()
                .is_some_and(|cfg| vpn::native_awg_has_full_routes(cfg.as_bytes()));
            let domain_direct = domains.iter().filter(|r| r.route == "direct").count();
            if domain_direct > 0 {
                let label = if ru { "домены «Напрямую»" } else { "Direct domain rules" };
                reasons.push(format!("{label}: {domain_direct}"));
            }
            let domain_other = domains.iter().filter(|r| r.route != "direct" && (!full || r.route != "vpn")).count();
            if domain_other > 0 {
                let label = if ru { "доменным правилам нужен профиль с явными полными маршрутами IPv4 и IPv6" } else { "domain rules require explicit full IPv4 and IPv6 profile routes" };
                reasons.push(format!("{label}: {domain_other}"));
            }
            if fallback == "direct" {
                reasons.push(if ru { "маршрут по умолчанию «Напрямую»" } else { "default route: Direct" }.to_owned());
            }
            let direct = rules.iter().filter(|r| r.route == "direct").count();
            if direct > 0 {
                let label = if ru { "приложения «Напрямую»" } else { "Direct app rules" };
                reasons.push(format!("{label}: {direct}"));
            }
            if !combined && (fallback != "vpn" && fallback != "direct"
                || rules.iter().any(|r| r.route != "vpn" && r.route != "direct"))
            {
                reasons.push(if ru { "неподдерживаемый сохранённый маршрут приложения" } else { "unsupported saved application route" }.to_owned());
            }
            if !reasons.is_empty() {
                let conflicts = reasons.join("; ");
                let reason = if ru {
                    format!("Этот нативный профиль не поддерживает выбранные настройки ({conflicts}). Откройте «Приложения»: там перечислены сохранённые исключения «Напрямую». Домены можно проверить во вкладке «Домены». Маршрут по умолчанию не меняет исключения. Выберите «Только VPN» с совместимыми правилами или совместимый профиль. Настройки не изменены.")
                } else {
                    format!("This native profile cannot apply the selected settings ({conflicts}). Review saved Direct exceptions in Apps and domain routing under Apps > Domains. Changing the default does not change saved overrides. Choose VPN-only with supported rules, or use a compatible profile. Your settings were not changed.")
                };
                return Err(ZhubError::Config(reason));
            }
        }
        #[cfg(not(test))]
        match profile.kind.as_str() {
            "amneziawg" if !combined && awg_plan.is_none() => {
                if platform::find_amneziawg(&self.paths).is_none() {
                    let text = if st.ui_prefs.language == "ru" {
                        "Не найден отдельный клиент AmneziaWG. Установите официальный клиент AmneziaWG в системе (на Windows — AmneziaWG, на Linux — amneziawg-tools)."
                    } else {
                        "Standalone AmneziaWG client not found. Install the official AmneziaWG client on your system (AmneziaWG on Windows, amneziawg-tools on Linux)."
                    };
                    return Err(ZhubError::NotFound(text.into()));
                }
            }
            _ if platform::find_singbox(&self.paths).is_none() => {
                // The binary may have been removed since startup. Notify the UI before teardown.
                if st.capabilities.singbox_found {
                    let caps = self.detect_capabilities_live();
                    self.emit_ephemeral(|state| state.capabilities = caps);
                }
                let text = if st.ui_prefs.language == "ru" { "Не найден sing-box. Откройте VPN → Компоненты VPN и проверьте установку sing-box." } else { "sing-box not found. Open VPN > VPN components and check the sing-box installation." };
                return Err(ZhubError::NotFound(text.into()));
            }
            _ => {}
        }
        if mode != "zapret" && profile.kind == "local-split" {
            return Err(ZhubError::Config("Invalid VPN profile".into()));
        }
        let awg_obf = if let Some(plan) = awg_plan {
            profile.kind = "wireguard".into();
            profile.endpoint = Some(plan.endpoint);
            if profile.dns_server.is_none() {
                if let Some(dns) = plan.dns_server {
                    profile.dns_server = Some(dns);
                }
            }
            Some(plan.obfuscation)
        } else {
            None
        };
        let mut scan_proxy = None;
        let mut route_check_proxy = None;
        let mut live_routes = None;
        let masque = if profile.kind == "masque" {
            Some(crate::masque::prepare(&self.paths, &mut profile).await?)
        } else { None };
        let mut warp_relay = None;
        let (path, bytes, scope) = if profile.kind == "amneziawg" {
            let (path, bytes) = self.prepare_vpn_runtime_config(&profile, &rules, &fallback)?;
            (path, bytes, None)
        } else {
            // The fixed template only contains infrastructure rules. App routes live in
            // watched rule sets; inline process rules would shadow all future edits.
            let rules = crate::combined::validate(rules, &fallback)?;
            let (mut cfg, mut scope) = if combined {
                let (mut cfg, scope) = crate::combined::prepare(&profile, vec![], domains.clone(), &fallback).await?;
                scan_proxy = Some(crate::combined::add_scan_listener(&mut cfg)?);
                route_check_proxy = Some(crate::combined::add_route_check_listener(&mut cfg)?);
                (cfg, Some(scope))
            } else {
                let mut cfg = crate::combined::vpn_only(&profile, vec![], domains.clone(), &fallback)?;
                route_check_proxy = Some(crate::combined::add_route_check_listener(&mut cfg)?);
                (cfg, None)
            };
            if let Some(tunnel) = &masque {
                tunnel.exclude(&mut cfg)?;
                if let Some(ref mut sc) = scope {
                    sc.add_peers(tunnel.peer_ips());
                }
            } else if profile.kind != "local-split" && awg_obf.is_none() && profile.awg_junk.is_none() && !cfg!(test) {
                // Resolve before enabling TUN, without excluding shared CDN IPs.
                let _ = crate::combined::pin_vpn_peers(&mut cfg).await;
            }
            #[cfg(all(target_os = "linux", not(test)))]
            if platform::find_singbox(&self.paths)
                .is_some_and(|bin| platform::singbox_supports_local_prefer_go(&bin))
            {
                vpn::enable_linux_bootstrap_prefer_go(&mut cfg);
            }
            #[cfg(not(test))]
            let singbox = platform::find_singbox(&self.paths);
            #[cfg(test)]
            let singbox = Some(self.paths.data_dir.join("bin")
                .join(format!("sing-box{}", std::env::consts::EXE_SUFFIX))).filter(|bin| bin.is_file());
            let use_native_awg = singbox.as_deref().is_some_and(platform::singbox_supports_native_awg);

            let allow_warp_fallback = profile.id.starts_with("warp-awg-")
                && !profile.warp_routing.as_ref().is_some_and(|r| r.pin_endpoint);
            if let Some(ref obf) = awg_obf {
                if use_native_awg {
                    let peers = crate::warp_relay::attach_native_awg_to_singbox_config(&mut cfg, obf).await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(peers);
                    }
                } else {
                    let relay = crate::warp_relay::attach_awg_to_singbox_config(
                        &mut cfg,
                        obf,
                        allow_warp_fallback,
                    )
                    .await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(relay.peer_ips());
                    }
                    warp_relay = Some(relay);
                }
            } else if let Some(ref junk) = profile.awg_junk {
                if use_native_awg {
                    let obf: crate::warp_relay::AwgFullObfuscation = junk.clone().into();
                    let peers = crate::warp_relay::attach_native_awg_to_singbox_config(&mut cfg, &obf).await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(peers);
                    }
                } else {
                    let relay = crate::warp_relay::attach_to_singbox_config(&mut cfg, junk, allow_warp_fallback).await?;
                    if let Some(ref mut sc) = scope {
                        sc.add_peers(relay.peer_ips());
                    }
                    warp_relay = Some(relay);
                }
            }
            // Apply this at launch so existing generator profiles benefit too.
            // Keep explicit timing from imported AWG configurations intact.
            if profile.kind == "wireguard" && profile.id.starts_with("warp-")
                && use_native_awg && singbox.as_deref().is_some_and(platform::singbox_supports_warp_rekey)
            {
                if let Some(ep) = cfg.pointer_mut("/endpoints/0").and_then(|v| v.as_object_mut()) {
                    ep.entry("rekey_timeout").or_insert(serde_json::json!(1));
                }
            }
            live_routes = Some(crate::live_routes::LiveRoutes::prepare(
                &self.paths, mode, &fallback, &rules, domains.len(), &mut cfg,
            ).await?);
            (self.paths.config_dir.join("sing-box.json"), serde_json::to_vec_pretty(&cfg)?, scope)
        };
        Ok(VpnStart {
            scan_proxy,
            route_check_proxy,
            id: profile.id.clone(), name: profile.name.clone(), kind: profile.kind.clone(),
            path, bytes: zeroize::Zeroizing::new(bytes), scope, live_routes,
            masque,
            _warp_relay: warp_relay,
            domains: st.domain_rules.clone(),
        })
    }

    fn scan_proxy(&self) -> Option<String> {
        self.running_vpn.read().expect("runtime lock").as_ref()?.scan_proxy.clone()
    }

    fn route_check_proxy(&self) -> Option<String> {
        self.running_vpn
            .read()
            .expect("runtime lock")
            .as_ref()?
            .route_check_proxy
            .clone()
    }

    fn capture_scope(&self) -> Option<crate::combined::CaptureScope> {
        self.running_vpn.read().expect("runtime lock").as_ref().and_then(|v| v.scope.clone())
    }

    fn spawn_zapret_sync(
        &self,
        start: &ZapretStart,
        scope: Option<&crate::combined::CaptureScope>,
    ) -> ZhubResult<Option<WinwsProcessGuard>> {
        spawn_zapret_sync(&self.paths, start, scope)
    }

    fn check_switch(&self, expected_epoch: u64) -> ZhubResult<()> {
        if self.switch_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err(ZhubError::Cancelled);
        }
        Ok(())
    }

    async fn launch_stack(
        &self, zapret: Option<&ZapretStart>, vpn: Option<&VpnStart>, expected_epoch: u64,
    ) -> ZhubResult<()> {
        self.check_switch(expected_epoch)?;
        if zapret.is_some() {
            self.ensure_no_foreign_zapret().await?;
        }
        if let Some(start) = zapret {
            let scope = vpn.and_then(|v| v.scope.as_ref());
            let mut guard = self.winws_guard.lock().await;
            *guard = self.spawn_zapret_sync(start, scope)?;
        }
        if let Some(start) = vpn {
            self.check_switch(expected_epoch)?;
            platform::atomic_write_bytes(&start.path, &start.bytes, true)?;
            let spawn_vpn = || {
                let paths = self.paths.clone();
                let kind = start.kind.clone();
                async move {
                    tokio::task::spawn_blocking(move || platform::start_vpn_process(&paths, &kind))
                        .await
                        .map_err(|e| ZhubError::Platform(format!("VPN launch task panicked: {e}")))?
                }
            };
            *self.vpn_guard.lock().await = spawn_vpn().await?;
            self.check_switch(expected_epoch)?;
            #[cfg(not(test))]
            if start.path.ends_with("sing-box.json") && start.kind != "local-split" {
                let (hub_check, fast_rekey) = {
                    let cfg = serde_json::from_slice::<serde_json::Value>(&start.bytes)?;
                    (vpn::extract_hub_check_proxy(&cfg),
                     cfg.pointer("/endpoints/0/rekey_timeout").and_then(|v| v.as_u64()) == Some(1))
                };
                // Allow lx to rebind itself (~3-4s) and complete the HTTP probe.
                // Stock WG retries at ~5s and ~10s. Give the backup launch both retries.
                let windows: &[Option<u64>] = if start.kind == "wireguard" && start.id.starts_with("warp-") {
                    if fast_rekey { &[Some(6), Some(7)] } else { &[Some(6), Some(12)] }
                } else {
                    &[None]
                };
                let mut last_err = None;
                for (attempt_idx, &window_secs) in windows.iter().enumerate() {
                    if attempt_idx > 0 {
                        self.check_switch(expected_epoch)?;
                        self.drop_vpn_guard_async().await;
                        self.check_switch(expected_epoch)?;
                        if let Some(relay) = &start._warp_relay {
                            relay.request_rebind();
                        }
                        *self.vpn_guard.lock().await = spawn_vpn().await?;
                    }
                    match self
                        .verify_singbox_tunnel_with_window(
                            &start.name,
                            &start.kind,
                            hub_check.clone(),
                            window_secs,
                            expected_epoch,
                        )
                        .await
                    {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(err) => {
                            let retryable = matches!(err, ZhubError::Network(_))
                                && attempt_idx + 1 < windows.len();
                            if !retryable {
                                last_err = Some(err);
                                break;
                            }
                            last_err = Some(err);
                        }
                    }
                }
                if let Some(err) = last_err {
                    // A rollback starts sing-box again and truncates its log. Keep only the
                    // latest failed probe's bounded tail for post-mortem diagnostics on both OSes.
                    if !matches!(err, ZhubError::Cancelled) {
                        if let Ok(tail) = platform::read_bounded_log_tail(&self.paths.data_dir.join("sing-box.log")) {
                            let _ = platform::atomic_write_bytes(
                                &self.paths.data_dir.join("sing-box-failed.log"), &tail, true,
                            );
                        }
                    }
                    return Err(err);
                }
            }
        }
        // A component may exit after its own startup check while we wait
        // for its counterpart. Check the pair on both start and rollback.
        #[cfg(not(test))]
        if zapret.is_some() && vpn.is_some() {
            if let Some(name) = self.exited_component().await {
                return Err(ZhubError::Platform(format!("{name} exited during combined startup")));
            }
        }
        self.check_switch(expected_epoch)
    }

    #[cfg(test)]
    async fn verify_singbox_tunnel(
        &self,
        profile_name: &str,
        kind: &str,
        hub_check: Option<(u16, String, String)>,
    ) -> ZhubResult<()> {
        let epoch = self.switch_epoch.load(Ordering::SeqCst);
        self.verify_singbox_tunnel_with_window(profile_name, kind, hub_check, None, epoch).await
    }

    async fn verify_singbox_tunnel_with_window(
        &self,
        profile_name: &str,
        kind: &str,
        hub_check: Option<(u16, String, String)>,
        window_secs: Option<u64>,
        expected_epoch: u64,
    ) -> ZhubResult<()> {
        use tokio::time::{sleep, timeout, timeout_at, Instant};
        self.check_switch(expected_epoch)?;

        let Some((port, user, pass)) = hub_check else {
            return Err(ZhubError::Config(format!(
                "Profile {profile_name}: missing local hub-check proxy configuration"
            )));
        };
        let addr = format!("127.0.0.1:{port}");
        let ru = self.state.read().expect("state lock").ui_prefs.language == "ru";
        let check_process = || async {
            self.check_switch(expected_epoch)?;
            if self.vpn_guard.lock().await.as_mut().is_some_and(|p| p.exited()) {
                return Err(ZhubError::Platform(if ru {
                    format!("sing-box завершился при запуске «{profile_name}». Проверьте sing-box.log.")
                } else {
                    format!("sing-box exited while starting '{profile_name}'. Check sing-box.log.")
                }));
            }
            Ok(())
        };
        // Include the connect operation itself in the bind deadline (Windows may stall on it).
        timeout(Duration::from_secs(5), async {
            loop {
                check_process().await?;
                if tokio::net::TcpStream::connect(&addr).await.is_ok() {
                    return Ok::<(), ZhubError>(());
                }
                sleep(Duration::from_millis(120)).await;
            }
        }).await.map_err(|_| ZhubError::Network(if ru {
            format!("Локальный прокси sing-box для «{profile_name}» не запустился за 5 с.")
        } else {
            format!("Local sing-box proxy for '{profile_name}' did not start within 5s.")
        }))??;

        let wireguard = kind == "wireguard";
        let proxy = reqwest::Proxy::all(format!("http://{addr}"))
            .map_err(|e| ZhubError::Network(format!("hub-check proxy error: {e}")))?
            .basic_auth(&user, &pass);
        // WireGuard/AWG handshakes normally complete in <1s; keeping per-attempt
        // timeouts short lets verify_singbox_tunnel either confirm immediately or
        // trigger a fast fresh-UDP-port restart in launch_stack.
        let (conn_timeout, req_timeout, total_secs, max_delay_ms) = if wireguard {
            (
                Duration::from_secs(2),
                Duration::from_millis(2500),
                window_secs.unwrap_or(18),
                600u64,
            )
        } else {
            (
                Duration::from_secs(4),
                Duration::from_secs(5),
                window_secs.unwrap_or(12),
                1500u64,
            )
        };
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(conn_timeout)
            .timeout(req_timeout)
            .build()
            .map_err(|e| ZhubError::Network(format!("hub-check client error: {e}")))?;

        let probes = [
            "http://connectivitycheck.gstatic.com/generate_204",
            "https://www.gstatic.com/generate_204",
            "http://cp.cloudflare.com/generate_204",
        ];
        // sing-box binds its inbounds before WireGuard's PostStart. Early 502s
        // can exhaust a fixed retry count in milliseconds. Give WG (including
        // converted AWG) a bounded readiness window, still requiring a real 204.
        let deadline = Instant::now() + Duration::from_secs(total_secs);
        let mut delay = Duration::from_millis(300);
        let mut attempts = 0;
        let detail = loop {
            check_process().await?;
            attempts += 1;
            let probe_fut = timeout_at(deadline, probe_tunnel_endpoints(&client, &probes));
            tokio::pin!(probe_fut);
            let result = loop {
                tokio::select! {
                    res = &mut probe_fut => break res,
                    _ = sleep(Duration::from_millis(120)) => {
                        self.check_switch(expected_epoch)?;
                    }
                }
            };
            check_process().await?;
            let error = match result {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(err)) => err,
                Err(_) => break if ru { "тайм-аут" } else { "timeout" }.to_owned(),
            };
            // A fast 502 during QUIC setup must not exhaust the probe window in 300 ms.
            let quic = matches!(kind, "hysteria2" | "hysteria" | "tuic");
            if (!wireguard && !quic && attempts >= 2) || Instant::now() + delay >= deadline {
                break error;
            }
            sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(max_delay_ms));
        };
        // Never show unrelated traffic or stale errors from the shared log in a toast.
        let tunnel = if wireguard { "WireGuard" } else { "VPN" };
        let msg = if ru {
            format!("Не удалось проверить туннель {tunnel} «{profile_name}» ({detail}). Проверьте доступность сервера и DNS.")
        } else {
            format!("Could not verify the {tunnel} tunnel for '{profile_name}' ({detail}). Check server connectivity and DNS.")
        };
        Err(ZhubError::Network(msg))
    }

    async fn exited_component(&self) -> Option<&'static str> {
        if self.vpn_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
            Some("sing-box")
        } else if self.winws_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
            Some("Zapret")
        } else {
            None
        }
    }

    async fn reconcile_combined_session(&self) -> ZhubResult<()> {
        let Ok(_op) = self.op_lock.try_lock() else { return Ok(()) };
        // Keep the foreign-Zapret flag live even while ZHub protection is
        // off, so the tray/UI can show the conflict instead of offering to
        // start a second copy. Our own guard PID is excluded.
        let own_pid = self
            .winws_guard
            .lock()
            .await
            .as_ref()
            .and_then(|guard| guard.pid());
        let foreign_active = platform::has_foreign_zapret(own_pid);
        if self.state.read().expect("state lock").zapret_install.service_active != foreign_active {
            let _ = self.mutate_and_persist(|st| {
                st.zapret_install.service_active = foreign_active;
            });
        }
        let status = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v|v.masque.as_ref()).map(|t| t.status().to_owned());
        if self.state.read().expect("state lock").masque_status != status {
            self.emit_ephemeral(|st| st.masque_status = status);
        }
        let mode = self.state.read().expect("state lock").mode.clone();
        if self.scan_proxy().is_none() && matches!(mode.as_str(), "vpn" | "zapret") {
            let exited = if mode == "vpn" {
                self.vpn_guard.lock().await.as_mut().is_some_and(|p| p.exited())
            } else {
                self.winws_guard.lock().await.as_mut().is_some_and(|p| p.exited())
            };
            if exited {
                if mode == "vpn" { self.cleanup_runtime_vpn_configs(); }
                *self.winws_guard.lock().await = None;
                *self.vpn_guard.lock().await = None;
                *self.running_vpn.write().expect("runtime lock") = None;
                self.mutate_and_persist(|st| {
                    clear_session(st);
                    st.busy.clear();
                    if mode == "vpn" {
                        mark_auto_fix_vpn_disconnected_in_state(st, now_unix_secs());
                    }
                    push_history(st, "mode", format!("{mode} process exited"), false);
                })?;
            }
            return Ok(());
        }
        self.reconcile_combined_unlocked().await.map(|_| ())
    }

    /// Caller holds op_lock. Return the component name if this operation stopped a broken session.
    async fn reconcile_combined_unlocked(&self) -> ZhubResult<Option<&'static str>> {
        if self.scan_proxy().is_none() && self.state.read().expect("state lock").mode != "combined" {
            return Ok(None);
        }
        let Some(name) = self.exited_component().await else { return Ok(None) };
        // If Zapret already failed to restart and degraded combined -> vpn,
        // keep the healthy VPN session alive instead of tearing it down.
        if name == "Zapret" {
            let degraded_to_vpn = {
                let st = self.state.read().expect("state lock");
                st.mode == "vpn" && !st.zapret_active
            };
            if degraded_to_vpn {
                *self.winws_guard.lock().await = None;
                return Ok(None);
            }
        }
        let restore_zapret = name == "sing-box" && {
            let st = self.state.read().expect("state lock");
            st.zapret_active && st.mode == "combined"
        };
        *self.winws_guard.lock().await = None;
        *self.vpn_guard.lock().await = None;
        *self.running_vpn.write().expect("runtime lock") = None;
        self.cleanup_runtime_vpn_configs();
        self.mutate_and_persist(|st| {
            clear_session(st);
            st.busy.clear();
            if name != "Zapret" {
                mark_auto_fix_vpn_disconnected_in_state(st, now_unix_secs());
            }
            push_history(st, "mode", format!("Combined mode stopped: {name} exited"), false);
        })?;
        // A combined WinDivert filter is scoped to the tunnel. Rebuild it
        // for standalone mode, retaining any required direct exceptions.
        if restore_zapret {
            let restored = self.switch_unlocked("zapret", None).await.is_ok();
            self.mutate_and_persist(|st| {
                let detail = if restored {
                    "VPN exited, Zapret restored without VPN"
                } else {
                    "VPN exited, failed to restore Zapret"
                };
                push_history(st, "mode", detail, false);
            })?;
        }
        Ok(Some(name))
    }

    // Probes hold op_lock to keep their route stable. While holding it they
    // must perform the same liveness checks as the background watchdog.
    async fn probe_while_locked(&self, items: &[ServiceCatalogItem]) -> ZhubResult<HashMap<String, Vec<ProbeResult>>> {
        self.probe_services_while_locked(items, self.scan_proxy()).await
    }

    async fn probe_services_while_locked(
        &self,
        items: &[ServiceCatalogItem],
        proxy: Option<String>,
    ) -> ZhubResult<HashMap<String, Vec<ProbeResult>>> {
        let probes = probe::probe_services_parallel(items, proxy.as_deref());
        if self.scan_proxy().is_none() && self.state.read().expect("state lock").mode != "combined" {
            return Ok(probes.await);
        }
        tokio::pin!(probes);
        loop {
            let result = tokio::select! {
                result = &mut probes => Some(result),
                _ = tokio::time::sleep(Duration::from_secs(1)) => None,
            };
            if let Some(name) = self.reconcile_combined_unlocked().await? {
                return Err(ZhubError::Platform(format!("Combined mode stopped: {name} exited")));
            }
            if let Some(result) = result { return Ok(result); }
        }
    }

    async fn stop_stack(&self) -> ZhubResult<()> {
        self.stop_zapret_internal().await?;
        self.stop_vpn_internal().await?;
        *self.running_vpn.write().expect("runtime lock") = None;
        Ok(())
    }

    /// Caller holds op_lock. Prepare before teardown and retain the exact running
    /// VPN config for rollback, including any not-yet-applied routing changes.
    async fn switch_unlocked(&self, mode: &str, id: Option<&str>) -> ZhubResult<AppState> {
        self.switch_unlocked_at(mode, id, self.switch_epoch.load(Ordering::SeqCst)).await
    }

    async fn switch_unlocked_at(
        &self, mode: &str, id: Option<&str>, expected_epoch: u64,
    ) -> ZhubResult<AppState> {
        self.check_switch(expected_epoch)?;
        if mode == "off" {
            self.stop_stack().await?;
            return self.mutate_and_persist(|st| {
                clear_session(st);
                push_history(st, "mode", "Protection turned off", true);
            });
        }
        // A known-bad settings/profile store cannot publish the new session.
        // Reject activation before staging any config or installing a runtime;
        // the off branch above must still tear down an already-owned runtime.
        self.require_profile_store_ready()?;
        let prev = self.get_state();
        // A standalone Zapret session must survive a broken or unavailable
        // VPN runtime. Only a Direct exception requires local app routing.
        let local_split = mode == "zapret";
        let needs_direct = prev.combined_default_route == "direct"
            || prev.domain_rules.iter().any(|r| r.route == "direct")
            || prev.combined_rules.iter().any(|r| r.route == "direct");
        let vpn = if matches!(mode, "vpn" | "combined") || (local_split && needs_direct) {
            Some(Arc::new(self.prepare_vpn(id, mode).await?))
        } else { None };
        let needs_zapret = matches!(mode, "zapret" | "combined");
        let zapret = if needs_zapret {
            Some(self.prepare_zapret()?)
        } else { None };
        let previous_vpn = self.running_vpn.read().expect("runtime lock").clone();
        let previous_zapret = if prev.zapret_active && !needs_zapret {
            self.prepare_zapret().ok()
        } else { None };
        self.check_switch(expected_epoch)?;
        self.stop_stack().await?;
        if let Err(err) = self.launch_stack(zapret.as_ref(), vpn.as_deref(), expected_epoch).await {
            // Drop only the children of this attempt. Never start the old tunnel alongside a failed one.
            *self.winws_guard.lock().await = None;
            self.drop_vpn_guard_async().await;
            // A failed launch can already have staged credentials. Rollback
            // writes its own config, possibly for a different tunnel type.
            self.cleanup_runtime_vpn_configs();
            let superseded = self.switch_epoch.load(Ordering::SeqCst) != expected_epoch;
            let rollback_zapret = if prev.zapret_active { previous_zapret.as_ref().or(zapret.as_ref()) } else { None };
            let restored = !superseded
                && prev.mode != "off"
                && (!prev.zapret_active || rollback_zapret.is_some())
                && (prev.active_profile.is_none() || previous_vpn.is_some())
                && self.launch_stack(rollback_zapret, previous_vpn.as_deref(), expected_epoch).await.is_ok();
            if restored {
                *self.running_vpn.write().expect("runtime lock") = previous_vpn;
            } else {
                *self.winws_guard.lock().await = None;
                self.drop_vpn_guard_async().await;
                self.cleanup_runtime_vpn_configs();
            }
            let _ = self.mutate_and_persist(|st| {
                if !restored {
                    clear_session(st);
                    if prev.active_profile.is_some() {
                        mark_auto_fix_vpn_disconnected_in_state(st, now_unix_secs());
                    }
                } else if st.tunnel_started_at.is_some() { st.tunnel_started_at = Some(now_unix_secs()); }
                let detail = if superseded {
                    "Switch superseded by newer request"
                } else if restored {
                    "Start failed, previous mode restored"
                } else {
                    "Start failed, protection off"
                };
                push_history(st, "mode", detail, false);
            });
            return Err(err);
        }
        *self.running_vpn.write().expect("runtime lock") = vpn.clone();
        let install = platform::detect_zapret_install_for_engine(&self.paths, &prev.zapret_engine);
        self.mutate_and_persist(|st| {
            st.mode = mode.into();
            st.last_mode = mode.into();
            st.boot_suppression = None;
            st.zapret_active = needs_zapret;
            st.zapret_install = install;
            st.masque_status = vpn.as_ref().and_then(|v| v.masque.as_ref()).map(|t| t.status().into());
            st.active_profile = vpn.as_ref().filter(|_| !local_split).map(|p| p.id.clone());
            st.tunnel_started_at = vpn.as_ref().filter(|p| p.path.ends_with("sing-box.json")).map(|_| now_unix_secs());
            st.combined_pending = false;
            if st.active_profile.is_some() {
                st.combined_profile.clone_from(&st.active_profile);
            }
            let detail = match &vpn {
                Some(_) if local_split => "Zapret started with application routing".into(),
                Some(p) if mode == "combined" => format!("Combined mode active ({})", p.name),
                Some(p) => format!("Connected VPN profile: {}", p.name),
                None => {
                    let name = st.strategies.iter().find(|s| s.id == st.active_strategy)
                        .map(|s| s.name.as_str()).unwrap_or(&st.active_strategy);
                    format!("Zapret started ({}, strategy: {name})", st.zapret_engine)
                }
            };
            push_history(st, if mode == "vpn" { "vpn" } else { "mode" }, detail, true);
        })
    }

    async fn apply_strategy_internal(&self, strategy_id: &str) -> ZhubResult<()> {
        let game_settings = self.state.read().expect("state lock").game_settings.clone();
        self.apply_strategy_prepared(strategy_id, &game_settings, None)
            .await
    }

    /// Applies a strategy, optionally reusing hoisted game-settings disk sync and
    /// pre-checked `(v2_installed, v1_installed)` flags during failover scanning to
    /// eliminate ~400-700ms of redundant disk writes & process checks per candidate.
    async fn apply_strategy_prepared(
        &self,
        strategy_id: &str,
        game_settings: &GameSettings,
        hoisted_install: Option<(bool, bool)>,
    ) -> ZhubResult<()> {
        let raw = catalog::read_strategy_text(strategy_id, Some(&self.paths.custom_strategies_dir))?;
        self.apply_strategy_text(strategy_id, game_settings, hoisted_install, raw).await
    }

    async fn apply_strategy_text(
        &self,
        strategy_id: &str,
        game_settings: &GameSettings,
        hoisted_install: Option<(bool, bool)>,
        raw: String,
    ) -> ZhubResult<()> {
        let engine = self.strategy_engine_for(strategy_id, &raw);
        self.ensure_no_foreign_zapret().await?;

        if hoisted_install.is_none() {
            let custom_domains = self.state.read().expect("state lock").custom_domains.clone();
            let exclude_domains = game_fixes::try_read_user_excludes(&self.paths)?;
            game_fixes::apply_game_settings_to_disk(
                &self.paths,
                game_settings,
                &custom_domains,
                &exclude_domains,
            )?;
        }

        if engine == "zapret2" {
            let v2_installed = match hoisted_install {
                Some((v2, _)) => v2,
                None => platform::detect_zapret_install_for_engine(&self.paths, "zapret2").v2_installed,
            };
            if !v2_installed {
                return Err(ZhubError::Platform(
                    "Zapret 2 is not installed. Install official Zapret 2 before running Zapret 2 strategies."
                        .to_string(),
                ));
            }
            platform::atomic_write_bytes(
                &self.current_zapret2_preset_path(),
                raw.as_bytes(),
                false,
            )?;
            let mut guard = self.winws_guard.lock().await;
            platform::stop_zapret_process(&mut guard, &self.paths)?;
            *guard = platform::start_zapret2_scoped(
                &self.paths,
                &raw,
                game_settings,
                self.capture_scope().as_ref(),
            )?;
            return Ok(());
        }

        let v1_installed = match hoisted_install {
            Some((_, v1)) => v1,
            None => platform::detect_zapret_install_for_engine(&self.paths, "zapret1").v1_installed,
        };
        if !v1_installed {
            return Err(ZhubError::Platform(
                "Zapret v1 is not installed. Install official Zapret before running Zapret v1 strategies."
                    .to_string(),
            ));
        }

        let live_existing = std::fs::read_to_string(self.current_config_path()).unwrap_or_default();
        let prepared = catalog::prepare_strategy_text(&raw, &live_existing);
        let (cfg, _) = zapret_config::parse_config(&prepared)?;
        zapret_config::validate_config(&cfg)?;

        let rendered = render_strategy_config(&cfg, &self.paths)?;
        platform::atomic_write_bytes(&self.current_config_path(), rendered.as_bytes(), false)?;

        let mut guard = self.winws_guard.lock().await;
        platform::stop_zapret_process(&mut guard, &self.paths)?;
        *guard = platform::start_zapret_scoped(&self.paths, &cfg, self.capture_scope().as_ref(), Some((strategy_id, game_settings)))?;
        Ok(())
    }

    pub async fn set_mode(&self, mode: String) -> ZhubResult<AppState> {
        let mode = mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "zapret" | "vpn" | "combined" | "off") {
            return Err(ZhubError::validation("mode", "expected zapret, vpn, combined or off"));
        }
        let my_epoch = self.switch_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let _op = self.op_lock.lock().await;
        let state = self.switch_unlocked_at(&mode, None, my_epoch).await?;
        if mode == "off" {
            // An explicit manual off suppresses the boot rise and auto-fix
            // until the next boot or a manual enable.
            return self.mutate_and_persist(|st| {
                st.boot_suppression = Some(BootSuppression {
                    boot_id: current_boot_id(),
                    manual_off: true,
                });
            });
        }
        Ok(state)
    }

    /// Shutdown cleanup is not a manual off: it must not suppress the boot
    /// rise after a daemon restart or the next system boot.
    pub async fn stop_for_shutdown(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let _ = crate::twitch_1080p::remove_hosts_entry();
        self.switch_unlocked("off", None).await
    }

    fn prepare_vpn_runtime_config(
        &self,
        profile: &VpnProfileSecret,
        rules: &[AppRouteRule],
        default_route: &str,
    ) -> ZhubResult<(std::path::PathBuf, Vec<u8>)> {
        if profile.kind.eq_ignore_ascii_case("amneziawg") {
            let cfg = profile
                .awg_config
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ZhubError::Config("AmneziaWG profile is missing config".to_string())
                })?;
            let path = self.paths.config_dir.join("zhub-awg.conf");
            Ok((path, cfg.as_bytes().to_vec()))
        } else {
            #[cfg(all(target_os = "linux", not(test)))]
            let mut sb = vpn::build_singbox_config(profile, rules, None, default_route)?;
            #[cfg(not(all(target_os = "linux", not(test))))]
            let sb = vpn::build_singbox_config(profile, rules, None, default_route)?;
            #[cfg(all(target_os = "linux", not(test)))]
            if platform::find_singbox(&self.paths)
                .is_some_and(|bin| platform::singbox_supports_local_prefer_go(&bin))
            {
                vpn::enable_linux_bootstrap_prefer_go(&mut sb);
            }
            let bytes = serde_json::to_vec_pretty(&sb)?;
            let path = self.paths.config_dir.join("sing-box.json");
            Ok((path, bytes))
        }
    }

    #[cfg(windows)]
    pub async fn install_vpn_component(&self, id: &str) -> Result<AppState, String> {
        let _op = self.op_lock.lock().await;
        let st = self.get_state();
        if st.profiles.iter().any(|p| Some(&p.id) == st.active_profile.as_ref() && p.kind == id) {
            return Err("Disconnect the active VPN before updating its component".into());
        }
        crate::components::install(id).await?;
        let caps = self.detect_capabilities_live();
        let found = match id {
            "amneziawg" => caps.amneziawg_found,
            _ => false,
        };
        let state = self.emit_ephemeral(|st| st.capabilities = caps);
        if !found {
            return Err(format!("{id} executable missing after installation"));
        }
        Ok(state)
    }

    pub fn refresh_vpn_components(&self) -> AppState {
        let caps = self.detect_capabilities_live();
        self.emit_ephemeral(|st| st.capabilities = caps)
    }

    pub async fn uninstall_amneziawg(&self) -> Result<AppState, String> {
        let _op = self.op_lock.lock().await;
        if self
            .running_vpn
            .read()
            .expect("runtime lock")
            .as_ref()
            .is_some_and(|r| r.kind == "amneziawg")
        {
            return Err("Disconnect the active native AmneziaWG tunnel before uninstalling AmneziaWG".into());
        }
        crate::components::uninstall_amneziawg().await?;
        let caps = self.detect_capabilities_live();
        Ok(self.emit_ephemeral(|st| st.capabilities = caps))
    }

    fn detect_capabilities_live(&self) -> Capabilities {
        let mut caps = platform::detect_capabilities(&self.paths);
        caps.firewall_backend = crate::linux_fw::detect_firewall_backend();
        caps
    }

    pub fn clear_history(&self) -> ZhubResult<AppState> {
        self.mutate_and_persist(|st| {
            st.history.clear();
        })
    }

    pub fn update_settings(&self, patch: SettingsPatch) -> ZhubResult<AppState> {
        self.require_profile_store_ready()?;
        let mut schedule_touched = false;
        let custom_domains_updated = patch.custom_domains.clone();
        let normalized_watchlist = match patch.watchlist.clone() {
            Some(entries) => {
                let catalog_items = self.state.read().expect("state lock").catalog.clone();
                Some(normalize_watchlist(entries, &catalog_items)?)
            }
            None => None,
        };

        let requested_engine = if let Some(ref raw_engine) = patch.zapret_engine {
            let norm = raw_engine.trim().to_ascii_lowercase();
            if norm != "zapret2" && norm != "zapret1" {
                return Err(ZhubError::validation(
                    "zapret_engine",
                    format!("unsupported zapret_engine '{raw_engine}'; expected 'zapret2' or 'zapret1'"),
                ));
            }
            Some(norm)
        } else {
            None
        };

        let (autostart_changed, target_autostart, target_minimized, engine_changed) = {
            let st = self.state.read().expect("state lock");
            let new_auto = patch.autostart.unwrap_or(st.autostart);
            let new_min = patch.start_minimized.unwrap_or(st.start_minimized);
            let eng_changed = requested_engine
                .as_deref()
                .map(|e| e != st.zapret_engine)
                .unwrap_or(false);
            (
                new_auto != st.autostart || new_min != st.start_minimized,
                new_auto,
                new_min,
                eng_changed,
            )
        };

        let startup_id = patch.startup_vpn_profile.as_deref().filter(|id| !id.is_empty());
        // Verify a requested startup ID before applying any other settings, and keep it valid
        // until the patch is committed. Clearing it and unrelated settings need no profile lock.
        let _settings_op = if engine_changed || startup_id.is_some() || custom_domains_updated.is_some() {
            let lock = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
            if engine_changed {
                let st = self.state.read().expect("state lock");
                if st.zapret_active || st.mode != "off" {
                    return Err(ZhubError::Busy(
                        "Stop Zapret and VPN before switching the DPI engine".to_string(),
                    ));
                }
            }
            if let Some(id) = startup_id {
                if !self.secrets.read().expect("secrets lock").iter().any(|p| p.id == id) {
                    return Err(ZhubError::validation("startup_vpn_profile", "Selected VPN profile no longer exists"));
                }
            }
            Some(lock)
        } else { None };

        let refreshed_engine_install = requested_engine
            .as_deref()
            .filter(|_| engine_changed)
            .map(|eng| platform::detect_zapret_install_for_engine(&self.paths, eng));

        #[cfg(not(test))]
        if autostart_changed {
            platform::set_autostart(target_autostart, target_minimized)?;
        }
        #[cfg(test)]
        let _ = target_minimized;

        let update = |st: &mut AppState| {
            if let Some(auto_check) = patch.auto_check {
                st.auto_check = auto_check;
                schedule_touched = true;
            }
            if let Some(interval) = patch.check_interval_minutes {
                st.check_interval_minutes = clamp_interval(interval);
                schedule_touched = true;
            }
            if let Some(auto_strategy) = patch.auto_strategy {
                st.auto_strategy = auto_strategy;
            }
            if let Some(notifications) = patch.notifications {
                st.notifications = notifications;
            }
            if let Some(simple_mode) = patch.simple_mode {
                st.simple_mode = simple_mode;
            }
            if let Some(id) = patch.startup_vpn_profile {
                st.startup_vpn_profile = id;
            }
            if let Some(hosts) = patch.site_hosts {
                st.site_hosts = hosts;
            }
            if let Some(zapret_on_boot) = patch.zapret_on_boot {
                st.zapret_on_boot = zapret_on_boot;
            }
            if let Some(auto_fix_sites) = patch.auto_fix_sites {
                st.auto_fix_sites = auto_fix_sites;
            }
            if let Some(autostart) = patch.autostart {
                st.autostart = autostart;
            }
            if let Some(start_minimized) = patch.start_minimized {
                st.start_minimized = start_minimized;
            }
            if autostart_changed {
                st.autostart_report = platform::autostart_report();
            }
            if let Some(close_to_tray) = patch.close_to_tray {
                st.close_to_tray = close_to_tray;
            }
            if let Some(minimize_to_tray) = patch.minimize_to_tray {
                st.minimize_to_tray = minimize_to_tray;
            }
            if let Some(monitored) = patch.monitored_services {
                st.monitored_services = dedup_strings(monitored);
            }
            if let Some(fav_services) = patch.favorite_services {
                st.favorite_services = dedup_strings(fav_services);
            }
            if let Some(fav_strategies) = patch.favorite_strategies {
                st.favorite_strategies = dedup_strings(fav_strategies);
            }
            if let Some(fav_profiles) = patch.favorite_profiles {
                let valid_ids: HashSet<&str> = st.profiles.iter().map(|p| p.id.as_str()).collect();
                st.favorite_profiles = dedup_strings(fav_profiles)
                    .into_iter()
                    .filter(|id| valid_ids.contains(id.as_str()))
                    .collect();
            }
            if let Some(domains) = patch.custom_domains {
                st.custom_domains = dedup_strings(domains);
            }
            if let Some(watchlist) = normalized_watchlist {
                st.watchlist = watchlist;
            }

            if let (Some(new_engine), Some(new_install)) =
                (requested_engine.clone(), refreshed_engine_install.clone())
            {
                st.zapret_engine = new_engine.clone();
                st.zapret_install = new_install.clone();

                // Mirror active engine metadata into updates.zapret_* fields
                if new_engine == "zapret2" {
                    st.updates.zapret_installed = new_install
                        .v2_version
                        .clone()
                        .or_else(|| st.updates.zapret2_installed.clone());
                    st.updates.zapret_latest = st.updates.zapret2_latest.clone();
                    st.updates.zapret_update_available = st.updates.zapret2_update_available;
                    st.updates.zapret_release_url = st.updates.zapret2_release_url.clone();
                } else {
                    st.updates.zapret_installed = new_install.v1_version.clone();
                    st.updates.zapret_update_available = false;
                    st.updates.zapret_release_url =
                        "https://github.com/bol-van/zapret/releases".to_string();
                }

                let active_belongs_to_engine = st
                    .strategies
                    .iter()
                    .find(|s| s.id == st.active_strategy)
                    .map(|s| s.engine == new_engine)
                    .unwrap_or(false);
                if !active_belongs_to_engine {
                    if let Some(best_id) = best_or_default_strategy_for_engine(
                        &st.strategies,
                        &st.ratings,
                        &new_engine,
                    ) {
                        st.active_strategy = best_id;
                    }
                }

                push_history(
                    st,
                    "config",
                    format!("Switched DPI engine to {new_engine}"),
                    true,
                );
            }

            if autostart_changed {
                push_history(
                    st,
                    "settings",
                    if target_autostart {
                        "Autostart enabled"
                    } else {
                        "Autostart disabled"
                    },
                    true,
                );
            }

            // Immediately sync next_check_at with current auto_check & interval.
            if schedule_touched {
                st.next_check_at = if st.auto_check {
                    Some(
                        now_unix_secs()
                            .saturating_add(u64::from(st.check_interval_minutes) * 60),
                    )
                } else {
                    None
                };
            }
        };
        let result = self.commit_watchlist(&[], update);
        #[cfg(not(test))]
        if autostart_changed && result.is_err() {
            let st = self.state.read().expect("state lock");
            platform::set_autostart(st.autostart, st.start_minimized)?;
        }
        let snapshot = result?;

        if schedule_touched {
            self.schedule_notify.notify_one();
        }

        Ok(snapshot)
    }

    pub fn update_ui_prefs(&self, patch: UiPrefsPatch) -> ZhubResult<AppState> {
        if let Some(lang) = patch.language.as_deref() {
            if !matches!(lang, "ru" | "en") {
                return Err(ZhubError::validation("language", "expected ru or en"));
            }
        }
        self.require_profile_store_ready()?;
        let system_theme = theme::detect_system_theme();
        // These are unapplied preferences until the save succeeds. Serialize with
        // other saves before taking the state lock, just as persist_state does.
        let snapshot = {
            let _save = self.save_lock.lock().expect("save lock");
            let mut current = self.state.write().expect("state lock");
            let mut st = current.clone();
            if let Some(lang) = patch.language {
                st.ui_prefs.language = lang;
            }
            if let Some(mode) = patch.theme_mode {
                st.ui_prefs.theme_mode = mode;
            }
            if let Some(source) = patch.accent_source {
                st.ui_prefs.accent_source = source;
            }
            if let Some(accent) = patch.custom_accent {
                st.ui_prefs.custom_accent = accent;
            }
            if let Some(effect) = patch.effect_mode {
                st.ui_prefs.effect_mode = effect;
            }
            st.detected_theme = theme::resolve_theme(&st.ui_prefs, &system_theme);
            normalize_site_state(&mut st);
            st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
            st.revision = st.revision.saturating_add(1);
            let bytes = serde_json::to_vec_pretty(&PersistedState::from_app_state(&st))?;
            platform::atomic_write_bytes(&self.paths.state_file, &bytes, true)?;
            *current = st.clone();
            st
        };
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot.clone())));
        Ok(snapshot)
    }

    pub fn refresh_system_theme(&self) -> ZhubResult<AppState> {
        let system_theme = theme::detect_system_theme();
        self.mutate_and_persist(|st| {
            st.detected_theme = theme::resolve_theme(&st.ui_prefs, &system_theme);
        })
    }

}

fn spawn_zapret_sync(
    paths: &AppPaths,
    start: &ZapretStart,
    scope: Option<&crate::combined::CaptureScope>,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    match start {
        ZapretStart::V2(raw, settings) => {
            platform::atomic_write_bytes(&paths.config_dir.join("zapret2.preset"), raw.as_bytes(), false)?;
            if cfg!(test) {
                Ok(None)
            } else {
                platform::start_zapret2_scoped(paths, raw, settings, scope)
            }
        }
        ZapretStart::V1(cfg, rendered, id, settings) => {
            platform::atomic_write_bytes(&paths.config_dir.join("zapret.config"), rendered.as_bytes(), false)?;
            if cfg!(test) {
                Ok(None)
            } else {
                platform::start_zapret_scoped(paths, cfg, scope, Some((id, settings)))
            }
        }
    }
}

pub(crate) async fn probe_tunnel_endpoints(
    client: &reqwest::Client,
    probes: &[&str],
) -> Result<(), String> {
    let mut set = tokio::task::JoinSet::new();
    for &url in probes {
        let c = client.clone();
        let url_owned = url.to_string();
        set.spawn(async move {
            match c.head(&url_owned).send().await {
                Ok(resp) if resp.status() == reqwest::StatusCode::NO_CONTENT => Ok(()),
                Ok(resp) => Err(format!(
                    "probe {url_owned} returned HTTP {} (expected 204)",
                    resp.status()
                )),
                Err(e) => {
                    let mut root: &dyn std::error::Error = &e;
                    while let Some(src) = root.source() {
                        root = src;
                    }
                    Err(format!("{e}: {root}"))
                }
            }
        });
    }
    let mut last_err = "no tunnel probes executed".to_string();
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {
                set.abort_all();
                return Ok(());
            }
            Ok(Err(err)) => last_err = err,
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(last_err)
}

mod autofix_scan;
mod zapret_ops;
mod games_tg;
mod vpn_backup;


#[cfg(test)]
mod tests;
