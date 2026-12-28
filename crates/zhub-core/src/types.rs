use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroize;

pub const ZHUB_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppUpdateMethod {
    Native,
    PackageManager,
    MissingPkexec,
    #[default]
    #[serde(other)]
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct Capabilities {
    #[serde(default)]
    pub app_update_method: AppUpdateMethod,
    pub zapret: bool,
    pub vpn: bool,
    pub is_admin: bool,
    pub daemon_connected: bool,
    pub singbox_found: bool,
    #[serde(default)]
    pub amneziawg_found: bool,
    #[serde(default)]
    pub firewall_backend: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ProbeResult {
    pub service_id: String,
    pub url: String,
    pub ok: bool,
    pub status: Option<u16>,
    pub ms: u32,
    pub dns_ms: Option<u32>,
    pub tcp_ms: Option<u32>,
    pub tls_ms: Option<u32>,
    pub ttfb_ms: Option<u32>,
    pub failure_stage: String,
    pub error: String,
    pub detail: String,
    pub throughput_kbps: Option<u32>,
    pub udp_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct StrategyRating {
    pub ok: u32,
    pub total: u32,
    pub score: u32,
    pub avg_ms: u32,
    pub tested_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ScanServiceStatus {
    pub id: String,
    pub ok: bool,
    #[serde(default)]
    pub degraded: bool,
    pub ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ScanCandidateLog {
    pub strategy_id: String,
    pub strategy_name: String,
    pub status: String,
    pub ok: u32,
    pub total: u32,
    pub avg_ms: u32,
    pub score: u32,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub services: Vec<ScanServiceStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ScanProgress {
    pub running: bool,
    pub done: u32,
    pub total: u32,
    pub current: String,
    #[serde(default)]
    pub current_id: String,
    pub started_at: Option<u64>,
    #[serde(default)]
    pub finished_at: Option<u64>,
    pub phase: String,
    #[serde(default)]
    pub quick: bool,
    #[serde(default)]
    pub best_strategy_id: Option<String>,
    #[serde(default)]
    pub best_strategy_name: Option<String>,
    #[serde(default)]
    pub best_ok: u32,
    #[serde(default)]
    pub best_total: u32,
    #[serde(default)]
    pub best_avg_ms: u32,
    #[serde(default)]
    pub entries: Vec<ScanCandidateLog>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct DownloadProgress {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: f32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct PingResult {
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub method: String,
    pub ok: bool,
    pub ms: Option<u32>,
    pub error: String,
    pub tested_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct VpnProfileSummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: Option<u16>,
    pub ping: Option<PingResult>,
    #[serde(default)]
    pub source_group: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub source_host: Option<String>,
    /// Config compatibility only, not a component/connection health verdict.
    /// No part of the private configuration is serialized in this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_only: Option<bool>,
}

/// Deterministic 16-hex-char identifier for a subscription URL (SHA-256 of normalized URL).
/// Safe to expose to the UI without leaking bearer tokens in subscription URLs.
pub fn subscription_id_for_url(url: &str) -> String {
    use sha2::{Digest, Sha256};

    let trimmed = url.trim();
    let normalized = match url::Url::parse(trimmed) {
        Ok(mut parsed) => {
            parsed.set_fragment(None);
            parsed.as_str().to_string()
        }
        Err(_) => trimmed.to_string(),
    };
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Extracts only the display hostname from a subscription URL (zero path, query, or bearer token).
pub fn display_host_for_url(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    parsed
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct AwgJunkConfig {
    pub jc: u8,
    pub jmin: u16,
    pub jmax: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
// Older profiles may also contain services and exclude_lan. Ignore both.
#[serde(default)]
pub struct WarpRelayOptions {
    pub(crate) pin_endpoint: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct WarpGeneratorOptions {
    #[serde(default)]
    pub variant: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub custom_endpoint: Option<String>,
    #[serde(default)]
    pub dns: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub keepalive: Option<u16>,
    #[serde(default)]
    pub custom_sni: Option<String>,
    #[serde(default)]
    pub custom_i1: Option<String>,
}

pub(crate) fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VpnProfileSecret {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub outbound: Option<serde_json::Value>,
    pub endpoint: Option<serde_json::Value>,
    #[serde(default)]
    pub awg_config: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub source_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_junk: Option<AwgJunkConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warp_routing: Option<WarpRelayOptions>,
}

impl Zeroize for VpnProfileSecret {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.name.zeroize();
        self.kind.zeroize();
        if let Some(ref mut v) = self.outbound {
            zeroize_json_value(v);
        }
        if let Some(ref mut v) = self.endpoint {
            zeroize_json_value(v);
        }
        self.awg_config.zeroize();
        self.source_url.zeroize();
        self.source_group.zeroize();
        self.dns_server.zeroize();
    }
}

impl Drop for VpnProfileSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VpnProfileSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpnProfileSecret")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl VpnProfileSecret {
    pub fn to_summary(&self, ping: Option<PingResult>) -> VpnProfileSummary {
        let (server, port) = if let Some(ref out) = self.outbound {
            let s = out
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let p = out
                .get("server_port")
                .and_then(|v| v.as_u64())
                .and_then(|v| u16::try_from(v).ok());
            (s, p)
        } else if let Some(ref ep) = self.endpoint {
            let peer = ep
                .get("peers")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first());
            let s = peer
                .and_then(|p| p.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let p = peer
                .and_then(|p| p.get("port"))
                .and_then(|v| v.as_u64())
                .and_then(|v| u16::try_from(v).ok());
            (s, p)
        } else if let Some(ref cfg) = self.awg_config {
            let mut s = String::new();
            let mut p = None;
            for line in cfg.lines() {
                let trimmed = line.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("endpoint") {
                        let ep = v.trim();
                        if let Ok(u) = url::Url::parse(&format!("udp://{ep}")) {
                            s = u
                                .host_str()
                                .unwrap_or("")
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .to_string();
                            p = u.port();
                        }
                        break;
                    }
                }
            }
            (s, p)
        } else {
            (String::new(), None)
        };

        let subscription_id = self
            .source_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(subscription_id_for_url);
        let source_host = self
            .source_url
            .as_deref()
            .and_then(display_host_for_url);

        VpnProfileSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind.clone(),
            server,
            port,
            ping,
            source_group: self.source_group.clone(),
            subscription_id,
            source_host,
            native_only: match self.kind.as_str() {
                "amneziawg" => Some(
                    crate::vpn::validate_saved_native_profile(self).is_err()
                    || self.awg_config.as_deref()
                        .and_then(crate::warp_relay::parse_awg_for_singbox)
                        .is_none()
                ),
                _ => None,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct AppRouteRule {
    pub process: String,
    pub route: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct InstalledApp {
    pub name: String,
    pub process: String,
    pub path: String,
    pub icon: String,
    pub detected_process: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct HistoryEntry {
    pub ts: u64,
    pub event: String,
    pub detail: String,
    pub ok: bool,
    #[serde(default)]
    pub watch_id: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct StabilitySample {
    pub ts: u64,
    pub ok: u32,
    pub total: u32,
    pub avg_ms: u32,
    pub mode: String,
    pub strategy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ZapretInstallStatus {
    #[serde(default = "default_zapret_engine")]
    pub engine: String,
    pub installed: bool,
    pub installed_version: Option<String>,
    pub binary_path: String,
    pub install_dir: String,
    pub windivert_found: bool,
    pub cygwin_found: bool,
    pub config_exists: bool,
    pub hostlist_exists: bool,
    pub service_active: bool,
    pub missing_files: Vec<String>,
    #[serde(default)]
    pub v2_installed: bool,
    #[serde(default)]
    pub v2_version: Option<String>,
    #[serde(default)]
    pub v1_installed: bool,
    #[serde(default)]
    pub v1_version: Option<String>,
    #[serde(default)]
    pub lua_ready: bool,
}

fn default_zapret_engine() -> String {
    "zapret2".to_string()
}

fn default_strategy_engine() -> String {
    "zapret1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UpdateStatus {
    pub zhub_current: String,
    pub zhub_latest: Option<String>,
    pub zhub_update_available: bool,
    /// A newer tag is installable only when this host's release asset was verified.
    #[serde(default)]
    pub zhub_installable_tag: Option<String>,
    pub zhub_release_url: String,
    pub zhub_release_notes: String,
    pub zapret_installed: Option<String>,
    pub zapret_latest: Option<String>,
    pub zapret_update_available: bool,
    pub zapret_release_url: String,
    pub zapret_asset_name: String,
    #[serde(default)]
    pub zapret2_installed: Option<String>,
    #[serde(default)]
    pub zapret2_latest: Option<String>,
    #[serde(default)]
    pub zapret2_update_available: bool,
    #[serde(default = "default_zapret2_release_url")]
    pub zapret2_release_url: String,
    #[serde(default)]
    pub singbox_installed: Option<String>,
    #[serde(default)]
    pub singbox_latest: Option<String>,
    #[serde(default)]
    pub singbox_update_available: bool,
    #[serde(default = "default_singbox_release_url")]
    pub singbox_release_url: String,
    pub checked_at: Option<u64>,
    pub error: String,
}

fn default_zapret2_release_url() -> String {
    "https://github.com/bol-van/zapret2/releases".to_string()
}

fn default_singbox_release_url() -> String {
    "https://github.com/Leadaxe/sing-box-lx/releases".to_string()
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            zhub_current: ZHUB_VERSION.to_string(),
            zhub_latest: None,
            zhub_update_available: false,
            zhub_installable_tag: None,
            zhub_release_url: "https://github.com/othoryel/zhub/releases".to_string(),
            zhub_release_notes: String::new(),
            zapret_installed: None,
            zapret_latest: None,
            zapret_update_available: false,
            zapret_release_url: "https://github.com/bol-van/zapret2/releases".to_string(),
            zapret_asset_name: String::new(),
            zapret2_installed: None,
            zapret2_latest: None,
            zapret2_update_available: false,
            zapret2_release_url: "https://github.com/bol-van/zapret2/releases".to_string(),
            singbox_installed: None,
            singbox_latest: None,
            singbox_update_available: false,
            singbox_release_url: default_singbox_release_url(),
            checked_at: None,
            error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UiPrefs {
    #[serde(default = "russian", deserialize_with = "read_language")]
    pub language: String,
    pub theme_mode: String,
    pub accent_source: String,
    pub custom_accent: String,
    pub effect_mode: String,
}

fn russian() -> String {
    "ru".into()
}

// Old backups may contain system detection or a language that is no longer shipped.
fn read_language<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let value = String::deserialize(d)?;
    Ok(if value.trim().eq_ignore_ascii_case("en") {
        "en".into()
    } else {
        russian()
    })
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            language: russian(),
            theme_mode: "auto".to_string(),
            accent_source: "system".to_string(),
            custom_accent: "#2dd4bf".to_string(),
            effect_mode: "off".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DetectedTheme {
    pub mode: String,
    pub accent: String,
    pub accent_hover: String,
    pub accent_soft: String,
    pub accent_fg: String,
    pub contrast_ratio: f64,
    pub source: String,
    pub source_label: String,
}

impl Default for DetectedTheme {
    fn default() -> Self {
        Self {
            mode: "dark".to_string(),
            accent: "#2dd4bf".to_string(),
            accent_hover: "#5eead4".to_string(),
            accent_soft: "rgba(45, 212, 191, 0.14)".to_string(),
            accent_fg: "#071312".to_string(),
            contrast_ratio: 11.2,
            source: "fallback".to_string(),
            source_label: "Default Teal".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ServiceCatalogItem {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub checks: Vec<String>,
    pub source: String,
    pub default_monitor: bool,
    pub supports_udp: bool,
    pub supports_cdn: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct WatchEntry {
    pub id: String,
    pub label: String,
    pub url: String,
    pub catalog_id: Option<String>,
    pub pinned_route: Option<String>,
    pub excluded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct DomainRouteRule {
    pub domain_suffix: String,
    pub route: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct SiteFixDecision {
    pub watch_id: String,
    pub domain: String,
    pub route: Option<String>,
    pub source: String,
    pub reason: String,
    pub status: String,
    pub consecutive_failures: u32,
    pub decided_at: Option<u64>,
    pub last_checked_at: Option<u64>,
    pub next_recheck_at: Option<u64>,
    pub cooldown_until: Option<u64>,
    pub strategy_id: Option<String>,
    pub profile_id: Option<String>,
    pub manual_pin: bool,
    pub retry_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct SiteFixOutcome {
    pub watch_id: String,
    pub domain: String,
    pub status: String,
    pub route: Option<String>,
    pub strategy_id: Option<String>,
    pub profile_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct SubscriptionMeta {
    pub subscription_id: String,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub updated_at: u64,
    pub next_refresh_at: Option<u64>,
    pub retry_count: u32,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "snake_case")]
pub struct SiteDoctorReport {
    pub service_name: Option<String>,
    pub related: Vec<ProbeResult>,
    pub url: String,
    pub domain: String,
    pub verdict: String,
    pub failure_stage: String,
    pub suggested_route: String,
    pub suggested_domains: Vec<String>,
    pub items: Vec<DiagnosticItem>,
    pub probe: Option<ProbeResult>,
    pub control_ok: bool,
    pub checked_at: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct BootReport {
    pub boot_id: String,
    pub zapret_raised: bool,
    pub strategy: String,
    pub tg_proxy_ok: bool,
    pub auto_fixes: u32,
    pub detail: String,
    pub created_at: u64,
    pub mode: String,
    pub monitored_ok: u32,
    pub monitored_total: u32,
    pub vpn_domains: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SiteFailure {
    Healthy,
    Degraded,
    Broken,
    NetworkDown,
    #[default]
    Inconclusive,
}


#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct StrategyItem {
    pub id: String,
    pub name: String,
    pub original: bool,
    pub custom: bool,
    pub source: String,
    #[serde(default = "default_strategy_engine")]
    pub engine: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct ZapretRule {
    pub enabled: bool,
    pub protocol: String,
    pub ports: String,
    pub filter_l7: String,
    pub hostlist_mode: String,
    pub hostlist_domains: String,
    pub hostlist_file: String,
    pub hostlist_exclude: String,
    pub ipset_file: String,
    pub dpi_desync: String,
    pub split_pos: String,
    pub split_seqovl: Option<u32>,
    pub split_seqovl_pattern: String,
    pub fooling: String,
    pub repeats: Option<u32>,
    pub ttl: Option<u32>,
    pub autottl: String,
    pub fake_tls: String,
    pub fake_quic: String,
    pub fake_unknown_udp: String,
    pub fake_discord: String,
    pub fake_stun: String,
    pub ip_id: String,
    pub any_protocol: bool,
    pub cutoff: String,
}

impl Default for ZapretRule {
    fn default() -> Self {
        Self {
            enabled: true,
            protocol: "tcp".to_string(),
            ports: "443".to_string(),
            filter_l7: String::new(),
            hostlist_mode: "user_hostlist".to_string(),
            hostlist_domains: String::new(),
            hostlist_file: String::new(),
            hostlist_exclude: "zapret-hosts-user-exclude.txt".to_string(),
            ipset_file: String::new(),
            dpi_desync: "multisplit".to_string(),
            split_pos: String::new(),
            split_seqovl: None,
            split_seqovl_pattern: String::new(),
            fooling: String::new(),
            repeats: None,
            ttl: None,
            autottl: String::new(),
            fake_tls: String::new(),
            fake_quic: String::new(),
            fake_unknown_udp: String::new(),
            fake_discord: String::new(),
            fake_stun: String::new(),
            ip_id: String::new(),
            any_protocol: false,
            cutoff: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct ZapretConfig {
    pub fwtype: String,
    pub mode_filter: String,
    pub disable_ipv6: bool,
    pub nfqws_enable: bool,
    pub nfqws_ports_tcp: String,
    pub nfqws_ports_udp: String,
    pub nfqws_tcp_pkt_out: u32,
    pub nfqws_tcp_pkt_in: u32,
    pub nfqws_udp_pkt_out: u32,
    pub nfqws_udp_pkt_in: u32,
    pub autohostlist_retrans_threshold: u32,
    pub autohostlist_fail_threshold: u32,
    pub autohostlist_fail_time: u32,
    pub rules: Vec<ZapretRule>,
}

impl Default for ZapretConfig {
    fn default() -> Self {
        Self {
            fwtype: "nftables".to_string(),
            mode_filter: "autohostlist".to_string(),
            disable_ipv6: true,
            nfqws_enable: true,
            nfqws_ports_tcp: "80,443".to_string(),
            nfqws_ports_udp: "443".to_string(),
            nfqws_tcp_pkt_out: 9,
            nfqws_tcp_pkt_in: 3,
            nfqws_udp_pkt_out: 9,
            nfqws_udp_pkt_in: 0,
            autohostlist_retrans_threshold: 3,
            autohostlist_fail_threshold: 3,
            autohostlist_fail_time: 60,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct ZapretConfigPayload {
    pub config: ZapretConfig,
    pub custom_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub linux_preview: String,
    pub winws_preview: String,
    pub strategy_id: Option<String>,
    pub raw_warning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct SaveZapretConfigRequest {
    pub config: ZapretConfig,
    pub custom_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub apply_now: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct SettingsPatch {
    pub auto_check: Option<bool>,
    pub check_interval_minutes: Option<u32>,
    pub auto_strategy: Option<bool>,
    pub notifications: Option<bool>,
    pub simple_mode: Option<bool>,
    pub autostart: Option<bool>,
    pub zapret_on_boot: Option<bool>,
    pub startup_vpn_profile: Option<String>,
    pub site_hosts: Option<HashMap<String, Vec<String>>>,
    pub auto_fix_sites: Option<bool>,
    pub start_minimized: Option<bool>,
    pub close_to_tray: Option<bool>,
    pub minimize_to_tray: Option<bool>,
    pub zapret_engine: Option<String>,
    pub monitored_services: Option<Vec<String>>,
    pub favorite_services: Option<Vec<String>>,
    pub favorite_strategies: Option<Vec<String>>,
    pub favorite_profiles: Option<Vec<String>>,
    pub custom_domains: Option<Vec<String>>,
    pub watchlist: Option<Vec<WatchEntry>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct UiPrefsPatch {
    pub language: Option<String>,
    pub theme_mode: Option<String>,
    pub accent_source: Option<String>,
    pub custom_accent: Option<String>,
    pub effect_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct BootSuppression {
    pub boot_id: String,
    pub manual_off: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct AutostartReport {
    #[serde(default = "default_autostart_environment")]
    pub environment: String,
    #[serde(default)]
    pub xdg_entry: bool,
    #[serde(default)]
    pub session_entry: Option<String>,
    #[serde(default)]
    pub detail: String,
}

fn default_autostart_environment() -> String {
    "unknown".to_string()
}

impl Default for AutostartReport {
    fn default() -> Self {
        Self {
            environment: default_autostart_environment(),
            xdg_entry: false,
            session_entry: None,
            detail: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct ConflictTarget {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct DiagnosticItem {
    pub id: String,
    pub label: String,
    pub ok: bool,
    pub detail: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<ConflictTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct DiagnosticReport {
    pub ok: bool,
    pub items: Vec<DiagnosticItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct NetworkReport {
    pub ok: bool,
    pub interface: String,
    pub local_ip: String,
    pub dns_servers: Vec<String>,
    pub dns_hijack_suspected: bool,
    pub ipv6_available: bool,
    pub control_ok: bool,
    pub control_ms: Option<u32>,
    pub items: Vec<DiagnosticItem>,
}

fn default_game_filter_mode() -> String {
    "disabled".to_string()
}

fn default_game_port_range() -> String {
    "1024-65535".to_string()
}

fn default_ipset_mode() -> String {
    "none".to_string()
}

fn default_game_udp_fake() -> String {
    "ACTIVE_GAME_UDP.bin".to_string()
}

fn default_discord_udp_fake() -> String {
    "ACTIVE_DISCORD_UDP.bin".to_string()
}

fn default_youtube_ws_mode() -> String {
    "disabled".to_string()
}

fn default_twitch_1080p_mode() -> String {
    "off".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct GameSettings {
    #[serde(default = "default_game_filter_mode")]
    pub game_filter_mode: String,
    #[serde(default = "default_game_port_range")]
    pub game_filter_tcp_ports: String,
    #[serde(default = "default_game_port_range")]
    pub game_filter_udp_ports: String,
    #[serde(default = "default_ipset_mode")]
    pub ipset_mode: String,
    #[serde(default = "default_game_udp_fake")]
    pub active_game_udp_fake: String,
    #[serde(default = "default_discord_udp_fake")]
    pub active_discord_udp_fake: String,
    #[serde(default = "default_youtube_ws_mode")]
    pub youtube_ws_mode: String,
    #[serde(default)]
    pub enabled_fixes: Vec<String>,
    #[serde(default)]
    pub custom_game_ips: Vec<String>,
    #[serde(default)]
    pub server_ports: std::collections::BTreeMap<String, u16>,
    #[serde(default)]
    pub excluded_processes: Vec<String>,
    #[serde(default)]
    pub manual_tuning: Option<GameTuning>,
    #[serde(default)]
    pub manual_overrides: Vec<String>,
    #[serde(default)]
    pub custom_game_exclude_ips: Vec<String>,
    #[serde(default)]
    pub ipset_entries_count: u32,
    #[serde(default)]
    pub ipset_updated_at: Option<u64>,
    #[serde(default = "default_twitch_1080p_mode")]
    pub twitch_1080p_mode: String,
    #[serde(default)]
    pub twitch_sni_ip: String,
    #[serde(default)]
    pub twitch_sni_active_ip: Option<String>,
    #[serde(default)]
    pub twitch_sni_last_ms: Option<u32>,
    #[serde(default = "default_game_profile")]
    pub game_profile: String,
    #[serde(default)]
    pub geo_services: Vec<String>,
}

fn default_game_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GameTuning {
    pub game_filter_mode: String,
    pub game_filter_udp_ports: String,
    pub ipset_mode: String,
    pub active_game_udp_fake: String,
    pub active_discord_udp_fake: String,
}

impl Default for GameSettings {
    fn default() -> Self {
        Self {
            game_filter_mode: default_game_filter_mode(),
            game_filter_tcp_ports: default_game_port_range(),
            game_filter_udp_ports: default_game_port_range(),
            ipset_mode: default_ipset_mode(),
            active_game_udp_fake: default_game_udp_fake(),
            active_discord_udp_fake: default_discord_udp_fake(),
            youtube_ws_mode: default_youtube_ws_mode(),
            enabled_fixes: Vec::new(),
            custom_game_ips: Vec::new(),
            server_ports: Default::default(),
            excluded_processes: Vec::new(),
            manual_tuning: None,
            manual_overrides: Vec::new(),
            custom_game_exclude_ips: Vec::new(),
            ipset_entries_count: 0,
            ipset_updated_at: None,
            twitch_1080p_mode: default_twitch_1080p_mode(),
            twitch_sni_ip: String::new(),
            twitch_sni_active_ip: None,
            twitch_sni_last_ms: None,
            game_profile: default_game_profile(),
            geo_services: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct TwitchSniProbeResult {
    pub ip: String,
    pub region: String,
    pub ok: bool,
    pub usher_ok: bool,
    pub gql_ok: bool,
    pub ms: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct GameSettingsPatch {
    pub excluded_processes: Option<Vec<String>>,
    pub game_filter_mode: Option<String>,
    pub game_filter_tcp_ports: Option<String>,
    pub game_filter_udp_ports: Option<String>,
    pub ipset_mode: Option<String>,
    pub active_game_udp_fake: Option<String>,
    pub active_discord_udp_fake: Option<String>,
    pub youtube_ws_mode: Option<String>,
    pub enabled_fixes: Option<Vec<String>>,
    pub custom_game_ips: Option<Vec<String>>,
    pub custom_game_exclude_ips: Option<Vec<String>>,
    pub game_profile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct CustomServerProbeResult {
    pub input: String,
    pub host: String,
    pub resolved_ip: Option<String>,
    pub port: u16,
    pub udp_ok: bool,
    pub udp_ms: Option<u32>,
    pub udp_detail: String,
    pub server_name: Option<String>,
    pub server_map: Option<String>,
    pub tcp_ok: bool,
    pub tcp_ms: Option<u32>,
    pub tcp_detail: String,
    pub suggested_cidr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct GameFixPreset {
    pub id: String,
    pub name: String,
    pub games: String,
    pub kind: String,
    pub source: String,
    pub summary: String,
    pub anticheat_note: String,
    pub recommended_game_filter: Option<String>,
    pub recommended_udp_ports: Option<String>,
    pub recommended_ipset_mode: Option<String>,
    pub recommended_udp_fake: Option<String>,
    pub domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct GameProbeItem {
    pub id: String,
    pub group: String,
    pub label: String,
    pub target: String,
    pub kind: String,
    pub ok: bool,
    pub status: Option<u16>,
    pub ms: u32,
    pub failure_stage: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct GameTestReport {
    pub tested_at: u64,
    pub engine: String,
    pub zapret_active: bool,
    pub active_strategy: String,
    pub game_filter_mode: String,
    pub ipset_mode: String,
    pub active_game_udp_fake: String,
    pub winws2_log_ok: Option<bool>,
    pub winws2_profiles: Option<u32>,
    pub ok_count: u32,
    pub total_count: u32,
    pub items: Vec<GameProbeItem>,
}

fn default_tg_proxy_host() -> String {
    "127.0.0.1".to_string()
}

fn default_tg_proxy_port() -> u16 {
    1443
}

fn default_tg_proxy_fallback_cf() -> bool {
    true
}

fn default_tg_proxy_cf_mode() -> String {
    "fallback".to_string()
}

fn default_tg_proxy_media_via_cf() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct TgProxySettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tg_proxy_host")]
    pub host: String,
    #[serde(default = "default_tg_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub secret: String,
    #[serde(default = "default_tg_proxy_fallback_cf")]
    pub fallback_cfproxy: bool,
    #[serde(default)]
    pub custom_cf_domains: Vec<String>,
    #[serde(default = "default_tg_proxy_cf_mode")]
    pub cf_mode: String,
    #[serde(default = "default_tg_proxy_media_via_cf")]
    pub media_via_cf: bool,
    #[serde(default)]
    pub cf_no_secure: bool,
    #[serde(default)]
    pub cf_worker_domains: Vec<String>,
    #[serde(default)]
    pub disable_tcp_fallback: bool,
    #[serde(default = "default_true")]
    pub tele2drive_bridge: bool,
}

impl Default for TgProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            host: default_tg_proxy_host(),
            port: default_tg_proxy_port(),
            secret: String::new(),
            fallback_cfproxy: default_tg_proxy_fallback_cf(),
            custom_cf_domains: Vec::new(),
            cf_mode: default_tg_proxy_cf_mode(),
            media_via_cf: default_tg_proxy_media_via_cf(),
            cf_no_secure: false,
            cf_worker_domains: Vec::new(),
            disable_tcp_fallback: false,
            tele2drive_bridge: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct TgProxySettingsPatch {
    pub enabled: Option<bool>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub secret: Option<String>,
    pub fallback_cfproxy: Option<bool>,
    pub custom_cf_domains: Option<Vec<String>>,
    pub cf_mode: Option<String>,
    pub media_via_cf: Option<bool>,
    pub cf_no_secure: Option<bool>,
    pub cf_worker_domains: Option<Vec<String>>,
    pub disable_tcp_fallback: Option<bool>,
    pub tele2drive_bridge: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct Tele2DriveStatus {
    #[serde(default = "default_tele2drive_state")]
    pub state: String,
    #[serde(default)]
    pub config_path: String,
    #[serde(default)]
    pub listener_ok: bool,
    #[serde(default)]
    pub detail: String,
}

fn default_tele2drive_state() -> String {
    "off".to_string()
}

impl Default for Tele2DriveStatus {
    fn default() -> Self {
        Self {
            state: default_tele2drive_state(),
            config_path: String::new(),
            listener_ok: false,
            detail: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct TgProxyStatus {
    pub running: bool,
    #[serde(default)]
    pub helper_running: bool,
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub tg_link: String,
    pub tme_link: String,
    #[serde(default)]
    pub lan_ip: Option<String>,
    #[serde(default)]
    pub lan_tg_link: Option<String>,
    #[serde(default)]
    pub lan_tme_link: Option<String>,
    pub active_connections: u64,
    pub total_connections: u64,
    pub ws_connections: u64,
    pub cf_connections: u64,
    pub tcp_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_error: Option<String>,
    #[serde(default)]
    pub tele2drive: Tele2DriveStatus,
    pub settings: TgProxySettings,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct TgProxyTestReport {
    pub ok: bool,
    pub dc2_ws_ok: bool,
    pub dc2_ms: Option<u32>,
    pub dc2_detail: String,
    pub dc4_ws_ok: bool,
    pub dc4_ms: Option<u32>,
    pub dc4_detail: String,
    pub cf_ok: bool,
    pub cf_ms: Option<u32>,
    pub cf_domain: Option<String>,
    pub local_listening: bool,
    pub tested_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct CustomEndpointProbeResult {
    pub input: String,
    pub host: String,
    pub port: u16,
    /// `"ip"` for numeric IPv4/IPv6 or `"domain"` for hostnames.
    pub target_kind: String,
    pub resolved_ips: Vec<String>,
    pub ok: bool,
    pub total_ms: u32,
    pub dns_ms: Option<u32>,
    pub tcp_ok: bool,
    pub tcp_ms: Option<u32>,
    pub tcp_detail: String,
    pub tls_ok: Option<bool>,
    pub tls_ms: Option<u32>,
    pub http_status: Option<u16>,
    pub tls_detail: String,
    pub udp_ok: Option<bool>,
    pub udp_ms: Option<u32>,
    pub udp_detail: String,
    pub failure_stage: String,
    pub summary: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AppState {
    pub version: String,
    pub platform: String,
    #[serde(default)]
    pub distro: Option<String>,
    #[serde(default)]
    pub distro_pretty: Option<String>,
    pub revision: u64,
    pub capabilities: Capabilities,
    pub mode: String,
    pub zapret_active: bool,
    #[serde(default = "default_zapret_engine")]
    pub zapret_engine: String,
    pub busy: String,
    pub auto_check: bool,
    pub check_interval_minutes: u32,
    pub auto_strategy: bool,
    pub notifications: bool,
    pub simple_mode: bool,
    pub autostart: bool,
    #[serde(default = "default_true")]
    pub zapret_on_boot: bool,
    #[serde(default)]
    pub startup_vpn_profile: String,
    #[serde(default)]
    pub site_hosts: HashMap<String, Vec<String>>,
    #[serde(default = "default_true")]
    pub auto_fix_sites: bool,
    #[serde(default)]
    pub boot_suppression: Option<BootSuppression>,
    #[serde(default)]
    pub boot_rise_done_boot_id: Option<String>,
    #[serde(default)]
    pub boot_report: Option<BootReport>,
    #[serde(default)]
    pub subscriptions: HashMap<String, SubscriptionMeta>,
    pub start_minimized: bool,
    #[serde(default)]
    pub autostart_report: AutostartReport,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default)]
    pub minimize_to_tray: bool,
    pub next_check_at: Option<u64>,
    pub checked_at: Option<u64>,
    pub active_strategy: String,
    pub undo_available: bool,
    pub monitored_services: Vec<String>,
    pub favorite_services: Vec<String>,
    pub favorite_strategies: Vec<String>,
    #[serde(default)]
    pub favorite_profiles: Vec<String>,
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub watchlist: Vec<WatchEntry>,
    #[serde(default)]
    pub site_fix_decisions: Vec<SiteFixDecision>,
    #[serde(default)]
    pub domain_rules: Vec<DomainRouteRule>,
    pub results: HashMap<String, Vec<ProbeResult>>,
    pub ratings: HashMap<String, StrategyRating>,
    pub scan: ScanProgress,
    pub profiles: Vec<VpnProfileSummary>,
    #[serde(default)]
    pub masque_status: Option<String>,
    pub active_profile: Option<String>,
    pub rules: Vec<AppRouteRule>,
    pub default_route: String,
    #[serde(default)]
    pub combined_rules: Vec<AppRouteRule>,
    #[serde(default = "default_combined_route")]
    pub combined_default_route: String,
    #[serde(default)]
    pub combined_profile: Option<String>,
    #[serde(default)]
    pub combined_pending: bool,
    #[serde(default)]
    pub last_mode: String,
    #[serde(default)]
    pub tunnel_started_at: Option<u64>,
    pub history: Vec<HistoryEntry>,
    pub stability_history: Vec<StabilitySample>,
    pub zapret_install: ZapretInstallStatus,
    pub updates: UpdateStatus,
    pub ui_prefs: UiPrefs,
    pub detected_theme: DetectedTheme,
    pub catalog: Vec<ServiceCatalogItem>,
    pub strategies: Vec<StrategyItem>,
    #[serde(default)]
    pub game_settings: GameSettings,
    #[serde(default)]
    pub game_fixes_catalog: Vec<GameFixPreset>,
    #[serde(default)]
    pub available_fakes: Vec<String>,
    #[serde(default)]
    pub tg_proxy: TgProxyStatus,
}

pub(crate) fn default_combined_route() -> String {
    "zapret".into()
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            version: ZHUB_VERSION.to_string(),
            platform: if cfg!(windows) {
                "windows".to_string()
            } else {
                "linux".to_string()
            },
            distro: None,
            distro_pretty: None,
            revision: 1,
            capabilities: Capabilities::default(),
            mode: "off".to_string(),
            zapret_active: false,
            zapret_engine: "zapret2".to_string(),
            busy: String::new(),
            auto_check: true,
            check_interval_minutes: 60,
            auto_strategy: true,
            notifications: true,
            simple_mode: false,
            autostart: false,
            zapret_on_boot: true,
            startup_vpn_profile: String::new(),
            site_hosts: HashMap::new(),
            auto_fix_sites: true,
            boot_suppression: None,
            boot_rise_done_boot_id: None,
            boot_report: None,
            subscriptions: HashMap::new(),
            start_minimized: false,
            autostart_report: AutostartReport::default(),
            close_to_tray: true,
            minimize_to_tray: false,
            next_check_at: None,
            checked_at: None,
            active_strategy: String::new(),
            undo_available: false,
            monitored_services: vec![
                "youtube".to_string(),
                "discord".to_string(),
                "steam".to_string(),
                "google".to_string(),
                "github".to_string(),
            ],
            favorite_services: vec!["youtube".to_string(), "discord".to_string()],
            favorite_strategies: Vec::new(),
            favorite_profiles: Vec::new(),
            custom_domains: Vec::new(),
            watchlist: Vec::new(),
            site_fix_decisions: Vec::new(),
            domain_rules: Vec::new(),
            results: HashMap::new(),
            ratings: HashMap::new(),
            scan: ScanProgress::default(),
            profiles: Vec::new(),
            masque_status: None,
            active_profile: None,
            rules: Vec::new(),
            default_route: "vpn".to_string(),
            combined_rules: Vec::new(),
            combined_default_route: default_combined_route(),
            combined_profile: None,
            combined_pending: false,
            last_mode: "zapret".into(),
            tunnel_started_at: None,
            history: Vec::new(),
            stability_history: Vec::new(),
            zapret_install: ZapretInstallStatus::default(),
            updates: UpdateStatus::default(),
            ui_prefs: UiPrefs::default(),
            detected_theme: DetectedTheme::default(),
            catalog: Vec::new(),
            strategies: Vec::new(),
            game_settings: GameSettings::default(),
            game_fixes_catalog: Vec::new(),
            available_fakes: Vec::new(),
            tg_proxy: TgProxyStatus::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ImportVpnResult {
    pub added: usize,
    pub rejected: Vec<String>,
    pub state: AppState,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct UpstreamStrategyItem {
    pub filename: String,
    pub name: String,
    pub slug: String,
    pub status: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "snake_case")]
pub struct StrategyUpdateReport {
    pub checked_at: u64,
    pub flowseal_tag: Option<String>,
    pub zapret2_installed: Option<String>,
    pub zapret2_latest: Option<String>,
    pub zapret2_update_available: bool,
    pub zapret1_installed: Option<String>,
    pub zapret1_latest: Option<String>,
    pub zapret1_update_available: bool,
    pub remote_count: usize,
    pub up_to_date_count: usize,
    pub new_presets: Vec<UpstreamStrategyItem>,
    pub updated_presets: Vec<UpstreamStrategyItem>,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StrategySyncOutcome {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub state: AppState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "payload", rename_all = "snake_case")]
pub enum AppEvent {
    StateChanged(Box<AppState>),
    ScanProgress(ScanProgress),
    DownloadProgress(DownloadProgress),
}
