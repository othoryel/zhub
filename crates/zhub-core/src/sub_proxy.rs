use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rand::RngCore;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore, watch};
use url::Url;
use uuid::Uuid;

use crate::{ZhubError, ZhubResult};

pub const DEFAULT_SUB_PROXY_PORT: u16 = 17890;
pub const DEFAULT_CAPTURE_PORT: u16 = 18080;
const CAPTURE_SESSION_TTL_SECS: u64 = 180;
const MAX_EXTRA_HEADERS: usize = 16;
const MAX_HEADER_VALUE_LEN: usize = 256;
const MAX_REDIRECTS: usize = 5;
const UPSTREAM_TIMEOUT_SECS: u64 = 15;
const RESPONSE_CACHE_TTL_SECS: u64 = 15;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_CACHE_ENTRIES: usize = 64;
const MAX_CONCURRENT_CONNS: usize = 64;
const FORWARDED_HEADERS: &[&str] = &[
    "content-type",
    "subscription-userinfo",
    "profile-title",
    "profile-update-interval",
    "support-url",
    "profile-web-page-url",
    "content-disposition",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct SubProxyEntry {
    pub id: String,
    pub name: String,
    pub source_url: String,
    pub source_host: String,
    pub hwid: String,
    pub user_agent: String,
    pub device_os: String,
    pub ver_os: String,
    pub device_model: String,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    pub created_at: u64,
    #[serde(skip)]
    pub request_count: u64,
}

impl Default for SubProxyEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            source_url: String::new(),
            source_host: String::new(),
            hwid: String::new(),
            user_agent: default_user_agent().to_string(),
            device_os: default_device_os().to_string(),
            ver_os: "11".to_string(),
            device_model: "PC".to_string(),
            extra_headers: BTreeMap::new(),
            created_at: 0,
            request_count: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "snake_case")]
pub struct DeviceIdentity {
    pub label: String,
    pub hwid: String,
    pub user_agent: String,
    pub device_os: String,
    pub ver_os: String,
    pub device_model: String,
    pub extra_headers: BTreeMap<String, String>,
    pub captured_at: u64,
    pub source_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct SubProxyConfig {
    pub port: u16,
    pub allow_lan: bool,
    pub entries: Vec<SubProxyEntry>,
    pub spoof_enabled: bool,
    pub spoof_identity: Option<DeviceIdentity>,
}

impl Default for SubProxyConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_SUB_PROXY_PORT,
            allow_lan: false,
            entries: Vec::new(),
            spoof_enabled: false,
            spoof_identity: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SubProxyEntryView {
    pub id: String,
    pub name: String,
    pub source_host: String,
    pub hwid: String,
    pub local_url: String,
    pub lan_url: Option<String>,
    pub created_at: u64,
    pub request_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SubProxyStatus {
    pub running: bool,
    pub port: u16,
    pub allow_lan: bool,
    pub lan_ip: Option<String>,
    pub entries: Vec<SubProxyEntryView>,
    pub spoof_enabled: bool,
    pub spoof_identity: Option<DeviceIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CaptureSessionStatus {
    pub active: bool,
    pub capture_url: Option<String>,
    pub lan_ip: Option<String>,
    pub port: Option<u16>,
    pub expires_at: Option<u64>,
    pub captured: Option<DeviceIdentity>,
    pub last_browser_hit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SubProxyCreateResult {
    pub entry: SubProxyEntryView,
    pub status: SubProxyStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SubProxySyncPayload {
    pub sync_uri: String,
    pub name: String,
    pub hwid: String,
}

#[derive(Debug, Clone)]
struct CachedUpstreamResponse {
    fetched_at: Instant,
    entry_hwid: String,
    entry_url: String,
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

type ResponseCache = Arc<RwLock<HashMap<String, CachedUpstreamResponse>>>;

struct RunningListener {
    port: u16,
    allow_lan: bool,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone, Default)]
struct CaptureRuntimeState {
    active: bool,
    captured: Option<DeviceIdentity>,
    last_browser_hit: Option<String>,
}

struct RunningCapture {
    port: u16,
    lan_ip: String,
    token: String,
    expires_at: u64,
    shutdown_tx: watch::Sender<bool>,
    runtime: Arc<RwLock<CaptureRuntimeState>>,
}

pub struct SubProxyManager {
    config_path: PathBuf,
    config: Arc<RwLock<SubProxyConfig>>,
    load_error: Arc<RwLock<Option<String>>>,
    save_lock: Arc<AsyncMutex<()>>,
    cache: ResponseCache,
    listener: AsyncMutex<Option<RunningListener>>,
    capture: AsyncMutex<Option<RunningCapture>>,
}

fn default_user_agent() -> &'static str {
    if cfg!(windows) {
        "Happ/4.6.0/windows"
    } else {
        "Happ/4.6.0/linux"
    }
}

fn default_device_os() -> &'static str {
    if cfg!(windows) { "Windows" } else { "Linux" }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn generate_random_hwid() -> String {
    Uuid::new_v4().to_string()
}

fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn detect_lan_ipv4() -> Option<String> {
    if let Some(ip) = crate::tg_proxy::detect_lan_ipv4() {
        return Some(ip);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip)
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_link_local()
                && !(ip.octets()[0] == 172 && ip.octets()[1] == 29 && ip.octets()[2] == 209) =>
        {
            Some(ip.to_string())
        }
        _ => None,
    }
}

fn normalize_hwid(custom: Option<String>) -> ZhubResult<String> {
    match custom {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(generate_random_hwid());
            }
            if trimmed.len() > 128
                || trimmed
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(ZhubError::validation(
                    "hwid",
                    "Некорректный HWID: допустимы печатные символы без пробелов (до 128 символов).",
                ));
            }
            Ok(trimmed.to_string())
        }
        None => Ok(generate_random_hwid()),
    }
}

impl SubProxyManager {
    pub fn new(config_path: PathBuf) -> Arc<Self> {
        let (loaded, load_error) = match std::fs::read_to_string(&config_path) {
            Ok(raw) => match serde_json::from_str::<SubProxyConfig>(&raw) {
                Ok(cfg) => (cfg, None),
                Err(err) => (
                    SubProxyConfig::default(),
                    Some(format!("Failed to parse sub_proxies.json: {err}")),
                ),
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                (SubProxyConfig::default(), None)
            }
            Err(err) => (
                SubProxyConfig::default(),
                Some(format!("Failed to read sub_proxies.json: {err}")),
            ),
        };
        Arc::new(Self {
            config_path,
            config: Arc::new(RwLock::new(loaded)),
            load_error: Arc::new(RwLock::new(load_error)),
            save_lock: Arc::new(AsyncMutex::new(())),
            cache: Arc::new(RwLock::new(HashMap::new())),
            listener: AsyncMutex::new(None),
            capture: AsyncMutex::new(None),
        })
    }

    pub async fn has_entries(&self) -> bool {
        !self.config.read().await.entries.is_empty()
    }

    pub async fn resolve_local_sub_url(&self, raw_url: &str) -> (String, Option<u16>) {
        if let Ok(parsed) = reqwest::Url::parse(raw_url.trim()) {
            let is_local_sub = parsed.scheme() == "http"
                && parsed.host_str() == Some("127.0.0.1")
                && parsed.path().starts_with("/sub/");
            if is_local_sub {
                let entry_id = parsed.path().trim_start_matches("/sub/").trim_end_matches('/');
                let has_entry = !entry_id.is_empty()
                    && self
                        .config
                        .read()
                        .await
                        .entries
                        .iter()
                        .any(|e| e.id == entry_id);
                if has_entry {
                    if let Ok(port) = self.ensure_running().await {
                        return (format!("http://127.0.0.1:{port}/sub/{entry_id}"), Some(port));
                    }
                }
            }
        }
        (raw_url.to_string(), self.active_port().await)
    }

    async fn mutate_and_save_config<F>(&self, mutate: F) -> ZhubResult<()>
    where
        F: FnOnce(&mut SubProxyConfig) -> ZhubResult<()>,
    {
        let _save_guard = self.save_lock.lock().await;
        if self.load_error.read().await.is_some() {
            let path = self.config_path.clone();
            let reload = tokio::task::spawn_blocking(move || match std::fs::read_to_string(&path) {
                Ok(raw) => serde_json::from_str::<SubProxyConfig>(&raw)
                    .map(Some)
                    .map_err(|e| ZhubError::Config(format!("Failed to parse sub_proxies.json: {e}"))),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(ZhubError::Config(format!(
                    "Cannot read sub_proxies.json (refusing to overwrite): {err}"
                ))),
            })
            .await
            .map_err(|e| ZhubError::Platform(format!("sub_proxy reload task failed: {e}")))??;
            if let Some(cfg) = reload {
                *self.config.write().await = cfg;
            }
            *self.load_error.write().await = None;
        }
        let mut next = self.config.read().await.clone();
        mutate(&mut next)?;
        let save_path = self.config_path.clone();
        let to_write = next.clone();
        tokio::task::spawn_blocking(move || save_config_sync(&save_path, &to_write))
            .await
            .map_err(|e| ZhubError::Platform(format!("sub_proxy save task failed: {e}")))??;
        *self.config.write().await = next;
        Ok(())
    }

    pub async fn ensure_running(&self) -> ZhubResult<u16> {
        let mut guard = self.listener.lock().await;
        let (desired_port, allow_lan, has_entries) = {
            let cfg = self.config.read().await;
            let port = if cfg.port == 0 {
                DEFAULT_SUB_PROXY_PORT
            } else {
                cfg.port
            };
            (port, cfg.allow_lan, !cfg.entries.is_empty())
        };

        if !has_entries {
            if let Some(running) = guard.take() {
                let _ = running.shutdown_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_millis(500), running.join_handle).await;
            }
            return Ok(desired_port);
        }

        if let Some(running) = guard.as_ref() {
            if running.allow_lan == allow_lan {
                return Ok(running.port);
            }
        }

        if let Some(old) = guard.take() {
            let _ = old.shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_millis(500), old.join_handle).await;
        }

        let bind_host = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
        let listener = bind_first_available(bind_host, desired_port).await?;
        let actual_port = listener.local_addr()?.port();
        // External clients keep the issued URL across restarts.
        if actual_port != desired_port {
            self.mutate_and_save_config(|cfg| {
                cfg.port = actual_port;
                Ok(())
            }).await?;
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let config_arc = Arc::clone(&self.config);
        let cache_arc = Arc::clone(&self.cache);

        let join_handle = tokio::spawn(async move {
            run_accept_loop(listener, config_arc, cache_arc, shutdown_rx).await;
        });

        *guard = Some(RunningListener {
            port: actual_port,
            allow_lan,
            shutdown_tx,
            join_handle,
        });

        Ok(actual_port)
    }

    pub async fn status(&self) -> SubProxyStatus {
        let _ = self.ensure_running().await;
        let cfg = self.config.read().await.clone();
        let guard = self.listener.lock().await;
        let (running, port) = match guard.as_ref() {
            Some(l) => (true, l.port),
            None => (
                false,
                if cfg.port == 0 {
                    DEFAULT_SUB_PROXY_PORT
                } else {
                    cfg.port
                },
            ),
        };
        drop(guard);

        let lan_ip = if cfg.allow_lan {
            detect_lan_ipv4()
        } else {
            None
        };
        let entries = cfg
            .entries
            .iter()
            .map(|e| entry_to_view(e, port, lan_ip.as_deref()))
            .collect();

        SubProxyStatus {
            running,
            port,
            allow_lan: cfg.allow_lan,
            lan_ip,
            entries,
            spoof_enabled: cfg.spoof_enabled,
            spoof_identity: cfg.spoof_identity,
        }
    }

    pub async fn active_port(&self) -> Option<u16> {
        let guard = self.listener.lock().await;
        guard.as_ref().map(|l| l.port)
    }

    pub async fn active_spoof_identity(&self) -> Option<DeviceIdentity> {
        let cfg = self.config.read().await;
        if !cfg.spoof_enabled {
            return None;
        }
        cfg.spoof_identity
            .as_ref()
            .filter(|id| !id.hwid.trim().is_empty() || !id.user_agent.trim().is_empty())
            .cloned()
    }

    pub async fn set_spoof_identity(
        &self,
        raw: DeviceIdentity,
        enabled: bool,
    ) -> ZhubResult<SubProxyStatus> {
        let mut id = sanitize_device_identity(raw)?;
        if id.hwid.is_empty() && id.user_agent.is_empty() {
            return Err(ZhubError::validation(
                "hwid",
                "Укажите хотя бы HWID или User-Agent устройства.",
            ));
        }
        if id.label.is_empty() {
            id.label = build_identity_label(&id);
        }
        if id.captured_at == 0 {
            id.captured_at = now_unix_secs();
        }
        self.mutate_and_save_config(|cfg| {
            cfg.spoof_identity = Some(id);
            cfg.spoof_enabled = enabled;
            Ok(())
        })
        .await?;
        Ok(self.status().await)
    }

    pub async fn set_spoof_enabled(&self, enabled: bool) -> ZhubResult<SubProxyStatus> {
        self.mutate_and_save_config(|cfg| {
            if enabled && cfg.spoof_identity.is_none() {
                return Err(ZhubError::validation(
                    "spoof_enabled",
                    "Сначала захватите отпечаток телефона или введите HWID вручную.",
                ));
            }
            cfg.spoof_enabled = enabled;
            Ok(())
        })
        .await?;
        Ok(self.status().await)
    }

    pub async fn clear_spoof_identity(&self) -> ZhubResult<SubProxyStatus> {
        self.mutate_and_save_config(|cfg| {
            cfg.spoof_identity = None;
            cfg.spoof_enabled = false;
            Ok(())
        })
        .await?;
        Ok(self.status().await)
    }

    pub async fn start_capture(&self) -> ZhubResult<CaptureSessionStatus> {
        if self.load_error.read().await.is_some() {
            return Err(ZhubError::Config("Cannot capture while subscription settings are unreadable".into()));
        }
        let lan_ip = detect_lan_ipv4().ok_or_else(|| {
            ZhubError::validation(
                "lan_ip",
                "Не удалось определить локальный Wi-Fi / LAN IP этого ПК. Подключите ПК к домашней сети.",
            )
        })?;

        let mut guard = self.capture.lock().await;
        if let Some(old) = guard.take() {
            let _ = old.shutdown_tx.send(true);
        }

        let listener = bind_first_available("0.0.0.0", DEFAULT_CAPTURE_PORT).await?;
        let actual_port = listener.local_addr()?.port();
        let token = generate_token();
        let expires_at = now_unix_secs().saturating_add(CAPTURE_SESSION_TTL_SECS);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let runtime = Arc::new(RwLock::new(CaptureRuntimeState {
            active: true,
            captured: None,
            last_browser_hit: None,
        }));

        let config_arc = Arc::clone(&self.config);
        let save_lock_arc = Arc::clone(&self.save_lock);
        let config_path = self.config_path.clone();
        let runtime_clone = Arc::clone(&runtime);
        let token_clone = token.clone();
        let shutdown_tx_clone = shutdown_tx.clone();

        tokio::spawn(async move {
            run_capture_loop(
                listener,
                token_clone,
                config_arc,
                save_lock_arc,
                config_path,
                runtime_clone,
                shutdown_tx_clone,
                shutdown_rx,
            )
            .await;
        });

        let capture_url = format!("http://{lan_ip}:{actual_port}/capture/{token}");
        *guard = Some(RunningCapture {
            port: actual_port,
            lan_ip: lan_ip.clone(),
            token,
            expires_at,
            shutdown_tx,
            runtime,
        });

        Ok(CaptureSessionStatus {
            active: true,
            capture_url: Some(capture_url),
            lan_ip: Some(lan_ip),
            port: Some(actual_port),
            expires_at: Some(expires_at),
            captured: None,
            last_browser_hit: None,
        })
    }

    pub async fn capture_status(&self) -> CaptureSessionStatus {
        let mut guard = self.capture.lock().await;
        let Some(cap) = guard.as_ref() else {
            return CaptureSessionStatus {
                active: false,
                capture_url: None,
                lan_ip: None,
                port: None,
                expires_at: None,
                captured: None,
                last_browser_hit: None,
            };
        };

        let rt = cap.runtime.read().await.clone();
        let expired = now_unix_secs() >= cap.expires_at;
        if expired && rt.active {
            let _ = cap.shutdown_tx.send(true);
        }
        let still_active = rt.active && !expired && rt.captured.is_none();
        let status = CaptureSessionStatus {
            active: still_active,
            capture_url: still_active
                .then(|| format!("http://{}:{}/capture/{}", cap.lan_ip, cap.port, cap.token)),
            lan_ip: Some(cap.lan_ip.clone()),
            port: Some(cap.port),
            expires_at: Some(cap.expires_at),
            captured: rt.captured.clone(),
            last_browser_hit: rt.last_browser_hit.clone(),
        };
        if !still_active && expired && rt.captured.is_none() {
            *guard = None;
        }
        status
    }

    pub async fn stop_capture(&self) -> CaptureSessionStatus {
        let mut guard = self.capture.lock().await;
        if let Some(old) = guard.take() {
            let _ = old.shutdown_tx.send(true);
            let mut rt = old.runtime.write().await;
            rt.active = false;
        }
        CaptureSessionStatus {
            active: false,
            capture_url: None,
            lan_ip: None,
            port: None,
            expires_at: None,
            captured: None,
            last_browser_hit: None,
        }
    }

    pub async fn create_proxy(
        &self,
        raw_url: String,
        custom_hwid: Option<String>,
        custom_name: Option<String>,
    ) -> ZhubResult<SubProxyCreateResult> {
        let unwrapped = crate::vpn::unwrap_subscription_url(&raw_url)?;
        let parsed = Url::parse(&unwrapped)
            .map_err(|e| ZhubError::validation("url", format!("Некорректная ссылка подписки: {e}")))?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(ZhubError::validation(
                "url",
                "Поддерживаются только HTTPS-подписки (или deeplink happ://add/..., v2raytun://..., hiddify://..., sub://...).",
            ));
        }
        validate_upstream_url_host(&parsed)
            .map_err(|msg| ZhubError::validation("url", msg))?;

        let host = parsed.host_str().unwrap_or("subscription").to_string();
        let requested_hwid_trimmed = custom_hwid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let hwid = normalize_hwid(custom_hwid)?;
        let name = custom_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.clone());

        let (user_agent, device_os, ver_os, device_model, extra_headers) = {
            let cfg = self.config.read().await;
            let matched_spoof = cfg.spoof_identity.as_ref().filter(|ident| {
                requested_hwid_trimmed
                    .as_deref()
                    .map(|req| !ident.hwid.is_empty() && req.eq_ignore_ascii_case(&ident.hwid))
                    .unwrap_or(cfg.spoof_enabled)
            });
            if let Some(ident) = matched_spoof {
                (
                    if ident.user_agent.trim().is_empty() {
                        default_user_agent().to_string()
                    } else {
                        ident.user_agent.clone()
                    },
                    if ident.device_os.trim().is_empty() {
                        default_device_os().to_string()
                    } else {
                        ident.device_os.clone()
                    },
                    if ident.ver_os.trim().is_empty() {
                        "11".to_string()
                    } else {
                        ident.ver_os.clone()
                    },
                    if ident.device_model.trim().is_empty() {
                        "PC".to_string()
                    } else {
                        ident.device_model.clone()
                    },
                    ident.extra_headers.clone(),
                )
            } else {
                (
                    default_user_agent().to_string(),
                    default_device_os().to_string(),
                    "11".to_string(),
                    "PC".to_string(),
                    BTreeMap::new(),
                )
            }
        };

        let entry = SubProxyEntry {
            id: generate_token(),
            name,
            source_url: unwrapped,
            source_host: host,
            hwid,
            user_agent,
            device_os,
            ver_os,
            device_model,
            extra_headers,
            created_at: now_unix_secs(),
            request_count: 0,
        };
        let created_id = entry.id.clone();

        self.mutate_and_save_config(|cfg| {
            cfg.entries.insert(0, entry);
            Ok(())
        })
        .await?;

        self.ensure_running().await?;
        let status = self.status().await;
        let view = status
            .entries
            .iter()
            .find(|e| e.id == created_id)
            .cloned()
            .ok_or_else(|| ZhubError::Io(std::io::Error::other("created proxy entry missing")))?;

        Ok(SubProxyCreateResult {
            entry: view,
            status,
        })
    }

    pub async fn update_hwid(
        &self,
        id: String,
        custom_hwid: Option<String>,
    ) -> ZhubResult<SubProxyStatus> {
        let new_hwid = normalize_hwid(custom_hwid)?;
        let id_for_mut = id.clone();
        self.mutate_and_save_config(|cfg| {
            let entry = cfg
                .entries
                .iter_mut()
                .find(|e| e.id == id_for_mut)
                .ok_or_else(|| ZhubError::validation("id", "Прокси-ссылка не найдена."))?;
            entry.hwid = new_hwid;
            Ok(())
        })
        .await?;
        self.cache.write().await.remove(&id);
        Ok(self.status().await)
    }

    pub async fn delete_proxy(&self, id: String) -> ZhubResult<SubProxyStatus> {
        let id_for_mut = id.clone();
        self.mutate_and_save_config(|cfg| {
            let before = cfg.entries.len();
            cfg.entries.retain(|e| e.id != id_for_mut);
            if cfg.entries.len() == before {
                return Err(ZhubError::validation("id", "Прокси-ссылка не найдена."));
            }
            Ok(())
        })
        .await?;
        self.cache.write().await.remove(&id);
        Ok(self.status().await)
    }

    pub async fn set_allow_lan(&self, allow_lan: bool) -> ZhubResult<SubProxyStatus> {
        self.mutate_and_save_config(|cfg| {
            cfg.allow_lan = allow_lan;
            Ok(())
        })
        .await?;
        self.ensure_running().await?;
        Ok(self.status().await)
    }

    pub async fn sync_payload(&self, id: String) -> ZhubResult<SubProxySyncPayload> {
        let entry = {
            let cfg = self.config.read().await;
            cfg.entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| ZhubError::validation("id", "Прокси-ссылка не найдена."))?
        };
        let compact = serde_json::json!({
            "v": 1,
            "n": entry.name,
            "u": entry.source_url,
            "h": entry.hwid,
            "ua": entry.user_agent,
            "os": entry.device_os,
            "vo": entry.ver_os,
            "dm": entry.device_model,
        });
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&compact)?);
        Ok(SubProxySyncPayload {
            sync_uri: format!("zhub-sync://v1?data={encoded}"),
            name: entry.name,
            hwid: entry.hwid,
        })
    }
}

fn entry_to_view(entry: &SubProxyEntry, port: u16, lan_ip: Option<&str>) -> SubProxyEntryView {
    SubProxyEntryView {
        id: entry.id.clone(),
        name: entry.name.clone(),
        source_host: entry.source_host.clone(),
        hwid: entry.hwid.clone(),
        local_url: format!("http://127.0.0.1:{port}/sub/{}", entry.id),
        lan_url: lan_ip.map(|ip| format!("http://{ip}:{port}/sub/{}", entry.id)),
        created_at: entry.created_at,
        request_count: entry.request_count,
    }
}

async fn bind_first_available(host: &str, preferred_port: u16) -> ZhubResult<TcpListener> {
    let mut ports: Vec<u16> = Vec::with_capacity(11);
    ports.push(preferred_port);
    for offset in 1..10 {
        ports.push(preferred_port.saturating_add(offset));
    }
    ports.push(0);

    let mut last_err = None;
    for port in ports {
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| ZhubError::Io(std::io::Error::other(format!("invalid bind address: {e}"))))?;
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e) => last_err = Some(e),
        }
    }
    Err(ZhubError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::other("failed to bind local subscription proxy")
    })))
}

async fn run_accept_loop(
    listener: TcpListener,
    config: Arc<RwLock<SubProxyConfig>>,
    cache: ResponseCache,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let cfg = Arc::clone(&config);
                        let cache_arc = Arc::clone(&cache);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_connection(stream, peer, cfg, cache_arc).await;
                        });
                    }
                    Err(e) => {
                        tracing::debug!("sub_proxy accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn validate_request_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    let parsed = Url::parse(&format!("http://{trimmed}/")).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    Some(match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

async fn read_bounded_http_line(
    reader: &mut BufReader<tokio::net::tcp::ReadHalf<'_>>,
    max_bytes: usize,
    timeout: Duration,
) -> std::io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    let fut = async {
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if buf.len() + take > max_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP line exceeds limit",
                    ));
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let take = available.len();
            if buf.len() + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP line exceeds limit",
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(take);
        }
        if buf.is_empty() {
            Ok(None)
        } else {
            Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP line read timed out",
        )),
    }
}

fn build_browser_sub_helper_html(name: &str, sub_url: &str) -> String {
    let safe_name = html_escape(name);
    let safe_url = html_escape(sub_url);
    let js_url = serde_json::to_string(sub_url)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    format!(
        "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{safe_name} — ZHub</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0e0f12;color:#f4f4f5;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}}main{{width:100%;max-width:420px;background:#17181d;border:1px solid #2b2d36;border-radius:16px;padding:22px;box-sizing:border-box}}h1{{font-size:18px;margin:0 0 6px}}p{{font-size:13.5px;color:#a8aab8;margin:0 0 16px;line-height:1.5}}.btns{{display:flex;flex-direction:column;gap:10px;margin-bottom:14px}}a,button{{display:block;width:100%;text-align:center;text-decoration:none;font-size:14px;font-weight:600;padding:11px 14px;border-radius:10px;box-sizing:border-box;cursor:pointer;border:1px solid #2e313d;background:#22242c;color:#f4f4f5}}a.primary{{background:#38bdf8;border-color:#38bdf8;color:#08121a}}code{{display:block;font-size:11.5px;word-break:break-all;background:#101116;border:1px solid #262832;border-radius:8px;padding:10px;color:#cbd5e1;margin-bottom:12px}}.hint{{font-size:12px;color:#8b8e9e;margin-top:10px}}</style></head><body><main><h1>{safe_name}</h1><p>Выберите VPN-клиент, чтобы добавить подписку с автообновлением по домашнему Wi-Fi:</p><div class=\"btns\"><a class=\"primary\" href=\"happ://add/{safe_url}\">Открыть в Happ</a><a href=\"v2raytun://import/{safe_url}\">Открыть в V2RayTun</a><a href=\"hiddify://import/{safe_url}\">Открыть в Hiddify</a><button type=\"button\" id=\"copyBtn\">Скопировать ссылку</button></div><code>{safe_url}</code><p class=\"hint\">После добавления VPN работает везде (включая мобильный интернет). Список серверов обновляется автоматически, когда телефон снова в домашнем Wi-Fi при включённом ПК.</p></main><script>const u={js_url};document.getElementById('copyBtn').addEventListener('click',async function(){{try{{await navigator.clipboard.writeText(u);this.textContent='Скопировано!';}}catch(_){{const ta=document.createElement('textarea');ta.value=u;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();this.textContent='Скопировано!';}}}});</script></body></html>"
    )
}

fn is_allowed_lan_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_lan_peer(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Arc<RwLock<SubProxyConfig>>,
    cache: ResponseCache,
) -> std::io::Result<()> {
    let local_port = stream
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(DEFAULT_SUB_PROXY_PORT);
    let (read_half, mut write_half) = stream.split();
    if !is_allowed_lan_peer(peer.ip()) {
        return write_plain_response(&mut write_half, 403, "Forbidden", "Forbidden").await;
    }
    let mut reader = BufReader::new(read_half);

    let request_line = match read_bounded_http_line(&mut reader, MAX_HTTP_LINE_BYTES, Duration::from_secs(5)).await {
        Ok(Some(line)) => line,
        _ => return Ok(()),
    };

    // Parse key incoming headers (bounded) for browser helper detection.
    let mut req_ua = String::new();
    let mut req_hwid = String::new();
    let mut req_accept = String::new();
    let mut req_host = String::new();
    for _ in 0..64 {
        match read_bounded_http_line(&mut reader, MAX_HTTP_LINE_BYTES, Duration::from_secs(2)).await {
            Ok(None) => break,
            Ok(Some(header_line)) if header_line == "\r\n" || header_line == "\n" => break,
            Ok(Some(header_line)) => {
                if let Some((k, v)) = header_line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = sanitize_header_val(v);
                    match key.as_str() {
                        "user-agent" => req_ua = val,
                        "x-hwid" | "hwid" | "x-hiddify-hwid" if req_hwid.is_empty() => {
                            req_hwid = val;
                        }
                        "accept" => req_accept = val,
                        "host" => req_host = val,
                        _ => {}
                    }
                }
            }
            Err(_) => return Ok(()),
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("");
    if method != "GET" && method != "HEAD" {
        return write_plain_response(&mut write_half, 405, "Method Not Allowed", "Method Not Allowed").await;
    }

    let (raw_route, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let path = raw_route.trim_end_matches('/');
    let Some(token) = path.strip_prefix("/sub/").filter(|t| !t.is_empty() && !t.contains('/')) else {
        return write_plain_response(&mut write_half, 404, "Not Found", "Not Found").await;
    };

    let entry = {
        let cfg = config.read().await;
        cfg.entries.iter().find(|e| ct_str_eq(&e.id, token)).cloned()
    };

    let Some(entry) = entry else {
        return write_plain_response(&mut write_half, 404, "Not Found", "Subscription proxy not found").await;
    };

    let wants_raw = query.split('&').any(|p| p == "raw=1");
    let accept_html = req_accept.to_ascii_lowercase().contains("text/html");
    if method == "GET"
        && !wants_raw
        && accept_html
        && is_likely_browser_without_hwid(&req_hwid, &req_ua)
    {
        let allow_lan = config.read().await.allow_lan;
        let lan_ip = if allow_lan { detect_lan_ipv4() } else { None };
        let candidate_host = validate_request_host(&req_host);
        let is_allowed_host = candidate_host.as_deref().is_some_and(|h| {
            let bare = if let Some(rest) = h.strip_prefix('[') {
                rest.split_once(']').map(|(ip, _)| ip).unwrap_or(h)
            } else {
                h.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(h)
            };
            matches!(bare, "127.0.0.1" | "localhost" | "::1")
                || (allow_lan
                    && (lan_ip.as_deref().is_some_and(|lan| bare == lan)
                        || bare
                            .parse::<std::net::Ipv4Addr>()
                            .is_ok_and(|ip| ip.is_private() || ip.is_link_local())))
        });
        let host = if is_allowed_host {
            candidate_host.unwrap_or_else(|| format!("127.0.0.1:{local_port}"))
        } else if let Some(lan) = lan_ip {
            format!("{lan}:{local_port}")
        } else {
            format!("127.0.0.1:{local_port}")
        };
        let sub_url = format!("http://{host}/sub/{token}");
        let html = build_browser_sub_helper_html(&entry.name, &sub_url);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        write_half.write_all(resp.as_bytes()).await?;
        write_half.flush().await?;
        return Ok(());
    }

    // Serve fresh 15s cache so HEAD + GET preflights (Hiddify / V2RayTun) hit upstream only once.
    // Match both HWID and upstream URL so a concurrent HWID update never serves stale data.
    let cached = {
        let guard = cache.read().await;
        guard
            .get(token)
            .filter(|c| {
                c.fetched_at.elapsed() < Duration::from_secs(RESPONSE_CACHE_TTL_SECS)
                    && c.entry_hwid == entry.hwid
                    && c.entry_url == entry.source_url
            })
            .cloned()
    };

    let upstream_result = match cached {
        Some(c) => Ok((c.status_code, c.reason, c.headers, c.body)),
        None => match fetch_upstream(&entry).await {
            Ok((status_code, reason, headers, body)) => {
                if (200..300).contains(&status_code) {
                    let still_matches = {
                        let cfg = config.read().await;
                        cfg.entries.iter().any(|e| {
                            ct_str_eq(&e.id, token)
                                && e.hwid == entry.hwid
                                && e.source_url == entry.source_url
                        })
                    };
                    if still_matches {
                        let mut guard = cache.write().await;
                        let ttl = Duration::from_secs(RESPONSE_CACHE_TTL_SECS);
                        guard.retain(|_, v| v.fetched_at.elapsed() < ttl);
                        if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(token) {
                            if let Some(oldest_key) = guard
                                .iter()
                                .min_by_key(|(_, v)| v.fetched_at)
                                .map(|(k, _)| k.clone())
                            {
                                guard.remove(&oldest_key);
                            }
                        }
                        guard.insert(
                            token.to_string(),
                            CachedUpstreamResponse {
                                fetched_at: Instant::now(),
                                entry_hwid: entry.hwid.clone(),
                                entry_url: entry.source_url.clone(),
                                status_code,
                                reason: reason.clone(),
                                headers: headers.clone(),
                                body: body.clone(),
                            },
                        );
                    }
                }
                Ok((status_code, reason, headers, body))
            }
            Err(msg) => Err(msg),
        },
    };

    match upstream_result {
        Ok((status_code, reason, headers, body)) => {
            if method == "GET" {
                let mut cfg = config.write().await;
                if let Some(e) = cfg.entries.iter_mut().find(|e| e.id == token) {
                    e.request_count = e.request_count.saturating_add(1);
                }
            }
            let mut head = format!("HTTP/1.1 {status_code} {reason}\r\n");
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body.len()
            ));
            write_half.write_all(head.as_bytes()).await?;
            if method != "HEAD" {
                write_half.write_all(&body).await?;
            }
            write_half.flush().await?;
            Ok(())
        }
        Err(msg) => {
            write_plain_response(&mut write_half, 502, "Bad Gateway", &msg).await
        }
    }
}

fn sanitize_header_val(raw: &str) -> String {
    raw.chars()
        .filter(|c| *c != '\r' && *c != '\n' && !c.is_control())
        .take(MAX_HEADER_VALUE_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_device_identity(raw: DeviceIdentity) -> ZhubResult<DeviceIdentity> {
    let hwid = raw.hwid.trim();
    if !hwid.is_empty()
        && (hwid.len() > 128 || hwid.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err(ZhubError::validation(
            "hwid",
            "Некорректный HWID: допустимы печатные символы без пробелов (до 128 символов).",
        ));
    }

    let mut extra_headers = BTreeMap::new();
    for (k, v) in raw.extra_headers {
        let key = k.trim().to_ascii_lowercase();
        let val = sanitize_header_val(&v);
        if key.starts_with("x-")
            && key.len() <= 64
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !matches!(
                key.as_str(),
                "x-hwid" | "x-device-os" | "x-ver-os" | "x-device-model" | "x-real-ip" | "x-requested-with"
            )
            && !key.starts_with("x-forwarded-")
            && !val.is_empty()
            && extra_headers.len() < MAX_EXTRA_HEADERS
        {
            extra_headers.insert(key, val);
        }
    }

    Ok(DeviceIdentity {
        label: sanitize_header_val(&raw.label),
        hwid: hwid.to_string(),
        user_agent: sanitize_header_val(&raw.user_agent),
        device_os: sanitize_header_val(&raw.device_os),
        ver_os: sanitize_header_val(&raw.ver_os),
        device_model: sanitize_header_val(&raw.device_model),
        extra_headers,
        captured_at: raw.captured_at,
        source_ip: raw.source_ip.map(|s| sanitize_header_val(&s)).filter(|s| !s.is_empty()),
    })
}

fn build_identity_label(id: &DeviceIdentity) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !id.device_model.is_empty() {
        parts.push(id.device_model.clone());
    }
    if !id.device_os.is_empty() {
        if !id.ver_os.is_empty() {
            parts.push(format!("{} {}", id.device_os, id.ver_os));
        } else {
            parts.push(id.device_os.clone());
        }
    }
    if !id.user_agent.is_empty() {
        let app = id
            .user_agent
            .split(['/', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if !app.is_empty() && app != "Mozilla" {
            parts.push(app.to_string());
        }
    }
    if parts.is_empty() {
        "Телефон".to_string()
    } else {
        parts.join(" · ")
    }
}

fn is_likely_browser_without_hwid(hwid: &str, user_agent: &str) -> bool {
    if !hwid.is_empty() {
        return false;
    }
    let ua_lower = user_agent.to_ascii_lowercase();
    let known_vpn = [
        "happ",
        "hiddify",
        "v2ray",
        "streisand",
        "shadowrocket",
        "clash",
        "sing-box",
        "singbox",
        "nekobox",
        "nekoray",
        "karing",
        "foxray",
        "flclash",
        "mihomo",
        "stash",
        "loon",
        "quantumult",
        "surge",
        "amnezia",
        "zhub",
        "dart/",
        "flutter",
        "okhttp",
        "cfnetwork",
    ];
    if known_vpn.iter().any(|k| ua_lower.contains(k)) {
        return false;
    }
    ua_lower.contains("mozilla/5.0")
        && (ua_lower.contains("safari/")
            || ua_lower.contains("chrome/")
            || ua_lower.contains("firefox/")
            || ua_lower.contains("edg/"))
}

fn save_config_sync(path: &Path, cfg: &SubProxyConfig) -> ZhubResult<()> {
    let json = serde_json::to_string_pretty(cfg)?;
    crate::platform::atomic_write_bytes(path, json.as_bytes(), true)?;
    Ok(())
}

async fn run_capture_loop(
    listener: TcpListener,
    token: String,
    config: Arc<RwLock<SubProxyConfig>>,
    save_lock: Arc<AsyncMutex<()>>,
    config_path: PathBuf,
    runtime: Arc<RwLock<CaptureRuntimeState>>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let deadline = tokio::time::sleep(Duration::from_secs(CAPTURE_SESSION_TTL_SECS));
    tokio::pin!(deadline);

    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            _ = &mut deadline => {
                let mut rt = runtime.write().await;
                rt.active = false;
                break;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    let mut rt = runtime.write().await;
                    rt.active = false;
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let tok = token.clone();
                        let cfg = Arc::clone(&config);
                        let sl = Arc::clone(&save_lock);
                        let cfg_path = config_path.clone();
                        let rt = Arc::clone(&runtime);
                        let tx = shutdown_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_capture_connection(stream, peer, &tok, cfg, sl, cfg_path, rt, tx).await;
                        });
                    }
                    Err(e) => {
                        tracing::debug!("sub_proxy capture accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

async fn handle_capture_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    expected_token: &str,
    config: Arc<RwLock<SubProxyConfig>>,
    save_lock: Arc<AsyncMutex<()>>,
    config_path: PathBuf,
    runtime: Arc<RwLock<CaptureRuntimeState>>,
    shutdown_tx: watch::Sender<bool>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.split();
    if !is_allowed_lan_peer(peer.ip()) {
        return write_plain_response(&mut write_half, 403, "Forbidden", "Forbidden").await;
    }
    let mut reader = BufReader::new(read_half);

    let request_line = match read_bounded_http_line(&mut reader, MAX_HTTP_LINE_BYTES, Duration::from_secs(5)).await {
        Ok(Some(line)) => line,
        _ => return Ok(()),
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    for _ in 0..64 {
        match read_bounded_http_line(&mut reader, MAX_HTTP_LINE_BYTES, Duration::from_secs(2)).await {
            Ok(None) => break,
            Ok(Some(header_line)) if header_line == "\r\n" || header_line == "\n" => break,
            Ok(Some(header_line)) => {
                if let Some((k, v)) = header_line.split_once(':') {
                    headers.push((k.trim().to_ascii_lowercase(), sanitize_header_val(v)));
                }
            }
            Err(_) => return Ok(()),
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("");
    if method != "GET" && method != "HEAD" {
        return write_plain_response(&mut write_half, 405, "Method Not Allowed", "Method Not Allowed").await;
    }

    let path = raw_path.split('?').next().unwrap_or("").trim_end_matches('/');
    let expected_path = format!("/capture/{expected_token}");
    if !ct_str_eq(path, &expected_path) {
        return write_plain_response(&mut write_half, 404, "Not Found", "Not Found").await;
    }

    let mut hwid = String::new();
    let mut user_agent = String::new();
    let mut device_os = String::new();
    let mut ver_os = String::new();
    let mut device_model = String::new();
    let mut extra_headers = BTreeMap::new();

    for (k, v) in headers {
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "x-hwid" => hwid = v,
            "hwid" | "x-hiddify-hwid" | "device-id" if hwid.is_empty() => hwid = v,
            "user-agent" => user_agent = v,
            "x-device-os" => device_os = v,
            "x-ver-os" => ver_os = v,
            "x-device-model" => device_model = v,
            other
                if other.starts_with("x-")
                    && !other.starts_with("x-forwarded-")
                    && other != "x-real-ip"
                    && other != "x-requested-with"
                    && extra_headers.len() < MAX_EXTRA_HEADERS =>
            {
                extra_headers.insert(other.to_string(), v);
            }
            _ => {}
        }
    }

    // Valid minimal placeholder subscription so Hiddify / V2RayTun / Happ all accept the capture cleanly.
    const CAPTURE_OK_BODY: &str = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?encryption=none&security=none&type=tcp#ZHub-OK-DeleteMe\n";

    // Clients like Hiddify and V2RayTun often send a HEAD preflight without x-hwid before GET.
    // Reply 200 OK with subscription headers without shutting down the capture server so the GET arrives.
    if method == "HEAD" && hwid.is_empty() {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nProfile-Title: base64:Wkh1YiBPSyAoZGVsZXRlIG1lKQ==\r\nSubscription-Userinfo: upload=0; download=0; total=1073741824; expire=0\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            CAPTURE_OK_BODY.len()
        );
        write_half.write_all(resp.as_bytes()).await?;
        write_half.flush().await?;
        return Ok(());
    }

    if is_likely_browser_without_hwid(&hwid, &user_agent) {
        {
            let mut rt = runtime.write().await;
            rt.last_browser_hit = Some(user_agent);
        }
        let html = "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ZHub</title><style>body{font-family:system-ui,sans-serif;background:#111113;color:#f4f4f5;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}main{max-width:420px;background:#1a1a1e;border:1px solid #2e2e36;border-radius:14px;padding:20px;line-height:1.5}h1{font-size:18px;margin:0 0 8px}p{font-size:14px;color:#b4b4be;margin:0}</style></head><body><main><h1>Откройте в VPN-клиенте</h1><p>Браузер не передаёт HWID телефона. Отсканируйте этот QR-код внутри приложения Happ, V2RayTun или Hiddify — ZHub продолжает ждать.</p></main></body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            html.len(),
            if method == "HEAD" { "" } else { html }
        );
        write_half.write_all(resp.as_bytes()).await?;
        write_half.flush().await?;
        return Ok(());
    }

    let mut id = DeviceIdentity {
        label: String::new(),
        hwid,
        user_agent,
        device_os,
        ver_os,
        device_model,
        extra_headers,
        captured_at: now_unix_secs(),
        source_ip: Some(peer.ip().to_string()),
    };
    id.label = build_identity_label(&id);

    // Serialize config persistence via save_lock without holding config.write() across
    // blocking disk I/O so concurrent /sub/{token} readers are never stalled.
    let mut rt = runtime.write().await;
    if !rt.active || *shutdown_tx.borrow() {
        drop(rt);
        let body = "Capture session is no longer active";
        let resp = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            body.len(),
            if method == "HEAD" { "" } else { body }
        );
        let _ = write_half.write_all(resp.as_bytes()).await;
        let _ = write_half.flush().await;
        return Ok(());
    }
    let save_res = {
        let _save_guard = save_lock.lock().await;
        let mut next_cfg = config.read().await.clone();
        next_cfg.spoof_identity = Some(id.clone());
        next_cfg.spoof_enabled = true;
        let to_write = next_cfg.clone();
        let save_path = config_path.clone();
        let res = tokio::task::spawn_blocking(move || save_config_sync(&save_path, &to_write))
            .await
            .map_err(|e| ZhubError::Platform(format!("capture save task failed: {e}")))
            .and_then(|r| r);
        if res.is_ok() {
            *config.write().await = next_cfg;
        }
        res
    };
    if let Err(err) = save_res {
        drop(rt);
        tracing::warn!("sub_proxy: failed to persist captured identity: {err}");
        let body = "Failed to save captured device profile";
        let resp = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            body.len(),
            if method == "HEAD" { "" } else { body }
        );
        let _ = write_half.write_all(resp.as_bytes()).await;
        let _ = write_half.flush().await;
        return Err(std::io::Error::other(err.to_string()));
    }
    rt.captured = Some(id);
    rt.active = false;
    rt.last_browser_hit = None;
    drop(rt);

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nProfile-Title: base64:Wkh1YiBPSyAoZGVsZXRlIG1lKQ==\r\nSubscription-Userinfo: upload=0; download=0; total=1073741824; expire=0\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        CAPTURE_OK_BODY.len(),
        if method == "HEAD" { "" } else { CAPTURE_OK_BODY }
    );
    write_half.write_all(resp.as_bytes()).await?;
    write_half.flush().await?;
    let _ = shutdown_tx.send(true);
    Ok(())
}

fn is_disallowed_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (a == 100 && (b & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
                || (a == 192 && b == 0 && c == 0) // IETF protocol assignments 192.0.0.0/24
                || (a == 198 && (b == 18 || b == 19)) // Benchmarking 198.18.0.0/15
                || a >= 240 // Reserved 240.0.0.0/4
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_upstream_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // Unique local fc00::/7
                || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation 2001:db8::/32
        }
    }
}

fn validate_upstream_url_host(url: &Url) -> Result<(), String> {
    if url.scheme() != "https" {
        return Err("upstream URL must use HTTPS".to_string());
    }
    let Some(host_str) = url.host_str() else {
        return Err("upstream URL is missing host".to_string());
    };
    let lower = host_str.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
    {
        return Err("local or private upstream hosts are not allowed".to_string());
    }
    match url.host() {
        Some(url::Host::Ipv4(v4)) if is_disallowed_upstream_ip(IpAddr::V4(v4)) => {
            Err("private or loopback IP upstream is not allowed".to_string())
        }
        Some(url::Host::Ipv6(v6)) if is_disallowed_upstream_ip(IpAddr::V6(v6)) => {
            Err("private or loopback IP upstream is not allowed".to_string())
        }
        _ => Ok(()),
    }
}

async fn validate_upstream_resolved_ips(url: &Url) -> Result<(), String> {
    validate_upstream_url_host(url)?;
    let host = url
        .host_str()
        .ok_or_else(|| "upstream URL is missing host".to_string())?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("failed to resolve upstream host: {e}"))?;
    for addr in addrs {
        if is_disallowed_upstream_ip(addr.ip()) {
            return Err("upstream host resolved to a private or loopback IP".to_string());
        }
    }
    Ok(())
}

pub(crate) fn is_disallowed_upstream_ip_pub(ip: IpAddr) -> bool {
    is_disallowed_upstream_ip(ip)
}

pub(crate) fn validate_upstream_url_host_pub(url: &Url) -> Result<(), String> {
    validate_upstream_url_host(url)
}

pub(crate) struct SafeUpstreamResolver;

impl reqwest::dns::Resolve for SafeUpstreamResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .collect();
            if addrs.is_empty() {
                let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "upstream host resolved to no addresses",
                ));
                return Err(err);
            }
            for addr in &addrs {
                if is_disallowed_upstream_ip(addr.ip()) {
                    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "upstream or redirect host resolved to a private or loopback IP",
                    ));
                    return Err(err);
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn shared_upstream_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> =
        std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::init_crypto_provider();
            reqwest::Client::builder()
                .timeout(Duration::from_secs(UPSTREAM_TIMEOUT_SECS))
                .redirect(Policy::none())
                .dns_resolver(Arc::new(SafeUpstreamResolver))
                .build()
                .map_err(|e| format!("HTTP client error: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(|h| h.to_ascii_lowercase())
            == b.host_str().map(|h| h.to_ascii_lowercase())
        && a.port_or_known_default() == b.port_or_known_default()
}

async fn fetch_upstream(
    entry: &SubProxyEntry,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>), String> {
    crate::init_crypto_provider();
    let initial_url =
        Url::parse(&entry.source_url).map_err(|e| format!("invalid upstream URL: {e}"))?;
    validate_upstream_resolved_ips(&initial_url).await?;

    let client = shared_upstream_client()?;
    let mut current_url = initial_url.clone();
    let mut send_custom_headers = true;
    let mut resp = None;

    for hop in 0..=MAX_REDIRECTS {
        let mut req = client
            .get(current_url.clone())
            .header("User-Agent", &entry.user_agent)
            .header("Accept", "*/*");

        if send_custom_headers {
            req = req
                .header("x-hwid", &entry.hwid)
                .header("x-device-os", &entry.device_os)
                .header("x-ver-os", &entry.ver_os)
                .header("x-device-model", &entry.device_model);

            for (k, v) in &entry.extra_headers {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "user-agent"
                        | "accept"
                        | "host"
                        | "x-hwid"
                        | "x-device-os"
                        | "x-ver-os"
                        | "x-device-model"
                ) {
                    continue;
                }
                req = req.header(k.as_str(), v.as_str());
            }
        }

        let r = req
            .send()
            .await
            .map_err(|e| format!("upstream fetch failed: {}", e.without_url()))?;

        if r.status().is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err("too many redirects".to_string());
            }
            let Some(loc) = r.headers().get(reqwest::header::LOCATION) else {
                resp = Some(r);
                break;
            };
            let loc_str = loc
                .to_str()
                .map_err(|_| "invalid redirect Location header".to_string())?;
            let next_url = current_url
                .join(loc_str)
                .map_err(|e| format!("invalid redirect URL: {e}"))?;
            validate_upstream_resolved_ips(&next_url).await?;
            if !same_origin(&initial_url, &next_url) {
                send_custom_headers = false;
            }
            current_url = next_url;
            continue;
        }

        resp = Some(r);
        break;
    }

    let mut resp = resp.ok_or_else(|| "upstream fetch returned no response".to_string())?;

    let status = resp.status();
    let status_code = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("OK").to_string();

    let mut forwarded = Vec::new();
    for &name in FORWARDED_HEADERS {
        if let Some(val) = resp.headers().get(name) {
            if let Ok(s) = val.to_str() {
                forwarded.push((name.to_string(), sanitize_header_val(s)));
            }
        }
    }
    if !forwarded.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
        forwarded.push(("content-type".to_string(), "text/plain; charset=utf-8".to_string()));
    }
    if !forwarded.iter().any(|(k, _)| k.eq_ignore_ascii_case("profile-title"))
        && !entry.name.trim().is_empty()
    {
        let encoded_title = base64::engine::general_purpose::STANDARD.encode(entry.name.trim().as_bytes());
        forwarded.push(("profile-title".to_string(), format!("base64:{encoded_title}")));
    }

    if resp.content_length().is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return Err("upstream subscription exceeds 4 MiB limit".to_string());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed to read upstream body: {}", e.without_url()))?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err("upstream subscription exceeds 4 MiB limit".to_string());
        }
        body.extend_from_slice(&chunk);
    }

    Ok((status_code, reason, forwarded, body))
}

async fn write_plain_response(
    write_half: &mut tokio::net::tcp::WriteHalf<'_>,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    write_half.write_all(resp.as_bytes()).await?;
    write_half.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_hwid_generates_uuid_when_empty() {
        let h1 = normalize_hwid(None).unwrap();
        let h2 = normalize_hwid(Some("   ".to_string())).unwrap();
        assert_eq!(h1.len(), 36);
        assert_eq!(h2.len(), 36);
        assert_ne!(h1, h2);
    }

    #[test]
    fn normalize_hwid_rejects_whitespace_and_control() {
        assert!(normalize_hwid(Some("abc def".to_string())).is_err());
        assert!(normalize_hwid(Some("abc\r\ndef".to_string())).is_err());
        assert_eq!(
            normalize_hwid(Some("  my-custom-hwid-123  ".to_string())).unwrap(),
            "my-custom-hwid-123"
        );
    }

    #[tokio::test]
    async fn sub_proxy_create_and_delete_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = SubProxyManager::new(dir.path().join("sub_proxies.json"));

        let created = mgr
            .create_proxy(
                "happ://add/https://sub.example.com/sub/secret".to_string(),
                None,
                Some("My VPN".to_string()),
            )
            .await
            .unwrap();
        assert_eq!(created.entry.name, "My VPN");
        assert_eq!(created.entry.source_host, "sub.example.com");
        assert_eq!(created.entry.hwid.len(), 36);
        assert!(created.entry.local_url.starts_with("http://127.0.0.1:"));
        assert!(created.status.running);
        assert_eq!(created.status.entries.len(), 1);

        let updated = mgr
            .update_hwid(created.entry.id.clone(), Some("fixed-hwid-42".to_string()))
            .await
            .unwrap();
        assert_eq!(updated.entries[0].hwid, "fixed-hwid-42");

        let after_del = mgr.delete_proxy(created.entry.id).await.unwrap();
        assert!(after_del.entries.is_empty());
        assert!(!after_del.running);
    }

    #[tokio::test]
    async fn capture_session_intercepts_vpn_headers_and_ignores_browser() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = SubProxyManager::new(dir.path().join("sub_proxies.json"));

        let session = mgr.start_capture().await.unwrap();
        assert!(session.active);
        let port = session.port.unwrap();
        let url = session.capture_url.unwrap();
        let path = url.split(&format!(":{port}")).nth(1).unwrap().to_string();

        // 1. Mobile browser hit without x-hwid should NOT complete capture.
        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("text/html"));
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mid = mgr.capture_status().await;
        assert!(mid.active);
        assert!(mid.captured.is_none());
        assert!(mid.last_browser_hit.is_some());

        // 2. Real VPN client hit with x-hwid should complete capture and enable spoof.
        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: Happ/4.6.0/ios\r\nx-hwid: phone-hwid-999\r\nx-device-os: iOS\r\nx-ver-os: 18.2\r\nx-device-model: iPhone16,2\r\nx-app-version: 4.6.0\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200 OK"));
            assert!(!resp.contains("Profile-Update-Interval"));
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let done = mgr.capture_status().await;
        assert!(!done.active);
        let cap = done.captured.expect("captured identity");
        assert_eq!(cap.hwid, "phone-hwid-999");
        assert_eq!(cap.user_agent, "Happ/4.6.0/ios");
        assert_eq!(cap.device_os, "iOS");
        assert_eq!(cap.ver_os, "18.2");
        assert_eq!(cap.device_model, "iPhone16,2");
        assert_eq!(cap.extra_headers.get("x-app-version").map(String::as_str), Some("4.6.0"));

        let active_id = mgr.active_spoof_identity().await.expect("active spoof");
        assert_eq!(active_id.hwid, "phone-hwid-999");

        let disabled = mgr.set_spoof_enabled(false).await.unwrap();
        assert!(!disabled.spoof_enabled);
        assert!(mgr.active_spoof_identity().await.is_none());

        let cleared = mgr.clear_spoof_identity().await.unwrap();
        assert!(cleared.spoof_identity.is_none());
        assert!(!cleared.spoof_enabled);
    }

    #[test]
    fn ssrf_validator_blocks_private_and_loopback_hosts() {
        for blocked in [
            "https://127.0.0.1/sub",
            "https://localhost/sub",
            "https://192.168.1.1/sub",
            "https://10.0.0.5/sub",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/sub",
            "https://router.local/sub",
            "http://example.com/sub",
        ] {
            let u = Url::parse(blocked).unwrap();
            assert!(
                validate_upstream_url_host(&u).is_err(),
                "expected blocked upstream: {blocked}"
            );
        }
        let ok_url = Url::parse("https://sub.example.com/path").unwrap();
        assert!(validate_upstream_url_host(&ok_url).is_ok());
    }

    #[tokio::test]
    async fn allow_lan_toggle_preserves_port_without_race() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = SubProxyManager::new(dir.path().join("sub_proxies.json"));
        let free_port = {
            let probe = TcpListener::bind("0.0.0.0:0").await.unwrap();
            probe.local_addr().unwrap().port()
        };
        mgr.config.write().await.port = free_port;

        let created = mgr
            .create_proxy(
                "https://sub.example.com/sub/port-test".to_string(),
                None,
                Some("Port Test".to_string()),
            )
            .await
            .unwrap();
        let initial_port = created.status.port;
        assert_eq!(initial_port, free_port);
        assert!(created.status.running);
        assert!(!created.status.allow_lan);

        let lan_on = mgr.set_allow_lan(true).await.unwrap();
        assert!(lan_on.running);
        assert!(lan_on.allow_lan);
        assert_eq!(lan_on.port, initial_port);

        let lan_off = mgr.set_allow_lan(false).await.unwrap();
        assert!(lan_off.running);
        assert!(!lan_off.allow_lan);
        assert_eq!(lan_off.port, initial_port);

        let _ = mgr.delete_proxy(created.entry.id).await.unwrap();
    }

    #[tokio::test]
    async fn sub_proxy_browser_helper_and_trailing_slash() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = SubProxyManager::new(dir.path().join("sub_proxies.json"));
        let free_port = {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap().port()
        };
        mgr.config.write().await.port = free_port;

        let created = mgr
            .create_proxy(
                "https://sub.example.com/sub/browser-test".to_string(),
                None,
                Some("My <VPN>".to_string()),
            )
            .await
            .unwrap();
        let port = created.status.port;
        let id = created.entry.id.clone();

        // With allow_lan = false, a non-loopback LAN Host header must fall back to 127.0.0.1.
        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
            let req = format!(
                "GET /sub/{id}/ HTTP/1.1\r\nHost: 192.168.1.50:{port}\r\nAccept: text/html,application/xhtml+xml\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200 OK"));
            assert!(resp.contains(&format!("happ://add/http://127.0.0.1:{port}/sub/{id}")));
            assert!(!resp.contains("192.168.1.50"));
        }

        // With allow_lan = true, browser GET with trailing slash returns HTML helper using the LAN host.
        mgr.set_allow_lan(true).await.unwrap();
        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
            let req = format!(
                "GET /sub/{id}/ HTTP/1.1\r\nHost: 192.168.1.50:{port}\r\nAccept: text/html,application/xhtml+xml\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200 OK"));
            assert!(resp.contains("text/html"));
            assert!(resp.contains("My &lt;VPN&gt;"));
            assert!(resp.contains(&format!("happ://add/http://192.168.1.50:{port}/sub/{id}")));
            assert!(resp.contains(&format!("v2raytun://import/http://192.168.1.50:{port}/sub/{id}")));
            assert!(resp.contains(&format!("hiddify://import/http://192.168.1.50:{port}/sub/{id}")));
        }

        // Pre-seed fresh cache and verify HEAD + GET both serve from cache, counting only GET.
        {
            let mut guard = mgr.cache.write().await;
            guard.insert(
                id.clone(),
                CachedUpstreamResponse {
                    fetched_at: Instant::now(),
                    entry_hwid: created.entry.hwid.clone(),
                    entry_url: "https://sub.example.com/sub/browser-test".to_string(),
                    status_code: 200,
                    reason: "OK".to_string(),
                    headers: vec![("content-type".to_string(), "text/plain; charset=utf-8".to_string())],
                    body: b"vless://test@example.com:443#Node1\n".to_vec(),
                },
            );
        }
        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
            let req = format!(
                "HEAD /sub/{id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: Hiddify/2.5.7\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200 OK"));
            assert!(!resp.contains("vless://test"));
        }
        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
            let req = format!(
                "GET /sub/{id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: Happ/4.6.0/ios\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200 OK"));
            assert!(resp.contains("vless://test@example.com:443#Node1"));
        }
        let st = mgr.status().await;
        assert_eq!(st.entries[0].request_count, 1);

        // Updating HWID invalidates cached response.
        let _ = mgr.update_hwid(id.clone(), Some("new-hwid-777".to_string())).await.unwrap();
        assert!(!mgr.cache.read().await.contains_key(&id));

        let _ = mgr.delete_proxy(id).await.unwrap();
    }

    #[test]
    fn validate_request_host_accepts_valid_and_rejects_injection() {
        assert_eq!(validate_request_host("192.168.1.50:18080").as_deref(), Some("192.168.1.50:18080"));
        assert_eq!(validate_request_host("example.com").as_deref(), Some("example.com"));
        assert_eq!(validate_request_host("[::1]:8080").as_deref(), Some("[::1]:8080"));

        for bad in [
            "",
            "   ",
            "user@evil.com",
            "user:pass@evil.com",
            "evil.com/sub",
            "evil.com?x=1",
            "evil.com#frag",
            "evil.com\r\nX-Injected: 1",
            &"a".repeat(260),
        ] {
            assert_eq!(validate_request_host(bad), None, "expected rejected host: {bad:?}");
        }
    }

    #[test]
    fn browser_helper_html_escapes_script_breakout() {
        let payload = "http://127.0.0.1:18080/sub/id</script><img src=x onerror=alert(1)>&a=1";
        let html = build_browser_sub_helper_html("Test <Name>", payload);
        assert!(html.contains("Test &lt;Name&gt;"));
        assert!(html.contains("\\u003c/script\\u003e"));
        assert!(html.contains("\\u0026a=1"));
        // Only the real closing </script> tag at the end of the page should exist.
        assert_eq!(html.matches("</script>").count(), 1);
    }

    #[tokio::test]
    async fn read_bounded_http_line_enforces_max_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /ok HTTP/1.1\r\n").await.unwrap();
            let oversized = format!("X-Big: {}\r\n", "A".repeat(256));
            s.write_all(oversized.as_bytes()).await.unwrap();
        });

        let (mut server, _) = listener.accept().await.unwrap();
        let (read_half, _) = server.split();
        let mut reader = BufReader::new(read_half);

        let first = read_bounded_http_line(&mut reader, 64, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(first.as_deref(), Some("GET /ok HTTP/1.1\r\n"));

        let err = read_bounded_http_line(&mut reader, 64, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = client.await;
    }

    #[tokio::test]
    async fn capture_connection_rejects_after_cancel_without_mutating_config() {
        use tokio::io::AsyncReadExt;
        let dir = std::env::temp_dir().join(format!(
            "zhub-capture-cancel-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("sub_proxy.json");
        let config = Arc::new(RwLock::new(SubProxyConfig::default()));
        let runtime = Arc::new(RwLock::new(CaptureRuntimeState {
            active: false,
            captured: None,
            last_browser_hit: None,
        }));
        let (shutdown_tx, _shutdown_rx) = watch::channel(true);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(
                b"GET /capture/tok123 HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: HiddifyNext/2.0\r\nx-hwid: abc-123\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).into_owned()
        });

        let (stream, peer) = listener.accept().await.unwrap();
        let save_lock = Arc::new(AsyncMutex::new(()));
        handle_capture_connection(
            stream,
            peer,
            "tok123",
            Arc::clone(&config),
            save_lock,
            cfg_path.clone(),
            Arc::clone(&runtime),
            shutdown_tx,
        )
        .await
        .unwrap();

        let resp = client.await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 409 Conflict"), "got: {resp}");
        assert!(config.read().await.spoof_identity.is_none());
        assert!(!cfg_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_token_has_128_bit_entropy() {
        let tok = generate_token();
        assert_eq!(tok.len(), 32);
        assert!(tok.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(tok, generate_token());
    }

    #[test]
    fn same_origin_strips_headers_on_cross_origin_redirect() {
        let a = Url::parse("https://sub.example.com/path").unwrap();
        let b = Url::parse("https://sub.example.com:443/next").unwrap();
        let c = Url::parse("https://other.example.com/next").unwrap();
        assert!(same_origin(&a, &b));
        assert!(!same_origin(&a, &c));
    }

    #[test]
    fn cached_upstream_response_is_rejected_when_hwid_or_url_changes() {
        let mut cache = HashMap::new();
        cache.insert(
            "tok1".to_string(),
            CachedUpstreamResponse {
                fetched_at: Instant::now(),
                entry_hwid: "hwid-old".to_string(),
                entry_url: "https://example.com/sub".to_string(),
                status_code: 200,
                reason: "OK".to_string(),
                headers: vec![],
                body: b"old-body".to_vec(),
            },
        );
        let lookup = |hwid: &str, url: &str| {
            cache
                .get("tok1")
                .filter(|c| {
                    c.fetched_at.elapsed() < Duration::from_secs(RESPONSE_CACHE_TTL_SECS)
                        && c.entry_hwid == hwid
                        && c.entry_url == url
                })
                .map(|c| c.body.as_slice())
        };
        assert_eq!(lookup("hwid-old", "https://example.com/sub"), Some(b"old-body".as_slice()));
        assert_eq!(lookup("hwid-new", "https://example.com/sub"), None);
        assert_eq!(lookup("hwid-old", "https://example.com/other"), None);
    }

    #[tokio::test]
    async fn fallback_port_survives_restart() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("proxy.json");
        let mgr = SubProxyManager::new(p.clone());
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = busy.local_addr().unwrap().port();
        mgr.config.write().await.port = port;
        let created = mgr
            .create_proxy("https://sub.example.com/sub/test".into(), None, None)
            .await
            .unwrap();
        let served = created.status.port;
        assert_ne!(served, port);
        drop(busy);
        let running = mgr.listener.lock().await.take().unwrap();
        running.shutdown_tx.send(true).unwrap();
        running.join_handle.await.unwrap();
        drop(mgr);
        let reopened = SubProxyManager::new(p);
        let next = reopened.status().await;
        assert_eq!(next.entries[0].id, created.entry.id);

        assert_eq!(next.port, served);
    }
}
