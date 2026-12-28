use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zhub_core::types::AppState;

pub const DEFAULT_DISCORD_CLIENT_ID: &str = "1585841920775692401";
pub const ZHUB_GITHUB_URL: &str = "https://github.com/othoryel/zhub";

const OP_HANDSHAKE: u32 = 0;
const OP_FRAME: u32 = 1;
const OP_CLOSE: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct DiscordRpcConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_client_id")]
    pub client_id: String,
    #[serde(default)]
    pub show_strategy: bool,
    #[serde(default)]
    pub show_vpn: bool,
    #[serde(default = "default_true")]
    pub show_connection_status: bool,
    #[serde(default = "default_true")]
    pub show_timer: bool,
    #[serde(default = "default_large_image")]
    pub large_image: String,
}

fn default_true() -> bool {
    true
}

fn default_client_id() -> String {
    DEFAULT_DISCORD_CLIENT_ID.to_string()
}

fn default_large_image() -> String {
    "zhub".to_string()
}

impl Default for DiscordRpcConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            client_id: default_client_id(),
            show_strategy: false,
            show_vpn: false,
            show_connection_status: true,
            show_timer: true,
            large_image: default_large_image(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiscordRpcStatus {
    pub config: DiscordRpcConfig,
    pub connected: bool,
    pub last_error: Option<String>,
    pub details: String,
    pub state_line: String,
}

#[cfg(windows)]
type IpcSocket = std::fs::File;

#[cfg(unix)]
type IpcSocket = std::os::unix::net::UnixStream;

/// Lightweight metadata lock: never held across blocking IPC I/O so UI status
/// queries and config saves never stall if Discord's named pipe hangs.
struct RpcMeta {
    config: DiscordRpcConfig,
    config_path: PathBuf,
    connected: bool,
    last_error: Option<String>,
    persistence_error: Option<String>,
    last_details: String,
    last_state_line: String,
    confirmed_payload_key: String,
    last_sync_at: Option<Instant>,
}

/// Exclusive IPC transport state, held only by background sync/disconnect calls.
struct RpcIo {
    socket: Option<IpcSocket>,
    connected_client_id: String,
    last_attempt: Option<Instant>,
    last_payload_key: String,
    last_activity_sent: Option<Instant>,
    session_start: u64,
    nonce: u64,
}

struct InFlightGuard<'a>(&'a AtomicBool);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct DiscordRpcManager {
    meta: Mutex<RpcMeta>,
    io: Mutex<RpcIo>,
    desired_state: Mutex<Option<AppState>>,
    sync_in_flight: AtomicBool,
    pending_sync: AtomicBool,
    force_sync: AtomicBool,
}

impl DiscordRpcManager {
    pub fn new(config_dir: PathBuf) -> Self {
        let config_path = config_dir.join("discord_rpc.json");
        let mut config = match std::fs::read_to_string(&config_path) {
            Ok(raw) => match serde_json::from_str::<DiscordRpcConfig>(&raw) {
                Ok(parsed) => parsed,
                Err(_) => DiscordRpcConfig {
                    enabled: false,
                    ..Default::default()
                },
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => DiscordRpcConfig::default(),
            Err(_) => DiscordRpcConfig {
                enabled: false,
                ..Default::default()
            },
        };
        if config.client_id.trim().is_empty() {
            config.client_id = default_client_id();
        }
        if config.large_image.trim().is_empty() || config.large_image == "zhub_logo" {
            config.large_image = default_large_image();
        }

        let now = unix_now();
        Self {
            meta: Mutex::new(RpcMeta {
                config,
                config_path,
                connected: false,
                last_error: None,
                persistence_error: None,
                last_details: String::new(),
                last_state_line: String::new(),
                confirmed_payload_key: String::new(),
                last_sync_at: None,
            }),
            io: Mutex::new(RpcIo {
                socket: None,
                connected_client_id: String::new(),
                last_attempt: None,
                last_payload_key: String::new(),
                last_activity_sent: None,
                session_start: now,
                nonce: 1,
            }),
            desired_state: Mutex::new(None),
            sync_in_flight: AtomicBool::new(false),
            pending_sync: AtomicBool::new(false),
            force_sync: AtomicBool::new(false),
        }
    }

    pub fn should_poll_sync(&self, app_state: &AppState) -> bool {
        let meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        if !meta.config.enabled
            && !meta.connected
            && !self.pending_sync.load(Ordering::Acquire)
            && !self.force_sync.load(Ordering::Acquire)
        {
            return false;
        }
        if self.pending_sync.load(Ordering::Acquire) || self.force_sync.load(Ordering::Acquire) {
            return true;
        }
        if !meta.config.enabled && meta.connected {
            return true;
        }
        if !meta.connected || meta.last_error.is_some() {
            return meta
                .last_sync_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
        }
        let key = build_payload_key(&meta.config, app_state);
        if meta.confirmed_payload_key != key {
            return true;
        }
        // Periodic keepalive detects Discord restarts even when ZHub mode stays unchanged.
        meta.last_sync_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
    }

    pub fn status(&self, app_state: Option<&AppState>) -> DiscordRpcStatus {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = app_state {
            let (details, state_line) = format_presence(&meta.config, st);
            meta.last_details = details;
            meta.last_state_line = state_line;
        }
        DiscordRpcStatus {
            config: meta.config.clone(),
            connected: meta.connected,
            last_error: meta.last_error.clone().or_else(|| meta.persistence_error.clone()),
            details: meta.last_details.clone(),
            state_line: meta.last_state_line.clone(),
        }
    }

    pub fn update_config(
        &self,
        mut next: DiscordRpcConfig,
        app_state: Option<&AppState>,
    ) -> Result<DiscordRpcStatus, String> {
        next.client_id = next.client_id.trim().to_string();
        if next.client_id.is_empty() {
            next.client_id = default_client_id();
        }
        next.large_image = next.large_image.trim().to_string();
        if next.large_image.is_empty() || next.large_image == "zhub_logo" {
            next.large_image = default_large_image();
        }

        let en = app_state.is_some_and(|st| st.ui_prefs.language == "en");
        let (client_changed, config_path) = {
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            let changed = meta.config.client_id != next.client_id;
            meta.config = next.clone();
            if let Some(st) = app_state {
                let (details, state_line) = format_presence(&meta.config, st);
                meta.last_details = details;
                meta.last_state_line = state_line;
            }
            meta.confirmed_payload_key.clear();
            meta.last_sync_at = None;
            if !next.enabled {
                meta.connected = false;
                meta.last_error = None;
            } else if changed {
                meta.connected = false;
            }
            (changed, meta.config_path.clone())
        };

        if let Some(st) = app_state {
            *self.desired_state.lock().unwrap_or_else(|e| e.into_inner()) = Some(st.clone());
        }

        // Apply the stop/change immediately in memory/IPC even if disk persistence fails.
        if let Ok(mut io) = self.io.try_lock() {
            self.pending_sync.store(false, Ordering::Release);
            self.force_sync.store(false, Ordering::Release);
            if !next.enabled || client_changed {
                io.close_socket();
                let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
                meta.connected = false;
                meta.confirmed_payload_key.clear();
            }
            io.last_attempt = None;
            io.last_payload_key.clear();
            io.last_activity_sent = None;
            if let Some(st) = app_state {
                self.sync_with_io(&mut io, st, true);
            }
        } else {
            self.force_sync.store(true, Ordering::Release);
            self.pending_sync.store(true, Ordering::Release);
        }

        let save_res = serde_json::to_string_pretty(&next)
            .map_err(|e| e.to_string())
            .and_then(|json| {
                zhub_core::platform::atomic_write_bytes(&config_path, json.as_bytes(), false)
                    .map_err(|e| e.to_string())
            });
        if let Err(err) = save_res {
            let msg = if !next.enabled {
                if en {
                    format!(
                        "Discord RPC stopped for this session, but failed to save settings ({err}). It may re-enable after restart."
                    )
                } else {
                    format!(
                        "Публикация в Discord остановлена до перезапуска, но не удалось сохранить настройки ({err})."
                    )
                }
            } else if en {
                format!("Failed to save Discord RPC settings ({err})")
            } else {
                format!("Не удалось сохранить настройки Discord RPC ({err})")
            };
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            meta.persistence_error = Some(msg.clone());
            return Err(msg);
        }

        {
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            meta.persistence_error = None;
        }

        Ok(self.status(app_state))
    }

    pub fn sync_state(&self, app_state: &AppState) {
        *self.desired_state.lock().unwrap_or_else(|e| e.into_inner()) = Some(app_state.clone());

        if self
            .sync_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.pending_sync.store(true, Ordering::Release);
            return;
        }
        let _guard = InFlightGuard(&self.sync_in_flight);
        let Ok(mut io) = self.io.try_lock() else {
            self.pending_sync.store(true, Ordering::Release);
            return;
        };
        loop {
            let force = self.force_sync.swap(false, Ordering::AcqRel);
            self.pending_sync.store(false, Ordering::Release);
            let target = self
                .desired_state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_else(|| app_state.clone());
            self.sync_with_io(&mut io, &target, force);
            if !self.pending_sync.load(Ordering::Acquire)
                && !self.force_sync.load(Ordering::Acquire)
            {
                break;
            }
        }
    }

    pub fn disconnect(&self) {
        if let Ok(mut io) = self.io.try_lock() {
            io.close_socket();
        }
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.connected = false;
    }

    fn sync_with_io(&self, io: &mut RpcIo, app_state: &AppState, force: bool) {
        let (config, details, state_line) = {
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            let (details, state_line) = format_presence(&meta.config, app_state);
            meta.last_details = details.clone();
            meta.last_state_line = state_line.clone();
            (meta.config.clone(), details, state_line)
        };

        let en = app_state.ui_prefs.language == "en";

        if !config.enabled {
            if io.socket.is_some() {
                io.close_socket();
            }
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            meta.connected = false;
            meta.last_error = None;
            return;
        }

        let client_id = config.client_id.trim().to_string();
        if client_id.is_empty()
            || !client_id.chars().all(|c| c.is_ascii_digit())
            || !(17..=22).contains(&client_id.len())
        {
            if io.socket.is_some() {
                io.close_socket();
            }
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            meta.connected = false;
            meta.last_sync_at = Some(Instant::now());
            meta.last_error = Some(if en {
                "Enter a valid Discord Application ID (17-22 digits)".to_string()
            } else {
                "Укажите корректный Discord Application ID (17–22 цифр)".to_string()
            });
            return;
        }

        // Connect if disconnected (retry at most once every 5s unless forced)
        if io.socket.is_none() || io.connected_client_id != client_id {
            if !force {
                if let Some(prev) = io.last_attempt {
                    if prev.elapsed() < Duration::from_secs(5) {
                        return;
                    }
                }
            }
            io.last_attempt = Some(Instant::now());
            io.close_socket();

            match connect_and_handshake(&client_id) {
                Ok(sock) => {
                    io.socket = Some(sock);
                    io.connected_client_id = client_id;
                    io.session_start = unix_now();
                    io.last_payload_key.clear();
                    let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
                    meta.connected = true;
                    meta.last_error = None;
                }
                Err(err) => {
                    let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
                    meta.connected = false;
                    meta.last_sync_at = Some(Instant::now());
                    meta.last_error = Some(if en {
                        format!("Discord not detected ({err})")
                    } else {
                        format!("Discord не найден ({err})")
                    });
                    return;
                }
            }
        }

        let large_text = if en {
            "Best Zapret & VPN Manager"
        } else {
            "Лучший менеджер Zapret и VPN"
        };

        let payload_key = build_payload_key(&config, app_state);
        if !force
            && io.last_payload_key == payload_key
            && io
                .last_activity_sent
                .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
        {
            return;
        }

        let mut activity = serde_json::json!({
            "type": 0,
            "assets": {
                "large_image": config.large_image,
                "large_text": large_text,
                "large_url": ZHUB_GITHUB_URL,
            },
            "buttons": [
                {
                    "label": "GitHub",
                    "url": ZHUB_GITHUB_URL
                }
            ]
        });
        set_activity_text(&mut activity, &details, &state_line);
        if config.show_timer {
            activity["timestamps"] = serde_json::json!({
                "start": io.session_start
            });
        }

        let req = serde_json::json!({
            "cmd": "SET_ACTIVITY",
            "args": {
                "pid": std::process::id(),
                "activity": activity
            },
            "nonce": format!("zhub-{}", io.nonce)
        });
        io.nonce = io.nonce.wrapping_add(1);

        if let Some(sock) = io.socket.as_mut() {
            match write_frame(sock, OP_FRAME, &req).and_then(|_| read_frame(sock)) {
                Ok((op, resp)) => {
                    if op == OP_CLOSE
                        || resp.get("evt").and_then(|v| v.as_str()) == Some("ERROR")
                    {
                        let msg = resp
                            .get("data")
                            .and_then(|d| d.get("message"))
                            .or_else(|| resp.get("message"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("Discord rejected activity update")
                            .to_string();
                        if op == OP_CLOSE {
                            io.socket = None;
                            io.connected_client_id.clear();
                        }
                        io.last_payload_key.clear();
                        io.last_activity_sent = None;
                        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
                        meta.connected = io.socket.is_some();
                        meta.confirmed_payload_key.clear();
                        meta.last_sync_at = Some(Instant::now());
                        meta.last_error = Some(msg);
                    } else {
                        io.last_payload_key = payload_key.clone();
                        io.last_activity_sent = Some(Instant::now());
                        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
                        meta.connected = true;
                        meta.confirmed_payload_key = payload_key;
                        meta.last_sync_at = Some(Instant::now());
                        meta.last_error = None;
                    }
                }
                Err(err) => {
                    io.socket = None;
                    io.connected_client_id.clear();
                    io.last_payload_key.clear();
                    io.last_activity_sent = None;
                    let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
                    meta.connected = false;
                    meta.confirmed_payload_key.clear();
                    meta.last_sync_at = Some(Instant::now());
                    meta.last_error = Some(if en {
                        format!("Lost connection to Discord ({err})")
                    } else {
                        format!("Соединение с Discord потеряно ({err})")
                    });
                }
            }
        }
    }
}

impl RpcIo {
    fn close_socket(&mut self) {
        if let Some(mut sock) = self.socket.take() {
            let clear = serde_json::json!({
                "cmd": "SET_ACTIVITY",
                "args": {
                    "pid": std::process::id(),
                    "activity": serde_json::Value::Null
                },
                "nonce": format!("zhub-clear-{}", self.nonce)
            });
            self.nonce = self.nonce.wrapping_add(1);
            let _ = write_frame(&mut sock, OP_FRAME, &clear);
            let _ = write_frame(&mut sock, OP_CLOSE, &serde_json::json!({}));
        }
        self.connected_client_id.clear();
        self.last_payload_key.clear();
        self.last_activity_sent = None;
    }
}

fn set_activity_text(activity: &mut serde_json::Value, details: &str, state: &str) {
    // Discord rejects empty strings. In private mode the tagline is the only line.
    let (first, second) = if details.is_empty() {
        (state, "")
    } else {
        (details, state)
    };
    activity["details"] = first.into();
    activity["details_url"] = ZHUB_GITHUB_URL.into();
    if second.chars().count() >= 2 {
        activity["state"] = second.into();
        activity["state_url"] = ZHUB_GITHUB_URL.into();
    }
}

fn build_payload_key(cfg: &DiscordRpcConfig, st: &AppState) -> String {
    let en = st.ui_prefs.language == "en";
    let large_text = if en {
        "Best Zapret & VPN Manager"
    } else {
        "Лучший менеджер Zapret и VPN"
    };
    let (details, state_line) = format_presence(cfg, st);
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        details, state_line, cfg.show_connection_status, cfg.show_timer, cfg.large_image, large_text, st.version
    )
}

fn format_presence(cfg: &DiscordRpcConfig, st: &AppState) -> (String, String) {
    let en = st.ui_prefs.language == "en";
    let tagline = if en {
        "Best Zapret & VPN Manager"
    } else {
        "Лучший менеджер Zapret и VPN"
    };
    let active_profile_name = st.active_profile.as_deref().and_then(|id| {
        st.profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.name.trim())
            .filter(|n| !n.is_empty())
    });
    let active_strategy_name = st.strategies.iter()
        .find(|item| item.id == st.active_strategy)
        .map(|item| item.name.as_str());
    let engine = if st.zapret_engine == "zapret1" { "Zapret 1" } else { "Zapret 2" };

    if !cfg.show_connection_status {
        return (String::new(), truncate_rpc(tagline.to_string()));
    }

    let build_state = |include_strategy: bool, include_vpn: bool| -> String {
        let mut parts: Vec<&str> = Vec::new();
        if include_strategy && cfg.show_strategy {
            if let Some(strat) = active_strategy_name {
                parts.push(strat);
            }
        }
        if include_vpn && cfg.show_vpn {
            if let Some(prof) = active_profile_name {
                parts.push(prof);
            }
        }
        if st.tg_proxy.running && (cfg.show_strategy || cfg.show_vpn) {
            parts.push("TG Proxy");
        }
        if parts.is_empty() {
            tagline.to_string()
        } else {
            parts.join(" · ")
        }
    };

    match st.mode.as_str() {
        "combined" => (
            format!("{engine} + VPN"),
            truncate_rpc(build_state(true, true)),
        ),
        "vpn" => {
            let details = if en {
                "VPN connected".to_string()
            } else {
                "VPN подключён".to_string()
            };
            (truncate_rpc(details), truncate_rpc(build_state(false, true)))
        }
        "zapret" => (
            engine.to_string(),
            truncate_rpc(build_state(true, false)),
        ),
        _ => {
            if st.zapret_active {
                (
                    engine.to_string(),
                    truncate_rpc(build_state(true, false)),
                )
            } else {
                let state = if st.tg_proxy.running && (cfg.show_strategy || cfg.show_vpn) {
                    if en {
                        "Telegram Proxy active".to_string()
                    } else {
                        "Telegram Proxy активен".to_string()
                    }
                } else if en {
                    format!("v{} · Idle", st.version)
                } else {
                    format!("v{} · В ожидании", st.version)
                };
                (truncate_rpc(tagline.to_string()), truncate_rpc(state))
            }
        }
    }
}

fn truncate_rpc(s: String) -> String {
    if s.chars().count() <= 120 {
        s
    } else {
        let mut out: String = s.chars().take(117).collect();
        out.push_str("...");
        out
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_frame<W: Write>(w: &mut W, opcode: u32, payload: &serde_json::Value) -> Result<(), String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&opcode.to_le_bytes());
    header[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    w.write_all(&header).map_err(|e| e.to_string())?;
    w.write_all(&body).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(windows)]
fn read_exact_pipe_timeout(
    file: &mut std::fs::File,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    let handle = file.as_raw_handle() as HANDLE;
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut avail: u32 = 0;
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if avail > 0 {
            let to_read = (avail as usize).min(buf.len() - offset);
            let n = file
                .read(&mut buf[offset..offset + to_read])
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("Discord IPC pipe closed".to_string());
            }
            offset += n;
            continue;
        }
        if Instant::now() >= deadline {
            return Err("Discord IPC read timed out".to_string());
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(())
}

fn read_frame(r: &mut IpcSocket) -> Result<(u32, serde_json::Value), String> {
    #[cfg(windows)]
    let deadline = Instant::now() + Duration::from_secs(3);

    let mut header = [0u8; 8];
    #[cfg(windows)]
    read_exact_pipe_timeout(r, &mut header, deadline)?;
    #[cfg(not(windows))]
    r.read_exact(&mut header).map_err(|e| e.to_string())?;

    let opcode = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > 1_048_576 {
        return Err("IPC frame too large".to_string());
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        #[cfg(windows)]
        read_exact_pipe_timeout(r, &mut body, deadline)?;
        #[cfg(not(windows))]
        r.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    let val = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    Ok((opcode, val))
}

#[cfg(windows)]
fn open_ipc_socket() -> Result<IpcSocket, String> {
    use std::fs::OpenOptions;
    let mut last_err = String::from("pipe not found");
    for idx in 0..10 {
        let path = format!(r"\\.\pipe\discord-ipc-{idx}");
        match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => return Ok(file),
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(last_err)
}

#[cfg(unix)]
fn open_ipc_socket() -> Result<IpcSocket, String> {
    use std::os::unix::net::UnixStream;
    let dirs = [
        std::env::var("XDG_RUNTIME_DIR").ok(),
        std::env::var("TMPDIR").ok(),
        Some("/tmp".to_string()),
    ];
    let mut last_err = String::from("socket not found");
    for dir in dirs.into_iter().flatten() {
        for idx in 0..10 {
            let candidates = [
                format!("{dir}/discord-ipc-{idx}"),
                format!("{dir}/app/com.discordapp.Discord/discord-ipc-{idx}"),
                format!("{dir}/snap.discord/discord-ipc-{idx}"),
            ];
            for path in candidates {
                match UnixStream::connect(&path) {
                    Ok(stream) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        return Ok(stream);
                    }
                    Err(err) => last_err = err.to_string(),
                }
            }
        }
    }
    Err(last_err)
}

fn connect_and_handshake(client_id: &str) -> Result<IpcSocket, String> {
    let mut sock = open_ipc_socket()?;
    let handshake = serde_json::json!({
        "v": 1,
        "client_id": client_id
    });
    write_frame(&mut sock, OP_HANDSHAKE, &handshake)?;
    let (op, resp) = read_frame(&mut sock)?;
    if op == OP_CLOSE {
        let msg = resp
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Discord rejected Client ID");
        return Err(msg.to_string());
    }
    Ok(sock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn unique_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zhub-discord-rpc-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_state() -> AppState {
        let mut st = AppState {
            mode: "vpn".to_string(),
            active_profile: Some("p1".to_string()),
            ..Default::default()
        };
        st.profiles.push(zhub_core::types::VpnProfileSummary {
            id: "p1".to_string(),
            name: "203.0.113.10".to_string(),
            kind: "vless".to_string(),
            server: "203.0.113.10".to_string(),
            port: Some(443),
            ping: None,
            source_group: None,
            source_host: None,
            subscription_id: None,
            native_only: Some(false),
        });
        st.tg_proxy.running = true;
        st
    }

    #[test]
    fn defaults_enable_rpc_and_hide_profile_and_tg_proxy() {
        let dir = unique_temp_dir("defaults");
        let mgr = DiscordRpcManager::new(dir.clone());
        let st = sample_state();
        let status = mgr.status(Some(&st));
        assert!(status.config.enabled);
        assert!(!status.config.show_vpn);
        assert!(!status.config.show_strategy);
        assert!(mgr.should_poll_sync(&st));
        assert!(!status.state_line.contains("203.0.113.10"));
        assert!(!status.state_line.contains("TG Proxy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connection_status_toggle_hides_dynamic_presence_lines() {
        let dir = unique_temp_dir("hide-status");
        let mgr = DiscordRpcManager::new(dir.clone());
        let st = sample_state();
        let cfg = DiscordRpcConfig {
            enabled: false, // Keep this test offline even when Discord is running.
            show_connection_status: false,
            show_vpn: true,
            show_strategy: true,
            ..Default::default()
        };
        let status = mgr.update_config(cfg, Some(&st)).unwrap();
        assert!(status.details.is_empty());
        assert_eq!(status.state_line, "Лучший менеджер Zapret и VPN");
        let mut activity = serde_json::json!({});
        set_activity_text(&mut activity, &status.details, &status.state_line);
        assert_eq!(activity["details"], "Лучший менеджер Zapret и VPN");
        assert!(activity.get("state").is_none());
        assert!(activity.get("state_url").is_none());
        let mut visible = serde_json::json!({});
        set_activity_text(&mut visible, "VPN подключён", "Профиль");
        assert_eq!(visible["details"], "VPN подключён");
        assert_eq!(visible["state"], "Профиль");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_config_stays_disabled() {
        let dir = unique_temp_dir("corrupt");
        std::fs::write(dir.join("discord_rpc.json"), "{broken json").unwrap();
        let mgr = DiscordRpcManager::new(dir.clone());
        assert!(!mgr.status(None).config.enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_config_reports_disk_save_failure_while_stopping_in_memory() {
        let dir = unique_temp_dir("save-fail");
        // Make discord_rpc.json a directory so atomic_write_bytes fails.
        std::fs::create_dir(dir.join("discord_rpc.json")).unwrap();
        let mgr = DiscordRpcManager::new(dir.clone());
        let cfg = DiscordRpcConfig {
            enabled: false,
            ..Default::default()
        };
        let res = mgr.update_config(cfg, None);
        assert!(res.is_err());
        let st = mgr.status(None);
        assert!(!st.config.enabled);
        assert!(st.last_error.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_sync_sets_backoff_and_respects_poll_interval() {
        let dir = unique_temp_dir("backoff");
        let mgr = DiscordRpcManager::new(dir.clone());
        let st = sample_state();
        let cfg = DiscordRpcConfig {
            enabled: true,
            client_id: "invalid".to_string(),
            ..Default::default()
        };
        let _ = mgr.update_config(cfg, Some(&st));
        assert!(
            !mgr.should_poll_sync(&st),
            "invalid client id must back off for 5s instead of polling every second"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
