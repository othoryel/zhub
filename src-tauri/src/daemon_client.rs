use std::sync::Arc;
use tauri::AppHandle;
use zhub_core::{AppManager, AppState};

#[cfg_attr(windows, allow(dead_code))]
pub const EVENT_STATE_CHANGED: &str = "state-changed";
#[cfg_attr(windows, allow(dead_code))]
pub const EVENT_SCAN_PROGRESS: &str = "scan-progress";
#[cfg_attr(windows, allow(dead_code))]
pub const EVENT_DOWNLOAD_PROGRESS: &str = "download-progress";

/// Overlays unprivileged user-session GUI state (theme, UI prefs, desktop autostart,
/// window/tray preferences) and daemon connection capability flags onto a state
/// returned by the root Linux daemon.
#[cfg_attr(windows, allow(dead_code))]
pub fn overlay_local_gui_state(
    state: &mut AppState,
    local_manager: &AppManager,
    daemon_connected: bool,
) {
    if daemon_connected {
        let local = local_manager.get_state();
        // Installation ownership follows the GUI executable, never the privileged daemon.
        state.capabilities.app_update_method = local.capabilities.app_update_method;
        state.detected_theme = local.detected_theme;
        state.ui_prefs = local.ui_prefs;
        state.autostart = local.autostart;
        state.start_minimized = local.start_minimized;
        state.autostart_report = local.autostart_report;
        state.close_to_tray = local.close_to_tray;
        state.minimize_to_tray = local.minimize_to_tray;
        // The unprivileged GUI owns the Tele2Drive config in the user home;
        // the root daemon only supervises the tg-ws-proxy helper.
        let tele2drive = local_manager.sync_tele2drive_bridge_for(
            &state.tg_proxy.settings,
            state.tg_proxy.helper_running,
        );
        state.tg_proxy.tele2drive = tele2drive;
        state.capabilities.daemon_connected = true;
        state.capabilities.is_admin = true;
    } else {
        state.capabilities.daemon_connected = false;
    }
}

#[cfg(windows)]
mod platform_impl {
    use super::*;

    pub struct LinuxDaemonClient;

    impl LinuxDaemonClient {
        pub fn new() -> Arc<Self> {
            Arc::new(Self)
        }

        pub fn is_connected(&self) -> bool {
            false
        }

        pub async fn reconnect(&self) -> bool {
            false
        }

        pub fn spawn_event_subscriber(
            self: &Arc<Self>,
            _app_handle: AppHandle,
            _local_manager: Arc<AppManager>,
        ) {
        }
    }
}

#[cfg(any(unix, test))]
#[path = "daemon_links.rs"]
mod links;

#[cfg(any(unix, test))]
#[path = "daemon_rpc_retry.rs"]
mod retry;

#[cfg(any(unix, test))]
#[path = "daemon_exchange.rs"]
mod exchange;

#[cfg(unix)]
mod platform_impl {
    use super::*;
    use super::links::{DaemonLinks, EventAnnouncements};
    use super::retry::Failure;
    use serde::de::DeserializeOwned;
    use serde::Deserialize;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;
    use tauri::{Emitter, Manager};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::unix::OwnedWriteHalf;
    use tokio::net::UnixStream;
    use tokio::sync::{oneshot, Mutex as AsyncMutex, Notify, RwLock};
    use zhub_core::AppEvent;

    const SYSTEM_SOCKET_PATH: &str = "/run/zhub/zhub.sock";
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
    const LONG_RPC_TIMEOUT: Duration = Duration::from_secs(600);
    const EVENT_RECONNECT_INTERVAL: Duration = Duration::from_secs(5);
    const MAX_RESPONSE_LINE_BYTES: usize = 32 * 1024 * 1024;

    #[derive(Debug, Deserialize)]
    struct RpcResponse {
        #[serde(default)]
        id: Value,
        ok: bool,
        #[serde(default)]
        result: Option<Value>,
        #[serde(default)]
        error: Option<String>,
    }

    struct RpcConnection {
        writer: AsyncMutex<Option<OwnedWriteHalf>>,
        pending: Arc<StdMutex<HashMap<u64, oneshot::Sender<RpcResponse>>>>,
        closed: Arc<AtomicBool>,
    }

    pub struct LinuxDaemonClient {
        links: DaemonLinks,
        conn: AsyncMutex<Option<Arc<RpcConnection>>>,
        active_path: RwLock<Option<PathBuf>>,
        next_id: AtomicU64,
        reconnect_notify: Arc<Notify>,
    }

    fn resolve_socket_candidates() -> Vec<PathBuf> {
        let mut paths = vec![PathBuf::from(SYSTEM_SOCKET_PATH)];
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                let candidate = PathBuf::from(trimmed).join("zhub.sock");
                if candidate != paths[0] {
                    paths.push(candidate);
                }
            }
        }
        paths
    }

    fn timeout_for_method(method: &str) -> Duration {
        match method {
            // Three bounded MASQUE attempts plus local VPN startup / rule reloads.
            "connect_vpn"
            | "connect_combined"
            | "set_mode"
            | "save_domain_rules"
            | "save_combined_rules"
            | "save_watchlist"
            | "rollback_site_fix" => Duration::from_secs(75),
            "run_failover"
            | "install_official_zapret"
            | "install_singbox"
            | "update_flowseal_ipset"
            | "check_strategy_updates"
            | "sync_upstream_strategies"
            | "set_twitch_1080p_mode"
            | "check_twitch_sni"
            | "test_youtube_cdn"
            | "generate_warp_profile"
            | "generate_warp_profile_v2"
            | "run_targeted_scan"
            | "fix_site_now"
            | "reinstall_zapret"
            | "run_check"
            | "test_game_fixes"
            | "diagnose_network"
            | "diagnose_installation"
            | "fetch_vpn_subscription"
            | "refresh_vpn_subscription"
            | "import_vpn_smart" => LONG_RPC_TIMEOUT,
            _ => DEFAULT_RPC_TIMEOUT,
        }
    }

    async fn read_bounded_response_line<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut BufReader<R>,
    ) -> std::io::Result<Option<String>> {
        let mut buf = Vec::with_capacity(512);
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                if buf.len() + pos + 1 > MAX_RESPONSE_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "daemon response exceeds maximum line size",
                    ));
                }
                buf.extend_from_slice(&available[..=pos]);
                reader.consume(pos + 1);
                break;
            } else {
                if buf.len() + available.len() > MAX_RESPONSE_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "daemon response exceeds maximum line size",
                    ));
                }
                let len = available.len();
                buf.extend_from_slice(available);
                reader.consume(len);
            }
        }
        String::from_utf8(buf).map(Some).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "daemon response is not UTF-8")
        })
    }

    fn spawn_connection(stream: UnixStream) -> Arc<RpcConnection> {
        let (read_half, write_half) = stream.into_split();
        let pending: Arc<StdMutex<HashMap<u64, oneshot::Sender<RpcResponse>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let pending_reader = Arc::clone(&pending);
        let closed_reader = Arc::clone(&closed);
        tauri::async_runtime::spawn(async move {
            let mut reader = BufReader::new(read_half);
            loop {
                match read_bounded_response_line(&mut reader).await {
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(resp) = serde_json::from_str::<RpcResponse>(trimmed) {
                            if let Some(id) = resp.id.as_u64() {
                                let tx = pending_reader
                                    .lock()
                                    .ok()
                                    .and_then(|mut map| map.remove(&id));
                                if let Some(tx) = tx {
                                    let _ = tx.send(resp);
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            closed_reader.store(true, Ordering::SeqCst);
            if let Ok(mut map) = pending_reader.lock() {
                map.clear();
            }
        });

        Arc::new(RpcConnection {
            writer: AsyncMutex::new(Some(write_half)),
            pending,
            closed,
        })
    }

    async fn connect_and_ping_path(path: &Path) -> Result<Arc<RpcConnection>, String> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| format!("connect timeout on {}", path.display()))?
            .map_err(|e| format!("connect failed on {}: {e}", path.display()))?;

        let conn = spawn_connection(stream);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = conn.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(0, tx);
        }

        let ping_req = b"{\"id\":0,\"method\":\"ping\",\"params\":{}}\n";
        {
            let mut slot = conn.writer.lock().await;
            let writer = slot.as_mut().ok_or("ping connection closed")?;
            writer
                .write_all(ping_req)
                .await
                .map_err(|e| format!("ping write failed: {e}"))?;
            writer
                .flush()
                .await
                .map_err(|e| format!("ping flush failed: {e}"))?;
        }

        let resp = tokio::time::timeout(CONNECT_TIMEOUT, rx)
            .await
            .map_err(|_| "ping timed out".to_string())?
            .map_err(|_| "daemon closed connection during ping (peer unauthorized?)".to_string())?;

        if resp.ok {
            Ok(conn)
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| "daemon rejected ping".to_string()))
        }
    }

    impl LinuxDaemonClient {
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                links: DaemonLinks::default(),
                conn: AsyncMutex::new(None),
                active_path: RwLock::new(None),
                next_id: AtomicU64::new(1),
                reconnect_notify: Arc::new(Notify::new()),
            })
        }

        pub fn is_connected(&self) -> bool {
            self.links.connected()
        }

        async fn establish_connection(&self) -> Result<Arc<RpcConnection>, String> {
            let mut candidates = Vec::new();
            if let Some(prev) = self.active_path.read().await.clone() {
                candidates.push(prev);
            }
            for cand in resolve_socket_candidates() {
                if !candidates.contains(&cand) {
                    candidates.push(cand);
                }
            }

            let mut last_err = "no daemon socket found".to_string();
            for path in candidates {
                if !path.exists() {
                    continue;
                }
                match connect_and_ping_path(&path).await {
                    Ok(conn) => {
                        *self.active_path.write().await = Some(path.clone());
                        tracing::info!("connected to zhub-daemon at {}", path.display());
                        return Ok(conn);
                    }
                    Err(err) => {
                        tracing::debug!("daemon probe at {} failed: {err}", path.display());
                        last_err = err;
                    }
                }
            }

            Err(last_err)
        }

        async fn get_or_connect(&self) -> Result<Arc<RpcConnection>, String> {
            let mut slot = self.conn.lock().await;
            if let Some(existing) = slot.as_ref() {
                if !existing.closed.load(Ordering::SeqCst) {
                    return Ok(Arc::clone(existing));
                }
            }
            let fresh = self.establish_connection().await?;
            self.links.set_rpc(Some(Arc::clone(&fresh.closed)));
            *slot = Some(Arc::clone(&fresh));
            Ok(fresh)
        }

        async fn invalidate_connection(&self) {
            let mut slot = self.conn.lock().await;
            *slot = None;
            self.links.set_rpc(None);
        }

        async fn invalidate_if_current(&self, failed: &Arc<RpcConnection>) {
            let mut slot = self.conn.lock().await;
            // Another RPC may already have installed a fresh connection.
            if slot.as_ref().is_some_and(|active| Arc::ptr_eq(active, failed)) {
                *slot = None;
                self.links.set_rpc(None);
            }
        }

        pub async fn reconnect(&self) -> bool {
            self.invalidate_connection().await;
            let ok = self.get_or_connect().await.is_ok();
            if ok {
                self.reconnect_notify.notify_one();
            }
            ok
        }

        async fn send_once(
            &self,
            conn: &Arc<RpcConnection>,
            method: &str,
            params: &Value,
        ) -> Result<RpcResponse, Failure> {
            let deadline = tokio::time::Instant::now() + timeout_for_method(method);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req_line = serde_json::to_string(&json!({
                "id": id,
                "method": method,
                "params": params,
            }))
            .map_err(|e| Failure::NotSent(format!("failed to serialize RPC request: {e}")))?;

            let mut bytes = req_line.into_bytes();
            bytes.push(b'\n');
            super::exchange::send(
                &conn.writer, &conn.pending, &conn.closed, id, method, &bytes, deadline,
            ).await
        }

        pub async fn call<T: DeserializeOwned>(
            &self,
            method: &str,
            params: Value,
        ) -> Result<T, String> {
            let resp = retry::dispatch(method, || async {
                let conn = self.get_or_connect().await.map_err(Failure::NotSent)?;
                let result = self.send_once(&conn, method, &params).await;
                if matches!(&result, Err(Failure::Disconnected(_))) {
                    self.invalidate_if_current(&conn).await;
                }
                result
            })
            .await?;

            if !resp.ok {
                return Err(resp
                    .error
                    .unwrap_or_else(|| format!("daemon RPC '{method}' failed")));
            }

            let result_val = resp.result.unwrap_or(Value::Null);
            serde_json::from_value(result_val)
                .map_err(|e| format!("failed to decode daemon response for '{method}': {e}"))
        }

        pub fn spawn_event_subscriber(
            self: &Arc<Self>,
            app_handle: AppHandle,
            local_manager: Arc<AppManager>,
        ) {
            let client = Arc::clone(self);
            tauri::async_runtime::spawn(async move {
                let mut announcements = EventAnnouncements::default();
                loop {
                    let mut candidates = Vec::new();
                    if let Some(prev) = client.active_path.read().await.clone() {
                        candidates.push(prev);
                    }
                    for cand in resolve_socket_candidates() {
                        if !candidates.contains(&cand) {
                            candidates.push(cand);
                        }
                    }

                    let mut subscribed_stream = None;
                    for path in candidates {
                        if !path.exists() {
                            continue;
                        }
                        let Ok(Ok(stream)) =
                            tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&path)).await
                        else {
                            continue;
                        };
                        let (read_half, mut write_half) = stream.into_split();
                        let sub_req = b"{\"id\":1,\"method\":\"subscribe_events\",\"params\":{}}\n";
                        if write_half.write_all(sub_req).await.is_err()
                            || write_half.flush().await.is_err()
                        {
                            continue;
                        }
                        let mut reader = BufReader::new(read_half);
                        let ack_ok = matches!(
                            tokio::time::timeout(
                                CONNECT_TIMEOUT,
                                read_bounded_response_line(&mut reader),
                            )
                            .await,
                            Ok(Ok(Some(line)))
                                if serde_json::from_str::<RpcResponse>(line.trim())
                                    .map(|r| r.ok)
                                    .unwrap_or(false)
                        );
                        if ack_ok {
                            subscribed_stream = Some((path, reader, write_half));
                            break;
                        }
                    }

                    if let Some((path, mut reader, _write_half)) = subscribed_stream {
                        if local_manager.get_state().tg_proxy.running {
                            local_manager.stop_tg_proxy().await;
                        }
                        let events_closed = Arc::new(AtomicBool::new(false));
                        let (was_connected, generation) = client.links.set_events(Arc::clone(&events_closed));
                        if announcements.subscribed(generation) && !app_handle.webview_windows().is_empty() {
                            let mut local = local_manager.get_state();
                            overlay_local_gui_state(&mut local, &local_manager, false);
                            let _ = app_handle.emit(EVENT_STATE_CHANGED, &local);
                        }
                        *client.active_path.write().await = Some(path.clone());
                        if !was_connected {
                            tracing::info!(
                                "subscribed to zhub-daemon events at {}",
                                path.display()
                            );
                        }
                        // The daemon acknowledges a subscription but does not replay
                        // events missed while the event channel was down. Refresh
                        // once per subscription, even if the RPC channel stayed up.
                        // Ignore snapshots queued before this refresh, including
                        // their local side effects when the GUI is minimized.
                        let mut last_revision = None;
                        if let Ok(mut st) = client.call::<AppState>("get_state", json!({})).await {
                            // If an old event stream outlived its daemon's RPC, the new daemon's
                            // RPC can become live before the old EOF is observed. In that case
                            // only this fresh snapshot (not a queued event) establishes the reset.
                            if announcements.authoritative_snapshot(st.revision) && !app_handle.webview_windows().is_empty() {
                                let mut local = local_manager.get_state();
                                overlay_local_gui_state(&mut local, &local_manager, false);
                                let _ = app_handle.emit(EVENT_STATE_CHANGED, &local);
                            }
                            last_revision = Some(st.revision);
                            overlay_local_gui_state(&mut st, &local_manager, true);
                            if !app_handle.webview_windows().is_empty() {
                                let _ = app_handle.emit(EVENT_STATE_CHANGED, &st);
                            }
                        }

                        loop {
                            match read_bounded_response_line(&mut reader).await {
                                Ok(Some(line)) => {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    match serde_json::from_str::<AppEvent>(trimmed) {
                                        Ok(AppEvent::StateChanged(mut state)) => {
                                            if last_revision.is_some_and(|seen| state.revision < seen) {
                                                continue;
                                            }
                                            last_revision = Some(state.revision);
                                            announcements.saw_event_revision(state.revision);
                                            // Overlay first: the minimized GUI still
                                            // owns Tele2Drive config publishing.
                                            overlay_local_gui_state(
                                                &mut state,
                                                &local_manager,
                                                true,
                                            );
                                            crate::refresh_tray(&app_handle, Some(&state));
                                            if let Some(rpc) = app_handle.try_state::<Arc<crate::discord_rpc::DiscordRpcManager>>() {
                                                if rpc.should_poll_sync(&state) {
                                                    let rpc = rpc.inner().clone();
                                                    let rpc_state = (*state).clone();
                                                    tokio::task::spawn_blocking(move || rpc.sync_state(&rpc_state));
                                                }
                                            }
                                            if app_handle.webview_windows().is_empty() {
                                                continue;
                                            }
                                            if let Err(err) =
                                                app_handle.emit(EVENT_STATE_CHANGED, &state)
                                            {
                                                tracing::warn!(
                                                    "failed to emit daemon {EVENT_STATE_CHANGED}: {err}"
                                                );
                                            }
                                        }
                                        Ok(AppEvent::ScanProgress(progress)) => {
                                            if app_handle.webview_windows().is_empty() {
                                                continue;
                                            }
                                            if let Err(err) =
                                                app_handle.emit(EVENT_SCAN_PROGRESS, &progress)
                                            {
                                                tracing::warn!(
                                                    "failed to emit daemon {EVENT_SCAN_PROGRESS}: {err}"
                                                );
                                            }
                                        }
                                        Ok(AppEvent::DownloadProgress(progress)) => {
                                            if app_handle.webview_windows().is_empty() {
                                                continue;
                                            }
                                            if let Err(err) =
                                                app_handle.emit(EVENT_DOWNLOAD_PROGRESS, &progress)
                                            {
                                                tracing::warn!(
                                                    "failed to emit daemon {EVENT_DOWNLOAD_PROGRESS}: {err}"
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            tracing::debug!(
                                                "ignoring non-event daemon stream line: {err}"
                                            );
                                        }
                                    }
                                }
                                Ok(None) | Err(_) => break,
                            }
                        }

                        tracing::warn!("zhub-daemon event stream disconnected");
                        events_closed.store(true, Ordering::Release);
                    }
                    // Losing event delivery does not invalidate a separate healthy
                    // RPC stream. If RPC subsequently closes too, publish offline
                    // on this or the next reconnect pass.
                    if announcements.should_publish_offline(client.is_connected()) {
                        if !app_handle.webview_windows().is_empty() {
                            let mut local = local_manager.get_state();
                            overlay_local_gui_state(&mut local, &local_manager, false);
                            let _ = app_handle.emit(EVENT_STATE_CHANGED, &local);
                        }
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(EVENT_RECONNECT_INTERVAL) => {}
                        _ = client.reconnect_notify.notified() => {}
                    }
                }
            });
        }
    }
}

pub use platform_impl::LinuxDaemonClient;
