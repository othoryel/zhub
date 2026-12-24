mod daemon_client;
#[cfg(windows)]
mod windows_instance;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use daemon_client::{
    LinuxDaemonClient, EVENT_DOWNLOAD_PROGRESS, EVENT_SCAN_PROGRESS, EVENT_STATE_CHANGED,
};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewWindowBuilder, Window, WindowEvent};
use tokio::sync::broadcast;
use zhub_core::platform::AppPaths;
use zhub_core::{
    AppEvent, AppManager, AppRouteRule, DomainRouteRule, AppState, CustomEndpointProbeResult,
    CustomServerProbeResult, DiagnosticReport, GameSettingsPatch, GameTestReport,
    ImportVpnResult,
    InstalledApp, NetworkReport, SaveZapretConfigRequest, SettingsPatch, TgProxySettingsPatch,
    SiteDoctorReport, TgProxyTestReport, UiPrefsPatch, WatchEntry, ZapretConfig,
    ZapretConfigPayload,
};

#[tauri::command]
async fn tele2drive_installed() -> bool {
    tokio::task::spawn_blocking(zhub_core::tele2drive::installed).await.unwrap_or(false)
}

#[tauri::command]
async fn tele2drive_version_info(
    online: bool,
) -> Result<zhub_core::tele2drive::Tele2DriveVersionInfo, String> {
    zhub_core::tele2drive::version_info(online)
        .await
        .map_err(String::from)
}

#[tauri::command]
async fn resolve_host_ip(host: String) -> Option<String> {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    const CACHE_TTL: Duration = Duration::from_secs(300);
    const MAX_CACHE_ENTRIES: usize = 512;

    static HOST_IP_CACHE: OnceLock<tokio::sync::Mutex<HashMap<String, (String, Instant)>>> =
        OnceLock::new();

    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 253
        || clean.parse::<IpAddr>().is_ok()
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }

    let cache = HOST_IP_CACHE.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    {
        let mut map = cache.lock().await;
        if let Some((ip, ts)) = map.get(&clean) {
            if ts.elapsed() < CACHE_TTL {
                return Some(ip.clone());
            }
            map.remove(&clean);
        }
    }

    let resolved = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((clean.as_str(), 443)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(|iter| {
        let mut fallback = None;
        for addr in iter {
            let ip = addr.ip();
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if ip.is_ipv4() {
                return Some(ip.to_string());
            }
            if fallback.is_none() {
                fallback = Some(ip.to_string());
            }
        }
        fallback
    });

    if let Some(ip) = &resolved {
        let mut map = cache.lock().await;
        if map.len() >= MAX_CACHE_ENTRIES {
            map.retain(|_, (_, ts)| ts.elapsed() < CACHE_TTL);
            if map.len() >= MAX_CACHE_ENTRIES {
                map.clear();
            }
        }
        map.insert(clean, (ip.clone(), Instant::now()));
    }
    resolved
}

#[tauri::command]
async fn install_tele2drive(progress: tauri::ipc::Channel<u8>) -> Result<bool, String> {
    zhub_core::tele2drive::install(|percent| {
        let _ = progress.send(percent);
    }).await.map_err(String::from)
}

#[tauri::command]
async fn open_tele2drive() -> Result<(), String> {
    #[cfg(not(windows))]
    {
        tokio::task::spawn_blocking(zhub_core::tele2drive::open).await
            .map_err(|_| "launch".to_owned())?.map_err(String::from)
    }
    #[cfg(windows)]
    Err("platform".to_owned())
}

const MAIN_WINDOW_LABEL: &str = "main";
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

const EVENT_WINDOW_PAUSED: &str = "window-paused";

const TRAY_ID_OPEN_WINDOW: &str = "open_window";
const TRAY_ID_TOGGLE_ZAPRET: &str = "toggle_zapret";
const TRAY_ID_CHECK_SERVICES: &str = "check_services";
const TRAY_ID_QUIT: &str = "quit";

#[cfg(windows)]
fn window_log(event: &str) {
    use std::sync::OnceLock;
    static EVENTS: OnceLock<Mutex<std::collections::VecDeque<String>>> = OnceLock::new();
    let Ok(mut events) = EVENTS.get_or_init(Default::default).lock() else {
        return;
    };
    if events.len() == 32 {
        events.pop_front();
    }
    events.push_back(event.chars().take(512).collect());
    let path = AppPaths::discover().data_dir.join("window-startup.log");
    let text = events.make_contiguous().join("\n");
    let _ = zhub_core::platform::atomic_write_bytes(&path, text.as_bytes(), false);
}

struct ShutdownFlag(Arc<AtomicBool>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainWindowPhase {
    Absent,
    Creating,
    Alive,
    Destroying { reopen_requested: bool },
}

#[derive(Debug, Clone, Copy)]
struct SavedWindowBounds {
    #[cfg(windows)]
    x: f64,
    #[cfg(windows)]
    y: f64,
    width: f64,
    height: f64,
    maximized: bool,
}

struct WindowLifecycleState {
    phase: MainWindowPhase,
    minimized: bool,
    bounds: Option<SavedWindowBounds>,
    #[allow(dead_code)]
    last_toggle_at: Option<Instant>,
    #[cfg(any(windows, test))]
    fallback: bool,
}

impl Default for WindowLifecycleState {
    fn default() -> Self {
        Self {
            phase: MainWindowPhase::Absent,
            minimized: false,
            bounds: None,
            last_toggle_at: None,
            #[cfg(any(windows, test))]
            fallback: false,
        }
    }
}

struct WindowLifecycle(Arc<Mutex<WindowLifecycleState>>);

#[cfg(any(windows, test))]
impl WindowLifecycleState {
    // Never reopen an intentional close or loop if the recovery window also fails.
    fn recover_unexpected_loss(&mut self) -> bool {
        if self.phase != MainWindowPhase::Alive {
            return false;
        }
        self.phase = MainWindowPhase::Absent;
        self.minimized = false;
        self.bounds = None;
        !std::mem::replace(&mut self.fallback, true)
    }
}

fn window_bg_color(theme_mode: &str) -> Color {
    if theme_mode == "light" {
        Color(0xF6, 0xF6, 0xF7, 0xFF)
    } else {
        Color(0x11, 0x11, 0x13, 0xFF)
    }
}

fn snapshot_window_bounds(window: &Window, lifecycle: &Arc<Mutex<WindowLifecycleState>>) {
    let is_minimized = window.is_minimized().unwrap_or(false);
    if is_minimized {
        return;
    }
    let is_maximized = window.is_maximized().unwrap_or(false);
    if is_maximized {
        if let Ok(mut lc) = lifecycle.lock() {
            if let Some(ref mut b) = lc.bounds {
                b.maximized = true;
            }
        }
        return;
    }

    let Ok(size) = window.inner_size() else {
        return;
    };
    if size.width < 600 || size.height < 400 {
        return;
    }
    let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
    let logical_size = size.to_logical::<f64>(scale);
    if !logical_size.width.is_finite() || !logical_size.height.is_finite() {
        return;
    }

    // Wayland forbids programmatic window positioning and outer_position() fails there;
    // only capture and restore (x, y) coordinates on Windows.
    #[cfg(windows)]
    let (x, y) = {
        let Ok(pos) = window.outer_position() else {
            return;
        };
        // Guard against Windows minimized sentinel coords (-32000, -32000).
        if pos.x <= -16000 || pos.y <= -16000 {
            return;
        }
        let logical_pos = pos.to_logical::<f64>(scale);
        if !logical_pos.x.is_finite() || !logical_pos.y.is_finite() {
            return;
        }
        (logical_pos.x, logical_pos.y)
    };

    if let Ok(mut lc) = lifecycle.lock() {
        lc.bounds = Some(SavedWindowBounds {
            #[cfg(windows)]
            x,
            #[cfg(windows)]
            y,
            width: logical_size.width.max(900.0),
            height: logical_size.height.max(620.0),
            maximized: false,
        });
    }
}

fn build_main_window(
    app: &AppHandle,
    bounds: Option<SavedWindowBounds>,
    theme_mode: &str,
) -> tauri::Result<tauri::WebviewWindow> {
    let mut cfg = app
        .config()
        .app
        .windows
        .first()
        .cloned()
        .ok_or_else(|| tauri::Error::AssetNotFound("main window config missing".into()))?;
    cfg.label = MAIN_WINDOW_LABEL.to_string();
    cfg.create = true;

    if let Some(b) = bounds {
        cfg.width = b.width.max(900.0);
        cfg.height = b.height.max(620.0);
        #[cfg(windows)]
        {
            cfg.center = false;
            cfg.x = Some(b.x);
            cfg.y = Some(b.y);
        }
        cfg.maximized = b.maximized;
    }

    let builder = WebviewWindowBuilder::from_config(app, &cfg)?
        .background_color(window_bg_color(theme_mode))
        .on_navigation(|url| {
            let scheme = url.scheme();
            if scheme == "about" || scheme == "tauri" {
                return true;
            }
            if matches!(scheme, "http" | "https") {
                if let Some(host) = url.host_str() {
                    if host.eq_ignore_ascii_case("tauri.localhost") {
                        return true;
                    }
                    #[cfg(debug_assertions)]
                    if (host == "localhost" || host == "127.0.0.1") && url.port() == Some(1420) {
                        return true;
                    }
                }
            }
            false
        });

    #[cfg(windows)]
    let builder = {
        // A failed WebView must not flash an empty native window on every attempt.
        let webview = app.state::<Arc<AppManager>>().paths().webview_dir(&app.path().app_local_data_dir()?);
        let builder = builder.visible(false).data_directory(webview.clone());
        let fallback = app.state::<WindowLifecycle>().0.lock().unwrap().fallback;
        if fallback {
            window_log("creating recovery window");
            builder
                .data_directory(webview.join("recovery-webview"))
                .additional_browser_args("--disable-gpu")
        } else {
            window_log("creating main window");
            builder
        }
    };

    let result = builder.build();
    #[cfg(windows)]
    if let Err(err) = &result {
        window_log(&format!("window creation failed: {err}"));
    }
    result
}

#[cfg(any(windows, test))]
fn title_bar_reachable(window: (i32, i32, u32), work: (i32, i32, u32, u32)) -> bool {
    let (x, y, width) = window;
    let (left, top, w, h) = work;
    // Use physical coordinates throughout, including negative monitor origins.
    let overlap = (i64::from(x) + i64::from(width)).min(i64::from(left) + i64::from(w))
        - i64::from(x.max(left));
    let visible_height = (i64::from(y) + 32).min(i64::from(top) + i64::from(h))
        - i64::from(y.max(top));
    overlap >= 96 && visible_height >= 16
}

#[cfg(windows)]
fn recover_window_position(window: &tauri::WebviewWindow) -> tauri::Result<()> {
    let pos = window.outer_position()?;
    let size = window.outer_size()?;
    let monitors = window.available_monitors()?;
    if monitors.is_empty() || monitors.iter().any(|monitor| {
        let work = monitor.work_area();
        title_bar_reachable(
            (pos.x, pos.y, size.width),
            (work.position.x, work.position.y, work.size.width, work.size.height),
        )
    }) {
        return Ok(());
    }

    let primary = window.primary_monitor()?;
    let work = primary.as_ref().unwrap_or(&monitors[0]).work_area();
    let x = work.position.x + (work.size.width.saturating_sub(size.width) / 2) as i32;
    let y = work.position.y + (work.size.height.saturating_sub(size.height) / 2) as i32;
    window.set_position(tauri::PhysicalPosition::new(x, y))
}

fn reveal_main_window(window: &tauri::WebviewWindow) {
    if window.is_minimized().unwrap_or(true) {
        let _ = window.unminimize();
    }
    if let Err(err) = window.show() {
        tracing::error!("failed to show main window: {err}");
        #[cfg(windows)]
        window_log(&format!("show failed: {err}"));
    }
    #[cfg(windows)]
    if let Err(err) = recover_window_position(window) {
        tracing::warn!("failed to check window position: {err}");
    }
    #[cfg(windows)]
    window_log("show requested");
    let _ = window.set_focus();
    let _ = window.emit(EVENT_WINDOW_PAUSED, false);
}

#[cfg(test)]
mod restore_tests {
    use super::{title_bar_reachable, tray_dynamic_labels, MainWindowPhase, WindowLifecycleState};

    #[test]
    fn tray_labels_show_the_next_action_instead_of_show_hide() {
        assert_eq!(
            tray_dynamic_labels("ru", true, "off", false, false, false, false),
            ("Перейти к ZHub".into(), "Включить Zapret".into(), true, "Включить прокси Telegram".into())
        );
        assert_eq!(
            tray_dynamic_labels("ru", false, "zapret", true, false, false, true),
            ("Открыть ZHub".into(), "Выключить Zapret".into(), true, "Выключить прокси Telegram".into())
        );
        assert_eq!(
            tray_dynamic_labels("ru", false, "off", false, true, false, false),
            ("Открыть ZHub".into(), "Zapret уже включён вне ZHub".into(), false, "Включить прокси Telegram".into())
        );
        assert_eq!(
            tray_dynamic_labels("en", false, "zapret", false, false, true, false),
            ("Open ZHub".into(), "Zapret: working…".into(), false, "Enable Telegram proxy".into())
        );
        assert_eq!(
            tray_dynamic_labels("ru", false, "combined", true, false, false, false).1,
            "Выключить Zapret + VPN"
        );
        assert_eq!(
            tray_dynamic_labels("en", false, "vpn", false, false, false, false).1,
            "Disable VPN"
        );
    }

    #[test]
    fn only_unexpected_window_loss_recovers_once() {
        let mut state = WindowLifecycleState::default();
        for phase in [MainWindowPhase::Absent, MainWindowPhase::Creating,
            MainWindowPhase::Destroying { reopen_requested: false },
            MainWindowPhase::Destroying { reopen_requested: true }] {
            state.phase = phase;
            assert!(!state.recover_unexpected_loss());
            assert_eq!(state.phase, phase);
        }
        state.phase = MainWindowPhase::Alive;
        assert!(state.recover_unexpected_loss());
        assert_eq!(state.phase, MainWindowPhase::Absent);
        state.phase = MainWindowPhase::Alive;
        assert!(!state.recover_unexpected_loss());
        assert_eq!(state.phase, MainWindowPhase::Absent);
    }

    #[test]
    fn keeps_visible_windows_on_secondary_monitors() {
        let left = (-1920, 0, 1920, 1080);
        assert!(title_bar_reachable((-1550, 60, 1100), left));
        assert!(title_bar_reachable((-250, -8, 1200), left));
        assert!(title_bar_reachable((0, -8, 1950), (0, 0, 1920, 1080)));
    }

    #[test]
    fn recovers_windows_outside_the_work_area() {
        let work = (0, 0, 1920, 1040);
        assert!(!title_bar_reachable((26000, 25000, 1100), work));
        assert!(!title_bar_reachable((-1550, 60, 1100), work));
        assert!(!title_bar_reachable((50, -300, 900), work));
        assert!(!title_bar_reachable((1900, 100, 900), work));
        assert!(!title_bar_reachable((100, 1030, 900), work));
    }
}

/// Recreates (on a worker thread to avoid WebView2 WndProc / WM_COPYDATA deadlocks)
/// or focuses the `"main"` WebView window.
fn request_open_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    let bounds = {
        let mut lc = lifecycle.lock().expect("window lifecycle lock");
        match lc.phase {
            MainWindowPhase::Alive => {
                if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                    lc.minimized = false;
                    drop(lc);
                    reveal_main_window(&window);
                    return;
                }
                // Window handle disappeared unexpectedly; fall through to recreate.
                lc.phase = MainWindowPhase::Creating;
                lc.bounds
            }
            MainWindowPhase::Creating => return,
            MainWindowPhase::Destroying {
                ref mut reopen_requested,
            } => {
                *reopen_requested = true;
                return;
            }
            MainWindowPhase::Absent => {
                lc.phase = MainWindowPhase::Creating;
                lc.bounds
            }
        }
    };

    std::thread::spawn(move || {
        let theme_mode = app.state::<Arc<AppManager>>().window_prefs().2;
        let mut last_err = None;
        let attempts = if cfg!(windows) { 2 } else { 4 };
        for attempt in 0..attempts {
            match build_main_window(&app, bounds, &theme_mode) {
                Ok(win) => {
                    if let Ok(mut lc) = lifecycle.lock() {
                        lc.phase = MainWindowPhase::Alive;
                        lc.minimized = false;
                    }
                    reveal_main_window(&win);
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        "main window create attempt {} failed: {err}",
                        attempt + 1
                    );
                    last_err = Some(err);
                    #[cfg(windows)]
                    {
                        let mut lc = lifecycle.lock().expect("window lifecycle lock");
                        if lc.fallback {
                            break;
                        }
                        lc.fallback = true;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
        if let Some(err) = last_err {
            tracing::error!("failed to recreate main window after retries: {err}");
        }
        if let Ok(mut lc) = lifecycle.lock() {
            if lc.phase == MainWindowPhase::Creating {
                lc.phase = MainWindowPhase::Absent;
            }
        }
    });
}

/// Destroys the `"main"` WebView window to unload renderer/GPU processes
/// while keeping Rust services and tray icon running.
fn request_destroy_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    {
        let mut lc = lifecycle.lock().expect("window lifecycle lock");
        if lc.phase != MainWindowPhase::Alive {
            return;
        }
        lc.phase = MainWindowPhase::Destroying {
            reopen_requested: false,
        };
    }

    // Defer slightly off Win32 WM_SIZE / menu callbacks so WndProc unwinds cleanly.
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
            if let Err(err) = window.destroy() {
                tracing::warn!("failed to destroy main window: {err}");
                let reopen = {
                    let mut lc = lifecycle.lock().expect("window lifecycle lock");
                    let requested = matches!(lc.phase, MainWindowPhase::Destroying { reopen_requested: true });
                    lc.phase = MainWindowPhase::Alive;
                    requested
                };
                if reopen {
                    reveal_main_window(&window);
                }
            }
        } else {
            let reopen = {
                let mut lc = lifecycle.lock().expect("window lifecycle lock");
                let requested = matches!(lc.phase, MainWindowPhase::Destroying { reopen_requested: true });
                lc.phase = MainWindowPhase::Absent;
                lc.minimized = false;
                requested
            };
            if reopen {
                request_open_main_window(app);
            }
        }
    });
}

#[allow(dead_code)]
fn request_toggle_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    {
        let mut lc = lifecycle.lock().expect("window lifecycle lock");
        let now = Instant::now();
        if let Some(prev) = lc.last_toggle_at {
            if now.duration_since(prev) < Duration::from_millis(300) {
                return;
            }
        }
        lc.last_toggle_at = Some(now);
    }

    // Visibility queries can wait on the event loop, which also locks lifecycle.
    let visible = app.get_webview_window(MAIN_WINDOW_LABEL).is_some_and(|w| {
        w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false)
    });
    let alive = lifecycle.lock().expect("window lifecycle lock").phase == MainWindowPhase::Alive;
    if visible && alive {
        request_destroy_main_window(app);
    } else {
        request_open_main_window(app);
    }
}

// Keep the target until React subscribes, including when the WebView was unloaded.
#[derive(Default)]
struct TrayTarget(Mutex<Option<&'static str>>);

#[tauri::command]
fn take_tray_target(target: State<'_, TrayTarget>) -> Option<&'static str> {
    target.0.lock().ok()?.take()
}

fn open_tray_page(app: AppHandle, page: &'static str) {
    if let Ok(mut target) = app.state::<TrayTarget>().0.lock() {
        *target = Some(page);
    }
    request_open_main_window(app.clone());
    let _ = app.emit_to(MAIN_WINDOW_LABEL, "tray-navigate", ());
}

const TRAY_ITEMS: [(&str, &str, &str); 10] = [
    (TRAY_ID_OPEN_WINDOW, "Открыть ZHub", "Open ZHub"),
    (TRAY_ID_TOGGLE_ZAPRET, "Включить Zapret", "Enable Zapret"),
    ("toggle_proxy", "Включить прокси Telegram", "Enable Telegram proxy"),
    (TRAY_ID_CHECK_SERVICES, "Проверить сервисы", "Check services"),
    ("vpn", "Серверы VPN", "VPN servers"),
    ("apps", "Маршрутизация", "Routing"),
    ("telegram", "Telegram", "Telegram"),
    ("history", "История", "History"),
    ("settings", "Настройки", "Settings"),
    (TRAY_ID_QUIT, "Выход", "Quit"),
];

struct TrayLabels {
    items: Vec<MenuItem<tauri::Wry>>,
    latest_state: Mutex<Option<AppState>>,
}

/// Labels for the three stateful tray entries: window, Zapret, TG proxy.
fn tray_dynamic_labels(
    lang: &str,
    window_open: bool,
    mode: &str,
    zapret_active: bool,
    foreign_active: bool,
    busy: bool,
    tg_proxy_running: bool,
) -> (String, String, bool, String) {
    let en = lang == "en";
    let window_label = match (en, window_open) {
        (true, true) => "Go to ZHub",
        (true, false) => "Open ZHub",
        (false, true) => "Перейти к ZHub",
        (false, false) => "Открыть ZHub",
    };
    let (zapret_label, zapret_enabled) = if busy {
        (if en { "Zapret: working…" } else { "Zapret: работаю…" }, false)
    } else if zapret_active && mode == "combined" {
        (if en { "Disable Zapret + VPN" } else { "Выключить Zapret + VPN" }, true)
    } else if zapret_active && mode == "zapret" {
        (if en { "Disable Zapret" } else { "Выключить Zapret" }, true)
    } else if mode == "vpn" {
        (if en { "Disable VPN" } else { "Выключить VPN" }, true)
    } else if mode != "off" {
        (if en { "Disable protection" } else { "Выключить защиту" }, true)
    } else if foreign_active {
        (
            if en {
                "Zapret already running outside ZHub"
            } else {
                "Zapret уже включён вне ZHub"
            },
            false,
        )
    } else {
        (if en { "Enable Zapret" } else { "Включить Zapret" }, true)
    };
    let proxy_label = match (en, tg_proxy_running) {
        (true, true) => "Disable Telegram proxy",
        (true, false) => "Enable Telegram proxy",
        (false, true) => "Выключить прокси Telegram",
        (false, false) => "Включить прокси Telegram",
    };
    (
        window_label.into(),
        zapret_label.into(),
        zapret_enabled,
        proxy_label.into(),
    )
}

fn refresh_tray(app: &AppHandle, state: Option<&AppState>) {
    let Some(tray) = app.try_state::<TrayLabels>() else {
        return;
    };
    if let Some(state) = state {
        if let Ok(mut latest) = tray.latest_state.lock() {
            *latest = Some(state.clone());
        }
    }
    let Some(state) = tray
        .latest_state
        .lock()
        .ok()
        .and_then(|latest| latest.clone())
    else {
        return;
    };
    let visible = app.get_webview_window(MAIN_WINDOW_LABEL).is_some_and(|w| {
        w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false)
    });
    let alive = app.try_state::<WindowLifecycle>().is_some_and(|lifecycle| {
        lifecycle
            .0
            .lock()
            .map(|lc| lc.phase == MainWindowPhase::Alive)
            .unwrap_or(false)
    });
    #[cfg(any(target_os = "linux", windows))]
    let foreign_active = {
        let count = zhub_core::platform::foreign_zapret_processes(None).len();
        if state.zapret_active { count > 1 } else { count > 0 }
    };
    #[cfg(not(any(target_os = "linux", windows)))]
    let foreign_active = state.zapret_install.service_active && !state.zapret_active;
    let (window_label, zapret_label, zapret_enabled, proxy_label) = tray_dynamic_labels(
        &state.ui_prefs.language,
        visible && alive,
        &state.mode,
        state.zapret_active,
        foreign_active,
        !state.busy.is_empty() || state.scan.running,
        state.tg_proxy.running,
    );
    for (item, (id, ru, en)) in tray.items.iter().zip(TRAY_ITEMS) {
        match id {
            TRAY_ID_OPEN_WINDOW => {
                let _ = item.set_text(window_label.clone());
            }
            TRAY_ID_TOGGLE_ZAPRET => {
                let _ = item.set_text(zapret_label.clone());
                let _ = item.set_enabled(zapret_enabled);
            }
            "toggle_proxy" => {
                let _ = item.set_text(proxy_label.clone());
            }
            _ => {
                let _ = item.set_text(if state.ui_prefs.language == "en" { en } else { ru });
            }
        }
    }
}

fn spawn_tray_state_poller(
    app: AppHandle,
    manager: Arc<AppManager>,
    daemon: Arc<LinuxDaemonClient>,
) {
    tauri::async_runtime::spawn(async move {
        loop {
            #[cfg(unix)]
            if daemon.is_connected() {
                match daemon.call::<AppState>("get_state", serde_json::json!({})).await {
                    Ok(mut state) => {
                        daemon_client::overlay_local_gui_state(&mut state, &manager, true);
                        refresh_tray(&app, Some(&state));
                    }
                    Err(_) => refresh_tray(&app, None),
                }
            } else {
                refresh_tray(&app, Some(&manager.get_state()));
            }
            #[cfg(not(unix))]
            {
                let _ = &daemon;
                refresh_tray(&app, Some(&manager.get_state()));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

async fn stop_managed_services(manager: &Arc<AppManager>, daemon: &Arc<LinuxDaemonClient>) {
    // On Linux when the root systemd daemon is managing system-wide Zapret/VPN/TG proxy,
    // closing or exiting the GUI must NOT tear down active daemon protection.
    if cfg!(unix) && daemon.is_connected() {
        return;
    }

    let state = manager.get_state();
    if !state.scan.running
        && !state.zapret_active
        && state.mode == "off"
        && !state.tg_proxy.running
        && state.game_settings.twitch_1080p_mode != "sni_proxy"
    {
        return;
    }

    let mgr = manager.clone();
    let result = tokio::time::timeout(SHUTDOWN_TIMEOUT, async move {
        if state.scan.running {
            if let Err(err) = mgr.cancel_scan().await {
                tracing::warn!("failed to cancel scan during shutdown: {err}");
            }
        }
        if state.zapret_active || state.mode != "off" || state.game_settings.twitch_1080p_mode == "sni_proxy" {
            if let Err(err) = mgr.stop_for_shutdown().await {
                tracing::warn!("failed to stop active mode during shutdown: {err}");
            }
        }
        if state.tg_proxy.running {
            mgr.stop_tg_proxy().await;
        }
    })
    .await;

    if result.is_err() {
        tracing::warn!("timed out stopping managed services during shutdown");
    }
}

fn spawn_event_bridge(
    app_handle: AppHandle,
    manager: Arc<AppManager>,
    daemon: Arc<LinuxDaemonClient>,
    mut rx: broadcast::Receiver<AppEvent>,
) {
    tauri::async_runtime::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(AppEvent::StateChanged(mut state)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    state.capabilities.daemon_connected = false;
                    if let Err(err) = app_handle.emit(EVENT_STATE_CHANGED, &state) {
                        tracing::warn!("failed to emit {EVENT_STATE_CHANGED}: {err}");
                    }
                }
                Ok(AppEvent::ScanProgress(progress)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    if let Err(err) = app_handle.emit(EVENT_SCAN_PROGRESS, &progress) {
                        tracing::warn!("failed to emit {EVENT_SCAN_PROGRESS}: {err}");
                    }
                }
                Ok(AppEvent::DownloadProgress(progress)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    if let Err(err) = app_handle.emit(EVENT_DOWNLOAD_PROGRESS, &progress) {
                        tracing::warn!("failed to emit {EVENT_DOWNLOAD_PROGRESS}: {err}");
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    tracing::warn!("event stream lagged by {skipped} messages; emitting latest state");
                    let mut latest = manager.get_state();
                    latest.capabilities.daemon_connected = false;
                    if let Err(err) = app_handle.emit(EVENT_STATE_CHANGED, &latest) {
                        tracing::warn!("failed to emit resync {EVENT_STATE_CHANGED}: {err}");
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    tracing::debug!("event stream closed; stopping bridge");
                    break;
                }
            }
        }
    });
}

fn setup_tray(
    app: &tauri::App,
    manager: Arc<AppManager>,
    daemon: Arc<LinuxDaemonClient>,
    shutdown_flag: Arc<AtomicBool>,
) -> tauri::Result<()> {
    let lang = manager.get_state().ui_prefs.language;
    let menu = Menu::new(app)?;
    let mut items = Vec::new();
    for (id, ru, en) in TRAY_ITEMS {
        if matches!(id, TRAY_ID_TOGGLE_ZAPRET | "vpn" | TRAY_ID_QUIT) {
            menu.append(&PredefinedMenuItem::separator(app)?)?;
        }
        let item = MenuItem::with_id(app, id, if lang == "en" { en } else { ru }, true, None::<&str>)?;
        menu.append(&item)?;
        items.push(item);
    }
    app.manage(TrayLabels {
        items,
        latest_state: Mutex::new(None),
    });
    app.manage(TrayTarget::default());
    refresh_tray(app.handle(), Some(&manager.get_state()));
    spawn_tray_state_poller(app.handle().clone(), manager.clone(), daemon.clone());

    let mut builder = TrayIconBuilder::with_id("zhub-tray")
        .menu(&menu)
        .tooltip(concat!("ZHub ",env!("CARGO_PKG_VERSION")))
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            let id = event.id().as_ref().to_string();
            let app_handle = app_handle.clone();
            let mgr = manager.clone();
            let daemon = daemon.clone();
            let flag = shutdown_flag.clone();
            tauri::async_runtime::spawn(async move {
                match id.as_str() {
                    TRAY_ID_OPEN_WINDOW => {
                        request_open_main_window(app_handle);
                    }
                    TRAY_ID_TOGGLE_ZAPRET => {
                        #[cfg(unix)]
                        if daemon.is_connected() {
                            match daemon.call::<AppState>("get_state", serde_json::json!({})).await {
                                Ok(state) => {
                                    let target_mode = if state.mode == "off" { "zapret" } else { "off" };
                                    match daemon
                                        .call::<AppState>(
                                            "set_mode",
                                            serde_json::json!({"mode": target_mode}),
                                        )
                                        .await
                                    {
                                        Ok(state) => refresh_tray(&app_handle, Some(&state)),
                                        Err(err) => {
                                            tracing::warn!(
                                                "tray daemon toggle_zapret ({target_mode}) failed: {err}"
                                            );
                                            refresh_tray(&app_handle, None);
                                            request_open_main_window(app_handle.clone());
                                        }
                                    }
                                    return;
                                }
                                Err(err) => {
                                    tracing::warn!("tray daemon get_state failed: {err}");
                                }
                            }
                        }
                        let state = mgr.get_state();
                        let target_mode = if state.mode == "off" { "zapret" } else { "off" };
                        match mgr.set_mode(target_mode.to_string()).await {
                            Ok(state) => refresh_tray(&app_handle, Some(&state)),
                            Err(err) => {
                                tracing::warn!("tray toggle_zapret ({target_mode}) failed: {err}");
                                refresh_tray(&app_handle, None);
                                request_open_main_window(app_handle.clone());
                            }
                        }
                    }
                    "toggle_proxy" => {
                        let result = async {
                            let state = get_state(app_handle.state(), app_handle.state()).await?;
                            toggle_tg_proxy(app_handle.state(), app_handle.state(), !state.tg_proxy.running).await
                        }.await;
                        match result {
                            Ok(state) => refresh_tray(&app_handle, Some(&state)),
                            Err(err) => {
                                tracing::warn!("tray Telegram proxy toggle failed: {err}");
                                open_tray_page(app_handle, "telegram");
                            }
                        }
                    }
                    TRAY_ID_CHECK_SERVICES => {
                        open_tray_page(app_handle.clone(), "services");
                        #[cfg(unix)]
                        if daemon.is_connected() {
                            if let Err(err) = daemon
                                .call::<AppState>(
                                    "run_check",
                                    serde_json::json!({"services": null, "failed_only": false}),
                                )
                                .await
                            {
                                tracing::warn!("tray daemon check_services failed: {err}");
                            }
                            return;
                        }
                        if let Err(err) = mgr.run_check(None, false).await {
                            tracing::warn!("tray check_services failed: {err}");
                        }
                    }
                    TRAY_ID_QUIT => {
                        if !flag.swap(true, Ordering::SeqCst) {
                            stop_managed_services(&mgr, &daemon).await;
                            app_handle.exit(0);
                        }
                    }
                    _ => {
                        if let Some((page, _, _)) = TRAY_ITEMS.iter().find(|item| item.0 == id) {
                            open_tray_page(app_handle, page);
                        }
                    }
                }
            });
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                request_open_main_window(tray.app_handle().clone());
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

#[cfg(unix)]
async fn daemon_call_state(
    daemon: &LinuxDaemonClient,
    mgr: &AppManager,
    method: &str,
    params: serde_json::Value,
) -> Result<AppState, String> {
    let mut state: AppState = daemon.call(method, params).await?;
    daemon_client::overlay_local_gui_state(&mut state, mgr, true);
    Ok(state)
}

#[cfg(unix)]
async fn daemon_call_import_vpn(
    daemon: &LinuxDaemonClient,
    mgr: &AppManager,
    method: &str,
    params: serde_json::Value,
) -> Result<ImportVpnResult, String> {
    let mut res: ImportVpnResult = daemon.call(method, params).await?;
    daemon_client::overlay_local_gui_state(&mut res.state, mgr, true);
    Ok(res)
}

fn sync_tele2drive_state(mgr: &AppManager, state: &mut AppState) {
    state.tg_proxy.tele2drive =
        mgr.sync_tele2drive_bridge_for(&state.tg_proxy.settings, state.tg_proxy.helper_running);
}

fn local_state_disconnected(mgr: &AppManager) -> AppState {
    let mut st = mgr.get_state();
    sync_tele2drive_state(mgr, &mut st);
    st.capabilities.daemon_connected = false;
    st
}

#[tauri::command]
async fn vpn_component_versions(mgr: State<'_, Arc<AppManager>>, online: bool) -> Result<serde_json::Value,String> {
    zhub_core::components::versions(mgr.paths(), online).await
}

#[tauri::command]
#[cfg_attr(windows, allow(unused_variables))]
async fn install_vpn_component(mgr: State<'_, Arc<AppManager>>, daemon: State<'_, Arc<LinuxDaemonClient>>, id: String) -> Result<Option<AppState>,String> {
    #[cfg(windows)]
    { mgr.install_vpn_component(&id).await.map(Some) }
    #[cfg(not(windows))]
    {
        let current = if daemon.is_connected() {
            daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await?
        } else { mgr.get_state() };
        if current.profiles.iter().any(|p| Some(&p.id) == current.active_profile.as_ref() && p.kind == id) {
            return Err("Disconnect the active VPN before updating its component".into());
        }
        if !zhub_core::components::install(&id).await? { return Ok(None); }
        let state = refresh_vpn_components(mgr, daemon).await?;
        if (id == "openvpn" && !state.capabilities.openvpn_found) ||
            (id == "amneziawg" && !state.capabilities.amneziawg_found) {
            return Err(format!("{id} executable missing after installation"));
        }
        Ok(Some(state))
    }
}

#[tauri::command]
#[cfg_attr(windows, allow(unused_variables))]
async fn refresh_vpn_components(
    mgr: State<'_, Arc<AppManager>>, daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "refresh_vpn_components", serde_json::json!({})).await;
    }
    Ok(mgr.refresh_vpn_components())
}

#[tauri::command]
async fn uninstall_amneziawg(mgr: State<'_, Arc<AppManager>>) -> Result<AppState, String> {
    mgr.uninstall_amneziawg().await
}

#[tauri::command]
fn tunnel_octets() -> Option<(u64, u64)> {
    zhub_core::platform::tunnel_octets()
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn reconnect_daemon(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    let connected = daemon.reconnect().await;
    #[cfg(unix)]
    if connected {
        if let Ok(state) = daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await
        {
            return Ok(state);
        }
    }
    let _ = connected;
    Ok(local_state_disconnected(&mgr))
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn get_state(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        if let Ok(state) = daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await
        {
            return Ok(state);
        }
    }
    Ok(local_state_disconnected(&mgr))
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn set_mode(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    mode: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "set_mode", serde_json::json!({"mode": mode}))
            .await;
    }
    let mut st = mgr.set_mode(mode).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_settings(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: SettingsPatch,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        // Keep desktop autostart and window/tray prefs strictly in the unprivileged GUI process
        // so the root daemon never writes to /root/.config/autostart/zhub.desktop.
        if patch.autostart.is_some()
            || patch.start_minimized.is_some()
            || patch.close_to_tray.is_some()
            || patch.minimize_to_tray.is_some()
        {
            let local_patch = SettingsPatch {
                autostart: patch.autostart,
                start_minimized: patch.start_minimized,
                close_to_tray: patch.close_to_tray,
                minimize_to_tray: patch.minimize_to_tray,
                ..Default::default()
            };
            mgr.update_settings(local_patch)
                .map_err(|e| e.to_string())?;
        }
        let mut daemon_patch = patch;
        daemon_patch.autostart = None;
        daemon_patch.start_minimized = None;
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_settings",
            serde_json::json!({"patch": daemon_patch}),
        )
        .await;
    }
    let mut st = mgr.update_settings(patch).map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_ui_prefs(
    app: AppHandle,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: UiPrefsPatch,
) -> Result<AppState, String> {
    // Always resolve theme & persist UI prefs in the unprivileged user session first.
    let mut local = mgr
        .update_ui_prefs(patch.clone())
        .map_err(|e| e.to_string())?;
    if patch.language.is_some() {
        refresh_tray(&app, Some(&local));
    }
    #[cfg(unix)]
    if daemon.is_connected() {
        if let Ok(state) = daemon_call_state(
            &daemon,
            &mgr,
            "update_ui_prefs",
            serde_json::json!({"patch": patch}),
        )
        .await
        {
            return Ok(state);
        }
    }
    local.capabilities.daemon_connected = false;
    Ok(local)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn refresh_system_theme(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    // Always detect desktop theme strictly in the unprivileged user GUI session.
    let mgr_clone = mgr.inner().clone();
    let mut local = tauri::async_runtime::spawn_blocking(move || {
        mgr_clone.refresh_system_theme().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    #[cfg(unix)]
    if daemon.is_connected() {
        if let Ok(state) = daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await
        {
            return Ok(state);
        }
    }
    local.capabilities.daemon_connected = false;
    Ok(local)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn run_check(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    services: Option<Vec<String>>,
    failed_only: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "run_check",
            serde_json::json!({"services": services, "failed_only": failed_only}),
        )
        .await;
    }
    let mut st = mgr
        .run_check(services, failed_only)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn run_failover(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    strategy_id: Option<String>,
    force: bool,
    quick: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "run_failover",
            serde_json::json!({"strategy_id": strategy_id, "force": force, "quick": quick}),
        )
        .await;
    }
    let mut st = mgr
        .run_failover(strategy_id, force, quick)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn cancel_scan(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "cancel_scan", serde_json::json!({})).await;
    }
    let mut st = mgr.cancel_scan().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn undo_strategy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "undo_strategy", serde_json::json!({})).await;
    }
    let mut st = mgr.undo_strategy().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn get_zapret_config(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    strategy_id: Option<String>,
) -> Result<ZapretConfigPayload, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "get_zapret_config",
                serde_json::json!({"strategy_id": strategy_id}),
            )
            .await;
    }
    mgr.get_zapret_config(strategy_id)
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_zapret_config(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    payload: SaveZapretConfigRequest,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_zapret_config",
            serde_json::json!({"payload": payload}),
        )
        .await;
    }
    let mut st = mgr
        .save_zapret_config(payload)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_custom_strategy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    name: String,
    config: ZapretConfig,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_custom_strategy",
            serde_json::json!({"name": name, "config": config}),
        )
        .await;
    }
    let mut st = mgr
        .save_custom_strategy(name, config)
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn delete_custom_strategy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "delete_custom_strategy",
            serde_json::json!({"id": id}),
        )
        .await;
    }
    let mut st = mgr.delete_custom_strategy(id).map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_strategy(
    manager: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    name: String,
    content: String,
    apply_now: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &manager,
            "import_strategy",
            serde_json::json!({"name": name, "content": content, "apply_now": apply_now}),
        )
        .await;
    }
    let mut st = manager
        .import_strategy(name, content, apply_now)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn export_strategy_link(
    manager: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    strategy_id: String,
) -> Result<String, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "export_strategy_link",
                serde_json::json!({"strategy_id": strategy_id}),
            )
            .await;
    }
    manager
        .export_strategy_link(strategy_id)
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn check_updates(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "check_updates", serde_json::json!({})).await;
    }
    let mut st = mgr.check_updates().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn install_official_zapret(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "install_official_zapret",
            serde_json::json!({}),
        )
        .await;
    }
    let mut st = mgr
        .install_official_zapret()
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn diagnose_installation(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<DiagnosticReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        let mut report: DiagnosticReport = daemon
            .call("diagnose_installation", serde_json::json!({}))
            .await?;
        // The root daemon cannot see the user's desktop session, so the GUI
        // replaces the autostart diagnostic with its local report.
        let local = mgr.get_state();
        let autostart_ok = !local.autostart
            || (local.autostart_report.xdg_entry
                && (local.autostart_report.session_entry.is_some()
                    || matches!(
                        local.autostart_report.environment.as_str(),
                        "xdg" | "windows"
                    )));
        report.items.retain(|item| item.id != "autostart");
        report.items.push(zhub_core::DiagnosticItem {
            id: "autostart".to_string(),
            label: "Autostart".to_string(),
            ok: autostart_ok,
            detail: match &local.autostart_report.session_entry {
                Some(path) => format!("{} ({})", local.autostart_report.detail, path),
                None => local.autostart_report.detail.clone(),
            },
            severity: if autostart_ok {
                "info".to_string()
            } else {
                "warning".to_string()
            },
            targets: Vec::new(),
        });
        report.ok = report.ok && autostart_ok;
        return Ok(report);
    }
    mgr.diagnose_installation()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn diagnose_network(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<NetworkReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("diagnose_network", serde_json::json!({})).await;
    }
    mgr.diagnose_network().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn diagnose_site(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    url: String,
) -> Result<SiteDoctorReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("diagnose_site", serde_json::json!({"url": url}))
            .await;
    }
    mgr.diagnose_site(url).await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn recover_network(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "recover_network", serde_json::json!({})).await;
    }
    let mut st = mgr.recover_network().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_game_settings(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: GameSettingsPatch,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_game_settings",
            serde_json::json!({"patch": patch}),
        )
        .await;
    }
    let mut st = mgr
        .update_game_settings(patch)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn apply_game_fix(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    fix_id: String,
    enabled: bool,
    apply_recommended: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "apply_game_fix",
            serde_json::json!({
                "fix_id": fix_id,
                "enabled": enabled,
                "apply_recommended": apply_recommended,
            }),
        )
        .await;
    }
    let mut st = mgr
        .apply_game_fix(fix_id, enabled, apply_recommended)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn set_twitch_1080p_mode(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    mode: String,
    custom_ip: Option<String>,
    services: Option<Vec<String>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "set_twitch_1080p_mode",
            serde_json::json!({
                "mode": mode,
                "custom_ip": custom_ip,
                "services": services,
            }),
        )
        .await;
    }
    let mut st = mgr
        .set_twitch_1080p_mode(mode, custom_ip, services)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn check_network_conflicts(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<Vec<zhub_core::types::DiagnosticItem>, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("check_network_conflicts", serde_json::json!({}))
            .await;
    }
    let mgr = mgr.inner().clone();
    tokio::task::spawn_blocking(move || mgr.check_network_conflicts())
        .await
        .map_err(|_| "Conflict check unavailable".to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn stop_conflict_target(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    pid: Option<u32>,
    service: Option<String>,
) -> Result<Vec<zhub_core::types::DiagnosticItem>, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "stop_conflict_target",
                serde_json::json!({"pid": pid, "service": service}),
            )
            .await;
    }
    let mgr = mgr.inner().clone();
    tokio::task::spawn_blocking(move || mgr.stop_conflict_target(pid, service))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn test_youtube_cdn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::types::GameTestReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("test_youtube_cdn", serde_json::json!({})).await;
    }
    mgr.test_youtube_cdn().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn generate_warp_profile(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    format: Option<String>,
    options: Option<zhub_core::types::WarpGeneratorOptions>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "generate_warp_profile",
            serde_json::json!({ "format": format, "options": options }),
        )
        .await;
    }
    let mut st = mgr
        .generate_warp_profile(format.as_deref(), options)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn run_targeted_scan(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    favorites_only: bool,
    target_domain: Option<String>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "run_targeted_scan",
            serde_json::json!({
                "favorites_only": favorites_only,
                "target_domain": target_domain,
            }),
        )
        .await;
    }
    let mut st = mgr
        .run_targeted_scan(favorites_only, target_domain)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn reinstall_zapret(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "reinstall_zapret", serde_json::json!({})).await;
    }
    let mut st = mgr.reinstall_zapret().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn check_twitch_sni(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    custom_ip: Option<String>,
) -> Result<zhub_core::types::TwitchSniProbeResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "check_twitch_sni",
                serde_json::json!({ "custom_ip": custom_ip }),
            )
            .await;
    }
    mgr.check_twitch_sni(custom_ip)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn check_strategy_updates(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::types::StrategyUpdateReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("check_strategy_updates", serde_json::json!({}))
            .await;
    }
    Ok(mgr.check_strategy_updates().await)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sync_upstream_strategies(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    filenames: Vec<String>,
) -> Result<zhub_core::types::StrategySyncOutcome, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        let mut outcome: zhub_core::types::StrategySyncOutcome = daemon
            .call(
                "sync_upstream_strategies",
                serde_json::json!({ "filenames": filenames }),
            )
            .await?;
        daemon_client::overlay_local_gui_state(&mut outcome.state, &mgr, true);
        return Ok(outcome);
    }
    let mut outcome = mgr
        .sync_upstream_strategies(filenames)
        .await
        .map_err(|e| e.to_string())?;
    outcome.state.capabilities.daemon_connected = false;
    Ok(outcome)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_flowseal_ipset(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_flowseal_ipset",
            serde_json::json!({}),
        )
        .await;
    }
    let mut st = mgr
        .update_flowseal_ipset()
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn test_game_fixes(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<GameTestReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("test_game_fixes", serde_json::json!({})).await;
    }
    mgr.test_game_fixes().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn probe_custom_game_server(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    address: String,
) -> Result<CustomServerProbeResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "probe_custom_game_server",
                serde_json::json!({"address": address}),
            )
            .await;
    }
    mgr.probe_custom_game_server(address)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn probe_custom_endpoint(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    address: String,
    port: Option<u16>,
) -> Result<CustomEndpointProbeResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "probe_custom_endpoint",
                serde_json::json!({"address": address, "port": port}),
            )
            .await;
    }
    mgr.probe_custom_endpoint(address, port)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn add_custom_game_ip(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    address: String,
    mode: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "add_custom_game_ip",
            serde_json::json!({"address": address, "mode": mode}),
        )
        .await;
    }
    let mut st = mgr
        .add_custom_game_ip(address, mode)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn remove_custom_game_ip(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    cidr: String,
    mode: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "remove_custom_game_ip",
            serde_json::json!({"cidr": cidr, "mode": mode}),
        )
        .await;
    }
    let mut st = mgr
        .remove_custom_game_ip(cidr, mode)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn apply_game_scenario(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    scenario: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "apply_game_scenario",
            serde_json::json!({"scenario": scenario}),
        )
        .await;
    }
    let mut st = mgr
        .apply_game_scenario(scenario)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn toggle_tg_proxy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    enabled: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "toggle_tg_proxy",
            serde_json::json!({"enabled": enabled}),
        )
        .await;
    }
    let mut st = mgr
        .toggle_tg_proxy(enabled)
        .await
        .map_err(|e| e.to_string())?;
    sync_tele2drive_state(&mgr, &mut st);
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_tg_proxy_settings(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: TgProxySettingsPatch,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_tg_proxy_settings",
            serde_json::json!({"patch": patch}),
        )
        .await;
    }
    let mut st = mgr
        .update_tg_proxy_settings(patch)
        .await
        .map_err(|e| e.to_string())?;
    sync_tele2drive_state(&mgr, &mut st);
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn regenerate_tg_proxy_secret(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "regenerate_tg_proxy_secret",
            serde_json::json!({}),
        )
        .await;
    }
    let mut st = mgr
        .regenerate_tg_proxy_secret()
        .await
        .map_err(|e| e.to_string())?;
    sync_tele2drive_state(&mgr, &mut st);
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn replace_tele2drive_config(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        let mut st =
            daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await?;
        let tele2drive = mgr.replace_tele2drive_config_for(
            &st.tg_proxy.settings,
            st.tg_proxy.helper_running,
        );
        st.tg_proxy.tele2drive = tele2drive;
        return Ok(st);
    }
    let mut st = mgr.get_state();
    {
        let tele2drive = mgr.replace_tele2drive_config_for(
            &st.tg_proxy.settings,
            st.tg_proxy.helper_running,
        );
        st.tg_proxy.tele2drive = tele2drive;
    }
    st.capabilities.daemon_connected = false;
    Ok(st)
}

const PHONE_PROXY_RULE_NAME: &str = "ZHub TG WS Proxy (private LAN)";

#[cfg(windows)]
fn phone_proxy_netsh() -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(r"C:\Windows\System32\netsh.exe");
    cmd.creation_flags(0x08000000).args(["advfirewall", "firewall"]);
    cmd
}

#[cfg(windows)]
fn netsh_output_detail(out: &std::process::Output) -> String {
    let stdout = zhub_core::platform::decode_windows_oem(&out.stdout);
    let stderr = zhub_core::platform::decode_windows_oem(&out.stderr);
    [stdout, stderr]
        .into_iter()
        .flat_map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect::<Vec<_>>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(windows)]
fn phone_proxy_rule_exists() -> Result<bool, String> {
    let rule = format!("name={PHONE_PROXY_RULE_NAME}");
    let out = phone_proxy_netsh()
        .args(["show", "rule", &rule])
        .output()
        .map_err(|e| e.to_string())?;
    Ok(out.status.success())
}

#[tauri::command]
async fn phone_proxy_rule_status() -> Result<bool, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(phone_proxy_rule_exists)
            .await
            .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// Opt-in, scoped to the current proxy executable, private network and LAN endpoint.
/// No command strings, addresses, ports or executable names come from the webview.
#[tauri::command]
async fn phone_proxy_rule(mgr: State<'_, Arc<AppManager>>, allow: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        if !zhub_core::platform::is_elevated() {
            return Err("Administrator privileges required".into());
        }
        let tg = mgr.get_state().tg_proxy;
        let ip = tg.lan_ip.as_deref().and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
        if allow && (!tg.running || tg.host != "0.0.0.0" || !ip.is_some_and(|ip| ip.is_private())) {
            return Err("Enable the Wi-Fi proxy first".into());
        }
        let mut exe = std::env::current_exe().map_err(|e| e.to_string())?;
        if tg.helper_running { exe.set_file_name("tg-ws-proxy.exe"); }
        let port = tg.port;
        tauri::async_runtime::spawn_blocking(move || {
            let rule = format!("name={PHONE_PROXY_RULE_NAME}");
            if !allow {
                if !phone_proxy_rule_exists()? {
                    return Ok(());
                }
                let removed = phone_proxy_netsh()
                    .args(["delete", "rule", &rule])
                    .output()
                    .map_err(|e| e.to_string())?;
                if removed.status.success() || !phone_proxy_rule_exists().unwrap_or(false) {
                    return Ok(());
                }
                let detail = netsh_output_detail(&removed);
                return Err(if detail.is_empty() {
                    "Windows Firewall failed to remove the rule".to_string()
                } else {
                    format!("Windows Firewall failed to remove the rule: {detail}")
                });
            }
            let _ = phone_proxy_netsh().args(["delete", "rule", &rule]).output();
            let status = phone_proxy_netsh()
                .args([
                    "add",
                    "rule",
                    &rule,
                    "dir=in",
                    "action=allow",
                    "protocol=TCP",
                    "profile=private",
                    "remoteip=LocalSubnet",
                    "enable=yes",
                ])
                .arg(format!("program={}", exe.display()))
                .arg(format!("localport={port}"))
                .arg(format!("localip={}", ip.unwrap()))
                .output()
                .map_err(|e| e.to_string())?;
            if status.status.success() {
                Ok(())
            } else {
                let detail = netsh_output_detail(&status);
                Err(if detail.is_empty() {
                    "Windows Firewall rejected the rule".to_string()
                } else {
                    format!("Windows Firewall rejected the rule: {detail}")
                })
            }
        }).await.map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    { let _ = (mgr, allow); Err("Windows only".into()) }
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn test_tg_proxy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<TgProxyTestReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("test_tg_proxy", serde_json::json!({})).await;
    }
    mgr.test_tg_proxy().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
async fn list_installed_apps(mgr: State<'_, Arc<AppManager>>) -> Result<Vec<InstalledApp>, String> {
    // Always enumerate desktop applications in the unprivileged user session on Linux.
    let mgr = mgr.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        mgr.list_installed_apps().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_app_rules(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    rules: Vec<AppRouteRule>,
    default_route: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_app_rules",
            serde_json::json!({"rules": rules, "default_route": default_route}),
        )
        .await;
    }
    let mut st = mgr
        .save_app_rules(rules, default_route)
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_combined_rules(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    rules: Vec<AppRouteRule>,
    default_route: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_combined_rules",
            serde_json::json!({"rules": rules, "default_route": default_route}),
        )
        .await;
    }
    let mut st = mgr
        .save_combined_rules(rules, default_route).await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_domain_rules(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    domain_rules: Vec<DomainRouteRule>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_domain_rules",
            serde_json::json!({"domain_rules": domain_rules}),
        )
        .await;
    }
    let mut st = mgr
        .save_domain_rules(domain_rules).await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}


#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_watchlist(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    watchlist: Vec<WatchEntry>,
    remove_domains: Option<Vec<String>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_watchlist",
            serde_json::json!({"watchlist": watchlist, "remove_domains": remove_domains}),
        )
        .await;
    }
    let mut st = mgr
        .save_watchlist_and_remove(watchlist, remove_domains.unwrap_or_default())
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn fix_site_now(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    watch_id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "fix_site_now",
            serde_json::json!({"watch_id": watch_id}),
        )
        .await;
    }
    let mut st = mgr
        .fix_site_now(&watch_id)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn rollback_site_fix(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    watch_id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "rollback_site_fix",
            serde_json::json!({"watch_id": watch_id}),
        )
        .await;
    }
    let mut st = mgr
        .rollback_site_fix(&watch_id)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

// Pure local parser; no manager or daemon connection is required to preview.
#[tauri::command(rename_all = "snake_case")]
fn preview_local_vpn_profile(text: String) -> Result<zhub_core::vpn::LocalProfilePreview, String> {
    zhub_core::vpn::preview_local_vpn_profile(&text).map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_vpn_profiles(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    text: String,
    name: Option<String>,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "import_vpn_profiles",
            serde_json::json!({"text": text, "name": name}),
        )
        .await;
    }
    let mut res = mgr
        .import_vpn_profiles(text, name)
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

const MAX_VPN_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(serde::Serialize)]
struct PickedVpnFile {
    name: String,
    text: String,
}

fn decode_vpn_import_bytes(bytes: &[u8]) -> Result<String, &'static str> {
    if bytes.is_empty() {
        return Err("empty");
    }
    if bytes.len() as u64 > MAX_VPN_IMPORT_FILE_BYTES {
        return Err("size");
    }
    let text = if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let rest = &bytes[2..];
        if rest.len() % 2 != 0 {
            return Err("encoding");
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| "encoding")?
    } else if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        let rest = &bytes[2..];
        if rest.len() % 2 != 0 {
            return Err("encoding");
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| "encoding")?
    } else if bytes.len() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf {
        std::str::from_utf8(&bytes[3..])
            .map_err(|_| "encoding")?
            .to_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    if text.contains('\0') {
        return Err("encoding");
    }
    if text.trim().is_empty() {
        return Err("empty");
    }
    Ok(text)
}

/// Opens a native Win32 file picker (`GetOpenFileNameW`) directly in-process on
/// a dedicated STA COM thread so elevated Administrator sessions and shell
/// extensions (OneDrive, cloud drives) never fail silently or crash WebView2.
#[tauri::command]
#[cfg_attr(not(windows), allow(unused_variables))]
async fn pick_vpn_import_file(window: tauri::WebviewWindow) -> Result<Option<PickedVpnFile>, String> {
    #[cfg(windows)]
    {
        let owner_hwnd = window.hwnd().ok().map(|h| h.0 as isize).unwrap_or(0);
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::System::Com::{
                CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
            };
            use windows_sys::Win32::UI::Controls::Dialogs::{
                CommDlgExtendedError, GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST,
                OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
            };

            struct ComGuard(bool);
            impl Drop for ComGuard {
                fn drop(&mut self) {
                    if self.0 {
                        unsafe { CoUninitialize() };
                    }
                }
            }

            let res: Result<Option<std::path::PathBuf>, &'static str> = (|| {
                let hr = unsafe {
                    CoInitializeEx(
                        std::ptr::null(),
                        (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
                    )
                };
                let _com = ComGuard(hr >= 0);

                let filter: Vec<u16> = "All files (*.*)\0*.*\0VPN configs (*.conf;*.ovpn;*.vpn;*.txt;*.json;*.yaml;*.yml)\0*.conf;*.ovpn;*.vpn;*.txt;*.json;*.yaml;*.yml\0\0"
                    .encode_utf16()
                    .collect();
                let mut file_buf = vec![0u16; 32768];
                let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
                ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
                ofn.hwndOwner = owner_hwnd as HWND;
                ofn.lpstrFilter = filter.as_ptr();
                ofn.nFilterIndex = 1;
                ofn.lpstrFile = file_buf.as_mut_ptr();
                ofn.nMaxFile = file_buf.len() as u32;
                ofn.Flags = OFN_EXPLORER
                    | OFN_FILEMUSTEXIST
                    | OFN_PATHMUSTEXIST
                    | OFN_NOCHANGEDIR
                    | OFN_HIDEREADONLY;

                let mut ok = unsafe { GetOpenFileNameW(&mut ofn) };
                if ok == 0 {
                    let ext = unsafe { CommDlgExtendedError() };
                    if ext == 0 {
                        return Ok(None);
                    }
                    // Retry once without owner HWND if parent window handle caused dialog failure.
                    ofn.hwndOwner = std::ptr::null_mut();
                    file_buf.fill(0);
                    ok = unsafe { GetOpenFileNameW(&mut ofn) };
                    if ok == 0 {
                        return if unsafe { CommDlgExtendedError() } == 0 {
                            Ok(None)
                        } else {
                            Err("read")
                        };
                    }
                }
                let nul_pos = file_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(file_buf.len());
                if nul_pos == 0 {
                    return Ok(None);
                }
                use std::os::windows::ffi::OsStringExt;
                let os = std::ffi::OsString::from_wide(&file_buf[..nul_pos]);
                Ok(Some(std::path::PathBuf::from(os)))
            })();
            let _ = tx.send(res);
        });
        let picked = rx
            .await
            .map_err(|_| "read".to_string())?
            .map_err(|code| code.to_string())?;

        let Some(path) = picked else {
            return Ok(None);
        };
        let meta = std::fs::metadata(&path).map_err(|_| "read".to_string())?;
        if meta.len() > MAX_VPN_IMPORT_FILE_BYTES {
            return Err("size".to_string());
        }
        if meta.len() == 0 {
            return Err("empty".to_string());
        }
        let bytes = std::fs::read(&path).map_err(|_| "read".to_string())?;
        let text = decode_vpn_import_bytes(&bytes).map_err(|c| c.to_string())?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "profile".to_string());
        Ok(Some(PickedVpnFile { name, text }))
    }
    #[cfg(not(windows))]
    {
        Err("unsupported".to_string())
    }
}

#[cfg(test)]
mod vpn_import_file_tests {
    use super::decode_vpn_import_bytes;

    #[test]
    fn decodes_utf8_and_utf16_boms_and_rejects_bad_input() {
        let sample = "# Профиль 🌐\r\n[Interface]\r\nAddress = 192.0.2.1/32\r\n";
        assert_eq!(decode_vpn_import_bytes(sample.as_bytes()).unwrap(), sample);

        let mut utf8_bom = vec![0xef, 0xbb, 0xbf];
        utf8_bom.extend_from_slice(sample.as_bytes());
        assert_eq!(decode_vpn_import_bytes(&utf8_bom).unwrap(), format!("\u{feff}{sample}").trim_start_matches('\u{feff}'));

        let mut utf16le = vec![0xff, 0xfe];
        for u in sample.encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_vpn_import_bytes(&utf16le).unwrap(), sample);

        let mut utf16be = vec![0xfe, 0xff];
        for u in sample.encode_utf16() {
            utf16be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(decode_vpn_import_bytes(&utf16be).unwrap(), sample);

        assert_eq!(decode_vpn_import_bytes(b""), Err("empty"));
        assert_eq!(decode_vpn_import_bytes(b"  \r\n\t "), Err("empty"));
        assert_eq!(decode_vpn_import_bytes(&[0xef, 0xbb, 0xbf, 0xff]), Err("encoding"));
        assert_eq!(decode_vpn_import_bytes(&[0xff, 0xfe, 0x61]), Err("encoding"));
        assert_eq!(decode_vpn_import_bytes(&[0x01, 0x00, 0x7f]), Err("encoding"));
        // Legacy non-BOM fallback matches Blob.text() lossy UTF-8 decode.
        assert_eq!(decode_vpn_import_bytes(&[b'#', b' ', 0xff, b'\r', b'\n']).unwrap(), "# \u{fffd}\r\n");
    }
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_vpn_smart(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    text: String,
    name: Option<String>,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "import_vpn_smart",
            serde_json::json!({"text": text, "name": name}),
        )
        .await;
    }
    let mut res = mgr
        .import_vpn_smart(text, name)
        .await
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn fetch_vpn_subscription(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    url: String,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "fetch_vpn_subscription",
            serde_json::json!({"url": url}),
        )
        .await;
    }
    let mut res = mgr
        .fetch_vpn_subscription(url)
        .await
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn refresh_vpn_subscription(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    subscription_id: String,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "refresh_vpn_subscription",
            serde_json::json!({"subscription_id": subscription_id}),
        )
        .await;
    }
    let mut res = mgr
        .refresh_vpn_subscription(subscription_id)
        .await
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_status(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("sub_proxy_status", serde_json::json!({})).await;
    }
    Ok(mgr.sub_proxy_status().await)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_create(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    url: String,
    custom_hwid: Option<String>,
    name: Option<String>,
) -> Result<zhub_core::sub_proxy::SubProxyCreateResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "sub_proxy_create",
                serde_json::json!({
                    "url": url,
                    "custom_hwid": custom_hwid,
                    "name": name,
                }),
            )
            .await;
    }
    mgr.sub_proxy_create(url, custom_hwid, name)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_update_hwid(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
    custom_hwid: Option<String>,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "sub_proxy_update_hwid",
                serde_json::json!({
                    "id": id,
                    "custom_hwid": custom_hwid,
                }),
            )
            .await;
    }
    mgr.sub_proxy_update_hwid(id, custom_hwid)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_delete(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("sub_proxy_delete", serde_json::json!({ "id": id }))
            .await;
    }
    mgr.sub_proxy_delete(id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_set_allow_lan(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    allow_lan: bool,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "sub_proxy_set_allow_lan",
                serde_json::json!({ "allow_lan": allow_lan }),
            )
            .await;
    }
    mgr.sub_proxy_set_allow_lan(allow_lan)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_sync_payload(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<zhub_core::sub_proxy::SubProxySyncPayload, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("sub_proxy_sync_payload", serde_json::json!({ "id": id }))
            .await;
    }
    mgr.sub_proxy_sync_payload(id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_start_capture(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::sub_proxy::CaptureSessionStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("sub_proxy_start_capture", serde_json::json!({}))
            .await;
    }
    mgr.sub_proxy_start_capture()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_capture_status(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::sub_proxy::CaptureSessionStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("sub_proxy_capture_status", serde_json::json!({}))
            .await;
    }
    Ok(mgr.sub_proxy_capture_status().await)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_stop_capture(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::sub_proxy::CaptureSessionStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("sub_proxy_stop_capture", serde_json::json!({}))
            .await;
    }
    Ok(mgr.sub_proxy_stop_capture().await)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_set_spoof_identity(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    identity: zhub_core::sub_proxy::DeviceIdentity,
    enabled: bool,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "sub_proxy_set_spoof_identity",
                serde_json::json!({
                    "identity": identity,
                    "enabled": enabled,
                }),
            )
            .await;
    }
    mgr.sub_proxy_set_spoof_identity(identity, enabled)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_set_spoof_enabled(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    enabled: bool,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "sub_proxy_set_spoof_enabled",
                serde_json::json!({ "enabled": enabled }),
            )
            .await;
    }
    mgr.sub_proxy_set_spoof_enabled(enabled)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn sub_proxy_clear_spoof_identity(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<zhub_core::sub_proxy::SubProxyStatus, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("sub_proxy_clear_spoof_identity", serde_json::json!({}))
            .await;
    }
    mgr.sub_proxy_clear_spoof_identity()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn delete_vpn_group(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    group_key: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "delete_vpn_group",
            serde_json::json!({"group_key": group_key}),
        )
        .await;
    }
    let mut st = mgr
        .delete_vpn_group(group_key)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn install_singbox(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "install_singbox", serde_json::json!({})).await;
    }
    let mut st = mgr.install_singbox().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn connect_vpn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "connect_vpn", serde_json::json!({"id": id}))
            .await;
    }
    let mut st = mgr.connect_vpn(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn connect_combined(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "connect_combined", serde_json::json!({"id": id}))
            .await;
    }
    let mut st = mgr.connect_combined(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn ping_vpn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "ping_vpn", serde_json::json!({"id": id})).await;
    }
    let mut st = mgr.ping_vpn(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn ping_vpn_batch(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    ids: Vec<String>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "ping_vpn_batch", serde_json::json!({"ids": ids})).await;
    }
    let mut st = mgr.ping_vpn_batch(ids).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn delete_vpn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "delete_vpn", serde_json::json!({"id": id})).await;
    }
    let mut st = mgr.delete_vpn(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn export_encrypted_backup(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    passphrase: String,
) -> Result<String, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "export_encrypted_backup",
                serde_json::json!({"passphrase": passphrase}),
            )
            .await;
    }
    let mgr = mgr.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        mgr.export_encrypted_backup(passphrase)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_encrypted_backup(
    app: AppHandle,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    base64_blob: String,
    passphrase: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "import_encrypted_backup",
            serde_json::json!({"base64_blob": base64_blob, "passphrase": passphrase}),
        )
        .await;
    }
    let mgr = mgr.inner().clone();
    let mut st = tauri::async_runtime::spawn_blocking(move || {
        mgr.import_encrypted_backup(base64_blob, passphrase)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    st.capabilities.daemon_connected = false;
    refresh_tray(&app, Some(&st));
    Ok(st)
}

static APP_PACKAGE: tokio::sync::Mutex<Option<zhub_core::app_update::Package>> =
    tokio::sync::Mutex::const_new(None);

#[tauri::command]
async fn prepare_app_update(tag: String) -> Result<(), String> {
    let mut slot = APP_PACKAGE.lock().await;
    if slot.as_ref().is_none_or(|p| p.tag != tag) {
        *slot = Some(zhub_core::app_update::download(&tag).await?);
    }
    Ok(())
}

#[tauri::command]
async fn install_app_update(tag: String, app: tauri::AppHandle) -> Result<(), String> {
    let mut slot = APP_PACKAGE.lock().await;
    if !slot.as_ref().is_some_and(|p| p.tag == tag) {
        return Err("Update not ready".into());
    }
    let package = slot.take().unwrap();
    let (package, result) = tauri::async_runtime::spawn_blocking(move || {
        let result = package.install();
        (package, result)
    }).await.map_err(|e| e.to_string())?;
    if let Err(error) = result {
        *slot = Some(package);
        return Err(error);
    }
    #[cfg(target_os = "linux")]
    {
        // The installer replaced /proc/self/exe. Relaunch the installed path as the
        // desktop user only after the old process releases its single-instance lock.
        std::process::Command::new("/bin/sh")
            .args(["-c", r#"while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; exec /usr/local/bin/zhub"#, "zhub-restart"])
            .arg(std::process::id().to_string())
            .spawn().map_err(|e| format!("Перезапустите ZHub вручную: {e}"))?;
        app.exit(0);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = app;
    Ok(())
}

pub fn run() {
    zhub_core::init_crypto_provider();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    #[cfg(windows)]
    let (_instance_guard, activation) = match windows_instance::claim() {
        Ok(windows_instance::Launch::Primary(guard, event)) => (Some(guard), Some(event)),
        Ok(windows_instance::Launch::Forwarded) => return,
        Ok(windows_instance::Launch::Legacy) => (None, None),
        Err(err) => {
            window_log(&format!("instance check failed: {err}"));
            return;
        }
    };
    #[cfg(windows)]
    let use_plugin = activation.is_none();
    #[cfg(not(windows))]
    let use_plugin = true;
    let mut builder = tauri::Builder::default();
    if use_plugin {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if args.iter().any(|arg| arg == "--minimized") {
                return;
            }
            // Return from the native activation message before focusing WebView2.
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                for _ in 0..100 {
                    if handle.try_state::<WindowLifecycle>().is_some() {
                        request_open_main_window(handle);
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            });
        }));
    }
    let app = builder
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            #[cfg(target_os = "linux")]
            zhub_core::tele2drive::watch_autostart();
            let manager = AppManager::new(AppPaths::discover());
            let daemon = LinuxDaemonClient::new();
            let shutdown_flag = Arc::new(AtomicBool::new(false));
            let lifecycle = Arc::new(Mutex::new(WindowLifecycleState::default()));
            #[cfg(windows)]
            {
                window_log("startup");
                lifecycle.lock().unwrap().fallback = std::env::args_os().any(|a| a == "--safe-window");
            }

            app.manage(manager.clone());
            app.manage(daemon.clone());
            app.manage(ShutdownFlag(shutdown_flag.clone()));
            app.manage(WindowLifecycle(lifecycle.clone()));
            #[cfg(windows)]
            if let Some(event) = activation {
                windows_instance::listen(event, app.handle().clone());
            }

            // On Linux, probe zhub-daemon immediately so the first get_state sees
            // live daemon state and we avoid starting a duplicate local scheduler/TG proxy.
            let daemon_connected_at_boot = if cfg!(unix) {
                tauri::async_runtime::block_on(daemon.reconnect())
            } else {
                false
            };

            let rx = manager.subscribe();
            spawn_event_bridge(
                app.handle().clone(),
                manager.clone(),
                daemon.clone(),
                rx,
            );
            daemon.spawn_event_subscriber(app.handle().clone(), manager.clone());

            #[cfg(target_os = "linux")]
            if daemon_connected_at_boot {
                let client = daemon.clone();
                let local = manager.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = daemon_call_state(&client, &local, "check_updates", serde_json::json!({})).await;
                });
            }
            if !daemon_connected_at_boot {
                let mgr_sched = manager.clone();
                tauri::async_runtime::spawn(async move {
                    mgr_sched.start_scheduler();
                });
            }

            setup_tray(app, manager.clone(), daemon.clone(), shutdown_flag)?;

            let start_minimized_arg = std::env::args().any(|a| a == "--minimized");
            if start_minimized_arg {
                // Keep 0 WebView processes on --minimized launch and trim initial working set.
                let lc_trim = lifecycle.clone();
                let handle_trim = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    let is_absent = lc_trim
                        .lock()
                        .map(|g| g.phase == MainWindowPhase::Absent)
                        .unwrap_or(false);
                    if is_absent && handle_trim.webview_windows().is_empty() {
                        zhub_core::platform::trim_working_set();
                    }
                });
            } else {
                let theme_mode = manager.window_prefs().2;
                {
                    let mut lc = lifecycle.lock().expect("window lifecycle lock");
                    if lc.phase != MainWindowPhase::Absent {
                        // A second launch has already requested the first window.
                        return Ok(());
                    }
                    lc.phase = MainWindowPhase::Creating;
                }
                match build_main_window(app.handle(), None, &theme_mode) {
                    Ok(win) => {
                        if let Ok(mut lc) = lifecycle.lock() {
                            lc.phase = MainWindowPhase::Alive;
                            lc.minimized = false;
                        }
                        reveal_main_window(&win);
                    }
                    Err(err) => {
                        tracing::error!("failed to create initial main window: {err}");
                        let mut lc = lifecycle.lock().expect("window lifecycle lock");
                        lc.phase = MainWindowPhase::Absent;
                        #[cfg(windows)]
                        if !lc.fallback {
                            lc.fallback = true;
                            drop(lc);
                            request_open_main_window(app.handle().clone());
                        }
                    }
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != MAIN_WINDOW_LABEL {
                return;
            }
            let app_handle = window.app_handle();
            let lifecycle = app_handle.state::<WindowLifecycle>().0.clone();

            match event {
                #[cfg(windows)]
                WindowEvent::Moved(_) => {
                    snapshot_window_bounds(window, &lifecycle);
                }
                WindowEvent::Resized(size) => {
                    #[cfg(windows)]
                    {
                        let is_minimized = size.width == 0
                            && size.height == 0
                            && window.is_minimized().unwrap_or(false);
                        if is_minimized {
                            let became_minimized = {
                                let mut lc = lifecycle.lock().expect("window lifecycle lock");
                                if lc.phase == MainWindowPhase::Alive && !lc.minimized {
                                    lc.minimized = true;
                                    true
                                } else {
                                    false
                                }
                            };
                            if became_minimized {
                                let minimize_to_tray = app_handle
                                    .state::<Arc<AppManager>>()
                                    .window_prefs()
                                    .1;
                                if minimize_to_tray {
                                    request_destroy_main_window(app_handle.clone());
                                } else {
                                    let _ = window.emit(EVENT_WINDOW_PAUSED, true);
                                }
                            }
                            return;
                        }
                    }
                    if size.width > 0 && size.height > 0 {
                        let resumed = {
                            let mut lc = lifecycle.lock().expect("window lifecycle lock");
                            if lc.minimized {
                                lc.minimized = false;
                                true
                            } else {
                                false
                            }
                        };
                        if resumed {
                            let _ = window.emit(EVENT_WINDOW_PAUSED, false);
                            let daemon = app_handle.state::<Arc<LinuxDaemonClient>>();
                            if !daemon.is_connected() {
                                let latest =
                                    local_state_disconnected(&app_handle.state::<Arc<AppManager>>());
                                let _ = window.emit(EVENT_STATE_CHANGED, &latest);
                            }
                        }
                        snapshot_window_bounds(window, &lifecycle);
                    }
                }
                WindowEvent::CloseRequested { api, .. } => {
                    #[cfg(windows)]
                    window_log("close requested");
                    let flag = app_handle.state::<ShutdownFlag>().0.clone();
                    if flag.load(Ordering::SeqCst) {
                        return;
                    }
                    let close_to_tray = app_handle
                        .state::<Arc<AppManager>>()
                        .window_prefs()
                        .0;
                    if close_to_tray {
                        // Snapshot normal bounds and let Tauri natively close & destroy "main"
                        // so the WebView unloads cleanly without re-entrancy.
                        snapshot_window_bounds(window, &lifecycle);
                        if let Ok(mut lc) = lifecycle.lock() {
                            if !matches!(lc.phase, MainWindowPhase::Destroying { .. }) {
                                lc.phase = MainWindowPhase::Destroying {
                                    reopen_requested: false,
                                };
                            }
                        }
                    } else if !flag.swap(true, Ordering::SeqCst) {
                        api.prevent_close();
                        let app_handle = app_handle.clone();
                        let mgr = app_handle.state::<Arc<AppManager>>().inner().clone();
                        let daemon = app_handle.state::<Arc<LinuxDaemonClient>>().inner().clone();
                        tauri::async_runtime::spawn(async move {
                            stop_managed_services(&mgr, &daemon).await;
                            app_handle.exit(0);
                        });
                    }
                }
                WindowEvent::Destroyed => {
                    #[cfg(windows)]
                    window_log("window destroyed");
                    let app_handle = app_handle.clone();
                    let flag = app_handle.state::<ShutdownFlag>().0.clone();
                    tauri::async_runtime::spawn(async move {
                        // Wait past the current event-loop turn so tauri-runtime-wry drops
                        // InnerWebView cleanly.
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        #[cfg(windows)]
                        let missing = app_handle.get_webview_window(MAIN_WINDOW_LABEL).is_none();
                        let reopen = {
                            let mut lc = lifecycle.lock().expect("window lifecycle lock");
                            match lc.phase {
                                MainWindowPhase::Destroying { reopen_requested } => {
                                    lc.phase = MainWindowPhase::Absent;
                                    lc.minimized = false;
                                    reopen_requested
                                }
                                #[cfg(windows)]
                                MainWindowPhase::Alive if missing => {
                                    lc.recover_unexpected_loss()
                                }
                                _ => return,
                            }
                        };

                        if reopen && !flag.load(Ordering::SeqCst) {
                            request_open_main_window(app_handle);
                            return;
                        }

                        // Let WebView child processes finish exiting, then trim working set.
                        tokio::time::sleep(Duration::from_millis(1400)).await;
                        let still_absent = lifecycle
                            .lock()
                            .map(|g| g.phase == MainWindowPhase::Absent)
                            .unwrap_or(false);
                        if still_absent
                            && app_handle.webview_windows().is_empty()
                            && !flag.load(Ordering::SeqCst)
                        {
                            zhub_core::platform::trim_working_set();
                        }
                    });
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            tele2drive_installed,
            tele2drive_version_info,
            resolve_host_ip,
            install_tele2drive,
            open_tele2drive,
            take_tray_target,
            reconnect_daemon,
            get_state,
            tunnel_octets,
            vpn_component_versions,
            install_vpn_component,
            refresh_vpn_components,
            uninstall_amneziawg,
            set_mode,
            update_settings,
            update_ui_prefs,
            refresh_system_theme,
            run_check,
            run_failover,
            cancel_scan,
            undo_strategy,
            get_zapret_config,
            save_zapret_config,
            save_custom_strategy,
            delete_custom_strategy,
            import_strategy,
            export_strategy_link,
            check_updates,
            check_strategy_updates,
            sync_upstream_strategies,
            prepare_app_update,
            install_app_update,
            install_official_zapret,
            diagnose_installation,
            diagnose_network,
            diagnose_site,
            recover_network,
            update_game_settings,
            apply_game_fix,
            set_twitch_1080p_mode,
            check_twitch_sni,
            check_network_conflicts,
            stop_conflict_target,
            test_youtube_cdn,
            generate_warp_profile,
            run_targeted_scan,
            reinstall_zapret,
            update_flowseal_ipset,
            test_game_fixes,
            probe_custom_game_server,
            probe_custom_endpoint,
            add_custom_game_ip,
            remove_custom_game_ip,
            apply_game_scenario,
            toggle_tg_proxy,
            update_tg_proxy_settings,
            regenerate_tg_proxy_secret,
            phone_proxy_rule_status,
            phone_proxy_rule,
            test_tg_proxy,
            replace_tele2drive_config,
            list_installed_apps,
            save_app_rules,
            save_combined_rules,
            save_domain_rules,
            save_watchlist,
            fix_site_now,
            rollback_site_fix,
            preview_local_vpn_profile,
            import_vpn_profiles,
            import_vpn_smart,
            pick_vpn_import_file,
            fetch_vpn_subscription,
            refresh_vpn_subscription,
            sub_proxy_status,
            sub_proxy_create,
            sub_proxy_update_hwid,
            sub_proxy_delete,
            sub_proxy_set_allow_lan,
            sub_proxy_sync_payload,
            sub_proxy_start_capture,
            sub_proxy_capture_status,
            sub_proxy_stop_capture,
            sub_proxy_set_spoof_identity,
            sub_proxy_set_spoof_enabled,
            sub_proxy_clear_spoof_identity,
            delete_vpn_group,
            install_singbox,
            connect_vpn,
            connect_combined,
            ping_vpn,
            ping_vpn_batch,
            delete_vpn,
            export_encrypted_backup,
            import_encrypted_backup,
        ])
        .build(tauri::generate_context!())
        .expect("error while building zhub");

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() && !app_handle.state::<ShutdownFlag>().0.load(Ordering::SeqCst) {
                api.prevent_exit();
            }
        }
        RunEvent::Exit => {
            // Synchronously stop locally-managed services on OS shutdown/logoff.
            // On Linux with an active root daemon, stop_managed_services is a no-op so
            // closing the GUI never tears down system-wide Zapret/VPN/TG proxy.
            let flag = app_handle.state::<ShutdownFlag>().0.clone();
            if !flag.swap(true, Ordering::SeqCst) {
                let mgr = app_handle.state::<Arc<AppManager>>().inner().clone();
                let daemon = app_handle.state::<Arc<LinuxDaemonClient>>().inner().clone();
                tauri::async_runtime::block_on(stop_managed_services(&mgr, &daemon));
            }
        }
        _ => {}
    });
}
