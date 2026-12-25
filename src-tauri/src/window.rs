use crate::*;

pub(crate) const MAIN_WINDOW_LABEL: &str = "main";
pub(crate) const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) const EVENT_WINDOW_PAUSED: &str = "window-paused";

pub(crate) const TRAY_ID_OPEN_WINDOW: &str = "open_window";
pub(crate) const TRAY_ID_TOGGLE_ZAPRET: &str = "toggle_zapret";
pub(crate) const TRAY_ID_CHECK_SERVICES: &str = "check_services";
pub(crate) const TRAY_ID_QUIT: &str = "quit";

#[cfg(windows)]
pub(crate) fn window_log(event: &str) {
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

pub(crate) struct ShutdownFlag(pub(crate) Arc<AtomicBool>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MainWindowPhase {
    Absent,
    Creating,
    Alive,
    Destroying { reopen_requested: bool },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SavedWindowBounds {
    #[cfg(windows)]
    x: f64,
    #[cfg(windows)]
    y: f64,
    width: f64,
    height: f64,
    maximized: bool,
}

pub(crate) struct WindowLifecycleState {
    pub(crate) phase: MainWindowPhase,
    pub(crate) minimized: bool,
    pub(crate) bounds: Option<SavedWindowBounds>,
    #[allow(dead_code)]
    pub(crate) last_toggle_at: Option<Instant>,
    #[cfg(any(windows, test))]
    pub(crate) fallback: bool,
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

pub(crate) struct WindowLifecycle(pub(crate) Arc<Mutex<WindowLifecycleState>>);

#[cfg(any(windows, test))]
impl WindowLifecycleState {
    // Never reopen an intentional close or loop if the recovery window also fails.
    pub(crate) fn recover_unexpected_loss(&mut self) -> bool {
        if self.phase != MainWindowPhase::Alive {
            return false;
        }
        self.phase = MainWindowPhase::Absent;
        self.minimized = false;
        self.bounds = None;
        !std::mem::replace(&mut self.fallback, true)
    }
}

pub(crate) fn window_bg_color(theme_mode: &str) -> Color {
    if theme_mode == "light" {
        Color(0xF6, 0xF6, 0xF7, 0xFF)
    } else {
        Color(0x11, 0x11, 0x13, 0xFF)
    }
}

pub(crate) fn snapshot_window_bounds(window: &Window, lifecycle: &Arc<Mutex<WindowLifecycleState>>) {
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

pub(crate) fn build_main_window(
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
        let fallback = app
            .state::<WindowLifecycle>()
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fallback;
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
pub(crate) fn title_bar_reachable(window: (i32, i32, u32), work: (i32, i32, u32, u32)) -> bool {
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
pub(crate) fn recover_window_position(window: &tauri::WebviewWindow) -> tauri::Result<()> {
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

pub(crate) fn reveal_main_window(window: &tauri::WebviewWindow) {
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

/// Recreates (on a worker thread to avoid WebView2 WndProc / WM_COPYDATA deadlocks)
/// or focuses the `"main"` WebView window.
pub(crate) fn request_open_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    let bounds = {
        let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                        let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
pub(crate) fn request_destroy_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    {
        let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                    let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
pub(crate) fn request_toggle_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    {
        let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
    let alive = lifecycle.lock().unwrap_or_else(|e| e.into_inner()).phase == MainWindowPhase::Alive;
    if visible && alive {
        request_destroy_main_window(app);
    } else {
        request_open_main_window(app);
    }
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

