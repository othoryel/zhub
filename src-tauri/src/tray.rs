use crate::*;

// Keep the target until React subscribes, including when the WebView was unloaded.
#[derive(Default)]
pub(crate) struct TrayTarget(pub(crate) Mutex<Option<&'static str>>);

#[tauri::command]
pub(crate) fn take_tray_target(target: State<'_, TrayTarget>) -> Option<&'static str> {
    target.0.lock().ok()?.take()
}

pub(crate) fn open_tray_page(app: AppHandle, page: &'static str) {
    if let Ok(mut target) = app.state::<TrayTarget>().0.lock() {
        *target = Some(page);
    }
    request_open_main_window(app.clone());
    let _ = app.emit_to(MAIN_WINDOW_LABEL, "tray-navigate", ());
}

pub(crate) const TRAY_ITEMS: [(&str, &str, &str); 10] = [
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

type RenderedTrayState = (String, String, String, bool, String);

pub(crate) struct TrayLabels {
    items: Vec<MenuItem<tauri::Wry>>,
    latest_state: Mutex<Option<AppState>>,
    foreign_zapret_count: std::sync::atomic::AtomicUsize,
    last_rendered: Mutex<Option<RenderedTrayState>>,
}

/// Labels for the three stateful tray entries: window, Zapret, TG proxy.
pub(crate) fn tray_dynamic_labels(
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

pub(crate) fn refresh_tray(app: &AppHandle, state: Option<&AppState>) {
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
        let count = tray.foreign_zapret_count.load(Ordering::Relaxed);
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
    let rendered_key = (
        state.ui_prefs.language.clone(),
        window_label.clone(),
        zapret_label.clone(),
        zapret_enabled,
        proxy_label.clone(),
    );
    if let Ok(mut last) = tray.last_rendered.lock() {
        if last.as_ref() == Some(&rendered_key) {
            return;
        }
        *last = Some(rendered_key);
    }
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

pub(crate) fn spawn_tray_state_poller(
    app: AppHandle,
    manager: Arc<AppManager>,
    daemon: Arc<LinuxDaemonClient>,
) {
    tauri::async_runtime::spawn(async move {
        let mut last_foreign_scan: Option<Instant> = None;
        let mut last_rpc_key: Option<(String, String, Option<String>, bool, bool, String)> = None;
        let mut last_rpc_attempt: Option<Instant> = None;
        loop {
            #[cfg(any(target_os = "linux", windows))]
            if last_foreign_scan.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                last_foreign_scan = Some(Instant::now());
                if let Ok(count) = tokio::task::spawn_blocking(|| {
                    zhub_core::platform::foreign_zapret_processes(None).len()
                })
                .await
                {
                    if let Some(tray) = app.try_state::<TrayLabels>() {
                        tray.foreign_zapret_count.store(count, Ordering::Relaxed);
                    }
                }
            }

            let live_state: Option<AppState>;
            #[cfg(unix)]
            if daemon.is_connected() {
                match daemon.call::<AppState>("get_state", serde_json::json!({})).await {
                    Ok(mut state) => {
                        daemon_client::overlay_local_gui_state(&mut state, &manager, true);
                        refresh_tray(&app, Some(&state));
                        live_state = Some(state);
                    }
                    Err(_) => {
                        refresh_tray(&app, None);
                        live_state = None;
                    }
                }
            } else {
                let state = manager.get_state();
                refresh_tray(&app, Some(&state));
                live_state = Some(state);
            }
            #[cfg(not(unix))]
            {
                let _ = &daemon;
                let state = manager.get_state();
                refresh_tray(&app, Some(&state));
                live_state = Some(state);
            }
            if let (Some(state), Some(rpc)) = (
                live_state,
                app.try_state::<Arc<DiscordRpcManager>>().map(|s| s.inner().clone()),
            ) {
                if rpc.is_active_or_connected() {
                    let rpc_key = (
                        state.mode.clone(),
                        state.active_strategy.clone(),
                        state.active_profile.clone(),
                        state.zapret_active,
                        state.tg_proxy.running,
                        state.ui_prefs.language.clone(),
                    );
                    let state_changed = last_rpc_key.as_ref() != Some(&rpc_key);
                    let needs_retry = !rpc.is_connected()
                        && last_rpc_attempt.is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                    if state_changed || needs_retry {
                        last_rpc_key = Some(rpc_key);
                        last_rpc_attempt = Some(Instant::now());
                        tokio::task::spawn_blocking(move || rpc.sync_state(&state));
                    }
                } else {
                    last_rpc_key = None;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

pub(crate) async fn stop_managed_services(manager: &Arc<AppManager>, daemon: &Arc<LinuxDaemonClient>) {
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

pub(crate) fn spawn_event_bridge(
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

pub(crate) fn setup_tray(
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
        foreign_zapret_count: std::sync::atomic::AtomicUsize::new(0),
        last_rendered: Mutex::new(None),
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

