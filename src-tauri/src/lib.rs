mod daemon_client;
mod discord_rpc;
#[cfg(windows)]
mod windows_instance;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use daemon_client::{
    LinuxDaemonClient, EVENT_DOWNLOAD_PROGRESS, EVENT_SCAN_PROGRESS, EVENT_STATE_CHANGED,
};
use discord_rpc::{DiscordRpcConfig, DiscordRpcManager, DiscordRpcStatus};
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


mod window;
mod tray;
mod commands;
pub(crate) use window::*;
pub(crate) use tray::*;
pub(crate) use commands::*;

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
            let paths = AppPaths::discover();
            let discord_rpc = Arc::new(DiscordRpcManager::new(paths.config_dir.clone()));
            let manager = AppManager::new(paths);
            let daemon = LinuxDaemonClient::new();
            let shutdown_flag = Arc::new(AtomicBool::new(false));
            let lifecycle = Arc::new(Mutex::new(WindowLifecycleState::default()));
            #[cfg(windows)]
            {
                window_log("startup");
                lifecycle.lock().unwrap_or_else(|e| e.into_inner()).fallback =
                    std::env::args_os().any(|a| a == "--safe-window");
            }

            app.manage(manager.clone());
            app.manage(discord_rpc.clone());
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
                    let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                        let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                                let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                            let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                            if let Some(rpc) = app_handle.try_state::<Arc<DiscordRpcManager>>() {
                                let rpc = rpc.inner().clone();
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    tokio::task::spawn_blocking(move || rpc.disconnect()),
                                )
                                .await;
                            }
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
                            let mut lc = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
            discord_rpc_status,
            discord_rpc_update,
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
            diagnose_transfer,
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
            pick_local_file,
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
            if let Some(rpc) = app_handle.try_state::<Arc<DiscordRpcManager>>() {
                rpc.disconnect();
            }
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
