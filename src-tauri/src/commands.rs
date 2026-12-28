use crate::*;

#[tauri::command]
pub(crate) async fn tele2drive_installed() -> bool {
    tokio::task::spawn_blocking(zhub_core::tele2drive::installed).await.unwrap_or(false)
}

#[tauri::command]
pub(crate) async fn tele2drive_version_info(
    online: bool,
) -> Result<zhub_core::tele2drive::Tele2DriveVersionInfo, String> {
    zhub_core::tele2drive::version_info(online)
        .await
        .map_err(String::from)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn discord_rpc_status(
    rpc: State<'_, Arc<DiscordRpcManager>>,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<DiscordRpcStatus, String> {
    #[cfg(unix)]
    let state = if daemon.is_connected() {
        daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({}))
            .await
            .unwrap_or_else(|_| mgr.get_state())
    } else {
        mgr.get_state()
    };
    #[cfg(not(unix))]
    let state = mgr.get_state();
    Ok(rpc.status(Some(&state)))
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn discord_rpc_update(
    rpc: State<'_, Arc<DiscordRpcManager>>,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    config: DiscordRpcConfig,
) -> Result<DiscordRpcStatus, String> {
    let rpc = rpc.inner().clone();
    #[cfg(unix)]
    let state = if daemon.is_connected() {
        daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({}))
            .await
            .unwrap_or_else(|_| mgr.get_state())
    } else {
        mgr.get_state()
    };
    #[cfg(not(unix))]
    let state = mgr.get_state();
    tokio::task::spawn_blocking(move || rpc.update_config(config, Some(&state)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub(crate) async fn resolve_host_ip(host: String) -> Option<String> {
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
pub(crate) async fn install_tele2drive(progress: tauri::ipc::Channel<u8>) -> Result<bool, String> {
    zhub_core::tele2drive::install(|percent| {
        let _ = progress.send(percent);
    }).await.map_err(String::from)
}

#[tauri::command]
pub(crate) async fn open_tele2drive() -> Result<(), String> {
    #[cfg(not(windows))]
    {
        tokio::task::spawn_blocking(zhub_core::tele2drive::open).await
            .map_err(|_| "launch".to_owned())?.map_err(String::from)
    }
    #[cfg(windows)]
    Err("platform".to_owned())
}


#[cfg(unix)]
pub(crate) async fn daemon_call_state(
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
pub(crate) async fn daemon_call_import_vpn(
    daemon: &LinuxDaemonClient,
    mgr: &AppManager,
    method: &str,
    params: serde_json::Value,
) -> Result<ImportVpnResult, String> {
    let mut res: ImportVpnResult = daemon.call(method, params).await?;
    daemon_client::overlay_local_gui_state(&mut res.state, mgr, true);
    Ok(res)
}

pub(crate) fn sync_tele2drive_state(mgr: &AppManager, state: &mut AppState) {
    state.tg_proxy.tele2drive =
        mgr.sync_tele2drive_bridge_for(&state.tg_proxy.settings, state.tg_proxy.helper_running);
}

pub(crate) fn local_state_disconnected(mgr: &AppManager) -> AppState {
    let mut st = mgr.get_state();
    sync_tele2drive_state(mgr, &mut st);
    st.capabilities.daemon_connected = false;
    st
}

#[tauri::command]
pub(crate) async fn vpn_component_versions(mgr: State<'_, Arc<AppManager>>, online: bool) -> Result<serde_json::Value,String> {
    zhub_core::components::versions(mgr.paths(), online).await
}

#[tauri::command]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn install_vpn_component(mgr: State<'_, Arc<AppManager>>, daemon: State<'_, Arc<LinuxDaemonClient>>, id: String) -> Result<Option<AppState>,String> {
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
        if id == "amneziawg" && !state.capabilities.amneziawg_found {
            return Err(format!("{id} executable missing after installation"));
        }
        Ok(Some(state))
    }
}

#[tauri::command]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn refresh_vpn_components(
    mgr: State<'_, Arc<AppManager>>, daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "refresh_vpn_components", serde_json::json!({})).await;
    }
    Ok(mgr.refresh_vpn_components())
}

#[tauri::command]
pub(crate) async fn uninstall_amneziawg(mgr: State<'_, Arc<AppManager>>) -> Result<AppState, String> {
    mgr.uninstall_amneziawg().await
}

#[tauri::command]
pub(crate) fn tunnel_octets() -> Option<(u64, u64)> {
    zhub_core::platform::tunnel_octets()
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn reconnect_daemon(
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
pub(crate) async fn get_state(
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
pub(crate) async fn set_mode(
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
pub(crate) async fn update_settings(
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
pub(crate) async fn update_ui_prefs(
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
pub(crate) async fn refresh_system_theme(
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
pub(crate) async fn run_check(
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
pub(crate) async fn run_failover(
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
pub(crate) async fn cancel_scan(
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
pub(crate) async fn undo_strategy(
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
pub(crate) async fn get_zapret_config(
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
pub(crate) async fn save_zapret_config(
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
pub(crate) async fn save_custom_strategy(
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
        .create_custom_strategy(name, config)
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn delete_custom_strategy(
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
pub(crate) async fn import_strategy(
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
pub(crate) async fn export_strategy_link(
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
pub(crate) async fn check_updates(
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
pub(crate) async fn install_official_zapret(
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
pub(crate) async fn diagnose_installation(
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
                "warn".to_string()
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
pub(crate) async fn diagnose_network(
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
pub(crate) async fn diagnose_site(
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
pub(crate) async fn recover_network(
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
pub(crate) async fn update_game_settings(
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
pub(crate) async fn apply_game_fix(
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
pub(crate) async fn set_twitch_1080p_mode(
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
pub(crate) async fn check_network_conflicts(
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
pub(crate) async fn stop_conflict_target(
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
pub(crate) async fn diagnose_transfer() -> Result<Vec<zhub_core::transfer_check::Check>, String> {
    zhub_core::transfer_check::run().await
}

#[tauri::command]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn test_youtube_cdn(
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
pub(crate) async fn generate_warp_profile(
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
            // Older daemons silently ignore unsupported generator options.
            if options.is_some() { "generate_warp_profile_v2" } else { "generate_warp_profile" },
            serde_json::json!({ "format": format, "options": options }),
        )
        .await.map_err(|err| {
            if err.contains("unknown method 'generate_warp_profile_v2'") {
                if mgr.get_state().ui_prefs.language == "ru" {
                    "Обновите и перезапустите zhub-daemon для применения настроек WARP".into()
                } else {
                    "Update and restart zhub-daemon to apply WARP settings".into()
                }
            } else {
                err
            }
        });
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
pub(crate) async fn run_targeted_scan(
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
pub(crate) async fn reinstall_zapret(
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
pub(crate) async fn check_twitch_sni(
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
pub(crate) async fn check_strategy_updates(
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
pub(crate) async fn sync_upstream_strategies(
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
pub(crate) async fn update_flowseal_ipset(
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
pub(crate) async fn test_game_fixes(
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
pub(crate) async fn probe_custom_game_server(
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
pub(crate) async fn probe_custom_endpoint(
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
pub(crate) async fn add_custom_game_ip(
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
pub(crate) async fn remove_custom_game_ip(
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
pub(crate) async fn apply_game_scenario(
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
pub(crate) async fn toggle_tg_proxy(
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
pub(crate) async fn update_tg_proxy_settings(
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
pub(crate) async fn regenerate_tg_proxy_secret(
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
pub(crate) async fn replace_tele2drive_config(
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

pub(crate) const PHONE_PROXY_RULE_NAME: &str = "ZHub TG WS Proxy (private LAN)";

#[cfg(windows)]
pub(crate) fn phone_proxy_netsh() -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(r"C:\Windows\System32\netsh.exe");
    cmd.creation_flags(0x08000000).args(["advfirewall", "firewall"]);
    cmd
}

#[cfg(windows)]
pub(crate) fn netsh_output_detail(out: &std::process::Output) -> String {
    let stdout = zhub_core::platform::decode_windows_oem(&out.stdout);
    let stderr = zhub_core::platform::decode_windows_oem(&out.stderr);
    [stdout, stderr]
        .into_iter()
        .flat_map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect::<Vec<_>>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(windows)]
pub(crate) fn phone_proxy_rule_exists() -> Result<bool, String> {
    let rule = format!("name={PHONE_PROXY_RULE_NAME}");
    let out = phone_proxy_netsh()
        .args(["show", "rule", &rule])
        .output()
        .map_err(|e| e.to_string())?;
    Ok(out.status.success())
}

#[cfg(windows)]
pub(crate) fn phone_proxy_rule_matches_output(
    stdout: &str,
    port: u16,
    local_ip: Option<&str>,
    exe_path: &str,
) -> bool {
    let port_str = port.to_string();
    let exe_lower = exe_path.to_ascii_lowercase();
    let mut enabled = false;
    let mut has_port = false;
    let mut has_ip = local_ip.is_none();
    let mut has_program = false;
    for line in stdout.lines() {
        let Some((field, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        let key = field.trim().to_lowercase();
        if key == "enabled" || key.starts_with("включ") || key.starts_with("разрешено") {
            enabled = matches!(val.to_lowercase().as_str(), "yes" | "да" | "true");
        }
        if val == port_str {
            has_port = true;
        }
        if let Some(ip) = local_ip {
            if val == ip
                || val.starts_with(&format!("{ip}/"))
                || val.starts_with(&format!("{ip}-"))
            {
                has_ip = true;
            }
        }
        if val.to_ascii_lowercase() == exe_lower {
            has_program = true;
        }
    }
    enabled && has_port && has_ip && has_program
}

#[cfg(windows)]
fn phone_proxy_rule_matches_current(
    port: u16,
    local_ip: Option<String>,
    exe_path: String,
) -> Result<bool, String> {
    let rule = format!("name={PHONE_PROXY_RULE_NAME}");
    let out = phone_proxy_netsh()
        .args(["show", "rule", &rule, "verbose"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Ok(false);
    }
    let decoded = zhub_core::platform::decode_windows_oem(&out.stdout);
    Ok(phone_proxy_rule_matches_output(
        &decoded,
        port,
        local_ip.as_deref(),
        &exe_path,
    ))
}

#[tauri::command]
pub(crate) async fn phone_proxy_rule_status(mgr: State<'_, Arc<AppManager>>) -> Result<bool, String> {
    #[cfg(windows)]
    {
        let tg = mgr.get_state().tg_proxy;
        let port = tg.port;
        let local_ip = tg.lan_ip.clone();
        let mut exe = std::env::current_exe().map_err(|e| e.to_string())?;
        if tg.helper_running {
            exe.set_file_name("tg-ws-proxy.exe");
        }
        let exe_path = exe.to_string_lossy().into_owned();
        tauri::async_runtime::spawn_blocking(move || {
            phone_proxy_rule_matches_current(port, local_ip, exe_path)
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        let _ = mgr;
        Ok(false)
    }
}

/// Opt-in, scoped to the current proxy executable, private network and LAN endpoint.
/// No command strings, addresses, ports or executable names come from the webview.
#[tauri::command]
pub(crate) async fn phone_proxy_rule(mgr: State<'_, Arc<AppManager>>, allow: bool) -> Result<(), String> {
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
            let local_ip = ip.ok_or_else(|| "LAN IP is unavailable".to_string())?;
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
                .arg(format!("localip={local_ip}"))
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
pub(crate) async fn test_tg_proxy(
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
pub(crate) async fn list_installed_apps(mgr: State<'_, Arc<AppManager>>) -> Result<Vec<InstalledApp>, String> {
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
pub(crate) async fn save_app_rules(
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
pub(crate) async fn save_combined_rules(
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
pub(crate) async fn save_domain_rules(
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
pub(crate) async fn save_watchlist(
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
pub(crate) async fn fix_site_now(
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
pub(crate) async fn rollback_site_fix(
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
pub(crate) fn preview_local_vpn_profile(text: String) -> Result<zhub_core::vpn::LocalProfilePreview, String> {
    zhub_core::vpn::preview_local_vpn_profile(&text).map_err(|error| error.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
pub(crate) async fn import_vpn_profiles(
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

pub(crate) const MAX_VPN_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(serde::Serialize)]
pub(crate) struct PickedVpnFile {
    name: String,
    text: String,
}

pub(crate) fn decode_vpn_import_bytes(bytes: &[u8]) -> Result<String, &'static str> {
    if bytes.is_empty() {
        return Err("empty");
    }
    if bytes.len() as u64 > MAX_VPN_IMPORT_FILE_BYTES {
        return Err("size");
    }
    let text = if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let rest = &bytes[2..];
        if !rest.len().is_multiple_of(2) {
            return Err("encoding");
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>().0.iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| "encoding")?
    } else if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        let rest = &bytes[2..];
        if !rest.len().is_multiple_of(2) {
            return Err("encoding");
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>().0.iter()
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
pub(crate) async fn pick_vpn_import_file(window: tauri::WebviewWindow) -> Result<Option<PickedVpnFile>, String> {
    let Some((name, bytes)) = select_local_file(window, "vpn").await? else { return Ok(None); };
    let text = decode_vpn_import_bytes(&bytes).map_err(str::to_string)?;
    Ok(Some(PickedVpnFile { name, text }))
}

#[tauri::command]
pub(crate) async fn pick_local_file(window: tauri::WebviewWindow, kind: String) -> Result<tauri::ipc::Response, String> {
    let mut payload = Vec::new();
    if let Some((name, bytes)) = select_local_file(window, &kind).await? {
        // Empty response means cancel. Native filenames cannot contain a NUL.
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&bytes);
    }
    Ok(tauri::ipc::Response::new(payload))
}

#[cfg_attr(not(windows), allow(unused_variables))]
async fn select_local_file(window: tauri::WebviewWindow, kind: &str) -> Result<Option<(String, Vec<u8>)>, String> {
    #[cfg(windows)]
    {
        let (pattern, limit) = match kind {
            "image" => ("Images\0*.png;*.jpg;*.jpeg;*.webp;*.gif;*.avif", 15 * 1024 * 1024),
            "backup" => ("ZHub backup\0*.zhub;*.txt", 2 * 1024 * 1024),
            "strategy" => ("Zapret\0*.config;*.conf;*.txt;*.bat;*.cmd;*.sh;*.json;*.z2", 2 * 1024 * 1024),
            "vpn" => ("VPN\0*.conf;*.vpn;*.txt;*.json;*.yaml;*.yml", MAX_VPN_IMPORT_FILE_BYTES),
            _ => return Err("unsupported".into()),
        };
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

                let filter: Vec<u16> = format!("{pattern}\0All files (*.*)\0*.*\0\0")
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
        tauri::async_runtime::spawn_blocking(move || {
            use std::io::Read;
            let file = std::fs::File::open(&path).map_err(|_| "read")?;
            let mut bytes = Vec::new();
            file.take(limit + 1).read_to_end(&mut bytes).map_err(|_| "read")?;
            if bytes.len() as u64 > limit { return Err("size".to_string()); }
            if bytes.is_empty() { return Err("empty".to_string()); }
            let name = path.file_name().ok_or("read")?.to_string_lossy().into_owned();
            Ok(Some((name, bytes)))
        }).await.map_err(|_| "read".to_string())?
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
pub(crate) async fn import_vpn_smart(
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
pub(crate) async fn fetch_vpn_subscription(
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
pub(crate) async fn refresh_vpn_subscription(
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
pub(crate) async fn sub_proxy_status(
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
pub(crate) async fn sub_proxy_create(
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
pub(crate) async fn sub_proxy_update_hwid(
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
pub(crate) async fn sub_proxy_delete(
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
pub(crate) async fn sub_proxy_set_allow_lan(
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
pub(crate) async fn sub_proxy_sync_payload(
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
pub(crate) async fn sub_proxy_start_capture(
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
pub(crate) async fn sub_proxy_capture_status(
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
pub(crate) async fn sub_proxy_stop_capture(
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
pub(crate) async fn sub_proxy_set_spoof_identity(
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
pub(crate) async fn sub_proxy_set_spoof_enabled(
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
pub(crate) async fn sub_proxy_clear_spoof_identity(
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
pub(crate) async fn delete_vpn_group(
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
pub(crate) async fn install_singbox(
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
pub(crate) async fn connect_vpn(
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
pub(crate) async fn connect_combined(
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
pub(crate) async fn ping_vpn(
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
pub(crate) async fn ping_vpn_batch(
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
pub(crate) async fn delete_vpn(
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
pub(crate) async fn export_encrypted_backup(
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
pub(crate) async fn import_encrypted_backup(
    app: AppHandle,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    base64_blob: String,
    passphrase: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        let mut st: AppState = daemon
            .call(
                "import_encrypted_backup",
                serde_json::json!({"base64_blob": base64_blob, "passphrase": passphrase}),
            )
            .await?;
        let restored_prefs = st.ui_prefs.clone();
        let _ = mgr.update_ui_prefs(zhub_core::UiPrefsPatch {
            language: Some(restored_prefs.language),
            theme_mode: Some(restored_prefs.theme_mode),
            accent_source: Some(restored_prefs.accent_source),
            custom_accent: Some(restored_prefs.custom_accent),
            effect_mode: Some(restored_prefs.effect_mode),
        });
        daemon_client::overlay_local_gui_state(&mut st, &mgr, true);
        refresh_tray(&app, Some(&st));
        return Ok(st);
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

pub(crate) static APP_PACKAGE: tokio::sync::Mutex<Option<zhub_core::app_update::Package>> =
    tokio::sync::Mutex::const_new(None);

#[tauri::command]
pub(crate) async fn prepare_app_update(tag: String) -> Result<(), String> {
    let mut slot = APP_PACKAGE.lock().await;
    if slot.as_ref().is_none_or(|p| p.tag != tag) {
        *slot = Some(zhub_core::app_update::download(&tag).await?);
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn install_app_update(tag: String, app: tauri::AppHandle) -> Result<(), String> {
    let mut slot = APP_PACKAGE.lock().await;
    if !slot.as_ref().is_some_and(|p| p.tag == tag) {
        return Err("Update not ready".into());
    }
    let Some(package) = slot.take() else {
        return Err("Update not ready".into());
    };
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

