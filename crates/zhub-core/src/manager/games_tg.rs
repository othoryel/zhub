use super::*;

pub(super) struct EphemeralGuard(Option<Box<dyn FnOnce() + Send>>);

impl EphemeralGuard {
    pub(super) fn new(on_drop: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(on_drop)))
    }

    pub(super) async fn stop(mut self) {
        if let Some(f) = self.0.take() {
            let _ = tokio::task::spawn_blocking(f).await;
        }
    }
}

impl Drop for EphemeralGuard {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            // Only reached when the future is cancelled or panics; offload
            // blocking Zapret teardown from the Tokio worker thread.
            let _ = std::thread::Builder::new()
                .name("zhub-ephemeral-stop".to_string())
                .spawn(f);
        }
    }
}

fn is_cf_http_status_error(err: &ZhubError) -> bool {
    matches!(err, ZhubError::Network(msg) if msg.contains("registration: HTTP ") || msg.contains("HTTP 429") || msg.contains("HTTP 403") || msg.contains("HTTP 401") || msg.contains("HTTP 400"))
}

fn format_warp_network_error(
    err: ZhubError,
    ru: bool,
    zapret_installed: bool,
) -> ZhubError {
    match err {
        ZhubError::Network(detail) => {
            let msg = if is_cf_http_status_error(&ZhubError::Network(detail.clone())) {
                if ru {
                    format!("Сервер регистрации Cloudflare отклонил запрос ({detail}). Подождите немного и попробуйте снова.")
                } else {
                    format!("Cloudflare registration rejected the request ({detail}). Wait a moment and try again.")
                }
            } else if !zapret_installed {
                if ru {
                    format!(
                        "Не удалось подключиться к api.cloudflareclient.com (блокировка ТСПУ: {detail}). Установите и включите Zapret (или любой VPN) и повторите генерацию."
                    )
                } else {
                    format!(
                        "Could not reach api.cloudflareclient.com (DPI/TLS block: {detail}). Install and enable Zapret (or any VPN) and try again."
                    )
                }
            } else if ru {
                format!(
                    "Не удалось подключиться к api.cloudflareclient.com ({detail}). Попробуйте другую стратегию Zapret или включите любой VPN на время генерации."
                )
            } else {
                format!(
                    "Could not reach api.cloudflareclient.com ({detail}). Try another Zapret strategy or enable any VPN while generating the profile."
                )
            };
            ZhubError::Network(msg)
        }
        other => other,
    }
}

#[cfg(test)]
pub(super) async fn run_warp_with_ephemeral_zapret<T, F, Fut, S>(
    mode: &str,
    winws_running: bool,
    foreign_zapret: bool,
    zapret_installed: bool,
    ru: bool,
    mut register_fn: F,
    start_ephemeral: S,
    settle_delay: Duration,
) -> ZhubResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ZhubResult<T>>,
    S: FnOnce() -> ZhubResult<EphemeralGuard>,
{
    let err = match register_fn().await {
        Ok(val) => return Ok(val),
        Err(err) => err,
    };
    if !matches!(err, ZhubError::Network(_)) || is_cf_http_status_error(&err) {
        return Err(format_warp_network_error(err, ru, zapret_installed));
    }

    if mode == "off" && !winws_running && !foreign_zapret {
        match start_ephemeral() {
            Ok(guard) => {
                if !settle_delay.is_zero() {
                    tokio::time::sleep(settle_delay).await;
                }
                let retry = register_fn().await;
                guard.stop().await;
                return retry.map_err(|e| format_warp_network_error(e, ru, true));
            }
            Err(ZhubError::NotFound(_)) => {
                return Err(format_warp_network_error(err, ru, false));
            }
            Err(other_start_err) => {
                tracing::warn!(
                    "ephemeral Zapret fallback for WARP failed to start: {other_start_err}"
                );
                return Err(format_warp_network_error(err, ru, zapret_installed));
            }
        }
    }

    Err(format_warp_network_error(err, ru, zapret_installed))
}

pub(super) async fn run_warp_with_mirror_fallback<T, P, PFut, M, MFut>(
    primary: P,
    allow_mirror: bool,
    mirror: M,
) -> ZhubResult<T>
where
    P: FnOnce() -> PFut,
    PFut: std::future::Future<Output = ZhubResult<T>>,
    M: FnOnce() -> MFut,
    MFut: std::future::Future<Output = ZhubResult<T>>,
{
    match primary().await {
        Ok(val) => Ok(val),
        Err(primary_err) if allow_mirror && matches!(primary_err, ZhubError::Network(_)) => {
            match mirror().await {
                Ok(val) => Ok(val),
                Err(mirror_err) => {
                    tracing::warn!("WARP mirror fallback failed: {mirror_err}");
                    Err(primary_err)
                }
            }
        }
        Err(other) => Err(other),
    }
}

impl AppManager {
    pub async fn update_game_settings(&self, patch: GameSettingsPatch) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        if let Some(mode) = patch.game_filter_mode {
            let norm = mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "disabled" | "all" | "tcp" | "udp") {
                return Err(ZhubError::validation(
                    "game_filter_mode",
                    format!("Unsupported Game Filter mode: {mode:?}"),
                ));
            }
            next_settings.game_filter_mode = norm;
        }
        if let Some(tcp) = patch.game_filter_tcp_ports {
            next_settings.game_filter_tcp_ports = game_fixes::validate_port_spec(&tcp)?;
        }
        if let Some(udp) = patch.game_filter_udp_ports {
            next_settings.game_filter_udp_ports = game_fixes::validate_port_spec(&udp)?;
        }
        if let Some(ipset) = patch.ipset_mode {
            let norm = ipset.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "none" | "loaded" | "any") {
                return Err(ZhubError::validation(
                    "ipset_mode",
                    format!("Unsupported IPSet mode: {ipset:?}"),
                ));
            }
            next_settings.ipset_mode = norm;
        }
        if let Some(fake) = patch.active_game_udp_fake {
            next_settings.active_game_udp_fake = game_fixes::validate_fake_filename(&fake)?;
        }
        if let Some(fake) = patch.active_discord_udp_fake {
            next_settings.active_discord_udp_fake = game_fixes::validate_fake_filename(&fake)?;
        }
        if let Some(ws) = patch.youtube_ws_mode {
            let norm = ws.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "disabled" | "ws-disorder" | "ws-disorder2" | "ws-fake") {
                return Err(ZhubError::validation(
                    "youtube_ws_mode",
                    format!("Unsupported YouTube WS mode: {ws:?}"),
                ));
            }
            next_settings.youtube_ws_mode = norm;
        }
        if let Some(profile) = patch.game_profile {
            let norm = profile.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "default" | "gv1" | "gv2" | "gv3" | "gv4" | "xtreme") {
                return Err(ZhubError::validation(
                    "game_profile",
                    format!("Unsupported game profile: {profile:?}"),
                ));
            }
            next_settings.game_profile = norm.clone();
            if let Some((_, recommended_fake)) = game_fixes::game_profile_spec(&norm) {
                next_settings.active_game_udp_fake = recommended_fake.to_string();
                if next_settings.game_filter_mode == "disabled" {
                    next_settings.game_filter_mode = "all".to_string();
                }
            }
        }
        if let Some(fixes) = patch.enabled_fixes {
            let valid_ids: HashSet<String> = game_fixes::builtin_game_fixes()
                .into_iter()
                .map(|f| f.id)
                .collect();
            next_settings.enabled_fixes = dedup_strings(fixes)
                .into_iter()
                .filter(|id| valid_ids.contains(id))
                .collect();
        }
        if let Some(ips) = patch.custom_game_ips {
            let mut normalized = Vec::with_capacity(ips.len());
            for raw in ips {
                normalized.push(game_fixes::normalize_ip_or_cidr(&raw)?);
            }
            next_settings.custom_game_ips = dedup_strings(normalized);
        }
        if let Some(excl_ips) = patch.custom_game_exclude_ips {
            let mut normalized = Vec::with_capacity(excl_ips.len());
            for raw in excl_ips {
                normalized.push(game_fixes::normalize_ip_or_cidr(&raw)?);
            }
            next_settings.custom_game_exclude_ips = dedup_strings(normalized);
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;
        let available_fakes = game_fixes::list_available_fakes(&self.paths.fake_dir);

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            st.available_fakes = available_fakes;
            push_history(
                st,
                "config",
                format!(
                    "Game settings updated (GameFilter: {}, IPSet: {})",
                    next_settings.game_filter_mode, next_settings.ipset_mode
                ),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn apply_game_fix(
        &self,
        fix_id: String,
        enabled: bool,
        apply_recommended: bool,
    ) -> ZhubResult<AppState> {
        let catalog = game_fixes::builtin_game_fixes();
        let fix = catalog
            .iter()
            .find(|f| f.id == fix_id)
            .cloned()
            .ok_or_else(|| ZhubError::NotFound(format!("Unknown game fix '{fix_id}'")))?;

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        if enabled {
            // Enforce mutual exclusion between FACEIT bypass and FACEIT/Steam exclude
            if fix.id == "faceit_eu_bypass" {
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_steam_exclude");
            } else if fix.id == "faceit_steam_exclude" {
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_eu_bypass");
            }
            if !next_settings.enabled_fixes.contains(&fix.id) {
                next_settings.enabled_fixes.push(fix.id.clone());
            }
            if apply_recommended {
                if fix.kind == "bypass" {
                    if let Some(ref gf) = fix.recommended_game_filter {
                        next_settings.game_filter_mode =
                            match (next_settings.game_filter_mode.as_str(), gf.as_str()) {
                                ("all", _) | (_, "all") => "all".to_string(),
                                ("tcp", "udp") | ("udp", "tcp") => "all".to_string(),
                                ("disabled", rec) => rec.to_string(),
                                (cur, _) => cur.to_string(),
                            };
                    }
                    if let Some(ref udp) = fix.recommended_udp_ports {
                        next_settings.game_filter_udp_ports = udp.clone();
                    }
                    if let Some(ref ipset) = fix.recommended_ipset_mode {
                        next_settings.ipset_mode =
                            match (next_settings.ipset_mode.as_str(), ipset.as_str()) {
                                ("any", _) | (_, "any") => "any".to_string(),
                                ("none", rec) => rec.to_string(),
                                (cur, _) => cur.to_string(),
                            };
                    }
                    if let Some(ref fake) = fix.recommended_udp_fake {
                        if fix.id == "discord_voice_fix" {
                            next_settings.active_discord_udp_fake = fake.clone();
                        } else {
                            next_settings.active_game_udp_fake = fake.clone();
                        }
                    }
                } else {
                    // Exclude fixes only disable GameFilter / IPSet if no bypass fixes remain enabled
                    let has_bypass_enabled = next_settings.enabled_fixes.iter().any(|eid| {
                        catalog
                            .iter()
                            .any(|item| item.id == *eid && item.kind == "bypass")
                    });
                    if !has_bypass_enabled {
                        if let Some(ref gf) = fix.recommended_game_filter {
                            next_settings.game_filter_mode = gf.clone();
                        }
                        if let Some(ref ipset) = fix.recommended_ipset_mode {
                            next_settings.ipset_mode = ipset.clone();
                        }
                    }
                }
            }
        } else {
            next_settings.enabled_fixes.retain(|id| id != &fix.id);
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;
        let available_fakes = game_fixes::list_available_fakes(&self.paths.fake_dir);

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            st.available_fakes = available_fakes;
            push_history(
                st,
                "config",
                if enabled {
                    format!("Applied game fix: {}", fix.name)
                } else {
                    format!("Disabled game fix: {}", fix.name)
                },
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn update_flowseal_ipset(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.emit_ephemeral(|st| {
            st.busy = "ipset".to_string();
        });

        let dl_res = game_fixes::download_flowseal_ipset(&self.paths).await;
        let downloaded_count = match dl_res {
            Ok(cnt) => cnt,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }
        };

        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };
        next_settings.ipset_mode = "loaded".to_string();
        next_settings.ipset_updated_at = Some(now_unix_secs());

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = match game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        ) {
            Ok(cnt) => cnt,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }
        };
        next_settings.ipset_entries_count = loaded_cnt.max(downloaded_count);

        let updated = match self.mutate_and_persist(|st| {
            st.busy = String::new();
            st.game_settings = next_settings.clone();
            push_history(
                st,
                "config",
                format!("Updated Flowseal IPSet ({loaded_cnt} CIDRs)"),
                true,
            );
        }) {
            Ok(state) => state,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }
        };

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn check_strategy_updates(&self) -> StrategyUpdateReport {
        updater::check_strategy_updates(&self.paths).await
    }

    pub async fn sync_upstream_strategies(
        &self,
        filenames: Vec<String>,
    ) -> ZhubResult<StrategySyncOutcome> {
        let _op = self.op_lock.lock().await;
        let (added, updated, skipped) =
            updater::sync_upstream_strategies(&self.paths, &filenames).await?;
        let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
        let state = self.mutate_and_persist(|st| {
            st.strategies = refreshed;
            if added > 0 || updated > 0 {
                push_history(
                    st,
                    "strategy",
                    format!("Synced upstream strategies (added: {added}, updated: {updated})"),
                    true,
                );
            }
        })?;
        Ok(StrategySyncOutcome {
            added,
            updated,
            skipped,
            state,
        })
    }

    pub async fn test_game_fixes(&self) -> ZhubResult<GameTestReport> {
        let (engine, zapret_active, active_strategy, settings) = {
            let st = self.state.read().expect("state lock");
            let strat_name = st
                .strategies
                .iter()
                .find(|s| s.id == st.active_strategy)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| st.active_strategy.clone());
            (
                st.zapret_engine.clone(),
                st.zapret_active,
                strat_name,
                st.game_settings.clone(),
            )
        };

        Ok(game_fixes::probe_game_endpoints(
            &self.paths,
            &engine,
            zapret_active,
            &active_strategy,
            &settings,
        )
        .await)
    }

    pub async fn probe_custom_game_server(
        &self,
        address: String,
    ) -> ZhubResult<CustomServerProbeResult> {
        game_fixes::probe_custom_game_server(&address).await
    }

    pub async fn probe_custom_endpoint(
        &self,
        address: String,
        port: Option<u16>,
    ) -> ZhubResult<CustomEndpointProbeResult> {
        probe::probe_custom_endpoint(&address, port)
            .await
            .map_err(|msg| ZhubError::validation("address", msg))
    }

    pub async fn add_custom_game_ip(
        &self,
        address: String,
        mode: String,
    ) -> ZhubResult<AppState> {
        let mode_norm = mode.trim().to_ascii_lowercase();
        if mode_norm != "bypass" && mode_norm != "exclude" {
            return Err(ZhubError::validation(
                "mode",
                format!("Unsupported custom game IP mode '{mode}'; expected 'bypass' or 'exclude'"),
            ));
        }

        let cidr = match game_fixes::normalize_ip_or_cidr(&address) {
            Ok(c) => c,
            Err(_) => {
                let (host, port) = game_fixes::parse_game_server_address(&address)?;
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    match ip {
                        std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                        std::net::IpAddr::V6(v6) => format!("{v6}/128"),
                    }
                } else {
                    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::lookup_host((host.as_str(), port)),
                    )
                    .await
                    .map_err(|_| {
                        ZhubError::Network(format!("DNS resolve timed out for '{host}'"))
                    })?
                    .map_err(|e| {
                        ZhubError::Network(format!("Failed to resolve '{host}': {e}"))
                    })?
                    .collect();
                    let chosen = addrs
                        .iter()
                        .find(|a| a.is_ipv4())
                        .or_else(|| addrs.first())
                        .ok_or_else(|| {
                            ZhubError::NotFound(format!("No IP addresses found for '{host}'"))
                        })?;
                    match chosen.ip() {
                        std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                        std::net::IpAddr::V6(v6) => format!("{v6}/128"),
                    }
                }
            }
        };

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        if mode_norm == "bypass" {
            if !next_settings.custom_game_ips.contains(&cidr) {
                next_settings.custom_game_ips.push(cidr.clone());
            }
            if next_settings.ipset_mode == "none" {
                next_settings.ipset_mode = "loaded".to_string();
            }
        } else if !next_settings.custom_game_exclude_ips.contains(&cidr) {
            next_settings.custom_game_exclude_ips.push(cidr.clone());
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            push_history(
                st,
                "config",
                format!("Added custom game IP ({mode_norm}): {cidr}"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn remove_custom_game_ip(
        &self,
        cidr: String,
        mode: String,
    ) -> ZhubResult<AppState> {
        let mode_norm = mode.trim().to_ascii_lowercase();
        if mode_norm != "bypass" && mode_norm != "exclude" {
            return Err(ZhubError::validation(
                "mode",
                format!("Unsupported custom game IP mode '{mode}'; expected 'bypass' or 'exclude'"),
            ));
        }

        let trimmed = cidr.trim().to_string();
        if trimmed.is_empty() {
            return Err(ZhubError::validation("cidr", "CIDR cannot be empty"));
        }
        let normalized_alt = game_fixes::normalize_ip_or_cidr(&trimmed).ok();

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        let list = if mode_norm == "bypass" {
            &mut next_settings.custom_game_ips
        } else {
            &mut next_settings.custom_game_exclude_ips
        };
        list.retain(|entry| {
            entry != &trimmed && normalized_alt.as_deref() != Some(entry.as_str())
        });

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            push_history(
                st,
                "config",
                format!("Removed custom game IP ({mode_norm}): {trimmed}"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub fn check_network_conflicts(&self) -> ZhubResult<Vec<DiagnosticItem>> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        self.check_network_conflicts_unlocked()
    }

    pub(super) fn check_network_conflicts_unlocked(&self) -> ZhubResult<Vec<DiagnosticItem>> {
        let st = self.get_state();
        let active_uses_ts = if !st.active_strategy.is_empty() {
            catalog::read_strategy_text(&st.active_strategy, Some(&self.paths.custom_strategies_dir))
                .ok()
                .map(|raw| {
                    let args: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
                    platform::args_use_tcp_timestamps(&args)
                })
                .unwrap_or(false)
        } else {
            false
        };
        let sni_hosts_active = st.game_settings.twitch_1080p_mode == "sni_proxy"
            && st.game_settings.twitch_sni_active_ip.is_some();
        let zhub_vpn_runtime = self
            .running_vpn
            .read()
            .expect("runtime lock")
            .as_ref()
            .map(|r| match r.kind.as_str() {
                "amneziawg" => "amneziawg",
                _ => "sing-box",
            });
        let mut own_pids = vec![std::process::id()];
        let winws_guard = self.winws_guard.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        if let Some(pid) = winws_guard.as_ref().and_then(|w| w.pid()) {
            own_pids.push(pid);
        }
        // Preserve the live child handle through process classification. An
        // unavailable guard is not an empty or external process snapshot.
        let mut vpn_guard = self.vpn_guard.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        if let Some(pid) = vpn_guard.as_mut().and_then(|v| v.live_pid()) {
            own_pids.push(pid);
        }
        platform::check_network_conflicts(
            st.zapret_active || st.scan.running,
            zhub_vpn_runtime,
            active_uses_ts,
            sni_hosts_active,
            Some(&self.paths.data_dir),
            &own_pids,
        )
    }

    pub fn stop_conflict_target(
        &self,
        pid: Option<u32>,
        service: Option<String>,
    ) -> ZhubResult<Vec<DiagnosticItem>> {
        let svc_clean = service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if pid.is_none() && svc_clean.is_none() {
            return Err(ZhubError::validation(
                "conflict",
                "Expected a process PID or Windows service name",
            ));
        }
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy(
            "Network state is changing; retry the conflict check".into()))?;
        let current = self.check_network_conflicts_unlocked()?;
        let matched = current
            .iter()
            .flat_map(|it| it.targets.iter())
            .find(|t| match (pid, svc_clean) {
                (Some(p), Some(s)) => {
                    t.pid == Some(p)
                        && t.service
                            .as_deref()
                            .is_some_and(|ts| ts.eq_ignore_ascii_case(s))
                }
                (Some(p), None) => t.pid == Some(p),
                (None, Some(s)) => t
                    .service
                    .as_deref()
                    .is_some_and(|ts| ts.eq_ignore_ascii_case(s)),
                (None, None) => false,
            })
            .cloned();
        let Some(target) = matched else {
            return Ok(current);
        };
        // A PID from a diagnostic snapshot is not a stable foreign-process
        // identity. Never terminate an unverified sing-box by PID.
        if target.process.eq_ignore_ascii_case("sing-box.exe")
            || target.process.eq_ignore_ascii_case("sing-box")
        {
            return Err(ZhubError::Config(
                "sing-box ownership is unconfirmed; close it in the owning app".into()));
        }
        platform::stop_conflict_target(&target)?;
        std::thread::sleep(Duration::from_millis(300));
        self.check_network_conflicts_unlocked()
    }

    pub async fn test_youtube_cdn(&self) -> ZhubResult<GameTestReport> {
        let (engine, zapret_active, active_strategy) = {
            let st = self.state.read().expect("state lock");
            let name = st
                .strategies
                .iter()
                .find(|s| s.id == st.active_strategy)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| st.active_strategy.clone());
            (st.zapret_engine.clone(), st.zapret_active, name)
        };
        Ok(game_fixes::probe_youtube_cdn(&engine, zapret_active, &active_strategy).await)
    }

    pub async fn generate_warp_profile(
        &self,
        format: Option<&str>,
        options: Option<crate::types::WarpGeneratorOptions>,
    ) -> ZhubResult<AppState> {
        let format = if options.is_some() {
            None
        } else {
            validate_warp_profile_format(format)?
        };
        self.require_profile_store_ready()?;
        let masque = format == Some("masque-accepted");
        // Serialize MASQUE registrations so two concurrent calls cannot both read and
        // reuse the same masque-pending.json before the first profile is stored and cleaned up.
        let _masque_reg = if masque {
            Some(self.masque_reg_lock.lock().await)
        } else {
            None
        };
        let paths = self.paths.clone();
        let register_once = || {
            let opts = options.clone();
            let paths = paths.clone();
            async move {
                if let Some(opts) = opts {
                    crate::warp::register_warp_profile_with_options(&opts).await
                } else if masque {
                    crate::masque::register(&paths).await
                } else {
                    crate::warp::register_warp_profile(format).await
                }
            }
        };

        // Attempt 1 (direct + split-TLS) runs WITHOUT holding op_lock.
        let (profile, via_mirror) = match register_once().await {
            Ok(profile) => (profile, false),
            Err(first_err) => {
                let is_network = matches!(first_err, ZhubError::Network(_));
                if !is_network {
                    return Err(first_err);
                }

                // Only acquire op_lock around the optional ephemeral Zapret retry window.
                let primary_res: ZhubResult<VpnProfileSecret> = {
                    let _op = self.op_lock.lock().await;
                    let (mode, ru, engine) = {
                        let st = self.state.read().expect("state lock");
                        (
                            st.mode.clone(),
                            st.ui_prefs.language == "ru",
                            st.zapret_engine.clone(),
                        )
                    };
                    let winws_guard_ref = self.winws_guard.lock().await;
                    let winws_running = winws_guard_ref.is_some();
                    let own_pid = winws_guard_ref.as_ref().and_then(|g| g.pid());
                    drop(winws_guard_ref);
                    let zapret_installed = platform::detect_zapret_install_for_engine(&self.paths, &engine).installed;
                    let foreign_zapret = tokio::task::spawn_blocking(move || platform::has_foreign_zapret(own_pid))
                        .await
                        .unwrap_or(false);

                    if mode == "off"
                        && !winws_running
                        && !foreign_zapret
                        && zapret_installed
                        && !is_cf_http_status_error(&first_err)
                    {
                        let paths_for_start = self.paths.clone();
                        let prepared = self.prepare_zapret();
                        match prepared {
                            Ok(start) => {
                                let start_res = tokio::task::spawn_blocking(move || {
                                    spawn_zapret_sync(&paths_for_start, &start, None)
                                })
                                .await
                                .map_err(|e| ZhubError::Platform(format!("ephemeral Zapret task failed: {e}")))
                                .and_then(|r| r);
                                match start_res {
                                    Ok(mut guard) => {
                                        let cleanup_paths = self.paths.clone();
                                        let ephemeral = EphemeralGuard::new(move || {
                                            let _ = platform::stop_zapret_process(&mut guard, &cleanup_paths);
                                        });
                                        tokio::time::sleep(Duration::from_millis(450)).await;
                                        let retry = register_once().await;
                                        ephemeral.stop().await;
                                        retry.map_err(|e| format_warp_network_error(e, ru, true))
                                    }
                                    Err(err) => {
                                        tracing::warn!("ephemeral Zapret fallback for WARP failed to start: {err}");
                                        Err(format_warp_network_error(first_err, ru, zapret_installed))
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!("ephemeral Zapret preparation failed: {err}");
                                Err(format_warp_network_error(first_err, ru, zapret_installed))
                            }
                        }
                    } else {
                        Err(format_warp_network_error(first_err, ru, zapret_installed))
                    }
                };

                // Attempt 3 (mirror fallback) also runs WITHOUT holding op_lock.
                match run_warp_with_mirror_fallback(
                    || async { primary_res.map(|p| (p, false)) },
                    !masque,
                    || {
                        let mirror_opts = options.clone();
                        async move {
                            let p = if let Some(opts) = mirror_opts {
                                crate::warp::register_warp_profile_with_options_via_mirror(&opts).await?
                            } else {
                                crate::warp::register_warp_profile_via_mirror(format).await?
                            };
                            Ok((p, true))
                        }
                    },
                )
                .await
                {
                    Ok(res) => res,
                    Err(e) => return Err(e),
                }
            }
        };
        let _op = self.op_lock.lock().await;
        self.require_profile_store_ready()?;
        self.store_generated_warp_profile_with_source(profile, via_mirror)
    }

    // Caller holds op_lock. Creating a profile must not rotate credentials or
    // disconnect an existing tunnel: names and IDs can also come from backups.
    #[cfg(test)]
    pub(super) fn store_generated_warp_profile(&self, profile: VpnProfileSecret) -> ZhubResult<AppState> {
        self.store_generated_warp_profile_with_source(profile, false)
    }

    pub(super) fn store_generated_warp_profile_with_source(
        &self,
        mut profile: VpnProfileSecret,
        via_mirror: bool,
    ) -> ZhubResult<AppState> {
        let masque = profile.kind == "masque";
        let (profiles, summary) = {
            let stored = self.secrets.read().expect("secrets lock");
            if stored.iter().any(|existing| existing.id == profile.id) {
                return Err(ZhubError::Config("Generated WARP profile ID already exists".into()));
            }
            let names: HashSet<_> = stored.iter().map(|p| p.name.as_str()).collect();
            if names.contains(profile.name.as_str()) {
                let base = profile.name.clone();
                let mut n = 2;
                loop {
                    profile.name = format!("{base} ({n})");
                    if !names.contains(profile.name.as_str()) { break; }
                    n += 1;
                }
            }
            let summary = profile.to_summary(None);
            let mut next = stored.clone();
            next.push(profile);
            (next, summary)
        };
        let committed = self.commit_profile_update(Some(profiles), |st| {
            let detail = if via_mirror {
                format!("Generated {} profile (via mirror)", summary.name)
            } else {
                format!("Generated {} profile", summary.name)
            };
            st.profiles.push(summary);
            push_history(st, "vpn", detail, true);
        })?;
        // Enrollment can be retried from its pending file until both local writes succeed.
        if masque && cfg!(windows) {
            let _ = std::fs::remove_file(self.paths.config_dir.join("masque-pending.json"));
        }
        Ok(committed)
    }

    pub async fn reinstall_zapret(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_combined_off()?;
        let (engine, mode) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_engine.clone(), st.mode.clone())
        };
        self.emit_ephemeral(|st| {
            st.busy = "install".to_string();
        });
        if mode == "zapret" {
            let _ = self.stop_stack().await;
        } else {
            let _ = self.stop_zapret_internal().await;
        }
        let target_dir = if engine == "zapret2" {
            self.paths.zapret2_dir.clone()
        } else {
            self.paths.zapret_dir.clone()
        };
        if target_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&target_dir);
        }
        #[cfg(target_os = "linux")]
        {
            let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "nft"]
                .into_iter()
                .find(|p| *p == "nft" || std::path::Path::new(p).is_file())
                .unwrap_or("nft");
            for tbl in ["zhub_zapret", "zapret", "zapret2"] {
                let _ = std::process::Command::new(nft_bin)
                    .args(["delete", "table", "inet", tbl])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        let _ = self.paths.ensure_dirs();
        let events = self.events.clone();
        let install_res =
            updater::install_official_zapret_for_engine(&self.paths, &engine, move |progress| {
                let _ = events.send(AppEvent::DownloadProgress(progress));
            })
            .await;
        let label = if engine == "zapret2" { "Zapret 2" } else { "Zapret" };
        let caps = self.detect_capabilities_live();
        match install_res {
            Ok(install) => {
                let ver = install.installed_version.clone();
                self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    if st.mode == "zapret" {
                        st.mode = "off".to_string();
                    }
                    st.zapret_active = false;
                    st.zapret_install = install;
                    st.capabilities = caps;
                    push_history(
                        st,
                        "install",
                        format!("Cleanly reinstalled {label} ({})", ver.as_deref().unwrap_or("unknown")),
                        true,
                    );
                })
            }
            Err(err) => {
                let install = platform::detect_zapret_install_for_engine(&self.paths, &engine);
                let _ = self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    if st.mode == "zapret" {
                        st.mode = "off".to_string();
                    }
                    st.zapret_active = false;
                    st.zapret_install = install;
                    st.capabilities = caps;
                });
                Err(err)
            }
        }
    }

    pub async fn set_twitch_1080p_mode(
        &self,
        mode: String,
        custom_ip: Option<String>,
        services: Option<Vec<String>>,
    ) -> ZhubResult<AppState> {
        let mode_norm = mode.trim().to_ascii_lowercase();
        if !matches!(mode_norm.as_str(), "off" | "vpn" | "sni_proxy") {
            return Err(ZhubError::validation(
                "twitch_1080p_mode",
                format!("Unsupported geo-bypass mode '{mode}'; expected 'off', 'vpn', or 'sni_proxy'"),
            ));
        }

        let _op = self.op_lock.lock().await;
        let custom_trimmed = custom_ip
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let (prev_mode, existing_bundles) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.twitch_1080p_mode.clone(),
                st.game_settings.geo_services.clone(),
            )
        };
        let active_bundles = crate::twitch_1080p::sanitize_geo_bundles(
            services.as_deref().unwrap_or(&existing_bundles),
        );
        let effective_mode = mode_norm.clone();
        let active_domains = crate::twitch_1080p::domains_for_geo_bundles(&active_bundles);
        let probe_targets = crate::twitch_1080p::probe_targets_for_geo_bundles(&active_bundles);

        match effective_mode.as_str() {
            "off" => {
                let quiet_selection_update = prev_mode == "off" && services.is_some() && custom_trimmed.is_empty();
                if !quiet_selection_update {
                    crate::twitch_1080p::remove_hosts_entry()?;
                    crate::twitch_1080p::flush_dns_cache_async().await;
                }
                let running = self.running_vpn.read().expect("runtime lock").clone();
                self.mutate_and_persist(|st| {
                    st.domain_rules
                        .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                    st.game_settings.twitch_1080p_mode = "off".to_string();
                    st.game_settings.twitch_sni_active_ip = None;
                    st.game_settings.twitch_sni_last_ms = None;
                    if services.is_some() {
                        st.game_settings.geo_services = active_bundles.clone();
                    }
                    if !custom_trimmed.is_empty() {
                        st.game_settings.twitch_sni_ip = custom_trimmed.clone();
                    }
                    st.combined_pending = st.mode != "off"
                        && running
                            .as_ref()
                            .is_some_and(|active| active.domains != st.domain_rules);
                    if !quiet_selection_update {
                        push_history(st, "config", "Disabled geo-bypass mode", true);
                    }
                })
            }
            "vpn" => {
                if prev_mode == "sni_proxy" {
                    crate::twitch_1080p::remove_hosts_entry()?;
                    crate::twitch_1080p::flush_dns_cache_async().await;
                }
                let running = self.running_vpn.read().expect("runtime lock").clone();
                self.mutate_and_persist(|st| {
                    st.domain_rules
                        .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                    for domain in &active_domains {
                        if !st
                            .domain_rules
                            .iter()
                            .any(|r| r.domain_suffix.eq_ignore_ascii_case(domain))
                        {
                            st.domain_rules.push(DomainRouteRule {
                                domain_suffix: (*domain).to_string(),
                                route: "vpn".to_string(),
                                source: crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE.to_string(),
                            });
                        }
                    }
                    st.game_settings.twitch_1080p_mode = "vpn".to_string();
                    st.game_settings.geo_services = active_bundles.clone();
                    st.game_settings.twitch_sni_active_ip = None;
                    st.game_settings.twitch_sni_last_ms = None;
                    st.combined_pending = st.mode != "off"
                        && ((!active_domains.is_empty()
                            && running
                                .as_ref()
                                .is_none_or(|active| active.domains != st.domain_rules))
                            || running
                                .as_ref()
                                .is_some_and(|active| active.domains != st.domain_rules));
                    if active_bundles.is_empty() {
                        push_history(
                            st,
                            "config",
                            "Selected geo-bypass via VPN (no services selected yet)",
                            true,
                        );
                    } else {
                        push_history(
                            st,
                            "config",
                            format!("Enabled geo-bypass via VPN ({})", active_bundles.join(", ")),
                            true,
                        );
                    }
                })
            }
            "sni_proxy" => {
                if active_domains.is_empty() {
                    if prev_mode == "sni_proxy" {
                        if let Err(err) = crate::twitch_1080p::remove_hosts_entry() {
                            tracing::warn!("failed to remove geo-bypass SNI hosts block: {err}");
                        } else {
                            crate::twitch_1080p::flush_dns_cache_async().await;
                        }
                    }
                    let running = self.running_vpn.read().expect("runtime lock").clone();
                    return self.mutate_and_persist(|st| {
                        st.domain_rules
                            .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                        st.game_settings.twitch_1080p_mode = "sni_proxy".to_string();
                        st.game_settings.geo_services = Vec::new();
                        st.game_settings.twitch_sni_ip = custom_trimmed.clone();
                        st.game_settings.twitch_sni_active_ip = None;
                        st.game_settings.twitch_sni_last_ms = None;
                        st.combined_pending = st.mode != "off"
                            && running
                                .as_ref()
                                .is_some_and(|active| active.domains != st.domain_rules);
                        push_history(
                            st,
                            "config",
                            "Selected geo-bypass via SNI proxy (no services selected yet)",
                            true,
                        );
                    });
                }
                let probe = crate::twitch_1080p::find_best_sni_proxy_for_domains(
                    (!custom_trimmed.is_empty()).then_some(custom_trimmed.as_str()),
                    &probe_targets,
                )
                .await?;
                let ip: std::net::IpAddr = crate::twitch_1080p::parse_sni_ip(&probe.ip)?;
                crate::twitch_1080p::write_hosts_for_domains(ip, &active_domains)?;
                crate::twitch_1080p::flush_dns_cache_async().await;
                let running = self.running_vpn.read().expect("runtime lock").clone();
                self.mutate_and_persist(|st| {
                    st.domain_rules
                        .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                    st.game_settings.twitch_1080p_mode = "sni_proxy".to_string();
                    st.game_settings.geo_services = active_bundles.clone();
                    st.game_settings.twitch_sni_ip = custom_trimmed.clone();
                    st.game_settings.twitch_sni_active_ip = Some(probe.ip.clone());
                    st.game_settings.twitch_sni_last_ms = Some(probe.ms);
                    st.combined_pending = st.mode != "off"
                        && running
                            .as_ref()
                            .is_some_and(|active| active.domains != st.domain_rules);
                    push_history(
                        st,
                        "config",
                        format!(
                            "Enabled geo-bypass via SNI proxy {} ({}, {} ms) for {}",
                            probe.ip,
                            probe.region,
                            probe.ms,
                            active_bundles.join(", ")
                        ),
                        true,
                    );
                })
            }
            _ => unreachable!(),
        }
    }

    pub async fn check_twitch_sni(
        &self,
        custom_ip: Option<String>,
    ) -> ZhubResult<TwitchSniProbeResult> {
        let custom_trimmed = custom_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(raw) = custom_trimmed {
            let ip = crate::twitch_1080p::parse_sni_ip(&raw)?;
            let bundles = self
                .state
                .read()
                .expect("state lock")
                .game_settings
                .geo_services
                .clone();
            let targets = crate::twitch_1080p::probe_targets_for_geo_bundles(&bundles);
            return Ok(crate::twitch_1080p::probe_sni_proxy_for_domains(ip, "CUSTOM", &targets).await);
        }

        let _op = self.op_lock.lock().await;
        let (mode, active_ip, bundles) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.twitch_1080p_mode.clone(),
                st.game_settings.twitch_sni_active_ip.clone(),
                st.game_settings.geo_services.clone(),
            )
        };
        let targets = crate::twitch_1080p::probe_targets_for_geo_bundles(&bundles);

        if mode == "sni_proxy" {
            if let Some(ip_str) = active_ip.as_deref() {
                if let Ok(ip) = crate::twitch_1080p::parse_sni_ip(ip_str) {
                    let res = crate::twitch_1080p::probe_sni_proxy_for_domains(ip, "ACTIVE", &targets).await;
                    if res.ok {
                        let _ = self.mutate_and_persist(|st| {
                            st.game_settings.twitch_sni_last_ms = Some(res.ms);
                        });
                        return Ok(res);
                    }
                    // Active proxy failed — attempt automatic failover
                    if let Ok(fallback) =
                        crate::twitch_1080p::find_best_sni_proxy_for_domains(None, &targets).await
                    {
                        if let Ok(fb_ip) = crate::twitch_1080p::parse_sni_ip(&fallback.ip) {
                            let domains = crate::twitch_1080p::domains_for_geo_bundles(&bundles);
                            if crate::twitch_1080p::write_hosts_for_domains(fb_ip, &domains).is_ok() {
                                crate::twitch_1080p::flush_dns_cache_async().await;
                                let _ = self.mutate_and_persist(|st| {
                                    st.game_settings.twitch_sni_active_ip =
                                        Some(fallback.ip.clone());
                                    st.game_settings.twitch_sni_last_ms = Some(fallback.ms);
                                    push_history(
                                        st,
                                        "config",
                                        format!(
                                            "Switched geo-bypass SNI proxy to fallback {} ({} ms)",
                                            fallback.ip, fallback.ms
                                        ),
                                        true,
                                    );
                                });
                                return Ok(fallback);
                            }
                        }
                    }
                    // No working SNI proxy left — auto-rollback hosts to keep sites accessible
                    if crate::twitch_1080p::remove_hosts_entry().is_ok() {
                        crate::twitch_1080p::flush_dns_cache_async().await;
                    }
                    let _ = self.mutate_and_persist(|st| {
                        st.game_settings.twitch_1080p_mode = "off".to_string();
                        st.game_settings.twitch_sni_active_ip = None;
                        st.game_settings.twitch_sni_last_ms = None;
                        push_history(
                            st,
                            "config",
                            "Auto-disabled geo-bypass SNI proxy (no reachable server passed TLS verification)",
                            false,
                        );
                    });
                    return Ok(res);
                }
            }
        }

        crate::twitch_1080p::find_best_sni_proxy_for_domains(None, &targets).await
    }

    pub async fn apply_game_scenario(&self, scenario: String) -> ZhubResult<AppState> {
        let scenario_norm = scenario.trim().to_ascii_lowercase();
        if !matches!(
            scenario_norm.as_str(),
            "all_games" | "normal" | "faceit_eu" | "games_bypass" | "low_ping"
        ) {
            return Err(ZhubError::validation(
                "scenario",
                format!(
                    "Unsupported game scenario '{scenario}'; expected 'all_games', 'normal', 'faceit_eu', 'games_bypass', or 'low_ping'"
                ),
            ));
        }

        let _op = self.op_lock.lock().await;
        let (mut next_settings, custom_domains) = {
            let st = self.state.read().expect("state lock");
            (st.game_settings.clone(), st.custom_domains.clone())
        };

        match scenario_norm.as_str() {
            "all_games" => {
                next_settings.game_filter_mode = "all".to_string();
                next_settings.game_filter_tcp_ports = "1024-65535".to_string();
                next_settings.game_filter_udp_ports =
                    "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string();
                next_settings.ipset_mode = "loaded".to_string();
                next_settings.active_game_udp_fake = "quic_initial_4pda_to.bin".to_string();
                next_settings.active_discord_udp_fake = "stun.bin".to_string();
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_steam_exclude" && id != "valorant_lowping");
                for fix_id in [
                    "faceit_eu_bypass",
                    "cloudflare_aws_games",
                    "league_riot_fix",
                    "roblox_bypass",
                    "discord_voice_fix",
                    "warframe_dbd_ubisoft",
                ] {
                    if !next_settings.enabled_fixes.iter().any(|id| id == fix_id) {
                        next_settings.enabled_fixes.push(fix_id.to_string());
                    }
                }
            }
            "normal" => {
                next_settings.game_filter_mode = "disabled".to_string();
                next_settings.ipset_mode = "none".to_string();
                next_settings.game_profile = "default".to_string();
                next_settings.enabled_fixes.clear();
                next_settings.active_game_udp_fake = "ACTIVE_GAME_UDP.bin".to_string();
                match crate::twitch_1080p::remove_hosts_entry() {
                    Ok(()) => {
                        next_settings.twitch_1080p_mode = "off".to_string();
                        next_settings.twitch_sni_active_ip = None;
                        next_settings.twitch_sni_last_ms = None;
                        crate::twitch_1080p::flush_dns_cache_async().await;
                    }
                    Err(err) => {
                        tracing::warn!("apply_game_scenario(normal): failed to remove Twitch hosts entry: {err}");
                    }
                }
            }
            "faceit_eu" => {
                next_settings.game_filter_mode = "udp".to_string();
                next_settings.game_filter_udp_ports =
                    "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535".to_string();
                next_settings.ipset_mode = "any".to_string();
                next_settings.active_game_udp_fake = "quic_initial_4pda_to.bin".to_string();
                next_settings
                    .enabled_fixes
                    .retain(|id| id != "faceit_steam_exclude");
                if !next_settings
                    .enabled_fixes
                    .iter()
                    .any(|id| id == "faceit_eu_bypass")
                {
                    next_settings
                        .enabled_fixes
                        .push("faceit_eu_bypass".to_string());
                }
            }
            "games_bypass" => {
                next_settings.game_filter_mode = "all".to_string();
                next_settings.game_filter_tcp_ports = "1024-65535".to_string();
                next_settings.game_filter_udp_ports = "1024-65535".to_string();
                next_settings.ipset_mode = "loaded".to_string();
                for fix_id in [
                    "cloudflare_aws_games",
                    "league_riot_fix",
                    "roblox_bypass",
                    "discord_voice_fix",
                    "warframe_dbd_ubisoft",
                ] {
                    if !next_settings.enabled_fixes.iter().any(|id| id == fix_id) {
                        next_settings.enabled_fixes.push(fix_id.to_string());
                    }
                }
            }
            "low_ping" => {
                next_settings.game_filter_mode = "disabled".to_string();
                next_settings.ipset_mode = "none".to_string();
                next_settings.enabled_fixes = vec![
                    "faceit_steam_exclude".to_string(),
                    "valorant_lowping".to_string(),
                ];
            }
            _ => unreachable!(),
        }

        let exclude_domains = game_fixes::read_user_exclude_domains(&self.paths);
        let loaded_cnt = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &next_settings,
            &custom_domains,
            &exclude_domains,
        )?;
        next_settings.ipset_entries_count = loaded_cnt;
        let available_fakes = game_fixes::list_available_fakes(&self.paths.fake_dir);

        let updated = self.mutate_and_persist(|st| {
            st.game_settings = next_settings.clone();
            st.available_fakes = available_fakes;
            if scenario_norm == "normal" {
                let before = st.domain_rules.len();
                st.domain_rules
                    .retain(|r| r.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE);
                if st.domain_rules.len() != before && st.mode != "off" {
                    st.combined_pending = true;
                }
            }
            push_history(
                st,
                "config",
                format!("Applied game scenario: {scenario_norm}"),
                true,
            );
        })?;

        self.restart_zapret_if_active().await?;
        Ok(updated)
    }

    pub async fn toggle_tg_proxy(&self, enabled: bool) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let mut settings = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        settings.enabled = enabled;

        if enabled {
            if let Err(err) = self.tg_proxy.start(&settings).await {
                let _ = self.emit_ephemeral(|st| {
                    st.tg_proxy = self.tg_proxy.status(&st.tg_proxy.settings);
                });
                return Err(err);
            }
        } else {
            self.tg_proxy.stop().await;
        }

        let host = settings.host.clone();
        let port = settings.port;
        self.refresh_tele2drive_status(&settings);
        self.mutate_and_persist(|st| {
            st.tg_proxy.settings = settings;
            push_history(
                st,
                "tg_proxy",
                if enabled {
                    format!("TG WS Proxy started ({host}:{port})")
                } else {
                    "TG WS Proxy stopped".to_string()
                },
                true,
            );
        })
    }

    pub async fn update_tg_proxy_settings(
        &self,
        patch: TgProxySettingsPatch,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let mut next = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();

        if let Some(enabled) = patch.enabled {
            next.enabled = enabled;
        }
        if let Some(host) = patch.host {
            next.host = tg_proxy::validate_bind_host(&host)?;
        }
        if let Some(port) = patch.port {
            if port < 1024 {
                return Err(ZhubError::validation(
                    "port",
                    "TG WS Proxy port must be between 1024 and 65535",
                ));
            }
            next.port = port;
        }
        if let Some(secret) = patch.secret {
            next.secret = tg_proxy::validate_and_normalize_secret(&secret)?;
        }
        if let Some(fallback_cfproxy) = patch.fallback_cfproxy {
            next.fallback_cfproxy = fallback_cfproxy;
        }
        if let Some(domains) = patch.custom_cf_domains {
            next.custom_cf_domains = tg_proxy::validate_custom_cf_domains(domains);
        }
        if let Some(cf_mode) = patch.cf_mode {
            next.cf_mode = tg_proxy::normalize_cf_mode(&cf_mode).to_string();
        }
        if let Some(media_via_cf) = patch.media_via_cf {
            next.media_via_cf = media_via_cf;
        }
        if let Some(cf_no_secure) = patch.cf_no_secure {
            next.cf_no_secure = cf_no_secure;
        }
        if let Some(worker_domains) = patch.cf_worker_domains {
            next.cf_worker_domains = tg_proxy::validate_custom_cf_domains(worker_domains);
        }
        if let Some(disable_tcp_fallback) = patch.disable_tcp_fallback {
            next.disable_tcp_fallback = disable_tcp_fallback;
        }
        if let Some(tele2drive_bridge) = patch.tele2drive_bridge {
            next.tele2drive_bridge = tele2drive_bridge;
        }

        self.require_profile_store_ready()?;
        let previous = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        let was_running = self.tg_proxy.is_running();

        if next.enabled {
            if let Err(err) = self.tg_proxy.start(&next).await {
                // A wildcard-to-loopback change on the same port may require
                // releasing the old socket first. Restore it if that failed.
                if was_running && !self.tg_proxy.is_running() {
                    let _ = self.tg_proxy.start(&previous).await;
                }
                return Err(err);
            }
        } else {
            self.tg_proxy.stop().await;
        }

        let host = next.host.clone();
        let port = next.port;
        self.refresh_tele2drive_status(&next);
        match self.mutate_and_persist(|st| {
            st.tg_proxy.settings = next;
            push_history(
                st,
                "tg_proxy",
                format!("Updated TG WS Proxy settings ({host}:{port})"),
                true,
            );
        }) {
            Ok(state) => Ok(state),
            Err(err) => {
                if was_running {
                    let _ = self.tg_proxy.start(&previous).await;
                } else {
                    self.tg_proxy.stop().await;
                }
                Err(err)
            }
        }
    }

    pub async fn regenerate_tg_proxy_secret(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let mut next = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        next.secret = tg_proxy::generate_secret_hex();

        if next.enabled || self.tg_proxy.is_running() {
            self.tg_proxy.start(&next).await?;
        }

        self.refresh_tele2drive_status(&next);
        self.mutate_and_persist(|st| {
            st.tg_proxy.settings = next;
            push_history(st, "tg_proxy", "Regenerated TG WS Proxy secret", true);
        })
    }

    pub async fn test_tg_proxy(&self) -> ZhubResult<TgProxyTestReport> {
        let settings = self
            .state
            .read()
            .expect("state lock")
            .tg_proxy
            .settings
            .clone();
        Ok(tg_proxy::test_tg_proxy(&settings).await)
    }

    pub async fn diagnose_network(&self) -> ZhubResult<NetworkReport> {
        Ok(platform::diagnose_network().await)
    }

    pub async fn diagnose_site(&self, raw_url: String) -> ZhubResult<SiteDoctorReport> {
        let state = self.get_state();
        let entry = normalize_watch_entry(
            WatchEntry {
                id: String::new(),
                label: String::new(),
                url: raw_url,
                catalog_id: None,
                pinned_route: None,
                excluded: false,
            },
            &state.catalog,
        )?;
        let mut domain = watch_entry_domain(&entry, &state.catalog);
        if domain.is_empty() {
            domain = url::Url::parse(&entry.url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_string))
                .unwrap_or_default();
        }
        let proxy = self.scan_proxy();
        let service = catalog::site_check_plan(&domain, &entry.url, &state.custom_domains);
        let known = service.as_ref().map(|s| s.checks.as_slice()).unwrap_or_default();
        let (resources, probe, control, mut related) = tokio::join!(
            probe::check_page_resources(&entry.url, known, proxy.as_deref()),
            probe::probe_url("site_doctor", &entry.url, 6_000, proxy.as_deref()),
            probe::probe_control_via(proxy.as_deref()),
            async {
                match &service {
                    Some(item) => probe::probe_service(item, proxy.as_deref()).await,
                    None => Vec::new(),
                }
            }
        );
        let classification = probe::classify_site_failure(std::slice::from_ref(&probe), &control);
        let verdict = match classification {
            SiteFailure::Healthy => "healthy",
            SiteFailure::Degraded => "degraded",
            SiteFailure::Broken => "broken",
            SiteFailure::NetworkDown => "network_down",
            SiteFailure::Inconclusive => "inconclusive",
        }
        .to_string();
        let failure_stage = if probe.ok && !probe::probe_is_plain_http_error(&probe) {
            String::new()
        } else if !probe.failure_stage.trim().is_empty() {
            probe.failure_stage.clone()
        } else if probe.status.is_some() {
            "http".to_string()
        } else {
            "unknown".to_string()
        };
        let suggested_route = match verdict.as_str() {
            "healthy" | "network_down" => "none",
            "inconclusive" => "recheck",
            _ if state.mode == "vpn" => "combined",
            _ => "zapret_then_vpn",
        }
        .to_string();
        let suggested_domains = service.as_ref()
            .map(|item| {
                item.domains
                    .iter()
                    .filter_map(|candidate| normalize_domain_value(candidate))
                    .collect::<Vec<_>>()
            })
            .filter(|domains| !domains.is_empty())
            .unwrap_or_else(|| vec![domain.clone()]);
        let stage_item = |id: &str, label: &str, ms: Option<u32>, stage: &str| {
            let failed = failure_stage == stage;
            // A proxy or redirect can return HTTP without individual timings.
            // Plain HTTP never performs a TLS handshake.
            let applicable = id != "tls" || entry.url.starts_with("https://");
            let ok = !failed && applicable && match id {
                "http" => probe.status.is_some() && !probe::probe_is_plain_http_error(&probe),
                _ => ms.is_some() || probe.ok || probe.status.is_some(),
            };
            let detail = if failed {
                if !probe.error.trim().is_empty() {
                    probe.error.clone()
                } else {
                    probe.detail.clone()
                }
            } else if id == "http" {
                match probe.status {
                    Some(status) => format!("HTTP {status}"),
                    None => "No HTTP response".to_string(),
                }
            } else if let Some(ms) = ms {
                format!("{ms} ms")
            } else if ok {
                "Timing unavailable".to_string()
            } else {
                "Not reached".to_string()
            };
            DiagnosticItem {
                id: id.to_string(),
                label: label.to_string(),
                ok,
                detail,
                severity: if failed {
                    "error"
                } else if ok {
                    "ok"
                } else {
                    "info"
                }
                .to_string(),
                targets: Vec::new(),
            }
        };
        let mut items = vec![
            stage_item("dns", "DNS", probe.dns_ms, "dns"),
            stage_item("tcp", "TCP", probe.tcp_ms, "tcp"),
            stage_item("tls", "TLS", probe.tls_ms, "tls"),
            stage_item("http", "HTTP", probe.ttfb_ms, "http"),
        ];
        items.push(DiagnosticItem {
            id: "control".to_string(),
            label: "Control".to_string(),
            ok: control.ok,
            detail: if control.ok {
                format!("{} ms", control.ms)
            } else {
                control.error.clone()
            },
            severity: if control.ok { "ok" } else { "warning" }.to_string(),
            targets: Vec::new(),
        });
        let detail = if !probe.detail.trim().is_empty() {
            probe.detail.clone()
        } else {
            probe.error.clone()
        };
        related.extend(resources);
        Ok(SiteDoctorReport {
            service_name: service.map(|item| item.name),
            related,
            url: entry.url,
            domain,
            verdict,
            failure_stage,
            suggested_route,
            suggested_domains,
            items,
            probe: Some(probe),
            control_ok: control.ok,
            checked_at: now_unix_secs(),
            detail,
        })
    }

    pub async fn recover_network(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        {
            let slot = self.scan_cancel.lock().await;
            if let Some(token) = slot.as_ref() {
                token.cancel();
            }
        }
        let before = self.get_state();
        let mut removed: Vec<&str> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        match self.stop_zapret_internal().await {
            Ok(()) => {
                if before.zapret_active || matches!(before.mode.as_str(), "zapret" | "combined") {
                    removed.push("Zapret");
                }
            }
            Err(err) => errors.push(format!("Zapret stop failed: {err}")),
        }
        match self.stop_vpn_internal().await {
            Ok(()) => {
                if before.active_profile.is_some()
                    || matches!(before.mode.as_str(), "vpn" | "combined")
                {
                    removed.push("VPN tunnel, routes and tunnel DNS");
                }
            }
            Err(err) => errors.push(format!("VPN stop failed: {err}")),
        }
        *self.running_vpn.write().expect("runtime lock") = None;
        crate::linux_fw::cleanup_stale_firewall();
        removed.push("ZHub firewall rules");
        let ok = errors.is_empty();
        let removed_text = if removed.is_empty() {
            "nothing active".to_string()
        } else {
            removed.join(", ")
        };
        let detail = if ok {
            format!("Network recovery: stopped {removed_text}; system DNS and routes restored")
        } else {
            format!(
                "Network recovery: stopped {removed_text}; {}",
                errors.join("; ")
            )
        };
        self.mutate_and_persist(|st| {
            if ok {
                clear_session(st);
                st.combined_pending = false;
            }
            st.busy = String::new();
            st.scan.running = false;
            st.boot_suppression = Some(BootSuppression {
                boot_id: current_boot_id(),
                manual_off: true,
            });
            push_history(st, "recover", detail, ok);
        })
    }

}
