use super::*;

impl AppManager {
    pub async fn run_check(
        &self,
        services: Option<Vec<String>>,
        failed_only: bool,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        self.require_profile_store_ready()?;
        let is_full_monitored_check = services.as_ref().map(|s| s.is_empty()).unwrap_or(true) && !failed_only;
        let (target_items, fav_services, watch_entries, catalog_items, auto_fix_sites): (
            Vec<ServiceCatalogItem>,
            Vec<String>,
            Vec<WatchEntry>,
            Vec<ServiceCatalogItem>,
            bool,
        ) = {
            let st = self.state.read().expect("state lock");
            let requested: Vec<String> = match services {
                Some(list) if !list.is_empty() => list,
                _ => st.monitored_services.clone(),
            };
            let req_set: HashSet<String> = requested.into_iter().collect();
            let items = st
                .catalog
                .iter()
                .filter(|item| req_set.contains(&item.id))
                .filter(|item| {
                    if !failed_only {
                        return true;
                    }
                    match st.results.get(&item.id) {
                        Some(probes) if !probes.is_empty() => !engine::service_is_healthy(probes),
                        _ => true,
                    }
                })
                .cloned()
                .collect();
            (
                items,
                st.favorite_services.clone(),
                st.watchlist.clone(),
                st.catalog.clone(),
                st.auto_fix_sites,
            )
        };

        self.emit_ephemeral(|st| {
            st.busy = "check".to_string();
        });

        let check_proxy = self.route_check_proxy();
        let probed = match self.probe_services_while_locked(&target_items, check_proxy.clone()).await {
            Ok(res) => res,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    if st.busy == "check" {
                        st.busy.clear();
                    }
                });
                return Err(err);
            }
        };
        let mut observations = Vec::new();
        if is_full_monitored_check && auto_fix_sites {
            let target_ids: HashSet<&str> =
                target_items.iter().map(|item| item.id.as_str()).collect();
            let mut watch_items = Vec::new();
            let mut watch_keys = Vec::new();
            for entry in &watch_entries {
                if entry.excluded || entry.pinned_route.is_some() {
                    continue;
                }
                if entry
                    .catalog_id
                    .as_deref()
                    .map(|id| target_ids.contains(id))
                    .unwrap_or(false)
                {
                    continue;
                }
                let domain = watch_entry_domain(entry, &catalog_items);
                let item = if let Some(catalog_id) = entry.catalog_id.as_deref() {
                    match catalog_items.iter().find(|item| item.id == catalog_id) {
                        Some(item) => item.clone(),
                        None => continue,
                    }
                } else {
                    ServiceCatalogItem {
                        id: entry.id.clone(),
                        name: entry.label.clone(),
                        domains: vec![domain.clone()],
                        checks: vec![entry.url.clone()],
                        source: "watchlist".to_string(),
                        default_monitor: false,
                        supports_udp: false,
                        supports_cdn: false,
                    }
                };
                watch_keys.push((entry.id.clone(), domain, item.id.clone()));
                watch_items.push(item);
            }
            let watch_probed = if watch_items.is_empty() {
                HashMap::new()
            } else {
                match self.probe_services_while_locked(&watch_items, check_proxy.clone()).await {
                    Ok(res) => res,
                    Err(err) => {
                        self.emit_ephemeral(|st| {
                            if st.busy == "check" {
                                st.busy.clear();
                            }
                        });
                        return Err(err);
                    }
                }
            };
            let reachable = probed
                .values()
                .chain(watch_probed.values())
                .flatten()
                .any(|result| result.ok && !probe::probe_is_plain_http_error(result));
            let control = if reachable {
                ProbeResult {
                    service_id: "control".to_string(),
                    ok: true,
                    status: Some(204),
                    ..Default::default()
                }
            } else {
                probe::probe_control_via(check_proxy.as_deref()).await
            };
            for item in &target_items {
                if !watch_entries.iter().any(|entry| {
                    !entry.excluded && entry.pinned_route.is_none()
                        && entry.catalog_id.as_deref() == Some(item.id.as_str())
                }) { continue; }
                observations.push(SiteObservation {
                    watch_id: format!("catalog:{}", item.id),
                    domain: item.domains.first().cloned().unwrap_or_default(),
                    results: probed.get(&item.id).cloned().unwrap_or_default(),
                    control: control.clone(),
                });
            }
            for (watch_id, domain, key) in watch_keys {
                observations.push(SiteObservation {
                    watch_id,
                    domain,
                    results: watch_probed.get(&key).cloned().unwrap_or_default(),
                    control: control.clone(),
                });
            }
        }
        let now = now_unix_secs();

        let check_rating = engine::score_results(&probed, &fav_services);
        let ok_services = check_rating.ok as usize;
        let total_services = check_rating.total as usize;
        let avg_ms = check_rating.avg_ms;

        self.mutate_and_persist(|st| {
            for (svc_id, res) in probed {
                st.results.insert(svc_id, res);
            }
            st.checked_at = Some(now);
            st.busy = String::new();
            let accelerated = if is_full_monitored_check && auto_fix_sites {
                apply_site_observations(st, observations, now)
            } else {
                false
            };
            if st.auto_check {
                st.next_check_at = Some(site_next_check_at(
                    now,
                    st.check_interval_minutes,
                    accelerated,
                ));
            }

            // Keep active Zapret strategy rating synchronized with live monitored probe results
            if st.mode == "zapret" && st.zapret_active && !st.active_strategy.is_empty() {
                let mon_ids: Vec<String> = st.monitored_services.clone();
                if !mon_ids.is_empty() && mon_ids.iter().all(|id| st.results.contains_key(id)) {
                    let monitored_results: HashMap<String, Vec<ProbeResult>> = mon_ids
                        .iter()
                        .filter_map(|id| st.results.get(id).map(|v| (id.clone(), v.clone())))
                        .collect();
                    let synced = engine::score_results(&monitored_results, &st.favorite_services);
                    st.ratings.insert(st.active_strategy.clone(), synced);
                }
            }

            if is_full_monitored_check && total_services > 0 {
                push_stability_sample(st, ok_services as u32, total_services as u32, avg_ms);
            }
            push_history(
                st,
                "check",
                format!("Checked {total_services} services ({ok_services} reachable)"),
                ok_services == total_services,
            );
        })
    }


    pub(super) fn record_auto_fix_decisions(
        &self,
        decisions: Vec<SiteFixDecision>,
        histories: Vec<(String, bool)>,
    ) -> ZhubResult<AppState> {
        let now = now_unix_secs();
        let history_decisions = decisions.clone();
        self.mutate_and_persist(|st| {
            for decision in decisions {
                if let Some(existing) = st
                    .site_fix_decisions
                    .iter_mut()
                    .find(|existing| existing.watch_id == decision.watch_id)
                {
                    *existing = decision;
                } else {
                    st.site_fix_decisions.push(decision);
                }
            }
            st.site_fix_decisions
                .sort_by(|a, b| a.watch_id.cmp(&b.watch_id));
            if st.auto_check {
                let candidate = st
                    .site_fix_decisions
                    .iter()
                    .filter_map(|decision| {
                        decision.next_recheck_at.or(decision.cooldown_until)
                    })
                    .filter(|at| *at > now)
                    .min();
                if let Some(candidate) = candidate {
                    let normal =
                        site_next_check_at(now, st.check_interval_minutes, false);
                    st.next_check_at = Some(match st.next_check_at {
                        Some(existing) => existing.min(candidate),
                        None => candidate.min(normal),
                    });
                }
            }
            for (detail, ok) in histories.into_iter().rev() {
                let decision = history_decisions
                    .iter()
                    .filter(|decision| detail.contains(&decision.domain))
                    .max_by_key(|decision| decision.domain.len())
                    .cloned();
                push_history(st, "auto_fix", detail, ok);
                if let (Some(decision), Some(entry)) = (decision, st.history.first_mut()) {
                    entry.watch_id = Some(decision.watch_id);
                    entry.domain = Some(decision.domain);
                    entry.route = decision.route;
                }
            }
        })
    }

    pub(super) fn auto_fix_profile_id(
        &self,
        state: &AppState,
        preferred: Option<&str>,
    ) -> Option<String> {
        let profiles: Vec<(String, String)> = self
            .secrets
            .read()
            .expect("secrets lock")
            .iter()
            .filter(|profile| profile.outbound.is_some() || profile.endpoint.is_some())
            .map(|profile| (profile.id.clone(), profile.kind.clone()))
            .collect();
        if let Some(preferred) = preferred {
            if profiles.iter().any(|(id, kind)| {
                id == preferred && auto_fix_profile_suitable(kind)
            }) {
                return Some(preferred.to_string());
            }
        }
        choose_auto_fix_profile_id(
            state.active_profile.as_deref(),
            state.combined_profile.as_deref(),
            state.combined_profile.as_deref(),
            &profiles,
        )
    }

    /// Caller holds op_lock. Applies domain-route changes, restarts the
    /// stack when needed, then verifies targets on the real system route.
    pub(super) async fn apply_and_verify_auto_fix_route(
        &self,
        targets: &[AutoFixTarget],
        desired: AutoFixDesiredRoute,
        profile_id: Option<&str>,
    ) -> AutoFixRoutePhase {
        let state = self.get_state();
        let desired_rule: Option<&str> = match desired {
            AutoFixDesiredRoute::Default => None,
            AutoFixDesiredRoute::Zapret
                if state.mode == "zapret"
                    || (state.mode == "combined"
                        && state.combined_default_route == "zapret") =>
            {
                None
            }
            AutoFixDesiredRoute::Zapret => Some("zapret"),
            AutoFixDesiredRoute::Vpn
                if state.mode == "combined"
                    && state.combined_default_route == "vpn" =>
            {
                None
            }
            AutoFixDesiredRoute::Vpn => Some("vpn"),
        };
        let desired_label: &str = match desired {
            AutoFixDesiredRoute::Zapret => "zapret",
            AutoFixDesiredRoute::Vpn => "vpn",
            AutoFixDesiredRoute::Default => {
                if state.mode == "zapret" {
                    "zapret"
                } else {
                    state.combined_default_route.as_str()
                }
            }
        };

        let mut changes: Vec<(String, Option<String>)> = Vec::new();
        let mut pinned: Vec<String> = Vec::new();
        for target in targets {
            if let Some(existing) = state
                .domain_rules
                .iter()
                .find(|rule| rule.domain_suffix == target.domain)
            {
                if existing.source != "auto_fix" {
                    if existing.route != desired_label {
                        pinned.push(target.watch_id.clone());
                    }
                    continue;
                }
                if desired_rule == Some(existing.route.as_str()) {
                    continue;
                }
                changes.push((
                    target.domain.clone(),
                    desired_rule.map(str::to_string),
                ));
            } else if let Some(route) = desired_rule {
                changes.push((target.domain.clone(), Some(route.to_string())));
            }
        }

        let active_targets: Vec<&AutoFixTarget> = targets
            .iter()
            .filter(|target| !pinned.contains(&target.watch_id))
            .collect();
        let needs_switch_without_changes = !active_targets.is_empty()
            && ((desired == AutoFixDesiredRoute::Vpn && state.mode != "combined")
                || (state.mode == "vpn" && desired == AutoFixDesiredRoute::Zapret));
        let mut error: Option<String> = None;

        if !changes.is_empty() || needs_switch_without_changes {
            let needs_combined = state.mode == "combined"
                || needs_switch_without_changes
                || changes
                    .iter()
                    .any(|(_, route)| route.as_deref() == Some("vpn"));
            let switch_profile = profile_id
                .map(str::to_string)
                .or_else(|| state.active_profile.clone())
                .or_else(|| state.combined_profile.clone());
            if needs_combined && switch_profile.is_none() {
                error = Some("No suitable VPN profile selected".to_string());
            } else {
                if !changes.is_empty() {
                    let mut rules = state.domain_rules.clone();
                    for (domain, route) in &changes {
                        rules.retain(|rule| {
                            !(rule.domain_suffix == *domain
                                && rule.source == "auto_fix")
                        });
                        if let Some(route) = route {
                            rules.push(DomainRouteRule {
                                domain_suffix: domain.clone(),
                                route: route.clone(),
                                source: "auto_fix".to_string(),
                            });
                        }
                    }
                    match crate::combined::validate_domain_rules(rules) {
                        Ok(rules) => {
                            if let Err(err) = self.mutate_and_persist(|st| {
                                st.domain_rules = rules;
                                if st.mode != "off" {
                                    st.combined_pending = true;
                                }
                            }) {
                                error = Some(err.to_string());
                            }
                        }
                        Err(err) => error = Some(err.to_string()),
                    }
                }
                if error.is_none() {
                    let switch_res = if needs_combined {
                        self.switch_unlocked("combined", switch_profile.as_deref())
                            .await
                            .map(|_| ())
                    } else if state.mode == "zapret" && self.scan_proxy().is_some() {
                        self.switch_unlocked("zapret", None).await.map(|_| ())
                    } else {
                        Ok(())
                    };
                    if let Err(err) = switch_res {
                        error = Some(err.to_string());
                    }
                }
            }
        }

        if let Some(error) = error {
            return AutoFixRoutePhase {
                pinned,
                error: Some(error),
                ..Default::default()
            };
        }

        let items: Vec<ServiceCatalogItem> = active_targets
            .iter()
            .map(|target| target.item.clone())
            .collect();
        let check_proxy = self.route_check_proxy();
        let probed = probe::probe_services_parallel(&items, check_proxy.as_deref()).await;
        let mut verified = Vec::new();
        for target in active_targets {
            if probed
                .get(&target.item.id)
                .is_some_and(|results| site_results_reachable(results))
            {
                verified.push(target.watch_id.clone());
            }
        }
        AutoFixRoutePhase {
            verified,
            pinned,
            error: None,
        }
    }

    /// Caller holds op_lock.
    pub(super) async fn run_auto_fix_strategy_trial(
        &self,
        targets: &[AutoFixTarget],
        monitored: &[ServiceCatalogItem],
        baseline: &HashMap<String, Vec<ProbeResult>>,
    ) -> ZhubResult<engine::AutoFixTrialOutcome> {
        let state = self.get_state();
        let prev_strategy = state.active_strategy.clone();
        let prev_raw = self.restart_strategy_text(&prev_strategy)?;
        let strategies: Vec<StrategyItem> = state
            .strategies
            .iter()
            .filter(|strategy| strategy.engine == state.zapret_engine)
            .cloned()
            .collect();
        let mut services: Vec<ServiceCatalogItem> =
            targets.iter().map(|target| target.item.clone()).collect();
        services.extend(monitored.iter().cloned());
        let target_ids: Vec<String> =
            targets.iter().map(|target| target.item.id.clone()).collect();
        let monitored_ids: Vec<String> =
            monitored.iter().map(|item| item.id.clone()).collect();
        let favorite_services = target_ids.clone();
        let favorites = state.favorite_strategies.clone();
        let ratings = state.ratings.clone();

        let scan_exclude_domains = game_fixes::try_read_user_excludes(&self.paths)?;
        let cancel = CancellationToken::new();
        *self.scan_cancel.lock().await = Some(cancel.clone());
        let expected_total = strategies.len().min(10) as u32;
        let started_at = now_unix_secs();
        self.emit_ephemeral(|st| {
            st.busy = "failover".to_string();
            st.scan = ScanProgress {
                running: true,
                done: 0,
                total: expected_total,
                current: String::new(),
                current_id: String::new(),
                started_at: Some(started_at),
                finished_at: None,
                phase: "control".to_string(),
                quick: true,
                best_strategy_id: None,
                best_strategy_name: None,
                best_ok: 0,
                best_total: 0,
                best_avg_ms: 0,
                entries: Vec::new(),
            };
        });

        let (scan_game_settings, scan_custom_domains, scan_engine) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.clone(),
                st.custom_domains.clone(),
                st.zapret_engine.clone(),
            )
        };
        let _ = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &scan_game_settings,
            &scan_custom_domains,
            &scan_exclude_domains,
        );
        let scan_install =
            platform::detect_zapret_install_for_engine(&self.paths, &scan_engine);
        let applier = ManagerApplier {
            active_config: (scan_engine == "zapret1").then(|| (prev_strategy.clone(), prev_raw.clone())),
            attempted: Default::default(),
            manager: self,
            game_settings: scan_game_settings,
            hoisted_install: Some((scan_install.v2_installed, scan_install.v1_installed)),
        };
        let combined_scan = self.scan_proxy().is_some();
        let trial = engine::run_auto_fix_trial(
            &applier,
            &prev_strategy,
            baseline,
            &strategies,
            &services,
            &target_ids,
            &monitored_ids,
            &favorites,
            &favorite_services,
            &ratings,
            true,
            cancel,
            |progress| {
                {
                    let mut st = self.state.write().expect("state lock");
                    if let Some(last) = progress.entries.last() {
                        if matches!(
                            last.status.as_str(),
                            "passed" | "best" | "pruned" | "error"
                        ) {
                            st.ratings.insert(
                                last.strategy_id.clone(),
                                StrategyRating {
                                    ok: last.ok,
                                    total: last.total,
                                    score: last.score,
                                    avg_ms: last.avg_ms,
                                    tested_at: now_unix_secs(),
                                },
                            );
                        }
                    }
                    st.scan = progress.clone();
                }
                let _ = self.events.send(AppEvent::ScanProgress(progress));
            },
        );
        tokio::pin!(trial);
        let mut outcome_res = loop {
            tokio::select! {
                result = &mut trial => break result,
                _ = tokio::time::sleep(Duration::from_secs(1)), if combined_scan => {
                    if self.vpn_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
                        break Err(ZhubError::Platform(
                            "sing-box exited during auto-fix scan".into(),
                        ));
                    }
                }
            }
        };
        *self.scan_cancel.lock().await = None;
        if combined_scan {
            if let Some(name) = self.reconcile_combined_unlocked().await? {
                outcome_res = Err(ZhubError::Platform(format!(
                    "Combined mode stopped: {name} exited"
                )));
            }
        }

        match outcome_res {
            Ok(outcome) => {
                let kept = outcome.kept_strategy.clone();
                let restored = outcome.restored_strategy.clone();
                let regressed = outcome.regressed;
                let aborted = outcome.aborted_control_down;
                let catalog_ids: HashSet<String> =
                    state.catalog.iter().map(|item| item.id.clone()).collect();
                if let Some(winner) = &kept {
                    if winner != &prev_strategy {
                        let mut undo = self.undo_snapshot.write().expect("undo lock");
                        *undo = Some((prev_strategy.clone(), prev_raw));
                    }
                }
                self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now_unix_secs());
                    st.busy = String::new();
                    st.checked_at = Some(now_unix_secs());
                    for (strategy_id, rating) in &outcome.ratings {
                        st.ratings.insert(strategy_id.clone(), rating.clone());
                    }
                    for (service_id, results) in &outcome.results {
                        if catalog_ids.contains(service_id) {
                            st.results.insert(service_id.clone(), results.clone());
                        }
                    }
                    if let Some(winner) = &kept {
                        st.active_strategy = winner.clone();
                        st.undo_available = true;
                    }
                    let detail = if aborted {
                        "Auto-fix strategy trial aborted: control endpoints unreachable"
                            .to_string()
                    } else if let Some(winner) = &kept {
                        format!("Auto-fix kept strategy {winner}")
                    } else if regressed {
                        format!(
                            "Auto-fix restored strategy {} after monitored regression",
                            restored.as_deref().unwrap_or(&prev_strategy)
                        )
                    } else {
                        format!(
                            "Auto-fix restored strategy {}; no strategy fixed the target",
                            restored.as_deref().unwrap_or(&prev_strategy)
                        )
                    };
                    push_history(st, "auto_fix", detail, kept.is_some());
                })?;
                Ok(outcome)
            }
            Err(err) => {
                let _ = self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now_unix_secs());
                    st.busy = String::new();
                    push_history(
                        st,
                        "auto_fix",
                        format!("Auto-fix strategy trial failed: {err}"),
                        false,
                    );
                });
                Err(err)
            }
        }
    }

    pub(super) fn next_auto_fix_entry(&self, state: &AppState) -> Option<WatchEntry> {
        let now = now_unix_secs();
        let mut decisions: Vec<&SiteFixDecision> = state
            .site_fix_decisions
            .iter()
            .filter(|decision| {
                !decision.manual_pin
                    && match decision.status.as_str() {
                        "broken" => decision
                            .cooldown_until
                            .is_none_or(|until| until <= now),
                        "degraded" => {
                            decision.route.as_deref() == Some("vpn")
                                && decision
                                    .next_recheck_at
                                    .is_none_or(|at| at <= now)
                        }
                        "fixed" => decision
                            .next_recheck_at
                            .is_some_and(|at| at <= now),
                        _ => false,
                    }
            })
            .collect();
        decisions.sort_by_key(|decision| {
            decision
                .next_recheck_at
                .or(decision.cooldown_until)
                .unwrap_or(0)
        });
        decisions.into_iter().find_map(|decision| {
            state.watchlist.iter().find(|e| e.id == decision.watch_id
                && !e.excluded && e.pinned_route.is_none()).cloned()
        })
    }

    pub async fn auto_fix_site(
        &self,
        entry: &WatchEntry,
    ) -> ZhubResult<SiteFixOutcome> {
        let _op = self.op_lock.lock().await;
        // The user may have paused or removed this site while we waited for the lock.
        let current = self.get_state();
        let entry = current.watchlist.iter().find(|e| e.id == entry.id)
            .ok_or_else(|| ZhubError::validation("watch_id", "site no longer watched"))?;
        self.auto_fix_site_unlocked(entry, false).await
    }

    /// Caller holds op_lock. One repair at a time; all currently broken
    /// domains share one strategy trial so they cannot cycle the global
    /// strategy against each other.
    pub(super) async fn auto_fix_site_unlocked(
        &self,
        entry: &WatchEntry,
        manual: bool,
    ) -> ZhubResult<SiteFixOutcome> {
        let now = now_unix_secs();
        let mut state = self.get_state();
        let domain = watch_entry_domain(entry, &state.catalog);
        if domain.is_empty() {
            return Err(ZhubError::validation(
                "watchlist",
                "watch entry has no valid domain",
            ));
        }
        let mut decision = auto_fix_decision_for_entry(&state, entry, &domain);
        if entry.excluded || entry.pinned_route.is_some() {
            return Ok(auto_fix_outcome(
                &decision,
                "pinned",
                "Manual pin or exclusion wins over auto-fix",
            ));
        }
        if decision.manual_pin && !manual {
            return Ok(auto_fix_outcome(
                &decision,
                "cooldown",
                "Domain is manually pinned after rollback",
            ));
        }
        if !manual && decision.cooldown_until.is_some_and(|until| until > now) {
            return Ok(auto_fix_outcome(&decision, "cooldown", ""));
        }
        if normalize_boot_suppression(state.boot_suppression.clone(), &current_boot_id())
            .is_some()
        {
            return Ok(auto_fix_outcome(
                &decision,
                "blocked_manual_off",
                "Protection was turned off manually in this boot",
            ));
        }
        if !manual && !state.auto_fix_sites {
            return Ok(auto_fix_outcome(
                &decision,
                "disabled",
                "Site auto-fix is disabled",
            ));
        }

        if decision.status == "fixed" {
            if !manual && decision.next_recheck_at.is_some_and(|at| at > now) {
                return Ok(auto_fix_outcome(&decision, "fixed", ""));
            }
            let Some(target) =
                auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
            else {
                return Ok(auto_fix_outcome(&decision, "pinned", ""));
            };
            if decision.route.as_deref() == Some("vpn") {
                if matches!(state.mode.as_str(), "combined" | "zapret") {
                    let probed =
                        self.probe_while_locked(std::slice::from_ref(&target.item)).await?;
                    let zapret_reachable = probed
                        .get(&target.item.id)
                        .is_some_and(|results| site_results_reachable(results));
                    if zapret_reachable {
                        let profile = self.auto_fix_profile_id(&state, None);
                        let phase = self
                            .apply_and_verify_auto_fix_route(
                                std::slice::from_ref(&target),
                                AutoFixDesiredRoute::Default,
                                profile.as_deref(),
                            )
                            .await;
                        if phase.verified.contains(&target.watch_id) {
                            mark_auto_fix_fixed(
                                &mut decision,
                                "zapret",
                                (!state.active_strategy.is_empty())
                                    .then(|| state.active_strategy.clone()),
                                if state.mode == "combined" {
                                    profile.clone()
                                } else {
                                    None
                                },
                                now,
                                "Zapret works again; VPN domain rule removed".into(),
                            );
                            self.record_auto_fix_decisions(
                                vec![decision.clone()],
                                vec![(
                                    format!(
                                        "Auto-fix removed VPN rule for {}",
                                        decision.domain
                                    ),
                                    true,
                                )],
                            )?;
                            return Ok(auto_fix_outcome(&decision, "fixed", ""));
                        }
                        decision = mark_auto_fix_vpn_disconnected(decision, now);
                        decision.reason = phase.error.unwrap_or_else(|| {
                            "Zapret recheck passed but route verification failed".into()
                        });
                        self.record_auto_fix_decisions(
                            vec![decision.clone()],
                            vec![(
                                format!(
                                    "Auto-fix could not remove VPN rule for {}",
                                    decision.domain
                                ),
                                false,
                            )],
                        )?;
                        return Ok(auto_fix_outcome(&decision, "degraded", ""));
                    }
                    decision.last_checked_at = Some(now);
                    decision.next_recheck_at =
                        Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                    decision.reason =
                        "Zapret still cannot reach the site; VPN rule kept".into();
                    self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                decision.next_recheck_at =
                    Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                return Ok(auto_fix_outcome(&decision, "fixed", ""));
            }
            if decision.route.as_deref() == Some("zapret") {
                let probed =
                    self.probe_while_locked(std::slice::from_ref(&target.item)).await?;
                if probed
                    .get(&target.item.id)
                    .is_some_and(|results| site_results_reachable(results))
                {
                    decision.last_checked_at = Some(now);
                    decision.next_recheck_at =
                        Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                    self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                decision.status = "broken".to_string();
                decision.consecutive_failures = 2;
                decision.reason = "Site broke again on Zapret recheck".into();
                self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
                state = self.get_state();
                decision = auto_fix_decision_for_entry(&state, entry, &domain);
            } else {
                return Ok(auto_fix_outcome(&decision, "fixed", ""));
            }
        }

        if decision.status == "degraded"
            && decision.route.as_deref() == Some("vpn")
            && decision.consecutive_failures < 2
        {
            if !manual && decision.next_recheck_at.is_some_and(|at| at > now) {
                return Ok(auto_fix_outcome(&decision, "degraded", ""));
            }
            if matches!(state.mode.as_str(), "combined" | "off") {
                let Some(target) =
                    auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
                else {
                    return Ok(auto_fix_outcome(&decision, "pinned", ""));
                };
                let profile = self
                    .auto_fix_profile_id(&state, decision.profile_id.as_deref());
                let Some(profile) = profile else {
                    decision.status = "needs_profile".to_string();
                    decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    decision.next_recheck_at = decision.cooldown_until;
                    decision.reason =
                        "Choose a suitable sing-box VPN profile for auto-fix".into();
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Auto-fix needs a VPN profile for {}", decision.domain),
                            false,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "needs_profile", ""));
                };
                let phase = self
                    .apply_and_verify_auto_fix_route(
                        std::slice::from_ref(&target),
                        AutoFixDesiredRoute::Vpn,
                        Some(&profile),
                    )
                    .await;
                if phase.verified.contains(&target.watch_id) {
                    mark_auto_fix_fixed(
                        &mut decision,
                        "vpn",
                        (!state.active_strategy.is_empty())
                            .then(|| state.active_strategy.clone()),
                        Some(profile),
                        now,
                        "VPN domain route restored".into(),
                    );
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Auto-fix restored VPN route for {}", decision.domain),
                            true,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                decision = mark_auto_fix_vpn_disconnected(decision, now);
                if let Some(error) = phase.error {
                    decision.reason = error;
                }
                self.record_auto_fix_decisions(
                    vec![decision.clone()],
                    vec![(
                        format!("Auto-fix VPN retry failed for {}", decision.domain),
                        false,
                    )],
                )?;
                return Ok(auto_fix_outcome(&decision, "degraded", ""));
            }
            decision.next_recheck_at = Some(now.saturating_add(3_600));
            self.record_auto_fix_decisions(vec![decision.clone()], Vec::new())?;
            return Ok(auto_fix_outcome(&decision, "degraded", ""));
        }

        if decision.status == "offered" {
            if !manual {
                return Ok(auto_fix_outcome(&decision, "offered", ""));
            }
            if state.mode == "off" {
                return Ok(auto_fix_outcome(
                    &decision,
                    "blocked_off",
                    "Protection is off; fix-now will not enable it",
                ));
            }
            if state.mode == "vpn" {
                let Some(target) =
                    auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
                else {
                    return Ok(auto_fix_outcome(&decision, "pinned", ""));
                };
                let profile =
                    self.auto_fix_profile_id(&state, decision.profile_id.as_deref());
                let Some(profile) = profile else {
                    decision.status = "needs_profile".to_string();
                    decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    decision.next_recheck_at = decision.cooldown_until;
                    decision.reason =
                        "Choose a suitable sing-box VPN profile for combined mode".into();
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Fix-now needs a VPN profile for {}", decision.domain),
                            false,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "needs_profile", ""));
                };
                let phase = self
                    .apply_and_verify_auto_fix_route(
                        std::slice::from_ref(&target),
                        AutoFixDesiredRoute::Vpn,
                        Some(&profile),
                    )
                    .await;
                if phase.verified.contains(&target.watch_id) {
                    mark_auto_fix_fixed(
                        &mut decision,
                        "vpn",
                        None,
                        Some(profile),
                        now,
                        "Combined mode accepted; domain routed via VPN".into(),
                    );
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Fix-now accepted combined mode for {}", decision.domain),
                            true,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "fixed", ""));
                }
                if phase.pinned.contains(&target.watch_id) {
                    decision.status = "cooldown".to_string();
                    decision.manual_pin = true;
                    decision.reason = "Manual domain rule preserved".to_string();
                    decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    decision.next_recheck_at = decision.cooldown_until;
                    self.record_auto_fix_decisions(
                        vec![decision.clone()],
                        vec![(
                            format!("Fix-now preserved manual rule for {}", decision.domain),
                            true,
                        )],
                    )?;
                    return Ok(auto_fix_outcome(&decision, "cooldown", ""));
                }
                decision.profile_id = Some(profile);
                mark_auto_fix_cooldown(
                    &mut decision,
                    Some("vpn".to_string()),
                    now,
                    phase.error.unwrap_or_else(|| {
                        "Combined mode switch could not reach the site".into()
                    }),
                );
                self.record_auto_fix_decisions(
                    vec![decision.clone()],
                    vec![(
                        format!("Fix-now combined switch failed for {}", decision.domain),
                        false,
                    )],
                )?;
                return Ok(auto_fix_outcome(&decision, "cooldown", ""));
            }
            decision.status = "broken".to_string();
            decision.consecutive_failures = decision.consecutive_failures.max(2);
            decision.manual_pin = false;
            decision.cooldown_until = None;
        }
        if matches!(decision.status.as_str(), "cooldown" | "needs_profile") {
            decision.status = "broken".to_string();
            decision.consecutive_failures = decision.consecutive_failures.max(2);
            decision.cooldown_until = None;
        }
        if manual && decision.status != "broken" && decision.status != "fixed" {
            decision.status = "broken".to_string();
            decision.consecutive_failures = decision.consecutive_failures.max(2);
            decision.manual_pin = false;
            decision.cooldown_until = None;
        }
        if !(decision.status == "broken"
            || (decision.status == "degraded"
                && decision.consecutive_failures >= 2))
        {
            let status = decision.status.clone();
            return Ok(auto_fix_outcome(&decision, &status, ""));
        }

        if state.mode == "vpn" {
            if manual {
                if let Some(target) =
                    auto_fix_target_for_decision(&state, decision.clone(), Some(entry))
                {
                    let check_proxy = self.route_check_proxy();
                    let probed = probe::probe_services_parallel(
                        std::slice::from_ref(&target.item),
                        check_proxy.as_deref(),
                    )
                    .await;
                    if probed
                        .get(&target.item.id)
                        .is_some_and(|results| site_results_reachable(results))
                    {
                        mark_auto_fix_fixed(
                            &mut decision,
                            "vpn",
                            None,
                            state.active_profile.clone(),
                            now,
                            "Site is reachable via VPN".into(),
                        );
                        self.record_auto_fix_decisions(
                            vec![decision.clone()],
                            vec![(
                                format!("Fix-now verified {} via VPN", decision.domain),
                                true,
                            )],
                        )?;
                        return Ok(auto_fix_outcome(&decision, "fixed", ""));
                    }
                }
            }
            let targets = collect_auto_fix_targets(&state, entry, &decision);
            let mut decisions = Vec::new();
            let mut histories = Vec::new();
            for target in targets {
                let mut offered = target.decision;
                offered.status = "offered".to_string();
                offered.route = Some("vpn".to_string());
                offered.source = "auto_fix".to_string();
                offered.reason =
                    "Combined mode offer: Zapret default with this domain via VPN"
                        .to_string();
                offered.decided_at = Some(now);
                offered.last_checked_at = Some(now);
                offered.next_recheck_at =
                    Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                offered.cooldown_until = None;
                histories.push((
                    format!("Auto-fix offered combined mode for {}", offered.domain),
                    true,
                ));
                decisions.push(offered);
            }
            if decisions.is_empty() {
                decision.status = "offered".to_string();
                decision.route = Some("vpn".to_string());
                decision.reason =
                    "Combined mode offer: Zapret default with this domain via VPN"
                        .to_string();
                decision.next_recheck_at =
                    Some(now.saturating_add(AUTO_FIX_RECHECK_SECS));
                decisions.push(decision.clone());
            }
            let final_decision = decisions
                .iter()
                .find(|item| item.watch_id == decision.watch_id)
                .cloned()
                .unwrap_or_else(|| decision.clone());
            self.record_auto_fix_decisions(decisions, histories)?;
            return Ok(auto_fix_outcome(&final_decision, "offered", ""));
        }
        if state.mode == "off" {
            return Ok(auto_fix_outcome(
                &decision,
                "blocked_off",
                "Protection is off; auto-fix will not enable it",
            ));
        }
        if !matches!(state.mode.as_str(), "zapret" | "combined") {
            return Ok(auto_fix_outcome(&decision, "blocked", ""));
        }

        let targets = collect_auto_fix_targets(&state, entry, &decision);
        if targets.is_empty() {
            return Ok(auto_fix_outcome(&decision, "pinned", ""));
        }
        let target_item_ids: HashSet<String> =
            targets.iter().map(|target| target.item.id.clone()).collect();
        let monitored_set: HashSet<&String> =
            state.monitored_services.iter().collect();
        let monitored: Vec<ServiceCatalogItem> = state
            .catalog
            .iter()
            .filter(|item| {
                (monitored_set.is_empty() || monitored_set.contains(&item.id))
                    && !target_item_ids.contains(&item.id)
            })
            .cloned()
            .collect();
        let mut probe_items: Vec<ServiceCatalogItem> = Vec::new();
        let mut seen_items = HashSet::new();
        for item in targets
            .iter()
            .map(|target| target.item.clone())
            .chain(monitored.iter().cloned())
        {
            if seen_items.insert(item.id.clone()) {
                probe_items.push(item);
            }
        }
        let baseline = self.probe_while_locked(&probe_items).await?;

        let mut decisions: HashMap<String, SiteFixDecision> = targets
            .iter()
            .map(|target| (target.watch_id.clone(), target.decision.clone()))
            .collect();
        let mut histories: Vec<(String, bool)> = Vec::new();
        let mut fixed_zapret: Vec<AutoFixTarget> = Vec::new();
        let mut unresolved: Vec<AutoFixTarget> = Vec::new();
        for target in &targets {
            if baseline
                .get(&target.item.id)
                .is_some_and(|results| site_results_reachable(results))
            {
                fixed_zapret.push(target.clone());
            } else {
                unresolved.push(target.clone());
            }
        }

        let mut trial_strategy: Option<String> =
            (!state.active_strategy.is_empty()).then(|| state.active_strategy.clone());
        let mut aborted = false;
        let mut cancelled = false;
        let has_strategies = state
            .strategies
            .iter()
            .any(|strategy| strategy.engine == state.zapret_engine);
        if !unresolved.is_empty()
            && state.zapret_active
            && !state.active_strategy.is_empty()
            && has_strategies
        {
            match self
                .run_auto_fix_strategy_trial(&unresolved, &monitored, &baseline)
                .await
            {
                Ok(outcome) => {
                    aborted = outcome.aborted_control_down;
                    trial_strategy = outcome
                        .kept_strategy
                        .clone()
                        .or_else(|| outcome.restored_strategy.clone())
                        .or(trial_strategy);
                    if !aborted {
                        let fixed_ids: HashSet<String> =
                            outcome.fixed_targets.into_iter().collect();
                        let mut still_unresolved = Vec::new();
                        for target in unresolved {
                            if fixed_ids.contains(&target.item.id) {
                                fixed_zapret.push(target);
                            } else {
                                still_unresolved.push(target);
                            }
                        }
                        unresolved = still_unresolved;
                    }
                }
                Err(err) => {
                    cancelled = matches!(err, ZhubError::Cancelled);
                    histories.push((
                        format!("Auto-fix strategy trial failed: {err}"),
                        false,
                    ));
                }
            }
        } else if !unresolved.is_empty() {
            histories.push((
                "Auto-fix skipped strategy trial: Zapret strategy unavailable".into(),
                false,
            ));
        }

        if !fixed_zapret.is_empty() {
            let current = self.get_state();
            let manual_routes: HashMap<String, String> = current
                .domain_rules
                .iter()
                .filter(|rule| rule.source != "auto_fix")
                .map(|rule| (rule.domain_suffix.clone(), rule.route.clone()))
                .collect();
            let profile = self.auto_fix_profile_id(&current, None);
            let phase = self
                .apply_and_verify_auto_fix_route(
                    &fixed_zapret,
                    AutoFixDesiredRoute::Zapret,
                    profile.as_deref(),
                )
                .await;
            for target in fixed_zapret {
                let target_decision = decisions
                    .get_mut(&target.watch_id)
                    .expect("target decision");
                if phase.verified.contains(&target.watch_id) {
                    mark_auto_fix_fixed(
                        target_decision,
                        "zapret",
                        trial_strategy.clone(),
                        if current.mode == "combined" {
                            profile.clone()
                        } else {
                            None
                        },
                        now,
                        "Fixed via Zapret strategy".into(),
                    );
                    histories.push((
                        format!("Auto-fix fixed {} via Zapret", target.domain),
                        true,
                    ));
                } else if phase.pinned.contains(&target.watch_id) {
                    target_decision.status = "cooldown".to_string();
                    target_decision.manual_pin = true;
                    target_decision.route =
                        manual_routes.get(&target.domain).cloned();
                    target_decision.reason =
                        "Manual domain rule preserved".to_string();
                    target_decision.cooldown_until =
                        Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                    target_decision.next_recheck_at = target_decision.cooldown_until;
                    histories.push((
                        format!("Auto-fix preserved manual rule for {}", target.domain),
                        true,
                    ));
                } else {
                    target_decision.reason = phase.error.clone().unwrap_or_else(|| {
                        "Zapret route verification failed".to_string()
                    });
                    unresolved.push(target);
                }
            }
        }

        if aborted || cancelled {
            for target in &unresolved {
                let target_decision = decisions
                    .get_mut(&target.watch_id)
                    .expect("target decision");
                if aborted {
                    target_decision.status = "network_down".to_string();
                    target_decision.reason =
                        "Control probe failed; network appears down".to_string();
                    target_decision.last_checked_at = Some(now);
                    target_decision.next_recheck_at = Some(now.saturating_add(60));
                    target_decision.cooldown_until = None;
                } else {
                    let route = target_decision.route.clone();
                    mark_auto_fix_cooldown(
                        target_decision,
                        route,
                        now,
                        "Auto-fix strategy trial cancelled".into(),
                    );
                }
            }
        } else if !unresolved.is_empty() {
            let current = self.get_state();
            let manual_routes: HashMap<String, String> = current
                .domain_rules
                .iter()
                .filter(|rule| rule.source != "auto_fix")
                .map(|rule| (rule.domain_suffix.clone(), rule.route.clone()))
                .collect();
            if current.mode == "combined"
                && current.combined_default_route == "vpn"
            {
                let profile = self.auto_fix_profile_id(&current, None);
                let phase = self
                    .apply_and_verify_auto_fix_route(
                        &unresolved,
                        AutoFixDesiredRoute::Default,
                        profile.as_deref(),
                    )
                    .await;
                for target in &unresolved {
                    let target_decision = decisions
                        .get_mut(&target.watch_id)
                        .expect("target decision");
                    if phase.verified.contains(&target.watch_id) {
                        mark_auto_fix_fixed(
                            target_decision,
                            "vpn",
                            trial_strategy.clone(),
                            profile.clone(),
                            now,
                            "Fixed via VPN default route".into(),
                        );
                        histories.push((
                            format!("Auto-fix fixed {} via VPN", target.domain),
                            true,
                        ));
                    } else if phase.pinned.contains(&target.watch_id) {
                        target_decision.status = "cooldown".to_string();
                        target_decision.manual_pin = true;
                        target_decision.route =
                            manual_routes.get(&target.domain).cloned();
                        target_decision.reason =
                            "Manual domain rule preserved".to_string();
                        target_decision.cooldown_until =
                            Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                        target_decision.next_recheck_at =
                            target_decision.cooldown_until;
                    } else {
                        target_decision.retry_count =
                            target_decision.retry_count.saturating_add(1).min(10);
                        mark_auto_fix_cooldown(
                            target_decision,
                            Some("vpn".to_string()),
                            now,
                            phase.error.clone().unwrap_or_else(|| {
                                "Zapret and VPN routes could not reach the site".into()
                            }),
                        );
                        histories.push((
                            format!(
                                "Auto-fix could not fix {} via Zapret or VPN",
                                target.domain
                            ),
                            false,
                        ));
                    }
                }
            } else {
                let profile = self.auto_fix_profile_id(&current, None);
                if let Some(profile) = profile {
                    let phase = self
                        .apply_and_verify_auto_fix_route(
                            &unresolved,
                            AutoFixDesiredRoute::Vpn,
                            Some(&profile),
                        )
                        .await;
                    for target in &unresolved {
                        let target_decision = decisions
                            .get_mut(&target.watch_id)
                            .expect("target decision");
                        if phase.verified.contains(&target.watch_id) {
                            mark_auto_fix_fixed(
                                target_decision,
                                "vpn",
                                trial_strategy.clone(),
                                Some(profile.clone()),
                                now,
                                "Fixed via VPN domain rule".into(),
                            );
                            histories.push((
                                format!(
                                    "Auto-fix fixed {} via VPN domain rule",
                                    target.domain
                                ),
                                true,
                            ));
                        } else if phase.pinned.contains(&target.watch_id) {
                            target_decision.status = "cooldown".to_string();
                            target_decision.manual_pin = true;
                            target_decision.route =
                                manual_routes.get(&target.domain).cloned();
                            target_decision.reason =
                                "Manual domain rule preserved".to_string();
                            target_decision.cooldown_until =
                                Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                            target_decision.next_recheck_at =
                                target_decision.cooldown_until;
                        } else {
                            target_decision.profile_id = Some(profile.clone());
                            target_decision.retry_count =
                                target_decision.retry_count.saturating_add(1).min(10);
                            mark_auto_fix_cooldown(
                                target_decision,
                                Some("vpn".to_string()),
                                now,
                                phase.error.clone().unwrap_or_else(|| {
                                    "VPN domain route could not reach the site".into()
                                }),
                            );
                            histories.push((
                                format!(
                                    "Auto-fix VPN fallback failed for {}",
                                    target.domain
                                ),
                                false,
                            ));
                        }
                    }
                } else {
                    for target in &unresolved {
                        let target_decision = decisions
                            .get_mut(&target.watch_id)
                            .expect("target decision");
                        target_decision.status = "needs_profile".to_string();
                        target_decision.route = Some("vpn".to_string());
                        target_decision.source = "auto_fix".to_string();
                        target_decision.reason =
                            "Choose a suitable sing-box VPN profile for auto-fix"
                                .to_string();
                        target_decision.decided_at = Some(now);
                        target_decision.last_checked_at = Some(now);
                        target_decision.cooldown_until =
                            Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
                        target_decision.next_recheck_at =
                            target_decision.cooldown_until;
                        histories.push((
                            format!(
                                "Auto-fix needs a VPN profile for {}",
                                target.domain
                            ),
                            false,
                        ));
                    }
                }
            }
        }

        let final_decision = decisions
            .get(&decision.watch_id)
            .cloned()
            .unwrap_or_else(|| decision.clone());
        self.record_auto_fix_decisions(
            decisions.into_values().collect(),
            histories,
        )?;
        let status = if aborted
            && unresolved
                .iter()
                .any(|target| target.watch_id == final_decision.watch_id)
        {
            "network_down"
        } else if cancelled
            && unresolved
                .iter()
                .any(|target| target.watch_id == final_decision.watch_id)
        {
            "cancelled"
        } else {
            final_decision.status.as_str()
        };
        Ok(auto_fix_outcome(&final_decision, status, ""))
    }

    pub async fn rollback_site_fix(
        &self,
        watch_id: &str,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let now = now_unix_secs();
        let state = self.get_state();
        let mut decision = state
            .site_fix_decisions
            .iter()
            .find(|decision| decision.watch_id == watch_id)
            .cloned()
            .ok_or_else(|| {
                ZhubError::validation("watch_id", "unknown site-fix decision")
            })?;
        let domain = decision.domain.clone();
        let had_auto_rule = state.domain_rules.iter().any(|rule| {
            rule.domain_suffix == domain && rule.source == "auto_fix"
        });
        let rules: Vec<DomainRouteRule> = state
            .domain_rules
            .iter()
            .filter(|rule| {
                !(rule.domain_suffix == domain && rule.source == "auto_fix")
            })
            .cloned()
            .collect();
        decision.status = "cooldown".to_string();
        decision.manual_pin = true;
        decision.route = None;
        decision.reason = "Auto-fix rolled back by user".to_string();
        decision.decided_at = Some(now);
        decision.last_checked_at = Some(now);
        decision.cooldown_until = Some(now.saturating_add(AUTO_FIX_COOLDOWN_SECS));
        decision.next_recheck_at = decision.cooldown_until;
        decision.retry_count = 0;
        let decision_for_state = decision.clone();
        let mut snapshot = self.commit_profile_update(None, |st| {
            st.domain_rules = rules;
            if let Some(existing) = st
                .site_fix_decisions
                .iter_mut()
                .find(|existing| existing.watch_id == decision_for_state.watch_id)
            {
                *existing = decision_for_state;
            } else {
                st.site_fix_decisions.push(decision_for_state);
            }
            if st.mode != "off" && had_auto_rule {
                st.combined_pending = true;
            }
            push_history(
                st,
                "auto_fix",
                format!("Auto-fix rolled back for {domain}"),
                true,
            );
        })?;
        if had_auto_rule {
            let switch_res = match state.mode.as_str() {
                "combined" => {
                    self.switch_unlocked(
                        "combined",
                        state
                            .active_profile
                            .as_deref()
                            .or(state.combined_profile.as_deref()),
                    )
                    .await
                }
                "zapret" if self.scan_proxy().is_some() => {
                    self.switch_unlocked("zapret", None).await
                }
                "vpn" if state.active_profile.is_some() => {
                    self.switch_unlocked("vpn", state.active_profile.as_deref()).await
                }
                _ => Ok(snapshot.clone()),
            };
            match switch_res {
                Ok(next) => snapshot = next,
                Err(err) => {
                    let _ = self.mutate_and_persist(|st| {
                        push_history(
                            st,
                            "auto_fix",
                            format!(
                                "Auto-fix rollback could not restart routing for {domain}: {err}"
                            ),
                            false,
                        );
                    });
                    return Err(err);
                }
            }
        }
        Ok(snapshot)
    }


    pub(super) fn auto_fix_entry_for_watch_id(state: &AppState, watch_id: &str) -> Option<WatchEntry> {
        if let Some(entry) = state.watchlist.iter().find(|entry| entry.id == watch_id) {
            return Some(entry.clone());
        }
        let decision = state
            .site_fix_decisions
            .iter()
            .find(|decision| decision.watch_id == watch_id)?;
        if let Some(catalog_id) = decision.watch_id.strip_prefix("catalog:") {
            if let Some(item) = state.catalog.iter().find(|item| item.id == catalog_id) {
                return Some(WatchEntry {
                    id: decision.watch_id.clone(),
                    label: item.name.clone(),
                    url: item.checks.first().cloned().unwrap_or_else(|| {
                        format!("https://{}/", decision.domain)
                    }),
                    catalog_id: Some(catalog_id.to_string()),
                    pinned_route: None,
                    excluded: false,
                });
            }
        }
        Some(WatchEntry {
            id: decision.watch_id.clone(),
            label: decision.domain.clone(),
            url: format!("https://{}/", decision.domain),
            catalog_id: None,
            pinned_route: None,
            excluded: false,
        })
    }

    pub async fn fix_site_now(&self, watch_id: &str) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let state = self.get_state();
        let entry = Self::auto_fix_entry_for_watch_id(&state, watch_id).ok_or_else(|| {
            ZhubError::validation("watch_id", "unknown watchlist entry")
        })?;
        let _outcome = self.auto_fix_site_unlocked(&entry, true).await?;
        Ok(self.get_state())
    }

    // Publish one state change only after the config and derived Zapret list are saved.
    pub(super) fn commit_watchlist(&self, remove: &[String], change: impl FnOnce(&mut AppState)) -> ZhubResult<AppState> {
        self.require_profile_store_ready()?;
        let _save = self.save_lock.lock().expect("save lock");
        let mut state = self.state.write().expect("state lock");
        let mut next = state.clone();
        change(&mut next);
        next.custom_domains.retain(|d| !remove.contains(d));
        normalize_site_state(&mut next);
        next.tg_proxy = self.tg_proxy.status(&next.tg_proxy.settings);
        next.revision = next.revision.saturating_add(1);
        let bytes = serde_json::to_vec_pretty(&PersistedState::from_app_state(&next))?;
        platform::FileChanges::apply(|files| {
            let owner = self.paths.config_dir.join("zapret.config.strategy");
            if state.zapret_engine == "zapret1" && next.zapret_engine != "zapret1" {
                // A manually edited classic config belongs to its selected strategy.
                files.write(&owner, state.active_strategy.as_bytes())?;
            }
            if next.zapret_engine == "zapret1"
                && (next.zapret_engine != state.zapret_engine || next.active_strategy != state.active_strategy)
            {
                let resume = state.zapret_engine != "zapret1"
                    && self.current_config_path().is_file()
                    && std::fs::read_to_string(&owner).ok().as_ref() == Some(&next.active_strategy);
                if !resume {
                    let raw = catalog::read_strategy_text(
                        &next.active_strategy, Some(&self.paths.custom_strategies_dir),
                    )?;
                    let (cfg, _) = zapret_config::parse_config(&raw)?;
                    let rendered = render_strategy_config(&cfg, &self.paths)?;
                    files.write(&self.current_config_path(), rendered.as_bytes())?;
                }
            }
            if next.custom_domains != state.custom_domains {
                let excludes = game_fixes::try_read_user_excludes(&self.paths)?;
                game_fixes::apply_game_settings_in(
                    files, &self.paths, &next.game_settings, &next.custom_domains, &excludes,
                )?;
            }
            platform::atomic_write_bytes(&self.paths.state_file, &bytes, true)
        })?;
        *state = next.clone();
        drop(state);
        let _ = self.events.send(AppEvent::StateChanged(Box::new(next.clone())));
        Ok(next)
    }

    pub async fn save_watchlist(&self, entries: Vec<WatchEntry>) -> ZhubResult<AppState> {
        self.save_watchlist_and_remove(entries, Vec::new()).await
    }

    pub async fn save_watchlist_and_remove(
        &self, entries: Vec<WatchEntry>, remove_domains: Vec<String>,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        let state = self.get_state();
        let normalized = normalize_watchlist(entries, &state.catalog)?;
        let entry_domains: HashMap<String, String> = normalized
            .iter()
            .map(|entry| {
                (
                    entry.id.clone(),
                    watch_entry_domain(entry, &state.catalog),
                )
            })
            .collect();
        let pinned_or_excluded_domains: HashSet<String> = normalized
            .iter()
            .filter(|entry| entry.excluded || entry.pinned_route.is_some())
            .map(|entry| watch_entry_domain(entry, &state.catalog))
            .collect();
        let mut decisions: Vec<SiteFixDecision> = state
            .site_fix_decisions
            .iter()
            .filter(|decision| {
                entry_domains
                        .get(&decision.watch_id)
                        .is_some_and(|domain| domain == &decision.domain)
            })
            .cloned()
            .collect();
        for decision in &mut decisions {
            if pinned_or_excluded_domains.contains(&decision.domain)
                && matches!(
                    decision.status.as_str(),
                    "fixed" | "offered" | "degraded"
                )
            {
                decision.status = "cooldown".to_string();
                decision.reason =
                    "Manual watchlist pin or exclusion wins over auto-fix".to_string();
                decision.cooldown_until = None;
                decision.next_recheck_at = None;
            }
        }
        let decision_domains: HashSet<String> =
            decisions.iter().map(|decision| decision.domain.clone()).collect();
        let mut rules: Vec<DomainRouteRule> = state
            .domain_rules
            .iter()
            .filter(|rule| {
                if rule.source == "watchlist_pin" {
                    return false;
                }
                if rule.source == "auto_fix" {
                    return decision_domains.contains(&rule.domain_suffix)
                        && !pinned_or_excluded_domains.contains(&rule.domain_suffix);
                }
                true
            })
            .cloned()
            .collect();
        for entry in &normalized {
            if entry.excluded {
                continue;
            }
            if let Some(route) = &entry.pinned_route {
                let domain = watch_entry_domain(entry, &state.catalog);
                if let Some(existing) =
                    rules.iter().find(|rule| rule.domain_suffix == domain)
                {
                    if existing.route == *route {
                        continue;
                    }
                    return Err(ZhubError::validation(
                        "pinned_route",
                        format!(
                            "manual domain rule for {domain} already routes via {}",
                            existing.route
                        ),
                    ));
                }
                rules.push(DomainRouteRule {
                    domain_suffix: domain,
                    route: route.clone(),
                    source: "watchlist_pin".to_string(),
                });
            }
        }
        let rules = crate::combined::validate_domain_rules(rules)?;
        let needs_combined = normalized.iter().any(|entry| {
            !entry.excluded
                && matches!(
                    (state.mode.as_str(), entry.pinned_route.as_deref()),
                    ("zapret", Some("vpn")) | ("vpn", Some("zapret"))
                )
        });
        let profile = self.auto_fix_profile_id(&state, None);
        let rules_changed = rules != state.domain_rules;
        if remove_domains.is_empty() && normalized == state.watchlist
            && !rules_changed
            && decisions == state.site_fix_decisions
            && !needs_combined
        {
            return Ok(state);
        }
        let normalized_for_state = normalized.clone();
        let rules_for_state = rules.clone();
        let decisions_for_state = decisions.clone();
        let mut snapshot = self.commit_watchlist(&remove_domains, |st| {
            st.watchlist = normalized_for_state;
            st.domain_rules = rules_for_state;
            st.site_fix_decisions = decisions_for_state;
            if rules_changed && st.mode != "off" {
                st.combined_pending = true;
            }
            push_history(
                st,
                "watchlist",
                format!("Saved {} watchlist entries", normalized.len()),
                true,
            );
        })?;
        if (!rules_changed && !needs_combined) || state.mode == "off" {
            return Ok(snapshot);
        }
        let switch_res = match state.mode.as_str() {
            "combined" => {
                self.switch_unlocked(
                    "combined",
                    state
                        .active_profile
                        .as_deref()
                        .or(state.combined_profile.as_deref()),
                )
                .await
            }
            "zapret" if needs_combined && profile.is_some() => {
                self.switch_unlocked("combined", profile.as_deref()).await
            }
            "zapret" if needs_combined => Ok(snapshot.clone()),
            "zapret" if state.zapret_active || self.scan_proxy().is_some() => {
                self.switch_unlocked("zapret", None).await
            }
            "vpn" if needs_combined && profile.is_some() => {
                self.switch_unlocked("combined", profile.as_deref()).await
            }
            "vpn" if needs_combined => Ok(snapshot.clone()),
            "vpn" if rules_changed && state.active_profile.is_some() => {
                self.switch_unlocked("vpn", state.active_profile.as_deref()).await
            }
            _ => Ok(snapshot.clone()),
        };
        match switch_res {
            Ok(next) => {
                snapshot = next;
                Ok(snapshot)
            }
            Err(err) => {
                let _ = self.mutate_and_persist(|st| {
                    push_history(
                        st,
                        "watchlist",
                        format!("Watchlist routing restart failed: {err}"),
                        false,
                    );
                });
                Err(err)
            }
        }
    }

    pub async fn run_failover(
        &self,
        strategy_id: Option<String>,
        force: bool,
        quick: bool,
    ) -> ZhubResult<AppState> {
        self.run_failover_with_filter(strategy_id, force, quick, false, None)
            .await
    }

    pub async fn run_targeted_scan(
        &self,
        favorites_only: bool,
        target_domain: Option<String>,
    ) -> ZhubResult<AppState> {
        let clean_domain = match target_domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let host = catalog::sanitize_hostname(raw).ok_or_else(|| {
                    ZhubError::validation("target_domain", format!("Invalid domain: {raw}"))
                })?;
                Some(host)
            }
            None => None,
        };
        self.run_failover_with_filter(None, false, false, favorites_only, clean_domain)
            .await
    }

    pub(super) async fn run_failover_with_filter(
        &self,
        strategy_id: Option<String>,
        force: bool,
        quick: bool,
        favorites_only: bool,
        target_domain: Option<String>,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        // A scan launches Zapret candidates even when protection was off,
        // so it must not start while another Zapret is already running.
        self.ensure_no_foreign_zapret().await?;
        // A forced strategy or scan launches Zapret; starting it alongside an
        // ordinary VPN would skip the combined capture restrictions.
        let prev_strategy = {
            let st = self.state.read().expect("state lock");
            if st.mode == "combined" && strategy_id.is_none() && self.scan_proxy().is_none() {
                return Err(ZhubError::Busy("Reconnect Zapret + VPN before scanning".into()));
            }
            if st.mode == "vpn" && (force || strategy_id.is_none()) {
                let message = if st.ui_prefs.language == "ru" {
                    "Для запуска стратегии переключитесь с VPN на Zapret или Zapret + VPN."
                } else {
                    "Switch from VPN to Zapret or Zapret + VPN before starting a strategy."
                };
                return Err(ZhubError::Busy(message.into()));
            }
            st.active_strategy.clone()
        };
        let prev_raw = if strategy_id.is_none() {
            self.restart_strategy_text(&prev_strategy)?
        } else {
            self.read_current_raw_config(None).unwrap_or_default()
        };

        if let Some(target_id) = strategy_id {
            self.emit_ephemeral(|st| {
                st.busy = "failover".to_string();
            });

            let mut files = platform::FileChanges::default();
            let was_active = self.get_state().zapret_active;
            let apply_res: ZhubResult<&'static str> = async {
                let raw = catalog::read_strategy_text(
                    &target_id,
                    Some(&self.paths.custom_strategies_dir),
                )?;
                let strategy_engine = self.strategy_engine_for(&target_id, &raw);

                let (custom_domains, should_restart, game_settings) = {
                    let st = self.state.read().expect("state lock");
                    (
                        st.custom_domains.clone(),
                        st.zapret_active || force,
                        st.game_settings.clone(),
                    )
                };
                let exclude_domains = game_fixes::try_read_user_excludes(&self.paths)?;
                game_fixes::apply_game_settings_to_disk(
                    &self.paths,
                    &game_settings,
                    &custom_domains,
                    &exclude_domains,
                )?;

                if strategy_engine == "zapret2" {
                    zapret_config::compile_zapret2_args_with_options(
                        &raw,
                        &self.paths.lua_dir,
                        &self.paths.lists_dir,
                        &self.paths.fake_dir,
                        cfg!(windows),
                        &game_settings,
                    )?;
                    if should_restart {
                        let install =
                            platform::detect_zapret_install_for_engine(&self.paths, "zapret2");
                        if !install.v2_installed {
                            return Err(ZhubError::Platform(
                                "Zapret 2 is not installed. Install official Zapret 2 before applying Zapret 2 strategies."
                                    .to_string(),
                            ));
                        }
                    }
                    files.change(&self.current_zapret2_preset_path(), || platform::atomic_write_bytes(
                        &self.current_zapret2_preset_path(),
                        raw.as_bytes(),
                        false,
                    ))?;
                    if should_restart {
                        let mut guard = self.winws_guard.lock().await;
                        platform::stop_zapret_process(&mut guard, &self.paths)?;
                        *guard = platform::start_zapret2_scoped(
                            &self.paths,
                            &raw,
                            &game_settings,
                            self.capture_scope().as_ref(),
                        )?;
                    }
                    return Ok("zapret2");
                }

                let live_existing =
                    std::fs::read_to_string(self.current_config_path()).unwrap_or_default();
                let prepared = catalog::prepare_strategy_text(&raw, &live_existing);
                let (cfg, _) = zapret_config::parse_config(&prepared)?;
                zapret_config::validate_config(&cfg)?;

                let rendered = render_strategy_config(&cfg, &self.paths)?;
                if should_restart {
                    let install =
                        platform::detect_zapret_install_for_engine(&self.paths, "zapret1");
                    if !install.v1_installed {
                        return Err(ZhubError::Platform(
                            "Zapret v1 is not installed. Install official Zapret before applying Zapret v1 strategies."
                                .to_string(),
                        ));
                    }
                }
                files.change(&self.current_config_path(), || platform::atomic_write_bytes(
                    &self.current_config_path(),
                    rendered.as_bytes(),
                    false,
                ))?;

                if should_restart {
                    let mut guard = self.winws_guard.lock().await;
                    platform::stop_zapret_process(&mut guard, &self.paths)?;
                    *guard = platform::start_zapret_scoped(&self.paths, &cfg, self.capture_scope().as_ref(), Some((&target_id, &game_settings)))?;
                }
                Ok("zapret1")
            }
            .await;

            let applied_engine = match apply_res {
                Ok(engine) => engine,
                Err(err) => {
                    self.reconcile_combined_unlocked().await?;
                    let winws_dead = self.winws_guard.lock().await.is_none();
                    let vpn_alive = self
                        .vpn_guard
                        .lock()
                        .await
                        .as_mut()
                        .is_some_and(|p| !p.exited());
                    if winws_dead && self.state.read().expect("state lock").zapret_active {
                        let _ = self.mutate_and_persist(|st| {
                            super::zapret_ops::clear_zapret_mode_after_failure(st, vpn_alive);
                            st.busy = String::new();
                        });
                    } else {
                        self.emit_ephemeral(|st| {
                            st.busy = String::new();
                        });
                    }
                    return files.finish(Err(err));
                }
            };

            let (items, fav_services, restarted_process) = {
                let st = self.state.read().expect("state lock");
                let mon: HashSet<&String> = st.monitored_services.iter().collect();
                let items: Vec<ServiceCatalogItem> = st
                    .catalog
                    .iter()
                    .filter(|c| mon.is_empty() || mon.contains(&c.id))
                    .cloned()
                    .collect();
                (items, st.favorite_services.clone(), st.zapret_active || force)
            };

            if restarted_process && !cfg!(test) {
                tokio::time::sleep(Duration::from_millis(450)).await;
            }

            let committed = async {
                let results = self.probe_while_locked(&items).await?;
                let rating = engine::score_results(&results, &fav_services);
                let now = now_unix_secs();

                self.commit_profile_update(None, |st| {
                    st.active_strategy = target_id.clone();
                    if st.zapret_engine != applied_engine {
                        st.zapret_engine = applied_engine.to_string();
                        st.zapret_install =
                            platform::detect_zapret_install_for_engine(&self.paths, applied_engine);
                    }
                    st.undo_available = true;
                    st.ratings.insert(target_id.clone(), rating.clone());
                    for (k, v) in results {
                        st.results.insert(k, v);
                    }
                    if force && st.mode != "combined" {
                        st.mode = "zapret".to_string();
                        st.zapret_active = true;
                    }
                    if rating.total > 0 {
                        push_stability_sample(st, rating.ok, rating.total, rating.avg_ms);
                    }
                    st.checked_at = Some(now);
                    st.busy = String::new();
                    let strategy_name = st
                        .strategies
                        .iter()
                        .find(|s| s.id == target_id)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| target_id.clone());
                    push_history(
                        st,
                        "strategy",
                        format!(
                            "Applied strategy {strategy_name} (score {}, {}/{})",
                            rating.score, rating.ok, rating.total
                        ),
                        true,
                    );
                })
            }.await;
            if committed.is_ok() {
                *self.undo_snapshot.write().expect("undo lock") = Some((prev_strategy, prev_raw));
            } else {
                self.emit_ephemeral(|st| st.busy.clear());
                if restarted_process {
                    self.restore_failed_switch(was_active, &prev_strategy, prev_raw).await;
                }
            }
            return files.finish(committed);
        }

        // Full or quick automatic failover scan (filtered to active DPI engine)
        let (was_zapret_active, strategies, services, favorites, favorite_services, existing_ratings) = {
            let st = self.state.read().expect("state lock");
            let active_engine = st.zapret_engine.clone();
            let services: Vec<ServiceCatalogItem> = if let Some(ref domain) = target_domain {
                vec![ServiceCatalogItem {
                    id: format!("target:{domain}"),
                    name: domain.clone(),
                    domains: vec![domain.clone()],
                    checks: vec![format!("https://{domain}/")],
                    source: "custom".to_string(),
                    default_monitor: true,
                    supports_udp: false,
                    supports_cdn: false,
                }]
            } else {
                let mon: HashSet<&String> = st.monitored_services.iter().collect();
                st.catalog
                    .iter()
                    .filter(|c| mon.is_empty() || mon.contains(&c.id))
                    .cloned()
                    .collect()
            };
            let fav_set: HashSet<&str> = st.favorite_strategies.iter().map(String::as_str).collect();
            let filtered_strategies: Vec<StrategyItem> = st
                .strategies
                .iter()
                .filter(|s| s.engine == active_engine)
                .filter(|s| !favorites_only || fav_set.contains(s.id.as_str()))
                .cloned()
                .collect();
            if favorites_only && filtered_strategies.is_empty() {
                return Err(ZhubError::validation(
                    "favorites_only",
                    "No favorite strategies found for the active Zapret engine",
                ));
            }
            (
                st.zapret_active || st.mode == "zapret",
                filtered_strategies,
                services,
                st.favorite_strategies.clone(),
                st.favorite_services.clone(),
                st.ratings.clone(),
            )
        };

        let scan_exclude_domains = game_fixes::try_read_user_excludes(&self.paths)?;
        let cancel = CancellationToken::new();
        {
            let mut slot = self.scan_cancel.lock().await;
            *slot = Some(cancel.clone());
        }

        let started_at = now_unix_secs();
        let expected_total = if quick {
            strategies.len().min(10) as u32
        } else {
            strategies.len() as u32
        };
        self.emit_ephemeral(|st| {
            st.busy = "failover".to_string();
            st.scan = ScanProgress {
                running: true,
                done: 0,
                total: expected_total,
                current: String::new(),
                current_id: String::new(),
                started_at: Some(started_at),
                finished_at: None,
                phase: "control".to_string(),
                quick,
                best_strategy_id: None,
                best_strategy_name: None,
                best_ok: 0,
                best_total: 0,
                best_avg_ms: 0,
                entries: Vec::new(),
            };
        });

        // Hoist hostlist/game-settings disk sync and binary install detection ONCE before scanning.
        let is_single_target = target_domain.is_some();
        let (scan_game_settings, scan_custom_domains, scan_engine) = {
            let st = self.state.read().expect("state lock");
            (
                st.game_settings.clone(),
                st.custom_domains.clone(),
                st.zapret_engine.clone(),
            )
        };
        let mut effective_custom_domains = scan_custom_domains.clone();
        if let Some(ref dom) = target_domain {
            if !effective_custom_domains.iter().any(|d| d.eq_ignore_ascii_case(dom)) {
                effective_custom_domains.push(dom.clone());
            }
        }
        let _ = game_fixes::apply_game_settings_to_disk(
            &self.paths,
            &scan_game_settings,
            &effective_custom_domains,
            &scan_exclude_domains,
        );
        let scan_install = platform::detect_zapret_install_for_engine(&self.paths, &scan_engine);

        let applier = ManagerApplier {
            active_config: None,
            attempted: Default::default(),
            manager: self,
            game_settings: scan_game_settings.clone(),
            hoisted_install: Some((scan_install.v2_installed, scan_install.v1_installed)),
        };
        let combined_scan = self.scan_proxy().is_some();
        let scan = engine::run_failover(
            &applier,
            &strategies,
            &services,
            &favorites,
            &favorite_services,
            &existing_ratings,
            quick,
            cancel,
            |progress| {
                {
                    let mut st = self.state.write().expect("state lock");
                    // Do not overwrite multi-service global ratings during a single-domain test.
                    if !is_single_target {
                        if let Some(last) = progress.entries.last() {
                            if matches!(
                                last.status.as_str(),
                                "passed" | "best" | "pruned" | "error"
                            ) {
                                st.ratings.insert(
                                    last.strategy_id.clone(),
                                    StrategyRating {
                                        ok: last.ok,
                                        total: last.total,
                                        score: last.score,
                                        avg_ms: last.avg_ms,
                                        tested_at: now_unix_secs(),
                                    },
                                );
                            }
                        }
                    }
                    st.scan = progress.clone();
                }
                let _ = self.events.send(AppEvent::ScanProgress(progress));
            },
        );
        tokio::pin!(scan);
        // The regular watchdog cannot acquire op_lock until the scan finishes.
        // Zapret is restarted intentionally during selection, sing-box must stay up.
        let mut outcome_res = loop {
            tokio::select! {
                result = &mut scan => break result,
                _ = tokio::time::sleep(Duration::from_secs(1)), if combined_scan => {
                    if self.vpn_guard.lock().await.as_mut().is_none_or(|p| p.exited()) {
                        break Err(ZhubError::Platform("sing-box exited during scan".into()));
                    }
                }
            }
        };
        *self.scan_cancel.lock().await = None;

        if effective_custom_domains != scan_custom_domains
            && outcome_res.as_ref().map_or(true, |r| r.chosen_strategy.is_none())
        {
            if let Err(error) = game_fixes::apply_game_settings_to_disk(
                &self.paths, &scan_game_settings, &scan_custom_domains, &scan_exclude_domains,
            ) {
                outcome_res = Err(error);
            }
        }

        // A cancellation during control probes has not touched the live
        // process. After any attempt, restore the edited config, not the preset.
        let attempted = applier.attempted.load(std::sync::atomic::Ordering::Relaxed);
        let restore_previous = || self.apply_strategy_text(
            &prev_strategy, &scan_game_settings, None, prev_raw.clone(),
        );
        if combined_scan {
            if let Ok(outcome) = &outcome_res {
                if let Some(winner) = &outcome.chosen_strategy {
                    if outcome.last_applied_strategy.as_ref() != Some(winner) {
                        if let Err(e) = self.apply_strategy_internal(winner).await {
                            outcome_res = Err(e);
                        }
                    }
                }
            }
            let restore = outcome_res.as_ref().map_or(true, |r| r.chosen_strategy.is_none() && r.tested_count > 0);
            if restore && attempted && self.vpn_guard.lock().await.as_mut().is_some_and(|p| !p.exited()) {
                if let Err(err) = restore_previous().await {
                    outcome_res = Err(err);
                }
            }
            if let Some(name) = self.reconcile_combined_unlocked().await? {
                outcome_res = Err(ZhubError::Platform(format!("Combined mode stopped: {name} exited")));
            }
        }
        // A failed launch can already have replaced the editable classic config.
        let restore_inactive = || async {
            let _ = self.stop_zapret_internal().await;
            if attempted && scan_engine == "zapret1" {
                platform::atomic_write_bytes(&self.current_config_path(), prev_raw.as_bytes(), false)?;
            }
            Ok::<(), ZhubError>(())
        };
        match outcome_res {
            Ok(outcome) => {
                let mut applied_winner = false;
                let mut winner_apply_err: Option<ZhubError> = None;
                if let Some(ref winner) = outcome.chosen_strategy {
                    let already_running = outcome.last_applied_strategy.as_deref() == Some(winner.as_str());
                    if combined_scan || already_running {
                        applied_winner = true;
                        let mut undo = self.undo_snapshot.write().expect("undo lock");
                        *undo = Some((prev_strategy.clone(), prev_raw.clone()));
                    } else {
                        match self.apply_strategy_internal(winner).await {
                            Ok(()) => {
                                applied_winner = true;
                                let mut undo = self.undo_snapshot.write().expect("undo lock");
                                *undo = Some((prev_strategy.clone(), prev_raw.clone()));
                            }
                            Err(err) => {
                                tracing::warn!("failover: failed to apply winning strategy {winner}: {err}");
                                winner_apply_err = Some(err);
                                if !was_zapret_active {
                                    if let Err(restore) = restore_inactive().await {
                                        tracing::warn!("Failed to restore config after winner error: {restore}");
                                    }
                                } else if !combined_scan {
                                    if let Err(restore_err) = restore_previous().await {
                                        tracing::warn!("failover: failed to restore previous strategy {prev_strategy}: {restore_err}");
                                        let vpn_alive = self
                                            .vpn_guard
                                            .lock()
                                            .await
                                            .as_mut()
                                            .is_some_and(|p| !p.exited());
                                        let _ = self.mutate_and_persist(|st| {
                                            super::zapret_ops::clear_zapret_mode_after_failure(st, vpn_alive);
                                        });
                                    }
                                }
                            }
                        }
                    }
                } else if !was_zapret_active {
                    if let Err(err) = restore_inactive().await {
                        let _ = self.mutate_and_persist(|st| {
                            st.scan.running = false;
                            st.scan.phase = "error".into();
                            st.scan.finished_at = Some(now_unix_secs());
                            st.busy.clear();
                        });
                        return Err(err);
                    }
                } else if !combined_scan && attempted {
                    if let Err(err) = restore_previous().await {
                        tracing::warn!("failover: failed to restore previous strategy {prev_strategy}: {err}");
                        let vpn_alive = self
                            .vpn_guard
                            .lock()
                            .await
                            .as_mut()
                            .is_some_and(|p| !p.exited());
                        let _ = self.mutate_and_persist(|st| {
                            super::zapret_ops::clear_zapret_mode_after_failure(st, vpn_alive);
                        });
                    }
                }

                let now = now_unix_secs();
                if let Some(err) = winner_apply_err {
                    let winner_id = outcome.chosen_strategy.clone().unwrap_or_default();
                    let _ = self.mutate_and_persist(|st| {
                        st.scan.running = false;
                        st.scan.phase = "error".to_string();
                        st.scan.finished_at = Some(now);
                        st.busy = String::new();
                        st.checked_at = Some(now);
                        if !is_single_target {
                            for (k, v) in outcome.ratings {
                                st.ratings.insert(k, v);
                            }
                            for (k, v) in outcome.results {
                                st.results.insert(k, v);
                            }
                        }
                        let winner_name = st
                            .strategies
                            .iter()
                            .find(|s| s.id == winner_id)
                            .map(|s| s.name.clone())
                            .unwrap_or_else(|| winner_id.clone());
                        push_history(
                            st,
                            "failover",
                            format!("Failed to apply strategy {winner_name}: {err}"),
                            false,
                        );
                    });
                    return Err(err);
                }
                self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now);
                    st.busy = String::new();
                    st.checked_at = Some(now);
                    if !is_single_target {
                        for (k, v) in outcome.ratings {
                            st.ratings.insert(k, v);
                        }
                        for (k, v) in outcome.results {
                            st.results.insert(k, v);
                        }
                    }
                    if let Some(ref winner) = outcome.chosen_strategy {
                        let winner_name = st
                            .strategies
                            .iter()
                            .find(|s| &s.id == winner)
                            .map(|s| s.name.clone())
                            .unwrap_or_else(|| winner.clone());
                        if applied_winner {
                            st.active_strategy = winner.clone();
                            st.undo_available = true;
                            if st.mode != "combined" {
                                st.mode = "zapret".to_string();
                                st.zapret_active = true;
                                st.active_profile = None;
                            }
                        }
                        if !is_single_target {
                            if let Some(r) = st.ratings.get(winner).cloned() {
                                if r.total > 0 {
                                    push_stability_sample(st, r.ok, r.total, r.avg_ms);
                                }
                            }
                        }
                        push_history(
                            st,
                            "failover",
                            format!(
                                "Selected strategy {winner_name} after testing {} candidates",
                                outcome.tested_count
                            ),
                            applied_winner,
                        );
                    } else if outcome.aborted_control_down {
                        push_history(
                            st,
                            "failover",
                            "Failover aborted: control endpoints unreachable",
                            false,
                        );
                    } else {
                        push_history(
                            st,
                            "failover",
                            format!(
                                "Scan finished ({} tested, no better strategy found)",
                                outcome.tested_count
                            ),
                            false,
                        );
                    }
                })
            }
            Err(err) => {
                if !was_zapret_active {
                    if let Err(e) = restore_inactive().await {
                        tracing::warn!("Failed to restore config after scan: {e}");
                    }
                } else if !combined_scan && attempted {
                    if let Err(restore_err) = restore_previous().await {
                        tracing::warn!(
                            "failover: failed to restore previous strategy {prev_strategy} after error: {restore_err}"
                        );
                        let vpn_alive = self
                            .vpn_guard
                            .lock()
                            .await
                            .as_mut()
                            .is_some_and(|p| !p.exited());
                        let _ = self.mutate_and_persist(|st| {
                            super::zapret_ops::clear_zapret_mode_after_failure(st, vpn_alive);
                        });
                    }
                }
                let _ = self.mutate_and_persist(|st| {
                    st.scan.running = false;
                    st.scan.finished_at = Some(now_unix_secs());
                    st.busy = String::new();
                    push_history(st, "failover", format!("Failover stopped: {err}"), false);
                });
                Err(err)
            }
        }
    }

    pub async fn cancel_scan(&self) -> ZhubResult<AppState> {
        {
            let slot = self.scan_cancel.lock().await;
            if let Some(ref token) = *slot {
                token.cancel();
            }
        }
        // Only clear scan.running directly if no scan task currently holds op_lock;
        // otherwise let the active scan task publish the final stopped state cleanly.
        if let Ok(_op) = self.op_lock.try_lock() {
            return self.mutate_and_persist(|st| {
                st.scan.running = false;
                if st.busy == "failover" {
                    st.busy = String::new();
                }
            });
        }
        Ok(self.get_state())
    }

    async fn restore_failed_switch(&self, active: bool, id: &str, raw: String) {
        let restored = if active {
            self.apply_strategy_text(id, &self.get_state().game_settings, None, raw).await
        } else {
            self.stop_zapret_internal().await
        };
        if let Err(error) = restored {
            tracing::error!("Failed to restore Zapret after save error: {error}");
            let alive = self.vpn_guard.lock().await.as_mut().is_some_and(|p| !p.exited());
            self.emit_ephemeral(|st| super::zapret_ops::clear_zapret_mode_after_failure(st, alive));
        }
    }

    pub async fn undo_strategy(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;

        let (prev_id, prev_raw) = {
            let undo = self.undo_snapshot.read().expect("undo lock");
            undo.clone().ok_or_else(|| {
                ZhubError::NotFound("No previous strategy snapshot available to undo".to_string())
            })?
        };

        let (should_restart, game_settings) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_active, st.game_settings.clone())
        };
        let prev_engine = self.strategy_engine_for(&prev_id, &prev_raw);
        if should_restart {
            self.ensure_no_foreign_zapret().await?;
        }
        let target_path = if prev_engine == "zapret2" {
            self.current_zapret2_preset_path()
        } else {
            self.current_config_path()
        };
        let current = self.get_state();
        let current_raw = if should_restart { self.read_current_raw_config(None)? } else { String::new() };
        let mut files = platform::FileChanges::default();
        let restart_res = if prev_engine == "zapret2" {
            files.change(&target_path, || platform::atomic_write_bytes(&target_path, prev_raw.as_bytes(), false))?;
            if should_restart {
                let mut guard = self.winws_guard.lock().await;
                platform::stop_zapret_process(&mut guard, &self.paths)?;
                platform::start_zapret2_scoped(
                    &self.paths,
                    &prev_raw,
                    &game_settings,
                    self.capture_scope().as_ref(),
                )
                .map(|c| *guard = c)
            } else {
                Ok(())
            }
        } else {
            let (cfg, _) = zapret_config::parse_config(&prev_raw)?;
            let rendered = render_strategy_config(&cfg, &self.paths)?;
            files.change(&target_path, || platform::atomic_write_bytes(&target_path, rendered.as_bytes(), false))?;

            if should_restart {
                let mut guard = self.winws_guard.lock().await;
                platform::stop_zapret_process(&mut guard, &self.paths)?;
                platform::start_zapret_scoped(
                    &self.paths,
                    &cfg,
                    self.capture_scope().as_ref(),
                    Some((&prev_id, &game_settings)),
                )
                .map(|c| *guard = c)
            } else {
                Ok(())
            }
        };

        if let Err(err) = restart_res {
            let vpn_alive = self
                .vpn_guard
                .lock()
                .await
                .as_mut()
                .is_some_and(|p| !p.exited());
            let _ = self.mutate_and_persist(|st| {
                super::zapret_ops::clear_zapret_mode_after_failure(st, vpn_alive);
                push_history(
                    st,
                    "undo",
                    format!("Failed to restore previous strategy {prev_id}: {err}"),
                    false,
                );
            });
            return files.finish(Err(err));
        }

        let committed = self.commit_profile_update(None, |st| {
            st.zapret_engine = prev_engine.to_string();
            st.zapret_install = platform::detect_zapret_install_for_engine(&self.paths, prev_engine);
            st.active_strategy = prev_id.clone();
            st.undo_available = false;
            push_history(
                st,
                "undo",
                format!("Restored previous strategy: {prev_id}"),
                true,
            );
        });
        if committed.is_ok() {
            *self.undo_snapshot.write().expect("undo lock") = None;
        } else if should_restart {
            self.restore_failed_switch(true, &current.active_strategy, current_raw).await;
        }
        files.finish(committed)
    }
}
