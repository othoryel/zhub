use super::*;

impl AppManager {
    pub(super) async fn refresh_due_subscriptions(&self) {
        #[cfg(all(not(windows), not(test)))]
        if !platform::is_elevated() {
            return;
        }
        let now = now_unix_secs();
        let (due, has_orphans) = {
            let st = self.state.read().expect("state lock");
            let live: HashSet<String> = st
                .profiles
                .iter()
                .filter_map(|profile| profile.subscription_id.clone())
                .collect();
            let due = st
                .subscriptions
                .values()
                .filter(|meta| {
                    live.contains(&meta.subscription_id)
                        && meta.next_refresh_at.map(|at| at <= now).unwrap_or(false)
                })
                .map(|meta| (meta.subscription_id.clone(), self.subscription_generation(&meta.subscription_id)))
                .collect::<Vec<_>>();
            let has_orphans = st.subscriptions.keys().any(|id| !live.contains(id));
            (due, has_orphans)
        };
        if has_orphans {
            let _ = self.mutate_and_persist(|st| {
                let live: HashSet<String> = st
                    .profiles
                    .iter()
                    .filter_map(|profile| profile.subscription_id.clone())
                    .collect();
                st.subscriptions.retain(|id, _| live.contains(id));
            });
        }
        for (subscription_id, generation) in due {
            if let Err(err) = self
                .refresh_vpn_subscription(subscription_id.clone())
                .await
            {
                if matches!(err, ZhubError::NotFound(_)) {
                    // Subscription was removed or replaced while auto-refresh was in flight.
                    continue;
                }
                // Network errors bypass the successful merge's generation guard.
                // Serialize this check and the retry write with imports and deletes.
                let _op = self.op_lock.lock().await;
                if self.subscription_generation(&subscription_id) != generation {
                    continue;
                }
                let _ = self.mutate_and_persist(|st| {
                    if let Some(meta) = st.subscriptions.get_mut(&subscription_id) {
                        meta.retry_count = meta.retry_count.saturating_add(1);
                        meta.last_error = err.to_string();
                        let delay = (15 * 60_u64)
                            .saturating_mul(1_u64 << meta.retry_count.min(6));
                        meta.next_refresh_at = Some(
                            now_unix_secs().saturating_add(delay.min(24 * 60 * 60)),
                        );
                    }
                    push_history(
                        st,
                        "vpn",
                        format!("Subscription auto-refresh failed: {err}"),
                        false,
                    );
                });
            }
        }
    }

    pub(super) fn record_boot_report(&self) {
        #[cfg(all(not(windows), not(test)))]
        if !platform::is_elevated() {
            return;
        }
        let state = self.get_state();
        let boot_id = current_boot_id();
        let monitored_ids = state.monitored_services.clone();
        let monitored_total = monitored_ids.len() as u32;
        let monitored_ok = monitored_ids
            .iter()
            .filter(|id| {
                state.results.get(*id).is_some_and(|probes| {
                    probes
                        .iter()
                        .any(|probe| probe.ok && !probe::probe_is_plain_http_error(probe))
                })
            })
            .count() as u32;
        let detail = if state.mode == "combined" {
            "Zapret + VPN started"
        } else if state.mode == "vpn" {
            "VPN started"
        } else if !state.startup_vpn_profile.is_empty() {
            if normalize_boot_suppression(state.boot_suppression.clone(), &boot_id).is_some() {
                "Startup suppressed by manual off"
            } else {
                "VPN startup failed"
            }
        } else if state.zapret_active {
            "Zapret raised on boot"
        } else if !state.zapret_on_boot {
            "Zapret on boot is disabled"
        } else if state
            .boot_suppression
            .as_ref()
            .is_some_and(|suppression| suppression.manual_off && suppression.boot_id == boot_id)
        {
            "Zapret suppressed by manual off this boot"
        } else {
            "Zapret was not raised on boot"
        }
        .to_string();
        let report = BootReport {
            boot_id: boot_id.clone(),
            zapret_raised: state.zapret_active,
            strategy: state
                .strategies
                .iter()
                .find(|strategy| strategy.id == state.active_strategy)
                .map(|strategy| strategy.name.clone())
                .unwrap_or_else(|| state.active_strategy.clone()),
            tg_proxy_ok: !state.tg_proxy.settings.tele2drive_bridge
                || matches!(
                    state.tg_proxy.tele2drive.state.as_str(),
                    "published" | "off"
                ),
            auto_fixes: state
                .site_fix_decisions
                .iter()
                .filter(|decision| decision.status == "fixed")
                .count() as u32,
            detail,
            created_at: now_unix_secs(),
            mode: state.mode.clone(),
            monitored_ok,
            monitored_total,
            vpn_domains: state
                .domain_rules
                .iter()
                .filter(|rule| rule.route == "vpn")
                .map(|rule| rule.domain_suffix.clone())
                .collect(),
        };
        let _ = self.mutate_and_persist(|st| {
            let created_at = st
                .boot_report
                .as_ref()
                .filter(|existing| existing.boot_id == boot_id)
                .map(|existing| existing.created_at)
                .unwrap_or(report.created_at);
            st.boot_report = Some(BootReport {
                created_at,
                ..report
            });
        });
    }

    pub fn list_installed_apps(&self) -> ZhubResult<Vec<InstalledApp>> {
        Ok(platform::list_installed_apps())
    }

    pub async fn save_combined_rules(
        &self,
        rules: Vec<AppRouteRule>,
        default_route: String,
    ) -> ZhubResult<AppState> {
        self.require_profile_store_ready()?;
        let rules = crate::combined::validate(rules, &default_route)?;
        let _op = self.op_lock.lock().await;
        let count = rules.len();
        let running = self.running_vpn.read().expect("runtime lock").clone();
        let domains = self.state.read().expect("state lock").domain_rules.clone();
        let direct = domains.iter().any(|r| r.route == "direct") || default_route == "direct" || rules.iter().any(|r| r.route == "direct");
        let update = match running.as_deref() {
            Some(session) => match &session.live_routes {
                Some(routes) => Some(routes.stage(&self.paths, &session.bytes, &default_route, &rules).await?),
                None if direct => return Err(ZhubError::Config(
                    "Direct routes require a sing-box profile, not AmneziaWG".into(),
                )),
                None => None,
            },
            None => None,
        };
        let mut live_committed = false;
        let mut changed_processes: Vec<String> = Vec::new();
        let mut unchanged_processes: Vec<String> = Vec::new();
        let default_changed;
        // Match persist_state's lock order. Publish neither the revision nor the
        // new rules to the UI until both the files and settings are committed.
        let snapshot = {
            let _save = self.save_lock.lock().expect("save lock");
            let mut current = self.state.write().expect("state lock");
            default_changed = current.combined_default_route != default_route;
            let old_map: std::collections::HashMap<&str, &str> = current
                .combined_rules
                .iter()
                .map(|r| (r.process.as_str(), r.route.as_str()))
                .collect();
            let new_map: std::collections::HashMap<&str, &str> = rules
                .iter()
                .map(|r| (r.process.as_str(), r.route.as_str()))
                .collect();
            for (proc_name, new_route) in &new_map {
                match old_map.get(proc_name) {
                    Some(old_route) if old_route == new_route => {
                        unchanged_processes.push((*proc_name).to_string());
                    }
                    _ => changed_processes.push((*proc_name).to_string()),
                }
            }
            for proc_name in old_map.keys() {
                if !new_map.contains_key(proc_name) {
                    changed_processes.push((*proc_name).to_string());
                }
            }

            let mut next = current.clone();
            next.combined_pending = (next.mode == "zapret" && running.is_none() && direct)
                || running.as_ref().is_some_and(|session|
                    (session.kind != "amneziawg" || session.live_routes.is_some()) && session.domains != domains);
            next.combined_rules = rules;
            next.combined_default_route = default_route;
            next.revision = next.revision.saturating_add(1);
            push_history(&mut next, "rules", format!("Saved {count} application routes"), true);
            let bytes = serde_json::to_vec_pretty(&PersistedState::from_app_state(&next))?;
            let save = || crate::live_routes::replace(&self.paths.state_file, &bytes);
            match update {
                Some(changes) => {
                    live_committed = changes.has_changes();
                    changes.commit(save)?;
                }
                None => save()?,
            }
            *current = next.clone();
            next
        };
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot.clone())));
        if live_committed {
            if let Some(routes) = running.as_deref().and_then(|s| s.live_routes.as_ref()) {
                routes
                    .close_connections(&changed_processes, default_changed, &unchanged_processes)
                    .await;
            }
        }
        // If standalone Zapret now needs (or no longer needs) local-split routing,
        // apply immediately without forcing the user to toggle the main button.
        let needs_zapret_reapply = snapshot.mode == "zapret"
            && ((running.is_none() && direct) || (running.is_some() && !direct));
        if needs_zapret_reapply {
            match self.switch_unlocked("zapret", None).await {
                Ok(applied) => return Ok(applied),
                Err(err) => {
                    let actual = self.get_state();
                    let _ = self.events.send(AppEvent::StateChanged(Box::new(actual.clone())));
                    let ru = actual.ui_prefs.language == "ru";
                    let detail = if actual.mode == "off" {
                        if ru {
                            format!("Правила сохранены, но применить их не удалось и защита была остановлена: {err}")
                        } else {
                            format!("Rules saved, but applying them failed and protection was stopped: {err}")
                        }
                    } else if ru {
                        format!("Правила сохранены и ожидают применения (восстановлен прежний режим): {err}")
                    } else {
                        format!("Rules saved and pending apply (previous mode restored): {err}")
                    };
                    return Err(ZhubError::Platform(detail));
                }
            }
        }
        Ok(snapshot)
    }

    pub async fn save_domain_rules(
        &self,
        domain_rules: Vec<DomainRouteRule>,
    ) -> ZhubResult<AppState> {
        let domain_rules = crate::combined::validate_domain_rules(domain_rules)?;
        let _op = self.op_lock.lock().await;
        let count = domain_rules.len();
        let running = self.running_vpn.read().expect("runtime lock").clone();
        let native_session = running.as_ref().filter(|v| v.kind == "amneziawg" && v.live_routes.is_none());
        if running.as_ref().is_some_and(|v| v.live_routes.is_none()) && !domain_rules.is_empty() {
            let st = self.get_state();
            let (fallback, rules, domains) = crate::combined::effective(
                &st.mode, &st.combined_default_route, &st.combined_rules, &domain_rules,
            );
            let harmless = native_session.is_some_and(|v| v.kind == "amneziawg"
                && vpn::native_awg_has_full_routes(v.bytes.as_slice()))
                && st.mode == "vpn" && fallback == "vpn"
                && rules.iter().all(|r| r.route == "vpn")
                && domains.iter().all(|r| r.route == "vpn");
            if !harmless {
                let text = if st.ui_prefs.language == "ru" {
                    "Нативный VPN не может применить эти доменные правила. Для явных VPN-доменов нужен полный туннель IPv4 и IPv6, для доменов «Напрямую» — совместимый управляемый профиль. Проверьте «Приложения → Домены»."
                } else {
                    "Native VPN cannot apply these domain rules. Explicit VPN domains require a full dual-stack tunnel; Direct domains require a compatible managed profile. Review Apps > Domains."
                };
                return Err(ZhubError::Config(text.into()));
            }
        }
        {
            let state = self.state.read().expect("state lock");
            if state.game_settings.twitch_1080p_mode == "vpn" {
                for domain in crate::twitch_1080p::domains_for_geo_bundles(&state.game_settings.geo_services) {
                    let via_vpn = |r: &DomainRouteRule| r.domain_suffix.eq_ignore_ascii_case(domain) && r.route == "vpn";
                    if state.domain_rules.iter().any(via_vpn) && !domain_rules.iter().any(via_vpn) {
                        return Err(ZhubError::validation("domain_rules", format!(
                            "{domain}: сначала отключите VPN для сервиса в разделе «Фиксы» / Disable the service in Fixes first"
                        )));
                    }
                }
            }
        }
        let pending = native_session.is_none() && running.as_ref().is_some_and(|active| active.domains != domain_rules);
        let snapshot = self.commit_profile_update(None, |st| {
            st.combined_pending = st.mode != "off" && (pending ||
                (st.mode == "zapret" && running.is_none()
                    && (st.combined_default_route == "direct"
                        || st.combined_rules.iter().any(|r| r.route == "direct")
                        || domain_rules.iter().any(|r| r.route == "direct"))));
            for entry in &mut st.watchlist {
                let domain = watch_entry_domain(entry, &st.catalog);
                let pinned = |r: &DomainRouteRule| r.domain_suffix == domain && entry.pinned_route.as_ref() == Some(&r.route);
                if st.domain_rules.iter().any(pinned) && !domain_rules.iter().any(pinned) {
                    entry.pinned_route = None;
                }
            }
            st.domain_rules = domain_rules;
            push_history(st, "rules", format!("Saved {count} domain routing rules"), true);
        })?;
        // Apply domain rule changes immediately to the running stack so the user
        // does not have to toggle the main button or restart apps.
        if snapshot.combined_pending && native_session.is_none() {
            let mode = snapshot.mode.clone();
            let active_id = snapshot.active_profile.clone();
            match self.switch_unlocked(&mode, active_id.as_deref()).await {
                Ok(applied) => return Ok(applied),
                Err(err) => {
                    let actual = self.get_state();
                    let _ = self.events.send(AppEvent::StateChanged(Box::new(actual.clone())));
                    let ru = actual.ui_prefs.language == "ru";
                    let detail = if actual.mode == "off" {
                        if ru {
                            format!("Правила доменов сохранены, но применить их не удалось и защита была остановлена: {err}")
                        } else {
                            format!("Domain rules saved, but applying them failed and protection was stopped: {err}")
                        }
                    } else if ru {
                        format!("Правила доменов сохранены и ожидают применения (восстановлен прежний режим): {err}")
                    } else {
                        format!("Domain rules saved and pending apply (previous mode restored): {err}")
                    };
                    return Err(ZhubError::Platform(detail));
                }
            }
        }
        Ok(snapshot)
    }

    pub fn save_app_rules(
        &self,
        rules: Vec<AppRouteRule>,
        default_route: String,
    ) -> ZhubResult<AppState> {
        let route_norm = default_route.trim().to_ascii_lowercase();
        if route_norm != "vpn" && route_norm != "direct" {
            return Err(ZhubError::validation(
                "default_route",
                "default_route must be 'vpn' or 'direct'",
            ));
        }

        let mut seen = HashSet::new();
        let mut clean_rules = Vec::with_capacity(rules.len());
        for rule in rules {
            let proc_name = rule.process.trim().to_string();
            let r = rule.route.trim().to_ascii_lowercase();
            if proc_name.is_empty()
                || proc_name.len() > 512
                || proc_name.chars().any(|c| c.is_control())
            {
                return Err(ZhubError::validation("rules", "invalid process name in rule"));
            }
            if crate::combined::is_protected_process(&proc_name) {
                return Err(ZhubError::validation(
                    "rules",
                    crate::combined::PROTECTED_PROCESS_ERROR,
                ));
            }
            if r != "vpn" && r != "direct" {
                return Err(ZhubError::validation(
                    "rules",
                    "rule route must be 'vpn' or 'direct'",
                ));
            }
            if seen.insert(proc_name.to_ascii_lowercase()) {
                clean_rules.push(AppRouteRule {
                    process: proc_name,
                    route: r,
                });
            }
        }

        let count = clean_rules.len();
        self.mutate_and_persist(|st| {
            st.rules = clean_rules;
            st.default_route = route_norm;
            push_history(
                st,
                "rules",
                format!("Saved {count} app routing rules"),
                true,
            );
        })
    }

    pub(super) fn subscription_generation(&self, sub_id: &str) -> u64 {
        self.subscription_generations
            .read()
            .expect("sub gen lock")
            .get(sub_id)
            .copied()
            .unwrap_or(0)
    }

    fn bump_subscription_generation(&self, sub_id: &str) -> u64 {
        let next = self.subscription_gen_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.subscription_generations
            .write()
            .expect("sub gen lock")
            .insert(sub_id.to_string(), next);
        next
    }

    pub(super) fn merge_vpn_profiles(
        &self,
        imported: Vec<VpnProfileSecret>,
        rejected: Vec<String>,
    ) -> ZhubResult<ImportVpnResult> {
        self.merge_vpn_profiles_with_meta(imported, rejected, Vec::new())
    }

    pub(super) fn merge_vpn_profiles_with_meta(
        &self,
        imported: Vec<VpnProfileSecret>,
        rejected: Vec<String>,
        metas: Vec<SubscriptionMeta>,
    ) -> ZhubResult<ImportVpnResult> {
        self.merge_vpn_profiles_with_meta_inner(imported, rejected, metas, None)
    }

    pub(super) fn merge_vpn_profiles_with_meta_inner(
        &self,
        imported: Vec<VpnProfileSecret>,
        rejected: Vec<String>,
        metas: Vec<SubscriptionMeta>,
        refresh_guard: Option<(String, u64)>,
    ) -> ZhubResult<ImportVpnResult> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        self.require_profile_store_ready()?;
        let running = self.state.read().expect("state lock").active_profile.clone();
        let mut touched_sub_ids: Vec<String> = Vec::new();
        let (added, profiles, summaries) = {
            let existing_pings: HashMap<String, PingResult> = self
                .state
                .read()
                .expect("state lock")
                .profiles
                .iter()
                .filter_map(|p| p.ping.clone().map(|ping| (p.id.clone(), ping)))
                .collect();

            // op_lock serializes profile writers. Plan the entire merge in memory first.
            let mut draft = self.secrets.read().expect("secrets lock").clone();
            let secrets = &mut draft;

            // For background/manual subscription refreshes, verify under op_lock that the
            // target subscription still exists and has not been deleted or re-imported while
            // the network fetch was in flight.
            if let Some((ref target_id, expected_gen)) = refresh_guard {
                let still_exists = secrets.iter().any(|s| {
                    s.source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url)
                        .as_deref()
                        == Some(target_id.as_str())
                });
                let current_gen = self.subscription_generation(target_id);
                if !still_exists || current_gen != expected_gen {
                    return Err(ZhubError::NotFound(format!(
                        "VPN subscription '{target_id}' was removed or replaced during refresh"
                    )));
                }
            }

            // Group incoming subscription batches by normalized subscription_id so refreshing
            // a subscription replaces its profiles in-place while preserving IDs & cached pings
            // of unchanged nodes (keeping active_profile unbroken across refreshes).
            let mut sub_batches: HashMap<String, Vec<VpnProfileSecret>> = HashMap::new();
            let mut sub_order: Vec<String> = Vec::new();
            let mut manual_incoming: Vec<VpnProfileSecret> = Vec::new();

            for item in imported {
                if let Some(sub_id) = item
                    .source_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(subscription_id_for_url)
                {
                    if !sub_batches.contains_key(&sub_id) {
                        sub_order.push(sub_id.clone());
                    }
                    sub_batches.entry(sub_id).or_default().push(item);
                } else {
                    manual_incoming.push(item);
                }
            }

            let mut added = 0usize;

            if !sub_batches.is_empty() {
                // Capture existing node fingerprints per refreshed subscription to preserve IDs.
                type SubFullFingerprint = (String, String, String, Option<u16>, String);
                let mut existing_by_sub_full: HashMap<SubFullFingerprint, Option<String>> =
                    HashMap::new();
                let mut existing_by_sub_host: HashMap<
                    (String, String, String, Option<u16>),
                    Vec<String>,
                > = HashMap::new();

                for s in secrets.iter() {
                    if let Some(sub_id) = s
                        .source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url)
                    {
                        if sub_batches.contains_key(&sub_id) {
                            let sum = s.to_summary(None);
                            let kind_l = s.kind.to_ascii_lowercase();
                            let srv_l = sum.server.to_ascii_lowercase();
                            existing_by_sub_full
                                .entry((sub_id.clone(), kind_l.clone(), srv_l.clone(), sum.port, s.name.clone()))
                                .and_modify(|candidate| *candidate = None)
                                .or_insert_with(|| Some(s.id.clone()));
                            existing_by_sub_host
                                .entry((sub_id, kind_l, srv_l, sum.port))
                                .or_default()
                                .push(s.id.clone());
                        }
                    }
                }

                // Rewrite each incoming subscription batch, preserving existing node IDs when possible
                // and deduplicating within the batch.
                let mut used_ids: HashSet<String> = secrets
                    .iter()
                    .filter(|s| {
                        let sub = s
                            .source_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                            .map(subscription_id_for_url);
                        match sub {
                            Some(ref id) => !sub_batches.contains_key(id),
                            None => true,
                        }
                    })
                    .map(|s| s.id.clone())
                    .collect();

                let mut prepared_batches: HashMap<String, Vec<VpnProfileSecret>> = HashMap::new();
                for sub_id in &sub_order {
                    touched_sub_ids.push(sub_id.clone());
                    if let Some(batch) = sub_batches.remove(sub_id) {
                        // An endpoint can host several different profiles. Only treat a label
                        // change as a rename when this subscription has one old and one new
                        // candidate for that endpoint; exact labels take precedence.
                        let mut incoming_hosts: HashMap<_, (usize, HashMap<String, usize>)> = HashMap::new();
                        let keyed: Vec<_> = batch.into_iter().map(|item| {
                            let summary = item.to_summary(None);
                            let key = (item.kind.to_ascii_lowercase(), summary.server.to_ascii_lowercase(), summary.port);
                            let (count, labels) = incoming_hosts.entry(key.clone()).or_default();
                            *count += 1;
                            *labels.entry(item.name.clone()).or_default() += 1;
                            (item, key)
                        }).collect();
                        let mut out = Vec::with_capacity(keyed.len());
                        for (mut item, host_key) in keyed {
                            let counts = incoming_hosts.get(&host_key);
                            let single_incoming = counts.is_some_and(|(count, _)| *count == 1);
                            let unique_label = counts.is_some_and(|(_, labels)| labels.get(&item.name) == Some(&1));
                            let (kind, server, port) = host_key;
                            // Two nodes sharing the same endpoint and label have no stable public
                            // identity. Keep both; never move a selection by list order.
                            let by_label = if unique_label {
                                existing_by_sub_full.remove(&(sub_id.clone(), kind.clone(), server.clone(), port, item.name.clone())).flatten()
                            } else { None };
                            let matched_id = by_label.filter(|id| !used_ids.contains(id))
                                .or_else(|| {
                                    if !single_incoming { return None; }
                                    match existing_by_sub_host.get(&(sub_id.clone(), kind, server, port))?.as_slice() {
                                        [id] if !used_ids.contains(id) => Some(id.clone()),
                                        _ => None,
                                    }
                                });
                            if let Some(prev_id) = matched_id {
                                item.id = prev_id;
                            }
                            if used_ids.insert(item.id.clone()) {
                                added += 1;
                                out.push(item);
                            }
                        }
                        if !out.is_empty() {
                            prepared_batches.insert(sub_id.clone(), out);
                        }
                    }
                }

                // Rebuild secrets vector replacing refreshed subscriptions at their first occurrence.
                let mut rebuilt: Vec<VpnProfileSecret> =
                    Vec::with_capacity(secrets.len() + added);
                let mut inserted_subs: HashSet<String> = HashSet::new();
                for s in secrets.drain(..) {
                    let sub = s
                        .source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url);
                    if let Some(ref sid) = sub {
                        if let Some(batch) = prepared_batches.remove(sid) {
                            inserted_subs.insert(sid.clone());
                            rebuilt.extend(batch);
                            continue;
                        }
                        if inserted_subs.contains(sid) {
                            continue;
                        }
                    }
                    rebuilt.push(s);
                }
                for sub_id in sub_order {
                    if let Some(batch) = prepared_batches.remove(&sub_id) {
                        rebuilt.extend(batch);
                    }
                }
                *secrets = rebuilt;
            }

            // Append non-subscription profiles deduplicated by id.
            let mut existing_ids: HashSet<String> = secrets.iter().map(|s| s.id.clone()).collect();
            for item in manual_incoming {
                if existing_ids.insert(item.id.clone()) {
                    secrets.push(item);
                    added += 1;
                }
            }

            if running.as_ref().is_some_and(|id| !secrets.iter().any(|p| &p.id == id)) {
                return Err(ZhubError::Busy("Disconnect the active profile before replacing its subscription".into()));
            }
            let summaries = secrets
                .iter()
                .map(|s| s.to_summary(existing_pings.get(&s.id).cloned()))
                .collect::<Vec<_>>();
            (added, draft, summaries)
        };

        let state = self.commit_profile_update(Some(profiles), |st| {
            st.profiles = summaries;
            let live_subscriptions: HashSet<String> = st
                .profiles
                .iter()
                .filter_map(|profile| profile.subscription_id.clone())
                .collect();
            st.subscriptions
                .retain(|id, _| live_subscriptions.contains(id));
            for meta in metas {
                if live_subscriptions.contains(&meta.subscription_id) {
                    st.subscriptions
                        .insert(meta.subscription_id.clone(), meta);
                }
            }
            let subscription_now = now_unix_secs();
            for id in live_subscriptions {
                st.subscriptions.entry(id.clone()).or_insert_with(|| {
                    SubscriptionMeta {
                        subscription_id: id,
                        next_refresh_at: Some(subscription_now.saturating_add(24 * 60 * 60)),
                        ..Default::default()
                    }
                });
            }
            if !st.startup_vpn_profile.is_empty() && !st.profiles.iter().any(|p| p.id == st.startup_vpn_profile) {
                st.startup_vpn_profile.clear();
            }
            if st.combined_profile.as_ref().is_some_and(|id| !st.profiles.iter().any(|p| &p.id == id)) {
                st.combined_profile = None;
            }
            if let Some(ref active) = st.active_profile {
                if !st.profiles.iter().any(|p| &p.id == active) {
                    st.active_profile = None;
                }
            }
            st.favorite_profiles
                .retain(|id| st.profiles.iter().any(|p| &p.id == id));
            push_history(
                st,
                "vpn",
                format!("Imported {added} VPN profile(s) ({} rejected)", rejected.len()),
                added > 0 || rejected.is_empty(),
            );
        })?;

        {
            for sub_id in touched_sub_ids {
                self.bump_subscription_generation(&sub_id);
            }
        }

        Ok(ImportVpnResult {
            added,
            rejected,
            state,
        })
    }

    pub fn import_vpn_profiles(
        &self,
        text: String,
        name: Option<String>,
    ) -> ZhubResult<ImportVpnResult> {
        let (imported, rejected) = vpn::import_profiles_report(&text, name.as_deref())?;
        self.merge_vpn_profiles(imported, rejected)
    }

    pub async fn import_vpn_smart(
        &self,
        text: String,
        name: Option<String>,
    ) -> ZhubResult<ImportVpnResult> {
        self.require_profile_store_ready()?;
        let identity = self.sub_proxy.active_spoof_identity().await;
        let local_port = self.sub_proxy.active_port().await;
        let (imported, rejected, metas) = vpn::import_smart_with_meta_scoped(
            &text,
            name.as_deref(),
            identity.as_ref(),
            local_port,
        )
        .await?;
        self.merge_vpn_profiles_with_meta(imported, rejected, metas)
    }

    pub async fn install_singbox(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_combined_off()?;
        self.emit_ephemeral(|st| {
            st.busy = "install_singbox".to_string();
        });

        let events = self.events.clone();
        let res = updater::install_singbox(&self.paths, move |progress| {
            let _ = events.send(AppEvent::DownloadProgress(progress));
        })
        .await;

        let tag = match res {
            Ok(t) => t,
            Err(err) => {
                self.emit_ephemeral(|st| {
                    st.busy = String::new();
                });
                return Err(err);
            }
        };

        let caps = self.detect_capabilities_live();
        let installed_ver = crate::components::version(&tag).unwrap_or_else(|| tag.clone());
        self.mutate_and_persist(|st| {
            st.busy = String::new();
            st.capabilities = caps;
            st.updates.singbox_installed = Some(installed_ver.clone());
            st.updates.singbox_latest = Some(installed_ver);
            st.updates.singbox_update_available = false;
            push_history(st, "vpn", format!("Installed official sing-box {tag}"), true);
        })
    }

    pub async fn fetch_vpn_subscription(&self, url: String) -> ZhubResult<ImportVpnResult> {
        self.require_profile_store_ready()?;
        let identity = self.sub_proxy.active_spoof_identity().await;
        let local_port = self.sub_proxy.active_port().await;
        let (imported, rejected, meta) =
            vpn::fetch_subscription_with_meta_scoped(&url, identity.as_ref(), local_port).await?;
        self.merge_vpn_profiles_with_meta(imported, rejected, vec![meta])
    }

    pub async fn refresh_vpn_subscription(
        &self,
        subscription_id: String,
    ) -> ZhubResult<ImportVpnResult> {
        self.require_profile_store_ready()?;
        let target_id = subscription_id.trim().to_string();
        if target_id.is_empty() {
            return Err(ZhubError::validation(
                "subscription_id",
                "subscription_id cannot be empty",
            ));
        }

        let (source_url, existing_group, expected_gen) = {
            let secrets = self.secrets.read().expect("secrets lock");
            let found = secrets
                .iter()
                .find_map(|s| {
                    let url = s.source_url.as_deref()?.trim();
                    if !url.is_empty() && subscription_id_for_url(url) == target_id {
                        Some((url.to_string(), s.source_group.clone()))
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    ZhubError::NotFound(format!("VPN subscription '{target_id}' not found"))
                })?;
            (found.0, found.1, self.subscription_generation(&target_id))
        };

        let identity = self.sub_proxy.active_spoof_identity().await;
        let (fetch_url, local_port) = self.sub_proxy.resolve_local_sub_url(&source_url).await;
        let (mut imported, rejected, mut meta) =
            vpn::fetch_subscription_with_meta_scoped(&fetch_url, identity.as_ref(), local_port)
                .await?;
        if imported.is_empty() {
            return Err(ZhubError::validation(
                "subscription",
                "Подписка вернула 0 профилей — прежние серверы сохранены.",
            ));
        }
        if fetch_url != source_url {
            meta.subscription_id = target_id.clone();
        }
        // Preserve previous group title and canonical source_url if local proxy port changed.
        for item in &mut imported {
            if fetch_url != source_url {
                item.source_url = Some(source_url.clone());
            }
            if existing_group.as_deref().is_some_and(|name| !name.trim().is_empty()) {
                item.source_group = existing_group.clone();
            }
        }
        self.merge_vpn_profiles_with_meta_inner(
            imported,
            rejected,
            vec![meta],
            Some((target_id, expected_gen)),
        )
    }

    pub async fn delete_vpn_group(&self, group_key: String) -> ZhubResult<AppState> {
        let key = group_key.trim();
        if key.is_empty() {
            return Err(ZhubError::validation("group_key", "group_key cannot be empty"));
        }
        let _op = self.op_lock.lock().await;
        self.require_profile_store_ready()?;
        let (ids, label) = {
            let stored = self.secrets.read().expect("secrets lock");
            let mut ids = HashSet::new();
            let mut label = key.to_owned();
            for s in stored.iter() {
                let matches = if let Some(sub_id) = key.strip_prefix("sub:") {
                    s.source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url)
                        .as_deref()
                        == Some(sub_id)
                } else if let Some(group_name) = key.strip_prefix("group:") {
                    s.source_url.as_deref().map(str::trim).unwrap_or("").is_empty()
                        && s.source_group.as_deref().map(str::trim) == Some(group_name)
                } else if key == "manual" {
                    s.source_url.as_deref().map(str::trim).unwrap_or("").is_empty()
                        && s.source_group
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or("")
                            .is_empty()
                } else {
                    false
                };
                if matches {
                    if let Some(name) = s.source_group.as_deref().filter(|name| !name.trim().is_empty()) {
                        label = name.to_owned();
                    }
                    ids.insert(s.id.clone());
                }
            }
            (ids, label)
        };
        if ids.is_empty() {
            return Err(ZhubError::NotFound(format!("VPN group '{key}' has no profiles")));
        }
        let detail = format!("Deleted VPN group '{label}' ({} profile(s))", ids.len());
        self.delete_profile_ids_locked(ids, detail).await
    }

    pub async fn connect_vpn(&self, id: String) -> ZhubResult<AppState> {
        {
            let st = self.state.read().expect("state lock");
            if st.mode == "vpn" && st.active_profile.as_deref() == Some(id.as_str()) {
                return Ok(st.clone());
            }
        }
        let my_epoch = self.switch_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let _op = self.op_lock.lock().await;
        self.switch_unlocked_at("vpn", Some(&id), my_epoch).await
    }

    pub async fn connect_combined(&self, id: String) -> ZhubResult<AppState> {
        {
            let st = self.state.read().expect("state lock");
            if st.mode == "combined" && st.active_profile.as_deref() == Some(id.as_str()) {
                return Ok(st.clone());
            }
        }
        let my_epoch = self.switch_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let _op = self.op_lock.lock().await;
        self.switch_unlocked_at("combined", Some(&id), my_epoch).await
    }

    pub async fn ping_vpn(&self, id: String) -> ZhubResult<AppState> {
        self.ping_vpn_batch(vec![id]).await
    }

    pub(super) async fn resolve_ping_ip(
        host: &str,
        port: u16,
        timeout_secs: u64,
        bypass_tun: bool,
    ) -> Result<std::net::IpAddr, String> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(ip);
        }
        if bypass_tun && !cfg!(test) && !host.eq_ignore_ascii_case("localhost") {
            let direct_ips = crate::combined::resolve_host_direct_udp(host).await;
            if let Some(ip) = direct_ips
                .iter()
                .find(|ip| ip.is_ipv4())
                .or_else(|| direct_ips.first())
                .copied()
            {
                return Ok(ip);
            }
        }
        let addrs = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| format!("DNS timeout after {timeout_secs}s"))?
        .map_err(|e| format!("DNS error: {e}"))?;
        let mut fallback = None;
        for sa in addrs {
            if sa.is_ipv4() {
                return Ok(sa.ip());
            }
            if fallback.is_none() {
                fallback = Some(sa.ip());
            }
        }
        fallback.ok_or_else(|| "DNS returned no addresses".to_string())
    }

    pub(super) async fn probe_vpn_profile_ping(
        server: &str,
        port: u16,
        bypass_tun: bool,
    ) -> PingResult {
        let host = server.trim().trim_matches(&['[', ']'][..]);
        let mut result = PingResult { target: host.into(), method: "ICMP".into(), ..Default::default() };
        match Self::resolve_ping_ip(host, port, VPN_PING_TIMEOUT_SECS, bypass_tun).await {
            Err(error) => result.error = error,
            Ok(ip) => {
                result.target = ip.to_string();
                let mut samples = Vec::with_capacity(3);
                for _ in 0..3 {
                    match platform::icmp_ping_ip(ip, 1100).await {
                        Ok(ms) => samples.push(ms),
                        Err(error) => { result.error = error; break; }
                    }
                }
                if !samples.is_empty() {
                    samples.sort_unstable();
                    result.ms = Some(samples[samples.len()/2]);
                    result.ok = true;
                    result.error.clear();
                }
            }
        }
        result.tested_at = now_unix_secs();
        result
    }

    pub async fn ping_vpn_batch(&self, ids: Vec<String>) -> ZhubResult<AppState> {
        use futures_util::{stream, StreamExt};
        if ids.is_empty() || ids.len() > 32 {
            return Err(ZhubError::validation("ids", "Expected 1 to 32 profile IDs"));
        }
        let wanted: HashSet<_> = ids.into_iter().collect();
        let profiles: Vec<_> = self.secrets.read().expect("secrets lock").iter()
            .filter(|p| wanted.contains(&p.id)).map(|p| p.to_summary(None)).collect();
        if profiles.is_empty() {
            return Err(ZhubError::NotFound("VPN profile not found".into()));
        }
        if profiles.len()==1 && profiles[0].server.is_empty() {
            return Err(ZhubError::validation("server","VPN profile has no server address"));
        }
        let vpn_running = self.running_vpn.read().expect("runtime lock").is_some();
        let active = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v| v._warp_relay.as_ref().map(|r| (v.id.clone(), Arc::downgrade(r))));
        let edge = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v| v.masque.as_ref().map(|t| (v.id.clone(),t.target().to_owned())));
        let masque_ping = self.running_vpn.read().expect("runtime lock").as_ref()
            .and_then(|v| v.masque.as_ref().map(|t| (v.id.clone(), t.recent_ping())));
        let edge = &edge;
        let active = &active;
        let masque_ping = &masque_ping;
        let mut results: HashMap<_,_> = stream::iter(profiles)
            .map(|summary| async move {
                let host = edge.as_ref().filter(|(id,_)| id == &summary.id)
                    .map(|(_,ip)|ip).unwrap_or(&summary.server);
                let mut ping_res =
                    Self::probe_vpn_profile_ping(host, summary.port.unwrap_or(0), vpn_running).await;
                if !ping_res.ok {
                    if let Some((_, relay)) = active.as_ref().filter(|(id, _)| id == &summary.id) {
                        if let Some(sample) = relay.upgrade().and_then(|r| r.recent_response()) {
                            ping_res = sample;
                        }
                    } else if let Some((_, Some(sample))) = masque_ping.as_ref().filter(|(id, _)| id == &summary.id) {
                        ping_res = sample.clone();
                    }
                }
                (summary.id, (summary.server, summary.port, ping_res))
            })
            .buffer_unordered(8)
            .collect().await;
        self.mutate_and_persist(|st| {
            for p in &mut st.profiles {
                if let Some((server,port,ping)) = results.remove(&p.id) {
                    if p.server == server && p.port == port {
                        p.ping = Some(ping);
                    }
                }
            }
        })
    }

    pub async fn delete_vpn(&self, id: String) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_profile_store_ready()?;
        let name = self.secrets.read().expect("secrets lock")
            .iter().find(|p| p.id == id).map(|p| p.name.clone())
            .ok_or_else(|| ZhubError::NotFound(format!("VPN profile '{id}' not found")))?;
        self.delete_profile_ids_locked(HashSet::from([id]), format!("Deleted VPN profile: {name}")).await
    }

    // Caller holds op_lock. Never hold a synchronous lock while stopping a managed session.
    pub(super) async fn delete_profile_ids_locked(&self, ids: HashSet<String>, detail: String) -> ZhubResult<AppState> {
        let (active, ru) = {
            let state = self.state.read().expect("state lock");
            (state.active_profile.clone().filter(|id| ids.contains(id)), state.ui_prefs.language == "ru")
        };
        if let Some(id) = active.as_ref() {
            // An AmneziaWG profile may actually be running on sing-box. Trust the running
            // descriptor; if it is unavailable, do not assume a native service has stopped.
            let running_kind = self.running_vpn.read().expect("runtime lock").as_ref()
                .filter(|run| &run.id == id).map(|run| run.kind.clone());
            let native_awg = match running_kind {
                Some(kind) => kind == "amneziawg",
                None => self.secrets.read().expect("secrets lock").iter()
                    .any(|p| &p.id == id && p.kind == "amneziawg"),
            };
            if native_awg {
                return Err(ZhubError::Busy(if ru {
                    "Сначала отключите профиль AmneziaWG и убедитесь, что нативный туннель остановлен. Ничего не удалено."
                } else {
                    "Disconnect the AmneziaWG profile and verify the native tunnel has stopped before deleting it. Nothing was removed."
                }.into()));
            }
            self.stop_stack().await.map_err(|_| ZhubError::Busy(if ru {
                "Не удалось подтвердить остановку VPN. Профили не удалены."
            } else {
                "Could not confirm the VPN stopped. No profiles were removed."
            }.into()))?;
            self.emit_ephemeral(clear_session);
        }
        let removed_sub_ids: HashSet<String> = self
            .secrets
            .read()
            .expect("secrets lock")
            .iter()
            .filter(|s| ids.contains(&s.id))
            .filter_map(|s| {
                s.source_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(subscription_id_for_url)
            })
            .collect();
        let result = self.commit_profile_delete(&ids, detail);
        if result.is_ok() {
            for sub_id in removed_sub_ids {
                self.bump_subscription_generation(&sub_id);
            }
        }
        if active.is_some() {
            return result.map_err(|err| ZhubError::Config(if ru {
                format!("Управляемое подключение VPN остановлено, но удаление не завершено: {err}")
            } else {
                format!("The managed VPN session was stopped, but deletion did not complete: {err}")
            }));
        }
        result
    }

    // For ordinary I/O failures, protect profile data first. These remain two files:
    // this rollback does not make deletion atomic across a power loss.
    pub(super) fn commit_profile_delete(&self, ids: &HashSet<String>, detail: String) -> ZhubResult<AppState> {
        let kept: Vec<_> = self.secrets.read().expect("secrets lock").iter()
            .filter(|p| !ids.contains(&p.id)).cloned().collect();
        let state = self.commit_profile_update(Some(kept), |next| {
            next.profiles.retain(|p| !ids.contains(&p.id));
            next.favorite_profiles.retain(|id| !ids.contains(id));
            let live: HashSet<_> = next.profiles.iter().filter_map(|p| p.subscription_id.clone()).collect();
            next.subscriptions.retain(|id, _| live.contains(id));
            if ids.contains(&next.startup_vpn_profile) {
                next.startup_vpn_profile.clear();
            }
            if next.combined_profile.as_ref().is_some_and(|id| ids.contains(id)) {
                next.combined_profile = None;
            }
            push_history(next, "vpn", detail, true);
        })?;
        if self.running_vpn.read().expect("runtime lock").is_none() {
            self.cleanup_runtime_vpn_configs();
        }
        Ok(state)
    }

    // Caller holds op_lock. Persist the projected profile list and its settings together;
    // do not publish partial results for ordinary filesystem errors.
    pub(super) fn commit_profile_update<F>(&self, profiles: Option<Vec<VpnProfileSecret>>, update: F) -> ZhubResult<AppState>
    where
        F: FnOnce(&mut AppState),
    {
        self.require_profile_store_ready()?;
        let mut snapshot = {
            // Same order as other staged settings writes. No secrets lock is held here.
            let _save = self.save_lock.lock().expect("save lock");
            let mut current = self.state.write().expect("state lock");
            let mut next = current.clone();
            update(&mut next);
            normalize_site_state(&mut next);
            next.revision = next.revision.saturating_add(1);

            // Settings-only restores write just one file; there is no second write to roll back.
            let previous = if profiles.is_some() {
                match std::fs::read(&self.paths.state_file) {
                    Ok(bytes) => Some(zeroize::Zeroizing::new(bytes)),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(err) => return Err(err.into()),
                }
            } else { None };
            let written = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&PersistedState::from_app_state(&next))?);
            platform::atomic_write_bytes(&self.paths.state_file, &written, true)?;
            let store_result = profiles.as_deref().map_or(Ok(()), |p| write_secrets_file(&self.paths, p));
            if let Err(cause) = store_result {
                if rollback_profile_settings(&self.paths.state_file, previous.as_ref().map(|b| b.as_slice()), &written).is_err() {
                    return Err(ZhubError::Config(if current.ui_prefs.language == "ru" {
                        "Файл профилей VPN не изменён, но прежние настройки восстановить не удалось. Проверьте доступ к state.json и выбор профиля запуска, затем перезапустите ZHub."
                    } else {
                        "The VPN profile file was not changed, but the previous settings could not be restored. Check state.json access and the startup selection, then restart ZHub."
                    }.into()));
                }
                return Err(cause);
            }
            *current = next.clone();
            next
        };
        // op_lock still excludes competing profile writers and paired backup snapshots.
        if let Some(profiles) = profiles {
            *self.secrets.write().expect("secrets lock") = profiles;
        }
        // Only settings are persisted. Refresh runtime observations outside the write locks.
        snapshot.tg_proxy = self.tg_proxy.status(&snapshot.tg_proxy.settings);
        {
            let mut current = self.state.write().expect("state lock");
            if current.revision == snapshot.revision {
                current.tg_proxy.clone_from(&snapshot.tg_proxy);
            }
        }
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot.clone())));
        Ok(snapshot)
    }

    pub fn export_encrypted_backup(&self, passphrase: String) -> ZhubResult<String> {
        self.require_profile_store_ready()?;
        if passphrase.is_empty() {
            return Err(ZhubError::validation(
                "passphrase",
                "backup passphrase cannot be empty",
            ));
        }

        // Profile operations update two stores. Capture both under their operation guard,
        // then release it before serializing or encrypting. No runtime network status is exported.
        let (state, secrets, custom_exclude_domains) = {
            let _op = self.op_lock.try_lock().map_err(|_| {
                ZhubError::Busy("Another operation is in progress; retry the backup when it finishes".into())
            })?;
            let state = self.state.read().expect("state lock").clone();
            let secrets = self.secrets.read().expect("secrets lock").clone();
            let custom_exclude_domains = game_fixes::try_read_user_excludes(&self.paths).ok();
            (state, secrets, custom_exclude_domains)
        };

        let mut payload = serde_json::json!({
            "schema": 1,
            "auto_check": state.auto_check,
            "auto": state.auto_check,
            "check_interval_minutes": state.check_interval_minutes,
            "auto_strategy": state.auto_strategy,
            "notifications": state.notifications,
            "simple_mode": state.simple_mode,
            "zapret_on_boot": state.zapret_on_boot,
            "startup_vpn_profile": state.startup_vpn_profile,
            "site_hosts": state.site_hosts,
            "auto_fix_sites": state.auto_fix_sites,
            "tele2drive_bridge": state.tg_proxy.settings.tele2drive_bridge,
            "monitored_services": state.monitored_services,
            "services": state.monitored_services,
            "favorite_services": state.favorite_services,
            "favorite_strategies": state.favorite_strategies,
            "favorite_profiles": state.favorite_profiles,
            "favorites": state.favorite_strategies,
            "custom_domains": state.custom_domains,
            "custom_exclude_domains": custom_exclude_domains,
            "watchlist": state.watchlist,
            "site_fix_decisions": state.site_fix_decisions,
            "domain_rules": state.domain_rules,
            "rules": state.rules,
            "default_route": state.default_route,
            "unified_routes": true,
            "combined_default_route": state.combined_default_route,
            "combined_rules": state.combined_rules,
            "combined_profile": state.combined_profile,
            "ui_prefs": state.ui_prefs,
            "subscriptions": state.subscriptions,
            "profiles": secrets,
        });

        if custom_exclude_domains.is_none() { payload.as_object_mut().unwrap().remove("custom_exclude_domains"); }
        let encrypted = vpn::encrypt_backup(&payload, &passphrase)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
    }

    pub fn import_encrypted_backup(
        &self,
        base64_blob: String,
        passphrase: String,
    ) -> ZhubResult<AppState> {
        if passphrase.is_empty() {
            return Err(ZhubError::validation(
                "passphrase",
                "backup passphrase cannot be empty",
            ));
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(base64_blob.trim())
            .map_err(|e| ZhubError::Validation {
                field: "backup".to_string(),
                message: format!("invalid base64 backup blob: {e}"),
            })?;

        let payload = vpn::decrypt_backup(&bytes, &passphrase)?;
        self.restore_backup_payload(payload)
    }

    pub(super) fn restore_backup_payload(&self, payload: serde_json::Value) -> ZhubResult<AppState> {
        let obj = payload.as_object().ok_or_else(|| {
            ZhubError::Validation {
                field: "backup".to_string(),
                message: "backup payload must be a JSON object".to_string(),
            }
        })?;

        let schema = obj.get("schema").and_then(|v| v.as_u64()).unwrap_or(0);
        if schema != 1 {
            return Err(ZhubError::validation(
                "schema",
                format!("unsupported backup schema version: {schema}"),
            ));
        }

        let auto_check = obj
            .get("auto_check")
            .or_else(|| obj.get("auto"))
            .and_then(|v| v.as_bool());
        let check_interval = obj
            .get("check_interval_minutes")
            .and_then(|v| v.as_u64())
            .map(|v| clamp_interval(v.min(u64::from(u32::MAX)) as u32));
        let auto_strategy = obj.get("auto_strategy").and_then(|v| v.as_bool());
        let notifications = obj.get("notifications").and_then(|v| v.as_bool());
        let simple_mode = obj.get("simple_mode").and_then(|v| v.as_bool());
        let startup_vpn_profile = obj.get("startup_vpn_profile").and_then(|v| v.as_str()).map(str::to_owned);
        let site_hosts = obj.get("site_hosts").and_then(|v| serde_json::from_value(v.clone()).ok());
        let zapret_on_boot = obj.get("zapret_on_boot").and_then(|v| v.as_bool());
        let auto_fix_sites = obj.get("auto_fix_sites").and_then(|v| v.as_bool());
        let tele2drive_bridge = obj.get("tele2drive_bridge").and_then(|v| v.as_bool());

        let monitored_services = obj
            .get("monitored_services")
            .or_else(|| obj.get("services"))
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let favorite_services = obj
            .get("favorite_services")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let favorite_strategies = obj
            .get("favorite_strategies")
            .or_else(|| obj.get("favorites"))
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let favorite_profiles = obj
            .get("favorite_profiles")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let custom_domains = obj
            .get("custom_domains")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let custom_exclude_domains = obj
            .get("custom_exclude_domains")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let watchlist = obj
            .get("watchlist")
            .and_then(|v| serde_json::from_value::<Vec<WatchEntry>>(v.clone()).ok());
        let site_fix_decisions = obj
            .get("site_fix_decisions")
            .and_then(|v| serde_json::from_value::<Vec<SiteFixDecision>>(v.clone()).ok());
        let restored_subscriptions = obj.get("subscriptions").and_then(|v| {
            serde_json::from_value::<HashMap<String, SubscriptionMeta>>(v.clone()).ok()
        });
        let domain_rules = match obj.get("domain_rules") {
            Some(v) => Some(crate::combined::restore_domain_rules(
                serde_json::from_value::<Vec<DomainRouteRule>>(v.clone())?,
            )?),
            None => None,
        };
        let rules = obj
            .get("rules")
            .and_then(|v| serde_json::from_value::<Vec<AppRouteRule>>(v.clone()).ok());
        let default_route = obj
            .get("default_route")
            .and_then(|v| v.as_str())
            .filter(|r| *r == "vpn" || *r == "direct")
            .map(|s| s.to_string());
        let ui_prefs = obj
            .get("ui_prefs")
            .and_then(|v| serde_json::from_value::<UiPrefs>(v.clone()).ok());

        let legacy = obj.get("unified_routes").and_then(|v| v.as_bool()) != Some(true);
        let combined = if let Some(raw) = obj.get("combined_rules") {
            let route = obj.get("combined_default_route").and_then(|v| v.as_str()).unwrap_or("zapret");
            let (rules, skipped) = crate::combined::restore_rules(serde_json::from_value(raw.clone())?, route)?;
            let id = obj.get("combined_profile").and_then(|v| v.as_str()).map(str::to_owned);
            Some((rules, route.to_owned(), id, skipped))
        } else {
            None
        };

        // Omitted means settings-only; an explicit array replaces the whole profile store.
        // Never skip malformed entries and then persist a partial replacement.
        let restored_profiles = obj.get("profiles").map(parse_backup_profiles).transpose()?;

        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        self.require_combined_off()?;
        let current_state = self.get_state();
        if current_state.tg_proxy.running && tele2drive_bridge.is_some_and(|bridge| bridge != current_state.tg_proxy.settings.tele2drive_bridge) {
            return Err(ZhubError::Busy(if current_state.ui_prefs.language == "ru" {
                "Остановите Telegram-прокси перед восстановлением настроек Tele2Drive"
            } else {
                "Stop the Telegram proxy before restoring Tele2Drive settings"
            }.into()));
        }
        let domain_rules = domain_rules
            .map(|mut restored| {
                restored.retain(|rule| {
                    rule.source != crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE
                });
                for rule in current_state.domain_rules.iter().filter(|rule| {
                    rule.source == crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE
                }) {
                    if !restored.iter().any(|existing| {
                        existing.domain_suffix == rule.domain_suffix
                    }) {
                        restored.push(rule.clone());
                    }
                }
                crate::combined::validate_domain_rules(restored)
            })
            .transpose()?;
        if current_state.zapret_active {
            return Err(ZhubError::Busy(if current_state.ui_prefs.language == "ru" {
                "Сначала остановите Zapret перед восстановлением резервной копии"
            } else {
                "Stop Zapret before restoring a backup"
            }.into()));
        }
        // A settings-only archive cannot supply a missing profile. Reject the entire restore
        // before any writes instead of persisting an ID that can lock a fresh installation.
        if restored_profiles.is_none() {
            if let Some(id) = startup_vpn_profile.as_deref().filter(|id| !id.is_empty()) {
                if !self.secrets.read().expect("secrets lock").iter().any(|p| p.id == id) {
                    return Err(ZhubError::validation("startup_vpn_profile", "Selected VPN profile no longer exists"));
                }
            }
        }
        if restored_profiles.is_some() && current_state.active_profile.is_some() {
            return Err(ZhubError::Busy("Disconnect the active VPN before restoring profiles".into()));
        }
        let prev_sub_ids: HashSet<String> = if restored_profiles.is_some() {
            self.secrets
                .read()
                .expect("secrets lock")
                .iter()
                .filter_map(|p| {
                    p.source_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                        .map(subscription_id_for_url)
                })
                .collect()
        } else {
            HashSet::new()
        };
        let summaries = restored_profiles.as_ref().map(|profiles| {
            profiles.iter().map(|p| p.to_summary(None)).collect::<Vec<_>>()
        });

        let system_theme = theme::detect_system_theme();
        let hostlists_need_sync = custom_domains.is_some() || custom_exclude_domains.is_some();
        let prev_user_excludes = if hostlists_need_sync {
            game_fixes::try_read_user_excludes(&self.paths)?
        } else {
            Vec::new()
        };
        let prev_custom_domains = current_state.custom_domains.clone();
        let effective_domains = custom_domains
            .clone()
            .map(dedup_strings)
            .unwrap_or_else(|| prev_custom_domains.clone());
        let effective_excludes = custom_exclude_domains
            .clone()
            .map(dedup_strings)
            .unwrap_or_else(|| prev_user_excludes.clone());
        let wrote_user_excludes = custom_exclude_domains.is_some();
        if hostlists_need_sync {
            self.require_profile_store_ready()?;
            if wrote_user_excludes {
                game_fixes::write_user_exclude_domains(&self.paths, &effective_excludes)?;
            }
            if let Err(err) = game_fixes::apply_game_settings_to_disk(
                &self.paths,
                &current_state.game_settings,
                &effective_domains,
                &effective_excludes,
            ) {
                if wrote_user_excludes {
                    let _ = game_fixes::write_user_exclude_domains(&self.paths, &prev_user_excludes);
                }
                let _ = game_fixes::apply_game_settings_to_disk(
                    &self.paths,
                    &current_state.game_settings,
                    &prev_custom_domains,
                    &prev_user_excludes,
                );
                return Err(err);
            }
        }

        let apply_settings = |st: &mut AppState| {
            if let Some(v) = auto_check {
                st.auto_check = v;
            }
            if let Some(v) = check_interval {
                st.check_interval_minutes = v;
            }
            if let Some(v) = auto_strategy {
                st.auto_strategy = v;
            }
            if let Some(v) = notifications {
                st.notifications = v;
            }
            if let Some(v) = simple_mode {
                st.simple_mode = v;
            }
            if let Some(v) = startup_vpn_profile {
                st.startup_vpn_profile = v;
            }
            if let Some(v) = site_hosts {
                st.site_hosts = v;
            }
            if let Some(v) = zapret_on_boot {
                st.zapret_on_boot = v;
            }
            if let Some(v) = auto_fix_sites {
                st.auto_fix_sites = v;
            }
            if let Some(v) = tele2drive_bridge {
                st.tg_proxy.settings.tele2drive_bridge = v;
            }
            if let Some(v) = monitored_services {
                st.monitored_services = dedup_strings(v);
            }
            if let Some(v) = favorite_services {
                st.favorite_services = dedup_strings(v);
            }
            if let Some(v) = favorite_strategies {
                st.favorite_strategies = dedup_strings(v);
                Self::remap_synced_strategies(st);
            }
            if let Some(v) = favorite_profiles {
                st.favorite_profiles = dedup_strings(v);
            }
            if let Some(v) = custom_domains {
                st.custom_domains = dedup_strings(v);
            }
            if let Some(v) = watchlist {
                st.watchlist = v;
            }
            if let Some(v) = site_fix_decisions {
                st.site_fix_decisions = v;
            }
            if let Some(v) = domain_rules {
                st.domain_rules = v;
            }
            if let Some(v) = rules {
                st.rules = v;
            }
            if let Some(v) = default_route {
                st.default_route = v;
            }
            let mut skipped_paths = 0;
            if let Some((rules, route, id, skipped)) = combined {
                skipped_paths = skipped;
                st.combined_rules = rules;
                st.combined_default_route = route;
                st.combined_profile = id;
            }
            if legacy { merge_legacy_rules(st); }
            if let Some(v) = ui_prefs {
                st.ui_prefs = v;
                st.detected_theme = theme::resolve_theme(&st.ui_prefs, &system_theme);
            }
            if let Some(p) = summaries {
                st.profiles = p;
                if !st.startup_vpn_profile.is_empty()
                    && !st.profiles.iter().any(|p| p.id == st.startup_vpn_profile)
                {
                    st.startup_vpn_profile.clear();
                }
                let live: HashSet<String> = st.profiles.iter().filter_map(|x| x.subscription_id.clone()).collect();
                st.subscriptions = restored_subscriptions.unwrap_or_default();
                st.subscriptions.retain(|id, _| live.contains(id));
                let now = now_unix_secs();
                for id in live {
                    st.subscriptions.entry(id.clone()).or_insert_with(|| SubscriptionMeta { subscription_id: id, next_refresh_at: Some(now.saturating_add(60 * 60)), ..Default::default() });
                }
                if let Some(ref active) = st.active_profile {
                    if !st.profiles.iter().any(|item| &item.id == active) {
                        st.active_profile = None;
                    }
                }
            }
            st.favorite_profiles
                .retain(|id| st.profiles.iter().any(|item| &item.id == id));
            st.next_check_at = if st.auto_check {
                Some(now_unix_secs().saturating_add(u64::from(st.check_interval_minutes) * 60))
            } else {
                None
            };
            st.combined_profile = st.combined_profile.take()
                .filter(|id| st.profiles.iter().any(|p| &p.id == id));
            let detail = if skipped_paths == 0 {
                "Restored settings from encrypted backup".to_owned()
            } else {
                format!("Backup restored, skipped {skipped_paths} Zapret + VPN paths for another operating system")
            };
            push_history(st, "backup", detail, true);
        };
        let snapshot = match self.commit_profile_update(restored_profiles, apply_settings) {
            Ok(snap) => snap,
            Err(err) => {
                if hostlists_need_sync {
                    if wrote_user_excludes {
                        let _ = game_fixes::write_user_exclude_domains(&self.paths, &prev_user_excludes);
                    }
                    let _ = game_fixes::apply_game_settings_to_disk(
                        &self.paths,
                        &current_state.game_settings,
                        &prev_custom_domains,
                        &prev_user_excludes,
                    );
                }
                return Err(err);
            }
        };

        let mut all_sub_ids = prev_sub_ids;
        for p in &snapshot.profiles {
            if let Some(ref sid) = p.subscription_id {
                all_sub_ids.insert(sid.clone());
            }
        }
        for sub_id in all_sub_ids {
            self.bump_subscription_generation(&sub_id);
        }

        self.schedule_notify.notify_one();
        Ok(snapshot)
    }
}
