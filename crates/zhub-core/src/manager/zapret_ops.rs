use super::*;

impl AppManager {
    pub fn get_zapret_config(&self, strategy_id: Option<String>) -> ZhubResult<ZapretConfigPayload> {
        let raw = self.read_current_raw_config(strategy_id.as_deref())?;
        let (state_domains, game_settings) = {
            let st = self.state.read().expect("state lock");
            (st.custom_domains.clone(), st.game_settings.clone())
        };
        let custom_domains = state_domains;
        let exclude_domains = game_fixes::try_read_user_excludes(&self.paths)?;

        if zapret_config::is_zapret2_text(&raw) {
            let win_args = zapret_config::compile_zapret2_args_with_options(
                &raw,
                &self.paths.lua_dir,
                &self.paths.lists_dir,
                &self.paths.fake_dir,
                true,
                &game_settings,
            )
            .unwrap_or_default();
            let lin_args = zapret_config::compile_zapret2_args_with_options(
                &raw,
                &self.paths.lua_dir,
                &self.paths.lists_dir,
                &self.paths.fake_dir,
                false,
                &game_settings,
            )
            .unwrap_or_default();
            let winws_preview = if win_args.is_empty() {
                String::new()
            } else {
                format!("winws2.exe {}", win_args.join(" "))
            };
            let linux_preview = if lin_args.is_empty() {
                String::new()
            } else {
                format!("NFQWS2_OPT='\n{}\n'", lin_args.join("\n"))
            };
            let parsed_v2 = zapret_config::parse_zapret2_rules(&raw);
            return Ok(ZapretConfigPayload {
                config: parsed_v2,
                custom_domains,
                exclude_domains,
                linux_preview,
                winws_preview,
                strategy_id,
                raw_warning: "Zapret 2 Lua strategy (read-only preview)".to_string(),
            });
        }

        let (config, raw_warning) = zapret_config::parse_config(&raw)?;
        let linux_preview = render_strategy_config(&config, &self.paths).unwrap_or_default();
        let active_id = strategy_id.clone().unwrap_or_else(|| self.get_state().active_strategy);
        let builtin = if cfg!(windows) {
            catalog::classic_args(&active_id, &config, &self.paths, &game_settings)?
        } else { None };
        let winws_preview = if let Some(args) = builtin {
            zapret_config::format_winws_command(&args)
        } else {
            zapret_config::preview_winws_command(
                &config, &self.paths.zapret_dir, &self.paths.lists_dir, &self.paths.fake_dir,
            ).unwrap_or_default()
        };

        Ok(ZapretConfigPayload {
            config,
            custom_domains,
            exclude_domains,
            linux_preview,
            winws_preview,
            strategy_id,
            raw_warning,
        })
    }

    pub async fn save_zapret_config(&self, req: SaveZapretConfigRequest) -> ZhubResult<AppState> {
        zapret_config::validate_config(&req.config)?;
        let _op = self.op_lock.lock().await;

        let (zapret_active, engine, active_strategy, game_settings) = {
            let st = self.state.read().expect("state lock");
            (
                st.zapret_active,
                st.zapret_engine.clone(),
                st.active_strategy.clone(),
                st.game_settings.clone(),
            )
        };
        if engine == "zapret2" {
            return Err(ZhubError::Config("Switch to Zapret 1 before saving Zapret 1 rules".into()));
        }
        let custom_domains = dedup_strings(req.custom_domains);
        let rendered = render_strategy_config(&req.config, &self.paths)?;
        let should_restart = req.apply_now && zapret_active;
        if should_restart {
            self.ensure_no_foreign_zapret().await?;
        }
        let saved = platform::FileChanges::apply(|files| {
            files.write(&self.current_config_path(), rendered.as_bytes())?;
            game_fixes::write_user_excludes_in(files, &self.paths, &req.exclude_domains)?;
            game_fixes::apply_game_settings_in(
                files, &self.paths, &game_settings, &custom_domains, &req.exclude_domains,
            )?;
            self.commit_config_state(|st| {
                st.custom_domains = custom_domains;
                push_history(st, "config", "Saved Zapret configuration", true);
            })
        })?;

        if should_restart {
            let mut guard = self.winws_guard.lock().await;
            platform::stop_zapret_process(&mut guard, &self.paths)?;
            let start_res = platform::start_zapret_scoped(
                &self.paths,
                &req.config,
                self.capture_scope().as_ref(),
                Some((&active_strategy, &game_settings)),
            );
            match start_res {
                Ok(child) => {
                    *guard = child;
                }
                Err(err) => {
                    drop(guard);
                    let vpn_alive = self
                        .vpn_guard
                        .lock()
                        .await
                        .as_mut()
                        .is_some_and(|p| !p.exited());
                    let _ = self.mutate_and_persist(|st| {
                        clear_zapret_mode_after_failure(st, vpn_alive);
                        push_history(st, "config", format!("Failed to restart Zapret after save: {err}"), false);
                    });
                    return Err(err);
                }
            }
        }

        Ok(saved)
    }

    pub fn create_custom_strategy(&self, name: String, config: ZapretConfig) -> ZhubResult<AppState> {
        self.store_custom_strategy(name, config, false)
    }

    pub fn save_custom_strategy(&self, name: String, config: ZapretConfig) -> ZhubResult<AppState> {
        self.store_custom_strategy(name, config, true)
    }

    fn store_custom_strategy(&self, name: String, config: ZapretConfig, overwrite: bool) -> ZhubResult<AppState> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        let slug = zapret_config::slugify_strategy_name(&name)?;
        if slug.is_empty() || slug.contains('/') || slug.contains('\\') || slug.contains("..") {
            return Err(ZhubError::validation("name", "invalid custom strategy name"));
        }
        zapret_config::validate_config(&config)?;

        if self.paths.custom_strategies_dir.join(format!("{slug}.z2")).exists() {
            return Err(ZhubError::validation("name", "Strategy name already used by another engine"));
        }
        let rendered = render_strategy_config(&config, &self.paths)?;
        let target = self
            .paths
            .custom_strategies_dir
            .join(format!("{slug}.config"));
        if !overwrite && target.try_exists()? {
            return Err(ZhubError::validation("name", format!("Strategy '{slug}' already exists. Choose another name.")));
        }
        let previous = read_previous_strategy(&target)?;

        platform::FileChanges::apply(|files| {
            files.write(&target, rendered.as_bytes())?;
            let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
            self.commit_config_state(|st| {
                st.strategies = refreshed;
                restore_strategy_rating(st, format!("custom-{slug}"), &rendered, previous.as_deref());
                push_history(st, "strategy", format!("Saved custom strategy: custom-{slug}"), true);
            })
        })
    }

    pub fn delete_custom_strategy(&self, id: String) -> ZhubResult<AppState> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        let raw_slug = id.strip_prefix("custom-").ok_or_else(|| {
            ZhubError::validation("id", "only custom strategies ('custom-...') can be deleted")
        })?;
        let slug = zapret_config::validate_strategy_slug(raw_slug)?;
        if slug.is_empty()
            || slug != raw_slug
            || slug.contains('/')
            || slug.contains('\\')
            || slug.contains("..")
        {
            return Err(ZhubError::validation("id", "invalid custom strategy id"));
        }

        {
            let st = self.state.read().expect("state lock");
            if st.active_strategy == id && st.zapret_active {
                return Err(ZhubError::Busy(
                    "Stop Zapret or switch to another strategy before deleting the active one"
                        .to_string(),
                ));
            }
        }

        let z2_target = self
            .paths
            .custom_strategies_dir
            .join(format!("{slug}.z2"));
        let v1_target = self
            .paths
            .custom_strategies_dir
            .join(format!("{slug}.config"));
        let original = catalog::read_strategy_text(&id, Some(&self.paths.custom_strategies_dir))?;
        let key = strategy_rating_key(&id, &original);
        let discard_undo = self.undo_snapshot.read().expect("undo lock")
            .as_ref().is_some_and(|(previous, _)| previous == &id);
        let saved = platform::FileChanges::apply(|files| {
            // Match catalog::read_strategy_text precedence for legacy duplicate IDs.
            let path = if z2_target.try_exists()? { &z2_target } else { &v1_target };
            files.change(path, || Ok(std::fs::remove_file(path)?))?;
            let owner = self.paths.config_dir.join("zapret.config.strategy");
            if std::fs::read_to_string(&owner).ok().as_ref() == Some(&id) {
                files.change(&owner, || Ok(std::fs::remove_file(&owner)?))?;
            }
            let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
            self.commit_watchlist(&[], |st| {
                st.strategies = refreshed;
                if let Some(rating) = st.ratings.remove(&id) { st.ratings.insert(key, rating); }
                if discard_undo { st.undo_available = false; }
                st.favorite_strategies.retain(|s| s != &id);
                if st.active_strategy == id {
                    if let Some(best_id) = best_or_default_strategy_for_engine(
                        &st.strategies,
                        &st.ratings,
                        &st.zapret_engine,
                    ) {
                        st.active_strategy = best_id;
                    }
                }
                push_history(st, "strategy", format!("Deleted custom strategy: {id}"), true);
            })
        })?;
        if discard_undo {
            *self.undo_snapshot.write().expect("undo lock") = None;
        }
        Ok(saved)
    }

    pub async fn import_strategy(
        &self,
        name: String,
        content: String,
        apply_now: bool,
    ) -> ZhubResult<AppState> {
        let _op = self.op_lock.try_lock().map_err(|_| ZhubError::Busy("Another operation is in progress".into()))?;
        let imported = zapret_config::parse_import_strategy_any(
            &content,
            &name,
            &self.paths.lua_dir,
            &self.paths.lists_dir,
            &self.paths.fake_dir,
        )?;

        let (state, strategy_id) = platform::FileChanges::apply(|files| {
            let (strategy_id, engine_label, previous) = match imported {
                zapret_config::ImportedStrategy::Zapret2 {
                    name: suggested_name,
                    raw_preset,
                } => {
                    let slug = slugify_imported_strategy(&suggested_name, &content);
                    let target = self
                        .paths
                        .custom_strategies_dir
                        .join(format!("{slug}.z2"));
                    let stale_v1 = self
                        .paths
                        .custom_strategies_dir
                        .join(format!("{slug}.config"));
                    if stale_v1.exists() { return Err(ZhubError::validation("name", "Strategy name already used by another engine")); }
                    let previous = read_previous_strategy(&target)?;
                    files.change(&target, || platform::atomic_write_bytes(&target, raw_preset.as_bytes(), false))?;
                    (format!("custom-{slug}"), "zapret2", previous)
                }
                zapret_config::ImportedStrategy::Zapret1 {
                    name: suggested_name,
                    config: cfg,
                } => {
                    let slug = slugify_imported_strategy(&suggested_name, &content);
                    let rendered = zapret_config::render_linux_config(&cfg, "/opt/zapret")?;
                    let target = self
                        .paths
                        .custom_strategies_dir
                        .join(format!("{slug}.config"));
                    let stale_v2 = self
                        .paths
                        .custom_strategies_dir
                        .join(format!("{slug}.z2"));
                    if stale_v2.exists() { return Err(ZhubError::validation("name", "Strategy name already used by another engine")); }
                    let previous = read_previous_strategy(&target)?;
                    files.change(&target, || platform::atomic_write_bytes(&target, rendered.as_bytes(), false))?;
                    (format!("custom-{slug}"), "zapret1", previous)
                }
            };

            let refreshed = catalog::list_strategies(Some(&self.paths.custom_strategies_dir));
            let saved_text = catalog::read_strategy_text(&strategy_id, Some(&self.paths.custom_strategies_dir))?;
            let state = self.commit_profile_update(None, |st| {
                st.strategies = refreshed;
                restore_strategy_rating(st, strategy_id.clone(), &saved_text, previous.as_deref());
                push_history(
                    st,
                    "strategy",
                    format!("Imported custom {engine_label} strategy: {strategy_id}"),
                    true,
                );
            })?;

            Ok((state, strategy_id))
        })?;
        drop(_op);
        if apply_now {
            self.run_failover(Some(strategy_id), true, false).await
        } else {
            Ok(state)
        }
    }

    pub fn export_strategy_link(&self, strategy_id: String) -> ZhubResult<String> {
        let raw = catalog::read_strategy_text(
            &strategy_id,
            Some(&self.paths.custom_strategies_dir),
        )?;
        let friendly_name = {
            let st = self.state.read().expect("state lock");
            st.strategies
                .iter()
                .find(|s| s.id == strategy_id)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| strategy_id.clone())
        };
        if zapret_config::is_zapret2_text(&raw) {
            return zapret_config::encode_zapret2_strategy_link(&friendly_name, &raw);
        }
        let (cfg, _) = zapret_config::parse_config(&raw)?;
        zapret_config::encode_strategy_link(&friendly_name, &cfg)
    }

    pub(super) fn publish_release(&self, previous: Option<String>, tag: String, url: String, notes: String) -> bool {
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            // Do not overwrite a newer manual check that completed during this request.
            if st.updates.zhub_latest != previous || previous.as_ref() == Some(&tag) { return false; }
            st.updates.zhub_installable_tag = None;
            st.updates.zhub_update_available = updater::newer_stable_app_tag(ZHUB_VERSION, &tag);
            st.updates.zhub_latest = Some(tag);
            st.updates.zhub_release_url = url;
            st.updates.zhub_release_notes = notes;
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot)));
        true
    }

    pub(super) fn confirm_polled_package(&self, tag: &str) {
        let snapshot = {
            let mut st = self.state.write().expect("state lock");
            // A newer manual check or HEAD can win while metadata is in flight.
            if st.updates.zhub_latest.as_deref() != Some(tag) || !st.updates.zhub_update_available
                || st.updates.zhub_installable_tag.as_deref() == Some(tag) { return; }
            st.updates.zhub_installable_tag = Some(tag.to_owned());
            st.revision = st.revision.saturating_add(1);
            st.clone()
        };
        let _ = self.events.send(AppEvent::StateChanged(Box::new(snapshot)));
    }

    pub async fn check_updates(&self) -> ZhubResult<AppState> {
        let (active_engine, observed_tag) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_engine.clone(), st.updates.zhub_latest.clone())
        };
        let install = platform::detect_zapret_install_for_engine(&self.paths, &active_engine);
        let status = updater::check_all_updates_for_engine(
            &self.paths,
            &active_engine,
            install.v1_version.as_deref(),
            install.v2_version.as_deref(),
        )
        .await;
        let (distro, distro_pretty) = platform::detect_linux_distro();
        let fw_backend = crate::linux_fw::detect_firewall_backend();
        self.mutate_and_persist(|st| {
            let mut status = status;
            let superseded = st.updates.zhub_latest != observed_tag
                && status.zhub_latest != st.updates.zhub_latest;
            if superseded || status.zhub_latest.is_none() {
                // Keep discovery across a transient failure, but never let failed or
                // stale metadata manufacture a capability for a different version.
                status.zhub_installable_tag = if superseded { st.updates.zhub_installable_tag.clone() } else { None };
                status.zhub_latest = st.updates.zhub_latest.clone();
                status.zhub_release_notes = st.updates.zhub_release_notes.clone();
                status.zhub_release_url = st.updates.zhub_release_url.clone();
                status.zhub_update_available = st.updates.zhub_update_available;
            }
            st.updates = status;
            st.zapret_install = install;
            st.distro = distro;
            st.distro_pretty = distro_pretty;
            st.capabilities.firewall_backend = fw_backend;
        })
    }

    pub(super) fn require_combined_off(&self) -> ZhubResult<()> {
        let st = self.state.read().expect("state lock");
        if st.mode == "combined" || (st.mode == "zapret" && st.tunnel_started_at.is_some()) {
            let msg = if st.ui_prefs.language == "ru" {
                "Сначала отключите защиту на главной странице."
            } else {
                "Turn off protection on the Home page first."
            };
            return Err(ZhubError::Busy(msg.into()));
        }
        Ok(())
    }

    pub async fn install_official_zapret(&self) -> ZhubResult<AppState> {
        let _op = self.op_lock.lock().await;
        self.require_combined_off()?;
        let engine = self.state.read().expect("state lock").zapret_engine.clone();

        self.emit_ephemeral(|st| {
            st.busy = "install".to_string();
        });

        // Stop active zapret process first so binaries/drivers are not locked.
        let _ = self.stop_zapret_internal().await;

        let events = self.events.clone();
        let install_res =
            updater::install_official_zapret_for_engine(&self.paths, &engine, move |progress| {
                let _ = events.send(AppEvent::DownloadProgress(progress));
            })
            .await;

        let label = if engine == "zapret2" {
            "Zapret 2"
        } else {
            "Zapret"
        };

        let vpn_alive = self
            .vpn_guard
            .lock()
            .await
            .as_mut()
            .is_some_and(|p| !p.exited());

        match install_res {
            Ok(install) => {
                let caps = self.detect_capabilities_live();
                let ver = install.installed_version.clone();
                self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    clear_zapret_mode_after_failure(st, vpn_alive);
                    st.zapret_install = install;
                    st.capabilities = caps;
                    st.updates.zapret_installed = ver.clone();
                    st.updates.zapret_update_available = false;
                    if engine == "zapret2" {
                        st.updates.zapret2_installed = ver.clone();
                        st.updates.zapret2_update_available = false;
                    }
                    push_history(
                        st,
                        "install",
                        format!(
                            "Installed official {label} ({})",
                            ver.as_deref().unwrap_or("unknown")
                        ),
                        true,
                    );
                })
            }
            Err(err) => {
                let _ = self.mutate_and_persist(|st| {
                    st.busy = String::new();
                    clear_zapret_mode_after_failure(st, vpn_alive);
                    push_history(st, "install", format!("{label} install failed: {err}"), false);
                });
                Err(err)
            }
        }
    }

    pub async fn diagnose_installation(&self) -> ZhubResult<DiagnosticReport> {
        let (engine, autostart, report) = {
            let st = self.state.read().expect("state lock");
            (
                st.zapret_engine.clone(),
                st.autostart,
                st.autostart_report.clone(),
            )
        };
        let mut diagnostic =
            platform::diagnose_installation_for_engine(&self.paths, &engine).await;
        let ok = !autostart
            || (report.xdg_entry
                && (report.session_entry.is_some()
                    || matches!(report.environment.as_str(), "xdg" | "windows")));
        diagnostic.items.retain(|item| item.id != "autostart");
        diagnostic.items.push(DiagnosticItem {
            id: "autostart".to_string(),
            label: "Autostart".to_string(),
            ok,
            detail: match &report.session_entry {
                Some(path) => format!("{} ({})", report.detail, path),
                None => report.detail.clone(),
            },
            severity: if ok { "info".to_string() } else { "warning".to_string() },
            targets: Vec::new(),
        });
        diagnostic.ok = diagnostic.ok && ok;
        Ok(diagnostic)
    }

    pub(super) fn restart_strategy_text(&self, id: &str) -> ZhubResult<String> {
        if self.state.read().expect("state lock").zapret_engine == "zapret1" {
            match std::fs::read_to_string(self.current_config_path()) {
                Ok(text) => return Ok(text),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        catalog::read_strategy_text(id, Some(&self.paths.custom_strategies_dir))
    }

    pub(super) async fn restart_zapret_if_active(&self) -> ZhubResult<()> {
        let (is_active, active_strategy) = {
            let st = self.state.read().expect("state lock");
            (st.zapret_active && matches!(st.mode.as_str(), "zapret" | "combined"), st.active_strategy.clone())
        };
        if is_active && !active_strategy.is_empty() {
            let raw = self.restart_strategy_text(&active_strategy)?;
            let settings = self.state.read().expect("state lock").game_settings.clone();
            if let Err(err) = self.apply_strategy_text(&active_strategy, &settings, None, raw).await {
                let vpn_alive = self
                    .vpn_guard
                    .lock()
                    .await
                    .as_mut()
                    .is_some_and(|p| !p.exited());
                let _ = self.mutate_and_persist(|st| {
                    clear_zapret_mode_after_failure(st, vpn_alive);
                });
                return Err(err);
            }
        }
        Ok(())
    }

}

pub(super) fn clear_zapret_mode_after_failure(st: &mut AppState, vpn_alive: bool) {
    st.zapret_active = false;
    match st.mode.as_str() {
        "zapret" => st.mode = "off".to_string(),
        "combined" => {
            st.mode = if vpn_alive {
                "vpn".to_string()
            } else {
                "off".to_string()
            };
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_zapret_mode_degrades_combined_cleanly() {
        let mut st = AppState {
            mode: "combined".to_string(),
            zapret_active: true,
            ..Default::default()
        };
        clear_zapret_mode_after_failure(&mut st, true);
        assert!(!st.zapret_active);
        assert_eq!(st.mode, "vpn");

        let mut st_dead = AppState {
            mode: "combined".to_string(),
            zapret_active: true,
            ..Default::default()
        };
        clear_zapret_mode_after_failure(&mut st_dead, false);
        assert!(!st_dead.zapret_active);
        assert_eq!(st_dead.mode, "off");

        let mut st_zapret = AppState {
            mode: "zapret".to_string(),
            zapret_active: true,
            ..Default::default()
        };
        clear_zapret_mode_after_failure(&mut st_zapret, false);
        assert!(!st_zapret.zapret_active);
        assert_eq!(st_zapret.mode, "off");

        let mut st_vpn = AppState {
            mode: "vpn".to_string(),
            zapret_active: false,
            ..Default::default()
        };
        clear_zapret_mode_after_failure(&mut st_vpn, true);
        assert!(!st_vpn.zapret_active);
        assert_eq!(st_vpn.mode, "vpn");
    }
}

fn strategy_rating_key(id: &str, raw: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("archive:{id}:{:x}", Sha256::digest(raw.as_bytes()))
}

fn read_previous_strategy(path: &std::path::Path) -> ZhubResult<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn restore_strategy_rating(st: &mut AppState, id: String, raw: &str, previous: Option<&str>) {
    if let (Some(old), Some(rating)) = (previous, st.ratings.remove(&id)) {
        st.ratings.insert(strategy_rating_key(&id, old), rating);
    }
    if let Some(rating) = st.ratings.remove(&strategy_rating_key(&id, raw)) {
        st.ratings.insert(id, rating);
    }
}
