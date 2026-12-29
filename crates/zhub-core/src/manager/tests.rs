    use super::*;
    use std::path::PathBuf;

    #[test]
    fn app_update_contract_cache_and_late_poll_do_not_authorize_another_tag() {
        let root = tempfile::tempdir().unwrap();
        let paths = test_paths(root.path());
        paths.ensure_dirs().unwrap();
        let initial = UpdateStatus {
            zhub_latest: Some("v999.1.0".into()), zhub_update_available: true,
            zhub_installable_tag: Some("v999.1.0".into()), ..UpdateStatus::default()
        };
        let mut legacy = serde_json::to_value(&initial).unwrap();
        legacy.as_object_mut().unwrap().remove("zhub_installable_tag");
        let decoded: UpdateStatus = serde_json::from_value(legacy).unwrap();
        assert!(decoded.zhub_installable_tag.is_none());
        std::fs::write(&paths.state_file, serde_json::to_vec(&serde_json::json!({"updates": initial})).unwrap()).unwrap();
        let mgr = AppManager::new(paths);
        let old = mgr.get_state().updates;
        assert!(old.zhub_update_available);
        assert!(old.zhub_installable_tag.is_none());
        mgr.confirm_polled_package("v999.1.0");
        assert_eq!(mgr.get_state().updates.zhub_installable_tag.as_deref(), Some("v999.1.0"));
        let next = "v999.2.0";
        assert!(mgr.publish_release(old.zhub_latest, next.into(), "url".into(), String::new()));
        mgr.confirm_polled_package("v999.1.0"); // metadata for the superseded tag arrived late
        assert!(mgr.get_state().updates.zhub_installable_tag.is_none());
        mgr.confirm_polled_package(next);
        assert_eq!(mgr.get_state().updates.zhub_installable_tag.as_deref(), Some(next));
    }

    #[test]
    fn release_poll_only_notifies_once_and_preserves_component_status() {
        let root = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(root.path()));
        let mut events = mgr.subscribe();
        let before = mgr.get_state().updates;
        let new = "v999.1.0".to_string();
        mgr.publish_release(before.zhub_latest.clone(), new.clone(), "url".into(), "notes".into());
        let AppEvent::StateChanged(st) = events.try_recv().unwrap() else { panic!() };
        assert!(st.updates.zhub_update_available);
        assert_eq!(st.updates.zapret_latest, before.zapret_latest);
        assert_eq!(st.updates.checked_at, before.checked_at);
        mgr.publish_release(Some(new.clone()), new.clone(), String::new(), String::new());
        mgr.publish_release(before.zhub_latest, "v2.0".into(), String::new(), String::new());
        assert!(events.try_recv().is_err());
        assert_eq!(mgr.get_state().updates.zhub_latest, Some(new));
    }

    #[test]
    fn strategy_config_uses_platform_appropriate_root() {
        let mut paths = test_paths(std::path::Path::new("/srv/zhub"));
        let cfg = ZapretConfig::default();
        let expected_root = if cfg!(windows) {
            paths.zapret_dir = PathBuf::from(r"C:\Users\dimon\AppData\Local\zhub\zapret");
            "/opt/zapret"
        } else {
            "/srv/zhub/data/zapret"
        };
        assert_eq!(
            render_strategy_config(&cfg, &paths).unwrap(),
            zapret_config::render_linux_config(&cfg, expected_root).unwrap()
        );
        if !cfg!(windows) {
            paths.zapret_dir = PathBuf::from("/srv/../zapret");
            assert!(render_strategy_config(&cfg, &paths).is_err());
        }
    }

    fn test_paths(root: &std::path::Path) -> AppPaths {
        AppPaths {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            state_file: root.join("config").join("state.json"),
            secrets_file: root.join("config").join("secrets.json"),
            custom_strategies_dir: root.join("config").join("strategies"),
            zapret_dir: root.join("data").join("zapret"),
            zapret2_dir: root.join("data").join("zapret2"),
            lua_dir: root.join("data").join("zapret2").join("lua"),
            lists_dir: root.join("data").join("lists"),
            fake_dir: root.join("data").join("fake"),
            backup_dir: root.join("data").join("backups"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn persisted_state_file_is_owner_only_because_it_contains_tg_proxy_secret() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        mgr.update_settings(SettingsPatch {
            notifications: Some(false),
            ..Default::default()
        })
        .expect("persist state");

        let mode = std::fs::metadata(&paths.state_file)
            .expect("state file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn zapret_boot_missing_setting_defaults_true_even_after_vpn_mode() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        std::fs::write(
            &paths.state_file,
            serde_json::json!({
                "mode": "vpn",
                "last_mode": "vpn",
                "auto_check": true,
                "check_interval_minutes": 60,
                "auto_strategy": true,
                "notifications": true,
                "simple_mode": false
            })
            .to_string(),
        )
        .unwrap();

        let state = AppManager::new(paths).get_state();
        assert!(state.zapret_on_boot);
        assert_eq!(state.mode, "off");
        assert_eq!(
            zapret_boot_decision(state.zapret_on_boot, "boot-1", None, true),
            BootDecision::Rise
        );
    }

    #[test]
    fn zapret_boot_decision_covers_disabled_suppressed_new_boot_and_missing_install() {
        let suppression = BootSuppression {
            boot_id: "boot-1".to_string(),
            manual_off: true,
        };

        assert_eq!(
            zapret_boot_decision(false, "boot-1", None, true),
            BootDecision::Disabled
        );
        assert_eq!(
            zapret_boot_decision(true, "boot-1", Some(&suppression), true),
            BootDecision::SuppressedManualOff
        );
        assert_eq!(
            zapret_boot_decision(true, "boot-2", Some(&suppression), true),
            BootDecision::Rise
        );
        assert_eq!(
            normalize_boot_suppression(Some(suppression.clone()), "boot-2"),
            None
        );
        assert_eq!(
            normalize_boot_suppression(Some(suppression.clone()), "boot-1"),
            Some(suppression)
        );
        assert_eq!(
            zapret_boot_decision(true, "boot-1", None, false),
            BootDecision::NotInstalled
        );
        assert_eq!(
            zapret_boot_retry_delays(),
            vec![
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(10),
                Duration::from_secs(20),
            ]
        );
    }

    #[tokio::test]
    async fn zapret_boot_manual_off_suppresses_same_boot_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let state = mgr.set_mode("off".to_string()).await.unwrap();
        let suppression = state
            .boot_suppression
            .clone()
            .expect("manual off must record boot suppression");
        assert!(suppression.manual_off);
        assert_eq!(suppression.boot_id, current_boot_id());

        let reloaded = AppManager::new(paths).get_state();
        assert_eq!(reloaded.boot_suppression, Some(suppression.clone()));
        assert_eq!(
            zapret_boot_decision(
                true,
                &suppression.boot_id,
                reloaded.boot_suppression.as_ref(),
                true,
            ),
            BootDecision::SuppressedManualOff
        );
    }

    #[test]
    fn vpn_boot_modes_respect_manual_stop_and_active_session() {
        let mut st = AppState::default();
        assert_eq!(vpn_startup_mode(&st, "boot"), None);
        st.startup_vpn_profile = "chosen".into();
        assert_eq!(vpn_startup_mode(&st, "boot"), Some("combined"));
        st.zapret_on_boot = false;
        assert_eq!(vpn_startup_mode(&st, "boot"), Some("vpn"));
        st.boot_suppression = Some(BootSuppression { boot_id: "boot".into(), manual_off: true });
        assert_eq!(vpn_startup_mode(&st, "boot"), None);
        assert_eq!(vpn_startup_mode(&st, "next"), Some("vpn"));
        st.mode = "zapret".into();
        assert_eq!(vpn_startup_mode(&st, "next"), None);
    }

    #[test]
    fn site_watch_and_startup_survive_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let selected = mgr.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles[0].id.clone();
        let id = "user-virustotal.com";
        mgr.update_settings(SettingsPatch {
            custom_domains: Some(vec!["virustotal.com".into()]),
            site_hosts: Some(HashMap::from([("virustotal.com".into(), vec!["api.virustotal.com".into()])])),
            monitored_services: Some(vec![id.into()]),
            startup_vpn_profile: Some(selected.clone()),
            ..Default::default()
        }).unwrap();
        mgr.update_settings(SettingsPatch {
            watchlist: Some(vec![WatchEntry {
                id: format!("catalog:{id}"), catalog_id: Some(id.into()), label: "VirusTotal".into(),
                url: "https://virustotal.com/".into(), pinned_route: None, excluded: false,
            }]),
            ..Default::default()
        }).unwrap();
        let st = AppManager::new(paths).get_state();
        assert_eq!(st.watchlist.len(), 1);
        assert_eq!(st.monitored_services, [id]);
        assert_eq!(st.startup_vpn_profile, selected);
        assert_eq!(st.catalog.iter().find(|c| c.id == id).unwrap().domains.len(), 3);
    }

    #[test]
    fn zapret_boot_disabling_setting_persists_and_cancels_rise() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.get_state().zapret_on_boot);

        let state = mgr
            .update_settings(SettingsPatch {
                zapret_on_boot: Some(false),
                ..Default::default()
            })
            .unwrap();
        assert!(!state.zapret_on_boot);
        assert_eq!(
            zapret_boot_decision(state.zapret_on_boot, "boot-1", None, true),
            BootDecision::Disabled
        );
        assert!(!AppManager::new(paths).get_state().zapret_on_boot);
    }

    #[tokio::test]
    async fn zapret_boot_missing_zapret_records_history_without_mode_change() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));

        let outcome = mgr.run_zapret_boot_rise_for_boot("boot-1", false).await;

        assert_eq!(outcome, BootDecision::NotInstalled);
        let state = mgr.get_state();
        assert_eq!(state.mode, "off");
        assert_eq!(
            state
                .history
                .iter()
                .filter(|entry| entry.event == "boot")
                .count(),
            1
        );
    }

    #[test]
    fn auto_fix_profile_choice_prefers_active_then_combined_then_last_then_single() {
        let profiles = vec![
            ("active".to_string(), "vless".to_string()),
            ("combined".to_string(), "trojan".to_string()),
            ("last".to_string(), "wireguard".to_string()),
        ];
        assert_eq!(
            choose_auto_fix_profile_id(Some("active"), Some("combined"), Some("last"), &profiles).as_deref(),
            Some("active")
        );
        let profiles = vec![
            ("active".to_string(), "amneziawg".to_string()),
            ("combined".to_string(), "trojan".to_string()),
            ("last".to_string(), "wireguard".to_string()),
        ];
        assert_eq!(
            choose_auto_fix_profile_id(Some("active"), Some("combined"), Some("last"), &profiles).as_deref(),
            Some("combined")
        );
        assert_eq!(
            choose_auto_fix_profile_id(None, None, Some("last"), &profiles).as_deref(),
            Some("last")
        );
        let single = vec![
            ("only".to_string(), "vless".to_string()),
            ("bad".to_string(), "amneziawg".to_string()),
        ];
        assert_eq!(choose_auto_fix_profile_id(None, None, None, &single).as_deref(), Some("only"));
        assert_eq!(choose_auto_fix_profile_id(None, None, None, &profiles), None);
    }

    #[test]
    fn auto_fix_vpn_disconnect_keeps_rule_and_backs_off() {
        assert_eq!(AUTO_FIX_COOLDOWN_SECS, 30 * 60);
        assert_eq!(AUTO_FIX_RECHECK_SECS, 6 * 60 * 60);
        let decision = SiteFixDecision {
            watch_id: "watch-1".into(),
            domain: "example.org".into(),
            route: Some("vpn".into()),
            status: "fixed".into(),
            next_recheck_at: Some(999),
            ..Default::default()
        };
        let first = mark_auto_fix_vpn_disconnected(decision, 1_000);
        assert_eq!(first.status, "degraded");
        assert_eq!(first.route.as_deref(), Some("vpn"));
        assert_eq!(first.retry_count, 1);
        assert_eq!(first.next_recheck_at, Some(1_060));
        let second = mark_auto_fix_vpn_disconnected(first, 1_060);
        assert_eq!(second.retry_count, 2);
        assert_eq!(second.next_recheck_at, Some(1_360));
    }

    #[tokio::test]
    async fn watch_only_repair_and_atomic_site_removal() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let domain = "example.org";
        let id = "catalog:user-example.org";
        let decision = SiteFixDecision { watch_id:id.into(), domain:domain.into(),
            status:"broken".into(), consecutive_failures:2, ..Default::default() };
        mgr.update_settings(SettingsPatch { custom_domains:Some(vec![domain.into()]), ..Default::default() }).unwrap();
        let mut st = mgr.get_state();
        st.site_fix_decisions = vec![decision.clone()];
        assert!(mgr.next_auto_fix_entry(&st).is_none());
        let entry = WatchEntry { id:id.into(), label:"Example".into(), url:"https://example.org/".into(),
            catalog_id: Some("user-example.org".into()), excluded:false, pinned_route:None };
        st.watchlist.push(entry.clone());
        st.site_fix_decisions.push(SiteFixDecision { watch_id:"catalog:youtube".into(), domain:"youtube.com".into(), ..decision.clone() });
        assert_eq!(mgr.next_auto_fix_entry(&st).unwrap().id, id);
        assert_eq!(collect_auto_fix_targets(&st, &entry, &decision).len(), 1);
        st.watchlist[0].excluded = true;
        assert!(mgr.next_auto_fix_entry(&st).is_none());
        mgr.save_watchlist(vec![entry.clone()]).await.unwrap();
        std::fs::remove_file(&paths.state_file).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        assert!(mgr.save_watchlist_and_remove(vec![], vec![domain.into()]).await.is_err());
        assert_eq!(mgr.get_state().watchlist.len(), 1);
        assert_eq!(mgr.get_state().custom_domains, [domain]);
        assert!(platform::read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user.txt")).contains(&domain.to_owned()));
        std::fs::remove_dir(&paths.state_file).unwrap();
        mgr.save_watchlist_and_remove(vec![], vec![domain.into()]).await.unwrap();
        assert!(mgr.auto_fix_site(&entry).await.is_err());
        let restored = AppManager::new(paths).get_state();
        assert!(restored.watchlist.is_empty() && restored.custom_domains.is_empty());
        assert!(!restored.catalog.iter().any(|c| c.id=="user-example.org"));
    }

    #[tokio::test]
    async fn auto_fix_vpn_only_records_combined_offer_without_switching() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let entry = WatchEntry {
            id: "watch-1".into(),
            label: "Example".into(),
            url: "https://example.org/".into(),
            catalog_id: None,
            pinned_route: None,
            excluded: false,
        };
        mgr.mutate_and_persist(|st| {
            st.mode = "vpn".into();
            st.watchlist = vec![entry.clone()];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: entry.id.clone(),
                domain: "example.org".into(),
                status: "broken".into(),
                consecutive_failures: 2,
                ..Default::default()
            }];
        })
        .unwrap();
        let outcome = mgr.auto_fix_site(&entry).await.unwrap();
        assert_eq!(outcome.status, "offered");
        let state = mgr.get_state();
        assert_eq!(state.mode, "vpn");
        assert_eq!(state.site_fix_decisions[0].status, "offered");
        assert_eq!(state.site_fix_decisions[0].route.as_deref(), Some("vpn"));
    }

    #[tokio::test]
    async fn auto_fix_manual_off_this_boot_blocks_repair() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let entry = WatchEntry {
            id: "watch-1".into(),
            label: "Example".into(),
            url: "https://example.org/".into(),
            catalog_id: None,
            pinned_route: None,
            excluded: false,
        };
        mgr.mutate_and_persist(|st| {
            st.mode = "zapret".into();
            st.boot_suppression = Some(BootSuppression {
                boot_id: current_boot_id(),
                manual_off: true,
            });
            st.watchlist = vec![entry.clone()];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: entry.id.clone(),
                domain: "example.org".into(),
                status: "broken".into(),
                consecutive_failures: 2,
                ..Default::default()
            }];
        })
        .unwrap();
        let outcome = mgr.auto_fix_site(&entry).await.unwrap();
        assert_eq!(outcome.status, "blocked_manual_off");
        assert_eq!(mgr.get_state().site_fix_decisions[0].status, "broken");
    }

    #[tokio::test]
    async fn auto_fix_rollback_pins_only_that_domain_with_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.mutate_and_persist(|st| {
            st.mode = "off".into();
            st.auto_fix_sites = true;
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "example.org".into(),
                route: "vpn".into(),
                source: "auto_fix".into(),
            }];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: "watch-1".into(),
                domain: "example.org".into(),
                route: Some("vpn".into()),
                source: "auto_fix".into(),
                status: "fixed".into(),
                strategy_id: Some("s2".into()),
                profile_id: Some("p1".into()),
                manual_pin: false,
                retry_count: 0,
                ..Default::default()
            }];
        })
        .unwrap();
        mgr.rollback_site_fix("watch-1").await.unwrap();
        let state = mgr.get_state();
        assert!(state.auto_fix_sites);
        assert!(state.domain_rules.is_empty());
        assert_eq!(state.site_fix_decisions[0].status, "cooldown");
        assert!(state.site_fix_decisions[0].manual_pin);
        assert!(state.site_fix_decisions[0].cooldown_until.unwrap() >= now_unix_secs() + 1_700);
    }

    #[test]
    fn watchlist_auto_fix_defaults_persist_and_backup_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.get_state().auto_fix_sites);

        let state = mgr
            .update_settings(SettingsPatch {
                auto_fix_sites: Some(false),
                watchlist: Some(vec![
                    WatchEntry {
                        url: "example.com/path".to_string(),
                        ..Default::default()
                    },
                    WatchEntry {
                        catalog_id: Some("youtube".to_string()),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            })
            .unwrap();
        assert!(!state.auto_fix_sites);
        assert_eq!(state.watchlist.len(), 2);

        let duplicate = mgr.update_settings(SettingsPatch {
            auto_fix_sites: Some(true),
            watchlist: Some(vec![
                WatchEntry {
                    url: "example.com/path".to_string(),
                    ..Default::default()
                },
                WatchEntry {
                    url: "https://example.com/path".to_string(),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        });
        assert!(duplicate.is_err());
        assert!(!mgr.get_state().auto_fix_sites);
        assert_eq!(mgr.get_state().watchlist.len(), 2);

        let invalid = mgr.update_settings(SettingsPatch {
            watchlist: Some(vec![WatchEntry {
                url: "ftp://example.net/".to_string(),
                ..Default::default()
            }]),
            ..Default::default()
        });
        assert!(invalid.is_err());
        assert_eq!(mgr.get_state().watchlist.len(), 2);
        assert!(state
            .watchlist
            .iter()
            .any(|entry| entry.url == "https://example.com/path"));
        assert!(state
            .watchlist
            .iter()
            .any(|entry| entry.id == "catalog:youtube"));

        mgr.mutate_and_persist(|st| {
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: "catalog:youtube".to_string(),
                domain: "YouTube.COM.".to_string(),
                route: Some("vpn".to_string()),
                source: "auto_fix".to_string(),
                reason: "TLS reset".to_string(),
                status: "broken".to_string(),
                consecutive_failures: 2,
                ..Default::default()
            }];
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "*.Example.org".to_string(),
                route: "vpn".to_string(),
                source: "auto_fix".to_string(),
            }];
        })
        .unwrap();

        let reloaded = AppManager::new(paths).get_state();
        assert!(!reloaded.auto_fix_sites);
        assert_eq!(reloaded.watchlist.len(), 2);
        assert_eq!(reloaded.site_fix_decisions[0].domain, "youtube.com");
        assert_eq!(reloaded.domain_rules[0].domain_suffix, "example.org");

        let blob = mgr
            .export_encrypted_backup("watchlist-test-passphrase".to_string())
            .unwrap();
        let restored_dir = tempfile::tempdir().unwrap();
        let restored_mgr = AppManager::new(test_paths(restored_dir.path()));
        let restored = restored_mgr
            .import_encrypted_backup(blob, "watchlist-test-passphrase".to_string())
            .unwrap();
        assert!(!restored.auto_fix_sites);
        assert_eq!(restored.watchlist.len(), 2);
        assert_eq!(restored.site_fix_decisions.len(), 1);
        assert_eq!(restored.domain_rules.len(), 1);
    }

    #[test]
    fn site_recheck_threshold_and_accelerated_schedule() {
        let mut state = AppState {
            check_interval_minutes: 60,
            ..Default::default()
        };
        let control = ProbeResult {
            service_id: "control".to_string(),
            ok: true,
            status: Some(204),
            ..Default::default()
        };
        let failed = ProbeResult {
            service_id: "watch:test".to_string(),
            url: "https://example.com/".to_string(),
            ok: false,
            failure_stage: "tls".to_string(),
            error: "connection reset".to_string(),
            ..Default::default()
        };
        let observation = |results: Vec<ProbeResult>| SiteObservation {
            watch_id: "watch:test".to_string(),
            domain: "example.com".to_string(),
            results,
            control: control.clone(),
        };

        assert!(apply_site_observations(
            &mut state,
            vec![observation(vec![failed.clone()])],
            1_000,
        ));
        assert_eq!(state.site_fix_decisions[0].status, "degraded");
        assert_eq!(state.site_fix_decisions[0].consecutive_failures, 1);
        assert_eq!(state.site_fix_decisions[0].next_recheck_at, Some(1_060));

        assert!(apply_site_observations(
            &mut state,
            vec![observation(vec![failed])],
            1_060,
        ));
        assert_eq!(state.site_fix_decisions[0].status, "broken");
        assert_eq!(state.site_fix_decisions[0].consecutive_failures, 2);
        assert_eq!(state.site_fix_decisions[0].next_recheck_at, Some(1_120));

        let plain = ProbeResult {
            service_id: "watch:test".to_string(),
            url: "https://example.com/".to_string(),
            ok: true,
            status: Some(404),
            ms: 120,
            ..Default::default()
        };
        assert!(!apply_site_observations(
            &mut state,
            vec![observation(vec![plain])],
            1_120,
        ));
        assert_eq!(state.site_fix_decisions[0].status, "inconclusive");
        assert_eq!(state.site_fix_decisions[0].consecutive_failures, 0);
        assert_eq!(state.site_fix_decisions[0].next_recheck_at, Some(4_720));
        assert_eq!(site_next_check_at(1_000, 60, true), 1_060);
        assert_eq!(site_next_check_at(1_000, 60, false), 4_600);
    }

    #[tokio::test]
    async fn tele2drive_bridge_defaults_true_and_patch_persists() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.get_state().tg_proxy.settings.tele2drive_bridge);

        let state = mgr
            .update_tg_proxy_settings(TgProxySettingsPatch {
                tele2drive_bridge: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!state.tg_proxy.settings.tele2drive_bridge);
        assert_eq!(state.tg_proxy.tele2drive.state, "off");
        assert!(!AppManager::new(paths)
            .get_state()
            .tg_proxy
            .settings
            .tele2drive_bridge);
    }

    #[test]
    fn ui_prefs_failed_write_does_not_publish_or_replay_patch() {
        let temp = tempfile::tempdir().unwrap();
        let paths = test_paths(temp.path());
        let manager = AppManager::new(paths.clone());
        let update = |lang: &str| manager.update_ui_prefs(UiPrefsPatch {
            language: Some(lang.into()), ..Default::default()
        });
        let saved = update("ru").unwrap();
        let mut events = manager.subscribe();
        // Keep the genuine file intact; a directory cannot be replaced by a staged file.
        let backup = temp.path().join("unchanged-state.json");
        std::fs::rename(&paths.state_file, &backup).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        assert!(update("en").is_err());
        std::fs::remove_dir(&paths.state_file).unwrap();
        std::fs::rename(backup, &paths.state_file).unwrap();

        let after = manager.get_state();
        assert_eq!(after.ui_prefs.language, saved.ui_prefs.language);
        assert_eq!(after.revision, saved.revision);
        assert!(matches!(events.try_recv(), Err(tokio::sync::broadcast::error::TryRecvError::Empty)));
        manager.update_ui_prefs(UiPrefsPatch { theme_mode: Some("dark".into()), ..Default::default() }).unwrap();
        let restored = AppManager::new(paths).get_state();
        assert_eq!(restored.ui_prefs.language, "ru");
        assert_eq!(restored.ui_prefs.theme_mode, "dark");
    }

    #[test]
    fn ui_prefs_concurrent_updates_keep_both_successful_changes() {
        let temp = tempfile::tempdir().unwrap();
        let paths = test_paths(temp.path());
        let manager = AppManager::new(paths.clone());
        let initial_revision = manager.get_state().revision;
        let gate = std::sync::Barrier::new(2);
        std::thread::scope(|group| {
            group.spawn(|| {
                gate.wait();
                manager.update_ui_prefs(UiPrefsPatch { language: Some("en".into()), ..Default::default() }).unwrap();
            });
            gate.wait();
            manager.update_ui_prefs(UiPrefsPatch { theme_mode: Some("dark".into()), ..Default::default() }).unwrap();
        });
        let snap = manager.get_state();
        assert_eq!(snap.revision, initial_revision + 2);
        let restored = AppManager::new(paths).get_state();
        assert_eq!(restored.ui_prefs.language, "en");
        assert_eq!(restored.ui_prefs.theme_mode, "dark");
    }

    #[test]
    fn language_migrates_without_changing_system_theme() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        assert_eq!(manager.get_state().ui_prefs.language, "ru");
        for (old, expected) in [("en", "en"), ("auto", "ru"), ("uk", "ru"), ("de", "ru"), ("es", "ru")] {
            manager.mutate_and_persist(|s| s.ui_prefs.language = old.into()).unwrap();
            let reloaded = AppManager::new(paths.clone()).get_state();
            assert_eq!(reloaded.ui_prefs.language, expected);
            assert_eq!(reloaded.ui_prefs.theme_mode, "auto");
        }
        let set = |lang: &str| manager.update_ui_prefs(UiPrefsPatch {
            language: Some(lang.into()), ..Default::default()
        });
        assert_eq!(set("en").unwrap().ui_prefs.language, "en");
        assert!(set("auto").is_err());
        assert_eq!(manager.get_state().ui_prefs.language, "en");
    }

    #[test]
    fn reactive_auto_check_toggle_updates_next_check_revision_and_event() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = AppManager::new(test_paths(dir.path()));
        let mut rx = mgr.subscribe();

        let initial = mgr.get_state();
        assert!(initial.auto_check);
        assert!(initial.next_check_at.is_some());

        // Disable auto_check -> next_check_at becomes None immediately & emits StateChanged.
        let disabled = mgr
            .update_settings(SettingsPatch {
                auto_check: Some(false),
                ..Default::default()
            })
            .expect("disable auto_check");
        assert!(!disabled.auto_check);
        assert_eq!(disabled.next_check_at, None);
        assert!(disabled.revision > initial.revision);

        let ev1 = rx.try_recv().expect("expected StateChanged event on disable");
        match ev1 {
            AppEvent::StateChanged(s) => {
                assert!(!s.auto_check);
                assert_eq!(s.next_check_at, None);
                assert_eq!(s.revision, disabled.revision);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // Re-enable auto_check -> next_check_at becomes Some(...) immediately & emits StateChanged.
        let enabled = mgr
            .update_settings(SettingsPatch {
                auto_check: Some(true),
                ..Default::default()
            })
            .expect("enable auto_check");
        assert!(enabled.auto_check);
        assert!(enabled.next_check_at.is_some());
        assert!(enabled.revision > disabled.revision);

        let ev2 = rx.try_recv().expect("expected StateChanged event on enable");
        match ev2 {
            AppEvent::StateChanged(s) => {
                assert!(s.auto_check);
                assert!(s.next_check_at.is_some());
                assert_eq!(s.revision, enabled.revision);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn check_interval_clamping_and_persistence_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let low = mgr
            .update_settings(SettingsPatch {
                check_interval_minutes: Some(1),
                ..Default::default()
            })
            .expect("clamp low");
        assert_eq!(low.check_interval_minutes, 5);

        let high = mgr
            .update_settings(SettingsPatch {
                check_interval_minutes: Some(9999),
                ..Default::default()
            })
            .expect("clamp high");
        assert_eq!(high.check_interval_minutes, 1440);

        let custom = mgr
            .update_settings(SettingsPatch {
                auto_check: Some(false),
                check_interval_minutes: Some(45),
                notifications: Some(false),
                ..Default::default()
            })
            .expect("save settings");
        assert_eq!(custom.check_interval_minutes, 45);
        assert!(!custom.auto_check);
        assert!(!custom.notifications);

        // Reload a fresh AppManager from the same paths and verify persistence.
        let reloaded = AppManager::new(paths);
        let st = reloaded.get_state();
        assert_eq!(st.check_interval_minutes, 45);
        assert!(!st.auto_check);
        assert_eq!(st.next_check_at, None);
        assert!(!st.notifications);
    }

    #[tokio::test]
    async fn combined_unified_migrates_once_and_preserves_direct_rules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        let raw=serde_json::json!({
            "rules":[{"process":"browser","route":"direct"},{"process":"game","route":"direct"}],
            "combined_rules":[{"process":"browser","route":"vpn"}]
        });
        std::fs::write(&paths.state_file,raw.to_string()).unwrap();
        let mgr=AppManager::new(paths.clone());
        let st=mgr.get_state();
        assert_eq!(st.combined_rules.len(),2);
        assert_eq!(st.combined_rules[0].route,"vpn");
        let (fallback,rules,_domains)=crate::combined::effective("zapret","vpn",&st.combined_rules,&st.domain_rules);
        assert_eq!(fallback,"zapret");
        assert_eq!(rules[0].route,"zapret");
        assert_eq!(rules[1].route,"direct");
        mgr.save_combined_rules(vec![],"direct".into()).await.unwrap();
        let reloaded=AppManager::new(paths).get_state();
        assert!(reloaded.combined_rules.is_empty());
        assert_eq!(reloaded.combined_default_route,"direct");
    }

    #[tokio::test]
    async fn combined_policy_validates_before_replacing_rules() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let rule = |process: &str, route: &str| AppRouteRule { process: process.into(), route: route.into() };
        let saved = mgr.save_combined_rules(vec![rule(" browser ", "vpn")], "zapret".into()).await.unwrap();
        assert_eq!(saved.combined_rules[0].process, "browser");
        for bad in [vec![rule("bad\nname", "vpn")], vec![rule("app", "unknown")],
                    vec![rule("x", "vpn"), rule("x", "zapret")], vec![rule("bin/chat", "vpn")]] {
            assert!(mgr.save_combined_rules(bad, "zapret".into()).await.is_err());
        }
        assert!(mgr.save_combined_rules(vec![], "unknown".into()).await.is_err());
        let again = AppManager::new(test_paths(dir.path())).get_state();
        assert_eq!(again.combined_rules, saved.combined_rules);
        assert!(again.rules.is_empty());
    }

    #[test]
    fn combined_policy_loads_separately_and_never_resumes_a_stale_connection() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        std::fs::write(&paths.state_file, serde_json::json!({
            "mode": "combined", "active_profile": "stale",
            "combined_default_route": "zapret",
            "combined_rules": [{"process":"browser.exe", "route":"vpn"}],
            "rules": [{"process":"steam.exe", "route":"direct"}],
            "default_route":"vpn"
        }).to_string()).unwrap();
        let state = serde_json::to_value(AppManager::new(paths).get_state()).unwrap();
        assert_eq!(state["combined_rules"][0]["route"], "vpn");
        assert_eq!(state["combined_default_route"], "zapret");
        assert_eq!(state["default_route"], "vpn");
        assert_eq!(state["rules"][0]["route"], "direct");
        assert_eq!(state["mode"], "off");
        assert!(state["active_profile"].is_null());
    }

    #[tokio::test]
    async fn combined_backup_preserves_profiles_and_reports_foreign_paths() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let peer = vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab",None).unwrap().0.remove(0);
        let foreign = if cfg!(windows) { "/usr/bin/firefox" } else { r"C:\Apps\Chat.exe" };
        let payload = serde_json::json!({
            "schema": 1, "combined_rules":[{"process":foreign,"route":"vpn"}, {"process":"editor","route":"vpn"}],
            "combined_default_route":"zapret","combined_profile":peer.id,"profiles":[peer],
        });
        let blob = base64::engine::general_purpose::STANDARD.encode(vpn::encrypt_backup(&payload,"test-passphrase-fixture").unwrap());
        let st = mgr.import_encrypted_backup(blob, "test-passphrase-fixture".into()).unwrap();
        assert_eq!(st.profiles.len(),1);
        assert_eq!(st.combined_profile.as_deref(),Some(st.profiles[0].id.as_str()));
        assert_eq!(st.combined_rules.len(),1);
        assert_eq!(st.combined_rules[0].process,"editor");
        assert!(st.history[0].detail.contains("skipped 1"));
    }

    #[tokio::test]
    async fn combined_checks_clear_dead_session_while_holding_operation_lock() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.busy = "check".into();
        });
        let _op = mgr.op_lock.lock().await;
        assert!(mgr.probe_while_locked(&[]).await.is_err());
        let st = mgr.get_state();
        assert_eq!(st.mode, "off");
        assert!(st.busy.is_empty() && !st.zapret_active);
    }

    #[tokio::test]
    async fn run_check_clears_busy_when_combined_session_exits() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.catalog.clear();
            st.monitored_services.clear();
        });
        assert!(mgr.run_check(None, false).await.is_err());
        let st = mgr.get_state();
        assert_eq!(st.mode, "off");
        assert!(st.busy.is_empty(), "busy flag must be cleared on run_check error");
    }

    #[tokio::test]
    async fn run_check_with_empty_catalog_completes_without_sticking_busy() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.catalog.clear();
            st.monitored_services.clear();
            st.auto_fix_sites = false;
        });
        let st = mgr.run_check(None, false).await.unwrap();
        assert!(st.busy.is_empty());
        assert!(st.checked_at.is_some());
    }

    #[tokio::test]
    async fn combined_rejects_scans_without_isolated_listener() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.strategies.clear();
            st.catalog.clear();
            st.monitored_services.clear();
        });
        for quick in [true, false] {
            assert!(matches!(mgr.run_failover(None, false, quick).await, Err(ZhubError::Busy(_))));
        }
        assert!(!mgr.get_state().scan.running);
    }

    #[tokio::test]
    async fn encrypted_backup_export_import_roundtrip() {
        let dir1 = tempfile::tempdir().expect("tempdir1");
        let mgr1 = AppManager::new(test_paths(dir1.path()));

        mgr1.update_settings(SettingsPatch {
            auto_check: Some(false),
            check_interval_minutes: Some(30),
            custom_domains: Some(vec!["example.org".to_string(), "sub.example.net".to_string()]),
            ..Default::default()
        })
        .expect("update settings");

        mgr1.save_app_rules(
            vec![
                AppRouteRule {
                    process: "firefox.exe".to_string(),
                    route: "vpn".to_string(),
                },
                AppRouteRule {
                    process: "steam.exe".to_string(),
                    route: "direct".to_string(),
                },
            ],
            "direct".to_string(),
        )
        .expect("save rules");

        mgr1.save_combined_rules(vec![AppRouteRule {
            process: "chat".into(), route: "zapret".into()
        }], "vpn".into()).await.unwrap();
        let blob = mgr1
            .export_encrypted_backup("strong-test-passphrase".to_string())
            .expect("export backup");
        assert!(!blob.is_empty());

        let dir2 = tempfile::tempdir().expect("tempdir2");
        let mgr2 = AppManager::new(test_paths(dir2.path()));
        let restored = mgr2
            .import_encrypted_backup(blob, "strong-test-passphrase".to_string())
            .expect("import backup");

        assert!(!restored.auto_check);
        assert_eq!(restored.check_interval_minutes, 30);
        assert_eq!(restored.default_route, "direct");
        assert_eq!(restored.combined_default_route, "vpn");
        assert_eq!(restored.combined_rules[0].route, "zapret");
        assert_eq!(restored.rules.len(), 2);
        assert_eq!(restored.rules[0].process, "firefox.exe");
        assert_eq!(restored.rules[1].route, "direct");
        assert_eq!(
            restored.custom_domains,
            vec!["example.org".to_string(), "sub.example.net".to_string()]
        );
    }

    #[test]
    fn legacy_python_v2_state_migration_extracts_secrets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        paths.ensure_dirs().expect("ensure dirs");

        let legacy_json = serde_json::json!({
            "auto": false,
            "check_interval_minutes": 15,
            "services": ["youtube", "discord"],
            "favorites": ["alt-1"],
            "profiles": [
                {
                    "id": "0123456789abcdef0123456789abcdef",
                    "name": "Legacy VLESS",
                    "kind": "vless",
                    "outbound": {
                        "type": "vless",
                        "server": "vpn.example.com",
                        "server_port": 443,
                        "uuid": "secret-uuid-value"
                    }
                }
            ]
        });
        std::fs::write(
            &paths.state_file,
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let mgr = AppManager::new(paths.clone());
        let st = mgr.get_state();
        assert!(!st.auto_check);
        assert_eq!(st.check_interval_minutes, 15);
        assert_eq!(st.monitored_services, vec!["youtube", "discord"]);
        assert_eq!(st.favorite_strategies, vec!["alt-1"]);
        assert_eq!(st.profiles.len(), 1);
        assert_eq!(st.profiles[0].server, "vpn.example.com");
        assert_eq!(st.profiles[0].port, Some(443));

        // Secrets file should now exist, and rewritten state.json must NOT contain the secret UUID.
        assert!(paths.secrets_file.is_file());
        let rewritten_state = std::fs::read_to_string(&paths.state_file).unwrap();
        assert!(!rewritten_state.contains("secret-uuid-value"));
        let _ = PathBuf::from(&paths.state_file);
    }

    #[tokio::test]
    async fn import_and_export_strategy_roundtrip() {
        let dir1 = tempfile::tempdir().expect("tempdir1");
        let mgr1 = AppManager::new(test_paths(dir1.path()));

        let bat = r#"@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443 ^
--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-fake-tls="%BIN%tls_clienthello_www_google_com.bin"
"#;

        let st = mgr1
            .import_strategy("YouTube ALT (9)".to_string(), bat.to_string(), false)
            .await
            .expect("import bat strategy");

        assert!(
            st.strategies.iter().any(|s| s.id == "custom-youtube-alt-9"),
            "expected custom-youtube-alt-9 in strategies"
        );
        assert!(st
            .history
            .iter()
            .any(|h| h.detail.contains("custom-youtube-alt-9")));

        let link = mgr1
            .export_strategy_link("custom-youtube-alt-9".to_string())
            .expect("export link");
        assert!(link.starts_with("zhub://strategy/"));

        let dir2 = tempfile::tempdir().expect("tempdir2");
        let mgr2 = AppManager::new(test_paths(dir2.path()));
        let st2 = mgr2
            .import_strategy(String::new(), link, false)
            .await
            .expect("re-import strategy link");

        let imported = st2
            .strategies
            .iter()
            .find(|s| s.custom)
            .expect("expected imported custom strategy");
        let cfg1 = mgr1
            .get_zapret_config(Some("custom-youtube-alt-9".to_string()))
            .expect("cfg1");
        let cfg2 = mgr2
            .get_zapret_config(Some(imported.id.clone()))
            .expect("cfg2");
        assert_eq!(cfg1.config, cfg2.config);
    }

    #[test]
    fn stability_history_cap_and_persistence_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let snapshot = mgr
            .mutate_and_persist(|st| {
                st.mode = "zapret".to_string();
                st.active_strategy = "alt-1".to_string();
                for i in 0..300u32 {
                    push_stability_sample(st, i % 5, 4, 20 + i);
                }
            })
            .expect("persist stability samples");

        assert_eq!(snapshot.stability_history.len(), MAX_STABILITY_SAMPLES);
        // Oldest 12 (0..12) should have been trimmed; first remaining sample has avg_ms == 20 + 12 = 32
        assert_eq!(snapshot.stability_history.first().unwrap().avg_ms, 32);
        assert_eq!(snapshot.stability_history.last().unwrap().avg_ms, 319);
        assert_eq!(snapshot.stability_history.last().unwrap().strategy, "alt-1");

        // Reload fresh AppManager and verify all 288 samples persisted
        let reloaded = AppManager::new(paths);
        let st = reloaded.get_state();
        assert_eq!(st.stability_history.len(), MAX_STABILITY_SAMPLES);
        assert_eq!(st.stability_history.first().unwrap().avg_ms, 32);
        assert_eq!(st.stability_history.last().unwrap().avg_ms, 319);
    }

    #[tokio::test]
    async fn dual_engine_switching_persistence_and_z2_strategy_import() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let initial = mgr.get_state();
        assert_eq!(initial.zapret_engine, "zapret2");
        assert_eq!(initial.zapret_install.engine, "zapret2");
        let initial_strat = initial
            .strategies
            .iter()
            .find(|s| s.id == initial.active_strategy)
            .expect("initial active strategy");
        assert_eq!(initial_strat.engine, "zapret2");
        assert_eq!(initial_strat.name, "Flowseal: general (ALT6)");
        assert!(paths.lua_dir.join("blobs.lua").is_file());
        assert!(paths.lists_dir.join("list-general-user.txt").is_file());

        // Reject invalid engine name
        assert!(mgr
            .update_settings(SettingsPatch {
                zapret_engine: Some("zapret3".to_string()),
                ..Default::default()
            })
            .is_err());

        // Switch to zapret1 -> active_strategy auto-switches to a v1 strategy & persists
        let switched_v1 = mgr
            .update_settings(SettingsPatch {
                zapret_engine: Some("zapret1".to_string()),
                ..Default::default()
            })
            .expect("switch to zapret1");
        assert_eq!(switched_v1.zapret_engine, "zapret1");
        assert_eq!(switched_v1.zapret_install.engine, "zapret1");
        let v1_strat = switched_v1
            .strategies
            .iter()
            .find(|s| s.id == switched_v1.active_strategy)
            .expect("v1 active strategy");
        assert_eq!(v1_strat.engine, "zapret1");
        assert!(switched_v1
            .history
            .iter()
            .any(|h| h.detail == "Switched DPI engine to zapret1"));

        // Reload persists zapret1 choice
        let reloaded = AppManager::new(paths.clone());
        assert_eq!(reloaded.get_state().zapret_engine, "zapret1");

        // Import a Flowseal 2.0 .bat preset -> saved as .z2 with engine = "zapret2"
        let alt6_raw = catalog::read_strategy_text(&initial.active_strategy, None).unwrap();
        let after_import = reloaded
            .import_strategy("My Flowseal V2".to_string(), alt6_raw, false)
            .await
            .expect("import Flowseal v2");
        let custom_v2 = after_import
            .strategies
            .iter()
            .find(|s| s.id == "custom-my-flowseal-v2")
            .expect("imported z2 strategy");
        assert_eq!(custom_v2.engine, "zapret2");
        assert!(paths
            .custom_strategies_dir
            .join("my-flowseal-v2.z2")
            .is_file());

        // Delete custom z2 strategy cleanly
        let after_del = reloaded
            .delete_custom_strategy("custom-my-flowseal-v2".to_string())
            .expect("delete custom z2");
        assert!(!after_del
            .strategies
            .iter()
            .any(|s| s.id == "custom-my-flowseal-v2"));
    }

    #[tokio::test]
    async fn faceit_mutual_exclusion_custom_ips_and_game_scenarios() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        // 1. FACEIT mutual exclusion
        let st1 = mgr
            .apply_game_fix("faceit_eu_bypass".to_string(), true, true)
            .await
            .expect("enable faceit_eu_bypass");
        assert!(st1
            .game_settings
            .enabled_fixes
            .contains(&"faceit_eu_bypass".to_string()));
        assert!(!st1
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));
        assert_eq!(st1.game_settings.ipset_mode, "any");

        let st2 = mgr
            .apply_game_fix("faceit_steam_exclude".to_string(), true, true)
            .await
            .expect("enable faceit_steam_exclude");
        assert!(st2
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));
        assert!(!st2
            .game_settings
            .enabled_fixes
            .contains(&"faceit_eu_bypass".to_string()));
        assert_eq!(st2.game_settings.ipset_mode, "none");

        // 2. Custom game IPs: adding bypass IP while ipset_mode == "none" switches to "loaded"
        let st3 = mgr
            .add_custom_game_ip(
                "connect 51.38.1.2:27015; password abc".to_string(),
                "bypass".to_string(),
            )
            .await
            .expect("add bypass IP");
        assert_eq!(st3.game_settings.ipset_mode, "loaded");
        assert_eq!(
            st3.game_settings.custom_game_ips,
            vec!["51.38.1.2/32".to_string()]
        );
        let ipset_all = std::fs::read_to_string(paths.lists_dir.join("ipset-all.txt")).unwrap();
        assert!(ipset_all.contains("51.38.1.2/32"));

        let st4 = mgr
            .add_custom_game_ip("192.0.2.55".to_string(), "exclude".to_string())
            .await
            .expect("add exclude IP");
        assert_eq!(
            st4.game_settings.custom_game_exclude_ips,
            vec!["192.0.2.55/32".to_string()]
        );
        let ipset_excl =
            std::fs::read_to_string(paths.lists_dir.join("ipset-exclude-user.txt")).unwrap();
        assert_eq!(ipset_excl.trim(), "192.0.2.55/32");

        let st5 = mgr
            .remove_custom_game_ip("51.38.1.2/32".to_string(), "bypass".to_string())
            .await
            .expect("remove bypass IP");
        assert!(st5.game_settings.custom_game_ips.is_empty());

        let st6 = mgr
            .remove_custom_game_ip("192.0.2.55/32".to_string(), "exclude".to_string())
            .await
            .expect("remove exclude IP");
        assert!(st6.game_settings.custom_game_exclude_ips.is_empty());
        let ipset_excl_after =
            std::fs::read_to_string(paths.lists_dir.join("ipset-exclude-user.txt")).unwrap();
        assert_eq!(ipset_excl_after.trim(), "203.0.113.113/32");

        // 3. All 4 scenarios
        assert!(mgr
            .apply_game_scenario("invalid_scenario".to_string())
            .await
            .is_err());

        let s_faceit = mgr
            .apply_game_scenario("faceit_eu".to_string())
            .await
            .expect("faceit_eu scenario");
        assert_eq!(s_faceit.game_settings.game_filter_mode, "udp");
        assert_eq!(
            s_faceit.game_settings.game_filter_udp_ports,
            "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535"
        );
        assert_eq!(s_faceit.game_settings.ipset_mode, "any");
        assert_eq!(
            s_faceit.game_settings.active_game_udp_fake,
            "quic_initial_4pda_to.bin"
        );
        assert!(s_faceit
            .game_settings
            .enabled_fixes
            .contains(&"faceit_eu_bypass".to_string()));
        assert!(!s_faceit
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));

        let s_games = mgr
            .apply_game_scenario("games_bypass".to_string())
            .await
            .expect("games_bypass scenario");
        assert_eq!(s_games.game_settings.game_filter_mode, "all");
        assert_eq!(s_games.game_settings.game_filter_tcp_ports, "1024-65535");
        assert_eq!(s_games.game_settings.game_filter_udp_ports, "1024-65535");
        assert_eq!(s_games.game_settings.ipset_mode, "loaded");
        for req_fix in [
            "cloudflare_aws_games",
            "league_riot_fix",
            "roblox_bypass",
            "discord_voice_fix",
            "warframe_dbd_ubisoft",
        ] {
            assert!(
                s_games
                    .game_settings
                    .enabled_fixes
                    .contains(&req_fix.to_string()),
                "missing {req_fix} in games_bypass scenario"
            );
        }

        let s_low = mgr
            .apply_game_scenario("low_ping".to_string())
            .await
            .expect("low_ping scenario");
        assert_eq!(s_low.game_settings.game_filter_mode, "disabled");
        assert_eq!(s_low.game_settings.ipset_mode, "none");
        assert_eq!(
            s_low.game_settings.enabled_fixes,
            vec![
                "faceit_steam_exclude".to_string(),
                "valorant_lowping".to_string()
            ]
        );

        let s_all = mgr
            .apply_game_scenario("all_games".to_string())
            .await
            .expect("all_games scenario");
        assert_eq!(s_all.game_settings.game_filter_mode, "all");
        assert_eq!(s_all.game_settings.game_filter_tcp_ports, "1024-65535");
        assert_eq!(
            s_all.game_settings.game_filter_udp_ports,
            "88,1024-2407,2409-4499,4502-19293,19345-49999,50101-65535"
        );
        assert_eq!(s_all.game_settings.ipset_mode, "loaded");
        assert_eq!(
            s_all.game_settings.active_game_udp_fake,
            "quic_initial_4pda_to.bin"
        );
        assert_eq!(s_all.game_settings.active_discord_udp_fake, "stun.bin");
        assert!(!s_all
            .game_settings
            .enabled_fixes
            .contains(&"faceit_steam_exclude".to_string()));
        assert!(!s_all
            .game_settings
            .enabled_fixes
            .contains(&"valorant_lowping".to_string()));
        for req_fix in [
            "faceit_eu_bypass",
            "cloudflare_aws_games",
            "league_riot_fix",
            "roblox_bypass",
            "discord_voice_fix",
            "warframe_dbd_ubisoft",
        ] {
            assert!(
                s_all
                    .game_settings
                    .enabled_fixes
                    .contains(&req_fix.to_string()),
                "missing {req_fix} in all_games scenario"
            );
        }

        let s_norm = mgr
            .apply_game_scenario("normal".to_string())
            .await
            .expect("normal scenario");
        assert_eq!(s_norm.game_settings.game_filter_mode, "disabled");
        assert_eq!(s_norm.game_settings.ipset_mode, "none");
        assert!(s_norm.game_settings.enabled_fixes.is_empty());
        assert_eq!(s_norm.game_settings.active_discord_udp_fake, "ACTIVE_DISCORD_UDP.bin");
        assert_eq!(s_norm.game_settings.youtube_ws_mode, "disabled");
        assert_eq!(
            s_norm.game_settings.active_game_udp_fake,
            "ACTIVE_GAME_UDP.bin"
        );
        let restored = std::fs::read(paths.fake_dir.join("ACTIVE_GAME_UDP.bin")).unwrap();
        let embedded = crate::catalog::read_fake_bin("ACTIVE_GAME_UDP.bin").unwrap();
        assert_eq!(restored.as_slice(), embedded);
    }

    #[tokio::test]
    async fn apply_game_fix_never_downgrades_bypass_or_breaks_active_bypass_on_exclude() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = AppManager::new(test_paths(dir.path()));

        // Start with roblox_bypass (game_filter_mode = "all", ipset_mode = "loaded")
        let s1 = mgr
            .apply_game_fix("roblox_bypass".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s1.game_settings.game_filter_mode, "all");
        assert_eq!(s1.game_settings.ipset_mode, "loaded");

        // Adding faceit_eu_bypass (recommends udp + any) must KEEP "all" and UPGRADE ipset to "any"
        let s2 = mgr
            .apply_game_fix("faceit_eu_bypass".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s2.game_settings.game_filter_mode, "all");
        assert_eq!(s2.game_settings.ipset_mode, "any");

        // Adding league_riot_fix (recommends tcp + loaded) must NEVER downgrade "all" or "any"
        let s3 = mgr
            .apply_game_fix("league_riot_fix".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s3.game_settings.game_filter_mode, "all");
        assert_eq!(s3.game_settings.ipset_mode, "any");

        // Adding valorant_lowping (exclude) while bypass fixes remain enabled must NOT disable game_filter
        let s4 = mgr
            .apply_game_fix("valorant_lowping".to_string(), true, true)
            .await
            .unwrap();
        assert_eq!(s4.game_settings.game_filter_mode, "all");
        assert_eq!(s4.game_settings.ipset_mode, "any");
    }

    #[tokio::test]
    async fn tg_proxy_manager_lifecycle_secret_regen_and_persistence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let initial = mgr.get_state();
        assert!(!initial.tg_proxy.running);
        assert_eq!(initial.tg_proxy.secret.len(), 32);
        assert!(initial.tg_proxy.tg_link.starts_with("tg://proxy?server=127.0.0.1&port=1443&secret=dd"));

        // Pick a free ephemeral port for isolated testing
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);

        let updated = mgr
            .update_tg_proxy_settings(TgProxySettingsPatch {
                port: Some(port),
                enabled: Some(true),
                ..Default::default()
            })
            .await
            .expect("start tg proxy via update_tg_proxy_settings");
        assert!(updated.tg_proxy.running);
        assert_eq!(updated.tg_proxy.port, port);

        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_port = occupied.local_addr().unwrap().port();
        assert!(mgr.update_tg_proxy_settings(TgProxySettingsPatch {
            host: Some("127.0.0.1".into()), port: Some(bad_port), ..Default::default()
        }).await.is_err());
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        assert_eq!(mgr.get_state().tg_proxy.port, port);

        let old_secret = updated.tg_proxy.secret.clone();
        let regen = mgr
            .regenerate_tg_proxy_secret()
            .await
            .expect("regenerate secret");
        assert!(regen.tg_proxy.running);
        assert_ne!(regen.tg_proxy.secret, old_secret);
        assert_eq!(regen.tg_proxy.secret.len(), 32);

        let stopped = mgr.toggle_tg_proxy(false).await.expect("stop tg proxy");
        assert!(!stopped.tg_proxy.running);
        assert!(!stopped.tg_proxy.settings.enabled);

        // Reload persists port & new secret
        let reloaded = AppManager::new(paths);
        let rs = reloaded.get_state();
        assert_eq!(rs.tg_proxy.port, port);
        assert_eq!(rs.tg_proxy.secret, regen.tg_proxy.secret);
        assert!(!rs.tg_proxy.running);
    }

    fn test_awg_native_profile(id: &str) -> VpnProfileSecret {
        let private = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let public = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        serde_json::from_value(serde_json::json!({
            "id":id, "name":"Native fixture", "kind":"amneziawg",
            "awg_config": format!("# fixture-new-native\n[Interface]\nPrivateKey = {private}\nAddress = 192.0.2.3/32\n[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n")
        })).unwrap()
    }

    #[test]
    fn native_profile_summary_marks_managed_compatibility_without_exposing_config() {
        let baseline = test_awg_native_profile("managed-summary-fixture");
        let text = baseline.awg_config.as_ref().unwrap();
        assert_eq!(baseline.to_summary(None).native_only, Some(false));
        let mut native = test_awg_native_profile("imported-summary-fixture");
        native.name = "WARP imported".into();
        native.awg_config = Some(text.replace("[Peer]", "ListenPort = 51820\n[Peer]"));
        let public = native.to_summary(None);
        assert_eq!(public.native_only, Some(true));
        let serialized = serde_json::to_string(&public).unwrap();
        assert!(!serialized.contains("ListenPort"));
        assert!(!serialized.contains("PrivateKey"));
        assert!(!serialized.contains("awg_config"));
        // Test the generated profile's public type only, not a live tunnel.
        let fixture_key = base64::engine::general_purpose::STANDARD.encode([1u8;32]);
        let fixture_peer = base64::engine::general_purpose::STANDARD.encode([2u8;32]);
        let generated = crate::warp::build_warp_amneziawg_singbox_profile(
            fixture_key.clone(), fixture_peer.clone(),
            vec!["192.0.2.3/32".into()], None, "192.0.2.1:4123",
        );
        assert_eq!(generated.to_summary(None).kind,"wireguard");
        assert_eq!(generated.to_summary(None).native_only,None);
        let explicit_native = crate::warp::build_warp_amneziawg_profile(
            fixture_key, fixture_peer,
            vec!["192.0.2.3/32".into()], "192.0.2.1:4123",
        );
        assert_eq!(explicit_native.to_summary(None).kind,"amneziawg");
        assert_eq!(explicit_native.to_summary(None).native_only,Some(false));
    }

    fn test_manager_without_singbox_for_native_awg(paths: AppPaths) -> Arc<AppManager> {
        let mut manager = AppManager::new(paths);
        Arc::get_mut(&mut manager).expect("isolated test manager").test_singbox_for_native_awg = false;
        manager
    }

    #[tokio::test]
    async fn conflict_check_rejects_transition_instead_of_guessing_ownership() {
        let home = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(home.path()));
        let _op = mgr.op_lock.lock().await;
        assert!(matches!(mgr.check_network_conflicts(), Err(ZhubError::Busy(_))));
        assert!(matches!(mgr.stop_conflict_target(Some(4480), None), Err(ZhubError::Busy(_))));
    }

    #[tokio::test]
    async fn imported_native_only_options_survive_vpn_and_cannot_start_a_lossy_combined_session() {
        let home = tempfile::tempdir().unwrap();
        let paths = test_paths(home.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let mut p = test_awg_native_profile("native-only-fixture");
        let text = p.awg_config.as_ref().unwrap().replace("[Peer]", "ListenPort = 51820\n[Peer]");
        p.awg_config = Some(text.clone());
        write_secrets_file(&paths, &[p]).unwrap();
        let mgr = AppManager::new(paths);
        assert!(mgr.test_singbox_for_native_awg); // Simulate both available backends.
        mgr.mutate_and_persist(|s| {
            s.ui_prefs.language = "en".into();
            s.combined_default_route = "vpn".into();
            s.domain_rules.clear();
            s.combined_rules.clear();
        }).unwrap();
        let start = mgr.prepare_vpn(Some("native-only-fixture"),"vpn").await.expect("compatible native VPN-only preparation");
        assert_eq!(start.kind,"amneziawg");
        assert_eq!(start.bytes.as_slice(),text.as_bytes());
        assert_eq!(start.path.file_name().unwrap(),"zhub-awg.conf");
        assert!(!start.path.exists()); // Preparation must not start any process or change routes.
        let before=mgr.get_state();
        match mgr.prepare_vpn(Some("native-only-fixture"),"combined").await {
            Err(ZhubError::Config(msg))=>assert!(msg.contains("combined mode") && msg.contains("VPN-only")),
            _=>panic!("cannot silently select a backend that drops native options"),
        }
        let after=mgr.get_state();
        assert_eq!(before.mode,after.mode);
        assert_eq!(before.revision,after.revision);
        assert_eq!(before.combined_default_route,after.combined_default_route);
        assert_eq!(before.combined_rules,after.combined_rules);
        assert_eq!(before.domain_rules,after.domain_rules);
    }

    #[tokio::test]
    async fn native_vpn_only_accepts_redundant_effective_domain_rules_only_for_full_tunnel() {
        let home = tempfile::tempdir().unwrap();
        let paths = test_paths(home.path());
        let mut full = test_awg_native_profile("full-route-fixture");
        let text = full.awg_config.as_ref().unwrap()
            .replace("Address = 192.0.2.3/32", "Address = 192.0.2.3/32, 2001:db8::3/128")
            .replace("AllowedIPs = 192.0.2.0/24", "AllowedIPs = 0.0.0.0/0, ::/0");
        full.awg_config = Some(text.clone());
        let partial = test_awg_native_profile("partial-route-fixture");
        write_secrets_file(&paths, &[full, partial]).unwrap();
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());
        let rule = |domain: &str, route: &str| DomainRouteRule {
            domain_suffix: domain.into(), route: route.into(), source: "manual".into()
        };
        mgr.mutate_and_persist(|s| {
            s.ui_prefs.language = "en".into();
            s.combined_default_route = "vpn".into();
            s.combined_rules = vec![AppRouteRule { process: "fixture.exe".into(), route: "vpn".into() }];
            s.domain_rules = vec![rule("example.test", "vpn"), rule("other.test", "zapret")];
        }).unwrap();
        let before = mgr.get_state();
        let start = mgr.prepare_vpn(Some("full-route-fixture"),"vpn").await
            .expect("all effective routes already use a full native tunnel");
        assert_eq!(start.bytes.as_slice(), text.as_bytes());
        assert!(!paths.config_dir.join("zhub-awg.conf").exists());
        assert_eq!(mgr.get_state().domain_rules, before.domain_rules);
        assert!(mgr.prepare_vpn(Some("partial-route-fixture"),"vpn").await.is_err());
        assert!(mgr.prepare_vpn(Some("full-route-fixture"),"combined").await.is_err());
        mgr.mutate_and_persist(|s| {
            s.combined_rules = vec![AppRouteRule {process:"fixture.exe".into(), route:"direct".into()}];
        }).unwrap();
        assert!(mgr.prepare_vpn(Some("full-route-fixture"),"vpn").await.is_err());
        mgr.mutate_and_persist(|s| {s.combined_rules.clear();}).unwrap();
        // Simulate an existing native runtime without creating any child or network device.
        *mgr.running_vpn.write().unwrap() = Some(Arc::new(start));
        mgr.emit_ephemeral(|s| {s.mode="vpn".into();s.active_profile=Some("full-route-fixture".into());});
        let saved = mgr.save_domain_rules(vec![rule("new.test","vpn")]).await.unwrap();
        assert!(!saved.combined_pending);
        assert_eq!(saved.domain_rules, vec![rule("new.test","vpn")]);
        assert!(mgr.save_domain_rules(vec![rule("new.test","direct")]).await.is_err());
        assert_eq!(mgr.get_state().domain_rules, saved.domain_rules);
    }


    #[tokio::test]
    async fn ordinary_native_preflight_policy_matrix_preserves_existing_session_and_store() {
        let home = tempfile::tempdir().unwrap();
        let paths = test_paths(home.path());
        let mut full = test_awg_native_profile("full-matrix-fixture");
        let text = full.awg_config.as_ref().unwrap()
            .replace("Address = 192.0.2.3/32", "Address = 192.0.2.3/32, 2001:db8::3/128")
            .replace("AllowedIPs = 192.0.2.0/24", "AllowedIPs = 0.0.0.0/0, ::/0");
        full.awg_config = Some(text);
        let partial = test_awg_native_profile("partial-matrix-fixture");
        let fixtures = [full, partial];
        write_secrets_file(&paths, &fixtures).unwrap();
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());

        mgr.mutate_and_persist(|s| {
            s.combined_default_route = "vpn".into();
            s.domain_rules.clear();
            s.combined_rules.clear();
        }).unwrap();
        // Harmless in-memory ownership fixture only, absolutely no child process.
        let previous = Arc::new(mgr.prepare_vpn(Some("full-matrix-fixture"),"vpn").await.unwrap());
        *mgr.running_vpn.write().unwrap() = Some(previous.clone());
        mgr.emit_ephemeral(|s| {
            s.mode = "vpn".into();
            s.active_profile = Some("full-matrix-fixture".into());
        });
        let original_secret_bytes = std::fs::read(&paths.secrets_file).unwrap();
        let mut attempts=0;
        let mut allowed=0;
        let mut refused=0;
        for default in ["vpn","zapret","direct"] {
            for app in [None,Some("vpn"),Some("zapret"),Some("direct")] {
                for domain in [None,Some("vpn"),Some("zapret"),Some("direct")] {
                    mgr.mutate_and_persist(|s| {
                        s.combined_default_route = default.into();
                        s.combined_rules = app.into_iter().map(|r|AppRouteRule {
                            process:"matrix-fixture.exe".into(), route:r.into()
                        }).collect();
                        s.domain_rules = domain.into_iter().map(|r|DomainRouteRule {
                            domain_suffix:"matrix.invalid".into(), route:r.into(), source:"manual".into()
                        }).collect();
                    }).unwrap();
                    let before=mgr.get_state();
                    let raw_state=std::fs::read(&paths.state_file).unwrap();
                    for (n,profile) in fixtures.iter().enumerate() {
                        for mode in ["vpn","combined"] {
                            attempts+=1;
                            let expected = mode=="vpn" && default!="direct" && app!=Some("direct")
                                && (domain.is_none() || (n==0 && domain!=Some("direct")));
                            let result=mgr.prepare_vpn(Some(&profile.id),mode).await;
                            assert_eq!(result.is_ok(),expected,"case {attempts}: policy preflight");
                            if let Ok(start)=result {
                                allowed+=1;
                                assert_eq!(start.kind,"amneziawg");
                                assert!(start.bytes.as_slice()==profile.awg_config.as_deref().unwrap().as_bytes(),
                                    "case {attempts}: native bytes changed");
                                assert!(start.scope.is_none() && start.live_routes.is_none());
                            } else {
                                refused+=1;
                                // Exercise the real public transition only after the pure
                                // preflight rejects. In the Rust unit harness native startup
                                // is mocked, and no real network/process API is invoked.
                                let attempted = if mode=="combined" {
                                    mgr.connect_combined(profile.id.clone()).await
                                } else {
                                    mgr.connect_vpn(profile.id.clone()).await
                                };
                                assert!(attempted.is_err(),"case {attempts}: failed policy reached activation");
                            }
                            let after=mgr.get_state();
                            assert_eq!(after.revision,before.revision,"case {attempts}: revision changed");
                            assert_eq!(after.mode,before.mode,"case {attempts}: existing state changed");
                            assert_eq!(after.active_profile,before.active_profile);
                            assert_eq!(after.combined_default_route,before.combined_default_route);
                            assert_eq!(after.combined_rules,before.combined_rules);
                            assert_eq!(after.domain_rules,before.domain_rules);
                            assert!(mgr.running_vpn.read().unwrap().as_ref().is_some_and(|p| Arc::ptr_eq(p,&previous)),
                                "case {attempts}: existing runtime displaced");
                            assert!(std::fs::read(&paths.state_file).unwrap()==raw_state,"case {attempts}: state overwritten");
                            assert!(std::fs::read(&paths.secrets_file).unwrap()==original_secret_bytes,"case {attempts}: stored profile overwritten");
                            assert!(!paths.config_dir.join("zhub-awg.conf").exists(),"case {attempts}: config staged before authorization");
                        }
                    }
                }
            }
        }
        assert_eq!((attempts,allowed,refused),(192,24,168));
    }

    #[tokio::test]
    async fn native_awg_reports_the_actual_route_conflict_and_keeps_rules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let id = "native-route-fixture".to_owned();
        write_secrets_file(&paths, &[test_awg_native_profile(&id)]).unwrap();
        let mgr = test_manager_without_singbox_for_native_awg(paths);
        for (case, expected) in [(0, "combined mode"), (1, "domain rules: 1"), (2, "default route: Direct"), (3, "Direct app rules: 1")] {
            mgr.mutate_and_persist(|s| {
                s.ui_prefs.language = "en".into();
                s.combined_default_route = if case == 2 { "direct" } else { "vpn" }.into();
                s.domain_rules = if case == 1 { vec![DomainRouteRule {
                    domain_suffix: "example.test".into(), route: "direct".into(), source: "manual".into()
                }] } else { vec![] };
                s.combined_rules = if case == 3 { vec![AppRouteRule {
                    process: "example.exe".into(), route: "direct".into(),
                }] } else { vec![] };
            }).unwrap();
            let before=mgr.get_state();
            let mode=if case == 0 { "combined" } else { "vpn" };
            match mgr.prepare_vpn(Some(&id),mode).await {
                Err(ZhubError::Config(msg)) => assert!(msg.contains(expected), "{msg}"),
                _ => panic!("expected a route conflict before startup"),
            }
            let after=mgr.get_state();
            assert_eq!(before.combined_default_route,after.combined_default_route);
            assert_eq!(before.domain_rules,after.domain_rules);
            assert_eq!(before.combined_rules,after.combined_rules);
        }
    }

    #[tokio::test]
    async fn combined_external_routes_and_failed_secret_writes_are_safe() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        let old = mgr.get_state();
        mgr.save_combined_rules(vec![], "direct".into()).await.unwrap();
        mgr.persist_state(&old).unwrap();
        assert_eq!(AppManager::new(paths.clone()).get_state().combined_default_route, "direct");
        mgr.secrets.write().unwrap()[0] = test_awg_native_profile(&id);
        assert!(matches!(mgr.prepare_vpn(Some(&id), "vpn").await,
            Err(ZhubError::Config(msg)) if msg.contains("нативный профиль") || msg.contains("native profile")));
        std::fs::remove_file(&paths.secrets_file).unwrap();
        std::fs::create_dir(&paths.secrets_file).unwrap();
        assert!(mgr.delete_vpn(id.clone()).await.is_err());
        assert_eq!(mgr.secrets.read().unwrap()[0].id, id);
        assert!(mgr.delete_vpn_group("manual".into()).await.is_err());
        assert_eq!(mgr.secrets.read().unwrap()[0].id, id);
    }

    #[tokio::test]
    async fn combined_exit_reconciles_missing_children_and_protects_active_config() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.mutate_and_persist(|s| {
            s.mode = "combined".into();
            s.active_profile = Some("lab".into());
            s.zapret_active = true;
        }).unwrap();
        assert!(mgr.update_settings(SettingsPatch { zapret_engine: Some("zapret1".into()), ..Default::default() }).is_err());
        mgr.reconcile_combined_session().await.unwrap();
        let st = mgr.get_state();
        assert_eq!(st.mode, "off");
        assert!(!st.zapret_active);
        assert!(st.active_profile.is_none());
        assert!(!st.history[0].ok);
    }

    #[tokio::test]
    async fn vpn_route_edit_keeps_session_and_restores_rules_on_save_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        mgr.connect_vpn(res.state.profiles[0].id.clone()).await.unwrap();
        let session = || mgr.running_vpn.read().unwrap().clone().unwrap();
        let before = session();
        let rule = AppRouteRule { process: "browser.exe".into(), route: "vpn".into() };
        let saved = mgr.save_combined_rules(vec![rule], "direct".into()).await.unwrap();
        assert!(!saved.combined_pending);
        assert!(Arc::ptr_eq(&before, &session()));
        let cfg: serde_json::Value = serde_json::from_slice(&before.bytes).unwrap();
        let vpn = cfg["route"]["rule_set"].as_array().unwrap().iter()
            .find(|entry| entry["tag"] == "apps-name-vpn").unwrap()["path"].as_str().unwrap();
        let previous = std::fs::read(vpn).unwrap();
        std::fs::remove_file(&paths.state_file).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        assert!(mgr.save_combined_rules(vec![], "vpn".into()).await.is_err());
        assert_eq!(std::fs::read(vpn).unwrap(), previous);
        assert_eq!(mgr.get_state().combined_rules, saved.combined_rules);
        assert_eq!(mgr.get_state().combined_default_route, "direct");
        assert!(Arc::ptr_eq(&before, &session()));
    }

    #[tokio::test]
    async fn game_scenarios_rules_and_ip_changes_persist() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        assert!(mgr.apply_game_scenario("other".into()).await.is_err());
        for scenario in ["all_games", "faceit_eu", "low_ping", "games_bypass", "normal"] {
            let state = mgr.apply_game_scenario(scenario.into()).await.unwrap();
            assert_eq!(state.game_settings.enabled_fixes.is_empty(), scenario == "normal");
        }
        let cidr = "198.51.100.0/24";
        for mode in ["bypass", "exclude"] {
            let added = mgr.add_custom_game_ip(cidr.into(), mode.into()).await.unwrap().game_settings;
            let contains = |s: &GameSettings| s.custom_game_ips.iter()
                .chain(&s.custom_game_exclude_ips).any(|x| x == cidr);
            assert!(contains(&added));
            let removed = mgr.remove_custom_game_ip(cidr.into(), mode.into()).await.unwrap().game_settings;
            assert!(!contains(&removed));
        }
        assert!(mgr.add_custom_game_ip(cidr.into(), "other".into()).await.is_err());
        assert!(mgr.probe_custom_endpoint("".into(), None).await.is_err());
        let rule = |name: &str| AppRouteRule { process: name.into(), route: "direct".into() };
        assert!(mgr.save_app_rules(vec![rule("")], "vpn".into()).is_err());
        let st = mgr.save_app_rules(vec![rule("Lab.exe"), rule("lab.EXE")], "vpn".into()).unwrap();
        assert_eq!(st.rules.len(), 1);
        assert!(mgr.save_app_rules(vec![], "other".into()).is_err());
        drop(mgr);
        let reopened = AppManager::new(paths).get_state();
        assert_eq!(reopened.rules, st.rules);
        assert_eq!(reopened.default_route, "vpn");
    }

    #[tokio::test]
    async fn manager_import_rules_games_and_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let report = mgr.diagnose_installation().await.unwrap();
        assert!(!report.items.is_empty());
        assert!(mgr.connect_vpn("missing".into()).await.is_err());
        assert!(mgr.ping_vpn("missing".into()).await.is_err());
        assert!(mgr.ping_vpn_batch(vec![]).await.is_err());
        assert!(mgr.ping_vpn_batch(vec!["missing".into(); 33]).await.is_err());
        assert!(mgr.delete_vpn_group("".into()).await.is_err());
        let res = mgr.import_vpn_smart(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(),
            None,
        ).await.unwrap();
        assert_eq!(res.added, 1);
        assert!(mgr.probe_custom_game_server("".into()).await.is_err());
        let before = mgr.get_state().game_settings.custom_game_ips;
        assert!(mgr.update_game_settings(GameSettingsPatch {
            custom_game_ips: Some(vec!["invalid".into()]), ..Default::default()
        }).await.is_err());
        assert_eq!(mgr.get_state().game_settings.custom_game_ips, before);
        let patched = mgr.update_game_settings(GameSettingsPatch {
            custom_game_ips: Some(vec!["192.0.2.7".into(); 2]),
            custom_game_exclude_ips: Some(vec!["198.51.100.0/24".into()]),
            ..Default::default()
        }).await.unwrap();
        assert_eq!(patched.game_settings.custom_game_ips.len(), 1);
        assert!(mgr.apply_game_fix("unknown".into(), true, false).await.is_err());
        for enabled in [true, false] {
            let state = mgr.apply_game_fix("faceit_eu_bypass".into(), enabled, false).await.unwrap();
            assert_eq!(state.game_settings.enabled_fixes.iter().any(|id| id == "faceit_eu_bypass"), enabled);
        }
        assert!(!mgr.cancel_scan().await.unwrap().scan.running);
        let cleared = mgr.clear_history().unwrap();
        assert!(cleared.history.is_empty());
        assert_eq!(cleared.profiles.len(), 1);
        assert!(mgr.delete_vpn_group("manual".into()).await.unwrap().profiles.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "downloads official Zapret packages to temporary storage without loading drivers"]
    async fn live_zapret_packages_and_updates() {
        crate::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        for engine in ["zapret2", "zapret1"] {
            mgr.update_settings(SettingsPatch { zapret_engine: Some(engine.into()), ..Default::default() }).unwrap();
            let st = mgr.install_official_zapret().await.unwrap();
            assert!(st.zapret_install.installed && st.busy.is_empty());
            assert!(!st.zapret_active);
        }
        let status = mgr.check_updates().await.unwrap().updates;
        assert!(status.zapret_installed.is_some() && status.zapret2_installed.is_some());
        assert!(status.zapret_latest.is_some() && status.zapret2_latest.is_some(), "{}", status.error);
    }

    #[tokio::test]
    #[ignore = "requires online network diagnostics"]
    async fn live_diagnostics_and_ipset() {
        crate::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let network = mgr.diagnose_network().await.unwrap();
        assert!(!network.items.is_empty());
        let ips = mgr.update_flowseal_ipset().await.unwrap();
        assert!(ips.busy.is_empty());
        let games = mgr.test_game_fixes().await.unwrap();
        assert!(games.total_count > 0 && games.ok_count <= games.total_count);
        eprintln!("Game diagnostics {}/{} reachable", games.ok_count, games.total_count);
        let telegram = mgr.test_tg_proxy().await.unwrap();
        assert!(telegram.dc2_ws_ok || telegram.dc4_ws_ok);
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "downloads official sing-box into a temporary directory"]
    async fn live_singbox_install_and_detect() {
        crate::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let state = mgr.install_singbox().await.unwrap();
        assert!(state.capabilities.singbox_found);
        assert!(state.busy.is_empty() && state.tunnel_started_at.is_none());
        assert_eq!(platform::find_singbox(&paths).unwrap(), paths.data_dir.join("bin/sing-box.exe"));
        let v = crate::components::versions(&paths, false).await.unwrap();
        assert!(v["singbox"]["current"].is_string(), "{v}");
    }

    #[tokio::test]
    async fn late_vpn_exit_preserves_zapret_without_leaving_stale_session() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        mgr.emit_ephemeral(|st| {
            st.mode = "combined".into();
            st.zapret_active = true;
            st.active_profile = Some("failed".into());
            st.tunnel_started_at = Some(42);
        });
        let paths = mgr.paths();
        #[cfg(windows)]
        for file in ["winws2.exe","WinDivert.dll","WinDivert64.sys","cygwin1.dll"] {
            std::fs::write(paths.zapret2_dir.join(file), "stub").unwrap();
        }
        #[cfg(not(windows))]
        platform::atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
        // The official Zapret 2 release supplies these two scripts in addition to the bundled assets.
        for file in ["zapret-lib.lua", "zapret-antidpi.lua"] {
            std::fs::write(paths.lua_dir.join(file), "-- stub").unwrap();
        }
        // The test platform simulates a dropped VPN guard. The manager must
        // re-prepare standalone Zapret from the bundled preset.
        mgr.reconcile_combined_session().await.unwrap();
        let st = mgr.get_state();
        assert_eq!(st.mode, "zapret");
        assert!(st.zapret_active);
        assert!(st.active_profile.is_none());
        assert!(st.tunnel_started_at.is_none());
        assert!(mgr.running_vpn.read().unwrap().is_none());
        let applied = mgr.save_combined_rules(vec![], "direct".into()).await.unwrap();
        assert!(!applied.combined_pending && applied.tunnel_started_at.is_some());
    }

    #[tokio::test]
    async fn live_process_rules_surround_specific_domains_and_apply_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let domain = |host: &str, route: &str| DomainRouteRule {
            domain_suffix: host.into(), route: route.into(), source: "manual".into(),
        };
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        let rules = vec![domain("example.org", "vpn"), domain("chat.example.org", "direct")];
        mgr.save_domain_rules(rules.clone()).await.unwrap();
        mgr.connect_vpn(id).await.unwrap();
        let cfg: serde_json::Value = serde_json::from_slice(
            &std::fs::read(paths.config_dir.join("sing-box.json")).unwrap()
        ).unwrap();
        let routes = cfg["route"]["rules"].as_array().unwrap();
        let process = routes.iter().position(|r| r["rule_set"][0] == "apps-name-vpn").unwrap();
        let sub = routes.iter().position(|r| r["domain_suffix"][0] == "chat.example.org").unwrap();
        let parent = routes.iter().position(|r| r["domain_suffix"][0] == "example.org").unwrap();
        let fallback = routes.iter().position(|r| r["rule_set"][0] == "apps-default-vpn").unwrap();
        assert!(process < sub && sub < parent && parent < fallback);
        assert!(cfg["dns"]["rules"].as_array().unwrap().iter().any(|r|
            r["domain_suffix"][0] == "chat.example.org" && r["server"] == "dns-direct"));
        assert!(cfg["experimental"]["clash_api"]["external_controller"].as_str().is_some());
        assert_eq!(cfg["inbounds"][1]["mtu"], 1480);
        assert!(cfg["inbounds"][1].get("endpoint_independent_nat").is_none());
        assert_eq!(cfg["inbounds"][1]["udp_timeout"], "5m");
        assert!(cfg["dns"]["rules"].as_array().unwrap().iter().any(|r|
            r["rule_set"][0] == "apps-default-vpn" && r["server"] == "dns"));
        assert!(!mgr.save_domain_rules(vec![]).await.unwrap().combined_pending);
        assert!(!mgr.save_combined_rules(vec![], "vpn".into()).await.unwrap().combined_pending);
        assert!(!mgr.save_domain_rules(rules).await.unwrap().combined_pending);
        mgr.set_mode("off".into()).await.unwrap();
    }

    #[tokio::test]
    async fn tunnel_probe_rejects_502_and_accepts_204() {
        crate::init_crypto_provider();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("GET /ok") || req.contains("HEAD /ok") {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
                    }
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let bad = format!("http://{addr}/bad");
        let ok = format!("http://{addr}/ok");

        // All 502 responses must fail.
        assert!(probe_tunnel_endpoints(&client, &[bad.as_str(), bad.as_str(), bad.as_str()]).await.is_err());
        // Fast 502 + slower 204 must succeed.
        assert!(probe_tunnel_endpoints(&client, &[bad.as_str(), ok.as_str()]).await.is_ok());
        server.abort();
    }

    // A real loopback HTTP proxy. Never forward test traffic outside the process.
    async fn startup_proxy(failed_rounds: usize, redirect: bool) -> (u16, String, String) {
        crate::init_crypto_provider();
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut rounds = 0;
            while let Ok((sock, _)) = listener.accept().await {
                let mut reader = BufReader::new(sock);
                let mut request = String::new();
                if reader.read_line(&mut request).await.unwrap_or(0) == 0 {
                    continue; // TCP readiness check
                }
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    if reader.read_line(&mut headers).await.unwrap_or(0) == 0 { break; }
                }
                let authenticated = headers.to_ascii_lowercase().contains("proxy-authorization: basic ");
                let reply = if !authenticated || request.starts_with("CONNECT ") {
                    "502 Bad Gateway"
                } else if request.contains("/redirected ") {
                    "204 No Content"
                } else if redirect {
                    "302 Found\r\nLocation: /redirected"
                } else if request.contains("http://cp.cloudflare.com/") {
                    rounds += 1;
                    if rounds > failed_rounds { "204 No Content" } else { "502 Bad Gateway" }
                } else {
                    "502 Bad Gateway"
                };
                let response = format!("HTTP/1.1 {reply}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                let _ = reader.get_mut().write_all(response.as_bytes()).await;
            }
        });
        (port, "test".into(), "secret".into())
    }

    #[tokio::test]
    async fn tunnel_startup_waits_for_wireguard_after_proxy_opens() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let proxy = startup_proxy(2, false).await;
        mgr.verify_singbox_tunnel("Polyandia", "wireguard", Some(proxy)).await.unwrap();
    }

    #[tokio::test]
    async fn hysteria2_retries_early_bad_gateway_until_real_204() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let proxy = startup_proxy(2, false).await;
        mgr.verify_singbox_tunnel("test", "hysteria2", Some(proxy)).await.unwrap();
    }

    #[tokio::test]
    async fn tunnel_startup_does_not_accept_a_redirect_to_204() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let proxy = startup_proxy(0, true).await;
        assert!(mgr.verify_singbox_tunnel("test", "vless", Some(proxy)).await.is_err());
    }

    #[tokio::test]
    async fn tunnel_startup_does_not_expose_unrelated_log_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        std::fs::create_dir_all(&mgr.paths.data_dir).unwrap();
        std::fs::write(mgr.paths.data_dir.join("sing-box.log"),
            "ERROR connection: private.test:443: WireGuard is not ready yet").unwrap();
        let proxy = startup_proxy(100, false).await;
        let err = mgr.verify_singbox_tunnel("Test", "vless", Some(proxy)).await.unwrap_err();
        assert!(!err.to_string().contains("private.test"), "{err}");
    }

    #[tokio::test]
    async fn save_domain_rules_surfaces_error_when_apply_fails() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        mgr.connect_vpn(id).await.unwrap();

        // Break sing-box.json write path so both apply and rollback fail.
        let sb_file = paths.config_dir.join("sing-box.json");
        std::fs::remove_file(&sb_file).unwrap();
        std::fs::create_dir(&sb_file).unwrap();

        let err = mgr.save_domain_rules(vec![DomainRouteRule {
            domain_suffix: "example.org".into(),
            route: "vpn".into(),
            source: "manual".into(),
        }]).await;
        assert!(err.is_err(), "failed domain apply must not return Ok");
        assert_eq!(mgr.get_state().mode, "off");
        std::fs::remove_dir(&sb_file).unwrap();
    }

    #[tokio::test]
    async fn combined_mode_transitions_preserve_session_and_apply_live_rules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let make = |name: &str, route: &str| AppRouteRule { process:name.into(), route:route.into() };
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();
        mgr.save_combined_rules(vec![make("chat", "vpn")], "zapret".into()).await.unwrap();
        mgr.connect_vpn(id.clone()).await.unwrap();
        assert!(matches!(mgr.run_failover(Some("missing_strategy".into()), true, false).await, Err(ZhubError::Busy(_))),
            "a strategy must not start an unscoped Zapret process while VPN-only mode is active");
        // Missing Zapret fails before any teardown.
        assert!(mgr.connect_combined(id.clone()).await.is_err());
        assert_eq!(mgr.get_state().mode, "vpn");
        assert_eq!(mgr.get_state().active_profile.as_ref(), Some(&id));
        #[cfg(windows)]
        for file in ["winws2.exe","WinDivert.dll","WinDivert64.sys","cygwin1.dll"] {
            std::fs::write(paths.zapret2_dir.join(file), "stub").unwrap();
        }
        #[cfg(not(windows))]
        platform::atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
        // The official Zapret 2 release supplies these two scripts in addition to the bundled assets.
        for file in ["zapret-lib.lua", "zapret-antidpi.lua"] {
            std::fs::write(paths.lua_dir.join(file), "-- stub").unwrap();
        }
        let active = mgr.connect_combined(id.clone()).await.unwrap();
        assert_eq!(active.mode, "combined");
        assert!(active.zapret_active && !active.combined_pending);
        assert!(active.tunnel_started_at.is_some());
        assert!(mgr.scan_proxy().is_some());
        assert_eq!(active.active_profile.as_ref(), Some(&id));
        assert_eq!(active.combined_profile.as_ref(), Some(&id));
        assert!(mgr.connect_combined("unknown".into()).await.is_err());
        assert_eq!(mgr.get_state().mode, "combined");
        let file = paths.config_dir.join("sing-box.json");
        let config = || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(config()["route"]["final"], "direct");
        let changed = mgr.save_combined_rules(vec![make("chat", "zapret")], "vpn".into()).await.unwrap();
        assert!(!changed.combined_pending);
        assert_eq!(changed.tunnel_started_at, active.tunnel_started_at);
        let source = |tag: &str| {
            let cfg = config();
            let entry = cfg["route"]["rule_set"].as_array().unwrap().iter()
                .find(|r| r["tag"] == tag).unwrap();
            let data = std::fs::read(entry["path"].as_str().unwrap()).unwrap();
            serde_json::from_slice::<serde_json::Value>(&data).unwrap()["rules"].clone()
        };
        assert_eq!(source("apps-name-zapret").as_array().unwrap().len(), 1);
        assert_eq!(source("apps-name-vpn"), serde_json::json!([]));
        assert_eq!(source("apps-default-vpn")[0]["network"], serde_json::json!(["tcp", "udp"]));
        let direct = mgr.save_combined_rules(vec![make("chat", "direct")], "vpn".into()).await.unwrap();
        assert!(!direct.combined_pending);
        assert_eq!(source("apps-name-direct").as_array().unwrap().len(), 1);
        assert_eq!(config()["route"]["final"], "direct");
        let reverted = mgr.save_combined_rules(vec![make("chat", "vpn")], "zapret".into()).await.unwrap();
        assert!(!reverted.combined_pending, "returning to the running rules requires no restart");
        mgr.save_combined_rules(vec![make("chat", "zapret")], "vpn".into()).await.unwrap();
        let reconnected = mgr.set_mode("combined".into()).await.unwrap();
        assert!(!reconnected.combined_pending);
        assert_eq!(config()["route"]["final"], "vpn");
        assert_eq!(mgr.set_mode("zapret".into()).await.unwrap().mode, "zapret");
        assert!(mgr.running_vpn.read().unwrap().is_none());
        assert!(!file.exists(), "runtime sing-box.json should be cleaned up on disconnect");
        // Force a write failure after Zapret starts, without touching any real processes.
        std::fs::create_dir(&file).unwrap();
        assert!(mgr.connect_combined(id.clone()).await.is_err());
        assert_eq!(mgr.get_state().mode, "zapret");
        assert!(mgr.get_state().active_profile.is_none());
        std::fs::remove_dir(&file).unwrap();
        mgr.connect_combined(id.clone()).await.unwrap();
        let off = mgr.set_mode("off".into()).await.unwrap();
        assert!(!off.zapret_active && off.active_profile.is_none());
        assert_eq!(off.combined_profile.as_ref(), Some(&id));
        mgr.connect_combined(id.clone()).await.unwrap();
        let deleted = mgr.delete_vpn(id).await.unwrap();
        assert!(deleted.active_profile.is_none() && deleted.combined_profile.is_none());
        assert_eq!(deleted.mode, "off");
        assert!(!deleted.zapret_active);
    }

    #[tokio::test]
    async fn runtime_snapshot_remains_authoritative_after_transient_state_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        let state_backup = paths.config_dir.join("settings-before-fault.fixture");
        std::fs::rename(&paths.state_file, &state_backup).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        // This I/O fault appeared after healthy startup; callers must retain the
        // original save error, but re-read the actual runtime via get_state.
        assert!(manager.connect_vpn(id.clone()).await.is_err());
        let active = manager.get_state();
        assert_eq!(active.mode, "vpn");
        assert_eq!(active.active_profile.as_ref(), Some(&id));
        assert!(manager.running_vpn.read().unwrap().is_some());
        assert!(manager.set_mode("off".into()).await.is_err());
        let stopped = manager.get_state();
        assert_eq!(stopped.mode, "off");
        assert!(stopped.active_profile.is_none());
        assert!(stopped.revision > active.revision);
        assert!(manager.running_vpn.read().unwrap().is_none());
        assert!(paths.state_file.is_dir() && state_backup.is_file());
    }

    #[tokio::test]
    async fn known_invalid_storage_cannot_install_a_hidden_vpn_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let id = {
            let manager = AppManager::new(paths.clone());
            manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
                .unwrap().state.profiles[0].id.clone()
        };
        let invalid = b"{broken settings fixture";
        std::fs::write(&paths.state_file, invalid).unwrap();
        let manager = AppManager::new(paths.clone());
        assert!(manager.get_state().profiles.iter().any(|entry| entry.id == id));
        assert!(manager.require_profile_store_ready().is_err());
        let path = paths.config_dir.join("sing-box.json");
        assert!(!path.exists());
        let result = manager.connect_vpn(id).await;
        assert!(result.is_err());
        assert_eq!(manager.get_state().mode, "off");
        assert!(manager.running_vpn.read().unwrap().is_none(),
            "a rejected activation cannot retain an unreported runtime");
        assert!(!path.exists(), "a rejected activation must not stage a runtime config");
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), invalid);
    }

    #[tokio::test]
    async fn known_invalid_storage_still_allows_owned_runtime_teardown() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mut manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        manager.connect_vpn(id).await.unwrap();
        assert!(manager.running_vpn.read().unwrap().is_some());
        // Fault injection after a synthetic runtime is installed: persistence is
        // unavailable, but the explicit off path must still release ownership.
        Arc::get_mut(&mut manager).expect("only the fixture owns the manager").state_load_error = Some("read-only storage fixture");
        assert!(manager.set_mode("off".into()).await.is_err());
        assert!(manager.running_vpn.read().unwrap().is_none());
    }

    async fn check_vpn_switch_after_launch_failure(block_rollback: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let previous = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        let private = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let public = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let awg_cfg = format!("[Interface]\nPrivateKey = {private}\nAddress = 192.0.2.3/32\nListenPort = 51820\nJc = 4\n[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 0.0.0.0/0\n");
        let candidate = manager.import_vpn_profiles(
            awg_cfg, Some("Local AWG fixture".into()),
        ).unwrap().state.profiles.into_iter().find(|p| p.kind == "amneziawg").unwrap().id;
        manager.connect_vpn(previous.clone()).await.unwrap();
        let old_runtime = manager.running_vpn.read().unwrap().clone().unwrap();
        let old_bytes = std::fs::read(&old_runtime.path).unwrap();
        let candidate_path = paths.config_dir.join("zhub-awg.conf");
        // Both profiles prepare normally; only the launch-time atomic writes fail.
        let plan = manager.prepare_vpn(Some(&candidate), "vpn").await.unwrap();
        assert_eq!(plan.path, candidate_path);
        drop(plan);
        std::fs::create_dir(&candidate_path).unwrap();
        if block_rollback {
            std::fs::rename(&old_runtime.path, paths.config_dir.join("original.fixture")).unwrap();
            std::fs::create_dir(&old_runtime.path).unwrap();
        }
        assert!(manager.connect_vpn(candidate).await.is_err());
        let state = manager.get_state();
        let event = &state.history[0];
        assert!(!event.ok);
        assert!(candidate_path.is_dir());
        if block_rollback {
            assert_eq!(event.detail, "Start failed, protection off");
            assert_eq!(state.mode, "off");
            assert!(state.active_profile.is_none() && state.tunnel_started_at.is_none());
            assert!(!state.zapret_active && !state.combined_pending && state.masque_status.is_none());
            assert!(manager.running_vpn.read().unwrap().is_none());
        } else {
            assert_eq!(event.detail, "Start failed, previous mode restored");
            assert_eq!(state.mode, "vpn");
            assert_eq!(state.active_profile.as_ref(), Some(&previous));
            assert!(state.tunnel_started_at.is_some());
            let runtime = manager.running_vpn.read().unwrap();
            assert!(Arc::ptr_eq(runtime.as_ref().unwrap(), &old_runtime));
            assert!(std::fs::read(&old_runtime.path).unwrap() == old_bytes);
        }
    }

    #[tokio::test]
    async fn launch_failure_rolls_back_exact_previous_runtime() {
        check_vpn_switch_after_launch_failure(false).await;
    }

    #[tokio::test]
    async fn launch_failure_with_failed_rollback_clears_session() {
        check_vpn_switch_after_launch_failure(true).await;
    }

    #[tokio::test]
    async fn mode_switching_is_mutually_exclusive_and_preserves_state_on_preflight_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths);

        // Simulate active Zapret mode
        mgr.mutate_and_persist(|st| {
            st.mode = "zapret".to_string();
            st.zapret_active = true;
            st.active_profile = None;
        })
        .unwrap();

        // Pre-flight failure: attempting VPN with no profile MUST NOT disable Zapret!
        assert!(mgr.set_mode("vpn".to_string()).await.is_err());
        let after_err = mgr.get_state();
        assert_eq!(after_err.mode, "zapret");
        assert!(after_err.zapret_active);

        // Import a valid VPN profile and switch seamlessly to VPN
        let import = mgr
            .import_vpn_profiles(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp#TestVPN".to_string(),
                None,
            )
            .expect("import vpn");
        assert_eq!(import.added, 1);
        let prof_id = import.state.profiles[0].id.clone();

        let vpn_state = mgr.connect_vpn(prof_id.clone()).await.expect("connect vpn");
        assert_eq!(vpn_state.mode, "vpn");
        assert!(!vpn_state.zapret_active, "Zapret must be inactive when VPN is active");
        assert_eq!(vpn_state.active_profile.as_deref(), Some(prof_id.as_str()));

        // Pre-flight failure: switching to Zapret when Zapret binary is missing MUST NOT kill VPN!
        assert!(mgr.set_mode("zapret".to_string()).await.is_err());
        let still_vpn = mgr.get_state();
        assert_eq!(still_vpn.mode, "vpn");
        assert!(!still_vpn.zapret_active);
        assert_eq!(still_vpn.active_profile.as_deref(), Some(prof_id.as_str()));

        // Turning off clears both cleanly
        let off = mgr.set_mode("off".to_string()).await.expect("set off");
        assert_eq!(off.mode, "off");
        assert!(!off.zapret_active);
        assert!(off.active_profile.is_none());
    }

    #[test]
    fn window_tray_defaults_and_overrides_persist_across_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let initial = mgr.get_state();
        assert!(initial.close_to_tray);
        assert!(!initial.minimize_to_tray);
        assert!(mgr.window_prefs().0);
        assert!(!mgr.window_prefs().1);

        let updated = mgr
            .update_settings(SettingsPatch {
                close_to_tray: Some(false),
                minimize_to_tray: Some(true),
                ..Default::default()
            })
            .expect("update window tray settings");
        assert!(!updated.close_to_tray);
        assert!(updated.minimize_to_tray);
        assert!(!mgr.window_prefs().0);
        assert!(mgr.window_prefs().1);

        // Reload fresh AppManager from state.json and confirm persistence
        let reloaded = AppManager::new(paths);
        let rs = reloaded.get_state();
        assert!(!rs.close_to_tray);
        assert!(rs.minimize_to_tray);
    }

    #[test]
    fn get_zapret_config_parses_zapret2_preset_rules_and_options() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths);

        let alt6_id = mgr
            .get_state()
            .strategies
            .iter()
            .find(|s| s.engine == "zapret2" && s.name.contains("ALT6"))
            .expect("ALT6 zapret2 strategy must exist")
            .id
            .clone();
        let payload = mgr
            .get_zapret_config(Some(alt6_id))
            .expect("get_zapret_config for zapret2 ALT6");
        assert!(
            payload.config.rules.len() >= 8,
            "expected >= 8 parsed Zapret 2 rules, got {}",
            payload.config.rules.len()
        );
        assert!(payload.raw_warning.contains("Zapret 2"));
        assert!(!payload.winws_preview.is_empty());
    }

    #[tokio::test]
    async fn vpn_subscription_refresh_in_place_and_delete_group() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths);

        let sub_url = "https://subs.example.test/sub/secret-token-123".to_string();
        let expected_sub_id = subscription_id_for_url(&sub_url);

        let make_secret = |id: &str, name: &str, server: &str, port: u16, url: Option<String>, grp: Option<&str>| {
            VpnProfileSecret {
                id: id.to_string(),
                name: name.to_string(),
                kind: "vless".to_string(),
                outbound: Some(serde_json::json!({
                    "type": "vless",
                    "tag": "vpn",
                    "server": server,
                    "server_port": port,
                    "uuid": "11111111-1111-1111-1111-111111111111"
                })),
                endpoint: None,
                awg_config: None,
                source_url: url,
                source_group: grp.map(|s| s.to_string()),
                awg_junk: None,
        dns_server: None,
        warp_routing: None,
            }
        };

        // Initial import: 2 nodes in subscription + 1 manual node
        let res1 = mgr
            .merge_vpn_profiles(
                vec![
                    make_secret("id-a", "DE 1", "de1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                    make_secret("id-b", "NL 1", "nl1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                    make_secret("id-m", "Manual", "man.example.test", 443, None, None),
                ],
                vec![],
            )
            .expect("initial merge");
        assert_eq!(res1.state.profiles.len(), 3);
        assert_eq!(res1.state.profiles[0].subscription_id.as_deref(), Some(expected_sub_id.as_str()));
        assert_eq!(res1.state.profiles[0].source_host.as_deref(), Some("subs.example.test"));

        // Attach cached ping + active_profile on id-a
        mgr.mutate_and_persist(|st| {
            st.active_profile = Some("id-a".to_string());
            if let Some(p) = st.profiles.iter_mut().find(|p| p.id == "id-a") {
                p.ping = Some(PingResult {
                    ok: true,
                    method: "ICMP".into(), target: "127.0.0.1".into(),
                    ms: Some(42),
                    error: String::new(),
                    tested_at: 100,
                });
            }
        })
        .unwrap();

        // Refresh subscription with new generated IDs: DE 1 stays (must keep id-a & 42ms ping!), NL 1 removed, FI 1 added
        let res2 = mgr
            .merge_vpn_profiles(
                vec![
                    make_secret("new-id-a", "DE 1", "de1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                    make_secret("new-id-c", "FI 1", "fi1.example.test", 443, Some(sub_url.clone()), Some("MySub")),
                ],
                vec![],
            )
            .expect("refresh merge");

        assert_eq!(res2.state.profiles.len(), 3);
        assert_eq!(res2.state.active_profile.as_deref(), Some("id-a"));
        let de1 = res2.state.profiles.iter().find(|p| p.name == "DE 1").unwrap();
        assert_eq!(de1.id, "id-a", "existing node ID must be preserved on refresh");
        assert_eq!(de1.ping.as_ref().and_then(|p| p.ms), Some(42), "cached ping must be preserved on refresh");
        assert!(res2.state.profiles.iter().any(|p| p.name == "FI 1"));
        assert!(!res2.state.profiles.iter().any(|p| p.name == "NL 1"));
        assert!(res2.state.profiles.iter().any(|p| p.id == "id-m"), "manual profile must remain untouched");

        // Delete the subscription group -> only manual profile remains, active_profile cleared
        let after_del = mgr
            .delete_vpn_group(format!("sub:{expected_sub_id}"))
            .await
            .expect("delete_vpn_group");
        assert_eq!(after_del.profiles.len(), 1);
        assert_eq!(after_del.profiles[0].id, "id-m");
        assert!(after_del.active_profile.is_none());
    }

    #[test]
    fn boot_report_is_recorded_once_per_boot_and_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        mgr.mutate_and_persist(|st| {
            st.mode = "zapret".into();
            st.zapret_active = true;
            st.domain_rules.push(DomainRouteRule { domain_suffix: "telegram.org".into(), route: "vpn".into(), source: "auto_fix".into() });
        }).unwrap();
        mgr.record_boot_report();
        let first = mgr.get_state().boot_report.expect("boot report");
        assert!(first.zapret_raised);
        assert_eq!(first.vpn_domains, vec!["telegram.org".to_string()]);
        mgr.record_boot_report();
        assert_eq!(mgr.get_state().boot_report.unwrap().created_at, first.created_at);
        assert!(AppManager::new(paths).get_state().boot_report.is_some());
    }

    #[tokio::test]
    #[ignore = "requires live public YouTube service endpoints"]
    async fn live_site_doctor_youtube_components() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let report = mgr.diagnose_site("https://youtube.com/".into()).await.unwrap();
        assert_eq!(report.service_name.as_deref(), Some("YouTube"));
        assert!(report.related.len() >= 5);
        for part in &report.related {
            println!("{} {:?} {} {}", part.url, part.status, part.failure_stage, part.ms);
        }
        assert!(report.related.iter().any(|r| r.url.contains("youtube.googleapis.com") && r.status == Some(200)));
        assert!(report.related.iter().any(|r| r.url.contains("googlevideo.com") && r.status == Some(204)));
    }

    #[tokio::test]
    async fn ping_batch_local_profiles_publishes_once_per_batch() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            while server.accept().await.is_ok() {}
        });
        let profiles: Vec<VpnProfileSecret> = (0..96).map(|id| serde_json::from_value(serde_json::json!({
            "id":id.to_string(),"name":"local","kind":"vless",
            "outbound":{"server":"127.0.0.1","server_port":port}
        })).unwrap()).collect();
        let ids: Vec<_> = profiles.iter().map(|p| p.id.clone()).collect();
        mgr.state.write().unwrap().profiles=profiles.iter().map(|p|p.to_summary(None)).collect();
        *mgr.secrets.write().unwrap()=profiles;
        let revision=mgr.get_state().revision;
        let start=Instant::now();
        for group in ids.chunks(32) {
            mgr.ping_vpn_batch(group.to_vec()).await.unwrap();
        }
        let state=mgr.get_state();
        println!("96 loopback ICMP probes in {:?}, {} state writes",start.elapsed(),state.revision-revision);
        assert_eq!(state.revision-revision,3);
        assert_eq!(state.profiles.len(),96);
        assert!(state.profiles.iter().all(|p| p.ping.as_ref().is_some_and(|r| r.ok && r.method == "ICMP" && r.target == "127.0.0.1")));
        accept.abort();
    }

    #[tokio::test]
    async fn site_doctor_rejects_garbage_and_recovery_suppresses_this_boot() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        assert!(mgr.diagnose_site("not a url at all".into()).await.is_err());
        let state = mgr.recover_network().await.expect("recover");
        assert_eq!(state.mode, "off");
        assert!(!state.zapret_active);
        assert!(state.boot_suppression.is_some_and(|s| s.manual_off && s.boot_id == current_boot_id()));
        assert_eq!(state.history[0].event, "recover");
    }

    #[tokio::test]
    async fn awg_connect_validates_in_memory_before_overwriting_existing_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = test_paths(dir.path());
        let mgr = test_manager_without_singbox_for_native_awg(paths.clone());

        #[cfg(windows)]
        {
            let initial = mgr.get_state();
            assert_eq!(
                initial.capabilities.firewall_backend.as_deref(),
                Some("windivert")
            );
            assert!(initial.distro.is_none());
            assert!(initial.distro_pretty.is_none());
        }

        // Seed an active AmneziaWG config file on disk.
        let awg_path = paths.config_dir.join("zhub-awg.conf");
        std::fs::write(&awg_path, "[Interface]\nPrivateKey = old_key\n").unwrap();

        // Insert a broken AmneziaWG profile (missing awg_config) and a valid one.
        let bad_profile = VpnProfileSecret {
            id: "awg-bad".to_string(),
            name: "Broken AWG".to_string(),
            kind: "amneziawg".to_string(),
            outbound: None,
            endpoint: None,
            awg_config: Some("   ".to_string()),
            source_url: None,
            source_group: None,
            awg_junk: None,
        dns_server: None,
        warp_routing: None,
        };
        let good_profile = test_awg_native_profile("awg-good");
        {
            let mut secrets = mgr.secrets.write().expect("secrets lock");
            secrets.push(bad_profile);
            secrets.push(good_profile);
        }

        // Broken profile must fail BEFORE stopping active VPN or overwriting zhub-awg.conf!
        assert!(mgr.connect_vpn("awg-bad".to_string()).await.is_err());
        let still_old = std::fs::read_to_string(&awg_path).unwrap();
        assert!(still_old.contains("old_key"));

        // Valid profile writes new config after stop_vpn_internal and updates state cleanly.
        let connected = mgr
            .connect_vpn("awg-good".to_string())
            .await
            .expect("connect good awg");
        assert_eq!(connected.mode, "vpn");
        assert_eq!(connected.active_profile.as_deref(), Some("awg-good"));
        let updated = std::fs::read_to_string(&awg_path).unwrap();
        assert!(updated.contains("# fixture-new-native"));
    }

    #[test]
    fn scheduled_failover_runs_when_auto_fix_sites_enabled_and_idle() {
        let mut st = AppState {
            auto_fix_sites: true,
            auto_strategy: true,
            zapret_active: true,
            mode: "zapret".to_string(),
            monitored_services: vec!["youtube".to_string()],
            ..Default::default()
        };
        st.results.insert(
            "youtube".to_string(),
            vec![ProbeResult {
                service_id: "youtube".to_string(),
                url: "https://www.youtube.com/generate_204".to_string(),
                ok: false,
                status: None,
                ms: 3000,
                dns_ms: None,
                tcp_ms: None,
                tls_ms: None,
                ttfb_ms: None,
                failure_stage: "timeout".to_string(),
                error: "timeout".to_string(),
                detail: String::new(),
                throughput_kbps: None,
                udp_ok: None,
            }],
        );
        // When auto_fix_sites did not act (nothing in watchlist needed fixing), failover MUST run.
        assert!(should_run_scheduled_failover(&st, false));
        // When auto_fix_sites DID act, skip failover for this tick.
        assert!(!should_run_scheduled_failover(&st, true));
        // When auto_strategy is off, never run failover.
        st.auto_strategy = false;
        assert!(!should_run_scheduled_failover(&st, false));
    }

    #[tokio::test]
    async fn ping_vpn_batch_pings_wireguard_and_amneziawg_via_icmp() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let wg = crate::warp::build_warp_wireguard_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            None,
            Some("127.0.0.1:2408"),
        );
        let awg = crate::warp::build_warp_amneziawg_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            "127.0.0.1:2408",
        );
        let ids = vec![wg.id.clone(), awg.id.clone()];
        let summaries = vec![wg.to_summary(None), awg.to_summary(None)];
        mgr.state.write().unwrap().profiles = summaries;
        *mgr.secrets.write().unwrap() = vec![wg, awg];

        let state = mgr.ping_vpn_batch(ids).await.expect("ping batch");
        assert_eq!(state.profiles.len(), 2);
        for p in &state.profiles {
            let ping = p.ping.as_ref().expect("ping result present");
            assert!(ping.ok, "{} ({}) ping failed: {}", p.name, p.kind, ping.error);
            assert!(ping.ms.is_some());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires an existing DPAPI protected profile and sing-box"]
    async fn live_masque_excludes_edges_and_keeps_keys_out_of_singbox() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let staged = mgr.paths.config_dir.join("masque-pending.json");
        std::fs::copy(std::env::var("ZHUB_MASQUE_TEST_CONFIG").unwrap(), &staged).unwrap();
        let state = mgr.generate_warp_profile(Some("masque-accepted"), None).await.unwrap();
        assert!(!staged.exists());
        let profile = state.profiles.iter().find(|p| p.kind=="masque").unwrap();
        for mode in ["vpn", "combined"] {
            let session = mgr.prepare_vpn(Some(&profile.id),mode).await.unwrap();
            let t = session.masque.as_ref().unwrap();
            assert!(matches!(t.status(), "h3"|"h2"));
            let cfg:serde_json::Value=serde_json::from_slice(&session.bytes).unwrap();
            assert!(!cfg.to_string().contains("dpapi:"));
            let excludes=cfg.pointer("/inbounds/1/route_exclude_address").unwrap().as_array().unwrap();
            assert!(excludes.iter().any(|e| e.as_str()==Some("162.159.198.2/32")));
            let file=dir.path().join("test-sb.json");
            std::fs::write(&file,session.bytes.as_slice()).unwrap();
            let check=std::process::Command::new(std::env::var("ZHUB_TEST_SINGBOX").unwrap())
                .args(["check","-c"]).arg(file).output().unwrap();
            assert!(check.status.success(), "sing-box check failed: {}",String::from_utf8_lossy(&check.stderr));
        }
    }

    async fn assert_deletion_preserves_only_existing_startup_target(by_group: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let profile = |id: &str, group: &str| serde_json::json!({
            "id":id, "name":id, "kind":"socks", "outbound":{"type":"socks","server":"example.test","server_port":443},
            "source_group":group
        });
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[
            profile("other","First"), profile("target","Selected"), profile("sibling","Selected"),
            profile("remaining","Keep")
        ]})).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("target".into()), ..Default::default() }).unwrap();
        let kept = if by_group {
            manager.delete_vpn_group("group:First".into()).await.unwrap()
        } else {
            manager.delete_vpn("other".into()).await.unwrap()
        };
        assert_eq!(kept.startup_vpn_profile, "target");
        drop(manager);
        let reopened = AppManager::new(paths.clone());
        assert_eq!(reopened.get_state().startup_vpn_profile, "target");
        let removed = if by_group {
            reopened.delete_vpn_group("group:Selected".into()).await.unwrap()
        } else {
            reopened.delete_vpn("target".into()).await.unwrap()
        };
        assert!(removed.startup_vpn_profile.is_empty(), "deleted startup target must not survive");
        assert!(removed.profiles.iter().any(|p| p.id == "remaining"));
        drop(reopened);
        let state = AppManager::new(paths).get_state();
        assert!(state.startup_vpn_profile.is_empty());
        assert!(!state.profiles.iter().any(|p| p.id == "target"));
    }

    #[tokio::test]
    async fn profile_deletion_preserves_other_or_clears_removed_startup_target() {
        assert_deletion_preserves_only_existing_startup_target(false).await;
    }

    #[tokio::test]
    async fn group_deletion_preserves_other_or_clears_removed_startup_target() {
        assert_deletion_preserves_only_existing_startup_target(true).await;
    }

    #[tokio::test]
    async fn storage_e2e_unicode_import_prefs_backup_restore_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("Дані 日本 #1"));
        let manager = AppManager::new(paths.clone());
        let first = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let chosen = first.state.profiles[0].id.clone();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(chosen.clone()), ..Default::default() }).unwrap();

        // Different public callers save a profile and a UI preference concurrently.
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let import = scope.spawn(|| {
                barrier.wait();
                manager.import_vpn_profiles(
                    "vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=tls&sni=example.test#Other".into(),
                    None,
                ).unwrap().added
            });
            barrier.wait();
            manager.update_ui_prefs(UiPrefsPatch { language: Some("ru".into()), ..Default::default() }).unwrap();
            assert_eq!(import.join().unwrap(), 1);
        });
        let saved = manager.get_state();
        assert_eq!(saved.profiles.len(), 2);
        assert_eq!(saved.ui_prefs.language, "ru");
        assert_eq!(saved.startup_vpn_profile, chosen);
        let source_profiles = std::fs::read(&paths.secrets_file).unwrap();
        let archive = manager.export_encrypted_backup("local-unicode-fixture".into()).unwrap();
        drop(manager);

        let reopened = AppManager::new(paths.clone());
        assert_eq!(reopened.get_state().startup_vpn_profile, chosen);
        assert_eq!(reopened.get_state().ui_prefs.language, "ru");
        assert!(reopened.delete_vpn(chosen.clone()).await.unwrap().startup_vpn_profile.is_empty());
        let restored = reopened.import_encrypted_backup(archive, "local-unicode-fixture".into()).unwrap();
        assert_eq!(restored.startup_vpn_profile, chosen);
        assert_eq!(restored.profiles.len(), 2);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), source_profiles);
        drop(reopened);
        let last = AppManager::new(paths);
        assert_eq!(last.get_state().startup_vpn_profile, chosen);
        assert_eq!(last.get_state().profiles.len(), 2);
        assert_eq!(last.get_state().ui_prefs.language, "ru");
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_locked_profile_file_can_retry_without_mutating_previous_settings() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("Профили 日本 #2"));
        let manager = AppManager::new(paths.clone());
        manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_profiles = std::fs::read(&paths.secrets_file).unwrap();
        let before_revision = manager.get_state().revision;
        let second = "vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=tls&sni=example.test#Other";
        // Permit reading, not replacing. The test only locks its own temporary file.
        let blocked = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.secrets_file).unwrap();
        assert!(manager.import_vpn_profiles(second.into(), None).is_err());
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), before_state);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before_profiles);
        assert_eq!(manager.get_state().revision, before_revision);
        assert_eq!(manager.get_state().profiles.len(), 1);
        drop(blocked);
        assert_eq!(manager.import_vpn_profiles(second.into(), None).unwrap().added, 1);
        drop(manager);
        assert_eq!(AppManager::new(paths).get_state().profiles.len(), 2);
    }

    #[cfg(windows)]
    async fn assert_failed_delete_preserves_profile_pair(group: bool, lock_state: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("Профили 日本 #3"));
        let manager = AppManager::new(paths.clone());
        let p = |id: &str, group: &str| serde_json::json!({"id":id,"name":id,"kind":"socks","outbound":{"type":"socks","server":"192.0.2.1","server_port":1080},"source_group":group});
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[p("chosen","Targets"),p("extra","Targets"),p("keep","Keep")],"startup_vpn_profile":"chosen","notifications":false})).unwrap();
        let state_bytes = std::fs::read(&paths.state_file).unwrap();
        let store_bytes = std::fs::read(&paths.secrets_file).unwrap();
        let revision = manager.get_state().revision;
        let path = if lock_state { &paths.state_file } else { &paths.secrets_file };
        let locked = std::fs::OpenOptions::new().read(true).share_mode(1).open(path).unwrap();
        let operation = if group { manager.delete_vpn_group("group:Targets".into()).await } else { manager.delete_vpn("chosen".into()).await };
        assert!(operation.is_err(), "locked write unexpectedly succeeded");
        assert!(std::fs::read(&paths.state_file).unwrap() == state_bytes, "state bytes changed after failed delete");
        assert!(std::fs::read(&paths.secrets_file).unwrap() == store_bytes, "profile bytes changed after failed delete");
        let unchanged = manager.get_state();
        assert_eq!(unchanged.revision, revision);
        assert_eq!(unchanged.profiles.len(), 3);
        assert_eq!(unchanged.startup_vpn_profile, "chosen");
        assert!(!unchanged.notifications);
        drop(locked);
        drop(manager);
        let fresh = AppManager::new(paths.clone());
        assert_eq!(fresh.get_state().startup_vpn_profile, "chosen");
        assert_eq!(fresh.get_state().profiles.len(), 3);
        let retry = if group { fresh.delete_vpn_group("group:Targets".into()).await } else { fresh.delete_vpn("chosen".into()).await };
        assert!(retry.unwrap().startup_vpn_profile.is_empty());
        drop(fresh);
        let last = AppManager::new(paths).get_state();
        assert_eq!(last.profiles.len(), if group { 1 } else { 2 });
        assert!(!last.notifications);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn storage_e2e_delete_preserves_both_files_on_state_lock() {
        for group in [false, true] { assert_failed_delete_preserves_profile_pair(group, true).await; }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn storage_e2e_delete_preserves_both_files_on_profile_lock() {
        for group in [false, true] { assert_failed_delete_preserves_profile_pair(group, false).await; }
    }

    #[tokio::test]
    async fn storage_e2e_active_native_awg_delete_keeps_session_and_files_until_disconnected() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let profile = serde_json::json!({"id":"native","name":"Local native","kind":"amneziawg","awg_config":"[Interface]","source_group":"Local"});
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[profile],"startup_vpn_profile":"native"})).unwrap();
        // A synthetic managed session descriptor only. No process, service or network is started.
        *manager.running_vpn.write().unwrap() = Some(Arc::new(VpnStart {
            scan_proxy: None, route_check_proxy: None, id: "native".into(), name: "Local native".into(), kind: "amneziawg".into(),
            path: paths.config_dir.join("fixture.conf"), bytes: zeroize::Zeroizing::new(Vec::new()),
            scope: None, live_routes: None, masque: None, _warp_relay: None, domains: Vec::new(),
        }));
        manager.emit_ephemeral(|s| { s.mode = "vpn".into(); s.active_profile = Some("native".into()); });
        let prior_state = std::fs::read(&paths.state_file).unwrap();
        let prior_profiles = std::fs::read(&paths.secrets_file).unwrap();
        for group in [false, true] {
            let result = if group { manager.delete_vpn_group("group:Local".into()).await } else { manager.delete_vpn("native".into()).await };
            assert!(matches!(result, Err(ZhubError::Busy(_))), "must require explicit disconnect for active native AWG");
            assert!(manager.running_vpn.read().unwrap().is_some());
            assert_eq!(manager.get_state().active_profile.as_deref(), Some("native"));
            assert!(std::fs::read(&paths.state_file).unwrap() == prior_state);
            assert!(std::fs::read(&paths.secrets_file).unwrap() == prior_profiles);
        }
        manager.set_mode("off".into()).await.unwrap();
        assert!(manager.delete_vpn("native".into()).await.unwrap().profiles.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn storage_e2e_converted_awg_uses_managed_runtime_and_reports_late_save_failure() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let profile = serde_json::json!({"id":"converted","name":"Local","kind":"amneziawg","awg_config":"[Interface]"});
        manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[profile],"startup_vpn_profile":"converted"})).unwrap();
        manager.update_ui_prefs(UiPrefsPatch { language: Some("en".into()), ..Default::default() }).unwrap();
        // This is the descriptor emitted when the native-format profile uses sing-box.
        *manager.running_vpn.write().unwrap() = Some(Arc::new(VpnStart {
            scan_proxy: None, route_check_proxy: None, id: "converted".into(), name: "Local".into(), kind: "wireguard".into(),
            path: paths.config_dir.join("fixture.json"), bytes: zeroize::Zeroizing::new(Vec::new()),
            scope: None, live_routes: None, masque: None, _warp_relay: None, domains: Vec::new(),
        }));
        manager.emit_ephemeral(|s| { s.mode = "vpn".into(); s.active_profile = Some("converted".into()); });
        let original_profiles = std::fs::read(&paths.secrets_file).unwrap();
        let locked = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.state_file).unwrap();
        let error = manager.delete_vpn("converted".into()).await.expect_err("settings write must fail").to_string();
        assert!(error.contains("session was stopped"), "{error}");
        assert!(manager.running_vpn.read().unwrap().is_none());
        let state = manager.get_state();
        assert!(state.active_profile.is_none());
        assert_eq!(state.mode, "off");
        assert_eq!(state.startup_vpn_profile, "converted");
        assert!(std::fs::read(&paths.secrets_file).unwrap() == original_profiles);
        drop(locked);
        assert!(manager.delete_vpn("converted".into()).await.unwrap().profiles.is_empty());
    }

    #[test]
    fn storage_e2e_settings_rollback_never_overwrites_an_intervening_edit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state.json");
        std::fs::write(&file, b"external edit").unwrap();
        assert!(rollback_profile_settings(&file, Some(b"previous"), b"our edit").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"external edit");
        std::fs::write(&file, b"our edit").unwrap();
        rollback_profile_settings(&file, Some(b"previous"), b"our edit").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"previous");
        rollback_profile_settings(&file, None, b"previous").unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn startup_selection_requires_existing_profile_and_preserves_every_other_setting_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles[0].id.clone();
        let before = manager.update_settings(SettingsPatch { startup_vpn_profile: Some(id.clone()), ..Default::default() }).unwrap();
        let bytes = std::fs::read(&paths.state_file).unwrap();
        let error = manager.update_settings(SettingsPatch {
            startup_vpn_profile: Some("missing-local-fixture".into()),
            notifications: Some(!before.notifications), ..Default::default()
        }).expect_err("invalid startup selection must fail before applying the rest of the patch");
        assert!(matches!(error, ZhubError::Validation { ref field, .. } if field == "startup_vpn_profile"));
        assert!(std::fs::read(&paths.state_file).unwrap() == bytes);
        assert_eq!(manager.get_state().notifications, before.notifications);
        assert_eq!(manager.get_state().startup_vpn_profile, id);
        {
            let _editing = manager.op_lock.try_lock().unwrap();
            assert!(matches!(manager.update_settings(SettingsPatch {
                startup_vpn_profile: Some(id.clone()), ..Default::default()
            }), Err(ZhubError::Busy(_))));
            manager.update_settings(SettingsPatch { notifications: Some(!before.notifications), ..Default::default() }).unwrap();
        }
        let clear = manager.update_settings(SettingsPatch { startup_vpn_profile: Some(String::new()), ..Default::default() }).unwrap();
        assert!(clear.startup_vpn_profile.is_empty());
        drop(manager);
        let fresh = AppManager::new(paths);
        assert!(fresh.require_profile_store_ready().is_ok());
        assert!(fresh.get_state().startup_vpn_profile.is_empty());
    }

    fn local_subscription_profile(id: &str, name: &str, host: &str) -> VpnProfileSecret {
        serde_json::from_value(serde_json::json!({
            "id":id, "name":name, "kind":"socks", "source_url":"https://example.test/fixture",
            "source_group":"Local fixtures", "outbound":{"type":"socks","server":host,"server_port":1080}
        })).unwrap()
    }

    #[test]
    fn startup_selection_survives_matching_subscription_refresh_and_clears_only_if_removed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let a = |id| local_subscription_profile(id, "A", "192.0.2.1");
        let b = |id| local_subscription_profile(id, "B", "192.0.2.2");
        // These are already-parsed fixture nodes; no URL is fetched.
        manager.merge_vpn_profiles(vec![a("A"), b("B")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("A".into()), ..Default::default() }).unwrap();
        let refreshed = manager.merge_vpn_profiles(vec![b("fresh-b"), a("fresh-a")], vec![]).unwrap();
        assert_eq!(refreshed.state.startup_vpn_profile, "A");
        assert!(refreshed.state.profiles.iter().any(|p| p.id == "A"));
        let removed = manager.merge_vpn_profiles(vec![b("new-b")], vec![]).unwrap();
        assert!(removed.state.startup_vpn_profile.is_empty());
        assert_eq!(removed.state.profiles[0].id, "B");
        drop(manager);
        let reopened = AppManager::new(paths);
        assert!(reopened.get_state().startup_vpn_profile.is_empty());
        assert_eq!(reopened.get_state().profiles[0].id, "B");
    }

    fn assert_shared_subscription_endpoint_preserves_distinct_profiles(new_first: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let make = |id, name| local_subscription_profile(id, name, "192.0.2.9");
        manager.merge_vpn_profiles(vec![make("chosen", "Original")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("chosen".into()), ..Default::default() }).unwrap();
        let original = make("parser-a", "Original");
        let mut extra = make("parser-b", "New");
        extra.outbound.as_mut().unwrap()["username"] = serde_json::json!("fixture-second");
        let incoming = if new_first { vec![extra, original] } else { vec![original, extra] };
        let merged = manager.merge_vpn_profiles(incoming, vec![]).unwrap().state;
        assert_eq!(merged.profiles.len(), 2, "one unchanged endpoint must not swallow a distinct new profile");
        assert_eq!(merged.startup_vpn_profile, "chosen");
        assert!(merged.profiles.iter().any(|p| p.id == "chosen" && p.name == "Original"));
        assert!(merged.profiles.iter().any(|p| p.id == "parser-b" && p.name == "New"));
        drop(manager);
        let reopened = AppManager::new(paths);
        assert!(reopened.require_profile_store_ready().is_ok());
        let restored = reopened.get_state();
        assert_eq!(restored.startup_vpn_profile, "chosen");
        assert_eq!(restored.profiles.len(), 2);
    }

    #[test]
    fn subscription_duplicate_endpoint_keeps_new_node_after_an_exact_match() {
        assert_shared_subscription_endpoint_preserves_distinct_profiles(false);
    }

    #[test]
    fn subscription_duplicate_endpoint_does_not_assign_the_selected_id_to_an_earlier_new_node() {
        assert_shared_subscription_endpoint_preserves_distinct_profiles(true);
    }

    #[test]
    fn subscription_duplicate_endpoint_allows_only_a_one_to_one_rename() {
        let dir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(test_paths(dir.path()));
        let make = |id, name| local_subscription_profile(id, name, "192.0.2.9");
        manager.merge_vpn_profiles(vec![make("chosen", "Original")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("chosen".into()), ..Default::default() }).unwrap();
        let renamed = manager.merge_vpn_profiles(vec![make("parser-a", "Renamed")], vec![]).unwrap().state;
        assert_eq!(renamed.profiles[0].id, "chosen");
        assert_eq!(renamed.profiles[0].name, "Renamed");
        assert_eq!(renamed.startup_vpn_profile, "chosen");
        manager.merge_vpn_profiles(vec![make("same", "Renamed"), make("extra", "Extra")], vec![]).unwrap();
        let ambiguous = manager.merge_vpn_profiles(vec![make("fresh", "Unknown")], vec![]).unwrap().state;
        assert_eq!(ambiguous.profiles[0].id, "fresh");
        assert!(ambiguous.startup_vpn_profile.is_empty());
    }

    fn assert_ambiguous_subscription_labels_never_move_an_old_selection(new_first: bool) {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let make = |id| local_subscription_profile(id, "Shared label", "192.0.2.9");
        manager.merge_vpn_profiles(vec![make("chosen")], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("chosen".into()), ..Default::default() }).unwrap();
        let incoming = || {
            let first = make("parser-a");
            let mut other = make("parser-b");
            other.outbound.as_mut().unwrap()["username"] = serde_json::json!("fixture-second");
            if new_first { vec![other, first] } else { vec![first, other] }
        };
        // A running selection which cannot be identified safely must not silently switch.
        // Set only the local state, not an actual runtime or network connection.
        manager.emit_ephemeral(|s| { s.active_profile = Some("chosen".into()); s.mode = "vpn".into(); });
        let prior = std::fs::read(&paths.secrets_file).unwrap();
        assert!(matches!(manager.merge_vpn_profiles(incoming(), vec![]), Err(ZhubError::Busy(_))));
        assert!(std::fs::read(&paths.secrets_file).unwrap() == prior);
        assert_eq!(manager.get_state().active_profile.as_deref(), Some("chosen"));
        manager.emit_ephemeral(|s| { s.active_profile = None; s.mode = "off".into(); });
        let merged = manager.merge_vpn_profiles(incoming(), vec![]).unwrap().state;
        assert!(merged.startup_vpn_profile.is_empty());
        assert_eq!(merged.profiles.len(), 2);
        assert!(merged.profiles.iter().any(|p| p.id == "parser-a"));
        assert!(merged.profiles.iter().any(|p| p.id == "parser-b"));
        // The inverse ambiguity (two old labels, one new) is not a stable match either.
        let one = manager.merge_vpn_profiles(vec![make("fresh")], vec![]).unwrap().state;
        assert_eq!(one.profiles[0].id, "fresh");
    }

    #[test]
    fn subscription_duplicate_endpoint_same_label_allows_no_guess_in_original_order() {
        assert_ambiguous_subscription_labels_never_move_an_old_selection(false);
    }

    #[test]
    fn subscription_duplicate_endpoint_same_label_allows_no_guess_in_reversed_order() {
        assert_ambiguous_subscription_labels_never_move_an_old_selection(true);
    }

    #[cfg(windows)]
    fn assert_import_error_preserves_pair_then_retries_once(subscription: bool, lock_state: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir.path().join("QA 日本 #4"));
        let manager = AppManager::new(paths.clone());
        let chosen = if subscription {
            manager.merge_vpn_profiles(vec![
                local_subscription_profile("A","A","192.0.2.1"),
                local_subscription_profile("old","Old","192.0.2.2"),
            ], vec![]).unwrap();
            "A".to_string()
        } else {
            manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles[0].id.clone()
        };
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(chosen.clone()), ..Default::default() }).unwrap();
        if subscription {
            manager.emit_ephemeral(|s| { s.active_profile = Some(chosen.clone()); s.mode = "vpn".into(); });
        }
        let try_import = || {
            if subscription {
                manager.merge_vpn_profiles(vec![
                    local_subscription_profile("fresh-a","A","192.0.2.1"),
                    local_subscription_profile("new","New","192.0.2.3"),
                ], vec![])
            } else {
                manager.import_vpn_profiles(
                    "vless://11111111-2222-3333-4444-555555555556@192.0.2.2:443?security=tls&sni=example.test#Other".into(),
                    None,
                )
            }
        };
        let original_state = std::fs::read(&paths.state_file).unwrap();
        let original_store = std::fs::read(&paths.secrets_file).unwrap();
        let before = manager.get_state();
        let path = if lock_state { &paths.state_file } else { &paths.secrets_file };
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(path).unwrap();
        assert!(try_import().is_err());
        assert!(std::fs::read(&paths.secrets_file).unwrap() == original_store, "failed import changed the profile file");
        assert!(std::fs::read(&paths.state_file).unwrap() == original_state, "failed import changed the settings file");
        assert_eq!(manager.get_state().revision, before.revision);
        assert_eq!(manager.get_state().profiles.len(), before.profiles.len());
        assert_eq!(manager.get_state().startup_vpn_profile, chosen);
        assert_eq!(manager.get_state().active_profile, before.active_profile);
        drop(held);
        let retry = try_import().unwrap();
        assert_eq!(retry.state.profiles.len(), 2);
        assert_eq!(retry.state.startup_vpn_profile, chosen);
        if subscription {
            assert_eq!(retry.state.active_profile.as_deref(), Some("A"));
            assert!(retry.state.profiles.iter().any(|p| p.id == "new"));
            assert!(!retry.state.profiles.iter().any(|p| p.id == "old"));
        } else {
            assert_eq!(retry.added, 1);
        }
        drop(manager);
        let reopened = AppManager::new(paths).get_state();
        assert_eq!(reopened.profiles.len(), 2);
        assert_eq!(reopened.startup_vpn_profile, chosen);
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_manual_import_pair_handles_each_locked_file_and_retry() {
        for lock_state in [true,false] { assert_import_error_preserves_pair_then_retries_once(false, lock_state); }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_subscription_refresh_pair_handles_each_locked_file_and_retry() {
        for lock_state in [true,false] { assert_import_error_preserves_pair_then_retries_once(true, lock_state); }
    }

    #[tokio::test]
    async fn storage_e2e_subscription_commands_check_store_before_processing_urls() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.state_file, b"invalid").unwrap();
        let manager = AppManager::new(paths);
        // Even a regression cannot make a request: neither argument is a usable destination.
        let fetch = manager.fetch_vpn_subscription(String::new()).await.expect_err("unusable store");
        assert!(fetch.to_string().contains("state.json"));
        let refresh = manager.refresh_vpn_subscription(String::new()).await.expect_err("unusable store");
        assert!(refresh.to_string().contains("state.json"));
    }

    const STORE_TEST_PROFILE: &str =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.test#Local";

    #[test]
    fn backup_export_rejects_an_in_flight_profile_operation_then_exports_a_coherent_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let manager = AppManager::new(test_paths(dir.path()));
        let pass = "local-export-fixture";
        {
            // Profile mutations own this guard until settings and secrets agree.
            let _changing_profiles = manager.op_lock.try_lock().unwrap();
            assert!(matches!(manager.export_encrypted_backup(pass.into()), Err(ZhubError::Busy(_))),
                "an in-flight profile edit must not produce an archive");
        }
        let profile = serde_json::json!({"id":"B","name":"Local B","kind":"socks","outbound":{"type":"socks","server":"192.0.2.1","server_port":1080}});
        manager.restore_backup_payload(serde_json::json!({
            "schema":1,"profiles":[profile],"startup_vpn_profile":"B","tele2drive_bridge":false
        })).unwrap();
        let raw = manager.export_encrypted_backup(pass.into()).unwrap();
        let bytes = base64::engine::general_purpose::STANDARD.decode(raw).unwrap();
        let payload = vpn::decrypt_backup(&bytes, pass).unwrap();
        assert_eq!(payload["startup_vpn_profile"], "B");
        assert_eq!(payload["profiles"][0]["id"], "B");
        assert_eq!(payload["tele2drive_bridge"], false);
        assert!(manager.op_lock.try_lock().is_ok());
    }

    fn restore_profile_fixture(manager: &AppManager, payload: serde_json::Value) -> ZhubResult<AppState> {
        let pass = "local-profile-restore-fixture";
        let encrypted = vpn::encrypt_backup(&payload, pass)?;
        manager.import_encrypted_backup(base64::engine::general_purpose::STANDARD.encode(encrypted), pass.into())
    }

    #[cfg(windows)]
    fn assert_profile_replacement_lock_and_retry(generated: bool, lock_state: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let original = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state;
        let old_id = original.profiles[0].id.clone();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(old_id.clone()), ..Default::default() }).unwrap();
        let pending = paths.config_dir.join("masque-pending.json");
        if generated { std::fs::write(&pending, b"synthetic pending marker").unwrap(); }
        let hosts = paths.lists_dir.join("zapret-hosts-user.txt");
        let initial_hosts = std::fs::read(&hosts).ok();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_store = std::fs::read(&paths.secrets_file).unwrap();
        let profile = serde_json::json!({"id":"fixture-B","name":"Fixture B","kind":"masque",
            "endpoint":{"type":"masque","server":"192.0.2.3","server_port":443}});
        let apply = |m: &AppManager| {
            if generated {
                // Start after registration: no external request or real credentials.
                let _op = m.op_lock.try_lock().unwrap();
                m.store_generated_warp_profile(serde_json::from_value(profile.clone()).unwrap())
            } else {
                restore_profile_fixture(m, serde_json::json!({"schema":1,"profiles":[profile],
                    "startup_vpn_profile":"fixture-B","simple_mode":!original.simple_mode,
                    "custom_domains":["storage-fixture.test"],"auto_check":false}))
            }
        };
        let locked = if lock_state { &paths.state_file } else { &paths.secrets_file };
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(locked).unwrap();
        let before = manager.get_state();
        assert!(apply(&manager).is_err());
        assert!(std::fs::read(&paths.state_file).unwrap() == before_state, "failed operation changed settings");
        assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store, "failed operation changed stored profiles");
        assert_eq!(manager.get_state().revision, before.revision);
        assert_eq!(manager.get_state().profiles[0].id, old_id);
        assert_eq!(manager.get_state().profiles.len(), 1);
        assert!(std::fs::read(&hosts).ok() == initial_hosts);
        if generated { assert_eq!(std::fs::read(&pending).unwrap(), b"synthetic pending marker"); }
        drop(held);
        drop(manager);
        let reopened = AppManager::new(paths.clone());
        assert_eq!(reopened.get_state().startup_vpn_profile, old_id);
        assert_eq!(reopened.get_state().profiles[0].id, old_id);
        assert_eq!(reopened.get_state().profiles.len(), 1);
        apply(&reopened).unwrap();
        drop(reopened);
        let after = AppManager::new(paths).get_state();
        assert!(after.profiles.iter().any(|p| p.id == "fixture-B"));
        if generated {
            assert_eq!(after.profiles.len(), 2);
            assert!(after.profiles.iter().any(|p| p.id == old_id));
            assert_eq!(after.startup_vpn_profile, old_id);
            assert!(!pending.exists());
        } else {
            assert_eq!(after.profiles.len(), 1);
            assert_eq!(after.startup_vpn_profile, "fixture-B");
            assert_eq!(after.simple_mode, !original.simple_mode);
            assert!(!after.auto_check);
            assert!(after.next_check_at.is_none());
            assert!(std::fs::read_to_string(hosts).unwrap().lines().any(|s| s == "storage-fixture.test"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_full_backup_restore_preserves_both_original_files_on_lock() {
        for lock_state in [true, false] { assert_profile_replacement_lock_and_retry(false, lock_state); }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_generated_masque_preserves_both_files_and_pending_until_success() {
        for lock_state in [true, false] { assert_profile_replacement_lock_and_retry(true, lock_state); }
    }

    #[cfg(windows)]
    #[test]
    fn storage_e2e_in_flight_generated_write_excludes_restore_and_import_until_rollback() {
        use std::{os::windows::fs::OpenOptionsExt, sync::mpsc, time::Duration};
        let deadline = Duration::from_secs(30);
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let before = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state;
        let old_id = before.profiles[0].id.clone();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_store = std::fs::read(&paths.secrets_file).unwrap();
        let pending = paths.config_dir.join("masque-pending.json");
        std::fs::write(&pending, b"local fixture").unwrap();
        let prepared: VpnProfileSecret = serde_json::from_value(serde_json::json!({
            "id":"generated","name":"Local MASQUE","kind":"masque","endpoint":{"type":"masque","server":"192.0.2.3","server_port":443}
        })).unwrap();
        let pass = "concurrent-storage-restore";
        let payload = serde_json::json!({"schema":1,"profiles":[{"id":"replacement","name":"Local fixture","kind":"socks",
            "outbound":{"type":"socks","server":"192.0.2.4","server_port":1080}}],"startup_vpn_profile":"replacement"});
        let archive = base64::engine::general_purpose::STANDARD.encode(vpn::encrypt_backup(&payload,pass).unwrap());
        // Hold the real writer at the save boundary, and deny even reads on the fixture
        // profile file until competing public commands have explicitly returned Busy.
        let save = manager.save_lock.lock().unwrap();
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&paths.secrets_file).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = {
            let m = Arc::clone(&manager);
            let p = prepared.clone();
            std::thread::spawn(move || {
                let _op = m.op_lock.try_lock().unwrap();
                entered_tx.send(()).unwrap();
                let failed = m.store_generated_warp_profile(p).is_err();
                done_tx.send(failed).unwrap();
            })
        };
        entered_rx.recv_timeout(deadline).expect("generated writer did not enter");
        let (busy_tx, busy_rx) = mpsc::channel();
        let others = {
            let m = Arc::clone(&manager);
            let blob = archive.clone();
            std::thread::spawn(move || {
                let import_busy = matches!(m.import_vpn_profiles(STORE_TEST_PROFILE.into(), None), Err(ZhubError::Busy(_)));
                let restore_busy = matches!(m.import_encrypted_backup(blob, pass.into()), Err(ZhubError::Busy(_)));
                busy_tx.send((import_busy, restore_busy)).unwrap();
            })
        };
        assert_eq!(busy_rx.recv_timeout(deadline).expect("competing calls hung"), (true, true));
        assert!(std::fs::read(&paths.state_file).unwrap() == before_state);
        drop(save);
        assert!(done_rx.recv_timeout(deadline).expect("storage rollback hung"));
        worker.join().unwrap();
        others.join().unwrap();
        drop(held);
        assert!(std::fs::read(&paths.state_file).unwrap() == before_state);
        assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store);
        assert_eq!(std::fs::read(&pending).unwrap(), b"local fixture");
        assert_eq!(manager.get_state().profiles[0].id, old_id);
        {
            let _op = manager.op_lock.try_lock().unwrap();
            assert_eq!(manager.store_generated_warp_profile(prepared).unwrap().profiles.len(), 2);
        }
        assert!(!pending.exists());
        assert_eq!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().state.profiles.len(), 3);
        assert_eq!(manager.import_encrypted_backup(archive, pass.into()).unwrap().profiles.len(), 1);
        drop(manager);
        let recovered = AppManager::new(paths).get_state();
        assert_eq!(recovered.startup_vpn_profile, "replacement");
        assert_eq!(recovered.profiles[0].id, "replacement");
    }

    #[cfg(windows)]
    #[test]
    fn backup_settings_only_write_failure_keeps_memory_disk_and_hostlist_at_previous_values() {
        use std::os::windows::fs::OpenOptionsExt;
        for requested in ["B", ""] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            let m = AppManager::new(paths.clone());
            m.merge_vpn_profiles(vec![
                local_subscription_profile("A","A","192.0.2.1"),
                local_subscription_profile("B","B","192.0.2.2"),
            ], vec![]).unwrap();
            m.update_settings(SettingsPatch { startup_vpn_profile: Some("A".into()), ..Default::default() }).unwrap();
            let before = m.get_state();
            let before_state = std::fs::read(&paths.state_file).unwrap();
            let before_store = std::fs::read(&paths.secrets_file).unwrap();
            let hosts = paths.lists_dir.join("zapret-hosts-user.txt");
            let before_hosts = std::fs::read(&hosts).ok();
            let pass = "settings-retry-fixture";
            let payload = serde_json::json!({"schema":1,"startup_vpn_profile":requested,
                "simple_mode":!before.simple_mode,"custom_domains":["restore-fixture.test"]});
            let archive = base64::engine::general_purpose::STANDARD.encode(vpn::encrypt_backup(&payload,pass).unwrap());
            let restore = |m: &AppManager| m.import_encrypted_backup(archive.clone(), pass.to_owned());
            let state_lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.state_file).unwrap();
            assert!(restore(&m).is_err());
            assert!(std::fs::read(&paths.state_file).unwrap() == before_state);
            assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store);
            assert!(std::fs::read(&hosts).ok() == before_hosts);
            let failed = m.get_state();
            assert_eq!(failed.startup_vpn_profile, "A", "failed settings restore was published in memory");
            assert_eq!(failed.simple_mode, before.simple_mode);
            assert_eq!(failed.revision, before.revision);
            drop(state_lock);
            drop(m);
            let reopened = AppManager::new(paths.clone());
            assert_eq!(reopened.get_state().startup_vpn_profile, "A");
            // A settings-only archive does not need to modify the profile file.
            let store_lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&paths.secrets_file).unwrap();
            for _ in 0..2 {
                let restored = restore(&reopened).unwrap();
                assert_eq!(restored.startup_vpn_profile, requested);
                assert_eq!(restored.simple_mode, !before.simple_mode);
                assert_eq!(restored.profiles.len(), 2);
            }
            assert!(std::fs::read(&paths.secrets_file).unwrap() == before_store);
            assert!(std::fs::read_to_string(hosts).unwrap().lines().any(|d| d == "restore-fixture.test"));
            drop(store_lock);
            drop(reopened);
            assert_eq!(AppManager::new(paths).get_state().startup_vpn_profile, requested);
        }
    }

    #[test]
    fn backup_settings_only_unknown_startup_does_not_lock_a_fresh_install() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let before = std::fs::read(&paths.state_file).ok();
        let accepted = restore_profile_fixture(&manager, serde_json::json!({
            "schema":1, "startup_vpn_profile":"missing"
        })).is_ok();
        let immediately_after = std::fs::read(&paths.state_file).ok();
        drop(manager);
        let reopened = AppManager::new(paths.clone());
        assert!(reopened.require_profile_store_ready().is_ok(), "settings-only restore locked the fresh installation after restart");
        assert!(!accepted, "an unknown explicit startup profile must be rejected");
        assert!(immediately_after == before, "invalid settings-only restore changed state.json");
        assert!(reopened.get_state().startup_vpn_profile.is_empty());
        assert!(!paths.secrets_file.exists());
    }

    #[test]
    fn backup_settings_only_startup_keeps_the_old_choice_on_error_and_accepts_explicit_clear() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.merge_vpn_profiles(vec![
            local_subscription_profile("A","A","192.0.2.1"),
            local_subscription_profile("B","B","192.0.2.2"),
        ], vec![]).unwrap();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("A".into()), ..Default::default() }).unwrap();
        let state = std::fs::read(&paths.state_file).unwrap();
        let profiles = std::fs::read(&paths.secrets_file).unwrap();
        let before = manager.get_state();
        let invalid = restore_profile_fixture(&manager, serde_json::json!({
            "schema":1, "startup_vpn_profile":"fixture-not-on-this-device", "simple_mode":!before.simple_mode
        }));
        let error = invalid.expect_err("settings-only restore accepted an unknown startup ID").to_string();
        assert!(error.contains("startup_vpn_profile") && !error.contains("fixture-not-on-this-device"));
        assert_eq!(manager.get_state().startup_vpn_profile, "A");
        assert_eq!(manager.get_state().simple_mode, before.simple_mode);
        assert!(std::fs::read(&paths.state_file).unwrap() == state);
        assert!(std::fs::read(&paths.secrets_file).unwrap() == profiles);
        let valid = restore_profile_fixture(&manager, serde_json::json!({"schema":1,"startup_vpn_profile":"B"})).unwrap();
        assert_eq!(valid.startup_vpn_profile, "B");
        let omitted = restore_profile_fixture(&manager, serde_json::json!({"schema":1})).unwrap();
        assert_eq!(omitted.startup_vpn_profile, "B");
        let clear = restore_profile_fixture(&manager, serde_json::json!({"schema":1,"startup_vpn_profile":""})).unwrap();
        assert!(clear.startup_vpn_profile.is_empty());
        assert!(std::fs::read(&paths.secrets_file).unwrap() == profiles);
        drop(manager);
        let reopened = AppManager::new(paths);
        assert!(reopened.get_state().startup_vpn_profile.is_empty());
        assert_eq!(reopened.get_state().profiles.len(), 2);
    }

    #[test]
    fn backup_profile_restore_rejects_the_whole_batch_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let before_state = std::fs::read(&paths.state_file).unwrap();
        let before_store = std::fs::read(&paths.secrets_file).unwrap();
        let before = manager.get_state();
        let good = serde_json::json!({"id":"B", "name":"New profile", "kind":"socks", "outbound":{"type":"socks","server":"example.test","server_port":443}});
        for (case, field) in [
            ("null field", serde_json::Value::Null),
            ("not an array", serde_json::json!({})),
            ("incomplete entry after valid", serde_json::json!([good, {"name":"incomplete"}])),
            ("null entry", serde_json::json!([null])),
            ("duplicate IDs", serde_json::json!([good, good])),
            ("empty id", serde_json::json!([{"id":" ", "name":"B", "kind":"socks", "outbound":{"type":"socks","server":"192.0.2.1","server_port":1080}}])),
            ("invalid endpoint shape", serde_json::json!([{"id":"B", "name":"B", "kind":"wireguard", "endpoint":42}])),
            ("no usable payload", serde_json::json!([{"id":"B", "name":"B", "kind":"wireguard", "endpoint":null}])),
        ] {
            let payload = serde_json::json!({"schema":1,"notifications":!before.notifications,"profiles":field});
            let restored = if case == "incomplete entry after valid" {
                // Exercise the real public entry point once, without re-encrypting each shape.
                restore_profile_fixture(&manager, payload)
            } else {
                manager.restore_backup_payload(payload)
            };
            let error = restored.err().unwrap_or_else(|| panic!("accepted invalid case: {case}"));
            assert!(error.to_string().contains("profiles"), "{case}: {error}");
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before_store, "{case}");
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), before_state, "{case}");
            assert_eq!(manager.get_state().revision, before.revision, "{case}");
        }
    }

    #[test]
    fn backup_profile_restore_distinguishes_omitted_legacy_and_explicit_empty() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap();
        let before = std::fs::read(&paths.secrets_file).unwrap();
        let prior_id = manager.get_state().profiles[0].id.clone();
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some(prior_id.clone()), ..Default::default() }).unwrap();
        let settings_only = manager.restore_backup_payload(serde_json::json!({"schema":1,"notifications":false})).unwrap();
        assert_eq!(settings_only.profiles.len(), 1);
        assert_eq!(settings_only.startup_vpn_profile, prior_id);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before);
        let replacement = serde_json::json!({"id":"next-B", "name":"Next", "kind":"socks", "outbound":{"type":"socks","server":"example.test","server_port":443}});
        let restored = manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[replacement]})).unwrap();
        assert_eq!(restored.profiles[0].id, "next-B");
        assert!(restored.startup_vpn_profile.is_empty());
        manager.update_settings(SettingsPatch { startup_vpn_profile: Some("next-B".into()), ..Default::default() }).unwrap();
        let same = manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[replacement]})).unwrap();
        assert_eq!(same.startup_vpn_profile, "next-B");
        let empty = manager.restore_backup_payload(serde_json::json!({"schema":1,"profiles":[]})).unwrap();
        assert!(empty.profiles.is_empty());
        assert!(empty.startup_vpn_profile.is_empty());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"[]");
    }

    #[tokio::test]
    async fn saved_native_profiles_validate_before_mode_and_runtime_effects() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let bad_awg = serde_json::json!({"id":"invalid-awg", "name":"AWG", "kind":"amneziawg",
            "awg_config":"[Interface]\nAddress = 192.0.2.3/32\n# private-fixture-marker\n"});
        let profiles: Vec<VpnProfileSecret> = serde_json::from_value(serde_json::json!([bad_awg])).unwrap();
        write_secrets_file(&paths, &profiles).unwrap();
        let saved = std::fs::read(&paths.secrets_file).unwrap();
        let mgr = AppManager::new(paths.clone());
        let error = match mgr.prepare_vpn(Some("invalid-awg"), "combined").await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("invalid native profile reached runtime preparation"),
        };
        assert!(error.contains("Saved") && error.contains("AmneziaWG") && error.contains("invalid"));
        assert!(!error.contains("private-fixture-marker"));
        assert!(!paths.config_dir.join("zhub-awg.conf").exists());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), saved);
        // An invalid replacement must fail before stopping the previous session.
        mgr.mutate_and_persist(|s| {
            s.mode = "vpn".into();
            s.active_profile = Some("previous-fixture".into());
        }).unwrap();
        assert!(mgr.connect_vpn("invalid-awg".into()).await.is_err());
        assert_eq!(mgr.get_state().mode, "vpn");
        assert_eq!(mgr.get_state().active_profile.as_deref(), Some("previous-fixture"));
        assert!(!paths.config_dir.join("zhub-awg.conf").exists());
    }

    #[test]
    fn state_load_detects_conflicting_store_without_partial_writes() {
        for conflict in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let mut stored = serde_json::json!({"id":"stable-id", "name":"Stable", "kind":"socks", "outbound":{"type":"socks","server":"192.0.2.1","server_port":443}});
            let native = serde_json::to_vec(&serde_json::json!([stored])).unwrap();
            std::fs::write(&paths.secrets_file, &native).unwrap();
            if conflict {
                stored["outbound"] = serde_json::json!({"type":"socks","server":"192.0.2.9","server_port":443,"tag":"private-fixture-marker"});
            }
            let additional = serde_json::json!({"id":"extra", "name":"Other", "kind":"socks", "outbound":{"type":"socks","server":"192.0.2.2","server_port":443}});
            let state = serde_json::to_vec(&serde_json::json!({"profiles":[additional, stored]})).unwrap();
            std::fs::write(&paths.state_file, &state).unwrap();
            let mgr = AppManager::new(paths.clone());
            if conflict {
                let err = mgr.require_profile_store_ready().expect_err("conflicting payloads share an id").to_string();
                assert!(err.contains("conflict") && !err.contains("private-fixture-marker"));
                assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), native);
                assert_eq!(std::fs::read(&paths.state_file).unwrap(), state);
                assert_eq!(mgr.get_state().profiles.len(), 1);
            } else {
                mgr.require_profile_store_ready().unwrap();
                let profiles = load_secrets_file(&paths).unwrap().unwrap();
                assert_eq!(profiles.len(), 2);
                assert_eq!(profiles.iter().filter(|p| p.id == "stable-id").count(), 1);
            }
        }
    }

    #[test]
    fn state_load_never_replaces_partially_migrated_legacy_profiles() {
        let legacy = serde_json::json!({"id":"legacy-B", "name":"Legacy", "kind":"socks", "outbound":{"type":"socks","server":"example.test","server_port":443}});
        for raw in [
            serde_json::json!([legacy, null]),
            serde_json::json!([legacy, legacy]),
            serde_json::json!({"unexpected":"private-fixture-marker"}),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let (profiles, _) = vpn::import_profiles_report(STORE_TEST_PROFILE, None).unwrap();
            write_secrets_file(&paths, &profiles).unwrap();
            let prior = std::fs::read(&paths.secrets_file).unwrap();
            let state = serde_json::to_vec(&serde_json::json!({"profiles":raw})).unwrap();
            std::fs::write(&paths.state_file, &state).unwrap();
            let manager = AppManager::new(paths.clone());
            assert!(manager.require_profile_store_ready().is_err(), "partial migration was accepted");
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), state);
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), prior);
        }
    }

    #[test]
    fn state_load_skips_removed_legacy_openvpn_profiles_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let kept = serde_json::json!({"id":"kept", "name":"Current", "kind":"socks", "outbound":{"type":"socks","server":"192.0.2.1","server_port":1080}});
        let legacy = serde_json::json!({"id":"legacy", "name":"Legacy", "kind":"openvpn", "ovpn_config":"client\nremote 192.0.2.2 443"});
        let raw = serde_json::to_vec(&serde_json::json!({"profiles":[kept, legacy]})).unwrap();
        std::fs::write(&paths.state_file, raw).unwrap();
        let mgr = AppManager::new(paths.clone());
        mgr.require_profile_store_ready().unwrap();
        let migrated = load_secrets_file(&paths).unwrap().unwrap();
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].id, "kept");
    }

    #[test]
    fn state_load_accepts_utf8_bom_on_legacy_windows_settings() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.state_file, b"\xef\xbb\xbf{\"auto\":false,\"notifications\":false}").unwrap();
        let (loaded, _, _) = load_initial_state(&paths).expect("UTF-8 BOM from Windows editor");
        assert!(!loaded.auto_check);
        assert!(!loaded.notifications);
    }

    #[test]
    fn state_load_invalid_data_preserves_both_stores_and_requires_restart() {
        for (invalid, reason) in [
            (br#"{"local-fixture-private-marker":"#.as_slice(), "invalid"),
            (b"[1,2]".as_slice(), "object"),
            (b"\xff\xfe".as_slice(), "invalid"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let (profiles, _) = vpn::import_profiles_report(STORE_TEST_PROFILE, None).unwrap();
            write_secrets_file(&paths, &profiles).unwrap();
            let original_store = std::fs::read(&paths.secrets_file).unwrap();
            std::fs::write(&paths.state_file, invalid).unwrap();

            let manager = AppManager::new(paths.clone());
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), invalid, "existing state overwritten");
            assert_eq!(manager.get_state().profiles.len(), 1);
            let error = manager.require_profile_store_ready().expect_err("must be read-only").to_string();
            assert!(error.contains("state.json") && error.contains(reason) && !error.contains("private-marker"));
            assert!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).is_err());
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), original_store);

            // External repair must not authorize stale in-memory defaults to overwrite it.
            let fixed = br#"{"notifications":false}"#;
            std::fs::write(&paths.state_file, fixed).unwrap();
            assert!(manager.mutate_and_persist(|s| s.notifications = true).is_err());
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), fixed);
            drop(manager);
            let restarted = AppManager::new(paths);
            restarted.require_profile_store_ready().unwrap();
            assert!(!restarted.get_state().notifications);
            assert_eq!(restarted.get_state().profiles.len(), 1);
        }
    }

    #[test]
    fn state_load_reports_independent_read_and_profile_errors_together() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.state_file).unwrap();
        std::fs::write(&paths.secrets_file, b"not-json").unwrap();
        let manager = AppManager::new(paths.clone());
        let error = manager.require_profile_store_ready().expect_err("both stores invalid").to_string();
        assert!(error.contains("state.json") && error.contains("read") && error.contains("secrets.json"));
        assert!(paths.state_file.is_dir());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"not-json");
    }

    #[test]
    fn profile_store_rejects_duplicate_ids_and_invalid_connection_shapes_on_startup() {
        let good = serde_json::json!({"id":"same-id", "name":"existing", "kind":"socks", "outbound":{"type":"socks","server":"192.0.2.1","server_port":1080}});
        let second = serde_json::json!({"id":"same-id", "name":"private-marker", "kind":"socks", "outbound":{"type":"socks","server":"192.0.2.1","server_port":1080}});
        let malformed = serde_json::json!({"id":"B", "name":"private-marker", "kind":"wireguard", "endpoint":42});
        for entries in [serde_json::json!([good, second]), serde_json::json!([good, malformed])] {
            let dir = tempfile::tempdir().unwrap();
            let paths = test_paths(dir.path());
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            let original_store = serde_json::to_vec_pretty(&entries).unwrap();
            let original_settings = br#"{"startup_vpn_profile":"same-id"}"#;
            std::fs::write(&paths.secrets_file, &original_store).unwrap();
            std::fs::write(&paths.state_file, original_settings).unwrap();
            let manager = AppManager::new(paths.clone());
            assert!(manager.get_state().history.iter().any(|e| !e.ok && e.detail.contains("secrets.json")));
            let error = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).expect_err("must not replace structurally invalid store").to_string();
            assert!(error.contains("invalid") && error.contains("secrets.json"));
            assert!(!error.contains("private-marker"));
            assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), original_store);
            assert_eq!(std::fs::read(&paths.state_file).unwrap(), original_settings);
        }
    }

    #[test]
    fn profile_store_skips_legacy_openvpn_records_without_rewriting() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let data = br#"[
            {"id":"A","name":"modern","kind":"socks","outbound":{"type":"socks","server":"192.0.2.1","server_port":1080}},
            {"id":"B","name":"legacy","kind":"openvpn","config":"client"}
        ]"#;
        std::fs::write(&paths.secrets_file, data).unwrap();
        let manager = AppManager::new(paths.clone());
        assert!(manager.require_profile_store_ready().is_ok());
        let profiles = manager.secrets.read().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, "A");
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), data);
    }

    #[test]
    fn oversized_import_does_not_limit_or_partially_replace_a_large_existing_store() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let existing: Vec<_> = (0..1001).map(|i| test_awg_native_profile(&format!("existing-{i}"))).collect();
        write_secrets_file(&paths, &existing).unwrap();
        let manager = AppManager::new(paths.clone());
        assert_eq!(manager.get_state().profiles.len(), 1001);
        let before = std::fs::read(&paths.secrets_file).unwrap();
        let node = serde_json::json!({"type":"socks","tag":"new","server":"192.0.2.1","server_port":1080});
        let document = serde_json::to_string(&vec![node; 1001]).unwrap();
        assert!(manager.import_vpn_profiles(document, None).is_err());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), before);
        assert!(manager.secrets.read().unwrap().iter().eq(&existing));
        assert_eq!(AppManager::new(paths).get_state().profiles.len(), 1001);
    }

    #[test]
    fn profile_store_missing_allows_first_import() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        assert_eq!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().added, 1);
        assert_eq!(AppManager::new(paths).get_state().profiles.len(), 1);
    }

    #[test]
    fn profile_store_invalid_preserves_original_and_legacy_until_restart() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let broken = br#"[{"id":"local-fixture","name":"#;
        let old_profile = crate::warp::build_warp_wireguard_profile(
            "test-private".into(), "test-peer".into(), vec!["192.0.2.1/32".into()], None, None,
        );
        let legacy = serde_json::to_vec(&serde_json::json!({"profiles":[old_profile]})).unwrap();
        std::fs::write(&paths.secrets_file, broken).unwrap();
        std::fs::write(&paths.state_file, &legacy).unwrap();
        let manager = AppManager::new(paths.clone());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), broken);
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), legacy);
        let err = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).expect_err("must protect existing VPN store");
        assert!(err.to_string().contains("invalid"), "{err}");
        assert!(err.to_string().contains("restart"));
        assert!(manager.get_state().history.iter().any(|e| !e.ok && e.detail.contains("secrets.json")));
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), broken);
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), legacy);
        // Repair is deliberate: this stale manager must never overwrite the newly restored file.
        std::fs::write(&paths.secrets_file, b"[]").unwrap();
        assert!(manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).is_err());
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"[]");
        drop(manager);
        let restarted = AppManager::new(paths);
        assert_eq!(restarted.get_state().profiles.len(), 1);
        assert_eq!(restarted.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).unwrap().added, 1);
    }

    #[test]
    fn profile_store_missing_with_saved_references_keeps_state_and_does_not_create_store() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let state = br#"{"startup_vpn_profile":"previous-id","combined_profile":"previous-id"}"#;
        std::fs::write(&paths.state_file, state).unwrap();
        let manager = AppManager::new(paths.clone());
        let err = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .expect_err("must not replace a missing store with a fresh one");
        assert!(err.to_string().contains("missing"), "{err}");
        assert_eq!(std::fs::read(&paths.state_file).unwrap(), state);
        assert!(!paths.secrets_file.exists());
    }

    #[tokio::test]
    async fn profile_store_read_only_blocks_settings_backup_and_smart_import_early() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.secrets_file, b"not-json").unwrap();
        let manager = AppManager::new(paths);
        let before = manager.get_state();
        let settings = manager.update_settings(SettingsPatch {
            notifications: Some(!before.notifications),
            ..Default::default()
        });
        assert!(settings.is_err());
        assert_eq!(manager.get_state().notifications, before.notifications);
        assert!(manager.mutate_and_persist(|s| s.notifications = !s.notifications).is_err());
        assert_eq!(manager.get_state().revision, before.revision);
        // No network endpoint or credentials are passed to either check.
        let error = manager.export_encrypted_backup("local-test-only".into()).expect_err("must not export an incomplete backup");
        assert!(error.to_string().contains("secrets.json"));
        let error = manager.import_vpn_smart(String::new(), None).await.expect_err("must preflight the local store before processing smart input");
        assert!(error.to_string().contains("secrets.json"));
    }

    #[test]
    fn profile_store_read_error_is_not_an_empty_install() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.secrets_file).unwrap();
        let manager = AppManager::new(paths.clone());
        // Remove the unusable entry so a write would normally succeed.
        std::fs::remove_dir(&paths.secrets_file).unwrap();
        let err = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None).expect_err("must protect existing VPN store");
        assert!(err.to_string().contains("read"), "{err}");
        assert!(!paths.secrets_file.exists());
    }

    #[test]
    fn studio_preview_then_local_import_preserves_existing_session_and_policy() {
        // Entirely synthetic profile-store transaction: no runtime starts or
        // network calls. "vpn" represents an explicitly constructed state.
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let id = manager.import_vpn_profiles(STORE_TEST_PROFILE.into(), None)
            .unwrap().state.profiles[0].id.clone();
        {
            let mut state = manager.state.write().unwrap();
            state.mode = "vpn".into();
            state.active_profile = Some(id.clone());
            state.combined_profile = Some(id.clone());
            state.startup_vpn_profile = id.clone();
            state.combined_default_route = "vpn".into();
            state.combined_rules = vec![AppRouteRule {
                process: "fixture.exe".into(), route: "direct".into(),
            }];
            state.domain_rules = vec![DomainRouteRule {
                domain_suffix: "example.test".into(), route: "vpn".into(), source: "manual".into(),
            }];
        }
        let before = manager.get_state();
        let old_secret_bytes = std::fs::read(&paths.secrets_file).unwrap();
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let peer = base64::engine::general_purpose::STANDARD.encode([8u8; 32]);
        let config = format!("[Interface]\nPrivateKey = {key}\nAddress = 192.0.2.3/32\nMTU = 1380\n[Peer]\nPublicKey = {peer}\nEndpoint = 192.0.2.9:51820\nAllowedIPs = 192.0.2.0/24\n");
        let preview = vpn::preview_local_vpn_profile(&config).unwrap();
        assert_eq!(preview.route_count, 1);
        assert!(!preview.default_ipv4 && !preview.default_ipv6);
        assert_eq!(manager.get_state().revision, before.revision);
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), old_secret_bytes);
        let saved = manager.import_vpn_profiles(config, Some("Studio fixture".into())).unwrap();
        assert_eq!(saved.added, 1);
        assert!(saved.rejected.is_empty());
        assert_eq!(saved.state.profiles.len(), 2);
        assert_eq!(saved.state.mode, before.mode);
        assert_eq!(saved.state.active_profile, before.active_profile);
        assert_eq!(saved.state.combined_profile, before.combined_profile);
        assert_eq!(saved.state.startup_vpn_profile, before.startup_vpn_profile);
        assert_eq!(saved.state.combined_default_route, before.combined_default_route);
        assert_eq!(serde_json::to_value(&saved.state.combined_rules).unwrap(),
                   serde_json::to_value(&before.combined_rules).unwrap());
        assert_eq!(serde_json::to_value(&saved.state.domain_rules).unwrap(),
                   serde_json::to_value(&before.domain_rules).unwrap());
        let stored = load_secrets_file(&paths).unwrap().unwrap();
        let new_profile = stored.iter().find(|p| p.name == "Studio fixture").unwrap();
        let endpoint = new_profile.endpoint.as_ref().unwrap();
        assert_eq!(endpoint["peers"][0]["allowed_ips"], serde_json::json!(["192.0.2.0/24"]));
        assert_eq!(endpoint["mtu"], 1380);
        // No key values are exposed in the public state.
        let public = serde_json::to_string(&saved.state).unwrap();
        assert!(!public.contains(&key) && !public.contains(&peer));
        assert!(manager.running_vpn.try_read().unwrap().is_none());
    }

    #[test]
    fn warp_preflight_keeps_supported_formats_and_explicit_masque_consent() {
        assert_eq!(validate_warp_profile_format(None).unwrap(), None);
        for (input, canonical) in [
            (" WireGuard ", "wireguard"), ("AmneziaWG", "amneziawg"),
            ("amneziawg_native", "amneziawg_native"), ("masque-accepted", "masque-accepted"),
        ] {
            assert_eq!(validate_warp_profile_format(Some(input)).unwrap(), Some(canonical));
        }
    }

    #[tokio::test]
    async fn warp_preflight_rejects_unknown_format_before_registration() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        // Keep a second guard in place even if format checking regresses: this test must never register.
        std::fs::write(&paths.secrets_file, b"not-json").unwrap();
        let manager = AppManager::new(paths.clone());
        for format in ["masque", "masque-accepted ", "MASQUE-ACCEPTED", "unknown", ""] {
            let error = manager.generate_warp_profile(Some(format), None).await.expect_err("invalid format");
            assert!(matches!(error, ZhubError::Validation { ref field, .. } if field == "format"),
                "wrong error for invalid format: {error}");
        }
        assert_eq!(std::fs::read(&paths.secrets_file).unwrap(), b"not-json");
        assert!(!paths.config_dir.join("masque-pending.json").exists());
    }

    #[tokio::test]
    async fn warp_generation_preserves_named_import_and_selected_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let mut imported = crate::warp::build_warp_wireguard_profile(
            "test-private".into(), "test-peer".into(), vec!["192.0.2.1/32".into()], None, None,
        );
        imported.id = "import-id".into();
        imported.source_group = None;
        let mut generated = imported.clone();
        generated.id = "warp-0123abcd".into();
        generated.source_group = Some("Cloudflare WARP".into());
        {
            let mut state = mgr.state.write().unwrap();
            state.profiles.push(imported.to_summary(None));
            state.combined_profile = Some(imported.id.clone());
            state.startup_vpn_profile = imported.id.clone();
        }
        mgr.secrets.write().unwrap().push(imported);
        let state = mgr.store_generated_warp_profile(generated.clone()).unwrap();
        assert_eq!(state.profiles.len(), 2);
        assert!(state.profiles.iter().any(|p| p.id == "import-id"));
        assert_eq!(state.combined_profile.as_deref(), Some("import-id"));
        assert_eq!(state.startup_vpn_profile, "import-id");
        let persisted = load_secrets_file(&mgr.paths).unwrap().unwrap();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].id, "import-id");
        assert_eq!(persisted[1].id, generated.id);
        assert_eq!(persisted[1].name, "Cloudflare WARP (2)");

        // Regeneration while a previous generated profile is selected must
        // leave its tunnel and saved startup selection alone.
        {
            let mut state = mgr.state.write().unwrap();
            state.mode = "vpn".into();
            state.active_profile = Some(generated.id.clone());
            state.combined_profile = state.active_profile.clone();
            state.startup_vpn_profile = generated.id.clone();
        }
        let mut another = generated.clone();
        another.id = "warp-0123abce".into();
        let state = mgr.store_generated_warp_profile(another.clone()).unwrap();
        assert_eq!(state.profiles.len(), 3);
        assert_eq!(state.profiles.last().unwrap().name, "Cloudflare WARP (3)");
        assert_eq!(state.mode, "vpn");
        assert_eq!(state.active_profile.as_deref(), Some(generated.id.as_str()));
        assert_eq!(state.combined_profile, state.active_profile);
        assert_eq!(state.startup_vpn_profile, generated.id);

        assert!(mgr.store_generated_warp_profile(another).is_err());
        assert_eq!(load_secrets_file(&mgr.paths).unwrap().unwrap().len(), 3);
        assert_eq!(mgr.get_state().profiles.len(), 3);
    }

    #[tokio::test]
    async fn warp_generator_pinned_cloudflare_address_survives_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        for addr in ["188.114.97.66:4500", "162.159.192.1:500"] {
            let mut profile = serde_json::to_value(crate::warp::build_warp_amneziawg_singbox_profile(
                "test-private".into(), "test-peer".into(), vec!["172.16.0.2/32".into()], None, addr,
            )).unwrap();
            profile["warp_routing"] = serde_json::json!({"pin_endpoint":true});
            let id = profile["id"].as_str().unwrap().to_string();
            *mgr.secrets.write().unwrap() = vec![serde_json::from_value(profile).unwrap()];
            let session = mgr.prepare_vpn(Some(&id), "vpn").await.unwrap();
            let peers = session._warp_relay.as_ref().unwrap().peer_ips();
            assert_eq!(peers, vec![addr.parse::<std::net::SocketAddr>().unwrap().ip()]);
        }
    }

    #[tokio::test]
    async fn warp_start_cancelled_while_staging_does_not_publish_stale_session() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let profile = crate::warp::build_warp_wireguard_profile(
            "test".into(), "peer".into(), vec!["172.16.0.2/32".into()], None, Some("192.0.2.1:500"),
        );
        let id = profile.id.clone();
        *mgr.secrets.write().unwrap() = vec![profile];
        let guard = mgr.vpn_guard.lock().await;
        let connect = mgr.connect_vpn(id);
        let off = async {
            while mgr.switch_epoch.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            let request = mgr.set_mode("off".into());
            tokio::pin!(request);
            tokio::select! {
                biased;
                _ = &mut request => panic!("operation lock was not held"),
                _ = tokio::task::yield_now() => {}
            }
            drop(guard);
            request.await.unwrap()
        };
        let (first, last) = tokio::join!(connect, off);
        assert!(matches!(first, Err(ZhubError::Cancelled)));
        assert_eq!(last.mode, "off");
        assert!(!mgr.paths.config_dir.join("sing-box.json").exists());
    }

    #[tokio::test]
    async fn warp_start_generated_profiles_use_fast_handshakes_on_supported_lx() {
        let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX_LX") else { return };
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let local = mgr.paths.data_dir.join("bin").join(format!("sing-box{}", std::env::consts::EXE_SUFFIX));
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::copy(&bin, &local).unwrap();
        let key = base64::engine::general_purpose::STANDARD.encode([1; 32]);
        let peer = base64::engine::general_purpose::STANDARD.encode([2; 32]);
        let address = vec!["172.16.0.2/32".into()];
        let wg = crate::warp::build_warp_wireguard_profile(
            key.clone(), peer.clone(), address.clone(), None, Some("192.0.2.1:500"),
        );
        let awg = crate::warp::build_warp_amneziawg_singbox_profile(
            key, peer, address, None, "192.0.2.1:500",
        );
        let mut imported = wg.clone();
        imported.id = "imported-wireguard".into();
        for (profile, generated) in [(wg, true), (awg, true), (imported, false)] {
            let id = profile.id.clone();
            *mgr.secrets.write().unwrap() = vec![profile];
            for mode in ["vpn", "combined"] {
                let start = mgr.prepare_vpn(Some(&id), mode).await.unwrap();
                let cfg: serde_json::Value = serde_json::from_slice(&start.bytes).unwrap();
                assert_eq!(cfg.pointer("/endpoints/0/rekey_timeout"), generated.then_some(&serde_json::json!(1)));
                let path = dir.path().join("warp-check.json");
                std::fs::write(&path, &*start.bytes).unwrap();
                assert!(std::process::Command::new(&bin).args(["check", "-c"])
                    .arg(path).status().unwrap().success(), "{mode}");
            }
        }
    }

    #[tokio::test]
    async fn warp_generator_legacy_split_settings_do_not_override_zhub_rules() {
        use serde_json::{json, Value};
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let mut profile = serde_json::to_value(crate::warp::build_warp_wireguard_profile(
            base64::engine::general_purpose::STANDARD.encode([1; 32]),
            base64::engine::general_purpose::STANDARD.encode([2; 32]), vec!["172.16.0.2/32".into()],
            None, Some("192.0.2.1:500"),
        )).unwrap();
        profile["warp_routing"] = json!({"services":["youtube", "telegram"], "exclude_lan":true});
        let id = profile["id"].as_str().unwrap().to_string();
        {
            let mut st = mgr.state.write().unwrap();
            st.combined_default_route = "vpn".into();
            st.domain_rules.push(DomainRouteRule {
                domain_suffix: "studio.youtube.com".into(), route: "direct".into(), source: "manual".into(),
            });
        }
        mgr.store_generated_warp_profile(serde_json::from_value(profile).unwrap()).unwrap();
        *mgr.secrets.write().unwrap() = load_secrets_file(&mgr.paths).unwrap().unwrap();
        for mode in ["vpn", "combined"] {
            let start = mgr.prepare_vpn(Some(&id), mode).await.unwrap();
            let cfg: Value = serde_json::from_slice(&start.bytes).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let direct = if mode == "combined" { "bypass" } else { "direct" };
            assert!(rules.iter().any(|r| r["domain_suffix"][0] == "studio.youtube.com"
                && r["outbound"] == direct), "{mode}");
            assert!(!cfg.to_string().contains("telegram.org"));
            assert!(!cfg["inbounds"][1]["route_exclude_address"].to_string().contains("192.168.0.0/16"));
            let sets = cfg["route"]["rule_set"].as_array().unwrap();
            let vpn_default = sets.iter().find(|s| s["tag"] == "apps-default-vpn").unwrap();
            let file = std::fs::read(vpn_default["path"].as_str().unwrap()).unwrap();
            assert_ne!(serde_json::from_slice::<Value>(&file).unwrap()["rules"], json!([]));
            let live = start.live_routes.as_ref().unwrap();
            let staged = live.stage(&mgr.paths, &start.bytes, "vpn", &[]).await.unwrap();
            assert!(!staged.has_changes(), "global VPN default already applies");
            if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
                let path = dir.path().join("warp-check.json");
                std::fs::write(&path, &*start.bytes).unwrap();
                assert!(std::process::Command::new(bin).args(["check", "-c"])
                    .arg(path).status().unwrap().success(), "{mode}");
            }
        }
        assert_eq!(mgr.get_state().combined_default_route, "vpn");
        assert_eq!(mgr.get_state().domain_rules.len(), 1);
    }

    #[tokio::test]
    async fn warp_amneziawg_profile_supports_combined_split_routing_and_relay() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let profile = crate::warp::build_warp_amneziawg_singbox_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            Some(vec![1, 2, 3]),
            "127.0.0.1:2408",
        );
        let id = profile.id.clone();
        let summary = profile.to_summary(None);
        {
            let mut st = mgr.state.write().unwrap();
            st.profiles = vec![summary];
            st.combined_default_route = "zapret".to_string();
            st.combined_rules = vec![AppRouteRule {
                process: "discord.exe".to_string(),
                route: "vpn".to_string(),
            }];
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "usher.ttvnw.net".to_string(),
                route: "vpn".to_string(),
                source: "manual".to_string(),
            }];
        }
        *mgr.secrets.write().unwrap() = vec![profile];

        let started = mgr.prepare_vpn(Some(&id), "combined").await.expect("prepare combined WARP AWG");
        assert!(started._warp_relay.is_some());
        let cfg: serde_json::Value = serde_json::from_slice(&started.bytes).unwrap();
        assert_eq!(cfg.pointer("/endpoints/0/peers/0/address").and_then(|v| v.as_str()), Some("127.0.0.1"));
        let port = cfg.pointer("/endpoints/0/peers/0/port").and_then(|v| v.as_u64()).unwrap();
        assert_ne!(port, 2408);
        let excluded = cfg
            .pointer("/inbounds/1/route_exclude_address")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(excluded.iter().any(|v| v.as_str() == Some("127.0.0.1/32")));
    }

    #[tokio::test]
    async fn geo_bypass_modes_do_not_auto_enable_twitch_when_services_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));

        let after_vpn = mgr
            .set_twitch_1080p_mode("vpn".to_string(), None, Some(Vec::new()))
            .await
            .expect("select vpn with empty services");
        assert_eq!(after_vpn.game_settings.twitch_1080p_mode, "vpn");
        assert!(after_vpn.game_settings.geo_services.is_empty());
        assert!(
            !after_vpn
                .domain_rules
                .iter()
                .any(|r| r.source == crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE)
        );
        assert!(after_vpn.game_settings.twitch_sni_active_ip.is_none());

        let after_sni = mgr
            .set_twitch_1080p_mode("sni_proxy".to_string(), None, Some(Vec::new()))
            .await
            .expect("select sni_proxy with empty services");
        assert_eq!(after_sni.game_settings.twitch_1080p_mode, "sni_proxy");
        assert!(after_sni.game_settings.geo_services.is_empty());
        assert!(
            !after_sni
                .domain_rules
                .iter()
                .any(|r| r.source == crate::twitch_1080p::TWITCH_DOMAIN_RULE_SOURCE)
        );
        assert!(after_sni.game_settings.twitch_sni_active_ip.is_none());
        assert!(after_sni.game_settings.twitch_sni_last_ms.is_none());
    }

    #[test]
    fn backup_restore_rejects_while_zapret_active() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        let blob = mgr.export_encrypted_backup("correct-horse-battery-staple".to_string()).unwrap();

        {
            let mut st = mgr.state.write().unwrap();
            st.mode = "zapret".to_string();
            st.zapret_active = true;
            st.active_profile = None;
        }

        let err = mgr
            .import_encrypted_backup(blob, "correct-horse-battery-staple".to_string())
            .unwrap_err();
        assert!(matches!(err, ZhubError::Busy(_)), "expected Busy, got {err:?}");
    }

    #[test]
    fn backup_roundtrip_syncs_custom_excludes_and_zapret2_hostlists() {
        let dir_a = tempfile::tempdir().unwrap();
        let paths_a = test_paths(dir_a.path());
        let mgr_a = AppManager::new(paths_a.clone());
        {
            let mut st = mgr_a.state.write().unwrap();
            st.custom_domains = vec!["my-custom.example".to_string()];
        }
        game_fixes::write_user_exclude_domains(&paths_a, &["skip-me.example".to_string()]).unwrap();
        let blob_with_excludes = mgr_a.export_encrypted_backup("correct-horse-battery-staple".to_string()).unwrap();

        // Restore onto a second installation with different local excludes and an enabled game fix.
        let dir_b = tempfile::tempdir().unwrap();
        let paths_b = test_paths(dir_b.path());
        let mgr_b = AppManager::new(paths_b.clone());
        game_fixes::write_user_exclude_domains(&paths_b, &["other-pc.example".to_string()]).unwrap();
        let fix = game_fixes::builtin_game_fixes()
            .into_iter()
            .find(|f| !f.domains.is_empty())
            .expect("at least one builtin game fix with domains");
        let fix_domain = fix.domains[0].to_ascii_lowercase();
        {
            let mut st = mgr_b.state.write().unwrap();
            st.game_settings.enabled_fixes = vec![fix.id.clone()];
        }

        mgr_b
            .import_encrypted_backup(blob_with_excludes, "correct-horse-battery-staple".to_string())
            .expect("restore backup with excludes");

        assert_eq!(
            game_fixes::read_user_exclude_domains(&paths_b),
            vec!["skip-me.example".to_string()]
        );
        let z1_user = platform::read_hostlist_file(&paths_b.lists_dir.join("zapret-hosts-user.txt"));
        let z2_user = platform::read_hostlist_file(&paths_b.lists_dir.join("list-general-user.txt"));
        let z2_excl = platform::read_hostlist_file(&paths_b.lists_dir.join("list-exclude-user.txt"));
        assert!(z1_user.contains(&"my-custom.example".to_string()));
        assert!(z2_user.contains(&"my-custom.example".to_string()));
        assert!(z2_user.contains(&fix_domain));
        assert!(z2_excl.contains(&"skip-me.example".to_string()));
        assert!(!z2_excl.contains(&"other-pc.example".to_string()));

        // Legacy archive without custom_exclude_domains preserves local excludes.
        let legacy_payload = serde_json::json!({
            "schema": 1,
            "custom_domains": ["legacy.example"]
        });
        let legacy_blob = base64::engine::general_purpose::STANDARD
            .encode(vpn::encrypt_backup(&legacy_payload, "correct-horse-battery-staple").unwrap());
        mgr_b
            .import_encrypted_backup(legacy_blob, "correct-horse-battery-staple".to_string())
            .expect("restore legacy backup");
        assert_eq!(
            game_fixes::read_user_exclude_domains(&paths_b),
            vec!["skip-me.example".to_string()]
        );

        // Explicit empty custom_exclude_domains clears local excludes.
        let empty_excl_payload = serde_json::json!({
            "schema": 1,
            "custom_domains": ["clean.example"],
            "custom_exclude_domains": []
        });
        let empty_excl_blob = base64::engine::general_purpose::STANDARD
            .encode(vpn::encrypt_backup(&empty_excl_payload, "correct-horse-battery-staple").unwrap());
        mgr_b
            .import_encrypted_backup(empty_excl_blob, "correct-horse-battery-staple".to_string())
            .expect("restore backup with empty excludes");
        assert!(game_fixes::read_user_exclude_domains(&paths_b).is_empty());
    }

    #[tokio::test]
    async fn subscription_refresh_cannot_resurrect_deleted_or_reimported_group() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let sub_url = "https://example.com/sub/alpha";
        let sub_id = subscription_id_for_url(sub_url);
        let make_secret = |id: &str, name: &str| VpnProfileSecret {
            id: id.to_string(),
            name: name.to_string(),
            kind: "vless".to_string(),
            outbound: Some(serde_json::json!({
                "type": "vless",
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111"
            })),
            endpoint: None,
            awg_config: None,
            source_url: Some(sub_url.to_string()),
            source_group: Some("Alpha".to_string()),
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };
        let meta = SubscriptionMeta {
            subscription_id: sub_id.clone(),
            ..Default::default()
        };

        // Initial import
        mgr.merge_vpn_profiles_with_meta(
            vec![make_secret("node-1", "Node 1")],
            vec![],
            vec![meta.clone()],
        )
        .expect("initial import");
        let gen_before_delete = mgr.subscription_generation(&sub_id);

        // User deletes the group while a refresh is in flight
        mgr.delete_vpn_group(format!("sub:{sub_id}"))
            .await
            .expect("delete group");
        assert!(mgr.get_state().profiles.is_empty());
        assert!(!mgr.get_state().subscriptions.contains_key(&sub_id));

        // Stale refresh response arrives -> must be rejected without resurrecting the group
        let err = mgr
            .merge_vpn_profiles_with_meta_inner(
                vec![make_secret("node-2", "Node 2")],
                vec![],
                vec![meta.clone()],
                Some((sub_id.clone(), gen_before_delete)),
            )
            .unwrap_err();
        assert!(matches!(err, ZhubError::NotFound(_)), "expected NotFound, got {err:?}");
        assert!(mgr.get_state().profiles.is_empty());
        assert!(!mgr.get_state().subscriptions.contains_key(&sub_id));
        assert!(mgr.secrets.read().unwrap().is_empty());

        // User re-imports the same URL; stale refresh from before re-import must still be rejected
        mgr.merge_vpn_profiles_with_meta(
            vec![make_secret("node-new", "Node New")],
            vec![],
            vec![meta.clone()],
        )
        .expect("re-import");
        let err2 = mgr
            .merge_vpn_profiles_with_meta_inner(
                vec![make_secret("node-stale", "Node Stale")],
                vec![],
                vec![meta],
                Some((sub_id.clone(), gen_before_delete)),
            )
            .unwrap_err();
        assert!(matches!(err2, ZhubError::NotFound(_)), "expected NotFound, got {err2:?}");
        assert_eq!(mgr.get_state().profiles.len(), 1);
        assert_eq!(mgr.get_state().profiles[0].name, "Node New");
    }

    #[tokio::test]
    async fn favorite_profiles_persist_prune_on_delete_and_roundtrip_in_backup() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let make_secret = |id: &str, name: &str| VpnProfileSecret {
            id: id.to_string(),
            name: name.to_string(),
            kind: "vless".to_string(),
            outbound: Some(serde_json::json!({
                "type": "vless",
                "tag": "vpn",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111"
            })),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: Some("Manual".to_string()),
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };

        mgr.merge_vpn_profiles_with_meta(
            vec![make_secret("p1", "Germany"), make_secret("p2", "Netherlands")],
            vec![],
            vec![],
        )
        .expect("import two profiles");

        // Setting favorites deduplicates and ignores unknown IDs
        let updated = mgr
            .update_settings(SettingsPatch {
                favorite_profiles: Some(vec![
                    "p1".to_string(),
                    "p1".to_string(),
                    "missing".to_string(),
                    "p2".to_string(),
                ]),
                ..Default::default()
            })
            .expect("update favorite_profiles");
        assert_eq!(updated.favorite_profiles, vec!["p1", "p2"]);

        // Persists across reload
        let reloaded = AppManager::new(paths.clone());
        assert_eq!(reloaded.get_state().favorite_profiles, vec!["p1", "p2"]);

        // Export backup while both are favorited
        let backup = reloaded
            .export_encrypted_backup("test-passphrase-123".to_string())
            .expect("export backup");

        // Deleting a profile removes it from favorite_profiles
        let after_del = reloaded
            .delete_vpn("p1".to_string())
            .await
            .expect("delete p1");
        assert_eq!(after_del.favorite_profiles, vec!["p2"]);

        // Restoring backup restores both profiles and both favorites
        let restored = reloaded
            .import_encrypted_backup(backup, "test-passphrase-123".to_string())
            .expect("import backup");
        assert_eq!(restored.favorite_profiles, vec!["p1", "p2"]);
    }

    #[tokio::test]
    async fn imported_amneziawg_preserves_profile_dns_and_routes_hub_check_dns_through_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = AppManager::new(test_paths(dir.path()));
        assert!(mgr.test_singbox_for_native_awg);

        let priv_key = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let pub_key = base64::engine::general_purpose::STANDARD.encode([4u8; 32]);
        let ini = format!(
            "[Interface]\n\
             PrivateKey = {priv_key}\n\
             Address = 10.8.1.2/32\n\
             DNS = search.internal, 2606:4700:4700::1111, 10.8.0.1, 1.1.1.1\n\
             MTU = 1320\n\
             Jc = 4\n\
             Jmin = 10\n\
             Jmax = 50\n\
             S1 = 15\n\
             S2 = 25\n\
             H1 = 1000\n\
             H2 = 2000\n\
             H3 = 3000\n\
             H4 = 4000\n\
             \n\
             [Peer]\n\
             PublicKey = {pub_key}\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = 127.0.0.1:51820\n\
             PersistentKeepalive = 25\n"
        );
        let (mut profiles, _) = vpn::import_profiles_report(&ini, Some("Polyandia")).unwrap();
        let profile = profiles.remove(0);
        let id = profile.id.clone();
        {
            let mut st = mgr.state.write().unwrap();
            st.profiles = vec![profile.to_summary(None)];
            st.combined_default_route = "direct".to_string();
            st.combined_rules = vec![AppRouteRule {
                process: "browser.exe".to_string(),
                route: "direct".to_string(),
            }];
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "gstatic.com".to_string(),
                route: "direct".to_string(),
                source: "manual".to_string(),
            }];
        }
        *mgr.secrets.write().unwrap() = vec![profile];

        for mode in ["vpn", "combined"] {
            let start = mgr
                .prepare_vpn(Some(&id), mode)
                .await
                .unwrap_or_else(|e| panic!("prepare_vpn({mode}) failed: {e}"));
            let cfg: serde_json::Value = serde_json::from_slice(&start.bytes).unwrap();
            let dns_server = cfg["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["tag"] == "dns")
                .expect("primary tunnel dns server");
            assert_eq!(dns_server["server"], "10.8.0.1", "mode={mode}");
            assert_eq!(dns_server["detour"], "vpn", "mode={mode}");

            let dns_rules = cfg["dns"]["rules"].as_array().expect("dns.rules");
            let hub_dns = if mode == "combined" {
                assert_eq!(dns_rules[0]["inbound"], serde_json::json!(["strategy-check"]), "mode={mode}");
                assert_eq!(dns_rules[0]["server"], "bootstrap", "mode={mode}");
                &dns_rules[1]
            } else {
                &dns_rules[0]
            };
            assert_eq!(hub_dns["inbound"], serde_json::json!(["hub-check"]), "mode={mode}");
            assert_eq!(hub_dns["server"], "dns", "mode={mode}");
            assert!(hub_dns.get("strategy").is_none(), "deprecated dns.rules strategy in mode={mode}");
            let route_rules = cfg["route"]["rules"].as_array().expect("route.rules");
            let hub_route = if mode == "combined" {
                assert_eq!(route_rules[0]["inbound"], serde_json::json!(["strategy-check"]), "mode={mode}");
                assert_eq!(route_rules[0]["outbound"], "direct", "mode={mode}");
                &route_rules[1]
            } else {
                &route_rules[0]
            };
            assert_eq!(hub_route["inbound"], serde_json::json!(["hub-check"]), "mode={mode}");
            assert_eq!(hub_route["action"], "resolve", "mode={mode}");
            assert_eq!(hub_route["strategy"], "ipv4_only", "mode={mode}");
            assert!(start.route_check_proxy.is_some(), "route-check proxy must be prepared in mode={mode}");

            if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
                let path = dir.path().join(format!("awg-dns-{mode}.json"));
                std::fs::write(&path, &*start.bytes).unwrap();
                assert!(
                    std::process::Command::new(bin)
                        .args(["check", "-c"])
                        .arg(&path)
                        .status()
                        .unwrap()
                        .success(),
                    "sing-box check failed for mode={mode}"
                );
            }
        }
    }

    #[tokio::test]
    async fn warp_generation_retries_with_ephemeral_zapret_when_off_and_always_stops_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case A: mode=off, no Zapret running -> starts ephemeral Zapret, retries, succeeds, stops it.
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::new(AtomicUsize::new(0));
        let s1 = starts.clone();
        let st1 = stops.clone();
        let a1 = attempts.clone();
        let res = super::games_tg::run_warp_with_ephemeral_zapret(
            "off",
            false,
            false,
            true,
            true,
            || {
                let a = a1.clone();
                async move {
                    if a.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(ZhubError::Network("Cloudflare WARP TLS handshake timed out".into()))
                    } else {
                        Ok("warp-ok")
                    }
                }
            },
            || {
                s1.fetch_add(1, Ordering::SeqCst);
                let stop_counter = st1.clone();
                Ok(super::games_tg::EphemeralGuard::new(move || {
                    stop_counter.fetch_add(1, Ordering::SeqCst);
                }))
            },
            Duration::from_millis(0),
        )
        .await;
        assert_eq!(res.unwrap(), "warp-ok");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);

        // Case B: retry also fails -> ephemeral Zapret is STILL stopped and error guides user.
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let s2 = starts.clone();
        let st2 = stops.clone();
        let err = super::games_tg::run_warp_with_ephemeral_zapret(
            "off",
            false,
            false,
            true,
            true,
            || async { Err::<&str, _>(ZhubError::Network("Cloudflare WARP TLS handshake timed out".into())) },
            || {
                s2.fetch_add(1, Ordering::SeqCst);
                let stop_counter = st2.clone();
                Ok(super::games_tg::EphemeralGuard::new(move || {
                    stop_counter.fetch_add(1, Ordering::SeqCst);
                }))
            },
            Duration::from_millis(0),
        )
        .await
        .unwrap_err();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
        let msg = err.to_string();
        assert!(msg.contains("api.cloudflareclient.com") && msg.contains("Zapret"), "{msg}");

        // Case C: mode=vpn or Zapret already running or foreign Zapret -> never spawns ephemeral Zapret.
        for (mode, winws_running, foreign) in [
            ("vpn", false, false),
            ("off", true, false),
            ("off", false, true),
        ] {
            let starts = Arc::new(AtomicUsize::new(0));
            let s3 = starts.clone();
            let err = super::games_tg::run_warp_with_ephemeral_zapret(
                mode,
                winws_running,
                foreign,
                true,
                false,
                || async { Err::<&str, _>(ZhubError::Network("Cloudflare WARP TLS handshake timed out".into())) },
                || {
                    s3.fetch_add(1, Ordering::SeqCst);
                    Ok(super::games_tg::EphemeralGuard::new(|| {}))
                },
                Duration::from_millis(0),
            )
            .await
            .unwrap_err();
            assert_eq!(starts.load(Ordering::SeqCst), 0, "mode={mode} winws={winws_running} foreign={foreign}");
            assert!(err.to_string().contains("api.cloudflareclient.com"), "{err}");
        }

        // Case D: Zapret not installed -> returns helpful Russian hint telling user to install/enable Zapret or VPN.
        let starts = Arc::new(AtomicUsize::new(0));
        let err = super::games_tg::run_warp_with_ephemeral_zapret(
            "off",
            false,
            false,
            false,
            true,
            || async { Err::<&str, _>(ZhubError::Network("Cloudflare WARP TLS handshake timed out".into())) },
            || Err(ZhubError::NotFound("Install zapret2 before enabling Zapret".into())),
            Duration::from_millis(0),
        )
        .await
        .unwrap_err();
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        let msg = err.to_string();
        assert!(msg.contains("ТСПУ") && msg.contains("Zapret") && msg.contains("VPN"), "{msg}");

        // Case E: non-network error -> never spawns ephemeral Zapret and returns error unchanged.
        let starts = Arc::new(AtomicUsize::new(0));
        let s5 = starts.clone();
        let err = super::games_tg::run_warp_with_ephemeral_zapret(
            "off",
            false,
            false,
            true,
            true,
            || async { Err::<&str, _>(ZhubError::validation("server", "Unknown WARP server")) },
            || {
                s5.fetch_add(1, Ordering::SeqCst);
                Ok(super::games_tg::EphemeralGuard::new(|| {}))
            },
            Duration::from_millis(0),
        )
        .await
        .unwrap_err();
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(err.to_string().contains("Unknown WARP server"), "{err}");

        // Case F: HTTP 429 from Cloudflare -> never spawns ephemeral Zapret.
        let starts = Arc::new(AtomicUsize::new(0));
        let s6 = starts.clone();
        let err = super::games_tg::run_warp_with_ephemeral_zapret(
            "off",
            false,
            false,
            true,
            true,
            || async { Err::<&str, _>(ZhubError::Network("Cloudflare WARP registration: HTTP 429".into())) },
            || {
                s6.fetch_add(1, Ordering::SeqCst);
                Ok(super::games_tg::EphemeralGuard::new(|| {}))
            },
            Duration::from_millis(0),
        )
        .await
        .unwrap_err();
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(err.to_string().contains("HTTP 429"), "{err}");
    }

    #[tokio::test]
    async fn warp_generation_falls_back_to_mirror_only_after_direct_and_ephemeral_zapret_fail() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 1: primary succeeds -> mirror never called.
        let mirror_calls = Arc::new(AtomicUsize::new(0));
        let mc = mirror_calls.clone();
        let res = super::games_tg::run_warp_with_mirror_fallback(
            || async { Ok::<_, ZhubError>("primary-ok") },
            true,
            || async move {
                mc.fetch_add(1, Ordering::SeqCst);
                Ok("mirror-ok")
            },
        )
        .await;
        assert_eq!(res.unwrap(), "primary-ok");
        assert_eq!(mirror_calls.load(Ordering::SeqCst), 0);

        // Case 2: primary fails with Network error and allow_mirror=true -> mirror called once.
        let mirror_calls = Arc::new(AtomicUsize::new(0));
        let mc = mirror_calls.clone();
        let res = super::games_tg::run_warp_with_mirror_fallback(
            || async { Err::<&str, _>(ZhubError::Network("api.cloudflareclient.com timeout".into())) },
            true,
            || async move {
                mc.fetch_add(1, Ordering::SeqCst);
                Ok("mirror-ok")
            },
        )
        .await;
        assert_eq!(res.unwrap(), "mirror-ok");
        assert_eq!(mirror_calls.load(Ordering::SeqCst), 1);

        // Case 3: allow_mirror=false (MASQUE) -> mirror never called, returns primary error.
        let mirror_calls = Arc::new(AtomicUsize::new(0));
        let mc = mirror_calls.clone();
        let err = super::games_tg::run_warp_with_mirror_fallback(
            || async { Err::<&str, _>(ZhubError::Network("primary-tsup-err".into())) },
            false,
            || async move {
                mc.fetch_add(1, Ordering::SeqCst);
                Ok("mirror-ok")
            },
        )
        .await
        .unwrap_err();
        assert_eq!(mirror_calls.load(Ordering::SeqCst), 0);
        assert!(err.to_string().contains("primary-tsup-err"), "{err}");

        // Case 4: validation error -> mirror never called, returns validation error unchanged.
        let mirror_calls = Arc::new(AtomicUsize::new(0));
        let mc = mirror_calls.clone();
        let err = super::games_tg::run_warp_with_mirror_fallback(
            || async { Err::<&str, _>(ZhubError::validation("server", "Unknown WARP server")) },
            true,
            || async move {
                mc.fetch_add(1, Ordering::SeqCst);
                Ok("mirror-ok")
            },
        )
        .await
        .unwrap_err();
        assert_eq!(mirror_calls.load(Ordering::SeqCst), 0);
        assert!(err.to_string().contains("Unknown WARP server"), "{err}");

        // Case 5: both primary and mirror fail -> returns primary user-friendly error.
        let mirror_calls = Arc::new(AtomicUsize::new(0));
        let mc = mirror_calls.clone();
        let err = super::games_tg::run_warp_with_mirror_fallback(
            || async { Err::<&str, _>(ZhubError::Network("primary-friendly-hint".into())) },
            true,
            || async move {
                mc.fetch_add(1, Ordering::SeqCst);
                Err(ZhubError::Network("mirror-down".into()))
            },
        )
        .await
        .unwrap_err();
        assert_eq!(mirror_calls.load(Ordering::SeqCst), 1);
        assert!(err.to_string().contains("primary-friendly-hint"), "{err}");
    }

#[cfg(windows)]
mod review_regressions {
    use super::*;
    #[tokio::test]
    async fn regression_collision() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        std::fs::create_dir_all(&p.custom_strategies_dir).unwrap();
        std::fs::write(
            p.custom_strategies_dir.join("sample.z2"),
            "--wf-tcp-out=443\n",
        )
        .unwrap();
        m.save_custom_strategy("sample".into(), ZapretConfig::default())
            .unwrap_err();
        let r = catalog::read_strategy_text("custom-sample", Some(&p.custom_strategies_dir)).unwrap();

        assert_eq!(r, "--wf-tcp-out=443\n");
    }
    #[tokio::test]
    async fn regression_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());

        let sub_url = "https://example.com/sub/alpha";
        let sub_id = subscription_id_for_url(sub_url);
        let make_secret = |id: &str, name: &str| VpnProfileSecret {
            id: id.to_string(),
            name: name.to_string(),
            kind: "vless".to_string(),
            outbound: Some(serde_json::json!({
                "type": "vless",
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111"
            })),
            endpoint: None,
            awg_config: None,
            source_url: Some(sub_url.to_string()),
            source_group: Some("Alpha".to_string()),
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };
        let meta = SubscriptionMeta {
            subscription_id: sub_id.clone(),
            ..Default::default()
        };

        // Initial import
        mgr.merge_vpn_profiles_with_meta(
            vec![make_secret("node-1", "Node 1")],
            vec![],
            vec![meta.clone()],
        )
        .expect("initial import");

        let gen_now = mgr.subscription_generation(&sub_id);
        for name in ["Fresh", "Stale"] {
            let result = mgr.merge_vpn_profiles_with_meta_inner(
                vec![make_secret("node-1", name)],
                vec![],
                vec![meta.clone()],
                Some((sub_id.clone(), gen_now)),
            );
            assert_eq!(result.is_ok(), name == "Fresh");
            assert_eq!(mgr.get_state().profiles[0].name, "Fresh");
        }
    }
    #[tokio::test]
    async fn regression_state() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.clear_history().unwrap();
        std::fs::remove_file(&p.state_file).unwrap();
        std::fs::create_dir(&p.state_file).unwrap();
        let r = m
            .save_domain_rules(vec![DomainRouteRule {
                domain_suffix: "example.org".into(),
                route: "direct".into(),
                source: "manual".into(),
            }])
            .await;
        assert!(r.is_err());
        std::fs::remove_dir(&p.state_file).unwrap();
        m.clear_history().unwrap();
        let j: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&p.state_file).unwrap()).unwrap();
        assert_eq!(j["domain_rules"], serde_json::json!([]));
    }
    #[tokio::test]
    async fn regression_fake() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        std::fs::create_dir_all(&p.fake_dir).unwrap();
        let target = p.fake_dir.join("ACTIVE_GAME_UDP.bin");
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(p.fake_dir.join("custom.bin"), vec![1u8; 65537]).unwrap();
        m.update_game_settings(
            serde_json::from_value(serde_json::json!({"active_game_udp_fake":"custom.bin"})).unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(std::fs::read(target).unwrap(), b"old");
    }
    #[tokio::test]
    async fn regression_save() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.state.write().unwrap().zapret_engine = "zapret2".into();
        let old = std::fs::read(m.current_config_path()).ok();
        let old2 = std::fs::read(m.current_zapret2_preset_path()).ok();
        let id = m
            .get_state()
            .strategies
            .into_iter()
            .find(|x| x.engine == "zapret1")
            .unwrap()
            .id;
        let cfg = m.get_zapret_config(Some(id.clone())).unwrap();
        m.save_zapret_config(SaveZapretConfigRequest {
            config: cfg.config,
            custom_domains: vec![],
            exclude_domains: vec![],
            apply_now: false,
        })
        .await
        .unwrap_err();
        assert_eq!(std::fs::read(m.current_config_path()).ok(), old);
        assert_eq!(std::fs::read(m.current_zapret2_preset_path()).ok(), old2);
    }

    #[tokio::test]
    async fn regression_tg() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let spare = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let old = spare();
        m.update_tg_proxy_settings(TgProxySettingsPatch {
            enabled: Some(true),
            port: Some(old),
            tele2drive_bridge: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
        let new = spare();
        std::fs::remove_file(&p.state_file).unwrap();
        std::fs::create_dir(&p.state_file).unwrap();
        let _err = m
            .update_tg_proxy_settings(TgProxySettingsPatch {
                port: Some(new),
                ..Default::default()
            })
            .await
            .unwrap_err();
        let s = m.get_state();
        let bound = tokio::net::TcpStream::connect(("127.0.0.1", old))
            .await
            .is_ok();
        m.stop_tg_proxy().await;

        assert!(bound && s.tg_proxy.port == old);
    }
    #[tokio::test]
    async fn regression_restored_geo() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        let payload = m
            .export_encrypted_backup("local-test-only-143".into())
            .unwrap();
        m.set_twitch_1080p_mode("vpn".into(), None, Some(vec!["twitch_1080p".into()]))
            .await
            .unwrap();
        let prev = m.get_state();
        assert_eq!(prev.domain_rules.len(), 2);
        let n = m
            .import_encrypted_backup(payload, "local-test-only-143".into())
            .unwrap();

        assert!(n.domain_rules == prev.domain_rules && n.game_settings.twitch_1080p_mode == "vpn");
    }
    #[tokio::test]
    async fn regression_telegram_toggle() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        m.update_tg_proxy_settings(TgProxySettingsPatch {
            enabled: Some(false),
            port: Some(port),
            tele2drive_bridge: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
        std::fs::remove_file(&p.state_file).unwrap();
        std::fs::create_dir(&p.state_file).unwrap();
        let _err = m.toggle_tg_proxy(true).await.unwrap_err();
        let bound = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok();
        m.stop_tg_proxy().await;
        assert!(!bound);
    }

    #[tokio::test]
    async fn regression_game() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        })
        .unwrap();
        let s = m
            .apply_game_fix("roblox_bypass".into(), true, false)
            .await
            .unwrap();
        assert!(s.custom_domains.is_empty());
        let payload = m.get_zapret_config(None).unwrap();

        m.save_zapret_config(SaveZapretConfigRequest {
            config: payload.config,
            custom_domains: payload.custom_domains,
            exclude_domains: payload.exclude_domains,
            apply_now: false,
        })
        .await
        .unwrap();
        let s = m
            .apply_game_fix("roblox_bypass".into(), false, false)
            .await
            .unwrap();
        let f = platform::read_hostlist_file(&p.lists_dir.join("zapret-hosts-user.txt"));

        assert!(f.is_empty() && s.custom_domains.is_empty());
    }

    #[tokio::test]
    async fn regression_failed_host() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let host = p.lists_dir.join("zapret-hosts-user.txt");
        let old = std::fs::read(&host).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let block = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&host)
            .unwrap();
        m.update_settings(SettingsPatch {
            custom_domains: Some(vec!["example.org".into()]),
            ..Default::default()
        })
        .unwrap_err();
        drop(block);
        assert!(m.get_state().custom_domains.is_empty());
        assert_eq!(old, std::fs::read(host).unwrap());
    }

    #[tokio::test]
    async fn regression_catalog() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        for id in ["youtube", "discord", "steam", "telegram"] {
            let s = m.get_state();
            let Some(c) = s.catalog.iter().find(|c| c.id == id) else {
                continue;
            };
            let w = WatchEntry {
                id: format!("catalog:{id}"),
                label: c.name.clone(),
                url: c.checks[0].clone(),
                catalog_id: Some(id.into()),
                excluded: false,
                pinned_route: Some("vpn".into()),
            };
            let s = m.save_watchlist(vec![w]).await.unwrap();

            if id == "youtube" {
                assert_eq!(s.domain_rules[0].domain_suffix, "youtube.com");
            }
        }
    }

    #[tokio::test]
    async fn regression_deleted() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let key = "user-example.org";
        let patch = || SettingsPatch {
            custom_domains: Some(vec!["example.org".into()]),
            ..Default::default()
        };
        let s = m.update_settings(patch()).unwrap();
        assert!(s.catalog.iter().any(|c| c.id == key));
        m.mutate_and_persist(|s| {
            s.results.insert(
                key.into(),
                vec![ProbeResult {
                    service_id: key.into(),
                    url: "https://example.org/".into(),
                    ok: true,
                    ..Default::default()
                }],
            );
        })
        .unwrap();
        let s = m
            .save_watchlist_and_remove(vec![], vec!["example.org".into()])
            .await
            .unwrap();
        assert!(!s.catalog.iter().any(|c| c.id == key));
        drop(m);
        let m = AppManager::new(p);
        let s = m.get_state();
        assert!(!s.catalog.iter().any(|c| c.id == key));
        assert!(!s.results.contains_key(key));
        let s = m.update_settings(patch()).unwrap();
        assert!(!s.results.contains_key(key));
    }

    #[tokio::test]
    async fn regression_custom_pin() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        m.update_settings(SettingsPatch {
            custom_domains: Some(vec!["example.org".into()]),
            ..Default::default()
        })
        .unwrap();
        let w = vec![WatchEntry {
            id: "catalog:user-example.org".into(),
            label: "Example".into(),
            url: "https://example.org/".into(),
            catalog_id: Some("user-example.org".into()),
            excluded: false,
            pinned_route: Some("direct".into()),
        }];
        let s = m.save_watchlist(w).await.unwrap();
        assert_eq!(s.domain_rules[0].domain_suffix, "example.org");
        let s = m.save_domain_rules(vec![]).await.unwrap();
        assert!(s.domain_rules.is_empty());
        let mut w = s.watchlist;
        w.push(WatchEntry {
            id: "catalog:discord".into(),
            label: "Discord".into(),
            url: "https://discord.com/".into(),
            catalog_id: Some("discord".into()),
            excluded: false,
            pinned_route: None,
        });
        let s = m.save_watchlist(w).await.unwrap();

        assert!(s.domain_rules.is_empty());
    }

    #[tokio::test]
    async fn regression_strategy() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        })
        .unwrap();
        let mut cfg = m.get_zapret_config(None).unwrap().config;
        cfg.nfqws_ports_tcp = "10027".into();
        m.save_custom_strategy("unique".into(), cfg.clone()).unwrap();
        {
            let mut s = m.state.write().unwrap();
            s.monitored_services = vec!["absent".into()];
            s.catalog.clear();
        }
        let s = m
            .run_failover(Some("custom-unique".into()), false, false)
            .await
            .unwrap();
        assert!(!s.zapret_active);
        assert_eq!(s.active_strategy, "custom-unique");
        let s = m.delete_custom_strategy("custom-unique".into()).unwrap();
        assert_ne!(s.active_strategy, "custom-unique");
        drop(m);
        let m = AppManager::new(p);
        let s = m.get_state();
        let live = m.get_zapret_config(None).unwrap().config;
        let chosen = m
            .get_zapret_config(Some(s.active_strategy.clone()))
            .unwrap()
            .config;

        assert_eq!(live.nfqws_ports_tcp, chosen.nfqws_ports_tcp);
    }

    #[tokio::test]
    async fn regression_import_error() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let alt6 = catalog::read_strategy_text(&m.get_state().active_strategy, None).unwrap();
        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        })
        .unwrap();
        let cfg = m.get_zapret_config(None).unwrap().config;
        m.save_custom_strategy("old".into(), cfg).unwrap();
        let v1 = p.custom_strategies_dir.join("old.config");
        assert!(v1.is_file());
        let v2 = p.custom_strategies_dir.join("old.z2");
        std::fs::create_dir(&v2).unwrap();
        let _e = m
            .import_strategy("old".into(), alt6, false)
            .await
            .unwrap_err();

        assert!(v1.is_file() && !v2.is_file());
    }

    #[tokio::test]
    async fn regression_rating() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let eng = |name: &str| SettingsPatch {
            zapret_engine: Some(name.into()),
            ..Default::default()
        };
        m.update_settings(eng("zapret1")).unwrap();
        let mut cfg = m.get_zapret_config(None).unwrap().config;
        cfg.nfqws_ports_tcp = "10027".into();
        m.save_custom_strategy("unique".into(), cfg.clone())
            .unwrap();
        let id = "custom-unique";
        m.mutate_and_persist(|s| {
            s.ratings.insert(
                id.into(),
                StrategyRating {
                    ok: 1,
                    total: 1,
                    score: 100,
                    avg_ms: 12,
                    tested_at: now_unix_secs(),
                },
            );
        })
        .unwrap();
        m.delete_custom_strategy(id.into()).unwrap();
        drop(m);
        let m = AppManager::new(p);
        m.update_settings(eng("zapret2")).unwrap();
        cfg.nfqws_ports_tcp = "10028".into();
        m.save_custom_strategy("unique".into(), cfg.clone()).unwrap();
        let s = m.update_settings(eng("zapret1")).unwrap();
        assert_ne!(s.active_strategy, id);
        assert!(!s.ratings.contains_key(id));
        cfg.nfqws_ports_tcp = "10027".into();
        let s = m.save_custom_strategy("unique".into(), cfg.clone()).unwrap();
        assert_eq!(s.ratings[id].score, 100);
        let s = m.save_custom_strategy("unique".into(), cfg).unwrap();
        assert_eq!(s.ratings[id].score, 100);
    }

    #[test]
    fn regression_yaml_comment() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        let body="proxies:\n  - name: A\n    type: trojan\n    server: one.example.org\n    password: sample\n    port: 443\n  - name: B\n    type: trojan\n    server: two.example.org\n    password: sample\n    port: 8443\n";
        let add = |text: &str| {
            let (mut profiles, errors) = vpn::import_profiles_report(text, None).unwrap();
            for p in &mut profiles {
                p.source_url = Some("https://example.org/list".into());
            }
            m.merge_vpn_profiles(profiles, errors).unwrap()
        };
        let first = add(body);
        assert_eq!(first.state.profiles.len(), 2);
        let after = add(&body.replace("8443", "8443 # TLS"));

        assert_eq!(after.state.profiles.len(), 2);
        assert!(after.rejected.is_empty());
    }
    #[tokio::test]
    async fn regression_undo() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        p.ensure_dirs().unwrap();
        std::fs::create_dir_all(&p.zapret_dir).unwrap();
        for f in [
            "winws.exe",
            "WinDivert.dll",
            "WinDivert64.sys",
            "cygwin1.dll",
        ] {
            std::fs::write(p.zapret_dir.join(f), b"dummy").unwrap();
        }
        let m = AppManager::new(p);
        let old = m.get_state();
        assert_eq!(old.zapret_engine, "zapret2");
        assert!(!old.zapret_install.installed);
        let target = old
            .strategies
            .iter()
            .find(|x| x.engine == "zapret1")
            .unwrap()
            .id
            .clone();
        m.state.write().unwrap().catalog.clear();
        let s = m.run_failover(Some(target), false, false).await.unwrap();
        assert!(s.zapret_install.installed);
        let s = m.undo_strategy().await.unwrap();

        assert_eq!(s.zapret_engine, s.zapret_install.engine);
        assert!(!s.zapret_install.installed && !s.zapret_install.v2_installed);
    }
    #[test]
    fn regression_exclude() {
        use std::os::windows::fs::OpenOptionsExt;
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        game_fixes::write_user_exclude_domains(&p, &["example.org".into()]).unwrap();
        let guard = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(p.lists_dir.join("zhub-user-exclude.txt"))
            .unwrap();
        let pw = "example passphrase".to_string();
        let blob = m.export_encrypted_backup(pw.clone()).unwrap();
        drop(guard);
        assert_eq!(
            game_fixes::read_user_exclude_domains(&p),
            vec!["example.org"]
        );
        m.import_encrypted_backup(blob, pw).unwrap();

        assert_eq!(
            game_fixes::read_user_exclude_domains(&p),
            vec!["example.org"]
        );
    }

    #[tokio::test]
    async fn protected_zhub_rules_are_rejected_on_save_and_stripped_on_state_load() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(
            &paths.state_file,
            serde_json::json!({
                "unified_routes": true,
                "combined_default_route": "vpn",
                "combined_rules": [
                    { "process": "zhub.exe", "route": "vpn" },
                    { "process": "sing-box", "route": "vpn" },
                    { "process": "firefox.exe", "route": "direct" }
                ],
                "rules": [
                    { "process": "zhub-daemon", "route": "vpn" },
                    { "process": "discord.exe", "route": "vpn" }
                ]
            })
            .to_string(),
        )
        .unwrap();

        let mgr = AppManager::new(paths);
        let st = mgr.get_state();
        assert_eq!(st.combined_rules.len(), 1);
        assert_eq!(st.combined_rules[0].process, "firefox.exe");
        assert_eq!(st.rules.len(), 1);
        assert_eq!(st.rules[0].process, "discord.exe");

        let err = mgr
            .save_combined_rules(
                vec![AppRouteRule {
                    process: "zhub.exe".into(),
                    route: "vpn".into(),
                }],
                "zapret".into(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ZHub internal processes"), "{err}");

        let err_legacy = mgr
            .save_app_rules(
                vec![AppRouteRule {
                    process: "zhub-daemon".into(),
                    route: "vpn".into(),
                }],
                "vpn".into(),
            )
            .unwrap_err();
        assert!(
            err_legacy.to_string().contains("ZHub internal processes"),
            "{err_legacy}"
        );
    }

}

mod strategy_storage {
    use super::*;

    async fn select_unique_strategy(m: &AppManager) {
        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        })
        .unwrap();
        let mut cfg = m.get_zapret_config(None).unwrap().config;
        cfg.nfqws_ports_tcp = "10027".into();
        m.save_custom_strategy("unique".into(), cfg.clone())
            .unwrap();
        {
            let mut s = m.state.write().unwrap();
            s.monitored_services = vec!["absent".into()];
            s.catalog.clear();
        }
        let s = m
            .run_failover(Some("custom-unique".into()), false, false)
            .await
            .unwrap();
        assert!(!s.zapret_active);
        assert_eq!(s.active_strategy, "custom-unique");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn locked_strategy_delete_preserves_active_config() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;

        use std::os::windows::fs::OpenOptionsExt;
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(p.custom_strategies_dir.join("unique.config"))
            .unwrap();
        assert_eq!(
            m.get_zapret_config(None).unwrap().config.nfqws_ports_tcp,
            "10027"
        );
        let err = m
            .delete_custom_strategy("custom-unique".into())
            .unwrap_err();
        assert!(matches!(err, ZhubError::Io(_)));
        assert_eq!(m.get_state().active_strategy, "custom-unique");
        assert_eq!(
            m.get_zapret_config(None).unwrap().config.nfqws_ports_tcp,
            "10027"
        );
    }
    #[cfg(windows)]
    #[test]
    fn failed_settings_write_does_not_leak_into_next_save() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.update_settings(SettingsPatch {
            auto_check: Some(false),
            ..Default::default()
        })
        .unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let err = m
            .update_settings(SettingsPatch {
                auto_check: Some(true),
                ..Default::default()
            })
            .unwrap_err();
        assert!(matches!(err, ZhubError::Io(_)));
        assert!(!m.get_state().auto_check);
        drop(lock);
        m.update_settings(SettingsPatch {
            check_interval_minutes: Some(15),
            ..Default::default()
        })
        .unwrap();
        drop(m);
        assert!(!AppManager::new(p).get_state().auto_check);
    }
    #[tokio::test]
    async fn deleted_classic_strategy_is_not_reused_after_engine_switch() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;

        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret2".into()),
            ..Default::default()
        })
        .unwrap();
        m.delete_custom_strategy("custom-unique".into()).unwrap();
        let st = m
            .update_settings(SettingsPatch {
                zapret_engine: Some("zapret1".into()),
                ..Default::default()
            })
            .unwrap();
        assert_ne!(st.active_strategy, "custom-unique");
        let selected = m
            .get_zapret_config(Some(st.active_strategy))
            .unwrap()
            .config;
        assert_eq!(
            m.get_zapret_config(None).unwrap().config.nfqws_ports_tcp,
            selected.nfqws_ports_tcp
        );
    }

    #[tokio::test]
    async fn failed_delete_state_save_restores_strategy_and_live_config() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        select_unique_strategy(&manager).await;
        let file = paths.custom_strategies_dir.join("unique.config");
        let original = std::fs::read(&file).unwrap();
        let live = std::fs::read(manager.current_config_path()).unwrap();
        std::fs::remove_file(&paths.state_file).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        manager
            .delete_custom_strategy("custom-unique".into())
            .unwrap_err();
        assert_eq!(std::fs::read(file).unwrap(), original);
        assert_eq!(std::fs::read(manager.current_config_path()).unwrap(), live);
        assert_eq!(manager.get_state().active_strategy, "custom-unique");
    }

    #[test]
    fn classic_edits_survive_round_trip_to_same_strategy() {
        let dir = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(dir.path()));
        let switch = |name: &str| {
            m.update_settings(SettingsPatch {
                zapret_engine: Some(name.into()),
                ..Default::default()
            })
            .unwrap()
            .active_strategy
        };
        let id = switch("zapret1");
        let mut cfg = m.get_zapret_config(None).unwrap().config;
        cfg.nfqws_ports_tcp = "10027".into();
        std::fs::write(
            m.current_config_path(),
            render_strategy_config(&cfg, &m.paths).unwrap(),
        )
        .unwrap();
        switch("zapret2");
        assert_eq!(switch("zapret1"), id);
        assert_eq!(
            m.get_zapret_config(None).unwrap().config.nfqws_ports_tcp,
            "10027"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn locked_zapret_config_preserves_excludes() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        })
        .unwrap();
        game_fixes::write_user_exclude_domains(&p, &["old.example.org".into()]).unwrap();
        let cfg = m.get_zapret_config(None).unwrap().config;
        use std::os::windows::fs::OpenOptionsExt;
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(m.current_config_path())
            .unwrap();
        let err = m
            .save_zapret_config(SaveZapretConfigRequest {
                config: cfg,
                custom_domains: vec![],
                exclude_domains: vec!["new.example.org".into()],
                apply_now: false,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ZhubError::Io(_)));
        assert_eq!(
            game_fixes::read_user_exclude_domains(&p),
            vec!["old.example.org"]
        );
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn failed_game_settings_save_preserves_previous_state() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.update_settings(SettingsPatch::default()).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let err = m
            .update_game_settings(GameSettingsPatch {
                game_filter_tcp_ports: Some("10027".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ZhubError::Io(_)));
        drop(lock);
        m.update_settings(SettingsPatch {
            check_interval_minutes: Some(15),
            ..Default::default()
        })
        .unwrap();
        drop(m);
        assert_ne!(
            AppManager::new(p)
                .get_state()
                .game_settings
                .game_filter_tcp_ports,
            "10027"
        );
    }

    #[tokio::test]
    async fn late_config_failure_restores_both_engines_and_user_excludes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        manager.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        }).unwrap();
        let mut req = SaveZapretConfigRequest {
            config: manager.get_zapret_config(None).unwrap().config,
            custom_domains: vec!["old.example.org".into()],
            exclude_domains: vec!["old.exclude.org".into()],
            apply_now: false,
        };
        manager.save_zapret_config(req.clone()).await.unwrap();
        let targets = [
            manager.current_config_path(),
            paths.lists_dir.join("zhub-user-exclude.txt"),
            paths.lists_dir.join("zapret-hosts-user.txt"),
            paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
            paths.lists_dir.join("list-general-user.txt"),
            paths.lists_dir.join("list-exclude-user.txt"),
        ];
        let read_all = || targets.each_ref().map(|p| std::fs::read(p).unwrap());
        let original = read_all();
        req.config.nfqws_ports_tcp = "10027".into();
        req.custom_domains = vec!["new.example.org".into()];
        req.exclude_domains = vec!["new.exclude.org".into()];
        std::fs::remove_file(&paths.state_file).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        manager.save_zapret_config(req).await.unwrap_err();
        assert_eq!(read_all(), original);
        assert_eq!(manager.get_state().custom_domains, ["old.example.org"]);
    }

    #[tokio::test]
    async fn deleted_strategy_cannot_be_restored_by_undo() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        select_unique_strategy(&m).await;
        let alt = m.get_state().strategies.into_iter()
            .find(|x| x.engine == "zapret1" && !x.custom).unwrap().id;
        assert!(m.run_failover(Some(alt.clone()), false, false).await.unwrap().undo_available);
        let state = m.delete_custom_strategy("custom-unique".into()).unwrap();
        assert!(!state.undo_available);
        assert!(m.undo_strategy().await.is_err());
        assert_eq!(m.get_state().active_strategy, alt);
    }

    #[tokio::test]
    async fn failed_secret_change_is_not_published() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let secret = m.get_state().tg_proxy.settings.secret;
        if p.state_file.is_file() { std::fs::remove_file(&p.state_file).unwrap(); }
        std::fs::create_dir_all(&p.state_file).unwrap();
        assert!(m.regenerate_tg_proxy_secret().await.is_err());
        assert!(m.get_state().tg_proxy.settings.secret == secret);
        std::fs::remove_dir(&p.state_file).unwrap();
        m.update_settings(SettingsPatch::default()).unwrap();
        drop(m);
        assert!(AppManager::new(p).get_state().tg_proxy.settings.secret == secret);
    }

    #[test]
    fn legacy_collision_deletes_only_visible_strategy() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.save_custom_strategy("sample".into(), ZapretConfig::default()).unwrap();
        let classic = p.custom_strategies_dir.join("sample.config");
        let before = std::fs::read(&classic).unwrap();
        let v2 = classic.with_extension("z2");
        std::fs::write(&v2, "--wf-tcp-out=443").unwrap();
        let state = m.delete_custom_strategy("custom-sample".into()).unwrap();
        assert!(!v2.exists());
        assert_eq!(std::fs::read(classic).unwrap(), before);
        assert!(state.strategies.iter().any(|s| s.id == "custom-sample" && s.engine == "zapret1"));
    }

    #[test]
    fn save_as_never_overwrites_a_matching_slug() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let mut cfg = ZapretConfig::default();
        cfg.nfqws_ports_tcp = "10027".into();
        m.create_custom_strategy("my-strategy".into(), cfg.clone()).unwrap();
        cfg.nfqws_ports_tcp = "10028".into();
        assert!(m.create_custom_strategy("my-strategy".into(), cfg).is_err());
        assert_eq!(m.get_zapret_config(Some("custom-my-strategy".into())).unwrap().config.nfqws_ports_tcp, "10027");
    }

    #[tokio::test]
    async fn game_restart_uses_edited_classic_config() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        select_unique_strategy(&m).await;
        let mut cfg = m.get_zapret_config(None).unwrap().config;
        cfg.nfqws_ports_tcp = "10028".into();
        m.save_zapret_config(SaveZapretConfigRequest {
            config: cfg, custom_domains: vec![], exclude_domains: vec![], apply_now: false,
        }).await.unwrap();
        let raw = m.restart_strategy_text("custom-unique").unwrap();
        assert_eq!(zapret_config::parse_config(&raw).unwrap().0.nfqws_ports_tcp, "10028");
        assert_eq!(m.get_zapret_config(Some("custom-unique".into())).unwrap().config.nfqws_ports_tcp, "10027");
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_failed_import() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;
        let mut cfg = m.get_zapret_config(None).unwrap().config;
        cfg.nfqws_ports_tcp = "10028".into();
        let link = zapret_config::encode_strategy_link("unique", &cfg).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let _err = m
            .import_strategy("unique".into(), link, false)
            .await
            .unwrap_err();

        assert_eq!(
            m.get_zapret_config(Some("custom-unique".into()))
                .unwrap()
                .config
                .nfqws_ports_tcp,
            "10027"
        );
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_failed_undo() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;
        let alt = m
            .get_state()
            .strategies
            .into_iter()
            .find(|x| x.engine == "zapret1" && !x.custom)
            .unwrap()
            .id;
        assert!(
            m.run_failover(Some(alt.clone()), false, false)
                .await
                .unwrap()
                .undo_available
        );
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let _err = m.undo_strategy().await.unwrap_err();
        drop(lock);
        assert!(m.get_state().undo_available);
        drop(m);
        let reopened = AppManager::new(p);

        assert!(
            reopened.get_state().active_strategy != "custom-unique"
                && reopened
                    .get_zapret_config(None)
                    .unwrap()
                    .config
                    .nfqws_ports_tcp
                    != "10027"
        );
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_failed_switch() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;
        let alt = m
            .get_state()
            .strategies
            .into_iter()
            .find(|x| x.engine == "zapret1" && !x.custom)
            .unwrap()
            .id;
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let _err = m
            .run_failover(Some(alt.clone()), false, false)
            .await
            .unwrap_err();
        drop(lock);

        drop(m);
        let reopened = AppManager::new(p);

        assert_eq!(
            reopened
                .get_zapret_config(None)
                .unwrap()
                .config
                .nfqws_ports_tcp,
            "10027"
        );
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_failed_geo() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        assert_eq!(m.get_state().game_settings.twitch_1080p_mode, "off");
        m.update_settings(SettingsPatch::default()).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let _err = m
            .set_twitch_1080p_mode("vpn".into(), None, Some(vec!["twitch_1080p".into()]))
            .await
            .unwrap_err();
        drop(lock);

        m.update_settings(SettingsPatch {
            check_interval_minutes: Some(37),
            ..Default::default()
        })
        .unwrap();
        drop(m);
        let reopened = AppManager::new(p).get_state();

        assert_eq!(reopened.game_settings.twitch_1080p_mode, "off");
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_pin_duplicate() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        m.save_domain_rules(vec![DomainRouteRule {
            domain_suffix: "youtube.com".into(),
            route: "direct".into(),
            source: "manual".into(),
        }])
        .await
        .unwrap();
        let watch = |id: &str, route: Option<String>| WatchEntry {
            id: format!("catalog:{id}"),
            catalog_id: Some(id.into()),
            url: String::new(),
            label: id.into(),
            excluded: false,
            pinned_route: route,
        };
        let s = m
            .save_watchlist(vec![watch("youtube", Some("direct".into()))])
            .await
            .unwrap();

        assert_eq!(s.domain_rules.len(), 1);
        let s = m.save_domain_rules(vec![]).await.unwrap();
        assert!(s.domain_rules.is_empty());

        let mut list = s.watchlist;
        list.push(watch("discord", None));
        let s = m.save_watchlist(list).await.unwrap();
        assert!(s.domain_rules.is_empty(), "recreated: {:?}", s.domain_rules);
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_failed_site_rollback() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.mutate_and_persist(|st| {
            st.domain_rules = vec![DomainRouteRule {
                domain_suffix: "example.org".into(),
                route: "vpn".into(),
                source: "auto_fix".into(),
            }];
            st.site_fix_decisions = vec![SiteFixDecision {
                watch_id: "watch-1".into(),
                domain: "example.org".into(),
                route: Some("vpn".into()),
                source: "auto_fix".into(),
                status: "fixed".into(),
                ..Default::default()
            }];
        })
        .unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p.state_file)
            .unwrap();
        let _err = m.rollback_site_fix("watch-1").await.unwrap_err();
        drop(lock);

        m.update_settings(SettingsPatch {
            check_interval_minutes: Some(37),
            ..Default::default()
        })
        .unwrap();
        drop(m);
        let st = AppManager::new(p).get_state();

        assert_eq!(st.domain_rules.len(), 1);
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_exclusion_read() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;
        game_fixes::write_user_exclude_domains(&p, &["important.example.org".into()]).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(p.lists_dir.join("zhub-user-exclude.txt"))
            .unwrap();
        assert!(m.get_zapret_config(None).is_err());
        drop(lock);
        let mut editor = m.get_zapret_config(None).unwrap();

        editor.config.nfqws_ports_tcp = "10028".into();
        m.save_zapret_config(SaveZapretConfigRequest {
            config: editor.config,
            custom_domains: editor.custom_domains,
            exclude_domains: editor.exclude_domains,
            apply_now: false,
        })
        .await
        .unwrap();
        assert_eq!(
            game_fixes::try_read_user_excludes(&p).unwrap(),
            ["important.example.org"]
        );
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_exclusion_runtime() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        select_unique_strategy(&m).await;
        let cfg = m.get_zapret_config(None).unwrap().config;
        m.save_zapret_config(SaveZapretConfigRequest {
            config: cfg,
            custom_domains: vec![],
            exclude_domains: vec!["important.example.org".into()],
            apply_now: false,
        })
        .await
        .unwrap();
        let list = p.lists_dir.join("zapret-hosts-user-exclude.txt");
        assert!(std::fs::read_to_string(&list)
            .unwrap()
            .contains("important.example.org"));
        use std::os::windows::fs::OpenOptionsExt;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(p.lists_dir.join("zhub-user-exclude.txt"))
            .unwrap();
        m.update_settings(SettingsPatch {
            custom_domains: Some(vec!["other.example.org".into()]),
            ..Default::default()
        })
        .unwrap_err();
        drop(lock);

        assert!(std::fs::read_to_string(&list)
            .unwrap()
            .contains("important.example.org"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn regression_group_spaces() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        let group = format!("{} extra", "g".repeat(99));
        let res = m
            .import_vpn_smart(
                "trojan://demo@one.example.org:443#First".into(),
                Some(group),
            )
            .await
            .unwrap();
        let raw = res.state.profiles[0].source_group.as_ref().unwrap();
        let key = format!("group:{}", raw.trim());

        m.delete_vpn_group(key).await.unwrap();
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn regression_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let res = mgr.import_vpn_profiles(
                "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(), None,
            ).unwrap();
        let id = res.state.profiles[0].id.clone();
        let file = paths.config_dir.join("sing-box.json");
        mgr.connect_vpn(id.clone()).await.unwrap();
        assert!(file.exists());
        mgr.set_mode("off".into()).await.unwrap();
        assert!(!file.exists());
        mgr.connect_vpn(id).await.unwrap();
        *mgr.vpn_guard.lock().await = Some(platform::review_finished_child());
        mgr.reconcile_combined_session().await.unwrap();
        assert_eq!(mgr.get_state().mode, "off");
        assert!(
            !std::fs::read_to_string(file)
                .unwrap_or_default()
                .contains("11111111-2222-3333-4444-555555555555"),
            "runtime config retains test UUID after VPN exit"
        );
    }

    #[tokio::test]
    async fn failed_geo_changes_preserve_routes_and_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let manager = AppManager::new(paths.clone());
        let services = Some(vec!["twitch_1080p".to_owned()]);
        let vpn = manager.set_twitch_1080p_mode("vpn".into(), None, services.clone()).await.unwrap();
        assert_eq!(vpn.domain_rules.len(), 2);
        let saved = paths.config_dir.join("saved-state");
        std::fs::rename(&paths.state_file, &saved).unwrap();
        std::fs::create_dir(&paths.state_file).unwrap();
        for mode in ["off", "sni_proxy"] {
            assert!(manager.set_twitch_1080p_mode(mode.into(), None, Some(vec![])).await.is_err());
            assert_eq!(manager.get_state().game_settings.twitch_1080p_mode, "vpn");
            assert_eq!(manager.get_state().domain_rules, vpn.domain_rules);
        }
        let hosts = paths.config_dir.join("test-hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        crate::twitch_1080p::with_hosts_entry(
            &hosts, "1.1.1.1".parse().unwrap(), &["example.org"], || Ok(())
        ).unwrap();
        let before = std::fs::read(&hosts).unwrap();
        manager.emit_ephemeral(|st| {
            st.game_settings.twitch_1080p_mode = "sni_proxy".into();
            st.domain_rules.clear();
        });
        assert!(manager.set_twitch_1080p_mode("vpn".into(), None, services).await.is_err());
        assert_eq!(std::fs::read(hosts).unwrap(), before);
        assert_eq!(manager.get_state().game_settings.twitch_1080p_mode, "sni_proxy");
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn locked_hostlist_preserves_game_domains() {
        use std::os::windows::fs::OpenOptionsExt;
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        m.update_settings(SettingsPatch {
            zapret_engine: Some("zapret1".into()),
            ..Default::default()
        })
        .unwrap();
        m.apply_game_fix("roblox_bypass".into(), true, false)
            .await
            .unwrap();
        let host = p.lists_dir.join("zapret-hosts-user.txt");
        let before = platform::read_hostlist_file(&host);
        assert!(!before.is_empty());
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(p.lists_dir.join("list-general-user.txt"))
            .unwrap();
        let _ = m
            .update_settings(SettingsPatch {
                custom_domains: Some(vec!["example.org".into()]),
                ..Default::default()
            })
            .unwrap_err();
        drop(lock);
        assert_eq!(before, platform::read_hostlist_file(&host));
    }
    #[tokio::test]
    async fn twitch_respects_backup_rule_limit() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        let rules = (0..4095)
            .map(|i| DomainRouteRule {
                domain_suffix: format!("d{i}.example.org"),
                route: "vpn".into(),
                source: "manual".into(),
            })
            .collect();
        m.save_domain_rules(rules).await.unwrap();
        let before = m.get_state();
        let err = m
            .set_twitch_1080p_mode("vpn".into(), None, Some(vec!["twitch_1080p".into()]))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ZhubError::Validation { field, .. } if field == "domain_rules"
        ));
        assert_eq!(m.get_state().domain_rules, before.domain_rules);
        assert_eq!(
            m.get_state().game_settings.twitch_1080p_mode,
            before.game_settings.twitch_1080p_mode
        );
        let mut rules = before.domain_rules;
        rules.pop();
        m.save_domain_rules(rules).await.unwrap();
        let st = m
            .set_twitch_1080p_mode("vpn".into(), None, Some(vec!["twitch_1080p".into()]))
            .await
            .unwrap();
        assert_eq!(st.domain_rules.len(), 4096);
        let pw = "fixture-password".to_owned();
        let b = m.export_encrypted_backup(pw.clone()).unwrap();
        m.import_encrypted_backup(b, pw).unwrap();
    }

    #[test]
    fn synced_flowseal_preserves_selection_and_favorite_on_refresh_and_restart() {
        let a = tempfile::tempdir().unwrap();
        let p = test_paths(a.path());
        let m = AppManager::new(p.clone());
        let id = m
            .get_state()
            .strategies
            .into_iter()
            .find(|s| s.name == "Flowseal: general (ALT10)")
            .unwrap()
            .id;
        m.mutate_and_persist(|st| {
            st.zapret_engine = "zapret2".into();
            st.active_strategy = id.clone();
            st.favorite_strategies = vec![id.clone()];
        })
        .unwrap();
        std::fs::create_dir_all(&p.custom_strategies_dir).unwrap();
        std::fs::write(
            p.custom_strategies_dir.join("flowseal-general-alt10.z2"),
            catalog::read_strategy_text(&id, None).unwrap(),
        )
        .unwrap();
        let password = "fixture-password".to_owned();
        let backup = m.export_encrypted_backup(password.clone()).unwrap();
        let mut refreshed = m.get_state();
        refreshed.strategies = catalog::list_strategies(Some(&p.custom_strategies_dir));
        AppManager::remap_synced_strategies(&mut refreshed);
        drop(m);
        let reopened = AppManager::new(p);
        for st in [refreshed, reopened.get_state()] {
            assert_eq!(st.active_strategy, "custom-flowseal-general-alt10");
            assert_eq!(st.favorite_strategies, [st.active_strategy]);
        }
        reopened.import_encrypted_backup(backup, password).unwrap();
        assert_eq!(reopened.get_state().favorite_strategies, ["custom-flowseal-general-alt10"]);
    }
    #[tokio::test]
    async fn backup_merge_with_active_twitch_rules_obeys_domain_limit() {
        let a = tempfile::tempdir().unwrap();
        let m = AppManager::new(test_paths(a.path()));
        let current = m
            .set_twitch_1080p_mode("vpn".into(), None, Some(vec!["twitch_1080p".into()]))
            .await
            .unwrap();
        let rules: Vec<_> = (0..4095)
            .map(|i| DomainRouteRule {
                domain_suffix: format!("d{i}.example.org"),
                route: "vpn".into(),
                source: "manual".into(),
            })
            .collect();
        let result = m.restore_backup_payload(serde_json::json!({
            "schema": 1,
            "domain_rules": rules,
        }));
        assert!(matches!(result, Err(ZhubError::Validation { .. })));
        assert_eq!(m.get_state().domain_rules, current.domain_rules);
    }
}

    #[tokio::test]
    async fn game_fix_regression_matrix() {
        let dir = tempfile::tempdir().unwrap();
        let p = test_paths(dir.path());
        let m = AppManager::new(p.clone());
        let original = m.get_state().game_settings;
        for fix in game_fixes::builtin_game_fixes() {
            m.apply_game_fix(fix.id.clone(), true, true).await.unwrap();
            let off = m.apply_game_fix(fix.id, false, false).await.unwrap().game_settings;
            assert_eq!(off, original);
        }
        let ip = "203.0.113.1:27444";
        m.add_custom_game_ip(ip.into(),"exclude".into()).await.unwrap();
        let st = m.add_custom_game_ip(ip.into(),"bypass".into()).await.unwrap().game_settings;
        assert_eq!(game_fixes::resolve_game_filter_ports(&st).1,"27444");
        assert!(st.custom_game_exclude_ips.is_empty());
        let st = m.add_custom_game_ip(ip.into(),"exclude".into()).await.unwrap().game_settings;
        assert!(st.custom_game_ips.is_empty());
        assert_eq!(st.ipset_mode,"none");
        assert!(game_fixes::process_names(&["a.exe,--debug.exe".into()]).is_err());
        m.update_game_settings(GameSettingsPatch {
            excluded_processes: Some(vec!["Game.exe".into(),"game.exe".into()]), ..Default::default()
        }).await.unwrap();
        assert_eq!(m.get_state().game_settings.excluded_processes,["game.exe"]);
        let cleared = m.apply_game_scenario("normal".into()).await.unwrap().game_settings;
        assert!(cleared.custom_game_exclude_ips.is_empty() && cleared.excluded_processes.is_empty());
        assert!(!std::fs::read_to_string(p.lists_dir.join("ipset-exclude-user.txt")).unwrap().contains("203.0.113.1/32"));
        m.apply_game_fix("roblox_bypass".into(),true,true).await.unwrap();
        m.update_game_settings(GameSettingsPatch { active_game_udp_fake:Some("dns.bin".into()), ..Default::default() }).await.unwrap();
        let reloaded = AppManager::new(p.clone());
        let st = reloaded.apply_game_fix("roblox_bypass".into(),false,false).await.unwrap().game_settings;
        assert_eq!(st.active_game_udp_fake,"dns.bin");
        assert_eq!(st.game_filter_mode,"disabled");
        reloaded.save_domain_rules(vec![DomainRouteRule{domain_suffix:"gql.twitch.tv".into(),route:"direct".into(),source:"manual".into()}]).await.unwrap();
        assert!(reloaded.set_twitch_1080p_mode("vpn".into(),None,Some(vec!["twitch_1080p".into()])).await.is_err());
        assert_eq!(reloaded.get_state().game_settings.twitch_1080p_mode,"off");
    }

    #[tokio::test]
    async fn connect_vpn_reapplies_pending_rules_and_restarts_exited_session() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let mgr = AppManager::new(paths.clone());
        let res = mgr.import_vpn_profiles(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab".into(),
            None,
        ).unwrap();
        let id = res.state.profiles[0].id.clone();

        let connected = mgr.connect_vpn(id.clone()).await.unwrap();
        assert_eq!(connected.mode, "vpn");
        assert!(!connected.combined_pending);

        // Pending route changes must force connect_vpn to reapply and clear combined_pending.
        let pending = mgr
            .mutate_and_persist(|st| {
                st.combined_pending = true;
            })
            .unwrap();
        assert!(pending.combined_pending);
        let reapplied = mgr.connect_vpn(id.clone()).await.unwrap();
        assert!(!reapplied.combined_pending);
        assert!(reapplied.revision > pending.revision);

        // If the child process has exited, connect_vpn must restart cleanly.
        #[cfg(windows)]
        {
            *mgr.vpn_guard.lock().await = Some(platform::review_finished_child());
            let rev_before = mgr.get_state().revision;
            let restarted = mgr.connect_vpn(id).await.unwrap();
            assert!(restarted.revision > rev_before);
        }
    }
