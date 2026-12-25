    #[cfg(windows)]
    #[test]
    fn registry_icon_preserves_quoted_paths_with_commas_and_unicode() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("Apps, vendor \u{0394}");
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("amneziawg.exe");
        std::fs::write(&exe, b"fixture only, never executed").unwrap();
        let icon = bin.join("vpn,ui.exe");
        for raw in [format!(r#""{}", -7"#, icon.display()), format!("{}", icon.display())] {
            let actual = super::registered_icon_path(&raw).and_then(std::path::Path::parent)
                .and_then(|dir| super::component_in(dir, "amneziawg.exe"));
            assert_eq!(actual.as_ref(), Some(&exe));
        }
        assert!(super::registered_icon_path("relative.exe,0").is_none());
        assert!(super::registered_icon_path(r#""C:\broken quote.exe,1"#).is_none());
    }

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn native_awg_start_never_discloses_child_output() {
        const CHILD: &str = "ZHUB_TEST_AWG_FAKE_EXIT_17";
        const MARKER: &str = "synthetic-private-fixture-canary";
        if std::env::var_os(CHILD).is_some() {
            println!("stdout first line\n{MARKER}");
            eprintln!("diagnostic line\n{MARKER}\nsecond line");
            std::process::exit(17);
        }
        let mut fixture = Command::new(std::env::current_exe().unwrap());
        fixture.args(["--exact", "platform::tests::native_awg_start_never_discloses_child_output", "--nocapture"])
            .env(CHILD, "1");
        #[cfg(windows)]
        fixture.creation_flags(CREATE_NO_WINDOW);
        let err = run_native_awg_start(&mut fixture, "AmneziaWG test startup").unwrap_err().to_string();
        assert!(err.contains("AmneziaWG test startup") && err.contains("17"));
        assert!(!err.contains(MARKER) && !err.contains("diagnostic line") && !err.contains("stdout first line"));
    }

    #[test]
    fn monitor_cannot_notify_after_guard_reaped_or_released_child() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--exact", "no_matching_test"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let mut guard = SharedWinwsChild::new(child);
        let monitor = guard.clone();
        let stop = AtomicBool::new(false);
        assert!(guard.id() > 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while guard.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "test child did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut sent = false;
        assert!(!monitor.notify_if_owned(&stop, |_| sent = true));
        drop(guard.take());
        assert!(!monitor.notify_if_owned(&stop, |_| sent = true));
        assert!(!sent);
    }

    #[cfg(windows)]
    #[test]
    fn native_awg_drop_does_not_wait_for_singbox_interface() {
        let dir = TempDir::new().unwrap();
        let calls = || TUN_RELEASE_WAIT_CALLS.with(|n| n.get());
        let before = calls();
        // Nonexistent fixture executable: there is no real service or child.
        drop(VpnProcessGuard {
            child: None, job_handle: 0,
            awg_binary: Some(dir.path().join("no-service-fixture.exe")),
            awg_tunnel: Some("zhub-awg".into()),
        });
        assert_eq!(calls(), before, "the native service never owned sing-box's zh-tun");
        drop(VpnProcessGuard {
            child: None, job_handle: 0, awg_binary: None, awg_tunnel: None,
        });
        assert_eq!(calls(), before + 1, "preserve the existing process-backed cleanup");
    }

    #[test]
    fn stopping_live_child_signals_only_its_pid() {
        const CHILD: &str = "ZHUB_TEST_WAIT_FOR_STDIN_EOF";
        if std::env::var_os(CHILD).is_some() {
            std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).unwrap();
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "platform::tests::stopping_live_child_signals_only_its_pid"])
            .env(CHILD, "1")
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        let mut signalled = None;
        let sent = signal_owned_child(&mut child, |pid| signalled = Some(pid));
        drop(child.stdin.take()); // Release the child without sending any OS signal.
        let status = child.wait().unwrap();
        assert!(status.success());
        assert!(sent);
        assert_eq!(signalled, Some(child.id()));
    }

    #[test]
    fn stopping_reaped_child_does_not_signal_its_old_pid() {
        // A short-lived copy of the test harness terminates naturally; no real signal is sent.
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--exact", "__zhub_no_such_test__"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        child.wait().unwrap();
        let mut signalled = None;
        assert!(!signal_owned_child(&mut child, |pid| signalled = Some(pid)));
        assert!(signalled.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn stopping_zapret_does_not_wait_on_vpn_tun() {
        let calls_before = TUN_RELEASE_WAIT_CALLS.with(|calls| calls.get());
        drop(WinwsProcessGuard { child: None, job_handle: 0 });
        assert_eq!(TUN_RELEASE_WAIT_CALLS.with(|calls| calls.get()), calls_before);
    }

    #[cfg(windows)]
    #[test]
    fn stopping_one_guard_preserves_other_components() {
        let temp = TempDir::new().unwrap();
        let paths = test_paths(temp.path());
        let spawn = || Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NonInteractive", "-NoProfile", "-Command", "Start-Sleep -Seconds 20"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        let mut zapret = Some(WinwsProcessGuard {
            child: Some(spawn()), job_handle: create_kill_on_close_job().unwrap(),
        });
        let mut vpn = Some(VpnProcessGuard {
            child: Some(spawn()), job_handle: create_kill_on_close_job().unwrap(),
            awg_binary: None, awg_tunnel: None,
        });
        assert!(!vpn.as_mut().unwrap().exited());
        stop_vpn_process(&mut vpn).unwrap();
        assert!(vpn.is_none() && !zapret.as_mut().unwrap().exited());
        stop_zapret_process(&mut None, &paths).unwrap();
        assert!(!zapret.as_mut().unwrap().exited());
        stop_zapret_process(&mut zapret, &paths).unwrap();
        assert!(zapret.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_component_paths_and_log_tail() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        let exe = folder.join("My App.exe");
        for name in ["My App.exe", "uninstall.exe", "notes.txt"] {
            fs::write(folder.join(name), "stub").unwrap();
        }
        assert_eq!(pick_exe_from_install_location(folder.to_str().unwrap(), "My App").as_deref(), exe.to_str());
        for s in [format!("\"{}\" --flag", exe.display()), format!("{},0", exe.display())] {
            assert_eq!(clean_win_exe_path(&s).as_deref(), exe.to_str());
        }
        assert!(clean_win_exe_path("relative.exe").is_none());
        let log = folder.join("log");
        assert_eq!(read_log_tail(&log), "");
        fs::write(&log, "first\nsecond\nthird\nfourth\n\x1b[31mlast\x1b[0m").unwrap();
        assert_eq!(read_log_tail(&log), "second | third | fourth | last");
        let paths = test_paths(folder);
        paths.ensure_dirs().unwrap();
        crate::classic::prepare_assets(&paths).unwrap();
        for file in crate::classic::PRESETS.files() {
            let args = crate::classic::arguments(file.contents_utf8().unwrap(), &paths, &crate::GameSettings::default());
            assert!(args.len() > 5);
            assert!(args.iter().all(|a| !a.contains("%BIN%") && !a.contains("%LISTS%")));
        }
    }

    fn test_paths(root: &Path) -> AppPaths {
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

    #[cfg(windows)]
    #[test]
    fn atomic_write_bytes_failed_replace_preserves_previous_version() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("settings.json");
        let staged = dir.path().join("settings.tmp");
        fs::write(&target, b"saved settings").unwrap();
        fs::write(&staged, b"new settings").unwrap();
        // Another reader (e.g. antivirus) permits reading but not renaming the staged file.
        let _reader = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&staged).unwrap();
        assert!(replace_staged_file(&staged, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"saved settings");
    }

    #[test]
    fn atomic_write_bytes_creates_and_replaces_file() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("nested").join("config.json");

        atomic_write_bytes(&target, b"hello world", false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello world");

        atomic_write_bytes(&target, b"updated secret", true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"updated secret");

        // Ensure no leftover .tmp files remain
        let leftovers: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn combined_windows_filters_keep_native_ports_and_exclude_tun_and_server() {
        let Some(root) = std::env::var_os("ZHUB_TEST_ZAPRET_ROOT").map(PathBuf::from) else { return };
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());
        paths.ensure_dirs().unwrap();
        let p = crate::vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.9:443?security=tls&sni=example.com#Lab",None).unwrap().0.remove(0);
        let rules = vec![crate::AppRouteRule {process:"firefox.exe".into(),route:"vpn".into()},crate::AppRouteRule {process:"steam.exe".into(),route:"direct".into()}];
        let (_,scope) = crate::combined::prepare(&p, rules, vec![], "zapret").await.unwrap();
        for (engine, flag) in [("zapret/winws.exe","--wf-tcp=80,443"),("zapret2/winws2.exe","--wf-tcp-out=80,443")] {
            let bin = root.join(engine);
            let args = scoped_winws_args(&paths,&bin,vec![flag.into(),"--filter-tcp=443".into()],Some(&scope)).unwrap();
            let raw = args.iter().find(|a| a.starts_with("--wf-raw=")).unwrap();
            assert!(raw.contains("192.0.2.9") && raw.contains("172.29.209.1") && raw.contains("443"));
            assert!(args.contains(&"--filter-tcp=443".to_string()));
            assert!(Command::new(bin).arg("--dry-run").args(&args).status().unwrap().success());
        }
    }

    #[test]
    fn foreign_zapret_detection_blocks_external_and_ignores_own_or_zombie_processes() {
        let processes = foreign_zapret_processes_from_entries(
            [
                (1083, "nfqws", false),
                (4242, "nfqws2", false),
                (5555, "tpws", false),
                (6666, "nfqws", true),
                (7777, "zhub-daemon", false),
                (8888, "WinWS2.exe", false),
            ],
            Some(4242),
        );
        assert_eq!(
            processes,
            vec![
                ForeignZapretProcess { pid: 1083, name: "nfqws".into() },
                ForeignZapretProcess { pid: 5555, name: "tpws".into() },
                ForeignZapretProcess { pid: 8888, name: "WinWS2.exe".into() },
            ]
        );
        let message = zapret_conflict_message(&processes);
        assert!(message.contains("already running outside ZHub"));
        assert!(message.contains("nfqws (PID 1083)"));
        assert!(message.contains("tpws (PID 5555)"));
        assert!(message.contains("WinWS2.exe (PID 8888)"));
    }

    #[test]
    fn detect_zapret_install_reports_missing_and_complete() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        let detect = |engine: &str| {
            detect_zapret_install_for_engine_with_system(&paths, engine, false)
        };

        let empty_status = detect("zapret2");
        assert_eq!(empty_status.engine, "zapret2");
        assert!(!empty_status.installed);
        assert!(!empty_status.v2_installed);
        assert!(!empty_status.v1_installed);
        assert!(!empty_status.lua_ready);
        assert!(!empty_status.missing_files.is_empty());

        #[cfg(windows)]
        {
            for &name in REQUIRED_WINDOWS_FILES {
                fs::write(paths.zapret_dir.join(name), b"stub").unwrap();
            }
            fs::write(paths.zapret_dir.join("zapret_version.txt"), "v72.13\n").unwrap();
            fs::write(paths.zapret_dir.join("config"), "NFQWS_ENABLE=1\n").unwrap();
            fs::write(paths.lists_dir.join("zapret-hosts-user.txt"), "youtube.com\n").unwrap();

            let v1_status = detect("zapret1");
            assert_eq!(v1_status.engine, "zapret1");
            assert!(v1_status.installed);
            assert!(v1_status.v1_installed);
            assert!(!v1_status.v2_installed);
            assert!(v1_status.missing_files.is_empty());
            assert!(v1_status.windivert_found);
            assert!(v1_status.cygwin_found);
            assert_eq!(v1_status.installed_version.as_deref(), Some("v72.13"));
            assert_eq!(v1_status.v1_version.as_deref(), Some("v72.13"));
            assert!(v1_status.config_exists);
            assert!(v1_status.hostlist_exists);
            assert!(v1_status.binary_path.ends_with("winws.exe"));

            for &name in REQUIRED_WINDOWS_V2_FILES {
                fs::write(paths.zapret2_dir.join(name), b"stub").unwrap();
            }
            for &lua in REQUIRED_LUA_FILES {
                fs::write(paths.lua_dir.join(lua), b"-- lua").unwrap();
            }
            fs::write(paths.zapret2_dir.join("zapret2_version.txt"), "v0.9.4.5\n").unwrap();

            let v2_status = detect("zapret2");
            assert_eq!(v2_status.engine, "zapret2");
            assert!(v2_status.installed);
            assert!(v2_status.v2_installed);
            assert!(v2_status.v1_installed);
            assert!(v2_status.lua_ready);
            assert!(v2_status.missing_files.is_empty());
            assert_eq!(v2_status.installed_version.as_deref(), Some("v0.9.4.5"));
            assert_eq!(v2_status.v2_version.as_deref(), Some("v0.9.4.5"));
            assert_eq!(v2_status.v1_version.as_deref(), Some("v72.13"));
            assert!(v2_status.binary_path.ends_with("winws2.exe"));
        }

        #[cfg(not(windows))]
        {
            atomic_write_executable_bytes(&paths.zapret_dir.join("nfqws"), b"stub").unwrap();
            fs::write(paths.zapret_dir.join("zapret_version.txt"), "v72.13\n").unwrap();
            let v1_status = detect("zapret1");
            assert!(v1_status.installed);
            assert!(v1_status.v1_installed);
            assert_eq!(v1_status.installed_version.as_deref(), Some("v72.13"));

            atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
            for &lua in REQUIRED_LUA_FILES {
                fs::write(paths.lua_dir.join(lua), b"-- lua").unwrap();
            }
            fs::write(paths.zapret2_dir.join("zapret2_version.txt"), "v0.9.4.5\n").unwrap();
            let v2_status = detect("zapret2");
            assert!(v2_status.installed);
            assert!(v2_status.v2_installed);
            assert!(v2_status.lua_ready);
            assert_eq!(v2_status.installed_version.as_deref(), Some("v0.9.4.5"));
        }
    }

    #[test]
    fn hostlists_roundtrip_normalizes_and_deduplicates() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();

        let custom = vec![
            "YouTube.com".to_string(),
            "  youtube.com  ".to_string(),
            "# comment".to_string(),
            "".to_string(),
            "discord.com".to_string(),
        ];
        let exclude = vec!["localhost".to_string(), "example.org".to_string()];

        write_hostlists(&paths, &custom, &exclude).unwrap();

        let read_custom = read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user.txt"));
        assert_eq!(read_custom, vec!["youtube.com", "discord.com"]);

        let read_exclude =
            read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user-exclude.txt"));
        assert_eq!(read_exclude, vec!["localhost", "example.org"]);
    }

    #[test]
    fn autostart_desktop_entry_format_and_parse() {
        let normal = format_autostart_desktop_entry("/usr/bin/zhub", false);
        assert!(normal.contains("Exec=/usr/bin/zhub\n"));
        assert!(!normal.contains("--minimized"));
        assert_eq!(parse_autostart_desktop_entry(&normal), (true, false));

        let minimized = format_autostart_desktop_entry("/opt/My Apps/zhub", true);
        assert!(minimized.contains("Exec=\"/opt/My Apps/zhub\" --minimized\n"));
        assert_eq!(parse_autostart_desktop_entry(&minimized), (true, true));

        assert_eq!(parse_autostart_desktop_entry(""), (false, false));
        assert_eq!(parse_autostart_desktop_entry("# Exec=/usr/bin/zhub\n"), (false, false));
    }

    #[test]
    fn child_log_truncates_previous_diagnostics_for_new_launch() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("child.log");
        fs::write(&path, "previous error").unwrap();
        let (out, err, fresh_log) = open_child_log(&path);
        drop((out, err));
        assert_eq!(fresh_log, Some(path.as_path()));
        assert!(read_log_tail(fresh_log.unwrap()).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn child_log_does_not_report_old_error_when_reopen_is_denied() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("child.log");
        fs::write(&path, "previous error").unwrap();
        let _reader = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
        let (_, _, fresh_log) = open_child_log(&path);
        assert!(fresh_log.is_none());
        assert_eq!(fs::read_to_string(&path).unwrap(), "previous error");
    }

    #[test]
    fn read_log_tail_retains_error_after_invalid_utf8() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("child.log");
        fs::write(&log, b"\xff\n\x1b[31mdevice busy\x1b[0m\n").unwrap();
        assert!(read_log_tail(&log).ends_with("device busy"));
    }

    #[test]
    fn read_log_tail_bounds_oversized_single_line() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("child.log");
        let mut line = vec![b'x'; 128 * 1024];
        line.extend_from_slice(b"END");
        fs::write(&log, &line).unwrap();
        let detail = read_log_tail(&log);
        assert!(detail.len() <= 8192);
        assert!(detail.ends_with("END"));
    }

    #[test]
    fn winws_error_survives_subsequent_launch() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("winws.log");
        fs::write(&path, b"version\xff\n\x1b[31mfile not found\x1b[0m\n").unwrap();
        assert_eq!(winws_failure_detail(&path), "file not found");
        fs::write(&path, b"success").unwrap();
        let saved = fs::read_to_string(tmp.path().join("winws-last-error.log")).unwrap();
        assert!(saved.ends_with("file not found"));
        assert!(!saved.contains('\x1b'));
    }

    #[test]
    fn winws2_retries_only_the_first_exit_34() {
        assert!(retry_winws2_start(Some(34), false));
        assert!(!retry_winws2_start(Some(34), true));
        assert!(!retry_winws2_start(Some(1), false));
        assert!(!retry_winws2_start(None, false));
    }

    #[test]
    fn strip_ansi_escapes_removes_sgr_sequences() {
        let raw = "\x1b[31mFATAL\x1b[0m[0000] start service: boom";
        assert_eq!(strip_ansi_escapes(raw), "FATAL[0000] start service: boom");
        assert_eq!(strip_ansi_escapes("plain text"), "plain text");
    }

    #[test]
    fn parse_os_release_handles_arch_ubuntu_fedora_and_quotes() {
        let arch = r#"
# Arch Linux
NAME="Arch Linux"
PRETTY_NAME="Arch Linux"
ID=Arch
BUILD_ID=rolling
"#;
        assert_eq!(
            parse_os_release(arch),
            (Some("arch".to_string()), Some("Arch Linux".to_string()))
        );

        let cachy = r#"
ID='CachyOS'
ID_LIKE=arch
PRETTY_NAME="CachyOS \"Rolling\""
"#;
        assert_eq!(
            parse_os_release(cachy),
            (
                Some("cachyos".to_string()),
                Some("CachyOS \"Rolling\"".to_string())
            )
        );

        let ubuntu = r#"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
ID=ubuntu
ID_LIKE=debian
"#;
        assert_eq!(
            parse_os_release(ubuntu),
            (
                Some("ubuntu".to_string()),
                Some("Ubuntu 24.04.1 LTS".to_string())
            )
        );

        assert_eq!(parse_os_release("# only comments\n\n"), (None, None));
    }

    #[test]
    fn parse_desktop_entry_exec_supports_tryexec_quotes_and_env() {
        let with_try_exec = r#"
[Desktop Entry]
Type=Application
Name=Discord
TryExec=/usr/bin/discord
Exec=env ELECTRON_OZONE_PLATFORM_HINT=auto /usr/bin/discord --start-minimized %U
[Desktop Action Quit]
Exec=/usr/bin/other
"#;
        assert_eq!(
            parse_desktop_entry_exec(with_try_exec).as_deref(),
            Some("/usr/bin/discord")
        );

        let quoted_exec = r#"
[Desktop Entry]
Type=Application
Name=My Game
Exec="/opt/My Games/Cool Launcher/launcher" --fullscreen %u
"#;
        assert_eq!(
            parse_desktop_entry_exec(quoted_exec).as_deref(),
            Some("/opt/My Games/Cool Launcher/launcher")
        );

        let env_wrapped = r#"
[Desktop Entry]
Type=Application
Name=Steam
Exec=/usr/bin/env -u LD_PRELOAD STEAM_RUNTIME=1 -- "/usr/lib/steam/steam bin" %U
"#;
        assert_eq!(
            parse_desktop_entry_exec(env_wrapped).as_deref(),
            Some("/usr/lib/steam/steam bin")
        );

        let escaped_spaces = r#"
[Desktop Entry]
Type=Application
Exec=/opt/My\ App/app --flag
"#;
        assert_eq!(
            parse_desktop_entry_exec(escaped_spaces).as_deref(),
            Some("/opt/My App/app")
        );

        let wrong_section_only = r#"
[Desktop Action Open]
Exec=/usr/bin/should-ignore
"#;
        assert_eq!(parse_desktop_entry_exec(wrong_section_only), None);
    }

    #[test]
    fn parse_singbox_version_enforces_1_12_minimum() {
        assert!(!parse_singbox_version_is_supported(
            "sing-box version 1.10.7\nEnvironment: go1.23"
        ));
        assert!(!parse_singbox_version_is_supported(
            "sing-box version 1.11.9\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 1.12.0\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 1.14.10-beta.1\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 2.0.0\n"
        ));
        assert!(!parse_singbox_version_is_supported("not sing-box"));
    }

    #[test]
    fn atomic_write_executable_bytes_and_is_executable_file_work() {
        let dir = TempDir::new().unwrap();
        let bin_path = dir.path().join("bin").join("tool");
        atomic_write_executable_bytes(&bin_path, b"#!/bin/sh\necho ok\n").unwrap();
        assert!(is_executable_file(&bin_path));
        assert!(!is_executable_file(dir.path()));
        assert!(!is_executable_file(&dir.path().join("missing")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[cfg(not(windows))]
    fn autostart_test_env(root: &Path, desktop: &str) -> AutostartEnv {
        AutostartEnv {
            config_home: root.join("config"),
            exe_path: PathBuf::from("/usr/local/bin/zhub"),
            current_desktop: desktop.to_string(),
            session_desktop: String::new(),
            hyprland: false,
            sway: false,
            niri: false,
            graphical_session: false,
        }
    }

    #[cfg(not(windows))]
    fn write_autostart_fixture(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_ryoku_managed_block_preserves_foreign_lua_and_disable_removes_only_zhub() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        let user_lua = env.config_home.join("hypr/user.lua");
        write_autostart_fixture(&user_lua, "-- foreign\n");

        let report = reconcile_autostart_with_env(true, true, &env).unwrap();
        assert_eq!(report.environment, "hyprland-ryoku");
        assert!(report.xdg_entry);
        assert_eq!(report.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        let content = fs::read_to_string(&user_lua).unwrap();
        assert!(content.starts_with("-- foreign\n"));
        assert!(content.contains("hyprland.start"));
        assert!(content.contains("hl.exec_cmd"));
        assert!(content.contains("/usr/local/bin/zhub --minimized"));

        let detected = autostart_report_with_env(&env);
        assert_eq!(detected.environment, "hyprland-ryoku");
        assert!(detected.xdg_entry);
        assert_eq!(detected.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));

        let disabled = reconcile_autostart_with_env(false, true, &env).unwrap();
        assert!(!disabled.xdg_entry);
        assert_eq!(disabled.session_entry, None);
        assert_eq!(fs::read_to_string(&user_lua).unwrap(), "-- foreign\n");
        assert!(!env.config_home.join("autostart/zhub.desktop").exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_ryoku_creates_user_lua_when_ryoku_module_exists() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        write_autostart_fixture(
            &env.config_home.join("hypr/modules/autostart.lua"),
            "-- ryoku module\n",
        );

        let report = reconcile_autostart_with_env(true, false, &env).unwrap();
        assert_eq!(report.environment, "hyprland-ryoku");
        let user_lua = env.config_home.join("hypr/user.lua");
        assert_eq!(report.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        assert!(fs::read_to_string(user_lua).unwrap().contains("zhub autostart"));
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_hyprland_classic_block_rewrites_minimized_without_touching_foreign_exec_once() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        let config = env.config_home.join("hypr/hyprland.conf");
        write_autostart_fixture(&config, "exec-once = waybar\n");

        let report = reconcile_autostart_with_env(true, false, &env).unwrap();
        assert_eq!(report.environment, "hyprland");
        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("exec-once = waybar"));
        assert!(content.contains("exec-once = /usr/local/bin/zhub"));
        assert!(!content.contains("--minimized"));

        reconcile_autostart_with_env(true, true, &env).unwrap();
        let content = fs::read_to_string(&config).unwrap();
        assert_eq!(content.matches(">>> zhub autostart >>>").count(), 1);
        assert!(content.contains("exec-once = waybar"));
        assert!(content.contains("exec-once = /usr/local/bin/zhub --minimized"));
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_systemd_user_unit_is_enabled_and_removed_cleanly() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "labwc");
        env.graphical_session = true;
        env.exe_path = PathBuf::from("/opt/My Apps/zhub");

        let report = reconcile_autostart_with_env(true, true, &env).unwrap();
        assert_eq!(report.environment, "systemd-user");
        assert!(report.xdg_entry);
        let unit = env.config_home.join("systemd/user/zhub-autostart.service");
        let wants = env
            .config_home
            .join("systemd/user/graphical-session.target.wants/zhub-autostart.service");
        assert_eq!(report.session_entry.as_deref(), Some(unit.to_str().unwrap()));
        let content = fs::read_to_string(&unit).unwrap();
        assert!(content.contains("ExecStart="));
        assert!(content.contains("/opt/My Apps/zhub"));
        assert!(content.contains("--minimized"));
        assert!(content.contains("WantedBy=graphical-session.target"));
        assert!(fs::symlink_metadata(&wants).unwrap().file_type().is_symlink());

        let disabled = reconcile_autostart_with_env(false, true, &env).unwrap();
        assert!(!disabled.xdg_entry);
        assert_eq!(disabled.session_entry, None);
        assert!(!unit.exists());
        assert!(!wants.exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_reconcile_removes_stale_managed_session_entry_when_environment_changes() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        let config = env.config_home.join("hypr/hyprland.conf");
        write_autostart_fixture(&config, "exec-once = waybar\n");
        reconcile_autostart_with_env(true, true, &env).unwrap();
        assert!(fs::read_to_string(&config).unwrap().contains("zhub autostart"));

        env.hyprland = false;
        env.current_desktop = "labwc".to_string();
        env.graphical_session = true;
        let report = reconcile_autostart_with_env(true, true, &env).unwrap();
        assert_eq!(report.environment, "systemd-user");
        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("exec-once = waybar"));
        assert!(!content.contains("zhub autostart"));
        assert!(env
            .config_home
            .join("systemd/user/zhub-autostart.service")
            .exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_sway_and_niri_managed_entries_preserve_foreign_config() {
        let dir = TempDir::new().unwrap();

        let mut sway_env = autostart_test_env(&dir.path().join("sway"), "sway");
        sway_env.sway = true;
        let sway_config = sway_env.config_home.join("sway/config");
        write_autostart_fixture(&sway_config, "exec waybar\n");
        let sway_report = reconcile_autostart_with_env(true, true, &sway_env).unwrap();
        assert_eq!(sway_report.environment, "sway");
        let sway_content = fs::read_to_string(&sway_config).unwrap();
        assert!(sway_content.contains("exec waybar"));
        assert!(sway_content.contains("exec /usr/local/bin/zhub --minimized"));

        let mut niri_env = autostart_test_env(&dir.path().join("niri"), "niri");
        niri_env.niri = true;
        let niri_config = niri_env.config_home.join("niri/config.kdl");
        write_autostart_fixture(&niri_config, "// foreign\n");
        let niri_report = reconcile_autostart_with_env(true, true, &niri_env).unwrap();
        assert_eq!(niri_report.environment, "niri");
        let niri_content = fs::read_to_string(&niri_config).unwrap();
        assert!(niri_content.starts_with("// foreign\n"));
        assert!(niri_content.contains("spawn-at-startup"));
        assert!(niri_content.contains("/usr/local/bin/zhub"));
        assert!(niri_content.contains("--minimized"));
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_xdg_only_desktops_do_not_write_session_entries() {
        let dir = TempDir::new().unwrap();
        for desktop in ["GNOME", "KDE", "XFCE"] {
            let root = dir.path().join(desktop.to_ascii_lowercase());
            let env = autostart_test_env(&root, desktop);
            let report = reconcile_autostart_with_env(true, true, &env).unwrap();
            assert_eq!(report.environment, "xdg");
            assert!(report.xdg_entry);
            assert_eq!(report.session_entry, None);
            assert!(env.config_home.join("autostart/zhub.desktop").exists());
            assert!(!env.config_home.join("hypr").exists());
            assert!(!env.config_home.join("systemd").exists());
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_manual_ryoku_entry_is_not_duplicated_or_deleted() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        env.graphical_session = true;
        let user_lua = env.config_home.join("hypr/user.lua");
        let manual = "hl.on('hyprland.start', function()\n    hl.exec_cmd('/usr/local/bin/zhub --minimized')\nend)\n";
        write_autostart_fixture(&user_lua, manual);

        let report = reconcile_autostart_with_env(true, false, &env).unwrap();
        assert_eq!(report.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        assert!(report.detail.to_ascii_lowercase().contains("manual"));
        assert_eq!(fs::read_to_string(&user_lua).unwrap(), manual);
        assert!(!env
            .config_home
            .join("systemd/user/zhub-autostart.service")
            .exists());

        let disabled = reconcile_autostart_with_env(false, false, &env).unwrap();
        assert!(!disabled.xdg_entry);
        assert_eq!(disabled.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        assert!(disabled.detail.to_ascii_lowercase().contains("manual"));
        assert_eq!(fs::read_to_string(&user_lua).unwrap(), manual);
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_unreadable_or_missing_session_config_fails_without_partial_xdg_write() {
        let dir = TempDir::new().unwrap();

        let mut hypr_env = autostart_test_env(&dir.path().join("hypr"), "Hyprland");
        hypr_env.hyprland = true;
        fs::create_dir_all(hypr_env.config_home.join("hypr/hyprland.conf")).unwrap();
        assert!(reconcile_autostart_with_env(true, true, &hypr_env).is_err());
        assert!(!hypr_env.config_home.join("autostart/zhub.desktop").exists());

        let mut sway_env = autostart_test_env(&dir.path().join("sway"), "sway");
        sway_env.sway = true;
        assert!(reconcile_autostart_with_env(true, true, &sway_env).is_err());
        assert!(!sway_env.config_home.join("autostart/zhub.desktop").exists());
    }

    #[test]
    fn autostart_desktop_entry_escapes_special_chars() {
        let entry = format_autostart_desktop_entry(r#"/opt/$USER/my"app`1\zhub"#, true);
        assert!(entry.contains(r#"Exec="/opt/\$USER/my\"app\`1\\zhub" --minimized"#));
        assert_eq!(parse_autostart_desktop_entry(&entry), (true, true));

        let injected = format_autostart_desktop_entry("/usr/bin/zhub\nExec=evil", false);
        assert!(!injected.contains("\nExec=evil"));
    }

    #[test]
    fn unix_vpn_and_resolv_conf_helpers_parse_correctly() {
        assert!(awg_config_has_dns_directive("[Interface]\nDNS = 1.1.1.1\n"));
        assert!(!awg_config_has_dns_directive("[Interface]\n# DNS = 1.1.1.1\nAddress = 10.0.0.2/32\n"));

        let resolv = "\
# Generated by systemd-resolved
nameserver 127.0.0.53
nameserver 1.1.1.1 # cloudflare
nameserver 2606:4700:4700::1111
nameserver invalid-ip
";
        assert_eq!(
            parse_resolv_conf_nameservers(resolv),
            vec!["127.0.0.53", "1.1.1.1", "2606:4700:4700::1111"]
        );
    }

    #[test]
    fn detects_tcp_timestamps_in_zapret1_and_zapret2_args() {
        let s = |v: &str| v.to_string();
        assert!(args_use_tcp_timestamps(&[s(
            "--lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=6"
        )]));
        assert!(!args_use_tcp_timestamps(&[s(
            "--lua-desync=fake:blob=stun2:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=6"
        )]));
        assert!(args_use_tcp_timestamps(&[s("--dpi-desync-fooling=ts")]));
        assert!(args_use_tcp_timestamps(&[s("--dpi-desync-fooling=md5sig,ts")]));
        assert!(args_use_tcp_timestamps(&[s("--dup-fooling=ts")]));
        assert!(args_use_tcp_timestamps(&[s("--dup-fooling=badseq,ts")]));
        assert!(!args_use_tcp_timestamps(&[s("--dpi-desync-fooling=badseq")]));
        assert!(!args_use_tcp_timestamps(&[s("--lua-desync=multisplit:pos=1")]));
    }

    struct KillChildOnDrop(Option<std::process::Child>);
    impl KillChildOnDrop {
        fn new(child: std::process::Child) -> Self {
            Self(Some(child))
        }
        fn as_mut(&mut self) -> &mut std::process::Child {
            self.0.as_mut().expect("child still present")
        }
        fn take(&mut self) -> std::process::Child {
            self.0.take().expect("child still present")
        }
    }
    impl Drop for KillChildOnDrop {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn persistent_spawner_uses_single_immortal_thread_across_ephemeral_and_tokio_blocking_callers() {
        const CHILD: &str = "ZHUB_TEST_PERSISTENT_SPAWNER_STDIN_EOF";
        if std::env::var_os(CHILD).is_some() {
            std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).unwrap();
            return;
        }

        static SPAWNER: persistent_spawner::PersistentSpawner =
            persistent_spawner::PersistentSpawner::new("zhub-test-spawn");
        static LAST_SPAWN_TID: std::sync::Mutex<Option<std::thread::ThreadId>> =
            std::sync::Mutex::new(None);

        fn record_tid(_cmd: &mut Command) {
            *LAST_SPAWN_TID.lock().unwrap() = Some(std::thread::current().id());
        }

        let make_cmd = || {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "platform::tests::persistent_spawner_uses_single_immortal_thread_across_ephemeral_and_tokio_blocking_callers",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
            cmd
        };

        // 1. Spawn from a short-lived std::thread and join it.
        let caller_tid_1 = std::thread::spawn({
            let cmd = make_cmd();
            move || {
                let tid = std::thread::current().id();
                let child = SPAWNER.spawn(cmd, record_tid).unwrap();
                (tid, child)
            }
        })
        .join()
        .unwrap();
        let mut child_1 = KillChildOnDrop::new(caller_tid_1.1);
        let spawner_tid_1 = LAST_SPAWN_TID.lock().unwrap().unwrap();
        assert_ne!(spawner_tid_1, caller_tid_1.0);
        assert!(child_1.as_mut().try_wait().unwrap().is_none());

        // 2. Spawn from tokio::task::spawn_blocking on a runtime with a short
        //    keep-alive, wait past keep-alive, and drop the runtime completely.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_keep_alive(Duration::from_millis(50))
            .enable_all()
            .build()
            .unwrap();
        let (caller_tid_2, child_2_raw) = rt
            .block_on(async {
                tokio::task::spawn_blocking(move || {
                    let tid = std::thread::current().id();
                    let child = SPAWNER.spawn(make_cmd(), record_tid).unwrap();
                    (tid, child)
                })
                .await
            })
            .unwrap();
        let mut child_2 = KillChildOnDrop::new(child_2_raw);
        let spawner_tid_2 = LAST_SPAWN_TID.lock().unwrap().unwrap();
        assert_ne!(spawner_tid_2, caller_tid_2);
        assert_eq!(spawner_tid_1, spawner_tid_2);
        std::thread::sleep(Duration::from_millis(150));
        drop(rt);
        assert!(child_2.as_mut().try_wait().unwrap().is_none());

        // 3. A panic inside `prepare` must not kill the persistent spawner thread.
        let panic_res = SPAWNER.spawn(make_cmd(), |_| panic!("simulated prepare panic"));
        assert!(panic_res.is_err());
        let mut child_3 = KillChildOnDrop::new(SPAWNER.spawn(make_cmd(), record_tid).unwrap());
        let spawner_tid_3 = LAST_SPAWN_TID.lock().unwrap().unwrap();
        assert_eq!(spawner_tid_1, spawner_tid_3);
        assert!(child_3.as_mut().try_wait().unwrap().is_none());

        for mut guard in [child_1, child_2, child_3] {
            let mut child = guard.take();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }

    #[test]
    fn persistent_spawner_reaps_child_when_reply_channel_is_closed() {
        use std::io::Read;

        const CHILD: &str = "ZHUB_TEST_ORPHAN_REAP_SLEEP";
        if std::env::var_os(CHILD).is_some() {
            // Do not read stdin so dropping the handle without kill() cannot exit early.
            std::thread::sleep(Duration::from_secs(15));
            std::process::exit(0);
        }
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "platform::tests::persistent_spawner_reaps_child_when_reply_channel_is_closed",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd.spawn().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        drop(rx);
        let started = std::time::Instant::now();
        // Must kill and wait the child promptly without waiting out the 15s sleep.
        persistent_spawner::deliver_or_reap(tx, Ok(child));
        let mut buf = Vec::new();
        stdout.read_to_end(&mut buf).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "deliver_or_reap did not terminate orphan child promptly"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_pdeathsig_child_survives_caller_and_tokio_blocking_exit() {
        use std::io::{BufRead, BufReader, Write};

        // Note: on Linux, `PR_SET_PDEATHSIG` is per-thread and cleared on
        // `clone(CLONE_THREAD)` (including libtest's test-runner worker thread),
        // so `PR_GET_PDEATHSIG` cannot be asserted from inside a libtest body;
        // real kernel SIGTERM delivery on parent death is verified end-to-end by
        // `linux_pdeathsig_terminates_grandchild_when_parent_process_is_sigkilled`.
        const CHILD: &str = "ZHUB_TEST_LINUX_PDEATHSIG_READY";
        const SENTINEL: &str = "ZHUB_PDEATHSIG_READY";
        if std::env::var_os(CHILD).is_some() {
            let mut out = std::io::stdout().lock();
            writeln!(out, "\n{SENTINEL}").unwrap();
            out.flush().unwrap();
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            // Exit directly so libtest does not write its summary to a closed stdout pipe.
            std::process::exit(0);
        }

        let make_cmd = || {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "platform::tests::linux_pdeathsig_child_survives_caller_and_tokio_blocking_exit",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
            cmd
        };

        let assert_ready = |child: &mut std::process::Child| {
            let stdout = child.stdout.take().expect("piped stdout");
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut ready = false;
            loop {
                line.clear();
                match reader.read_line(&mut line).unwrap() {
                    0 => break,
                    _ if line.trim() == SENTINEL => {
                        ready = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(ready, "child did not confirm readiness");
        };

        // Case A: Spawned from a short-lived std::thread that exits immediately.
        let mut child_thread = KillChildOnDrop::new(
            std::thread::spawn({
                let cmd = make_cmd();
                move || spawn_with_linux_pdeathsig(cmd).unwrap()
            })
            .join()
            .unwrap(),
        );
        assert_ready(child_thread.as_mut());
        std::thread::sleep(Duration::from_millis(250));
        assert!(
            child_thread.as_mut().try_wait().unwrap().is_none(),
            "child died after ephemeral caller thread exited"
        );

        // Case B: Spawned from tokio::task::spawn_blocking whose worker thread
        // expires past thread_keep_alive and whose runtime is then dropped.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_keep_alive(Duration::from_millis(50))
            .enable_all()
            .build()
            .unwrap();
        let mut child_tokio = KillChildOnDrop::new(
            rt.block_on(async {
                tokio::task::spawn_blocking(move || {
                    spawn_with_linux_pdeathsig(make_cmd()).unwrap()
                })
                .await
            })
            .unwrap(),
        );
        assert_ready(child_tokio.as_mut());
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            child_tokio.as_mut().try_wait().unwrap().is_none(),
            "child died after Tokio blocking thread keep-alive expired"
        );
        drop(rt);
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            child_tokio.as_mut().try_wait().unwrap().is_none(),
            "child died after Tokio runtime was dropped"
        );

        for mut guard in [child_thread, child_tokio] {
            let mut child = guard.take();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_pdeathsig_terminates_grandchild_when_parent_process_is_sigkilled() {
        use std::io::{BufRead, BufReader, Write};

        const ROLE: &str = "ZHUB_TEST_LINUX_PDEATHSIG_SIGKILL_ROLE";
        const PID_PREFIX: &str = "ZHUB_GRANDCHILD_PID=";
        match std::env::var(ROLE).as_deref() {
            Ok("grandchild") => {
                // Do not read stdin so pipe EOF cannot mask PR_SET_PDEATHSIG.
                std::thread::sleep(Duration::from_secs(15));
                std::process::exit(0);
            }
            Ok("helper") => {
                let mut cmd = Command::new(std::env::current_exe().unwrap());
                cmd.args([
                    "--exact",
                    "platform::tests::linux_pdeathsig_terminates_grandchild_when_parent_process_is_sigkilled",
                    "--nocapture",
                ])
                .env(ROLE, "grandchild")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
                let grandchild = std::thread::spawn(move || spawn_with_linux_pdeathsig(cmd).unwrap())
                    .join()
                    .unwrap();
                let mut out = std::io::stdout().lock();
                writeln!(out, "\n{PID_PREFIX}{}", grandchild.id()).unwrap();
                out.flush().unwrap();
                std::thread::sleep(Duration::from_secs(15));
                std::process::exit(0);
            }
            _ => {}
        }

        struct KillPidOnDrop(Option<i32>);
        impl Drop for KillPidOnDrop {
            fn drop(&mut self) {
                if let Some(pid) = self.0.take() {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }

        let mut helper = KillChildOnDrop::new(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "platform::tests::linux_pdeathsig_terminates_grandchild_when_parent_process_is_sigkilled",
                    "--nocapture",
                ])
                .env(ROLE, "helper")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let stdout = helper.as_mut().stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut grandchild_pid = None;
        loop {
            line.clear();
            match reader.read_line(&mut line).unwrap() {
                0 => break,
                _ => {
                    if let Some(raw) = line.trim().strip_prefix(PID_PREFIX) {
                        grandchild_pid = Some(
                            raw.parse::<i32>()
                                .expect("helper printed non-numeric grandchild PID"),
                        );
                        break;
                    }
                }
            }
        }
        let grandchild_pid = grandchild_pid.expect("helper did not print grandchild PID");
        let mut grandchild_guard = KillPidOnDrop(Some(grandchild_pid));

        let is_pid_gone_or_zombie = |pid: i32| -> bool {
            let gone = unsafe { libc::kill(pid, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if gone {
                return true;
            }
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map(|stat| {
                    stat.rsplit(") ")
                        .next()
                        .and_then(|rest| rest.chars().next())
                        == Some('Z')
                })
                .unwrap_or(true)
        };

        // Grandchild must still be alive (not exited or zombie) after helper's spawning thread exited.
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !is_pid_gone_or_zombie(grandchild_pid),
            "grandchild PID {grandchild_pid} exited or became zombie before parent SIGKILL"
        );

        // SIGKILL the helper parent process; kernel must terminate the grandchild via PR_SET_PDEATHSIG.
        let mut helper_child = helper.take();
        let _ = helper_child.kill();
        let _ = helper_child.wait();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut terminated = false;
        while std::time::Instant::now() < deadline {
            if is_pid_gone_or_zombie(grandchild_pid) {
                terminated = true;
                grandchild_guard.0 = None;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(
            terminated,
            "grandchild PID {grandchild_pid} survived parent process SIGKILL"
        );
    }
