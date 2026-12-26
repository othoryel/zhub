use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{list_strategies, read_strategy_text};

    #[test]
    fn windows_preview_preserves_local_asset_paths() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("lua files");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("test.lua");
        std::fs::write(&file, b"-- test").unwrap();
        let prefix = dir_with_trailing_sep(&dir, true);
        let path = format!("{prefix}test.lua");
        assert_eq!(Path::new(&path), file);
        validate_path_inside_dir(&path, &dir, "--lua-init").unwrap();
        assert_eq!(dir_with_trailing_sep(Path::new(r"C:\ZHub\lua"), true), "C:\\ZHub\\lua\\");
    }

    #[test]
    fn parse_and_validate_all_54_embedded_presets() {
        let strategies: Vec<_> = list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret1")
            .collect();
        assert_eq!(strategies.len(), if cfg!(windows) { 24 } else { 18 });
        let mut clean_roundtrip_count = 0usize;

        for item in &strategies {
            let text = read_strategy_text(&item.id, None).expect("read preset");
            let (cfg, warning) = parse_config(&text)
                .unwrap_or_else(|e| panic!("parse failed for {}: {e}", item.name));
            validate_config(&cfg)
                .unwrap_or_else(|e| panic!("validate failed for {}: {e}", item.name));

            let rendered = render_linux_config(&cfg, "/opt/zapret")
                .unwrap_or_else(|e| panic!("render failed for {}: {e}", item.name));
            let (reparsed, reparse_warn) = parse_config(&rendered)
                .unwrap_or_else(|e| panic!("reparse failed for {}: {e}", item.name));
            assert!(
                reparse_warn.is_empty(),
                "unexpected warning after render for {}: {reparse_warn}",
                item.name
            );
            assert_eq!(
                reparsed, cfg,
                "round-trip mismatch for {} (orig warning: {warning})",
                item.name
            );
            if warning.is_empty() {
                clean_roundtrip_count += 1;
            }
        }
        assert!(clean_roundtrip_count > 0);
    }

    #[test]
    fn reject_shell_injection_and_path_traversal() {
        let payloads = [
            "$(id)",
            "`rm -rf`",
            "' ; sh",
            "../etc/passwd",
            "foo/bar.bin",
            "foo\\bar.bin",
            "ok\nFWTYPE=iptables",
        ];

        for payload in payloads {
            let mut cfg = ZapretConfig::default();
            let rule = ZapretRule {
                fake_tls: payload.to_string(),
                ..Default::default()
            };
            cfg.rules.push(rule);
            assert!(
                validate_config(&cfg).is_err(),
                "expected validate_config to reject fake_tls={payload:?}"
            );
            assert!(
                render_linux_config(&cfg, "/opt/zapret").is_err(),
                "expected render_linux_config to reject fake_tls={payload:?}"
            );

            let mut cfg2 = ZapretConfig::default();
            let rule2 = ZapretRule {
                hostlist_file: payload.to_string(),
                ..Default::default()
            };
            cfg2.rules.push(rule2);
            assert!(
                validate_config(&cfg2).is_err(),
                "expected validate_config to reject hostlist_file={payload:?}"
            );

            if !payload.starts_with("foo/bar") {
                assert!(
                    render_linux_config(&ZapretConfig::default(), &format!("/opt/{payload}")).is_err(),
                    "expected render_linux_config to reject root=/opt/{payload}"
                );
            }
            assert!(
                render_linux_config(&ZapretConfig::default(), payload).is_err(),
                "expected render_linux_config to reject relative/unsafe root={payload:?}"
            );
        }

        // Also test forbidden characters in rendered token helper directly
        for bad in ["' ; sh", "$(id)", "`rm -rf`", "a*b", "a?b", "a[0]", "a\0b", "a\nb", "a\rb"] {
            assert!(validate_rendered_token(bad).is_err(), "expected reject for {bad:?}");
        }
    }

    #[test]
    fn validate_strategy_slug_enforces_strict_pattern() {
        assert_eq!(validate_strategy_slug("  My Strategy  ").unwrap(), "my-strategy");
        assert_eq!(validate_strategy_slug("alt_10-fast").unwrap(), "alt_10-fast");
        assert!(validate_strategy_slug("").is_err());
        assert!(validate_strategy_slug("../evil").is_err());
        assert!(validate_strategy_slug("a/b").is_err());
        assert!(validate_strategy_slug("кириллица").is_err());
        assert!(validate_strategy_slug(&"a".repeat(65)).is_err());
    }

    #[test]
    fn compile_winws_args_and_preview() {
        let cfg = ZapretConfig {
            rules: vec![
                ZapretRule {
                    protocol: "tcp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "hostlist_placeholder".to_string(),
                    hostlist_exclude: "zapret-hosts-user-exclude.txt".to_string(),
                    dpi_desync: "multisplit".to_string(),
                    split_pos: "2,sniext+1".to_string(),
                    fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                    ..Default::default()
                },
                ZapretRule {
                    protocol: "udp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "none".to_string(),
                    hostlist_exclude: String::new(),
                    dpi_desync: "fake".to_string(),
                    repeats: Some(6),
                    fake_quic: "quic_initial_www_google_com.bin".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let zapret_dir = Path::new(r"C:\Program Files\zapret");
        let lists_dir = zapret_dir.join("lists");
        let fake_dir = zapret_dir.join("files").join("fake");
        let args = compile_winws_args(&cfg, zapret_dir, &lists_dir, &fake_dir).unwrap();

        assert_eq!(args[0], "--wf-tcp=80,443");
        assert_eq!(args[1], "--wf-udp=443");
        assert!(args.iter().any(|a| a.starts_with("--hostlist-auto=")));
        assert!(args.iter().any(|a| a == "--new"));
        assert!(args.iter().any(|a| a == "--dpi-desync-repeats=6"));

        let preview = preview_winws_command(&cfg, zapret_dir, &lists_dir, &fake_dir).unwrap();
        assert!(preview.starts_with("winws.exe "));
        assert!(preview.contains("--wf-tcp=80,443"));
        assert!(preview.contains("--new"));
        assert!(preview.contains('"'), "path with space should be quoted");
    }

    #[test]
    fn strategy_link_encode_and_import_roundtrip() {
        let cfg = ZapretConfig {
            nfqws_ports_tcp: "80,443".to_string(),
            nfqws_ports_udp: "443,50000-50100".to_string(),
            rules: vec![ZapretRule {
                protocol: "tcp".to_string(),
                ports: "443".to_string(),
                hostlist_mode: "user_hostlist".to_string(),
                hostlist_file: "list-general.txt".to_string(),
                hostlist_exclude: String::new(),
                dpi_desync: "fake,multisplit".to_string(),
                split_pos: "1,midsld".to_string(),
                fooling: "badseq".to_string(),
                repeats: Some(6),
                fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let link = encode_strategy_link("YouTube ALT 9", &cfg).expect("encode link");
        assert!(link.starts_with("zhub://strategy/"));

        let (name_from_link, decoded) =
            parse_import_strategy(&link, "").expect("decode link without fallback");
        assert_eq!(name_from_link, "YouTube ALT 9");
        assert_eq!(decoded, cfg);

        let (override_name, decoded2) =
            parse_import_strategy(&link, "My Custom Name").expect("decode link with fallback");
        assert_eq!(override_name, "My Custom Name");
        assert_eq!(decoded2, cfg);
    }

    #[test]
    fn import_windows_bat_winws_script() {
        let bat = r#"@echo off
chcp 65001 > nul
:: Russian zapret-discord-youtube preset
cd /d "%~dp0"
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret: general (ALT9)" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443,50000-50100 ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=443 --hostlist="%~dp0lists\list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-fake-tls="%~dp0bin\tls_clienthello_www_google_com.bin"
"#;

        let (name, cfg) = parse_import_strategy(bat, "general-alt9").expect("import .bat");
        assert_eq!(name, "general-alt9");
        assert_eq!(cfg.nfqws_ports_tcp, "80,443");
        assert_eq!(cfg.nfqws_ports_udp, "443,50000-50100");
        assert_eq!(cfg.rules.len(), 2);

        assert_eq!(cfg.rules[0].protocol, "udp");
        assert_eq!(cfg.rules[0].ports, "443");
        assert_eq!(cfg.rules[0].hostlist_file, "list-general.txt");
        assert_eq!(cfg.rules[0].fake_quic, "quic_initial_www_google_com.bin");
        assert_eq!(cfg.rules[0].repeats, Some(6));

        assert_eq!(cfg.rules[1].protocol, "tcp");
        assert_eq!(cfg.rules[1].ports, "443");
        assert_eq!(cfg.rules[1].hostlist_file, "list-general.txt");
        assert_eq!(cfg.rules[1].dpi_desync, "fake,multisplit");
        assert_eq!(cfg.rules[1].split_pos, "1,midsld");
        assert_eq!(cfg.rules[1].fooling, "badseq");
        assert_eq!(cfg.rules[1].fake_tls, "tls_clienthello_www_google_com.bin");
    }

    #[test]
    fn import_standard_linux_nfqws_config() {
        let linux_cfg = r#"
FWTYPE=nftables
MODE_FILTER=autohostlist
DISABLE_IPV6=1
NFQWS_ENABLE=1
NFQWS_PORTS_TCP=80,443
NFQWS_PORTS_UDP=443
NFQWS_OPT='
--filter-tcp=443 --hostlist=/opt/zapret/ipset/zapret-hosts-user.txt --dpi-desync=multisplit --dpi-desync-split-pos=2,sniext+1
'
"#;
        let (name, cfg) = parse_import_strategy(linux_cfg, "Linux Preset").expect("import linux");
        assert_eq!(name, "Linux Preset");
        assert_eq!(cfg.nfqws_ports_tcp, "80,443");
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].dpi_desync, "multisplit");
        assert_eq!(cfg.rules[0].split_pos, "2,sniext+1");
    }

    #[test]
    fn unicode_import_does_not_slice_through_a_character() {
        let raw = format!("{}я", "a".repeat("zhub://strategy/".len()-1));
        let p = Path::new(".");
        assert!(parse_import_strategy(&raw, "test").is_err());
        assert!(parse_import_strategy_any(&raw, "test", p, p, p).is_err());
    }

    #[test]
    fn import_rejects_shell_injection_and_path_traversal() {
        let malicious_bat = r#"
start "evil" winws.exe --wf-tcp=443 --filter-tcp=443 --dpi-desync=fake --dpi-desync-fake-tls="$(id).bin"
"#;
        assert!(parse_import_strategy(malicious_bat, "evil").is_err());

        let traversal_bat = r#"
winws.exe --wf-tcp=443 --filter-tcp=443 --hostlist="..\..\etc\passwd" --dpi-desync=fake
"#;
        assert!(parse_import_strategy(traversal_bat, "evil").is_err());

        let injection_linux = r#"
NFQWS_OPT='
--filter-tcp=443 --dpi-desync=fake --dpi-desync-fake-tls=/opt/zapret/files/fake/../../etc/passwd.bin
'
"#;
        assert!(parse_import_strategy(injection_linux, "evil").is_err());

        let cmd_sub_linux = r#"
NFQWS_OPT='
--filter-tcp=443 --dpi-desync=fake; rm -rf /
'
"#;
        assert!(parse_import_strategy(cmd_sub_linux, "evil").is_err());

        // Malicious zhub://strategy link with path traversal in fake_tls
        let bad_cfg = ZapretConfig {
            rules: vec![ZapretRule {
                fake_tls: "../evil.bin".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let bad_payload = serde_json::json!({
            "v": 1,
            "name": "evil",
            "config": bad_cfg,
        });
        let bad_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&bad_payload).unwrap());
        let bad_link = format!("zhub://strategy/{bad_b64}");
        assert!(parse_import_strategy(&bad_link, "evil").is_err());
    }

    #[test]
    fn compile_all_24_flowseal_2_presets_windows_and_linux() {
        let strategies: Vec<_> = list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret2")
            .collect();
        assert_eq!(strategies.len(), 29, "expected 29 Zapret 2 presets");

        let win_lua = Path::new(r"C:\Users\Test\AppData\Local\zhub\zapret2\lua");
        let win_lists = Path::new(r"C:\Users\Test\AppData\Local\zhub\lists");
        let win_fake = Path::new(r"C:\Users\Test\AppData\Local\zhub\fake");

        let lin_lua = Path::new("/var/lib/zhub/zapret2/lua");
        let lin_lists = Path::new("/var/lib/zhub/lists");
        let lin_fake = Path::new("/var/lib/zhub/fake");

        for item in &strategies {
            let text = read_strategy_text(&item.id, None)
                .unwrap_or_else(|e| panic!("read failed for {}: {e}", item.name));
            assert!(
                is_zapret2_text(&text),
                "is_zapret2_text should return true for {}",
                item.name
            );

            // Compile for Windows
            let win_args = compile_zapret2_args(&text, win_lua, win_lists, win_fake, true)
                .unwrap_or_else(|e| panic!("windows compile failed for {}: {e}", item.name));
            assert!(!win_args.is_empty(), "empty win args for {}", item.name);
            assert!(
                win_args.iter().any(|a| a.starts_with("--wf-tcp-out=")),
                "expected --wf-tcp-out on Windows for {}",
                item.name
            );
            assert!(
                win_args.iter().any(|a| a == "--name=Domain Quic"),
                "expected quote-unwrapped --name=Domain Quic for {}",
                item.name
            );
            assert!(
                win_args.iter().any(|a| a.starts_with("--lua-desync=")),
                "expected --lua-desync for {}",
                item.name
            );
            assert!(
                win_args.iter().all(|a| !a.contains("%LUA%") && !a.contains("%LISTS%") && !a.contains("%GameFilter")),
                "unexpanded batch variable remained for {}",
                item.name
            );

            // Compile for Linux
            let lin_args = compile_zapret2_args(&text, lin_lua, lin_lists, lin_fake, false)
                .unwrap_or_else(|e| panic!("linux compile failed for {}: {e}", item.name));
            assert!(!lin_args.is_empty(), "empty linux args for {}", item.name);
            assert!(
                lin_args.iter().all(|a| !a.starts_with("--wf-")),
                "Linux args must strip --wf-* flags for {}",
                item.name
            );
            assert!(
                lin_args.iter().any(|a| a.starts_with("--lua-init=@/var/lib/zhub/zapret2/lua/")),
                "Linux args must preserve --lua-init for {}",
                item.name
            );
            assert!(
                lin_args.iter().any(|a| a.starts_with("--lua-desync=")),
                "Linux args must preserve --lua-desync for {}",
                item.name
            );
        }
    }

    #[test]
    fn zapret2_rejects_shell_injection_unknown_flags_and_path_traversal() {
        let lua_dir = Path::new("/opt/zhub/zapret2/lua");
        let lists_dir = Path::new("/opt/zhub/lists");
        let fake_dir = Path::new("/opt/zhub/fake");

        let bad_cases = [
            // Shell metacharacters
            "--lua-desync=fake;rm -rf /",
            "--lua-desync=fake|cat /etc/passwd",
            "--lua-desync=fake&calc.exe",
            "--lua-desync=$(whoami)",
            "--lua-desync=`id`",
            "--name=foo>bar",
            "--name=foo<bar",
            // Unknown / disallowed flag
            "--evil-flag=1",
            "not-a-flag",
            // Path traversal in --lua-init / --hostlist / --ipset
            r#"--lua-init=@"%LUA%..\..\evil.lua""#,
            r#"--lua-init=@"/etc/passwd""#,
            r#"--hostlist="%LISTS%../secret.txt""#,
            r#"--ipset="/etc/hosts""#,
            // Dangerous inline Lua
            r#"--lua-init="os.execute('calc.exe')""#,
            r#"--lua-init="io.popen('id')""#,
            // Unclosed quote
            r#"--name="Domain Quic"#,
        ];

        for bad in bad_cases {
            assert!(
                compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, true).is_err(),
                "expected compile_zapret2_args(win) to reject: {bad:?}"
            );
            assert!(
                compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, false).is_err(),
                "expected compile_zapret2_args(linux) to reject: {bad:?}"
            );
        }
    }

    #[test]
    fn import_zapret2_flowseal_bat_and_link_roundtrip() {
        let strategies = list_strategies(None);
        let alt6 = strategies
            .iter()
            .find(|s| s.name == "Flowseal: general (ALT6)")
            .expect("ALT6 preset");
        let raw = read_strategy_text(&alt6.id, None).expect("read ALT6");

        let tmp = tempfile::tempdir().expect("tempdir");
        let lua_dir = tmp.path().join("lua");
        let lists_dir = tmp.path().join("lists");
        let fake_dir = tmp.path().join("fake");

        let imported = parse_import_strategy_any(&raw, "Flowseal ALT6", &lua_dir, &lists_dir, &fake_dir)
            .expect("import Flowseal 2.0 .bat");
        match imported {
            ImportedStrategy::Zapret2 { name, raw_preset } => {
                assert_eq!(name, "Flowseal ALT6");
                assert!(raw_preset.contains("--lua-desync"));
            }
            other => panic!("expected Zapret2 import, got {other:?}"),
        }

        let link = encode_zapret2_strategy_link("ALT6 Copy", &raw).expect("encode v2 link");
        assert!(link.starts_with("zhub://strategy/"));
        let reimported =
            parse_import_strategy_any(&link, "", &lua_dir, &lists_dir, &fake_dir)
                .expect("import v2 link");
        match reimported {
            ImportedStrategy::Zapret2 { name, .. } => assert_eq!(name, "ALT6 Copy"),
            other => panic!("expected Zapret2 link import, got {other:?}"),
        }
    }

    #[test]
    fn parse_zapret2_rules_extracts_all_alt6_profiles() {
        let strategies = list_strategies(None);
        let alt6 = strategies
            .iter()
            .find(|s| s.name == "Flowseal: general (ALT6)")
            .expect("ALT6 preset");
        let raw = read_strategy_text(&alt6.id, None).expect("read ALT6");

        let cfg = parse_zapret2_rules(&raw);
        validate_config(&cfg).expect("parsed ALT6 ZapretConfig should pass validate_config");

        assert!(
            cfg.rules.len() >= 8,
            "expected >= 8 structured rules from ALT6, got {}",
            cfg.rules.len()
        );
        assert_eq!(cfg.rules.len(), 10, "ALT6 has 10 non-template profiles");
        assert!(cfg.nfqws_ports_tcp.contains("80,443"));
        assert!(cfg.nfqws_ports_udp.contains("443,19294-19344,50000-65535"));

        // Domain Quic
        assert_eq!(cfg.rules[0].protocol, "udp");
        assert_eq!(cfg.rules[0].ports, "443");
        assert_eq!(cfg.rules[0].hostlist_mode, "user_hostlist");
        assert_eq!(cfg.rules[0].hostlist_file, "list-general.txt");
        assert_eq!(cfg.rules[0].dpi_desync, "fake");
        assert_eq!(cfg.rules[0].repeats, Some(6));
        assert_eq!(cfg.rules[0].fake_quic, "quic_initial_www_google_com.bin");

        // Discord Voice
        assert_eq!(cfg.rules[1].protocol, "udp");
        assert_eq!(cfg.rules[1].ports, "19294-19344,50000-65535");
        assert_eq!(cfg.rules[1].filter_l7, "discord,stun");
        assert_eq!(cfg.rules[1].dpi_desync, "fake");
        assert_eq!(cfg.rules[1].fake_discord, "ACTIVE_DISCORD_UDP.bin");
        assert_eq!(cfg.rules[1].repeats, Some(6));

        // Discord Stream (DTLS/SRTP unknown on 19294-19344,50000-50100)
        assert_eq!(cfg.rules[2].protocol, "udp");
        assert_eq!(cfg.rules[2].ports, "19294-19344,50000-50100");
        assert_eq!(cfg.rules[2].filter_l7, "unknown");
        assert_eq!(cfg.rules[2].cutoff, "n4");
        assert_eq!(cfg.rules[2].dpi_desync, "fake");
        assert_eq!(cfg.rules[2].repeats, Some(6));

        // Discord Media
        assert_eq!(cfg.rules[3].protocol, "tcp");
        assert_eq!(cfg.rules[3].ports, "2053,2083,2087,2096,8443");
        assert_eq!(cfg.rules[3].hostlist_mode, "custom_domains");
        assert_eq!(cfg.rules[3].hostlist_domains, "discord.media");
        assert_eq!(cfg.rules[3].dpi_desync, "multisplit");
        assert_eq!(cfg.rules[3].split_pos, "1");
        assert_eq!(cfg.rules[3].split_seqovl, Some(681));
        assert_eq!(
            cfg.rules[3].split_seqovl_pattern,
            "tls_clienthello_www_google_com.bin"
        );

        // Youtube
        assert_eq!(cfg.rules[4].protocol, "tcp");
        assert_eq!(cfg.rules[4].ports, "443");
        assert_eq!(cfg.rules[4].hostlist_file, "list-google.txt");
        assert_eq!(cfg.rules[4].ip_id, "zero");
        assert_eq!(cfg.rules[4].split_seqovl, Some(681));

        // GameFilter TCP (cutoff -n3 -> "n3")
        assert_eq!(cfg.rules[8].protocol, "tcp");
        assert_eq!(cfg.rules[8].cutoff, "n3");
        assert_eq!(cfg.rules[8].dpi_desync, "multisplit");

        // GameFilter UDP (cutoff -n2 -> "n2", repeats 12)
        assert_eq!(cfg.rules[9].protocol, "udp");
        assert_eq!(cfg.rules[9].cutoff, "n2");
        assert_eq!(cfg.rules[9].dpi_desync, "fake");
        assert_eq!(cfg.rules[9].repeats, Some(12));
        assert_eq!(cfg.rules[9].fake_unknown_udp, "ACTIVE_GAME_UDP.bin");
    }

    #[test]
    fn parse_zapret2_rules_succeeds_for_all_embedded_presets() {
        let strategies: Vec<_> = list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret2")
            .collect();
        assert!(!strategies.is_empty());
        for item in &strategies {
            let raw = read_strategy_text(&item.id, None).expect("read z2 preset");
            let cfg = parse_zapret2_rules(&raw);
            assert!(
                cfg.rules.len() >= 6,
                "expected >= 6 rules for {}, got {}",
                item.name,
                cfg.rules.len()
            );
            validate_config(&cfg)
                .unwrap_or_else(|e| panic!("validate_config failed for parsed {}: {e}", item.name));
        }
    }

    #[test]
    fn render_zapret2_custom_compiles_for_windows_and_linux() {
        let cfg = ZapretConfig {
            nfqws_ports_tcp: "80,443,2053,2083,2087,2096,8443".to_string(),
            nfqws_ports_udp: "443,19294-19344,50000-50100".to_string(),
            rules: vec![
                ZapretRule {
                    protocol: "udp".to_string(),
                    ports: "443".to_string(),
                    filter_l7: "quic_initial".to_string(),
                    hostlist_mode: "user_hostlist".to_string(),
                    hostlist_file: "list-general.txt".to_string(),
                    hostlist_exclude: "list-exclude.txt".to_string(),
                    dpi_desync: "fake".to_string(),
                    repeats: Some(6),
                    fake_quic: "quic_initial_www_google_com.bin".to_string(),
                    ..Default::default()
                },
                ZapretRule {
                    protocol: "tcp".to_string(),
                    ports: "80,443".to_string(),
                    filter_l7: "tls_client_hello,http_req".to_string(),
                    hostlist_mode: "user_hostlist".to_string(),
                    hostlist_file: "list-general.txt".to_string(),
                    hostlist_exclude: "list-exclude.txt".to_string(),
                    dpi_desync: "fake,multisplit".to_string(),
                    split_pos: "1,midsld".to_string(),
                    split_seqovl: Some(681),
                    split_seqovl_pattern: "tls_clienthello_www_google_com.bin".to_string(),
                    fooling: "ts,badseq".to_string(),
                    repeats: Some(6),
                    ip_id: "zero".to_string(),
                    fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                    cutoff: "n3".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let rendered = render_zapret2_custom(&cfg).expect("render custom z2");
        assert!(is_zapret2_text(&rendered), "rendered text must be detected as Zapret 2");
        assert!(rendered.contains("--wf-tcp-out=80,443,2053,2083,2087,2096,8443"));
        assert!(rendered.contains("--wf-udp-out=443,19294-19344,50000-50100"));
        assert!(rendered.contains(r#"--lua-init=@"%LUA%blobs.lua""#));
        assert!(rendered.contains(r#"--lua-init=@"%LUA%zapret-lib.lua""#));
        assert!(rendered.contains(r#"--lua-init=@"%LUA%zapret-antidpi.lua""#));
        assert!(rendered.contains("--template=i"));
        assert!(rendered.contains("--template=h"));
        assert!(rendered.contains("--out-range=-n3"));

        let win_lua = Path::new(r"C:\Users\Test\AppData\Local\zhub\zapret2\lua");
        let win_lists = Path::new(r"C:\Users\Test\AppData\Local\zhub\lists");
        let win_fake = Path::new(r"C:\Users\Test\AppData\Local\zhub\fake");
        let win_args = compile_zapret2_args_with_options(
            &rendered,
            win_lua,
            win_lists,
            win_fake,
            true,
            &crate::types::GameSettings::default(),
        )
        .expect("Windows compile_zapret2_args_with_options must succeed");
        assert!(win_args.iter().any(|a| a.starts_with("--wf-tcp-out=")));
        assert!(win_args.iter().any(|a| a.starts_with("--lua-desync=fake:")));
        assert!(win_args.iter().any(|a| a.starts_with("--lua-desync=multisplit:")));

        let lin_lua = Path::new("/var/lib/zhub/zapret2/lua");
        let lin_lists = Path::new("/var/lib/zhub/lists");
        let lin_fake = Path::new("/var/lib/zhub/fake");
        let lin_args = compile_zapret2_args_with_options(
            &rendered,
            lin_lua,
            lin_lists,
            lin_fake,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("Linux compile_zapret2_args_with_options must succeed");
        assert!(lin_args.iter().all(|a| !a.starts_with("--wf-")));
        assert!(lin_args.iter().any(|a| a.starts_with("--lua-desync=multisplit:")));

        // Round-trip back through parse_zapret2_rules
        let reparsed = parse_zapret2_rules(&rendered);
        assert_eq!(reparsed.rules.len(), 2);
        assert_eq!(reparsed.rules[0].protocol, "udp");
        assert_eq!(reparsed.rules[0].repeats, Some(6));
        assert_eq!(reparsed.rules[1].protocol, "tcp");
        assert_eq!(reparsed.rules[1].dpi_desync, "fake,multisplit");
        assert_eq!(reparsed.rules[1].split_pos, "1,midsld");
        assert_eq!(reparsed.rules[1].split_seqovl, Some(681));
        assert_eq!(reparsed.rules[1].fooling, "ts,badseq");
        assert_eq!(reparsed.rules[1].cutoff, "n3");
    }

    #[test]
    fn slugify_strategy_name_handles_cyrillic_and_unicode() {
        assert_eq!(slugify_strategy_name("  My Strategy  ").unwrap(), "my-strategy");
        assert_eq!(
            slugify_strategy_name("Мой YouTube + Discord").unwrap(),
            "moy-youtube-discord"
        );
        assert_eq!(slugify_strategy_name("Кириллица 2026").unwrap(), "kirillitsa-2026");
        let fallback = slugify_strategy_name("🚀🔥").unwrap();
        assert!(fallback.starts_with("my-strategy-"));
        assert!(validate_strategy_slug(&fallback).is_ok());
        assert!(slugify_strategy_name("").is_err());
        assert!(slugify_strategy_name("../evil").is_err());
    }

    #[test]
    fn zapret2_strictly_bans_all_inline_lua_init_and_non_lua_files() {
        let lua_dir = Path::new("/var/lib/zhub/zapret2/lua");
        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");

        let inline_cases = [
            r#"--lua-init="x=1""#,
            r#"--lua-init="zero256=string.rep(string.char(0),256)""#,
            r#"--lua-init="os.execute('id')""#,
            "--lua-init",
            r#"--lua-init=@"%LUA%evil.txt""#,
        ];
        for bad in inline_cases {
            let err_win = compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, true)
                .expect_err(&format!("expected Security error (win) for {bad:?}"));
            assert!(
                matches!(err_win, ZhubError::Security(_)),
                "expected ZhubError::Security for {bad:?}, got {err_win:?}"
            );
            let err_lin = compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, false)
                .expect_err(&format!("expected Security error (linux) for {bad:?}"));
            assert!(
                matches!(err_lin, ZhubError::Security(_)),
                "expected ZhubError::Security for {bad:?}, got {err_lin:?}"
            );
        }

        // Valid @<file>.lua inside lua_dir succeeds
        let ok = compile_zapret2_args(
            r#"--lua-init=@"%LUA%blobs.lua" --lua-desync=multisplit"#,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
        )
        .expect("valid @blobs.lua must compile");
        assert_eq!(ok[0], "--lua-init=@/var/lib/zhub/zapret2/lua/blobs.lua");
    }

    #[test]
    fn compile_zapret2_plan_extracts_ports_strips_wf_and_normalizes_backslashes_on_linux() {
        let lua_dir = Path::new("/var/lib/zhub/zapret2/lua");
        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");

        let preset = r#"
--wf-tcp-out=80,443,2053,8443
--wf-udp-out=443,19294-19344,50000-50100
--wf-tcp-in=80,443
--wf-udp-in=443
--wf-tcp-empty=1
--wf-raw-part=@test
--lua-init=@"%LUA%sub\custom.lua"
--hostlist="%LISTS%sub\list-general.txt"
--ipset="%LISTS%sub\ipset-all.txt"
--blob=myfake:@"%BIN%sub\tls_fake.bin"
--filter-tcp=443
--lua-desync=multisplit:pos=1
"#;

        let plan = compile_zapret2_plan(
            preset,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("compile_zapret2_plan(linux) must succeed");

        assert!(plan.args.iter().all(|a| !a.starts_with("--wf-")));
        assert_eq!(plan.tcp_out_ports, vec!["80", "443", "2053", "8443"]);
        assert_eq!(
            plan.udp_out_ports,
            vec!["443", "19294-19344", "50000-50100"]
        );
        assert_eq!(plan.tcp_in_ports, vec!["80", "443"]);
        assert_eq!(plan.udp_in_ports, vec!["443"]);
        assert!(plan.queue_empty_tcp);

        // Windows backslashes in all path flags normalized to `/` on Linux
        assert!(plan
            .args
            .contains(&"--lua-init=@/var/lib/zhub/zapret2/lua/sub/custom.lua".to_string()));
        assert!(plan
            .args
            .contains(&"--hostlist=/var/lib/zhub/lists/sub/list-general.txt".to_string()));
        assert!(plan
            .args
            .contains(&"--ipset=/var/lib/zhub/lists/sub/ipset-all.txt".to_string()));
        assert!(plan
            .args
            .contains(&"--blob=myfake:@/var/lib/zhub/fake/sub/tls_fake.bin".to_string()));

        // Verify extracted plan feeds directly into LinuxFirewallSpec cleanly
        let fw_spec = crate::linux_fw::LinuxFirewallSpec {
            qnum: crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            fwmark: crate::linux_fw::DEFAULT_DESYNC_FWMARK,
            tcp_out_ports: plan.tcp_out_ports,
            udp_out_ports: plan.udp_out_ports,
            tcp_in_ports: plan.tcp_in_ports,
            udp_in_ports: plan.udp_in_ports,
            tcp_pkt_out: 9,
            tcp_pkt_in: 3,
            udp_pkt_out: 9,
            udp_pkt_in: 2,
            queue_empty_tcp: plan.queue_empty_tcp,
            disable_ipv6: false,
            prefer_iptables: false,
            combined: false,
        };
        let nft = crate::linux_fw::render_nftables_script(&fw_spec).expect("valid nft from plan");
        assert!(nft.contains("tcp dport { 80, 443, 2053, 8443 }"));
        assert!(nft.contains("udp dport { 443, 19294-19344, 50000-50100 }"));
        assert!(nft.contains("tcp flags & (syn | ack) == syn queue num 200 bypass"));

        // Fallback to --filter-tcp / --filter-udp when --wf-* omitted
        let filter_only = "--qnum=200 --fwmark=0x40000000 --filter-tcp=443,8443 --lua-desync=multisplit --new --filter-udp=443,50000-50100 --lua-desync=fake";
        let plan2 = compile_zapret2_plan(
            filter_only,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("filter-only preset compiles");
        assert_eq!(plan2.tcp_out_ports, vec!["443", "8443"]);
        assert_eq!(plan2.udp_out_ports, vec!["443", "50000-50100"]);
        assert_eq!(plan2.tcp_in_ports, vec!["443", "8443"]);
        assert!(plan2.udp_in_ports.is_empty());
        assert!(!plan2.queue_empty_tcp);

        // Fallback to default 80,443 TCP and 443 UDP when neither --wf-* nor --filter-tcp/--filter-udp present
        let minimal = "--filter-l7=tls --lua-desync=multisplit";
        let plan3 = compile_zapret2_plan(
            minimal,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("minimal preset compiles");
        assert_eq!(plan3.tcp_out_ports, vec!["80", "443"]);
        assert_eq!(plan3.udp_out_ports, vec!["443"]);
        assert_eq!(plan3.tcp_in_ports, vec!["80", "443"]);
    }

    #[test]
    fn compile_nfqws_args_builds_linux_v1_flags() {
        let cfg = ZapretConfig {
            rules: vec![
                ZapretRule {
                    protocol: "tcp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "hostlist_placeholder".to_string(),
                    hostlist_exclude: "zapret-hosts-user-exclude.txt".to_string(),
                    dpi_desync: "multisplit".to_string(),
                    split_pos: "2,sniext+1".to_string(),
                    fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                    ..Default::default()
                },
                ZapretRule {
                    protocol: "udp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "none".to_string(),
                    hostlist_exclude: String::new(),
                    dpi_desync: "fake".to_string(),
                    repeats: Some(6),
                    fake_quic: "quic_initial_www_google_com.bin".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");
        let args = compile_nfqws_args(
            &cfg,
            lists_dir,
            fake_dir,
            crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            crate::linux_fw::DEFAULT_DESYNC_FWMARK,
        )
        .expect("compile_nfqws_args must succeed");

        assert_eq!(args[0], "--qnum=200");
        assert_eq!(args[1], "--dpi-desync-fwmark=0x40000000");
        assert!(args.iter().all(|a| !a.starts_with("--wf-")));
        assert!(args
            .iter()
            .any(|a| a == "--hostlist=/var/lib/zhub/lists/zapret-hosts-user.txt"));
        assert!(args
            .iter()
            .any(|a| a == "--hostlist-auto=/var/lib/zhub/lists/zapret-hosts-auto.txt"));
        assert!(args
            .iter()
            .any(|a| a == "--dpi-desync-fake-tls=/var/lib/zhub/fake/tls_clienthello_www_google_com.bin"));
        assert!(args.iter().any(|a| a == "--new"));
        assert!(args.iter().all(|a| !a.contains('\\')));

        assert!(compile_nfqws_args(&cfg, lists_dir, fake_dir, 200, 0).is_err());
    }

    #[test]
    fn shell_quote_opt_arg_quotes_spaces_and_special_chars() {
        assert_eq!(shell_quote_opt_arg("--filter-tcp=443"), "--filter-tcp=443");
        assert_eq!(
            shell_quote_opt_arg("--lua-init=@/var/lib/zhub/zapret2/lua/blobs.lua"),
            "--lua-init=@/var/lib/zhub/zapret2/lua/blobs.lua"
        );
        assert_eq!(
            shell_quote_opt_arg("--name=Domain Quic"),
            "\"--name=Domain Quic\""
        );
        assert_eq!(
            shell_quote_opt_arg("--name=Foo \"Bar\" $X"),
            "\"--name=Foo \\\"Bar\\\" \\$X\""
        );
        assert_eq!(shell_quote_opt_arg(""), "\"\"");
    }

    #[test]
    fn compile_zapret2_plan_allows_special_chars_and_spaces_in_windows_user_path() {
        let root = Path::new(r"C:\Users\Ivan & Co $1\AppData\Local\Programs\ZHub\data");
        let lua_dir = root.join("zapret2").join("lua");
        let lists_dir = root.join("lists");
        let fake_dir = root.join("fake");
        let preset = r#"
--wf-tcp-out=443
--lua-init=@%LUA%blobs.lua
--hostlist=%LISTS%list-general.txt
--hostlist-exclude="%LISTS%list-exclude.txt"
--lua-desync=fake:blob=tls_google
"#;
        let plan = compile_zapret2_plan(
            preset,
            &lua_dir,
            &lists_dir,
            &fake_dir,
            true,
            &crate::types::GameSettings::default(),
        )
        .expect("special chars & spaces in local user path must compile");
        assert!(plan.args.iter().any(|a| a.contains("Ivan & Co $1") && a.starts_with("--lua-init=@")));
        assert!(plan.args.iter().any(|a| a.contains("Ivan & Co $1") && a.starts_with("--hostlist=")));
    }

    #[test]
    fn compile_zapret2_plan_rejects_shell_metachars_in_preset_text() {
        let lua_dir = Path::new(r"C:\zhub\lua");
        let lists_dir = Path::new(r"C:\zhub\lists");
        let fake_dir = Path::new(r"C:\zhub\fake");
        for bad in [
            "--wf-tcp-out=443;whoami",
            "--name=foo&bar",
            "--lua-desync=fake:blob=$evil",
        ] {
            assert!(
                compile_zapret2_plan(
                    bad,
                    lua_dir,
                    lists_dir,
                    fake_dir,
                    true,
                    &crate::types::GameSettings::default(),
                )
                .is_err(),
                "expected rejection for {bad}"
            );
        }
    }
}

#[cfg(test)]
mod verus_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    use vstd::prelude::*;
    verus! {
    /// pdd_spot: shell metacharacters are forbidden and plain alphanumerics are allowed.
    #[test]
    fn spot_shell_metachars_forbidden() {
        runtime_assert(is_forbidden_zapret2_char(';'));
        runtime_assert(is_forbidden_zapret2_char('&'));
        runtime_assert(is_forbidden_zapret2_char('$'));
        runtime_assert(!is_forbidden_zapret2_char('a'));
    }
    /// pdd_spot: valid port ranges lie in 1..=65535 with start <= end.
    #[test]
    fn spot_valid_port_range_bounds() {
        runtime_assert(is_valid_port_range(80, 443));
        runtime_assert(!is_valid_port_range(0, 443));
        runtime_assert(!is_valid_port_range(443, 80));
        runtime_assert(!is_valid_port_range(1, 65536));
    }
    /// pdd_refute: semicolon cannot be allowed in preset arguments.
    #[cfg(pdd_refute = "semicolon_allowed")]
    #[test]
    fn refute_semicolon_allowed() {
        runtime_assert(!is_forbidden_zapret2_char(';'));
    }
    /// pdd_refute: port 0 cannot be a valid range start.
    #[cfg(pdd_refute = "port_zero_valid")]
    #[test]
    fn refute_port_zero_valid() {
        runtime_assert(is_valid_port_range(0, 80));
    }
    } // verus!

    #[test]
    fn compile_zapret2_plan_rejects_unsafe_debug_and_windows_wf_raw_paths() {
        let lua_dir = Path::new("/var/lib/zhub/zapret2/lua");
        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");
        let settings = crate::types::GameSettings::default();
        assert!(compile_zapret2_plan(
            "--debug=@/etc/cron.d/pwn\n--filter-tcp=443",
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &settings,
        )
        .is_err());
        assert!(compile_zapret2_plan(
            "--wf-raw-part=@C:\\Windows\\win.ini\n--filter-tcp=443",
            Path::new(r"C:\zhub\zapret2\lua"),
            Path::new(r"C:\zhub\lists"),
            Path::new(r"C:\zhub\fake"),
            true,
            &settings,
        )
        .is_err());
        // --blob with +offset@<outside-path> must not bypass fake_dir containment
        assert!(compile_zapret2_plan(
            "--blob=leak:+0@/etc/shadow\n--filter-tcp=443",
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &settings,
        )
        .is_err());
        assert!(compile_zapret2_plan(
            "--blob=leak:+16@C:\\Windows\\win.ini\n--filter-tcp=443",
            Path::new(r"C:\zhub\zapret2\lua"),
            Path::new(r"C:\zhub\lists"),
            Path::new(r"C:\zhub\fake"),
            true,
            &settings,
        )
        .is_err());
        // Valid +offset@<inside-fake-dir> and 0xHEX blobs remain allowed
        assert!(compile_zapret2_plan(
            "--blob=quic:+0@%BIN%quic_initial_www_google_com.bin\n--blob=hex:0xdeadbeef\n--filter-tcp=443",
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &settings,
        )
        .is_ok());
    }
}
