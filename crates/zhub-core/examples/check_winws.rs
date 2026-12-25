use std::{path::PathBuf, process::Command};
use zhub_core::{catalog, game_fixes, platform::AppPaths, zapret_config, GameSettings};

fn dry_run(bin: &std::path::Path, args: &[String]) -> std::process::Output {
    let mut command = Command::new(bin);
    command
        .current_dir(bin.parent().unwrap())
        .args(["--dry-run", "--wf-iface=99999"])
        .args(args);
    let out = command.output().unwrap();
    if !out.status.success() && out.stdout.is_empty() && out.stderr.is_empty() {
        eprintln!("Empty engine output, retrying once: {}", out.status);
        std::thread::sleep(std::time::Duration::from_millis(150));
        return command.output().unwrap();
    }
    out
}

fn main() {
    let exe = PathBuf::from(std::env::args_os().nth(1).unwrap())
        .canonicalize()
        .unwrap();
    let temp = tempfile::Builder::new()
        .prefix("ZHub test ")
        .tempdir()
        .unwrap();
    let root = temp.path();
    let paths = AppPaths {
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
    };
    let second = std::env::args_os()
        .nth(2)
        .map(|p| PathBuf::from(p).canonicalize().unwrap());
    paths.ensure_dirs().unwrap();
    catalog::ensure_zapret2_assets_extracted(&paths.lua_dir, &paths.lists_dir, &paths.fake_dir)
        .unwrap();
    catalog::ensure_fake_bins_extracted(&paths.fake_dir).unwrap();
    zhub_core::classic::prepare_assets(&paths).unwrap();
    let mut failures = 0;
    if let Some(bin) = &second {
        for file in ["zapret-lib.lua", "zapret-antidpi.lua"] {
            std::fs::copy(
                bin.parent().unwrap().join("lua").join(file),
                paths.lua_dir.join(file),
            )
            .unwrap();
        }
        if let Some(input) = std::env::args_os().nth(3) {
            let cases: Vec<(String, zhub_core::ZapretConfig, String, String)> =
                serde_json::from_slice(&std::fs::read(input).unwrap()).unwrap();
            let settings = GameSettings {
                game_filter_mode: "all".into(),
                ..Default::default()
            };
            game_fixes::apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
            for (name, cfg, text, linux) in cases {
                match zapret_config::parse_import_strategy(&linux, "test") {
                    Ok((_, parsed)) if parsed.rules == cfg.rules => (),
                    Ok((_, parsed)) => {
                        failures += 1;
                        println!(
                            "lost rules {name}: {:?}",
                            parsed.rules.iter().zip(&cfg.rules).find(|(a, b)| a != b)
                        );
                    }
                    Err(e) => {
                        failures += 1;
                        println!("import {name}: {e}");
                    }
                }
                if let Err(e) = zapret_config::parse_import_strategy_any(
                    &text,
                    "test",
                    &paths.lua_dir,
                    &paths.lists_dir,
                    &paths.fake_dir,
                ) {
                    failures += 1;
                    println!("import2 {name}: {e}");
                }
                for (engine, cmd) in [
                    (
                        &exe,
                        zapret_config::compile_nfqws_args(
                            &cfg,
                            &paths.lists_dir,
                            &paths.fake_dir,
                            200,
                            1,
                        )
                        .and_then(|_| {
                            zapret_config::compile_winws_args(
                                &cfg,
                                &paths.zapret_dir,
                                &paths.lists_dir,
                                &paths.fake_dir,
                            )
                        }),
                    ),
                    (
                        bin,
                        zapret_config::compile_zapret2_args_with_options(
                            &text,
                            &paths.lua_dir,
                            &paths.lists_dir,
                            &paths.fake_dir,
                            false,
                            &settings,
                        )
                        .and_then(|_| {
                            zapret_config::compile_zapret2_args_with_options(
                                &text,
                                &paths.lua_dir,
                                &paths.lists_dir,
                                &paths.fake_dir,
                                true,
                                &settings,
                            )
                        }),
                    ),
                ] {
                    match cmd {
                        Ok(args) => {
                            let out = dry_run(engine, &args);
                            if !out.status.success() {
                                failures += 1;
                                println!(
                                    "builder {name} {engine:?}: {} {}",
                                    String::from_utf8_lossy(&out.stdout),
                                    String::from_utf8_lossy(&out.stderr)
                                );
                            }
                        }
                        Err(e) => {
                            failures += 1;
                            println!("builder {name} {engine:?}: {e}");
                        }
                    }
                }
            }
            println!("builder failures {failures}");
        }
    }
    for ports in ["disabled", "tcp", "udp", "all"] {
        for mode in ["none", "loaded", "any"] {
            let settings = GameSettings {
                ipset_mode: mode.to_owned(),
                game_filter_mode: ports.to_owned(),
                ..Default::default()
            };
            game_fixes::apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
            let mut total = 0;
            let mut native = 0;
            for item in catalog::list_strategies(None)
                .into_iter()
                .filter(|s| s.engine == "zapret1")
            {
                let text = catalog::read_strategy_text(&item.id, None).unwrap();
                let prepared = catalog::prepare_strategy_text(&text, "");
                let (cfg, _) = zapret_config::parse_config(&prepared).unwrap();
                let args = if let Some(args) =
                    catalog::classic_args(&item.id, &cfg, &paths, &settings).unwrap()
                {
                    native += 1;
                    assert!(args.iter().all(|arg| !arg.contains("%GameFilter")
                        && !arg.contains("%BIN%")
                        && !arg.contains("%LISTS%")));
                    let mut edited = cfg.clone();
                    edited.rules[0].enabled = false;
                    assert!(catalog::classic_args(&item.id, &edited, &paths, &settings)
                        .unwrap()
                        .is_none());
                    args
                } else {
                    zapret_config::compile_winws_args(
                        &cfg,
                        &paths.zapret_dir,
                        &paths.lists_dir,
                        &paths.fake_dir,
                    )
                    .unwrap()
                };
                let out = dry_run(&exe, &args);
                let detail = format!(
                    "{} {}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );

                if !out.status.success() {
                    failures += 1;
                    let message = detail.split_whitespace().collect::<Vec<_>>().join(" ");
                    println!(
                        "::warning::{} {mode}: {}",
                        item.name,
                        message
                            .chars()
                            .rev()
                            .take(360)
                            .collect::<String>()
                            .chars()
                            .rev()
                            .collect::<String>()
                    );
                }
                total += 1;
            }
            if let Some(bin) = &second {
                for item in catalog::list_strategies(None)
                    .into_iter()
                    .filter(|s| s.engine == "zapret2")
                {
                    let text = catalog::read_strategy_text(&item.id, None).unwrap();
                    for edited in [false, true] {
                        if edited && (ports != "all" || mode != "any") {
                            continue;
                        }
                        let raw = if edited {
                            zapret_config::render_zapret2_custom(
                                &zapret_config::parse_zapret2_rules(&text),
                            )
                            .unwrap()
                        } else {
                            text.clone()
                        };
                        let args = zapret_config::compile_zapret2_args_with_options(
                            &raw,
                            &paths.lua_dir,
                            &paths.lists_dir,
                            &paths.fake_dir,
                            true,
                            &settings,
                        )
                        .unwrap();
                        let out = dry_run(bin, &args);
                        if !out.status.success() {
                            failures += 1;
                            println!(
                                "::warning::{} edited={edited} {} {}",
                                item.name,
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr)
                            );
                        }
                    }
                }
            }
            assert_eq!(total, 24);
            assert_eq!(native, 22);
            println!("::notice::{ports} {mode} checked {total}, cumulative errors {failures}");
        }
    }
    assert_eq!(failures, 0);
}
