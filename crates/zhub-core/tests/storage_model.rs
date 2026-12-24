//! Deterministic storage stress through public APIs. No connections or daemons are started.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use zhub_core::{platform::AppPaths, AppManager, SettingsPatch};

fn fixture_paths(root: &Path) -> AppPaths {
    let c = root.join("config");
    let d = root.join("data");
    AppPaths {
        state_file: c.join("state.json"),
        secrets_file: c.join("secrets.json"),
        custom_strategies_dir: c.join("strategies"),
        zapret_dir: d.join("zapret"),
        zapret2_dir: d.join("zapret2"),
        lua_dir: d.join("zapret2/lua"),
        lists_dir: d.join("lists"),
        fake_dir: d.join("fake"),
        backup_dir: d.join("backups"),
        config_dir: c,
        data_dir: d,
    }
}

// Read the single generated ID once, from the public result. Later steps must preserve
// that association with the known port and group, not just the number of records.
async fn add(m: &AppManager, port: u16, group: &str) -> String {
    let text = format!("socks5://192.0.2.1:{port}#node-{port}");
    let result = m.import_vpn_smart(text, Some(group.into())).await.unwrap();
    assert_eq!(result.added, 1);
    result
        .state
        .profiles
        .iter()
        .find(|p| p.port == Some(port))
        .unwrap()
        .id
        .clone()
}

#[tokio::test]
async fn seeded_public_profile_sequence_5a192412() {
    run_sequence(0x5A19_2412).await;
}
#[tokio::test]
async fn seeded_public_profile_sequence_c0ffee11() {
    run_sequence(0xC0FF_EE11).await;
}
#[tokio::test]
async fn seeded_public_profile_sequence_8ecad203() {
    run_sequence(0x8ECA_D203).await;
}

async fn run_sequence(seed: u32) {
    const ANCHOR: u16 = 20000;
    let dir = tempfile::tempdir().unwrap();
    let paths = fixture_paths(&dir.path().join("QA 日本 #4"));
    let mut m = AppManager::new(paths.clone());
    let mut model = BTreeMap::from([(
        ANCHOR,
        (add(&m, ANCHOR, "anchor").await, "anchor".to_owned()),
    )]);
    let mut selected = String::new();
    let mut rng = seed;
    let mut counts = [0usize; 7];
    for step in 1u16..=128 {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        let group = if (rng & 0x100) == 0 { "A" } else { "B" };
        let port = ANCHOR + step;
        let op = if step % 19 == 0 {
            5
        } else {
            (rng % 5) as usize
        };
        counts[op] += 1;
        match op {
            0 | 1 => {
                model.insert(port, (add(&m, port, group).await, group.into()));
            }
            2 => {
                let (_, (id, _)) = model
                    .iter()
                    .nth((rng as usize >> 12) % model.len())
                    .unwrap();
                selected = if rng & 0x40 == 0 {
                    id.clone()
                } else {
                    String::new()
                };
                m.update_settings(SettingsPatch {
                    startup_vpn_profile: Some(selected.clone()),
                    ..Default::default()
                })
                .unwrap();
            }
            3 => {
                let count = model.len() - 1;
                if count != 0 {
                    let (&key, (id, _)) = model
                        .range((ANCHOR + 1)..)
                        .nth((rng as usize >> 12) % count)
                        .unwrap();
                    m.delete_vpn(id.clone()).await.unwrap();
                    if &selected == id {
                        selected.clear();
                    }
                    model.remove(&key);
                }
            }
            4 => {
                let any = model.values().any(|(_, g)| g == group);
                assert_eq!(
                    m.delete_vpn_group(format!("group:{group}")).await.is_ok(),
                    any,
                    "seed={seed:#x}, step={step}"
                );
                model.retain(|_, (id, g)| {
                    if g == group && *id == selected {
                        selected.clear();
                    }
                    g != group
                });
            }
            5 => {
                let paths_before = (&paths.state_file, &paths.secrets_file);
                let before = (
                    std::fs::read(paths_before.0).unwrap(),
                    std::fs::read(paths_before.1).unwrap(),
                );
                let locked_path = if (step / 19) % 2 == 0 {
                    paths_before.0
                } else {
                    paths_before.1
                };
                let held = std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(1)
                    .open(locked_path)
                    .unwrap();
                let text = format!("socks5://192.0.2.1:{port}#node-{port}");
                assert!(
                    m.import_vpn_smart(text, Some(group.into())).await.is_err(),
                    "seed={seed:#x}, step={step}"
                );
                assert!(
                    std::fs::read(paths_before.0).unwrap() == before.0
                        && std::fs::read(paths_before.1).unwrap() == before.1,
                    "failed write changed files: seed={seed:#x}, step={step}"
                );
                drop(held);
                model.insert(port, (add(&m, port, group).await, group.into()));
            }
            _ => unreachable!(),
        }
        if step % 11 == 0 || step == 128 {
            drop(m);
            m = AppManager::new(paths.clone());
            counts[6] += 1;
        }
        let state = m.get_state();
        let actual: BTreeMap<_, _> = state
            .profiles
            .iter()
            .map(|p| {
                (
                    p.port.unwrap(),
                    (p.id.clone(), p.source_group.clone().unwrap_or_default()),
                )
            })
            .collect();
        assert_eq!(
            state.profiles.len(),
            model.len(),
            "seed={seed:#x}, step={step}"
        );
        assert_eq!(actual, model, "seed={seed:#x}, step={step}");
        assert_eq!(
            state.startup_vpn_profile, selected,
            "seed={seed:#x}, step={step}"
        );
        assert!(
            state.active_profile.is_none(),
            "seed={seed:#x}, step={step}"
        );
    }
    assert!(
        counts.iter().all(|n| *n >= 5),
        "insufficient coverage for seed={seed:#x}: {counts:?}"
    );
}
