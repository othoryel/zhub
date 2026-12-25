//! Synthetic, offline compatibility checks for native text profiles persisted by ZHub.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::json;
use zhub_core::{types::VpnProfileSecret, vpn::import_profiles_report};

fn ini() -> String {
    let key = STANDARD.encode([1u8; 32]);
    format!("[Interface]\nPrivateKey = {key}\nAddress = 192.0.2.3/32\n[Peer]\nPublicKey = {key}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n")
}

// This is the public typed AWG import route. No external process, actual
// tunnel, system credentials, real service, or network connection is involved.
fn typed_awg(ini: &str) -> String {
    let section = json!({"config": ini});
    let payload = json!({"containers":[{"container":"amnezia-awg","awg":{"last_config":section.to_string()}}]});
    format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload.to_string()))
}
fn one(text: &str) -> VpnProfileSecret {
    let (mut profiles, rejected) = import_profiles_report(text, None).expect("fixture import");
    assert!(rejected.is_empty() && profiles.len() == 1);
    profiles.pop().unwrap()
}
fn persisted(p: &VpnProfileSecret) -> VpnProfileSecret {
    serde_json::from_slice(&serde_json::to_vec(p).unwrap()).unwrap()
}
fn rejected(text: &str) -> bool {
    match import_profiles_report(text, None) {
        Ok((accepted, errors)) => accepted.is_empty() && !errors.is_empty(),
        Err(_) => true,
    }
}

#[test]
fn native_awg_canonicalization_is_idempotent_after_persistence() {
    let source = ini()
        .replace(
            "Address =",
            "DNS = 192.0.2.53, example.test\nListenPort = 0\nMTU = 1450\nAddress =",
        )
        .replace(
            "AllowedIPs = 192.0.2.0/24",
            "PersistentKeepalive = off\nAllowedIPs = 192.0.2.0/24, 2001:db8::8",
        );
    let stored = persisted(&one(&typed_awg(&source)));
    let canonical = stored.awg_config.as_deref().unwrap();
    let again = one(&typed_awg(canonical));
    assert!(again.awg_config.as_deref() == Some(canonical));
    for field in [
        "DNS = 192.0.2.53, example.test",
        "ListenPort = 0",
        "MTU = 1450",
        "AllowedIPs = 192.0.2.0/24, 2001:db8::8/128",
        "PersistentKeepalive = 0",
    ] {
        assert!(
            canonical.lines().any(|line| line == field),
            "missing normalized field {field}"
        );
    }
}

#[test]
fn stored_awg_without_protocol_specific_options_must_keep_its_declared_kind() {
    // A compatible bare INI may be plain WireGuard; an explicitly typed
    // native profile retains its kind regardless of ordinary settings.
    let compatible = ini();
    assert_eq!(one(&compatible).kind, "wireguard");
    let source = compatible.replace("Address =", "DNS = 192.0.2.53\nAddress =");
    let stored = persisted(&one(&typed_awg(&source)));
    assert_eq!(stored.kind, "amneziawg");
    let source = stored.awg_config.as_deref().unwrap();
    // Importing the same DNS-specific config as plain WireGuard must not
    // discard its DNS policy; preserve it via the declared native format.
    assert!(rejected(source));
    let explicit = one(&typed_awg(source));
    assert_eq!(explicit.kind, "amneziawg");
    assert!(explicit.awg_config.as_deref() == Some(source));
}

#[test]
fn native_awg_rejects_missing_routes_endpoint_and_extra_peer_without_starting_it() {
    let good = ini();
    for invalid in [
        good.replace("AllowedIPs = 192.0.2.0/24\n", ""),
        good.replace("Endpoint = 192.0.2.1:4123\n", ""),
        format!("{good}\n[Peer]\n"),
    ] {
        assert!(rejected(&typed_awg(&invalid)));
    }
}

#[tokio::test]
async fn base64_native_ini_without_intro_comment_uses_same_importer_as_commented_ini() {
    use zhub_core::vpn::import_smart_with_meta;
    for input in [
        ini(),
        format!("# exported\n{}", ini()),
        format!("\u{feff}{}", ini()),
    ] {
        let wire = STANDARD.encode(input);
        let (p, r, m) = import_smart_with_meta(&wire, Some("offline"))
            .await
            .expect("wrapped INI is not JSON");
        assert!(r.is_empty() && m.is_empty());
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].kind, "wireguard");
        assert_eq!(
            p[0].endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],
            json!(["192.0.2.0/24"])
        );
    }
}

#[tokio::test]
async fn base64_json_array_remains_a_json_subscription() {
    use zhub_core::vpn::import_smart_with_meta;
    let input =
        json!([{"type":"socks", "tag":"json-node", "server":"192.0.2.2", "server_port":1080}])
            .to_string();
    for prefix in ["", "\u{feff}"] {
        let wire = STANDARD.encode(format!("{prefix}{input}"));
        let (p, r, m) = import_smart_with_meta(&wire, None).await.unwrap();
        assert!(r.is_empty() && m.is_empty());
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].kind, "socks");
    }
}

#[tokio::test]
async fn offline_mixed_links_return_two_typed_profiles_and_one_row_error() {
    use zhub_core::vpn::import_smart_with_meta;
    let group = "\u{421}\u{43c}\u{435}\u{448}\u{430}\u{43d}\u{43d}\u{43e}\u{435}";
    let text = format!(
        "# mixed\r\n{}\r\nsocks5://192.0.2.2:1080#TestNode\r\nvpn://%%%\r\n",
        typed_awg(&ini())
    );
    let (profiles, rejected, metas) = import_smart_with_meta(&text, Some(group)).await.unwrap();
    let kinds: Vec<_> = profiles.iter().map(|p| p.kind.as_str()).collect();
    assert_eq!(kinds, vec!["amneziawg", "socks"]);
    assert_eq!(rejected.len(), 1);
    assert!(metas.is_empty());
    assert!(profiles
        .iter()
        .all(|p| p.source_group.as_deref() == Some(group)));
    let saved = persisted(&profiles[0]);
    assert!(saved
        .awg_config
        .as_deref()
        .unwrap()
        .contains("AllowedIPs = 192.0.2.0/24"));
}

#[tokio::test]
async fn offline_profile_count_and_unicode_group_boundaries() {
    use zhub_core::vpn::import_smart_with_meta;
    let group = "\u{1f9ea}".repeat(103);
    let links: Vec<_> = (0..1001)
        .map(|i| format!("socks5://192.0.2.2:1080#Node-{i}"))
        .collect();
    let (good, rejected, metas) = import_smart_with_meta(&links[..1000].join("\n"), Some(&group))
        .await
        .unwrap();
    assert_eq!(good.len(), 1000);
    assert!(rejected.is_empty() && metas.is_empty());
    assert!(good
        .iter()
        .all(|p| p.source_group.as_deref().unwrap().chars().count() == 100));
    assert!(import_smart_with_meta(&links.join("\n"), None)
        .await
        .is_err());
}

#[test]
fn optional_blank_native_fields_do_not_broaden_routes_but_missing_peer_fields_reject() {
    let optional = ini().replace("Address =", "DNS = \nMTU = \nListenPort = \nAddress =");
    let p = one(&typed_awg(&optional));
    let clean = p.awg_config.as_deref().unwrap();
    assert!(clean.contains("AllowedIPs = 192.0.2.0/24") && !clean.contains("0.0.0.0/0"));
    for field in ["PublicKey", "AllowedIPs", "Endpoint"] {
        let malformed = ini()
            .lines()
            .map(|line| {
                if line.starts_with(field) {
                    format!("{field} = ")
                } else {
                    line.into()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rejected(&typed_awg(&malformed)));
    }
}
