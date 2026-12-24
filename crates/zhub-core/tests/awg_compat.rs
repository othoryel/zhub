use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::json;
use zhub_core::vpn::import_profiles_report;

fn config() -> String {
    let k = STANDARD.encode([1u8; 32]);
    format!("[Interface]\nPrivateKey = {k}\nAddress = 192.0.2.3/32\n\n[Peer]\nPublicKey = {k}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n")
}
fn envelope(name: &str, body: &str) -> String {
    let payload = json!({"defaultContainer": name, "containers": [{
        "container":name, "awg":{"last_config":json!({"config":body}).to_string()}
    }]});
    format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload.to_string()))
}
fn rendered(name: &str, conf: &str) -> String {
    let (p, r) = import_profiles_report(&envelope(name, conf), None).expect("import");
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].kind, "amneziawg");
    p[0].awg_config.clone().expect("native profile config")
}
fn rejection(body: &str) -> String {
    match import_profiles_report(&envelope("amnezia-awg", body), None) {
        Ok((accepted, rejected)) => {
            assert!(accepted.is_empty(), "unsupported profile silently accepted");
            rejected.join("; ")
        }
        Err(e) => e.to_string(),
    }
}
#[test]
fn awg2_container_imports_compatible_content_without_relabeling() {
    assert_eq!(
        rendered("amnezia-awg", &config()),
        rendered("amnezia-awg2", &config())
    );
}
#[test]
fn repeated_lists_preserve_all_addresses_dns_and_explicit_routes() {
    let conf=config().replace("Address = 192.0.2.3/32","Address = 192.0.2.3/32\nAddress = 2001:db8::3/128\nDNS = 192.0.2.53, example.test\nDNS = 2001:db8::53")
        .replace("AllowedIPs = 192.0.2.0/24","AllowedIPs = 192.0.2.0/24\nAllowedIPs = 2001:db8::/64");
    let out = rendered("amnezia-awg", &conf);
    for line in [
        "Address = 192.0.2.3/32, 2001:db8::3/128",
        "DNS = 192.0.2.53, example.test, 2001:db8::53",
        "AllowedIPs = 192.0.2.0/24, 2001:db8::/64",
    ] {
        assert!(out.lines().any(|l| l == line), "missing list: {line}");
    }
    assert!(!out.contains("0.0.0.0/0"));
}
#[test]
fn comments_do_not_invent_peers_and_case_insensitive_headers_work() {
    let conf = config()
        .replace("[Interface]", "[interface]")
        .replace("Address =", "# Description of [Peer] follows\nAddress =");
    assert!(rendered("amnezia-awg", &conf).contains("192.0.2.3/32"));
}
#[test]
fn reject_unknown_native_options_without_printing_values() {
    let marker = "private-test-marker";
    for extra in ["UnrecognizedFutureOption", "Table", "PostUp"] {
        let c = config().replace("[Interface]", &format!("[Interface]\n{extra} = {marker}"));
        let err = rejection(&c);
        assert!(!err.is_empty() && !err.contains(marker));
    }
}
#[test]
fn never_ignore_invalid_dns_widen_missing_routes_or_silently_replace_a_scalar() {
    for conf in [
        config().replace("[Interface]", "[Interface]\nDNS = bad/domain"),
        config().replace("AllowedIPs = 192.0.2.0/24\n", ""),
        config().replace("Endpoint =", "Endpoint = 192.0.2.99:4567\nEndpoint ="),
    ] {
        assert!(!rejection(&conf).is_empty());
    }
}
#[test]
fn modern_structured_settings_must_not_be_dropped_when_ini_omits_them() {
    for version_at_root in [true, false] {
        let marker = "sensitive-test-marker";
        let cfg = json!({"config":config(), "HeaderProtectionKey":marker});
        let mut section = json!({"last_config": cfg.to_string()});
        if version_at_root {
            section["protocol_version"] = json!("3.1");
        }
        let payload = json!({"containers":[{"container":"amnezia-awg2","awg":section}]});
        let uri = format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload.to_string()));
        match import_profiles_report(&uri, None) {
            Ok((profiles, rejected)) => {
                assert!(profiles.is_empty(), "new format was silently downgraded");
                assert!(rejected
                    .iter()
                    .any(|e| e.contains("version") && !e.contains(marker)));
            }
            Err(e) => assert!(e.to_string().contains("version") && !e.to_string().contains(marker)),
        }
    }
}
#[test]
fn config_and_structured_route_policy_must_agree() {
    for profile_route in ["192.0.2.0/24", "0.0.0.0/0"] {
        let cfg = json!({"config":config(), "allowed_ips":[profile_route]});
        let payload = json!({"containers":[{"container":"amnezia-awg2","awg":{"last_config": cfg.to_string()}}]});
        let uri = format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload.to_string()));
        let ok = import_profiles_report(&uri, None)
            .map(|(p, _)| !p.is_empty())
            .unwrap_or(false);
        assert_eq!(
            ok,
            profile_route == "192.0.2.0/24",
            "must not silently override an explicit route policy"
        );
    }
}
#[test]
fn unknown_new_generation_is_not_misclassified_as_plain_wireguard() {
    let conf = config().replace(
        "[Interface]",
        "[Interface]\nHeaderProtectionKey = opaque-private-marker",
    );
    let result = import_profiles_report(&conf, None);
    assert!(matches!(result,Err(e) if !e.to_string().contains("opaque-private-marker")));
}

#[test]
fn ambiguous_wrapper_routes_dns_or_client_address_are_rejected() {
    fn accepts(global: serde_json::Value, meta: serde_json::Value) -> bool {
        let mut extra = meta;
        extra["config"] = json!(config().replace(
            "Address = 192.0.2.3/32",
            "Address = 192.0.2.3/32\nDNS = 192.0.2.53"
        ));
        let mut root = global;
        root["containers"] =
            json!([{"container":"amnezia-awg2","awg":{"last_config":extra.to_string()}}]);
        let uri = format!("vpn://{}", URL_SAFE_NO_PAD.encode(root.to_string()));
        import_profiles_report(&uri, None)
            .map(|(p, _)| !p.is_empty())
            .unwrap_or(false)
    }
    assert!(accepts(
        json!({"dns1":"192.0.2.53"}),
        json!({"client_ip":"192.0.2.3"})
    ));
    for (global, meta) in [
        (json!({}), json!({"allowed_ips":[]})),
        (json!({}), json!({"client_ip":"192.0.2.17"})),
        (json!({"dns1":"192.0.2.54"}), json!({})),
        (json!({"splitTunnelSites":["example.test"]}), json!({})),
        (json!({"allowed_ips":["0.0.0.0/0"]}), json!({})),
    ] {
        assert!(
            !accepts(global, meta),
            "must not silently override an explicit wrapper policy"
        );
    }
}

#[test]
fn native_zero_listen_port_is_valid() {
    let conf = config().replace("[Interface]", "[Interface]\nListenPort = 0");
    assert!(rendered("amnezia-awg", &conf).lines().any(|line| line == "ListenPort = 0"));
}

#[test]
fn native_disabled_keepalive_is_normalized_to_zero() {
    for value in ["off", "(off)"] {
        let conf = config().replace("[Peer]", &format!("[Peer]\nPersistentKeepalive = {value}"));
        assert!(rendered("amnezia-awg", &conf).lines().any(|line| line == "PersistentKeepalive = 0"));
    }
}

#[test]
fn native_host_only_allowed_ips_keep_the_exact_hosts() {
    let conf = config().replace("192.0.2.0/24", "192.0.2.50, 2001:db8::11");
    let out = rendered("amnezia-awg", &conf);
    assert!(out.lines().any(|line| line == "AllowedIPs = 192.0.2.50/32, 2001:db8::11/128"));
}

#[cfg(windows)]
#[test]
fn native_windows_mtu_uses_downstream_range() {
    for mtu in [0, 575, 65536] {
        let conf = config().replace("[Interface]", &format!("[Interface]\nMTU = {mtu}"));
        assert!(!rejection(&conf).is_empty());
    }
    for mtu in [576, 65535] {
        let conf = config().replace("[Interface]", &format!("[Interface]\nMTU = {mtu}"));
        assert!(rendered("amnezia-awg", &conf).lines().any(|line| line == format!("MTU = {mtu}")));
    }
}

#[test]
fn vpn_link_scheme_is_case_insensitive() {
    let source = envelope("amnezia-awg", &config());
    let link = source.replacen("vpn://", "vPn://", 1);
    let (profiles, rejected) = import_profiles_report(&link, None).expect("mixed-case scheme");
    assert!(rejected.is_empty());
    assert_eq!(profiles.len(), 1);
}

#[test]
fn vpn_link_plain_json_is_not_mistaken_for_qcompress() {
    let source = envelope("amnezia-awg", &config());
    let source = URL_SAFE_NO_PAD.decode(source.strip_prefix("vpn://").unwrap()).unwrap();
    let json = String::from_utf8(source).unwrap();
    let json = format!(r#"{{"schema":1,{}"#, &json[1..]);
    let link = format!("vpn://{}", URL_SAFE_NO_PAD.encode(json));
    let (profiles, rejected) = import_profiles_report(&link, None).expect("uncompressed JSON");
    assert!(rejected.is_empty());
    assert_eq!(profiles.len(), 1);
}

#[test]
fn vpn_raw_zlib_and_qt_wrapper_preserve_the_same_config() {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;
    let conf = config();
    let source = envelope("amnezia-awg", &conf);
    let source = URL_SAFE_NO_PAD.decode(source.strip_prefix("vpn://").unwrap()).unwrap();
    let expected = rendered("amnezia-awg", &conf);
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(&source).unwrap();
    let compressed = zlib.finish().unwrap();
    let mut qt = (source.len() as u32).to_be_bytes().to_vec();
    qt.extend_from_slice(&compressed);
    for stream in [&compressed, &qt] {
        let link = format!("vpn://{}", URL_SAFE_NO_PAD.encode(stream));
        let (p, r) = import_profiles_report(&link, None).expect("compressed existing format");
        assert!(r.is_empty());
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].awg_config.as_deref(), Some(expected.as_str()));
    }
}

#[test]
fn native_endpoint_requires_host_and_port_without_url_components() {
    for ep in ["192.0.2.1:4123", "[2001:db8::1]:4123", "server.example.test:65535"] {
        let c = config().replace("192.0.2.1:4123", ep);
        assert!(rendered("amnezia-awg", &c).lines().any(|line| line == format!("Endpoint = {ep}")));
    }
    for ep in ["192.0.2.1:4123/private-fixture-token", "private-fixture-token@192.0.2.1:4123",
        "192.0.2.1:4123?k=private-fixture-token", "192.0.2.1:4123/", "192.0.2.1:65536",
        "192.0.2.1:0", "[2001:db8::1]", "2001:db8::1:4123"] {
        let c = config().replace("192.0.2.1:4123", ep);
        let err = rejection(&c);
        assert!(err.to_lowercase().contains("endpoint") && !err.contains("private-fixture-token"));
    }
}

#[test]
fn native_only_options_are_not_silently_discarded_by_engine_selection() {
    // All credentials and route values are synthetic and local to this test.
    let opts = [
        "ContentPaddingAddition = 1", "RekeyAfterTime = 120", "RekeyTimeout = 5",
        "RejectAfterTime = 180", "KeepaliveTimeout = 10", "MaxHandshakeAttempts = 20",
        "RandomTrailers = off", "DisableCookies = off",
    ];
    let base = config();
    for native_setting in opts {
        let input = base.replacen("[Peer]", &format!("{native_setting}\n[Peer]"),1);
        let (profiles,rejected)=import_profiles_report(&input,Some("Synthetic native-only test")).expect("native import");
        assert!(rejected.is_empty());
        let rendered=profiles[0].awg_config.as_deref().expect("native content retained");
        assert!(rendered.lines().any(|l| l == native_setting));
        let plan = zhub_core::warp_relay::parse_awg_for_singbox(rendered)
            .expect("AWG 3.0 option should be forwarded to sing-box plan");
        assert!(!plan.obfuscation.awg3_fields.is_empty(),
            "AWG 3.0 option must be preserved in awg3_fields, not discarded");
    }
}

#[test]
fn awg3_invalid_range_and_bool_rejected_without_echoing_values() {
    let k = STANDARD.encode([3u8; 32]);
    let bad_range = format!(
        "[Interface]\nPrivateKey = {k}\nAddress = 192.0.2.3/32\nContentPaddingAddition = 97-27\n\n[Peer]\nPublicKey = {k}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n"
    );
    let err_range = import_profiles_report(&bad_range, None).unwrap_err().to_string();
    assert!(err_range.contains("ContentPaddingAddition") && !err_range.contains("97-27"));

    let bad_bool = format!(
        "[Interface]\nPrivateKey = {k}\nAddress = 192.0.2.3/32\nRandomTrailers = secret-bad-value\n\n[Peer]\nPublicKey = {k}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n"
    );
    let err_bool = import_profiles_report(&bad_bool, None).unwrap_err().to_string();
    assert!(err_bool.contains("RandomTrailers") && !err_bool.contains("secret-bad-value"));
}

#[test]
fn wrapper_metadata_dns_agree_when_ini_omits_dns() {
    fn imported(global: &str, section: &str, client: &str) -> Result<String, String> {
        let payload = json!({
            "dns1": global,
            "containers": [{"container": "amnezia-awg2", "awg": {
                "dns1": section,
                "last_config": {"config": config(), "dns1": client}
            }}]
        });
        let uri = format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload.to_string()));
        match import_profiles_report(&uri, None) {
            Ok((profiles, errors)) => profiles.first().and_then(|p| p.awg_config.clone())
                .ok_or_else(|| errors.join("; ")),
            Err(e) => Err(e.to_string()),
        }
    }

    let a = "192.0.2.53";
    let b = "192.0.2.54";
    for (global, section, client) in [(a, "", ""), ("", a, ""), ("", "", a), (a, a, a)] {
        let cfg = imported(global, section, client).expect("one consistent DNS policy");
        assert_eq!(cfg.lines().filter(|l| *l == "DNS = 192.0.2.53").count(), 1);
    }
    for (global, section, client) in [(a, b, ""), ("", b, a), (a, "", b), (a, a, b)] {
        let err = imported(global, section, client).err().expect("contradictory DNS policy imported");
        assert!(err.contains("DNS") && !err.contains(a) && !err.contains(b));
    }
}

#[test]
fn wrapper_metadata_bare_allowed_ips_must_match_exact_host_routes() {
    let conf = config().replace("AllowedIPs = 192.0.2.0/24", "AllowedIPs = 192.0.2.5/32, 2001:db8::5");
    for (routes, should_accept) in [
        (json!(["192.0.2.5", "2001:db8::5"]), true),
        (json!(["192.0.2.5/32", "2001:db8::5/128"]), true),
        (json!(["192.0.2.5", "2001:db8::/64"]), false),
        (json!(["192.0.2.6", "2001:db8::5"]), false),
        (json!(["0.0.0.0/0", "::/0"]), false),
    ] {
        let payload = json!({"containers":[{"container":"amnezia-awg2","awg":{
            "last_config":{"config":conf,"allowed_ips":routes}
        }}]});
        let uri = format!("vpn://{}", URL_SAFE_NO_PAD.encode(payload.to_string()));
        let parsed = import_profiles_report(&uri, None).ok().and_then(|(p, _)| p.into_iter().next());
        assert_eq!(parsed.is_some(), should_accept, "host-only routes must not widen or change");
        if let Some(p) = parsed {
            assert!(p.awg_config.as_deref().unwrap().lines()
                .any(|l| l == "AllowedIPs = 192.0.2.5/32, 2001:db8::5/128"));
        }
    }
}

#[test]
fn managed_runtime_must_preserve_explicit_interface_policy_and_keepalive() {
    // No network access: conversion is a pure plan calculation.
    let base = config();
    for native_setting in ["ListenPort = 9999", "MTU = 10000"] {
        let c = base.replace("[Peer]",&format!("{native_setting}\n[Peer]"));
        assert!(zhub_core::warp_relay::parse_awg_for_singbox(&c).is_none(),"unsupported explicit interface option cannot be discarded");
    }
    let with_dns = base.replace("[Peer]", "DNS = 192.0.2.53\n[Peer]");
    assert!(zhub_core::warp_relay::parse_awg_for_singbox(&with_dns).is_some(), "standard DNS line should not block sing-box combined mode");
    assert!(zhub_core::warp_relay::parse_awg_for_singbox(&(base.clone()+"PersistentKeepalive = 301\n")).is_none());
    let plain = zhub_core::warp_relay::parse_awg_for_singbox(&base).expect("no optional interface settings");
    assert!(plain.endpoint["peers"][0].get("persistent_keepalive_interval").is_none(),"no keepalive unless requested");
    let explicit = zhub_core::warp_relay::parse_awg_for_singbox(&(base+"PersistentKeepalive = 12\n")).unwrap();
    assert_eq!(explicit.endpoint["peers"][0]["persistent_keepalive_interval"],12);
}
