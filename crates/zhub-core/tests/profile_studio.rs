use base64::{engine::general_purpose::STANDARD, Engine};
use zhub_core::vpn::preview_local_vpn_profile;

fn ordinary_conf() -> String {
    let priv_key = STANDARD.encode([1u8; 32]);
    let pub_key = STANDARD.encode([2u8; 32]);
    format!("[Interface]\nPrivateKey = {priv_key}\nAddress = 192.0.2.3/32, 2001:db8::3/128\nMTU = 1380\n\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 192.0.2.0/24, ::/0\n")
}

#[test]
fn managed_preview_reports_only_validated_metadata_without_network() {
    let result = preview_local_vpn_profile(&ordinary_conf()).expect("validated ordinary configuration");
    let public = serde_json::to_value(&result).unwrap();
    assert_eq!(public, serde_json::json!({
        "format":"wireguard", "engine":"sing-box", "combined_eligible":true,
        "address_count":2, "route_count":2, "default_ipv4":false, "default_ipv6":true,
        "dns_explicit":false, "mtu":1380
    }));
    let text = public.to_string();
    for secret in [STANDARD.encode([1u8; 32]), STANDARD.encode([2u8; 32]), "192.0.2.1".into(), "2001:db8::3/128".into()] {
        assert!(!text.contains(&secret));
    }
}

#[test]
fn preview_does_not_claim_native_profile_eligible() {
    // Existing native format; explicit non-zero ListenPort requires its native runtime.
    let config = ordinary_conf().replace("MTU = 1380", "MTU = 1380\nDNS = 192.0.2.53\nListenPort = 9999\nJc = 0");
    let result = preview_local_vpn_profile(&config).expect("native configuration");
    let public = serde_json::to_value(&result).unwrap();
    assert_eq!(public["format"], "amneziawg");
    assert_eq!(public["engine"], "AmneziaWG");
    assert_eq!(public["combined_eligible"], false);
    assert_eq!(public["dns_explicit"], true);
    assert_eq!(public["route_count"], 2);
    assert!(!public.to_string().contains("192.0.2.53"));
}

#[test]
fn preview_rejects_non_ini_and_lossy_or_ambiguous_configs_with_safe_diagnostics() {
    let marker = "QA_PRIVATE_MARKER";
    for config in [
        format!("https://example.test/{marker}"),
        format!("{{\"unknown\":\"{marker}\"}}"),
        ordinary_conf().replace("Address = ", &format!("UnknownOption = {marker}\nAddress = ")),
        ordinary_conf().replace("AllowedIPs = 192.0.2.0/24, ::/0", "AllowedIPs = "),
        ordinary_conf().replace("MTU = 1380", "DNS = 192.0.2.53"),
        ordinary_conf().replace("MTU = 1380", &format!("PostUp = {marker}")),
        ordinary_conf() + "\n[Peer]\n",
        "x".repeat(65_537),
    ] {
        let error = preview_local_vpn_profile(&config).expect_err("not a supported local profile").to_string();
        assert!(!error.contains(marker));
    }
}

#[test]
fn preview_does_not_rewrite_partial_scope_or_default_route_metadata() {
    let config = ordinary_conf().replace("192.0.2.0/24, ::/0", "192.0.2.0/24");
    let public = serde_json::to_value(preview_local_vpn_profile(&config).unwrap()).unwrap();
    assert_eq!(public["route_count"], 1);
    assert_eq!(public["default_ipv4"], false);
    assert_eq!(public["default_ipv6"], false);
}
