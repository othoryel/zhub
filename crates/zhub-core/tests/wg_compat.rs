use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use zhub_core::vpn::import_profiles_report;

fn config() -> String {
    let key = STANDARD.encode([1u8; 32]);
    format!("[Interface]\nPrivateKey = {key}\nAddress = 192.0.2.3/32\n[Peer]\nPublicKey = {key}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n")
}

#[test]
fn comment_text_or_bom_does_not_invent_another_peer() {
    let conf = format!("\u{feff}# Example [Peer] below\n{}", config())
        .replace("[Interface]\n", "[Interface] # exported profile\n")
        .replace("Endpoint =", "; Another [Peer] in a comment\nEndpoint =");
    let (profiles, rejected) = import_profiles_report(&conf, None).expect("one real peer");
    assert!(rejected.is_empty());
    assert_eq!(profiles.len(), 1);
    let endpoint = profiles[0].endpoint.as_ref().expect("sing-box endpoint");
    assert_eq!(endpoint["peers"][0]["allowed_ips"], json!(["192.0.2.0/24"]));
}

#[test]
fn malformed_line_does_not_disclose_its_content() {
    let marker = "SYNTHETIC_PROTECTED_FIELD";
    let conf = config().replace("[Interface]", &format!("[Interface]\nPrivateKey {marker}"));
    let error = import_profiles_report(&conf, None)
        .expect_err("missing equals sign")
        .to_string();
    assert!(
        !error.contains(marker),
        "malformed line content was disclosed"
    );
}

#[test]
fn missing_or_empty_allowed_ips_does_not_become_a_full_tunnel() {
    for value in ["", "AllowedIPs = "] {
        let conf = config().replace("AllowedIPs = 192.0.2.0/24", value);
        let err = match import_profiles_report(&conf, None) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("missing route policy was accepted"),
        };
        assert!(
            err.to_ascii_lowercase().contains("allowed"),
            "missing route diagnostic"
        );
    }
}

#[test]
fn an_explicit_default_route_remains_supported() {
    let conf = config().replace("192.0.2.0/24", "0.0.0.0/0, ::/0");
    let (profiles, _) =
        import_profiles_report(&conf, None).expect("full tunnel explicitly requested");
    assert_eq!(
        profiles[0].endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],
        json!(["0.0.0.0/0", "::/0"])
    );
}

#[test]
fn legacy_ini_endpoint_is_not_a_url_and_keeps_ipv6_and_comments() {
    for ep in [
        "192.0.2.1:4123",
        "[2001:db8::1]:4123",
        "server.example.test:65535",
    ] {
        let c = config().replace("192.0.2.1:4123", &format!("{ep} # endpoint"));
        let (p, r) = import_profiles_report(&c, None).unwrap();
        assert_eq!(p.len(), 1);
        assert!(r.is_empty());
    }
    for ep in [
        "192.0.2.1:4123/private-fixture-token",
        "private-fixture-token@192.0.2.1:4123",
        "192.0.2.1:4123?k=private-fixture-token",
        "192.0.2.1:4123/",
    ] {
        let c = config().replace("192.0.2.1:4123", ep);
        let err = import_profiles_report(&c, None)
            .err()
            .expect("URL components must not be discarded")
            .to_string();
        assert!(err.to_lowercase().contains("endpoint") && !err.contains("private-fixture-token"));
    }
}
