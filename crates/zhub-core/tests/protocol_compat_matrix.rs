//! Synthetic, offline tests of the public import entry and persisted outbound representation.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use zhub_core::{types::VpnProfileSecret, vpn::import_profiles_report};

const ID: &str = "11111111-2222-4333-8444-555555555555";
const MARKER: &str = "private-fixture-token";

fn parse_one(input: &str) -> VpnProfileSecret {
    let (mut p, rejected) = import_profiles_report(input, None).expect("fixture should parse");
    assert!(rejected.is_empty());
    assert_eq!(p.len(), 1);
    p.pop().unwrap()
}

fn roundtrip(profile: &VpnProfileSecret) -> VpnProfileSecret {
    serde_json::from_slice(&serde_json::to_vec(profile).unwrap()).unwrap()
}

fn check_secret_error(input: &str) {
    let errors = match import_profiles_report(input, None) {
        Ok((accepted, errors)) => {
            assert!(accepted.is_empty());
            errors.join("\n")
        }
        Err(err) => err.to_string(),
    };
    assert!(!errors.is_empty());
    assert!(
        !errors.contains(MARKER),
        "diagnostic exposed a fixture credential"
    );
}

#[test]
fn existing_link_formats_preserve_connection_fields_through_storage() {
    let vmess = json!({"add":"192.0.2.1","port":"443","id":ID,"ps":"fixture","tls":"tls","aid":0});
    let creds = URL_SAFE_NO_PAD.encode(format!("aes-256-gcm:{MARKER}"));
    let cases: Vec<(&str, String, &str, Value)> = vec![
        (
            "vless",
            format!("vless://{ID}@192.0.2.1:443?security=tls#fixture"),
            "uuid",
            json!(ID),
        ),
        (
            "vmess",
            format!("vmess://{}", STANDARD.encode(vmess.to_string())),
            "uuid",
            json!(ID),
        ),
        (
            "trojan",
            format!("trojan://{MARKER}@192.0.2.1:443#fixture"),
            "password",
            json!(MARKER),
        ),
        (
            "shadowsocks",
            format!("ss://{creds}@192.0.2.1:443#fixture"),
            "password",
            json!(MARKER),
        ),
        (
            "hysteria2",
            format!("hy2://{MARKER}@192.0.2.1:443#fixture"),
            "password",
            json!(MARKER),
        ),
        (
            "hysteria",
            format!("hysteria://{MARKER}@192.0.2.1:443#fixture"),
            "auth_str",
            json!(MARKER),
        ),
        (
            "tuic",
            format!("tuic://{ID}:{MARKER}@192.0.2.1:443#fixture"),
            "uuid",
            json!(ID),
        ),
        (
            "anytls",
            format!("anytls://{MARKER}@192.0.2.1:443#fixture"),
            "password",
            json!(MARKER),
        ),
        (
            "ssh",
            format!("ssh://user:{MARKER}@192.0.2.1:443#fixture"),
            "user",
            json!("user"),
        ),
        (
            "socks",
            format!("socks5://user:{MARKER}@192.0.2.1:443#fixture"),
            "version",
            json!("5"),
        ),
        (
            "socks",
            "socks4a://192.0.2.1:443#fixture".into(),
            "version",
            json!("4a"),
        ),
        (
            "http",
            format!("http://user:{MARKER}@192.0.2.1:443#fixture"),
            "password",
            json!(MARKER),
        ),
        (
            "http",
            format!("https://user:{MARKER}@192.0.2.1:443#fixture"),
            "password",
            json!(MARKER),
        ),
    ];
    for (kind, uri, field, expected) in cases {
        let p = parse_one(&uri);
        assert_eq!(p.kind, kind);
        assert_eq!(p.name, "fixture");
        let p = roundtrip(&p);
        let ob = p.outbound.as_ref().expect("expected an outbound");
        assert_eq!(ob["type"], kind);
        assert_eq!(ob["server"], "192.0.2.1");
        assert_eq!(ob["server_port"], 443);
        assert_eq!(ob[field], expected, "field {field} for {kind}");
        // Re-import this exact normalized profile through the public sing-box JSON entry.
        let restored = parse_one(&json!({"outbounds":[ob]}).to_string());
        assert_eq!(restored.kind, kind);
        assert_eq!(restored.outbound.as_ref().unwrap()[field], expected);
    }
}

#[test]
fn invalid_link_credentials_and_ports_are_rejected_without_echoing_secrets() {
    let bad_id = json!({"add":"192.0.2.1","port":"443","id":MARKER,"ps":"fixture"});
    for input in [
        format!("vmess://{}", STANDARD.encode(bad_id.to_string())),
        format!("vless://{MARKER}@192.0.2.1:443?security=tls#fixture"),
        format!("trojan://{MARKER}@192.0.2.1:65536#fixture"),
        format!("tuic://not-a-uuid:{MARKER}@192.0.2.1:443#fixture"),
        format!(
            "ss://{}@192.0.2.1:0#fixture",
            URL_SAFE_NO_PAD.encode(format!("aes-256-gcm:{MARKER}"))
        ),
        format!("ssh://user:{MARKER}@192.0.2.1:0#fixture"),
        format!("socks5://user:{MARKER}@192.0.2.1:0#fixture"),
    ] {
        check_secret_error(&input);
    }
}

fn wg_json(routes: Option<Value>) -> Value {
    let k = STANDARD.encode([1u8; 32]);
    let mut peer = json!({"address":"192.0.2.1","port":4123,"public_key":k});
    if let Some(routes) = routes {
        peer["allowed_ips"] = routes;
    }
    json!({"endpoints":[{"type":"wireguard","tag":"fixture","address":["192.0.2.3/32"],"private_key":k,"peers":[peer]}]})
}

#[test]
fn modern_wireguard_json_never_widens_absent_or_malformed_routes() {
    for routes in [
        None,
        Some(json!([])),
        Some(json!(null)),
        Some(json!({"prefix":"192.0.2.0/24"})),
        Some(json!([3])),
        Some(json!(["192.0.2.0/24", false])),
        Some(json!([MARKER])),
    ] {
        let doc = wg_json(routes).to_string();
        check_secret_error(&doc);
    }
    let single = parse_one(&wg_json(Some(json!("192.0.2.0/24"))).to_string());
    assert_eq!(
        single.endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],
        json!(["192.0.2.0/24"])
    );
    for routes in [
        json!(["0.0.0.0/0", "::/0"]),
        json!(["192.0.2.0/24", "2001:db8::/64"]),
    ] {
        let p = parse_one(&wg_json(Some(routes.clone())).to_string());
        assert_eq!(
            p.endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],
            routes
        );
    }
}

#[test]
fn old_single_server_wg_outbound_keeps_its_documented_whole_tunnel_migration() {
    let k = STANDARD.encode([1u8; 32]);
    let old = json!({"type":"wireguard","local_address":["192.0.2.3/32"],"private_key":k,
        "server":"192.0.2.1","server_port":4123,"peer_public_key":k});
    let p = parse_one(&old.to_string());
    assert_eq!(
        p.endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],
        json!(["0.0.0.0/0", "::/0"])
    );
}

#[test]
fn xray_single_node_documents_preserve_supported_fields_without_starting_clients() {
    for (kind, settings, field, expected) in [
        (
            "vless",
            json!({"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":ID}]}]}),
            "uuid",
            json!(ID),
        ),
        (
            "vmess",
            json!({"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":ID}]}]}),
            "uuid",
            json!(ID),
        ),
        (
            "trojan",
            json!({"servers":[{"address":"192.0.2.1","port":443,"password":MARKER}]}),
            "password",
            json!(MARKER),
        ),
        (
            "shadowsocks",
            json!({"servers":[{"address":"192.0.2.1","port":443,"method":"aes-256-gcm","password":MARKER}]}),
            "password",
            json!(MARKER),
        ),
    ] {
        let doc = json!({"remarks":"fixture","outbounds":[{"protocol":"freedom"},{"protocol":kind,"settings":settings}]});
        let p = parse_one(&doc.to_string());
        assert_eq!(p.kind, kind);
        assert_eq!(p.outbound.as_ref().unwrap()[field], expected);
    }
}

#[test]
fn ssh_json_only_defaults_an_omitted_port_not_an_explicit_invalid_port() {
    let source = json!({"type":"ssh","server":"192.0.2.1","user":"fixture","password":MARKER});
    assert_eq!(
        parse_one(&source.to_string()).outbound.as_ref().unwrap()["server_port"],
        22
    );
    for port in [1, 2222, 65535] {
        let mut v = source.clone();
        v["server_port"] = json!(port);
        assert_eq!(
            parse_one(&v.to_string()).outbound.as_ref().unwrap()["server_port"],
            port
        );
    }
    for port in [
        json!(0),
        json!(65536),
        json!(-1),
        json!(null),
        json!("invalid"),
    ] {
        let mut v = source.clone();
        v["server_port"] = port;
        check_secret_error(&v.to_string());
    }
}

#[test]
fn an_invalid_wg_interface_address_never_echoes_a_misplaced_secret() {
    let mut doc = wg_json(Some(json!(["192.0.2.0/24"])));
    doc["endpoints"][0]["address"] = json!([MARKER]);
    check_secret_error(&doc.to_string());
}

#[test]
fn required_singbox_credentials_are_nonempty_strings_and_never_appear_in_diagnostics() {
    for (kind, field) in [("vless", "uuid"), ("vmess", "uuid"), ("trojan", "password")] {
        for missing in [
            None,
            Some(json!(null)),
            Some(json!("")),
            Some(json!({"misplaced":MARKER})),
            Some(json!(7)),
        ] {
            let mut ob = json!({"type":kind,"server":"192.0.2.1","server_port":443});
            if let Some(value) = missing {
                ob[field] = value;
            }
            let err = import_profiles_report(&ob.to_string(), None)
                .err()
                .expect("required credential");
            let shown = err.to_string();
            assert!(shown.contains(field));
            assert!(!shown.contains(MARKER));
        }
    }
    // Preserve non-empty passwords byte-for-byte; never trim actual credentials.
    let p = parse_one(
        &json!({"type":"trojan","server":"192.0.2.1","server_port":443,"password":" example "})
            .to_string(),
    );
    assert_eq!(
        roundtrip(&p).outbound.as_ref().unwrap()["password"],
        " example "
    );
}

#[test]
fn structural_nonobjects_are_reported_by_position_without_rejecting_valid_siblings() {
    let n = json!({"type":"socks","tag":"valid","server":"192.0.2.1","server_port":1080});
    let direct = json!({"type":"direct","tag":"intentionally skipped"});
    let selector = json!({"type":"selector","tag":"intentionally skipped","outbounds":["valid"]});
    let k = STANDARD.encode([1u8; 32]);
    let wg = json!({"type":"wireguard","tag":"wg","address":["192.0.2.3/32"],"private_key":k,
        "peers":[{"address":"192.0.2.1","port":4123,"public_key":k,"allowed_ips":["192.0.2.0/24"]}]});
    let xray = json!({"protocol":"trojan","settings":{"servers":[{"address":"192.0.2.1","port":443,"password":MARKER}]}});
    for (doc, expected, last_bad) in [
        (json!({"outbounds":[xray,null,xray,MARKER]}), "outbound", 4),
        (
            json!([n, null, direct, MARKER, selector, {"type":"urltest","outbounds":["valid"]}]),
            "item",
            4,
        ),
        (
            json!({"outbounds":[n,null,direct,MARKER,selector]}),
            "outbound",
            4,
        ),
        (json!({"endpoints":[wg,null,MARKER]}), "endpoint", 3),
    ] {
        let (p, r) = import_profiles_report(&doc.to_string(), None).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(r.len(), 2, "silent or spurious rejection: {expected}");
        assert!(r[0].contains(&format!("{expected} 2")));
        assert!(r[1].contains(&format!("{expected} {last_bad}")));
        assert!(!r.iter().any(|e| e.contains(MARKER)));
    }
}
