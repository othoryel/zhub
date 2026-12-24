//! Reproducible bounded format/property matrix. All fixtures are local text.
//! No threads, network, OS services, files, real accounts or external binaries.
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use zhub_core::{types::VpnProfileSecret, vpn::import_profiles_report};

const SEEDS: [u64; 4] = [
    0x5a48_5542_0123_cafe,
    0x2512_0000_0000_0001,
    0x600d_5eed_0000_0002,
    0x1000_ffff_0123_0042,
];
const MARK: &str = "private-fixture-marker";
const UUID: &str = "11111111-2222-4333-8444-555555555555";
struct Choices(u64);
impl Choices {
    fn pick<T: Copy>(&mut self, values: &[T]) -> T {
        // Simple deterministic sampler; not used for keys, credentials or runtime.
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        values[(self.0 % values.len() as u64) as usize]
    }
}
fn exercise(count: usize, stream: u64, mut f: impl FnMut(usize, &mut Choices)) {
    for seed in SEEDS {
        let mut chooser = Choices(seed ^ stream);
        for case in 0..count {
            let run =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(case, &mut chooser)));
            assert!(
                run.is_ok(),
                "case {case}, stream {stream}, seed {seed:016x}"
            );
        }
        println!("seed={seed:016x} stream={stream} cases={count}");
    }
}
fn encoded(text: &str, variant: usize) -> String {
    match variant % 4 {
        0 => STANDARD.encode(text),
        1 => STANDARD_NO_PAD.encode(text),
        2 => URL_SAFE.encode(text),
        _ => URL_SAFE_NO_PAD.encode(text),
    }
}
fn typed_awg(ini: &str) -> String {
    let wrapped = json!({"containers":[{"container":"amnezia-awg","awg":{"last_config":json!({"config":ini}).to_string()}}]});
    format!("vpn://{}", URL_SAFE_NO_PAD.encode(wrapped.to_string()))
}
fn accept(doc: &str, name: &str) -> VpnProfileSecret {
    let (mut accepted, issues) =
        import_profiles_report(doc, Some(name)).expect("fixture should be accepted");
    assert_eq!(accepted.len(), 1);
    assert!(issues.is_empty());
    let fixture = accepted.pop().unwrap();
    let saved: VpnProfileSecret =
        serde_json::from_slice(&serde_json::to_vec(&fixture).unwrap()).unwrap();
    assert!(fixture == saved, "storage altered profile");
    saved
}
fn reject(doc: &str) {
    let errors = match import_profiles_report(doc, Some("fixture")) {
        Err(e) => e.to_string(),
        Ok((p, errs)) => {
            assert!(p.is_empty(), "invalid fixture accepted");
            errs.join(";")
        }
    };
    assert!(!errors.is_empty());
    assert!(
        !errors.contains(MARK),
        "diagnostic contains synthetic credential"
    );
}
fn ini(endpoint: &str, routes: &str) -> String {
    let k = STANDARD.encode([1u8; 32]);
    format!("[Interface]\nPrivateKey = {k}\nAddress = 192.0.2.3/32\n[Peer]\nPublicKey = {k}\nEndpoint = {endpoint}\nAllowedIPs = {routes}\n")
}
#[test]
fn native_generated_valid_routes_and_ports_survive_storage() {
    exercise(256, 1, |i, rng| {
        let host = rng.pick(&["192.0.2.1", "server.example.test", "[2001:db8::1]"]);
        let port = rng.pick(&[1u16, 22, 443, 4312, 65534, 65535]);
        let ep = format!("{host}:{port}");
        let mut routes = vec![rng.pick(&[
            "192.0.2.40/32",
            "198.51.100.0/25",
            "2001:db8:4::/64",
            "2001:db8::1/128",
        ])];
        if i % 7 == 0 {
            routes.push("203.0.113.0/24");
        }
        let mut text = ini(&ep, &routes.join(", "));
        if i % 2 == 0 {
            text = text.replace("\n", "\r\n");
        }
        let name = rng.pick(&[
            "\u{0416}\u{0430}\u{0431}\u{0430}",
            "\u{4e00}\u{1f4c1}",
            "name with spaces",
            "Z",
        ]);
        text = format!(
            "{}# {}\n{}",
            if i % 3 == 0 { "\u{feff}" } else { "" },
            name,
            text
        );
        let mode = i % 4;
        let doc = match mode {
            0 => text.clone(),
            1 => encoded(&text, i / 4),
            2 | 3 => typed_awg(&text),
            _ => unreachable!(),
        };
        let p = accept(&doc, name);
        if mode < 2 {
            assert_eq!(p.kind, "wireguard");
            let e = p.endpoint.as_ref().unwrap();
            assert_eq!(e["peers"][0]["allowed_ips"], json!(routes));
            assert_eq!(e["peers"][0]["port"], port);
            let re = accept(&json!({"endpoints":[e]}).to_string(), name);
            assert_eq!(
                re.endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],
                json!(routes)
            );
        } else {
            assert_eq!(p.kind, "amneziawg");
            let body = p.awg_config.as_deref().unwrap();
            assert!(body
                .lines()
                .any(|l| l == format!("AllowedIPs = {}", routes.join(", "))));
            assert!(body.lines().any(|l| l == format!("Endpoint = {ep}")));
            let re = accept(&typed_awg(body), name);
            assert_eq!(re.awg_config, p.awg_config);
        }
    })
}
#[test]
fn native_generated_invalid_ranges_and_required_fields_remain_rejected() {
    exercise(256, 2, |i, rng| {
        let mut c = ini("192.0.2.1:4123", "192.0.2.0/24");
        c = match i % 5 {
            0 => c.replace(
                "192.0.2.1:4123",
                rng.pick(&[
                    "192.0.2.1:0",
                    "[2001:db8::1]:65536",
                    "server.example.test:-1",
                    "server.example.test",
                    "server.example.test:65535/private-fixture-marker",
                ]),
            ),
            1 => c.replace(
                "192.0.2.0/24",
                rng.pick(&["192.0.2.0/33", "2001:db8::/129", MARK, ""]),
            ),
            2 => c.replace("Address = 192.0.2.3/32", &format!("Address = {MARK}")),
            3 => c.replace("AllowedIPs = 192.0.2.0/24", ""),
            _ => c.replace("PublicKey = ", &format!("PublicKey = {MARK}")),
        };
        let doc = match i % 3 {
            0 => c.clone(),
            1 => encoded(&c, i),
            _ => typed_awg(&c),
        };
        reject(&doc);
    })
}
#[test]
fn subscription_encodings_unicode_and_port_boundaries_roundtrip() {
    exercise(192, 3, |i, rng| {
        let port = rng.pick(&[22u16, 53, 443, 1080, 65534, 65535]);
        let name = rng.pick(&[
            "\u{0418}\u{043c}\u{044f}",
            "\u{6c34}\u{1f4c1}",
            "two words",
            "fixture",
        ]);
        let doc = json!({"add":"192.0.2.9","port":if i%2==0{json!(port)}else{json!(port.to_string())},"id":UUID,"ps":name,"aid":0,"tls":"tls"});
        let link = format!("vmess://{}", encoded(&doc.to_string(), i));
        let input = if i % 3 == 0 {
            encoded(&link, i / 3)
        } else {
            link
        };
        let p = accept(&input, name);
        assert_eq!(p.name, name);
        assert_eq!(p.kind, "vmess");
        assert_eq!(p.outbound.as_ref().unwrap()["server_port"], port);
        let restored = accept(
            &json!({"outbounds":[p.outbound.as_ref().unwrap()]}).to_string(),
            name,
        );
        assert_eq!(restored.outbound.as_ref().unwrap()["uuid"], UUID);
    });
}
#[test]
fn malformed_small_documents_and_fixed_size_boundaries() {
    exercise(128, 4, |i, rng| {
        let blanks = rng.pick(&["", " ", "\r\n\t", "\u{2003}", "\u{00a0}"]);
        let doc = match i % 5 {
            0 => format!("{blanks}vpn://%%%{blanks}"),
            1 => format!("{blanks}{{{blanks}"),
            2 => format!("{blanks}[1,null]{blanks}"),
            3 => format!(
                "{blanks}vmess://{}{blanks}",
                encoded(rng.pick(&["{}", "[]", "not-json", "null"]), i)
            ),
            _ => blanks.to_owned(),
        };
        reject(&doc)
    });
    let row = json!({"type":"socks","tag":"node","server":"192.0.2.1","server_port":1080});
    for n in [999, 1000, 1001] {
        let d = Value::Array(vec![row.clone(); n]).to_string();
        if n > 1000 {
            reject(&d)
        } else {
            let (p, r) = import_profiles_report(&d, None).unwrap();
            assert_eq!(p.len(), n);
            assert!(r.is_empty());
        }
    }
    println!("3 in-memory count boundaries: 999 / 1000 / 1001");
}

#[test]
fn openvpn_bom_comments_line_endings_and_private_errors() {
    exercise(128, 5, |i, rng| {
        let host = rng.pick(&["192.0.2.10", "server.example.test", "2001:db8::1"]);
        let port = rng.pick(&[22u16, 443, 1194, 65535]);
        let name = rng.pick(&["\u{041e}\u{0412}\u{041f}\u{041d}", "\u{6c34}", "fixture"]);
        let bom = if i % 2 == 0 { "\u{feff}" } else { "" };
        let remote = format!("remote {host} {port}");
        let mut doc = format!("{bom}client\n# {name}\n{remote}\ndev tun\nproto udp\n");
        if i % 3 == 0 {
            doc = doc.replace("\n", "\r\n");
        }
        if i % 4 == 0 {
            // No executable directives or real credentials: an unknown option is sufficient.
            doc.push_str(&format!("{MARK} ignored\n"));
            reject(&doc);
        } else {
            let p = accept(&doc, name);
            assert_eq!(p.kind, "openvpn");
            let body = p.ovpn_config.as_deref().unwrap();
            assert!(body.lines().any(|line| line == remote));
            let again = accept(body, name);
            assert_eq!(p.ovpn_config, again.ovpn_config);
        }
    })
}
