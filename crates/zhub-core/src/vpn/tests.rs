    use super::*;

    #[test]
    fn decrypt_python_golden_backup_vector() {
        let b64 = "WkhVQkJLMQALpPozPGKJPfGJL6zJDnQsC0tr81mgZ1BznVywX8i5ARyUCC9+0xFWDeQwSubMn7cgnE1/Ul7jvgnPFbIlRQ716VYCj5xyaM/GfzUoUsm77wUftfqqXEcJiHCXLQinb3ObIwCirfJJrljkZUCkRsdJ67sPrQmIDjyZDQkibSKybqfBpuajnA7HKhI54Vof7m7PKLSJa2x7o0o5OX/ZtMsYy4fhmgq3h3rQFcJ4nBiXEA==";
        let blob = STANDARD.decode(b64).expect("decode golden base64");
        let payload = decrypt_backup(&blob, "zhub-test-passphrase-2026").expect("decrypt golden");

        assert_eq!(payload["schema"], 1);
        assert_eq!(payload["auto"], true);
        assert_eq!(payload["check_interval_minutes"], 45);
        assert_eq!(payload["default_route"], "vpn");
        assert_eq!(payload["custom_domains"], json!(["example.com"]));

        // Wrong passphrase must fail
        assert!(decrypt_backup(&blob, "wrong-passphrase-2026").is_err());
        // Short passphrase must fail
        assert!(decrypt_backup(&blob, "short").is_err());
    }

    #[test]
    fn backup_roundtrip_and_tamper_detection() {
        let payload = json!({
            "schema": 1,
            "auto": true,
            "check_interval_minutes": 30,
            "default_route": "direct",
            "custom_domains": ["example.org"]
        });
        let pass = "correct-horse-battery-staple";
        let mut blob = encrypt_backup(&payload, pass).expect("encrypt");
        assert_eq!(&blob[..8], BACKUP_MAGIC);
        let decoded = decrypt_backup(&blob, pass).expect("decrypt");
        assert_eq!(decoded, payload);

        // Tamper with header AAD
        blob[10] ^= 0x01;
        assert!(decrypt_backup(&blob, pass).is_err());

        // Short passphrase rejected on encrypt
        assert!(encrypt_backup(&payload, "short-pw").is_err());
    }

    #[test]
    fn import_links_and_reject_insecure() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=abc123&sid=01&sni=www.google.com&type=tcp#MyNode";
        let insecure = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&allowInsecure=1#Bad";
        let trojan_bad = "trojan://secret@example.com:443?insecure=true#Bad2";
        let vmess_raw = STANDARD.encode(
            r#"{"add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":0,"net":"ws","path":"/ws","host":"vm.example.com","tls":"tls","ps":"VMessNode"}"#,
        );
        let vmess = format!("vmess://{vmess_raw}");
        let ss_creds = URL_SAFE_NO_PAD.encode("aes-256-gcm:password123");
        let ss = format!("ss://{ss_creds}@ss.example.com:8388#SSNode");
        let hy2 = "hysteria2://pw123@hy.example.com:443?obfs=salamander&obfs-password=obfpw#HyNode";

        let combined = format!("{vless}\n{insecure}\n{trojan_bad}\n{vmess}\n{ss}\n{hy2}\n");
        let (profiles, rejected) = import_profiles_report(&combined, None).expect("import");
        assert_eq!(profiles.len(), 4);
        assert_eq!(rejected.len(), 2);

        // Base64 subscription
        let sub = URL_SAFE_NO_PAD.encode(format!("{vless}\n{hy2}"));
        let (sub_profiles, sub_rejected) = import_profiles_report(&sub, None).expect("sub");
        assert_eq!(sub_profiles.len(), 2);
        assert!(sub_rejected.is_empty());
    }

    #[test]
    fn wireguard_sanitization_and_openvpn_rejection() {
        let wg_key = STANDARD.encode([7u8; 32]);
        let wg = format!(
            "[Interface]\nPrivateKey = {wg_key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {wg_key}\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        );
        let (wg_profiles, _) = import_profiles_report(&wg, Some("WGTest")).expect("wg import");
        assert_eq!(wg_profiles.len(), 1);
        assert_eq!(wg_profiles[0].kind, "wireguard");

        let wg_hook = format!("{wg}\n");
        let wg_bad = wg_hook.replace(
            "Address = 10.0.0.2/32",
            "Address = 10.0.0.2/32\nPostUp = id",
        );
        assert!(import_profiles_report(&wg_bad, None).is_err());

        let wg_two_peers = format!("{wg}\n[Peer]\nPublicKey = {wg_key}\nEndpoint = 198.51.100.2:51820\n");
        assert!(import_profiles_report(&wg_two_peers, None).is_err());

        let ovpn = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nnobind\npersist-key\npersist-tun\n<ca>\nCERT\n</ca>\n";
        assert!(import_profiles_report(ovpn, Some("OVPN")).is_err());
    }

    #[test]
    fn process_normalization_handles_non_ascii_and_platform_paths() {
        assert_eq!(normalize_rule_process_for_platform("aяabc", true).unwrap().1, "aяabc");
        assert!(normalize_rule_process_for_platform("/usr/bin/firefox", false).is_none());
    }

    #[test]
    fn build_singbox_config_structure() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com#Node";
        let (profiles, _) = import_profiles_report(vless, None).unwrap();
        let rules = vec![
            AppRouteRule {
                process: "discord.exe".to_string(),
                route: "vpn".to_string(),
            },
            AppRouteRule {
                process: r"C:\Games\game.exe".to_string(),
                route: "direct".to_string(),
            },
        ];
        let cfg = build_singbox_config(&profiles[0], &rules, Some("Ethernet"), "direct").unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["route"]["default_interface"], "Ethernet");
        assert_eq!(cfg["inbounds"][0]["tag"], "hub-check");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert!(cfg["inbounds"][0]["listen_port"].as_u64().unwrap_or(0) > 0);
        assert!(cfg["inbounds"][0]["users"][0]["username"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(cfg["inbounds"][0]["users"][0]["password"].as_str().is_some_and(|s| s.len() >= 32));
        assert_eq!(cfg["inbounds"][1]["type"], "tun");
        assert_eq!(cfg["dns"]["servers"][1]["tag"], "bootstrap");
        assert!(cfg["dns"]["servers"][1].get("detour").is_none());
        assert_eq!(cfg["outbounds"][1]["tag"], "vpn");

        let cfg_auto = build_singbox_config(&profiles[0], &[], None, "vpn").unwrap();
        assert_eq!(cfg_auto["route"]["auto_detect_interface"], true);
        assert!(cfg_auto["route"].get("default_interface").is_none());
        assert!(cfg_auto["dns"]["servers"][1].get("detour").is_none());

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(crate::combined::is_protected_process_rule(&route_rules[3]));
        assert_eq!(route_rules[3]["outbound"], "direct");
        assert_eq!(route_rules[4]["ip_is_private"], true);
        assert_eq!(cfg["route"]["find_process"], true);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(route_rules.len(), 6);
            assert_eq!(route_rules[5]["process_name"], json!(["discord"]));
            assert_eq!(cfg["inbounds"][1]["auto_redirect"], true);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(route_rules[5]["process_name"], json!(["discord.exe"]));
            assert_eq!(route_rules[6]["process_path"], json!([r"C:\Games\game.exe"]));
            assert!(cfg["inbounds"][1].get("auto_redirect").is_none());
        }

        assert_eq!(cfg["dns"]["final"], "bootstrap");
        assert_eq!(cfg_auto["dns"]["final"], "dns");
        assert!(build_singbox_config(&profiles[0], &[], None, "invalid").is_err());

        // QUIC outbounds (hysteria2/hysteria/tuic) must never emit tls.utls (sing-box rejects uTLS on QUIC).
        let (hy_profiles, _) =
            import_profiles_report("hy2://pw123@hy.example.com:443?sni=hy.example.com&fp=chrome#HyNode", None)
                .unwrap();
        assert!(hy_profiles[0].outbound.as_ref().unwrap()["tls"].get("utls").is_none());
        let mut legacy_hy = hy_profiles[0].clone();
        legacy_hy.outbound.as_mut().unwrap()["tls"]["utls"] =
            json!({ "enabled": true, "fingerprint": "chrome" });
        let hy_cfg = build_singbox_config(&legacy_hy, &[], None, "vpn").unwrap();
        assert!(hy_cfg["outbounds"][1]["tls"].get("utls").is_none());
    }

    #[tokio::test]
    async fn fetch_subscription_rejects_http() {
        let err = fetch_subscription("http://example.com/sub").await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn fetch_subscription_rejects_unscoped_or_wrong_port_local_http() {
        let loopback = std::net::Ipv4Addr::LOCALHOST;
        let sub_url = format!("{}://{loopback}:18443/sub/tok", "http");
        let wrong_port_url = format!("{}://{loopback}:9999/sub/tok", "http");
        let wrong_path_url = format!("{}://{loopback}:18443/admin", "http");
        // Without an active sub_proxy port, loopback HTTP must be rejected.
        assert!(fetch_subscription_with_meta_scoped(&sub_url, None, None).await.is_err());
        // Wrong port or non-/sub/ path must be rejected even when a port is allowed.
        assert!(fetch_subscription_with_meta_scoped(&wrong_port_url, None, Some(18443)).await.is_err());
        assert!(fetch_subscription_with_meta_scoped(&wrong_path_url, None, Some(18443)).await.is_err());
    }

    #[test]
    fn xhttp_link_preserves_encoded_extra_and_rejects_unknown_mode() {
        let link = "vless://11111111-2222-3333-4444-555555555555@test.example:443?security=tls&type=xhttp&path=%2Fa%3Fb%3D1&mode=packet-up&extra=%7B%22uplinkHTTPMethod%22%3A%22GET%22%7D";
        let profile = parse_link(link).unwrap();
        let t = &profile.outbound.as_ref().unwrap()["transport"];
        assert_eq!(t["path"], "/a?b=1");
        assert_eq!(t["uplink_http_method"], "GET");
        assert!(parse_link(&link.replace("packet-up", "unknown")).is_err());
    }

    #[test]
    fn xhttp_packet_up_keeps_xray_settings_in_runtime_config() {
        let config = json!({"remarks":"fixture","outbounds":[{
            "protocol":"vless","settings":{"vnext":[{"address":"test.example","port":443,
                "users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]},
            "streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{
                "host":"cdn.example","path":"/send","mode":"packet-up","extra":{
                    "scMaxEachPostBytes":"12000-16000","sessionIDLength":"16-32","sessionIDTable":"Base62",
                    "uplinkDataPlacement":"header","uplinkHTTPMethod":"GET","xPaddingHeader":"Referer",
                    "xPaddingKey":"pad","xPaddingMethod":"tokenish","xPaddingObfsMode":true,
                    "xPaddingPlacement":"queryInHeader"
                }
            }}
        }]});
        let (profiles, errors) = import_profiles_report(&config.to_string(), None).unwrap();
        assert!(errors.is_empty());
        let cfg = build_singbox_config(&profiles[0], &[], None, "vpn").unwrap();
        let t = &cfg["outbounds"][1]["transport"];
        assert_eq!(t["session_length"], "16-32");
        assert_eq!(t["session_table"], "Base62");
        assert_eq!(t["uplink_http_method"], "GET");
        assert_eq!(t["x_padding_obfs_mode"], true);
        assert_eq!(t["path"], "/send");
        assert_eq!(t["mode"], "packet-up");
    }

    #[test]
    fn unwrap_deeplinks_and_parse_xray_json_and_hy2_and_comments() {
        assert_eq!(
            unwrap_subscription_url("happ://add/https://sub.example.com:8444/sub/abc").unwrap(),
            "https://sub.example.com:8444/sub/abc"
        );
        assert_eq!(
            unwrap_subscription_url("v2raytun://import/https://sub.example.com/sub/xyz").unwrap(),
            "https://sub.example.com/sub/xyz"
        );
        assert!(unwrap_subscription_url("happ://crypt5/abc123").is_err());

        // Comment headers above plain links + hy2:// alias
        let commented = "#profile-title: MySub\n#profile-update-interval: 12\nhy2://pw123@hy.example.com:443#HyAlias\n";
        let (p1, r1) = import_profiles_report(commented, None).unwrap();
        assert_eq!(p1.len(), 1);
        assert_eq!(p1[0].kind, "hysteria2");
        assert!(r1.is_empty());

        // Xray JSON array (Remnawave / Happ format)
        let xray_json = r#"[
          {
            "remarks": "DE Frankfurt",
            "outbounds": [
              {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                  "vnext": [{
                    "address": "de.example.com",
                    "port": 443,
                    "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision"}]
                  }]
                },
                "streamSettings": {
                  "network": "tcp",
                  "security": "reality",
                  "realitySettings": {
                    "serverName": "www.google.com",
                    "publicKey": "abc123publickey",
                    "shortId": "01ab",
                    "fingerprint": "chrome"
                  }
                }
              },
              { "tag": "direct", "protocol": "freedom" }
            ]
          },
          {
            "remarks": "XHTTP Node",
            "outbounds": [
              {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                  "vnext": [{
                    "address": "xh.example.com",
                    "port": 443,
                    "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]
                  }]
                },
                "streamSettings": { "network": "xhttp", "security": "tls", "tlsSettings": { "serverName": "xh.example.com" } }
              }
            ]
          }
        ]"#;
        let (p2, r2) = import_profiles_report(xray_json, None).unwrap();
        assert_eq!(p2.len(), 2);
        assert_eq!(p2[1].outbound.as_ref().unwrap()["transport"]["type"], "xhttp");
        assert_eq!(p2[0].name, "DE Frankfurt");
        assert_eq!(p2[0].kind, "vless");
        assert!(r2.is_empty());
    }

    #[test]
    fn amnezia_awg_conf_and_vpn_uri_and_clash_yaml_and_notices() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let wg_key = STANDARD.encode([9u8; 32]);
        let awg_conf = format!(
            "[Interface]\nPrivateKey = {wg_key}\nAddress = 10.8.1.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 25\nH1 = 111111\nH2 = 222222\nH3 = 333333\nH4 = 444444\n\n[Peer]\nPublicKey = {wg_key}\nEndpoint = 198.51.100.55:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        );
        let (awg_profs, _) = import_profiles_report(&awg_conf, Some("MyAWG")).unwrap();
        assert_eq!(awg_profs.len(), 1);
        assert_eq!(awg_profs[0].kind, "amneziawg");
        assert!(awg_profs[0].awg_config.as_deref().unwrap().contains("Jc = 4"));
        let summary = awg_profs[0].to_summary(None);
        assert_eq!(summary.server, "198.51.100.55");
        assert_eq!(summary.port, Some(51820));

        // Shell hook in AWG must be rejected
        let awg_bad = awg_conf.replace("DNS = 1.1.1.1", "PostUp = calc.exe");
        assert!(import_profiles_report(&awg_bad, None).is_err());

        // Official AmneziaVPN vpn:// Qt qCompress container (amnezia-awg)
        let inner_last_cfg = json!({ "config": awg_conf }).to_string();
        let container_json = json!({
            "description": "Amnezia NL",
            "defaultContainer": "amnezia-awg",
            "containers": [{
                "container": "amnezia-awg",
                "awg": { "last_config": inner_last_cfg }
            }]
        })
        .to_string();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(container_json.as_bytes()).unwrap();
        let zbytes = enc.finish().unwrap();
        let mut qbuf = (container_json.len() as u32).to_be_bytes().to_vec();
        qbuf.extend_from_slice(&zbytes);
        let vpn_uri = format!("vpn://{}", URL_SAFE_NO_PAD.encode(&qbuf));

        let (vpn_profs, vpn_rej) = import_profiles_report(&vpn_uri, None).unwrap();
        assert_eq!(vpn_profs.len(), 1);
        assert!(vpn_rej.is_empty());
        assert_eq!(vpn_profs[0].kind, "amneziawg");
        assert!(vpn_profs[0].name.contains("Amnezia NL"));

        // Blackhole HWID notice JSON surfaces exact provider message
        let hwid_json = r#"[{"outbounds":[{"protocol":"blackhole"}],"remarks":"Превышен лимит устройств","meta":{"serverDescription":"Лимит: 1"}}]"#;
        let hwid_err = import_profiles_report(hwid_json, None).unwrap_err().to_string();
        assert!(hwid_err.contains("Превышен лимит устройств"));
        assert!(hwid_err.contains("Лимит: 1"));

        // Port=1 notice stub base64 links surface exact provider message instead of importing dummy nodes
        let stub_sub = STANDARD.encode("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:1#Limit%20reached\n");
        let stub_err = import_profiles_report(&stub_sub, None).unwrap_err().to_string();
        assert!(stub_err.contains("Limit reached"));

        // Clash YAML proxies parser (imports real node, filters port=1 notice)
        let clash_yaml = "mixed-port: 7890\nproxies:\n  - name: Notice\n    type: vless\n    server: 1.1.1.1\n    port: 1\n    uuid: 11111111-2222-3333-4444-555555555555\n  - name: DE Clash\n    type: vless\n    server: de.example.com\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    tls: true\n    servername: de.example.com\n";
        let (cy_profs, cy_rej) = import_profiles_report(clash_yaml, None).unwrap();
        assert_eq!(cy_profs.len(), 1);
        assert!(cy_rej.is_empty());
        assert_eq!(cy_profs[0].name, "DE Clash");
        assert_eq!(cy_profs[0].kind, "vless");
    }

    #[test]
    fn parse_all_new_uri_protocols_and_security_guards() {
        let wg_key_plus = STANDARD.encode([0xFB, 0xFF, 0xEE, 0x01, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]);
        assert!(wg_key_plus.contains('+'));

        // a) tuic://
        let tuic = "tuic://11111111-2222-3333-4444-555555555555:tuicpass@tuic.example.com:443?congestion_control=bbr&alpn=h3&sni=sni.tuic.example.com&udp_relay_mode=native&zero_rtt_handshake=1#TUIC%20Node";
        let p_tuic = parse_link(tuic).expect("tuic");
        assert_eq!(p_tuic.kind, "tuic");
        assert_eq!(p_tuic.name, "TUIC Node");
        let ob_tuic = p_tuic.outbound.as_ref().unwrap();
        assert_eq!(ob_tuic["congestion_control"], "bbr");
        assert_eq!(ob_tuic["udp_relay_mode"], "native");
        assert_eq!(ob_tuic["zero_rtt_handshake"], true);
        assert_eq!(ob_tuic["tls"]["server_name"], "sni.tuic.example.com");
        assert_eq!(ob_tuic["tls"]["alpn"], json!(["h3"]));

        // b) hysteria:// v1 (with explicit and default upmbps/downmbps, reject faketcp)
        let hy1 = "hysteria://hy1.example.com:443?protocol=udp&auth=mysecret&peer=hy1.sni.example.com&upmbps=50&downmbps=100&alpn=h3&obfs=obfspw#Hy1Node";
        let p_hy1 = parse_link(hy1).expect("hysteria v1");
        assert_eq!(p_hy1.kind, "hysteria");
        let ob_hy1 = p_hy1.outbound.as_ref().unwrap();
        assert_eq!(ob_hy1["auth_str"], "mysecret");
        assert_eq!(ob_hy1["up_mbps"], 50);
        assert_eq!(ob_hy1["down_mbps"], 100);
        assert_eq!(ob_hy1["obfs"], "obfspw");
        assert_eq!(ob_hy1["tls"]["server_name"], "hy1.sni.example.com");

        let hy1_defaults = parse_link("hysteria://hy1.example.com:443?auth=pw#Hy1Def").expect("hy1 defaults");
        assert_eq!(hy1_defaults.outbound.as_ref().unwrap()["up_mbps"], 50);
        assert_eq!(hy1_defaults.outbound.as_ref().unwrap()["down_mbps"], 100);
        assert!(parse_link("hysteria://hy1.example.com:443?protocol=faketcp&auth=pw").is_err());
        assert!(parse_link("hysteria://hy1.example.com:443?protocol=wechat-video&auth=pw").is_err());

        // c) anytls://
        let anytls = "anytls://anysecret@any.example.com:443?sni=cdn.example.com&fp=chrome&alpn=h2,http/1.1#AnyTLS";
        let p_any = parse_link(anytls).expect("anytls");
        assert_eq!(p_any.kind, "anytls");
        let ob_any = p_any.outbound.as_ref().unwrap();
        assert_eq!(ob_any["password"], "anysecret");
        assert_eq!(ob_any["tls"]["server_name"], "cdn.example.com");
        assert_eq!(ob_any["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(ob_any["tls"]["alpn"], json!(["h2", "http/1.1"]));

        // d) wireguard:// and wg://
        let wg_uri = format!(
            "wireguard://{}@198.51.100.10:51820?publickey={}&address=10.0.0.2/32&mtu=1408&presharedkey={}&reserved=1,2,3#WG%20URI",
            wg_key_plus.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"),
            wg_key_plus, // intentionally unencoded '+' to test query '+' -> ' ' recovery
            wg_key_plus,
        );
        let p_wg = parse_link(&wg_uri).expect("wireguard uri");
        assert_eq!(p_wg.kind, "wireguard");
        assert_eq!(p_wg.name, "WG URI");
        assert!(p_wg.outbound.is_none());
        let ep = p_wg.endpoint.as_ref().unwrap();
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["peers"][0]["address"], "198.51.100.10");
        assert_eq!(ep["peers"][0]["port"], 51820);
        assert_eq!(ep["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(p_wg.to_summary(None).server, "198.51.100.10");
        assert_eq!(p_wg.to_summary(None).port, Some(51820));

        let wg_short = format!(
            "wg://{}@198.51.100.11:51820?publickey={}&address=10.0.0.3/32#WGShort",
            wg_key_plus.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"),
            wg_key_plus,
        );
        assert_eq!(parse_link(&wg_short).expect("wg://").kind, "wireguard");

        // e) awg://
        let awg_uri = format!(
            "awg://{}@198.51.100.20:51820?publickey={}&address=10.8.0.2/32&jc=4&jmin=40&jmax=70&s1=15&s2=25&h1=11111&h2=22222&h3=33333&h4=44444#AWGNode",
            wg_key_plus.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"),
            wg_key_plus,
        );
        let p_awg = parse_link(&awg_uri).expect("awg uri");
        assert_eq!(p_awg.kind, "amneziawg");
        assert_eq!(p_awg.name, "AWGNode");
        let awg_cfg = p_awg.awg_config.as_deref().unwrap();
        assert!(awg_cfg.contains("Jc = 4"));
        assert!(awg_cfg.contains("H4 = 44444"));
        assert!(awg_cfg.contains("Endpoint = 198.51.100.20:51820"));

        // f) socks://, socks5://, socks4://, socks4a://, Shadowrocket base64
        let p_s5 = parse_link("socks5://alice:s3cr3t@socks.example.com:1080#S5").expect("socks5");
        assert_eq!(p_s5.kind, "socks");
        assert_eq!(p_s5.outbound.as_ref().unwrap()["version"], "5");
        assert_eq!(p_s5.outbound.as_ref().unwrap()["username"], "alice");
        assert_eq!(p_s5.outbound.as_ref().unwrap()["password"], "s3cr3t");

        let p_s4 = parse_link("socks4://socks4.example.com:1080#S4").expect("socks4");
        assert_eq!(p_s4.outbound.as_ref().unwrap()["version"], "4");

        let p_s4a = parse_link("socks4a://socks4a.example.com:1080#S4a").expect("socks4a");
        assert_eq!(p_s4a.outbound.as_ref().unwrap()["version"], "4a");

        let sr_socks = format!(
            "socks://{}#SR-Socks",
            URL_SAFE_NO_PAD.encode("bob:pass@sr.example.com:1081")
        );
        let p_sr = parse_link(&sr_socks).expect("shadowrocket socks");
        assert_eq!(p_sr.outbound.as_ref().unwrap()["server"], "sr.example.com");
        assert_eq!(p_sr.outbound.as_ref().unwrap()["username"], "bob");
        assert_eq!(p_sr.outbound.as_ref().unwrap()["password"], "pass");

        // g) http:// and https:// proxy URIs vs subscription URLs
        let p_http = parse_link("http://u1:p1@proxy.example.com:8080#HTTPProxy").expect("http proxy");
        assert_eq!(p_http.kind, "http");
        assert!(p_http.outbound.as_ref().unwrap().get("tls").is_none());

        let p_https = parse_link("https://u1:p1@proxy.example.com:443#HTTPSProxy").expect("https proxy");
        assert_eq!(p_https.kind, "http");
        assert_eq!(p_https.outbound.as_ref().unwrap()["tls"]["enabled"], true);

        // Plain HTTPS subscription URL must NOT be accepted as HTTP proxy!
        assert!(!is_http_proxy_uri("https://subs.example.com/sub/secret-token"));
        assert!(parse_link("https://subs.example.com/sub/secret-token").is_err());

        // h) ssh://
        let p_ssh = parse_link("ssh://root:sshpass@ssh.example.com:22#SSHNode").expect("ssh");
        assert_eq!(p_ssh.kind, "ssh");
        assert_eq!(p_ssh.outbound.as_ref().unwrap()["user"], "root");
        assert_eq!(p_ssh.outbound.as_ref().unwrap()["password"], "sshpass");
        assert!(parse_link("ssh://root@ssh.example.com:22?private_key_path=/etc/passwd").is_err());

        // i) ss:// safe plugins + reject unsafe paths / insecure / no tls attached
        let ss_creds = URL_SAFE_NO_PAD.encode("aes-256-gcm:sspass");
        let ss_simple_obfs = format!(
            "ss://{ss_creds}@ss.example.com:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.bing.com#SS-Obfs"
        );
        let p_ss_obfs = parse_link(&ss_simple_obfs).expect("ss simple-obfs");
        let ob_ss = p_ss_obfs.outbound.as_ref().unwrap();
        assert_eq!(ob_ss["plugin"], "obfs-local");
        assert_eq!(ob_ss["plugin_opts"], "obfs=http;obfs-host=www.bing.com");
        assert!(ob_ss.get("tls").is_none());
        assert!(ob_ss.get("transport").is_none());

        let ss_v2ray = format!(
            "ss://{ss_creds}@ss.example.com:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Dss.example.com#SS-V2"
        );
        let p_ss_v2 = parse_link(&ss_v2ray).expect("ss v2ray-plugin");
        assert_eq!(p_ss_v2.outbound.as_ref().unwrap()["plugin"], "v2ray-plugin");

        // Unsafe plugins MUST be rejected
        assert!(parse_link(&format!("ss://{ss_creds}@ss.example.com:8388/?plugin=/usr/bin/obfs-local")).is_err());
        assert!(parse_link(&format!("ss://{ss_creds}@ss.example.com:8388/?plugin=evil.exe")).is_err());
        assert!(parse_link(&format!("ss://{ss_creds}@ss.example.com:8388/?plugin=v2ray-plugin%3Btls%3Binsecure")).is_err());
        assert!(parse_link(&format!("ss://{ss_creds}@ss.example.com:8388/?plugin=v2ray-plugin%3Bcert%3D/etc/ssl/cert.pem")).is_err());
    }

    #[test]
    fn deeplinks_profile_title_and_summary_secret_hygiene() {
        let target = "https://subs.example.com:8444/sub/secret-bearer-token-999";
        let enc = "https%3A%2F%2Fsubs.example.com%3A8444%2Fsub%2Fsecret-bearer-token-999";
        for wrapped in [
            format!("happ://add/{target}"),
            format!("v2raytun://import/{target}"),
            format!("hiddify://import/{target}"),
            format!("hiddify://install-config?url={enc}"),
            format!("streisand://import/{target}"),
            format!("clash://install-config?url={enc}"),
            format!("clashmeta://install-config?url={enc}"),
            format!("flclash://install-config?url={enc}"),
            format!("karing://install-config?url={enc}"),
            format!("v2rayng://install-sub?url={enc}"),
            format!("v2rayng://install-config?url={enc}"),
            format!("sing-box://import-remote-profile?name=Demo&url={enc}"),
            format!("nekobox://import?url={enc}"),
            format!("sub://{}", URL_SAFE_NO_PAD.encode(target)),
        ] {
            assert!(is_subscription_deeplink(&wrapped), "expected deeplink: {wrapped}");
            assert_eq!(unwrap_subscription_url(&wrapped).unwrap(), target, "unwrap failed for {wrapped}");
        }

        for crypt in ["happ://crypt3/abc", "happ://crypt4/def", "happ://crypt5/ghi"] {
            let err = unwrap_subscription_url(crypt).unwrap_err().to_string();
            assert!(err.contains("RSA") || err.contains("Happ"));
        }

        // Profile-Title base64 + raw Cyrillic UTF-8 + base64 body #profile-title
        let b64_title = format!("base64:{}", STANDARD.encode("🚀 Платина VPN"));
        assert_eq!(
            decode_profile_title_value(&b64_title).as_deref(),
            Some("🚀 Платина VPN")
        );
        assert_eq!(
            decode_profile_title_value("Прямой Заголовок").as_deref(),
            Some("Прямой Заголовок")
        );
        let body_plain = "#profile-title: base64:TXlTdWI=\nvless://11111111-2222-3333-4444-555555555555@a.example.com:443#N1\n";
        assert_eq!(extract_body_profile_title(body_plain).as_deref(), Some("MySub"));
        let body_b64 = STANDARD.encode(body_plain);
        assert_eq!(extract_body_profile_title(&body_b64).as_deref(), Some("MySub"));

        // Secret hygiene: VpnProfileSummary NEVER exposes raw source_url bearer token
        let mut prof = parse_link("vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#N1").unwrap();
        prof.source_url = Some(target.to_string());
        prof.source_group = Some("Платина VPN".to_string());
        let summary = prof.to_summary(None);
        assert_eq!(summary.source_group.as_deref(), Some("Платина VPN"));
        assert_eq!(summary.source_host.as_deref(), Some("subs.example.com"));
        assert_eq!(
            summary.subscription_id.as_deref(),
            Some(subscription_id_for_url(target).as_str())
        );
        assert_eq!(summary.subscription_id.as_ref().unwrap().len(), 16);
        let summary_json = serde_json::to_string(&summary).unwrap();
        assert!(!summary_json.contains("secret-bearer-token-999"));
    }

    #[test]
    fn singbox_json_and_clash_yaml_new_protocols_and_path_rejection() {
        let wg_key = STANDARD.encode([5u8; 32]);
        let sb_json = json!({
            "endpoints": [{
                "type": "wireguard",
                "tag": "WG-EP",
                "address": ["10.0.0.2/32"],
                "private_key": wg_key,
                "peers": [{
                    "address": "198.51.100.30",
                    "port": 51820,
                    "public_key": wg_key,
                    "allowed_ips": ["0.0.0.0/0"]
                }]
            }],
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "tuic", "tag": "SB-TUIC", "server": "t.example.com", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "password": "pw", "tls": { "enabled": true, "server_name": "t.example.com", "alpn": ["h3"] } },
                { "type": "hysteria", "tag": "SB-HY1", "server": "h.example.com", "server_port": 443, "auth_str": "pw", "tls": { "enabled": true, "server_name": "h.example.com", "alpn": ["h3"] } },
                { "type": "anytls", "tag": "SB-ANY", "server": "a.example.com", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "a.example.com" } },
                { "type": "socks5", "tag": "SB-S5", "server": "s.example.com", "server_port": 1080, "version": 5 },
                { "type": "http", "tag": "SB-HTTP", "server": "p.example.com", "server_port": 8080, "username": "u", "password": "p" },
                { "type": "ssh", "tag": "SB-SSH", "server": "sh.example.com", "server_port": 22, "username": "root", "password": "pw" },
                { "type": "ssh", "tag": "EVIL-SSH", "server": "sh.example.com", "server_port": 22, "user": "root", "private_key_path": "C:\\Users\\victim\\.ssh\\id_rsa" },
                { "type": "vless", "tag": "EVIL-TLS", "server": "v.example.com", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "tls": { "enabled": true, "certificate_path": "/etc/passwd" } }
            ]
        })
        .to_string();

        let (profs, rej) = import_profiles_report(&sb_json, None).expect("singbox json");
        assert_eq!(profs.len(), 7, "expected 7 valid sing-box profiles, got {:?}", profs.iter().map(|p| &p.name).collect::<Vec<_>>());
        assert_eq!(rej.len(), 2, "expected 2 *_path security rejections: {rej:?}");

        // Verify normalization details
        let hy1 = profs.iter().find(|p| p.name == "SB-HY1").unwrap();
        assert_eq!(hy1.outbound.as_ref().unwrap()["up_mbps"], 50);
        let s5 = profs.iter().find(|p| p.name == "SB-S5").unwrap();
        assert_eq!(s5.outbound.as_ref().unwrap()["type"], "socks");
        assert_eq!(s5.outbound.as_ref().unwrap()["version"], "5");
        let ssh = profs.iter().find(|p| p.name == "SB-SSH").unwrap();
        assert_eq!(ssh.outbound.as_ref().unwrap()["user"], "root");

        // Clash YAML new protocols
        let clash_yaml = format!(
            "proxies:\n\
             - name: C-TUIC\n  type: tuic\n  server: tuic.example.com\n  port: 443\n  uuid: 11111111-2222-3333-4444-555555555555\n  password: pw\n  alpn: [h3]\n\
             - name: C-HY1\n  type: hysteria\n  server: hy1.example.com\n  port: 443\n  auth-str: pw\n  up: 50 Mbps\n  down: 100 Mbps\n  obfs: secret\n\
             - name: C-ANY\n  type: anytls\n  server: any.example.com\n  port: 443\n  password: pw\n\
             - name: C-WG\n  type: wireguard\n  server: 198.51.100.40\n  port: 51820\n  ip: 10.0.0.5/32\n  private-key: {wg_key}\n  public-key: {wg_key}\n\
             - name: C-S5\n  type: socks5\n  server: s5.example.com\n  port: 1080\n  username: u\n  password: p\n\
             - name: C-HTTP\n  type: http\n  server: hp.example.com\n  port: 8080\n  username: u\n  password: p\n\
             - name: C-SSH\n  type: ssh\n  server: ssh.example.com\n  port: 22\n  username: root\n  password: p\n"
        );
        let (c_profs, c_rej) = import_profiles_report(&clash_yaml, None).expect("clash yaml");
        assert!(c_rej.is_empty(), "unexpected clash rejections: {c_rej:?}");
        assert_eq!(c_profs.len(), 7);
    }

    #[tokio::test]
    async fn import_smart_mixed_input_and_crypt_handling() {
        // Only happ://crypt5 -> returns clean error
        assert!(import_smart("happ://crypt5/abcdef123456", None).await.is_err());

        // Mixed direct links + happ://crypt5 + custom group name
        let mixed = "\
            #profile-title: MixedGroup\n\
            tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443#T1\n\
            anytls://pw@any.example.com:443#A1\n\
            http://u:p@proxy.example.com:8080#H1\n\
            happ://crypt4/deadbeef\n";
        let (profs, rej) = import_smart(mixed, Some("MyGroup")).await.expect("mixed smart import");
        assert_eq!(profs.len(), 3);
        assert_eq!(rej.len(), 1);
        assert!(profs.iter().all(|p| p.source_group.as_deref() == Some("MyGroup")));

        // Raw base64 bundle with #profile-title
        let b64 = STANDARD.encode(
            "#profile-title: B64Sub\nssh://root:pw@ssh.example.com:22#SSH1\nsocks5://u:p@s5.example.com:1080#S5\n",
        );
        let (b64_profs, b64_rej) = import_smart(&b64, None).await.expect("b64 smart import");
        assert_eq!(b64_profs.len(), 2);
        assert!(b64_rej.is_empty());
        assert!(b64_profs.iter().all(|p| p.source_group.as_deref() == Some("B64Sub")));
    }

    #[test]
    fn singbox_check_all_new_protocols_and_tcp_dns() {
        let wg_key = STANDARD.encode([7u8; 32]);
        let ss_creds = URL_SAFE_NO_PAD.encode("aes-256-gcm:sspass");

        let cases: Vec<(&str, String, bool)> = vec![
            (
                "tuic",
                "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443?congestion_control=bbr&alpn=h3&sni=tuic.example.com&udp_relay_mode=native#T".to_string(),
                false,
            ),
            (
                "hysteria",
                "hysteria://hy1.example.com:443?protocol=udp&auth=pw&peer=hy1.example.com&upmbps=50&downmbps=100&alpn=h3&obfs=obfs1#H1".to_string(),
                false,
            ),
            (
                "anytls",
                "anytls://pw@any.example.com:443?sni=any.example.com&fp=chrome&alpn=h2,http/1.1#Any".to_string(),
                false,
            ),
            (
                "wireguard",
                format!("wireguard://{wg_key}@198.51.100.1:51820?publickey={wg_key}&address=10.0.0.2/32&mtu=1408&presharedkey={wg_key}#WG"),
                false,
            ),
            (
                "socks5",
                "socks5://u:p@socks5.example.com:1080#S5".to_string(),
                false,
            ),
            (
                "socks4",
                "socks4://socks4.example.com:1080#S4".to_string(),
                true,
            ),
            (
                "socks4a",
                "socks4a://socks4a.example.com:1080#S4a".to_string(),
                true,
            ),
            (
                "http",
                "http://u:p@proxy.example.com:8080#HTTP".to_string(),
                true,
            ),
            (
                "https",
                "https://u:p@proxy.example.com:443#HTTPS".to_string(),
                true,
            ),
            (
                "ssh",
                "ssh://root:pw@ssh.example.com:22#SSH".to_string(),
                true,
            ),
            (
                "ss_obfs",
                format!("ss://{ss_creds}@ss.example.com:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.bing.com#SSObfs"),
                true,
            ),
            (
                "ss_v2ray",
                format!("ss://{ss_creds}@ss.example.com:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Dss.example.com#SSV2"),
                true,
            ),
        ];

        let sb_bin = crate::platform::find_singbox(&crate::platform::AppPaths::discover());
        let tmp_dir = std::env::temp_dir().join("zhub_singbox_protocol_tests");
        let _ = std::fs::create_dir_all(&tmp_dir);

        for (label, uri, expect_tcp_dns) in cases {
            let prof = parse_link(&uri).unwrap_or_else(|e| panic!("{label}: parse_link failed: {e}"));
            let cfg = build_singbox_config(&prof, &[], None, "vpn")
                .unwrap_or_else(|e| panic!("{label}: build_singbox_config failed: {e}"));

            let dns0 = &cfg["dns"]["servers"][0];
            if expect_tcp_dns {
                assert_eq!(dns0["type"], "tcp", "{label}: expected TCP DNS");
                assert_eq!(dns0["server_port"], 53, "{label}: expected port 53");
            } else {
                assert_eq!(dns0["type"], "udp", "{label}: expected UDP DNS");
            }

            if let Some(ref sb_path) = sb_bin {
                let cfg_path = tmp_dir.join(format!("{label}.json"));
                let json_bytes = serde_json::to_vec_pretty(&cfg).unwrap();
                std::fs::write(&cfg_path, json_bytes).unwrap();
                let out = std::process::Command::new(sb_path)
                    .arg("check")
                    .arg("-c")
                    .arg(&cfg_path)
                    .output()
                    .expect("run sing-box check");
                let _ = std::fs::remove_file(&cfg_path);
                assert!(
                    out.status.success(),
                    "{label}: sing-box check failed!\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn linux_process_rule_normalization_strips_exe_and_skips_windows_paths() {
        assert_eq!(
            normalize_rule_process_for_platform("discord.exe", true),
            Some(("process_name", "discord".to_string()))
        );
        assert_eq!(
            normalize_rule_process_for_platform("Discord.EXE", true),
            Some(("process_name", "Discord".to_string()))
        );
        assert_eq!(
            normalize_rule_process_for_platform("firefox", true),
            Some(("process_name", "firefox".to_string()))
        );
        assert_eq!(
            normalize_rule_process_for_platform("/usr/bin/discord", true),
            Some(("process_path", "/usr/bin/discord".to_string()))
        );
        assert_eq!(
            normalize_rule_process_for_platform(r"C:\Games\game.exe", true),
            None
        );
        assert_eq!(
            normalize_rule_process_for_platform("D:/Steam/steam.exe", true),
            None
        );
        assert_eq!(
            normalize_rule_process_for_platform(r"\\server\share\app.exe", true),
            None
        );

        // Windows preserves .exe and drive paths
        assert_eq!(
            normalize_rule_process_for_platform("discord.exe", false),
            Some(("process_name", "discord.exe".to_string()))
        );
        assert_eq!(
            normalize_rule_process_for_platform(r"C:\Games\game.exe", false),
            Some(("process_path", r"C:\Games\game.exe".to_string()))
        );
    }

    #[test]
    fn subscription_userinfo_parses_traffic_expiry_and_milliseconds() {
        assert_eq!(
            parse_subscription_userinfo("upload=10; download=20; total=100; expire=1893456000"),
            (Some(10), Some(20), Some(100), Some(1_893_456_000))
        );
        assert_eq!(
            parse_subscription_userinfo("total=0; expire=1893456000000; junk"),
            (None, None, None, Some(1_893_456_000))
        );
        let meta = subscription_meta_from_headers("sub".into(), None, Some("6"));
        assert_eq!(meta.next_refresh_at, Some(meta.updated_at + 6 * 3600));
        let clamped = subscription_meta_from_headers("sub".into(), None, Some("9999"));
        assert_eq!(clamped.next_refresh_at, Some(clamped.updated_at + 7 * 24 * 3600));
    }

    #[test]
    fn parse_machine_id_hwid_is_deterministic_and_unique_per_host() {
        let a1 = parse_machine_id_hwid("0123456789abcdef0123456789abcdef\n", "archbox\n").unwrap();
        let a2 = parse_machine_id_hwid("  0123456789abcdef0123456789abcdef  ", "archbox").unwrap();
        assert_eq!(a1, a2);
        assert_eq!(a1.len(), 36); // UUID-formatted hex

        let diff_host =
            parse_machine_id_hwid("0123456789abcdef0123456789abcdef", "workstation").unwrap();
        assert_ne!(a1, diff_host);

        let diff_id =
            parse_machine_id_hwid("fedcba9876543210fedcba9876543210", "archbox").unwrap();
        assert_ne!(a1, diff_id);

        assert_eq!(parse_machine_id_hwid("", "archbox"), None);
        assert_eq!(parse_machine_id_hwid("   \n\t ", "archbox"), None);
    }

    #[test]
    fn subscription_extra_header_filter_blocks_reserved_and_crlf() {
        assert!(is_allowed_subscription_extra_header("X-App-Version", "4.6.0"));
        for (k, v) in [
            ("", "1"),
            ("X-Custom", ""),
            ("Host", "evil.com"),
            ("authorization", "Bearer secret"),
            ("Cookie", "sid=1"),
            ("Proxy-Authorization", "Basic abc"),
            ("User-Agent", "Fake"),
            ("Accept", "text/html"),
            ("x-hwid", "spoof"),
            ("X-Device-OS", "iOS"),
            ("X-Ver-OS", "18"),
            ("X-Device-Model", "iPhone"),
            ("X-Bad\r\nKey", "val"),
            ("X-Custom", "val\r\nInjected: 1"),
            ("X-Custom", "val\0null"),
        ] {
            assert!(
                !is_allowed_subscription_extra_header(k, v),
                "expected blocked extra header: ({k:?}, {v:?})"
            );
        }
    }

    #[test]
    fn parse_link_rejects_opaque_uris_without_panicking() {
        for bad in ["vmess:a", "ss:a", "ss:aф", "socks:x"] {
            assert!(parse_link(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn validate_saved_profile_secret_blocks_plugins_paths_and_insecure_tls() {
        let base = |outbound: serde_json::Value| VpnProfileSecret {
            id: "test-1".to_string(),
            name: "Test".to_string(),
            kind: "shadowsocks".to_string(),
            outbound: Some(outbound),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: None,
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };
        assert!(validate_saved_profile_secret(&base(serde_json::json!({
            "type": "shadowsocks",
            "server": "1.2.3.4",
            "server_port": 443,
            "plugin": "/bin/sh",
            "plugin_opts": "-c id"
        })))
        .is_err());
        assert!(validate_saved_profile_secret(&base(serde_json::json!({
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "private_key_path": "/etc/shadow"
        })))
        .is_err());
        assert!(validate_saved_profile_secret(&base(serde_json::json!({
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "tls": { "enabled": true, "insecure": true }
        })))
        .is_err());

        // MASQUE profiles must validate both with explicit "type": "masque" and legacy payloads without "type".
        let masque_legacy = VpnProfileSecret {
            id: "warp-masque-1".to_string(),
            name: "Cloudflare WARP (MASQUE)".to_string(),
            kind: "masque".to_string(),
            outbound: Some(serde_json::json!({
                "server": "162.159.198.1",
                "server_port": 443,
                "credentials": { "endpoint_v4": "162.159.198.1" }
            })),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: None,
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };
        assert!(validate_saved_profile_secret(&masque_legacy).is_ok());

        // UTF-8 BOM on the first line must not bypass AWG hook rejection.
        let mut bom_awg = base(serde_json::json!({
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443
        }));
        bom_awg.awg_config = Some("\u{feff}PostUp = /bin/sh -c id\n".to_string());
        assert!(validate_backup_profile_security(&bom_awg).is_err());

        // Service/routing outbound types must not be accepted as user VPN profiles.
        for disallowed in ["direct", "block", "dns", "selector", "urltest"] {
            assert!(
                validate_backup_profile_security(&base(serde_json::json!({
                    "type": disallowed
                })))
                .is_err(),
                "outbound type {disallowed} must be rejected"
            );
        }

        // Internal standalone-Zapret local-split profile is allowed at runtime,
        // but must never pass backup validation or accept tampered fields.
        let local_split = crate::combined::local_profile();
        assert!(validate_saved_profile_secret(&local_split).is_ok());
        assert!(validate_backup_profile_security(&local_split).is_err());

        let mut tampered_id = local_split.clone();
        tampered_id.id = "spoofed".to_string();
        assert!(validate_saved_profile_secret(&tampered_id).is_err());

        let mut tampered_outbound = local_split;
        tampered_outbound.outbound = Some(serde_json::json!({
            "type": "direct",
            "override_address": "127.0.0.1"
        }));
        assert!(validate_saved_profile_secret(&tampered_outbound).is_err());
    }
