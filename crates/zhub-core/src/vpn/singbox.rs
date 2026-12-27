use super::*;

pub(super) fn supports_utls_outbound_type(out_type: &str) -> bool {
    !matches!(out_type, "hysteria2" | "hysteria" | "tuic")
}

pub(super) fn is_tcp_only_profile(profile: &VpnProfileSecret) -> bool {
    if profile.id.starts_with("warp-masque-") {
        return true;
    }
    match profile.kind.as_str() {
        "http" | "ssh" => true,
        "socks" => {
            let ver = profile
                .outbound
                .as_ref()
                .and_then(|o| o.get("version"))
                .and_then(|v| v.as_str())
                .unwrap_or("5");
            matches!(ver, "4" | "4a")
        }
        "shadowsocks" => profile
            .outbound
            .as_ref()
            .and_then(|o| o.get("plugin"))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false),
        _ => false,
    }
}

pub(crate) fn is_windows_abs_path(process: &str) -> bool {
    if process.starts_with("\\\\") {
        return true;
    }
    let bytes = process.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub(super) fn is_abs_process_path(process: &str) -> bool {
    process.starts_with('/') || is_windows_abs_path(process)
}

pub(crate) fn normalize_rule_process_for_platform(
    process: &str,
    is_linux: bool,
) -> Option<(&'static str, String)> {
    let trimmed = process.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_linux {
        // Skip Windows absolute paths (e.g. C:\Games\game.exe) restored from Windows backups
        if is_windows_abs_path(trimmed) {
            return None;
        }
        if trimmed.starts_with('/') {
            return Some(("process_path", trimmed.to_string()));
        }
        let normalized = if trimmed.len() > 4
            && trimmed.as_bytes()[trimmed.len() - 4..].eq_ignore_ascii_case(b".exe")
        {
            &trimmed[..trimmed.len() - 4]
        } else {
            trimmed
        };
        if normalized.is_empty() {
            return None;
        }
        return Some(("process_name", normalized.to_string()));
    }

    if trimmed.starts_with('/') {
        return None;
    }
    let key = if is_abs_process_path(trimmed) {
        "process_path"
    } else {
        "process_name"
    };
    Some((key, trimmed.to_string()))
}

#[cfg(target_os = "linux")]
pub(super) fn is_linux_ipv6_disabled() -> bool {
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
        Ok(val) => val.trim() == "1",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::path::Path::new("/proc/sys/net/ipv4").exists()
        }
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn is_linux_ipv6_disabled() -> bool {
    false
}

/// Extract `(port, username, password)` for the authenticated local `hub-check` proxy.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn extract_hub_check_proxy(cfg: &Value) -> Option<(u16, String, String)> {
    let inbounds = cfg.get("inbounds")?.as_array()?;
    let hub = inbounds
        .iter()
        .find(|v| v.get("tag").and_then(|t| t.as_str()) == Some("hub-check"))?;
    let port = hub.get("listen_port")?.as_u64().and_then(|p| u16::try_from(p).ok())?;
    let user = hub.get("users")?.as_array()?.first()?;
    let username = user.get("username")?.as_str()?.to_string();
    let password = user.get("password")?.as_str()?.to_string();
    Some((port, username, password))
}

fn allocate_hub_check_credentials() -> ZhubResult<(u16, String, String)> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
        ZhubError::Platform(format!("failed to allocate ephemeral hub-check port: {e}"))
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| ZhubError::Platform(format!("failed to read hub-check port: {e}")))?
        .port();
    drop(listener);
    let mut secret = [0u8; 16];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut secret);
    Ok((port, "zhub-check".to_string(), hex::encode(secret)))
}

/// On Linux with sing-box >= 1.13, opt the `bootstrap` local DNS server into
/// Go's resolver (`prefer_go: true`) to avoid `systemd-resolved` D-Bus loops
/// under `strict_route: true` TUN. Must not be emitted for sing-box 1.12.x.
#[allow(dead_code)]
pub(crate) fn enable_linux_bootstrap_prefer_go(cfg: &mut Value) {
    if let Some(servers) = cfg.pointer_mut("/dns/servers").and_then(Value::as_array_mut) {
        for srv in servers {
            if srv.get("tag").and_then(Value::as_str) == Some("bootstrap")
                && srv.get("type").and_then(Value::as_str) == Some("local")
            {
                if let Some(obj) = srv.as_object_mut() {
                    obj.insert("prefer_go".to_string(), json!(true));
                }
            }
        }
    }
}

pub fn build_singbox_config(
    profile: &VpnProfileSecret,
    rules: &[AppRouteRule],
    interface: Option<&str>,
    default_route: &str,
) -> ZhubResult<Value> {
    if !matches!(default_route, "vpn" | "direct") {
        return Err(ZhubError::validation(
            "default_route",
            "must be 'vpn' or 'direct'",
        ));
    }

    let iface = interface.map(str::trim).filter(|s| !s.is_empty());

    let mut direct = Map::new();
    direct.insert("type".to_string(), json!("direct"));
    direct.insert("tag".to_string(), json!("direct"));
    if let Some(name) = iface {
        direct.insert("bind_interface".to_string(), json!(name));
    }

    let mut route_rules = vec![
        json!({ "inbound": ["hub-check"], "action": "route", "outbound": "vpn" }),
        json!({ "action": "sniff", "timeout": "100ms" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        crate::combined::protected_process_route_rule("direct"),
        json!({ "ip_is_private": true, "action": "route", "outbound": "direct" }),
    ];

    for rule in rules {
        if !matches!(rule.route.as_str(), "vpn" | "direct") {
            return Err(ZhubError::validation(
                "rules.route",
                format!("invalid app route: {:?}", rule.route),
            ));
        }
        if crate::combined::is_protected_process(&rule.process) {
            continue;
        }
        let Some((key, normalized_process)) =
            normalize_rule_process_for_platform(&rule.process, cfg!(target_os = "linux"))
        else {
            continue;
        };
        if crate::combined::is_protected_process(&normalized_process) {
            continue;
        }
        let mut obj = Map::new();
        obj.insert(key.to_string(), json!([normalized_process]));
        obj.insert("action".to_string(), json!("route"));
        obj.insert("outbound".to_string(), json!(rule.route));
        route_rules.push(Value::Object(obj));
    }

    let ipv4_only_wg = profile.kind == "wireguard"
        && profile.endpoint.as_ref().is_some_and(|ep| {
            let mut addr_has_v4 = false;
            let mut addr_has_v6 = false;
            if let Some(addrs) = ep.get("address").and_then(|v| v.as_array()) {
                for addr in addrs.iter().filter_map(|v| v.as_str()) {
                    if let Ok(ip) = addr
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .parse::<std::net::IpAddr>()
                    {
                        if ip.is_ipv4() {
                            addr_has_v4 = true;
                        } else {
                            addr_has_v6 = true;
                        }
                    }
                }
            }
            let mut allowed_has_v6 = false;
            let mut has_allowed = false;
            if let Some(peers) = ep.get("peers").and_then(|v| v.as_array()) {
                for peer in peers {
                    if let Some(allowed) = peer.get("allowed_ips").and_then(|v| v.as_array()) {
                        for item in allowed.iter().filter_map(|v| v.as_str()) {
                            has_allowed = true;
                            if item.contains(':') {
                                allowed_has_v6 = true;
                            }
                        }
                    }
                }
            }
            addr_has_v4 && (!addr_has_v6 || (has_allowed && !allowed_has_v6))
        });
    if ipv4_only_wg {
        route_rules.insert(
            0,
            json!({ "inbound": ["hub-check"], "action": "resolve", "strategy": "ipv4_only" }),
        );
    }
    let mut route = Map::new();
    route.insert("rules".to_string(), Value::Array(route_rules));
    route.insert("final".to_string(), json!(default_route));
    route.insert("find_process".to_string(), json!(true));
    route.insert("default_domain_resolver".to_string(), json!("bootstrap"));
    if let Some(name) = iface {
        route.insert("default_interface".to_string(), json!(name));
    } else {
        route.insert("auto_detect_interface".to_string(), json!(true));
    }

    let mut outbounds = vec![Value::Object(direct)];
    let mut cfg = Map::new();
    cfg.insert(
        "log".to_string(),
        json!({ "level": "warn", "timestamp": true }),
    );
    let dns_ip = profile
        .dns_server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.1.1.1");
    let primary_dns = if is_tcp_only_profile(profile) {
        json!({ "type": "tcp", "tag": "dns", "server": dns_ip, "server_port": 53, "detour": "vpn" })
    } else {
        json!({ "type": "udp", "tag": "dns", "server": dns_ip, "detour": "vpn" })
    };
    let dns_final = if default_route == "vpn" { "dns" } else { "bootstrap" };
    let hub_check_dns_rule = json!({
        "inbound": ["hub-check"],
        "server": "dns"
    });
    let protected_dns_rule = crate::combined::protected_process_dns_rule();
    let bootstrap_dns = json!({ "type": "local", "tag": "bootstrap" });
    cfg.insert(
        "dns".to_string(),
        json!({
            "servers": [
                primary_dns,
                bootstrap_dns
            ],
            "rules": [hub_check_dns_rule, protected_dns_rule],
            "final": dns_final
        }),
    );

    let include_ipv6_tun = if cfg!(target_os = "linux") {
        !is_linux_ipv6_disabled()
    } else if cfg!(windows) {
        #[cfg(windows)]
        {
            crate::platform::windows_has_ipv6_default_route()
        }
        #[cfg(not(windows))]
        {
            true
        }
    } else {
        true
    };
    let tun_addresses = if include_ipv6_tun {
        json!(["172.29.209.1/30", "fd77:7a68:7562::1/126"])
    } else {
        json!(["172.29.209.1/30"])
    };
    let mut tun_inbound = Map::new();
    tun_inbound.insert("type".to_string(), json!("tun"));
    tun_inbound.insert("tag".to_string(), json!("tun"));
    tun_inbound.insert("interface_name".to_string(), json!("zh-tun"));
    tun_inbound.insert("address".to_string(), tun_addresses);
    // MASQUE uses an internal smoltcp IP stack with MTU 1280 and no IPv4 fragmentation;
    // matching TUN MTU to 1280 prevents silent drops of large UDP packets (QUIC/WebRTC).
    // Non-MASQUE profiles use 1480 to fit standard 1500 Ethernet and 1492 PPPoE cleanly.
    let tun_mtu = if profile.kind.eq_ignore_ascii_case("masque")
        || profile.id.starts_with("warp-masque-")
    {
        1280
    } else {
        1480
    };
    tun_inbound.insert("mtu".to_string(), json!(tun_mtu));
    tun_inbound.insert("auto_route".to_string(), json!(true));
    tun_inbound.insert("strict_route".to_string(), json!(true));
    // sing-box 1.14+ defaults udp_mapping/udp_filtering to endpoint_independent;
    // omit deprecated endpoint_independent_nat (no-op since 1.11).
    tun_inbound.insert("udp_timeout".to_string(), json!("5m"));
    if cfg!(windows) {
        tun_inbound.insert("stack".to_string(), json!("mixed"));
    }
    if cfg!(target_os = "linux") {
        tun_inbound.insert("auto_redirect".to_string(), json!(true));
    }

    super::validate_saved_profile_secret(profile)?;

    let (hub_check_port, hub_check_user, hub_check_pass) = allocate_hub_check_credentials()?;
    cfg.insert(
        "inbounds".to_string(),
        Value::Array(vec![
            json!({
                "type": "mixed",
                "tag": "hub-check",
                "listen": "127.0.0.1",
                "listen_port": hub_check_port,
                "users": [{
                    "username": hub_check_user,
                    "password": hub_check_pass
                }]
            }),
            Value::Object(tun_inbound),
        ]),
    );

    match profile.kind.as_str() {
        "wireguard" => {
            let ep = profile.endpoint.clone().ok_or_else(|| {
                ZhubError::Config("wireguard profile is missing endpoint".to_string())
            })?;
            cfg.insert("endpoints".to_string(), json!([ep]));
        }
        _ => {
            let mut out = profile
                .outbound
                .clone()
                .and_then(|v| v.as_object().cloned())
                .ok_or_else(|| ZhubError::Config("VPN profile is missing outbound".to_string()))?;
            // QUIC-based outbounds (hysteria2, hysteria, tuic) do not support uTLS in sing-box
            // and fail at runtime with "unsupported usage for uTLS". Strip it for saved profiles.
            let out_type = out.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !supports_utls_outbound_type(&out_type) {
                if let Some(tls_map) = out.get_mut("tls").and_then(|v| v.as_object_mut()) {
                    tls_map.remove("utls");
                }
            }
            // Imported clients may serialize the Go uTLS ID instead of the sing-box name.
            // Normalize at runtime so already saved profiles work without reimport.
            if let Some(fp) = out.get_mut("tls").and_then(|tls| tls.pointer_mut("/utls/fingerprint")) {
                if fp.as_str().is_some_and(|s| s.trim().eq_ignore_ascii_case("hellochrome_auto")) {
                    *fp = json!("chrome");
                }
            }
            out.insert("tag".to_string(), json!("vpn"));
            outbounds.push(Value::Object(out));
        }
    }

    cfg.insert("outbounds".to_string(), Value::Array(outbounds));
    cfg.insert("route".to_string(), Value::Object(route));
    Ok(Value::Object(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_profile(id: &str, kind: &str) -> VpnProfileSecret {
        VpnProfileSecret {
            id: id.to_string(),
            name: "Test".to_string(),
            kind: kind.to_string(),
            outbound: Some(json!({
                "type": "socks",
                "server": "127.0.0.1",
                "server_port": 1080
            })),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: None,
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        }
    }

    #[test]
    fn masque_profile_uses_1280_tun_mtu_and_other_profiles_use_1480() {
        let masque_cfg = build_singbox_config(&make_profile("warp-masque-1", "socks"), &[], None, "vpn")
            .expect("warp masque config");
        let masque_mtu = masque_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ib| ib["type"] == "tun")
            .unwrap()["mtu"]
            .as_u64();
        assert_eq!(masque_mtu, Some(1280));

        let masque_kind_cfg = build_singbox_config(&make_profile("custom-1", "masque"), &[], None, "vpn")
            .expect("masque kind config");
        let masque_kind_mtu = masque_kind_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ib| ib["type"] == "tun")
            .unwrap()["mtu"]
            .as_u64();
        assert_eq!(masque_kind_mtu, Some(1280));

        let vless_cfg = build_singbox_config(&make_profile("p1", "vless"), &[], None, "vpn")
            .expect("vless config");
        let vless_mtu = vless_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ib| ib["type"] == "tun")
            .unwrap()["mtu"]
            .as_u64();
        assert_eq!(vless_mtu, Some(1480));
    }

    #[test]
    fn hub_check_uses_tunnel_dns_and_ipv4_only_strategy_for_ipv4_wireguard() {
        let mut wg = make_profile("wg-v4", "wireguard");
        wg.outbound = None;
        wg.dns_server = Some("10.8.0.1".to_string());
        wg.endpoint = Some(json!({
            "type": "wireguard",
            "tag": "vpn",
            "address": ["10.8.1.2/32"],
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "peers": [{
                "address": "198.51.100.1",
                "port": 51820,
                "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                "allowed_ips": ["0.0.0.0/0"]
            }]
        }));
        let cfg = build_singbox_config(&wg, &[], None, "direct").expect("ipv4 wg config");
        let dns_rules = cfg["dns"]["rules"].as_array().expect("dns.rules");
        assert_eq!(dns_rules[0]["inbound"], json!(["hub-check"]));
        assert_eq!(dns_rules[0]["server"], "dns");
        assert!(dns_rules[0].get("strategy").is_none());
        let route_rules = cfg["route"]["rules"].as_array().expect("route.rules");
        assert_eq!(route_rules[0]["inbound"], json!(["hub-check"]));
        assert_eq!(route_rules[0]["action"], "resolve");
        assert_eq!(route_rules[0]["strategy"], "ipv4_only");

        let mut dual = wg.clone();
        dual.endpoint.as_mut().unwrap()["address"] = json!(["10.8.1.2/32", "fd00::2/128"]);
        dual.endpoint.as_mut().unwrap()["peers"][0]["allowed_ips"] = json!(["0.0.0.0/0", "::/0"]);
        let dual_cfg = build_singbox_config(&dual, &[], None, "direct").expect("dual wg config");
        let dual_rules = dual_cfg["dns"]["rules"].as_array().expect("dns.rules");
        assert_eq!(dual_rules[0]["inbound"], json!(["hub-check"]));
        assert_eq!(dual_rules[0]["server"], "dns");
        assert!(dual_rules[0].get("strategy").is_none());
        let dual_route_rules = dual_cfg["route"]["rules"].as_array().expect("route.rules");
        assert!(dual_route_rules[0].get("action").is_none() || dual_route_rules[0]["action"] != "resolve");

        // Dual-stack Address with IPv4-only AllowedIPs must still resolve IPv4-only.
        let mut dual_addr_v4_route = dual.clone();
        dual_addr_v4_route.endpoint.as_mut().unwrap()["peers"][0]["allowed_ips"] = json!(["0.0.0.0/0"]);
        let v4_route_cfg = build_singbox_config(&dual_addr_v4_route, &[], None, "direct").expect("v4 route cfg");
        let v4_route_rules = v4_route_cfg["route"]["rules"].as_array().expect("route.rules");
        assert_eq!(v4_route_rules[0]["inbound"], json!(["hub-check"]));
        assert_eq!(v4_route_rules[0]["action"], "resolve");
        assert_eq!(v4_route_rules[0]["strategy"], "ipv4_only");
    }

    #[test]
    fn bootstrap_local_dns_omits_prefer_go_until_enabled_for_1_13_plus() {
        let mut cfg =
            build_singbox_config(&make_profile("p1", "vless"), &[], None, "vpn").unwrap();
        let find_bootstrap = |c: &Value| {
            c["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["tag"] == "bootstrap")
                .cloned()
                .unwrap()
        };
        assert!(find_bootstrap(&cfg).get("prefer_go").is_none());
        enable_linux_bootstrap_prefer_go(&mut cfg);
        assert_eq!(find_bootstrap(&cfg)["prefer_go"], json!(true));
    }
}


