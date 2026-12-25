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
        json!({ "ip_is_private": true, "action": "route", "outbound": "direct" }),
    ];

    for rule in rules {
        if !matches!(rule.route.as_str(), "vpn" | "direct") {
            return Err(ZhubError::validation(
                "rules.route",
                format!("invalid app route: {:?}", rule.route),
            ));
        }
        let Some((key, normalized_process)) =
            normalize_rule_process_for_platform(&rule.process, cfg!(target_os = "linux"))
        else {
            continue;
        };
        let mut obj = Map::new();
        obj.insert(key.to_string(), json!([normalized_process]));
        obj.insert("action".to_string(), json!("route"));
        obj.insert("outbound".to_string(), json!(rule.route));
        route_rules.push(Value::Object(obj));
    }

    let mut route = Map::new();
    route.insert("rules".to_string(), Value::Array(route_rules));
    route.insert("final".to_string(), json!(default_route));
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
    cfg.insert(
        "dns".to_string(),
        json!({
            "servers": [
                primary_dns,
                { "type": "local", "tag": "bootstrap" }
            ],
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
    // 1480 fits inside both standard 1500 Ethernet and 1492 PPPoE without
    // clipping large WebRTC DTLS/SRTP video frames (e.g. Discord screen share).
    tun_inbound.insert("mtu".to_string(), json!(1480));
    tun_inbound.insert("auto_route".to_string(), json!(true));
    tun_inbound.insert("strict_route".to_string(), json!(true));
    // Full-Cone (RFC 4787) UDP NAT so WebRTC ICE/STUN/DTLS and P2P games work
    // reliably through gVisor/mixed TUN instead of symmetric NAT.
    tun_inbound.insert("endpoint_independent_nat".to_string(), json!(true));
    tun_inbound.insert("udp_timeout".to_string(), json!("5m"));
    if cfg!(windows) {
        tun_inbound.insert("stack".to_string(), json!("mixed"));
    }
    if cfg!(target_os = "linux") {
        tun_inbound.insert("auto_redirect".to_string(), json!(true));
    }

    cfg.insert(
        "inbounds".to_string(),
        Value::Array(vec![
            json!({
                "type": "mixed",
                "tag": "hub-check",
                "listen": "127.0.0.1",
                "listen_port": 19876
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
        "openvpn" => {
            outbounds.push(json!({
                "type": "direct",
                "tag": "vpn",
                "bind_interface": "zh-ovpn",
                "routing_mark": 51988
            }));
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

