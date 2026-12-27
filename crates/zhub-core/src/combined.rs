//! Combined routing has its own policy. The ordinary VPN's "direct" rules never participate.
use crate::{catalog, vpn, AppRouteRule, DomainRouteRule, ZhubError, ZhubResult};
use std::collections::HashSet;
use std::net::IpAddr;

pub(crate) const PROTECTED_PROCESSES: &[&str] = &[
    "zhub",
    "zhub-daemon",
    "sing-box",
    "winws",
    "winws2",
    "nfqws",
    "nfqws2",
];

pub(crate) const PROTECTED_PROCESS_ERROR: &str =
    "ZHub internal processes (zhub, zhub-daemon, sing-box, winws, nfqws) are always routed directly and cannot be modified";

const PROTECTED_PROCESS_REGEX: &str =
    r"(?i)(^|[\\/])(zhub|zhub-daemon|sing-box|winws|winws2|nfqws|nfqws2)(\.exe)?$";

pub(crate) fn is_protected_process(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let stem = if base.len() > 4
        && base.as_bytes()[base.len() - 4..].eq_ignore_ascii_case(b".exe")
    {
        &base[..base.len() - 4]
    } else {
        base
    };
    PROTECTED_PROCESSES
        .iter()
        .any(|protected| stem.eq_ignore_ascii_case(protected))
}

pub(crate) fn protected_process_route_rule(outbound: &str) -> Value {
    json!({
        "inbound": ["tun"],
        "process_path_regex": [PROTECTED_PROCESS_REGEX],
        "action": "route",
        "outbound": outbound
    })
}

pub(crate) fn protected_process_dns_rule() -> Value {
    json!({
        "inbound": ["tun"],
        "process_path_regex": [PROTECTED_PROCESS_REGEX],
        "server": "bootstrap"
    })
}

pub(crate) fn is_protected_process_rule(rule: &Value) -> bool {
    rule["inbound"].as_array().is_some_and(|ib| ib.len() == 1 && ib[0] == "tun")
        && rule["process_path_regex"][0].as_str() == Some(PROTECTED_PROCESS_REGEX)
}

pub(crate) fn validate(
    rules: Vec<AppRouteRule>,
    default_route: &str,
) -> ZhubResult<Vec<AppRouteRule>> {
    if !matches!(default_route, "zapret" | "vpn" | "direct") || rules.len() > 4096 {
        return Err(ZhubError::validation(
            "combined",
            "Invalid default route or too many rules",
        ));
    }
    let mut keys = HashSet::new();
    let mut clean = Vec::with_capacity(rules.len());
    for r in rules {
        let process = r.process.trim();
        if !matches!(r.route.as_str(), "zapret" | "vpn" | "direct")
            || process.len() > 512
            || r.process.chars().any(char::is_control)
            || matches!(process, "" | "." | "..")
            || process.ends_with(['/', '\\'])
            || process.contains(['*', '?', '"'])
        {
            return Err(ZhubError::validation(
                "combined_rules",
                "Invalid executable or route",
            ));
        }
        let (kind, normalized) =
            vpn::normalize_rule_process_for_platform(process, cfg!(target_os = "linux"))
                .ok_or_else(|| {
                    ZhubError::validation(
                        "combined_rules",
                        "Use a process name or an absolute path for this OS",
                    )
                })?;
        if kind == "process_name" && process.contains(['/', '\\', ':']) {
            return Err(ZhubError::validation(
                "combined_rules",
                "Relative paths are not supported",
            ));
        }
        if is_protected_process(process) || is_protected_process(&normalized) {
            return Err(ZhubError::validation(
                "combined_rules",
                PROTECTED_PROCESS_ERROR,
            ));
        }
        let key = if cfg!(windows) {
            normalized.replace('/', "\\").to_lowercase()
        } else {
            normalized.clone()
        };
        if !keys.insert(key) {
            return Err(ZhubError::validation(
                "combined_rules",
                "Duplicate executable rule",
            ));
        }
        clean.push(AppRouteRule {
            process: if cfg!(target_os = "linux") {
                normalized
            } else {
                process.into()
            },
            route: r.route,
        });
    }
    Ok(clean)
}

pub(crate) fn normalize_domain_suffix(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.starts_with('[') && value.ends_with(']') {
        return value[1..value.len() - 1]
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_string());
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    catalog::sanitize_hostname(value)
}

pub(crate) fn validate_domain_rules(
    rules: Vec<DomainRouteRule>,
) -> ZhubResult<Vec<DomainRouteRule>> {
    if rules.len() > 4096 {
        return Err(ZhubError::validation("domain_rules", "Too many domain rules"));
    }
    let mut seen = HashSet::new();
    let mut clean = Vec::with_capacity(rules.len());
    for rule in rules {
        let route = rule.route.trim().to_ascii_lowercase();
        let source = rule.source.trim();
        if !matches!(route.as_str(), "zapret" | "vpn" | "direct")
            || source.len() > 64
            || source.chars().any(char::is_control)
        {
            return Err(ZhubError::validation(
                "domain_rules",
                "Invalid domain route or source",
            ));
        }
        let domain_suffix = normalize_domain_suffix(&rule.domain_suffix).ok_or_else(|| {
            ZhubError::validation(
                "domain_rules",
                "Use a domain suffix or a single IP address, without a scheme or path",
            )
        })?;
        if !seen.insert(domain_suffix.clone()) {
            return Err(ZhubError::validation(
                "domain_rules",
                "Duplicate domain rule",
            ));
        }
        clean.push(DomainRouteRule {
            domain_suffix,
            route,
            source: if source.is_empty() {
                "manual".to_string()
            } else {
                source.to_string()
            },
        });
    }
    sort_domain_rules(&mut clean);
    Ok(clean)
}

/// Canonical sort order for `domain_rules`: exact IPs first, then most specific
/// domain suffix (most dots, then longest), then lexicographically. Used by both
/// `validate_domain_rules` and state normalization so rule comparison never spuriously differs.
pub(crate) fn sort_domain_rules(rules: &mut [DomainRouteRule]) {
    let specificity = |rule: &DomainRouteRule| {
        if rule.domain_suffix.parse::<IpAddr>().is_ok() {
            (2usize, usize::MAX, rule.domain_suffix.len())
        } else {
            (
                1usize,
                rule.domain_suffix.matches('.').count(),
                rule.domain_suffix.len(),
            )
        }
    };
    rules.sort_by(|a, b| {
        specificity(b)
            .cmp(&specificity(a))
            .then_with(|| a.domain_suffix.cmp(&b.domain_suffix))
    });
}

/// Domain rules are OS-independent, so backup restore validates them as-is.
pub(crate) fn restore_domain_rules(
    rules: Vec<DomainRouteRule>,
) -> ZhubResult<Vec<DomainRouteRule>> {
    validate_domain_rules(rules)
}

/// An absolute path on a different OS is not an executable name. Never broaden
/// a narrow rule during backup restore. Report omitted paths to the user.
pub(crate) fn restore_rules(
    mut rules: Vec<AppRouteRule>,
    default_route: &str,
) -> ZhubResult<(Vec<AppRouteRule>, usize)> {
    let count = rules.len();
    if count > 4096 {
        return Err(ZhubError::validation("combined_rules", "Too many rules"));
    }
    rules.retain(|rule| {
        let path = rule.process.trim();
        if is_protected_process(path) {
            return false;
        }
        if cfg!(target_os = "linux") {
            !vpn::is_windows_abs_path(path)
        } else {
            !path.starts_with('/')
        }
    });
    let skipped = count - rules.len();
    Ok((validate(rules, default_route)?, skipped))
}

use crate::VpnProfileSecret;
use serde_json::{json, Value};

/// Capture restrictions live only for the lifetime of a combined session.
#[derive(Clone, Debug)]
pub(crate) struct CaptureScope {
    #[cfg(windows)]
    peers: Vec<std::net::IpAddr>,
    #[cfg(windows)]
    bypass: Option<std::sync::Arc<crate::direct_relay::Relay>>,
}

impl CaptureScope {
    #[cfg(windows)]
    pub(crate) fn add_peers(&mut self, extra: impl IntoIterator<Item = std::net::IpAddr>) {
        for ip in extra {
            if !self.peers.contains(&ip) {
                self.peers.push(ip);
            }
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn add_peers(&mut self, _extra: impl IntoIterator<Item = std::net::IpAddr>) {}
}

#[cfg(windows)]
impl CaptureScope {
    // WinDivert's network layer has no process identity. Keep both sides of the
    // TUN and every actual peer out of the strategy's native capture expression.
    pub(crate) fn windows_filter(&self, native: &str) -> String {
        let mut filter = format!("({})", native.trim());
        for ip in [
            "172.29.209.1".parse().unwrap(),
            "fd77:7a68:7562::1".parse().unwrap(),
        ]
        .iter()
        .chain(self.peers.iter())
        {
            let family = if ip.is_ipv4() { "ip" } else { "ipv6" };
            filter.push_str(&format!(
                " and (not {family} or ({family}.SrcAddr != {ip} and {family}.DstAddr != {ip}))"
            ));
        }
        if self.bypass.is_some() {
            filter.push_str(crate::direct_relay::FILTER);
        }
        filter
    }

    async fn for_config(cfg: &mut Value) -> ZhubResult<Self> {
        use std::{collections::BTreeSet, net::IpAddr, time::Duration};
        let hosts: Vec<String> =
            if let Some(peers) = cfg.pointer("/endpoints/0/peers").and_then(Value::as_array) {
                peers
                    .iter()
                    .filter_map(|p| p["address"].as_str().map(str::to_owned))
                    .collect()
            } else {
                cfg.pointer("/outbounds/1/server")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .into_iter()
                    .collect()
            };
        if hosts.is_empty() || hosts.len() > 16 {
            return Err(ZhubError::Config("Expected 1–16 VPN endpoints".into()));
        }
        let mut ips = BTreeSet::new();
        let mut predefined = serde_json::Map::new();
        for host in hosts {
            let host = host.trim_matches(['[', ']']);
            if let Ok(ip) = host.parse::<IpAddr>() {
                ips.insert(ip);
                continue;
            }
            let mut addrs: BTreeSet<IpAddr> = BTreeSet::new();
            if let Ok(Ok(resolved)) = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((host, 0)),
            )
            .await
            {
                addrs.extend(resolved.map(|s| s.ip()).take(8));
            }
            if addrs.is_empty() {
                // When zh-tun is already active, OS lookup_host can stall inside the
                // old tunnel. Query public DNS directly via the physical interface.
                addrs.extend(resolve_host_direct_udp(host).await.into_iter().take(8));
            }
            if addrs.is_empty() {
                if let Some(cached) = cached_peer_ips(host) {
                    addrs.extend(cached);
                }
            } else {
                store_cached_peer_ips(host, &addrs);
            }
            if addrs.is_empty() {
                return Err(ZhubError::Network(
                    "VPN server DNS lookup timed out".into(),
                ));
            }
            ips.extend(&addrs);
            predefined.insert(host.to_owned(), json!(addrs));
        }
        if !predefined.is_empty() {
            // Keep the hostname (TLS/SNI) while pinning DNS to the exact WinDivert exclusions.
            let servers = cfg["dns"]["servers"]
                .as_array_mut()
                .ok_or_else(|| ZhubError::Config("sing-box DNS servers missing".into()))?;
            servers.push(json!({
                "type":"hosts", "tag":"combined-peers", "predefined": predefined
            }));
            if cfg.pointer("/endpoints/0/peers").is_some() {
                cfg["endpoints"][0]["domain_resolver"] = json!("combined-peers");
            } else {
                cfg["outbounds"][1]["domain_resolver"] = json!("combined-peers");
            }
        }
        Ok(Self {
            peers: ips.into_iter().collect(),
            bypass: None,
        })
    }
}

fn peer_ip_cache() -> &'static std::sync::RwLock<std::collections::HashMap<String, Vec<std::net::IpAddr>>> {
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<String, Vec<std::net::IpAddr>>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

pub(crate) fn cached_peer_ips(host: &str) -> Option<Vec<std::net::IpAddr>> {
    let guard = peer_ip_cache().read().ok()?;
    let list = guard.get(&host.to_ascii_lowercase())?;
    if list.is_empty() {
        None
    } else {
        Some(list.clone())
    }
}

pub(crate) fn store_cached_peer_ips(host: &str, ips: &std::collections::BTreeSet<std::net::IpAddr>) {
    if ips.is_empty() {
        return;
    }
    if let Ok(mut guard) = peer_ip_cache().write() {
        guard.insert(host.to_ascii_lowercase(), ips.iter().copied().collect());
    }
}

fn build_dns_a_query(host: &str, tx_id: u16) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Some(pkt)
}

fn parse_dns_a_response(buf: &[u8], expected_tx: u16) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != expected_tx {
        return out;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    let skip_name = |p: &mut usize| -> bool {
        let mut jumps = 0usize;
        while *p < buf.len() && jumps < 64 {
            let b = buf[*p];
            if b == 0 {
                *p += 1;
                return true;
            }
            if (b & 0xC0) == 0xC0 {
                if *p + 2 > buf.len() {
                    return false;
                }
                *p += 2;
                return true;
            }
            let len = b as usize;
            if *p + 1 + len > buf.len() {
                return false;
            }
            *p += 1 + len;
            jumps += 1;
        }
        false
    };
    for _ in 0..qdcount {
        if !skip_name(&mut pos) || pos + 4 > buf.len() {
            return out;
        }
        pos += 4;
    }
    for _ in 0..ancount {
        if !skip_name(&mut pos) || pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )));
        }
        pos += rdlen;
    }
    out
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_physical_default_iface() -> Option<String> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        if iface == "zh-tun" || iface == "lo" || iface.is_empty() {
            continue;
        }
        if cols[1] != "00000000" {
            continue;
        }
        let metric: u32 = cols[6].parse().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, iface)| iface)
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_physical_default_iface_for(ipv6: bool) -> Option<String> {
    if !ipv6 {
        return linux_physical_default_iface();
    }
    let content = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let prefix = cols[1];
        let iface = cols[9];
        if dest != "00000000000000000000000000000000"
            || prefix != "00"
            || iface == "zh-tun"
            || iface == "lo"
            || iface.is_empty()
        {
            continue;
        }
        let metric = u32::from_str_radix(cols[5], 16).unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, iface)| iface)
}

#[cfg(target_os = "linux")]
fn bind_socket_to_linux_iface(sock: &tokio::net::UdpSocket, iface: &str) {
    use std::os::unix::io::AsRawFd;
    if let Ok(c_iface) = std::ffi::CString::new(iface) {
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_iface.as_ptr().cast(),
                (c_iface.as_bytes_with_nul().len()) as libc::socklen_t,
            );
        }
    }
}

pub(crate) async fn resolve_host_direct_udp(host: &str) -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;
    let tx_id: u16 = rand::random();
    let Some(query) = build_dns_a_query(host, tx_id) else {
        return Vec::new();
    };
    let servers = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53),
    ];
    #[cfg(target_os = "linux")]
    let phys_iface = linux_physical_default_iface();
    for server in servers {
        let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        #[cfg(windows)]
        {
            crate::direct_relay::disable_udp_connreset(&sock);
            let _ = crate::direct_relay::pin(&sock, server.ip());
        }
        #[cfg(target_os = "linux")]
        if let Some(ref iface) = phys_iface {
            bind_socket_to_linux_iface(&sock, iface);
        }
        if sock.send_to(&query, server).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
            let ips = parse_dns_a_response(&buf[..n], tx_id);
            if !ips.is_empty() {
                return ips;
            }
        }
    }
    Vec::new()
}

/// Pin the VPN dialer's DNS only. The physical interface is selected by
/// auto_detect_interface/default_interface. A TUN exclusion would also bypass
/// routing for unrelated applications using the same CDN address.
fn apply_pinned_vpn_peers(
    cfg: &mut Value,
    predefined: &serde_json::Map<String, Value>,
) {
    if !predefined.is_empty() {
        let is_endpoint = cfg.pointer("/endpoints/0/peers").is_some();
        let has_resolver = if is_endpoint {
            cfg.pointer("/endpoints/0/domain_resolver").is_some()
        } else {
            cfg.pointer("/outbounds/1/domain_resolver").is_some()
        };
        if !has_resolver {
            let mut inserted = false;
            if let Some(servers) = cfg.pointer_mut("/dns/servers").and_then(Value::as_array_mut) {
                if !servers
                    .iter()
                    .any(|s| s.get("tag").and_then(Value::as_str) == Some("vpn-peers"))
                {
                    servers.push(json!({
                        "type": "hosts",
                        "tag": "vpn-peers",
                        "predefined": predefined,
                    }));
                }
                inserted = true;
            }
            if inserted {
                if is_endpoint {
                    cfg["endpoints"][0]["domain_resolver"] = json!("vpn-peers");
                } else if cfg.pointer("/outbounds/1").is_some() {
                    cfg["outbounds"][1]["domain_resolver"] = json!("vpn-peers");
                }
            }
        }
    }
}

/// When Windows combined mode already pinned `host` inside the `"combined-peers"`
/// hosts DNS server, reuse those exact IPs instead of re-resolving (which could
/// diverge on round-robin / GeoDNS hostnames).
fn existing_combined_peer_ips(cfg: &Value, host: &str) -> Option<Vec<std::net::IpAddr>> {
    let uses_combined = cfg
        .pointer("/endpoints/0/domain_resolver")
        .and_then(Value::as_str)
        == Some("combined-peers")
        || cfg
            .pointer("/outbounds/1/domain_resolver")
            .and_then(Value::as_str)
            == Some("combined-peers");
    if !uses_combined {
        return None;
    }
    let key_norm = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    let servers = cfg.pointer("/dns/servers").and_then(Value::as_array)?;
    let combined = servers
        .iter()
        .find(|s| s.get("tag").and_then(Value::as_str) == Some("combined-peers"))?;
    let predefined = combined.get("predefined").and_then(Value::as_object)?;
    let list = predefined
        .iter()
        .find(|(k, _)| k.trim_end_matches('.').eq_ignore_ascii_case(key_norm))
        .and_then(|(_, v)| v.as_array())?;
    let ips: Vec<std::net::IpAddr> = list
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    (!ips.is_empty()).then_some(ips)
}

/// Best-effort pre-resolution of the VPN server peer(s)
/// before `sing-box` starts its TUN interface.
pub(crate) async fn pin_vpn_peers(cfg: &mut Value) -> Vec<std::net::IpAddr> {
    use std::{collections::BTreeSet, net::IpAddr, time::Duration};
    let hosts: Vec<String> =
        if let Some(peers) = cfg.pointer("/endpoints/0/peers").and_then(Value::as_array) {
            peers
                .iter()
                .filter_map(|p| p["address"].as_str().map(str::to_owned))
                .collect()
        } else {
            cfg.pointer("/outbounds/1/server")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .into_iter()
                .collect()
        };
    if hosts.is_empty() || hosts.len() > 16 {
        return Vec::new();
    }

    let mut all_ips = BTreeSet::new();
    let mut predefined = serde_json::Map::new();
    for raw_host in hosts {
        let host = raw_host.trim().trim_matches(['[', ']']).trim_end_matches('.');
        if host.is_empty() {
            continue;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                all_ips.insert(ip);
            }
            continue;
        }
        if let Some(pinned) = existing_combined_peer_ips(cfg, host) {
            all_ips.extend(pinned);
            continue;
        }
        let mut addrs: BTreeSet<IpAddr> = BTreeSet::new();
        if let Ok(Ok(resolved)) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((host, 0)),
        )
        .await
        {
            addrs.extend(
                resolved
                    .map(|s| s.ip())
                    .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                    .take(8),
            );
        }
        if addrs.is_empty() {
            addrs.extend(
                resolve_host_direct_udp(host)
                    .await
                    .into_iter()
                    .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                    .take(8),
            );
        }
        if addrs.is_empty() {
            if let Some(cached) = cached_peer_ips(host) {
                addrs.extend(cached);
            }
        } else {
            store_cached_peer_ips(host, &addrs);
        }
        if !addrs.is_empty() {
            all_ips.extend(&addrs);
            predefined.insert(host.to_ascii_lowercase(), json!(addrs));
        }
    }

    let peer_ips: Vec<IpAddr> = all_ips.into_iter().collect();
    apply_pinned_vpn_peers(cfg, &predefined);
    peer_ips
}

pub(crate) fn local_profile() -> VpnProfileSecret {
    VpnProfileSecret {
        id: String::new(),
        name: "Zapret".into(),
        kind: "local-split".into(),
        outbound: Some(json!({"type":"direct"})),
        endpoint: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
    }
}

/// A disabled component cannot receive traffic. Explicit direct rules always
/// survive. The fallback moves to the only enabled component if necessary.
pub(crate) fn effective(
    mode: &str,
    fallback: &str,
    rules: &[AppRouteRule],
    domain_rules: &[DomainRouteRule],
) -> (String, Vec<AppRouteRule>, Vec<DomainRouteRule>) {
    let pick = |route: &str| match (mode, route) {
        ("vpn", "zapret") => "vpn".to_string(),
        ("zapret", "vpn") => "zapret".to_string(),
        _ => route.to_string(),
    };
    (
        pick(fallback),
        rules
            .iter()
            .map(|r| AppRouteRule {
                process: r.process.clone(),
                route: pick(&r.route),
            })
            .collect(),
        domain_rules
            .iter()
            .map(|r| DomainRouteRule {
                domain_suffix: r.domain_suffix.clone(),
                route: pick(&r.route),
                source: r.source.clone(),
            })
            .collect(),
    )
}

pub(crate) fn vpn_only(
    profile: &VpnProfileSecret,
    rules: Vec<AppRouteRule>,
    domain_rules: Vec<DomainRouteRule>,
    fallback: &str,
) -> ZhubResult<Value> {
    if profile.kind == "amneziawg" && !domain_rules.is_empty() {
        return Err(ZhubError::validation(
            "combined_profile",
            "Domain routing requires a sing-box profile",
        ));
    }
    let mut routes = validate(rules, fallback)?;
    let domains = validate_domain_rules(domain_rules)?;
    routes.sort_by_key(|r| !r.process.contains(['/', '\\']));
    let mut cfg = vpn::build_singbox_config(profile, &[], None, fallback)?;
    // A killed auto_redirect process leaves nftables intercepting connections
    // after its TUN disappears. Use the same strict TUN routing as combined mode.
    #[cfg(target_os = "linux")]
    if let Some(tun) = cfg["inbounds"][1].as_object_mut() {
        tun.remove("auto_redirect");
    }
    let output = |r: &str| if r == "direct" { "direct" } else { "vpn" };
    add_process_rules(&mut cfg, routes, output);
    add_domain_rules(&mut cfg, domains, output, |r| {
        if r == "direct" {
            "dns-direct"
        } else {
            "dns"
        }
    });
    Ok(cfg)
}

pub(crate) fn process_match(process: String) -> (&'static str, String) {
    // sing-box compares process_name and process_path case-sensitively even on
    // Windows. Match the entire path or just its final component. All user
    // input is escaped, the user cannot provide executable regular expressions.
    #[cfg(windows)]
    let (key, value) = {
        let path = process.replace('/', "\\");
        let prefix = if path.contains('\\') {
            r"(?i)^"
        } else {
            r"(?i)(^|[\\/])"
        };
        (
            "process_path_regex",
            format!("{prefix}{}$", regex::escape(&path)),
        )
    };
    #[cfg(not(windows))]
    let (key, value) = (
        if process.starts_with('/') {
            "process_path"
        } else {
            "process_name"
        },
        process,
    );
    (key, value)
}

fn add_process_rules(
    cfg: &mut Value,
    routes: Vec<AppRouteRule>,
    output: impl Fn(&str) -> &'static str,
) {
    let generated = cfg["route"]["rules"]
        .as_array_mut()
        .expect("sing-box route template");
    for rule in routes {
        let outbound = output(&rule.route);
        let (key, value) = process_match(rule.process);
        generated.push(json!({ (key): [value], "action": "route", "outbound": outbound }));
    }
    cfg["route"]["find_process"] = json!(true);
}

fn is_empty_direct_outbound(cfg: &Value, tag: &str) -> bool {
    cfg["outbounds"]
        .as_array()
        .and_then(|outbounds| outbounds.iter().find(|o| o["tag"] == tag))
        .and_then(|o| o.as_object())
        .is_some_and(|obj| {
            obj.get("type").and_then(Value::as_str) == Some("direct")
                && obj.keys().all(|k| k == "type" || k == "tag")
        })
}

pub(crate) fn ensure_dns_server(cfg: &mut Value, tag: &str, detour: &str) {
    let omit_detour = is_empty_direct_outbound(cfg, detour);
    let servers = cfg["dns"]["servers"]
        .as_array_mut()
        .expect("sing-box DNS template");
    if servers.iter().any(|s| s["tag"] == tag) {
        return;
    }
    let mut entry = json!({
        "type": "udp", "tag": tag, "server": "1.1.1.1"
    });
    if !omit_detour {
        entry["detour"] = json!(detour);
    }
    servers.push(entry);
}

/// Domain rules are appended after process rules, so an explicit process
/// rule always wins. No network restriction is set: TCP, UDP and QUIC all
/// follow the same route wherever sing-box knows the destination domain,
/// and the DNS rule makes resolution itself follow the route.
fn add_domain_rules(
    cfg: &mut Value,
    routes: Vec<DomainRouteRule>,
    output: impl Fn(&str) -> &'static str,
    dns_server: impl Fn(&str) -> &'static str,
) {
    if routes.is_empty() {
        return;
    }
    for rule in &routes {
        match dns_server(&rule.route) {
            "dns-zapret" => ensure_dns_server(cfg, "dns-zapret", "direct"),
            "dns-direct" => {
                let detour = if cfg["outbounds"]
                    .as_array()
                    .is_some_and(|outbounds| outbounds.iter().any(|o| o["tag"] == "bypass"))
                {
                    "bypass"
                } else {
                    "direct"
                };
                ensure_dns_server(cfg, "dns-direct", detour);
            }
            _ => {}
        }
    }
    let generated = cfg["route"]["rules"]
        .as_array_mut()
        .expect("sing-box route template");
    for rule in &routes {
        let outbound = output(&rule.route);
        if let Ok(ip) = rule.domain_suffix.parse::<IpAddr>() {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            generated.push(json!({
                "ip_cidr": [format!("{ip}/{prefix}")],
                "action": "route", "outbound": outbound
            }));
        } else {
            generated.push(json!({
                "domain_suffix": [rule.domain_suffix.clone()],
                "action": "route", "outbound": outbound
            }));
        }
    }
    if cfg["dns"].get("rules").is_none() {
        cfg["dns"]["rules"] = json!([]);
    }
    let dns_rules = cfg["dns"]["rules"]
        .as_array_mut()
        .expect("sing-box DNS template");
    for rule in routes {
        if rule.domain_suffix.parse::<IpAddr>().is_err() {
            dns_rules.push(json!({
                "domain_suffix": [rule.domain_suffix],
                "server": dns_server(&rule.route)
            }));
        }
    }
}

pub(crate) async fn prepare(
    profile: &VpnProfileSecret,
    rules: Vec<AppRouteRule>,
    domain_rules: Vec<DomainRouteRule>,
    default_route: &str,
) -> ZhubResult<(Value, CaptureScope)> {
    if profile.kind == "amneziawg"
        || (profile.outbound.is_none() && profile.endpoint.is_none())
    {
        return Err(ZhubError::validation(
            "combined_profile",
            "Combined mode requires a sing-box profile",
        ));
    }
    let mut routes = validate(rules, default_route)?;
    let domains = validate_domain_rules(domain_rules)?;
    // A precise path wins over the generic process name. Keep LAN and DNS rules first.
    routes.sort_by_key(|r| !r.process.contains(['/', '\\']));
    let output = |route: &str| match route {
        "vpn" => "vpn",
        "direct" => "bypass",
        _ => "direct", // The existing marked outbound belongs to Zapret.
    };
    // Reserve the direct output before starting capture: a later edit must not restart WinWS.
    let mut cfg = vpn::build_singbox_config(profile, &[], None, "direct")?;
    cfg["route"]["final"] = json!(output(default_route));
    cfg["dns"]["final"] = json!(if default_route == "vpn" { "dns" } else { "bootstrap" });
    cfg["outbounds"]
        .as_array_mut()
        .ok_or_else(|| ZhubError::Config("sing-box outbounds missing".into()))?
        .push(json!({"type":"direct", "tag":"bypass"}));
    if let Some(rules_arr) = cfg["route"]["rules"].as_array_mut() {
        for r in rules_arr {
            if is_protected_process_rule(r) {
                r["outbound"] = json!("bypass");
            }
        }
    }
    add_process_rules(&mut cfg, routes, output);

    #[cfg(windows)]
    let scope = {
        let mut scope = if profile.kind == "local-split" {
            CaptureScope {
                peers: vec![],
                bypass: None,
            }
        } else {
            CaptureScope::for_config(&mut cfg).await?
        };
        let (relay, outbound) = crate::direct_relay::start().await?;
        if let Some(last) = cfg["outbounds"].as_array_mut().and_then(|arr| arr.last_mut()) {
            *last = outbound;
        }
        scope.bypass = Some(relay);
        scope
    };
    #[cfg(not(windows))]
    let scope = {
        // auto_redirect reserves its own marks, so use auto_route + strict_route.
        if let Some(tun) = cfg["inbounds"][1].as_object_mut() {
            tun.remove("auto_redirect");
        }
        cfg["outbounds"][0]["routing_mark"] = json!(crate::linux_fw::COMBINED_MARK);
        // Keep LAN/private traffic on the unmarked `bypass` outbound instead of
        // sending it through Zapret's marked NFQUEUE outbound.
        if let Some(rules_arr) = cfg["route"]["rules"].as_array_mut() {
            for r in rules_arr {
                if r.get("ip_is_private").and_then(Value::as_bool) == Some(true)
                    && r.get("outbound").and_then(Value::as_str) == Some("direct")
                {
                    r["outbound"] = json!("bypass");
                }
            }
        }
        CaptureScope {}
    };
    // Add domain DNS rules after platform-specific outbound setup so
    // is_empty_direct_outbound inspects the finalized outbounds.
    add_domain_rules(&mut cfg, domains, output, |r| match r {
        "vpn" => "dns",
        "direct" => "dns-direct",
        _ => "dns-zapret",
    });
    if profile.kind == "local-split" {
        // Routing-only TUN. There is no remote endpoint and no VPN DNS detour.
        if let Some(arr) = cfg["outbounds"].as_array_mut().filter(|a| a.len() > 1) {
            arr.remove(1);
        }
        if let Some(arr) = cfg["inbounds"].as_array_mut().filter(|a| !a.is_empty()) {
            arr.remove(0);
        }
        if let Some(arr) = cfg["route"]["rules"].as_array_mut() {
            arr.retain(|r| {
                !r.get("inbound")
                    .and_then(Value::as_array)
                    .is_some_and(|ib| ib.iter().any(|v| v.as_str() == Some("hub-check")))
            });
        }
        if let Some(arr) = cfg["dns"]["servers"].as_array_mut().filter(|a| !a.is_empty()) {
            arr.remove(0);
        }
        if let Some(rules) = cfg["dns"].get_mut("rules").and_then(Value::as_array_mut) {
            rules.retain(|r| {
                r.get("server").and_then(Value::as_str) != Some("dns")
                    && !r
                        .get("inbound")
                        .and_then(Value::as_array)
                        .is_some_and(|ib| ib.iter().any(|v| v.as_str() == Some("hub-check")))
            });
        }
        cfg["dns"]["final"] = json!("bootstrap");
    }
    Ok((cfg, scope))
}

/// Use a session-specific authenticated listener so probes never inherit
/// application rules, even if the default is VPN or zhub itself has a rule.
pub(crate) fn add_scan_listener(cfg: &mut Value) -> ZhubResult<String> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let password = uuid::Uuid::new_v4().simple().to_string();
    cfg["inbounds"]
        .as_array_mut()
        .ok_or_else(|| ZhubError::Config("sing-box inbounds missing".into()))?
        .push(json!({
            "type":"mixed", "tag":"strategy-check", "listen":"127.0.0.1", "listen_port":port,
            "users":[{"username":"scan","password":password}]
        }));
    cfg["route"]["rules"]
        .as_array_mut()
        .ok_or_else(|| ZhubError::Config("sing-box route rules missing".into()))?
        .insert(
            0,
            json!({
                "inbound":["strategy-check"],"action":"route","outbound":"direct"
            }),
        );
    if cfg["dns"].get("rules").is_none() {
        cfg["dns"]["rules"] = json!([]);
    }
    if let Some(dns_rules) = cfg["dns"]["rules"].as_array_mut() {
        dns_rules.insert(
            0,
            json!({
                "inbound":["strategy-check"],"server":"bootstrap"
            }),
        );
    }
    Ok(format!("http://scan:{password}@127.0.0.1:{port}"))
}

/// Session-specific authenticated proxy inbound for `run_check` / auto-fix probes.
/// Unlike `tun`, traffic entering `route-check` skips the `tun`-scoped ZHub self-bypass
/// rule so service health checks still observe active domain rules and the default route.
pub(crate) fn add_route_check_listener(cfg: &mut Value) -> ZhubResult<String> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let password = uuid::Uuid::new_v4().simple().to_string();
    cfg["inbounds"]
        .as_array_mut()
        .ok_or_else(|| ZhubError::Config("sing-box inbounds missing".into()))?
        .push(json!({
            "type": "mixed",
            "tag": "route-check",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": [{"username": "route", "password": password}]
        }));
    Ok(format!("http://route:{password}@127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(process: &str, route: &str) -> AppRouteRule {
        AppRouteRule {
            process: process.into(),
            route: route.into(),
        }
    }

    fn sample() -> crate::VpnProfileSecret {
        vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab", None).unwrap().0.remove(0)
    }

    fn domain_rule(domain: &str, route: &str) -> crate::DomainRouteRule {
        crate::DomainRouteRule {
            domain_suffix: domain.into(),
            route: route.into(),
            source: "manual".into(),
        }
    }

    #[tokio::test]
    async fn combined_domain_suffix_rules_follow_process_rules_and_dns() {
        let (cfg, _) = prepare(
            &sample(),
            vec![rule("browser", "zapret")],
            vec![domain_rule("*.Example.org.", "vpn")],
            "zapret",
        )
        .await
        .unwrap();
        let routes = cfg["route"]["rules"].as_array().unwrap();
        let (key, value) = process_match("browser".into());
        let process_idx = routes
            .iter()
            .position(|r| r[key][0] == value)
            .unwrap();
        let domain_idx = routes
            .iter()
            .position(|r| r["domain_suffix"][0] == "example.org")
            .unwrap();
        assert!(process_idx < domain_idx, "process rules must win over domain rules");
        assert_eq!(routes[domain_idx]["outbound"], "vpn");
        assert!(cfg["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["domain_suffix"][0] == "example.org" && r["server"] == "dns"));
    }

    #[tokio::test]
    async fn combined_dns_never_detours_to_empty_direct_outbound() {
        let domains = vec![
            domain_rule("zapret.example", "zapret"),
            domain_rule("direct.example", "direct"),
            domain_rule("vpn.example", "vpn"),
        ];
        let (cfg, _guard) = prepare(&sample(), vec![], domains.clone(), "zapret")
            .await
            .unwrap();
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        let dns_zapret = servers.iter().find(|s| s["tag"] == "dns-zapret").unwrap();
        let dns_direct = servers.iter().find(|s| s["tag"] == "dns-direct").unwrap();
        #[cfg(windows)]
        {
            assert!(dns_zapret.get("detour").is_none(), "{dns_zapret}");
            assert_eq!(dns_direct["detour"], "bypass");
        }
        #[cfg(not(windows))]
        {
            assert_eq!(dns_zapret["detour"], "direct");
            assert!(dns_direct.get("detour").is_none(), "{dns_direct}");
        }

        let vpn_cfg = vpn_only(
            &sample(),
            vec![],
            vec![domain_rule("direct.example", "direct")],
            "vpn",
        )
        .unwrap();
        let vpn_dns_direct = vpn_cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .unwrap();
        assert!(vpn_dns_direct.get("detour").is_none(), "{vpn_dns_direct}");

        if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
            for check_cfg in [cfg, vpn_cfg] {
                let tmp = tempfile::tempdir().unwrap();
                let path = tmp.path().join("dns-check.json");
                std::fs::write(&path, check_cfg.to_string()).unwrap();
                let status = std::process::Command::new(&bin)
                    .args(["check", "-c"])
                    .arg(&path)
                    .status()
                    .unwrap();
                assert!(status.success(), "sing-box check failed for {check_cfg}");
            }
        }
    }

    #[tokio::test]
    async fn combined_domain_ip_literals_become_single_address_cidrs() {
        let (cfg, _) = prepare(
            &sample(),
            vec![],
            vec![
                domain_rule("192.0.2.10", "vpn"),
                domain_rule("2001:db8::1", "direct"),
            ],
            "zapret",
        )
        .await
        .unwrap();
        let routes = cfg["route"]["rules"].as_array().unwrap();
        assert!(routes.iter().any(|r| {
            r["ip_cidr"][0] == "192.0.2.10/32" && r["outbound"] == "vpn"
        }));
        assert!(routes.iter().any(|r| {
            r["ip_cidr"][0] == "2001:db8::1/128" && r["outbound"] == "bypass"
        }));
    }

    #[test]
    fn combined_domain_validation_normalizes_punycode_and_rejects_duplicates() {
        let clean = validate_domain_rules(vec![domain_rule("пример.рф", "vpn")]).unwrap();
        assert_eq!(clean[0].domain_suffix, "xn--e1afmkfd.xn--p1ai");
        assert!(validate_domain_rules(vec![
            domain_rule("*.Example.org", "vpn"),
            domain_rule("example.org.", "zapret"),
        ])
        .is_err());
        assert!(validate_domain_rules(vec![domain_rule(
            "https://example.org/path",
            "vpn",
        )])
        .is_err());
    }

    #[test]
    fn combined_domain_effective_routes_follow_enabled_component() {
        let (fallback, processes, domains) = effective(
            "zapret",
            "vpn",
            &[rule("browser", "vpn")],
            &[
                domain_rule("example.org", "vpn"),
                domain_rule("direct.example", "direct"),
            ],
        );
        assert_eq!(fallback, "zapret");
        assert_eq!(processes[0].route, "zapret");
        assert_eq!(domains[0].route, "zapret");
        assert_eq!(domains[1].route, "direct");
    }

    #[tokio::test]
    async fn combined_domain_amneziawg_profile_is_rejected() {
        let mut profile = sample();
        profile.kind = "amneziawg".into();
        let err = prepare(
            &profile,
            vec![],
            vec![domain_rule("example.org", "vpn")],
            "zapret",
        )
        .await
        .unwrap_err();
        assert!(format!("{err}").contains("sing-box"), "{err}");
    }

    #[tokio::test]
    async fn combined_scans_override_vpn_default_and_accept_legacy_chrome() {
        let mut profile = sample();
        profile.outbound.as_mut().unwrap()["tls"]["utls"] =
            json!({"enabled":true,"fingerprint":"hellochrome_auto"});
        let plain = vpn::build_singbox_config(&profile, &[], None, "vpn").unwrap();
        assert_eq!(
            plain["outbounds"][1]["tls"]["utls"]["fingerprint"],
            "chrome"
        );
        let (mut cfg, _) = prepare(&profile, vec![rule("game", "zapret")], vec![], "vpn")
            .await
            .unwrap();
        let proxy = add_scan_listener(&mut cfg).unwrap();
        assert_eq!(cfg["route"]["final"], "vpn");
        assert_eq!(cfg["route"]["rules"][0]["outbound"], "direct");
        assert_eq!(cfg["route"]["rules"][0]["inbound"][0], "strategy-check");
        assert!(proxy.contains(cfg["inbounds"][2]["users"][0]["password"].as_str().unwrap()));
        if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.json");
            std::fs::write(&path, cfg.to_string()).unwrap();
            assert!(std::process::Command::new(bin)
                .args(["check", "-c"])
                .arg(path)
                .status()
                .unwrap()
                .success());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn combined_vpn_only_avoids_persistent_redirects() {
        let config = vpn_only(&sample(), vec![], vec![], "vpn").unwrap();
        let tun = &config["inbounds"][1];
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["strict_route"], true);
        assert!(tun.get("auto_redirect").is_none());
    }

    #[tokio::test]
    async fn combined_direct_is_distinct_from_marked_and_remote_outputs() {
        let (cfg, _guard) = prepare(
            &sample(),
            vec![rule("browser", "vpn"), rule("chat", "zapret")],
            vec![],
            "direct",
        )
        .await
        .unwrap();
        assert_eq!(cfg["route"]["final"], "bypass");
        assert_eq!(cfg["outbounds"][2]["tag"], "bypass");
        assert!(cfg["outbounds"][2].get("routing_mark").is_none());
        #[cfg(windows)]
        assert_eq!(cfg["outbounds"][2]["type"], "socks");
        let (local, _local_guard) =
            prepare(&local_profile(), vec![rule("browser", "direct")], vec![], "zapret")
                .await
                .unwrap();
        assert!(!local.to_string().contains("\"vpn\""));
        for config in [cfg, local] {
            if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
                let tmp = tempfile::tempdir().unwrap();
                let file = tmp.path().join("test.json");
                std::fs::write(&file, config.to_string()).unwrap();
                assert!(std::process::Command::new(bin)
                    .arg("check")
                    .arg("-c")
                    .arg(file)
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }

    #[tokio::test]
    async fn combined_config_separates_processes_and_prioritizes_paths() {
        let path = if cfg!(windows) {
            r"C:\Apps\browser.exe"
        } else {
            "/opt/browser"
        };
        let rules = vec![rule("browser.exe", "vpn"), rule(path, "zapret")];
        let (cfg, scope) = prepare(&sample(), rules, vec![], "zapret").await.unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        let routes = cfg["route"]["rules"].as_array().unwrap();
        #[cfg(windows)]
        let (path_idx, name_idx) = {
            let indices = routes
                .iter()
                .enumerate()
                .filter(|(_, r)| !is_protected_process_rule(r))
                .filter_map(|(i, r)| r["process_path_regex"][0].as_str().map(|p| (i, p)))
                .collect::<Vec<_>>();
            assert_eq!(indices.len(), 2);
            let path_matcher = regex::Regex::new(indices[0].1).unwrap();
            let name_matcher = regex::Regex::new(indices[1].1).unwrap();
            assert!(
                path_matcher.is_match(&path.to_uppercase())
                    && name_matcher.is_match(&path.to_uppercase())
            );
            assert!(name_matcher.is_match(r"C:\Other\browser.exe"));
            assert!(!path_matcher.is_match(r"C:\Other\browser.exe"));
            assert!(!name_matcher.is_match(r"C:\Apps\BadBrowser.exe"));
            assert!(!name_matcher.is_match(r"C:\Apps\browserXexe"));
            (indices[0].0, indices[1].0)
        };
        #[cfg(not(windows))]
        let path_idx = routes
            .iter()
            .position(|v| v["process_path"][0] == path)
            .unwrap();
        #[cfg(not(windows))]
        let name_idx = routes
            .iter()
            .position(|v| !is_protected_process_rule(v) && v["process_name"].is_array())
            .unwrap();
        assert!(path_idx < name_idx);
        assert_eq!(routes[path_idx]["outbound"], "direct");
        assert_eq!(routes[name_idx]["outbound"], "vpn");
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "vpn");
        assert_eq!(cfg["inbounds"][1]["strict_route"], true);
        #[cfg(windows)]
        {
            let f = scope.windows_filter("outbound or inbound");
            assert!(
                f.contains("192.0.2.1")
                    && f.contains("172.29.209.1")
                    && f.contains("fd77:7a68:7562::1")
            );
            assert!(f.contains("(outbound or inbound)"));
            // WinDivert's grammar can negate a field, but cannot negate a group.
            assert!(!f.contains("not ("));
            assert!(f.contains("not ip or (ip.SrcAddr != 172.29.209.1"));
        }
        #[cfg(target_os = "linux")]
        {
            let _ = scope;
            assert_eq!(cfg["outbounds"][0]["routing_mark"], 0x20000000);
            assert_ne!(cfg["inbounds"][1]["auto_redirect"], true);
        }
        let (reverse, _) = prepare(&sample(), vec![rule("chat", "zapret")], vec![], "vpn")
            .await
            .unwrap();
        assert_eq!(reverse["route"]["final"], "vpn");
        assert_eq!(
            reverse["route"]["rules"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["outbound"],
            "direct"
        );
        if let Ok(bin) = std::env::var("ZHUB_TEST_SING_BOX") {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("check.json");
            for config in [cfg, reverse] {
                std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
                assert!(std::process::Command::new(&bin)
                    .arg("check")
                    .arg("-c")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }

    #[tokio::test]
    async fn combined_supports_default_only_and_rejects_external_clients() {
        let mut profile = sample();
        assert!(prepare(&profile, vec![], vec![], "zapret").await.is_ok());
        assert!(prepare(&profile, vec![rule("chat", "vpn")], vec![], "vpn")
            .await
            .is_ok());
        profile.kind = "amneziawg".into();
        assert!(prepare(&profile, vec![rule("chat", "vpn")], vec![], "zapret")
            .await
            .is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn combined_pins_only_the_peer_and_preserves_tls_and_default_dns() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let key = STANDARD.encode([7u8; 32]);
        let wg = format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = localhost:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n");
        let vless = "vless://11111111-2222-3333-4444-555555555555@localhost:443?security=tls&sni=example.com#Lab";
        for input in [vless, &wg] {
            let profile = vpn::import_profiles_report(input, None)
                .unwrap()
                .0
                .remove(0);
            let (cfg, scope) = prepare(&profile, vec![rule("browser.exe", "vpn")], vec![], "zapret")
                .await
                .unwrap();
            assert!(scope.peers.iter().any(|ip| ip.is_loopback()));
            assert!(cfg["dns"]["servers"][2]["predefined"]["localhost"].is_array());
            assert_eq!(cfg["route"]["default_domain_resolver"], "bootstrap");
            if profile.kind == "wireguard" {
                assert_eq!(cfg["endpoints"][0]["domain_resolver"], "combined-peers");
            } else {
                assert_eq!(cfg["outbounds"][1]["domain_resolver"], "combined-peers");
                assert_eq!(cfg["outbounds"][1]["tls"]["server_name"], "example.com");
            }
            if let Ok(bin) = std::env::var("ZHUB_TEST_SING_BOX") {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("check.json");
                std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
                assert!(std::process::Command::new(bin)
                    .arg("check")
                    .arg("-c")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }

    // Opt in with ZHUB_TEST_SING_BOX. Only localhost listeners are used.
    // Replace both egress transports with TCP recorders and the TUN with
    // a local proxy, preserving the actual generated process rules.
    #[tokio::test]
    async fn combined_loopback_routes_two_processes() {
        use std::{
            io::Write,
            net::{TcpListener, TcpStream},
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };

        let Ok(bin) = std::env::var("ZHUB_TEST_SING_BOX") else {
            return;
        };
        struct Guard(Child);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let vpn = bind();
        let direct = bind();
        let port = |listener: &TcpListener| listener.local_addr().unwrap().port();
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap();
        let path = exe.to_str().unwrap().trim_start_matches(r"\\?\");
        for (fallback, rules, expected) in [
            ("zapret", vec![rule(name, "vpn")], "vpn"),
            #[cfg(windows)]
            ("zapret", vec![rule(&name.to_uppercase(), "vpn")], "vpn"),
            ("vpn", vec![rule(name, "zapret")], "direct"),
            (
                "zapret",
                vec![
                    rule(name, "vpn"),
                    rule(
                        &if cfg!(windows) {
                            path.to_uppercase()
                        } else {
                            path.to_owned()
                        },
                        "zapret",
                    ),
                ],
                "direct",
            ),
        ] {
            let (mut cfg, _) = prepare(&sample(), rules, vec![], fallback).await.unwrap();
            let local = bind().local_addr().unwrap();
            cfg["inbounds"] = json!([{"type":"mixed","tag":"app-test","listen":"127.0.0.1","listen_port":local.port()}]);
            cfg["outbounds"] = json!([
                {"type":"socks","tag":"direct","server":"127.0.0.1","server_port":port(&direct)},
                {"type":"socks","tag":"vpn","server":"127.0.0.1","server_port":port(&vpn)},
                {"type":"direct","tag":"bypass"}
            ]);
            cfg["route"]
                .as_object_mut()
                .unwrap()
                .remove("auto_detect_interface");
            cfg["route"]["rules"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r.get("inbound").is_none()); // no hub-check / tun inbounds in loopback test
            cfg["log"]["level"] = json!("fatal"); // local recorders intentionally close after accept
            cfg["dns"] = json!({"servers":[{"type":"hosts","tag":"bootstrap","path":[]}]});
            let mut child = Guard(
                Command::new(&bin)
                    .args(["run", "-c", "stdin"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            child
                .0
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&cfg).unwrap())
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut client = loop {
                if let Ok(stream) = TcpStream::connect_timeout(&local, Duration::from_millis(150)) {
                    break stream;
                }
                assert!(
                    Instant::now() < deadline && child.0.try_wait().unwrap().is_none(),
                    "local proxy failed to start"
                );
                std::thread::sleep(Duration::from_millis(25));
            };
            let route = || {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    for (name, listener) in [("direct", &direct), ("vpn", &vpn)] {
                        listener.set_nonblocking(true).unwrap();
                        if listener.accept().is_ok() {
                            return name;
                        }
                    }
                    assert!(
                        Instant::now() < deadline,
                        "proxy did not connect to either recorder"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            };
            client.write_all(b"GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\nConnection: close\r\n\r\n").unwrap();
            assert_eq!(route(), expected, "named client, fallback={fallback}");
            drop(client);
            let mut other = Guard(
                Command::new("curl")
                    .args([
                        "--disable",
                        "--max-time",
                        "4",
                        "--noproxy",
                        "",
                        "--proxy",
                        &format!("http://{local}"),
                        "http://192.0.2.1/",
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            assert_eq!(
                route(),
                if fallback == "vpn" { "vpn" } else { "direct" },
                "unlisted client"
            );
            let _ = other.0.wait();
        }
    }

    #[test]
    fn linux_rules_queue_only_marked_direct_connections_both_ways() {
        use crate::linux_fw::*;
        let spec = LinuxFirewallSpec {
            combined: true,
            ..Default::default()
        };
        let nft = render_nftables_script(&spec).unwrap();
        assert!(
            nft.find("meta mark and 0x20000000 == 0 accept").unwrap() < nft.find("queue num").unwrap()
        );
        assert!(nft.contains("ct mark set ct mark or 0x20000000"));
        assert!(nft.contains("ct mark and 0x20000000 == 0 accept"));
        let ipt: Vec<String> = render_iptables_commands(&spec)
            .unwrap()
            .into_iter()
            .map(|args| args.join(" "))
            .collect();
        assert!(ipt
            .iter()
            .any(|c| c.contains("mark ! --mark 0x20000000/0x20000000 -j RETURN")));
        assert!(ipt
            .iter()
            .any(|c| c.contains("CONNMARK --or-mark 0x20000000")));
        assert!(ipt
            .iter()
            .any(|c| c.contains("connmark ! --mark 0x20000000/0x20000000 -j RETURN")));
        assert!(render_nftables_script(&LinuxFirewallSpec {
            combined: true,
            fwmark: COMBINED_MARK,
            ..Default::default()
        })
        .is_err());
        assert!(!render_nftables_script(&LinuxFirewallSpec::default())
            .unwrap()
            .contains("0x20000000"));
    }

    #[test]
    fn hysteria2_pins_dns_without_bypassing_other_apps_on_shared_ips() {
        let profile = VpnProfileSecret {
            id: "hy2-pl".to_string(),
            name: "Poland Hy2".to_string(),
            kind: "hysteria2".to_string(),
            outbound: Some(json!({
                "type": "hysteria2",
                "server": "pl.hy2.example.com",
                "server_port": 443,
                "password": "secret",
                "tls": { "enabled": true, "server_name": "pl.hy2.example.com" }
            })),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: None,
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };
        let mut cfg = vpn_only(&profile, vec![], vec![], "vpn").unwrap();
        let mut predefined = serde_json::Map::new();
        predefined.insert("pl.hy2.example.com".to_string(), json!(["198.51.100.42"]));
        apply_pinned_vpn_peers(&mut cfg, &predefined);

        assert!(cfg.pointer("/inbounds/1/route_exclude_address").is_none());
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
        assert_eq!(cfg["outbounds"][1]["domain_resolver"], "vpn-peers");
        let hosts_srv = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "vpn-peers")
            .expect("vpn-peers hosts server");
        assert_eq!(hosts_srv["predefined"]["pl.hy2.example.com"], json!(["198.51.100.42"]));

        if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("hy2-pinned.json");
            std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            assert!(
                std::process::Command::new(bin)
                    .args(["check", "-c"])
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success(),
                "sing-box check failed for pinned hysteria2 config"
            );
        }
    }

    #[tokio::test]
    async fn pin_vpn_peers_reuses_combined_peers_without_reresolving() {
        let profile = VpnProfileSecret {
            id: "hy2-comb".to_string(),
            name: "Combined Hy2".to_string(),
            kind: "hysteria2".to_string(),
            outbound: Some(json!({
                "type": "hysteria2",
                "server": "nonexistent.invalid",
                "server_port": 443,
                "password": "secret",
                "domain_resolver": "combined-peers",
                "tls": { "enabled": true, "server_name": "nonexistent.invalid" }
            })),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: None,
            awg_junk: None,
            dns_server: None,
            warp_routing: None,
        };
        let mut cfg = vpn_only(&profile, vec![], vec![], "vpn").unwrap();
        cfg["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type": "hosts",
                "tag": "combined-peers",
                "predefined": {
                    "nonexistent.invalid": ["203.0.113.77"]
                }
            }));

        let pinned_ips = pin_vpn_peers(&mut cfg).await;
        assert_eq!(
            pinned_ips,
            vec!["203.0.113.77".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(cfg.pointer("/inbounds/1/route_exclude_address").is_none());
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
        assert_eq!(cfg["outbounds"][1]["domain_resolver"], "combined-peers");
    }

    #[test]
    fn domain_rules_sort_order_matches_state_normalization() {
        let input = vec![
            domain_rule("example.org", "vpn"),
            domain_rule("sub.example.org", "direct"),
            domain_rule("198.51.100.1", "zapret"),
        ];
        let validated = validate_domain_rules(input.clone()).unwrap();
        let mut sorted = input;
        sort_domain_rules(&mut sorted);
        assert_eq!(validated, sorted);
        assert_eq!(validated[0].domain_suffix, "198.51.100.1");
        assert_eq!(validated[1].domain_suffix, "sub.example.org");
        assert_eq!(validated[2].domain_suffix, "example.org");
    }

    #[test]
    fn validate_rejects_protected_zhub_processes_and_paths() {
        let forbidden = [
            "zhub",
            "zhub.exe",
            "ZHUB.EXE",
            "zhub-daemon",
            "zhub-daemon.exe",
            "sing-box",
            "sing-box.exe",
            "winws",
            "winws.exe",
            "winws2",
            "winws2.exe",
            "nfqws",
            "nfqws2",
        ];
        for proc_name in forbidden {
            for route in ["vpn", "zapret", "direct"] {
                let err = validate(vec![rule(proc_name, route)], "zapret").unwrap_err();
                assert!(
                    err.to_string().contains("ZHub internal processes"),
                    "expected protected process error for {proc_name} ({route}), got: {err}"
                );
            }
        }
        let abs_forbidden = if cfg!(windows) {
            vec![
                r"C:\Program Files\ZHub\zhub.exe",
                r"C:\Users\Admin\AppData\Local\zhub\bin\sing-box.exe",
                r"C:\ProgramData\zhub\winws2.exe",
            ]
        } else {
            vec![
                "/usr/bin/zhub",
                "/usr/local/bin/zhub-daemon",
                "/var/lib/zhub/bin/sing-box",
                "/opt/zapret/nfqws2",
            ]
        };
        for path in abs_forbidden {
            let err = validate(vec![rule(path, "vpn")], "zapret").unwrap_err();
            assert!(
                err.to_string().contains("ZHub internal processes"),
                "expected protected path error for {path}, got: {err}"
            );
        }
        assert!(validate(vec![rule("firefox", "vpn"), rule("zhub-helper.exe", "direct")], "zapret").is_ok());
    }

    #[test]
    fn restore_rules_skips_protected_processes_without_failing() {
        let (clean, skipped) = restore_rules(
            vec![
                rule("zhub.exe", "vpn"),
                rule("sing-box", "vpn"),
                rule("firefox", "vpn"),
            ],
            "zapret",
        )
        .unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0].process, "firefox");
    }

    #[tokio::test]
    async fn protected_processes_always_route_direct_or_bypass_and_use_bootstrap_dns() {
        let vpn_cfg = vpn_only(&sample(), vec![], vec![], "vpn").unwrap();
        let vpn_rules = vpn_cfg["route"]["rules"].as_array().unwrap();
        let sniff_idx = vpn_rules.iter().position(|r| r["action"] == "sniff").unwrap();
        let hijack_idx = vpn_rules.iter().position(|r| r["action"] == "hijack-dns").unwrap();
        let prot_idx = vpn_rules.iter().position(is_protected_process_rule).unwrap();
        let priv_idx = vpn_rules.iter().position(|r| r["ip_is_private"] == true).unwrap();
        assert!(sniff_idx < hijack_idx && hijack_idx < prot_idx && prot_idx < priv_idx);
        assert_eq!(vpn_rules[prot_idx]["outbound"], "direct");
        assert_eq!(vpn_rules[prot_idx]["inbound"], json!(["tun"]));
        assert_eq!(vpn_cfg["route"]["find_process"], true);
        let vpn_dns = vpn_cfg["dns"]["rules"].as_array().unwrap();
        let prot_dns = vpn_dns.iter().find(|r| is_protected_process_rule(r)).expect("protected dns rule");
        assert_eq!(prot_dns["server"], "bootstrap");

        {
            let pat = vpn_rules[prot_idx]["process_path_regex"][0].as_str().unwrap();
            assert_eq!(prot_dns["process_path_regex"][0], pat);
            let re = regex::Regex::new(pat).unwrap();
            for name in PROTECTED_PROCESSES {
                for file in [format!("/usr/bin/{name}"), format!("/opt/{}.EXE", name.to_uppercase())] {
                    assert!(is_protected_process(&file) && re.is_match(&file));
                }
            }
            assert!(re.is_match("/opt/ZHub/ZHub"));
            for m in [
                "zhub.exe",
                "ZHUB.EXE",
                r"C:\Program Files\ZHub\zhub.exe",
                r"C:\Program Files\ZHub\zhub-daemon.exe",
                r"C:\Users\Admin\AppData\Local\zhub\bin\sing-box.exe",
                r"C:\zapret\winws.exe",
                r"C:\zapret\winws2.exe",
                "nfqws",
                "nfqws2",
            ] {
                assert!(re.is_match(m), "protected regex must match {m}");
            }
            for non in [r"C:\Apps\firefox.exe", r"C:\Apps\zhub-helper.exe", r"C:\Apps\myzhub.exe"] {
                assert!(!re.is_match(non), "protected regex must not match {non}");
            }
        }

        for (profile, label) in [(sample(), "combined"), (local_profile(), "local-split")] {
            let (mut cfg, _scope) = prepare(&profile, vec![], vec![], "vpn").await.unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let prot = rules.iter().find(|r| is_protected_process_rule(r)).expect(label);
            assert_eq!(prot["outbound"], "bypass", "mode={label}");
            let dns = cfg["dns"]["rules"].as_array().unwrap();
            let prot_dns = dns.iter().find(|r| is_protected_process_rule(r)).expect(label);
            assert_eq!(prot_dns["server"], "bootstrap", "mode={label}");

            let route_proxy = add_route_check_listener(&mut cfg).unwrap();
            assert!(route_proxy.starts_with("http://route:"));
            assert!(cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ib| ib["tag"] == "route-check"));
        }
    }
}
