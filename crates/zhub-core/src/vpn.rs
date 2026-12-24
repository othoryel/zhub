use crate::error::{ZhubError, ZhubResult};
pub use crate::types::{display_host_for_url, subscription_id_for_url};
use crate::types::{AppRouteRule, SubscriptionMeta, VpnProfileSecret};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use futures_util::StreamExt;
use ipnet::IpNet;
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use reqwest::redirect::Policy;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const BACKUP_MAGIC: &[u8; 8] = b"ZHUBBK1\0";
const MAX_BACKUP_SIZE: usize = 1_048_576;
const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const HEADER_SIZE: usize = 8 + SALT_SIZE + NONCE_SIZE;
const PASSWORD_MIN_LENGTH: usize = 12;

const MAX_PROFILES: usize = 1000;

// Limit one input document, never the existing store or independent sources.
fn check_document_count(entries: usize) -> ZhubResult<()> {
    if entries > MAX_PROFILES {
        return Err(ZhubError::validation(
            "import.limit",
            format!("Document exceeds the limit of {MAX_PROFILES} entries; nothing from this document was imported"),
        ));
    }
    Ok(())
}

fn is_document_count_error(err: &ZhubError) -> bool {
    matches!(err, ZhubError::Validation { field, .. } if field == "import.limit")
}

fn push_document_entry<T>(entries: &mut Vec<T>, entry: T) -> ZhubResult<()> {
    check_document_count(entries.len() + 1)?;
    entries.push(entry);
    Ok(())
}
const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
// The GUI accepts up to 16 MiB of file bytes. UTF-16 BMP text can expand
// by 3/2 on its way to these UTF-8 entry points.
const MAX_IMPORT_TEXT_BYTES: usize = MAX_SUBSCRIPTION_BYTES * 3 / 2;

fn check_import_text_size(text: &str) -> ZhubResult<()> {
    if text.len() > MAX_IMPORT_TEXT_BYTES {
        return Err(ZhubError::validation("import", "normalized import text exceeds 24 MiB"));
    }
    Ok(())
}

const MAX_REDIRECTS: usize = 5;
const SUBSCRIPTION_TIMEOUT_SECS: u64 = 15;

static OVPN_ALLOWED: &[&str] = &[
    "client",
    "dev",
    "dev-type",
    "proto",
    "remote",
    "remote-random",
    "resolv-retry",
    "nobind",
    "persist-key",
    "persist-tun",
    "remote-cert-tls",
    "verify-x509-name",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "auth",
    "auth-nocache",
    "auth-user-pass",
    "verb",
    "mute",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "tls-client",
    "tls-version-min",
    "tls-cipher",
    "tls-ciphersuites",
    "key-direction",
    "reneg-sec",
    "explicit-exit-notify",
    "tun-mtu",
    "mssfix",
    "sndbuf",
    "rcvbuf",
    "ping",
    "ping-restart",
    "pull",
    "route",
    "route-ipv6",
    "redirect-gateway",
    "dhcp-option",
    "ignore-unknown-option",
];

static OVPN_DROPPED: &[&str] = &["ignore-unknown-option"];

static OVPN_INLINE_BLOCKS: &[&str] = &[
    "<ca>",
    "<cert>",
    "<key>",
    "<tls-auth>",
    "<tls-crypt>",
    "<tls-crypt-v2>",
    "<auth-user-pass>",
];

static OVPN_DETECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*(?:client|remote\s)").expect("valid ovpn detect regex"));
static OVPN_REMOTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^remote\s+").expect("valid ovpn remote regex"));
static OVPN_AUTH_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^auth-user-pass[ \t]*$").expect("valid ovpn auth regex"));
static SCHEME_START_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^\s*(?:vless|vmess|trojan|ss|hysteria2|hy2|hysteria|tuic|anytls|wireguard|wg|awg|vpn|socks|socks5|socks4|socks4a|ssh)://",
    )
    .expect("valid scheme regex")
});

fn decode64_bytes(text: &str) -> ZhubResult<Vec<u8>> {
    let clean: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let unpadded = clean.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(unpadded)
        .or_else(|_| STANDARD_NO_PAD.decode(unpadded))
        .or_else(|_| URL_SAFE.decode(&clean))
        .or_else(|_| STANDARD.decode(&clean))
        .map_err(|e| ZhubError::validation("base64", format!("invalid base64: {e}")))
}

fn decode64(text: &str) -> ZhubResult<String> {
    let bytes = decode64_bytes(text)?;
    String::from_utf8(bytes)
        .map_err(|e| ZhubError::validation("base64", format!("invalid UTF-8 in base64: {e}")))
}

fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(h), Some(l)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                bytes.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn truncate_name(name: &str) -> String {
    name.chars().take(100).collect()
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_insecure_flag(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

fn json_value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn apply_transport(out: &mut Map<String, Value>, q: &HashMap<String, String>) -> ZhubResult<()> {
    let kind = q
        .get("type")
        .or_else(|| q.get("net"))
        .map(|s| s.as_str())
        .unwrap_or("tcp");
    match kind {
        "tcp" | "raw" | "none" | "" => Ok(()),
        "ws" => {
            let mut transport = Map::new();
            transport.insert("type".to_string(), json!("ws"));
            transport.insert(
                "path".to_string(),
                json!(q.get("path").map(|s| s.as_str()).unwrap_or("/")),
            );
            if let Some(host) = q.get("host") {
                if !host.is_empty() {
                    transport.insert("headers".to_string(), json!({ "Host": host }));
                }
            }
            out.insert("transport".to_string(), Value::Object(transport));
            Ok(())
        }
        "grpc" => {
            let service_name = q
                .get("serviceName")
                .or_else(|| q.get("path"))
                .map(|s| s.as_str())
                .unwrap_or("");
            out.insert(
                "transport".to_string(),
                json!({ "type": "grpc", "service_name": service_name }),
            );
            Ok(())
        }
        "httpupgrade" => {
            let path = q.get("path").map(|s| s.as_str()).unwrap_or("/");
            let host = q.get("host").map(|s| s.as_str()).unwrap_or("");
            out.insert(
                "transport".to_string(),
                json!({ "type": "httpupgrade", "path": path, "host": host }),
            );
            Ok(())
        }
        other => Err(ZhubError::validation(
            "transport",
            format!("unsupported transport {other:?}; expected tcp/ws/grpc/httpupgrade"),
        )),
    }
}

fn q_get<'a>(q: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(val) = q.get(key) {
            if !val.is_empty() {
                return Some(val.as_str());
            }
        }
    }
    for &key in keys {
        for (k, v) in q {
            if k.eq_ignore_ascii_case(key) && !v.is_empty() {
                return Some(v.as_str());
            }
        }
    }
    None
}

fn is_http_proxy_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return false;
    }
    let Ok(u) = Url::parse(trimmed) else {
        return false;
    };
    if u.host_str().map(|s| s.is_empty()).unwrap_or(true) {
        return false;
    }
    // Require explicit credentials (`user:pass@` or `user@`) and root/empty path
    // so HTTPS subscription URLs are NEVER confused with HTTP proxy nodes.
    let path_ok = u.path().is_empty() || u.path() == "/";
    !u.username().is_empty() && path_ok
}

fn starts_with_node_link(text: &str) -> bool {
    SCHEME_START_RE.is_match(text) || text.lines().any(|l| is_http_proxy_uri(l.trim()))
}

fn parse_mbps_u32(raw: &str) -> Option<u32> {
    let cleaned = raw
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches("mbps")
        .trim_end_matches("mb/s")
        .trim_end_matches('m')
        .trim()
        .to_string();
    if let Ok(v) = cleaned.parse::<u32>() {
        return (v > 0).then_some(v);
    }
    if let Ok(f) = cleaned.parse::<f64>() {
        if f.is_finite() && f >= 1.0 && f <= u32::MAX as f64 {
            return Some(f.round() as u32);
        }
    }
    None
}

fn validate_and_normalize_ss_plugin(
    plugin_raw: &str,
    opts_raw: Option<&str>,
) -> ZhubResult<(String, Option<String>)> {
    let name = plugin_raw.trim();
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ZhubError::Security(format!(
            "unsafe Shadowsocks plugin name: {name:?}"
        )));
    }

    let normalized = match name.to_ascii_lowercase().as_str() {
        "obfs-local" | "simple-obfs" | "obfs" => "obfs-local",
        "v2ray-plugin" => "v2ray-plugin",
        _ => {
            return Err(ZhubError::Security(format!(
                "Shadowsocks plugin '{name}' is not allowed (supported: obfs-local, simple-obfs, v2ray-plugin)"
            )));
        }
    };

    let clean_opts = match opts_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(opts) => {
            if opts.len() > 1024 || opts.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(ZhubError::Security(
                    "invalid Shadowsocks plugin_opts".to_string(),
                ));
            }
            for token in opts.split(';') {
                let tok = token.trim();
                if tok.is_empty() {
                    continue;
                }
                let (k_raw, v_opt) = match tok.split_once('=') {
                    Some((k, v)) => (k.trim(), Some(v.trim())),
                    None => (tok, None),
                };
                let k = k_raw.to_ascii_lowercase();
                if matches!(k.as_str(), "insecure" | "skip-cert-verify" | "allowinsecure") {
                    let disabled = v_opt
                        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"))
                        .unwrap_or(false);
                    if !disabled {
                        return Err(ZhubError::Security(
                            "Shadowsocks plugin disables TLS certificate verification".to_string(),
                        ));
                    }
                }
                if matches!(
                    k.as_str(),
                    "cert" | "key" | "certificate" | "private-key" | "config" | "log"
                ) || k.ends_with("_path")
                    || k.ends_with("-path")
                {
                    return Err(ZhubError::Security(format!(
                        "Shadowsocks plugin option '{k_raw}' referencing local files is not allowed"
                    )));
                }
            }
            Some(opts.to_string())
        }
        None => None,
    };

    Ok((normalized.to_string(), clean_opts))
}

fn parse_reserved_bytes(raw: &str) -> ZhubResult<Vec<u8>> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(',') {
        let mut out = Vec::new();
        for part in trimmed.split(',') {
            let b = part
                .trim()
                .parse::<u8>()
                .map_err(|_| ZhubError::validation("wireguard.reserved", "invalid reserved byte"))?;
            out.push(b);
        }
        if out.len() == 3 {
            return Ok(out);
        }
        return Err(ZhubError::validation(
            "wireguard.reserved",
            "reserved must contain exactly 3 bytes",
        ));
    }
    let decoded = decode64_bytes(trimmed)
        .map_err(|_| ZhubError::validation("wireguard.reserved", "invalid reserved base64"))?;
    if decoded.len() == 3 {
        return Ok(decoded);
    }
    Err(ZhubError::validation(
        "wireguard.reserved",
        "reserved must decode to exactly 3 bytes",
    ))
}

fn sanitize_and_reject_path_fields(val: &mut Value) -> ZhubResult<()> {
    match val {
        Value::Object(map) => {
            let mut empty_path_keys = Vec::new();
            for (k, v) in map.iter_mut() {
                if k.to_ascii_lowercase().ends_with("_path") {
                    let is_empty = match v {
                        Value::Null => true,
                        Value::String(s) => s.trim().is_empty(),
                        _ => false,
                    };
                    if is_empty {
                        empty_path_keys.push(k.clone());
                    } else {
                        return Err(ZhubError::Security(format!(
                            "local file path field '{k}' is not allowed in imported VPN config"
                        )));
                    }
                } else {
                    sanitize_and_reject_path_fields(v)?;
                }
            }
            for k in empty_path_keys {
                map.remove(&k);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                sanitize_and_reject_path_fields(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// URI route/address policy cannot use q_get's optional-value filtering:
/// an explicitly empty field must not turn into an omitted/default policy.
/// Read every spelling before the query is collapsed into a map.
fn wg_uri_policy_value(u: &Url, aliases: &[&str], field: &str) -> ZhubResult<Option<String>> {
    let mut selected: Option<String> = None;
    for (name, value) in u.query_pairs() {
        if !aliases.iter().any(|key| name.eq_ignore_ascii_case(key)) {
            continue;
        }
        if value.contains(['\r', '\n']) {
            return Err(ZhubError::validation(field, "URI policy must be a single line"));
        }
        let value = value.trim();
        if value.is_empty() {
            return Err(ZhubError::validation(field, "explicit URI policy is empty"));
        }
        if selected.as_deref().is_some_and(|previous| previous != value) {
            return Err(ZhubError::validation(field, "conflicting URI policy values"));
        }
        selected = Some(value.to_owned());
    }
    Ok(selected)
}

fn parse_wireguard_uri(
    u: &Url,
    q: &HashMap<String, String>,
    frag_name: &str,
) -> ZhubResult<VpnProfileSecret> {
    let host_raw = u
        .host_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::validation("wireguard", "missing server host"))?;
    let ep_host = strip_ipv6_brackets(host_raw).to_string();
    let ep_port = u
        .port()
        .filter(|&p| p > 0)
        .ok_or_else(|| ZhubError::validation("wireguard", "missing server port"))?;

    let priv_raw = if !u.username().is_empty() {
        percent_decode(u.username())
    } else {
        q_get(q, &["privatekey", "private_key", "secretkey"])
            .ok_or_else(|| ZhubError::validation("wireguard", "missing private key"))?
            .to_string()
    };
    let priv_key = priv_raw
        .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
        .replace(' ', "+");
    validate_wg_key(&priv_key, "wireguard.private_key")?;

    let pub_key = q_get(q, &["publickey", "public_key", "peer_public_key"])
        .ok_or_else(|| ZhubError::validation("wireguard", "missing publickey parameter"))?
        .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
        .replace(' ', "+");
    validate_wg_key(&pub_key, "wireguard.public_key")?;

    let psk = match q_get(q, &["presharedkey", "preshared_key", "pre_shared_key", "psk"]) {
        Some(raw) => {
            let k = raw
                .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
                .replace(' ', "+");
            validate_wg_key(&k, "wireguard.preshared_key")?;
            Some(k)
        }
        None => None,
    };

    let address_policy = wg_uri_policy_value(u, &["address", "ip", "local_address"], "wireguard.address")?;
    let addr_raw = address_policy.as_deref().unwrap_or("10.0.0.2/32");
    let mut addresses = Vec::new();
    for item in addr_raw.split(',') {
        if !item.trim().is_empty() {
            addresses.push(parse_ip_interface(item)?);
        }
    }
    if addresses.is_empty() {
        return Err(ZhubError::validation("wireguard.address", "explicit URI address list is empty"));
    }

    let allowed_policy = wg_uri_policy_value(u, &["allowedips", "allowed_ips"], "wireguard.allowed_ips")?;
    let allowed_raw = allowed_policy.as_deref().unwrap_or("0.0.0.0/0,::/0");
    let mut allowed_ips = Vec::new();
    for item in allowed_raw.split(',') {
        let net: IpNet = item.trim().parse().map_err(|_| {
            ZhubError::validation(
                "wireguard.allowed_ips",
                "invalid CIDR in Peer AllowedIPs",
            )
        })?;
        allowed_ips.push(net.trunc().to_string());
    }

    let mtu: u32 = match q_get(q, &["mtu"]) {
        Some(m) => m
            .trim()
            .parse()
            .map_err(|_| ZhubError::validation("wireguard", "invalid MTU"))?,
        None => 1408,
    };

    let mut peer_obj = Map::new();
    peer_obj.insert("address".to_string(), json!(ep_host));
    peer_obj.insert("port".to_string(), json!(ep_port));
    peer_obj.insert("public_key".to_string(), json!(pub_key));
    peer_obj.insert("allowed_ips".to_string(), json!(allowed_ips));
    if let Some(psk_val) = psk {
        peer_obj.insert("pre_shared_key".to_string(), json!(psk_val));
    }
    if let Some(res_raw) = q_get(q, &["reserved"]) {
        peer_obj.insert("reserved".to_string(), json!(parse_reserved_bytes(res_raw)?));
    }
    if let Some(ka_raw) = q_get(q, &["keepalive", "persistent_keepalive", "persistentkeepalive"]) {
        let ka: u32 = ka_raw
            .trim()
            .parse()
            .map_err(|_| ZhubError::validation("wireguard", "invalid keepalive"))?;
        peer_obj.insert("persistent_keepalive_interval".to_string(), json!(ka));
    }

    let endpoint = json!({
        "type": "wireguard",
        "tag": "vpn",
        "system": false,
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu,
        "peers": [Value::Object(peer_obj)],
    });

    Ok(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(frag_name),
        kind: "wireguard".to_string(),
        outbound: None,
        endpoint: Some(endpoint),
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    })
}

fn parse_amneziawg_uri(
    u: &Url,
    q: &HashMap<String, String>,
    frag_name: &str,
) -> ZhubResult<VpnProfileSecret> {
    let host_raw = u
        .host_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing server host"))?;
    let ep_host = strip_ipv6_brackets(host_raw);
    let ep_port = u
        .port()
        .filter(|&p| p > 0)
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing server port"))?;

    let priv_raw = if !u.username().is_empty() {
        percent_decode(u.username())
    } else {
        q_get(q, &["privatekey", "private_key"])
            .ok_or_else(|| ZhubError::validation("amneziawg", "missing private key"))?
            .to_string()
    };
    let priv_key = priv_raw
        .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
        .replace(' ', "+");
    let pub_key = q_get(q, &["publickey", "public_key", "peer_public_key"])
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing publickey parameter"))?
        .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
        .replace(' ', "+");
    let address_policy = wg_uri_policy_value(u, &["address", "ip", "local_address"], "amneziawg.address")?;
    let allowed_policy = wg_uri_policy_value(u, &["allowedips", "allowed_ips"], "amneziawg.allowed_ips")?;
    let addr = address_policy.as_deref().unwrap_or("10.0.0.2/32");
    let allowed = allowed_policy.as_deref().unwrap_or("0.0.0.0/0, ::/0");

    let mut ini = String::new();
    ini.push_str("[Interface]\n");
    ini.push_str(&format!("PrivateKey = {priv_key}\n"));
    ini.push_str(&format!("Address = {addr}\n"));
    if let Some(dns) = q_get(q, &["dns"]) {
        ini.push_str(&format!("DNS = {dns}\n"));
    }
    if let Some(mtu) = q_get(q, &["mtu"]) {
        ini.push_str(&format!("MTU = {mtu}\n"));
    }
    for (lower_key, canon_key) in [
        ("jc", "Jc"),
        ("jmin", "Jmin"),
        ("jmax", "Jmax"),
        ("s1", "S1"),
        ("s2", "S2"),
        ("s3", "S3"),
        ("s4", "S4"),
        ("h1", "H1"),
        ("h2", "H2"),
        ("h3", "H3"),
        ("h4", "H4"),
        ("i1", "I1"),
        ("i2", "I2"),
        ("i3", "I3"),
        ("i4", "I4"),
        ("i5", "I5"),
    ] {
        if let Some(val) = q_get(q, &[lower_key]) {
            ini.push_str(&format!("{canon_key} = {val}\n"));
        }
    }

    ini.push_str("\n[Peer]\n");
    ini.push_str(&format!("PublicKey = {pub_key}\n"));
    if let Some(psk_raw) = q_get(q, &["presharedkey", "preshared_key", "pre_shared_key", "psk"]) {
        let psk = psk_raw
            .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
            .replace(' ', "+");
        ini.push_str(&format!("PresharedKey = {psk}\n"));
    }
    ini.push_str(&format!("AllowedIPs = {allowed}\n"));
    let endpoint_str = if ep_host.contains(':') {
        format!("[{ep_host}]:{ep_port}")
    } else {
        format!("{ep_host}:{ep_port}")
    };
    ini.push_str(&format!("Endpoint = {endpoint_str}\n"));
    if let Some(ka) = q_get(q, &["keepalive", "persistent_keepalive", "persistentkeepalive"]) {
        ini.push_str(&format!("PersistentKeepalive = {ka}\n"));
    }

    parse_amneziawg(&ini, frag_name)
}

fn parse_link(raw_link: &str) -> ZhubResult<VpnProfileSecret> {
    let link = raw_link.trim();
    let mut u = Url::parse(link)
        .map_err(|e| ZhubError::validation("link", format!("invalid URL: {e}")))?;
    let kind = u.scheme().to_ascii_lowercase();

    let mut q: HashMap<String, String> = HashMap::new();
    for (k, v) in u.query_pairs() {
        q.insert(k.into_owned(), v.into_owned());
    }

    // WireGuard / AmneziaWG URI schemes return endpoints / awg_config directly.
    if matches!(kind.as_str(), "wireguard" | "wg" | "awg") {
        let host_fallback = u
            .host_str()
            .map(strip_ipv6_brackets)
            .unwrap_or("WireGuard")
            .to_string();
        let frag_name = u
            .fragment()
            .map(percent_decode)
            .filter(|s| !s.is_empty())
            .unwrap_or(host_fallback);
        return if kind == "awg" {
            parse_amneziawg_uri(&u, &q, &frag_name)
        } else {
            parse_wireguard_uri(&u, &q, &frag_name)
        };
    }

    let mut out = Map::new();
    let name: String;
    let server: String;
    let port: u16;
    let tls: bool;
    let mut default_alpn: Option<Vec<&str>> = None;

    if kind == "vmess" {
        let decoded = decode64(&link[8..])?;
        let v: Value = serde_json::from_str(&decoded)
            .map_err(|e| ZhubError::validation("vmess", format!("invalid JSON: {e}")))?;
        let obj = v
            .as_object()
            .ok_or_else(|| ZhubError::validation("vmess", "expected JSON object"))?;

        server = obj
            .get("add")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZhubError::validation("vmess", "missing 'add' server"))?
            .to_string();

        port = match obj.get("port") {
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| ZhubError::validation("vmess", "invalid port"))?,
            Some(Value::String(s)) => s
                .trim()
                .parse::<u16>()
                .map_err(|_| ZhubError::validation("vmess", "invalid port"))?,
            _ => return Err(ZhubError::validation("vmess", "missing port")),
        };

        let uuid_str = obj
            .get("id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| ZhubError::validation("vmess", "missing 'id' UUID"))?;
        let parsed_uuid = Uuid::parse_str(uuid_str)
            .map_err(|_| ZhubError::validation("vmess", "invalid UUID"))?;

        let scy = obj
            .get("scy")
            .and_then(|x| x.as_str())
            .unwrap_or("auto");
        let aid: u64 = match obj.get("aid") {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
            _ => 0,
        };

        out.insert("type".to_string(), json!("vmess"));
        out.insert("server".to_string(), json!(server));
        out.insert("server_port".to_string(), json!(port));
        out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
        out.insert("security".to_string(), json!(scy));
        out.insert("alter_id".to_string(), json!(aid));

        q.clear();
        for (k, val) in obj {
            q.insert(k.clone(), json_value_to_string(val));
        }
        let net = obj
            .get("net")
            .and_then(|x| x.as_str())
            .unwrap_or("tcp");
        q.insert("type".to_string(), net.to_string());

        tls = obj.get("tls").and_then(|x| x.as_str()) == Some("tls");
        name = obj
            .get("ps")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&server)
            .to_string();
    } else if matches!(
        kind.as_str(),
        "vless"
            | "trojan"
            | "ss"
            | "hysteria2"
            | "hy2"
            | "hysteria"
            | "tuic"
            | "anytls"
            | "socks"
            | "socks5"
            | "socks4"
            | "socks4a"
            | "http"
            | "https"
            | "ssh"
    ) {
        if matches!(kind.as_str(), "http" | "https") && !is_http_proxy_uri(link) {
            return Err(ZhubError::validation(
                "http",
                "HTTP/HTTPS proxy links must include credentials (e.g. http://user:pass@host:port)",
            ));
        }

        let kind_norm = if kind == "hy2" {
            "hysteria2"
        } else {
            kind.as_str()
        };

        // Handle Shadowrocket/SIP002 base64 authority for `ss://` and `socks*://`
        if kind_norm == "ss"
            || matches!(kind_norm, "socks" | "socks5" | "socks4" | "socks4a")
        {
            let scheme_prefix_len = kind.len() + 3; // "<scheme>://"
            let after_scheme = &link[scheme_prefix_len..];
            let (before_frag, frag) = match after_scheme.split_once('#') {
                Some((a, f)) => (a, Some(f)),
                None => (after_scheme, None),
            };
            let authority_end = before_frag
                .find(['/', '?'])
                .unwrap_or(before_frag.len());
            let authority = &before_frag[..authority_end];
            let should_decode_whole = if kind_norm == "ss" {
                !authority.contains('@')
            } else {
                !authority.contains('@') && !authority.contains(':')
            };
            if should_decode_whole {
                let decoded = decode64(authority)?;
                let mut rebuilt =
                    format!("{kind}://{decoded}{}", &before_frag[authority_end..]);
                if let Some(f) = frag {
                    rebuilt.push('#');
                    rebuilt.push_str(f);
                }
                u = Url::parse(&rebuilt).map_err(|e| {
                    ZhubError::validation(kind_norm, format!("invalid {kind_norm} link: {e}"))
                })?;
                q.clear();
                for (k, v) in u.query_pairs() {
                    q.insert(k.into_owned(), v.into_owned());
                }
            }
        }

        let host_raw = u
            .host_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZhubError::validation("link", "missing server host"))?;
        server = strip_ipv6_brackets(host_raw).to_string();
        port = match u.port() {
            Some(p) => p,
            None => match kind_norm {
                "http" => 80,
                "https" => 443,
                "ssh" => 22,
                _ => {
                    return Err(ZhubError::validation("link", "missing server port"));
                }
            },
        };

        let out_type = match kind_norm {
            "ss" => "shadowsocks",
            "socks" | "socks5" | "socks4" | "socks4a" => "socks",
            "http" | "https" => "http",
            other => other,
        };
        out.insert("type".to_string(), json!(out_type));
        out.insert("server".to_string(), json!(server));
        out.insert("server_port".to_string(), json!(port));

        let frag_name = u
            .fragment()
            .map(percent_decode)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| server.clone());

        match kind_norm {
            "hysteria2" => {
                let password = match u.password() {
                    Some(pw) => format!("{}:{}", percent_decode(u.username()), percent_decode(pw)),
                    None => percent_decode(u.username()),
                };
                if password.is_empty() {
                    return Err(ZhubError::validation(
                        "hysteria2",
                        "password is required",
                    ));
                }
                out.insert("password".to_string(), json!(password));
                let obfs = q.get("obfs").map(|s| s.as_str()).unwrap_or("");
                let obfs_pw = q.get("obfs-password").map(|s| s.as_str()).unwrap_or("");
                if !obfs.is_empty() {
                    if obfs != "salamander" {
                        return Err(ZhubError::validation(
                            "hysteria2",
                            "only obfs=salamander is supported",
                        ));
                    }
                    if obfs_pw.is_empty() {
                        return Err(ZhubError::validation(
                            "hysteria2",
                            "obfs-password is required for salamander",
                        ));
                    }
                    out.insert(
                        "obfs".to_string(),
                        json!({ "type": "salamander", "password": obfs_pw }),
                    );
                } else if !obfs_pw.is_empty() {
                    return Err(ZhubError::validation(
                        "hysteria2",
                        "obfs-password requires obfs=salamander",
                    ));
                }
                tls = true;
                name = frag_name;
            }
            "hysteria" => {
                if let Some(proto) = q_get(&q, &["protocol"]) {
                    if !proto.eq_ignore_ascii_case("udp") {
                        return Err(ZhubError::validation(
                            "hysteria",
                            format!(
                                "unsupported Hysteria v1 protocol {proto:?}; sing-box only supports udp"
                            ),
                        ));
                    }
                }
                let auth_str = q_get(&q, &["auth", "auth_str"])
                    .map(|s| s.to_string())
                    .or_else(|| {
                        let u_raw = percent_decode(u.username());
                        (!u_raw.is_empty()).then_some(u_raw)
                    });
                if let Some(auth) = auth_str {
                    out.insert("auth_str".to_string(), json!(auth));
                }
                let up_mbps = q_get(&q, &["upmbps", "up_mbps", "up"])
                    .and_then(parse_mbps_u32)
                    .unwrap_or(50);
                let down_mbps = q_get(&q, &["downmbps", "down_mbps", "down"])
                    .and_then(parse_mbps_u32)
                    .unwrap_or(100);
                out.insert("up_mbps".to_string(), json!(up_mbps));
                out.insert("down_mbps".to_string(), json!(down_mbps));

                let obfs_val = q_get(&q, &["obfsparam", "obfs_param"]).or_else(|| {
                    q_get(&q, &["obfs"]).filter(|v| {
                        !v.eq_ignore_ascii_case("none") && !v.eq_ignore_ascii_case("xplus")
                    })
                });
                if let Some(obfs) = obfs_val {
                    out.insert("obfs".to_string(), json!(obfs));
                }
                tls = true;
                default_alpn = Some(vec!["h3"]);
                name = frag_name;
            }
            "tuic" => {
                let uid_raw = percent_decode(u.username());
                let parsed_uuid = Uuid::parse_str(&uid_raw)
                    .map_err(|_| ZhubError::validation("tuic", "invalid UUID"))?;
                out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
                if let Some(pw) = u.password().map(percent_decode).filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                let cc = q_get(&q, &["congestion_control", "congestion-control"])
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "bbr".to_string());
                if !matches!(cc.as_str(), "cubic" | "new_reno" | "bbr") {
                    return Err(ZhubError::validation(
                        "tuic",
                        format!("unsupported congestion_control {cc:?}"),
                    ));
                }
                out.insert("congestion_control".to_string(), json!(cc));
                if let Some(mode) = q_get(&q, &["udp_relay_mode", "udp-relay-mode"]) {
                    let mode_l = mode.to_ascii_lowercase();
                    if !matches!(mode_l.as_str(), "native" | "quic") {
                        return Err(ZhubError::validation(
                            "tuic",
                            format!("unsupported udp_relay_mode {mode:?}"),
                        ));
                    }
                    out.insert("udp_relay_mode".to_string(), json!(mode_l));
                }
                if q_get(&q, &["zero_rtt_handshake", "reduce_rtt", "reduce-rtt"])
                    .map(is_insecure_flag)
                    .unwrap_or(false)
                {
                    out.insert("zero_rtt_handshake".to_string(), json!(true));
                }
                if let Some(hb) = q_get(&q, &["heartbeat"]) {
                    out.insert("heartbeat".to_string(), json!(hb));
                }
                tls = true;
                default_alpn = Some(vec!["h3"]);
                name = frag_name;
            }
            "anytls" => {
                let password = match u.password() {
                    Some(pw) => format!("{}:{}", percent_decode(u.username()), percent_decode(pw)),
                    None => percent_decode(u.username()),
                };
                if password.is_empty() {
                    return Err(ZhubError::validation("anytls", "password is required"));
                }
                out.insert("password".to_string(), json!(password));
                tls = true;
                name = frag_name;
            }
            "vless" => {
                let uid_raw = percent_decode(u.username());
                let parsed_uuid = Uuid::parse_str(&uid_raw)
                    .map_err(|_| ZhubError::validation("vless", "invalid UUID"))?;
                out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
                if let Some(flow) = q.get("flow") {
                    if !flow.is_empty() {
                        out.insert("flow".to_string(), json!(flow));
                    }
                }
                let enc = q.get("encryption").map(|s| s.as_str()).unwrap_or("none");
                if !enc.is_empty() && enc != "none" {
                    return Err(ZhubError::validation(
                        "vless",
                        "unsupported VLESS encryption",
                    ));
                }
                let sec = q.get("security").map(|s| s.as_str()).unwrap_or("");
                tls = matches!(sec, "tls" | "reality");
                name = frag_name;
            }
            "trojan" => {
                let password = match u.password() {
                    Some(pw) => format!("{}:{}", percent_decode(u.username()), percent_decode(pw)),
                    None => percent_decode(u.username()),
                };
                out.insert("password".to_string(), json!(password));
                let sec = q.get("security").map(|s| s.as_str()).unwrap_or("tls");
                tls = matches!(sec, "tls" | "reality");
                name = frag_name;
            }
            "ss" => {
                if let Some(plugin_spec) = q.get("plugin").map(String::as_str).filter(|s| !s.is_empty()) {
                    let (p_name, p_opts) = match plugin_spec.split_once(';') {
                        Some((n, o)) => (n, Some(o)),
                        None => (plugin_spec, None),
                    };
                    let (norm_name, norm_opts) = validate_and_normalize_ss_plugin(p_name, p_opts)?;
                    out.insert("plugin".to_string(), json!(norm_name));
                    if let Some(opts) = norm_opts {
                        out.insert("plugin_opts".to_string(), json!(opts));
                    }
                }
                let raw_creds = match u.password() {
                    Some(pw) => format!("{}:{}", percent_decode(u.username()), percent_decode(pw)),
                    None => percent_decode(u.username()),
                };
                let creds = if raw_creds.contains(':') {
                    raw_creds
                } else {
                    decode64(&raw_creds)?
                };
                let (method, password) = creds
                    .split_once(':')
                    .ok_or_else(|| ZhubError::validation("shadowsocks", "invalid credentials"))?;
                out.insert("method".to_string(), json!(method));
                out.insert("password".to_string(), json!(password));
                // sing-box shadowsocks outbound does not accept tls/transport (uses SIP003 plugins)
                tls = false;
                name = frag_name;
            }
            "socks" | "socks5" | "socks4" | "socks4a" => {
                let version = match kind_norm {
                    "socks4" => "4",
                    "socks4a" => "4a",
                    _ => "5",
                };
                out.insert("version".to_string(), json!(version));

                let raw_user = percent_decode(u.username());
                let raw_pass = u.password().map(percent_decode);
                let (final_user, final_pass) = if !raw_user.is_empty() && raw_pass.is_none() {
                    // Handle v2rayN/Shadowrocket `socks://<base64(user:pass)>@host:port`
                    if let Ok(decoded) = decode64(&raw_user) {
                        if let Some((du, dp)) = decoded.split_once(':') {
                            if !du.chars().any(|c| c.is_control())
                                && !dp.chars().any(|c| c.is_control())
                            {
                                (du.to_string(), Some(dp.to_string()))
                            } else {
                                (raw_user, None)
                            }
                        } else {
                            (raw_user, None)
                        }
                    } else {
                        (raw_user, None)
                    }
                } else {
                    (raw_user, raw_pass)
                };

                if !final_user.is_empty() {
                    out.insert("username".to_string(), json!(final_user));
                }
                if let Some(pw) = final_pass.filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                tls = false;
                name = frag_name;
            }
            "http" | "https" => {
                let user = percent_decode(u.username());
                if !user.is_empty() {
                    out.insert("username".to_string(), json!(user));
                }
                if let Some(pw) = u.password().map(percent_decode).filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                tls = kind_norm == "https";
                name = frag_name;
            }
            "ssh" => {
                let user = {
                    let u_dec = percent_decode(u.username());
                    if !u_dec.is_empty() {
                        u_dec
                    } else {
                        q_get(&q, &["user", "username"]).unwrap_or("").to_string()
                    }
                };
                if user.is_empty() {
                    return Err(ZhubError::validation("ssh", "username is required"));
                }
                out.insert("user".to_string(), json!(user));
                if let Some(pw) = u.password().map(percent_decode).filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                if q_get(&q, &["private_key_path"]).is_some() {
                    return Err(ZhubError::Security(
                        "private_key_path is not allowed in ssh:// URI".to_string(),
                    ));
                }
                if let Some(pk) = q_get(&q, &["private_key"]) {
                    out.insert("private_key".to_string(), json!(pk));
                }
                tls = false;
                name = frag_name;
            }
            _ => unreachable!(),
        }
    } else {
        return Err(ZhubError::validation(
            "link",
            "supported schemes: vless:// vmess:// trojan:// ss:// hysteria2:// hy2:// hysteria:// tuic:// anytls:// wireguard:// wg:// awg:// socks5:// socks4:// http(s)://user:pass@ ssh://",
        ));
    }

    if port == 0 {
        return Err(ZhubError::validation("port", "port must be in 1..=65535"));
    }

    // Reject insecure TLS flags unconditionally (case-insensitive keys).
    for (k, v) in &q {
        if (k.eq_ignore_ascii_case("allowinsecure")
            || k.eq_ignore_ascii_case("insecure")
            || k.eq_ignore_ascii_case("skip-cert-verify"))
            && is_insecure_flag(v)
        {
            return Err(ZhubError::Security(
                "profile disables TLS certificate verification".to_string(),
            ));
        }
    }

    if tls {
        let sni = q_get(&q, &["sni", "serverName", "peer"]).unwrap_or(&server);
        let mut tls_obj = Map::new();
        tls_obj.insert("enabled".to_string(), json!(true));
        tls_obj.insert("server_name".to_string(), json!(sni));
        if let Some(alpn) = q_get(&q, &["alpn"]) {
            let items: Vec<&str> = alpn
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !items.is_empty() {
                tls_obj.insert("alpn".to_string(), json!(items));
            }
        } else if let Some(alpn_items) = default_alpn {
            tls_obj.insert("alpn".to_string(), json!(alpn_items));
        }
        let out_kind_preview = out.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(fp) = q_get(&q, &["fp"]) {
            if supports_utls_outbound_type(out_kind_preview) {
                tls_obj.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": fp }),
                );
            }
        }
        if q.get("security").map(|s| s.as_str()) == Some("reality") {
            let pbk = q
                .get("pbk")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("reality", "public key (pbk) is required"))?;
            let sid = q.get("sid").map(|s| s.as_str()).unwrap_or("");
            tls_obj.insert(
                "reality".to_string(),
                json!({ "enabled": true, "public_key": pbk, "short_id": sid }),
            );
        }
        out.insert("tls".to_string(), Value::Object(tls_obj));
    }

    let out_kind = out
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if matches!(out_kind.as_str(), "vless" | "vmess" | "trojan") {
        apply_transport(&mut out, &q)?;
    }

    Ok(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(&name),
        kind: out_kind,
        outbound: Some(Value::Object(out)),
        endpoint: None,
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    })
}

fn parse_ip_interface(raw: &str) -> ZhubResult<String> {
    let s = raw.trim();
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net.to_string());
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        });
    }
    Err(ZhubError::validation(
        "wireguard.address",
        "invalid interface address or prefix",
    ))
}

fn validate_wg_key(raw: &str, field: &str) -> ZhubResult<()> {
    let decoded = STANDARD
        .decode(raw.trim())
        .map_err(|_| ZhubError::validation(field, "invalid base64 WireGuard key"))?;
    if decoded.len() != 32 {
        return Err(ZhubError::validation(
            field,
            "WireGuard key must decode to 32 bytes",
        ));
    }
    Ok(())
}

// WireGuard INI endpoints are host:port, not general URLs. URL parsing is
// used for the authority only; never silently discard credentials or a path.
fn parse_ini_peer_endpoint(raw: &str, protocol: &str) -> ZhubResult<(String, u16)> {
    let invalid = || ZhubError::validation(protocol, "invalid Peer Endpoint; expected host:port or [IPv6]:port");
    if raw.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')) {
        return Err(invalid());
    }
    let endpoint = Url::parse(&format!("udp://{raw}")).map_err(|_| invalid())?;
    let host = endpoint.host_str().filter(|s| !s.is_empty()).ok_or_else(invalid)?;
    let port = endpoint.port().filter(|&p| p > 0).ok_or_else(invalid)?;
    Ok((host.to_owned(), port))
}

fn parse_wireguard(text: &str, name: &str) -> ZhubResult<VpnProfileSecret> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current_section: Option<String> = None;

    // WireGuard strips # comments before parsing; section names mentioned
    // inside one do not create peers. Real duplicate sections are checked below.
    for (index, raw_line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec_name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if sections.contains_key(&sec_name) {
                return Err(ZhubError::validation(
                    "wireguard",
                    format!("duplicate section on line {line_number}; expected one [Interface] and one [Peer]"),
                ));
            }
            sections.insert(sec_name.clone(), HashMap::new());
            current_section = Some(sec_name);
            continue;
        }
        let Some(ref sec) = current_section else {
            return Err(ZhubError::validation(
                "wireguard",
                "key-value outside section",
            ));
        };
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| ZhubError::validation("wireguard", format!("expected key = value on line {line_number}")))?;
        let key_lower = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        let map = sections.get_mut(sec).expect("section exists");
        if let Some(old) = map.get_mut(&key_lower) {
            if matches!(key_lower.as_str(), "address" | "dns" | "allowedips") {
                old.push_str(", ");
                old.push_str(&val);
                continue;
            }
            return Err(ZhubError::validation(
                "wireguard",
                format!("duplicate setting on line {line_number}"),
            ));
        }
        map.insert(key_lower, val);
    }

    // A managed endpoint cannot carry arbitrary native-interface settings.
    // Unknown sections/options are not permission to discard user policy.
    if sections.keys().any(|name| !matches!(name.as_str(), "interface" | "peer")) {
        return Err(ZhubError::validation("wireguard", "unsupported section in WireGuard config"));
    }

    let iface = sections
        .get("interface")
        .ok_or_else(|| ZhubError::validation("wireguard", "missing [Interface] section"))?;
    let peer_sec = sections
        .get("peer")
        .ok_or_else(|| ZhubError::validation("wireguard", "missing [Peer] section"))?;

    for forbidden in ["preup", "postup", "predown", "postdown", "saveconfig"] {
        if iface.contains_key(forbidden) {
            return Err(ZhubError::Security(format!(
                "WireGuard directive '{forbidden}' is not allowed"
            )));
        }
    }

    if iface.keys().any(|key| !matches!(key.as_str(),
        "privatekey" | "address" | "dns" | "listenport" | "mtu" | "table"))
        || peer_sec.keys().any(|key| !matches!(key.as_str(),
            "publickey" | "presharedkey" | "endpoint" | "allowedips" | "persistentkeepalive"))
    {
        return Err(ZhubError::validation("wireguard", "unsupported WireGuard option in this managed runtime"));
    }
    if iface.get("dns").is_some_and(|value| !value.trim().is_empty()) {
        return Err(ZhubError::validation("wireguard.dns",
            "explicit profile DNS cannot be preserved by this managed runtime"));
    }
    // Zero/default dynamic port and automatic table are standard defaults,
    // not explicit routing/binding constraints. Other values require native
    // support, rather than silently selecting different behaviour.
    if iface.get("listenport").is_some_and(|port|
        !port.trim().is_empty() && port.parse::<u16>().ok() != Some(0))
    {
        return Err(ZhubError::validation("wireguard.listen_port",
            "explicit fixed ListenPort cannot be preserved by this managed runtime"));
    }
    if iface.get("table").is_some_and(|table| !table.eq_ignore_ascii_case("auto")) {
        return Err(ZhubError::validation("wireguard.table",
            "explicit routing table cannot be preserved by this managed runtime"));
    }
    let endpoint_raw = peer_sec
        .get("endpoint")
        .ok_or_else(|| ZhubError::validation("wireguard", "missing Peer Endpoint"))?;
    let (ep_host, ep_port) = parse_ini_peer_endpoint(endpoint_raw, "wireguard")?;
    let ep_host = strip_ipv6_brackets(&ep_host);

    let priv_key = iface
        .get("privatekey")
        .ok_or_else(|| ZhubError::validation("wireguard", "missing PrivateKey"))?;
    let pub_key = peer_sec
        .get("publickey")
        .ok_or_else(|| ZhubError::validation("wireguard", "missing PublicKey"))?;
    validate_wg_key(priv_key, "wireguard.private_key")?;
    validate_wg_key(pub_key, "wireguard.public_key")?;
    if let Some(psk) = peer_sec.get("presharedkey") {
        validate_wg_key(psk, "wireguard.preshared_key")?;
    }

    let addr_raw = iface
        .get("address")
        .ok_or_else(|| ZhubError::validation("wireguard", "missing Interface Address"))?;
    let mut addresses = Vec::new();
    for item in addr_raw.split(',') {
        addresses.push(parse_ip_interface(item).map_err(|_| {
            ZhubError::validation("wireguard.address", "invalid Interface Address")
        })?);
    }

    // The sing-box WireGuard endpoint requires an explicit nonempty route
    // list. A missing policy is not permission to route all IPv4 and IPv6.
    let allowed_raw = peer_sec
        .get("allowedips")
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ZhubError::validation("wireguard.allowed_ips", "missing or empty Peer AllowedIPs"))?;
    let mut allowed_ips = Vec::new();
    for item in allowed_raw.split(',') {
        let net: IpNet = item.trim().parse().map_err(|_| {
            ZhubError::validation(
                "wireguard.allowed_ips",
                "invalid CIDR in Peer AllowedIPs",
            )
        })?;
        allowed_ips.push(net.trunc().to_string());
    }

    let mut peer_obj = Map::new();
    peer_obj.insert("address".to_string(), json!(ep_host));
    peer_obj.insert("port".to_string(), json!(ep_port));
    peer_obj.insert("public_key".to_string(), json!(pub_key));
    peer_obj.insert("allowed_ips".to_string(), json!(allowed_ips));
    if let Some(psk) = peer_sec.get("presharedkey") {
        peer_obj.insert("pre_shared_key".to_string(), json!(psk));
    }
    if let Some(ka) = peer_sec.get("persistentkeepalive") {
        let ka_val: u32 = if ka.eq_ignore_ascii_case("off") {
            0 // Documented disabled PersistentKeepalive has the same semantics as zero.
        } else {
            ka.parse().map_err(|_| ZhubError::validation("wireguard", "invalid PersistentKeepalive"))?
        };
        peer_obj.insert("persistent_keepalive_interval".to_string(), json!(ka_val));
    }

    let mtu: u32 = match iface.get("mtu") {
        Some(m) => m
            .parse()
            .map_err(|_| ZhubError::validation("wireguard", "invalid MTU"))?,
        None => 1408,
    };

    let endpoint = json!({
        "type": "wireguard",
        "tag": "vpn",
        "system": false,
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu,
        "peers": [Value::Object(peer_obj)],
    });

    Ok(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(name),
        kind: "wireguard".to_string(),
        outbound: None,
        endpoint: Some(endpoint),
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    })
}

const AWG_OBFS_KEYS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5",
];

// These options identify a newer native file format. They are only used to
// reject unsupported profiles rather than misclassify them as WireGuard or
// silently discard settings. Their values must never be logged.
const NEWER_AWG_OPTIONS: &[&str] = &[
    "headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout",
    "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies",
];

// AmneziaWG 3.0/3.1 timing & padding directives accepted directly in .conf files.
// `HeaderProtectionKey` remains rejected because it alters packet header crypto.
const AWG3_RANGE_OPTIONS: &[(&str, &str)] = &[
    ("contentpaddingaddition", "ContentPaddingAddition"),
    ("rekeyaftertime", "RekeyAfterTime"),
    ("rekeytimeout", "RekeyTimeout"),
    ("rejectaftertime", "RejectAfterTime"),
    ("keepalivetimeout", "KeepaliveTimeout"),
    ("maxhandshakeattempts", "MaxHandshakeAttempts"),
];

const AWG3_BOOL_OPTIONS: &[(&str, &str)] = &[
    ("randomtrailers", "RandomTrailers"),
    ("disablecookies", "DisableCookies"),
];

fn validate_awg3_range(val: &str) -> Option<String> {
    let s = val.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((a_raw, b_raw)) = s.split_once('-') {
        let a = a_raw.trim().parse::<u32>().ok()?;
        let b = b_raw.trim().parse::<u32>().ok()?;
        if a > b {
            return None;
        }
        Some(format!("{a}-{b}"))
    } else {
        let n = s.parse::<u32>().ok()?;
        Some(n.to_string())
    }
}

fn validate_awg3_bool(val: &str) -> Option<&'static str> {
    match val.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" => Some("on"),
        "off" | "false" | "0" => Some("off"),
        _ => None,
    }
}

pub(crate) fn is_awg3_supported_key(key: &str) -> bool {
    AWG3_RANGE_OPTIONS.iter().any(|(k, _)| *k == key)
        || AWG3_BOOL_OPTIONS.iter().any(|(k, _)| *k == key)
}

fn has_interface_header(text: &str) -> bool {
    text.trim_start_matches('\u{feff}').lines().any(|line|
        line.split('#').next().unwrap_or("").trim().eq_ignore_ascii_case("[Interface]"))
}

fn has_amneziawg_keys(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if AWG_OBFS_KEYS.contains(&key.as_str()) || NEWER_AWG_OPTIONS.contains(&key.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Parses and sanitizes an AmneziaWG `.conf` (supporting AWG 1.0/1.5/2.0 parameters
/// `Jc/Jmin/Jmax/S1..S4/H1..H4/I1..I5`) while blocking all shell hook directives.
// A bare address in either representation denotes exactly one host.
fn native_route_or_host(raw: &str) -> Option<IpNet> {
    let item = raw.trim();
    item.parse::<IpNet>().ok().or_else(|| item.parse::<IpAddr>().ok().map(IpNet::from))
}

fn parse_amneziawg(text: &str, name: &str) -> ZhubResult<VpnProfileSecret> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current_section: Option<String> = None;

    for raw in text.trim_start_matches('\u{feff}').lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if !matches!(sec.as_str(), "interface" | "peer") {
                return Err(ZhubError::validation("amneziawg", "unsupported section in native client profile"));
            }
            if sections.contains_key(&sec) {
                let reason = if sec == "peer" {
                    "native client profiles must have exactly one [Peer] section"
                } else {
                    "duplicate [Interface] section"
                };
                return Err(ZhubError::validation("amneziawg", reason));
            }
            sections.insert(sec.clone(), HashMap::new());
            current_section = Some(sec);
            continue;
        }
        let sec = current_section.as_deref().ok_or_else(||
            ZhubError::validation("amneziawg", "key-value outside section"))?;
        let (k, v) = line.split_once('=').ok_or_else(||
            ZhubError::validation("amneziawg", "invalid line (expected option = value)"))?;
        let k = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.chars().any(|c| c.is_control() && c != '\t') {
            return Err(ZhubError::validation("amneziawg", "empty or invalid option value"));
        }
        if val.is_empty() {
            let optional_empty = matches!(
                k.as_str(),
                "dns" | "mtu" | "presharedkey" | "persistentkeepalive" | "listenport"
            ) || AWG_OBFS_KEYS.contains(&k.as_str())
                || is_awg3_supported_key(&k);
            if optional_empty {
                continue;
            }
            return Err(ZhubError::validation("amneziawg", "empty or invalid option value"));
        }
        if matches!(k.as_str(), "preup" | "postup" | "predown" | "postdown" | "saveconfig") {
            return Err(ZhubError::Security("AmneziaWG shell hooks and SaveConfig are not allowed".into()));
        }
        if k == "table" && val.eq_ignore_ascii_case("auto") {
            continue;
        }
        let known = match sec {
            "interface" => matches!(k.as_str(), "privatekey" | "address" | "dns" | "mtu" | "listenport")
                || AWG_OBFS_KEYS.contains(&k.as_str())
                || is_awg3_supported_key(&k),
            "peer" => matches!(k.as_str(), "publickey" | "presharedkey" | "endpoint" | "allowedips" | "persistentkeepalive"),
            _ => false,
        };
        if matches!(k.as_str(), "table" | "fwmark") {
            return Err(ZhubError::validation("amneziawg", "custom routing (Table/FwMark) is not supported; profile was not imported"));
        }
        if !known {
            // Newer native clients may support additional directives. Never drop one
            // and claim the original settings/route policy have been preserved.
            return Err(ZhubError::validation("amneziawg",
                "unsupported profile option; this ZHub version cannot preserve the settings. Use a compatible native client"));
        }
        let fields = sections.get_mut(sec).expect("known section");
        if let Some(old) = fields.get_mut(&k) {
            if matches!(k.as_str(), "address" | "dns" | "allowedips") {
                old.push_str(", ");
                old.push_str(val);
                continue;
            }
            return Err(ZhubError::validation("amneziawg", format!("duplicate option: {k}")));
        }
        fields.insert(k, val.to_string());
    }

    let iface = sections
        .get("interface")
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing [Interface] section"))?;
    let peer_sec = sections
        .get("peer")
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing [Peer] section"))?;

    for forbidden in ["preup", "postup", "predown", "postdown", "saveconfig"] {
        if iface.contains_key(forbidden) {
            return Err(ZhubError::Security(format!(
                "AmneziaWG directive '{forbidden}' is not allowed"
            )));
        }
    }

    let priv_key = iface
        .get("privatekey")
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing PrivateKey"))?;
    let pub_key = peer_sec
        .get("publickey")
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing PublicKey"))?;
    validate_wg_key(priv_key, "amneziawg.private_key")?;
    validate_wg_key(pub_key, "amneziawg.public_key")?;
    if let Some(psk) = peer_sec.get("presharedkey") {
        validate_wg_key(psk, "amneziawg.preshared_key")?;
    }

    let addr_raw = iface
        .get("address")
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing Interface Address"))?;
    let mut addresses = Vec::new();
    for item in addr_raw.split(',') {
        addresses.push(parse_ip_interface(item).map_err(|_| ZhubError::validation("amneziawg", "invalid Interface Address"))?);
    }

    let endpoint_raw = peer_sec
        .get("endpoint")
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing Peer Endpoint"))?;
    let (ep_host, ep_port) = parse_ini_peer_endpoint(endpoint_raw, "amneziawg")?;

    let allowed_raw = peer_sec.get("allowedips").ok_or_else(||
        ZhubError::validation("amneziawg", "missing explicit AllowedIPs; refusing to assume a full tunnel"))?;
    let mut allowed_ips = Vec::new();
    for item in allowed_raw.split(',') {
        let net = native_route_or_host(item).ok_or_else(|| {
            ZhubError::validation(
                "amneziawg.allowed_ips",
                "invalid network prefix in AllowedIPs",
            )
        })?;
        allowed_ips.push(net.trunc().to_string());
    }

    // Re-render strictly sanitized AmneziaWG config
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {priv_key}\n"));
    out.push_str(&format!("Address = {}\n", addresses.join(", ")));
    if let Some(dns) = iface.get("dns") {
        let mut entries = Vec::new();
        for entry in dns.split(',').map(str::trim) {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                entries.push(ip.to_string());
            } else {
                // wg-quick accepts DNS search domains in the same list. Only retain
                // plain DNS labels; never pass whitespace or shell syntax downstream.
                let domain = entry.strip_suffix('.').unwrap_or(entry);
                let is_domain = !domain.is_empty() && domain.len() <= 253
                    && domain.chars().any(|c| c.is_ascii_alphabetic())
                    && domain.split('.').all(|label| !label.is_empty() && label.len() <= 63
                        && !label.starts_with('-') && !label.ends_with('-')
                        && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
                if !is_domain {
                    return Err(ZhubError::validation("amneziawg", "invalid DNS address or search domain"));
                }
                entries.push(entry.to_string());
            }
        }
        out.push_str(&format!("DNS = {}\n", entries.join(", ")));
    }
    if let Some(mtu_str) = iface.get("mtu") {
        let mtu: u32 = mtu_str
            .parse()
            .map_err(|_| ZhubError::validation("amneziawg", "invalid MTU"))?;
        // Match the native Windows client's parseMTU; leave other platforms unchanged.
        #[cfg(windows)]
        if !(576..=65535).contains(&mtu) {
            return Err(ZhubError::validation("amneziawg", "MTU must be between 576 and 65535 on Windows"));
        }
        out.push_str(&format!("MTU = {mtu}\n"));
    }
    if let Some(lp_str) = iface.get("listenport") {
        // Zero asks the native client to assign the listening port.
        let lp: u16 = lp_str.parse()
            .map_err(|_| ZhubError::validation("amneziawg", "invalid ListenPort"))?;
        out.push_str(&format!("ListenPort = {lp}\n"));
    }
    // Emit validated AmneziaWG obfuscation parameters in canonical casing
    for (lower_key, canon_key) in [
        ("jc", "Jc"),
        ("jmin", "Jmin"),
        ("jmax", "Jmax"),
        ("s1", "S1"),
        ("s2", "S2"),
        ("s3", "S3"),
        ("s4", "S4"),
        ("h1", "H1"),
        ("h2", "H2"),
        ("h3", "H3"),
        ("h4", "H4"),
        ("i1", "I1"),
        ("i2", "I2"),
        ("i3", "I3"),
        ("i4", "I4"),
        ("i5", "I5"),
    ] {
        if let Some(val) = iface.get(lower_key).filter(|s| !s.is_empty()) {
            // Numeric/range check for J/S/H, CPS syntax allowed for I1..I5
            let is_cps = lower_key.starts_with('i');
            if !is_cps
                && !val
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '-' || c.is_ascii_whitespace())
            {
                return Err(ZhubError::validation(
                    "amneziawg",
                    format!("invalid numeric value for {canon_key}"),
                ));
            }
            if is_cps && val.len() > 8192 {
                return Err(ZhubError::validation(
                    "amneziawg",
                    format!("{canon_key} exceeds maximum length"),
                ));
            }
            out.push_str(&format!("{canon_key} = {val}\n"));
        }
    }
    for (lower_key, canon_key) in AWG3_RANGE_OPTIONS {
        if let Some(val) = iface.get(*lower_key).filter(|s| !s.is_empty()) {
            let norm = validate_awg3_range(val).ok_or_else(|| {
                ZhubError::validation(
                    "amneziawg",
                    format!("invalid numeric or range value for {canon_key}"),
                )
            })?;
            out.push_str(&format!("{canon_key} = {norm}\n"));
        }
    }
    for (lower_key, canon_key) in AWG3_BOOL_OPTIONS {
        if let Some(val) = iface.get(*lower_key).filter(|s| !s.is_empty()) {
            let norm = validate_awg3_bool(val).ok_or_else(|| {
                ZhubError::validation(
                    "amneziawg",
                    format!("invalid boolean value for {canon_key}"),
                )
            })?;
            out.push_str(&format!("{canon_key} = {norm}\n"));
        }
    }

    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {pub_key}\n"));
    if let Some(psk) = peer_sec.get("presharedkey") {
        out.push_str(&format!("PresharedKey = {psk}\n"));
    }
    out.push_str(&format!("AllowedIPs = {}\n", allowed_ips.join(", ")));
    out.push_str(&format!("Endpoint = {ep_host}:{ep_port}\n"));
    if let Some(ka) = peer_sec.get("persistentkeepalive") {
        let ka_val: u32 = match ka.as_str() {
            "off" | "(off)" => 0,
            value => value.parse()
                .map_err(|_| ZhubError::validation("amneziawg", "invalid PersistentKeepalive"))?,
        };
        out.push_str(&format!("PersistentKeepalive = {ka_val}\n"));
    }

    Ok(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(name),
        kind: "amneziawg".to_string(),
        outbound: None,
        endpoint: None,
        ovpn_config: None,
        awg_config: Some(out),
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    })
}

/// Decodes official AmneziaVPN `vpn://...` containers (Base64URL + Qt `qCompress` zlib + JSON).
fn validate_native_awg_metadata(value: &Value) -> ZhubResult<()> {
    let Some(fields) = value.as_object() else { return Ok(()) };
    let unsupported = fields.iter().any(|(name, val)| {
        let key = name.to_ascii_lowercase();
        if key == "protocol_version" {
            return match val {
                Value::Null => false,
                Value::String(v) => !matches!(v.trim(), "" | "1" | "1.0" | "1.5" | "2" | "2.0"),
                _ => true,
            };
        }
        NEWER_AWG_OPTIONS.contains(&key.as_str()) && !val.is_null()
            && !val.as_str().is_some_and(|v| v.trim().is_empty())
    });
    if unsupported {
        return Err(ZhubError::validation("amneziawg", "unsupported AmneziaWG profile version or settings; use the matching native client"));
    }
    Ok(())
}

fn awg_from_container(export: &Value, section: &Value, label: &str) -> ZhubResult<VpnProfileSecret> {
    validate_native_awg_metadata(section)?;
    let missing = || ZhubError::validation("amneziawg", "missing client configuration; export a client profile, not server settings");
    let last = section.get("last_config").ok_or_else(missing)?;
    let decoded;
    let metadata = match last {
        Value::Object(_) => last,
        Value::String(raw) if raw.trim_start().starts_with('{') => {
            decoded = serde_json::from_str::<Value>(raw)
                .map_err(|_| ZhubError::validation("amneziawg", "invalid client configuration wrapper"))?;
            &decoded
        }
        Value::String(raw) => { decoded = json!({"config": raw}); &decoded }
        _ => return Err(missing()),
    };
    validate_native_awg_metadata(metadata)?;
    let ini = metadata.get("config").and_then(Value::as_str).ok_or_else(missing)?;
    let mut profile = parse_amneziawg(ini, label)?;

    // Official exports can contain a second routing list beside the INI. Do
    // not let decoding one representation silently widen or narrow the other.
    let expected: HashSet<String> = profile
        .awg_config
        .as_deref()
        .ok_or_else(missing)?
        .lines()
        .find_map(|l| l.strip_prefix("AllowedIPs = "))
        .ok_or_else(missing)?
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let mut injected_dns: Option<Vec<IpAddr>> = None;
    for source in [export, section, metadata] {
        // App- and domain-based split policies cannot be represented by native
        // network prefixes. Never silently route them through the wrong path.
        // Official AmneziaVPN exports write splitTunnelType: 0 when disabled.
        for key in ["splitTunnelSites", "splitTunnelApps", "splitTunnelType", "appSplitTunnelType", "allowedDnsServers"] {
            if let Some(v) = source.get(key) {
                let disabled = v.is_null()
                    || v.as_bool() == Some(false)
                    || v.as_array().is_some_and(Vec::is_empty)
                    || (matches!(key, "splitTunnelType" | "appSplitTunnelType")
                        && (v.as_u64() == Some(0)
                            || v.as_i64() == Some(0)
                            || v.as_str().is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "" | "0" | "none"))))
                    || v.as_str().is_some_and(|s| s.trim().is_empty());
                if !disabled {
                    return Err(ZhubError::validation("amneziawg", "unsupported split-routing or DNS policy in the exported profile"));
                }
            }
        }
        let dns_conflict = || ZhubError::validation("amneziawg", "conflicting or unsupported DNS settings in the exported profile");
        let mut resolvers = Vec::new();
        for key in ["dns1", "dns2"] {
            if let Some(raw) = source.get(key).filter(|v| !v.is_null()) {
                let v = raw.as_str().ok_or_else(dns_conflict)?.trim();
                if !v.is_empty() {
                    resolvers.push(v.parse::<IpAddr>().map_err(|_| dns_conflict())?);
                }
            }
        }
        if !resolvers.is_empty() {
            let ini_dns_line = profile
                .awg_config
                .as_deref()
                .and_then(|c| c.lines().find_map(|l| l.strip_prefix("DNS = ")));
            if let Some(line) = ini_dns_line {
                let from_ini: Vec<IpAddr> = line.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                if resolvers != from_ini { return Err(dns_conflict()); }
            } else if let Some(previous) = &injected_dns {
                if previous != &resolvers { return Err(dns_conflict()); }
            } else {
                injected_dns = Some(resolvers);
            }
        }
        let cfg = profile.awg_config.as_deref().ok_or_else(missing)?;
        let directive = |prefix| cfg.lines().find_map(|l| l.strip_prefix(prefix));
        if let Some(raw) = source.get("client_ip").filter(|v| !v.is_null()) {
            let bad = || ZhubError::validation("amneziawg", "conflicting or unsupported client address in the exported profile");
            let ip = raw.as_str().ok_or_else(bad)?.trim();
            if !ip.is_empty() {
                let mut from_ini = directive("Address = ").unwrap_or("").split(',')
                    .filter_map(|s| s.trim().parse::<IpNet>().ok());
                let agrees = if ip.contains('/') {
                    let net: IpNet = ip.parse().map_err(|_| bad())?;
                    from_ini.any(|n| n == net)
                } else {
                    let ip: IpAddr = ip.parse().map_err(|_| bad())?;
                    from_ini.any(|n| n.addr() == ip)
                };
                if !agrees { return Err(bad()); }
            }
        }
        if let Some(raw) = source.get("allowed_ips").filter(|v| !v.is_null()) {
            let mismatch = || ZhubError::validation("amneziawg", "conflicting or unsupported AllowedIPs in the profile and client configuration");
            let list = raw.as_array().ok_or_else(mismatch)?;
            // The upstream exporter omits allowed_ips when it is unspecified.
            // An explicitly empty array cannot authorize the nonempty INI routes.
            if list.is_empty() { return Err(mismatch()); }
            let mut network_set = HashSet::new();
            for entry in list {
                for cidr in entry.as_str().ok_or_else(mismatch)?.split(',') {
                    let network = native_route_or_host(cidr).ok_or_else(mismatch)?;
                    network_set.insert(network.trunc().to_string());
                }
            }
            if network_set.len() != expected.len() || !network_set.iter().all(|cidr| expected.contains(cidr.as_str())) {
                return Err(mismatch());
            }
        }
    }
    if let Some(dns_list) = injected_dns {
        if let Some(ref mut cfg) = profile.awg_config {
            let dns_line = format!(
                "DNS = {}\n",
                dns_list.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ")
            );
            if let Some(pos) = cfg.find("\n[Peer]") {
                cfg.insert_str(pos, &dns_line);
            }
        }
    }
    Ok(profile)
}

fn read_amnezia_zlib(input: &[u8], limit: usize) -> ZhubResult<Vec<u8>> {
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    let mut decompressed = Vec::new();
    ZlibDecoder::new(input)
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut decompressed)
        .map_err(|e| {
            ZhubError::validation("amnezia", format!("failed to decompress vpn:// payload: {e}"))
        })?;
    if decompressed.len() > limit {
        return Err(ZhubError::validation("amnezia", "decompressed vpn:// payload is too large"));
    }
    Ok(decompressed)
}

#[cfg(test)]
#[test]
fn amnezia_zlib_checks_actual_size_at_boundary() {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"sample").unwrap();
    let data = encoder.finish().unwrap();
    assert_eq!(read_amnezia_zlib(&data, 6).unwrap(), b"sample");
    assert!(read_amnezia_zlib(&data, 5).is_err());
}

fn parse_amnezia_vpn_uri(
    raw_uri: &str,
    default_name: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let payload = raw_uri
        .trim()
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("vpn"))
        .map(|(_, payload)| payload)
        .ok_or_else(|| ZhubError::validation("amnezia", "expected vpn:// URI"))?;
    let raw_bytes = decode64_bytes(payload)?;

    // RFC 1950: both CMF and FLG identify a zlib stream. A low nibble
    // alone collides with ordinary JSON property names (e.g. "schema").
    let is_zlib = |bytes: &[u8]| match bytes {
        [cmf, flg, ..] => (cmf & 0x0f) == 8
            && (cmf >> 4) <= 7
            && u16::from_be_bytes([*cmf, *flg]) % 31 == 0,
        _ => false,
    };
    let is_json = matches!(
        raw_bytes.iter().find(|b| !b.is_ascii_whitespace()),
        Some(b'{' | b'[')
    );
    let compressed = if is_json {
        None
    } else if is_zlib(&raw_bytes) {
        Some(raw_bytes.as_slice())
    } else {
        // Qt qCompress prefixes zlib with a four-byte size hint, not a limit.
        raw_bytes.get(4..).filter(|bytes| is_zlib(bytes))
    };
    let json_bytes = match compressed {
        Some(bytes) => read_amnezia_zlib(bytes, MAX_SUBSCRIPTION_BYTES)?,
        None => raw_bytes,
    };
    let json_text = String::from_utf8(json_bytes)
        .map_err(|_| ZhubError::validation("amnezia", "vpn:// payload is not valid UTF-8 JSON"))?;

    let root: Value = serde_json::from_str(json_text.trim())
        .map_err(|e| ZhubError::validation("amnezia", format!("invalid Amnezia JSON container: {e}")))?;

    let server_desc = root
        .get("description")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            root.get("hostName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(default_name);

    let default_container = root
        .get("defaultContainer")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let Some(containers) = root.get("containers").and_then(|v| v.as_array()) else {
        // Fallback: maybe the decompressed JSON is directly an Xray/sing-box config
        return parse_json_subscription(json_text.trim(), server_desc);
    };

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();

    check_document_count(containers.len())?;
    // Order defaultContainer first if present
    let mut ordered: Vec<&Value> = containers.iter().collect();
    if !default_container.is_empty() {
        ordered.sort_by_key(|c| {
            if c.get("container").and_then(|v| v.as_str()) == Some(default_container) {
                0
            } else {
                1
            }
        });
    }

    let extract_last_config = |sec: &Value| -> Option<String> {
        let raw_lc = sec.get("last_config")?.as_str()?;
        if let Ok(inner) = serde_json::from_str::<Value>(raw_lc) {
            if let Some(cfg_str) = inner.get("config").and_then(|v| v.as_str()) {
                return Some(cfg_str.to_string());
            }
        }
        Some(raw_lc.to_string())
    };

    for container in ordered {
        let cname = container
            .get("container")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match cname {
            "amnezia-awg" | "amnezia-awg2" => {
                let profile = container.get("awg").or_else(|| container.get("awg2"))
                    .ok_or_else(|| ZhubError::validation("amneziawg", "missing native client configuration"))
                    .and_then(|section| awg_from_container(&root, section, &format!("{server_desc} (AmneziaWG)")));
                match profile {
                    Ok(p) => profiles.push(p),
                    Err(e) => rejected.push(format!("{cname}: {e}")),
                }
            }
            "amnezia-shadowsocks" => {
                if let Some(sec) = container.get("shadowsocks") {
                    if let Some(cfg_text) = extract_last_config(sec) {
                        let parsed = serde_json::from_str::<Value>(cfg_text.trim())
                            .map_err(|_| ZhubError::validation("amnezia-shadowsocks", "invalid shadowsocks configuration"));
                        let res = parsed.and_then(|v| {
                            let server = v.get("server").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                                .ok_or_else(|| ZhubError::validation("amnezia-shadowsocks", "missing server"))?;
                            let port = v.get("server_port").or_else(|| v.get("port")).and_then(Value::as_u64)
                                .and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0)
                                .ok_or_else(|| ZhubError::validation("amnezia-shadowsocks", "missing server port"))?;
                            let method = v.get("method").or_else(|| v.get("cipher")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                                .ok_or_else(|| ZhubError::validation("amnezia-shadowsocks", "missing cipher method"))?;
                            let password = v.get("password").and_then(Value::as_str).filter(|s| !s.is_empty())
                                .ok_or_else(|| ZhubError::validation("amnezia-shadowsocks", "missing password"))?;
                            Ok(VpnProfileSecret {
                                id: Uuid::new_v4().simple().to_string(),
                                name: truncate_name(&format!("{server_desc} (Shadowsocks)")),
                                kind: "shadowsocks".to_string(),
                                outbound: Some(json!({
                                    "type": "shadowsocks",
                                    "server": server,
                                    "server_port": port,
                                    "method": method,
                                    "password": password,
                                })),
                                endpoint: None,
                                ovpn_config: None,
                                awg_config: None,
                                source_url: None,
                                source_group: None,
                                awg_junk: None,
        dns_server: None,
                            })
                        });
                        match res {
                            Ok(p) => profiles.push(p),
                            Err(e) => rejected.push(format!("{cname}: {e}")),
                        }
                    }
                }
            }
            "amnezia-wireguard" => {
                if let Some(sec) = container.get("wireguard") {
                    if let Some(cfg_text) = extract_last_config(sec) {
                        let res = if has_amneziawg_keys(&cfg_text) {
                            parse_amneziawg(&cfg_text, &format!("{server_desc} (AWG)"))
                        } else {
                            parse_wireguard(&cfg_text, &format!("{server_desc} (WG)"))
                        };
                        match res {
                            Ok(p) => profiles.push(p),
                            Err(e) => rejected.push(format!("amnezia-wireguard: {e}")),
                        }
                    }
                }
            }
            "amnezia-xray" => {
                if let Some(sec) = container.get("xray") {
                    if let Some(cfg_text) = extract_last_config(sec) {
                        match parse_json_subscription(cfg_text.trim(), &format!("{server_desc} (Xray)")) {
                            Ok((mut ps, mut rj)) => {
                                check_document_count(profiles.len() + rejected.len() + ps.len() + rj.len())?;
                                profiles.append(&mut ps);
                                rejected.append(&mut rj);
                            }
                            Err(e) if is_document_count_error(&e) => return Err(e),
                            Err(e) => rejected.push(format!("amnezia-xray: {e}")),
                        }
                    }
                }
            }
            "amnezia-openvpn" | "amnezia-openvpn-cloak" => {
                if let Some(sec) = container.get("openvpn") {
                    if let Some(cfg_text) = extract_last_config(sec) {
                        match sanitize_openvpn(&cfg_text) {
                            Ok(clean) => profiles.push(VpnProfileSecret {
                                id: Uuid::new_v4().simple().to_string(),
                                name: truncate_name(&format!("{server_desc} (OpenVPN)")),
                                kind: "openvpn".to_string(),
                                outbound: None,
                                endpoint: None,
                                ovpn_config: Some(clean),
                                awg_config: None,
                                source_url: None,
                                source_group: None,
        awg_junk: None,
        dns_server: None,
                            }),
                            Err(e) => rejected.push(format!("{cname}: {e}")),
                        }
                    }
                }
            }
            _ => {
                // Unknown or auxiliary container (e.g. amnezia-dns); skip quietly
            }
        }
        check_document_count(profiles.len() + rejected.len())?;
    }

    if profiles.is_empty() && rejected.is_empty() {
        return Err(ZhubError::validation(
            "amnezia",
            "В контейнере vpn:// не найдено поддерживаемых профилей (AmneziaWG / WireGuard / Xray / OpenVPN)",
        ));
    }

    Ok((profiles, rejected))
}

fn shlex_split(line: &str) -> ZhubResult<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if q == '"' && ch == '\\' {
                    match chars.next() {
                        Some(esc) => cur.push(esc),
                        None => {
                            return Err(ZhubError::validation(
                                "openvpn",
                                "trailing backslash in directive",
                            ))
                        }
                    }
                } else {
                    cur.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    in_token = true;
                    quote = Some(ch);
                }
                '\\' => {
                    in_token = true;
                    match chars.next() {
                        Some(esc) => cur.push(esc),
                        None => {
                            return Err(ZhubError::validation(
                                "openvpn",
                                "trailing backslash in directive",
                            ))
                        }
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        parts.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                c => {
                    in_token = true;
                    cur.push(c);
                }
            },
        }
    }

    if quote.is_some() {
        return Err(ZhubError::validation(
            "openvpn",
            "unclosed quote in directive",
        ));
    }
    if in_token {
        parts.push(cur);
    }
    Ok(parts)
}

fn sanitize_openvpn(text: &str) -> ZhubResult<String> {
    // Native OpenVPN accepts a UTF-8 byte-order mark at the start of a file.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let allowed: HashSet<&str> = OVPN_ALLOWED.iter().copied().collect();
    let dropped: HashSet<&str> = OVPN_DROPPED.iter().copied().collect();

    let mut result = Vec::new();
    let mut active_block: Option<String> = None;
    let mut has_dev = false;

    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.trim();
        if let Some(ref block) = active_block {
            result.push(raw.to_string());
            if line == format!("</{block}>") {
                active_block = None;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('<') {
            if !OVPN_INLINE_BLOCKS.contains(&line) {
                return Err(ZhubError::Security(format!(
                    "unsupported OpenVPN inline block on line {line_number}"
                )));
            }
            active_block = Some(line[1..line.len() - 1].to_string());
            result.push(raw.to_string());
            continue;
        }
        let parts = shlex_split(line)?;
        let Some(first) = parts.first() else {
            continue;
        };
        let key = first.strip_prefix("--").unwrap_or(first.as_str());
        if !allowed.contains(key) {
            return Err(ZhubError::Security(format!(
                "OpenVPN directive on line {line_number} is not allowed; use inline certificates"
            )));
        }
        if key == "auth-user-pass" && parts.len() != 1 {
            return Err(ZhubError::Security(
                "external auth-user-pass file is not allowed; use inline <auth-user-pass>"
                    .to_string(),
            ));
        }
        if dropped.contains(key) {
            continue;
        }
        if key == "dev" {
            has_dev = true;
        }
        result.push(line.to_string());
    }

    if active_block.is_some() {
        return Err(ZhubError::validation(
            "openvpn",
            "unclosed inline block in OpenVPN config",
        ));
    }

    if !has_dev {
        result.push("dev tun".to_string());
    }

    let clean = format!("{}\n", result.join("\n"));
    if !OVPN_REMOTE_RE.is_match(&clean) {
        return Err(ZhubError::validation(
            "openvpn",
            "OpenVPN config is missing a 'remote' directive",
        ));
    }
    if OVPN_AUTH_LINE_RE.is_match(&clean) && !clean.contains("<auth-user-pass>") {
        return Err(ZhubError::validation(
            "openvpn",
            "auth-user-pass requires an inline <auth-user-pass> block",
        ));
    }
    Ok(clean)
}

/// A stored native profile can originate from a legacy state or backup, not
/// just the text importer. Validate the declared format before preparing a
/// backend; do not reclassify it, rewrite stored bytes, or include input in errors.
pub(crate) fn validate_saved_native_profile(profile: &VpnProfileSecret) -> ZhubResult<()> {
    let bad = |kind: &str, check: &str| {
        ZhubError::validation("vpn.profile", format!(
            "Saved {kind} profile is invalid or unsupported. {check} Re-import the original configuration."
        ))
    };
    if profile.kind.eq_ignore_ascii_case("amneziawg") {
        let config = profile.awg_config.as_deref().unwrap_or("");
        parse_amneziawg(config, &profile.name)
            .map(|_| ())
            .map_err(|_| bad("AmneziaWG", "Check the Interface, Peer, endpoint and allowed routes."))
    } else if profile.kind.eq_ignore_ascii_case("openvpn") {
        let config = profile.ovpn_config.as_deref().unwrap_or("");
        sanitize_openvpn(config)
            .map(|_| ())
            .map_err(|_| bad("OpenVPN", "Check the remote directive and inline blocks."))
    } else {
        Ok(())
    }
}

/// Only explicit, dual-stack, validated native profile routes establish that
/// a saved VPN-only domain rule cannot change which route is used. Never
/// expand a partial profile or log its configuration.
pub(crate) fn native_awg_has_full_routes(config: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(config) else { return false; };
    let Ok(parsed) = parse_amneziawg(text, "Route compatibility") else { return false; };
    let Some(canonical) = parsed.awg_config.as_deref() else { return false; };
    let networks = |name: &str| canonical.lines()
        .find_map(|line| line.strip_prefix(name))
        .into_iter()
        .flat_map(|value| value.split(','))
        .filter_map(|value| value.trim().parse::<IpNet>().ok())
        .collect::<Vec<_>>();
    let addresses = networks("Address = ");
    let allowed = networks("AllowedIPs = ");
    addresses.iter().any(|net| net.addr().is_ipv4() && !net.addr().is_unspecified())
        && addresses.iter().any(|net| net.addr().is_ipv6() && !net.addr().is_unspecified())
        && allowed.iter().any(|net| net.addr().is_ipv4() && net.prefix_len() == 0)
        && allowed.iter().any(|net| net.addr().is_ipv6() && net.prefix_len() == 0)
}

fn format_hwid_uuid(digest: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5],
        digest[6], digest[7],
        digest[8], digest[9],
        digest[10], digest[11], digest[12], digest[13], digest[14], digest[15]
    )
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_machine_id_hwid(machine_id: &str, hostname: &str) -> Option<String> {
    let clean_id = machine_id.trim();
    if clean_id.is_empty() {
        return None;
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"zhub-hwid-v1:");
    hasher.update(clean_id.as_bytes());
    let clean_host = hostname.trim();
    if !clean_host.is_empty() {
        hasher.update(b":");
        hasher.update(clean_host.as_bytes());
    }
    let digest = hasher.finalize();
    Some(format_hwid_uuid(&digest))
}

#[cfg(unix)]
fn unix_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let s = String::from_utf8_lossy(&buf[..len]).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let s = h.trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("HOSTNAME").unwrap_or_default()
}

fn deterministic_device_hwid() -> String {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        if let Ok(key) =
            RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey("SOFTWARE\\Microsoft\\Cryptography")
        {
            if let Ok(guid) = key.get_value::<String, _>("MachineGuid") {
                let clean = guid.trim().to_ascii_lowercase();
                if clean.len() >= 16 {
                    return clean;
                }
            }
        }
    }

    #[cfg(unix)]
    {
        let machine_id = std::fs::read_to_string("/etc/machine-id")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::fs::read_to_string("/var/lib/dbus/machine-id")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(id) = machine_id {
            let host = unix_hostname();
            if let Some(hwid) = parse_machine_id_hwid(&id, &host) {
                return hwid;
            }
        }
    }

    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"zhub-hwid-v1:");
    if let Ok(host) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        hasher.update(host.as_bytes());
    }
    hasher.update(b":");
    if let Ok(user) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
        hasher.update(user.as_bytes());
    }
    hasher.update(b":");
    hasher.update(std::env::consts::OS.as_bytes());
    let digest = hasher.finalize();
    format_hwid_uuid(&digest)
}

const DEEPLINK_PATH_PREFIXES: &[&str] = &[
    "happ://add/",
    "v2raytun://import/",
    "hiddify://import/",
    "streisand://import/",
];

const DEEPLINK_QUERY_PREFIXES: &[&str] = &[
    "hiddify://install-config",
    "clash://install-config",
    "clashmeta://install-config",
    "flclash://install-config",
    "karing://install-config",
    "v2rayng://install-sub",
    "v2rayng://install-config",
    "sing-box://import-remote-profile",
    "nekobox://import",
];

fn is_subscription_deeplink(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with("sub://") {
        return true;
    }
    if DEEPLINK_PATH_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    DEEPLINK_QUERY_PREFIXES.iter().any(|p| {
        lower.starts_with(p)
            && matches!(lower.as_bytes().get(p.len()), Some(b'?') | Some(b'/'))
    })
}

fn happ_crypt_error() -> ZhubError {
    ZhubError::validation(
        "url",
        "Ссылка happ://crypt... зашифрована закрытым RSA-ключом приложения Happ — сторонние клиенты не могут её расшифровать. В боте или личном кабинете скопируйте обычную HTTPS-подписку, ссылку happ://add/... или vless:// ключ.",
    )
}

/// Unwraps client deeplink wrappers like `happ://add/https://...`, `v2raytun://import/https://...`,
/// `hiddify://import/...`, `clash://install-config?url=...`, `sing-box://import-remote-profile?url=...`,
/// `nekobox://import?url=...`, `sub://<base64-url>` into the underlying HTTPS URL.
/// Rejects proprietary RSA-encrypted `happ://crypt*` links with a clear explanation.
pub fn unwrap_subscription_url(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("happ://crypt") {
        return Err(happ_crypt_error());
    }

    if lower.starts_with("sub://") {
        let rest = &trimmed[6..];
        let b64_part = rest.split('#').next().unwrap_or(rest).trim();
        let decoded = decode64(b64_part)
            .map_err(|e| ZhubError::validation("url", format!("invalid sub:// base64 URL: {e}")))?;
        let candidate = decoded.trim();
        if candidate.to_ascii_lowercase().starts_with("happ://crypt") {
            return Err(happ_crypt_error());
        }
        if is_subscription_deeplink(candidate) {
            return unwrap_subscription_url(candidate);
        }
        return Ok(candidate.to_string());
    }

    for prefix in DEEPLINK_PATH_PREFIXES {
        if lower.starts_with(prefix) {
            let rest = trimmed[prefix.len()..].trim();
            let rest_lower = rest.to_ascii_lowercase();
            let candidate = if rest_lower.starts_with("https%3a") || rest_lower.starts_with("http%3a") {
                percent_decode(rest)
            } else {
                rest.to_string()
            };
            return Ok(candidate.trim().to_string());
        }
    }

    for prefix in DEEPLINK_QUERY_PREFIXES {
        if lower.starts_with(prefix)
            && matches!(lower.as_bytes().get(prefix.len()), Some(b'?') | Some(b'/'))
        {
            if let Ok(parsed) = Url::parse(trimmed) {
                for (k, v) in parsed.query_pairs() {
                    if k.eq_ignore_ascii_case("url") && !v.trim().is_empty() {
                        return Ok(v.trim().to_string());
                    }
                }
            }
            if let Some((_, query)) = trimmed.split_once('?') {
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k.eq_ignore_ascii_case("url") {
                            let decoded = percent_decode(v);
                            if !decoded.trim().is_empty() {
                                return Ok(decoded.trim().to_string());
                            }
                        }
                    }
                }
            }
            return Err(ZhubError::validation(
                "url",
                format!("deeplink '{prefix}' is missing required 'url' query parameter"),
            ));
        }
    }

    Ok(trimmed.to_string())
}

fn convert_xray_outbound(ob: &Map<String, Value>, fallback_name: &str) -> ZhubResult<Option<VpnProfileSecret>> {
    let proto = ob
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if matches!(proto.as_str(), "" | "freedom" | "blackhole" | "dns" | "loopback" | "direct" | "block") {
        return Ok(None);
    }

    let settings = ob
        .get("settings")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ZhubError::validation("xray", format!("outbound '{proto}' missing settings")))?;

    let mut out = Map::new();
    let server: String;
    let port: u16;
    let kind: String;

    match proto.as_str() {
        "vless" => {
            let vnext = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing settings.vnext[0]"))?;
            server = vnext
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing vnext.address"))?
                .to_string();
            port = vnext
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.vless", "invalid vnext.port"))?;
            let user = vnext
                .get("users")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing vnext.users[0]"))?;
            let uid_raw = user
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing user.id"))?;
            let parsed_uuid = Uuid::parse_str(uid_raw)
                .map_err(|_| ZhubError::validation("xray.vless", "invalid user.id UUID"))?;
            let enc = user.get("encryption").and_then(|v| v.as_str()).unwrap_or("none");
            if !enc.is_empty() && enc != "none" {
                return Err(ZhubError::validation("xray.vless", "unsupported VLESS encryption"));
            }

            out.insert("type".to_string(), json!("vless"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
            if let Some(flow) = user.get("flow").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                out.insert("flow".to_string(), json!(flow));
            }
            kind = "vless".to_string();
        }
        "vmess" => {
            let vnext = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing settings.vnext[0]"))?;
            server = vnext
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing vnext.address"))?
                .to_string();
            port = vnext
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.vmess", "invalid vnext.port"))?;
            let user = vnext
                .get("users")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing vnext.users[0]"))?;
            let uid_raw = user
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing user.id"))?;
            let parsed_uuid = Uuid::parse_str(uid_raw)
                .map_err(|_| ZhubError::validation("xray.vmess", "invalid user.id UUID"))?;
            let scy = user.get("security").and_then(|v| v.as_str()).unwrap_or("auto");
            let aid = user.get("alterId").and_then(|v| v.as_u64()).unwrap_or(0);

            out.insert("type".to_string(), json!("vmess"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
            out.insert("security".to_string(), json!(scy));
            out.insert("alter_id".to_string(), json!(aid));
            kind = "vmess".to_string();
        }
        "trojan" => {
            let srv = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.trojan", "missing settings.servers[0]"))?;
            server = srv
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.trojan", "missing server address"))?
                .to_string();
            port = srv
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.trojan", "invalid server port"))?;
            let pw = srv
                .get("password")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.trojan", "missing password"))?;

            out.insert("type".to_string(), json!("trojan"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("password".to_string(), json!(pw));
            kind = "trojan".to_string();
        }
        "shadowsocks" => {
            let srv = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing settings.servers[0]"))?;
            server = srv
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing server address"))?
                .to_string();
            port = srv
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.ss", "invalid server port"))?;
            let method = srv
                .get("method")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing method"))?;
            let pw = srv
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing password"))?;

            out.insert("type".to_string(), json!("shadowsocks"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("method".to_string(), json!(method));
            out.insert("password".to_string(), json!(pw));
            kind = "shadowsocks".to_string();
        }
        "hysteria" | "hysteria2" => {
            server = settings
                .get("address")
                .or_else(|| settings.get("server"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.hysteria", "missing server address"))?
                .to_string();
            port = settings
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.hysteria", "invalid server port"))?;
            let hs = ob
                .get("streamSettings")
                .and_then(|s| s.get("hysteriaSettings"))
                .and_then(|v| v.as_object());
            let pw = hs
                .and_then(|m| m.get("auth").or_else(|| m.get("password")))
                .or_else(|| settings.get("auth").or_else(|| settings.get("password")))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.hysteria", "missing hysteria auth"))?;

            out.insert("type".to_string(), json!("hysteria2"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("password".to_string(), json!(pw));
            kind = "hysteria2".to_string();
        }
        other => {
            return Err(ZhubError::validation(
                "xray",
                format!("unsupported Xray outbound protocol '{other}'"),
            ));
        }
    }

    // Parse Xray streamSettings (TLS, Reality, Transport)
    if let Some(stream) = ob.get("streamSettings").and_then(|v| v.as_object()) {
        let security = stream
            .get("security")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .to_ascii_lowercase();

        if security == "tls" {
            let ts = stream.get("tlsSettings").and_then(|v| v.as_object());
            if ts
                .and_then(|m| m.get("allowInsecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return Err(ZhubError::Security(
                    "profile disables TLS certificate verification".to_string(),
                ));
            }
            let sni = ts
                .and_then(|m| m.get("serverName"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&server);
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            if let Some(alpn) = ts.and_then(|m| m.get("alpn")).and_then(|v| v.as_array()) {
                let items: Vec<&str> = alpn
                    .iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !items.is_empty() {
                    tls_obj.insert("alpn".to_string(), json!(items));
                }
            }
            if let Some(fp) = ts
                .and_then(|m| m.get("fingerprint"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                tls_obj.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": fp }),
                );
            }
            out.insert("tls".to_string(), Value::Object(tls_obj));
        } else if security == "reality" {
            let rs = stream
                .get("realitySettings")
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.reality", "missing realitySettings"))?;
            let pbk = rs
                .get("publicKey")
                .or_else(|| rs.get("pbk"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.reality", "publicKey is required"))?;
            let sid = rs
                .get("shortId")
                .or_else(|| rs.get("sid"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sni = rs
                .get("serverName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&server);
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            if let Some(fp) = rs
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                tls_obj.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": fp }),
                );
            }
            tls_obj.insert(
                "reality".to_string(),
                json!({ "enabled": true, "public_key": pbk, "short_id": sid }),
            );
            out.insert("tls".to_string(), Value::Object(tls_obj));
        }

        let net = stream
            .get("network")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if kind != "hysteria2" && net != "hysteria" && net != "hysteria2" {
            let mut q = HashMap::new();
            q.insert("type".to_string(), net.clone());
            match net.as_str() {
                "ws" => {
                    if let Some(ws) = stream.get("wsSettings").and_then(|v| v.as_object()) {
                        if let Some(p) = ws.get("path").and_then(|v| v.as_str()) {
                            q.insert("path".to_string(), p.to_string());
                        }
                        let host = ws
                            .get("host")
                            .and_then(|v| v.as_str())
                            .or_else(|| {
                                ws.get("headers")
                                    .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                                    .and_then(|v| v.as_str())
                            });
                        if let Some(h) = host {
                            q.insert("host".to_string(), h.to_string());
                        }
                    }
                }
                "grpc" => {
                    if let Some(g) = stream.get("grpcSettings").and_then(|v| v.as_object()) {
                        if let Some(sn) = g.get("serviceName").and_then(|v| v.as_str()) {
                            q.insert("serviceName".to_string(), sn.to_string());
                        }
                    }
                }
                "httpupgrade" => {
                    if let Some(hu) = stream.get("httpupgradeSettings").and_then(|v| v.as_object()) {
                        if let Some(p) = hu.get("path").and_then(|v| v.as_str()) {
                            q.insert("path".to_string(), p.to_string());
                        }
                        if let Some(h) = hu.get("host").and_then(|v| v.as_str()) {
                            q.insert("host".to_string(), h.to_string());
                        }
                    }
                }
                _ => {}
            }
            apply_transport(&mut out, &q)?;
        }
    }

    let tag_name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && !matches!(*s, "proxy" | "out" | "outbound"));
    let final_name = if !fallback_name.is_empty() {
        fallback_name.to_string()
    } else if let Some(t) = tag_name {
        t.to_string()
    } else {
        server
    };

    Ok(Some(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(&final_name),
        kind,
        outbound: Some(Value::Object(out)),
        endpoint: None,
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    }))
}

fn convert_singbox_wireguard(
    ob: &Map<String, Value>,
    fallback_name: &str,
) -> ZhubResult<VpnProfileSecret> {
    let priv_key = ob
        .get("private_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::validation("singbox.wireguard", "missing private_key"))?;
    validate_wg_key(priv_key, "singbox.wireguard.private_key")?;

    let addr_val = ob.get("address").or_else(|| ob.get("local_address"));
    let mut addresses = Vec::new();
    match addr_val {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    addresses.push(parse_ip_interface(s)?);
                }
            }
        }
        Some(Value::String(s)) => {
            for item in s.split(',') {
                if !item.trim().is_empty() {
                    addresses.push(parse_ip_interface(item)?);
                }
            }
        }
        _ => {}
    }
    if addresses.is_empty() {
        return Err(ZhubError::validation(
            "singbox.wireguard",
            "missing wireguard address / local_address",
        ));
    }

    let mtu = ob
        .get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|m| u32::try_from(m).ok())
        .filter(|&m| m > 0)
        .unwrap_or(1408);

    let mut peers = Vec::new();
    let mut first_server = String::new();

    if let Some(peer_arr) = ob.get("peers").and_then(|v| v.as_array()) {
        for (peer_index, pval) in peer_arr.iter().enumerate() {
            let Some(pobj) = pval.as_object() else {
                continue;
            };
            let host = pobj
                .get("address")
                .or_else(|| pobj.get("server"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("singbox.wireguard", "peer missing address"))?;
            let port = pobj
                .get("port")
                .or_else(|| pobj.get("server_port"))
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("singbox.wireguard", "peer missing port"))?;
            let pub_key = pobj
                .get("public_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZhubError::validation("singbox.wireguard", "peer missing public_key")
                })?;
            validate_wg_key(pub_key, "singbox.wireguard.public_key")?;

            // The upstream Listable<Prefix> accepts a single prefix or a list.
            // Neither a missing policy nor malformed entries imply a default route.
            let field = "singbox.wireguard.allowed_ips";
            let routes: &[Value] = match pobj.get("allowed_ips") {
                Some(Value::Array(list)) if !list.is_empty() => list,
                Some(single @ Value::String(_)) => std::slice::from_ref(single),
                _ => return Err(ZhubError::validation(field, format!(
                    "peer {}: expected one or more explicit allowed IP prefixes", peer_index + 1
                ))),
            };
            let mut allowed_ips = Vec::with_capacity(routes.len());
            for (route_index, item) in routes.iter().enumerate() {
                let net = item.as_str().and_then(|v| v.trim().parse::<IpNet>().ok())
                    .ok_or_else(|| ZhubError::validation(field, format!(
                        "peer {}, prefix {}: invalid CIDR", peer_index + 1, route_index + 1
                    )))?;
                allowed_ips.push(net.trunc().to_string());
            }

            let mut clean_peer = Map::new();
            clean_peer.insert("address".to_string(), json!(strip_ipv6_brackets(host)));
            clean_peer.insert("port".to_string(), json!(port));
            clean_peer.insert("public_key".to_string(), json!(pub_key));
            clean_peer.insert("allowed_ips".to_string(), json!(allowed_ips));
            if let Some(psk) = pobj
                .get("pre_shared_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                validate_wg_key(psk, "singbox.wireguard.pre_shared_key")?;
                clean_peer.insert("pre_shared_key".to_string(), json!(psk));
            }
            if let Some(res) = pobj.get("reserved") {
                clean_peer.insert("reserved".to_string(), res.clone());
            }
            if let Some(ka) = pobj
                .get("persistent_keepalive_interval")
                .and_then(|v| v.as_u64())
                .and_then(|k| u32::try_from(k).ok())
            {
                clean_peer.insert("persistent_keepalive_interval".to_string(), json!(ka));
            }
            if first_server.is_empty() {
                first_server = strip_ipv6_brackets(host).to_string();
            }
            peers.push(Value::Object(clean_peer));
        }
    } else {
        // Legacy sing-box outbound wireguard schema -> normalize to modern endpoint
        let host = ob
            .get("server")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZhubError::validation("singbox.wireguard", "missing server"))?;
        let port = ob
            .get("server_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| ZhubError::validation("singbox.wireguard", "invalid server_port"))?;
        let pub_key = ob
            .get("peer_public_key")
            .or_else(|| ob.get("public_key"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ZhubError::validation("singbox.wireguard", "missing peer_public_key")
            })?;
        validate_wg_key(pub_key, "singbox.wireguard.public_key")?;

        let mut clean_peer = Map::new();
        clean_peer.insert("address".to_string(), json!(strip_ipv6_brackets(host)));
        clean_peer.insert("port".to_string(), json!(port));
        clean_peer.insert("public_key".to_string(), json!(pub_key));
        clean_peer.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
        if let Some(psk) = ob
            .get("pre_shared_key")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            validate_wg_key(psk, "singbox.wireguard.pre_shared_key")?;
            clean_peer.insert("pre_shared_key".to_string(), json!(psk));
        }
        if let Some(res) = ob.get("reserved") {
            clean_peer.insert("reserved".to_string(), res.clone());
        }
        first_server = strip_ipv6_brackets(host).to_string();
        peers.push(Value::Object(clean_peer));
    }

    if peers.is_empty() {
        return Err(ZhubError::validation(
            "singbox.wireguard",
            "wireguard config must contain at least one peer",
        ));
    }

    let endpoint = json!({
        "type": "wireguard",
        "tag": "vpn",
        "system": false,
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu,
        "peers": peers,
    });

    let name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "proxy" && *s != "vpn")
        .unwrap_or(if !fallback_name.is_empty() {
            fallback_name
        } else {
            &first_server
        });

    Ok(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(name),
        kind: "wireguard".to_string(),
        outbound: None,
        endpoint: Some(endpoint),
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    })
}

fn convert_singbox_outbound(
    ob: &Map<String, Value>,
    fallback_name: &str,
) -> ZhubResult<Option<VpnProfileSecret>> {
    let raw_kind = ob
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        raw_kind.as_str(),
        "" | "direct" | "block" | "dns" | "selector" | "urltest"
    ) {
        return Ok(None);
    }
    if !matches!(
        raw_kind.as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria2"
            | "hysteria"
            | "tuic"
            | "anytls"
            | "wireguard"
            | "socks"
            | "socks5"
            | "http"
            | "ssh"
    ) {
        return Err(ZhubError::validation(
            "singbox",
            format!("unsupported sing-box outbound type '{raw_kind}'"),
        ));
    }

    let mut clean_val = Value::Object(ob.clone());
    sanitize_and_reject_path_fields(&mut clean_val)?;
    let Value::Object(mut clean_ob) = clean_val else {
        unreachable!();
    };

    if clean_ob
        .get("tls")
        .and_then(|t| t.get("insecure"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Err(ZhubError::Security(
            "profile disables TLS certificate verification".to_string(),
        ));
    }

    if raw_kind == "wireguard" {
        return Ok(Some(convert_singbox_wireguard(&clean_ob, fallback_name)?));
    }

    let kind = if raw_kind == "socks5" {
        "socks".to_string()
    } else {
        raw_kind
    };
    clean_ob.insert("type".to_string(), json!(kind));

    let server = clean_ob
        .get("server")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::validation("singbox", "missing outbound server"))?
        .to_string();

    let port = match clean_ob
        .get("server_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)
    {
        Some(p) => p,
        None if kind == "ssh" && !clean_ob.contains_key("server_port") => {
            clean_ob.insert("server_port".to_string(), json!(22));
            22
        }
        None => {
            return Err(ZhubError::validation(
                "singbox",
                "invalid outbound server_port",
            ));
        }
    };
    let _ = port;

    // Fields required by the supported sing-box outbound schemas. Validate
    // presence and string type only; do not normalize or echo credentials.
    let credential = match kind.as_str() {
        "vless" | "vmess" => Some("uuid"),
        "trojan" => Some("password"),
        _ => None,
    };
    if let Some(field) = credential {
        if !clean_ob.get(field).and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
            return Err(ZhubError::validation("singbox", format!("missing or invalid required {field}")));
        }
    }

    match kind.as_str() {
        "shadowsocks" => {
            if let Some(plugin_raw) = clean_ob
                .get("plugin")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                let opts_raw = clean_ob
                    .get("plugin_opts")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let (norm_plugin, norm_opts) =
                    validate_and_normalize_ss_plugin(&plugin_raw, opts_raw.as_deref())?;
                clean_ob.insert("plugin".to_string(), json!(norm_plugin));
                if let Some(opts) = norm_opts {
                    clean_ob.insert("plugin_opts".to_string(), json!(opts));
                }
            }
        }
        "hysteria" => {
            if let Some(obfs_val) = clean_ob.get("obfs") {
                if !obfs_val.is_string() && !obfs_val.is_null() {
                    return Err(ZhubError::validation(
                        "singbox.hysteria",
                        "hysteria v1 obfs must be a plain string",
                    ));
                }
            }
            if !clean_ob.contains_key("auth_str") && !clean_ob.contains_key("auth") {
                if let Some(pw) = clean_ob.remove("password") {
                    if let Some(pw_s) = pw.as_str().filter(|s| !s.is_empty()) {
                        clean_ob.insert("auth_str".to_string(), json!(pw_s));
                    }
                }
            }
            let has_up = clean_ob
                .get("up_mbps")
                .and_then(|v| v.as_u64())
                .map(|n| n > 0)
                .unwrap_or(false)
                || clean_ob
                    .get("up")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
            if !has_up {
                clean_ob.insert("up_mbps".to_string(), json!(50));
            }
            let has_down = clean_ob
                .get("down_mbps")
                .and_then(|v| v.as_u64())
                .map(|n| n > 0)
                .unwrap_or(false)
                || clean_ob
                    .get("down")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
            if !has_down {
                clean_ob.insert("down_mbps".to_string(), json!(100));
            }
        }
        "socks" => {
            if let Some(ver_val) = clean_ob.get("version").cloned() {
                let ver_str = match ver_val {
                    Value::String(s) => s.trim().to_ascii_lowercase(),
                    Value::Number(n) => n.to_string(),
                    _ => {
                        return Err(ZhubError::validation(
                            "singbox.socks",
                            "invalid socks version",
                        ))
                    }
                };
                if !matches!(ver_str.as_str(), "4" | "4a" | "5") {
                    return Err(ZhubError::validation(
                        "singbox.socks",
                        format!("unsupported socks version '{ver_str}'"),
                    ));
                }
                clean_ob.insert("version".to_string(), json!(ver_str));
            } else {
                clean_ob.insert("version".to_string(), json!("5"));
            }
        }
        "ssh" => {
            if !clean_ob.contains_key("user") {
                if let Some(u_val) = clean_ob.remove("username") {
                    clean_ob.insert("user".to_string(), u_val);
                }
            }
            if clean_ob
                .get("user")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(ZhubError::validation("singbox.ssh", "missing ssh user"));
            }
        }
        _ => {}
    }

    let name = clean_ob
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "proxy" && *s != "vpn")
        .unwrap_or(if !fallback_name.is_empty() {
            fallback_name
        } else {
            &server
        })
        .to_string();

    Ok(Some(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(&name),
        kind,
        outbound: Some(Value::Object(clean_ob)),
        endpoint: None,
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
    }))
}

fn process_json_config_obj(
    obj: &Map<String, Value>,
    idx_label: &str,
    default_name: &str,
    profiles: &mut Vec<VpnProfileSecret>,
    rejected: &mut Vec<String>,
    notices: &mut Vec<String>,
) -> ZhubResult<()> {
    // A selector/urltest outbound uses an array of tag strings named
    // "outbounds"; those tags are not malformed entries of a config document.
    if obj.get("type").and_then(Value::as_str).is_some_and(|kind|
        kind.eq_ignore_ascii_case("selector") || kind.eq_ignore_ascii_case("urltest"))
    {
        return Ok(());
    }
    let remarks = obj
        .get("remarks")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name);

    let outbounds = obj.get("outbounds").and_then(|v| v.as_array());
    let endpoints = obj.get("endpoints").and_then(|v| v.as_array());

    check_document_count(outbounds.map_or(0, Vec::len) + endpoints.map_or(0, Vec::len))?;
    if outbounds.is_none() && endpoints.is_none() {
        rejected.push(format!("{idx_label}: missing outbounds/endpoints array"));
        return check_document_count(profiles.len() + rejected.len());
    }

    // Parse modern sing-box 1.11+ `endpoints` array (e.g. wireguard)
    if let Some(eps) = endpoints {
        for (index, ep_val) in eps.iter().enumerate() {
            let Some(ep) = ep_val.as_object() else {
                rejected.push(format!("{idx_label}: endpoint {}: expected an object", index + 1));
                check_document_count(profiles.len() + rejected.len())?;
                continue;
            };
            match convert_singbox_outbound(ep, remarks) {
                Ok(Some(prof)) => profiles.push(prof),
                Ok(None) => {}
                Err(err) => rejected.push(format!("{idx_label}: {err}")),
            }
            check_document_count(profiles.len() + rejected.len())?;
        }
    }

    let Some(outbounds) = outbounds else {
        return check_document_count(profiles.len() + rejected.len());
    };

    // Detect Xray (`protocol`) vs sing-box (`type`)
    let is_xray = outbounds
        .iter()
        .any(|o| o.get("protocol").and_then(|v| v.as_str()).is_some());

    let mut added_from_cfg = false;
    let mut last_err: Option<String> = None;

    for (index, ob_val) in outbounds.iter().enumerate() {
        let Some(ob) = ob_val.as_object() else {
            rejected.push(format!("{idx_label}: outbound {}: expected an object", index + 1));
            check_document_count(profiles.len() + rejected.len())?;
            continue;
        };
        if is_xray {
            if added_from_cfg {
                // Preserve Xray's first-usable-node policy, but continue to
                // account for malformed structural entries in this document.
                continue;
            }
            match convert_xray_outbound(ob, remarks) {
                Ok(Some(prof)) => {
                    profiles.push(prof);
                    added_from_cfg = true;
                }
                Ok(None) => {}
                Err(err) => {
                    last_err = Some(err.to_string());
                }
            }
        } else {
            match convert_singbox_outbound(ob, remarks) {
                Ok(Some(prof)) => {
                    profiles.push(prof);
                    added_from_cfg = true;
                }
                Ok(None) => {}
                Err(err) => {
                    rejected.push(format!("{idx_label}: {err}"));
                }
            }
        }
        check_document_count(profiles.len() + rejected.len())?;
    }

    if is_xray && !added_from_cfg {
        if let Some(err) = last_err {
            rejected.push(format!("{remarks}: {err}"));
        } else if !remarks.is_empty() && remarks != default_name {
            // Blackhole-only notice item (e.g. HWID device limit / expired subscription)
            let desc = obj
                .get("meta")
                .and_then(|m| m.get("serverDescription"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(d) = desc {
                notices.push(format!("{remarks} ({d})"));
            } else {
                notices.push(remarks.to_string());
            }
        }
    }
    check_document_count(profiles.len() + rejected.len())
}

fn parse_json_subscription(
    trimmed: &str,
    default_name: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| ZhubError::validation("json", format!("invalid JSON subscription: {e}")))?;

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();
    let mut notices = Vec::new();

    match val {
        Value::Array(items) => {
            check_document_count(items.len())?;
            for (idx, item) in items.iter().enumerate() {
                if let Some(obj) = item.as_object() {
                    if obj.get("outbounds").is_some() || obj.get("endpoints").is_some() {
                        process_json_config_obj(
                            obj,
                            &format!("item {}", idx + 1),
                            default_name,
                            &mut profiles,
                            &mut rejected,
                            &mut notices,
                        )?;
                    } else if obj.get("protocol").is_some() {
                        match convert_xray_outbound(obj, default_name) {
                            Ok(Some(p)) => profiles.push(p),
                            Ok(None) => {}
                            Err(e) => rejected.push(format!("item {}: {e}", idx + 1)),
                        }
                    } else if obj.get("type").is_some() {
                        match convert_singbox_outbound(obj, default_name) {
                            Ok(Some(p)) => profiles.push(p),
                            Ok(None) => {}
                            Err(e) => rejected.push(format!("item {}: {e}", idx + 1)),
                        }
                    }
                } else {
                    rejected.push(format!("item {}: expected an object", idx + 1));
                }
                check_document_count(profiles.len() + rejected.len())?;
            }
        }
        Value::Object(obj) => {
            if obj.get("outbounds").is_some() || obj.get("endpoints").is_some() {
                process_json_config_obj(
                    &obj,
                    "config",
                    default_name,
                    &mut profiles,
                    &mut rejected,
                    &mut notices,
                )?;
            } else if obj.get("protocol").is_some() {
                if let Some(p) = convert_xray_outbound(&obj, default_name)? {
                    profiles.push(p);
                }
            } else if obj.get("type").is_some() {
                if let Some(p) = convert_singbox_outbound(&obj, default_name)? {
                    profiles.push(p);
                }
            } else {
                return Err(ZhubError::validation(
                    "json",
                    "JSON does not contain supported Xray or sing-box outbounds",
                ));
            }
        }
        _ => {
            return Err(ZhubError::validation(
                "json",
                "expected JSON object or array of VPN configs",
            ));
        }
    }

    if profiles.is_empty() && rejected.is_empty() {
        if !notices.is_empty() {
            return Err(ZhubError::validation("subscription", notices.join(" · ")));
        }
        return Err(ZhubError::validation(
            "json",
            "Подписка вернула пустой список серверов (0 профилей) — возможно, превышен лимит устройств (HWID) в кабинете провайдера или подписка неактивна.",
        ));
    }

    Ok((profiles, rejected))
}

fn unquote_yaml_val(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Lightweight parser for Clash / Mihomo YAML `proxies:` lists (block-style & flow-style).
fn parse_clash_yaml_proxies(
    text: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let mut entries: Vec<HashMap<String, String>> = Vec::new();
    let mut in_proxies = false;
    let mut current: Option<HashMap<String, String>> = None;
    let mut sub_prefix: Option<String> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 && !(in_proxies && trimmed.starts_with("- ")) {
            if let Some(cur) = current.take() {
                push_document_entry(&mut entries, cur)?;
            }
            sub_prefix = None;
            in_proxies = trimmed == "proxies:" || trimmed.starts_with("proxies:");
            continue;
        }
        if !in_proxies {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- ") {
            if let Some(cur) = current.take() {
                push_document_entry(&mut entries, cur)?;
            }
            sub_prefix = None;
            let mut map = HashMap::new();
            let rest_t = rest.trim();
            if rest_t.starts_with('{') && rest_t.ends_with('}') {
                let inner = &rest_t[1..rest_t.len() - 1];
                for part in inner.split(',') {
                    if let Some((k, v)) = part.split_once(':') {
                        map.insert(k.trim().to_ascii_lowercase(), unquote_yaml_val(v));
                    }
                }
                push_document_entry(&mut entries, map)?;
                continue;
            }
            if let Some((k, v)) = rest_t.split_once(':') {
                map.insert(k.trim().to_ascii_lowercase(), unquote_yaml_val(v));
            }
            current = Some(map);
        } else if let Some(ref mut map) = current {
            if let Some((k, v)) = trimmed.split_once(':') {
                let key_l = k.trim().to_ascii_lowercase();
                let val_t = v.trim();
                if val_t.is_empty() {
                    sub_prefix = Some(key_l);
                } else {
                    let full_key = if let Some(ref sp) = sub_prefix {
                        if indent >= 6 {
                            format!("{sp}.{key_l}")
                        } else {
                            sub_prefix = None;
                            key_l
                        }
                    } else {
                        key_l
                    };
                    map.insert(full_key, unquote_yaml_val(val_t));
                }
            }
        }
    }
    if let Some(cur) = current.take() {
        push_document_entry(&mut entries, cur)?;
    }

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();
    let mut notices = Vec::new();

    for (idx, m) in entries.into_iter().enumerate() {
        let ptype = m.get("type").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let name = m.get("name").cloned().unwrap_or_else(|| format!("Node {}", idx + 1));
        let server = m.get("server").cloned().unwrap_or_default();
        let port: u16 = m.get("port").and_then(|s| s.parse().ok()).unwrap_or(0);

        if port == 1 || server == "127.0.0.1" || server == "0.0.0.0" {
            if !name.trim().is_empty() {
                notices.push(name.trim().to_string());
            }
            continue;
        }
        if server.is_empty() || port == 0 {
            continue;
        }
        if m.get("skip-cert-verify").map(|v| is_insecure_flag(v)).unwrap_or(false) {
            rejected.push(format!("{name}: profile disables TLS certificate verification"));
            continue;
        }

        let mut out = Map::new();
        let kind: &str;
        let mut default_alpn: Option<Vec<&str>> = None;
        match ptype.as_str() {
            "vless" => {
                let Some(uuid_s) = m.get("uuid").and_then(|u| Uuid::parse_str(u).ok()) else {
                    rejected.push(format!("{name}: invalid VLESS UUID"));
                    continue;
                };
                out.insert("type".to_string(), json!("vless"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("uuid".to_string(), json!(uuid_s.to_string()));
                if let Some(flow) = m.get("flow").filter(|s| !s.is_empty()) {
                    out.insert("flow".to_string(), json!(flow));
                }
                kind = "vless";
            }
            "trojan" => {
                let Some(pw) = m.get("password").filter(|s| !s.is_empty()) else {
                    rejected.push(format!("{name}: missing trojan password"));
                    continue;
                };
                out.insert("type".to_string(), json!("trojan"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("password".to_string(), json!(pw));
                kind = "trojan";
            }
            "hysteria2" => {
                let Some(pw) = m.get("password").filter(|s| !s.is_empty()) else {
                    rejected.push(format!("{name}: missing hysteria2 password"));
                    continue;
                };
                out.insert("type".to_string(), json!("hysteria2"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("password".to_string(), json!(pw));
                kind = "hysteria2";
            }
            "hysteria" => {
                out.insert("type".to_string(), json!("hysteria"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                if let Some(auth) = m
                    .get("auth-str")
                    .or_else(|| m.get("auth_str"))
                    .or_else(|| m.get("auth"))
                    .filter(|s| !s.is_empty())
                {
                    out.insert("auth_str".to_string(), json!(auth));
                }
                let up_mbps = m
                    .get("up")
                    .or_else(|| m.get("up-speed"))
                    .and_then(|s| parse_mbps_u32(s))
                    .unwrap_or(50);
                let down_mbps = m
                    .get("down")
                    .or_else(|| m.get("down-speed"))
                    .and_then(|s| parse_mbps_u32(s))
                    .unwrap_or(100);
                out.insert("up_mbps".to_string(), json!(up_mbps));
                out.insert("down_mbps".to_string(), json!(down_mbps));
                if let Some(obfs) = m
                    .get("obfs")
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                {
                    out.insert("obfs".to_string(), json!(obfs));
                }
                default_alpn = Some(vec!["h3"]);
                kind = "hysteria";
            }
            "tuic" => {
                let Some(uuid_s) = m.get("uuid").and_then(|u| Uuid::parse_str(u).ok()) else {
                    rejected.push(format!("{name}: invalid TUIC UUID"));
                    continue;
                };
                out.insert("type".to_string(), json!("tuic"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("uuid".to_string(), json!(uuid_s.to_string()));
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                let cc = m
                    .get("congestion-controller")
                    .or_else(|| m.get("congestion-control"))
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| matches!(s.as_str(), "cubic" | "new_reno" | "bbr"))
                    .unwrap_or_else(|| "bbr".to_string());
                out.insert("congestion_control".to_string(), json!(cc));
                if let Some(mode) = m
                    .get("udp-relay-mode")
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| matches!(s.as_str(), "native" | "quic"))
                {
                    out.insert("udp_relay_mode".to_string(), json!(mode));
                }
                if m.get("reduce-rtt").map(|v| is_insecure_flag(v)).unwrap_or(false) {
                    out.insert("zero_rtt_handshake".to_string(), json!(true));
                }
                default_alpn = Some(vec!["h3"]);
                kind = "tuic";
            }
            "anytls" => {
                let Some(pw) = m.get("password").filter(|s| !s.is_empty()) else {
                    rejected.push(format!("{name}: missing anytls password"));
                    continue;
                };
                out.insert("type".to_string(), json!("anytls"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("password".to_string(), json!(pw));
                kind = "anytls";
            }
            "wireguard" => {
                let (Some(priv_key), Some(pub_key)) = (
                    m.get("private-key").filter(|s| !s.is_empty()),
                    m.get("public-key").filter(|s| !s.is_empty()),
                ) else {
                    rejected.push(format!("{name}: missing wireguard private-key/public-key"));
                    continue;
                };
                if let Err(err) = validate_wg_key(priv_key, "clash.wireguard.private_key")
                    .and_then(|_| validate_wg_key(pub_key, "clash.wireguard.public_key"))
                {
                    rejected.push(format!("{name}: {err}"));
                    continue;
                }
                let mut addresses = Vec::new();
                if let Some(ip4) = m.get("ip").filter(|s| !s.is_empty()) {
                    match parse_ip_interface(ip4) {
                        Ok(a) => addresses.push(a),
                        Err(e) => {
                            rejected.push(format!("{name}: {e}"));
                            continue;
                        }
                    }
                }
                if let Some(ip6) = m.get("ipv6").filter(|s| !s.is_empty()) {
                    match parse_ip_interface(ip6) {
                        Ok(a) => addresses.push(a),
                        Err(e) => {
                            rejected.push(format!("{name}: {e}"));
                            continue;
                        }
                    }
                }
                if addresses.is_empty() {
                    addresses.push("10.0.0.2/32".to_string());
                }
                let mtu: u32 = m
                    .get("mtu")
                    .and_then(|s| s.parse().ok())
                    .filter(|&v| v > 0)
                    .unwrap_or(1408);
                let mut peer_obj = Map::new();
                peer_obj.insert("address".to_string(), json!(strip_ipv6_brackets(&server)));
                peer_obj.insert("port".to_string(), json!(port));
                peer_obj.insert("public_key".to_string(), json!(pub_key));
                peer_obj.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
                if let Some(psk) = m.get("pre-shared-key").filter(|s| !s.is_empty()) {
                    if let Err(e) = validate_wg_key(psk, "clash.wireguard.pre_shared_key") {
                        rejected.push(format!("{name}: {e}"));
                        continue;
                    }
                    peer_obj.insert("pre_shared_key".to_string(), json!(psk));
                }
                if let Some(res_raw) = m.get("reserved").filter(|s| !s.is_empty()) {
                    if let Ok(bytes) = parse_reserved_bytes(res_raw) {
                        peer_obj.insert("reserved".to_string(), json!(bytes));
                    }
                }
                let endpoint = json!({
                    "type": "wireguard",
                    "tag": "vpn",
                    "system": false,
                    "address": addresses,
                    "private_key": priv_key,
                    "mtu": mtu,
                    "peers": [Value::Object(peer_obj)],
                });
                profiles.push(VpnProfileSecret {
                    id: Uuid::new_v4().simple().to_string(),
                    name: truncate_name(&name),
                    kind: "wireguard".to_string(),
                    outbound: None,
                    endpoint: Some(endpoint),
                    ovpn_config: None,
                    awg_config: None,
                    source_url: None,
                    source_group: None,
        awg_junk: None,
        dns_server: None,
                });
                continue;
            }
            "socks5" | "socks" | "socks4" | "socks4a" => {
                let version = match ptype.as_str() {
                    "socks4" => "4",
                    "socks4a" => "4a",
                    _ => "5",
                };
                out.insert("type".to_string(), json!("socks"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("version".to_string(), json!(version));
                if let Some(u_name) = m.get("username").filter(|s| !s.is_empty()) {
                    out.insert("username".to_string(), json!(u_name));
                }
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                kind = "socks";
            }
            "http" | "https" => {
                out.insert("type".to_string(), json!("http"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                if let Some(u_name) = m.get("username").filter(|s| !s.is_empty()) {
                    out.insert("username".to_string(), json!(u_name));
                }
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                kind = "http";
            }
            "ssh" => {
                if m.get("private-key-path")
                    .or_else(|| m.get("private_key_path"))
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
                {
                    rejected.push(format!(
                        "{name}: local file path private-key-path is not allowed"
                    ));
                    continue;
                }
                let Some(user) = m
                    .get("username")
                    .or_else(|| m.get("user"))
                    .filter(|s| !s.is_empty())
                else {
                    rejected.push(format!("{name}: missing ssh username"));
                    continue;
                };
                out.insert("type".to_string(), json!("ssh"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("user".to_string(), json!(user));
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                if let Some(pk) = m.get("private-key").filter(|s| !s.is_empty()) {
                    out.insert("private_key".to_string(), json!(pk));
                }
                kind = "ssh";
            }
            "ss" | "shadowsocks" => {
                let (Some(cipher), Some(pw)) = (
                    m.get("cipher").filter(|s| !s.is_empty()),
                    m.get("password").filter(|s| !s.is_empty()),
                ) else {
                    rejected.push(format!("{name}: missing shadowsocks cipher/password"));
                    continue;
                };
                out.insert("type".to_string(), json!("shadowsocks"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("method".to_string(), json!(cipher));
                out.insert("password".to_string(), json!(pw));
                if let Some(plugin_raw) = m.get("plugin").filter(|s| !s.is_empty()) {
                    let mut opts_parts = Vec::new();
                    if plugin_raw.eq_ignore_ascii_case("obfs")
                        || plugin_raw.eq_ignore_ascii_case("obfs-local")
                        || plugin_raw.eq_ignore_ascii_case("simple-obfs")
                    {
                        if let Some(mode) = m.get("plugin-opts.mode").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("obfs={mode}"));
                        }
                        if let Some(host) = m.get("plugin-opts.host").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("obfs-host={host}"));
                        }
                    } else if plugin_raw.eq_ignore_ascii_case("v2ray-plugin") {
                        if m.get("plugin-opts.tls")
                            .map(|v| is_insecure_flag(v))
                            .unwrap_or(false)
                        {
                            opts_parts.push("tls".to_string());
                        }
                        if m.get("plugin-opts.skip-cert-verify")
                            .map(|v| is_insecure_flag(v))
                            .unwrap_or(false)
                        {
                            opts_parts.push("skip-cert-verify=true".to_string());
                        }
                        if let Some(mode) = m.get("plugin-opts.mode").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("mode={mode}"));
                        }
                        if let Some(host) = m.get("plugin-opts.host").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("host={host}"));
                        }
                        if let Some(path) = m.get("plugin-opts.path").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("path={path}"));
                        }
                    }
                    let opts_joined = (!opts_parts.is_empty()).then(|| opts_parts.join(";"));
                    match validate_and_normalize_ss_plugin(plugin_raw, opts_joined.as_deref()) {
                        Ok((norm_plugin, norm_opts)) => {
                            out.insert("plugin".to_string(), json!(norm_plugin));
                            if let Some(o) = norm_opts {
                                out.insert("plugin_opts".to_string(), json!(o));
                            }
                        }
                        Err(e) => {
                            rejected.push(format!("{name}: {e}"));
                            continue;
                        }
                    }
                }
                kind = "shadowsocks";
            }
            "vmess" => {
                let Some(uuid_s) = m.get("uuid").and_then(|u| Uuid::parse_str(u).ok()) else {
                    rejected.push(format!("{name}: invalid VMess UUID"));
                    continue;
                };
                out.insert("type".to_string(), json!("vmess"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("uuid".to_string(), json!(uuid_s.to_string()));
                out.insert(
                    "security".to_string(),
                    json!(m.get("cipher").map(|s| s.as_str()).unwrap_or("auto")),
                );
                out.insert(
                    "alter_id".to_string(),
                    json!(m.get("alterid").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0)),
                );
                kind = "vmess";
            }
            other => {
                rejected.push(format!("{name}: unsupported Clash proxy type '{other}'"));
                continue;
            }
        }

        let has_reality = m.contains_key("reality-opts.public-key");
        let tls_allowed = !matches!(kind, "shadowsocks" | "socks" | "ssh");
        let tls_on = tls_allowed
            && (matches!(kind, "hysteria2" | "hysteria" | "tuic" | "anytls" | "trojan")
                || ptype == "https"
                || has_reality
                || m.get("tls").map(|v| is_insecure_flag(v)).unwrap_or(false));
        if tls_on {
            let sni = m
                .get("servername")
                .or_else(|| m.get("sni"))
                .filter(|s| !s.is_empty())
                .map(|s| s.as_str())
                .unwrap_or(&server);
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            if let Some(alpn_raw) = m.get("alpn").filter(|s| !s.is_empty()) {
                let items: Vec<String> = alpn_raw
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split(',')
                    .map(unquote_yaml_val)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !items.is_empty() {
                    tls_obj.insert("alpn".to_string(), json!(items));
                }
            } else if let Some(alpn_items) = default_alpn {
                tls_obj.insert("alpn".to_string(), json!(alpn_items));
            }
            let out_kind_preview = out.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(fp) = m.get("client-fingerprint").filter(|s| !s.is_empty()) {
                if supports_utls_outbound_type(out_kind_preview) {
                    tls_obj.insert("utls".to_string(), json!({ "enabled": true, "fingerprint": fp }));
                }
            }
            if let Some(pbk) = m.get("reality-opts.public-key").filter(|s| !s.is_empty()) {
                let sid = m.get("reality-opts.short-id").map(|s| s.as_str()).unwrap_or("");
                tls_obj.insert(
                    "reality".to_string(),
                    json!({ "enabled": true, "public_key": pbk, "short_id": sid }),
                );
            }
            out.insert("tls".to_string(), Value::Object(tls_obj));
        }

        if matches!(kind, "vless" | "vmess" | "trojan") {
            let mut q = HashMap::new();
            if let Some(net) = m.get("network") {
                q.insert("type".to_string(), net.to_ascii_lowercase());
            }
            if let Some(p) = m.get("ws-opts.path") {
                q.insert("path".to_string(), p.clone());
            }
            if let Some(h) = m.get("ws-opts.headers.host") {
                q.insert("host".to_string(), h.clone());
            }
            if let Some(sn) = m.get("grpc-opts.grpc-service-name") {
                q.insert("serviceName".to_string(), sn.clone());
            }
            if let Err(err) = apply_transport(&mut out, &q) {
                rejected.push(format!("{name}: {err}"));
                continue;
            }
        }

        profiles.push(VpnProfileSecret {
            id: Uuid::new_v4().simple().to_string(),
            name: truncate_name(&name),
            kind: kind.to_string(),
            outbound: Some(Value::Object(out)),
            endpoint: None,
            ovpn_config: None,
            awg_config: None,
            source_url: None,
            source_group: None,
        awg_junk: None,
        dns_server: None,
        });
    }

    if profiles.is_empty() && rejected.is_empty() && !notices.is_empty() {
        return Err(ZhubError::validation("subscription", notices.join(" · ")));
    }

    Ok((profiles, rejected))
}

fn is_provider_notice_stub(profile: &VpnProfileSecret) -> bool {
    let summary = profile.to_summary(None);
    summary.port == Some(1)
        || (summary.server == "127.0.0.1" && summary.port.unwrap_or(0) <= 10)
        || (summary.server == "0.0.0.0" && summary.port.unwrap_or(0) <= 10)
}

/// Local, secret-free validation result for the Studio. This is format
/// compatibility, not a component/connection health verdict. No registration,
/// subscriptions, routing changes or persistence are performed by this call.
#[derive(Debug, serde::Serialize)]
pub struct LocalProfilePreview {
    pub format: &'static str,
    pub engine: &'static str,
    pub combined_eligible: bool,
    pub address_count: usize,
    pub route_count: usize,
    pub default_ipv4: bool,
    pub default_ipv6: bool,
    pub dns_explicit: bool,
    pub mtu: Option<u64>,
}

pub fn preview_local_vpn_profile(text: &str) -> ZhubResult<LocalProfilePreview> {
    let invalid = || ZhubError::validation("profile_studio", "invalid or unsupported local configuration");
    // Never treat a link, document or subscription as a Studio profile.
    if text.len() > 64 * 1024 || !has_interface_header(text) {
        return Err(invalid());
    }
    let (profiles, rejected) = import_profiles_report(text, None).map_err(|error| {
        // Only use our own fixed diagnostics. Do not expose arbitrary parser
        // text, user-provided field values, or any secret configuration bytes.
        let reason = match &error {
            ZhubError::Validation { field, .. } => match field.as_str() {
                "wireguard.dns" => "explicit profile DNS cannot be preserved by this managed runtime",
                "wireguard.listen_port" => "fixed ListenPort cannot be preserved by this managed runtime",
                "wireguard.table" => "custom route tables cannot be preserved by this managed runtime",
                "wireguard.private_key" => "invalid private key",
                "wireguard.public_key" => "invalid public key",
                "wireguard.preshared_key" => "invalid preshared key",
                "wireguard.address" => "invalid interface address",
                "wireguard.allowed_ips" => "missing or invalid allowed IPs",
                _ => "invalid or unsupported local configuration",
            },
            ZhubError::Security(_) => "unsafe directive in local configuration",
            _ => "invalid or unsupported local configuration",
        };
        ZhubError::validation("profile_studio", reason)
    })?;
    if profiles.len() != 1 || !rejected.is_empty() {
        return Err(invalid());
    }
    let profile = &profiles[0];
    let (format, engine, combined_eligible, addresses, allowed, dns_explicit, mtu) =
        if profile.kind == "wireguard" {
            let ep = profile.endpoint.as_ref().ok_or_else(invalid)?;
            let addresses = ep.get("address").and_then(Value::as_array).ok_or_else(invalid)?;
            let allowed = ep.get("peers").and_then(Value::as_array)
                .and_then(|peers| peers.first())
                .and_then(|peer| peer.get("allowed_ips")).and_then(Value::as_array).ok_or_else(invalid)?;
            let addresses: Vec<IpNet> = addresses.iter().filter_map(|value|
                value.as_str().and_then(|value| value.parse::<IpNet>().ok())).collect();
            let allowed: Vec<IpNet> = allowed.iter().filter_map(|value|
                value.as_str().and_then(|value| value.parse::<IpNet>().ok())).collect();
            ("wireguard", "sing-box", true, addresses, allowed, false,
             ep.get("mtu").and_then(Value::as_u64))
        } else if profile.kind == "amneziawg" {
            let canonical = profile.awg_config.as_deref().ok_or_else(invalid)?;
            // Read only standard network metadata from the canonical parser
            // result; never return a config string or extended options.
            let field = |name: &str| canonical.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                key.trim().eq_ignore_ascii_case(name).then_some(value.trim())
            });
            let networks = |name: &str| field(name).into_iter()
                .flat_map(|value| value.split(','))
                .filter_map(native_route_or_host).collect::<Vec<_>>();
            let eligible = profile.to_summary(None).native_only == Some(false);
            ("amneziawg", if eligible { "sing-box" } else { "AmneziaWG" }, eligible,
             networks("Address"), networks("AllowedIPs"),
             field("DNS").is_some_and(|value| !value.is_empty()),
             field("MTU").and_then(|value| value.parse::<u64>().ok()))
        } else {
            return Err(invalid());
        };
    if addresses.is_empty() || allowed.is_empty() {
        return Err(invalid());
    }
    Ok(LocalProfilePreview {
        format,
        engine,
        combined_eligible,
        address_count: addresses.len(),
        route_count: allowed.len(),
        default_ipv4: allowed.iter().any(|net| net.addr().is_ipv4() && net.prefix_len() == 0),
        default_ipv6: allowed.iter().any(|net| net.addr().is_ipv6() && net.prefix_len() == 0),
        dns_explicit,
        mtu,
    })
}

pub fn import_profiles_report(
    text: &str,
    default_name: Option<&str>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    check_import_text_size(text)?;
    let trimmed = text.trim();
    let name = default_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("VPN");

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("happ://crypt") {
        return Err(happ_crypt_error());
    }
    if lower.starts_with("<!doctype") || lower.starts_with("<html") {
        return Err(ZhubError::validation(
            "import",
            "Сервер вернул HTML-страницу вместо подписки (это веб-страница настройки, а не прямая ссылка подписки). Откройте её в браузере и скопируйте прямую ссылку подписки или vless:// ключ.",
        ));
    }

    // AmneziaVPN vpn://... container(s)
    if lower.starts_with("vpn://") && !trimmed.contains('\n') {
        return parse_amnezia_vpn_uri(trimmed, name);
    }

    if has_interface_header(trimmed) {
        let prof = if has_amneziawg_keys(trimmed) {
            parse_amneziawg(trimmed, name)?
        } else {
            parse_wireguard(trimmed, name)?
        };
        return Ok((vec![prof], Vec::new()));
    }
    if OVPN_DETECT_RE.is_match(trimmed) {
        let clean = sanitize_openvpn(trimmed)?;
        return Ok((
            vec![VpnProfileSecret {
                id: Uuid::new_v4().simple().to_string(),
                name: truncate_name(name),
                kind: "openvpn".to_string(),
                outbound: None,
                endpoint: None,
                ovpn_config: Some(clean),
                awg_config: None,
                source_url: None,
                source_group: None,
        awg_junk: None,
        dns_server: None,
            }],
            Vec::new(),
        ));
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_subscription(trimmed, name);
    }

    if trimmed.lines().any(|l| l.trim() == "proxies:") {
        return parse_clash_yaml_proxies(trimmed);
    }

    let content = if starts_with_node_link(trimmed) {
        trimmed.to_string()
    } else {
        decode64(trimmed).map_err(|_| {
            ZhubError::validation(
                "import",
                "Неподдерживаемый формат. Поддерживаются: HTTPS-подписки, deeplink (happ://add, v2raytun, hiddify, clash, sub://), vless/vmess/trojan/ss/hy2/hysteria/tuic/anytls/wg/awg/socks/http/ssh, AmneziaVPN (vpn://), WireGuard/AWG (.conf), Clash YAML, Xray/sing-box JSON и OpenVPN (.ovpn)",
            )
        })?
    };

    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    // A native INI begins with [Interface], which is not a JSON array.
    // Preserve the same format precedence as the unwrapped import path.
    if has_interface_header(content) {
        let prof = if has_amneziawg_keys(content) {
            parse_amneziawg(content, name)?
        } else {
            parse_wireguard(content, name)?
        };
        return Ok((vec![prof], Vec::new()));
    }

    if content.trim_start().starts_with('{') || content.trim_start().starts_with('[') {
        return parse_json_subscription(content.trim(), name);
    }
    if content.lines().any(|l| l.trim() == "proxies:") {
        return parse_clash_yaml_proxies(content);
    }
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .take(MAX_PROFILES + 1)
        .collect();
    check_document_count(lines.len())?;
    if lines.is_empty() {
        return Err(ZhubError::validation(
            "import",
            format!("expected between 1 and {MAX_PROFILES} profiles"),
        ));
    }

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();
    let mut notices = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if line.to_ascii_lowercase().starts_with("vpn://") {
            match parse_amnezia_vpn_uri(line, name) {
                Ok((mut ps, mut rj)) => {
                    check_document_count(profiles.len() + rejected.len() + ps.len() + rj.len())?;
                    profiles.append(&mut ps);
                    rejected.append(&mut rj);
                }
                Err(err) if is_document_count_error(&err) => return Err(err),
                Err(err) => rejected.push(format!("line {}: {err}", idx + 1)),
            }
            check_document_count(profiles.len() + rejected.len())?;
            continue;
        }
        match parse_link(line) {
            Ok(profile) => {
                if is_provider_notice_stub(&profile) {
                    if !profile.name.trim().is_empty() {
                        notices.push(profile.name.trim().to_string());
                    }
                } else {
                    profiles.push(profile);
                }
            }
            Err(err) => rejected.push(format!("line {}: {err}", idx + 1)),
        }
        check_document_count(profiles.len() + rejected.len())?;
    }
    if profiles.is_empty() && rejected.is_empty() {
        if !notices.is_empty() {
            return Err(ZhubError::validation("subscription", notices.join(" · ")));
        }
        return Err(ZhubError::validation(
            "import",
            "Подписка вернула пустой список серверов (0 профилей) — возможно, превышен лимит устройств (HWID) в кабинете провайдера или подписка неактивна.",
        ));
    }

    Ok((profiles, rejected))
}

fn decode_profile_title_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = if trimmed.as_bytes().len() >= 7
        && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"base64:")
    {
        decode64(&trimmed[7..]).ok()?
    } else if trimmed.contains('%') {
        percent_decode(trimmed)
    } else {
        trimmed.to_string()
    };
    let clean = decoded.trim();
    if clean.is_empty() {
        None
    } else {
        Some(truncate_name(clean))
    }
}

fn extract_profile_title_from_lines(text: &str) -> Option<String> {
    for raw_line in text.lines().take(40) {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        let rest = if lower.starts_with("#profile-title:") {
            Some(&line["#profile-title:".len()..])
        } else if lower.starts_with("//profile-title:") {
            Some(&line["//profile-title:".len()..])
        } else {
            None
        };
        if let Some(val) = rest {
            if let Some(title) = decode_profile_title_value(val) {
                return Some(title);
            }
        }
    }
    None
}

fn extract_body_profile_title(body: &str) -> Option<String> {
    if let Some(t) = extract_profile_title_from_lines(body) {
        return Some(t);
    }
    let trimmed = body.trim();
    if !trimmed.is_empty()
        && !trimmed.starts_with('{')
        && !trimmed.starts_with('[')
        && !has_interface_header(trimmed)
        && !starts_with_node_link(trimmed)
    {
        if let Ok(decoded) = decode64(trimmed) {
            return extract_profile_title_from_lines(&decoded);
        }
    }
    None
}

pub fn parse_subscription_userinfo(
    raw: &str,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for part in raw.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let Ok(value) = value.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = Some(value),
            "download" => download = Some(value),
            "total" => total = (value > 0).then_some(value),
            "expire" => {
                expire = Some(if value > 100_000_000_000 {
                    value / 1000
                } else {
                    value
                })
            }
            _ => {}
        }
    }
    (upload, download, total, expire)
}

fn subscription_meta_from_headers(
    subscription_id: String,
    userinfo: Option<&str>,
    update_interval_hours: Option<&str>,
) -> SubscriptionMeta {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let (upload, download, total, expire) = userinfo
        .map(parse_subscription_userinfo)
        .unwrap_or((None, None, None, None));
    let interval_secs = update_interval_hours
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|hours| hours.is_finite() && *hours > 0.0)
        .map(|hours| (hours * 3600.0) as u64)
        .unwrap_or(24 * 60 * 60)
        .clamp(60 * 60, 7 * 24 * 60 * 60);
    SubscriptionMeta {
        subscription_id,
        upload,
        download,
        total,
        expire,
        updated_at: now,
        next_refresh_at: Some(now.saturating_add(interval_secs)),
        retry_count: 0,
        last_error: String::new(),
    }
}

fn subscription_http_error(phase: &'static str, error: reqwest::Error) -> ZhubError {
    // reqwest's Display can include credentials in a full subscription URL.
    // Report only a category and the numeric HTTP status, never the source text.
    let reason = if let Some(status) = error.status() {
        format!("HTTP {}", status.as_u16())
    } else if error.is_timeout() {
        "timed out".into()
    } else if error.is_redirect() {
        "redirect rejected".into()
    } else if error.is_connect() {
        "connection failed".into()
    } else if error.is_body() || error.is_decode() {
        "could not read response body".into()
    } else if error.is_builder() {
        "invalid request configuration".into()
    } else {
        "transport error".into()
    };
    ZhubError::Network(format!("{phase}: {reason}"))
}

fn subscription_issue_label(source: &str, position: usize) -> String {
    // Only network URLs have a meaningful hostname here. The authority of an
    // opaque deep link can be an encoded bearer URL, not a human-readable host.
    let host = Url::parse(source.trim()).ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .and_then(|url| url.host_str().map(str::to_owned));
    match host {
        Some(host) => format!("subscription {position} ({host})"),
        None => format!("subscription {position}"),
    }
}

#[cfg(test)]
#[test]
fn subscription_http_failure_does_not_expose_request_url() {
    let source = Url::parse("https://example.test/path/private-fixture-token?q=private-fixture-token").unwrap();
    // A local HTTP response supplies a real reqwest error without creating a
    // client, opening a socket or relying on a TLS provider during this test.
    let response: reqwest::Response = http::Response::builder().status(503).body("").unwrap().into();
    let error = response.error_for_status().unwrap_err().with_url(source);
    let shown = subscription_http_error("subscription request failed", error).to_string();
    assert!(shown.contains("subscription request failed") && shown.contains("503"));
    assert!(!shown.contains("private-fixture-token") && !shown.contains("https://"));
}

pub async fn fetch_subscription_with_meta(
    url: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, SubscriptionMeta)> {
    fetch_subscription_with_meta_as(url, None).await
}

pub async fn fetch_subscription_with_meta_as(
    url: &str,
    identity: Option<&crate::sub_proxy::DeviceIdentity>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, SubscriptionMeta)> {
    crate::init_crypto_provider();

    let unwrapped = unwrap_subscription_url(url)?;
    let parsed = Url::parse(&unwrapped)
        .map_err(|e| ZhubError::validation("url", format!("invalid subscription URL: {e}")))?;
    let is_local_http = parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if (parsed.scheme() != "https" && !is_local_http) || parsed.host_str().is_none() {
        return Err(ZhubError::Security(
            "subscription URL must use HTTPS".to_string(),
        ));
    }

    let redirect_policy = Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many redirects (max 5)");
        }
        if attempt.url().scheme() != "https" {
            return attempt.error("non-HTTPS redirect rejected");
        }
        attempt.follow()
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS))
        .redirect(redirect_policy)
        .build()
        .map_err(|e| subscription_http_error("failed to create HTTP client", e))?;

    let mut req = client.get(parsed.clone()).header("Accept", "*/*");
    if let Some(id) = identity {
        if !id.user_agent.trim().is_empty() {
            req = req.header("User-Agent", id.user_agent.trim());
        }
        if !id.hwid.trim().is_empty() {
            req = req.header("x-hwid", id.hwid.trim());
        }
        if !id.device_os.trim().is_empty() {
            req = req.header("x-device-os", id.device_os.trim());
        }
        if !id.ver_os.trim().is_empty() {
            req = req.header("x-ver-os", id.ver_os.trim());
        }
        if !id.device_model.trim().is_empty() {
            req = req.header("x-device-model", id.device_model.trim());
        }
        for (k, v) in &id.extra_headers {
            if !k.trim().is_empty() && !v.trim().is_empty() {
                req = req.header(k.trim(), v.trim());
            }
        }
    } else {
        let hwid = deterministic_device_hwid();
        let (ua, dev_os) = if cfg!(windows) {
            ("Happ/4.6.0/windows", "Windows")
        } else {
            ("Happ/4.6.0/linux", "Linux")
        };
        req = req
            .header("User-Agent", ua)
            .header("x-hwid", &hwid)
            .header("x-device-os", dev_os)
            .header("x-ver-os", "11")
            .header("x-device-model", "PC");
    }

    let resp = req
        .send()
        .await
        .map_err(|e| subscription_http_error("subscription request failed", e))?;

    if !resp.status().is_success() {
        return Err(ZhubError::Network(format!(
            "subscription server returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_SUBSCRIPTION_BYTES as u64 {
            return Err(ZhubError::Network(
                format!(
                    "subscription response exceeds {} MiB limit",
                    MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                ),
            ));
        }
    }

    // Read raw header bytes so UTF-8 Cyrillic / emoji Profile-Title headers work cleanly.
    let header_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| {
            let raw = String::from_utf8_lossy(v.as_bytes());
            decode_profile_title_value(&raw)
        });
    let subscription_userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let profile_update_interval = resp
        .headers()
        .get("profile-update-interval")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes =
            chunk.map_err(|e| subscription_http_error("failed reading subscription", e))?;
        if body.len().saturating_add(bytes.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err(ZhubError::Network(
                format!(
                    "subscription response exceeds {} MiB limit",
                    MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                ),
            ));
        }
        body.extend_from_slice(&bytes);
    }

    let text = String::from_utf8(body)
        .map_err(|_| ZhubError::Network("subscription response is not valid UTF-8".to_string()))?;

    let group_title = header_title
        .or_else(|| extract_body_profile_title(&text))
        .or_else(|| parsed.host_str().map(str::to_string))
        .unwrap_or_else(|| "Subscription".to_string());

    let (mut profiles, rejected) = import_profiles_report(&text, Some(&group_title))?;
    for p in &mut profiles {
        p.source_url = Some(unwrapped.clone());
        p.source_group = Some(group_title.clone());
    }
    let meta = subscription_meta_from_headers(
        subscription_id_for_url(&unwrapped),
        subscription_userinfo.as_deref(),
        profile_update_interval.as_deref(),
    );
    Ok((profiles, rejected, meta))
}

pub async fn fetch_subscription(url: &str) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let (profiles, rejected, _meta) = fetch_subscription_with_meta(url).await?;
    Ok((profiles, rejected))
}

const MAX_SMART_SUBSCRIPTIONS: usize = 20;

/// Unified smart importer accepting configs (`.conf`, `.ovpn`, JSON, Clash YAML, `vpn://`),
/// HTTPS subscription URLs, client deeplinks (`happ://add/...`, `v2raytun://...`, `hiddify://...`,
/// `clash://...`, `sub://...`), direct proxy/VPN URIs, base64 bundles, or mixed multi-line input.
pub async fn import_smart_with_meta(
    text: &str,
    default_name: Option<&str>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, Vec<SubscriptionMeta>)> {
    import_smart_with_meta_as(text, default_name, None).await
}

pub async fn import_smart_with_meta_as(
    text: &str,
    default_name: Option<&str>,
    identity: Option<&crate::sub_proxy::DeviceIdentity>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, Vec<SubscriptionMeta>)> {
    check_import_text_size(text)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("import", "input is empty"));
    }

    let default_group = default_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(truncate_name);

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype") || lower.starts_with("<html") {
        let (profiles, rejected) = import_profiles_report(trimmed, default_group.as_deref())?;
        return Ok((profiles, rejected, Vec::new()));
    }

    // Config / container formats handled directly by `import_profiles_report`.
    let non_comment_lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let is_single_vpn_container = non_comment_lines.len() == 1
        && non_comment_lines[0]
            .to_ascii_lowercase()
            .starts_with("vpn://");

    if has_interface_header(trimmed)
        || OVPN_DETECT_RE.is_match(trimmed)
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.lines().any(|l| l.trim() == "proxies:")
        || is_single_vpn_container
    {
        let (mut profiles, rejected) = import_profiles_report(trimmed, default_group.as_deref())?;
        if let Some(ref grp) = default_group {
            for p in &mut profiles {
                if p.source_group.is_none() {
                    p.source_group = Some(grp.clone());
                }
            }
        }
        return Ok((profiles, rejected, Vec::new()));
    }

    let body_title = extract_profile_title_from_lines(trimmed);

    let mut sub_urls: Vec<String> = Vec::new();
    let mut sub_seen: HashSet<String> = HashSet::new();
    let mut direct_lines: Vec<&str> = Vec::new();
    let mut crypt_lines: Vec<&str> = Vec::new();
    let mut other_lines: Vec<&str> = Vec::new();

    for line in &non_comment_lines {
        let l_lower = line.to_ascii_lowercase();
        if l_lower.starts_with("happ://crypt") {
            crypt_lines.push(line);
        } else if is_subscription_deeplink(line)
            || ((l_lower.starts_with("https://") || l_lower.starts_with("http://"))
                && !is_http_proxy_uri(line))
        {
            if sub_seen.insert((*line).to_string()) {
                sub_urls.push((*line).to_string());
            }
        } else if SCHEME_START_RE.is_match(line) || is_http_proxy_uri(line) {
            direct_lines.push(line);
        } else {
            other_lines.push(line);
        }
    }

    // Pure raw base64 bundle (or unrecognized single/multi-line payload)
    if sub_urls.is_empty() && direct_lines.is_empty() && crypt_lines.is_empty() {
        let effective_group = default_group
            .clone()
            .or_else(|| extract_body_profile_title(trimmed));
        let (mut profiles, rejected) =
            import_profiles_report(trimmed, effective_group.as_deref())?;
        if let Some(ref grp) = effective_group {
            for p in &mut profiles {
                if p.source_group.is_none() {
                    p.source_group = Some(grp.clone());
                }
            }
        }
        return Ok((profiles, rejected, Vec::new()));
    }

    // Only happ://crypt* links provided -> surface clean honest error directly
    if sub_urls.is_empty() && direct_lines.is_empty() && other_lines.is_empty() && !crypt_lines.is_empty() {
        return Err(happ_crypt_error());
    }

    let mut all_profiles: Vec<VpnProfileSecret> = Vec::new();
    let mut all_rejected: Vec<String> = Vec::new();
    let mut all_metas: Vec<SubscriptionMeta> = Vec::new();

    // 1. Fetch all subscription URLs concurrently
    if !sub_urls.is_empty() {
        let single_sub_only = sub_urls.len() == 1
            && direct_lines.is_empty()
            && other_lines.is_empty()
            && crypt_lines.is_empty();

        if sub_urls.len() > MAX_SMART_SUBSCRIPTIONS {
            for (offset, extra) in sub_urls.drain(MAX_SMART_SUBSCRIPTIONS..).enumerate() {
                let label = subscription_issue_label(&extra, MAX_SMART_SUBSCRIPTIONS + offset + 1);
                all_rejected.push(format!(
                    "{label}: skipped (max {MAX_SMART_SUBSCRIPTIONS} subscriptions per import)"
                ));
            }
        }

        let single_sub = sub_urls.len() == 1;
        let futures = sub_urls
            .iter()
            .map(|u| fetch_subscription_with_meta_as(u, identity));
        let results = futures_util::future::join_all(futures).await;

        for (index, (url, res)) in sub_urls.into_iter().zip(results).enumerate() {
            match res {
                Ok((mut ps, mut rj, meta)) => {
                    all_metas.push(meta);
                    if single_sub {
                        if let Some(ref custom_grp) = default_group {
                            for p in &mut ps {
                                p.source_group = Some(custom_grp.clone());
                            }
                        }
                    }
                    all_profiles.append(&mut ps);
                    all_rejected.append(&mut rj);
                }
                Err(err) => {
                    if single_sub_only {
                        return Err(err);
                    }
                    let label = subscription_issue_label(&url, index + 1);
                    all_rejected.push(format!("{label}: {err}"));
                }
            }
        }
    }

    // 2. Parse all direct node links together
    if !direct_lines.is_empty() {
        let joined = direct_lines.join("\n");
        let direct_group = default_group.clone().or_else(|| body_title.clone());
        match import_profiles_report(&joined, direct_group.as_deref()) {
            Ok((mut ps, mut rj)) => {
                if let Some(ref grp) = direct_group {
                    for p in &mut ps {
                        if p.source_group.is_none() {
                            p.source_group = Some(grp.clone());
                        }
                    }
                }
                all_profiles.append(&mut ps);
                all_rejected.append(&mut rj);
            }
            Err(err) => {
                if all_profiles.is_empty()
                    && all_rejected.is_empty()
                    && other_lines.is_empty()
                    && crypt_lines.is_empty()
                {
                    return Err(err);
                }
                all_rejected.push(err.to_string());
            }
        }
    }

    // 3. Handle any remaining lines (e.g. inline base64 bundle mixed with URLs/links)
    for other in other_lines {
        match import_profiles_report(other, default_group.as_deref()) {
            Ok((mut ps, mut rj)) => {
                let grp = default_group.clone().or_else(|| extract_body_profile_title(other));
                if let Some(ref g) = grp {
                    for p in &mut ps {
                        if p.source_group.is_none() {
                            p.source_group = Some(g.clone());
                        }
                    }
                }
                all_profiles.append(&mut ps);
                all_rejected.append(&mut rj);
            }
            Err(err) => {
                all_rejected.push(format!("line: {err}"));
            }
        }
    }

    // 4. Record happ://crypt* lines cleanly in rejected
    for _ in crypt_lines {
        all_rejected.push(happ_crypt_error().to_string());
    }

    if all_profiles.is_empty() && all_rejected.is_empty() {
        return Err(ZhubError::validation(
            "import",
            "Не найдено поддерживаемых VPN-профилей",
        ));
    }

    Ok((all_profiles, all_rejected, all_metas))
}

pub async fn import_smart(
    text: &str,
    default_name: Option<&str>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let (profiles, rejected, _metas) = import_smart_with_meta(text, default_name).await?;
    Ok((profiles, rejected))
}

fn supports_utls_outbound_type(out_type: &str) -> bool {
    !matches!(out_type, "hysteria2" | "hysteria" | "tuic")
}

fn is_tcp_only_profile(profile: &VpnProfileSecret) -> bool {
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

fn is_abs_process_path(process: &str) -> bool {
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
fn is_linux_ipv6_disabled() -> bool {
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
        Ok(val) => val.trim() == "1",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::path::Path::new("/proc/sys/net/ipv4").exists()
        }
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn is_linux_ipv6_disabled() -> bool {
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
        json!({ "action": "sniff" }),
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
    tun_inbound.insert("mtu".to_string(), json!(1280));
    tun_inbound.insert("auto_route".to_string(), json!(true));
    tun_inbound.insert("strict_route".to_string(), json!(true));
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

fn derive_backup_key(passphrase: &str, salt: &[u8]) -> ZhubResult<Zeroizing<[u8; 32]>> {
    if passphrase.chars().count() < PASSWORD_MIN_LENGTH {
        return Err(ZhubError::validation(
            "passphrase",
            format!("passphrase must be at least {PASSWORD_MIN_LENGTH} characters"),
        ));
    }
    let params = scrypt::Params::new(15, 8, 1, 32)
        .map_err(|e| ZhubError::Crypto(format!("invalid scrypt params: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, key.as_mut())
        .map_err(|e| ZhubError::Crypto(format!("scrypt key derivation failed: {e}")))?;
    Ok(key)
}

pub fn encrypt_backup(payload: &Value, passphrase: &str) -> ZhubResult<Vec<u8>> {
    if !payload.is_object() {
        return Err(ZhubError::validation(
            "payload",
            "backup payload must be a JSON object",
        ));
    }
    let plain = serde_json::to_vec(payload)?;
    if plain.len() > MAX_BACKUP_SIZE - (HEADER_SIZE + TAG_SIZE) {
        return Err(ZhubError::validation("payload", "backup payload too large"));
    }

    let mut salt = [0u8; SALT_SIZE];
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = [0u8; HEADER_SIZE];
    header[..8].copy_from_slice(BACKUP_MAGIC);
    header[8..8 + SALT_SIZE].copy_from_slice(&salt);
    header[8 + SALT_SIZE..HEADER_SIZE].copy_from_slice(&nonce_bytes);

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| ZhubError::Crypto(format!("failed to initialize AES-256-GCM: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plain,
                aad: &header,
            },
        )
        .map_err(|e| ZhubError::Crypto(format!("backup encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(HEADER_SIZE + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_backup(blob: &[u8], passphrase: &str) -> ZhubResult<Value> {
    if blob.len() > MAX_BACKUP_SIZE {
        return Err(ZhubError::validation(
            "backup",
            "backup exceeds maximum size of 1 MiB",
        ));
    }
    if blob.len() < HEADER_SIZE + TAG_SIZE || &blob[..8] != BACKUP_MAGIC {
        return Err(ZhubError::Crypto(
            "unrecognized backup format".to_string(),
        ));
    }

    let salt = &blob[8..8 + SALT_SIZE];
    let nonce_bytes = &blob[8 + SALT_SIZE..HEADER_SIZE];
    let header = &blob[..HEADER_SIZE];
    let ciphertext = &blob[HEADER_SIZE..];

    let key = derive_backup_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| ZhubError::Crypto(format!("failed to initialize AES-256-GCM: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| ZhubError::Crypto("invalid passphrase or corrupted backup".to_string()))?;

    let payload: Value = serde_json::from_slice(&plain)
        .map_err(|_| ZhubError::Crypto("corrupted backup JSON payload".to_string()))?;
    if !payload.is_object() || payload.get("schema") != Some(&json!(1)) {
        return Err(ZhubError::Crypto("unsupported backup schema version".to_string()));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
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
    fn wireguard_and_openvpn_sanitization() {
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
        let (ovpn_profiles, _) = import_profiles_report(ovpn, Some("OVPN")).expect("ovpn");
        assert_eq!(ovpn_profiles.len(), 1);
        let clean = ovpn_profiles[0].ovpn_config.as_deref().unwrap();
        assert!(clean.contains("dev tun"));
        assert!(clean.contains("remote vpn.example.com 1194"));

        let ovpn_bad = format!("{ovpn}up /tmp/evil.sh\n");
        assert!(import_profiles_report(&ovpn_bad, None).is_err());

        let ovpn_unclosed = "client\nremote vpn.example.com 1194\n<ca>\nCERT\n";
        assert!(import_profiles_report(ovpn_unclosed, None).is_err());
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
        assert_eq!(cfg["inbounds"][0]["listen_port"], 19876);
        assert_eq!(cfg["inbounds"][1]["type"], "tun");
        assert_eq!(cfg["dns"]["servers"][1]["tag"], "bootstrap");
        assert!(cfg["dns"]["servers"][1].get("detour").is_none());
        assert_eq!(cfg["outbounds"][1]["tag"], "vpn");

        let cfg_auto = build_singbox_config(&profiles[0], &[], None, "vpn").unwrap();
        assert_eq!(cfg_auto["route"]["auto_detect_interface"], true);
        assert!(cfg_auto["route"].get("default_interface").is_none());
        assert!(cfg_auto["dns"]["servers"][1].get("detour").is_none());

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(route_rules.len(), 5);
            assert_eq!(route_rules[4]["process_name"], json!(["discord"]));
            assert_eq!(cfg["inbounds"][1]["auto_redirect"], true);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(route_rules[4]["process_name"], json!(["discord.exe"]));
            assert_eq!(route_rules[5]["process_path"], json!([r"C:\Games\game.exe"]));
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
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].name, "DE Frankfurt");
        assert_eq!(p2[0].kind, "vless");
        assert_eq!(r2.len(), 1);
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
    fn openvpn_preserves_routing_and_dev_tun_and_blocks_dangerous_hooks() {
        // Preserves dev, dev-type, route, redirect-gateway, dhcp-option
        let full_ovpn = "\
client
dev tun0
dev-type tun
proto udp
remote vpn.example.com 1194
route 10.10.0.0 255.255.0.0
redirect-gateway def1 bypass-dhcp
dhcp-option DNS 1.1.1.1
<ca>
CERT
</ca>
";
        let clean = sanitize_openvpn(full_ovpn).expect("valid ovpn");
        assert!(clean.contains("dev tun0"));
        assert!(clean.contains("dev-type tun"));
        assert!(clean.contains("route 10.10.0.0 255.255.0.0"));
        assert!(clean.contains("redirect-gateway def1 bypass-dhcp"));
        assert!(clean.contains("dhcp-option DNS 1.1.1.1"));

        // Automatically appends `dev tun` when missing
        let no_dev_ovpn = "client\nproto udp\nremote vpn.example.com 1194\n<ca>\nCERT\n</ca>\n";
        let clean_no_dev = sanitize_openvpn(no_dev_ovpn).expect("ovpn without dev");
        assert!(clean_no_dev.lines().any(|l| l.trim() == "dev tun"));

        // Strictly blocks every dangerous script/hook/file directive
        let blocked_directives = [
            "up /tmp/evil.sh",
            "down /tmp/evil.sh",
            "route-up /tmp/evil.sh",
            "route-pre-down /tmp/evil.sh",
            "ipchange /tmp/evil.sh",
            "client-connect /tmp/evil.sh",
            "client-disconnect /tmp/evil.sh",
            "learn-address /tmp/evil.sh",
            "auth-user-pass-verify /tmp/evil.sh via-env",
            "tls-verify /tmp/evil.sh",
            "script-security 2",
            "plugin /tmp/evil.so",
            "setenv FOO bar",
            "setenv-safe FOO bar",
            "management 127.0.0.1 7505",
            "log /tmp/ovpn.log",
            "log-append /tmp/ovpn.log",
            "writepid /tmp/ovpn.pid",
            "status /tmp/ovpn.status",
            "chroot /tmp",
            "cd /tmp",
            "config /tmp/other.ovpn",
        ];
        for bad in blocked_directives {
            let cfg = format!("client\ndev tun\nremote vpn.example.com 1194\n{bad}\n");
            let res = sanitize_openvpn(&cfg);
            assert!(
                matches!(res, Err(ZhubError::Security(_))),
                "Expected ZhubError::Security for directive: {bad}"
            );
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
}
