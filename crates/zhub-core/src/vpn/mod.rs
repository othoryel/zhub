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

// sing-box-lx uses flat snake_case keys for Xray's nested XHTTP extra options.
fn xhttp_transport(settings: &Value) -> ZhubResult<Value> {
    let invalid = || ZhubError::validation("xhttp", "invalid XHTTP settings");
    let fields = settings.as_object().ok_or_else(invalid)?;
    let mut transport = json!({"type": "xhttp"});
    let extra = fields.get("extra").filter(|v| !v.is_null())
        .map(|v| v.as_object().ok_or_else(invalid)).transpose()?;
    for (key, value) in fields.iter().chain(extra.into_iter().flatten()) {
        if value.is_null() || key == "extra" { continue; }
        let name = match key.as_str() {
            "host" | "path" | "mode" | "headers" => key.as_str(),
            "sessionIDLength" => "session_length",
            "sessionIDTable" => "session_table",
            "sessionIDPlacement" => "session_placement",
            "sessionIDKey" => "session_key",
            "seqPlacement" => "seq_placement",
            "seqKey" => "seq_key",
            "uplinkDataPlacement" => "uplink_data_placement",
            "uplinkDataKey" => "uplink_data_key",
            "uplinkChunkSize" => "uplink_chunk_size",
            "uplinkHTTPMethod" => "uplink_http_method",
            "xPaddingBytes" => "x_padding_bytes",
            "xPaddingHeader" => "x_padding_header",
            "xPaddingKey" => "x_padding_key",
            "xPaddingMethod" => "x_padding_method",
            "xPaddingObfsMode" => "x_padding_obfs_mode",
            "xPaddingPlacement" => "x_padding_placement",
            "scMaxEachPostBytes" => "sc_max_each_post_bytes",
            "scMinPostsIntervalMs" => "sc_min_posts_interval_ms",
            "scMaxBufferedPosts" => "sc_max_buffered_posts",
            "scStreamUpServerSecs" => "sc_stream_up_server_secs",
            "noGRPCHeader" => "no_grpc_header",
            "noSSEHeader" => "no_sse_header",
            _ => return Err(ZhubError::validation("xhttp", "unsupported XHTTP option")),
        };
        match name {
            "headers" if value.is_object() => {}
            "no_grpc_header" | "no_sse_header" | "x_padding_obfs_mode" if value.is_boolean() => {}
            "sc_max_buffered_posts" if value.is_i64() => {}
            "mode" if matches!(value.as_str(), Some("" | "auto" | "packet-up" | "stream-up" | "stream-one")) => {}
            "mode" | "headers" | "no_grpc_header" | "no_sse_header" | "x_padding_obfs_mode" | "sc_max_buffered_posts" => return Err(invalid()),
            _ if value.is_string() => {}
            _ => return Err(invalid()),
        }
        transport[name] = value.clone();
    }
    Ok(transport)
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
        "xhttp" | "splithttp" => {
            let mut fields = json!({});
            for key in ["path", "host", "mode"] {
                if let Some(v) = q.get(key) { fields[key] = json!(v); }
            }
            if let Some(extra) = q.get("extra").filter(|v| !v.is_empty()) {
                fields["extra"] = serde_json::from_str(extra)
                    .map_err(|_| ZhubError::validation("xhttp", "invalid extra JSON"))?;
            }
            out.insert("transport".into(), xhttp_transport(&fields)?);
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
            format!("unsupported transport {other:?}; expected tcp/ws/grpc/httpupgrade/xhttp"),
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

/// Parses Hysteria2 port-hopping specs (`20000-30000`, `20000:30000`, `443,20000-30000`,
/// or `/`-separated Clash lists) into sing-box `server_ports` strings (`"start:end"`).
pub(super) fn parse_hysteria2_ports(raw: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split([',', '/']).map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-').or_else(|| part.split_once(':')) {
            let start: u16 = a.trim().parse().ok()?;
            let end: u16 = b.trim().parse().ok()?;
            if start == 0 || end == 0 || start > end {
                return None;
            }
            out.push(format!("{start}:{end}"));
        } else {
            let port: u16 = part.parse().ok()?;
            if port == 0 {
                return None;
            }
            out.push(format!("{port}:{port}"));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Normalizes a Hysteria2 hop interval (e.g. `"30"`, `"30s"`, `"1m"`) to a sing-box duration.
pub(super) fn parse_hop_interval(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return (secs >= 5).then(|| format!("{secs}s"));
    }
    let lower = s.to_ascii_lowercase();
    if lower
        .strip_suffix('s')
        .or_else(|| lower.strip_suffix('m'))
        .and_then(|n| n.parse::<u64>().ok())
        .is_some_and(|n| n > 0)
    {
        return Some(lower);
    }
    None
}

/// Parses a Hysteria2 `pinSHA256` / SHA-256 certificate pin (`sha256/<b64>` or 64-char hex,
/// optionally colon-separated) into standard base64 for sing-box `certificate_public_key_sha256`.
pub(super) fn parse_pin_sha256_b64(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let body = s
        .strip_prefix("sha256/")
        .or_else(|| s.strip_prefix("SHA256/"))
        .or_else(|| s.strip_prefix("sha256:"))
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s)
        .trim();
    let hex_clean: String = body.chars().filter(|&c| c != ':').collect();
    if hex_clean.len() == 64 && hex_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(&hex_clean).ok()?;
        if bytes.len() == 32 {
            return Some(STANDARD.encode(bytes));
        }
    }
    if let Ok(bytes) = decode64_bytes(body) {
        if bytes.len() == 32 {
            return Some(STANDARD.encode(bytes));
        }
    }
    None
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
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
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

    let reject_ini_ctrl = |field: &str, val: &str| -> ZhubResult<()> {
        if val.contains('\r') || val.contains('\n') || val.contains('\0') {
            return Err(ZhubError::validation(
                field,
                "parameter contains forbidden newline or control character",
            ));
        }
        Ok(())
    };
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
    reject_ini_ctrl("amneziawg.private_key", &priv_key)?;
    let pub_key = q_get(q, &["publickey", "public_key", "peer_public_key"])
        .ok_or_else(|| ZhubError::validation("amneziawg", "missing publickey parameter"))?
        .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
        .replace(' ', "+");
    reject_ini_ctrl("amneziawg.public_key", &pub_key)?;
    let address_policy = wg_uri_policy_value(u, &["address", "ip", "local_address"], "amneziawg.address")?;
    let allowed_policy = wg_uri_policy_value(u, &["allowedips", "allowed_ips"], "amneziawg.allowed_ips")?;
    let addr = address_policy.as_deref().unwrap_or("10.0.0.2/32");
    let allowed = allowed_policy.as_deref().unwrap_or("0.0.0.0/0, ::/0");

    let mut ini = String::new();
    ini.push_str("[Interface]\n");
    ini.push_str(&format!("PrivateKey = {priv_key}\n"));
    ini.push_str(&format!("Address = {addr}\n"));
    if let Some(dns) = q_get(q, &["dns"]) {
        reject_ini_ctrl("amneziawg.dns", dns)?;
        ini.push_str(&format!("DNS = {dns}\n"));
    }
    if let Some(mtu) = q_get(q, &["mtu"]) {
        reject_ini_ctrl("amneziawg.mtu", mtu)?;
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
            reject_ini_ctrl("amneziawg.obfuscation", val)?;
            ini.push_str(&format!("{canon_key} = {val}\n"));
        }
    }

    ini.push_str("\n[Peer]\n");
    ini.push_str(&format!("PublicKey = {pub_key}\n"));
    if let Some(psk_raw) = q_get(q, &["presharedkey", "preshared_key", "pre_shared_key", "psk"]) {
        let psk = psk_raw
            .trim_matches(|c| c == '\r' || c == '\n' || c == '\t')
            .replace(' ', "+");
        reject_ini_ctrl("amneziawg.preshared_key", &psk)?;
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
        reject_ini_ctrl("amneziawg.keepalive", ka)?;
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
        let Some((_, payload)) = link.split_once("://") else {
            return Err(ZhubError::validation("vmess", "missing '://' in vmess URI"));
        };
        let decoded = decode64(payload)?;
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
            let Some((_, after_scheme)) = link.split_once("://") else {
                return Err(ZhubError::validation(
                    kind_norm,
                    format!("missing '://' in {kind_norm} URI"),
                ));
            };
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
                if let Some(mport) = q_get(&q, &["mport", "ports"]).and_then(parse_hysteria2_ports) {
                    out.insert("server_ports".to_string(), json!(mport));
                }
                if let Some(hop) = q_get(&q, &["hop_interval", "hop-interval", "hopinterval"])
                    .and_then(parse_hop_interval)
                {
                    out.insert("hop_interval".to_string(), json!(hop));
                }
                if let Some(up) = q_get(&q, &["upmbps", "up_mbps", "up"])
                    .and_then(parse_mbps_u32)
                    .filter(|&v| v > 0)
                {
                    out.insert("up_mbps".to_string(), json!(up));
                }
                if let Some(down) = q_get(&q, &["downmbps", "down_mbps", "down"])
                    .and_then(parse_mbps_u32)
                    .filter(|&v| v > 0)
                {
                    out.insert("down_mbps".to_string(), json!(down));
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
        if let Some(pin) = q_get(&q, &["pinsha256", "pin_sha256", "pin-sha256"])
            .and_then(parse_pin_sha256_b64)
        {
            tls_obj.insert("certificate_public_key_sha256".to_string(), json!([pin]));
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
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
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
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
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
        awg_config: Some(out),
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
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
                                awg_config: None,
                                source_url: None,
                                source_group: None,
                                awg_junk: None,
        dns_server: None,
        warp_routing: None,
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
            _ => {
                // Unknown or auxiliary container (e.g. amnezia-dns); skip quietly
            }
        }
        check_document_count(profiles.len() + rejected.len())?;
    }

    if profiles.is_empty() && rejected.is_empty() {
        return Err(ZhubError::validation(
            "amnezia",
            "В контейнере vpn:// не найдено поддерживаемых профилей (AmneziaWG / WireGuard / Xray)",
        ));
    }

    Ok((profiles, rejected))
}

const ALLOWED_SINGBOX_OUTBOUND_TYPES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "hysteria",
    "tuic",
    "anytls",
    "socks",
    "http",
    "ssh",
    "wireguard",
    "masque",
];

pub(super) fn has_insecure_tls_flag(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k.eq_ignore_ascii_case("tls") {
                    if let Some(tls) = v.as_object() {
                        if tls.iter().any(|(tk, tv)| {
                            tk.eq_ignore_ascii_case("insecure") && tv.as_bool() == Some(true)
                        }) {
                            return true;
                        }
                    }
                }
            }
            map.values().any(has_insecure_tls_flag)
        }
        Value::Array(items) => items.iter().any(has_insecure_tls_flag),
        _ => false,
    }
}

/// Validates security properties of a backup-imported profile without requiring
/// legacy native AWG fixtures to already include all runtime fields at restore time.
pub(crate) fn validate_backup_profile_security(profile: &VpnProfileSecret) -> ZhubResult<()> {
    struct ZeroizeJsonGuard(Value);
    impl Drop for ZeroizeJsonGuard {
        fn drop(&mut self) {
            crate::types::zeroize_json_value(&mut self.0);
        }
    }

    if let Some(awg) = profile.awg_config.as_deref() {
        for raw in awg.lines() {
            let line = raw.trim_start_matches('\u{feff}').trim();
            if let Some((k, _)) = line.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if matches!(key.as_str(), "preup" | "postup" | "predown" | "postdown" | "saveconfig") {
                    return Err(ZhubError::Security(format!(
                        "disallowed AmneziaWG hook in profile: {key}"
                    )));
                }
            }
        }
    }

    for (label, raw) in [
        ("outbound", profile.outbound.as_ref()),
        ("endpoint", profile.endpoint.as_ref()),
    ] {
        let Some(value) = raw else { continue };
        let obj = value.as_object().ok_or_else(|| {
            ZhubError::Security(format!("VPN profile {label} must be a JSON object"))
        })?;
        let out_type = obj
            .get("type")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_else(|| {
                if label == "outbound" && profile.kind.eq_ignore_ascii_case("masque") {
                    "masque"
                } else {
                    ""
                }
            });
        if !ALLOWED_SINGBOX_OUTBOUND_TYPES.contains(&out_type) {
            return Err(ZhubError::Security(format!(
                "unsupported or disallowed VPN {label} type: {out_type:?}"
            )));
        }
        let mut copy = ZeroizeJsonGuard(value.clone());
        sanitize_and_reject_path_fields(&mut copy.0)?;
        if has_insecure_tls_flag(&copy.0) {
            return Err(ZhubError::Security(
                "insecure TLS verification (tls.insecure=true) is not allowed in VPN profiles"
                    .to_string(),
            ));
        }
        if out_type == "shadowsocks" {
            let plugin_vals: Vec<&Value> = obj
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("plugin"))
                .map(|(_, v)| v)
                .collect();
            let opts_vals: Vec<&Value> = obj
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("plugin_opts"))
                .map(|(_, v)| v)
                .collect();
            for opts_val in &opts_vals {
                if !opts_val.is_string() && !opts_val.is_null() {
                    return Err(ZhubError::Security(
                        "Shadowsocks plugin_opts must be a string".to_string(),
                    ));
                }
            }
            for plugin_val in plugin_vals {
                if let Some(plugin_str) = plugin_val.as_str() {
                    if !plugin_str.trim().is_empty() {
                        if opts_vals.is_empty() {
                            validate_and_normalize_ss_plugin(plugin_str, None)?;
                        } else {
                            for opts_val in &opts_vals {
                                validate_and_normalize_ss_plugin(plugin_str, opts_val.as_str())?;
                            }
                        }
                    }
                } else if !plugin_val.is_null() {
                    return Err(ZhubError::Security(
                        "Shadowsocks plugin must be a string".to_string(),
                    ));
                }
            }
        }
    }

    if let Some(dns) = profile
        .dns_server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if dns.chars().any(|c| c.is_whitespace() || c.is_control())
            || dns.parse::<std::net::IpAddr>().is_err()
        {
            return Err(ZhubError::validation(
                "vpn.dns_server",
                "DNS server must be a valid IP address",
            ));
        }
    }

    if let Some(src) = profile
        .source_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if src.chars().any(|c| c.is_control()) {
            return Err(ZhubError::validation(
                "vpn.source_url",
                "subscription source URL contains control characters",
            ));
        }
        let parsed = Url::parse(src)
            .map_err(|_| ZhubError::validation("vpn.source_url", "invalid source URL"))?;
        let is_local_http = parsed.scheme() == "http"
            && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if parsed.scheme() != "https" && !is_local_http {
            return Err(ZhubError::Security(
                "VPN profile source_url must use HTTPS".to_string(),
            ));
        }
    }

    Ok(())
}

fn is_internal_local_split_profile(profile: &VpnProfileSecret) -> bool {
    profile.id.is_empty()
        && profile.kind == "local-split"
        && profile.endpoint.is_none()
        && profile.awg_config.is_none()
        && profile
            .outbound
            .as_ref()
            .and_then(|v| v.as_object())
            .is_some_and(|obj| {
                obj.len() == 1 && obj.get("type").and_then(|v| v.as_str()) == Some("direct")
            })
}

/// Validates a saved or backup-imported `VpnProfileSecret` before storing or
/// passing it to `sing-box` / native VPN engines.
pub(crate) fn validate_saved_profile_secret(profile: &VpnProfileSecret) -> ZhubResult<()> {
    if is_internal_local_split_profile(profile) {
        return Ok(());
    }
    validate_backup_profile_security(profile)?;
    if profile.kind.eq_ignore_ascii_case("amneziawg") {
        return validate_saved_native_profile(profile);
    }
    Ok(())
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


mod subscription;
mod singbox;
mod backup;
pub use subscription::*;
pub(crate) use subscription::{fetch_subscription_with_meta_scoped, import_smart_with_meta_scoped};
pub use singbox::*;
pub use backup::*;
pub(crate) use singbox::{is_windows_abs_path, normalize_rule_process_for_platform};

#[cfg(test)]
mod tests;
