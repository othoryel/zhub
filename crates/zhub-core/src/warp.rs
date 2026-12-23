use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::redirect::Policy;
use serde::Deserialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{ZhubError, ZhubResult};
use crate::types::VpnProfileSecret;

const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
const WARP_ENDPOINT_HOST: &str = "engage.cloudflareclient.com";
const WARP_ENDPOINT_PORT: u16 = 2408;
const WARP_FALLBACK_IPV4_ENDPOINT: &str = "162.159.192.1:2408";
const WARP_ANYCAST_CANDIDATES: &[&str] = &[
    "162.159.192.1:2408",
    "162.159.193.1:2408",
    "162.159.195.1:2408",
    "188.114.96.1:2408",
    "188.114.97.1:2408",
    "188.114.98.1:2408",
    "188.114.99.1:2408",
];
const WARP_MAX_RESPONSE_BYTES: usize = 64 * 1024;

// --- Pure-Rust RFC 7748 X25519 (field mod p = 2^255 - 19) ---

type Fe = [i64; 16];

fn fe_zero() -> Fe {
    [0; 16]
}

fn fe_one() -> Fe {
    let mut r = [0i64; 16];
    r[0] = 1;
    r
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        let next = if i < 15 { i + 1 } else { 0 };
        o[next] += c - 1 + 37 * (c - 1) * (if i == 15 { 1 } else { 0 });
        o[i] -= c << 16;
    }
}

fn fe_sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = fe_zero();
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = fe_zero();
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = fe_zero();
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = fe_zero();
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// Computes RFC 7748 X25519 scalar multiplication.
pub fn x25519(scalar: [u8; 32], u_bytes: [u8; 32]) -> [u8; 32] {
    let mut z = scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = fe_unpack(&u_bytes);
    let mut a = fe_one();
    let mut b = x;
    let mut c = fe_zero();
    let mut d = fe_one();
    let a24: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        fe_sel25519(&mut a, &mut b, r);
        fe_sel25519(&mut c, &mut d, r);

        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &a24);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e2);

        fe_sel25519(&mut a, &mut b, r);
        fe_sel25519(&mut c, &mut d, r);
    }

    let c_inv = fe_inv(&c);
    let res = fe_mul(&a, &c_inv);
    fe_pack(&res)
}

pub fn x25519_public_key(private_key: [u8; 32]) -> [u8; 32] {
    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    x25519(private_key, basepoint)
}

fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Compute UTC calendar date from Unix seconds (Howard Hinnant algorithm).
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.000Z")
}

#[derive(Debug, Deserialize)]
struct WarpRegResponse {
    config: WarpConfig,
}

#[derive(Debug, Deserialize)]
struct WarpConfig {
    #[serde(default)]
    client_id: Option<String>,
    peers: Vec<WarpPeer>,
    interface: WarpInterface,
}

#[derive(Debug, Deserialize)]
struct WarpPeer {
    public_key: String,
    #[serde(default)]
    endpoint: Option<WarpPeerEndpoint>,
}

#[derive(Debug, Deserialize)]
struct WarpPeerEndpoint {
    #[serde(default)]
    v4: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WarpInterface {
    addresses: WarpAddresses,
}

#[derive(Debug, Deserialize)]
struct WarpAddresses {
    v4: String,
    #[serde(default)]
    v6: Option<String>,
}

fn normalize_warp_ipv4_endpoint(raw: Option<&str>) -> String {
    if let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(addr) = val.parse::<std::net::SocketAddrV4>() {
            let port = if addr.port() == 0 {
                WARP_ENDPOINT_PORT
            } else {
                addr.port()
            };
            return std::net::SocketAddrV4::new(*addr.ip(), port).to_string();
        }
        if let Ok(ip) = val.parse::<std::net::Ipv4Addr>() {
            return format!("{ip}:{WARP_ENDPOINT_PORT}");
        }
    }
    WARP_FALLBACK_IPV4_ENDPOINT.to_string()
}

async fn select_fastest_warp_endpoint(api_endpoint: &str) -> String {
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in std::iter::once(api_endpoint).chain(WARP_ANYCAST_CANDIDATES.iter().copied()) {
        if let Ok(addr) = raw.parse::<std::net::SocketAddrV4>() {
            let s = addr.to_string();
            if seen.insert(s.clone()) {
                candidates.push((addr, s));
            }
        }
    }
    let probes = futures_util::future::join_all(candidates.into_iter().map(|(addr, s)| async move {
        let ip = std::net::IpAddr::V4(*addr.ip());
        let ms = crate::platform::icmp_ping_ip(ip, 1500).await.ok();
        (ms, s)
    }))
    .await;
    probes
        .into_iter()
        .filter_map(|(ms, s)| ms.map(|m| (m, s)))
        .min_by_key(|(m, _)| *m)
        .map(|(_, s)| s)
        .unwrap_or_else(|| api_endpoint.to_string())
}

pub fn build_warp_wireguard_profile(
    priv_b64: String,
    peer_pub: String,
    addresses: Vec<String>,
    reserved: Option<Vec<u8>>,
    endpoint_v4: Option<&str>,
) -> VpnProfileSecret {
    let id = format!(
        "warp-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let (ep_host, ep_port) = endpoint_v4
        .and_then(|raw| raw.parse::<std::net::SocketAddrV4>().ok())
        .map(|sa| (sa.ip().to_string(), sa.port()))
        .unwrap_or_else(|| (WARP_ENDPOINT_HOST.to_string(), WARP_ENDPOINT_PORT));

    let mut peer_obj = serde_json::Map::new();
    peer_obj.insert("address".to_string(), serde_json::json!(ep_host));
    peer_obj.insert("port".to_string(), serde_json::json!(ep_port));
    peer_obj.insert("public_key".to_string(), serde_json::json!(peer_pub));
    peer_obj.insert(
        "allowed_ips".to_string(),
        serde_json::json!(["0.0.0.0/0", "::/0"]),
    );
    if let Some(res) = reserved {
        peer_obj.insert("reserved".to_string(), serde_json::json!(res));
    }
    peer_obj.insert(
        "persistent_keepalive_interval".to_string(),
        serde_json::json!(25u32),
    );

    let endpoint = serde_json::json!({
        "type": "wireguard",
        "tag": "vpn",
        "system": false,
        "address": addresses,
        "private_key": priv_b64,
        "mtu": 1280u32,
        "peers": [serde_json::Value::Object(peer_obj)],
    });

    VpnProfileSecret {
        id,
        name: "Cloudflare WARP".to_string(),
        kind: "wireguard".to_string(),
        outbound: None,
        endpoint: Some(endpoint),
        ovpn_config: None,
        awg_config: None,
        source_url: None,
        source_group: Some("Cloudflare WARP".to_string()),
        awg_junk: None,
    }
}

/// Builds a unified Cloudflare WARP (AmneziaWG) profile that runs inside `sing-box`
/// paired with `warp_relay` (junk-packet obfuscation + full app/domain split routing).
pub fn build_warp_amneziawg_singbox_profile(
    priv_b64: String,
    peer_pub: String,
    addresses: Vec<String>,
    reserved: Option<Vec<u8>>,
    endpoint_v4: &str,
) -> VpnProfileSecret {
    let mut profile = build_warp_wireguard_profile(
        priv_b64,
        peer_pub,
        addresses,
        reserved,
        Some(endpoint_v4),
    );
    profile.id = format!(
        "warp-awg-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    profile.name = "Cloudflare WARP (AmneziaWG)".to_string();
    profile.awg_junk = Some(crate::types::AwgJunkConfig {
        jc: 4,
        jmin: 40,
        jmax: 70,
    });
    profile
}

pub fn build_warp_amneziawg_profile(
    priv_b64: String,
    peer_pub: String,
    addresses: Vec<String>,
    endpoint_v4: &str,
) -> VpnProfileSecret {
    let id = format!(
        "warp-awg-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let ep = normalize_warp_ipv4_endpoint(Some(endpoint_v4));
    let addr_list = addresses.join(", ");
    let awg_config = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         Address = {addr_list}\n\
         DNS = 1.1.1.1, 1.0.0.1\n\
         MTU = 1280\n\
         Jc = 4\n\
         Jmin = 40\n\
         Jmax = 70\n\
         S1 = 0\n\
         S2 = 0\n\
         H1 = 1\n\
         H2 = 2\n\
         H3 = 3\n\
         H4 = 4\n\
         \n\
         [Peer]\n\
         PublicKey = {peer_pub}\n\
         AllowedIPs = 0.0.0.0/0, ::/0\n\
         Endpoint = {ep}\n\
         PersistentKeepalive = 25\n"
    );

    VpnProfileSecret {
        id,
        name: "Cloudflare WARP (AmneziaWG)".to_string(),
        kind: "amneziawg".to_string(),
        outbound: None,
        endpoint: None,
        ovpn_config: None,
        awg_config: Some(awg_config),
        source_url: None,
        source_group: Some("Cloudflare WARP".to_string()),
        awg_junk: None,
    }
}

/// Registers a Cloudflare WARP profile and returns it as either a native sing-box WireGuard
/// profile (`format` = `None` / `"wireguard"`) or an AmneziaWG profile (`"amneziawg"` / `"awg"`).
pub async fn register_warp_profile(format: Option<&str>) -> ZhubResult<VpnProfileSecret> {
    crate::init_crypto_provider();
    let mut priv_key = [0u8; 32];
    OsRng.fill_bytes(&mut priv_key);
    priv_key[0] &= 248;
    priv_key[31] = (priv_key[31] & 127) | 64;
    let pub_key = x25519_public_key(priv_key);

    let priv_b64 = BASE64.encode(priv_key);
    let pub_b64 = BASE64.encode(pub_key);

    let client = reqwest::Client::builder()
        .user_agent("okhttp/3.12.1")
        .timeout(Duration::from_secs(12))
        .redirect(Policy::none())
        .build()
        .map_err(|e| ZhubError::Network(format!("HTTP client error: {e}")))?;

    let payload = serde_json::json!({
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "warp_enabled": true,
        "tos": rfc3339_now(),
        "type": "Android",
        "locale": "en_US",
    });

    let resp = client
        .post(WARP_REG_URL)
        .header("Content-Type", "application/json; charset=UTF-8")
        .json(&payload)
        .send()
        .await
        .map_err(|e| ZhubError::Network(format!("Cloudflare WARP registration failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(ZhubError::Network(format!(
            "Cloudflare WARP API returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let body = crate::updater::read_bounded_bytes(resp, WARP_MAX_RESPONSE_BYTES, "Cloudflare WARP API").await?;
    let parsed: WarpRegResponse = serde_json::from_slice(&body)
        .map_err(|e| ZhubError::Network(format!("Invalid Cloudflare WARP response: {e}")))?;

    let peer_pub = parsed
        .config
        .peers
        .first()
        .map(|p| p.public_key.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::Network("Cloudflare WARP response missing peer key".to_string()))?;

    let mut addresses = Vec::new();
    let v4 = parsed.config.interface.addresses.v4.trim();
    if !v4.is_empty() {
        addresses.push(if v4.contains('/') { v4.to_string() } else { format!("{v4}/32") });
    }
    if let Some(v6) = parsed.config.interface.addresses.v6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        addresses.push(if v6.contains('/') { v6.to_string() } else { format!("{v6}/128") });
    }
    if addresses.is_empty() {
        return Err(ZhubError::Network("Cloudflare WARP response missing tunnel IP".to_string()));
    }

    let reserved = parsed
        .config
        .client_id
        .as_deref()
        .and_then(|cid| BASE64.decode(cid.trim()).ok())
        .filter(|bytes| bytes.len() >= 3)
        .map(|bytes| vec![bytes[0], bytes[1], bytes[2]]);

    let first_peer = parsed.config.peers.first();
    let api_endpoint_v4 = normalize_warp_ipv4_endpoint(
        first_peer
            .and_then(|p| p.endpoint.as_ref())
            .and_then(|e| e.v4.as_deref().or(e.host.as_deref())),
    );
    let best_endpoint = select_fastest_warp_endpoint(&api_endpoint_v4).await;

    let fmt_lower = format.map(|s| s.trim().to_ascii_lowercase());
    match fmt_lower.as_deref() {
        Some("wireguard") => Ok(build_warp_wireguard_profile(
            priv_b64,
            peer_pub,
            addresses,
            reserved,
            Some(&best_endpoint),
        )),
        Some("amneziawg_native") => Ok(build_warp_amneziawg_profile(
            priv_b64,
            peer_pub,
            addresses,
            &best_endpoint,
        )),
        _ => Ok(build_warp_amneziawg_singbox_profile(
            priv_b64,
            peer_pub,
            addresses,
            reserved,
            &best_endpoint,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&v);
        arr
    }

    #[test]
    fn x25519_matches_rfc7748_test_vector() {
        // RFC 7748 Section 6.1 (Alice)
        let alice_priv = decode_hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let expected_pub = decode_hex_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(x25519_public_key(alice_priv), expected_pub);
    }

    #[test]
    fn normalize_warp_ipv4_endpoint_replaces_zero_port_with_2408() {
        assert_eq!(
            normalize_warp_ipv4_endpoint(Some("162.159.192.1:0")),
            "162.159.192.1:2408"
        );
        assert_eq!(
            normalize_warp_ipv4_endpoint(Some("188.114.96.1:2408")),
            "188.114.96.1:2408"
        );
        assert_eq!(
            normalize_warp_ipv4_endpoint(Some("engage.cloudflareclient.com:2408")),
            "162.159.192.1:2408"
        );
    }

    #[test]
    fn rfc3339_now_has_valid_shape() {
        let ts = rfc3339_now();
        assert!(ts.ends_with('Z'));
        assert_eq!(ts.len(), 24);
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[10..11], "T");
    }

    #[test]
    fn warp_wireguard_profile_summary_and_name() {
        let p = build_warp_wireguard_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            Some(vec![1, 2, 3]),
            None,
        );
        assert_eq!(p.name, "Cloudflare WARP");
        assert_eq!(p.kind, "wireguard");
        let summary = p.to_summary(None);
        assert_eq!(summary.server, "engage.cloudflareclient.com");
        assert_eq!(summary.port, Some(2408));
    }

    #[test]
    fn warp_amneziawg_profile_contains_warp_safe_obfuscation() {
        let p = build_warp_amneziawg_profile(
            "AAAA".to_string(),
            "BBBB".to_string(),
            vec!["172.16.0.2/32".to_string()],
            "162.159.192.1:2408",
        );
        assert_eq!(p.name, "Cloudflare WARP (AmneziaWG)");
        assert_eq!(p.kind, "amneziawg");
        let summary = p.to_summary(None);
        assert_eq!(summary.server, "162.159.192.1");
        assert_eq!(summary.port, Some(2408));
        let cfg = p.awg_config.as_deref().unwrap();
        for needle in [
            "Jc = 4",
            "Jmin = 40",
            "Jmax = 70",
            "S1 = 0",
            "S2 = 0",
            "H1 = 1",
            "H2 = 2",
            "H3 = 3",
            "H4 = 4",
            "Endpoint = 162.159.192.1:2408",
        ] {
            assert!(cfg.contains(needle), "missing {needle} in:\n{cfg}");
        }
    }
}
