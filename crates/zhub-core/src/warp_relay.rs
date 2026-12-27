//! Local UDP relay that prepends AmneziaWG-style random junk packets before
//! WireGuard Handshake Initiation packets (`len == 148 && buf[0] == 1`).
//!
//! Official `sing-box` refuses AmneziaWG parameters (`Jc`/`Jmin`/`Jmax`). By
//! pointing `sing-box`'s WireGuard endpoint at `127.0.0.1:<ephemeral>` and
//! forwarding through this relay (with `route_exclude_address` + Windows
//! interface pinning), Cloudflare WARP gets DPI junk-packet obfuscation AND
//! full per-app / per-domain split routing + `Zapret + VPN`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, Nonce,
};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::net::UdpSocket;

use crate::error::{ZhubError, ZhubResult};
use crate::types::AwgJunkConfig;

const WARP_FALLBACK_PREFIXES: &[&str] = &[
    "188.114.96.",
    "188.114.97.",
    "188.114.98.",
    "188.114.99.",
    "8.6.112.",
    "8.34.70.",
    "8.34.146.",
    "8.35.211.",
    "8.39.125.",
    "8.39.204.",
    "8.39.214.",
    "8.47.69.",
    "162.159.192.",
    "162.159.193.",
    "162.159.195.",
];

const WARP_FALLBACK_PORTS: &[u16] = &[
    500, 854, 4500, 1701, 939, 1014, 2408, 859, 878, 890, 908, 987, 2371, 3138, 4198, 7156, 8854,
    864, 880, 891, 894, 903, 928, 934, 942, 943, 945, 946, 955, 968, 988, 1002, 1010, 1018, 1070,
    1074, 1180, 1387, 1843, 2506, 3476, 3581, 3854, 4177, 4233, 5279, 5956, 7103, 7152, 7281, 7559,
    8319, 8742, 8886,
];

const QUIC_MIMIC_SNIS: &[&str] = &[
    "yandex.ru",
    "ozon.ru",
    "mail.ru",
    "dzen.ru",
    "vk.com",
    "akbars.ru",
    "ivi.ru",
    "skyeng.ru",
    "uchi.ru",
    "apple.com",
    "microsoft.com",
    "cloudflare.com",
];

fn pick_fallback_ips(remote_ip: IpAddr) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::with_capacity(WARP_FALLBACK_PREFIXES.len() + 1);
    for prefix in WARP_FALLBACK_PREFIXES {
        let octet = (OsRng.next_u32() % 10) + 1;
        if let Ok(ip) = format!("{prefix}{octet}").parse::<IpAddr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    if !ips.contains(&remote_ip) {
        ips.push(remote_ip);
    }
    ips
}

fn build_rotation_targets(remote: SocketAddr, fallback_ips: &[IpAddr]) -> Vec<SocketAddr> {
    let mut targets = vec![remote];
    if fallback_ips.is_empty() {
        return targets;
    }
    // Interleave (ip, port) diagonally first so consecutive retries never hit
    // the same blocked port or same IP/subnet twice in a row.
    for (step, &port) in WARP_FALLBACK_PORTS.iter().enumerate() {
        let ip = fallback_ips[step % fallback_ips.len()];
        let sa = SocketAddr::new(ip, port);
        if !targets.contains(&sa) {
            targets.push(sa);
        }
    }
    for &port in WARP_FALLBACK_PORTS {
        for &ip in fallback_ips {
            let sa = SocketAddr::new(ip, port);
            if !targets.contains(&sa) {
                targets.push(sa);
            }
        }
    }
    targets
}

fn push_quic_varint(out: &mut Vec<u8>, x: usize) {
    if x < 0x40 {
        out.push(x as u8);
    } else if x < 0x4000 {
        let b = (x as u16 | 0x4000).to_be_bytes();
        out.extend_from_slice(&b);
    } else {
        let b = (x as u32 | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    }
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], out_len: usize) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC key");
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    info.push(0x01); // counter
    mac.update(&info);
    let res = mac.finalize().into_bytes();
    res[..out_len].to_vec()
}

fn derive_quic_v1_client_keys(dcid: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
    const QUIC_V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&QUIC_V1_SALT).expect("HMAC salt");
    mac.update(dcid);
    let initial_secret = mac.finalize().into_bytes();
    let client_in = hkdf_expand_label(&initial_secret, b"client in", 32);
    let key_vec = hkdf_expand_label(&client_in, b"quic key", 16);
    let iv_vec = hkdf_expand_label(&client_in, b"quic iv", 12);
    let hp_vec = hkdf_expand_label(&client_in, b"quic hp", 16);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    key.copy_from_slice(&key_vec);
    iv.copy_from_slice(&iv_vec);
    hp.copy_from_slice(&hp_vec);
    (key, iv, hp)
}

/// Builds a valid RFC 9001 QUIC v1 Initial packet (1200 bytes) carrying a
/// minimal TLS 1.3 ClientHello with the given SNI, encrypted with the initial
/// salt-derived keys and header protection.
pub fn build_quic_initial_packet(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);

    // Extensions: server_name (0x0000) + supported_versions (0x002b: TLS 1.3)
    let mut extensions = Vec::with_capacity(sni_bytes.len() + 20);
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_len = 2 + sni_entry_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    extensions.push(0x00); // host_name
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes()); // TLS 1.3

    // ClientHello body
    let mut ch_body = Vec::with_capacity(64 + extensions.len());
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch_body.extend_from_slice(&random);
    ch_body.push(0); // legacy_session_id len
    ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    ch_body.push(1); // legacy_compression_methods len
    ch_body.push(0); // null compression
    ch_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&extensions);

    // Handshake message (ClientHello = 0x01)
    let mut client_hello = Vec::with_capacity(4 + ch_body.len());
    let ch_len = ch_body.len();
    client_hello.push(0x01);
    client_hello.push(((ch_len >> 16) & 0xff) as u8);
    client_hello.push(((ch_len >> 8) & 0xff) as u8);
    client_hello.push((ch_len & 0xff) as u8);
    client_hello.extend_from_slice(&ch_body);

    // QUIC CRYPTO frame (type 0x06, offset 0)
    let mut crypto_frame = Vec::with_capacity(4 + client_hello.len());
    crypto_frame.push(0x06);
    crypto_frame.push(0x00); // offset = 0
    push_quic_varint(&mut crypto_frame, client_hello.len());
    crypto_frame.extend_from_slice(&client_hello);

    // Total packet size = 1200 bytes (RFC 9000 §14.1 minimum Initial datagram).
    const TOTAL_LEN: usize = 1200;
    const HEADER_LEN: usize = 20; // 1 + 4 + 1 + 8 + 1 + 1 + 2(varint) + 2(pkn)
    const TAG_LEN: usize = 16;
    const PLAIN_LEN: usize = TOTAL_LEN - HEADER_LEN - TAG_LEN; // 1164
    let pkn: [u8; 2] = [0x00, 0x00];

    let mut dcid = [0u8; 8];
    OsRng.fill_bytes(&mut dcid);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(0xC1); // Long Header, Initial, 2-byte Packet Number
    header.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(0x00); // SCID len
    header.push(0x00); // Token len
    let quic_len = pkn.len() + PLAIN_LEN + TAG_LEN; // 1182 (always fits in 2-byte varint)
    header.extend_from_slice(&(quic_len as u16 | 0x4000).to_be_bytes());
    header.extend_from_slice(&pkn);

    let mut padded = Vec::with_capacity(PLAIN_LEN);
    if crypto_frame.len() <= PLAIN_LEN {
        padded.extend_from_slice(&crypto_frame);
        padded.resize(PLAIN_LEN, 0);
    } else {
        padded.extend_from_slice(&crypto_frame[..PLAIN_LEN]);
    }

    let (quic_key, quic_iv, quic_hp) = derive_quic_v1_client_keys(&dcid);
    let cipher = Aes128Gcm::new_from_slice(&quic_key).expect("AES-128-GCM key");
    let nonce = Nonce::from_slice(&quic_iv); // pkn is [0, 0], so XOR is identity
    let encrypted = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &padded,
                aad: &header,
            },
        )
        .expect("QUIC Initial encrypt");

    // RFC 9001 §5.4.1 header protection: sample starts at encrypted[4 - pkn.len()].
    let sample_start = 4 - pkn.len();
    let mut block = aes::Block::default();
    block.copy_from_slice(&encrypted[sample_start..sample_start + 16]);
    let hp_cipher = aes::Aes128::new_from_slice(&quic_hp).expect("AES-128 HP key");
    hp_cipher.encrypt_block(&mut block);

    header[0] ^= block[0] & 0x0f;
    let hlen = header.len();
    header[hlen - 2] ^= block[1];
    header[hlen - 1] ^= block[2];

    let mut pkt = Vec::with_capacity(TOTAL_LEN);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&encrypted);
    pkt
}

/// Returns an AmneziaWG CPS `I1` tag containing a valid RFC 9001 QUIC v1 Initial packet.
pub fn build_quic_initial_cps_tag(sni: &str) -> String {
    format!("<b 0x{}>", hex::encode(build_quic_initial_packet(sni)))
}

fn random_hex(bytes_len: usize) -> String {
    let mut b = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn build_sip_mimic_packets() -> [Vec<u8>; 2] {
    let branch = format!("z9hG4bK{}", random_hex(6));
    let call_id = random_hex(8);
    let tag = (OsRng.next_u32() % 900_000_000) + 100_000_000;
    let invite = format!(
        "INVITE sip:bob@biloxi.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP pc33.atlanta.com;branch={branch}\r\n\
         Max-Forwards: 70\r\n\
         To: Bob <sip:bob@biloxi.com>\r\n\
         From: Alice <sip:alice@atlanta.com>;tag={tag}\r\n\
         Call-ID: {call_id}@pc33.atlanta.com\r\n\
         CSeq: 314159 INVITE\r\n\
         Contact: <sip:alice@pc33.atlanta.com>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let trying = format!(
        "SIP/2.0 100 Trying\r\n\
         Via: SIP/2.0/UDP pc33.atlanta.com;branch={branch}\r\n\
         To: Bob <sip:bob@biloxi.com>\r\n\
         From: Alice <sip:alice@atlanta.com>;tag={tag}\r\n\
         Call-ID: {call_id}@pc33.atlanta.com\r\n\
         CSeq: 314159 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    [invite.into_bytes(), trying.into_bytes()]
}

#[derive(Debug)]
pub struct WarpRelay(
    tokio::task::JoinHandle<()>,
    Arc<std::sync::Mutex<Option<crate::types::PingResult>>>,
    Vec<IpAddr>,
    Arc<AtomicBool>,
);

impl WarpRelay {
    // The OS may assign the new process the same local UDP port.
    pub(crate) fn request_rebind(&self) {
        self.3.store(true, Ordering::Release);
    }

    pub fn recent_response(&self) -> Option<crate::types::PingResult> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        self.1.lock().ok()?.clone().filter(|r| now.saturating_sub(r.tested_at) <= 180)
    }

    pub fn peer_ips(&self) -> Vec<IpAddr> {
        self.2.clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderRange {
    pub min: u32,
    pub max: u32,
}

impl HeaderRange {
    pub fn exact(val: u32) -> Self {
        Self { min: val, max: val }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((a, b)) = s.split_once('-') {
            let min = a.trim().parse::<u32>().ok()?;
            let max = b.trim().parse::<u32>().ok()?;
            if min > max {
                return None;
            }
            Some(Self { min, max })
        } else {
            let v = s.parse::<u32>().ok()?;
            Some(Self::exact(v))
        }
    }

    pub fn contains(&self, val: u32) -> bool {
        val >= self.min && val <= self.max
    }

    pub fn pick(&self) -> u32 {
        if self.min >= self.max {
            return self.min;
        }
        let span = (self.max as u64) - (self.min as u64) + 1;
        let r = OsRng.next_u64() % span;
        self.min + r as u32
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwgFullObfuscation {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub h1: HeaderRange,
    pub h2: HeaderRange,
    pub h3: HeaderRange,
    pub h4: HeaderRange,
    pub cps: Vec<String>,
    pub peer_mac1_key: Option<[u8; 32]>,
    pub client_mac1_key: Option<[u8; 32]>,
    pub header_protection_key: Option<String>,
    pub awg3_fields: Vec<(String, Value)>,
}

impl AwgFullObfuscation {
    pub fn is_passthrough_headers(&self) -> bool {
        self.s1 == 0
            && self.s2 == 0
            && self.s3 == 0
            && self.s4 == 0
            && self.h1 == HeaderRange::exact(1)
            && self.h2 == HeaderRange::exact(2)
            && self.h3 == HeaderRange::exact(3)
            && self.h4 == HeaderRange::exact(4)
    }
}

impl Default for AwgFullObfuscation {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: HeaderRange::exact(1),
            h2: HeaderRange::exact(2),
            h3: HeaderRange::exact(3),
            h4: HeaderRange::exact(4),
            cps: Vec::new(),
            peer_mac1_key: None,
            client_mac1_key: None,
            header_protection_key: None,
            awg3_fields: Vec::new(),
        }
    }
}

impl From<AwgJunkConfig> for AwgFullObfuscation {
    fn from(junk: AwgJunkConfig) -> Self {
        let jc = junk.jc.clamp(1, 128);
        let jmin = junk.jmin.clamp(4, 1024);
        let jmax = junk.jmax.clamp(jmin, 1280);
        let mut cps = Vec::new();
        for slot in [junk.i1, junk.i2, junk.i3, junk.i4, junk.i5] {
            if let Some(s) = slot.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
                cps.push(s);
            }
        }
        Self {
            jc: jc as u16,
            jmin,
            jmax,
            cps,
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug)]
pub struct AwgSingboxPlan {
    pub endpoint: Value,
    pub obfuscation: AwgFullObfuscation,
    pub dns_server: Option<String>,
}

fn split_endpoint_host_port(raw: &str) -> Option<(String, u16)> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.trim().parse::<u16>().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        Some((host.to_string(), port))
    } else {
        let (host, port_part) = s.rsplit_once(':')?;
        let port = port_part.trim().parse::<u16>().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        Some((host.to_string(), port))
    }
}

/// Parse an AmneziaWG 1.0/1.5/2.0 INI config into a sing-box WireGuard endpoint
/// plus full obfuscation parameters for our pure-Rust UDP relay.
pub fn parse_awg_for_singbox(ini: &str) -> Option<AwgSingboxPlan> {
    let mut section = "";
    let mut priv_key: Option<String> = None;
    let mut addresses: Vec<String> = Vec::new();
    let mut dns_ips: Vec<IpAddr> = Vec::new();
    let mut mtu: u32 = 1280;
    let mut pub_key: Option<String> = None;
    let mut psk: Option<String> = None;
    let mut endpoint_raw: Option<String> = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    // An omitted PersistentKeepalive is disabled in an imported profile.
    let mut keepalive: u32 = 0;
    let mut obf = AwgFullObfuscation::default();
    let mut cps_slots: [Option<String>; 5] = [None, None, None, None, None];

    for raw in ini.trim_start_matches('\u{feff}').lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim();
            if name.eq_ignore_ascii_case("interface") {
                section = "interface";
            } else if name.eq_ignore_ascii_case("peer") {
                section = "peer";
            } else {
                return None;
            }
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match (section, key.as_str()) {
            ("interface", "privatekey") => priv_key = Some(val.to_string()),
            ("interface", "address") => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if item.contains('/') {
                        addresses.push(item.to_string());
                    } else if let Ok(ip) = item.parse::<IpAddr>() {
                        let mask = if ip.is_ipv4() { 32 } else { 128 };
                        addresses.push(format!("{ip}/{mask}"));
                    }
                }
            }
            // Preserve routable profile DNS IPs so sing-box resolves tunnel DNS
            // via the server specified by the imported AmneziaWG profile instead
            // of hardcoding 1.1.1.1 (ignoring non-IP search domains and
            // loopback/unspecified/link-local/multicast addresses).
            ("interface", "dns") => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Ok(ip) = item.parse::<IpAddr>() {
                        let non_routable = ip.is_loopback()
                            || ip.is_unspecified()
                            || ip.is_multicast()
                            || match ip {
                                IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
                                IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
                            };
                        if !non_routable && !dns_ips.contains(&ip) {
                            dns_ips.push(ip);
                        }
                    }
                }
            }
            ("interface", "listenport") if val.parse::<u16>().ok()? != 0 => return None,
            ("interface", "mtu") => {
                let requested = val.parse::<u32>().ok()?;
                if !(576..=9000).contains(&requested) {
                    return None;
                }
                mtu = requested;
            }
            ("interface", "jc") => obf.jc = val.parse::<u16>().ok()?.min(128),
            ("interface", "jmin") => obf.jmin = val.parse::<u16>().ok()?.min(1280),
            ("interface", "jmax") => obf.jmax = val.parse::<u16>().ok()?.min(1280),
            ("interface", "s1") => obf.s1 = val.parse::<u16>().ok()?.min(1132),
            ("interface", "s2") => obf.s2 = val.parse::<u16>().ok()?.min(1132),
            ("interface", "s3") => obf.s3 = val.parse::<u16>().ok()?.min(1132),
            ("interface", "s4") => obf.s4 = val.parse::<u16>().ok()?.min(1132),
            ("interface", "h1") => obf.h1 = HeaderRange::parse(val)?,
            ("interface", "h2") => obf.h2 = HeaderRange::parse(val)?,
            ("interface", "h3") => obf.h3 = HeaderRange::parse(val)?,
            ("interface", "h4") => obf.h4 = HeaderRange::parse(val)?,
            ("interface", "headerprotectionkey") => {
                obf.header_protection_key = Some(val.to_string());
            }
            ("interface", "contentpaddingaddition") => {
                obf.awg3_fields.push(("content_padding_addition".to_string(), json!(val)));
            }
            ("interface", "rekeyaftertime") => {
                obf.awg3_fields.push(("rekey_after_time".to_string(), json!(val)));
            }
            ("interface", "rekeytimeout") => {
                obf.awg3_fields.push(("rekey_timeout".to_string(), json!(val)));
            }
            ("interface", "rejectaftertime") => {
                obf.awg3_fields.push(("reject_after_time".to_string(), json!(val)));
            }
            ("interface", "keepalivetimeout") => {
                obf.awg3_fields.push(("keepalive_timeout".to_string(), json!(val)));
            }
            ("interface", "maxhandshakeattempts") => {
                obf.awg3_fields.push(("max_handshake_attempts".to_string(), json!(val)));
            }
            ("interface", "randomtrailers") => {
                let b = matches!(val.to_ascii_lowercase().as_str(), "on" | "true" | "1");
                obf.awg3_fields.push(("random_trailers".to_string(), json!(b)));
            }
            ("interface", "disablecookies") => {
                let b = matches!(val.to_ascii_lowercase().as_str(), "on" | "true" | "1");
                obf.awg3_fields.push(("disable_cookies".to_string(), json!(b)));
            }
            ("interface", "i1") => cps_slots[0] = Some(val.to_string()),
            ("interface", "i2") => cps_slots[1] = Some(val.to_string()),
            ("interface", "i3") => cps_slots[2] = Some(val.to_string()),
            ("interface", "i4") => cps_slots[3] = Some(val.to_string()),
            ("interface", "i5") => cps_slots[4] = Some(val.to_string()),
            ("peer", "publickey") => pub_key = Some(val.to_string()),
            ("peer", "presharedkey") => psk = Some(val.to_string()),
            ("peer", "endpoint") => endpoint_raw = Some(val.to_string()),
            ("peer", "allowedips") => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if item.contains('/') {
                        allowed_ips.push(item.to_string());
                    } else if let Ok(ip) = item.parse::<IpAddr>() {
                        let mask = if ip.is_ipv4() { 32 } else { 128 };
                        allowed_ips.push(format!("{ip}/{mask}"));
                    } else {
                        allowed_ips.push(item.to_string());
                    }
                }
            }
            ("peer", "persistentkeepalive") => {
                let requested = val.parse::<u32>().ok()?;
                if requested > 300 {
                    return None;
                }
                keepalive = requested;
            }
            _ => {}
        }
    }

    if obf.jc > 0 && obf.jmax < obf.jmin {
        obf.jmax = obf.jmin;
    }
    obf.cps = cps_slots.into_iter().flatten().collect();

    let priv_key = priv_key?;
    let pub_key = pub_key?;
    let (ep_host, ep_port) = split_endpoint_host_port(&endpoint_raw?)?;
    if addresses.is_empty() {
        return None;
    }
    if allowed_ips.is_empty() {
        allowed_ips = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
    }

    let mut peer = serde_json::Map::new();
    peer.insert("address".to_string(), json!(ep_host));
    peer.insert("port".to_string(), json!(ep_port));
    peer.insert("public_key".to_string(), json!(pub_key));
    if let Some(psk_val) = psk {
        peer.insert("pre_shared_key".to_string(), json!(psk_val));
    }
    peer.insert("allowed_ips".to_string(), json!(allowed_ips));
    if keepalive > 0 {
        peer.insert("persistent_keepalive_interval".to_string(), json!(keepalive));
    }

    let addr_has_v4 = addresses.iter().any(|a| {
        a.split('/')
            .next()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_ipv4())
    });
    let addr_has_v6 = addresses.iter().any(|a| {
        a.split('/')
            .next()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_ipv6())
    });
    let allowed_ip_match = |ip: IpAddr| -> bool {
        allowed_ips.iter().any(|cidr| {
            let mut parts = cidr.trim().split('/');
            let Ok(net) = parts.next().unwrap_or("").parse::<IpAddr>() else {
                return false;
            };
            match (ip, net) {
                (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
                    let prefix: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(32);
                    if prefix > 32 {
                        return false;
                    }
                    if prefix == 0 {
                        return true;
                    }
                    let mask = !0u32 << (32 - prefix);
                    (u32::from(ip4) & mask) == (u32::from(net4) & mask)
                }
                (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
                    let prefix: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(128);
                    if prefix > 128 {
                        return false;
                    }
                    if prefix == 0 {
                        return true;
                    }
                    let mask = !0u128 << (128 - prefix);
                    (u128::from(ip6) & mask) == (u128::from(net6) & mask)
                }
                _ => false,
            }
        })
    };
    let dns_server = if addr_has_v4 {
        dns_ips
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() && allowed_ip_match(*ip))
    } else {
        None
    }
    .or_else(|| {
        if addr_has_v6 {
            dns_ips
                .iter()
                .copied()
                .find(|ip| ip.is_ipv6() && allowed_ip_match(*ip))
        } else {
            None
        }
    })
    .map(|ip| ip.to_string());

    let endpoint = json!({
        "type": "wireguard",
        "tag": "vpn",
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu,
        "peers": [Value::Object(peer)],
    });

    Some(AwgSingboxPlan {
        endpoint,
        obfuscation: obf,
        dns_server,
    })
}

/// Render an AmneziaWG 1.5/2.0 CPS signature packet template (`I1..I5`).
pub fn render_cps_packet(template: &str, counter: &mut u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('<') {
        let Some(end_rel) = rest[start + 1..].find('>') else {
            break;
        };
        let tag = rest[start + 1..start + 1 + end_rel].trim();
        rest = &rest[start + 2 + end_rel..];

        if let Some(hex_raw) = tag.strip_prefix("b ").or_else(|| tag.strip_prefix("B ")) {
            let clean = hex_raw
                .trim()
                .strip_prefix("0x")
                .or_else(|| hex_raw.trim().strip_prefix("0X"))
                .unwrap_or(hex_raw.trim());
            let clean: String = clean.chars().filter(|c| !c.is_whitespace()).collect();
            let padded = if clean.len() % 2 == 1 {
                format!("0{clean}")
            } else {
                clean
            };
            if let Ok(bytes) = hex::decode(&padded) {
                out.extend_from_slice(&bytes);
            }
        } else if let Some(n_str) = tag.strip_prefix("rc ").or_else(|| tag.strip_prefix("RC ")) {
            const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            if let Ok(n) = n_str.trim().parse::<usize>() {
                let n = n.min(4096);
                let mut rnd = vec![0u8; n];
                OsRng.fill_bytes(&mut rnd);
                for b in rnd {
                    out.push(ALNUM[(b as usize) % ALNUM.len()]);
                }
            }
        } else if let Some(n_str) = tag.strip_prefix("rd ").or_else(|| tag.strip_prefix("RD ")) {
            if let Ok(n) = n_str.trim().parse::<usize>() {
                let n = n.min(4096);
                let mut rnd = vec![0u8; n];
                OsRng.fill_bytes(&mut rnd);
                for b in rnd {
                    out.push(b'0' + (b % 10));
                }
            }
        } else if let Some(n_str) = tag.strip_prefix("r ").or_else(|| tag.strip_prefix("R ")) {
            if let Ok(n) = n_str.trim().parse::<usize>() {
                let n = n.min(4096);
                let old_len = out.len();
                out.resize(old_len + n, 0);
                OsRng.fill_bytes(&mut out[old_len..]);
            }
        } else if tag.eq_ignore_ascii_case("c") {
            let val = *counter;
            *counter = counter.wrapping_add(1);
            out.extend_from_slice(&val.to_be_bytes());
        } else if tag.eq_ignore_ascii_case("t") {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            out.extend_from_slice(&ts.to_be_bytes());
        }
    }
    out
}

// --- Pure-Rust RFC 7693 BLAKE2s for WireGuard / AmneziaWG mac1 recomputation ---

const BLAKE2S_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn blake2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        m[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2S_SIGMA {
        blake2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2s(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (out_len as u32);
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;
    let mut t = 0u64;
    if !key.is_empty() {
        buf[..key.len()].copy_from_slice(key);
        buf_len = 64;
    }
    for &b in data {
        if buf_len == 64 {
            t += 64;
            blake2s_compress(&mut h, &buf, t, false);
            buf = [0u8; 64];
            buf_len = 0;
        }
        buf[buf_len] = b;
        buf_len += 1;
    }
    t += buf_len as u64;
    blake2s_compress(&mut h, &buf, t, true);
    let mut out = Vec::with_capacity(32);
    for w in &h {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

fn derive_mac1_key(pubkey: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(8 + 32);
    input.extend_from_slice(b"mac1----");
    input.extend_from_slice(pubkey);
    let digest = blake2s(&[], &input, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn compute_mac1(mac1_key: &[u8; 32], msg_without_macs: &[u8]) -> [u8; 16] {
    let digest = blake2s(mac1_key, msg_without_macs, 16);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn le_u32(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

/// Transform a standard WireGuard packet into an AmneziaWG packet.
/// Recomputes WireGuard `mac1` when `H1 != 1` so real AmneziaWG servers accept the handshake.
pub fn obfuscate_wg_packet(pkt: &[u8], obf: &AwgFullObfuscation, out: &mut Vec<u8>) -> bool {
    out.clear();
    if pkt.len() < 4 || obf.is_passthrough_headers() {
        out.extend_from_slice(pkt);
        return false;
    }
    let msg_type = le_u32(&pkt[..4]);
    let (pad_len, header_val) = match msg_type {
        1 if pkt.len() == 148 => (obf.s1 as usize, obf.h1.pick()),
        2 if pkt.len() == 92 => (obf.s2 as usize, obf.h2.pick()),
        3 if pkt.len() == 64 => (obf.s3 as usize, obf.h3.pick()),
        4 if pkt.len() >= 32 => (obf.s4 as usize, obf.h4.pick()),
        _ => {
            out.extend_from_slice(pkt);
            return false;
        }
    };
    if pad_len == 0 && header_val == msg_type {
        out.extend_from_slice(pkt);
        return false;
    }
    out.resize(pad_len, 0);
    if pad_len > 0 {
        OsRng.fill_bytes(&mut out[..pad_len]);
    }
    out.extend_from_slice(&header_val.to_le_bytes());
    out.extend_from_slice(&pkt[4..]);
    // Recompute mac1 when handshake initiation header changed (H1 != 1)
    if msg_type == 1 && header_val != 1 {
        if let Some(key) = &obf.peer_mac1_key {
            let mac = compute_mac1(key, &out[pad_len..pad_len + 116]);
            out[pad_len + 116..pad_len + 132].copy_from_slice(&mac);
        }
    }
    true
}

/// Transform an incoming AmneziaWG packet back into a standard WireGuard packet.
/// Recomputes `mac1` when `H2 != 2` so sing-box's WireGuard stack accepts the response.
pub fn deobfuscate_wg_packet(pkt: &[u8], obf: &AwgFullObfuscation, out: &mut Vec<u8>) -> Option<u8> {
    out.clear();
    if obf.is_passthrough_headers() {
        // Plain WireGuard + junk (including Cloudflare WARP, which carries a
        // 3-byte non-zero `reserved` client ID in bytes [1..4]).
        if pkt.len() < 4 {
            return None;
        }
        let valid_type = match pkt[0] {
            1 if pkt.len() == 148 => Some(1),
            2 if pkt.len() == 92 => Some(2),
            3 if pkt.len() == 64 => Some(3),
            4 if pkt.len() >= 32 => Some(4),
            _ => None,
        }?;
        out.extend_from_slice(pkt);
        return Some(valid_type);
    }
    let s1 = obf.s1 as usize;
    let s2 = obf.s2 as usize;
    let s3 = obf.s3 as usize;
    let s4 = obf.s4 as usize;

    let (wg_type, pad_len, orig_header) = if pkt.len() == 148 + s1 && obf.h1.contains(le_u32(&pkt[s1..s1 + 4])) {
        (1u32, s1, le_u32(&pkt[s1..s1 + 4]))
    } else if pkt.len() == 92 + s2 && obf.h2.contains(le_u32(&pkt[s2..s2 + 4])) {
        (2u32, s2, le_u32(&pkt[s2..s2 + 4]))
    } else if pkt.len() == 64 + s3 && obf.h3.contains(le_u32(&pkt[s3..s3 + 4])) {
        (3u32, s3, le_u32(&pkt[s3..s3 + 4]))
    } else if pkt.len() >= 32 + s4 && obf.h4.contains(le_u32(&pkt[s4..s4 + 4])) {
        (4u32, s4, le_u32(&pkt[s4..s4 + 4]))
    } else {
        return None;
    };

    out.reserve(pkt.len() - pad_len);
    out.extend_from_slice(&wg_type.to_le_bytes());
    out.extend_from_slice(&pkt[pad_len + 4..]);
    // Recompute mac1 for Handshake Response when H2 != 2
    if wg_type == 2 && orig_header != 2 && out.len() == 92 {
        if let Some(key) = &obf.client_mac1_key {
            let mac = compute_mac1(key, &out[..60]);
            out[60..76].copy_from_slice(&mac);
        }
    }
    Some(wg_type as u8)
}

#[cfg(test)]
fn next_port(initial: u16, current: u16) -> u16 {
    let ports = [initial, 2408, 500, 1701, 4500];
    let position = ports.iter().position(|p| *p == current).unwrap_or(0);
    ports[position + 1..].iter().copied().find(|p| *p != initial).unwrap_or(initial)
}

impl Drop for WarpRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn bind_upstream(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    #[cfg(windows)]
    {
        crate::direct_relay::disable_udp_connreset(&sock);
        crate::direct_relay::pin(&sock, target.ip())?;
    }
    sock.connect(target).await?;
    Ok(sock)
}

pub async fn start(remote: SocketAddr, junk: AwgJunkConfig) -> io::Result<(Arc<WarpRelay>, u16)> {
    start_inner(remote, junk.into(), false).await
}

pub async fn start_awg(remote: SocketAddr, obf: AwgFullObfuscation) -> io::Result<(Arc<WarpRelay>, u16)> {
    start_inner(remote, obf, false).await
}

fn junk_collides_with_headers(pkt: &[u8], obf: &AwgFullObfuscation) -> bool {
    if pkt.len() < 4 {
        return false;
    }
    let h = le_u32(&pkt[..4]);
    obf.h1.contains(h) || obf.h2.contains(h) || obf.h3.contains(h) || obf.h4.contains(h)
}

async fn start_inner(remote: SocketAddr, obf: AwgFullObfuscation, allow_fallback: bool) -> io::Result<(Arc<WarpRelay>, u16)> {
    let local = UdpSocket::bind("127.0.0.1:0").await?;
    #[cfg(windows)]
    crate::direct_relay::disable_udp_connreset(&local);
    let local_port = local.local_addr()?.port();

    let mut upstream = bind_upstream(remote).await?;

    let jc = obf.jc.min(128);
    let jmin = obf.jmin.clamp(4, 1280);
    let jmax = obf.jmax.clamp(jmin, 1280);

    let peer_ips: Vec<IpAddr> = if allow_fallback {
        pick_fallback_ips(remote.ip())
    } else {
        vec![remote.ip()]
    };
    let rotation = if allow_fallback {
        build_rotation_targets(remote, &peer_ips)
    } else {
        vec![remote]
    };

    let response = Arc::new(std::sync::Mutex::new(None));
    let measured = Arc::clone(&response);
    let rebind = Arc::new(AtomicBool::new(false));
    let refresh = Arc::clone(&rebind);
    let handle = tokio::spawn(async move {
        let mut endpoint = remote;
        let mut target_idx: usize = 0;
        let mut mimic_step: usize = 0;
        let mimic_seed = OsRng.next_u32() as usize;
        let mut pending: Option<([u8; 4], std::time::Instant)> = None;
        let mut ever_handshaked = false;
        let mut consecutive_retries: u32 = 0;
        let mut buf_in = vec![0u8; 65535];
        let mut buf_out = vec![0u8; 65535];
        let mut obf_buf = Vec::with_capacity(2048);
        let mut deobf_buf = Vec::with_capacity(2048);
        let mut cps_counter: u32 = 0;
        let mut last_client: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                res = local.recv_from(&mut buf_in) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!("warp_relay local recv error (continuing): {e}");
                            continue;
                        }
                    };
                    let previous_client = last_client.replace(peer);

                    // WireGuard Handshake Initiation is always 148 bytes with message type 1.
                    if n == 148 && buf_in[0] == 1 {
                        // A restarted local client needs a fresh source port even for a
                        // pinned peer. Keep the existing socket until its replacement binds.
                        if refresh.swap(false, Ordering::AcqRel)
                            || (!ever_handshaked && previous_client.is_some_and(|prev| prev != peer))
                        {
                            match bind_upstream(endpoint).await {
                                Ok(sock) => {
                                    upstream = sock;
                                    pending = None;
                                    ever_handshaked = false;
                                    if let Ok(mut slot) = measured.lock() { *slot = None; }
                                }
                                Err(e) => {
                                    refresh.store(true, Ordering::Release);
                                    tracing::warn!("warp_relay could not refresh UDP socket: {e}");
                                }
                            }
                        }
                        // Only rotate target after consecutive handshake retries fail, so a single
                        // lost rekey packet never drops a working mid-session UDP socket.
                        if pending.is_some_and(|(_, at)| at.elapsed() >= Duration::from_secs(2)) {
                            consecutive_retries = consecutive_retries.saturating_add(1);
                        } else {
                            consecutive_retries = 0;
                        }
                        let rotate_threshold = if ever_handshaked { 3 } else { 2 };
                        if allow_fallback
                            && rotation.len() > 1
                            && consecutive_retries >= rotate_threshold
                        {
                            consecutive_retries = 0;
                            target_idx = (target_idx + 1) % rotation.len();
                            let next = rotation[target_idx];
                            if let Ok(new_sock) = bind_upstream(next).await {
                                upstream = new_sock;
                                endpoint = next;
                                if let Ok(mut slot) = measured.lock() { *slot = None; }
                            }
                        }
                        // For generated WARP profiles (allow_fallback), static <b 0x...> I1 templates
                        // replay identical bytes on every rekey and get fingerprinted by stateful DPI.
                        // Use dynamic QUIC/SIP mimicry unless CPS contains dynamic generators.
                        let has_dynamic_cps = obf.cps.iter().any(|t| {
                            t.contains("<r ") || t.contains("<rc ") || t.contains("<rd ")
                                || t.contains("<t>") || t.contains("<c>")
                        });
                        if !obf.cps.is_empty() && (!allow_fallback || has_dynamic_cps) {
                            for tpl in &obf.cps {
                                let pkt = render_cps_packet(tpl, &mut cps_counter);
                                if !pkt.is_empty() {
                                    let _ = upstream.send(&pkt).await;
                                }
                            }
                        } else if allow_fallback {
                            // Auto-rotate between real RFC 9001 QUIC v1 Initial packets
                            // (carrying whitelisted SNIs) and SIP INVITE/100 Trying mimicry.
                            if mimic_step % 3 == 2 {
                                for sip_pkt in build_sip_mimic_packets() {
                                    let _ = upstream.send(&sip_pkt).await;
                                }
                            } else {
                                let sni = QUIC_MIMIC_SNIS
                                    [(mimic_step + mimic_seed) % QUIC_MIMIC_SNIS.len()];
                                let quic_pkt = build_quic_initial_packet(sni);
                                let _ = upstream.send(&quic_pkt).await;
                            }
                            mimic_step = mimic_step.wrapping_add(1);
                        }
                        if jc > 0 {
                            let span = (jmax - jmin) as u32 + 1;
                            for _ in 0..jc {
                                let len = jmin as usize + (OsRng.next_u32() % span) as usize;
                                let mut pkt = vec![0u8; len];
                                OsRng.fill_bytes(&mut pkt);
                                if pkt[0] < 5 {
                                    pkt[0] = (pkt[0] % 250) + 5;
                                }
                                // Avoid accidentally colliding with wide H1..H4 header ranges.
                                for _ in 0..16 {
                                    if !junk_collides_with_headers(&pkt, &obf) {
                                        break;
                                    }
                                    let header_len = pkt.len().min(4);
                                    OsRng.fill_bytes(&mut pkt[..header_len]);
                                    if pkt[0] < 5 {
                                        pkt[0] = (pkt[0] % 250) + 5;
                                    }
                                }
                                let _ = upstream.send(&pkt).await;
                            }
                        }
                        if let Ok(sender_idx) = <[u8; 4]>::try_from(&buf_in[4..8]) {
                            pending = Some((sender_idx, std::time::Instant::now()));
                        }
                    }

                    obfuscate_wg_packet(&buf_in[..n], &obf, &mut obf_buf);
                    let _ = upstream.send(&obf_buf).await;
                }
                res = upstream.recv(&mut buf_out) => {
                    let n = match res {
                        Ok(n) => n,
                        Err(e) => {
                            // Ignore transient ICMP errors (ECONNREFUSED/EHOSTUNREACH/WSAECONNRESET)
                            // so junk packets or brief ISP hiccups never kill the tunnel permanently.
                            tracing::debug!("warp_relay upstream recv error (continuing): {e}");
                            continue;
                        }
                    };
                    let Some(msg_type) = deobfuscate_wg_packet(&buf_out[..n], &obf, &mut deobf_buf) else {
                        continue;
                    };
                    // Response receiver index must match the outstanding sender index.
                    // This is transport timing only. sing-box authenticates the packet.
                    if msg_type == 2 && deobf_buf.len() == 92 {
                        if let Some((_, at)) = pending.filter(|(id, _)| deobf_buf[8..12] == *id) {
                            pending = None;
                            ever_handshaked = true;
                            consecutive_retries = 0;
                            let elapsed = at.elapsed();
                            if elapsed < Duration::from_secs(5) {
                                if let Ok(mut slot) = measured.lock() {
                                    *slot = Some(crate::types::PingResult {
                                        ok: true, ms: Some(elapsed.as_millis() as u32),
                                        error: String::new(), method: "WG".into(), target: endpoint.to_string(),
                                        tested_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default().as_secs(),
                                    });
                                }
                            }
                        }
                    }
                    if let Some(client) = last_client {
                        let _ = local.send_to(&deobf_buf, client).await;
                    }
                }
            }
        }
    });

    Ok((Arc::new(WarpRelay(handle, response, peer_ips, rebind)), local_port))
}

async fn resolve_remote_all(host: &str, port: u16) -> ZhubResult<Vec<IpAddr>> {
    use std::collections::BTreeSet;
    let trimmed = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(ZhubError::Network("WARP relay peer host is empty".to_string()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let allow_loopback = trimmed.eq_ignore_ascii_case("localhost");
    let accept_ip = |ip: &IpAddr| !ip.is_unspecified() && (allow_loopback || !ip.is_loopback());

    let mut set: BTreeSet<IpAddr> = BTreeSet::new();
    let mut last_err: Option<String> = None;

    match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((trimmed, port)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            for sa in addrs {
                let ip = sa.ip();
                if accept_ip(&ip) {
                    set.insert(ip);
                }
            }
        }
        Ok(Err(e)) => last_err = Some(format!("WARP relay DNS lookup failed: {e}")),
        Err(_) => last_err = Some("WARP relay DNS lookup timed out".to_string()),
    }

    if set.is_empty() && !allow_loopback {
        // When an existing zh-tun is still active (e.g. switching combined -> vpn),
        // OS lookup_host can stall or fail inside the old tunnel. Query public DNS
        // directly over the physical interface, matching combined::CaptureScope.
        for ip in crate::combined::resolve_host_direct_udp(trimmed).await {
            if accept_ip(&ip) {
                set.insert(ip);
            }
        }
    }

    if set.is_empty() {
        if let Some(cached) = crate::combined::cached_peer_ips(trimmed) {
            for ip in cached {
                if accept_ip(&ip) {
                    set.insert(ip);
                }
            }
        }
    } else if !allow_loopback {
        crate::combined::store_cached_peer_ips(trimmed, &set);
    }

    if set.is_empty() {
        return Err(ZhubError::Network(
            last_err.unwrap_or_else(|| "WARP relay DNS returned no addresses".to_string()),
        ));
    }

    // Deterministic order: IPv4 first (sorted), then IPv6 (sorted).
    let mut ips: Vec<IpAddr> = set.iter().copied().filter(IpAddr::is_ipv4).collect();
    ips.extend(set.iter().copied().filter(IpAddr::is_ipv6));
    ips.truncate(16);
    Ok(ips)
}

fn exclude_peer_ips_from_tun(cfg: &mut Value, peer_ips: &[IpAddr]) -> Vec<String> {
    let mut excluded_cidrs = Vec::new();
    if peer_ips.is_empty() {
        return excluded_cidrs;
    }
    if let Some(inbounds) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        if let Some(tun) = inbounds
            .iter_mut()
            .find(|ib| ib.get("type").and_then(|t| t.as_str()) == Some("tun"))
            .and_then(|v| v.as_object_mut())
        {
            let arr = tun
                .entry("route_exclude_address".to_string())
                .or_insert_with(|| json!([]));
            if let Some(list) = arr.as_array_mut() {
                for ip in peer_ips {
                    let cidr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
                    if !list.iter().any(|v| v.as_str() == Some(cidr.as_str())) {
                        list.push(json!(cidr));
                        excluded_cidrs.push(cidr);
                    }
                }
            }
        }
    }
    excluded_cidrs
}

fn pinned_combined_peer_ips(cfg: &Value, host: &str) -> Option<Vec<IpAddr>> {
    if cfg.pointer("/endpoints/0/domain_resolver").and_then(Value::as_str) != Some("combined-peers")
    {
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
    let ips: Vec<IpAddr> = list
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    (!ips.is_empty()).then_some(ips)
}

fn exclude_and_pin_native_awg_peers(cfg: &mut Value, host: &str, peer_ips: &[IpAddr]) {
    if peer_ips.is_empty() {
        return;
    }
    // Exclude real remote peer IPs from TUN route table to prevent routing loops
    // on multi-NIC / Hyper-V / WSL hosts (matching attach_awg_to_singbox_config).
    let excluded_cidrs = exclude_peer_ips_from_tun(cfg, peer_ips);
    if !excluded_cidrs.is_empty() {
        tracing::info!(
            "warp_relay: native AWG route_exclude_address excludes peer IPs {:?} from TUN to prevent routing loops",
            excluded_cidrs
        );
    }

    // For round-robin domain names (e.g. pl.llimonix.pw), pin sing-box's endpoint
    // DNS resolution to the exact excluded IPs unless Combined mode already set
    // its own domain_resolver ("combined-peers").
    let trimmed = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if trimmed.parse::<IpAddr>().is_err()
        && cfg.pointer("/endpoints/0/domain_resolver").is_none()
    {
        let tun_has_ipv6 = cfg
            .get("inbounds")
            .and_then(Value::as_array)
            .and_then(|ibs| ibs.iter().find(|ib| ib.get("type").and_then(Value::as_str) == Some("tun")))
            .and_then(|tun| tun.get("address").and_then(Value::as_array))
            .is_some_and(|addrs| addrs.iter().filter_map(Value::as_str).any(|a| a.contains(':')));
        let has_v4_peer = peer_ips.iter().any(IpAddr::is_ipv4);
        let pinned_ips: Vec<IpAddr> = if has_v4_peer && !tun_has_ipv6 {
            peer_ips.iter().copied().filter(IpAddr::is_ipv4).collect()
        } else {
            peer_ips.to_vec()
        };
        if pinned_ips.is_empty() {
            return;
        }
        let normalized_host = trimmed.to_ascii_lowercase();
        let mut inserted = false;
        if let Some(servers) = cfg
            .pointer_mut("/dns/servers")
            .and_then(|v| v.as_array_mut())
        {
            if !servers
                .iter()
                .any(|s| s.get("tag").and_then(|t| t.as_str()) == Some("awg-peers"))
            {
                let mut predefined = serde_json::Map::new();
                predefined.insert(normalized_host, json!(pinned_ips));
                servers.push(json!({
                    "type": "hosts",
                    "tag": "awg-peers",
                    "predefined": predefined,
                }));
            }
            inserted = true;
        }
        if inserted {
            if let Some(ep) = cfg.pointer_mut("/endpoints/0").and_then(|v| v.as_object_mut()) {
                ep.insert("domain_resolver".to_string(), json!("awg-peers"));
            }
        }
    }
}

async fn resolve_remote(host: &str, port: u16) -> ZhubResult<SocketAddr> {
    let ips = resolve_remote_all(host, port).await?;
    Ok(SocketAddr::new(ips[0], port))
}

pub async fn attach_to_singbox_config(
    cfg: &mut Value,
    junk: &AwgJunkConfig,
    generated_warp: bool,
) -> ZhubResult<Arc<WarpRelay>> {
    attach_awg_to_singbox_config(cfg, &junk.clone().into(), generated_warp).await
}

/// Injects native `sing-box-lx` AmneziaWG 2.0 / 3.x parameters directly onto the
/// `wireguard` endpoint in `cfg` without spawning an external UDP relay.
/// Returns resolved peer IPs so Combined mode can exclude them from Zapret/TUN loops.
pub async fn attach_native_awg_to_singbox_config(
    cfg: &mut Value,
    obf: &AwgFullObfuscation,
) -> ZhubResult<Vec<IpAddr>> {
    let peer = cfg
        .pointer("/endpoints/0/peers/0")
        .ok_or_else(|| ZhubError::Config("sing-box WireGuard config missing endpoint peer".to_string()))?;
    let host = peer
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ZhubError::Config("sing-box WireGuard peer missing address".to_string()))?
        .to_string();
    let port = peer
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .unwrap_or(2408);

    let peer_ips = if let Some(pinned) = pinned_combined_peer_ips(cfg, &host) {
        pinned
    } else {
        match resolve_remote_all(&host, port).await {
            Ok(ips) => ips,
            Err(err) => {
                if !cfg!(test) {
                    return Err(ZhubError::Network(format!(
                        "Failed to resolve AmneziaWG server {host}: {err}"
                    )));
                }
                tracing::warn!("warp_relay: failed to resolve native AWG peer {host}: {err}");
                Vec::new()
            }
        }
    };

    if let Some(ep) = cfg.pointer_mut("/endpoints/0").and_then(|v| v.as_object_mut()) {
        if obf.jc > 0 {
            ep.insert("jc".to_string(), json!(obf.jc));
            if obf.jmin > 0 {
                ep.insert("jmin".to_string(), json!(obf.jmin));
            }
            if obf.jmax > 0 {
                ep.insert("jmax".to_string(), json!(obf.jmax));
            }
        }
        if obf.s1 > 0 { ep.insert("s1".to_string(), json!(obf.s1)); }
        if obf.s2 > 0 { ep.insert("s2".to_string(), json!(obf.s2)); }
        if obf.s3 > 0 { ep.insert("s3".to_string(), json!(obf.s3)); }
        if obf.s4 > 0 { ep.insert("s4".to_string(), json!(obf.s4)); }

        let insert_header = |ep: &mut serde_json::Map<String, Value>, key: &str, range: &HeaderRange, default_val: u32| {
            if range.min == range.max {
                if range.min != default_val {
                    ep.insert(key.to_string(), json!(range.min));
                }
            } else {
                ep.insert(key.to_string(), json!(format!("{}-{}", range.min, range.max)));
            }
        };
        insert_header(ep, "h1", &obf.h1, 1);
        insert_header(ep, "h2", &obf.h2, 2);
        insert_header(ep, "h3", &obf.h3, 3);
        insert_header(ep, "h4", &obf.h4, 4);

        const CPS_KEYS: [&str; 5] = ["i1", "i2", "i3", "i4", "i5"];
        for (idx, cps) in obf.cps.iter().take(5).enumerate() {
            let trimmed = cps.trim();
            if !trimmed.is_empty() {
                ep.insert(CPS_KEYS[idx].to_string(), json!(trimmed));
            }
        }

        if let Some(ref hpk) = obf.header_protection_key {
            let trimmed = hpk.trim();
            if !trimmed.is_empty() {
                ep.insert("header_protection_key".to_string(), json!(trimmed));
            }
        }
        for (k, v) in &obf.awg3_fields {
            ep.insert(k.clone(), v.clone());
        }
    }

    exclude_and_pin_native_awg_peers(cfg, &host, &peer_ips);

    Ok(peer_ips)
}

pub async fn attach_awg_to_singbox_config(
    cfg: &mut Value,
    obf: &AwgFullObfuscation,
    generated_warp: bool,
) -> ZhubResult<Arc<WarpRelay>> {
    let peer = cfg
        .pointer("/endpoints/0/peers/0")
        .ok_or_else(|| ZhubError::Config("WARP sing-box config missing endpoint peer".to_string()))?;
    let host = peer
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ZhubError::Config("WARP sing-box peer missing address".to_string()))?
        .to_string();
    let port = peer
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .unwrap_or(2408);

    let mut obf_with_keys = obf.clone();
    if obf_with_keys.peer_mac1_key.is_none() {
        if let Some(peer_pk_b64) = peer.get("public_key").and_then(|v| v.as_str()) {
            use base64::Engine as _;
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(peer_pk_b64.trim()) {
                if bytes.len() == 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&bytes);
                    obf_with_keys.peer_mac1_key = Some(derive_mac1_key(&pk));
                }
            }
        }
    }
    if obf_with_keys.client_mac1_key.is_none() {
        if let Some(priv_b64) = cfg.pointer("/endpoints/0/private_key").and_then(|v| v.as_str()) {
            use base64::Engine as _;
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(priv_b64.trim()) {
                if bytes.len() == 32 {
                    let mut sk = [0u8; 32];
                    sk.copy_from_slice(&bytes);
                    let client_pk = crate::warp::x25519_public_key(sk);
                    obf_with_keys.client_mac1_key = Some(derive_mac1_key(&client_pk));
                }
            }
        }
    }

    let remote_addr = resolve_remote(&host, port).await?;
    // A selected regional or custom relay must never fail over to another country.
    let allow_fallback = generated_warp && !remote_addr.ip().is_loopback()
        && (host.eq_ignore_ascii_case("engage.cloudflareclient.com")
            || (host.parse::<std::net::Ipv4Addr>().is_ok()
                && WARP_FALLBACK_PREFIXES.iter().any(|prefix| host.starts_with(prefix))));
    let (relay, local_port) = start_inner(remote_addr, obf_with_keys, allow_fallback)
        .await
        .map_err(|e| ZhubError::Platform(format!("Failed to start AmneziaWG relay: {e}")))?;

    // Exclude real remote IPs from the TUN route table so both Windows & Linux
    // send the relay's upstream packets directly out the physical NIC.
    let _ = exclude_peer_ips_from_tun(cfg, &relay.peer_ips());

    if let Some(lo) = crate::platform::loopback_interface_name() {
        if let Some(ep) = cfg
            .pointer_mut("/endpoints/0")
            .and_then(|v| v.as_object_mut())
        {
            // Under auto_detect_interface: true, sing-box binds UDP sockets to
            // the physical NIC, which breaks packets sent to 127.0.0.1.
            ep.insert("bind_interface".to_string(), json!(lo));
        }
    }

    if let Some(peer_mut) = cfg
        .pointer_mut("/endpoints/0/peers/0")
        .and_then(|v| v.as_object_mut())
    {
        peer_mut.insert("address".to_string(), json!("127.0.0.1"));
        peer_mut.insert("port".to_string(), json!(local_port));
    }

    Ok(relay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_cycles_without_repeating_initial_port() {
        for first in [2408, 500, 1701, 4500] {
            let mut ports = vec![first];
            for _ in 0..3 {
                let p = next_port(first, *ports.last().unwrap());
                assert!(!ports.contains(&p));
                ports.push(p);
            }
            assert_eq!(next_port(first, ports[3]), first);
        }
    }

    #[tokio::test]
    async fn warp_generator_does_not_rotate_custom_relays_to_cloudflare() {
        let mut cfg = json!({"endpoints":[{"peers":[{"address":"192.0.2.1","port":500}]}]});
        let relay = attach_to_singbox_config(&mut cfg, &AwgJunkConfig::default(), true).await.unwrap();
        assert_eq!(relay.peer_ips(), vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn rotation_targets_interleave_distinct_ports_and_ips() {
        let remote: SocketAddr = "162.159.192.1:2408".parse().unwrap();
        let fallback_ips = pick_fallback_ips(remote.ip());
        assert!(fallback_ips.iter().any(|ip| ip.to_string().starts_with("8.")));
        assert!(fallback_ips.contains(&remote.ip()));
        let targets = build_rotation_targets(remote, &fallback_ips);
        assert_eq!(targets[0], remote);
        assert!(targets.iter().all(|sa| fallback_ips.contains(&sa.ip())));
        assert_eq!(WARP_FALLBACK_PORTS.len(), 54);
        let first_five_ports: Vec<u16> = targets[1..=5].iter().map(|sa| sa.port()).collect();
        let mut unique = first_five_ports.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 5, "expected 5 distinct ports, got {first_five_ports:?}");
        assert!(!first_five_ports.contains(&2408));
    }

    #[test]
    fn quic_initial_packet_is_valid_rfc9001_and_decrypts_sni() {
        let pkt = build_quic_initial_packet("ozon.ru");
        assert_eq!(pkt.len(), 1200);
        assert!((0xC0..=0xCF).contains(&pkt[0]));
        assert_eq!(&pkt[1..5], &[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(pkt[5], 8);
        let dcid = &pkt[6..14];

        let (quic_key, quic_iv, quic_hp) = derive_quic_v1_client_keys(dcid);
        let mut header = pkt[..20].to_vec();
        let encrypted = &pkt[20..];

        let mut block = aes::Block::default();
        block.copy_from_slice(&encrypted[2..18]);
        let hp_cipher = aes::Aes128::new_from_slice(&quic_hp).unwrap();
        hp_cipher.encrypt_block(&mut block);

        header[0] ^= block[0] & 0x0f;
        header[18] ^= block[1];
        header[19] ^= block[2];
        assert_eq!(header[0], 0xC1);
        assert_eq!(&header[18..20], &[0x00, 0x00]);

        let cipher = Aes128Gcm::new_from_slice(&quic_key).unwrap();
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&quic_iv),
                Payload {
                    msg: encrypted,
                    aad: &header,
                },
            )
            .expect("QUIC Initial should decrypt cleanly");
        assert!(plaintext.windows(b"ozon.ru".len()).any(|w| w == b"ozon.ru"));

        let cps = build_quic_initial_cps_tag("yandex.ru");
        assert!(cps.starts_with("<b 0x") && cps.ends_with('>'));
        assert_eq!(cps.len(), 5 + 1200 * 2 + 1);
    }

    #[test]
    fn sip_mimic_packets_have_valid_headers() {
        let [invite, trying] = build_sip_mimic_packets();
        assert!(invite.starts_with(b"INVITE "));
        assert!(trying.starts_with(b"SIP/2.0 100 Trying"));
        assert!(invite[0] >= 5 && trying[0] >= 5);
    }

    #[tokio::test]
    async fn warp_start_pinned_relay_refreshes_on_client_change_or_restart() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (relay, port) = start_awg(server.local_addr().unwrap(), AwgFullObfuscation::default()).await.unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut handshake = [0; 148];
        handshake[0] = 1;
        let mut sources = Vec::new();
        for (i, client) in [&first, &first, &second, &second].into_iter().enumerate() {
            if i == 3 { relay.request_rebind(); }
            client.send_to(&handshake, ("127.0.0.1", port)).await.unwrap();
            let mut buf = [0; 148];
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await.unwrap().unwrap();
            assert_eq!(n, 148);
            sources.push(from);
        }
        assert_eq!(sources[0], sources[1]);
        assert_ne!(sources[1], sources[2]);
        assert_ne!(sources[2], sources[3]);
    }

    #[tokio::test]
    async fn warp_relay_injects_junk_before_wireguard_handshake_and_relays_replies() {
        let mock_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = mock_server.local_addr().unwrap();

        let junk = AwgJunkConfig {
            jc: 4,
            jmin: 40,
            jmax: 70,
            ..Default::default()
        };
        let (relay, local_port) = start(remote_addr, junk).await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr: SocketAddr = format!("127.0.0.1:{local_port}").parse().unwrap();

        let mut handshake = vec![0x42u8; 148];
        handshake[..4].copy_from_slice(&1u32.to_le_bytes()); // WireGuard Handshake Initiation
        client.send_to(&handshake, relay_addr).await.unwrap();

        let mut recv_buf = vec![0u8; 2048];
        let mut sender_addr = None;
        for i in 0..4 {
            let (n, from) = tokio::time::timeout(
                Duration::from_secs(2),
                mock_server.recv_from(&mut recv_buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert!((40..=70).contains(&n), "junk packet {i} len {n} out of range");
            assert!(recv_buf[0] >= 5, "junk packet {i} first byte {} < 5", recv_buf[0]);
            sender_addr = Some(from);
        }

        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            mock_server.recv_from(&mut recv_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(n, 148);
        assert_eq!(&recv_buf[..n], handshake.as_slice());

        let mut reply = vec![0x00u8; 92];
        reply[..4].copy_from_slice(&2u32.to_le_bytes()); // WireGuard Handshake Response
        mock_server.send_to(&reply, sender_addr.unwrap()).await.unwrap();

        let (rn, _) = tokio::time::timeout(
            Duration::from_secs(2),
            client.recv_from(&mut recv_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(rn, 92);
        assert_eq!(&recv_buf[..rn], reply.as_slice());
        assert!(relay.recent_response().is_none(), "ignore unrelated receiver index");
        let mut valid = reply;
        valid[8..12].copy_from_slice(&handshake[4..8]);
        mock_server.send_to(&valid, sender_addr.unwrap()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut recv_buf)).await.unwrap().unwrap();
        let sample = relay.recent_response().unwrap();
        assert_eq!(sample.method, "WG");
        assert_eq!(sample.target, remote_addr.to_string());
    }

    #[test]
    fn awg_obfuscation_roundtrip_v1_v2_and_cps() {
        let ini = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32, fd00::2/128
MTU = 1320
Jc = 5
Jmin = 40
Jmax = 100
S1 = 15
S2 = 25
S3 = 10
S4 = 8
H1 = 1000-2000
H2 = 3000-4000
H3 = 5000
H4 = 6000-7000
I1 = <b 0xc000000001><r 8><rc 4><rd 2><c><t>

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.10:51820
PersistentKeepalive = 15
"#;
        let plan = parse_awg_for_singbox(ini).expect("valid AWG 2.0 INI");
        assert_eq!(plan.endpoint["mtu"], 1320);
        assert_eq!(plan.endpoint["peers"][0]["port"], 51820);
        assert_eq!(plan.endpoint["peers"][0]["pre_shared_key"], "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");
        assert_eq!(plan.obfuscation.s1, 15);
        assert_eq!(plan.obfuscation.s2, 25);
        assert_eq!(plan.obfuscation.s3, 10);
        assert_eq!(plan.obfuscation.s4, 8);
        assert_eq!(plan.obfuscation.cps.len(), 1);

        let mut ctr = 7u32;
        let cps = render_cps_packet(&plan.obfuscation.cps[0], &mut ctr);
        assert_eq!(&cps[..5], &[0xc0, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(cps.len(), 5 + 8 + 4 + 2 + 4 + 4);
        assert_eq!(ctr, 8);

        let mut out = Vec::new();
        let mut back = Vec::new();
        for (wg_type, len) in [(1u32, 148usize), (2, 92), (3, 64), (4, 128)] {
            let mut pkt = vec![0x55u8; len];
            pkt[..4].copy_from_slice(&wg_type.to_le_bytes());
            assert!(obfuscate_wg_packet(&pkt, &plan.obfuscation, &mut out));
            let decoded_type = deobfuscate_wg_packet(&out, &plan.obfuscation, &mut back)
                .expect("should deobfuscate");
            assert_eq!(decoded_type, wg_type as u8);
            assert_eq!(back, pkt);
        }

        // Unrecognized junk should be dropped.
        assert!(deobfuscate_wg_packet(&[9, 9, 9, 9, 9], &plan.obfuscation, &mut back).is_none());
    }

    #[test]
    fn parse_awg_for_singbox_selects_dns_matching_tunnel_address_family() {
        let ipv4_only = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32
DNS = corp.internal, 127.0.0.1, ::1, 0.0.0.0, 169.254.1.1, fe80::1, 2606:4700:4700::1111
DNS = 10.8.0.1, 1.1.1.1

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.10:51820
"#;
        let plan_v4 = parse_awg_for_singbox(ipv4_only).expect("valid IPv4-only AWG");
        assert_eq!(plan_v4.dns_server.as_deref(), Some("10.8.0.1"));

        // Dual-stack Address with IPv4-only AllowedIPs must still choose IPv4 DNS.
        let dual_addr_v4_allowed =
            ipv4_only.replace("Address = 10.8.1.2/32", "Address = 10.8.1.2/32, fd00::2/128");
        let plan_v4_allowed =
            parse_awg_for_singbox(&dual_addr_v4_allowed).expect("valid dual-addr v4-route AWG");
        assert_eq!(plan_v4_allowed.dns_server.as_deref(), Some("10.8.0.1"));

        // Full dual-stack prefers IPv4 DNS when both are present.
        let dual_stack = dual_addr_v4_allowed.replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/0");
        let plan_dual = parse_awg_for_singbox(&dual_stack).expect("valid dual-stack AWG");
        assert_eq!(plan_dual.dns_server.as_deref(), Some("10.8.0.1"));

        // IPv4-only tunnel with only IPv6 DNS falls back to None (instead of unroutable IPv6).
        let v6_dns_only = ipv4_only.replace("DNS = 10.8.0.1, 1.1.1.1", "");
        let plan_v6_dns = parse_awg_for_singbox(&v6_dns_only).expect("v6-dns on v4-only tunnel");
        assert_eq!(plan_v6_dns.dns_server, None);

        let search_only = ipv4_only
            .replace(
                "DNS = corp.internal, 127.0.0.1, ::1, 0.0.0.0, 169.254.1.1, fe80::1, 2606:4700:4700::1111",
                "DNS = corp.internal",
            )
            .replace("DNS = 10.8.0.1, 1.1.1.1", "");
        let plan_none = parse_awg_for_singbox(&search_only).expect("search-only DNS");
        assert_eq!(plan_none.dns_server, None);
    }

    #[test]
    fn native_awg_excludes_and_pins_all_round_robin_peer_ips() {
        let profile = crate::warp::build_warp_wireguard_profile(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
            vec!["172.16.0.2/32".to_string()],
            None,
            Some("PL.LLIMONIX.PW:500"),
        );
        let peer_ips: Vec<IpAddr> = vec![
            "2.26.255.254".parse().unwrap(),
            "217.60.33.2".parse().unwrap(),
        ];

        // VPN-only mode: excludes both IPs and pins lowercase normalized key via awg-peers.
        let mut cfg = crate::vpn::build_singbox_config(&profile, &[], None, "vpn").unwrap();
        exclude_and_pin_native_awg_peers(&mut cfg, "PL.LLIMONIX.PW.", &peer_ips);

        let excluded = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ib| ib["type"] == "tun")
            .unwrap()["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(excluded.iter().any(|v| v.as_str() == Some("2.26.255.254/32")));
        assert!(excluded.iter().any(|v| v.as_str() == Some("217.60.33.2/32")));

        assert_eq!(cfg["endpoints"][0]["domain_resolver"], "awg-peers");
        let hosts_srv = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "awg-peers")
            .expect("awg-peers hosts server");
        assert_eq!(
            hosts_srv["predefined"]["pl.llimonix.pw"],
            json!(["2.26.255.254", "217.60.33.2"])
        );

        if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("awg-peers-check.json");
            std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            assert!(
                std::process::Command::new(bin)
                    .args(["check", "-c"])
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success(),
                "sing-box check failed for awg-peers config"
            );
        }

        // Combined mode: reuses combined-peers pinned IPs instead of re-resolving.
        let mut combined_cfg = crate::vpn::build_singbox_config(&profile, &[], None, "vpn").unwrap();
        combined_cfg["endpoints"][0]["domain_resolver"] = json!("combined-peers");
        combined_cfg["dns"]["servers"].as_array_mut().unwrap().push(json!({
            "type": "hosts",
            "tag": "combined-peers",
            "predefined": { "pl.llimonix.pw": ["2.26.255.254", "217.60.33.2"] }
        }));
        let reused = pinned_combined_peer_ips(&combined_cfg, "PL.LLIMONIX.PW.").expect("reuse pinned IPs");
        assert_eq!(reused, peer_ips);
        exclude_and_pin_native_awg_peers(&mut combined_cfg, "PL.LLIMONIX.PW.", &reused);
        assert_eq!(combined_cfg["endpoints"][0]["domain_resolver"], "combined-peers");
        let excluded2 = combined_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ib| ib["type"] == "tun")
            .unwrap()["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(excluded2.iter().any(|v| v.as_str() == Some("2.26.255.254/32")));
        assert!(excluded2.iter().any(|v| v.as_str() == Some("217.60.33.2/32")));
    }

    #[tokio::test]
    async fn warp_relay_preserves_cloudflare_warp_reserved_bytes() {
        let obf: AwgFullObfuscation = AwgJunkConfig { jc: 2, jmin: 40, jmax: 60, ..Default::default() }.into();
        assert!(obf.is_passthrough_headers());

        let mut out = Vec::new();
        let mut back = Vec::new();
        for (ty, len) in [(1u8, 148usize), (2, 92), (4, 128)] {
            let mut pkt = vec![0x33u8; len];
            pkt[0] = ty;
            pkt[1] = 0xAB;
            pkt[2] = 0xCD;
            pkt[3] = 0xEF;
            assert!(!obfuscate_wg_packet(&pkt, &obf, &mut out));
            assert_eq!(out, pkt);
            assert_eq!(deobfuscate_wg_packet(&out, &obf, &mut back), Some(ty));
            assert_eq!(back, pkt);
        }

        // End-to-end UDP relay with non-zero reserved bytes.
        let mock_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = mock_server.local_addr().unwrap();
        let (relay, local_port) = start(remote_addr, AwgJunkConfig { jc: 2, jmin: 40, jmax: 60, ..Default::default() }).await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr: SocketAddr = format!("127.0.0.1:{local_port}").parse().unwrap();

        let mut init = vec![0x11u8; 148];
        init[..4].copy_from_slice(&[1, 0xAB, 0xCD, 0xEF]);
        client.send_to(&init, relay_addr).await.unwrap();

        let mut buf = vec![0u8; 2048];
        let mut from_addr = None;
        for _ in 0..2 {
            let (_, from) = tokio::time::timeout(Duration::from_secs(2), mock_server.recv_from(&mut buf)).await.unwrap().unwrap();
            from_addr = Some(from);
        }
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), mock_server.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], init.as_slice());

        let mut resp = vec![0x22u8; 92];
        resp[..4].copy_from_slice(&[2, 0xAB, 0xCD, 0xEF]);
        resp[8..12].copy_from_slice(&init[4..8]);
        mock_server.send_to(&resp, from_addr.unwrap()).await.unwrap();

        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..rn], resp.as_slice());
        assert!(relay.recent_response().is_some());
    }

    #[tokio::test]
    async fn resolve_remote_all_falls_back_to_cached_peer_ips_and_orders_v4_first() {
        use std::collections::BTreeSet;
        let fake_host = "cached-only-awg-peer.invalid";
        let mut seed = BTreeSet::new();
        seed.insert("217.60.33.2".parse::<IpAddr>().unwrap());
        seed.insert("2.26.255.254".parse::<IpAddr>().unwrap());
        seed.insert("2001:db8::5".parse::<IpAddr>().unwrap());
        crate::combined::store_cached_peer_ips(fake_host, &seed);

        let resolved = resolve_remote_all("CACHED-ONLY-AWG-PEER.INVALID.", 500)
            .await
            .expect("cached peer fallback");
        assert_eq!(
            resolved,
            vec![
                "2.26.255.254".parse::<IpAddr>().unwrap(),
                "217.60.33.2".parse::<IpAddr>().unwrap(),
                "2001:db8::5".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
