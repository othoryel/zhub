use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::redirect::Policy;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{ZhubError, ZhubResult};
use crate::types::{VpnProfileSecret, WarpRouting};
use std::collections::HashMap;

const WARP_REG_HOST: &str = "api.cloudflareclient.com";
const WARP_REG_PATH: &str = "/v0a2158/reg";
const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
const WARP_ENDPOINT_HOST: &str = "engage.cloudflareclient.com";
const WARP_ENDPOINT_PORT: u16 = 2408;
const WARP_FALLBACK_IPV4_ENDPOINT: &str = "162.159.192.1:2408";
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
    v6: Option<String>,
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

fn check_registration_status(status: u16) -> ZhubResult<()> {
    let reason = match status {
        200..=299 => return Ok(()),
        401 | 403 => "registration refused by Cloudflare",
        429 => "registration rate limit reached; try again later",
        500..=599 => "Cloudflare service error; try again later",
        _ => "registration request was not accepted",
    };
    Err(ZhubError::Network(format!(
        "Cloudflare WARP registration: HTTP {status} ({reason})"
    )))
}

fn parse_registration(body: &[u8]) -> ZhubResult<WarpRegResponse> {
    let parsed: WarpRegResponse = serde_json::from_slice(body).map_err(|e| {
        // serde's Display may quote an unexpected string from the registration body.
        let reason = if e.is_data() {
            "missing or incorrectly typed configuration fields"
        } else {
            "malformed or incomplete JSON"
        };
        ZhubError::Network(format!("Invalid Cloudflare WARP registration response: {reason}"))
    })?;

    if let Some(endpoint) = parsed.config.peers.first().and_then(|peer| peer.endpoint.as_ref()) {
        let ipv6_literal = |s: &str| {
            let bare = s.strip_prefix('[').and_then(|v| v.strip_suffix(']')).unwrap_or(s);
            bare.parse::<std::net::Ipv6Addr>().is_ok() || s.parse::<std::net::SocketAddrV6>().is_ok()
        };
        let fields = [endpoint.v4.as_deref(), endpoint.host.as_deref()];
        let possible_v4 = fields.iter().flatten().map(|s| s.trim()).any(|s| !s.is_empty() && !ipv6_literal(s));
        let has_v6 = fields.into_iter().chain([endpoint.v6.as_deref()]).flatten().any(|s| ipv6_literal(s.trim()));
        if has_v6 && !possible_v4 {
            return Err(ZhubError::Config(
                "Cloudflare WARP registration returned an IPv6-only peer endpoint. This version of zHub requires an IPv4 peer endpoint.".into(),
            ));
        }
    }
    Ok(parsed)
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
        awg_config: None,
        source_url: None,
        source_group: Some("Cloudflare WARP".to_string()),
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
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
        jc: 6,
        jmin: 10,
        jmax: 50,
        ..Default::default()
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
    let i1 = crate::warp_relay::build_quic_initial_cps_tag("yandex.ru");
    let awg_config = format!(
        "[Interface]\n\
         PrivateKey = {priv_b64}\n\
         Address = {addr_list}\n\
         DNS = 1.1.1.1, 1.0.0.1\n\
         MTU = 1280\n\
         Jc = 6\n\
         Jmin = 10\n\
         Jmax = 50\n\
         S1 = 0\n\
         S2 = 0\n\
         S3 = 0\n\
         S4 = 0\n\
         H1 = 1\n\
         H2 = 2\n\
         H3 = 3\n\
         H4 = 4\n\
         I1 = {i1}\n\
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
        awg_config: Some(awg_config),
        source_url: None,
        source_group: Some("Cloudflare WARP".to_string()),
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
    }
}

vstd::prelude::verus! {

pub(crate) fn compute_tls_record_split_plan(
    buf_len: usize,
    first: u8,
    second: u8,
    rec_len: usize,
    raw_split: usize,
) -> (r: Option<(usize, usize, usize)>)
    ensures
        (buf_len < 22 || first != 0x16u8 || second != 0x03u8 || rec_len < 16 || rec_len > 65535 || buf_len - 5 < rec_len) ==> r is None,
        (buf_len >= 22 && first == 0x16u8 && second == 0x03u8 && rec_len >= 16 && rec_len <= 65535 && buf_len - 5 >= rec_len && buf_len <= usize::MAX - 5) ==> (
            r is Some && {
                let (split_at, part2_len, rebuilt_len) = r.unwrap();
                8 <= split_at
                    && split_at <= rec_len - 4
                    && part2_len >= 4
                    && split_at + part2_len == rec_len
                    && rebuilt_len == buf_len + 5
            }
        ),
{
    if buf_len < 22 || first != 0x16 || second != 0x03 {
        return None;
    }
    if !(16..=65535).contains(&rec_len) || buf_len - 5 < rec_len || buf_len > usize::MAX - 5 {
        return None;
    }
    let upper = rec_len - 4;
    let split_at = if raw_split < 8 {
        8
    } else if raw_split > upper {
        upper
    } else {
        raw_split
    };
    let part2_len = rec_len - split_at;
    let rebuilt_len = buf_len + 5;
    Some((split_at, part2_len, rebuilt_len))
}

} // verus!

/// Splits a single TLSPlaintext Handshake (ClientHello) record into two valid
/// TLSPlaintext records right in the middle of the SNI (`cloudflare`) so
/// stateful DPI engines that do not reassemble across TLS record boundaries
/// cannot match the SNI.
pub(crate) fn fragment_client_hello_tls_records(buf: &[u8]) -> Option<(Vec<u8>, Vec<usize>)> {
    if buf.len() < 22 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if rec_len < 16 || 5 + rec_len > buf.len() {
        return None;
    }
    let payload = &buf[5..5 + rec_len];
    let trailing = &buf[5 + rec_len..];
    let sni_needles: [&[u8]; 5] = [b"cloudflare", b"vk.com", b"ozon.ru", b"ya.ru", b"max.ru"];
    let raw_split = sni_needles
        .iter()
        .find_map(|needle| {
            payload
                .windows(needle.len())
                .position(|w| w == *needle)
                .map(|idx| idx + (needle.len() / 2).max(1))
        })
        .unwrap_or(rec_len / 2);
    let (split_at, _part2_len, rebuilt_len) =
        compute_tls_record_split_plan(buf.len(), buf[0], buf[1], rec_len, raw_split)?;
    let part1 = &payload[..split_at];
    let part2 = &payload[split_at..];

    let mut rebuilt = Vec::with_capacity(rebuilt_len);
    rebuilt.extend_from_slice(&buf[..3]);
    rebuilt.extend_from_slice(&(part1.len() as u16).to_be_bytes());
    rebuilt.extend_from_slice(part1);
    rebuilt.extend_from_slice(&buf[..3]);
    rebuilt.extend_from_slice(&(part2.len() as u16).to_be_bytes());
    rebuilt.extend_from_slice(part2);
    rebuilt.extend_from_slice(trailing);

    let cuts = vec![0, 5 + split_at, 5 + split_at + 5, rebuilt.len()];
    Some((rebuilt, cuts))
}

/// Wraps a TCP stream and splits the first TLS ClientHello record into two
/// valid TLSPlaintext records across separate TCP writes so DPI boxes cannot
/// match the SNI in a single record or segment.
pub(crate) struct SplitHelloStream<S> {
    inner: S,
    pending: Vec<u8>,
    cuts: Vec<usize>,
    cut_idx: usize,
    orig_len: usize,
    split_done: bool,
}

impl<S> SplitHelloStream<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            cuts: Vec::new(),
            cut_idx: 0,
            orig_len: 0,
            split_done: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SplitHelloStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SplitHelloStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.pending.is_empty() {
            while this.cut_idx < this.cuts.len().saturating_sub(1) {
                let idx = this.cut_idx;
                let start = this.cuts[idx];
                let end = this.cuts[idx + 1];
                let chunk = &this.pending[start..end];
                match Pin::new(&mut this.inner).poll_write(cx, chunk) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write TLS ClientHello chunk",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        this.cuts[idx] += n;
                        if this.cuts[idx] >= end {
                            this.cut_idx += 1;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let reported = this.orig_len;
            this.pending.clear();
            this.cuts.clear();
            this.cut_idx = 0;
            this.orig_len = 0;
            return Poll::Ready(Ok(reported));
        }
        if !this.split_done && buf.len() >= 22 && buf[0] == 0x16 && buf[1] == 0x03 {
            this.split_done = true;
            this.orig_len = buf.len();
            if let Some((rebuilt, cuts)) = fragment_client_hello_tls_records(buf) {
                this.pending = rebuilt;
                this.cuts = cuts;
            } else {
                this.pending = buf.to_vec();
                this.cuts = vec![0, 2, 5, 21, buf.len()];
            }
            this.cut_idx = 0;
            return Pin::new(this).poll_write(cx, buf);
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn decode_chunked_body(raw: &[u8]) -> ZhubResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let rest = &raw[pos..];
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err(ZhubError::Network("Truncated chunked HTTP response".into()));
        };
        let size_line = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| ZhubError::Network("Invalid chunk size encoding".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ZhubError::Network("Invalid chunk size".into()))?;
        pos += crlf + 2;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > WARP_MAX_RESPONSE_BYTES {
            return Err(ZhubError::Network("Cloudflare WARP API response too large".into()));
        }
        if pos + size > raw.len() {
            return Err(ZhubError::Network("Incomplete chunked HTTP body".into()));
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn decode_http_response(raw: &[u8]) -> ZhubResult<(u16, Vec<u8>)> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(ZhubError::Network("Malformed HTTP response from Cloudflare".into()));
    };
    let head = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| ZhubError::Network("Invalid HTTP response headers".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ZhubError::Network("Missing HTTP status code".into()))?;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body_raw = &raw[hdr_end + 4..];
    let body = if chunked {
        decode_chunked_body(body_raw)?
    } else if body_raw.len() > WARP_MAX_RESPONSE_BYTES {
        return Err(ZhubError::Network("Cloudflare WARP API response too large".into()));
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn cf_api_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: std::sync::OnceLock<TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR.get_or_init(|| {
        crate::init_crypto_provider();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("rustls default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(tls_cfg))
    })
}

async fn cf_api_request_single_split_tls(
    target: std::net::SocketAddr,
    req_head: Arc<String>,
    payload: Arc<Vec<u8>>,
) -> ZhubResult<(u16, Vec<u8>)> {
    let tcp = tokio::time::timeout(Duration::from_millis(3500), TcpStream::connect(target))
        .await
        .map_err(|_| ZhubError::Network("Cloudflare WARP TCP connection timed out".into()))?
        .map_err(|e| ZhubError::Network(format!("Cloudflare WARP TCP connect failed: {e}")))?;
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(WARP_REG_HOST)
        .map_err(|_| ZhubError::Config("Invalid Cloudflare WARP server name".into()))?;
    let mut tls = tokio::time::timeout(
        Duration::from_millis(4500),
        cf_api_tls_connector().connect(server_name, SplitHelloStream::new(tcp)),
    )
    .await
    .map_err(|_| ZhubError::Network("Cloudflare WARP TLS handshake timed out".into()))?
    .map_err(|e| ZhubError::Network(format!("Cloudflare WARP TLS handshake failed: {e}")))?;

    tls.write_all(req_head.as_bytes())
        .await
        .map_err(|e| ZhubError::Network(format!("Cloudflare WARP request write failed: {e}")))?;
    tls.write_all(&payload)
        .await
        .map_err(|e| ZhubError::Network(format!("Cloudflare WARP body write failed: {e}")))?;
    tls.flush()
        .await
        .map_err(|e| ZhubError::Network(format!("Cloudflare WARP flush failed: {e}")))?;

    let mut raw = Vec::new();
    let max_total = WARP_MAX_RESPONSE_BYTES + 16 * 1024;
    let mut limited = tls.take(max_total as u64);
    tokio::time::timeout(Duration::from_secs(5), limited.read_to_end(&mut raw))
        .await
        .map_err(|_| ZhubError::Network("Cloudflare WARP response timed out".into()))?
        .map_err(|e| ZhubError::Network(format!("Cloudflare WARP response read failed: {e}")))?;
    decode_http_response(&raw)
}

pub(crate) async fn cf_api_request_split_tls(
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    payload_bytes: &[u8],
) -> ZhubResult<(u16, Vec<u8>)> {
    let mut targets: Vec<std::net::SocketAddr> = Vec::new();
    if let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((WARP_REG_HOST, 443)),
    )
    .await
    {
        for sa in addrs.filter(|sa| sa.is_ipv4()) {
            if !targets.contains(&sa) {
                targets.push(sa);
            }
        }
    }
    for raw in ["162.159.198.1", "162.159.197.1", "162.159.192.1", "162.159.193.1"] {
        if let Ok(ip) = raw.parse::<Ipv4Addr>() {
            let sa = std::net::SocketAddr::new(IpAddr::V4(ip), 443);
            if !targets.contains(&sa) {
                targets.push(sa);
            }
        }
    }

    let mut req_head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {WARP_REG_HOST}\r\n"
    );
    for (k, v) in extra_headers {
        req_head.push_str(&format!("{k}: {v}\r\n"));
    }
    req_head.push_str(&format!(
        "Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload_bytes.len()
    ));

    let req_head = Arc::new(req_head);
    let payload = Arc::new(payload_bytes.to_vec());
    let mut set = tokio::task::JoinSet::new();
    for target in targets.into_iter().take(4) {
        let head = Arc::clone(&req_head);
        let body = Arc::clone(&payload);
        set.spawn(async move { cf_api_request_single_split_tls(target, head, body).await });
    }

    let mut last_err = ZhubError::Network("Cloudflare WARP IPv4 address not found".into());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(resp)) => {
                set.abort_all();
                return Ok(resp);
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => {}
        }
    }
    Err(last_err)
}

async fn post_warp_reg_split_tls(payload_bytes: &[u8]) -> ZhubResult<(u16, Vec<u8>)> {
    cf_api_request_split_tls(
        "POST",
        WARP_REG_PATH,
        &[
            ("User-Agent", "okhttp/3.12.1"),
            ("Content-Type", "application/json; charset=UTF-8"),
        ],
        payload_bytes,
    )
    .await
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
        .local_address(Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
        .timeout(Duration::from_secs(4))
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
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| ZhubError::Network(format!("WARP payload encode error: {e}")))?;

    let direct_res = client
        .post(WARP_REG_URL)
        .header("Content-Type", "application/json; charset=UTF-8")
        .body(payload_bytes.clone())
        .send()
        .await;

    let (status, body) = match direct_res {
        Ok(resp) if resp.status().as_u16() < 500 => {
            let status = resp.status().as_u16();
            let body = crate::updater::read_bounded_bytes(resp, WARP_MAX_RESPONSE_BYTES, "Cloudflare WARP API").await?;
            (status, body)
        }
        Ok(_) | Err(_) => {
            // Retry with TLS ClientHello fragmentation over IPv4 to bypass TSPU SNI blocking.
            tokio::time::timeout(Duration::from_secs(12), post_warp_reg_split_tls(&payload_bytes))
                .await
                .map_err(|_| ZhubError::Network("Cloudflare WARP registration failed: request timed out".into()))??
        }
    };

    check_registration_status(status)?;
    let parsed = parse_registration(&body)?;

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
    let best_endpoint = api_endpoint_v4;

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

const AWG_SIP_I1: &str = "<b 0x494e56495445207369703a626f624062696c6f78692e636f6d205349502f322e300d0a5669613a205349502f322e302f55445020706333332e61746c616e74612e636f6d3b6272616e63683d7a39684734624b3737366173646864730d0a4d61782d466f7277617264733a2037300d0a546f3a20426f62203c7369703a626f624062696c6f78692e636f6d3e0d0a46726f6d3a20416c696365203c7369703a616c6963654061746c616e74612e636f6d3e3b7461673d313932383330313737340d0a43616c6c2d49443a20613834623463373665363637313040706333332e61746c616e74612e636f6d0d0a435365713a2033313431353920494e564954450d0a436f6e746163743a203c7369703a616c69636540706333332e61746c616e74612e636f6d3e0d0a436f6e74656e742d547970653a206170706c69636174696f6e2f7364700d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>";
const AWG_SIP_I2: &str = "<b 0x5349502f322e302031303020547279696e670d0a5669613a205349502f322e302f55445020706333332e61746c616e74612e636f6d3b6272616e63683d7a39684734624b3737366173646864730d0a546f3a20426f62203c7369703a626f624062696c6f78692e636f6d3e0d0a46726f6d3a20416c696365203c7369703a616c6963654061746c616e74612e636f6d3e3b7461673d313932383330313737340d0a43616c6c2d49443a20613834623463373665363637313040706333332e61746c616e74612e636f6d0d0a435365713a2033313431353920494e564954450d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>";

const AWG_WHITELIST_SNIS: &[&str] = &[
    "yandex.ru",
    "vk.com",
    "ozon.ru",
    "wildberries.ru",
    "gosuslugi.ru",
    "sberbank.ru",
    "mail.ru",
    "dzen.ru",
    "rutube.ru",
    "kinopoisk.ru",
    "avito.ru",
    "tbank.ru",
    "alfabank.ru",
    "vtb.ru",
    "ok.ru",
    "rambler.ru",
    "rbc.ru",
    "lenta.ru",
    "ria.ru",
    "tass.ru",
    "kp.ru",
    "mts.ru",
    "megafon.ru",
    "beeline.ru",
    "tele2.ru",
    "rt.ru",
    "2gis.ru",
    "hh.ru",
    "auto.ru",
    "cian.ru",
    "lamoda.ru",
    "dns-shop.ru",
    "mvideo.ru",
    "citilink.ru",
    "pochta.ru",
    "rzd.ru",
    "aeroflot.ru",
    "mos.ru",
];

const WARP_RANDOM_ENDPOINTS: &[&str] = &[
    "162.159.195.1:500",
    "188.114.97.66:4500",
    "188.114.96.125:4500",
    "162.159.192.1:2408",
    "162.159.193.1:2408",
    "162.159.195.1:2408",
];

fn parse_custom_warp_endpoint(raw: &str) -> ZhubResult<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation(
            "custom_endpoint",
            "Specify a custom WARP endpoint as host:port (for example, 188.114.97.66:4500)",
        ));
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddrV4>() {
        if sa.port() == 0 {
            return Err(ZhubError::validation("custom_endpoint", "Endpoint port must be between 1 and 65535"));
        }
        return Ok((sa.ip().to_string(), sa.port()));
    }
    if let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>() {
        return Ok((ip.to_string(), WARP_ENDPOINT_PORT));
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        let host = host.trim();
        let port: u16 = port_s.trim().parse().map_err(|_| {
            ZhubError::validation("custom_endpoint", "Endpoint port must be a valid number (1–65535)")
        })?;
        if port == 0 {
            return Err(ZhubError::validation("custom_endpoint", "Endpoint port must be between 1 and 65535"));
        }
        let valid_host = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if valid_host {
            return Ok((host.to_string(), port));
        }
    }
    Err(ZhubError::validation(
        "custom_endpoint",
        "Invalid custom endpoint format. Use ip:port or domain:port (e.g. 188.114.97.66:4500)",
    ))
}

// Shared with the UI. Only preset IDs cross IPC or get persisted as routing settings.
#[derive(Deserialize)]
struct WarpPresets {
    relay_port: u16,
    relays: HashMap<String, RelayPreset>,
    dns: HashMap<String, DnsPreset>,
    services: HashMap<String, ServicePreset>,
}

#[derive(Deserialize)]
struct RelayPreset {
    host: String,
    code: String,
}

#[derive(Deserialize)]
struct DnsPreset {
    ip: String,
}

#[derive(Deserialize)]
struct ServicePreset {
    domains: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
}

fn presets() -> &'static WarpPresets {
    static PRESETS: std::sync::OnceLock<WarpPresets> = std::sync::OnceLock::new();
    PRESETS.get_or_init(|| {
        serde_json::from_str(include_str!("../../../assets/warp-presets.json"))
            .expect("valid bundled WARP presets")
    })
}

impl WarpRouting {
    pub(crate) fn validate(&self) -> ZhubResult<()> {
        let services = &presets().services;
        if self.services.len() > services.len()
            || self.services.iter().any(|key| !services.contains_key(key))
        {
            return Err(ZhubError::validation("routing.services", "Invalid WARP service selection"));
        }
        Ok(())
    }

    // Called after explicit domain rules and before the live default rule sets.
    // WireGuard AllowedIPs must still cover the tunnel health check and VPN DNS.
    pub(crate) fn append_service_rules(&self, cfg: &mut serde_json::Value) {
        use serde_json::json;
        let mut domains = std::collections::BTreeSet::new();
        let mut cidrs = std::collections::BTreeSet::new();
        for id in &self.services {
            let service = &presets().services[id];
            domains.extend(service.domains.iter());
            cidrs.extend(service.cidrs.iter());
        }
        let routes = cfg["route"]["rules"].as_array_mut().expect("route template");
        routes.push(json!({"domain_suffix": domains, "action":"route", "outbound":"vpn"}));
        if !cidrs.is_empty() {
            routes.push(json!({"ip_cidr": cidrs, "action":"route", "outbound":"vpn"}));
        }
        if cfg["dns"].get("rules").is_none() {
            cfg["dns"]["rules"] = json!([]);
        }
        cfg["dns"]["rules"].as_array_mut().expect("DNS template")
            .push(json!({"domain_suffix": domains, "server":"dns"}));
        // A combined profile's "direct" outbound belongs to Zapret. Keep an
        // explicitly selected bypass intact.
        if cfg["route"]["final"] == "vpn" {
            cfg["route"]["final"] = json!("direct");
        }
        cfg["dns"]["final"] = json!("bootstrap");
    }
}

fn select_warp_server_endpoint(
    server: Option<&str>,
    custom_endpoint: Option<&str>,
) -> ZhubResult<(String, u16, Option<String>)> {
    let parse_pair = |ep: &str| -> (String, u16) {
        if let Some((h, p)) = ep.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
        (WARP_ENDPOINT_HOST.to_string(), WARP_ENDPOINT_PORT)
    };
    match server.map(str::trim) {
        Some("custom") => {
            let (host, port) = parse_custom_warp_endpoint(custom_endpoint.unwrap_or(""))?;
            let label = format!("{host}:{port}");
            Ok((host, port, Some(label)))
        }
        Some("default") | Some("def") | None | Some("") => {
            let (h, p) = parse_pair("162.159.192.1:2408");
            Ok((h, p, None))
        }
        Some("default2") => {
            let (h, p) = parse_pair("engage.cloudflareclient.com:2408");
            Ok((h, p, Some("engage:2408".to_string())))
        }
        Some("fra1") => {
            let (h, p) = parse_pair("188.114.97.66:4500");
            Ok((h, p, Some("FRA #1".to_string())))
        }
        Some("fra2") => {
            let (h, p) = parse_pair("188.114.96.125:4500");
            Ok((h, p, Some("FRA #2".to_string())))
        }
        Some("random") => {
            let mut b = [0u8; 1];
            OsRng.fill_bytes(&mut b);
            let chosen = WARP_RANDOM_ENDPOINTS[(b[0] as usize) % WARP_RANDOM_ENDPOINTS.len()];
            let (h, p) = parse_pair(chosen);
            Ok((h, p, Some(chosen.to_string())))
        }
        Some(id) => {
            let relay = presets().relays.get(id)
                .ok_or_else(|| ZhubError::validation("server", "Unknown WARP server"))?;
            let suffix = if id.starts_with("lte-") { " LTE" } else { "" };
            Ok((relay.host.clone(), presets().relay_port, Some(format!("{}{suffix}", relay.code))))
        }
    }
}

fn dns_preset_primary_ip(dns: Option<&str>) -> Option<&'static str> {
    match dns.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Some(&presets().dns["cf"].ip),
        Some(id) => presets().dns.get(id).map(|d| d.ip.as_str()),
    }
}

/// Registers a Cloudflare WARP profile using explicit generator options (variant, server, DNS, MTU, IPv6, SNI/I1).
pub async fn register_warp_profile_with_options(
    opts: &crate::types::WarpGeneratorOptions,
) -> ZhubResult<VpnProfileSecret> {
    let variant = opts
        .variant
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "awg1".to_string());
    // Reject unsupported settings before registering a new Cloudflare account.
    if !matches!(variant.as_str(), "awg1" | "awg2" | "awg3" | "wireguard") {
        return Err(ZhubError::validation("variant", "Unknown WARP variant"));
    }
    if let Some(routing) = &opts.routing {
        routing.validate()?;
    }
    let dns = dns_preset_primary_ip(opts.dns.as_deref())
        .ok_or_else(|| ZhubError::validation("dns", "Unknown WARP DNS preset"))?;
    let (ep_host, ep_port, server_label) = select_warp_server_endpoint(
        opts.server.as_deref(),
        opts.custom_endpoint.as_deref(),
    )?;

    let base_fmt = if variant == "wireguard" {
        Some("wireguard")
    } else {
        Some("amneziawg")
    };
    let mut profile = register_warp_profile(base_fmt).await?;

    // Apply chosen endpoint, MTU, IPv6, keepalive, and DNS.
    if let Some(ep) = profile.endpoint.as_mut() {
        if let Some(peers) = ep.get_mut("peers").and_then(|v| v.as_array_mut()) {
            if let Some(p0) = peers.first_mut() {
                p0["address"] = serde_json::json!(ep_host);
                p0["port"] = serde_json::json!(ep_port);
            }
        }
        if let Some(mtu) = opts.mtu.filter(|&m| (1200..=1500).contains(&m)) {
            ep["mtu"] = serde_json::json!(mtu);
        }
        if opts.ipv6 == Some(false) {
            if let Some(addrs) = ep.get_mut("address").and_then(|v| v.as_array_mut()) {
                addrs.retain(|a| a.as_str().map(|s| !s.contains(':')).unwrap_or(true));
            }
            if let Some(peers) = ep.get_mut("peers").and_then(|v| v.as_array_mut()) {
                if let Some(p0) = peers.first_mut() {
                    if let Some(allowed) = p0.get_mut("allowed_ips").and_then(|v| v.as_array_mut()) {
                        allowed.retain(|a| a.as_str().map(|s| !s.contains(':')).unwrap_or(true));
                    }
                }
            }
        }
        if let Some(ka) = opts.keepalive {
            if let Some(peers) = ep.get_mut("peers").and_then(|v| v.as_array_mut()) {
                if let Some(p0) = peers.first_mut() {
                    if ka == 0 {
                        if let Some(obj) = p0.as_object_mut() {
                            obj.remove("persistent_keepalive_interval");
                        }
                    } else if ka <= 600 {
                        p0["persistent_keepalive_interval"] = serde_json::json!(ka);
                    }
                }
            }
        }
    }

    profile.dns_server = Some(dns.to_string());
    profile.warp_routing = opts.routing.clone();
    if !matches!(opts.server.as_deref().map(str::trim), None | Some("" | "def" | "default" | "default2" | "random")) {
        profile.warp_routing.get_or_insert_with(Default::default).pin_endpoint = true;
    }

    if variant != "wireguard" {
        let mut junk = profile.awg_junk.clone().unwrap_or(crate::types::AwgJunkConfig {
            jc: 6,
            jmin: 10,
            jmax: 50,
            ..Default::default()
        });
        let custom_i1 = opts
            .custom_i1
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let custom_sni = opts
            .custom_sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(i1) = custom_i1 {
            junk.i1 = Some(i1);
            junk.i2 = None;
        } else if let Some(sni) = custom_sni {
            junk.i1 = Some(crate::warp_relay::build_quic_initial_cps_tag(sni));
            junk.i2 = None;
        } else {
            match variant.as_str() {
                "awg2" => {
                    let mut b = [0u8; 1];
                    OsRng.fill_bytes(&mut b);
                    let sni = AWG_WHITELIST_SNIS[(b[0] as usize) % AWG_WHITELIST_SNIS.len()];
                    junk.i1 = Some(crate::warp_relay::build_quic_initial_cps_tag(sni));
                    junk.i2 = None;
                }
                "awg3" => {
                    junk.i1 = Some(AWG_SIP_I1.to_string());
                    junk.i2 = Some(AWG_SIP_I2.to_string());
                }
                _ => {
                    junk.i1 = Some(crate::warp_relay::build_quic_initial_cps_tag("yandex.ru"));
                    junk.i2 = None;
                }
            }
        }
        profile.awg_junk = Some(junk);
        let tag = match variant.as_str() {
            "awg1" => "AmneziaWG 2.0 · v1",
            "awg3" => "AmneziaWG 2.0 · v3 SIP",
            _ => "AmneziaWG 2.0 · v2",
        };
        profile.name = match server_label {
            Some(srv) => format!("Cloudflare WARP ({tag} · {srv})"),
            None => format!("Cloudflare WARP ({tag})"),
        };
    } else if let Some(srv) = server_label {
        profile.name = format!("Cloudflare WARP (WireGuard · {srv})");
    }

    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_hello_stream_fragments_client_hello_and_passes_normal_writes() {
        struct RecordWriter(Vec<Vec<u8>>);
        impl AsyncWrite for RecordWriter {
            fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                self.0.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let mut payload = vec![0x01u8; 20];
            payload.extend_from_slice(b"consumer-masque.cloudflareclient.com");
            payload.extend_from_slice(&[0x02u8; 16]);
            let mut hello = vec![0x16u8, 0x03, 0x01];
            hello.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            hello.extend_from_slice(&payload);

            let mut stream = SplitHelloStream::new(RecordWriter(Vec::new()));
            let written = stream.write(&hello).await.unwrap();
            assert_eq!(written, hello.len());
            assert_eq!(stream.inner.0.len(), 3);

            let reassembled: Vec<u8> = stream.inner.0.iter().flatten().copied().collect();
            assert_eq!(reassembled.len(), hello.len() + 5);

            // Verify two valid TLSPlaintext Handshake records whose concatenated
            // payloads equal the original and neither contains unbroken "cloudflare".
            assert_eq!(&reassembled[..3], &[0x16, 0x03, 0x01]);
            let len1 = u16::from_be_bytes([reassembled[3], reassembled[4]]) as usize;
            let rec1_payload = &reassembled[5..5 + len1];
            let rec2_start = 5 + len1;
            assert_eq!(&reassembled[rec2_start..rec2_start + 3], &[0x16, 0x03, 0x01]);
            let len2 = u16::from_be_bytes([reassembled[rec2_start + 3], reassembled[rec2_start + 4]]) as usize;
            let rec2_payload = &reassembled[rec2_start + 5..rec2_start + 5 + len2];
            assert_eq!(rec2_start + 5 + len2, reassembled.len());

            let mut joined = Vec::with_capacity(len1 + len2);
            joined.extend_from_slice(rec1_payload);
            joined.extend_from_slice(rec2_payload);
            assert_eq!(joined, payload);
            assert!(!rec1_payload.windows(10).any(|w| w == b"cloudflare"));
            assert!(!rec2_payload.windows(10).any(|w| w == b"cloudflare"));

            let plain = b"GET / HTTP/1.1\r\n\r\n";
            stream.write_all(plain).await.unwrap();
            assert_eq!(stream.inner.0.len(), 4);
            assert_eq!(stream.inner.0[3], plain);
        });
    }

    #[test]
    fn http_response_decoder_handles_plain_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let (st, body) = decode_http_response(plain).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"hello");

        let chunked = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (st2, body2) = decode_http_response(chunked).unwrap();
        assert_eq!(st2, 201);
        assert_eq!(body2, b"hello world");
    }

    #[test]
    fn registration_http_status_identifies_rate_limit_and_server_error() {
        assert!(check_registration_status(201).is_ok());
        for (code, hint) in [(403, "refused"), (429, "rate limit"), (503, "service")] {
            let text = check_registration_status(code).unwrap_err().to_string();
            assert!(text.contains(&code.to_string()) && text.contains(hint), "{code}: {text}");
        }
    }

    #[test]
    fn registration_malformed_response_never_echoes_values() {
        for body in [br#"{"config":"private-fixture-value"}"#.as_slice(), b"<mock>"] {
            let text = parse_registration(body).unwrap_err().to_string();
            assert!(text.contains("registration"));
            assert!(!text.contains("private-fixture-value") && !text.contains("<mock>"));
        }
    }

    #[test]
    fn registration_rejects_explicit_ipv6_only_peer_but_not_dual_stack() {
        let response = |endpoint: serde_json::Value| serde_json::to_vec(&serde_json::json!({
            "config": {"peers":[{"public_key":"fixture","endpoint":endpoint}],
                       "interface":{"addresses":{"v4":"192.0.2.2"}}}
        })).unwrap();
        for endpoint in [
            serde_json::json!({"v6":"[2001:db8::1]:2408"}),
            serde_json::json!({"v4":"", "host":"2001:db8::1"}),
        ] {
            let text = parse_registration(&response(endpoint)).unwrap_err().to_string();
            assert!(text.contains("IPv6-only"));
        }
        for endpoint in [
            serde_json::json!({"v4":"192.0.2.1:2408", "v6":"[2001:db8::1]:2408"}),
            serde_json::json!({"host":"fixture.invalid", "v6":"[2001:db8::1]:2408"}),
        ] {
            assert!(parse_registration(&response(endpoint)).is_ok());
        }
    }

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
    fn warp_generator_resolves_country_and_lte_relays_without_cloudflare_fallback() {
        for (id, host, label) in [
            ("fi", "fi.llimonix.pw", "FI"), ("nl", "nl.llimonix.pw", "NL"),
            ("pl", "pl.llimonix.pw", "PL"), ("lv", "lv.llimonix.pw", "LV"),
            ("de", "de.llimonix.pw", "DE"), ("ee", "ee.llimonix.pw", "EE"),
            ("ru", "ru0.llimonix.pw", "RU"), ("lte-fi", "tel.fi.llimonix.pw", "FI LTE"),
            ("lte-pl", "tel.pl.llimonix.pw", "PL LTE"), ("lte-de", "tel.de.llimonix.pw", "DE LTE"),
        ] {
            let actual = select_warp_server_endpoint(Some(id), None).unwrap();
            assert_eq!(actual, (host.into(), 500, Some(label.into())), "{id}");
        }
    }

    #[test]
    fn warp_generator_does_not_substitute_unknown_locations() {
        assert!(select_warp_server_endpoint(Some("typo"), None).is_err());
    }

    #[test]
    fn warp_generator_current_dns_addresses() {
        assert_eq!(dns_preset_primary_ip(Some("geohide")), Some("37.221.93.141"));
        assert_eq!(dns_preset_primary_ip(Some("geodema")), Some("2.27.169.10"));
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
            "Jc = 6",
            "Jmin = 10",
            "Jmax = 50",
            "S1 = 0",
            "S2 = 0",
            "S3 = 0",
            "S4 = 0",
            "H1 = 1",
            "H2 = 2",
            "H3 = 3",
            "H4 = 4",
            "I1 = <b 0x",
            "Endpoint = 162.159.192.1:2408",
        ] {
            assert!(cfg.contains(needle), "missing {needle} in:\n{cfg}");
        }
    }
}

#[cfg(test)]
mod verus_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    use vstd::prelude::*;
    verus! {
    /// pdd_spot: non-TLS record header is rejected.
    #[test]
    fn spot_rejects_non_tls_record() {
        let r = compute_tls_record_split_plan(100, 0x17, 0x03, 95, 20);
        runtime_assert(r.is_none());
    }
    /// pdd_spot: valid ClientHello split preserves payload length and adds one 5-byte TLS header.
    #[test]
    fn spot_splits_client_hello_preserving_length() {
        let r = compute_tls_record_split_plan(100, 0x16, 0x03, 95, 40);
        match r {
            Some((split_at, part2_len, rebuilt_len)) => {
                runtime_assert(split_at + part2_len == 95 && rebuilt_len == 105);
            }
            None => runtime_assert(false),
        }
    }
    /// pdd_refute: ClientHello split must not drop bytes.
    #[cfg(pdd_refute = "split_drops_bytes")]
    #[test]
    fn refute_split_drops_bytes() {
        let r = compute_tls_record_split_plan(100, 0x16, 0x03, 95, 40);
        match r {
            Some((split_at, part2_len, _)) => {
                runtime_assert(split_at + part2_len == 94);
            }
            None => runtime_assert(false),
        }
    }
    } // verus!
}
