//! Pure-Rust MASQUE `CONNECT-IP` transports over HTTP/3 (QUIC via `quinn`)
//! and HTTP/2 (TCP/TLS via `h2` + `tokio-rustls`, optionally with DPI ClientHello split).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use http::Method;
use quinn::{ConnectionId, ConnectionIdGenerator};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::warp::SplitHelloStream;

pub(crate) const CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";
const CONNECT_AUTHORITY: &str = "cloudflareaccess.com";
const MAX_H3_RESP_BUF: usize = 64 * 1024;
const MAX_H2_CAPSULE_LEN: usize = 65_535;
const MAX_H2_RECV_BUF: usize = 256 * 1024;

pub(crate) struct MasqueTransport {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for MasqueTransport {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Encode an RFC 9000 QUIC variable-length integer.
pub(crate) fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val <= 63 {
        out.push(val as u8);
    } else if val <= 16_383 {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val <= 1_073_741_823 {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

/// Decode an RFC 9000 QUIC variable-length integer, returning `(value, bytes_consumed)`.
pub(crate) fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

fn append_h3_frame(frame_type: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(frame_type, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// Encode an RFC 9204 QPACK Literal Field Line with Literal Name (no Huffman).
fn append_qpack_literal(name: &str, value: &str, out: &mut Vec<u8>) {
    // Pattern: 0010 N=0 H=0 NameLen(3+)
    let nb = name.as_bytes();
    if nb.len() < 7 {
        out.push(0x20 | (nb.len() as u8));
    } else {
        out.push(0x20 | 0x07);
        let mut rem = nb.len() - 7;
        while rem >= 128 {
            out.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(nb);

    // Value: H=0 ValueLen(7+)
    let vb = value.as_bytes();
    if vb.len() < 127 {
        out.push(vb.len() as u8);
    } else {
        out.push(0x7F);
        let mut rem = vb.len() - 127;
        while rem >= 128 {
            out.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(vb);
}

/// Build an H3 SETTINGS frame advertising DATAGRAM + Extended CONNECT support.
pub(crate) fn build_h3_settings_stream() -> Vec<u8> {
    let mut payload = Vec::new();
    // SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x08
    encode_varint(0x08, &mut payload);
    encode_varint(1, &mut payload);
    // SETTINGS_H3_DATAGRAM = 0x33
    encode_varint(0x33, &mut payload);
    encode_varint(1, &mut payload);
    // SETTINGS_H3_DATAGRAM_00 = 0x276 (sent by official Cloudflare WARP client)
    encode_varint(0x276, &mut payload);
    encode_varint(1, &mut payload);

    let mut out = vec![0x00]; // Uni stream type: Control
    append_h3_frame(0x04, &payload, &mut out);
    out
}

/// Build an H3 HEADERS frame for Cloudflare `cf-connect-ip` request.
pub(crate) fn build_h3_connect_headers() -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0
    append_qpack_literal(":method", "CONNECT", &mut qpack);
    append_qpack_literal(":protocol", "cf-connect-ip", &mut qpack);
    append_qpack_literal(":scheme", "https", &mut qpack);
    append_qpack_literal(":authority", CONNECT_AUTHORITY, &mut qpack);
    append_qpack_literal(":path", "/", &mut qpack);
    append_qpack_literal("user-agent", "", &mut qpack);

    let mut out = Vec::with_capacity(qpack.len() + 8);
    append_h3_frame(0x01, &qpack, &mut out);
    out
}

/// Decode an RFC 9204 / RFC 7541 prefix-encoded integer.
fn decode_qpack_int(block: &[u8], i: &mut usize, prefix_bits: u8) -> Option<usize> {
    let first = *block.get(*i)?;
    *i += 1;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (first & mask) as usize;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        let b = *block.get(*i)?;
        *i += 1;
        let add = ((b & 0x7F) as usize).checked_shl(shift)?;
        val = val.checked_add(add)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift = shift.checked_add(7)?;
        if shift > 28 {
            return None;
        }
    }
}

/// Decode HTTP status code from a minimal QPACK header block (RFC 9204 Appendix A
/// static table entries + literal `:status`).
pub(crate) fn decode_h3_status(block: &[u8]) -> Option<u16> {
    if block.len() < 3 || block[0] != 0 || block[1] != 0 {
        return None;
    }
    let mut i = 2; // Required Insert Count = 0, Delta Base = 0
    while i < block.len() {
        let b = block[i];
        if (b & 0x80) != 0 {
            // Indexed field line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            let idx = decode_qpack_int(block, &mut i, 6)?;
            if is_static {
                match idx {
                    24 => return Some(103),
                    25 => return Some(200),
                    26 => return Some(304),
                    27 => return Some(404),
                    28 => return Some(503),
                    63 => return Some(100),
                    64 => return Some(204),
                    65 => return Some(206),
                    66 => return Some(302),
                    67 => return Some(400),
                    68 => return Some(403),
                    69 => return Some(421),
                    70 => return Some(425),
                    71 => return Some(500),
                    _ => {}
                }
            }
        } else if (b & 0xC0) == 0x40 {
            // Literal with name reference: 0 1 N T NameIndex(4+)
            let is_static = (b & 0x10) != 0;
            let name_idx = decode_qpack_int(block, &mut i, 4)?;
            let huff = (*block.get(i)? & 0x80) != 0;
            let vlen = decode_qpack_int(block, &mut i, 7)?;
            let end = i.checked_add(vlen)?;
            if end > block.len() {
                break;
            }
            let val = &block[i..end];
            i = end;
            if is_static && !huff && matches!(name_idx, 24..=28 | 63..=71) {
                if let Ok(s) = std::str::from_utf8(val) {
                    if let Ok(code) = s.parse::<u16>() {
                        return Some(code);
                    }
                }
            }
        } else if (b & 0xE0) == 0x20 {
            // Literal with literal name
            let huff_n = (b & 0x08) != 0;
            let nlen = decode_qpack_int(block, &mut i, 3)?;
            let nend = i.checked_add(nlen)?;
            if nend > block.len() {
                break;
            }
            let name = &block[i..nend];
            i = nend;
            let huff_v = (*block.get(i)? & 0x80) != 0;
            let vlen = decode_qpack_int(block, &mut i, 7)?;
            let vend = i.checked_add(vlen)?;
            if vend > block.len() {
                break;
            }
            let val = &block[i..vend];
            i = vend;
            if !huff_n && !huff_v && name == b":status" {
                if let Ok(s) = std::str::from_utf8(val) {
                    if let Ok(code) = s.parse::<u16>() {
                        return Some(code);
                    }
                }
            }
        } else {
            break;
        }
    }
    None
}

struct Cid20Generator;

impl ConnectionIdGenerator for Cid20Generator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut bytes = [0u8; 20];
        OsRng.fill_bytes(&mut bytes);
        ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        20
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

pub(crate) fn classify_error(err: &str) -> &'static str {
    let lower = err.to_ascii_lowercase();
    if lower.contains("access denied")
        || lower.contains("login failed")
        || lower.contains("different public key")
    {
        "credentials"
    } else if lower.contains("connection refused") || lower.contains("10061") {
        "refused"
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "timeout"
    } else if lower.contains("reset")
        || lower.contains("eof")
        || lower.contains("aborted")
        || lower.contains("closed")
        || lower.contains("protocol_violation")
        || lower.contains("10054")
        || lower.contains("10053")
    {
        "blocked"
    } else if lower.contains("status ") || lower.contains("http ") {
        "http"
    } else if lower.contains("certificate") || lower.contains("tls") || lower.contains("handshake") {
        "tls"
    } else {
        "unreachable"
    }
}

pub(crate) async fn connect_h3(
    endpoint: SocketAddr,
    tls_cfg: ClientConfig,
    sni: &str,
) -> Result<MasqueTransport, String> {
    let bind_addr = if endpoint.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let udp = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("h3 udp bind: {e}"))?;
    #[cfg(windows)]
    {
        crate::direct_relay::disable_udp_connreset(&udp);
        crate::direct_relay::pin(&udp, endpoint.ip()).map_err(|e| format!("h3 pin: {e}"))?;
    }
    let std_udp = udp.into_std().map_err(|e| format!("h3 udp std: {e}"))?;

    let mut ep_cfg = quinn::EndpointConfig::default();
    ep_cfg.cid_generator(|| Box::new(Cid20Generator));
    let mut quic_ep = quinn::Endpoint::new(
        ep_cfg,
        None,
        std_udp,
        quinn::default_runtime().ok_or_else(|| "no async runtime for quinn".to_string())?,
    )
    .map_err(|e| format!("h3 endpoint: {e}"))?;

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| format!("h3 tls: {e}"))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport_cfg.datagram_send_buffer_size(2 * 1024 * 1024);
    transport_cfg.initial_mtu(1350);
    transport_cfg.min_mtu(1200);
    transport_cfg.keep_alive_interval(Some(Duration::from_secs(15)));
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        transport_cfg.max_idle_timeout(Some(idle));
    }
    client_cfg.transport_config(Arc::new(transport_cfg));
    quic_ep.set_default_client_config(client_cfg);

    let connecting = quic_ep
        .connect(endpoint, sni)
        .map_err(|e| format!("h3 connect: {e}"))?;
    let conn = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .map_err(|_| "h3 handshake timed out".to_string())?
        .map_err(|e| format!("h3 handshake: {e}"))?;

    // Control stream + QPACK streams (kept alive for connection lifetime).
    let mut ctrl = conn
        .open_uni()
        .await
        .map_err(|e| format!("h3 ctrl open: {e}"))?;
    ctrl.write_all(&build_h3_settings_stream())
        .await
        .map_err(|e| format!("h3 settings write: {e}"))?;
    let mut qpack_enc = conn
        .open_uni()
        .await
        .map_err(|e| format!("h3 qpack enc open: {e}"))?;
    let _ = qpack_enc.write_all(&[0x02]).await;
    let mut qpack_dec = conn
        .open_uni()
        .await
        .map_err(|e| format!("h3 qpack dec open: {e}"))?;
    let _ = qpack_dec.write_all(&[0x03]).await;

    let (mut req_send, mut req_recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("h3 bi open: {e}"))?;
    // quinn::StreamId::index() already shifts the wire stream ID right by 2.
    let qsid = req_send.id().index();
    req_send
        .write_all(&build_h3_connect_headers())
        .await
        .map_err(|e| format!("h3 headers write: {e}"))?;

    // Read response HEADERS frame.
    let mut resp_buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 512];
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = req_recv
                .read(&mut tmp)
                .await
                .map_err(|e| format!("h3 response read: {e}"))?
                .ok_or_else(|| "h3 response eof".to_string())?;
            if resp_buf.len().saturating_add(n) > MAX_H3_RESP_BUF {
                return Err("h3 response too large".to_string());
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            loop {
                let Some((ftype, flen_off)) = decode_varint(&resp_buf) else {
                    break;
                };
                let Some((flen, hlen_off)) = decode_varint(&resp_buf[flen_off..]) else {
                    break;
                };
                if flen > MAX_H3_RESP_BUF as u64 {
                    return Err("h3 response frame too large".to_string());
                }
                let start = flen_off + hlen_off;
                let end = usize::try_from(flen)
                    .ok()
                    .and_then(|l| start.checked_add(l))
                    .ok_or_else(|| "h3 response frame overflow".to_string())?;
                if resp_buf.len() < end {
                    break;
                }
                if ftype == 0x01 {
                    return decode_h3_status(&resp_buf[start..end])
                        .ok_or_else(|| "h3 missing status".to_string());
                }
                resp_buf.drain(..end);
            }
        }
    })
    .await
    .map_err(|_| "h3 response timed out".to_string())??;

    if !(200..=299).contains(&status) {
        return Err(format!("h3 server status {status}"));
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);

    let conn_send = conn.clone();
    let send_task = tokio::spawn(async move {
        let _keep = (ctrl, qpack_enc, qpack_dec, req_send, quic_ep);
        let mut frame = Vec::with_capacity(1400);
        while let Some(pkt) = out_rx.recv().await {
            frame.clear();
            encode_varint(qsid, &mut frame);
            encode_varint(0, &mut frame); // context ID 0
            frame.extend_from_slice(&pkt);
            match conn_send.send_datagram(Bytes::copy_from_slice(&frame)) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) => {
                    // Drop oversized datagram on transient PMTU drops instead of
                    // tearing down the entire HTTP/3 MASQUE tunnel.
                    continue;
                }
                Err(_) => break,
            }
        }
    });

    let recv_task = tokio::spawn(async move {
        let _keep = req_recv;
        while let Ok(dg) = conn.read_datagram().await {
            let slice = dg.as_ref();
            let Some((got_qsid, off1)) = decode_varint(slice) else {
                continue;
            };
            if got_qsid != qsid {
                continue;
            }
            let Some((ctx_id, off2)) = decode_varint(&slice[off1..]) else {
                continue;
            };
            if ctx_id != 0 {
                continue;
            }
            let payload = &slice[off1 + off2..];
            if !payload.is_empty() && in_tx.try_send(payload.to_vec()).is_err() {
                // Drop on backpressure rather than stalling the QUIC reader.
            }
        }
    });

    Ok(MasqueTransport {
        tx: out_tx,
        rx: in_rx,
        tasks: vec![send_task, recv_task],
    })
}

async fn handshake_h2<S>(
    connector: &TlsConnector,
    sni: ServerName<'static>,
    stream: S,
    label: &str,
) -> Result<(h2::client::SendRequest<Bytes>, Option<h2::PingPong>, JoinHandle<()>), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, stream))
        .await
        .map_err(|_| format!("{label} tls handshake timed out"))?
        .map_err(|e| format!("{label} tls handshake: {e}"))?;
    let (client, mut connection) = tokio::time::timeout(
        Duration::from_secs(5),
        h2::client::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(tls),
    )
    .await
    .map_err(|_| format!("{label} handshake timed out"))?
    .map_err(|e| format!("{label} handshake: {e}"))?;
    let pp = connection.ping_pong();
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((client, pp, task))
}

pub(crate) async fn connect_h2(
    endpoint: SocketAddr,
    tls_cfg: ClientConfig,
    split_hello: bool,
    sni: &str,
) -> Result<MasqueTransport, String> {
    let sock = if endpoint.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| format!("h2 tcp socket: {e}"))?;
    #[cfg(windows)]
    {
        crate::direct_relay::pin(&sock, endpoint.ip()).map_err(|e| format!("h2 pin: {e}"))?;
    }
    let tcp = tokio::time::timeout(Duration::from_secs(5), sock.connect(endpoint))
        .await
        .map_err(|_| "h2 tcp connect timed out".to_string())?
        .map_err(|e| format!("h2 tcp connect: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(sni.to_owned()).map_err(|_| "invalid h2 sni".to_string())?;

    let (mut h2_client, ping_pong, conn_task) = if split_hello {
        handshake_h2(&connector, sni, SplitHelloStream::new(tcp), "h2-split").await?
    } else {
        handshake_h2(&connector, sni, tcp, "h2").await?
    };

    let req = match http::Request::builder()
        .method(Method::CONNECT)
        .uri("https://cloudflareaccess.com:443/")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
    {
        Ok(r) => r,
        Err(e) => {
            conn_task.abort();
            return Err(format!("h2 request build: {e}"));
        }
    };

    let (resp_fut, mut send_stream) = match h2_client.send_request(req, false) {
        Ok(pair) => pair,
        Err(e) => {
            conn_task.abort();
            return Err(format!("h2 send_request: {e}"));
        }
    };

    let resp = match tokio::time::timeout(Duration::from_secs(6), resp_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            conn_task.abort();
            return Err(format!("h2 connect response: {e}"));
        }
        Err(_) => {
            conn_task.abort();
            return Err("h2 connect response timed out".to_string());
        }
    };

    if !resp.status().is_success() {
        conn_task.abort();
        return Err(format!("h2 server status {}", resp.status().as_u16()));
    }

    let mut recv_body = resp.into_body();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);

    let send_task = tokio::spawn(async move {
        let mut frame = Vec::with_capacity(1400);
        while let Some(pkt) = out_rx.recv().await {
            frame.clear();
            encode_varint(0, &mut frame); // H2 DATAGRAM capsule type = 0
            encode_varint(pkt.len() as u64, &mut frame);
            frame.extend_from_slice(&pkt);
            let mut offset = 0;
            while offset < frame.len() {
                let want = frame.len() - offset;
                send_stream.reserve_capacity(want);
                let avail = match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                    Some(Ok(n)) => n.max(1).min(want),
                    _ => return,
                };
                let chunk = Bytes::copy_from_slice(&frame[offset..offset + avail]);
                if send_stream.send_data(chunk, false).is_err() {
                    return;
                }
                offset += avail;
            }
        }
    });

    let recv_task = tokio::spawn(async move {
        let mut recv_buf = BytesMut::with_capacity(64 * 1024);
        while let Some(chunk_res) = recv_body.data().await {
            let Ok(chunk) = chunk_res else { break };
            let len = chunk.len();
            let _ = recv_body.flow_control().release_capacity(len);
            if recv_buf.len().saturating_add(len) > MAX_H2_RECV_BUF {
                break;
            }
            recv_buf.put(chunk);

            while let Some((ctype, off1)) = decode_varint(&recv_buf) {
                let Some((plen, off2)) = decode_varint(&recv_buf[off1..]) else {
                    break;
                };
                let Ok(plen_usize) = usize::try_from(plen) else {
                    return;
                };
                if plen_usize > MAX_H2_CAPSULE_LEN {
                    return;
                }
                let hdr_len = off1 + off2;
                let Some(total) = hdr_len.checked_add(plen_usize) else {
                    return;
                };
                if recv_buf.len() < total {
                    break;
                }
                if ctype == 0 && plen_usize > 0 {
                    let pkt = recv_buf[hdr_len..total].to_vec();
                    let _ = in_tx.try_send(pkt);
                }
                let _ = recv_buf.split_to(total);
            }
        }
    });

    let conn_abort = conn_task.abort_handle();
    let send_abort = send_task.abort_handle();
    let recv_abort = recv_task.abort_handle();
    let mut tasks = vec![conn_task, send_task, recv_task];
    if let Some(mut pp) = ping_pong {
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                match tokio::time::timeout(Duration::from_secs(5), pp.ping(h2::Ping::opaque())).await
                {
                    Ok(Ok(_)) => {}
                    _ => {
                        conn_abort.abort();
                        send_abort.abort();
                        recv_abort.abort();
                        break;
                    }
                }
            }
        }));
    }

    Ok(MasqueTransport {
        tx: out_tx,
        rx: in_rx,
        tasks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_all_widths() {
        for v in [0u64, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, 9_999_999_999] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (decoded, used) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn h3_settings_and_status_decode() {
        let s = build_h3_settings_stream();
        assert_eq!(s[0], 0x00);
        assert_eq!(s[1], 0x04);
        assert_eq!(decode_h3_status(&[0x00, 0x00, 0xD9]), Some(200)); // static idx 25
        assert_eq!(decode_h3_status(&[0x00, 0x00, 0xDB]), Some(404)); // static idx 27
        assert_eq!(decode_h3_status(&[0x00, 0x00, 0xDC]), Some(503)); // static idx 28
        assert_eq!(decode_h3_status(&[0x00, 0x00, 0xFF, 0x05]), Some(403)); // static idx 68 (63+5)
        assert_eq!(decode_h3_status(&[0x00, 0x00, 0xFF, 0x08]), Some(500)); // static idx 71 (63+8)
        assert_eq!(decode_h3_status(&[0x01, 0x00, 0xD9]), None); // non-zero RIC rejected
    }

    #[test]
    fn classify_error_prioritizes_timeout_and_blocked_over_tls() {
        assert_eq!(classify_error("h3 handshake timed out"), "timeout");
        assert_eq!(
            classify_error("h2-split tls handshake: connection reset by peer"),
            "blocked"
        );
        assert_eq!(classify_error("h2-split tls handshake: invalid peer certificate"), "tls");
    }

    #[test]
    fn qpack_int_and_multibyte_h3_status_decode() {
        // RFC 7541 / RFC 9204 example: 1337 encoded with 5-bit prefix => [0x1F, 0x9A, 0x0A].
        let mut idx = 0;
        assert_eq!(decode_qpack_int(&[0x1F, 0x9A, 0x0A], &mut idx, 5), Some(1337));
        assert_eq!(idx, 3);

        // Truncated continuation byte must fail safely instead of panicking or looping.
        let mut trunc = 0;
        assert_eq!(decode_qpack_int(&[0x1F, 0x9A], &mut trunc, 5), None);

        // Literal :status with static name index 24 (0x50 | 0x0F, 0x09 => 15 + 9 = 24), value "403".
        let block = [0x00, 0x00, 0x5F, 0x09, 0x03, b'4', b'0', b'3'];
        assert_eq!(decode_h3_status(&block), Some(403));
    }
}
