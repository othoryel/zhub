use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInfo {
    pub dc_idx: i16,
    pub dc_id: u16,
    pub is_media: bool,
    pub is_test_dc: bool,
    pub proto_tag: [u8; 4],
    pub dec_prekey_and_iv: [u8; 48],
}

vstd::prelude::verus! {

pub(crate) fn decode_mtproto_dc_fields(dc_idx: i16) -> (r: Option<(u16, bool, bool)>)
    ensures
        (dc_idx == 0i16 || dc_idx == 10000i16 || dc_idx == -10000i16) ==> r is None,
        !(dc_idx == 0i16 || dc_idx == 10000i16 || dc_idx == -10000i16) ==> (
            r is Some && {
                let (dc_id, is_media, is_test_dc) = r.unwrap();
                let abs_val: int = if dc_idx < 0i16 { -(dc_idx as int) } else { dc_idx as int };
                dc_id >= 1u16
                    && is_media == (dc_idx < 0i16)
                    && is_test_dc == (abs_val >= 10000)
                    && (dc_id as int) == (if abs_val >= 10000 { abs_val - 10000 } else { abs_val })
            }
        ),
{
    let is_media = dc_idx < 0;
    let abs_id: u16 = if is_media {
        (-(dc_idx as i32)) as u16
    } else {
        dc_idx as u16
    };
    let (dc_id, is_test_dc) = if abs_id >= 10000 {
        (abs_id - 10000, true)
    } else {
        (abs_id, false)
    };
    if dc_id == 0 {
        return None;
    }
    Some((dc_id, is_media, is_test_dc))
}

pub(crate) fn ws_frame_header_bytes(payload_len: usize, mask: bool) -> (r: usize)
    ensures
        r == 2usize + (if payload_len < 126usize { 0usize } else if payload_len <= 65535usize { 2usize } else { 8usize }) + (if mask { 4usize } else { 0usize }),
        2usize <= r && r <= 14usize,
{
    let header_extra: usize = if payload_len < 126 {
        0
    } else if payload_len <= 65535 {
        2
    } else {
        8
    };
    let mask_bytes: usize = if mask { 4 } else { 0 };
    2 + header_extra + mask_bytes
}

} // verus!

/// Validates and decodes an incoming 64-byte MTProto obfuscated2 client handshake.
pub fn try_handshake(handshake: &[u8; 64], secret: &[u8; 16]) -> Option<HandshakeInfo> {
    let mut dec_prekey_and_iv = [0u8; 48];
    dec_prekey_and_iv.copy_from_slice(&handshake[8..56]);

    let mut hasher = Sha256::new();
    hasher.update(&dec_prekey_and_iv[0..32]);
    hasher.update(secret);
    let dec_key: [u8; 32] = hasher.finalize().into();

    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&dec_prekey_and_iv[32..48]);

    let mut decrypted = *handshake;
    let mut cipher = Aes256Ctr::new(&dec_key.into(), &dec_iv.into());
    cipher.apply_keystream(&mut decrypted);

    let mut proto_tag = [0u8; 4];
    proto_tag.copy_from_slice(&decrypted[56..60]);
    if proto_tag != PROTO_TAG_ABRIDGED
        && proto_tag != PROTO_TAG_INTERMEDIATE
        && proto_tag != PROTO_TAG_SECURE
    {
        return None;
    }

    let dc_idx = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let (dc_id, is_media, is_test_dc) = decode_mtproto_dc_fields(dc_idx)?;

    Some(HandshakeInfo {
        dc_idx,
        dc_id,
        is_media,
        is_test_dc,
        proto_tag,
        dec_prekey_and_iv,
    })
}

/// Generates a 64-byte raw MTProto obfuscated2 init frame for Telegram upstream servers,
/// avoiding reserved leading byte patterns.
pub fn generate_relay_init(proto_tag: [u8; 4], dc_idx: i16) -> [u8; 64] {
    let mut rng = rand::thread_rng();
    let mut rnd = [0u8; 64];
    loop {
        rng.fill_bytes(&mut rnd);
        if rnd[0] == 0xEF {
            continue;
        }
        let first4 = &rnd[0..4];
        if first4 == b"HEAD"
            || first4 == b"POST"
            || first4 == b"GET "
            || first4 == b"OPTI"
            || first4 == PROTO_TAG_INTERMEDIATE
            || first4 == PROTO_TAG_SECURE
            || first4 == [0x16, 0x03, 0x01, 0x02]
        {
            continue;
        }
        if rnd[4..8] == [0, 0, 0, 0] {
            continue;
        }
        break;
    }

    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&rnd[8..40]);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&rnd[40..56]);

    let mut plain_full = rnd;
    plain_full[56..60].copy_from_slice(&proto_tag);
    plain_full[60..62].copy_from_slice(&dc_idx.to_le_bytes());

    let mut cipher = Aes256Ctr::new(&enc_key.into(), &enc_iv.into());
    cipher.apply_keystream(&mut plain_full);

    let mut result = rnd;
    result[56..64].copy_from_slice(&plain_full[56..64]);
    result
}

/// Bidirectional AES-256-CTR cipher pair for re-encrypting MTProto traffic between
/// client (with user secret) and Telegram upstream (raw relay key).
pub struct CryptoCtx {
    pub clt_dec: Aes256Ctr,
    pub clt_enc: Aes256Ctr,
    pub tg_enc: Aes256Ctr,
    pub tg_dec: Aes256Ctr,
}

impl CryptoCtx {
    pub fn new(dec_prekey_and_iv: &[u8; 48], secret: &[u8; 16], relay_init: &[u8; 64]) -> Self {
        // Client decryptor: SHA256(prekey || secret), fast-forwarded 64 bytes
        let mut h_dec = Sha256::new();
        h_dec.update(&dec_prekey_and_iv[0..32]);
        h_dec.update(secret);
        let clt_dec_key: [u8; 32] = h_dec.finalize().into();
        let mut clt_dec_iv = [0u8; 16];
        clt_dec_iv.copy_from_slice(&dec_prekey_and_iv[32..48]);
        let mut clt_dec = Aes256Ctr::new(&clt_dec_key.into(), &clt_dec_iv.into());
        let mut zeros = [0u8; 64];
        clt_dec.apply_keystream(&mut zeros);

        // Client encryptor: reversed prekey_and_iv hashed with secret, NOT fast-forwarded
        let mut rev_clt = [0u8; 48];
        for i in 0..48 {
            rev_clt[i] = dec_prekey_and_iv[47 - i];
        }
        let mut h_enc = Sha256::new();
        h_enc.update(&rev_clt[0..32]);
        h_enc.update(secret);
        let clt_enc_key: [u8; 32] = h_enc.finalize().into();
        let mut clt_enc_iv = [0u8; 16];
        clt_enc_iv.copy_from_slice(&rev_clt[32..48]);
        let clt_enc = Aes256Ctr::new(&clt_enc_key.into(), &clt_enc_iv.into());

        // Upstream Telegram encryptor: raw relay key/iv, fast-forwarded 64 bytes
        let mut tg_enc_key = [0u8; 32];
        tg_enc_key.copy_from_slice(&relay_init[8..40]);
        let mut tg_enc_iv = [0u8; 16];
        tg_enc_iv.copy_from_slice(&relay_init[40..56]);
        let mut tg_enc = Aes256Ctr::new(&tg_enc_key.into(), &tg_enc_iv.into());
        let mut zeros2 = [0u8; 64];
        tg_enc.apply_keystream(&mut zeros2);

        // Upstream Telegram decryptor: reversed relay key/iv, NOT fast-forwarded
        let mut rev_tg = [0u8; 48];
        for i in 0..48 {
            rev_tg[i] = relay_init[55 - i];
        }
        let mut tg_dec_key = [0u8; 32];
        tg_dec_key.copy_from_slice(&rev_tg[0..32]);
        let mut tg_dec_iv = [0u8; 16];
        tg_dec_iv.copy_from_slice(&rev_tg[32..48]);
        let tg_dec = Aes256Ctr::new(&tg_dec_key.into(), &tg_dec_iv.into());

        Self {
            clt_dec,
            clt_enc,
            tg_enc,
            tg_dec,
        }
    }
}

/// Splits a decrypted MTProto client byte stream into discrete MTProto transport packets
/// so each message can be transmitted in its own RFC 6455 binary WebSocket frame.
pub struct MsgSplitter {
    proto_tag: [u8; 4],
    buf: Vec<u8>,
}

impl MsgSplitter {
    pub fn new(proto_tag: [u8; 4]) -> Self {
        Self {
            proto_tag,
            buf: Vec::with_capacity(8192),
        }
    }

    pub fn push(&mut self, data: &[u8]) -> ZhubResult<Vec<Vec<u8>>> {
        self.buf.extend_from_slice(data);
        let mut packets = Vec::new();

        loop {
            if self.buf.is_empty() {
                break;
            }
            let total_len = if self.proto_tag == PROTO_TAG_ABRIDGED {
                let first = self.buf[0] & 0x7F;
                if first < 0x7F {
                    1 + (first as usize) * 4
                } else {
                    if self.buf.len() < 4 {
                        break;
                    }
                    let words = (self.buf[1] as usize)
                        | ((self.buf[2] as usize) << 8)
                        | ((self.buf[3] as usize) << 16);
                    4 + words * 4
                }
            } else {
                // Intermediate (0xEEEEEEEE) and Padded Intermediate (0xDDDDDDDD)
                if self.buf.len() < 4 {
                    break;
                }
                let raw_len =
                    u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
                let payload_len = (raw_len & 0x7FFF_FFFF) as usize;
                4 + payload_len
            };

            if total_len > MAX_MTPROTO_PACKET_BYTES {
                return Err(ZhubError::Network(format!(
                    "MTProto packet length {total_len} exceeds 16 MiB safety limit"
                )));
            }
            if self.buf.len() < total_len {
                break;
            }
            let pkt: Vec<u8> = self.buf.drain(..total_len).collect();
            packets.push(pkt);
        }

        Ok(packets)
    }
}

pub(super) enum WsTransport {
    Tls(Box<TlsStream<TcpStream>>),
    TlsSplit(Box<TlsStream<crate::warp::SplitHelloStream<TcpStream>>>),
    Plain(TcpStream),
}

impl AsyncRead for WsTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_read(cx, buf),
            WsTransport::TlsSplit(s) => Pin::new(s).poll_read(cx, buf),
            WsTransport::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_write(cx, buf),
            WsTransport::TlsSplit(s) => Pin::new(s).poll_write(cx, buf),
            WsTransport::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_flush(cx),
            WsTransport::TlsSplit(s) => Pin::new(s).poll_flush(cx),
            WsTransport::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_shutdown(cx),
            WsTransport::TlsSplit(s) => Pin::new(s).poll_shutdown(cx),
            WsTransport::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Encodes an RFC 6455 WebSocket frame (optionally masked for client->server frames).
pub fn encode_ws_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let len = payload.len();
    let header_len = ws_frame_header_bytes(len, mask);
    let mut frame = Vec::with_capacity(header_len + len);
    frame.push(0x80 | (opcode & 0x0F)); // FIN = 1

    let mask_bit = if mask { 0x80 } else { 0x00 };
    if len < 126 {
        frame.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if mask {
        let mut mask_key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask_key);
        frame.extend_from_slice(&mask_key);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask_key[i & 3]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}

pub(super) struct WsWriter {
    pub(super) inner: WriteHalf<WsTransport>,
}

impl WsWriter {
    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> ZhubResult<()> {
        let frame = encode_ws_frame(opcode, payload, true);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub(super) async fn send_binary(&mut self, payload: &[u8]) -> ZhubResult<()> {
        self.send_frame(0x02, payload).await
    }

    async fn send_pong(&mut self, payload: &[u8]) -> ZhubResult<()> {
        self.send_frame(0x0A, payload).await
    }

    pub(super) async fn send_close(&mut self) -> ZhubResult<()> {
        self.send_frame(0x08, &[]).await
    }
}

pub(super) struct WsReader {
    pub(super) inner: ReadHalf<WsTransport>,
    pub(super) buf: Vec<u8>,
}

impl WsReader {
    async fn read_exact_buffered(&mut self, count: usize) -> ZhubResult<Vec<u8>> {
        while self.buf.len() < count {
            let mut chunk = [0u8; 8192];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                return Err(ZhubError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WebSocket stream closed unexpectedly",
                )));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(self.buf.drain(..count).collect())
    }

    async fn read_one_frame(&mut self) -> ZhubResult<(bool, u8, Vec<u8>)> {
        let hdr = self.read_exact_buffered(2).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;

        let payload_len: usize = if len_code < 126 {
            len_code as usize
        } else if len_code == 126 {
            let ext = self.read_exact_buffered(2).await?;
            u16::from_be_bytes([ext[0], ext[1]]) as usize
        } else {
            let ext = self.read_exact_buffered(8).await?;
            let raw = u64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
            usize::try_from(raw)
                .map_err(|_| ZhubError::Network("WebSocket frame length overflow".to_string()))?
        };

        if payload_len > MAX_WS_MESSAGE_BYTES {
            return Err(ZhubError::Network(format!(
                "WebSocket frame length {payload_len} exceeds 32 MiB limit"
            )));
        }

        let mask_key = if masked {
            let m = self.read_exact_buffered(4).await?;
            Some([m[0], m[1], m[2], m[3]])
        } else {
            None
        };

        let mut payload = if payload_len > 0 {
            self.read_exact_buffered(payload_len).await?
        } else {
            Vec::new()
        };

        if let Some(m) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }

        Ok((fin, opcode, payload))
    }

    /// Reads the next complete binary/text WebSocket message, handling fragmented frames,
    /// Ping->Pong, and Close cleanly. Returns `Ok(None)` on clean Close/EOF.
    pub(super) async fn recv_message(&mut self, writer: &Arc<AsyncMutex<WsWriter>>) -> ZhubResult<Option<Vec<u8>>> {
        let mut assembled: Option<Vec<u8>> = None;

        loop {
            let (fin, opcode, payload) = match self.read_one_frame().await {
                Ok(v) => v,
                Err(ZhubError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };

            match opcode {
                0x08 => {
                    // Close
                    let _ = writer.lock().await.send_close().await;
                    return Ok(None);
                }
                0x09 => {
                    // Ping -> reply Pong
                    let _ = writer.lock().await.send_pong(&payload).await;
                }
                0x0A => {
                    // Pong -> ignore
                }
                0x01 | 0x02 => {
                    if fin {
                        return Ok(Some(payload));
                    }
                    assembled = Some(payload);
                }
                0x00 => {
                    // Continuation
                    if let Some(ref mut acc) = assembled {
                        if acc.len().saturating_add(payload.len()) > MAX_WS_MESSAGE_BYTES {
                            return Err(ZhubError::Network(
                                "Fragmented WebSocket message exceeds 32 MiB limit".to_string(),
                            ));
                        }
                        acc.extend_from_slice(&payload);
                        if fin {
                            return Ok(assembled.take());
                        }
                    }
                }
                _ => {
                    // Unknown opcode
                    return Err(ZhubError::Network(format!(
                        "Unsupported WebSocket opcode: 0x{opcode:02x}"
                    )));
                }
            }
        }
    }
}

pub struct RawWebSocket {
    reader: WsReader,
    writer: Arc<AsyncMutex<WsWriter>>,
}

// RFC 6455 section 4.2.2. A status line alone does not establish a
// WebSocket. A bogus upgrade must leave the other routes in contention.
pub(super) fn valid_upgrade(headers: &str, key: &str) -> bool {
    let mut lines = headers.lines();
    let mut status = lines.next().unwrap_or_default().split_ascii_whitespace();
    if status.next() != Some("HTTP/1.1") || status.next() != Some("101") {
        return false;
    }
    let digest = sha1::Sha1::new().chain_update(key)
        .chain_update("258EAFA5-E914-47DA-95CA-C5AB0DC85B11").finalize();
    let expected = base64::engine::general_purpose::STANDARD.encode(digest);
    let (mut upgrade, mut connection, mut accepted) = (false, false, false);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade |= value.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            connection |= value.split(',').any(|v| v.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            if accepted || value != expected {
                return false;
            }
            accepted = true;
        }
    }
    upgrade && connection && accepted
}

impl RawWebSocket {
    /// Connects to `connect_host:port` (using `sni_and_host` for TLS SNI and HTTP `Host` header),
    /// sends an HTTP/1.1 WebSocket Upgrade to `path` (`/apiws` or `/apiws_test`), and verifies HTTP 101.
    pub async fn connect(
        connect_host: &str,
        sni_and_host: &str,
        path: &str,
        use_tls: bool,
        timeout: Duration,
    ) -> ZhubResult<Self> {
        Self::connect_with_dpi_split(connect_host, sni_and_host, path, use_tls, false, timeout).await
    }

    /// Connects like [`Self::connect`], optionally fragmenting the TLS ClientHello
    /// into two TLSPlaintext records to evade DPI boxes matching SNI in a single record.
    pub async fn connect_with_dpi_split(
        connect_host: &str,
        sni_and_host: &str,
        path: &str,
        use_tls: bool,
        dpi_split: bool,
        timeout: Duration,
    ) -> ZhubResult<Self> {
        // Fault injection is compiled only into the Rust test harness.
        #[cfg(test)]
        if std::env::var_os("ZHUB_TEST_STALL_WS").is_some() {
            return std::future::pending().await;
        }
        let port: u16 = if use_tls { 443 } else { 80 };
        let addr_str = format!("{connect_host}:{port}");

        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr_str))
            .await
            .map_err(|_| ZhubError::Network(format!("TCP connect timeout to {addr_str}")))?
            .map_err(|e| ZhubError::Network(format!("TCP connect failed to {addr_str}: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let mut transport = if use_tls {
            let server_name = ServerName::try_from(sni_and_host.to_string()).map_err(|_| {
                ZhubError::validation("sni", format!("Invalid TLS SNI domain: {sni_and_host:?}"))
            })?;
            if dpi_split {
                let split_tcp = crate::warp::SplitHelloStream::with_chunk_delay(
                    tcp,
                    Duration::from_millis(15),
                );
                let tls = tokio::time::timeout(timeout, tg_tls_connector().connect(server_name, split_tcp))
                    .await
                    .map_err(|_| ZhubError::Network(format!("TLS handshake timeout ({sni_and_host})")))?
                    .map_err(|e| {
                        ZhubError::Network(format!("TLS handshake failed ({sni_and_host}): {e}"))
                    })?;
                WsTransport::TlsSplit(Box::new(tls))
            } else {
                let tls = tokio::time::timeout(timeout, tg_tls_connector().connect(server_name, tcp))
                    .await
                    .map_err(|_| ZhubError::Network(format!("TLS handshake timeout ({sni_and_host})")))?
                    .map_err(|e| {
                        ZhubError::Network(format!("TLS handshake failed ({sni_and_host}): {e}"))
                    })?;
                WsTransport::Tls(Box::new(tls))
            }
        } else {
            WsTransport::Plain(tcp)
        };

        let mut key_raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_raw);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {sni_and_host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             Origin: https://web.telegram.org\r\n\
             User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\n\
             \r\n"
        );

        tokio::time::timeout(timeout, async {
            transport.write_all(req.as_bytes()).await?;
            transport.flush().await
        })
        .await
        .map_err(|_| ZhubError::Network("WebSocket upgrade write timeout".to_string()))?
        .map_err(|e| ZhubError::Network(format!("WebSocket upgrade write failed: {e}")))?;

        // Read HTTP response headers up to \r\n\r\n, preserving any trailing WS frame bytes
        let mut resp_buf = Vec::with_capacity(1024);
        let header_end = tokio::time::timeout(timeout, async {
            let mut tmp = [0u8; 2048];
            loop {
                let n = transport.read(&mut tmp).await?;
                if n == 0 {
                    return Err(ZhubError::Network(
                        "Connection closed before HTTP 101 upgrade response".to_string(),
                    ));
                }
                resp_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos + 4);
                }
                if resp_buf.len() > MAX_HTTP_HEADER_BYTES {
                    return Err(ZhubError::Network(
                        "HTTP upgrade response header exceeded 16 KiB".to_string(),
                    ));
                }
            }
        })
        .await
        .map_err(|_| ZhubError::Network("WebSocket upgrade response timeout".to_string()))??;

        if header_end > MAX_HTTP_HEADER_BYTES
            || !valid_upgrade(&String::from_utf8_lossy(&resp_buf[..header_end]), &ws_key)
        {
            return Err(ZhubError::Network(format!("Invalid WebSocket upgrade ({sni_and_host})")));
        }

        let leftover = resp_buf.split_off(header_end);
        let (rh, wh) = tokio::io::split(transport);
        Ok(Self {
            reader: WsReader {
                inner: rh,
                buf: leftover,
            },
            writer: Arc::new(AsyncMutex::new(WsWriter { inner: wh })),
        })
    }

    pub async fn send_binary(&self, payload: &[u8]) -> ZhubResult<()> {
        self.writer.lock().await.send_binary(payload).await
    }

    pub async fn close(&self) {
        let _ = self.writer.lock().await.send_close().await;
    }

    pub(super) fn into_parts(self) -> (WsReader, Arc<AsyncMutex<WsWriter>>) {
        (self.reader, self.writer)
    }
}

