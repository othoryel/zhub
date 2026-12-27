use super::*;

#[cfg(test)]
mod suite {
    use super::*;

    fn build_client_handshake(secret: &[u8; 16], proto_tag: [u8; 4], dc_idx: i16) -> [u8; 64] {
        let mut rng = rand::thread_rng();
        let mut rnd = [0u8; 64];
        rng.fill_bytes(&mut rnd);
        rnd[0] = 0x42; // avoid reserved 0xEF

        let mut h = Sha256::new();
        h.update(&rnd[8..40]);
        h.update(secret);
        let key: [u8; 32] = h.finalize().into();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&rnd[40..56]);

        let mut plain = rnd;
        plain[56..60].copy_from_slice(&proto_tag);
        plain[60..62].copy_from_slice(&dc_idx.to_le_bytes());

        let mut cipher = Aes256Ctr::new(&key.into(), &iv.into());
        cipher.apply_keystream(&mut plain);

        let mut out = rnd;
        out[56..64].copy_from_slice(&plain[56..64]);
        out
    }

    #[tokio::test]
    async fn silent_media_tcp_expires_after_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut user = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let client = listener.accept().await.unwrap().0;
        let upstream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let mut server = listener.accept().await.unwrap().0;
        let ctx = CryptoCtx::new(&[1; 48], &[2; 16], &[3; 64]);
        let stats = Arc::new(TgProxyStats::default());
        let task = tokio::spawn(relay_tcp(client, upstream, -2, [3; 64], ctx, stats.clone(), CancellationToken::new()));
        user.write_all(&[5; 32]).await.unwrap();
        server.read_exact(&mut [0; 96]).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(10), task).await.unwrap().unwrap();
        assert!(matches!(result, Err(ZhubError::Network(_))));
        assert!(stats.failed_tcp.lock().unwrap().contains_key(&-2));
        stats.tcp_failed(-2, 443);
        assert_eq!(stats.tcp_ports(-2), [80, 443]);
        assert_eq!(stats.tcp_ports(2), [443, 80]);
        stats.tcp_failed(-2, 80);
        assert_eq!(stats.tcp_ports(-2), [443, 80]);
    }

    #[test]
    fn tcp_failed_clears_ws_bypass_for_same_dc() {
        let stats = TgProxyStats::default();
        stats.ws_silent(2);
        assert!(stats.prefer_tcp(2));
        stats.tcp_failed(2, 443);
        assert!(!stats.prefer_tcp(2), "TCP failure must re-enable WebSocket attempts");
        assert_eq!(stats.tcp_ports(2), [80, 443]);
    }

    #[tokio::test]
    #[ignore = "requires live Telegram endpoints"]
    async fn live_telegram_roundtrip() {
        crate::init_crypto_provider();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let rt = TgProxyRuntime::new();
        let secret = [0x33; 16];
        let settings = TgProxySettings {
            enabled: true, host: "127.0.0.1".into(), port,
            secret: hex::encode(secret), fallback_cfproxy: false, custom_cf_domains: vec![], tele2drive_bridge: false, ..Default::default()
        };
        let addr = rt.start(&settings).await.unwrap();
        let mut failures = vec![];
        for dc in [1,2,3,4,5,-1,-2,-3,-4,-5] {
            if std::env::var_os("ZHUB_TEST_ALT_PORT").is_some() {
                rt.stats.tcp_failed(dc, 443);
            }
            let client = async {
                let mut stream = TcpStream::connect(addr).await?;
                let hs = build_client_handshake(&secret, PROTO_TAG_SECURE, dc);
                stream.write_all(&hs).await?;
                let info = try_handshake(&hs, &secret).unwrap();
                let mut ctx = CryptoCtx::new(&info.dec_prekey_and_iv, &secret, &[0; 64]);
                let mut nonce = [0;16];
                rand::thread_rng().fill_bytes(&mut nonce);
                // Public req_pq_multi. No account, login, or session data.
                let mut frame = 40u32.to_le_bytes().to_vec();
                frame.extend([0; 8]);
                frame.extend((now_unix_secs() << 32).to_le_bytes());
                frame.extend(20u32.to_le_bytes());
                frame.extend(0xbe7e8ef1u32.to_le_bytes());
                frame.extend(nonce);
                ctx.clt_dec.apply_keystream(&mut frame);
                stream.write_all(&frame).await?;
                let mut reply = [0u8; 44];
                stream.read_exact(&mut reply).await?;
                ctx.clt_enc.apply_keystream(&mut reply);
                Ok::<_,std::io::Error>(reply[24..28] == 0x05162463u32.to_le_bytes() && reply[28..44] == nonce)
            };
            let result = tokio::time::timeout(Duration::from_secs(9), client).await;
            let status = rt.status(&settings);
            eprintln!("DC{dc}: {result:?}, cumulative WS={} TCP={}", status.ws_connections, status.tcp_connections);
            if !matches!(result, Ok(Ok(true))) { failures.push(dc); }
        }
        if std::env::var_os("ZHUB_TEST_STALL_WS").is_some() {
            assert_eq!(rt.status(&settings).tcp_connections, 10);
        }
        rt.stop().await;
        assert!(failures.is_empty(), "failed DCs {failures:?}");
    }

    #[tokio::test]
    async fn stalled_primary_does_not_block_fallback() {
        use futures_util::FutureExt;
        let routes = vec![
            std::future::pending::<Option<u8>>().boxed(),
            std::future::ready(None).boxed(),
            std::future::ready(Some(3)).boxed(),
        ];
        let result = tokio::time::timeout(Duration::from_millis(300), first_available(routes)).await;
        assert_eq!(result.unwrap(), Some(3));
        assert_eq!(first_available(vec![std::future::ready(None::<u8>)]).await, None);
    }

    #[test]
    fn rejects_fake_websocket_success_before_selecting_a_route() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let ok = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        assert!(valid_upgrade(ok, key));
        for response in [
            ok.replace("101", "1010"),
            ok.replace("Upgrade: websocket", "Upgrade: h2c"),
            ok.replace("keep-alive, Upgrade", "close"),
            ok.replace("s3pPL", "xxxxx"),
            "HTTP/1.1 101\r\n\r\n".into(),
        ] {
            assert!(!valid_upgrade(&response, key));
        }
    }

    #[test]
    fn proxy_settings_and_packet_boundaries() {
        assert_eq!(validate_custom_cf_domains(vec![
            "a.example, a.EXAMPLE; https://b.example/".into(),
            "bad..example -bad.example bad-.example local 127.0.0.1:80".into()
        ]), vec!["a.example", "b.example"]);
        for host in ["", "host", "127.0.0.1:443"] { assert!(validate_bind_host(host).is_err()); }
        for bad in ["", "dd", "not a secret"] { assert!(validate_and_normalize_secret(bad).is_err()); }
        for n in [0, 1, 125, 126, 65535, 65536] {
            let bytes = vec![45; n];
            let overhead = if n < 126 { 2 } else if n < 65536 { 4 } else { 10 };
            assert_eq!(encode_ws_frame(2, &bytes, false).len(), n + overhead);
            assert_eq!(encode_ws_frame(2, &bytes, true).len(), n + overhead + 4);
        }
        for tag in [PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE] {
            let mut split = MsgSplitter::new(tag);
            assert!(split.push(&(MAX_MTPROTO_PACKET_BYTES as u32).to_le_bytes()).is_err());
        }
        let mut split = MsgSplitter::new(PROTO_TAG_ABRIDGED);
        assert!(split.push(&[127, 255, 255, 255]).is_err());
    }

    #[tokio::test]
    async fn teledrive_prelogin_probe_is_local_silent_and_never_relayed() {
        for bridge in [false, true] {
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            drop(socket);
            let settings = TgProxySettings {
                enabled: true, host: addr.ip().to_string(), port: addr.port(),
                secret: generate_secret_hex(), tele2drive_bridge: bridge, ..Default::default()
            };
            let rt = TgProxyRuntime::new();
            rt.start(&settings).await.unwrap();
            let mut probe = TcpStream::connect(addr).await.unwrap();
            probe.write_all(&[0x42; 64]).await.unwrap();
            let mut buf = [0; 1];
            let read = tokio::time::timeout(Duration::from_millis(250), probe.read(&mut buf)).await;
            if bridge {
                assert!(read.is_err(), "TeleDrive treats immediate EOF as unreachable");
                rt.stop().await;
                assert_eq!(tokio::time::timeout(Duration::from_secs(1), probe.read(&mut buf)).await.unwrap().unwrap(), 0);
            } else {
                assert_eq!(read.unwrap().unwrap(), 0);
                rt.stop().await;
            }
            let status = rt.status(&settings);
            assert_eq!(status.ws_connections + status.cf_connections + status.tcp_connections, 0);
            assert_eq!(status.bytes_up + status.bytes_down, 0);
        }
    }

    #[tokio::test]
    async fn occupied_proxy_port_reports_failure_and_can_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let settings = TgProxySettings {
            enabled: true, host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port(),
            secret: generate_secret_hex(), fallback_cfproxy: false, custom_cf_domains: vec![], tele2drive_bridge: false, ..Default::default()
        };
        let rt = TgProxyRuntime::default();
        assert!(rt.start(&settings).await.is_err());
        assert!(rt.status(&settings).last_error.is_some() && !rt.is_running());
        drop(listener);
        rt.start(&settings).await.unwrap();
        assert!(rt.status(&settings).last_error.is_none());
        rt.stop().await;
        rt.stop().await;
        assert_eq!(probe_cf_fallback(&settings).await, (false, None, None));
    }

    #[test]
    fn proxy_links_normalize_prefixed_secrets_and_ipv6() {
        let raw = "aa".repeat(16);
        let (tg, _) = build_proxy_links("::", 1443, &format!("dd{raw}"));
        assert!(tg.ends_with(&format!("secret=dd{raw}")), "{tg}");
        assert!(tg.contains("server=::1&"));
    }

    #[tokio::test]
    async fn ipv6_listener_and_local_probe_match() {
        let Ok(socket) = TcpListener::bind("[::1]:0").await else { return };
        let probe_addr = socket.local_addr().unwrap();
        if let Err(err) = TcpStream::connect(probe_addr).await {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return;
            }
        }
        assert!(probe_local_listener("::1", probe_addr.port()).await);
        drop(socket);

        let rt = TgProxyRuntime::new();
        let mut started = None;
        for _ in 0..8 {
            // Allocate a fresh, never-connected port so Linux TIME_WAIT on `probe_addr`
            // cannot cause EADDRINUSE when binding the proxy listener.
            let Ok(free) = TcpListener::bind("[::1]:0").await else { return };
            let port = free.local_addr().unwrap().port();
            drop(free);
            let settings = TgProxySettings {
                enabled: true, host: "::1".into(), port, secret: generate_secret_hex(),
                fallback_cfproxy: false, custom_cf_domains: vec![], tele2drive_bridge: false, ..Default::default()
            };
            match rt.start(&settings).await {
                Ok(addr) => {
                    started = Some((addr, port));
                    break;
                }
                Err(err) if err.to_string().contains("Address already in use") => continue,
                Err(err) => panic!("unexpected IPv6 start error: {err}"),
            }
        }
        let (addr, port) = started.expect("bind IPv6 TG WS Proxy listener");
        assert!(addr.is_ipv6());
        assert!(probe_local_listener("::1", port).await);
        rt.stop().await;
    }

    #[test]
    fn handshake_relay_init_and_crypto_ctx_roundtrip() {
        let secret_hex = generate_secret_hex();
        assert_eq!(secret_hex.len(), 32);
        let secret_bytes = hex::decode(&secret_hex).unwrap();
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&secret_bytes);

        // Media DC -4 -> dc_id=4, is_media=true, is_test_dc=false
        let hs = build_client_handshake(&secret, PROTO_TAG_SECURE, -4);
        let info = try_handshake(&hs, &secret).expect("valid handshake");
        assert_eq!(info.dc_idx, -4);
        assert_eq!(info.dc_id, 4);
        assert!(info.is_media);
        assert!(!info.is_test_dc);
        assert_eq!(info.proto_tag, PROTO_TAG_SECURE);

        // Test DC 10002 -> dc_id=2, is_test_dc=true
        let hs_test = build_client_handshake(&secret, PROTO_TAG_INTERMEDIATE, 10002);
        let info_test = try_handshake(&hs_test, &secret).expect("valid test dc handshake");
        assert_eq!(info_test.dc_id, 2);
        assert!(info_test.is_test_dc);
        assert!(!info_test.is_media);

        // Wrong secret fails handshake cleanly
        let bad_secret = [0xAAu8; 16];
        assert!(try_handshake(&hs, &bad_secret).is_none());

        // Relay init avoids reserved prefixes and decrypts cleanly with raw key/iv
        let relay_init = generate_relay_init(PROTO_TAG_SECURE, -4);
        assert_ne!(relay_init[0], 0xEF);
        assert_ne!(&relay_init[4..8], &[0, 0, 0, 0]);
        let mut tg_key = [0u8; 32];
        tg_key.copy_from_slice(&relay_init[8..40]);
        let mut tg_iv = [0u8; 16];
        tg_iv.copy_from_slice(&relay_init[40..56]);
        let mut dec_relay = relay_init;
        let mut tg_server_dec = Aes256Ctr::new(&tg_key.into(), &tg_iv.into());
        tg_server_dec.apply_keystream(&mut dec_relay);
        assert_eq!(&dec_relay[56..60], &PROTO_TAG_SECURE);
        assert_eq!(i16::from_le_bytes([dec_relay[60], dec_relay[61]]), -4);

        // CryptoCtx end-to-end client -> proxy -> Telegram server -> proxy -> client
        let mut ctx = CryptoCtx::new(&info.dec_prekey_and_iv, &secret, &relay_init);

        // Simulate client encrypting a payload after its 64-byte handshake
        let mut h_clt_tx = Sha256::new();
        h_clt_tx.update(&hs[8..40]);
        h_clt_tx.update(secret);
        let clt_tx_key: [u8; 32] = h_clt_tx.finalize().into();
        let mut clt_tx_iv = [0u8; 16];
        clt_tx_iv.copy_from_slice(&hs[40..56]);
        let mut clt_tx = Aes256Ctr::new(&clt_tx_key.into(), &clt_tx_iv.into());
        let mut skip = [0u8; 64];
        clt_tx.apply_keystream(&mut skip);

        let plaintext_up = b"hello-telegram-mtproto-upload";
        let mut wire_up = plaintext_up.to_vec();
        clt_tx.apply_keystream(&mut wire_up);

        // Proxy decrypts from client and re-encrypts for Telegram
        ctx.clt_dec.apply_keystream(&mut wire_up);
        assert_eq!(&wire_up, plaintext_up);
        ctx.tg_enc.apply_keystream(&mut wire_up);

        // Telegram server decrypts with tg_server_dec (already fast-forwarded 64 bytes)
        tg_server_dec.apply_keystream(&mut wire_up);
        assert_eq!(&wire_up, plaintext_up);

        // Reverse direction: Telegram server -> proxy -> client
        let mut rev_tg = [0u8; 48];
        for i in 0..48 {
            rev_tg[i] = relay_init[55 - i];
        }
        let mut tg_srv_enc_k = [0u8; 32];
        tg_srv_enc_k.copy_from_slice(&rev_tg[0..32]);
        let mut tg_srv_enc_iv = [0u8; 16];
        tg_srv_enc_iv.copy_from_slice(&rev_tg[32..48]);
        let mut tg_srv_enc = Aes256Ctr::new(&tg_srv_enc_k.into(), &tg_srv_enc_iv.into());

        let plaintext_down = b"hello-client-mtproto-download";
        let mut wire_down = plaintext_down.to_vec();
        tg_srv_enc.apply_keystream(&mut wire_down);

        // Proxy decrypts from Telegram and re-encrypts for client
        ctx.tg_dec.apply_keystream(&mut wire_down);
        assert_eq!(&wire_down, plaintext_down);
        ctx.clt_enc.apply_keystream(&mut wire_down);

        // Client decrypts using reversed prekey_and_iv + secret (NOT fast-forwarded)
        let mut rev_clt = [0u8; 48];
        for i in 0..48 {
            rev_clt[i] = hs[55 - i];
        }
        let mut h_clt_rx = Sha256::new();
        h_clt_rx.update(&rev_clt[0..32]);
        h_clt_rx.update(secret);
        let clt_rx_key: [u8; 32] = h_clt_rx.finalize().into();
        let mut clt_rx_iv = [0u8; 16];
        clt_rx_iv.copy_from_slice(&rev_clt[32..48]);
        let mut clt_rx = Aes256Ctr::new(&clt_rx_key.into(), &clt_rx_iv.into());
        clt_rx.apply_keystream(&mut wire_down);
        assert_eq!(&wire_down, plaintext_down);
    }

    #[test]
    fn msg_splitter_abridged_and_intermediate() {
        // Abridged: short packet (len_words = 2 -> 1 + 8 bytes) + long packet (0x7F + 3-byte len=130 words -> 4 + 520 bytes)
        let mut ab = MsgSplitter::new(PROTO_TAG_ABRIDGED);
        let mut pkt1 = vec![2u8];
        pkt1.extend_from_slice(&[0x11; 8]);
        let mut pkt2 = vec![0x7Fu8, 130, 0, 0];
        pkt2.extend_from_slice(&[0x22; 520]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&pkt1);
        stream.extend_from_slice(&pkt2);

        // Feed in awkward chunks
        let out1 = ab.push(&stream[..5]).unwrap();
        assert!(out1.is_empty());
        let out2 = ab.push(&stream[5..20]).unwrap();
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0], pkt1);
        let out3 = ab.push(&stream[20..]).unwrap();
        assert_eq!(out3.len(), 1);
        assert_eq!(out3[0], pkt2);

        // Intermediate / Padded Intermediate: 4-byte LE length header
        let mut inter = MsgSplitter::new(PROTO_TAG_SECURE);
        let mut ipkt1 = (12u32).to_le_bytes().to_vec();
        ipkt1.extend_from_slice(&[0xAA; 12]);
        let mut ipkt2 = (4u32 | 0x8000_0000).to_le_bytes().to_vec(); // quick-ack bit set
        ipkt2.extend_from_slice(&[0xBB; 4]);

        let mut istream = Vec::new();
        istream.extend_from_slice(&ipkt1);
        istream.extend_from_slice(&ipkt2);
        let outs = inter.push(&istream).unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0], ipkt1);
        assert_eq!(outs[1], ipkt2);
    }

    #[tokio::test]
    async fn ws_frame_codec_masking_and_fragmentation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Send a Ping frame, then a 2-part fragmented binary message, then Close
            let ping = encode_ws_frame(0x09, b"hi", false);
            sock.write_all(&ping).await.unwrap();

            // Read Pong reply from client (masked)
            let mut pong_hdr = [0u8; 8];
            sock.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr[0], 0x8A); // FIN + Pong
            assert_eq!(pong_hdr[1] & 0x80, 0x80); // Masked
            assert_eq!(pong_hdr[1] & 0x7F, 2);

            // Fragment 1: FIN=0, opcode=0x02, payload "hello-"
            let mut f1 = vec![0x02, 6];
            f1.extend_from_slice(b"hello-");
            // Fragment 2: FIN=1, opcode=0x00, payload "world"
            let mut f2 = vec![0x80, 5];
            f2.extend_from_slice(b"world");
            sock.write_all(&f1).await.unwrap();
            sock.write_all(&f2).await.unwrap();

            let close = encode_ws_frame(0x08, &[], false);
            sock.write_all(&close).await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, wh) = tokio::io::split(WsTransport::Plain(stream));
        let mut reader = WsReader {
            inner: rh,
            buf: Vec::new(),
        };
        let writer = Arc::new(AsyncMutex::new(WsWriter { inner: wh }));

        let msg = reader.recv_message(&writer).await.unwrap().expect("message");
        assert_eq!(msg, b"hello-world");

        let eof = reader.recv_message(&writer).await.unwrap();
        assert!(eof.is_none());
        server.await.unwrap();
    }

    #[test]
    fn cf_domain_decoder_and_routing_helpers() {
        let domains = default_cf_domains();
        assert_eq!(domains.len(), CFPROXY_ENC.len());
        for d in &domains {
            assert!(d.ends_with(".co.uk"), "expected .co.uk suffix: {d}");
            assert!(d.len() > 7);
        }
        assert_eq!(
            ws_domains(2, false),
            vec!["kws2.web.telegram.org".to_string()]
        );
        assert_eq!(
            ws_domains(203, true),
            vec![
                "kws2-1.web.telegram.org".to_string(),
                "kws2.web.telegram.org".to_string(),
            ]
        );
        assert_eq!(dc_ws_redirect_ip(2), Some("149.154.167.220"));
        assert_eq!(dc_ws_redirect_ip(4), Some("149.154.167.220"));
        assert_eq!(dc_default_tcp_ip(5), Some("149.154.171.5"));

        let (tg, tme) = build_proxy_links("0.0.0.0", 1443, &"a".repeat(32));
        assert!(tg.starts_with("tg://proxy?server=127.0.0.1&port=1443&secret=ddaaaa"));
        assert!(tme.starts_with("https://t.me/proxy?server=127.0.0.1&port=1443&secret=ddaaaa"));
    }

    #[test]
    fn silent_ws_fallback_is_temporary_and_dc_specific() {
        let stats = TgProxyStats::default();
        stats.ws_silent(-2);
        assert!(stats.prefer_tcp(-2));
        assert!(!stats.prefer_tcp(2));
        stats.ws_silent(10002);
        assert!(!stats.prefer_tcp(10002));
        stats.bypass_ws.lock().unwrap().insert(-2, Instant::now() - Duration::from_secs(61));
        assert!(!stats.prefer_tcp(-2));
    }

    #[test]
    fn ios_phone_link_uses_lan_and_preserves_dd_in_raw_secret() {
        for address in ["172.29.209.1", "127.0.0.1", "0.0.0.0", "203.0.113.1"] {
            assert!(!phone_address(address.parse().unwrap()));
        }
        assert!(phone_address("192.168.1.8".parse().unwrap()));
        let secret = format!("dd{}", "1".repeat(30));
        let (_, url) = build_proxy_links("192.168.1.8", 1443, &secret);
        assert_eq!(url, format!("https://t.me/proxy?server=192.168.1.8&port=1443&secret=dd{secret}"));
    }

    #[test]
    fn tele2drive_helper_lookup_never_falls_back_to_foreign_system_binary() {
        let test_exe = Path::new(
            "/home/user/zhub/target/debug/build/zhub-core/hash/out/zhub_core-test",
        );
        let candidates = helper_candidates(test_exe, "tg-ws-proxy");
        assert!(candidates.contains(&PathBuf::from(
            "/home/user/zhub/target/debug/tg-ws-proxy"
        )));
        assert!(!candidates.contains(&PathBuf::from("/usr/bin/tg-ws-proxy")));
        assert!(!candidates.contains(&PathBuf::from("/usr/local/bin/tg-ws-proxy")));

        let daemon_exe = Path::new("/usr/local/bin/zhub-daemon");
        assert_eq!(
            helper_candidates(daemon_exe, "tg-ws-proxy"),
            vec![PathBuf::from("/usr/local/bin/tg-ws-proxy")]
        );
    }

    #[test]
    fn tele2drive_publish_writes_private_config_and_status_hides_secret() {
        let dir = tempfile::tempdir().unwrap();
        let secret = "a".repeat(32);
        let status = publish_tele2drive_config(
            dir.path(),
            "0.0.0.0",
            1443,
            &format!("dd{secret}"),
        )
        .unwrap();

        assert_eq!(status.state, "published");
        assert!(Path::new(&status.config_path).ends_with("tg-ws-proxy/config.json"));
        let config_path = dir.path().join("tg-ws-proxy/config.json");
        let config: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(config["host"], "127.0.0.1");
        assert_eq!(config["port"], 1443);
        assert_eq!(config["secret"], secret);
        assert!(dir.path().join("tg-ws-proxy/.zhub-owned").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&config_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(!serde_json::to_string(&status).unwrap().contains(&secret));
    }

    #[test]
    fn tele2drive_foreign_config_conflicts_without_overwrite() {
        for name in ["TgWsProxy", "tg-ws-proxy"] {
            let dir = tempfile::tempdir().unwrap();
            let foreign_dir = dir.path().join(name);
            std::fs::create_dir_all(&foreign_dir).unwrap();
            let foreign = foreign_dir.join("config.json");
            std::fs::write(
                &foreign,
                format!(
                    "{{\"host\":\"127.0.0.1\",\"port\":1444,\"secret\":\"{}\"}}\n",
                    "b".repeat(32)
                ),
            )
            .unwrap();

            let status =
                publish_tele2drive_config(dir.path(), "127.0.0.1", 1443, &"a".repeat(32))
                    .unwrap();

            assert_eq!(status.state, "conflict");
            assert!(std::fs::read_to_string(&foreign).unwrap().contains("1444"));
            if name == "TgWsProxy" {
                assert!(!dir.path().join("tg-ws-proxy/config.json").exists());
            }
        }
    }

    fn tele2drive_backups(dir: &Path) -> Vec<PathBuf> {
        let mut backups: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|file_name| file_name.to_str())
                    .map(|file_name| file_name.starts_with("config.json.zhub-backup"))
                    .unwrap_or(false)
            })
            .collect();
        backups.sort();
        backups
    }

    #[test]
    fn tele2drive_replace_backs_up_foreign_config_and_publishes_owned() {
        for name in ["TgWsProxy", "tg-ws-proxy"] {
            let dir = tempfile::tempdir().unwrap();
            let foreign_dir = dir.path().join(name);
            std::fs::create_dir_all(&foreign_dir).unwrap();
            let foreign = foreign_dir.join("config.json");
            let foreign_content = format!(
                "{{\"host\":\"127.0.0.1\",\"port\":1444,\"secret\":\"{}\"}}\n",
                "b".repeat(32)
            );
            std::fs::write(&foreign, &foreign_content).unwrap();
            let settings = TgProxySettings {
                enabled: true,
                host: "0.0.0.0".to_string(),
                port: 1443,
                secret: "a".repeat(32),
                tele2drive_bridge: true,
                ..Default::default()
            };

            let status =
                replace_foreign_tele2drive_config(dir.path(), &settings, true).unwrap();

            assert_eq!(status.state, "published");
            assert!(status.listener_ok);
            assert!(Path::new(&status.config_path).ends_with("tg-ws-proxy/config.json"));
            assert!(!foreign.exists() || name == "tg-ws-proxy");
            let backups = tele2drive_backups(&foreign_dir);
            assert_eq!(backups.len(), 1);
            assert_eq!(std::fs::read_to_string(&backups[0]).unwrap(), foreign_content);
            assert!(status.detail.contains(&backups[0].display().to_string()));
            assert!(!status.detail.contains(&"a".repeat(32)));
            assert!(!status.detail.contains(&"b".repeat(32)));

            let owned = dir.path().join("tg-ws-proxy/config.json");
            let config: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&owned).unwrap()).unwrap();
            assert_eq!(config["host"], "127.0.0.1");
            assert_eq!(config["port"], 1443);
            assert_eq!(config["secret"], "a".repeat(32));
            assert!(dir.path().join("tg-ws-proxy/.zhub-owned").is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&owned).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                assert_eq!(
                    std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }

            let mut disabled = settings.clone();
            disabled.tele2drive_bridge = false;
            let status = sync_tele2drive_config(dir.path(), &disabled, false).unwrap();
            assert_eq!(status.state, "off");
            assert!(!owned.exists());
            assert!(backups[0].exists());
        }
    }

    #[test]
    fn tele2drive_replace_backs_up_both_foreign_configs() {
        let dir = tempfile::tempdir().unwrap();
        let foreign_a_dir = dir.path().join("TgWsProxy");
        let foreign_b_dir = dir.path().join("tg-ws-proxy");
        std::fs::create_dir_all(&foreign_a_dir).unwrap();
        std::fs::create_dir_all(&foreign_b_dir).unwrap();
        let foreign_a = foreign_a_dir.join("config.json");
        let foreign_b = foreign_b_dir.join("config.json");
        let content_a = format!(
            "{{\"host\":\"127.0.0.1\",\"port\":1444,\"secret\":\"{}\"}}\n",
            "b".repeat(32)
        );
        let content_b = format!(
            "{{\"host\":\"127.0.0.1\",\"port\":1445,\"secret\":\"{}\"}}\n",
            "c".repeat(32)
        );
        std::fs::write(&foreign_a, &content_a).unwrap();
        std::fs::write(&foreign_b, &content_b).unwrap();
        let settings = TgProxySettings {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port: 1443,
            secret: "a".repeat(32),
            tele2drive_bridge: true,
            ..Default::default()
        };

        let status = replace_foreign_tele2drive_config(dir.path(), &settings, true).unwrap();

        assert_eq!(status.state, "published");
        assert!(!foreign_a.exists());
        let backups_a = tele2drive_backups(&foreign_a_dir);
        let backups_b = tele2drive_backups(&foreign_b_dir);
        assert_eq!(backups_a.len(), 1);
        assert_eq!(backups_b.len(), 1);
        assert_eq!(std::fs::read_to_string(&backups_a[0]).unwrap(), content_a);
        assert_eq!(std::fs::read_to_string(&backups_b[0]).unwrap(), content_b);
        assert!(status.detail.contains(&backups_a[0].display().to_string()));
        assert!(status.detail.contains(&backups_b[0].display().to_string()));
        for secret in ["a".repeat(32), "b".repeat(32), "c".repeat(32)] {
            assert!(!status.detail.contains(&secret));
        }
        let config: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&foreign_b).unwrap()).unwrap();
        assert_eq!(config["port"], 1443);
        assert_eq!(config["secret"], "a".repeat(32));
        assert!(foreign_b_dir.join(".zhub-owned").is_file());
    }

    #[test]
    fn tele2drive_replace_never_touches_foreign_config_when_not_ready() {
        for case in ["disabled", "bridge_off", "invalid_port", "invalid_secret"] {
            let dir = tempfile::tempdir().unwrap();
            let foreign_dir = dir.path().join("TgWsProxy");
            std::fs::create_dir_all(&foreign_dir).unwrap();
            let foreign = foreign_dir.join("config.json");
            let foreign_content = format!(
                "{{\"host\":\"127.0.0.1\",\"port\":1444,\"secret\":\"{}\"}}\n",
                "b".repeat(32)
            );
            std::fs::write(&foreign, &foreign_content).unwrap();
            let mut settings = TgProxySettings {
                enabled: true,
                host: "127.0.0.1".to_string(),
                port: 1443,
                secret: "a".repeat(32),
                tele2drive_bridge: true,
                ..Default::default()
            };
            match case {
                "disabled" => settings.enabled = false,
                "bridge_off" => settings.tele2drive_bridge = false,
                "invalid_port" => settings.port = 0,
                "invalid_secret" => settings.secret = "not-a-secret".to_string(),
                _ => unreachable!(),
            }

            let status =
                replace_foreign_tele2drive_config(dir.path(), &settings, true).unwrap();

            assert!(
                matches!(status.state.as_str(), "conflict" | "error"),
                "{case}: {status:?}"
            );
            assert_eq!(std::fs::read_to_string(&foreign).unwrap(), foreign_content);
            assert!(!dir.path().join("tg-ws-proxy/config.json").exists());
            assert!(tele2drive_backups(&foreign_dir).is_empty());
        }
    }

    #[test]
    fn tele2drive_sync_updates_secret_and_removes_only_owned_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = TgProxySettings {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port: 1443,
            secret: "a".repeat(32),
            tele2drive_bridge: true,
            ..Default::default()
        };
        let config_path = dir.path().join("tg-ws-proxy/config.json");
        let marker_path = dir.path().join("tg-ws-proxy/.zhub-owned");

        let status = sync_tele2drive_config(dir.path(), &settings, true).unwrap();
        assert_eq!(status.state, "published");
        assert!(status.listener_ok);

        settings.secret = "c".repeat(32);
        let status = sync_tele2drive_config(dir.path(), &settings, true).unwrap();
        assert_eq!(status.state, "published");
        assert!(std::fs::read_to_string(&config_path)
            .unwrap()
            .contains(&"c".repeat(32)));
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains(&settings.secret));

        settings.enabled = false;
        let status = sync_tele2drive_config(dir.path(), &settings, false).unwrap();
        assert_eq!(status.state, "off");
        assert!(!config_path.exists());
        assert!(!marker_path.exists());

        std::fs::write(&config_path, "foreign\n").unwrap();
        settings.enabled = true;
        settings.tele2drive_bridge = false;
        let status = sync_tele2drive_config(dir.path(), &settings, true).unwrap();
        assert_eq!(status.state, "conflict");
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), "foreign\n");
    }

    #[tokio::test]
    async fn rejected_reconfiguration_before_rebind_preserves_existing_proxy_owner() {
        let runtime = TgProxyRuntime::new();
        let address: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let token = CancellationToken::new();
        let accept = token.clone();
        let accept_task = tokio::spawn(async move { accept.cancelled().await });
        *runtime.running.lock().await = Some(RunningProxy::InProcess {
            cancel: token.clone(), accept_task, bound_addr: address,
        });
        runtime.stats.running.store(true, Ordering::Relaxed);
        let invalid = TgProxySettings { port: 0, ..Default::default() };
        assert!(runtime.start(&invalid).await.is_err());
        assert!(!token.is_cancelled());
        assert!(runtime.is_running());
        assert_eq!(runtime.bound_addr().await, Some(address));
        runtime.stop().await;
        assert!(token.is_cancelled() && !runtime.is_running());
    }

    #[tokio::test]
    #[ignore = "requires a built tg-ws-proxy helper"]
    async fn packaged_helper_rebinds_and_preserves_a_busy_port() {
        let rt = TgProxyRuntime::new();
        rt.enable_helper_supervision();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut settings = TgProxySettings {
            enabled: true, host: "127.0.0.1".into(), port: first.local_addr().unwrap().port(),
            secret: generate_secret_hex(), tele2drive_bridge: true, ..Default::default()
        };
        drop(first);
        let original = rt.start(&settings).await.unwrap();
        assert!(rt.helper_running());
        settings.port = second.local_addr().unwrap().port();
        assert!(rt.start(&settings).await.is_err());
        assert_eq!(rt.bound_addr().await, Some(original));
        assert!(TcpStream::connect(original).await.is_ok());
        drop(second);
        let updated = rt.start(&settings).await.unwrap();
        assert!(rt.helper_running());
        assert_eq!(updated.port(), settings.port);
        assert!(TcpStream::connect(updated).await.is_ok());
        rt.stop().await;
        assert!(!rt.helper_running());
        assert!(TcpListener::bind(updated).await.is_ok());
    }

    #[tokio::test]
    async fn tele2drive_helper_binds_loopback_by_default() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let rt = TgProxyRuntime::new();
        let settings = TgProxySettings {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port,
            secret: generate_secret_hex(),
            tele2drive_bridge: true,
            ..Default::default()
        };
        let bound = rt.start(&settings).await.expect("start tg proxy");
        assert!(bound.ip().is_loopback());
        rt.stop().await;
    }

    #[tokio::test]
    async fn local_proxy_start_stop_and_loopback_status() {
        // Reserve an ephemeral free port, drop listener, then bind TgProxyRuntime on it
        let probe_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_l.local_addr().unwrap().port();
        drop(probe_l);

        let rt = TgProxyRuntime::new();
        let settings = TgProxySettings {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port,
            secret: generate_secret_hex(),
            fallback_cfproxy: true,
            custom_cf_domains: Vec::new(),
            tele2drive_bridge: true,
            ..Default::default()
        };

        let bound = rt.start(&settings).await.expect("start local proxy");
        assert_eq!(bound.port(), port);
        assert!(rt.is_running());
        assert!(probe_local_listener("127.0.0.1", port).await);

        let st = rt.status(&settings);
        assert!(st.running);
        assert_eq!(st.port, port);
        assert!(st.tg_link.contains(&format!("port={port}")));

        rt.stop().await;
        assert!(!rt.is_running());
        assert!(rt.bound_addr().await.is_none());
    }

    #[test]
    fn cf_mode_normalization_and_domain_rotation() {
        assert_eq!(normalize_cf_mode("priority"), "priority");
        assert_eq!(normalize_cf_mode("ONLY"), "only");
        assert_eq!(normalize_cf_mode("unknown"), "fallback");

        let stats = TgProxyStats::default();
        let pool: Vec<String> = (0..10).map(|i| format!("d{i}.co.uk")).collect();
        let first = stats.pick_cf_domains(&pool, 4);
        assert_eq!(first, vec!["d0.co.uk", "d1.co.uk", "d2.co.uk", "d3.co.uk"]);

        stats.remember_good_cf("d7.co.uk");
        let second = stats.pick_cf_domains(&pool, 4);
        assert_eq!(second[0], "d7.co.uk");
        assert_eq!(second.len(), 4);
    }
}

#[cfg(test)]
mod verus_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    use vstd::prelude::*;
    verus! {
    /// pdd_spot: i16::MIN decodes without overflow as media test DC 22768.
    #[test]
    fn spot_dc_min_does_not_overflow() {
        let r = decode_mtproto_dc_fields(i16::MIN);
        match r {
            Some((dc_id, is_media, is_test_dc)) => {
                runtime_assert(dc_id == 22768u16 && is_media && is_test_dc);
            }
            None => runtime_assert(false),
        }
    }
    /// pdd_spot: test DC 0 (-10000 and 10000) is rejected.
    #[test]
    fn spot_dc_test_zero_rejected() {
        let r1 = decode_mtproto_dc_fields(10000i16);
        let r2 = decode_mtproto_dc_fields(-10000i16);
        runtime_assert(r1.is_none() && r2.is_none());
    }
    /// pdd_spot: RFC 6455 header lengths match spec for small, medium, and large payloads.
    #[test]
    fn spot_ws_header_lengths() {
        runtime_assert(ws_frame_header_bytes(0, false) == 2);
        runtime_assert(ws_frame_header_bytes(125, true) == 6);
        runtime_assert(ws_frame_header_bytes(126, true) == 8);
        runtime_assert(ws_frame_header_bytes(70000, true) == 14);
    }
    /// pdd_refute: masked small frame header cannot be 2 bytes.
    #[cfg(pdd_refute = "ws_header_wrong_masked_size")]
    #[test]
    fn refute_ws_header_wrong_masked_size() {
        runtime_assert(ws_frame_header_bytes(10, true) == 2);
    }
    } // verus!
}

#[test]
fn failed_cf_domain_is_cooled_down_and_evicted_from_last_good() {
    let stats = TgProxyStats::default();
    let all = vec![
        "a.co.uk".to_string(),
        "b.co.uk".to_string(),
        "c.co.uk".to_string(),
    ];

    stats.remember_good_cf("a.co.uk");
    assert_eq!(stats.pick_cf_domains(&all, 2)[0], "a.co.uk");

    stats.mark_cf_failed("a.co.uk");
    let picked = stats.pick_cf_domains(&all, 3);
    assert!(!picked.contains(&"a.co.uk".to_string()), "got {picked:?}");
    assert_eq!(picked.len(), 2);

    // If every domain is on cooldown, still return candidates rather than an empty list.
    stats.mark_cf_failed("b.co.uk");
    stats.mark_cf_failed("c.co.uk");
    let fallback = stats.pick_cf_domains(&all, 3);
    assert_eq!(fallback.len(), 3);

    // Succeeding on a cooled domain clears its cooldown and marks it last_good.
    stats.remember_good_cf("a.co.uk");
    assert_eq!(stats.pick_cf_domains(&all, 3)[0], "a.co.uk");
    // Failing a different domain preserves last_good == "a.co.uk".
    stats.mark_cf_failed("b.co.uk");
    assert_eq!(stats.pick_cf_domains(&all, 3)[0], "a.co.uk");
}
