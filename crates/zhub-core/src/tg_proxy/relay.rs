use super::*;

pub(super) struct ActiveConnGuard(Arc<TgProxyStats>);

impl ActiveConnGuard {
    fn new(stats: Arc<TgProxyStats>) -> Self {
        stats.active_connections.fetch_add(1, Ordering::Relaxed);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) struct CfRouteConfig {
    pub(super) fallback_cfproxy: bool,
    pub(super) cf_mode: String,
    pub(super) media_via_cf: bool,
    pub(super) cf_no_secure: bool,
    pub(super) disable_tcp_fallback: bool,
    pub(super) cf_domains: Vec<String>,
    pub(super) cf_worker_domains: Vec<String>,
}

pub(super) enum UpstreamRoute {
    DirectWs(RawWebSocket),
    CfWs(RawWebSocket, Option<String>),
    DirectTcp(TcpStream),
}

// Drop the other futures as soon as one route works, including in-flight
// DNS, TCP and TLS attempts. Never detach a connection task from the client.
pub(super) async fn first_available<T, F: std::future::Future<Output = Option<T>>>(routes: Vec<F>) -> Option<T> {
    use futures_util::{stream::FuturesUnordered, StreamExt};
    let mut pending = routes.into_iter().collect::<FuturesUnordered<_>>();
    while let Some(result) = pending.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

pub(super) async fn direct_ws(domain: &str, pinned: Option<&str>, path: &str) -> Option<RawWebSocket> {
    let dial = |host, dpi_split, delay| async move {
        tokio::time::sleep(delay).await;
        RawWebSocket::connect_with_dpi_split(
            host,
            domain,
            path,
            true,
            dpi_split,
            UPSTREAM_CONNECT_TIMEOUT,
        )
        .await
        .ok()
    };
    if let Some(ip) = pinned {
        first_available(vec![
            dial(ip, true, Duration::ZERO),
            dial(ip, false, Duration::from_millis(120)),
            dial(domain, true, Duration::from_millis(250)),
            dial(domain, false, Duration::from_millis(400)),
        ])
        .await
    } else {
        first_available(vec![
            dial(domain, true, Duration::ZERO),
            dial(domain, false, Duration::from_millis(150)),
        ])
        .await
    }
}

pub(super) async fn cf_connect_ws(
    host: &str,
    path: &str,
    no_secure: bool,
    timeout: Duration,
) -> Option<RawWebSocket> {
    let dial = |tls: bool, dpi_split: bool, delay: Duration| async move {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        tokio::time::timeout(
            timeout,
            RawWebSocket::connect_with_dpi_split(host, host, path, tls, dpi_split, timeout),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
    };
    let race = if no_secure {
        first_available(vec![
            dial(false, false, Duration::ZERO),
            dial(true, true, Duration::from_millis(450)),
            dial(true, false, Duration::from_millis(800)),
        ])
    } else {
        first_available(vec![
            dial(true, true, Duration::ZERO),
            dial(true, false, Duration::from_millis(250)),
        ])
    };
    tokio::time::timeout(timeout, race).await.ok().flatten()
}

pub(super) async fn connect_upstream_route(
    info: &HandshakeInfo,
    route_cfg: &CfRouteConfig,
    stats: &TgProxyStats,
) -> Option<UpstreamRoute> {
    use futures_util::{future::BoxFuture, FutureExt};
    let path = if info.is_test_dc { "/apiws_test" } else { "/apiws" };
    let pinned = if info.is_test_dc { None } else { dc_ws_redirect_ip(info.dc_id) };
    let prefer_tcp = stats.prefer_tcp(info.dc_idx);
    let cf_mode = normalize_cf_mode(&route_cfg.cf_mode);
    let cf_enabled = route_cfg.fallback_cfproxy
        || cf_mode != "fallback"
        || !route_cfg.cf_worker_domains.is_empty();
    let cf_only = cf_mode == "only" && cf_enabled;
    let cf_first = cf_enabled
        && (cf_mode == "priority" || cf_mode == "only" || (route_cfg.media_via_cf && info.is_media));

    let mut routes: Vec<BoxFuture<'_, Option<UpstreamRoute>>> = Vec::new();

    if !cf_only {
        let ws_delay = if cf_first {
            1400
        } else if prefer_tcp {
            1200
        } else {
            0
        };
        for (i, domain) in ws_domains(info.dc_id, info.is_media).into_iter().enumerate() {
            routes.push(async move {
                let d = ws_delay + 150 * i as u64;
                if d > 0 {
                    tokio::time::sleep(Duration::from_millis(d)).await;
                }
                direct_ws(&domain, pinned, path).await.map(UpstreamRoute::DirectWs)
            }.boxed());
        }
    }

    if cf_enabled {
        let cf_attempt_timeout = Duration::from_millis(3200);
        let no_secure = route_cfg.cf_no_secure;

        // 1. Cloudflare Workers (Flowseal /apiws?dst=<dc_tcp_ip>&dc=<dc_id>)
        if !info.is_test_dc && !route_cfg.cf_worker_domains.is_empty() {
            if let Some(tcp_ip) = dc_default_tcp_ip(info.dc_id) {
                let worker_path = format!("/apiws?dst={tcp_ip}&dc={}", info.dc_id);
                let worker_base = if cf_first || prefer_tcp { 0 } else { 250 };
                for (i, worker) in route_cfg.cf_worker_domains.iter().take(4).enumerate() {
                    let worker = worker.clone();
                    let wpath = worker_path.clone();
                    routes.push(async move {
                        let d = worker_base + 200 * i as u64;
                        if d > 0 {
                            tokio::time::sleep(Duration::from_millis(d)).await;
                        }
                        cf_connect_ws(&worker, &wpath, no_secure, cf_attempt_timeout)
                            .await
                            .map(|ws| UpstreamRoute::CfWs(ws, None))
                    }.boxed());
                }
            }
        }

        // 2. Cloudflare Proxy domains (built-in pool or user custom domains)
        let dc = if info.dc_id == 203 { 2 } else { info.dc_id };
        let cf_base = if cf_first || prefer_tcp {
            if route_cfg.cf_worker_domains.is_empty() { 0 } else { 300 }
        } else {
            350
        };
        let picked = stats.pick_cf_domains(&route_cfg.cf_domains, 6);
        for (i, base) in picked.into_iter().enumerate() {
            let is_media = info.is_media;
            routes.push(async move {
                let d = cf_base + 220 * i as u64;
                if d > 0 {
                    tokio::time::sleep(Duration::from_millis(d)).await;
                }
                let ws = if is_media {
                    let media_host = format!("kws{dc}-1.{base}");
                    let main_host = format!("kws{dc}.{base}");
                    let f1 = cf_connect_ws(&media_host, path, no_secure, cf_attempt_timeout);
                    let f2 = async {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        cf_connect_ws(&main_host, path, no_secure, cf_attempt_timeout).await
                    };
                    first_available(vec![f1.boxed(), f2.boxed()]).await
                } else {
                    let host = format!("kws{dc}.{base}");
                    cf_connect_ws(&host, path, no_secure, cf_attempt_timeout).await
                };
                if let Some(ws) = ws {
                    stats.remember_good_cf(&base);
                    return Some(UpstreamRoute::CfWs(ws, Some(base)));
                }
                stats.mark_cf_failed(&base);
                None
            }.boxed());
        }
    }

    // A test DC must never be redirected to a production TCP endpoint.
    if !info.is_test_dc && !cf_only && !route_cfg.disable_tcp_fallback {
        if let Some(ip) = dc_default_tcp_ip(info.dc_id) {
            let tcp_base = if cf_first {
                3400
            } else if prefer_tcp {
                if cf_enabled { 900 } else { 0 }
            } else {
                2800
            };
            for (i, port) in stats.tcp_ports(info.dc_idx).into_iter().enumerate() {
                routes.push(async move {
                    #[cfg(test)]
                    if port == 443 && std::env::var_os("ZHUB_TEST_ALT_PORT").is_some() {
                        return None;
                    }
                    let delay = tcp_base + 600 * i as u64;
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    let tcp = TcpStream::connect((ip, port)).await.ok()?;
                    let _ = tcp.set_nodelay(true);
                    Some(UpstreamRoute::DirectTcp(tcp))
                }.boxed());
            }
        }
    }
    tokio::time::timeout(Duration::from_secs(10), first_available(routes)).await.ok().flatten()
}

pub(super) async fn handle_client_connection(
    mut client: TcpStream,
    secret: [u8; 16],
    route_cfg: Arc<CfRouteConfig>,
    stats: Arc<TgProxyStats>,
    cancel: CancellationToken,
    local_probes: Option<Arc<tokio::sync::Semaphore>>,
) {
    let _guard = ActiveConnGuard::new(Arc::clone(&stats));

    let mut handshake = [0u8; 64];
    let read_res = tokio::select! {
        _ = cancel.cancelled() => return,
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut handshake)) => res,
    };

    if !matches!(read_res, Ok(Ok(_))) {
        return;
    }

    let Some(info) = try_handshake(&handshake, &secret) else {
        tracing::debug!("TG WS Proxy rejected invalid MTProto obfuscated2 handshake");
        // Before TDLib initializes, TeleDrive probes with 64 random bytes and
        // interprets EOF within 8s as an unreachable listener. Never acknowledge
        // or relay invalid data. Bound idle probes and close on any extra byte.
        if let Some(_slot) = local_probes.and_then(|slots| slots.try_acquire_owned().ok()) {
            drop(_guard);
            let mut byte = [0; 1];
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::time::sleep(HANDSHAKE_TIMEOUT) => {}
                _ = client.read(&mut byte) => {}
            }
        }
        return;
    };

    let relay_init = generate_relay_init(info.proto_tag, info.dc_idx);
    let crypto = CryptoCtx::new(&info.dec_prekey_and_iv, &secret, &relay_init);

    let route = tokio::select! {
        _ = cancel.cancelled() => return,
        r = connect_upstream_route(&info, &route_cfg, &stats) => r,
    };

    let Some(route) = route else {
        stats.set_error(Some(format!("All Telegram routes failed for DC{}", info.dc_id)));
        return;
    };

    stats.set_error(None);
    match route {
        UpstreamRoute::DirectWs(ws) => {
            stats.ws_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_ws(client, ws, relay_init, &info, crypto, stats, None, cancel).await;
        }
        UpstreamRoute::CfWs(ws, cf_domain) => {
            stats.cf_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_ws(client, ws, relay_init, &info, crypto, stats, cf_domain, cancel).await;
        }
        UpstreamRoute::DirectTcp(upstream) => {
            stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_tcp(client, upstream, info.dc_idx, relay_init, crypto, stats, cancel).await;
        }
    }
}

pub(super) async fn relay_ws(
    client: TcpStream,
    ws: RawWebSocket,
    relay_init: [u8; 64],
    info: &HandshakeInfo,
    crypto: CryptoCtx,
    stats: Arc<TgProxyStats>,
    cf_domain: Option<String>,
    cancel: CancellationToken,
) -> ZhubResult<()> {
    // First binary frame carries the 64-byte MTProto obfuscated2 relay_init header
    let dc = info.dc_idx;
    let proto_tag = info.proto_tag;
    if let Err(e) = ws.send_binary(&relay_init).await {
        if let Some(ref d) = cf_domain {
            stats.mark_cf_failed(d);
        }
        stats.ws_silent(dc);
        return Err(e);
    }
    let sent = tokio::sync::Notify::new();
    let first_sent = &sent;
    let answered = AtomicBool::new(false);
    let response = &answered;
    stats.bytes_up.fetch_add(64, Ordering::Relaxed);

    let (mut ws_reader, ws_writer) = ws.into_parts();
    let (mut clt_read, mut clt_write) = client.into_split();

    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = crypto;

    let writer_up = Arc::clone(&ws_writer);
    let stats_up = Arc::clone(&stats);
    let up_fut = async move {
        let mut first = true;
        let mut splitter = MsgSplitter::new(proto_tag);
        let mut buf = vec![0u8; IO_BUF_SIZE];
        loop {
            let n = clt_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &mut buf[..n];
            clt_dec.apply_keystream(slice);
            let packets = splitter.push(slice)?;
            for mut pkt in packets {
                let len = pkt.len() as u64;
                tg_enc.apply_keystream(&mut pkt);
                writer_up.lock().await.send_binary(&pkt).await?;
                if first { first = false; first_sent.notify_one(); }
                stats_up.bytes_up.fetch_add(len, Ordering::Relaxed);
            }
        }
        Ok::<(), ZhubError>(())
    };

    let writer_down = Arc::clone(&ws_writer);
    let stats_down = Arc::clone(&stats);
    let down_fut = async move {
        while let Some(mut msg) = ws_reader.recv_message(&writer_down).await? {
            if msg.is_empty() {
                continue;
            }
            response.store(true, Ordering::Relaxed);
            let len = msg.len() as u64;
            tg_dec.apply_keystream(&mut msg);
            clt_enc.apply_keystream(&mut msg);
            clt_write.write_all(&msg).await?;
            stats_down.bytes_down.fetch_add(len, Ordering::Relaxed);
        }
        let _ = clt_write.shutdown().await;
        Ok::<(), ZhubError>(())
    };

    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = up_fut => {}
        _ = down_fut => {
            if !answered.load(Ordering::Relaxed) {
                if let Some(ref d) = cf_domain {
                    stats.mark_cf_failed(d);
                }
                stats.ws_silent(dc);
            }
        }
        _ = async {
            sent.notified().await;
            tokio::time::sleep(Duration::from_secs(8)).await;
            if answered.load(Ordering::Relaxed) { std::future::pending::<()>().await; }
        } => {
            if let Some(ref d) = cf_domain {
                stats.mark_cf_failed(d);
            }
            stats.ws_silent(dc);
            return Err(ZhubError::Network("Telegram did not answer the initial request".into()));
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        ws_writer.lock().await.send_close().await
    }).await;
    Ok(())
}

pub(super) async fn relay_tcp(
    client: TcpStream,
    mut upstream: TcpStream,
    dc: i16,
    relay_init: [u8; 64],
    crypto: CryptoCtx,
    stats: Arc<TgProxyStats>,
    cancel: CancellationToken,
) -> ZhubResult<()> {
    let port = upstream.peer_addr()?.port();
    if let Err(err) = upstream.write_all(&relay_init).await {
        stats.tcp_failed(dc, port);
        return Err(err.into());
    }
    // Idle clients may preconnect. Start the deadline only on actual payload.
    let sent = tokio::sync::Notify::new();
    let first_sent = &sent;
    let answered = AtomicBool::new(false);
    let response = &answered;
    stats.bytes_up.fetch_add(64, Ordering::Relaxed);

    let (mut clt_read, mut clt_write) = client.into_split();
    let (mut up_read, mut up_write) = upstream.into_split();

    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = crypto;

    let stats_up = Arc::clone(&stats);
    let up_fut = async move {
        let mut first = true;
        let mut buf = vec![0u8; IO_BUF_SIZE];
        loop {
            let n = clt_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &mut buf[..n];
            clt_dec.apply_keystream(slice);
            tg_enc.apply_keystream(slice);
            if first {
                first_sent.notify_one();
                first = false;
            }
            up_write.write_all(slice).await?;
            stats_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = up_write.shutdown().await;
        Ok::<(), ZhubError>(())
    };

    let stats_down = Arc::clone(&stats);
    let down_fut = async move {
        let mut buf = vec![0u8; IO_BUF_SIZE];
        loop {
            let n = up_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &mut buf[..n];
            response.store(true, Ordering::Relaxed);
            tg_dec.apply_keystream(slice);
            clt_enc.apply_keystream(slice);
            clt_write.write_all(slice).await?;
            stats_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = clt_write.shutdown().await;
        Ok::<(), ZhubError>(())
    };

    tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        result = up_fut => return result,
        result = down_fut => {
            if answered.load(Ordering::Relaxed) { return result; }
        }
        _ = async {
            sent.notified().await;
            tokio::time::sleep(Duration::from_secs(8)).await;
            if answered.load(Ordering::Relaxed) { std::future::pending::<()>().await; }
        } => {}
    }
    // Let Telegram reconnect with a fresh session. Never replay client data.
    stats.tcp_failed(dc, port);
    Err(ZhubError::Network(format!("No initial TCP response from Telegram DC {dc}")))
}

pub(super) async fn probe_dc_ws(connect_ip: &str, domain: &str) -> (bool, Option<u32>, String) {
    let start = Instant::now();
    match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, direct_ws(domain, Some(connect_ip), "/apiws")).await {
        Ok(Some(ws)) => {
            let ms = elapsed_ms(start);
            ws.close().await;
            (true, Some(ms), format!("HTTP 101 WebSocket OK ({ms} ms)"))
        }
        Ok(None) => (false, None, format!("WebSocket upgrade failed via IP and DNS ({domain})")),
        Err(_) => (false, None, format!("WebSocket timeout ({domain})")),
    }
}

pub(super) async fn probe_cf_fallback(settings: &TgProxySettings) -> (bool, Option<u32>, Option<String>) {
    let cf_mode = normalize_cf_mode(&settings.cf_mode);
    let workers = validate_custom_cf_domains(settings.cf_worker_domains.clone());
    let cf_enabled = settings.fallback_cfproxy || cf_mode != "fallback" || !workers.is_empty();
    if !cf_enabled {
        return (false, None, None);
    }

    for worker in workers.iter().take(3) {
        let start = Instant::now();
        if let Some(ws) = cf_connect_ws(
            worker,
            "/apiws?dst=149.154.167.51&dc=2",
            settings.cf_no_secure,
            Duration::from_secs(4),
        )
        .await
        {
            let ms = elapsed_ms(start);
            ws.close().await;
            return (true, Some(ms), Some(format!("worker:{worker}")));
        }
    }

    let domains = if !settings.custom_cf_domains.is_empty() {
        let valid = validate_custom_cf_domains(settings.custom_cf_domains.clone());
        if valid.is_empty() { default_cf_domains() } else { valid }
    } else {
        default_cf_domains()
    };

    for base_domain in domains.iter().take(5) {
        let cf_host = format!("kws2.{base_domain}");
        let start = Instant::now();
        if let Some(ws) = cf_connect_ws(
            &cf_host,
            "/apiws",
            settings.cf_no_secure,
            Duration::from_secs(4),
        )
        .await
        {
            let ms = elapsed_ms(start);
            ws.close().await;
            return (true, Some(ms), Some(base_domain.clone()));
        }
    }
    (false, None, workers.first().or_else(|| domains.first()).cloned())
}

pub(super) async fn probe_local_listener(host: &str, port: u16) -> bool {
    let connect_host = if host == "0.0.0.0" {
        "127.0.0.1"
    } else if host == "::" {
        "::1"
    } else {
        host.trim_matches(|c| c == '[' || c == ']')
    };
    if let Ok(ip) = connect_host.parse::<std::net::IpAddr>() {
        let addr = std::net::SocketAddr::new(ip, port);
        return matches!(
            tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await,
            Ok(Ok(_))
        );
    }
    let addr = (connect_host, port);
    matches!(
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// Probes real Telegram WebSocket endpoints (DC2 & DC4), optional CF fallback domain,
/// and local proxy TCP listener reachability concurrently.
pub async fn test_tg_proxy(settings: &TgProxySettings) -> TgProxyTestReport {
    let ((dc2_ws_ok, dc2_ms, dc2_detail), (dc4_ws_ok, dc4_ms, dc4_detail), (cf_ok, cf_ms, cf_domain), local_listening) =
        tokio::join!(
            probe_dc_ws("149.154.167.220", "kws2.web.telegram.org"),
            probe_dc_ws("149.154.167.220", "kws4.web.telegram.org"),
            probe_cf_fallback(settings),
            probe_local_listener(&settings.host, settings.port),
        );

    let ok = dc2_ws_ok || dc4_ws_ok || cf_ok;
    TgProxyTestReport {
        ok,
        dc2_ws_ok,
        dc2_ms,
        dc2_detail,
        dc4_ws_ok,
        dc4_ms,
        dc4_detail,
        cf_ok,
        cf_ms,
        cf_domain,
        local_listening,
        tested_at: now_unix_secs(),
    }
}

