use crate::types::{CustomEndpointProbeResult, ProbeResult, ServiceCatalogItem, SiteFailure};
use futures_util::future::join_all;
use rand::RngCore;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use url::Url;

const USER_AGENT: &str = "zhub/1.1";
const MAX_BODY_SNIPPET_BYTES: usize = 8 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const DEFAULT_PROBE_TIMEOUT_MS: u64 = 5_000;
const YOUTUBE_CDN_TIMEOUT_MS: u64 = 5_000;
const TCP_CONNECT_MAX_MS: u64 = 2_500;
pub const SCAN_PROBE_TIMEOUT_MS: u64 = 2_500;
pub const SCAN_TCP_CONNECT_MAX_MS: u64 = 1_200;
const SCAN_HAPPY_EYEBALLS_DELAY_MS: u64 = 180;
const SCAN_POST_HEADER_BODY_WAIT_MS: u64 = 180;
const DEFAULT_POST_HEADER_BODY_WAIT_MS: u64 = 750;
const SCAN_YOUTUBE_CDN_MAX_BYTES: usize = 32 * 1024;
const DNS_PREWARM_TIMEOUT_MS: u64 = 2_000;
const HAPPY_EYEBALLS_DELAY_MS: u64 = 300;
const YOUTUBE_CDN_MAX_BYTES: usize = 256 * 1024;
const STUN_TIMEOUT_MS: u64 = 1_800;
const SERVICE_CONCURRENCY_LIMIT: usize = 12;

pub type DnsCache = HashMap<(String, u16), Vec<SocketAddr>>;

#[derive(Clone, Copy)]
struct ProbeTuning {
    timeout_ms: u64,
    tcp_connect_max_ms: u64,
    happy_eyeballs_delay_ms: u64,
    post_header_body_wait_ms: u64,
}

const SCAN_TUNING: ProbeTuning = ProbeTuning {
    timeout_ms: SCAN_PROBE_TIMEOUT_MS,
    tcp_connect_max_ms: SCAN_TCP_CONNECT_MAX_MS,
    happy_eyeballs_delay_ms: SCAN_HAPPY_EYEBALLS_DELAY_MS,
    post_header_body_wait_ms: SCAN_POST_HEADER_BODY_WAIT_MS,
};

fn default_tuning(timeout_ms: u64) -> ProbeTuning {
    ProbeTuning {
        timeout_ms,
        tcp_connect_max_ms: TCP_CONNECT_MAX_MS,
        happy_eyeballs_delay_ms: HAPPY_EYEBALLS_DELAY_MS,
        post_header_body_wait_ms: DEFAULT_POST_HEADER_BODY_WAIT_MS,
    }
}

const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

const YOUTUBE_CDN_URL: &str = "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg";

const CONTROL_URLS: &[&str] = &[
    "https://ya.ru/generate_204",
    "https://1.1.1.1/cdn-cgi/trace",
    "https://captive.apple.com/hotspot-detect.html",
];

const ISP_REDIRECT_MARKERS: &[&str] = &[
    "warning.rt.ru",
    "blockpage",
    "blocked",
    "zapret-info",
    "rkn",
    "eais",
    "fz139",
    "nap.gov",
    "mvd.ru/block",
    "er.is",
    "stub.isp",
    "block.",
    "lawfilter",
    "forbidden.rt.ru",
    "blackhole",
];

const ISP_BODY_MARKERS: &[&str] = &[
    "warning.rt.ru",
    "zapret-info",
    "eais.rkn.gov.ru",
    "blocklist.rkn.gov.ru",
    "blockpage",
    "fz139",
    "139-fz",
    "nap.gov",
    "mvd.ru/block",
    "stub.isp",
    "lawfilter",
    "доступ к информационному ресурсу ограничен",
    "реестр запрещенных сайтов",
    "доступ ограничен",
];

const MULTI_LABEL_SLDS: &[&str] = &["co", "com", "org", "net", "gov", "ac", "edu"];

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();
static TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

#[allow(deprecated)]
fn ensure_crypto_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[allow(deprecated)]
fn tls_connector() -> &'static TlsConnector {
    TLS_CONNECTOR.get_or_init(|| {
        ensure_crypto_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("valid default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    })
}

fn elapsed_ms(since: Instant) -> u32 {
    since.elapsed().as_millis().min(u32::MAX as u128) as u32
}

fn registered_domain(host: &str) -> String {
    let clean = host.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    if clean.parse::<IpAddr>().is_ok() {
        return clean.to_string();
    }
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return clean.to_string();
    }
    if labels.len() >= 3
        && labels[labels.len() - 1].len() == 2
        && MULTI_LABEL_SLDS.contains(&labels[labels.len() - 2])
    {
        return labels[labels.len() - 3..].join(".");
    }
    labels[labels.len() - 2..].join(".")
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || is_cgnat
                || v4 == Ipv4Addr::new(0, 0, 0, 0)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || is_ula || is_link_local
        }
    }
}

fn detect_isp_redirect(status: u16, location: Option<&str>, target_url: &str) -> Option<String> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let loc = location?.trim();
    if loc.is_empty() {
        return None;
    }
    let target = Url::parse(target_url).ok()?;
    let redir = match Url::parse(loc) {
        Ok(u) => u,
        Err(_) => {
            // Relative Location header stays on same origin -> not an ISP redirect
            return None;
        }
    };

    let r_scheme = redir.scheme().to_ascii_lowercase();
    if r_scheme != "http" && r_scheme != "https" {
        return None;
    }
    let t_host = target
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    let r_host = redir
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    if r_host.is_empty() {
        return None;
    }

    let same_domain = r_host == t_host || registered_domain(&r_host) == registered_domain(&t_host);
    if same_domain {
        return None;
    }

    if target.scheme().eq_ignore_ascii_case("https") && r_scheme == "http" {
        return Some(format!(
            "ISP redirect (HTTPS->HTTP downgrade) to {}",
            loc
        ));
    }

    if let Ok(ip) = r_host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Some(format!(
                "ISP redirect to non-public IP {}",
                loc
            ));
        }
    }

    let host_and_path = format!(
        "{}{}{}",
        r_host,
        redir.path().to_ascii_lowercase(),
        redir
            .query()
            .map(|q| format!("?{}", q.to_ascii_lowercase()))
            .unwrap_or_default()
    );
    for marker in ISP_REDIRECT_MARKERS {
        if host_and_path.contains(marker) {
            return Some(format!(
                "ISP block redirect (marker '{}') to {}",
                marker, loc
            ));
        }
    }

    None
}

fn detect_isp_block_body(status: u16, body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    if !(200..=599).contains(&status) {
        return None;
    }
    let snippet = String::from_utf8_lossy(body).to_lowercase();
    for marker in ISP_BODY_MARKERS {
        if snippet.contains(marker) {
            return Some(format!("ISP block page detected (marker '{}')", marker));
        }
    }
    None
}

fn speed_sample(status: u16, bytes: usize, expected: Option<usize>, interrupted: bool) -> Option<usize> {
    (!interrupted && matches!(status, 200 | 206) && bytes > 0 && bytes >= expected.unwrap_or(0))
        .then_some(bytes)
}

fn classify_http_response(
    result: &mut ProbeResult,
    status: u16,
    location: Option<&str>,
    body: &[u8],
    target_url: &str,
) {
    result.status = Some(status);

    if let Some(detail) = detect_isp_redirect(status, location, target_url) {
        result.ok = false;
        result.failure_stage = "isp_redirect".to_string();
        result.error = "ISP redirect detected".to_string();
        result.detail = detail;
        return;
    }

    if let Some(detail) = detect_isp_block_body(status, body) {
        result.ok = false;
        result.failure_stage = "isp_redirect".to_string();
        result.error = "ISP block page detected".to_string();
        result.detail = detail;
        return;
    }

    // A reply confirms reachability even when the requested resource is unavailable.
    result.ok = true;
    result.failure_stage.clear();
    result.error.clear();
    result.detail = match location {
        Some(loc) => format!("HTTP {status} -> {loc}"),
        None => format!("HTTP {status}"),
    };
}

pub const SITE_FAILURE_THRESHOLD: usize = 2;

pub(crate) fn probe_is_plain_http_error(result: &ProbeResult) -> bool {
    result.failure_stage != "isp_redirect"
        && matches!(result.status, Some(403 | 404 | 500..=599))
}

pub(crate) fn probe_is_block_failure(result: &ProbeResult) -> bool {
    if result.ok || probe_is_plain_http_error(result) {
        return false;
    }
    if matches!(
        result.failure_stage.as_str(),
        "dns" | "tcp" | "tls" | "timeout" | "isp_redirect" | "connect"
    ) {
        return true;
    }
    let detail = format!("{} {}", result.error, result.detail).to_ascii_lowercase();
    [
        "connection reset",
        "connection refused",
        "connection aborted",
        "timed out",
        "timeout",
        "dns",
        "tls",
        "certificate",
        "network unreachable",
        "host unreachable",
        "isp redirect",
        "isp block",
    ]
    .iter()
    .any(|marker| detail.contains(marker))
}

/// Classifies consecutive probe rounds for one watched site.
///
/// A single block-sign failure is only `Degraded`: the scheduler rechecks it
/// quickly and repair starts only after `SITE_FAILURE_THRESHOLD` consecutive
/// block-sign failures while the control probe is alive. A plain HTTP
/// 403/404/5xx proves that something answered, so by itself it is
/// `Inconclusive`, never a reason to trial strategies or reroute the site.
pub fn classify_site_failure(results: &[ProbeResult], control: &ProbeResult) -> SiteFailure {
    if results.is_empty() {
        return SiteFailure::Inconclusive;
    }

    let has_reachable = results
        .iter()
        .any(|result| result.ok && !probe_is_plain_http_error(result));
    if has_reachable {
        let degraded = results.iter().any(|result| {
            !result.ok
                || probe_is_plain_http_error(result)
                || crate::engine::is_probe_degraded(result)
        });
        return if degraded {
            SiteFailure::Degraded
        } else {
            SiteFailure::Healthy
        };
    }

    if !control.ok {
        return SiteFailure::NetworkDown;
    }

    if results.iter().all(probe_is_plain_http_error) {
        return SiteFailure::Inconclusive;
    }

    let trailing_block_failures = results
        .iter()
        .rev()
        .take_while(|result| probe_is_block_failure(result))
        .count();
    if trailing_block_failures >= SITE_FAILURE_THRESHOLD {
        SiteFailure::Broken
    } else if trailing_block_failures == 1 {
        SiteFailure::Degraded
    } else {
        SiteFailure::Inconclusive
    }
}

/// Classifies one probe round while carrying the consecutive-failure count
/// from previous rounds. This is the scheduler-facing form of
/// `classify_site_failure`: a catalog service may have several checks in one
/// round, but that round still counts as only one failure.
pub fn classify_site_round(
    results: &[ProbeResult],
    control: &ProbeResult,
    previous_consecutive_failures: u32,
) -> (SiteFailure, u32) {
    if results.is_empty() {
        return (SiteFailure::Inconclusive, 0);
    }

    let has_reachable = results
        .iter()
        .any(|result| result.ok && !probe_is_plain_http_error(result));
    if has_reachable {
        let degraded = results.iter().any(|result| {
            !result.ok
                || probe_is_plain_http_error(result)
                || crate::engine::is_probe_degraded(result)
        });
        return (
            if degraded {
                SiteFailure::Degraded
            } else {
                SiteFailure::Healthy
            },
            0,
        );
    }

    if results.iter().all(probe_is_plain_http_error) {
        return (SiteFailure::Inconclusive, 0);
    }

    if !control.ok {
        return (SiteFailure::NetworkDown, previous_consecutive_failures);
    }

    if results.iter().any(probe_is_block_failure) {
        let failures = previous_consecutive_failures.saturating_add(1);
        let classification = if failures >= SITE_FAILURE_THRESHOLD as u32 {
            SiteFailure::Broken
        } else {
            SiteFailure::Degraded
        };
        return (classification, failures);
    }

    (SiteFailure::Inconclusive, 0)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

struct ParsedHttpHead {
    status: u16,
    location: Option<String>,
    content_length: Option<usize>,
}

fn parse_http_head(head_bytes: &[u8]) -> Option<ParsedHttpHead> {
    let text = String::from_utf8_lossy(head_bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?;
    let status: u16 = code.parse().ok()?;
    if code.len() != 3 || !(100..=599).contains(&status) {
        return None;
    }

    let mut location = None;
    let mut content_length = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lower == "location" {
                location = Some(val_trimmed.to_string());
            } else if name_lower == "content-length" {
                content_length = val_trimmed.parse::<usize>().ok();
            }
        }
    }

    Some(ParsedHttpHead {
        status,
        location,
        content_length,
    })
}

#[allow(clippy::too_many_arguments)]
async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host_header: &str,
    path_and_query: &str,
    deadline: Instant,
    started: Instant,
    max_body_bytes: usize,
    extra_headers: Option<&str>,
    require_full_body: bool,
    post_header_body_wait_ms: u64,
) -> Result<(ParsedHttpHead, Vec<u8>, Option<usize>, u32), (String, String)> {
    let extra = extra_headers.unwrap_or("");
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\n{}Connection: close\r\n\r\n",
        path_and_query, host_header, USER_AGENT, extra
    );

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(("timeout".to_string(), "request timed out".to_string()));
    }

    match tokio::time::timeout(remaining, stream.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let stage = if e.kind() == std::io::ErrorKind::ConnectionReset {
                "tcp"
            } else {
                "http"
            };
            return Err((stage.to_string(), format!("write error: {}", e)));
        }
        Err(_) => return Err(("timeout".to_string(), "write timed out".to_string())),
    }
    let _ = tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        stream.flush(),
    )
    .await;

    let mut raw_head = Vec::with_capacity(4096);
    let mut body_snippet = Vec::with_capacity(MAX_BODY_SNIPPET_BYTES.min(4096));
    let mut total_body_bytes: usize = 0;
    let mut chunk = [0u8; 4096];
    let mut ttfb_ms: Option<u32> = None;
    let mut header_end: Option<usize> = None;
    let mut parsed_head: Option<ParsedHttpHead> = None;

    // After valid headers, a stalled transfer invalidates only the speed sample.
    let mut interrupted = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if parsed_head.is_some() {
                interrupted = true;
                break;
            }
            return Err(("timeout".to_string(), "read timed out".to_string()));
        }

        let read_budget = if header_end.is_some() && !require_full_body {
            remaining.min(Duration::from_millis(post_header_body_wait_ms))
        } else {
            remaining
        };

        let n = match tokio::time::timeout(read_budget, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                let stage = if e.kind() == std::io::ErrorKind::ConnectionReset {
                    "tcp"
                } else {
                    "http"
                };
                if parsed_head.is_some() {
                    interrupted = true;
                    break;
                }
                return Err((stage.to_string(), format!("read error: {}", e)));
            }
            Err(_) => {
                if parsed_head.is_some() {
                    interrupted = true;
                    break;
                }
                return Err(("timeout".to_string(), "read timed out".to_string()));
            }
        };

        if ttfb_ms.is_none() {
            ttfb_ms = Some(elapsed_ms(started));
        }

        if header_end.is_none() {
            raw_head.extend_from_slice(&chunk[..n]);
            if let Some(end) = find_header_end(&raw_head) {
                header_end = Some(end);
                parsed_head = parse_http_head(&raw_head[..end]);
                if let Some(ref head) = parsed_head {
                    let tail = &raw_head[end..];
                    if !tail.is_empty() {
                        let take = tail.len().min(max_body_bytes.saturating_sub(total_body_bytes));
                        if body_snippet.len() < MAX_BODY_SNIPPET_BYTES {
                            let snip_take = (MAX_BODY_SNIPPET_BYTES - body_snippet.len()).min(take);
                            body_snippet.extend_from_slice(&tail[..snip_take]);
                        }
                        total_body_bytes += take;
                    }
                    // No body expected for 204/304/1xx or explicit Content-Length: 0
                    if matches!(head.status, 100..=199 | 204 | 304)
                        || head.content_length == Some(0)
                    {
                        break;
                    }
                } else {
                    return Err((
                        "http".to_string(),
                        "malformed HTTP response status line".to_string(),
                    ));
                }
            } else if raw_head.len() >= MAX_HEADER_BYTES {
                return Err(("http".to_string(), "HTTP headers exceeded limit".to_string()));
            }
        } else {
            let take = n.min(max_body_bytes.saturating_sub(total_body_bytes));
            if body_snippet.len() < MAX_BODY_SNIPPET_BYTES {
                let snip_take = (MAX_BODY_SNIPPET_BYTES - body_snippet.len()).min(take);
                body_snippet.extend_from_slice(&chunk[..snip_take]);
            }
            total_body_bytes += take;
        }

        if header_end.is_some() {
            let target_len = parsed_head
                .as_ref()
                .and_then(|h| h.content_length)
                .map(|cl| cl.min(max_body_bytes))
                .unwrap_or(max_body_bytes);
            if total_body_bytes >= target_len {
                break;
            }
        }
    }

    if header_end.is_none() {
        return Err((
            "http".to_string(),
            "empty or incomplete HTTP response".to_string(),
        ));
    }
    let head = match parsed_head {
        Some(h) => h,
        None => {
            return Err((
                "http".to_string(),
                "malformed HTTP response".to_string(),
            ));
        }
    };
    let sample = speed_sample(
        head.status,
        total_body_bytes,
        head.content_length.map(|n| n.min(max_body_bytes)),
        interrupted,
    );
    let ttfb = ttfb_ms.unwrap_or_else(|| elapsed_ms(started));
    Ok((head, body_snippet, sample, ttfb))
}

async fn connect_tcp_staggered(
    addrs: &[SocketAddr],
    tcp_deadline: tokio::time::Instant,
    stagger_delay_ms: u64,
) -> Result<TcpStream, (String, bool)> {
    if addrs.is_empty() {
        return Err(("no addresses to connect".to_string(), false));
    }
    if addrs.len() == 1 {
        return match tokio::time::timeout_at(tcp_deadline, TcpStream::connect(addrs[0])).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(e)) => Err((e.to_string(), false)),
            Err(_) => Err(("TCP connect timed out".to_string(), true)),
        };
    }

    let a0 = addrs[0];
    let a1 = addrs[1];
    let f0 = TcpStream::connect(a0);
    tokio::pin!(f0);

    let stagger_deadline =
        tcp_deadline.min(tokio::time::Instant::now() + Duration::from_millis(stagger_delay_ms));

    let err0 = match tokio::time::timeout_at(stagger_deadline, &mut f0).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => None,
    };

    if tokio::time::Instant::now() >= tcp_deadline {
        return Err(("TCP connect timed out".to_string(), true));
    }

    if let Some(first_err) = err0 {
        return match tokio::time::timeout_at(tcp_deadline, TcpStream::connect(a1)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(e)) => Err((format!("{first_err}; {e}"), false)),
            Err(_) => Err(("TCP connect timed out".to_string(), true)),
        };
    }

    // Stagger window elapsed while addrs[0] is still connecting -> race addrs[0] and addrs[1]
    let f1 = TcpStream::connect(a1);
    tokio::pin!(f1);
    let sleep = tokio::time::sleep_until(tcp_deadline);
    tokio::pin!(sleep);

    let mut f0_failed: Option<String> = None;
    let mut f1_failed: Option<String> = None;

    loop {
        tokio::select! {
            res = &mut f0, if f0_failed.is_none() => {
                match res {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(stream);
                    }
                    Err(e) => {
                        f0_failed = Some(e.to_string());
                        if let Some(ref e1) = f1_failed {
                            return Err((format!("{e}; {e1}"), false));
                        }
                    }
                }
            }
            res = &mut f1, if f1_failed.is_none() => {
                match res {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(stream);
                    }
                    Err(e) => {
                        f1_failed = Some(e.to_string());
                        if let Some(ref e0) = f0_failed {
                            return Err((format!("{e0}; {e}"), false));
                        }
                    }
                }
            }
            _ = &mut sleep => {
                return Err(("TCP connect timed out".to_string(), true));
            }
        }
    }
}

async fn probe_url_direct(service_id: &str, url: &str, timeout_ms: u64) -> ProbeResult {
    probe_url_direct_with_options(
        service_id,
        url,
        default_tuning(timeout_ms),
        MAX_BODY_SNIPPET_BYTES,
        None,
        false,
        None,
    )
    .await
}

async fn probe_url_direct_with_options(
    service_id: &str,
    url: &str,
    tuning: ProbeTuning,
    max_body_bytes: usize,
    extra_headers: Option<&str>,
    require_full_body: bool,
    dns_cache: Option<&DnsCache>,
) -> ProbeResult {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(tuning.timeout_ms.max(100));
    let mut result = ProbeResult {
        service_id: service_id.to_string(),
        url: url.to_string(),
        ..Default::default()
    };

    let parsed = match Url::parse(url) {
        Ok(u) => u,
        Err(e) => {
            result.failure_stage = "url".to_string();
            result.error = format!("invalid url: {}", e);
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        result.failure_stage = "url".to_string();
        result.error = format!("unsupported scheme: {}", scheme);
        result.ms = elapsed_ms(started);
        return result;
    }

    let host = match parsed.host_str() {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            result.failure_stage = "url".to_string();
            result.error = "missing host".to_string();
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => {
            if parsed.path().is_empty() {
                "/".to_string()
            } else {
                parsed.path().to_string()
            }
        }
    };

    // Phase 1: DNS lookup (use pre-warmed cache on hit, fallback to live lookup_host on miss)
    let dns_start = Instant::now();
    let cache_key = (host.to_ascii_lowercase(), port);
    let cached_addrs = dns_cache
        .and_then(|cache| cache.get(&cache_key))
        .filter(|addrs| !addrs.is_empty())
        .cloned();

    let addrs: Vec<SocketAddr> = if let Some(addrs) = cached_addrs {
        result.dns_ms = Some(elapsed_ms(dns_start));
        addrs
    } else {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            result.failure_stage = "timeout".to_string();
            result.error = "timeout before DNS".to_string();
            result.ms = elapsed_ms(started);
            return result;
        }
        let mut resolved: Vec<SocketAddr> = match tokio::time::timeout(
            remaining,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(e)) => {
                result.dns_ms = Some(elapsed_ms(dns_start));
                result.failure_stage = "dns".to_string();
                result.error = format!("DNS lookup failed: {}", e);
                result.ms = elapsed_ms(started);
                return result;
            }
            Err(_) => {
                result.dns_ms = Some(elapsed_ms(dns_start));
                result.failure_stage = "timeout".to_string();
                result.error = "DNS lookup timed out".to_string();
                result.ms = elapsed_ms(started);
                return result;
            }
        };

        result.dns_ms = Some(elapsed_ms(dns_start));
        if resolved.is_empty() {
            result.failure_stage = "dns".to_string();
            result.error = "DNS returned no addresses".to_string();
            result.ms = elapsed_ms(started);
            return result;
        }
        // Prefer IPv4 first to avoid broken IPv6 blackholes on ISP networks, and deduplicate
        resolved.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        resolved.dedup();
        resolved
    };

    // Phase 2: Staggered multi-IP TCP connect (bounded so blackholed addrs[0] doesn't starve addrs[1])
    let tcp_start = Instant::now();
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        result.tcp_ms = Some(0);
        result.failure_stage = "timeout".to_string();
        result.error = "TCP connect timed out".to_string();
        result.ms = elapsed_ms(started);
        return result;
    }
    let tcp_budget = remaining.min(Duration::from_millis(tuning.tcp_connect_max_ms));
    let tcp_deadline = tokio::time::Instant::now() + tcp_budget;
    let tcp_stream = match connect_tcp_staggered(
        &addrs,
        tcp_deadline,
        tuning.happy_eyeballs_delay_ms,
    )
    .await
    {
        Ok(s) => {
            result.tcp_ms = Some(elapsed_ms(tcp_start));
            s
        }
        Err((err_msg, timed_out)) => {
            result.tcp_ms = Some(elapsed_ms(tcp_start));
            result.failure_stage = if timed_out {
                "timeout".to_string()
            } else {
                "tcp".to_string()
            };
            result.error = if timed_out {
                err_msg
            } else {
                format!("TCP connect failed: {err_msg}")
            };
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    // Phase 3 (optional TLS) + Phase 4 (HTTP/1.1)
    let http_outcome = if scheme == "https" {
        let tls_start = Instant::now();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            result.tls_ms = Some(0);
            result.failure_stage = "timeout".to_string();
            result.error = "TLS handshake timed out".to_string();
            result.ms = elapsed_ms(started);
            return result;
        }

        let server_name = match ServerName::try_from(host.clone()) {
            Ok(sn) => sn,
            Err(e) => {
                result.failure_stage = "tls".to_string();
                result.error = format!("invalid TLS server name: {}", e);
                result.ms = elapsed_ms(started);
                return result;
            }
        };

        let mut tls_stream = match tokio::time::timeout(
            remaining,
            tls_connector().connect(server_name, tcp_stream),
        )
        .await
        {
            Ok(Ok(s)) => {
                result.tls_ms = Some(elapsed_ms(tls_start));
                s
            }
            Ok(Err(e)) => {
                result.tls_ms = Some(elapsed_ms(tls_start));
                result.failure_stage = "tls".to_string();
                result.error = format!("TLS handshake failed: {}", e);
                result.ms = elapsed_ms(started);
                return result;
            }
            Err(_) => {
                result.tls_ms = Some(elapsed_ms(tls_start));
                result.failure_stage = "timeout".to_string();
                result.error = "TLS handshake timed out".to_string();
                result.ms = elapsed_ms(started);
                return result;
            }
        };

        exchange_http1(
            &mut tls_stream,
            &host_header,
            &path_and_query,
            deadline,
            started,
            max_body_bytes,
            extra_headers,
            require_full_body,
            tuning.post_header_body_wait_ms,
        )
        .await
    } else {
        let mut plain_stream = tcp_stream;
        exchange_http1(
            &mut plain_stream,
            &host_header,
            &path_and_query,
            deadline,
            started,
            max_body_bytes,
            extra_headers,
            require_full_body,
            tuning.post_header_body_wait_ms,
        )
        .await
    };

    match http_outcome {
        Ok((head, body, sample, ttfb_ms)) => {
            result.ttfb_ms = Some(ttfb_ms);
            classify_http_response(
                &mut result,
                head.status,
                head.location.as_deref(),
                &body,
                url,
            );
            if let (true, Some(bytes)) = (require_full_body && result.ok, sample) {
                let total_s = started.elapsed().as_secs_f64().max(0.01);
                result.throughput_kbps = Some(((bytes as f64 / 1024.0) / total_s).round() as u32);
            }
        }
        Err((stage, err)) => {
            result.ok = false;
            result.failure_stage = stage;
            result.error = err;
        }
    }

    result.ms = elapsed_ms(started);
    result
}

async fn probe_url_via_proxy(
    service_id: &str,
    url: &str,
    timeout_ms: u64,
    proxy_url: &str,
) -> ProbeResult {
    ensure_crypto_provider();
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms.max(100));
    let mut result = ProbeResult {
        service_id: service_id.to_string(),
        url: url.to_string(),
        ..Default::default()
    };

    let proxy = match reqwest::Proxy::all(proxy_url) {
        Ok(p) => p,
        Err(e) => {
            result.failure_stage = "proxy".to_string();
            result.error = format!("invalid proxy URL: {}", e);
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .user_agent(USER_AGENT)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            result.failure_stage = "proxy".to_string();
            result.error = format!("HTTP client init failed: {}", e);
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            result.failure_stage = if e.is_timeout() {
                "timeout".to_string()
            } else if e.is_connect() {
                "tcp".to_string()
            } else {
                "http".to_string()
            };
            result.error = e.to_string();
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    result.ttfb_ms = Some(elapsed_ms(started));
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut body = Vec::with_capacity(MAX_BODY_SNIPPET_BYTES.min(4096));
    let mut resp = resp;
    while body.len() < MAX_BODY_SNIPPET_BYTES {
        match resp.chunk().await {
            Ok(Some(bytes)) => {
                let take = (MAX_BODY_SNIPPET_BYTES - body.len()).min(bytes.len());
                body.extend_from_slice(&bytes[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }

    classify_http_response(&mut result, status, location.as_deref(), &body, url);
    result.ms = elapsed_ms(started);
    result
}

// Read only subresources declared on a public HTTPS page. No crawling links,
// executing JS, passing cookies, following third-party redirects or guessing hosts.
fn page_resources(html:&str, page:&Url, known:&[String])->Vec<Url>{
    static TAGS:OnceLock<regex::Regex>=OnceLock::new();
    static ATTR:OnceLock<regex::Regex>=OnceLock::new();
    let tags=TAGS.get_or_init(||regex::Regex::new(r"(?is)<(script|img|link|source|video)\b[^>]{1,2048}>").unwrap());
    let attr=ATTR.get_or_init(||regex::Regex::new(r#"(?i)\s(src|href|rel)\s*=\s*["']([^"']+)["']"#).unwrap());
    let mut seen:std::collections::HashSet<String>=known.iter().filter_map(|s|Url::parse(s).ok()?.host_str().map(str::to_string)).collect();
    seen.insert(page.host_str().unwrap_or_default().into());
    let mut urls=Vec::new();
    for tag in tags.captures_iter(html) {
        let link=tag[1].eq_ignore_ascii_case("link");
        let mut allowed=!link;
        let mut src=None;
        for a in attr.captures_iter(tag.get(0).unwrap().as_str()){
            let value=a.get(2).unwrap().as_str();
            match a[1].to_ascii_lowercase().as_str(){
                "rel" if link => allowed=matches!(value.to_ascii_lowercase().as_str(),"preload"|"modulepreload"|"stylesheet"|"icon"|"preconnect"|"dns-prefetch"),
                "src" if !link =>src=Some(value),
                "href" if link =>src=Some(value),
                _=>{}
            }
        }
        let Some(mut url)=src.filter(|_|allowed).and_then(|v|page.join(v).ok()) else {continue};
        if !valid_resource(&url){continue}
        let host=url.host_str().unwrap();
        if crate::catalog::is_tracker(host) || !seen.insert(host.into()){continue}
        url.set_query(None);url.set_fragment(None);
        urls.push(url);
        if urls.len()==6{break}
    }
    urls
}
fn valid_resource(url:&Url)->bool{
    url.scheme()=="https" && url.port().is_none() && url.username().is_empty() && url.password().is_none() &&
    url.domain().is_some_and(|h|h.contains('.') && ![".local",".lan",".internal",".localhost",".onion",".home.arpa"].iter().any(|suffix|h.ends_with(suffix)))
}

async fn public_request(url:&Url, head:bool)->Option<reqwest::Response>{
    if !valid_resource(url){return None}
    let host=url.domain()?;
    let addresses:Vec<_>=tokio::net::lookup_host((host,443)).await.ok()?.filter(|addr|{
        let ip=addr.ip().to_canonical();
        !is_non_public_ip(ip)&& !ip.is_multicast() && match ip {
            IpAddr::V4(v)=>v.octets()[0]!=0&&v.octets()[0]<224,
            IpAddr::V6(v)=>v.segments()[0] & 0xe000 == 0x2000
        }
    }).take(8).collect();
    if addresses.is_empty(){return None}
    let client=reqwest::Client::builder().http1_only().no_proxy().resolve_to_addrs(host,&addresses)
        .redirect(reqwest::redirect::Policy::none()).user_agent("Mozilla/5.0 (compatible; ZHub/1.1)")
        .timeout(Duration::from_secs(4)).build().ok()?;
    let req=if head{client.head(url.clone())}else{client.get(url.clone())};
    let result=req.header("Accept-Encoding","identity").send().await;
    #[cfg(test)]
    eprintln!("page host {} -> {:?}",host,result.as_ref().map(|r|r.status()));
    result.ok()
}
async fn load_public_page(mut page:Url)->Option<(Url,String,Option<ProbeResult>)>{
    let started=Instant::now();
    let original=page.domain()?.to_string();
    page.set_path("/");page.set_query(None);page.set_fragment(None);
    for _ in 0..3{
        let mut res=public_request(&page,false).await?;
        if res.status().is_redirection(){
            let next=page.join(res.headers().get("location")?.to_str().ok()?).ok()?;
            if next.domain()?.trim_start_matches("www.")!=page.domain()?.trim_start_matches("www."){return None}
            page=next;continue
        }
        let redirected=(page.domain()?!=original).then(||ProbeResult{
           service_id:"redirect_target".into(),url:format!("https://{}/",page.domain().unwrap()),
           ok:res.status().is_success(),status:Some(res.status().as_u16()),ms:started.elapsed().as_millis() as u32,..Default::default()
        });
        if !res.status().is_success()|| !res.headers().get("content-type")?.to_str().ok()?.starts_with("text/html"){return Some((page,String::new(),redirected))}
        let mut bytes=Vec::new();
        const LIMIT:usize=384*1024;
        while let Some(chunk)=res.chunk().await.ok()?{
            bytes.extend_from_slice(&chunk[..chunk.len().min(LIMIT-bytes.len())]);
            if bytes.len()==LIMIT{break}
        }
        return Some((page,String::from_utf8_lossy(&bytes).into_owned(),redirected))
    }
    None
}

pub(crate) async fn check_page_resources(raw:&str,known:&[String],proxy:Option<&str>)->Vec<ProbeResult>{
    // Never bypass an active proxy for supplementary requests.
    if proxy.is_some(){return Vec::new()}
    let Ok(page)=Url::parse(raw) else{return Vec::new()};
    if !valid_resource(&page){return Vec::new()}
    ensure_crypto_provider();
    let Ok(Some((page,html,redirected)))=tokio::time::timeout(Duration::from_secs(4),load_public_page(page)).await else{return Vec::new()};
    let mut results:Vec<_>=redirected.into_iter().filter(|r|!known.contains(&r.url)).collect();
    results.extend(join_all(page_resources(&html,&page,known).into_iter().map(|url|async move{
        let now=Instant::now();
        let response=tokio::time::timeout(Duration::from_secs(3),public_request(&url,true)).await;
        let status=response.ok().flatten().map(|r|r.status().as_u16());
        ProbeResult{service_id:"page_resource".into(),url:format!("https://{}/",url.domain().unwrap()),status,
            ok:status.is_some_and(|s|s<400),ms:now.elapsed().as_millis() as u32,..Default::default()}
    })).await);
    results
}

#[cfg(test)]
mod page_tests{
    use super::*;
    #[test]
    fn trackers_do_not_consume_resource_slots() {
        let html = r#"<script src="https://www.googletagmanager.com/x"></script>
            <img src="https://mc.yandex.ru/pixel"><script src="https://notgoogletagmanager.com/app.js"></script>"#;
        let urls = page_resources(html, &Url::parse("https://example.org/").unwrap(), &[]);
        assert_eq!(urls.len(), 1);
        assert_eq!(urls[0].host_str(), Some("notgoogletagmanager.com"));
    }

    #[test]
    fn only_checks_explicit_secure_page_resources(){
        let html=r#"<script src='//static.example.org/a.js?v=1'></script><img src="https://static.example.org/b">
        <link rel="preconnect" href="https://api.example.org"><a href='https://other.example.org'>link</a>
        <script src="https://127.0.0.1/x"></script><img src="https://private.local/y">
        <link rel="canonical" href="https://other.example.org"><img src="https://bad.example.org:1234/x">"#;
        let urls=page_resources(html,&Url::parse("https://example.org/").unwrap(),&[]);
        assert_eq!(urls.len(),2);
        assert_eq!(urls[0].as_str(),"https://static.example.org/a.js");
        assert_eq!(urls[1].domain(),Some("api.example.org"));
    }
    #[tokio::test]
    #[ignore="public website"]
    async fn live_page_without_catalog(){
        let results=check_page_resources("https://www.wikipedia.org/",&[],None).await;
        for r in &results{println!("{} {:?}",r.url,r.status);}
        assert!(results.iter().any(|r|r.service_id=="page_resource"));
    }
    #[tokio::test]
    #[ignore="public website"]
    async fn live_epic_page(){
        let results=check_page_resources("https://epicgames.com/",&[],None).await;
        for r in &results{println!("{} {:?}",r.url,r.status);}
        assert!(!results.is_empty());
    }
}

pub async fn probe_url(
    service_id: &str,
    url: &str,
    timeout_ms: u64,
    proxy_url: Option<&str>,
) -> ProbeResult {
    match proxy_url.filter(|p| !p.trim().is_empty()) {
        Some(p) => probe_url_via_proxy(service_id, url, timeout_ms, p).await,
        None => probe_url_direct(service_id, url, timeout_ms).await,
    }
}

pub async fn probe_service(
    item: &ServiceCatalogItem,
    proxy_url: Option<&str>,
) -> Vec<ProbeResult> {
    let check_futs = item
        .checks
        .iter()
        .map(|u| probe_url(&item.id, u, DEFAULT_PROBE_TIMEOUT_MS, proxy_url));

    let checks_fut = join_all(check_futs);

    let cdn_fut = async {
        if item.supports_cdn {
            Some(probe_youtube_cdn_with_proxy(YOUTUBE_CDN_TIMEOUT_MS, proxy_url).await)
        } else {
            None
        }
    };

    let udp_fut = async {
        if !item.supports_udp {
            return None;
        }
        let proxy = match proxy_url {
            Some(url) => Some(route_check_proxy(url)?),
            None => None,
        };
        let check = |host, port| async move {
            if let Some((listener, password)) = proxy {
                stun_via_route_check(listener, password, host, port).await
            } else {
                probe_udp_stun(host, port, STUN_TIMEOUT_MS).await.0
            }
        };
        let (a, b) = tokio::join!(
            check("stun.cloudflare.com", 3478),
            check("stun.l.google.com", 19302),
        );
        Some(a || b)
    };

    let (mut results, cdn_res, udp_ok) = tokio::join!(checks_fut, cdn_fut, udp_fut);

    if let Some(cdn) = cdn_res {
        if cdn.ok {
            if let Some(primary) = results.first_mut() {
                primary.throughput_kbps = cdn.throughput_kbps;
            }
        }
        results.push(cdn);
    }

    if let Some(udp) = udp_ok {
        if let Some(primary) = results.first_mut() {
            primary.udp_ok = Some(udp);
        }
    }

    results
}

pub async fn probe_control() -> ProbeResult {
    probe_control_via(None).await
}

pub(crate) async fn probe_control_via(proxy: Option<&str>) -> ProbeResult {
    let futs = CONTROL_URLS
        .iter()
        .map(|u| probe_url("control", u, 4_000, proxy));
    let results = join_all(futs).await;

    if let Some(best_ok) = results
        .iter()
        .filter(|r| r.ok)
        .min_by_key(|r| r.ms)
        .cloned()
    {
        return best_ok;
    }

    results.into_iter().next().unwrap_or_else(|| ProbeResult {
        service_id: "control".to_string(),
        ok: false,
        failure_stage: "control".to_string(),
        error: "all control hosts unreachable".to_string(),
        ..Default::default()
    })
}

fn push_url_host_port(
    raw_url: &str,
    seen: &mut std::collections::HashSet<(String, u16)>,
    out: &mut Vec<(String, u16)>,
) {
    let Ok(parsed) = Url::parse(raw_url) else {
        return;
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return;
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return;
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let key = (host.to_ascii_lowercase(), port);
    if seen.insert(key.clone()) {
        out.push(key);
    }
}

pub async fn prewarm_dns_cache(items: &[ServiceCatalogItem]) -> DnsCache {
    let mut unique_targets: Vec<(String, u16)> = Vec::new();
    let mut seen: std::collections::HashSet<(String, u16)> = std::collections::HashSet::new();

    for item in items {
        for raw_url in &item.checks {
            push_url_host_port(raw_url, &mut seen, &mut unique_targets);
        }
        if item.supports_cdn {
            push_url_host_port(YOUTUBE_CDN_URL, &mut seen, &mut unique_targets);
        }
    }

    let timeout = Duration::from_millis(DNS_PREWARM_TIMEOUT_MS);
    let futs = unique_targets.into_iter().map(|(host, port)| async move {
        let resolved: Vec<SocketAddr> = match tokio::time::timeout(
            timeout,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(iter)) => iter.collect(),
            _ => return None,
        };

        // Never cache bogon/non-public IPs (protects against poisoned ISP DNS)
        let mut addrs: Vec<SocketAddr> = resolved
            .into_iter()
            .filter(|a| !is_non_public_ip(a.ip()))
            .collect();
        if addrs.is_empty() {
            return None;
        }
        // Prefer IPv4 first while keeping multiple addrs for Happy Eyeballs fallback
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        addrs.dedup();
        Some(((host, port), addrs))
    });

    join_all(futs).await.into_iter().flatten().collect()
}

async fn probe_cdn_url_for_scan(
    service_id: &str,
    url: &str,
    dns_cache: Option<&DnsCache>,
) -> ProbeResult {
    let range_hdr = format!("Range: bytes=0-{}\r\n", SCAN_YOUTUBE_CDN_MAX_BYTES - 1);
    probe_url_direct_with_options(
        service_id,
        url,
        SCAN_TUNING,
        SCAN_YOUTUBE_CDN_MAX_BYTES,
        Some(&range_hdr),
        true,
        dns_cache,
    )
    .await
}

pub async fn probe_services_for_scan(
    items: &[ServiceCatalogItem],
    dns_cache: Option<&DnsCache>,
) -> HashMap<String, Vec<ProbeResult>> {
    let sem = Arc::new(Semaphore::new(SERVICE_CONCURRENCY_LIMIT));

    let futs = items.iter().map(|item| {
        let sem = Arc::clone(&sem);
        async move {
            let _permit = sem.acquire_owned().await.ok();
            let check_futs = item.checks.iter().map(|u| {
                probe_url_direct_with_options(
                    &item.id,
                    u,
                    SCAN_TUNING,
                    MAX_BODY_SNIPPET_BYTES,
                    None,
                    false,
                    dns_cache,
                )
            });
            let checks_fut = join_all(check_futs);

            // Keep lightweight YouTube CDN check (<=32 KB) in parallel to prevent false-positive
            // strategies where generate_204 passes while media stalls; skip UDP STUN during screening.
            let cdn_fut = async {
                if item.supports_cdn {
                    Some(probe_cdn_url_for_scan(&item.id, YOUTUBE_CDN_URL, dns_cache).await)
                } else {
                    None
                }
            };

            let (mut results, cdn_res) = tokio::join!(checks_fut, cdn_fut);
            if let Some(cdn) = cdn_res {
                if cdn.ok {
                    if let Some(primary) = results.first_mut() {
                        primary.throughput_kbps = cdn.throughput_kbps;
                    }
                }
                results.push(cdn);
            }
            (item.id.clone(), results)
        }
    });

    join_all(futs).await.into_iter().collect()
}

pub async fn probe_services_parallel(
    items: &[ServiceCatalogItem],
    proxy_url: Option<&str>,
) -> HashMap<String, Vec<ProbeResult>> {
    let sem = Arc::new(Semaphore::new(SERVICE_CONCURRENCY_LIMIT));
    let proxy = proxy_url.map(|s| s.to_string());

    let futs = items.iter().map(|item| {
        let sem = Arc::clone(&sem);
        let item_cloned = item.clone();
        let proxy_cloned = proxy.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = probe_service(&item_cloned, proxy_cloned.as_deref()).await;
            (item_cloned.id, res)
        }
    });

    join_all(futs).await.into_iter().collect()
}

// Only the session's authenticated mixed listener supports routed UDP.
// In particular, do not send a direct probe when a strategy proxy is active.
fn route_check_proxy(url: &str) -> Option<(SocketAddr, &str)> {
    let (password, port) = url.strip_prefix("http://route:")?.split_once("@127.0.0.1:")?;
    if password.len() != 32 || !password.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((SocketAddr::from((Ipv4Addr::LOCALHOST, port.parse::<u16>().ok()?)), password))
}

async fn stun_via_route_check(listener: SocketAddr, password: &str, host: &str, port: u16) -> bool {
    let exchange = async {
        let mut control = TcpStream::connect(listener).await?;
        control.write_all(&[5, 1, 2]).await?;
        let mut reply = [0; 2];
        control.read_exact(&mut reply).await?;
        if reply != [5, 2] { return Ok(false); }
        let mut auth = b"\x01\x05route".to_vec();
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        control.write_all(&auth).await?;
        control.read_exact(&mut reply).await?;
        if reply != [1, 0] { return Ok(false); }

        // SOCKS5 UDP ASSOCIATE. Keep the control stream open for the entire exchange.
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut bound = [0; 10];
        control.read_exact(&mut bound).await?;
        if bound[..4] != [5, 0, 0, 1] { return Ok(false); }
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        socket.connect((Ipv4Addr::LOCALHOST, u16::from_be_bytes([bound[8], bound[9]]))).await?;

        // Pass the hostname through unchanged for domain routing and tunnel DNS.
        let mut packet = vec![0, 0, 0, 3, host.len() as u8];
        packet.extend_from_slice(host.as_bytes());
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0, 0]);
        packet.extend_from_slice(&STUN_MAGIC_COOKIE);
        let id = rand::random::<[u8; 12]>();
        packet.extend_from_slice(&id);
        socket.send(&packet).await?;
        let mut buf = [0; 1024];
        let n = socket.recv(&mut buf).await?;
        if n < 7 || buf[..3] != [0, 0, 0] { return Ok(false); }
        let offset = match buf[3] {
            1 => 10,
            3 => 7 + usize::from(buf[4]),
            4 => 22,
            _ => return Ok(false),
        };
        Ok::<bool, std::io::Error>(n >= offset + 20
            && buf[offset-2..offset] == port.to_be_bytes()
            && buf[offset..offset+2] == [1, 1]
            && buf[offset+4..offset+8] == STUN_MAGIC_COOKIE
            && buf[offset+8..offset+20] == id)
    };
    matches!(tokio::time::timeout(Duration::from_millis(STUN_TIMEOUT_MS), exchange).await, Ok(Ok(true)))
}

pub async fn probe_udp_stun(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> (bool, Option<u32>, String) {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(timeout_ms.max(100));

    let remaining = deadline.saturating_duration_since(Instant::now());
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(remaining, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(e)) => return (false, None, format!("DNS error: {}", e)),
            Err(_) => return (false, None, "DNS timeout".to_string()),
        };

    let target = match addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
    {
        Some(a) => a,
        None => return (false, None, "No addresses resolved".to_string()),
    };

    let bind_addr = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => return (false, None, format!("UDP bind failed: {}", e)),
    };

    // RFC 5389 STUN Binding Request (20 bytes)
    let mut packet = [0u8; 20];
    packet[0] = 0x00;
    packet[1] = 0x01; // Binding Request
    packet[2] = 0x00;
    packet[3] = 0x00; // Message Length = 0
    packet[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    packet[8..20].copy_from_slice(&tx_id);

    let send_started = Instant::now();
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return (false, None, "STUN timeout".to_string());
    }
    match tokio::time::timeout(remaining, socket.send_to(&packet, target)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return (false, None, format!("UDP send failed: {}", e)),
        Err(_) => return (false, None, "UDP send timeout".to_string()),
    }

    let mut recv_buf = [0u8; 512];
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return (false, None, "STUN timeout".to_string());
    }

    match tokio::time::timeout(remaining, socket.recv_from(&mut recv_buf)).await {
        Ok(Ok((n, _from))) => {
            if n < 20 {
                return (false, None, format!("STUN short response ({} bytes)", n));
            }
            if recv_buf[4..8] != STUN_MAGIC_COOKIE {
                return (false, None, "STUN magic cookie mismatch".to_string());
            }
            if recv_buf[8..20] != tx_id {
                return (false, None, "STUN transaction ID mismatch".to_string());
            }
            let rtt = elapsed_ms(send_started);
            (true, Some(rtt), "STUN Binding OK".to_string())
        }
        Ok(Err(e)) => (false, None, format!("UDP recv failed: {}", e)),
        Err(_) => (false, None, "STUN response timeout".to_string()),
    }
}

pub async fn probe_youtube_cdn(timeout_ms: u64) -> ProbeResult {
    probe_youtube_cdn_with_proxy(timeout_ms, None).await
}

pub async fn probe_youtube_cdn_with_proxy(
    timeout_ms: u64,
    proxy_url: Option<&str>,
) -> ProbeResult {
    probe_cdn_url("youtube", YOUTUBE_CDN_URL, timeout_ms, proxy_url).await
}

async fn probe_cdn_url(
    service_id: &str,
    url: &str,
    timeout_ms: u64,
    proxy_url: Option<&str>,
) -> ProbeResult {
    let range_hdr = format!("Range: bytes=0-{}\r\n", YOUTUBE_CDN_MAX_BYTES - 1);
    let proxy_clean = proxy_url.map(str::trim).filter(|p| !p.is_empty());
    if proxy_clean.is_none() {
        return probe_url_direct_with_options(
            service_id,
            url,
            default_tuning(timeout_ms.max(500)),
            YOUTUBE_CDN_MAX_BYTES,
            Some(&range_hdr),
            true,
            None,
        )
        .await;
    }

    ensure_crypto_provider();
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let deadline = started + timeout;

    let mut result = ProbeResult {
        service_id: service_id.to_string(),
        url: url.to_string(),
        ..Default::default()
    };

    let proxy = match reqwest::Proxy::all(proxy_clean.unwrap()) {
        Ok(p) => p,
        Err(e) => {
            result.failure_stage = "proxy".to_string();
            result.error = format!("invalid proxy URL: {}", e);
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(4)))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            result.failure_stage = "proxy".to_string();
            result.error = format!("client init failed: {}", e);
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let resp = match client
        .get(url)
        .header(
            reqwest::header::RANGE,
            format!("bytes=0-{}", YOUTUBE_CDN_MAX_BYTES - 1),
        )
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            result.failure_stage = if e.is_timeout() {
                "timeout".to_string()
            } else if e.is_connect() {
                "tcp".to_string()
            } else {
                "http".to_string()
            };
            result.error = e.to_string();
            result.ms = elapsed_ms(started);
            return result;
        }
    };

    let ttfb = elapsed_ms(started);
    result.ttfb_ms = Some(ttfb);
    let status = resp.status().as_u16();
    let expected_len = resp
        .content_length()
        .map(|l| (l as usize).min(YOUTUBE_CDN_MAX_BYTES));
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut total_bytes: usize = 0;
    let mut snippet = Vec::with_capacity(MAX_BODY_SNIPPET_BYTES.min(2048));
    let mut resp = resp;

    let mut interrupted = false;
    while total_bytes < YOUTUBE_CDN_MAX_BYTES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            interrupted = true;
            break;
        }
        match tokio::time::timeout(remaining, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let take = (YOUTUBE_CDN_MAX_BYTES - total_bytes).min(chunk.len());
                if snippet.len() < MAX_BODY_SNIPPET_BYTES {
                    let snip_take = (MAX_BODY_SNIPPET_BYTES - snippet.len()).min(take);
                    snippet.extend_from_slice(&chunk[..snip_take]);
                }
                total_bytes += take;
            }
            Ok(Ok(None)) => break,
            Ok(Err(_)) | Err(_) => {
                interrupted = true;
                break;
            }
        }
    }

    classify_http_response(
        &mut result,
        status,
        location.as_deref(),
        &snippet,
        url,
    );
    if result.ok && speed_sample(status, total_bytes, expected_len, interrupted).is_some() {
        let total_s = started.elapsed().as_secs_f64().max(0.01);
        let kbps = ((total_bytes as f64 / 1024.0) / total_s).round() as u32;
        result.throughput_kbps = Some(kbps);
    }
    result.ms = elapsed_ms(started);
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCustomEndpoint {
    pub host: String,
    pub port: u16,
    pub is_ip: bool,
    pub explicit_scheme: Option<String>,
    pub from_connect_cmd: bool,
}

/// Parses a domain name or numeric IPv4/IPv6 address with optional port, scheme, or `connect` prefix.
/// Examples: `youtube.com:443`, `discord.gg`, `1.1.1.1:443`, `8.8.8.8:53`,
/// `[2606:4700:4700::1111]:443`, `https://github.com`, `connect 146.66.155.12:27015`.
pub fn parse_custom_endpoint_address(
    raw: &str,
    explicit_port: Option<u16>,
) -> Result<ParsedCustomEndpoint, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("Введите домен или IP-адрес".to_string());
    }

    let mut from_connect_cmd = false;
    if s.as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"connect"))
    {
        let rest = &s[7..];
        if rest.starts_with(char::is_whitespace) {
            s = rest.trim_start();
            from_connect_cmd = true;
        }
    }

    if let Some((before_semi, _)) = s.split_once(';') {
        s = before_semi.trim();
    }
    s = s.trim_matches(|c| c == '"' || c == '\'').trim();
    if let Some(first_tok) = s.split_whitespace().next() {
        s = first_tok.trim_matches(|c| c == '"' || c == '\'');
    }

    let mut explicit_scheme: Option<String> = None;
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        explicit_scheme = Some("https".to_string());
        s = &s[8..];
    } else if lower.starts_with("http://") {
        explicit_scheme = Some("http".to_string());
        s = &s[7..];
    }

    // Strip path / query / fragment after host[:port]
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = &s[..idx];
    }
    // Strip userinfo if accidentally pasted
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at;
    }
    s = s.trim();

    if s.is_empty() || s.len() > 260 {
        return Err("Некорректный или слишком длинный адрес".to_string());
    }

    const FORBIDDEN: &[char] = &[
        '`', '$', '|', '&', '<', '>', '\\', '\0', '\r', '\n', '\t', ' ',
    ];
    if s.chars().any(|c| c.is_control() || FORBIDDEN.contains(&c)) {
        return Err("Адрес содержит недопустимые символы".to_string());
    }

    let fallback_port = explicit_port.unwrap_or_else(|| {
        if explicit_scheme.as_deref() == Some("http") {
            80
        } else if from_connect_cmd {
            27015
        } else {
            443
        }
    });
    if fallback_port == 0 {
        return Err("Порт должен быть от 1 до 65535".to_string());
    }

    let (host, port) = if let Some(after_open) = s.strip_prefix('[') {
        let Some((ipv6_part, tail)) = after_open.split_once(']') else {
            return Err("Незакрытая скобка '[' в IPv6-адресе".to_string());
        };
        let ip: std::net::Ipv6Addr = ipv6_part
            .parse()
            .map_err(|_| format!("Некорректный IPv6-адрес: {ipv6_part}"))?;
        let p = if tail.is_empty() {
            fallback_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let parsed: u16 = port_str
                .parse()
                .map_err(|_| format!("Некорректный порт: {port_str}"))?;
            if parsed == 0 {
                return Err("Порт 0 недопустим".to_string());
            }
            parsed
        } else {
            return Err("Лишние символы после IPv6-адреса".to_string());
        };
        (ip.to_string(), p)
    } else if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        (v6.to_string(), fallback_port)
    } else if let Some((h, port_str)) = s.rsplit_once(':') {
        let parsed: u16 = port_str
            .parse()
            .map_err(|_| format!("Некорректный порт: {port_str}"))?;
        if parsed == 0 {
            return Err("Порт 0 недопустим".to_string());
        }
        (h.trim().trim_end_matches('.').to_string(), parsed)
    } else {
        (s.trim().trim_end_matches('.').to_string(), fallback_port)
    };

    if host.is_empty() {
        return Err("Не указан хост (домен или IP)".to_string());
    }

    let is_ip = host.parse::<IpAddr>().is_ok();
    if !is_ip {
        let valid_host = host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
        if !valid_host || !host.contains('.') || host.starts_with('-') || host.starts_with('.') {
            return Err(format!("Некорректный домен или IP: {host}"));
        }
    }

    Ok(ParsedCustomEndpoint {
        host: if is_ip { host } else { host.to_ascii_lowercase() },
        port,
        is_ip,
        explicit_scheme,
        from_connect_cmd,
    })
}

async fn probe_udp_dns_query(addr: SocketAddr) -> (bool, Option<u32>, String) {
    let start = Instant::now();
    // Minimal DNS standard query for `cloudflare.com` IN A (transaction ID 0x5A48)
    const DNS_QUERY: &[u8] = &[
        0x5A, 0x48, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, b'c', b'l',
        b'o', b'u', b'd', b'f', b'l', b'a', b'r', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let res = tokio::time::timeout(Duration::from_millis(2_500), async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(DNS_QUERY).await?;
        let mut buf = [0u8; 512];
        let n = sock.recv(&mut buf).await?;
        if n >= 12 && buf[0] == 0x5A && buf[1] == 0x48 && (buf[2] & 0x80) != 0 {
            Ok::<usize, std::io::Error>(n)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("неожиданный UDP DNS ответ ({n}B)"),
            ))
        }
    })
    .await;
    let ms = elapsed_ms(start);
    match res {
        Ok(Ok(n)) => (true, Some(ms), format!("UDP DNS ответ ({n} Б)")),
        Ok(Err(e)) => (false, Some(ms), e.to_string().chars().take(100).collect()),
        Err(_) => (false, None, "UDP DNS таймаут (2.5 с)".to_string()),
    }
}

async fn probe_udp_stun_addr(addr: SocketAddr) -> (bool, Option<u32>, String) {
    let start = Instant::now();
    let req: [u8; 20] = [
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0x5A, 0x48, 0x55, 0x42, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08,
    ];
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let res = tokio::time::timeout(Duration::from_millis(2_500), async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(&req).await?;
        let mut buf = [0u8; 256];
        let n = sock.recv(&mut buf).await?;
        if n >= 20 && buf[0] == 0x01 && buf[1] == 0x01 && buf[4..8] == STUN_MAGIC_COOKIE {
            Ok::<usize, std::io::Error>(n)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("некорректный STUN ответ ({n}B)"),
            ))
        }
    })
    .await;
    let ms = elapsed_ms(start);
    match res {
        Ok(Ok(n)) => (true, Some(ms), format!("UDP STUN ОК ({n} Б)")),
        Ok(Err(e)) => (false, Some(ms), e.to_string().chars().take(100).collect()),
        Err(_) => (false, None, "UDP STUN таймаут (2.5 с)".to_string()),
    }
}

async fn probe_udp_a2s_addr(addr: SocketAddr) -> (bool, Option<u32>, String) {
    const A2S_REQ: &[u8] = b"\xFF\xFF\xFF\xFFTSource Engine Query\0";
    let start = Instant::now();
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let res = tokio::time::timeout(Duration::from_millis(2_500), async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(A2S_REQ).await?;
        let mut buf = [0u8; 1400];
        let mut n = sock.recv(&mut buf).await?;
        if n >= 9 && &buf[0..4] == b"\xFF\xFF\xFF\xFF" && buf[4] == 0x41 {
            let mut req2 = Vec::with_capacity(A2S_REQ.len() + 4);
            req2.extend_from_slice(A2S_REQ);
            req2.extend_from_slice(&buf[5..9]);
            sock.send(&req2).await?;
            n = sock.recv(&mut buf).await?;
        }
        Ok::<usize, std::io::Error>(n)
    })
    .await;
    let ms = elapsed_ms(start);
    match res {
        Ok(Ok(n)) => (true, Some(ms), format!("UDP игровой ответ ({n} Б)")),
        Ok(Err(e)) => (false, Some(ms), e.to_string().chars().take(100).collect()),
        Err(_) => (false, None, "UDP таймаут (2.5 с)".to_string()),
    }
}

async fn endpoint_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, host: &str, port: u16, https: bool,
) -> (Option<u16>, String, String) {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    let authority = if port == (if https { 443 } else { 80 }) { host } else { format!("{host}:{port}") };
    let scheme = if https { "https" } else { "http" };
    let start = Instant::now();
    match exchange_http1(stream, &authority, "/", start + Duration::from_secs(2), start,
        MAX_BODY_SNIPPET_BYTES, None, false, 250).await {
        Ok((head, body, _, _)) => {
            let mut probe = ProbeResult::default();
            classify_http_response(&mut probe, head.status, head.location.as_deref(), &body,
                &format!("{scheme}://{authority}/"));
            (probe.status, probe.detail, probe.failure_stage)
        }
        Err((stage, detail)) => (None, detail, stage),
    }
}

/// Probes any user-supplied domain or numeric IPv4/IPv6 address with a port:
/// DNS resolution -> TCP connect -> TLS/HTTP handshake (on web ports) and/or UDP check (DNS/STUN/A2S).
pub async fn probe_custom_endpoint(
    raw: &str,
    explicit_port: Option<u16>,
) -> Result<CustomEndpointProbeResult, String> {
    let started = Instant::now();
    let parsed = parse_custom_endpoint_address(raw, explicit_port)?;
    let target_kind = if parsed.is_ip {
        "ip".to_string()
    } else {
        "domain".to_string()
    };

    // Stage 1: DNS resolution (0 ms for literal IP)
    let dns_start = Instant::now();
    let addrs: Vec<SocketAddr> = if parsed.is_ip {
        let ip: IpAddr = parsed.host.parse().map_err(|e| format!("Invalid IP: {e}"))?;
        vec![SocketAddr::new(ip, parsed.port)]
    } else {
        match tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((parsed.host.clone(), parsed.port)),
        )
        .await
        {
            Ok(Ok(iter)) => {
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for a in iter {
                    if a.is_ipv4() {
                        if !v4.contains(&a) {
                            v4.push(a);
                        }
                    } else if !v6.contains(&a) {
                        v6.push(a);
                    }
                }
                v4.extend(v6);
                v4
            }
            Ok(Err(err)) => {
                let total_ms = elapsed_ms(started);
                return Ok(CustomEndpointProbeResult {
                    input: raw.trim().to_string(),
                    host: parsed.host,
                    port: parsed.port,
                    target_kind,
                    resolved_ips: Vec::new(),
                    ok: false,
                    total_ms,
                    dns_ms: Some(elapsed_ms(dns_start)),
                    tcp_ok: false,
                    tcp_ms: None,
                    tcp_detail: format!("DNS ошибка: {err}"),
                    tls_ok: None,
                    tls_ms: None,
                    http_status: None,
                    tls_detail: String::new(),
                    udp_ok: None,
                    udp_ms: None,
                    udp_detail: String::new(),
                    failure_stage: "dns".to_string(),
                    summary: format!("Не удалось определить IP для адреса ({err})"),
                });
            }
            Err(_) => {
                let total_ms = elapsed_ms(started);
                return Ok(CustomEndpointProbeResult {
                    input: raw.trim().to_string(),
                    host: parsed.host,
                    port: parsed.port,
                    target_kind,
                    resolved_ips: Vec::new(),
                    ok: false,
                    total_ms,
                    dns_ms: Some(elapsed_ms(dns_start)),
                    tcp_ok: false,
                    tcp_ms: None,
                    tcp_detail: "DNS таймаут (3 с)".to_string(),
                    tls_ok: None,
                    tls_ms: None,
                    http_status: None,
                    tls_detail: String::new(),
                    udp_ok: None,
                    udp_ms: None,
                    udp_detail: String::new(),
                    failure_stage: "dns".to_string(),
                    summary: "DNS не ответил за 3 секунды".to_string(),
                });
            }
        }
    };

    let dns_ms = if parsed.is_ip {
        Some(0)
    } else {
        Some(elapsed_ms(dns_start))
    };

    let Some(&primary_addr) = addrs.first() else {
        let total_ms = elapsed_ms(started);
        return Ok(CustomEndpointProbeResult {
            input: raw.trim().to_string(),
            host: parsed.host,
            port: parsed.port,
            target_kind,
            resolved_ips: Vec::new(),
            ok: false,
            total_ms,
            dns_ms,
            tcp_ok: false,
            tcp_ms: None,
            tcp_detail: "DNS вернул пустой список IP".to_string(),
            tls_ok: None,
            tls_ms: None,
            http_status: None,
            tls_detail: String::new(),
            udp_ok: None,
            udp_ms: None,
            udp_detail: String::new(),
            failure_stage: "dns".to_string(),
            summary: "Домен не имеет A/AAAA записей".to_string(),
        });
    };

    let resolved_ips: Vec<String> = addrs
        .iter()
        .take(4)
        .map(|a| a.ip().to_string())
        .collect();

    let is_https_port = parsed.explicit_scheme.as_deref() == Some("https")
        || (parsed.explicit_scheme.is_none()
            && matches!(parsed.port, 443 | 8443 | 2053 | 2083 | 2087 | 2096));
    let is_plain_http_port = parsed.explicit_scheme.as_deref() == Some("http")
        || (parsed.explicit_scheme.is_none() && matches!(parsed.port, 80 | 8080));

    // Optional UDP probe in parallel for DNS/STUN/Source ports
    let udp_fut = async {
        if parsed.port == 53 {
            Some(probe_udp_dns_query(primary_addr).await)
        } else if matches!(parsed.port, 3478 | 19302) {
            Some(probe_udp_stun_addr(primary_addr).await)
        } else if parsed.from_connect_cmd || (27000..=27100).contains(&parsed.port) {
            Some(probe_udp_a2s_addr(primary_addr).await)
        } else {
            None
        }
    };

    // Stage 2 & 3: TCP connect + optional TLS / HTTP check
    let tcp_tls_fut = async {
        let tcp_start = Instant::now();
        let mut stream = match tokio::time::timeout(
            Duration::from_millis(3_000),
            TcpStream::connect(primary_addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                let ms = elapsed_ms(tcp_start);
                return (
                    false,
                    Some(ms),
                    format!("TCP ошибка: {err}"),
                    None,
                    None,
                    None,
                    String::new(),
                    "tcp".to_string(),
                );
            }
            Err(_) => {
                return (
                    false,
                    None,
                    "TCP таймаут (3 с)".to_string(),
                    None,
                    None,
                    None,
                    String::new(),
                    "tcp".to_string(),
                );
            }
        };

        let _ = stream.set_nodelay(true);
        let tcp_ms = elapsed_ms(tcp_start);
        let tcp_detail = format!("TCP подключено ({tcp_ms} мс)");

        if is_https_port {
            let tls_start = Instant::now();
            let server_name = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
                ServerName::IpAddress(ip.into())
            } else {
                match ServerName::try_from(parsed.host.clone()) {
                    Ok(sn) => sn,
                    Err(_) => {
                        return (
                            true,
                            Some(tcp_ms),
                            tcp_detail,
                            Some(false),
                            Some(0),
                            None,
                            "Некорректное имя SNI для TLS".to_string(),
                            "tls".to_string(),
                        );
                    }
                }
            };

            let mut tls_stream = match tokio::time::timeout(
                Duration::from_millis(3_000),
                tls_connector().connect(server_name, stream),
            )
            .await
            {
                Ok(Ok(ts)) => ts,
                Ok(Err(err)) => {
                    let tms = elapsed_ms(tls_start);
                    let err_str = err.to_string();
                    let lower_err = err_str.to_ascii_lowercase();
                    // Certificate mismatch means TLS ServerHello actually arrived (NOT a DPI drop!)
                    let is_cert_mismatch = lower_err.contains("certificate")
                        || lower_err.contains("notvalidforname")
                        || lower_err.contains("unknownissuer");
                    if is_cert_mismatch {
                        return (
                            true,
                            Some(tcp_ms),
                            tcp_detail,
                            Some(true),
                            Some(tms),
                            None,
                            format!("TLS отвечает (сертификат не совпадает с IP/именем, {tms} мс)"),
                            String::new(),
                        );
                    }
                    return (
                        true,
                        Some(tcp_ms),
                        tcp_detail,
                        Some(false),
                        Some(tms),
                        None,
                        format!("TLS сбой (возможна блокировка DPI): {}", err_str.chars().take(90).collect::<String>()),
                        "tls".to_string(),
                    );
                }
                Err(_) => {
                    return (
                        true,
                        Some(tcp_ms),
                        tcp_detail,
                        Some(false),
                        Some(elapsed_ms(tls_start)),
                        None,
                        "TLS таймаут (DPI сбросил или замолчал)".to_string(),
                        "tls".to_string(),
                    );
                }
            };

            let tls_ms = elapsed_ms(tls_start);
            let (status, detail, stage) =
                endpoint_http(&mut tls_stream, &parsed.host, parsed.port, true).await;
            return (true, Some(tcp_ms), tcp_detail, Some(true), Some(tls_ms), status, detail, stage);
        }

        if is_plain_http_port {
            let (status, detail, stage) =
                endpoint_http(&mut stream, &parsed.host, parsed.port, false).await;
            return (true, Some(tcp_ms), tcp_detail, None, None, status, detail, stage);
        }

        (
            true,
            Some(tcp_ms),
            tcp_detail,
            None,
            None,
            None,
            String::new(),
            String::new(),
        )
    };

    let (
        (tcp_ok, tcp_ms, tcp_detail, tls_ok, tls_ms, http_status, tls_detail, mut failure_stage),
        udp_res,
    ) = tokio::join!(tcp_tls_fut, udp_fut);

    let (udp_ok, udp_ms, udp_detail) = match udp_res {
        Some((ok, ms, detail)) => (Some(ok), ms, detail),
        None => (None, None, String::new()),
    };

    let ok = if is_https_port {
        tcp_ok && failure_stage.is_empty() && (http_status.is_some() || tls_ok == Some(true))
    } else if is_plain_http_port {
        tcp_ok && http_status.is_some() && failure_stage.is_empty()
    } else if udp_ok.is_some() {
        tcp_ok || udp_ok == Some(true)
    } else {
        tcp_ok
    };

    if ok {
        failure_stage.clear();
    } else if failure_stage.is_empty() && udp_ok == Some(false) {
        failure_stage = "udp".to_string();
    }

    let total_ms = elapsed_ms(started);
    let summary = if ok {
        if let Some(code) = http_status {
            format!("Доступен · HTTP {code} за {total_ms} мс")
        } else if udp_ok == Some(true) && !tcp_ok {
            format!("UDP отвечает ({})", udp_detail)
        } else {
            format!("Порт {} открыт ({total_ms} мс)", parsed.port)
        }
    } else if tcp_ok && (is_https_port || is_plain_http_port) {
        tls_detail.clone()
    } else if !tcp_ok && udp_ok == Some(false) {
        format!("Ни TCP, ни UDP на порту {} не отвечают", parsed.port)
    } else {
        tcp_detail.clone()
    };

    Ok(CustomEndpointProbeResult {
        input: raw.trim().to_string(),
        host: parsed.host,
        port: parsed.port,
        target_kind,
        resolved_ips,
        ok,
        total_ms,
        dns_ms,
        tcp_ok,
        tcp_ms,
        tcp_detail,
        tls_ok,
        tls_ms,
        http_status,
        tls_detail,
        udp_ok,
        udp_ms,
        udp_detail,
        failure_stage,
        summary,
    })
}

#[cfg(test)]
mod tests {
    fn site_failure_probe(
        ok: bool,
        status: Option<u16>,
        ms: u32,
        failure_stage: &str,
    ) -> ProbeResult {
        ProbeResult {
            service_id: "site".to_string(),
            url: "https://example.com/".to_string(),
            ok,
            status,
            ms,
            failure_stage: failure_stage.to_string(),
            ..Default::default()
        }
    }

    fn site_failure_control(ok: bool) -> ProbeResult {
        ProbeResult {
            service_id: "control".to_string(),
            url: "https://control.example/".to_string(),
            ok,
            status: ok.then_some(204),
            ms: 40,
            failure_stage: if ok { String::new() } else { "timeout".to_string() },
            ..Default::default()
        }
    }

    #[test]
    fn site_failure_healthy_and_slow_only() {
        let control = site_failure_control(true);
        assert_eq!(
            classify_site_failure(&[site_failure_probe(true, Some(200), 120, "")], &control),
            SiteFailure::Healthy
        );
        assert_eq!(
            classify_site_failure(&[site_failure_probe(true, Some(200), 3_000, "")], &control),
            SiteFailure::Degraded
        );
    }

    #[test]
    fn site_failure_isp_redirect_needs_consecutive_failures() {
        let control = site_failure_control(true);
        let redirect = site_failure_probe(false, Some(302), 300, "isp_redirect");
        assert_eq!(
            classify_site_failure(std::slice::from_ref(&redirect), &control),
            SiteFailure::Degraded
        );
        assert_eq!(
            classify_site_failure(&[redirect.clone(), redirect], &control),
            SiteFailure::Broken
        );
    }

    #[test]
    fn site_failure_tls_reset_needs_consecutive_failures() {
        let control = site_failure_control(true);
        let mut reset = site_failure_probe(false, None, 450, "tls");
        reset.error = "connection reset during TLS handshake".to_string();
        assert_eq!(
            classify_site_failure(std::slice::from_ref(&reset), &control),
            SiteFailure::Degraded
        );
        assert_eq!(
            classify_site_failure(&[reset.clone(), reset], &control),
            SiteFailure::Broken
        );
    }

    #[test]
    fn site_failure_control_down_is_network_down() {
        let failed = site_failure_probe(false, None, 5_000, "timeout");
        assert_eq!(
            classify_site_failure(&[failed.clone(), failed], &site_failure_control(false)),
            SiteFailure::NetworkDown
        );
    }

    #[test]
    fn site_failure_round_counts_consecutive_block_failures() {
        let control = site_failure_control(true);
        let reset = site_failure_probe(false, None, 450, "tls");
        assert_eq!(
            classify_site_round(std::slice::from_ref(&reset), &control, 0),
            (SiteFailure::Degraded, 1)
        );
        assert_eq!(
            classify_site_round(std::slice::from_ref(&reset), &control, 1),
            (SiteFailure::Broken, 2)
        );

        let plain = site_failure_probe(true, Some(404), 180, "");
        assert_eq!(
            classify_site_round(&[plain], &control, 2),
            (SiteFailure::Inconclusive, 0)
        );
        assert_eq!(
            classify_site_round(&[reset], &site_failure_control(false), 1),
            (SiteFailure::NetworkDown, 1)
        );
    }

    #[test]
    fn site_failure_plain_http_errors_are_inconclusive() {
        let control = site_failure_control(true);
        for status in [403, 404, 500, 503] {
            let plain = site_failure_probe(true, Some(status), 180, "");
            assert_eq!(
                classify_site_failure(&[plain.clone(), plain], &control),
                SiteFailure::Inconclusive,
                "plain HTTP {status} must not trigger repair"
            );
        }
    }

    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn errors_and_partial_transfers_are_not_bandwidth_samples() {
        assert_eq!(speed_sample(404, 512, Some(512), false), None);
        assert_eq!(speed_sample(503, 512, None, false), None);
        assert_eq!(speed_sample(200, 512, None, true), None);
        assert_eq!(speed_sample(206, 512, Some(512), false), Some(512));
        assert!(detect_isp_block_body(503, b"Blocked via eais.rkn.gov.ru").is_some());
    }

    #[tokio::test]
    async fn http_status_is_diagnostic_and_missing_response_fails() {
        for code in [400, 401, 403, 404, 405, 421, 429, 451, 500, 503, 599, 0, 999] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0; 1024];
                assert!(sock.read(&mut buf).await.unwrap() > 0, "client closed before sending its request");
                if code != 0 {
                    let msg = format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n");
                    sock.write_all(msg.as_bytes()).await.unwrap();
                }
            });
            let url = format!("http://{addr}/");
            let res = probe_url("test", &url, 3000, None).await;
            server.await.unwrap();
            if code == 0 || code == 999 {
                assert!(!res.ok, "{res:?}");
            } else {
                assert!(res.ok && res.error.is_empty() && res.failure_stage.is_empty(), "{res:?}");
                assert_eq!(res.status, Some(code));
            }
        }
    }

    #[tokio::test]
    async fn local_http_204_probe_populates_timings() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp).await;
        });

        let url = format!("http://127.0.0.1:{}/generate_204", addr.port());
        let res = probe_url("test_svc", &url, 3000, None).await;
        server.await.unwrap();

        assert!(res.ok, "expected ok, got: {:?}", res);
        assert_eq!(res.status, Some(204));
        assert!(res.dns_ms.is_some());
        assert!(res.tcp_ms.is_some());
        assert!(res.tls_ms.is_none());
        assert!(res.ttfb_ms.is_some());
        assert!(res.failure_stage.is_empty());
    }

    #[tokio::test]
    async fn isp_redirect_302_warning_rt_ru_detected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/?id=123\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp).await;
        });

        let url = format!("http://127.0.0.1:{}/", addr.port());
        let res = probe_url("blocked_svc", &url, 3000, None).await;
        server.await.unwrap();

        assert!(!res.ok);
        assert_eq!(res.status, Some(302));
        assert_eq!(res.failure_stage, "isp_redirect");
        assert!(res.detail.contains("warning.rt.ru"), "detail: {}", res.detail);
    }

    #[tokio::test]
    async fn isp_block_body_detected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "<html><body>Blocked via eais.rkn.gov.ru / zapret-info</body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let url = format!("http://127.0.0.1:{}/", addr.port());
        let res = probe_url("blocked_body", &url, 3000, None).await;
        server.await.unwrap();

        assert!(!res.ok);
        assert_eq!(res.failure_stage, "isp_redirect");
    }

    #[tokio::test]
    async fn route_check_stun_uses_authenticated_mixed_listener() {
        assert!(route_check_proxy("http://scan:pass@127.0.0.1:1234").is_none());
        let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") else { return };
        let mut cfg = serde_json::json!({
            "log": {"level":"error"},
            "dns": {"servers":[{"type":"hosts","tag":"fixture",
                "predefined":{"stun.test":["127.0.0.1"]}}]},
            "inbounds":[],
            "outbounds":[{"type":"direct","tag":"direct","domain_resolver":"fixture"}],
            "route":{"rules":[
                {"domain":["stun.test"],"action":"route","outbound":"direct"},
                {"network":"udp","action":"reject"}
            ]}
        });
        let proxy = crate::combined::add_route_check_listener(&mut cfg).unwrap();
        let (addr, pass) = route_check_proxy(&proxy).unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let mut child = tokio::process::Command::new(bin)
            .args(["run", "-c", "stdin"]).stdin(std::process::Stdio::piped())
            .kill_on_drop(true).spawn().unwrap();
        child.stdin.take().unwrap().write_all(cfg.to_string().as_bytes()).await.unwrap();
        for _ in 0..100 {
            if TcpStream::connect(addr).await.is_ok() { break; }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let reply = tokio::spawn(async move {
            let mut data = [0; 64];
            let (n, src) = server.recv_from(&mut data).await.unwrap();
            assert_eq!(n, 20);
            data[0] = 1;
            server.send_to(&data[..n], src).await.unwrap();
        });
        let ok = stun_via_route_check(addr, pass, "stun.test", port).await;
        let _ = child.kill().await;
        assert!(ok);
        reply.await.unwrap();
    }

    #[tokio::test]
    async fn local_stun_mock_udp_responder_succeeds() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server_sock.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let (n, peer) = server_sock.recv_from(&mut req).await.unwrap();
            assert_eq!(n, 20);
            assert_eq!(&req[0..2], &[0x00, 0x01]);
            assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE);

            let mut resp = [0u8; 20];
            resp[0] = 0x01;
            resp[1] = 0x01; // Binding Success Response
            resp[2] = 0x00;
            resp[3] = 0x00;
            resp[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
            resp[8..20].copy_from_slice(&req[8..20]);
            server_sock.send_to(&resp, peer).await.unwrap();
        });

        let (ok, ms, msg) = probe_udp_stun("127.0.0.1", addr.port(), 2000).await;
        server.await.unwrap();

        assert!(ok, "expected STUN ok, got msg: {}", msg);
        assert!(ms.is_some());
        assert_eq!(msg, "STUN Binding OK");
    }

    #[test]
    fn https_downgrade_redirect_is_isp_redirect() {
        let det = detect_isp_redirect(
            302,
            Some("http://192.168.1.1/block"),
            "https://discord.com/app",
        );
        assert!(det.is_some());

        let same_site = detect_isp_redirect(
            301,
            Some("https://www.youtube.com/watch?v=1"),
            "https://youtube.com/",
        );
        assert!(same_site.is_none());
    }

    #[tokio::test]
    async fn probe_timeout_sets_timeout_failure_stage() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let url = format!("http://127.0.0.1:{}/slow", addr.port());
        let res = probe_url("slow_svc", &url, 150, None).await;

        assert!(!res.ok);
        assert_eq!(res.failure_stage, "timeout");
        assert!(res.tcp_ms.is_some());
    }

    #[tokio::test]
    async fn probe_services_parallel_runs_against_local_servers() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();

        let s1 = tokio::spawn(async move {
            let (mut sock, _) = l1.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
        let s2 = tokio::spawn(async move {
            let (mut sock, _) = l2.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        });

        let items = vec![
            ServiceCatalogItem {
                id: "svc1".into(),
                name: "Service 1".into(),
                checks: vec![format!("http://127.0.0.1:{}/", a1.port())],
                ..Default::default()
            },
            ServiceCatalogItem {
                id: "svc2".into(),
                name: "Service 2".into(),
                checks: vec![format!("http://127.0.0.1:{}/", a2.port())],
                ..Default::default()
            },
        ];

        let map = probe_services_parallel(&items, None).await;
        s1.await.unwrap();
        s2.await.unwrap();

        assert_eq!(map.len(), 2);
        assert!(map["svc1"][0].ok);
        assert!(map["svc2"][0].ok);
    }

    #[tokio::test]
    async fn prewarm_dns_cache_filters_bogons_and_scan_probe_uses_cache_and_skips_udp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDATA";
                let _ = sock.write_all(resp).await;
            }
        });

        let items = vec![ServiceCatalogItem {
            id: "discord".into(),
            name: "Discord".into(),
            checks: vec![format!("http://127.0.0.1:{}/gateway", addr.port())],
            supports_cdn: false,
            supports_udp: true,
            ..Default::default()
        }];

        // Bogon/loopback addresses must never be persisted by prewarm_dns_cache
        let prewarmed = prewarm_dns_cache(&items).await;
        assert!(
            !prewarmed.contains_key(&("127.0.0.1".to_string(), addr.port())),
            "prewarm_dns_cache must never cache non-public/bogon IPs"
        );

        // Explicit cache entry should be reused on lookup (even for a synthetic hostname)
        let mut cache: DnsCache = HashMap::new();
        cache.insert(("cached.local.test".to_string(), addr.port()), vec![addr]);

        let cached_items = vec![ServiceCatalogItem {
            id: "discord".into(),
            name: "Discord".into(),
            checks: vec![format!("http://cached.local.test:{}/gateway", addr.port())],
            supports_cdn: false,
            supports_udp: true,
            ..Default::default()
        }];

        let map = probe_services_for_scan(&cached_items, Some(&cache)).await;
        let checks = map.get("discord").expect("discord scan results");
        assert_eq!(checks.len(), 1);
        assert!(checks[0].ok, "cached host probe should succeed: {:?}", checks[0]);
        assert!(checks[0].udp_ok.is_none(), "scan probe must skip UDP STUN");

        // Lightweight CDN scan check works with cache and populates throughput
        let cdn_url = format!("http://cached.local.test:{}/hqdefault.jpg", addr.port());
        let cdn_res = probe_cdn_url_for_scan("youtube", &cdn_url, Some(&cache)).await;
        server.await.unwrap();
        assert!(cdn_res.ok, "scan CDN probe should succeed: {:?}", cdn_res);
        assert!(cdn_res.throughput_kbps.is_some());
    }

    #[tokio::test]
    async fn connect_tcp_staggered_falls_back_to_second_addr() {
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (_sock, _) = live_listener.accept().await.unwrap();
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let stream = connect_tcp_staggered(&[dead_addr, live_addr], deadline, HAPPY_EYEBALLS_DELAY_MS)
            .await
            .expect("should fall back to live second address");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn cdn_probe_accepts_headers_and_omits_throughput() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\npartial-bytes";
            let _ = sock.write_all(resp).await;
            let _ = sock.shutdown().await;
        });

        let url = format!("http://127.0.0.1:{}/video.bin", addr.port());
        let res = probe_cdn_url("youtube", &url, 2000, None).await;
        server.await.unwrap();

        assert!(res.ok, "CDN replied with valid headers: {:?}", res);
        assert!(res.throughput_kbps.is_none());
    }

    #[tokio::test]
    async fn cdn_probe_computes_honest_end_to_end_throughput() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            let body = vec![b'x'; 4096];
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        });

        let url = format!("http://127.0.0.1:{}/thumb.jpg", addr.port());
        let res = probe_cdn_url("youtube", &url, 2000, None).await;
        server.await.unwrap();

        assert!(res.ok, "expected ok: {:?}", res);
        assert!(res.ms >= 200, "ms should include delay: {}", res.ms);
        let kbps = res.throughput_kbps.expect("throughput populated");
        assert!(
            kbps <= 30,
            "4 KiB over >=250ms must report <=30 KB/s, got {} KB/s",
            kbps
        );
    }

    #[tokio::test]
    async fn stalled_body_after_headers_preserves_reachability() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        });

        let url = format!("http://127.0.0.1:{}/stall", addr.port());
        let res = probe_url("stall_svc", &url, 250, None).await;

        assert!(res.ok, "{res:?}");
        assert_eq!(res.status, Some(200));
    }

    #[test]
    fn parse_custom_endpoint_handles_domains_ipv4_ipv6_and_ports() {
        let dom = parse_custom_endpoint_address("youtube.com:443", None).unwrap();
        assert_eq!(dom.host, "youtube.com");
        assert_eq!(dom.port, 443);
        assert!(!dom.is_ip);

        let dom_default = parse_custom_endpoint_address("https://discord.gg/channels", None).unwrap();
        assert_eq!(dom_default.host, "discord.gg");
        assert_eq!(dom_default.port, 443);

        let dom_explicit_port = parse_custom_endpoint_address("play.example.net", Some(25565)).unwrap();
        assert_eq!(dom_explicit_port.host, "play.example.net");
        assert_eq!(dom_explicit_port.port, 25565);

        let ipv4 = parse_custom_endpoint_address("1.1.1.1:53", None).unwrap();
        assert_eq!(ipv4.host, "1.1.1.1");
        assert_eq!(ipv4.port, 53);
        assert!(ipv4.is_ip);

        let ipv6 = parse_custom_endpoint_address("[2606:4700:4700::1111]:443", None).unwrap();
        assert_eq!(ipv6.host, "2606:4700:4700::1111");
        assert_eq!(ipv6.port, 443);
        assert!(ipv6.is_ip);

        let cs = parse_custom_endpoint_address("connect 146.66.155.12:27015; password abc", None).unwrap();
        assert_eq!(cs.host, "146.66.155.12");
        assert_eq!(cs.port, 27015);
        assert!(cs.is_ip);
        assert!(cs.from_connect_cmd);
    }

    #[tokio::test]
    async fn custom_http_requires_a_reply_and_rejects_isp_blocks() {
        for (response, ok) in [
            ("", false),
            ("HTTP/1.1 404 Missing\r\n\r\n", true),
            ("HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/\r\n\r\n", false),
            ("HTTP/1.1 403 Forbidden\r\n\r\nBlocked via eais.rkn.gov.ru", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                assert!(sock.read(&mut [0; 1024]).await.unwrap() > 0, "client closed before sending its request");
                sock.write_all(response.as_bytes()).await.unwrap();
            });
            let result = probe_custom_endpoint(&format!("http://{addr}"), None).await.unwrap();
            server.await.unwrap();
            assert!(result.tcp_ok);
            assert_eq!(result.ok, ok, "{result:?}");
            if !ok { assert!(!result.failure_stage.is_empty()); }
        }
    }

    #[tokio::test]
    async fn probe_custom_endpoint_local_tcp_and_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        });

        let res = probe_custom_endpoint(&format!("http://127.0.0.1:{}", addr.port()), None)
            .await
            .unwrap();
        server.await.unwrap();

        assert!(res.ok, "expected ok: {:?}", res);
        assert_eq!(res.target_kind, "ip");
        assert_eq!(res.port, addr.port());
        assert!(res.tcp_ok);
        assert_eq!(res.http_status, Some(200));
        assert_eq!(res.resolved_ips, vec!["127.0.0.1".to_string()]);
    }

    #[test]
    fn parse_custom_endpoint_handles_cyrillic_without_panicking() {
        let _ = parse_custom_endpoint_address("пример.рф", None);
        let _ = parse_custom_endpoint_address("сервер:443", None);
    }
}
