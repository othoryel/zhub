use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use crate::error::{ZhubError, ZhubResult};
use crate::types::TwitchSniProbeResult;

pub const TWITCH_GEO_DOMAINS: &[&str] = &["usher.ttvnw.net", "gql.twitch.tv"];
pub const TWITCH_DOMAIN_RULE_SOURCE: &str = "twitch_1080p";

pub const GEO_BUNDLE_TWITCH: &str = "twitch_1080p";
pub const GEO_BUNDLE_AI: &str = "ai_bundle";
pub const GEO_BUNDLE_SPOTIFY: &str = "spotify_geo";
pub const GEO_BUNDLE_XBOX: &str = "xbox_geo";

const AI_GEO_DOMAINS: &[&str] = &[
    "chatgpt.com",
    "api.openai.com",
    "auth.openai.com",
    "platform.openai.com",
    "cdn.oaistatic.com",
    "sora.chatgpt.com",
    "claude.ai",
    "api.anthropic.com",
    "console.anthropic.com",
    "gemini.google.com",
    "grok.com",
    "accounts.x.ai",
    "assets.grok.com",
    "copilot.microsoft.com",
    "deepl.com",
    "www.deepl.com",
    "api-free.deepl.com",
    "elevenlabs.io",
    "api.elevenlabs.io",
];

const SPOTIFY_GEO_DOMAINS: &[&str] = &[
    "spotify.com",
    "www.spotify.com",
    "open.spotify.com",
    "accounts.spotify.com",
    "login5.spotify.com",
    "api.spotify.com",
    "api-partner.spotify.com",
    "spclient.wg.spotify.com",
    "gew1-spclient.spotify.com",
    "apresolve.spotify.com",
    "xpui.app.spotify.com",
];

const XBOX_GEO_DOMAINS: &[&str] = &[
    "xsts.auth.xboxlive.com",
    "xgpuwebf2p.gssv-play-prod.xboxlive.com",
    "xgpuweb.gssv-play-prod.xboxlive.com",
];

/// Deduplicates valid geo-bypass bundle IDs without forcing `twitch_1080p` when empty.
pub fn sanitize_geo_bundles(bundles: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in bundles {
        let id = raw.trim().to_ascii_lowercase();
        if matches!(
            id.as_str(),
            GEO_BUNDLE_TWITCH | GEO_BUNDLE_AI | GEO_BUNDLE_SPOTIFY | GEO_BUNDLE_XBOX
        ) && seen.insert(id.clone())
        {
            out.push(id);
        }
    }
    out
}

pub fn normalize_geo_bundles(bundles: &[String]) -> Vec<String> {
    let mut out = sanitize_geo_bundles(bundles);
    if out.is_empty() {
        out.push(GEO_BUNDLE_TWITCH.to_string());
    }
    out
}

pub fn domains_for_geo_bundles(bundles: &[String]) -> Vec<&'static str> {
    let norm = sanitize_geo_bundles(bundles);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for b in norm {
        let list: &[&'static str] = match b.as_str() {
            GEO_BUNDLE_TWITCH => TWITCH_GEO_DOMAINS,
            GEO_BUNDLE_AI => AI_GEO_DOMAINS,
            GEO_BUNDLE_SPOTIFY => SPOTIFY_GEO_DOMAINS,
            GEO_BUNDLE_XBOX => XBOX_GEO_DOMAINS,
            _ => continue,
        };
        for d in list {
            if seen.insert(*d) {
                out.push(*d);
            }
        }
    }
    out
}

pub fn probe_targets_for_geo_bundles(bundles: &[String]) -> Vec<&'static str> {
    let norm = sanitize_geo_bundles(bundles);
    let mut targets = Vec::new();
    for b in norm {
        match b.as_str() {
            GEO_BUNDLE_TWITCH => {
                targets.push("usher.ttvnw.net");
                targets.push("gql.twitch.tv");
            }
            GEO_BUNDLE_AI => targets.push("chatgpt.com"),
            GEO_BUNDLE_SPOTIFY => targets.push("api.spotify.com"),
            GEO_BUNDLE_XBOX => targets.push("xsts.auth.xboxlive.com"),
            _ => {}
        }
    }
    if targets.is_empty() {
        targets.extend_from_slice(TWITCH_GEO_DOMAINS);
    }
    targets
}

const HOSTS_BEGIN: &str = "# BEGIN ZHUB TWITCH 1080P";
const HOSTS_END: &str = "# END ZHUB TWITCH 1080P";

const BUILTIN_SNI_PROXIES: &[(&str, &str)] = &[
    ("143.20.64.192", "EU"),
    ("31.25.239.132", "EU"),
    ("192.255.159.240", "US"),
    ("192.255.159.241", "US"),
    ("107.175.76.134", "US"),
    ("192.3.233.253", "US"),
];

const GEOHIDE_REMOTE_SOURCES: &[(&str, &str)] = &[
    (
        "https://raw.githubusercontent.com/StressOzz/Zapret-Manager/main/files/GeoHide_hosts_EU",
        "EU",
    ),
    (
        "https://raw.githubusercontent.com/StressOzz/Zapret-Manager/main/files/GeoHide_hosts_US",
        "US",
    ),
];

const MAX_REMOTE_HOSTS_BYTES: usize = 512 * 1024;
const MAX_REMOTE_CANDIDATES: usize = 16;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(3000);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

fn is_routable_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !is_v4_cgnat(v4)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_v6_ula_or_link_local(v6)
        }
    }
}

fn is_v4_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn is_v6_ula_or_link_local(v6: Ipv6Addr) -> bool {
    let s = v6.segments()[0];
    (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
}

pub fn parse_sni_ip(raw: &str) -> ZhubResult<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("twitch_sni_ip", "IP address is empty"));
    }
    let ip: IpAddr = trimmed.parse().map_err(|_| {
        ZhubError::validation(
            "twitch_sni_ip",
            format!("Invalid IP address: {trimmed}"),
        )
    })?;
    if !is_routable_public_ip(ip) {
        return Err(ZhubError::validation(
            "twitch_sni_ip",
            format!("Refusing non-public IP address for SNI proxy: {ip}"),
        ));
    }
    Ok(ip)
}

pub fn system_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("drivers").join("etc").join("hosts"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub fn strip_managed_hosts_block(content: &str) -> String {
    let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_nl = content.ends_with('\n');
    let mut kept: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in content.split('\n') {
        let clean = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = clean.trim();
        if trimmed == HOSTS_BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if trimmed == HOSTS_END {
                inside = false;
            }
            continue;
        }
        kept.push(clean);
    }
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    if kept.is_empty() {
        return String::new();
    }
    let mut out = kept.join(eol);
    if had_trailing_nl {
        out.push_str(eol);
    }
    out
}

pub fn apply_managed_hosts_domains(content: &str, ip: IpAddr, domains: &[&str]) -> String {
    let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let base = strip_managed_hosts_block(content);
    let mut out = base;
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(eol);
    }
    out.push_str(HOSTS_BEGIN);
    out.push_str(eol);
    for domain in domains {
        out.push_str(&format!("{ip} {domain}{eol}"));
    }
    out.push_str(HOSTS_END);
    out.push_str(eol);
    out
}

pub fn apply_managed_hosts_block(content: &str, ip: IpAddr) -> String {
    apply_managed_hosts_domains(content, ip, TWITCH_GEO_DOMAINS)
}

pub fn parse_twitch_ips_from_hosts_text(text: &str) -> Vec<IpAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let has_twitch_domain = parts.any(|host| {
            TWITCH_GEO_DOMAINS
                .iter()
                .any(|d| host.eq_ignore_ascii_case(d))
        });
        if !has_twitch_domain {
            continue;
        }
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if is_routable_public_ip(ip) && seen.insert(ip) {
            out.push(ip);
            if out.len() >= MAX_REMOTE_CANDIDATES {
                break;
            }
        }
    }
    out
}

fn strip_managed_hosts_bytes(current: &[u8]) -> Vec<u8> {
    let begin = HOSTS_BEGIN.as_bytes();
    let end = HOSTS_END.as_bytes();
    let mut out = Vec::with_capacity(current.len());
    let mut skipping = false;
    let mut pos = 0usize;
    while pos < current.len() {
        let nl = current[pos..].iter().position(|&b| b == b'\n');
        let line_end = match nl {
            Some(off) => pos + off + 1,
            None => current.len(),
        };
        let line = &current[pos..line_end];
        let trimmed = line
            .iter()
            .copied()
            .skip_while(|b| b.is_ascii_whitespace())
            .collect::<Vec<u8>>();
        let trimmed_end = trimmed
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map(|i| &trimmed[..=i])
            .unwrap_or(&[]);
        if trimmed_end == begin {
            skipping = true;
            pos = line_end;
            continue;
        }
        if skipping {
            if trimmed_end == end {
                skipping = false;
            }
            pos = line_end;
            continue;
        }
        out.extend_from_slice(line);
        pos = line_end;
    }
    out
}

fn apply_managed_hosts_bytes(current: &[u8], ip: IpAddr, domains: &[&str]) -> Vec<u8> {
    let mut out = strip_managed_hosts_bytes(current);
    if domains.is_empty() {
        return out;
    }
    let use_crlf = current.windows(2).any(|w| w == b"\r\n");
    let nl: &[u8] = if use_crlf { b"\r\n" } else { b"\n" };
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend_from_slice(nl);
    }
    out.extend_from_slice(HOSTS_BEGIN.as_bytes());
    out.extend_from_slice(nl);
    for domain in domains {
        out.extend_from_slice(format!("{ip} {domain}").as_bytes());
        out.extend_from_slice(nl);
    }
    out.extend_from_slice(HOSTS_END.as_bytes());
    out.extend_from_slice(nl);
    out
}

fn write_hosts_bytes_checked(next: &[u8], current: &[u8]) -> ZhubResult<bool> {
    if next == current {
        return Ok(false);
    }
    let path = system_hosts_path();
    fs::write(&path, next).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            ZhubError::Platform(format!(
                "Administrator/root privileges required to update {}",
                path.display()
            ))
        } else {
            ZhubError::Io(err)
        }
    })?;
    Ok(true)
}

pub fn write_hosts_for_domains(ip: IpAddr, domains: &[&str]) -> ZhubResult<()> {
    if !is_routable_public_ip(ip) {
        return Err(ZhubError::validation(
            "twitch_sni_ip",
            format!("Refusing non-public IP address for hosts override: {ip}"),
        ));
    }
    let path = system_hosts_path();
    let current = match fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(ZhubError::Io(err)),
    };
    let next = apply_managed_hosts_bytes(&current, ip, domains);
    let _ = write_hosts_bytes_checked(&next, &current)?;
    Ok(())
}

pub fn write_hosts_for_ip(ip: IpAddr) -> ZhubResult<()> {
    write_hosts_for_domains(ip, TWITCH_GEO_DOMAINS)
}

pub fn remove_hosts_entry() -> ZhubResult<()> {
    let path = system_hosts_path();
    let current = match fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ZhubError::Io(err)),
    };
    let begin = HOSTS_BEGIN.as_bytes();
    if !current.windows(begin.len()).any(|w| w == begin) {
        return Ok(());
    }
    let next = strip_managed_hosts_bytes(&current);
    let _ = write_hosts_bytes_checked(&next, &current)?;
    Ok(())
}

pub async fn flush_dns_cache_async() {
    let _ = tokio::task::spawn_blocking(flush_dns_cache).await;
}

pub fn flush_dns_cache() {
    #[cfg(windows)]
    {
        let ipconfig = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("ipconfig.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\ipconfig.exe"));
        let _ = Command::new(ipconfig)
            .arg("/flushdns")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("resolvectl")
            .arg("flush-caches")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn build_tls_connector() -> TlsConnector {
    crate::init_crypto_provider();
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn probe_single_sni(connector: &TlsConnector, ip: IpAddr, domain: &'static str) -> Result<u32, String> {
    let addr = SocketAddr::new(ip, 443);
    let server_name = ServerName::try_from(domain)
        .map_err(|_| format!("invalid SNI domain: {domain}"))?;
    let started = Instant::now();
    let tcp = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("{domain}: TCP timeout"))?
        .map_err(|e| format!("{domain}: TCP error ({e})"))?;
    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| format!("{domain}: TLS timeout"))?
        .map_err(|e| format!("{domain}: TLS verification failed ({e})"))?;
    Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

pub async fn probe_sni_proxy_for_domains(
    ip: IpAddr,
    region: &str,
    domains: &[&'static str],
) -> TwitchSniProbeResult {
    let connector = build_tls_connector();
    let check_domains: Vec<&'static str> = if domains.is_empty() {
        TWITCH_GEO_DOMAINS.to_vec()
    } else {
        domains.to_vec()
    };
    let mut usher_ok = true;
    let mut gql_ok = true;
    let mut ok = true;
    let mut max_ms = 0u32;
    let mut errs = Vec::new();
    for domain in check_domains {
        match probe_single_sni(&connector, ip, domain).await {
            Ok(ms) => {
                max_ms = max_ms.max(ms);
            }
            Err(e) => {
                ok = false;
                if domain == "usher.ttvnw.net" {
                    usher_ok = false;
                } else if domain == "gql.twitch.tv" {
                    gql_ok = false;
                }
                errs.push(e);
            }
        }
    }
    let detail = if ok {
        format!("TLS verified ({max_ms} ms)")
    } else {
        errs.join("; ")
    };
    TwitchSniProbeResult {
        ip: ip.to_string(),
        region: region.to_string(),
        ok,
        usher_ok,
        gql_ok,
        ms: if ok { max_ms } else { 0 },
        detail,
    }
}

pub async fn probe_sni_proxy(ip: IpAddr, region: &str) -> TwitchSniProbeResult {
    probe_sni_proxy_for_domains(ip, region, TWITCH_GEO_DOMAINS).await
}

async fn probe_candidates_for_domains(
    candidates: Vec<(IpAddr, String)>,
    domains: Vec<&'static str>,
) -> Option<TwitchSniProbeResult> {
    if candidates.is_empty() {
        return None;
    }
    let sem = Arc::new(Semaphore::new(6));
    let mut handles = Vec::with_capacity(candidates.len());
    for (ip, region) in candidates {
        let sem = sem.clone();
        let doms = domains.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            Some(probe_sni_proxy_for_domains(ip, &region, &doms).await)
        }));
    }
    let mut best: Option<TwitchSniProbeResult> = None;
    for handle in handles {
        let Ok(Some(res)) = handle.await else {
            continue;
        };
        if !res.ok {
            continue;
        }
        match &best {
            None => best = Some(res),
            Some(cur) if res.ms < cur.ms => best = Some(res),
            _ => {}
        }
    }
    best
}

async fn fetch_remote_candidates(already_tried: &HashSet<IpAddr>) -> Vec<(IpAddr, String)> {
    let Ok(client) = crate::updater::build_github_client(10) else {
        return Vec::new();
    };
    let mut seen = already_tried.clone();
    let mut out = Vec::new();
    for (url, region) in GEOHIDE_REMOTE_SOURCES {
        let Ok(resp) = client.get(*url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(bytes) =
            crate::updater::read_bounded_bytes(resp, MAX_REMOTE_HOSTS_BYTES, "GeoHide hosts").await
        else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        for ip in parse_twitch_ips_from_hosts_text(&text) {
            if seen.insert(ip) {
                out.push((ip, (*region).to_string()));
            }
        }
    }
    out
}

pub async fn find_best_sni_proxy_for_domains(
    custom_ip: Option<&str>,
    domains: &[&'static str],
) -> ZhubResult<TwitchSniProbeResult> {
    let check_domains: Vec<&'static str> = if domains.is_empty() {
        TWITCH_GEO_DOMAINS.to_vec()
    } else {
        domains.to_vec()
    };
    if let Some(raw) = custom_ip.map(str::trim).filter(|s| !s.is_empty()) {
        let ip = parse_sni_ip(raw)?;
        let res = probe_sni_proxy_for_domains(ip, "CUSTOM", &check_domains).await;
        if res.ok {
            return Ok(res);
        }
        return Err(ZhubError::Network(format!(
            "SNI proxy {ip} failed TLS verification: {}",
            res.detail
        )));
    }

    let mut tried = HashSet::new();
    let builtins: Vec<(IpAddr, String)> = BUILTIN_SNI_PROXIES
        .iter()
        .filter_map(|(ip_s, region)| {
            let ip: IpAddr = ip_s.parse().ok()?;
            tried.insert(ip);
            Some((ip, (*region).to_string()))
        })
        .collect();

    if let Some(best) = probe_candidates_for_domains(builtins, check_domains.clone()).await {
        return Ok(best);
    }

    let remote = fetch_remote_candidates(&tried).await;
    if let Some(best) = probe_candidates_for_domains(remote, check_domains).await {
        return Ok(best);
    }

    Err(ZhubError::Network(
        "No working SNI proxy passed TLS verification for selected domains".to_string(),
    ))
}

pub async fn find_best_sni_proxy(custom_ip: Option<&str>) -> ZhubResult<TwitchSniProbeResult> {
    find_best_sni_proxy_for_domains(custom_ip, TWITCH_GEO_DOMAINS).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_byte_patching_preserves_non_utf8_cp1251_lines() {
        // "# Привет\n127.0.0.1 localhost\n" in Windows-1251
        let raw: Vec<u8> = vec![
            b'#', b' ', 0xcf, 0xf0, 0xe8, 0xe2, 0xe5, 0xf2, b'\n',
            b'1', b'2', b'7', b'.', b'0', b'.', b'0', b'.', b'1', b' ',
            b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', b'\n',
        ];
        let ip: IpAddr = "143.20.64.192".parse().unwrap();
        let patched = apply_managed_hosts_bytes(&raw, ip, TWITCH_GEO_DOMAINS);
        assert!(patched.starts_with(&raw));
        let restored = strip_managed_hosts_bytes(&patched);
        assert_eq!(restored, raw);
    }

    #[test]
    fn sanitize_geo_bundles_allows_empty_and_disabling_twitch() {
        assert!(sanitize_geo_bundles(&[]).is_empty());
        assert_eq!(
            sanitize_geo_bundles(&["ai_bundle".to_string()]),
            vec!["ai_bundle".to_string()]
        );
        assert!(domains_for_geo_bundles(&[]).is_empty());
    }

    #[test]
    fn hosts_block_preserves_user_lines_and_line_endings() {
        let lf = "127.0.0.1 localhost\n10.0.0.5 mybox.local\n";
        let ip: IpAddr = "143.20.64.192".parse().unwrap();
        let applied = apply_managed_hosts_block(lf, ip);
        assert!(applied.contains("127.0.0.1 localhost\n"));
        assert!(applied.contains("10.0.0.5 mybox.local\n"));
        assert!(applied.contains("143.20.64.192 usher.ttvnw.net\n"));
        assert!(applied.contains("143.20.64.192 gql.twitch.tv\n"));
        assert!(!applied.contains("\r\n"));

        // Idempotent replace with another IP
        let ip2: IpAddr = "31.25.239.132".parse().unwrap();
        let replaced = apply_managed_hosts_block(&applied, ip2);
        assert_eq!(replaced.matches(HOSTS_BEGIN).count(), 1);
        assert!(!replaced.contains("143.20.64.192"));
        assert!(replaced.contains("31.25.239.132 usher.ttvnw.net\n"));

        let stripped = strip_managed_hosts_block(&replaced);
        assert_eq!(stripped, lf);

        // CRLF preservation
        let crlf = "127.0.0.1 localhost\r\n";
        let applied_crlf = apply_managed_hosts_block(crlf, ip);
        assert!(applied_crlf.contains("143.20.64.192 usher.ttvnw.net\r\n"));
        assert_eq!(strip_managed_hosts_block(&applied_crlf), crlf);
    }

    #[test]
    fn parse_sni_ip_accepts_public_and_rejects_local() {
        assert!(parse_sni_ip("143.20.64.192").is_ok());
        assert!(parse_sni_ip(" 31.25.239.132 ").is_ok());
        assert!(parse_sni_ip("2606:4700:4700::1111").is_ok());
        assert!(parse_sni_ip("").is_err());
        assert!(parse_sni_ip("127.0.0.1").is_err());
        assert!(parse_sni_ip("0.0.0.0").is_err());
        assert!(parse_sni_ip("192.168.1.1").is_err());
        assert!(parse_sni_ip("10.0.0.1").is_err());
        assert!(parse_sni_ip("100.64.0.1").is_err());
        assert!(parse_sni_ip("usher.ttvnw.net").is_err());
    }

    #[test]
    fn parse_twitch_ips_from_geohide_hosts_filters_correctly() {
        let sample = r#"
# Twitch
143.20.64.192 gql.twitch.tv
143.20.64.192 usher.ttvnw.net
31.25.239.132 usher.ttvnw.net # EU
127.0.0.1 usher.ttvnw.net
192.168.0.10 gql.twitch.tv
1.2.3.4 example.com
"#;
        let parsed = parse_twitch_ips_from_hosts_text(sample);
        assert_eq!(
            parsed,
            vec![
                "143.20.64.192".parse::<IpAddr>().unwrap(),
                "31.25.239.132".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn geo_bundles_expand_and_write_hosts_cleanly() {
        let bundles = vec![
            "twitch_1080p".to_string(),
            "ai_bundle".to_string(),
            "unknown_ignored".to_string(),
            "twitch_1080p".to_string(),
        ];
        let domains = domains_for_geo_bundles(&bundles);
        assert!(domains.contains(&"usher.ttvnw.net"));
        assert!(domains.contains(&"chatgpt.com"));
        assert!(domains.contains(&"claude.ai"));
        assert!(!domains.contains(&"spotify.com"));

        let ip: IpAddr = "143.20.64.192".parse().unwrap();
        let written = apply_managed_hosts_domains("127.0.0.1 localhost\n", ip, &domains);
        assert!(written.contains("143.20.64.192 chatgpt.com\n"));
        assert!(written.contains("143.20.64.192 usher.ttvnw.net\n"));
        assert_eq!(strip_managed_hosts_block(&written), "127.0.0.1 localhost\n");
    }
}
