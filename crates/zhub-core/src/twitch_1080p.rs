use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{TcpSocket, TcpStream};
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
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(4000);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(5000);
/// TLS handshakes to public SNI proxies are flaky when ZHub's own Zapret
/// desync touches the probe connection, so a single failed handshake must
/// not condemn an otherwise working proxy. TCP failures are not retried:
/// a dead candidate stays dead and retrying only stalls selection.
const TLS_PROBE_ATTEMPTS: usize = 3;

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
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_routable_public_ip(IpAddr::V4(v4));
            }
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
    let mut pending_block: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in content.split('\n') {
        let clean = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = clean.trim();
        if trimmed == HOSTS_BEGIN {
            if inside {
                kept.extend(pending_block.drain(..));
            }
            inside = true;
            pending_block.push(clean);
            continue;
        }
        if inside {
            if trimmed == HOSTS_END {
                pending_block.clear();
                inside = false;
            } else {
                pending_block.push(clean);
            }
            continue;
        }
        kept.push(clean);
    }
    if inside {
        kept.extend(pending_block);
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
    let mut pending_block: Vec<u8> = Vec::new();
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
            if skipping {
                out.extend_from_slice(&pending_block);
                pending_block.clear();
            }
            skipping = true;
            pending_block.extend_from_slice(line);
            pos = line_end;
            continue;
        }
        if skipping {
            if trimmed_end == end {
                pending_block.clear();
                skipping = false;
            } else {
                pending_block.extend_from_slice(line);
            }
            pos = line_end;
            continue;
        }
        out.extend_from_slice(line);
        pos = line_end;
    }
    if skipping {
        // Unclosed ZHub block (missing END marker): keep original bytes so unrelated
        // entries following the marker are never deleted.
        out.extend_from_slice(&pending_block);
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

fn map_hosts_io_err(path: &std::path::Path, err: std::io::Error) -> ZhubError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        ZhubError::Platform(format!(
            "Administrator/root privileges required to update {}",
            path.display()
        ))
    } else {
        ZhubError::Io(err)
    }
}

fn write_hosts_bytes_checked(path: &std::path::Path, next: &[u8], current: &[u8]) -> ZhubResult<bool> {
    if next == current {
        return Ok(false);
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ZhubError::Security(format!(
                "Refusing to overwrite symlinked hosts file: {}",
                path.display()
            )));
        }
    }
    let parent = path.parent().ok_or_else(|| {
        ZhubError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hosts path has no parent directory",
        ))
    })?;
    let orig_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let mut nonce = [0u8; 8];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut nonce);
    let tmp_path = parent.join(format!(".hosts.zhub.{}.tmp", hex::encode(nonce)));

    let write_res = (|| -> ZhubResult<()> {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mode = orig_perms.as_ref().map(|p| p.mode() & 0o777).unwrap_or(0o644);
            opts.mode(mode);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|err| map_hosts_io_err(path, err))?;
        file.write_all(next).map_err(|err| map_hosts_io_err(path, err))?;
        file.sync_all().map_err(|err| map_hosts_io_err(path, err))?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = orig_perms.as_ref().map(|p| p.mode() & 0o777).unwrap_or(0o644);
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        if let Some(perms) = orig_perms {
            let _ = fs::set_permissions(&tmp_path, perms);
        }
        let mut last_err = None;
        for attempt in 0..5 {
            match fs::rename(&tmp_path, path) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = Some(err);
                    if attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            }
        }
        let rename_err = last_err.unwrap_or_else(|| std::io::Error::other("rename failed"));
        // On Windows, AV or Dnscache can hold a handle on hosts preventing atomic rename
        // (ERROR_ACCESS_DENIED=5 / ERROR_SHARING_VIOLATION=32). Fall back to an in-place
        // write only after re-verifying that the target is not a symlink or reparse point.
        #[cfg(windows)]
        if rename_err.kind() == std::io::ErrorKind::PermissionDenied
            || matches!(rename_err.raw_os_error(), Some(5 | 32))
        {
            if let Ok(meta) = fs::symlink_metadata(path) {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(ZhubError::Security(format!(
                        "Refusing to overwrite symlinked or reparse-point hosts file: {}",
                        path.display()
                    )));
                }
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .map_err(|err| map_hosts_io_err(path, err))?;
            file.write_all(next).map_err(|err| map_hosts_io_err(path, err))?;
            file.sync_all().map_err(|err| map_hosts_io_err(path, err))?;
            let _ = fs::remove_file(&tmp_path);
            return Ok(());
        }
        Err(map_hosts_io_err(path, rename_err))
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res.map(|()| true)
}

fn check_hosts_markers(bytes: &[u8]) -> ZhubResult<()> {
    let mut open = false;
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        if line == HOSTS_BEGIN.as_bytes() {
            if open { break; }
            open = true;
        } else if line == HOSTS_END.as_bytes() {
            open = false;
        }
    }
    if open { return Err(ZhubError::Config("Unclosed ZHub block in hosts. File left unchanged.".into())); }
    Ok(())
}

pub fn write_hosts_for_domains(ip: IpAddr, domains: &[&str]) -> ZhubResult<()> {
    with_hosts_entry(&system_hosts_path(), ip, domains, || Ok(()))
}

pub(crate) fn with_hosts_entry<T>(
    path: &std::path::Path,
    ip: IpAddr,
    domains: &[&str],
    commit: impl FnOnce() -> ZhubResult<T>,
) -> ZhubResult<T> {
    if !is_routable_public_ip(ip) {
        return Err(ZhubError::validation(
            "twitch_sni_ip",
            format!("Refusing non-public IP address for hosts override: {ip}"),
        ));
    }
    let current = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(ZhubError::Io(err)),
    };
    check_hosts_markers(&current)?;
    let next = apply_managed_hosts_bytes(&current, ip, domains);
    commit_hosts_change(path, current, next, commit)
}

pub fn write_hosts_for_ip(ip: IpAddr) -> ZhubResult<()> {
    write_hosts_for_domains(ip, TWITCH_GEO_DOMAINS)
}

pub fn remove_hosts_entry() -> ZhubResult<()> {
    without_hosts_entry(&system_hosts_path(), || Ok(()))
}

/// Restore the original bytes if the associated settings cannot be saved.
/// Never replace edits another program made after the block was removed.
pub(crate) fn without_hosts_entry<T>(
    path: &std::path::Path,
    commit: impl FnOnce() -> ZhubResult<T>,
) -> ZhubResult<T> {
    let current = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return commit(),
        Err(err) => return Err(ZhubError::Io(err)),
    };
    let begin = HOSTS_BEGIN.as_bytes();
    if !current.windows(begin.len()).any(|w| w == begin) {
        return commit();
    }
    check_hosts_markers(&current)?;
    let next = strip_managed_hosts_bytes(&current);
    commit_hosts_change(path, current, next, commit)
}

fn commit_hosts_change<T>(
    path: &std::path::Path,
    current: Vec<u8>,
    next: Vec<u8>,
    commit: impl FnOnce() -> ZhubResult<T>,
) -> ZhubResult<T> {
    if !write_hosts_bytes_checked(path, &next, &current)? {
        return commit();
    }
    match commit() {
        Ok(value) => Ok(value),
        Err(error) => {
            if fs::read(path)? != next {
                return Err(ZhubError::Platform(format!("{error}; hosts changed during rollback")));
            }
            write_hosts_bytes_checked(path, &current, &next)?;
            Err(error)
        }
    }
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

fn tls_client_config() -> ClientConfig {
    crate::init_crypto_provider();
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(crate::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // Browsers always offer ALPN; some SNI proxies stall or reset
    // handshakes without it, which used to fail working candidates.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

fn build_tls_connector() -> TlsConnector {
    TlsConnector::from(Arc::new(tls_client_config()))
}

/// Connect to a candidate SNI proxy without letting ZHub's own Zapret
/// desync mangle the probe. On Linux the socket is marked with the desync
/// fwmark, which the nftables rules accept before queueing to NFQUEUE.
/// Marking needs privileges; when it fails (unprivileged GUI) the probe
/// simply proceeds unmarked instead of failing outright.
async fn connect_sni_candidate(ip: IpAddr) -> std::io::Result<TcpStream> {
    let socket = if ip.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    {
        let mark = crate::linux_fw::DEFAULT_DESYNC_FWMARK;
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            );
        }
    }
    socket.connect(SocketAddr::new(ip, 443)).await
}

async fn probe_single_sni(connector: &TlsConnector, ip: IpAddr, domain: &'static str) -> Result<u32, String> {
    let server_name = ServerName::try_from(domain)
        .map_err(|_| format!("invalid SNI domain: {domain}"))?;
    let mut last_err = String::new();
    for attempt in 0..TLS_PROBE_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(250 * attempt as u64)).await;
        }
        let started = Instant::now();
        let tcp = match tokio::time::timeout(TCP_CONNECT_TIMEOUT, connect_sni_candidate(ip)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(e)) => return Err(format!("{domain}: TCP error ({e})" )),
            Err(_) => return Err(format!("{domain}: TCP timeout")),
        };
        match tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            connector.connect(server_name.clone(), tcp),
        )
        .await
        {
            Ok(Ok(_)) => {
                return Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32);
            }
            Ok(Err(e)) => last_err = format!("{domain}: TLS verification failed ({e})"),
            Err(_) => last_err = format!("{domain}: TLS timeout"),
        }
    }
    Err(last_err)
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
                // A TCP-level failure means the candidate itself is dead;
                // probing the remaining domains only multiplies timeouts.
                let tcp_dead = e.contains(": TCP ");
                errs.push(e);
                if tcp_dead {
                    break;
                }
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

fn format_probe_failures(failures: &[TwitchSniProbeResult]) -> String {
    failures
        .iter()
        .take(6)
        .map(|res| format!("{} ({}): {}", res.ip, res.region, res.detail))
        .collect::<Vec<_>>()
        .join("; ")
}

async fn probe_candidates_for_domains(
    candidates: Vec<(IpAddr, String)>,
    domains: Vec<&'static str>,
) -> (Option<TwitchSniProbeResult>, Vec<TwitchSniProbeResult>) {
    if candidates.is_empty() {
        return (None, Vec::new());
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
    let mut failures: Vec<TwitchSniProbeResult> = Vec::new();
    for handle in handles {
        let Ok(Some(res)) = handle.await else {
            continue;
        };
        if !res.ok {
            failures.push(res);
            continue;
        }
        match &best {
            None => best = Some(res),
            Some(cur) if res.ms < cur.ms => best = Some(res),
            _ => {}
        }
    }
    (best, failures)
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

    let (best, mut failures) =
        probe_candidates_for_domains(builtins, check_domains.clone()).await;
    if let Some(best) = best {
        return Ok(best);
    }

    let remote = fetch_remote_candidates(&tried).await;
    let (best, remote_failures) = probe_candidates_for_domains(remote, check_domains).await;
    if let Some(best) = best {
        return Ok(best);
    }
    failures.extend(remote_failures);

    // Name the per-candidate failures: a bare "no working proxy" hid
    // whether candidates were dead, blocked, or failed TLS verification.
    Err(ZhubError::Network(format!(
        "No working SNI proxy passed TLS verification for selected domains: {}",
        format_probe_failures(&failures)
    )))
}

pub async fn find_best_sni_proxy(custom_ip: Option<&str>) -> ZhubResult<TwitchSniProbeResult> {
    find_best_sni_proxy_for_domains(custom_ip, TWITCH_GEO_DOMAINS).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_game_reset_restores_hosts_unless_edited() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("hosts");
        let body = format!("127.0.0.1 localhost\n{HOSTS_BEGIN}\n192.0.2.1 example.org\n{HOSTS_END}\n");
        fs::write(&path, &body).unwrap();
        for edit in [false, true] {
            let result: ZhubResult<()> = without_hosts_entry(&path, || {
                assert!(!fs::read_to_string(&path).unwrap().contains(HOSTS_BEGIN));
                if edit {
                    fs::write(&path, "other edit")?;
                }
                Err(ZhubError::Config("settings locked".into()))
            });
            assert!(result.is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), if edit { "other edit" } else { &body });
        }
    }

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
    fn sni_probe_offers_browser_alpn_and_reports_candidate_failures() {
        assert_eq!(
            tls_client_config().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let failures = vec![TwitchSniProbeResult {
            ip: "192.0.2.1".to_string(),
            region: "EU".to_string(),
            ok: false,
            usher_ok: false,
            gql_ok: true,
            ms: 0,
            detail: "usher.ttvnw.net: TLS timeout".to_string(),
        }];
        assert_eq!(
            format_probe_failures(&failures),
            "192.0.2.1 (EU): usher.ttvnw.net: TLS timeout"
        );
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
        assert!(parse_sni_ip("::ffff:127.0.0.1").is_err());
        assert!(parse_sni_ip("::ffff:192.168.1.1").is_err());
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

    #[test]
    fn strip_managed_hosts_preserves_entries_when_end_marker_missing() {
        let corrupted = format!(
            "127.0.0.1 localhost\n{HOSTS_BEGIN}\n143.20.64.192 usher.ttvnw.net\n10.0.0.5 internal.corp\n"
        );
        assert_eq!(strip_managed_hosts_block(&corrupted), corrupted);
        assert_eq!(strip_managed_hosts_bytes(corrupted.as_bytes()), corrupted.as_bytes());
    }
}
