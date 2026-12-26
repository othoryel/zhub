use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{KeyIvInit, StreamCipher};
use base64::Engine as _;
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
    ReadHalf, WriteHalf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::error::{ZhubError, ZhubResult};
use crate::types::{Tele2DriveStatus, TgProxySettings, TgProxyStatus, TgProxyTestReport};

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xEF, 0xEF, 0xEF, 0xEF];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xEE, 0xEE, 0xEE, 0xEE];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xDD, 0xDD, 0xDD, 0xDD];

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_MTPROTO_PACKET_BYTES: usize = 16 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const IO_BUF_SIZE: usize = 64 * 1024;

/// Built-in protocol & CF proxy domain baseline version synced with `Flowseal/tg-ws-proxy`.
pub const TG_PROXY_BUILTIN_VERSION: &str = "1.12.0";

/// Encoded built-in CF proxy domains from `Flowseal/tg-ws-proxy` v1.12.0.
const CFPROXY_ENC: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

static TG_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

#[allow(deprecated)]
fn tg_tls_connector() -> &'static TlsConnector {
    TG_TLS_CONNECTOR.get_or_init(|| {
        crate::init_crypto_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("valid default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(config))
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn elapsed_ms(since: Instant) -> u32 {
    since.elapsed().as_millis().min(u32::MAX as u128) as u32
}

/// Decodes an obfuscated `Flowseal/tg-ws-proxy` CF proxy domain entry.
pub fn decode_cf_domain(encoded: &str) -> String {
    if !encoded.ends_with(".com") {
        return encoded.to_string();
    }
    let stem = &encoded[..encoded.len() - 4];
    let shift = stem.bytes().filter(|b| b.is_ascii_alphabetic()).count() as i32;
    let mut out = String::with_capacity(stem.len() + 6);
    for ch in stem.chars() {
        if ch.is_ascii_lowercase() {
            let v = ((ch as i32 - 'a' as i32 - shift).rem_euclid(26)) as u8 + b'a';
            out.push(v as char);
        } else if ch.is_ascii_uppercase() {
            let v = ((ch as i32 - 'A' as i32 - shift).rem_euclid(26)) as u8 + b'A';
            out.push(v as char);
        } else {
            out.push(ch);
        }
    }
    out.push_str(".co.uk");
    out
}

/// Returns the decoded built-in CF proxy domains from `Flowseal/tg-ws-proxy`.
pub fn default_cf_domains() -> Vec<String> {
    CFPROXY_ENC.iter().map(|s| decode_cf_domain(s)).collect()
}

pub fn generate_secret_hex() -> String {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

pub fn validate_and_normalize_secret(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = if trimmed.len() == 34 && trimmed.starts_with("dd") {
        &trimmed[2..]
    } else {
        trimmed.as_str()
    };
    if stripped.len() != 32 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ZhubError::validation(
            "secret",
            "TG proxy secret must be exactly 32 hexadecimal characters",
        ));
    }
    Ok(stripped.to_string())
}

pub fn validate_bind_host(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("host", "Bind host cannot be empty"));
    }
    let ip: IpAddr = trimmed.parse().map_err(|_| {
        ZhubError::validation(
            "host",
            format!("Bind host must be a valid IP address (e.g. 127.0.0.1 or 0.0.0.0): {trimmed:?}"),
        )
    })?;
    Ok(ip.to_string())
}

const TELE2DRIVE_MARKER: &str = ".zhub-owned";

fn tele2drive_status(
    state: &str,
    config_path: &Path,
    listener_ok: bool,
    detail: impl Into<String>,
) -> Tele2DriveStatus {
    Tele2DriveStatus {
        state: state.to_string(),
        config_path: config_path.display().to_string(),
        listener_ok,
        detail: detail.into(),
    }
}

fn path_entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn tele2drive_marker_is_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_file())
        .unwrap_or(false)
}

fn tele2drive_paths(config_root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        config_root.join("TgWsProxy").join("config.json"),
        config_root.join("tg-ws-proxy").join("config.json"),
        config_root.join("tg-ws-proxy").join(TELE2DRIVE_MARKER),
    )
}

fn remove_owned_tele2drive_files(config_path: &Path, marker_path: &Path) {
    if tele2drive_marker_is_file(marker_path) {
        let _ = std::fs::remove_file(config_path);
        let _ = std::fs::remove_file(marker_path);
    }
}

pub fn tele2drive_config_root(data: &Path) -> Option<PathBuf> {
    let root = data.join("bridge");
    if let Some(old) = dirs::config_dir() {
        let (_, config, marker) = tele2drive_paths(&old);
        let dir = old.join("tg-ws-proxy");
        if !root.join("tg-ws-proxy").exists() && tele2drive_marker_is_file(&marker)
            && dir.symlink_metadata().is_ok_and(|m| m.is_dir() && !m.is_symlink())
            && dir.read_dir().is_ok_and(|mut entries| entries.all(|e| e.is_ok_and(|e| {
                (e.path() == config || e.path() == marker) && e.file_type().is_ok_and(|t| t.is_file())
            })))
        {
            let _ = std::fs::create_dir_all(&root)
                .and_then(|_| std::fs::rename(dir, root.join("tg-ws-proxy")));
        }
    }
    Some(root)
}

fn publish_tele2drive_config_internal(
    config_root: &Path,
    host: &str,
    port: u16,
    secret: &str,
    listener_ok: bool,
) -> ZhubResult<Tele2DriveStatus> {
    let (foreign_path, config_path, marker_path) = tele2drive_paths(config_root);
    if path_entry_exists(&foreign_path) {
        remove_owned_tele2drive_files(&config_path, &marker_path);
        return Ok(tele2drive_status(
            "conflict",
            &foreign_path,
            false,
            "A foreign TgWsProxy config already exists; ZHub will not overwrite it",
        ));
    }
    if path_entry_exists(&config_path) && !tele2drive_marker_is_file(&marker_path) {
        return Ok(tele2drive_status(
            "conflict",
            &config_path,
            false,
            "A foreign tg-ws-proxy config already exists; ZHub will not overwrite it",
        ));
    }
    let content = match tele2drive_publish_content(host, port, secret) {
        Ok(content) => content,
        Err(detail) => {
            remove_owned_tele2drive_files(&config_path, &marker_path);
            return Ok(tele2drive_status("error", &config_path, false, detail));
        }
    };
    let dir = config_path.parent().unwrap_or(config_root).to_path_buf();
    #[cfg(unix)]
    let dir_existed = dir.is_dir();
    let marker_existed = tele2drive_marker_is_file(&marker_path);
    std::fs::create_dir_all(&dir)?;
    if !marker_existed {
        crate::platform::atomic_write_bytes(&marker_path, b"zhub\n", true)?;
    }
    let existing = std::fs::read_to_string(&config_path).ok();
    if existing.as_deref() != Some(content.as_str()) {
        crate::platform::atomic_write_bytes(&config_path, content.as_bytes(), true)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))?;
        if !dir_existed || marker_existed {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(tele2drive_status(
        "published",
        &config_path,
        listener_ok,
        if listener_ok {
            "Tele2Drive config published and tg-ws-proxy is listening"
        } else {
            "Tele2Drive config published; tg-ws-proxy is not listening yet"
        },
    ))
}

pub fn publish_tele2drive_config(
    config_root: &Path,
    host: &str,
    port: u16,
    secret: &str,
) -> ZhubResult<Tele2DriveStatus> {
    publish_tele2drive_config_internal(config_root, host, port, secret, false)
}

pub fn sync_tele2drive_config(
    config_root: &Path,
    settings: &TgProxySettings,
    listener_ok: bool,
) -> ZhubResult<Tele2DriveStatus> {
    if settings.enabled && settings.tele2drive_bridge {
        return publish_tele2drive_config_internal(
            config_root,
            &settings.host,
            settings.port,
            &settings.secret,
            listener_ok,
        );
    }
    let (foreign_path, config_path, marker_path) = tele2drive_paths(config_root);
    if path_entry_exists(&config_path) && !tele2drive_marker_is_file(&marker_path) {
        return Ok(tele2drive_status(
            "conflict",
            &config_path,
            false,
            "A foreign tg-ws-proxy config already exists; ZHub will not overwrite it",
        ));
    }
    remove_owned_tele2drive_files(&config_path, &marker_path);
    if path_entry_exists(&foreign_path) {
        return Ok(tele2drive_status(
            "conflict",
            &foreign_path,
            false,
            "A foreign TgWsProxy config already exists; ZHub will not overwrite it",
        ));
    }
    Ok(tele2drive_status(
        "off",
        &config_path,
        false,
        if settings.enabled {
            "Tele2Drive bridge is disabled"
        } else {
            "TG WS Proxy is disabled"
        },
    ))
}

fn tele2drive_publish_content(host: &str, port: u16, secret: &str) -> Result<String, String> {
    if port == 0 {
        return Err(
            "TG WS Proxy port is invalid; Tele2Drive config was not published".to_string(),
        );
    }
    let secret = validate_and_normalize_secret(secret).map_err(|_| {
        "TG WS Proxy secret is invalid; Tele2Drive config was not published".to_string()
    })?;
    let publish_host = match host.trim().parse::<IpAddr>() {
        Ok(ip) if ip.is_unspecified() => {
            if ip.is_ipv6() {
                "::1".to_string()
            } else {
                "127.0.0.1".to_string()
            }
        }
        Ok(ip) if ip.is_loopback() => ip.to_string(),
        _ => {
            return Err(
                "Tele2Drive requires TG WS Proxy on 127.0.0.1 or 0.0.0.0".to_string(),
            )
        }
    };
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&serde_json::json!({
            "host": publish_host,
            "port": port,
            "secret": secret,
        }))
        .unwrap_or_default()
    ))
}

fn unique_tele2drive_backup_path(config_path: &Path) -> PathBuf {
    for counter in 0_u32.. {
        let file_name = if counter == 0 {
            "config.json.zhub-backup".to_string()
        } else {
            format!("config.json.zhub-backup-{counter}")
        };
        let candidate = config_path.with_file_name(file_name);
        if !path_entry_exists(&candidate) {
            return candidate;
        }
    }
    unreachable!("backup counter is unbounded")
}

/// Explicitly replaces foreign Tele2Drive configs after backing them up.
/// This is never called by ordinary sync: the user must choose replacement
/// in the UI. Foreign files are preserved beside the originals with mode
/// 0600 because they contain a proxy secret.
pub fn replace_foreign_tele2drive_config(
    config_root: &Path,
    settings: &TgProxySettings,
    listener_ok: bool,
) -> ZhubResult<Tele2DriveStatus> {
    if !settings.enabled || !settings.tele2drive_bridge {
        return sync_tele2drive_config(config_root, settings, listener_ok);
    }
    let (foreign_path, config_path, marker_path) = tele2drive_paths(config_root);
    if let Err(detail) =
        tele2drive_publish_content(&settings.host, settings.port, &settings.secret)
    {
        return Ok(tele2drive_status("error", &config_path, false, detail));
    }
    if path_entry_exists(&marker_path) && !tele2drive_marker_is_file(&marker_path) {
        return Ok(tele2drive_status(
            "error",
            &config_path,
            false,
            format!(
                "Tele2Drive ownership marker path is not a regular file: {}",
                marker_path.display()
            ),
        ));
    }
    if let Some(parent) = config_path.parent() {
        if path_entry_exists(parent) && !parent.is_dir() {
            return Ok(tele2drive_status(
                "error",
                &config_path,
                false,
                format!(
                    "Tele2Drive config directory is not a directory: {}",
                    parent.display()
                ),
            ));
        }
    }

    let mut foreign_entries = Vec::new();
    if path_entry_exists(&foreign_path) {
        foreign_entries.push(foreign_path);
    }
    if path_entry_exists(&config_path) && !tele2drive_marker_is_file(&marker_path) {
        foreign_entries.push(config_path.clone());
    }
    if foreign_entries.is_empty() {
        return publish_tele2drive_config_internal(
            config_root,
            &settings.host,
            settings.port,
            &settings.secret,
            listener_ok,
        );
    }

    // Read and validate every foreign config before writing backups or
    // removing anything, so a bad entry cannot cause a partial replacement.
    let mut backups = Vec::new();
    for path in foreign_entries {
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() && !metadata.file_type().is_symlink() {
            return Ok(tele2drive_status(
                "error",
                &config_path,
                false,
                format!(
                    "Foreign Tele2Drive config is not a regular file: {}",
                    path.display()
                ),
            ));
        }
        let bytes = std::fs::read(&path)?;
        let backup_path = unique_tele2drive_backup_path(&path);
        backups.push((path, backup_path, bytes));
    }
    for (_, backup_path, bytes) in &backups {
        crate::platform::atomic_write_bytes(backup_path, bytes, true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(backup_path, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    for (path, _, _) in &backups {
        std::fs::remove_file(path)?;
    }

    let mut status = publish_tele2drive_config_internal(
        config_root,
        &settings.host,
        settings.port,
        &settings.secret,
        listener_ok,
    )?;
    if status.state == "published" {
        let backup_list = backups
            .iter()
            .map(|(_, backup_path, _)| backup_path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        status.detail =
            format!("Foreign Tele2Drive config replaced; backup saved to {backup_list}");
    }
    Ok(status)
}

pub fn normalize_cf_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "priority" => "priority",
        "only" => "only",
        _ => "fallback",
    }
}

pub fn validate_custom_cf_domains(domains: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in domains {
        for piece in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let d = piece
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if d.is_empty() || d.len() > 253 || !d.contains('.') {
                continue;
            }
            let valid = !d.starts_with('.')
                && !d.ends_with('.')
                && d.split('.').all(|lbl| {
                    !lbl.is_empty()
                        && lbl.len() <= 63
                        && !lbl.starts_with('-')
                        && !lbl.ends_with('-')
                        && lbl
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if valid && seen.insert(d.clone()) {
                out.push(d);
            }
        }
    }
    out
}

pub fn build_proxy_links(host: &str, port: u16, secret: &str) -> (String, String) {
    let secret = validate_and_normalize_secret(secret).unwrap_or_else(|_| secret.to_string());
    let display_host = if host == "::" {
        "::1"
    } else if host == "0.0.0.0" || host.is_empty() {
        "127.0.0.1"
    } else {
        host
    };
    let tg_link = format!("tg://proxy?server={display_host}&port={port}&secret=dd{secret}");
    let tme_link = format!("https://t.me/proxy?server={display_host}&port={port}&secret=dd{secret}");
    (tg_link, tme_link)
}

fn phone_address(ip: std::net::Ipv4Addr) -> bool {
    ip.is_private() && ip.octets() != [172, 29, 209, 1] // Never advertise zh-tun.
}

#[cfg(windows)]
fn windows_lan_address() -> Option<std::net::Ipv4Addr> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, IpDadStatePreferred},
    };
    // SAFETY: IP Helper allocates NumEntries IPv4 rows. Copy the selected address
    // before freeing the table. Never return a reference into the table.
    unsafe {
        let mut table = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let best = rows.iter().filter_map(|row| {
            if row.SkipAsSource != 0 || row.DadState != IpDadStatePreferred { return None; }
            let ip = std::net::Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if !phone_address(ip) { return None; }
            let mut adapter: MIB_IF_ROW2 = std::mem::zeroed();
            adapter.InterfaceIndex = row.InterfaceIndex;
            if GetIfEntry2(&mut adapter) != 0 || adapter.OperStatus != 1 { return None; }
            let priority = match adapter.Type {
                IF_TYPE_IEEE80211 => 0,
                IF_TYPE_ETHERNET_CSMACD if adapter.InterfaceAndOperStatusFlags._bitfield & 1 != 0 => 1,
                _ => return None,
            };
            Some((priority, ip))
        }).min();
        FreeMibTable(table.cast());
        best.map(|(_, ip)| ip)
    }
}

#[cfg(target_os = "linux")]
fn linux_lan_address() -> Option<std::net::Ipv4Addr> {
    // A VPN default route points to the tunnel, not the phone's Wi-Fi network.
    // Copy values while libc owns the getifaddrs list and release it once.
    unsafe {
        let mut list = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 { return None; }
        let mut row = list;
        let mut best = None;
        while !row.is_null() {
            let item = &*row;
            row = item.ifa_next;
            if item.ifa_name.is_null() || item.ifa_addr.is_null()
                || (*item.ifa_addr).sa_family as i32 != libc::AF_INET
                || item.ifa_flags & libc::IFF_UP as u32 == 0 { continue; }
            let name = std::ffi::CStr::from_ptr(item.ifa_name).to_bytes();
            let priority = if name.starts_with(b"wl") { 0 }
                else if name.starts_with(b"en") || name.starts_with(b"eth") { 1 }
                else { continue };
            let addr = &*item.ifa_addr.cast::<libc::sockaddr_in>();
            let ip = std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
            if phone_address(ip) && best.is_none_or(|b| (priority, ip) < b) {
                best = Some((priority, ip));
            }
        }
        libc::freeifaddrs(list);
        best.map(|(_, ip)| ip)
    }
}

pub fn detect_lan_ipv4() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Some(ip) = linux_lan_address() { return Some(ip.to_string()); }
    #[cfg(windows)]
    if let Some(ip) = windows_lan_address() {
        return Some(ip.to_string());
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if phone_address(ip) => Some(ip.to_string()),
        _ => None,
    }
}

/// Default Telegram DC WebSocket IP redirects (DC2 & DC4 -> 149.154.167.220).
pub fn dc_ws_redirect_ip(dc_id: u16) -> Option<&'static str> {
    match dc_id {
        2 | 4 => Some("149.154.167.220"),
        _ => None,
    }
}

/// Default Telegram DC direct TCP fallback IPs.
pub fn dc_default_tcp_ip(dc_id: u16) -> Option<&'static str> {
    match dc_id {
        1 => Some("149.154.175.50"),
        2 => Some("149.154.167.51"),
        3 => Some("149.154.175.100"),
        4 => Some("149.154.167.91"),
        5 => Some("149.154.171.5"),
        203 => Some("91.105.192.100"),
        _ => None,
    }
}

/// Returns candidate Telegram WebSocket hostnames for `(dc_id, is_media)`.
pub fn ws_domains(dc_id: u16, is_media: bool) -> Vec<String> {
    let eff = if dc_id == 203 { 2 } else { dc_id };
    if is_media {
        vec![
            format!("kws{eff}-1.web.telegram.org"),
            format!("kws{eff}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{eff}.web.telegram.org")]
    }
}

fn helper_candidates(exe_path: &Path, helper_name: &str) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(parent) = exe_path.parent() {
        candidates.push(parent.join(helper_name));
    }
    // Cargo test binaries live under target/<profile>/build/<crate>/<hash>/out,
    // while the helper is built into target/<profile>. Only trust that exact
    // build-tree layout: a bare /usr/bin/tg-ws-proxy may be a foreign app.
    for dir in exe_path.ancestors().skip(1) {
        let profile = dir.file_name().and_then(|name| name.to_str());
        if !matches!(profile, Some("debug" | "release")) {
            continue;
        }
        let parent_is_target = dir
            .parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
            == Some("target");
        let grandparent_is_target = dir
            .parent()
            .and_then(|parent| parent.parent())
            .and_then(|grandparent| grandparent.file_name())
            .and_then(|name| name.to_str())
            == Some("target");
        if parent_is_target || grandparent_is_target {
            candidates.push(dir.join(helper_name));
            break;
        }
    }
    candidates
}

#[path = "../tg_helper_start.rs"]
mod helper_start;

fn helper_binary_path() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(path) = std::env::var_os("ZHUB_TG_WS_PROXY_BIN").map(PathBuf::from) {
        if path.is_file() {
            return Some(path);
        }
    }
    let helper_name = if cfg!(windows) {
        "tg-ws-proxy.exe"
    } else {
        "tg-ws-proxy"
    };
    let exe = std::env::current_exe().ok()?;
    helper_candidates(&exe, helper_name)
        .into_iter()
        .find(|path| path.is_file())
}

#[cfg(unix)]
fn owner_uid_gid() -> Option<(u32, u32)> {
    let uid = std::fs::read_to_string("/etc/zhub/owner-uid")
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    if uid == 0 {
        return None;
    }
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 4 && fields[2].parse::<u32>().ok() == Some(uid) {
            return fields[3].parse::<u32>().ok().map(|gid| (uid, gid));
        }
    }
    Some((uid, uid))
}

async fn stop_running_proxy(
    prev: RunningProxy,
    stats: &Arc<TgProxyStats>,
    helper_running: &Arc<AtomicBool>,
) {
    match prev {
        RunningProxy::InProcess {
            cancel,
            accept_task,
            ..
        } => {
            cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), accept_task).await;
        }
        RunningProxy::Helper(helper) => {
            let HelperProxy {
                mut child,
                stdin,
                reader_task,
                cancel,
                ..
            } = *helper;
            cancel.cancel();
            drop(stdin);
            if tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            reader_task.abort();
        }
    }
    stats.running.store(false, Ordering::Relaxed);
    helper_running.store(false, Ordering::Relaxed);
}

#[derive(Default)]
struct CfDomainState {
    failed: std::collections::HashMap<String, Instant>,
    last_good: Option<String>,
}

#[derive(Default)]
struct TgProxyStats {
    // A successful HTTP 101 is not proof that the DC will answer MTProto.
    // Temporarily prefer direct TCP on the next connection to a silent WS DC.
    failed_tcp: std::sync::Mutex<std::collections::HashMap<i16, (u16, Instant)>>,
    bypass_ws: std::sync::Mutex<std::collections::HashMap<i16, Instant>>,
    cf_state: std::sync::Mutex<CfDomainState>,
    cf_cursor: AtomicU64,
    running: AtomicBool,
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    ws_connections: AtomicU64,
    cf_connections: AtomicU64,
    tcp_connections: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    last_error: StdRwLock<Option<String>>,
}

impl TgProxyStats {
    fn reset_cf_state(&self) {
        if let Ok(mut state) = self.cf_state.lock() {
            state.failed.clear();
            state.last_good = None;
        }
    }

    fn remember_good_cf(&self, domain: &str) {
        if let Ok(mut state) = self.cf_state.lock() {
            state.failed.remove(domain);
            state.last_good = Some(domain.to_string());
        }
    }

    fn mark_cf_failed(&self, domain: &str) {
        if let Ok(mut state) = self.cf_state.lock() {
            state.failed.insert(domain.to_string(), Instant::now());
            if state.last_good.as_deref() == Some(domain) {
                state.last_good = None;
            }
        }
    }

    fn pick_cf_domains(&self, all: &[String], max: usize) -> Vec<String> {
        if all.is_empty() || max == 0 {
            return Vec::new();
        }
        let cooldown = Duration::from_secs(60);
        let (healthy, last_good) = if let Ok(mut state) = self.cf_state.lock() {
            state.failed.retain(|_, at| at.elapsed() < cooldown);
            let h: Vec<String> = all
                .iter()
                .filter(|d| !state.failed.contains_key(*d))
                .cloned()
                .collect();
            (h, state.last_good.clone())
        } else {
            (all.to_vec(), None)
        };
        let pool: &[String] = if healthy.is_empty() { all } else { &healthy };

        let mut out = Vec::with_capacity(pool.len().min(max));
        if let Some(ref good) = last_good {
            if pool.iter().any(|d| d == good) {
                out.push(good.clone());
            }
        }
        let start = (self.cf_cursor.fetch_add(1, Ordering::Relaxed) as usize) % pool.len();
        for offset in 0..pool.len() {
            if out.len() >= max {
                break;
            }
            let cand = &pool[(start + offset) % pool.len()];
            if !out.iter().any(|existing| existing == cand) {
                out.push(cand.clone());
            }
        }
        out
    }
    fn tcp_ports(&self, dc: i16) -> [u16; 2] {
        let avoid_443 = self.failed_tcp.lock().is_ok_and(|map| {
            map.get(&dc).is_some_and(|(port, at)| *port == 443 && at.elapsed() < Duration::from_secs(60))
        });
        if avoid_443 { [80, 443] } else { [443, 80] }
    }

    fn tcp_failed(&self, dc: i16, port: u16) {
        if dc_default_tcp_ip(dc.unsigned_abs()).is_some() {
            if let Ok(mut map) = self.failed_tcp.lock() {
                map.insert(dc, (port, Instant::now()));
            }
            if let Ok(mut map) = self.bypass_ws.lock() {
                map.remove(&dc);
            }
        }
    }

    fn prefer_tcp(&self, dc: i16) -> bool {
        self.bypass_ws.lock().is_ok_and(|map| map.get(&dc).is_some_and(|at| at.elapsed() < Duration::from_secs(60)))
    }

    fn ws_silent(&self, dc: i16) {
        if dc_default_tcp_ip(dc.unsigned_abs()).is_some() {
            if let Ok(mut map) = self.bypass_ws.lock() { map.insert(dc, Instant::now()); }
        }
    }

    fn set_error(&self, err: Option<String>) {
        if let Ok(mut slot) = self.last_error.write() {
            *slot = err;
        }
    }

    fn get_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }
}

struct HelperProxy {
    child: Child,
    stdin: Option<ChildStdin>,
    reader_task: JoinHandle<()>,
    cancel: CancellationToken,
    bound_addr: SocketAddr,
}

enum RunningProxy {
    InProcess {
        cancel: CancellationToken,
        accept_task: JoinHandle<()>,
        bound_addr: SocketAddr,
    },
    Helper(Box<HelperProxy>),
}

impl RunningProxy {
    fn bound_addr(&self) -> SocketAddr {
        match self {
            Self::InProcess { bound_addr, .. } => *bound_addr,
            Self::Helper(helper) => helper.bound_addr,
        }
    }
}

pub struct TgProxyRuntime {
    stats: Arc<TgProxyStats>,
    running: AsyncMutex<Option<RunningProxy>>,
    tele2drive: StdRwLock<Tele2DriveStatus>,
    helper_enabled: AtomicBool,
    helper_running: Arc<AtomicBool>,
}

impl Default for TgProxyRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl TgProxyRuntime {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(TgProxyStats::default()),
            running: AsyncMutex::new(None),
            tele2drive: StdRwLock::new(Tele2DriveStatus::default()),
            helper_enabled: AtomicBool::new(false),
            helper_running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.stats.running.load(Ordering::Relaxed)
    }

    pub fn enable_helper_supervision(&self) {
        self.helper_enabled.store(true, Ordering::Relaxed);
    }

    pub fn helper_running(&self) -> bool {
        self.helper_running.load(Ordering::Relaxed)
    }

    pub fn set_tele2drive_status(&self, status: Tele2DriveStatus) {
        if let Ok(mut slot) = self.tele2drive.write() {
            *slot = status;
        }
    }

    pub fn tele2drive_status(&self) -> Tele2DriveStatus {
        self.tele2drive
            .read()
            .map(|slot| slot.clone())
            .unwrap_or_default()
    }

    pub fn status(&self, settings: &TgProxySettings) -> TgProxyStatus {
        let (tg_link, tme_link) = build_proxy_links(&settings.host, settings.port, &settings.secret);
        let lan_enabled = settings.host == "0.0.0.0" || settings.host == "::";
        let lan_ip = if lan_enabled { detect_lan_ipv4() } else { None };
        let (lan_tg_link, lan_tme_link) = if lan_enabled {
            match lan_ip.as_deref() {
                Some(ip) => {
                    let (ltg, ltme) = build_proxy_links(ip, settings.port, &settings.secret);
                    (Some(ltg), Some(ltme))
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };
        let mut tele2drive = self.tele2drive_status();
        if tele2drive.state == "published" {
            tele2drive.listener_ok =
                tele2drive.listener_ok && self.helper_running.load(Ordering::Relaxed);
        }
        TgProxyStatus {
            running: self.stats.running.load(Ordering::Relaxed),
            helper_running: self.helper_running.load(Ordering::Relaxed),
            host: settings.host.clone(),
            port: settings.port,
            secret: settings.secret.clone(),
            tg_link,
            tme_link,
            lan_ip,
            lan_tg_link,
            lan_tme_link,
            active_connections: self.stats.active_connections.load(Ordering::Relaxed),
            total_connections: self.stats.total_connections.load(Ordering::Relaxed),
            ws_connections: self.stats.ws_connections.load(Ordering::Relaxed),
            cf_connections: self.stats.cf_connections.load(Ordering::Relaxed),
            tcp_connections: self.stats.tcp_connections.load(Ordering::Relaxed),
            bytes_up: self.stats.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.stats.bytes_down.load(Ordering::Relaxed),
            last_error: self.stats.get_error(),
            tele2drive,
            settings: settings.clone(),
        }
    }

    pub async fn start(&self, settings: &TgProxySettings) -> ZhubResult<SocketAddr> {
        let host = validate_bind_host(&settings.host)?;
        if settings.port == 0 {
            return Err(ZhubError::validation("port", "Port must be between 1 and 65535"));
        }
        let secret_hex = validate_and_normalize_secret(&settings.secret)?;
        let secret_vec = hex::decode(&secret_hex).map_err(|_| {
            ZhubError::validation("secret", "Invalid hexadecimal TG proxy secret")
        })?;
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&secret_vec);

        let mut guard = self.running.lock().await;
        let bind_addr = SocketAddr::new(host.parse().expect("validated IP"), settings.port);
        // Reserve a new port before cancelling the old accept loop. A failed
        // settings edit must leave active Telegram connections untouched.
        let reserved = if guard.as_ref().is_some_and(|prev| prev.bound_addr().port() != bind_addr.port()) {
            Some(TcpListener::bind(bind_addr).await.map_err(|err| {
                ZhubError::Network(format!("Failed to bind TG WS Proxy on {bind_addr}: {err}"))
            })?)
        } else {
            None
        };
        if let Some(prev) = guard.take() {
            stop_running_proxy(prev, &self.stats, &self.helper_running).await;
        }
        self.stats.reset_cf_state();
        if self.helper_enabled.load(Ordering::Relaxed) {
            if let Some(helper_path) = helper_binary_path() {
                // The helper binds its own socket after the port preflight.
                drop(reserved);
                return self
                    .start_helper_locked(&mut guard, settings, &host, &secret_hex, helper_path)
                    .await;
            }
        }

        let result = match reserved {
            Some(listener) => Ok(listener),
            None => TcpListener::bind(bind_addr).await,
        };
        let listener = match result {
            Ok(l) => l,
            Err(err) => {
                let msg = format!("Failed to bind TG WS Proxy on {bind_addr}: {err}");
                self.stats.set_error(Some(msg.clone()));
                self.stats.running.store(false, Ordering::Relaxed);
                return Err(ZhubError::Network(msg));
            }
        };
        let bound_addr = listener.local_addr()?;

        self.stats.set_error(None);
        self.stats.running.store(true, Ordering::Relaxed);

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let stats = Arc::clone(&self.stats);
        let probes = settings.tele2drive_bridge.then(|| Arc::new(tokio::sync::Semaphore::new(4)));
        let cf_domains = if !settings.custom_cf_domains.is_empty() {
            let valid = validate_custom_cf_domains(settings.custom_cf_domains.clone());
            if valid.is_empty() { default_cf_domains() } else { valid }
        } else {
            default_cf_domains()
        };
        let cf_worker_domains = validate_custom_cf_domains(settings.cf_worker_domains.clone());
        let route_cfg = Arc::new(CfRouteConfig {
            fallback_cfproxy: settings.fallback_cfproxy,
            cf_mode: normalize_cf_mode(&settings.cf_mode).to_string(),
            media_via_cf: settings.media_via_cf,
            cf_no_secure: settings.cf_no_secure,
            disable_tcp_fallback: settings.disable_tcp_fallback,
            cf_domains,
            cf_worker_domains,
        });

        const MAX_CONCURRENT_CONNECTIONS: usize = 512;
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        let accept_task = tokio::spawn(async move {
            tracing::info!("TG WS Proxy listening on {bound_addr}");
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => {
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                    tracing::warn!(
                                        "TG WS Proxy connection limit ({MAX_CONCURRENT_CONNECTIONS}) reached; rejecting {peer}"
                                    );
                                    drop(stream);
                                    continue;
                                };
                                let local_probes = probes.as_ref().filter(|_| peer.ip().is_loopback()).cloned();
                                let _ = stream.set_nodelay(true);
                                let conn_stats = Arc::clone(&stats);
                                let conn_cancel = loop_cancel.child_token();
                                let conn_route = Arc::clone(&route_cfg);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    handle_client_connection(
                                        stream,
                                        secret,
                                        conn_route,
                                        conn_stats,
                                        conn_cancel,
                                        local_probes,
                                    )
                                    .await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!("TG WS Proxy accept error: {err}");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
            stats.running.store(false, Ordering::Relaxed);
            tracing::info!("TG WS Proxy stopped ({bound_addr})");
        });

        *guard = Some(RunningProxy::InProcess {
            cancel,
            accept_task,
            bound_addr,
        });

        Ok(bound_addr)
    }

    pub async fn stop(&self) {
        let mut guard = self.running.lock().await;
        if let Some(prev) = guard.take() {
            stop_running_proxy(prev, &self.stats, &self.helper_running).await;
            self.stats.reset_cf_state();
        } else {
            self.stats.running.store(false, Ordering::Relaxed);
            self.helper_running.store(false, Ordering::Relaxed);
        }
    }

    pub async fn bound_addr(&self) -> Option<SocketAddr> {
        self.running
            .lock()
            .await
            .as_ref()
            .map(|running| running.bound_addr())
    }

    async fn start_helper_locked(
        &self,
        guard: &mut Option<RunningProxy>,
        settings: &TgProxySettings,
        host: &str,
        secret_hex: &str,
        helper_path: PathBuf,
    ) -> ZhubResult<SocketAddr> {
        let mut helper_settings = settings.clone();
        helper_settings.enabled = true;
        helper_settings.host = host.to_string();
        helper_settings.secret = secret_hex.to_string();

        let payload = serde_json::to_string(&helper_settings)?;
        let mut command = Command::new(&helper_path);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .env_clear()
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            command.creation_flags(0x08000000);
            if let Some(root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", &root).current_dir(root);
            }
        }
        #[cfg(unix)]
        {
            command.env("PATH", "/usr/bin:/bin").current_dir("/");
            if unsafe { libc::geteuid() == 0 } {
                if let Some((uid, gid)) = owner_uid_gid() {
                    unsafe {
                        command.pre_exec(move || {
                            if libc::setgroups(0, std::ptr::null()) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            if libc::setgid(gid) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            if libc::setuid(uid) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                }
            }
        }

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                let msg = format!("Failed to start tg-ws-proxy helper: {err}");
                self.stats.set_error(Some(msg.clone()));
                self.stats.running.store(false, Ordering::Relaxed);
                self.helper_running.store(false, Ordering::Relaxed);
                return Err(ZhubError::Network(msg));
            }
        };
        let (stdin, lines, ready_value) = match helper_start::initialize(
            &mut child, payload.as_bytes(), Duration::from_secs(5),
        ).await {
            Ok(ready) => ready,
            Err(detail) => {
                self.stats.set_error(Some(detail.clone()));
                self.stats.running.store(false, Ordering::Relaxed);
                self.helper_running.store(false, Ordering::Relaxed);
                return Err(ZhubError::Network(detail));
            }
        };
        let bound_addr = ready_value
            .get("bound_addr")
            .and_then(|value| value.as_str())
            .and_then(|value| value.parse::<SocketAddr>().ok())
            .unwrap_or_else(|| SocketAddr::new(host.parse().unwrap_or(IpAddr::from([127, 0, 0, 1])), settings.port));

        self.stats.set_error(None);
        self.stats.running.store(true, Ordering::Relaxed);
        self.helper_running.store(true, Ordering::Relaxed);

        let cancel = CancellationToken::new();
        let reader_cancel = cancel.clone();
        let stats = Arc::clone(&self.stats);
        let helper_running = Arc::clone(&self.helper_running);
        let reader_task = tokio::spawn(async move {
            let mut lines = lines;
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                if value.get("event").and_then(|event| event.as_str()) != Some("stats") {
                    continue;
                }
                if let Some(active) = value.get("active_connections").and_then(|v| v.as_u64()) {
                    stats.active_connections.store(active, Ordering::Relaxed);
                }
                if let Some(total) = value.get("total_connections").and_then(|v| v.as_u64()) {
                    stats.total_connections.store(total, Ordering::Relaxed);
                }
                if let Some(ws) = value.get("ws_connections").and_then(|v| v.as_u64()) {
                    stats.ws_connections.store(ws, Ordering::Relaxed);
                }
                if let Some(cf) = value.get("cf_connections").and_then(|v| v.as_u64()) {
                    stats.cf_connections.store(cf, Ordering::Relaxed);
                }
                if let Some(tcp) = value.get("tcp_connections").and_then(|v| v.as_u64()) {
                    stats.tcp_connections.store(tcp, Ordering::Relaxed);
                }
                if let Some(bytes_up) = value.get("bytes_up").and_then(|v| v.as_u64()) {
                    stats.bytes_up.store(bytes_up, Ordering::Relaxed);
                }
                if let Some(bytes_down) = value.get("bytes_down").and_then(|v| v.as_u64()) {
                    stats.bytes_down.store(bytes_down, Ordering::Relaxed);
                }
                if let Some(running) = value.get("running").and_then(|v| v.as_bool()) {
                    stats.running.store(running, Ordering::Relaxed);
                    helper_running.store(running, Ordering::Relaxed);
                }
                if let Some(error) = value.get("last_error") {
                    stats.set_error(error.as_str().map(|value| value.to_string()));
                }
            }
            if !reader_cancel.is_cancelled() {
                stats.running.store(false, Ordering::Relaxed);
                helper_running.store(false, Ordering::Relaxed);
                stats.set_error(Some("tg-ws-proxy helper exited".to_string()));
            }
        });

        *guard = Some(RunningProxy::Helper(Box::new(HelperProxy {
            child,
            stdin: Some(stdin),
            reader_task,
            cancel,
            bound_addr,
        })));
        Ok(bound_addr)
    }
}


mod protocol;
mod relay;
pub use protocol::*;
pub use relay::test_tg_proxy;
use relay::*;

#[cfg(test)]
mod tests;
