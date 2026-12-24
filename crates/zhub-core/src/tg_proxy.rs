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
            || first4 == &PROTO_TAG_INTERMEDIATE
            || first4 == &PROTO_TAG_SECURE
            || first4 == &[0x16, 0x03, 0x01, 0x02]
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

enum WsTransport {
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

struct WsWriter {
    inner: WriteHalf<WsTransport>,
}

impl WsWriter {
    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> ZhubResult<()> {
        let frame = encode_ws_frame(opcode, payload, true);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    async fn send_binary(&mut self, payload: &[u8]) -> ZhubResult<()> {
        self.send_frame(0x02, payload).await
    }

    async fn send_pong(&mut self, payload: &[u8]) -> ZhubResult<()> {
        self.send_frame(0x0A, payload).await
    }

    async fn send_close(&mut self) -> ZhubResult<()> {
        self.send_frame(0x08, &[]).await
    }
}

struct WsReader {
    inner: ReadHalf<WsTransport>,
    buf: Vec<u8>,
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
    async fn recv_message(&mut self, writer: &Arc<AsyncMutex<WsWriter>>) -> ZhubResult<Option<Vec<u8>>> {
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
fn valid_upgrade(headers: &str, key: &str) -> bool {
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
                let split_tcp = crate::warp::SplitHelloStream::new(tcp);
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

    fn into_parts(self) -> (WsReader, Arc<AsyncMutex<WsWriter>>) {
        (self.reader, self.writer)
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

#[path = "tg_helper_start.rs"]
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
        RunningProxy::Helper {
            mut child,
            stdin,
            reader_task,
            cancel,
            ..
        } => {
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
struct TgProxyStats {
    // A successful HTTP 101 is not proof that the DC will answer MTProto.
    // Temporarily prefer direct TCP on the next connection to a silent WS DC.
    failed_tcp: std::sync::Mutex<std::collections::HashMap<i16, (u16, Instant)>>,
    bypass_ws: std::sync::Mutex<std::collections::HashMap<i16, Instant>>,
    last_good_cf: StdRwLock<Option<String>>,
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
    fn remember_good_cf(&self, domain: &str) {
        if let Ok(mut slot) = self.last_good_cf.write() {
            *slot = Some(domain.to_string());
        }
    }

    fn pick_cf_domains(&self, all: &[String], max: usize) -> Vec<String> {
        if all.is_empty() || max == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(all.len().min(max));
        if let Ok(guard) = self.last_good_cf.read() {
            if let Some(ref good) = *guard {
                if all.iter().any(|d| d == good) {
                    out.push(good.clone());
                }
            }
        }
        let start = (self.cf_cursor.fetch_add(1, Ordering::Relaxed) as usize) % all.len();
        for offset in 0..all.len() {
            if out.len() >= max {
                break;
            }
            let cand = &all[(start + offset) % all.len()];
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

enum RunningProxy {
    InProcess {
        cancel: CancellationToken,
        accept_task: JoinHandle<()>,
        bound_addr: SocketAddr,
    },
    Helper {
        child: Child,
        stdin: Option<ChildStdin>,
        reader_task: JoinHandle<()>,
        cancel: CancellationToken,
        bound_addr: SocketAddr,
    },
}

impl RunningProxy {
    fn bound_addr(&self) -> SocketAddr {
        match self {
            Self::InProcess { bound_addr, .. } => *bound_addr,
            Self::Helper { bound_addr, .. } => *bound_addr,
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
                                let local_probes = probes.as_ref().filter(|_| peer.ip().is_loopback()).cloned();
                                let _ = stream.set_nodelay(true);
                                let conn_stats = Arc::clone(&stats);
                                let conn_cancel = loop_cancel.child_token();
                                let conn_route = Arc::clone(&route_cfg);
                                tokio::spawn(async move {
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

        *guard = Some(RunningProxy::Helper {
            child,
            stdin: Some(stdin),
            reader_task,
            cancel,
            bound_addr,
        });
        Ok(bound_addr)
    }
}

struct ActiveConnGuard(Arc<TgProxyStats>);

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

struct CfRouteConfig {
    fallback_cfproxy: bool,
    cf_mode: String,
    media_via_cf: bool,
    cf_no_secure: bool,
    disable_tcp_fallback: bool,
    cf_domains: Vec<String>,
    cf_worker_domains: Vec<String>,
}

enum UpstreamRoute {
    DirectWs(RawWebSocket),
    CfWs(RawWebSocket),
    DirectTcp(TcpStream),
}

// Drop the other futures as soon as one route works, including in-flight
// DNS, TCP and TLS attempts. Never detach a connection task from the client.
async fn first_available<T, F: std::future::Future<Output = Option<T>>>(routes: Vec<F>) -> Option<T> {
    use futures_util::{stream::FuturesUnordered, StreamExt};
    let mut pending = routes.into_iter().collect::<FuturesUnordered<_>>();
    while let Some(result) = pending.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

async fn direct_ws(domain: &str, pinned: Option<&str>, path: &str) -> Option<RawWebSocket> {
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

async fn cf_connect_ws(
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
    if no_secure {
        first_available(vec![
            dial(false, false, Duration::ZERO),
            dial(true, true, Duration::from_millis(450)),
            dial(true, false, Duration::from_millis(800)),
        ])
        .await
    } else {
        first_available(vec![
            dial(true, true, Duration::ZERO),
            dial(true, false, Duration::from_millis(250)),
            dial(false, false, Duration::from_millis(650)),
        ])
        .await
    }
}

async fn connect_upstream_route(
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
                            .map(UpstreamRoute::CfWs)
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
                    return Some(UpstreamRoute::CfWs(ws));
                }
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

async fn handle_client_connection(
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
            let _ = relay_ws(client, ws, relay_init, &info, crypto, stats, cancel).await;
        }
        UpstreamRoute::CfWs(ws) => {
            stats.cf_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_ws(client, ws, relay_init, &info, crypto, stats, cancel).await;
        }
        UpstreamRoute::DirectTcp(upstream) => {
            stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_tcp(client, upstream, info.dc_idx, relay_init, crypto, stats, cancel).await;
        }
    }
}

async fn relay_ws(
    client: TcpStream,
    ws: RawWebSocket,
    relay_init: [u8; 64],
    info: &HandshakeInfo,
    crypto: CryptoCtx,
    stats: Arc<TgProxyStats>,
    cancel: CancellationToken,
) -> ZhubResult<()> {
    // First binary frame carries the 64-byte MTProto obfuscated2 relay_init header
    let dc = info.dc_idx;
    let proto_tag = info.proto_tag;
    if let Err(e) = ws.send_binary(&relay_init).await {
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
            if !answered.load(Ordering::Relaxed) { stats.ws_silent(dc); }
        }
        _ = async {
            sent.notified().await;
            tokio::time::sleep(Duration::from_secs(8)).await;
            if answered.load(Ordering::Relaxed) { std::future::pending::<()>().await; }
        } => {
            stats.ws_silent(dc);
            return Err(ZhubError::Network("Telegram did not answer the initial request".into()));
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        ws_writer.lock().await.send_close().await
    }).await;
    Ok(())
}

async fn relay_tcp(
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

async fn probe_dc_ws(connect_ip: &str, domain: &str) -> (bool, Option<u32>, String) {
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

async fn probe_cf_fallback(settings: &TgProxySettings) -> (bool, Option<u32>, Option<String>) {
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

async fn probe_local_listener(host: &str, port: u16) -> bool {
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

#[cfg(test)]
mod tests {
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
        let addr = socket.local_addr().unwrap();
        let port = addr.port();
        if let Err(err) = TcpStream::connect(addr).await {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return;
            }
        }
        assert!(probe_local_listener("::1", port).await);
        drop(socket);
        let rt = TgProxyRuntime::new();
        let settings = TgProxySettings {
            enabled: true, host: "::1".into(), port, secret: generate_secret_hex(),
            fallback_cfproxy: false, custom_cf_domains: vec![], tele2drive_bridge: false, ..Default::default()
        };
        let addr = rt.start(&settings).await.unwrap();
        assert!(addr.is_ipv6());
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
        h_clt_tx.update(&secret);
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
        h_clt_rx.update(&secret);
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
