//! Pure-Rust Cloudflare WARP MASQUE engine (zero Go dependency).
//!
//! Connects over HTTP/3 (`quinn`) or HTTP/2 (`h2` + `tokio-rustls` with optional
//! TLS ClientHello fragmentation), runs a high-performance event-driven `smoltcp`
//! IP stack, and exposes a loopback-only authenticated SOCKS5 server to `sing-box`.

mod crypto;
mod socks5;
mod stack;
mod transport;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::{
    platform::{self, AppPaths},
    types::VpnProfileSecret,
    ZhubError, ZhubResult,
};

use crypto::MasqueCredentials;

const MASQUE_H2_EDGES: &[&str] = &["162.159.198.2", "162.159.199.2"];
const MASQUE_H3_EDGES: &[&str] = &["162.159.198.2", "162.159.199.2"];

const CF_API_URL: &str = "https://api.cloudflareclient.com";
const CF_API_VERSION: &str = "v0a4471";

#[derive(Clone, Debug)]
struct Candidate {
    endpoint: String,
    remote_port: u16,
    op: &'static str,
    sni: &'static str,
    label: String,
}

impl Candidate {
    fn mode_code(&self) -> u8 {
        if self.op == "h2" || self.op == "h2-split" {
            2
        } else if self.remote_port == 8443 {
            3
        } else {
            1
        }
    }
}

fn build_waves(edge: &str) -> (Vec<Candidate>, Vec<Candidate>) {
    let wave1 = vec![
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 443,
            op: "h2-split",
            sni: "vk.com",
            label: "HTTP/2 TCP (DPI-split vk.com) 162.159.198.2:443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 443,
            op: "h2-split",
            sni: transport::CONNECT_SNI,
            label: "HTTP/2 TCP (DPI-split) 162.159.198.2:443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 4443,
            op: "h2-split",
            sni: "ozon.ru",
            label: "HTTP/2 TCP (DPI-split ozon.ru) 162.159.198.2:4443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 443,
            op: "h3",
            sni: "vk.com",
            label: "HTTP/3 UDP (SNI vk.com) 162.159.198.2:443".to_owned(),
        },
        Candidate {
            endpoint: edge.to_owned(),
            remote_port: 443,
            op: "h3",
            sni: transport::CONNECT_SNI,
            label: format!("HTTP/3 UDP {edge}:443"),
        },
    ];
    let mut wave2 = vec![
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 8443,
            op: "h2-split",
            sni: "ya.ru",
            label: "HTTP/2 TCP (DPI-split ya.ru) 162.159.198.2:8443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 8443,
            op: "h2-split",
            sni: transport::CONNECT_SNI,
            label: "HTTP/2 TCP (DPI-split) 162.159.198.2:8443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 4443,
            op: "h2-split",
            sni: "max.ru",
            label: "HTTP/2 TCP (DPI-split max.ru) 162.159.198.2:4443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.199.2".to_owned(),
            remote_port: 443,
            op: "h2-split",
            sni: "vk.com",
            label: "HTTP/2 TCP (DPI-split vk.com) 162.159.199.2:443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 8443,
            op: "h3",
            sni: "ya.ru",
            label: "HTTP/3 UDP (SNI ya.ru) 162.159.198.2:8443".to_owned(),
        },
        Candidate {
            endpoint: "162.159.198.2".to_owned(),
            remote_port: 4443,
            op: "h3",
            sni: "max.ru",
            label: "HTTP/3 UDP (SNI max.ru) 162.159.198.2:4443".to_owned(),
        },
    ];
    if edge != "162.159.198.2" && edge != "162.159.199.2" {
        wave2.push(Candidate {
            endpoint: edge.to_owned(),
            remote_port: 443,
            op: "h2-split",
            sni: "vk.com",
            label: format!("HTTP/2 TCP (DPI-split vk.com) {edge}:443"),
        });
    }
    (wave1, wave2)
}

fn all_edge_ips(edge: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for raw in std::iter::once(edge)
        .chain(MASQUE_H2_EDGES.iter().copied())
        .chain(MASQUE_H3_EDGES.iter().copied())
    {
        if let Ok(ip) = raw.parse::<IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

fn valid_edge(raw: &str) -> bool {
    matches!(
        raw.parse::<Ipv4Addr>().map(|ip| ip.octets()),
        Ok([162, 159, 192..=199, _]) | Ok([188, 114, 96..=99, _])
    )
}

fn append_diag_log(data_dir: &Path, line: &str) {
    const MAX_LOG_BYTES: u64 = 512 * 1024;
    static LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::fs::create_dir_all(data_dir);
    let path = data_dir.join("masque.log");
    let truncate = std::fs::metadata(&path)
        .map(|m| m.len() >= MAX_LOG_BYTES)
        .unwrap_or(false);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    if let Ok(mut file) = opts.open(path) {
        let _ = writeln!(file, "[{ts}] {line}");
    }
}

fn rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Simple UTC timestamp compatible with Cloudflare API.
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.000+00:00")
}

async fn cf_api_request(
    method: &str,
    path: &str,
    auth_bearer: Option<&str>,
    body: &[u8],
) -> ZhubResult<(u16, Vec<u8>)> {
    let client = reqwest::Client::builder()
        .local_address(Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
        .timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ZhubError::Network(format!("HTTP client error: {e}")))?;

    let url = format!("{CF_API_URL}{path}");
    let req_method =
        reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| ZhubError::Config("Bad method".into()))?;
    let mut builder = client
        .request(req_method, &url)
        .header("User-Agent", "WARP for Android")
        .header("CF-Client-Version", "a-6.35-4471")
        .header("Content-Type", "application/json; charset=UTF-8")
        .body(body.to_vec());
    if let Some(tok) = auth_bearer {
        builder = builder.header("Authorization", format!("Bearer {tok}"));
    }

    match builder.send().await {
        Ok(resp) if crate::warp::is_usable_cf_api_status(resp.status().as_u16()) => {
            let status = resp.status().as_u16();
            let bytes = crate::updater::read_bounded_bytes(resp, 256 * 1024, "Cloudflare MASQUE API").await?;
            Ok((status, bytes))
        }
        Ok(_) | Err(_) => {
            let mut headers = vec![
                ("User-Agent", "WARP for Android"),
                ("CF-Client-Version", "a-6.35-4471"),
                ("Content-Type", "application/json; charset=UTF-8"),
            ];
            let auth_hdr;
            if let Some(tok) = auth_bearer {
                auth_hdr = format!("Bearer {tok}");
                headers.push(("Authorization", &auth_hdr));
            }
            tokio::time::timeout(
                Duration::from_secs(12),
                crate::warp::cf_api_request_split_tls(method, path, &headers, body),
            )
            .await
            .map_err(|_| ZhubError::Network("Cloudflare MASQUE registration timed out".into()))?
        }
    }
}

fn build_register_payload(wg_pub_b64: &str, serial_hex: &str, tos: &str) -> Value {
    json!({
        "key": wg_pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "serial_number": serial_hex,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    })
}

fn build_enroll_payload(spki_b64: &str) -> Value {
    json!({
        "key": spki_b64,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
        "name": "ZHub",
    })
}

fn load_pending_registration(pending: &Path) -> ZhubResult<Option<Value>> {
    let blob = match std::fs::read(pending) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ZhubError::Config(format!(
            "Cannot read pending MASQUE registration (masque-pending.json): {err}. Check file access before retrying."
        ))),
    };
    let stored: Value = serde_json::from_slice(&blob)
        .map_err(|_| ZhubError::Config("Invalid pending MASQUE registration (masque-pending.json). The file was not replaced.".into()))?;
    if !stored["private_key"]
        .as_str()
        .is_some_and(|s| s.starts_with("dpapi:"))
    {
        return Err(ZhubError::Config("Invalid pending MASQUE device".into()));
    }
    Ok(Some(stored))
}

pub async fn register(paths: &AppPaths) -> ZhubResult<VpnProfileSecret> {
    crate::init_crypto_provider();
    let pending = paths.config_dir.join("masque-pending.json");
    let cached = if cfg!(windows) { load_pending_registration(&pending)? } else { None };
    let data: Value = if let Some(stored) = cached {
        stored
    } else {
        let mut wg_pub = [0u8; 32];
        OsRng.fill_bytes(&mut wg_pub);
        let mut serial_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut serial_bytes);
        let reg_body = serde_json::to_vec(&build_register_payload(
            &BASE64.encode(wg_pub),
            &hex::encode(serial_bytes),
            &rfc3339_now(),
        ))?;
        let (status, body) = cf_api_request("POST", &format!("/{CF_API_VERSION}/reg"), None, &reg_body).await?;
        if status != 200 {
            return Err(ZhubError::Network(format!(
                "Cloudflare MASQUE registration failed (HTTP {status})"
            )));
        }
        let account: Value = serde_json::from_slice(&body)
            .map_err(|_| ZhubError::Network("Invalid Cloudflare MASQUE registration response".into()))?;
        let account_id = account["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZhubError::Network("Cloudflare MASQUE missing account id".into()))?;
        let token = zeroize::Zeroizing::new(
            account["token"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::Network("Cloudflare MASQUE missing token".into()))?
                .to_owned(),
        );

        let (priv_b64, spki_der) = crypto::generate_p256_keypair()?;
        let enroll_body = serde_json::to_vec(&build_enroll_payload(&BASE64.encode(&spki_der)))?;
        let (e_status, e_body) = cf_api_request(
            "PATCH",
            &format!("/{CF_API_VERSION}/reg/{account_id}"),
            Some(token.as_str()),
            &enroll_body,
        )
        .await?;
        if e_status != 200 {
            return Err(ZhubError::Network(format!(
                "Cloudflare MASQUE key enrollment failed (HTTP {e_status})"
            )));
        }
        let device: Value = serde_json::from_slice(&e_body)
            .map_err(|_| ZhubError::Network("Invalid Cloudflare MASQUE enrollment response".into()))?;
        let peer = &device["config"]["peers"][0];
        let ep_raw = peer["endpoint"]["v4"].as_str().unwrap_or("");
        let ep_host = ep_raw
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(ep_raw)
            .trim_matches(['[', ']']);
        if !valid_edge(ep_host) {
            return Err(ZhubError::Network("Invalid Cloudflare MASQUE endpoint".into()));
        }
        let ipv4 = device["config"]["interface"]["addresses"]["v4"]
            .as_str()
            .unwrap_or("");
        if ipv4.parse::<Ipv4Addr>().is_err() {
            return Err(ZhubError::Network("Invalid Cloudflare MASQUE IPv4 address".into()));
        }
        let ipv6 = device["config"]["interface"]["addresses"]["v6"]
            .as_str()
            .unwrap_or("");
        let peer_pub = peer["public_key"].as_str().unwrap_or("");
        if peer_pub.is_empty() {
            return Err(ZhubError::Network("Cloudflare MASQUE missing peer key".into()));
        }
        let peer_spki = crypto::parse_spki_der(peer_pub)?;
        crypto::verify_spki_is_p256(&peer_spki).map_err(|_| {
            ZhubError::Network(
                "Cloudflare MASQUE returned a non-P256 peer key (enrollment rejected)".into(),
            )
        })?;
        let mut creds = MasqueCredentials::default();
        creds.private_key = priv_b64;
        creds.endpoint_v4 = ep_host.to_string();
        creds.endpoint_pub_key = peer_pub.to_string();
        creds.ipv4 = ipv4.to_string();
        creds.ipv6 = ipv6.to_string();
        let sealed = crypto::seal(&creds)?;
        let val = serde_json::to_value(sealed)?;
        if cfg!(windows) {
            platform::atomic_write_bytes(&pending, &serde_json::to_vec(&val)?, true)?;
        }
        val
    };

    let edge = data["endpoint_v4"]
        .as_str()
        .filter(|v| valid_edge(v))
        .ok_or_else(|| ZhubError::Network("Invalid Cloudflare MASQUE endpoint".into()))?;
    Ok(VpnProfileSecret {
        id: format!("warp-masque-{}", uuid::Uuid::new_v4().simple()),
        name: "Cloudflare WARP (MASQUE)".into(),
        kind: "masque".into(),
        outbound: Some(json!({"type": "masque", "server": edge, "server_port": 443, "credentials": data})),
        endpoint: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
    })
}

fn trace_tls_connector() -> &'static TlsConnector {
    static TRACE_TLS: OnceLock<TlsConnector> = OnceLock::new();
    TRACE_TLS.get_or_init(|| {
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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn trace_once(stack: &stack::StackHandle, ip: IpAddr) -> Result<u32, &'static str> {
    let started = Instant::now();
    let tcp = tokio::time::timeout(
        Duration::from_secs(4),
        stack.connect_tcp(SocketAddr::new(ip, 443)),
    )
    .await
    .map_err(|_| "unreachable")?
    .map_err(|_| "unreachable")?;

    let connector = trace_tls_connector();
    let sni = ServerName::try_from("one.one.one.one").map_err(|_| "tls")?;
    let mut tls = tokio::time::timeout(Duration::from_secs(4), connector.connect(sni, tcp))
        .await
        .map_err(|_| "tls")?
        .map_err(|_| "tls")?;

    tls.write_all(
        b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n",
    )
    .await
    .map_err(|_| "unreachable")?;
    tls.flush().await.map_err(|_| "unreachable")?;

    let mut raw = Vec::with_capacity(1024);
    let mut limited = tls.take(8192);
    tokio::time::timeout(Duration::from_secs(4), limited.read_to_end(&mut raw))
        .await
        .map_err(|_| "unreachable")?
        .map_err(|_| "unreachable")?;

    let text = String::from_utf8_lossy(&raw);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return Err("http");
    }
    if text.lines().any(|l| l == "warp=on" || l == "warp=plus") {
        Ok(started.elapsed().as_millis() as u32)
    } else {
        Err("unverified")
    }
}

async fn verify_tunnel(stack: &stack::StackHandle, budget: Duration) -> Result<u32, &'static str> {
    let ips = [
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
    ];
    let schedule = [(ips[0], 0u64), (ips[1], 1200), (ips[0], 2800)];
    let (tx, mut rx) = tokio::sync::mpsc::channel(schedule.len());
    let mut tasks = Vec::new();
    for (ip, delay_ms) in schedule {
        let st = stack.clone();
        let tx = tx.clone();
        tasks.push(tokio::spawn(async move {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let _ = tx.send(trace_once(&st, ip).await).await;
        }));
    }
    drop(tx);
    let deadline = Instant::now() + budget;
    let mut reason = "unreachable";
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(Ok(rtt))) => {
                for t in tasks {
                    t.abort();
                }
                return Ok(rtt);
            }
            Ok(Some(Err(err))) => {
                if err == "unverified" || reason == "unreachable" {
                    reason = err;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    for t in tasks {
        t.abort();
    }
    Err(reason)
}

struct ActiveStack {
    _transport: transport::MasqueTransport,
    stack: stack::StackGuard,
}

async fn connect_candidate(
    data_dir: &Path,
    creds: &MasqueCredentials,
    cand: &Candidate,
) -> Result<(ActiveStack, u32), &'static str> {
    let ip: IpAddr = cand.endpoint.parse().map_err(|_| "credentials")?;
    let addr = SocketAddr::new(ip, cand.remote_port);
    let ipv4: Ipv4Addr = creds.ipv4.parse().map_err(|_| "credentials")?;
    let ipv6: Option<Ipv6Addr> = creds.ipv6.parse().ok();

    let is_h2 = cand.op == "h2" || cand.op == "h2-split";
    let alpn: &[u8] = if is_h2 { b"h2" } else { b"h3" };
    let tls_cfg = crypto::build_tls_config(creds, alpn).map_err(|e| {
        append_diag_log(data_dir, &format!("{} tls_cfg err: {e}", cand.label));
        "credentials"
    })?;

    let mut tr = match cand.op {
        "h3" | "h3-alt" => transport::connect_h3(addr, tls_cfg, cand.sni).await,
        "h2" => transport::connect_h2(addr, tls_cfg, false, cand.sni).await,
        "h2-split" => transport::connect_h2(addr, tls_cfg, true, cand.sni).await,
        _ => return Err("credentials"),
    }
    .map_err(|e| {
        append_diag_log(data_dir, &format!("{} transport err: {e}", cand.label));
        transport::classify_error(&e)
    })?;

    let net_tx = tr.tx.clone();
    let net_rx = std::mem::replace(&mut tr.rx, tokio::sync::mpsc::channel(1).1);
    let stack = stack::spawn_stack(ipv4, ipv6, net_tx, net_rx);

    match verify_tunnel(&stack.handle, Duration::from_secs(7)).await {
        Ok(rtt) => {
            append_diag_log(data_dir, &format!("{} CONNECTED rtt={rtt}ms", cand.label));
            Ok((
                ActiveStack {
                    _transport: tr,
                    stack,
                },
                rtt,
            ))
        }
        Err(reason) => {
            append_diag_log(data_dir, &format!("{} verify err: {reason}", cand.label));
            Err(reason)
        }
    }
}

fn reason_ru(code: &'static str) -> &'static str {
    match code {
        "credentials" => "ключ профиля недоступен. Создайте профиль WARP на этом ПК",
        "local" => "не удалось запустить локальный прокси",
        "tls" => "ошибка TLS/рукопожатия Cloudflare",
        "refused" => "соединение отклонено",
        "timeout" => "тайм-аут подключения",
        "blocked" => "соединение сброшено или заблокировано",
        "unreachable" => "нет ответа через туннель",
        "http" => "ошибка HTTP при проверке Cloudflare",
        "unverified" => "Cloudflare не подтвердил WARP",
        _ => "неожиданный сбой MASQUE",
    }
}

async fn race_wave(
    data_dir: &Path,
    creds: &MasqueCredentials,
    candidates: Vec<Candidate>,
) -> Result<(ActiveStack, Candidate, u32), Vec<String>> {
    let mut set = tokio::task::JoinSet::new();
    for cand in candidates {
        let dir = data_dir.to_path_buf();
        let c = creds.clone();
        set.spawn(async move {
            let res = connect_candidate(&dir, &c, &cand).await;
            (cand, res)
        });
    }
    let mut failures = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((cand, Ok((session, rtt)))) => {
                set.abort_all();
                return Ok((session, cand, rtt));
            }
            Ok((cand, Err(code))) => {
                failures.push(format!("{} — {}", cand.label, reason_ru(code)));
            }
            Err(_) => {
                failures.push("сбой задачи WARP".to_owned());
            }
        }
    }
    Err(failures)
}

pub struct Tunnel {
    task: JoinHandle<()>,
    state: Arc<AtomicU8>,
    edge: String,
    active_target: Arc<std::sync::Mutex<String>>,
    last_rtt: Arc<std::sync::Mutex<Option<(u32, u64)>>>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Tunnel {
    pub fn status(&self) -> &'static str {
        match self.state.load(Ordering::Acquire) {
            1 | 3 => "h3",
            2 => "h2",
            _ => "reconnecting",
        }
    }

    pub fn recent_ping(&self) -> Option<crate::types::PingResult> {
        let (ms, tested_at) = (*self.last_rtt.lock().ok()?)?;
        if unix_now_secs().saturating_sub(tested_at) > 180 {
            return None;
        }
        let method = match self.status() {
            "h3" => "H3",
            "h2" => "H2",
            _ => return None,
        };
        Some(crate::types::PingResult {
            ok: true,
            ms: Some(ms),
            error: String::new(),
            method: method.into(),
            target: self.target(),
            tested_at,
        })
    }

    pub fn target(&self) -> String {
        self.active_target
            .lock()
            .ok()
            .map(|s| s.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.edge.clone())
    }

    pub fn peer_ips(&self) -> Vec<IpAddr> {
        all_edge_ips(&self.edge)
    }

    pub fn exclude(&self, cfg: &mut Value) -> ZhubResult<()> {
        let tun = cfg["inbounds"]
            .as_array_mut()
            .and_then(|v| v.iter_mut().find(|ib| ib["type"] == "tun"))
            .ok_or_else(|| ZhubError::Config("Missing MASQUE TUN".into()))?;
        if tun["route_exclude_address"].is_null() {
            tun["route_exclude_address"] = json!([]);
        }
        let list = tun["route_exclude_address"]
            .as_array_mut()
            .ok_or_else(|| ZhubError::Config("Invalid TUN exclusions".into()))?;
        for ip in self.peer_ips() {
            let mask = if ip.is_ipv4() { 32 } else { 128 };
            let item = json!(format!("{ip}/{mask}"));
            if !list.contains(&item) {
                list.push(item);
            }
        }
        Ok(())
    }
}

pub async fn prepare(paths: &AppPaths, profile: &mut VpnProfileSecret) -> ZhubResult<Tunnel> {
    crate::init_crypto_provider();
    let mut data = profile
        .outbound
        .take()
        .ok_or_else(|| ZhubError::Config("Missing MASQUE credentials".into()))?;
    let edge = data["credentials"]["endpoint_v4"]
        .as_str()
        .filter(|s| valid_edge(s))
        .ok_or_else(|| ZhubError::Config("Invalid Cloudflare edge".into()))?
        .to_owned();
    let raw_creds: MasqueCredentials = serde_json::from_value(data["credentials"].take())
        .map_err(|_| ZhubError::Config("Invalid MASQUE credential structure".into()))?;
    let creds = crypto::unseal(&raw_creds)?;
    let spki_ok = crypto::parse_spki_der(&creds.endpoint_pub_key)
        .and_then(|bytes| crypto::verify_spki_is_p256(&bytes));
    if spki_ok.is_err() {
        return Err(ZhubError::Config(
            "Профиль MASQUE повреждён (нужен перевыпуск). Удалите профиль WARP (MASQUE) и создайте его заново."
                .into(),
        ));
    }
    let password = uuid::Uuid::new_v4().simple().to_string();

    let (wave1, wave2) = build_waves(&edge);
    let mut failures = Vec::new();
    let mut winner_opt = None;
    for wave in [wave1.clone(), wave2.clone()] {
        match race_wave(&paths.data_dir, &creds, wave).await {
            Ok(win) => {
                winner_opt = Some(win);
                break;
            }
            Err(mut wave_failures) => failures.append(&mut wave_failures),
        }
    }
    let (initial_active, winner, initial_rtt) = winner_opt
        .ok_or_else(|| ZhubError::Network(format!("WARP MASQUE. {}", failures.join(". "))))?;

    let stack_slot = Arc::new(std::sync::RwLock::new(initial_active.stack.handle.clone()));
    let socks = socks5::start(0, password.clone(), stack_slot.clone())
        .await
        .map_err(|e| ZhubError::Network(format!("WARP MASQUE local SOCKS5 failed: {e}")))?;
    let port = socks.port;

    let mut out = json!({
        "type": "socks",
        "server": "127.0.0.1",
        "server_port": port,
        "version": "5",
        "username": "zhub",
        "password": password,
    });
    if let Some(lo) = platform::loopback_interface_name() {
        out["bind_interface"] = json!(lo);
    }
    profile.outbound = Some(out);
    profile.kind = "socks".into();

    let state = Arc::new(AtomicU8::new(winner.mode_code()));
    let live = state.clone();
    let active_target = Arc::new(std::sync::Mutex::new(winner.endpoint.clone()));
    let target_slot = active_target.clone();
    let last_rtt = Arc::new(std::sync::Mutex::new(Some((initial_rtt, unix_now_secs()))));
    let rtt_slot = last_rtt.clone();
    let data_dir = paths.data_dir.clone();

    let mut active_session = Some(initial_active);
    let task = tokio::spawn(async move {
        let _socks = socks;
        loop {
            if let Some(ref cur) = active_session {
                let died = tokio::select! {
                    _ = cur.stack.dead.notified() => true,
                    _ = tokio::time::sleep(Duration::from_secs(25)) => false,
                };
                if !died {
                    if let Ok(rtt) = verify_tunnel(&cur.stack.handle, Duration::from_secs(6)).await {
                        if let Ok(mut slot) = rtt_slot.lock() {
                            *slot = Some((rtt, unix_now_secs()));
                        }
                        continue;
                    }
                    // Retry once to avoid dropping active voice calls on transient jitter.
                    if let Ok(rtt) = verify_tunnel(&cur.stack.handle, Duration::from_secs(6)).await {
                        if let Ok(mut slot) = rtt_slot.lock() {
                            *slot = Some((rtt, unix_now_secs()));
                        }
                        continue;
                    }
                }
                append_diag_log(
                    &data_dir,
                    &format!("SESSION DIED (dead={died}) — fast parallel reconnect"),
                );
            }
            live.store(0, Ordering::Release);
            if let Ok(mut slot) = rtt_slot.lock() {
                *slot = None;
            }
            drop(active_session.take());

            let mut delay = 2u64;
            loop {
                let mut reconnected = None;
                for wave in [wave1.clone(), wave2.clone()] {
                    if let Ok(win) = race_wave(&data_dir, &creds, wave).await {
                        reconnected = Some(win);
                        break;
                    }
                }
                if let Some((new_active, new_winner, rtt)) = reconnected {
                    *stack_slot.write().unwrap_or_else(|e| e.into_inner()) =
                        new_active.stack.handle.clone();
                    if let Ok(mut slot) = target_slot.lock() {
                        *slot = new_winner.endpoint.clone();
                    }
                    if let Ok(mut slot) = rtt_slot.lock() {
                        *slot = Some((rtt, unix_now_secs()));
                    }
                    live.store(new_winner.mode_code(), Ordering::Release);
                    append_diag_log(
                        &data_dir,
                        &format!("RECONNECTED via {} rtt={rtt}ms", new_winner.label),
                    );
                    active_session = Some(new_active);
                    break;
                }
                tokio::time::sleep(Duration::from_secs(delay)).await;
                delay = (delay * 2).min(10);
            }
        }
    });

    Ok(Tunnel {
        task,
        state,
        edge,
        active_target,
        last_rtt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_preflight_pending_distinguishes_absent_unreadable_and_saved() {
        let dir = tempfile::tempdir().unwrap();
        let pending = dir.path().join("masque-pending.json");
        assert!(load_pending_registration(&pending).unwrap().is_none());
        std::fs::create_dir(&pending).unwrap();
        assert!(load_pending_registration(&pending).is_err(), "must not treat an unusable entry as absent");
        assert!(pending.is_dir());
        std::fs::remove_dir(&pending).unwrap();
        let malformed = b"not-json";
        std::fs::write(&pending, malformed).unwrap();
        assert!(load_pending_registration(&pending).is_err());
        assert_eq!(std::fs::read(&pending).unwrap(), malformed);
        // Synthetic cache shape only. Never decrypt, connect or use a real registration.
        let staged = br#"{"private_key":"dpapi:fixture-only","marker":"existing"}"#;
        std::fs::write(&pending, staged).unwrap();
        let cached = load_pending_registration(&pending).unwrap().unwrap();
        assert_eq!(cached["marker"], "existing");
        assert_eq!(std::fs::read(&pending).unwrap(), staged);
    }

    #[test]
    fn only_warp_addresses_are_accepted() {
        assert!(valid_edge("162.159.197.2"));
        for bad in ["127.0.0.1", "10.0.0.1", "::1", "localhost", "8.8.8.8"] {
            assert!(!valid_edge(bad));
        }
    }

    #[test]
    fn registration_payloads_use_tunnel_type_and_reject_wireguard_keys() {
        let reg = build_register_payload("AAAA", "0123456789abcdef", "2026-01-01T00:00:00.000+00:00");
        assert_eq!(reg["tunnel_type"], "wireguard");
        assert!(reg.get("tun_type").is_none());

        let enroll = build_enroll_payload("BBBB");
        assert_eq!(enroll["tunnel_type"], "masque");
        assert_eq!(enroll["key_type"], "secp256r1");
        assert!(enroll.get("tun_type").is_none());

        // 32-byte Curve25519 WireGuard key must be rejected as MASQUE P-256 SPKI.
        let wg_key = [0x42u8; 32];
        assert!(crypto::verify_spki_is_p256(&wg_key).is_err());
    }

    #[tokio::test]
    #[ignore = "live network test against Cloudflare WARP MASQUE"]
    async fn live_pure_rust_masque_register_and_connect() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths {
            config_dir: dir.path().join("config"),
            data_dir: dir.path().join("data"),
            state_file: dir.path().join("config").join("state.json"),
            secrets_file: dir.path().join("config").join("secrets.json"),
            custom_strategies_dir: dir.path().join("config").join("strategies"),
            zapret_dir: dir.path().join("data").join("zapret"),
            zapret2_dir: dir.path().join("data").join("zapret2"),
            lua_dir: dir.path().join("data").join("zapret2").join("lua"),
            lists_dir: dir.path().join("data").join("lists"),
            fake_dir: dir.path().join("data").join("fake"),
            backup_dir: dir.path().join("data").join("backups"),
        };
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::create_dir_all(&paths.config_dir).unwrap();

        let mut profile = register(&paths).await.expect("MASQUE register failed");
        let tunnel = prepare(&paths, &mut profile)
            .await
            .expect("MASQUE prepare failed");
        let status = tunnel.status();
        assert!(matches!(status, "h3" | "h2"), "unexpected status: {status}");
        let log_text = std::fs::read_to_string(paths.data_dir.join("masque.log")).unwrap_or_default();
        println!("MASQUE LIVE OK status={status} target={}\n{log_text}", tunnel.target());
    }

    #[tokio::test]
    #[ignore = "live network test against Cloudflare WARP MASQUE with SNI masquerade"]
    async fn live_masque_sni_masquerade_h3_and_h2() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths {
            config_dir: dir.path().join("config"),
            data_dir: dir.path().join("data"),
            state_file: dir.path().join("config").join("state.json"),
            secrets_file: dir.path().join("config").join("secrets.json"),
            custom_strategies_dir: dir.path().join("config").join("strategies"),
            zapret_dir: dir.path().join("data").join("zapret"),
            zapret2_dir: dir.path().join("data").join("zapret2"),
            lua_dir: dir.path().join("data").join("zapret2").join("lua"),
            lists_dir: dir.path().join("data").join("lists"),
            fake_dir: dir.path().join("data").join("fake"),
            backup_dir: dir.path().join("data").join("backups"),
        };
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::create_dir_all(&paths.config_dir).unwrap();

        let mut profile = register(&paths).await.expect("MASQUE register failed");
        let mut data = profile.outbound.take().expect("missing outbound");
        let raw_creds: MasqueCredentials =
            serde_json::from_value(data["credentials"].take()).expect("bad creds");
        let creds = crypto::unseal(&raw_creds).expect("unseal failed");

        let required = [
            Candidate {
                endpoint: "162.159.198.2".to_owned(),
                remote_port: 443,
                op: "h2-split",
                sni: "vk.com",
                label: "HTTP/2 TCP (DPI-split vk.com) 162.159.198.2:443".to_owned(),
            },
            Candidate {
                endpoint: "162.159.198.2".to_owned(),
                remote_port: 4443,
                op: "h2-split",
                sni: "ozon.ru",
                label: "HTTP/2 TCP (DPI-split ozon.ru) 162.159.198.2:4443".to_owned(),
            },
            Candidate {
                endpoint: "162.159.198.2".to_owned(),
                remote_port: 8443,
                op: "h2-split",
                sni: "ya.ru",
                label: "HTTP/2 TCP (DPI-split ya.ru) 162.159.198.2:8443".to_owned(),
            },
        ];
        let optional = [
            Candidate {
                endpoint: "162.159.199.2".to_owned(),
                remote_port: 443,
                op: "h2-split",
                sni: "vk.com",
                label: "HTTP/2 TCP (DPI-split vk.com) 162.159.199.2:443".to_owned(),
            },
            Candidate {
                endpoint: "162.159.198.2".to_owned(),
                remote_port: 443,
                op: "h3",
                sni: transport::CONNECT_SNI,
                label: "HTTP/3 UDP 162.159.198.2:443".to_owned(),
            },
            Candidate {
                endpoint: "162.159.198.2".to_owned(),
                remote_port: 443,
                op: "h3",
                sni: "vk.com",
                label: "HTTP/3 UDP (SNI vk.com) 162.159.198.2:443".to_owned(),
            },
        ];

        for cand in &required {
            let (s, rtt) = connect_candidate(&paths.data_dir, &creds, cand)
                .await
                .unwrap_or_else(|e| panic!("{} failed: {e}", cand.label));
            println!("REQUIRED OK {} rtt={rtt}ms", cand.label);
            drop(s);
        }
        for cand in &optional {
            match connect_candidate(&paths.data_dir, &creds, cand).await {
                Ok((s, rtt)) => {
                    println!("OPTIONAL OK {} rtt={rtt}ms", cand.label);
                    drop(s);
                }
                Err(e) => {
                    println!("OPTIONAL ERR {} err={e}", cand.label);
                }
            }
        }
        let log_text = std::fs::read_to_string(paths.data_dir.join("masque.log")).unwrap_or_default();
        println!("--- masque.log ---\n{log_text}");
    }
}
