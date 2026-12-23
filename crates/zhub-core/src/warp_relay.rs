//! Local UDP relay that prepends AmneziaWG-style random junk packets before
//! WireGuard Handshake Initiation packets (`len == 148 && buf[0] == 1`).
//!
//! Official `sing-box` refuses AmneziaWG parameters (`Jc`/`Jmin`/`Jmax`). By
//! pointing `sing-box`'s WireGuard endpoint at `127.0.0.1:<ephemeral>` and
//! forwarding through this relay (with `route_exclude_address` + Windows
//! interface pinning), Cloudflare WARP gets DPI junk-packet obfuscation AND
//! full per-app / per-domain split routing + `Zapret + VPN`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use tokio::net::UdpSocket;

use crate::error::{ZhubError, ZhubResult};
use crate::types::AwgJunkConfig;

#[derive(Debug)]
pub struct WarpRelay(tokio::task::JoinHandle<()>);

impl Drop for WarpRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn start(remote: SocketAddr, junk: AwgJunkConfig) -> io::Result<(Arc<WarpRelay>, u16)> {
    let local = UdpSocket::bind("127.0.0.1:0").await?;
    let local_port = local.local_addr()?.port();

    let bind_addr = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let upstream = UdpSocket::bind(bind_addr).await?;
    #[cfg(windows)]
    {
        crate::direct_relay::pin(&upstream, remote.ip())?;
    }
    upstream.connect(remote).await?;

    let jc = junk.jc.clamp(1, 10);
    let jmin = junk.jmin.clamp(16, 1024);
    let jmax = junk.jmax.clamp(jmin, 1280);

    let handle = tokio::spawn(async move {
        let mut buf_in = vec![0u8; 65535];
        let mut buf_out = vec![0u8; 65535];
        let mut last_client: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                res = local.recv_from(&mut buf_in) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!("warp_relay local recv error (continuing): {e}");
                            continue;
                        }
                    };
                    last_client = Some(peer);

                    // WireGuard Handshake Initiation is always 148 bytes with message type 1.
                    // Send AmneziaWG junk packets (first byte >= 5 so WARP ignores them safely).
                    if n == 148 && buf_in[0] == 1 {
                        let span = (jmax - jmin) as u32 + 1;
                        for _ in 0..jc {
                            let len = jmin as usize + (OsRng.next_u32() % span) as usize;
                            let mut pkt = vec![0u8; len];
                            OsRng.fill_bytes(&mut pkt);
                            pkt[0] = (pkt[0] % 250) + 5;
                            let _ = upstream.send(&pkt).await;
                        }
                    }

                    let _ = upstream.send(&buf_in[..n]).await;
                }
                res = upstream.recv(&mut buf_out) => {
                    let n = match res {
                        Ok(n) => n,
                        Err(e) => {
                            // Ignore transient ICMP errors (ECONNREFUSED/EHOSTUNREACH/WSAECONNRESET)
                            // so junk packets or brief ISP hiccups never kill the tunnel permanently.
                            tracing::debug!("warp_relay upstream recv error (continuing): {e}");
                            continue;
                        }
                    };
                    if let Some(client) = last_client {
                        let _ = local.send_to(&buf_out[..n], client).await;
                    }
                }
            }
        }
    });

    Ok((Arc::new(WarpRelay(handle)), local_port))
}

async fn resolve_remote(host: &str, port: u16) -> ZhubResult<SocketAddr> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((trimmed, port)),
    )
    .await
    .map_err(|_| ZhubError::Network("WARP relay DNS lookup timed out".to_string()))?
    .map_err(|e| ZhubError::Network(format!("WARP relay DNS lookup failed: {e}")))?;
    let mut fallback = None;
    for sa in addrs {
        if sa.is_ipv4() {
            return Ok(sa);
        }
        if fallback.is_none() {
            fallback = Some(sa);
        }
    }
    fallback.ok_or_else(|| ZhubError::Network("WARP relay DNS returned no addresses".to_string()))
}

pub async fn attach_to_singbox_config(
    cfg: &mut Value,
    junk: &AwgJunkConfig,
) -> ZhubResult<Arc<WarpRelay>> {
    let peer = cfg
        .pointer("/endpoints/0/peers/0")
        .ok_or_else(|| ZhubError::Config("WARP sing-box config missing endpoint peer".to_string()))?;
    let host = peer
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ZhubError::Config("WARP sing-box peer missing address".to_string()))?
        .to_string();
    let port = peer
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .unwrap_or(2408);

    let remote_addr = resolve_remote(&host, port).await?;
    let (relay, local_port) = start(remote_addr, junk.clone())
        .await
        .map_err(|e| ZhubError::Platform(format!("Failed to start WARP AmneziaWG relay: {e}")))?;

    // Exclude the real remote IP from the TUN route table so both Windows & Linux
    // send the relay's upstream packets directly out the physical NIC.
    let cidr = format!(
        "{}/{}",
        remote_addr.ip(),
        if remote_addr.is_ipv4() { 32 } else { 128 }
    );
    if let Some(inbounds) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        if let Some(tun) = inbounds
            .iter_mut()
            .find(|ib| ib.get("type").and_then(|t| t.as_str()) == Some("tun"))
            .and_then(|v| v.as_object_mut())
        {
            let arr = tun
                .entry("route_exclude_address".to_string())
                .or_insert_with(|| json!([]));
            if let Some(list) = arr.as_array_mut() {
                if !list.iter().any(|v| v.as_str() == Some(cidr.as_str())) {
                    list.push(json!(cidr));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(ep) = cfg
        .pointer_mut("/endpoints/0")
        .and_then(|v| v.as_object_mut())
    {
        // Under auto_detect_interface: true, sing-box on Linux binds UDP sockets with
        // SO_BINDTODEVICE(physical_nic), which rejects packets sent to 127.0.0.1.
        ep.insert("bind_interface".to_string(), json!("lo"));
    }

    if let Some(peer_mut) = cfg
        .pointer_mut("/endpoints/0/peers/0")
        .and_then(|v| v.as_object_mut())
    {
        peer_mut.insert("address".to_string(), json!("127.0.0.1"));
        peer_mut.insert("port".to_string(), json!(local_port));
    }

    Ok(relay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn warp_relay_injects_junk_before_wireguard_handshake_and_relays_replies() {
        let mock_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = mock_server.local_addr().unwrap();

        let junk = AwgJunkConfig {
            jc: 4,
            jmin: 40,
            jmax: 70,
        };
        let (_relay, local_port) = start(remote_addr, junk).await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr: SocketAddr = format!("127.0.0.1:{local_port}").parse().unwrap();

        let mut handshake = vec![0x42u8; 148];
        handshake[0] = 1; // WireGuard Handshake Initiation
        client.send_to(&handshake, relay_addr).await.unwrap();

        let mut recv_buf = vec![0u8; 2048];
        let mut sender_addr = None;
        for i in 0..4 {
            let (n, from) = tokio::time::timeout(
                Duration::from_secs(2),
                mock_server.recv_from(&mut recv_buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert!((40..=70).contains(&n), "junk packet {i} len {n} out of range");
            assert!(recv_buf[0] >= 5, "junk packet {i} first byte {} < 5", recv_buf[0]);
            sender_addr = Some(from);
        }

        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            mock_server.recv_from(&mut recv_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(n, 148);
        assert_eq!(&recv_buf[..n], handshake.as_slice());

        let reply = vec![0x02u8; 92]; // WireGuard Handshake Response
        mock_server.send_to(&reply, sender_addr.unwrap()).await.unwrap();

        let (rn, _) = tokio::time::timeout(
            Duration::from_secs(2),
            client.recv_from(&mut recv_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(rn, 92);
        assert_eq!(&recv_buf[..rn], reply.as_slice());
    }
}
