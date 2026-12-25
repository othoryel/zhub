//! Loopback-only authenticated SOCKS5 server (TCP CONNECT + UDP ASSOCIATE)
//! backed by the pure-Rust `smoltcp` userspace stack.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use super::stack::StackHandle;

pub(crate) struct SocksServer {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for SocksServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn start(
    port: u16,
    password: String,
    stack: Arc<RwLock<StackHandle>>,
) -> io::Result<SocksServer> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let bound_port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        let mut set = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = set.join_next(), if !set.is_empty() => {}
                res = listener.accept(), if set.len() < 1024 => {
                    let Ok((client, _)) = res else {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    };
                    let _ = client.set_nodelay(true);
                    let pw = password.clone();
                    let st = stack.read().unwrap_or_else(|e| e.into_inner()).clone();
                    set.spawn(async move {
                        let _ = serve_client(client, &pw, st).await;
                    });
                }
                else => break,
            }
        }
    });
    Ok(SocksServer {
        port: bound_port,
        task,
    })
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 frame")
}

async fn read_field(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let len = stream.read_u8().await? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn parse_addr(buf: &[u8], stack: &StackHandle) -> io::Result<(SocketAddr, usize)> {
    let mut off = match buf.first() {
        Some(1) => 5,
        Some(4) => 17,
        Some(3) if buf.len() > 1 => 2 + buf[1] as usize,
        _ => return Err(invalid()),
    };
    if buf.len() < off + 2 {
        return Err(invalid());
    }
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    let ip = match buf[0] {
        1 => IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4])),
        4 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[1..17]);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => {
            let host = std::str::from_utf8(&buf[2..off]).map_err(|_| invalid())?;
            stack.resolve_dns(host).await?
        }
    };
    off += 2;
    Ok((SocketAddr::new(ip, port), off))
}

async fn serve_client(
    mut client: TcpStream,
    password: &str,
    stack: StackHandle,
) -> io::Result<()> {
    let (cmd, dst) = tokio::time::timeout(Duration::from_secs(10), async {
        if client.read_u8().await? != 5 || !read_field(&mut client).await?.contains(&2) {
            return Err(invalid());
        }
        client.write_all(&[5, 2]).await?;
        if client.read_u8().await? != 1
            || read_field(&mut client).await? != b"zhub"
            || !bool::from(read_field(&mut client).await?.ct_eq(password.as_bytes()))
        {
            let _ = client.write_all(&[1, 1]).await;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "auth failed"));
        }
        client.write_all(&[1, 0]).await?;
        let mut head = [0u8; 4];
        client.read_exact(&mut head).await?;
        if head[0] != 5 || head[2] != 0 {
            return Err(invalid());
        }
        let mut buf = vec![head[3]];
        let extra = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let len = client.read_u8().await?;
                buf.push(len);
                len as usize
            }
            _ => return Err(invalid()),
        };
        let pos = buf.len();
        buf.resize(pos + extra + 2, 0);
        client.read_exact(&mut buf[pos..]).await?;
        let (addr, _) = parse_addr(&buf, &stack).await?;
        Ok((head[1], addr))
    })
    .await??;

    match cmd {
        1 => {
            let mut remote = match stack.connect_tcp(dst).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return Err(e);
                }
            };
            client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            Ok(())
        }
        3 => {
            let local_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            #[cfg(windows)]
            crate::direct_relay::disable_udp_connreset(&local_udp);
            let [hi, lo] = local_udp.local_addr()?.port().to_be_bytes();
            client
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                .await?;
            let mut remote_udp = stack.bind_udp().await?;
            let mut buf = vec![0u8; 65535];
            let mut source: Option<SocketAddr> = None;
            loop {
                tokio::select! {
                    _ = client.read_u8() => break,
                    _ = tokio::time::sleep(Duration::from_secs(180)) => break,
                    pkt = local_udp.recv_from(&mut buf) => {
                        let Ok((n, from)) = pkt else { continue };
                        if !from.ip().is_loopback() || source.is_some_and(|s| s != from) || n < 4 || buf[..3] != [0, 0, 0] {
                            continue;
                        }
                        if let Ok((target, used)) = parse_addr(&buf[3..n], &stack).await {
                            source = Some(from);
                            if remote_udp.send_to(target, buf[3 + used..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                    pkt = remote_udp.recv_from() => {
                        let Some((from, data)) = pkt else { break };
                        let Some(dst) = source else { continue };
                        let mut out = vec![0u8, 0, 0];
                        match from.ip() {
                            IpAddr::V4(ip) => { out.push(1); out.extend_from_slice(&ip.octets()); }
                            IpAddr::V6(ip) => { out.push(4); out.extend_from_slice(&ip.octets()); }
                        }
                        out.extend_from_slice(&from.port().to_be_bytes());
                        out.extend_from_slice(&data);
                        let _ = local_udp.send_to(&out, dst).await;
                    }
                }
            }
            Ok(())
        }
        _ => {
            let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            Err(invalid())
        }
    }
}
