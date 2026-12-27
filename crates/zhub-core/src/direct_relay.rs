//! WinDivert's network layer cannot distinguish two outputs of the same
//! process by PID. Give the explicitly direct sockets their own local ports
//! outside the Windows default dynamic range, excluded in both directions.
//! This listener exists only during a split session, ready for live direct rules.
use serde_json::{json, Value};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::Semaphore,
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

const FIRST: u16 = 36000;
const LAST: u16 = 39999;
const MAX_UDP_SESSIONS: usize = 256;
pub const FILTER: &str = " and (not tcp or (outbound and (tcp.SrcPort < 36000 or tcp.SrcPort > 39999)) or (inbound and (tcp.DstPort < 36000 or tcp.DstPort > 39999))) and (not udp or (outbound and (udp.SrcPort < 36000 or udp.SrcPort > 39999)) or (inbound and (udp.DstPort < 36000 or udp.DstPort > 39999)))";

#[derive(Debug)]
pub struct Relay(tokio::task::JoinHandle<()>);
impl Drop for Relay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn start() -> io::Result<(Arc<Relay>, Value)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let mut ob = json!({"tag":"bypass","type":"socks","server":"127.0.0.1","server_port":port,
        "version":"5","username":"local","password":secret});
    if let Some(lo) = crate::platform::loopback_interface_name() {
        ob["bind_interface"] = json!(lo);
    }
    let handle = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        let udp_sem = Arc::new(Semaphore::new(MAX_UDP_SESSIONS));
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
                res = listener.accept(), if tasks.len() < 2048 => {
                    let Ok((socket, _)) = res else {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    };
                    let password = secret.clone();
                    let udp_sem = Arc::clone(&udp_sem);
                    tasks.spawn(async move { let _ = serve(socket, password, udp_sem).await; });
                }
                else => break,
            }
        }
    });
    Ok((Arc::new(Relay(handle)), ob))
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

async fn field(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; stream.read_u8().await? as usize];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn destination(buf: &[u8]) -> io::Result<(SocketAddr, usize)> {
    let mut offset = match buf.first() {
        Some(1) => 5,
        Some(4) => 17,
        Some(3) if buf.len() > 1 => 2 + buf[1] as usize,
        _ => return Err(invalid()),
    };
    if buf.len() < offset + 2 {
        return Err(invalid());
    }
    let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    let ip = match buf[0] {
        1 => IpAddr::from(<[u8; 4]>::try_from(&buf[1..5]).unwrap()),
        4 => IpAddr::from(<[u8; 16]>::try_from(&buf[1..17]).unwrap()),
        _ => {
            let host = std::str::from_utf8(&buf[2..offset]).map_err(|_| invalid())?;
            if let Some(ip) = crate::combined::resolve_host_direct_udp(host).await.into_iter().next() {
                ip
            } else {
                tokio::net::lookup_host((host, port))
                    .await?
                    .next()
                    .ok_or_else(invalid)?
                    .ip()
            }
        }
    };
    offset += 2;
    Ok((SocketAddr::new(ip, port), offset))
}

// Select the physical default route interface index, skipping our TUN even during reconnect.
pub(crate) fn physical_default_interface_index(v4: bool) -> io::Result<u32> {
    // SAFETY: IP Helper allocates a contiguous table containing NumEntries rows.
    // Copy the chosen index and release the table immediately.
    unsafe {
        let mut table = std::ptr::null_mut();
        let err = GetIpForwardTable2(if v4 { AF_INET } else { AF_INET6 }, &mut table);
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let selected = rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0)
            .filter_map(|r| {
                let mut row: MIB_IF_ROW2 = std::mem::zeroed();
                row.InterfaceIndex = r.InterfaceIndex;
                if GetIfEntry2(&mut row) != 0 || row.OperStatus != 1 {
                    return None;
                }
                let alias = String::from_utf16_lossy(&row.Alias);
                if alias.trim_end_matches('\0').eq_ignore_ascii_case("zh-tun") {
                    return None;
                }
                let mut iface: MIB_IPINTERFACE_ROW = std::mem::zeroed();
                iface.Family = if v4 { AF_INET } else { AF_INET6 };
                iface.InterfaceIndex = r.InterfaceIndex;
                let metric = if GetIpInterfaceEntry(&mut iface) == 0 {
                    iface.Metric
                } else {
                    0
                };
                Some((r.Metric.saturating_add(metric), r.InterfaceIndex))
            })
            .min();
        FreeMibTable(table.cast());
        selected
            .map(|(_, index)| index)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NetworkUnreachable))
    }
}

/// Returns a routable unicast source IP belonging to the physical default interface
/// (never `zh-tun`), so Windows Strong Host Send forces ICMP echo probes directly
/// out the physical NIC instead of into `zh-tun`.
pub(crate) fn physical_default_source_ip(v4: bool) -> io::Result<IpAddr> {
    let index = physical_default_interface_index(v4)?;
    // SAFETY: IP Helper allocates a contiguous MIB_UNICASTIPADDRESS_TABLE freed via FreeMibTable.
    unsafe {
        let mut table = std::ptr::null_mut();
        let err = GetUnicastIpAddressTable(if v4 { AF_INET } else { AF_INET6 }, &mut table);
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut best: Option<(u8, IpAddr)> = None;
        for row in rows {
            if row.InterfaceIndex != index {
                continue;
            }
            let ip = if v4 {
                let raw = row.Address.Ipv4.sin_addr.S_un.S_addr;
                let v4_addr = std::net::Ipv4Addr::from(raw.to_ne_bytes());
                if v4_addr.is_loopback() || v4_addr.is_unspecified() || v4_addr.is_link_local() {
                    continue;
                }
                IpAddr::V4(v4_addr)
            } else {
                let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
                let v6_addr = std::net::Ipv6Addr::from(bytes);
                let seg0 = v6_addr.segments()[0];
                if v6_addr.is_loopback()
                    || v6_addr.is_unspecified()
                    || (seg0 & 0xffc0) == 0xfe80
                {
                    continue;
                }
                IpAddr::V6(v6_addr)
            };
            // Prefer IpDadStatePreferred (4) over tentative/deprecated addresses.
            let rank = if row.DadState == 4 { 0u8 } else { 1u8 };
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                best = Some((rank, ip));
            }
        }
        FreeMibTable(table.cast());
        best.map(|(_, ip)| ip)
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))
    }
}

// Select the physical default route, skipping our TUN even during reconnect.
pub(crate) fn pin(socket: &impl std::os::windows::io::AsRawSocket, ip: IpAddr) -> io::Result<()> {
    if ip.is_loopback() {
        return Ok(());
    }
    let v4 = ip.is_ipv4();
    let index = physical_default_interface_index(v4)?;
    unsafe {
        let (level, key, idx) = if v4 {
            (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
        };
        if setsockopt(
            socket.as_raw_socket() as usize,
            level,
            key,
            (&idx as *const u32).cast(),
            4,
        ) != 0
        {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
    }
    Ok(())
}

fn ports(ip: IpAddr) -> impl Iterator<Item = SocketAddr> {
    let start = rand::random::<u16>() % (LAST - FIRST + 1);
    let bind_ip: IpAddr = if ip.is_ipv4() {
        [0; 4].into()
    } else {
        [0; 16].into()
    };
    (0..128).map(move |n| SocketAddr::new(bind_ip, FIRST + (start + n) % (LAST - FIRST + 1)))
}

/// Disable Windows UDP WSAECONNRESET ("ICMP Port Unreachable") notifications on
/// unconnected or connected UDP sockets so transient unreachable errors never
/// abort the relay loop.
#[cfg(windows)]
pub(crate) fn disable_udp_connreset(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *const std::ffi::c_void,
        ) -> i32;
    }
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let mut last_err = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for bind in ports(addr.ip()) {
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        pin(&sock, addr.ip())?;
        if let Err(e) = sock.bind(bind) {
            if e.kind() == io::ErrorKind::AddrInUse {
                last_err = e;
                continue;
            }
            return Err(e);
        }
        match sock.connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                last_err = e;
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err)
}

async fn udp_socket(ip: IpAddr) -> io::Result<UdpSocket> {
    for bind in ports(ip) {
        if let Ok(sock) = UdpSocket::bind(bind).await {
            disable_udp_connreset(&sock);
            pin(&sock, ip)?;
            return Ok(sock);
        }
    }
    Err(io::ErrorKind::AddrNotAvailable.into())
}

async fn serve(mut client: TcpStream, password: String, udp_sem: Arc<Semaphore>) -> io::Result<()> {
    let (cmd, addr) = tokio::time::timeout(Duration::from_secs(8), async {
        if client.read_u8().await? != 5 || !field(&mut client).await?.contains(&2) {
            return Err(invalid());
        }
        client.write_all(&[5, 2]).await?;
        let ver = client.read_u8().await?;
        let user = field(&mut client).await?;
        let pass = field(&mut client).await?;
        if ver != 1
            || !bool::from(user.as_slice().ct_eq(b"local"))
            || !bool::from(pass.as_slice().ct_eq(password.as_bytes()))
        {
            return Err(invalid());
        }
        client.write_all(&[1, 0]).await?;
        let mut head = [0; 4];
        client.read_exact(&mut head).await?;
        if head[0] != 5 || head[2] != 0 {
            return Err(invalid());
        }
        let mut buf = vec![head[3]];
        let size = match head[3] {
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
        buf.resize(pos + size + 2, 0);
        client.read_exact(&mut buf[pos..]).await?;
        Ok((head[1], destination(&buf).await?.0))
    })
    .await??;
    match cmd {
        1 => {
            let mut remote = match tokio::time::timeout(Duration::from_secs(15), connect(addr)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    let rep = match e.kind() {
                        io::ErrorKind::NetworkUnreachable => 3,
                        io::ErrorKind::HostUnreachable => 4,
                        io::ErrorKind::ConnectionRefused => 5,
                        _ => 1,
                    };
                    let _ = client.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return Err(e);
                }
                Err(_) => {
                    let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
            };
            client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
            tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
        }
        3 => {
            let Ok(_permit) = udp_sem.try_acquire_owned() else {
                let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            };
            let local = UdpSocket::bind("127.0.0.1:0").await?;
            disable_udp_connreset(&local);
            let [hi, lo] = local.local_addr()?.port().to_be_bytes();
            client
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                .await?;
            tokio::select! {
                _=client.read_u8()=> (),
                result=udp(local)=> result?,
            }
        }
        _ => return Err(invalid()),
    }
    Ok(())
}

async fn udp(local: UdpSocket) -> io::Result<()> {
    let mut buf = vec![0u8; 65535];
    let mut peers = std::collections::HashSet::new();
    let mut source = None;
    let mut remote_v4: Option<(UdpSocket, Vec<u8>)> = None;
    let mut remote_v6: Option<(UdpSocket, Vec<u8>)> = None;
    loop {
        tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(120))=>return Ok(()),
            packet=local.recv_from(&mut buf)=>{
                let (n,from)=match packet {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if !from.ip().is_loopback() || source.is_some_and(|s|s!=from) || n<4 || buf[..3]!=[0;3] {continue;}
                let (addr,len)=match destination(&buf[3..n]).await {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                source=Some(from);
                let slot = if addr.is_ipv4() { &mut remote_v4 } else { &mut remote_v6 };
                if slot.is_none() {
                    match udp_socket(addr.ip()).await {
                        Ok(s) => *slot = Some((s, vec![0u8; 65535])),
                        Err(_) => continue,
                    }
                }
                if peers.len()<256 || peers.contains(&addr) {
                    peers.insert(addr);
                    if let Some((s, _)) = slot.as_ref() {
                        let _ = s.send_to(&buf[3+len..n],addr).await;
                    }
                }
            }
            packet=async {
                let (s, resp) = remote_v4.as_mut().unwrap();
                s.recv_from(resp).await
            }, if remote_v4.is_some()=>{
                let (n,from)=match packet {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if !peers.contains(&from){continue;}
                let mut out=vec![0,0,0];
                if let IpAddr::V4(ip) = from.ip() {
                    out.push(1);out.extend(ip.octets());
                } else {
                    continue;
                }
                out.extend(from.port().to_be_bytes());
                out.extend(&remote_v4.as_ref().unwrap().1[..n]);
                if let Some(src) = source {
                    let _ = local.send_to(&out,src).await;
                }
            }
            packet=async {
                let (s, resp) = remote_v6.as_mut().unwrap();
                s.recv_from(resp).await
            }, if remote_v6.is_some()=>{
                let (n,from)=match packet {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if !peers.contains(&from){continue;}
                let mut out=vec![0,0,0];
                if let IpAddr::V6(ip) = from.ip() {
                    out.push(4);out.extend(ip.octets());
                } else {
                    continue;
                }
                out.extend(from.port().to_be_bytes());
                out.extend(&remote_v6.as_ref().unwrap().1[..n]);
                if let Some(src) = source {
                    let _ = local.send_to(&out,src).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn handshake(ob: &Value, command: u8, port: u16) -> TcpStream {
        let mut sock =
            TcpStream::connect(("127.0.0.1", ob["server_port"].as_u64().unwrap() as u16))
                .await
                .unwrap();
        sock.write_all(&[5, 1, 2]).await.unwrap();
        assert_eq!(sock.read_u16().await.unwrap(), 0x0502);
        let mut buf = b"\x01\x05local\x20".to_vec();
        buf.extend(ob["password"].as_str().unwrap().as_bytes());
        sock.write_all(&buf).await.unwrap();
        assert_eq!(sock.read_u16().await.unwrap(), 0x0100);
        let [a, b] = port.to_be_bytes();
        sock.write_all(&[5, command, 0, 1, 127, 0, 0, 1, a, b])
            .await
            .unwrap();
        sock
    }

    #[tokio::test]
    async fn combined_direct_windows_tcp_udp_and_shutdown() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (relay, ob) = start().await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut socket = handshake(&ob, 1, listener.local_addr().unwrap().port()).await;
            let (mut peer, addr) = listener.accept().await.unwrap();
            assert!((FIRST..=LAST).contains(&addr.port()));
            let mut buf = [0; 10];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf[1], 0);
            socket.write_all(b"ping").await.unwrap();
            assert_eq!(peer.read_u32().await.unwrap(), u32::from_be_bytes(*b"ping"));
            peer.write_all(b"pong").await.unwrap();
            assert_eq!(
                socket.read_u32().await.unwrap(),
                u32::from_be_bytes(*b"pong")
            );
            let mut ctrl = handshake(&ob, 3, 0).await;
            ctrl.read_exact(&mut buf).await.unwrap();
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let [p, q] = echo.local_addr().unwrap().port().to_be_bytes();
            local
                .send_to(&[0, 0, 0, 1, 127, 0, 0, 1, p, q, 42], ("127.0.0.1", port))
                .await
                .unwrap();
            let mut packet = [0; 16];
            let (n, sender) = echo.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..n], &[42]);
            assert!((FIRST..=LAST).contains(&sender.port()));
            echo.send_to(&[43], sender).await.unwrap();
            assert_eq!(local.recv(&mut packet).await.unwrap(), 11);
            assert_eq!(packet[10], 43);
            drop(relay);
            assert!(socket.read_u8().await.is_err());
        })
        .await
        .unwrap();
    }
}
