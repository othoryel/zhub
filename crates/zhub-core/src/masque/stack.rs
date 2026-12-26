//! Event-driven userspace IP/TCP/UDP stack powered by `smoltcp` (MTU 1280,
//! 256 KiB TCP buffers, Nagle off, zero ACK delay) bridging raw MASQUE IP packets
//! to Tokio async streams and UDP sockets.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::socket::udp::{self, PacketMetadata, UdpMetadata};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::PollSender;

const MTU: usize = 1280;
const TCP_BUF_SIZE: usize = 256 * 1024;
const UDP_BUF_SIZE: usize = 256 * 1024;
const UDP_META_CAP: usize = 256;
const MAX_TX_QUEUE_PACKETS: usize = 512;
const MAX_TX_QUEUE_BYTES: usize = 1024 * 1024;

struct VirtualDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    tx_bytes: usize,
    dropped_udp_packets: u64,
}

impl VirtualDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            tx_bytes: 0,
            dropped_udp_packets: 0,
        }
    }

    fn can_transmit(&self) -> bool {
        self.tx_queue.len() < MAX_TX_QUEUE_PACKETS && self.tx_bytes < MAX_TX_QUEUE_BYTES
    }

    fn pop_tx_front(&mut self) -> Option<Vec<u8>> {
        let pkt = self.tx_queue.pop_front()?;
        self.tx_bytes = self.tx_bytes.saturating_sub(pkt.len());
        Some(pkt)
    }

    fn push_tx_front(&mut self, pkt: Vec<u8>) {
        self.tx_bytes = self.tx_bytes.saturating_add(pkt.len());
        self.tx_queue.push_front(pkt);
    }
}

struct RxTok(Vec<u8>);
impl RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TxTok<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    bytes: &'a mut usize,
}
impl<'a> TxToken for TxTok<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        *self.bytes = self.bytes.saturating_add(buf.len());
        self.queue.push_back(buf);
        res
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.can_transmit() {
            return None;
        }
        let pkt = self.rx_queue.pop_front()?;
        Some((
            RxTok(pkt),
            TxTok {
                queue: &mut self.tx_queue,
                bytes: &mut self.tx_bytes,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if !self.can_transmit() {
            return None;
        }
        Some(TxTok {
            queue: &mut self.tx_queue,
            bytes: &mut self.tx_bytes,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

enum StackCmd {
    ConnectTcp {
        dst: SocketAddr,
        reply: oneshot::Sender<io::Result<VirtualTcpStream>>,
    },
    BindUdp {
        reply: oneshot::Sender<io::Result<VirtualUdpSocket>>,
    },
}

struct TcpEntry {
    handle: SocketHandle,
    rx_from_app: mpsc::Receiver<Vec<u8>>,
    pending_write: Vec<u8>,
    write_off: usize,
    tx_to_app: Option<mpsc::Sender<Vec<u8>>>,
    connect_reply: Option<oneshot::Sender<io::Result<()>>>,
    created_at: StdInstant,
    closed_at: Option<StdInstant>,
    app_closed: bool,
}

struct UdpEntry {
    handle: SocketHandle,
    rx_from_app: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    tx_to_app: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

#[derive(Clone)]
pub(crate) struct StackHandle {
    cmd_tx: mpsc::Sender<StackCmd>,
}

pub(crate) struct StackGuard {
    pub handle: StackHandle,
    pub dead: Arc<Notify>,
    task: JoinHandle<()>,
}

struct NotifyOnDrop(Arc<Notify>);
impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

impl Drop for StackGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

static NEXT_PORT: AtomicU16 = AtomicU16::new(40000);

fn alloc_ephemeral_port() -> u16 {
    40000 + (NEXT_PORT.fetch_add(1, Ordering::Relaxed) % 24000)
}

fn alloc_free_ephemeral_port(
    sockets: &SocketSet<'_>,
    tcp_entries: &[TcpEntry],
    udp_entries: &[UdpEntry],
) -> u16 {
    for _ in 0..64 {
        let port = alloc_ephemeral_port();
        let tcp_used = tcp_entries
            .iter()
            .any(|e| sockets.get::<tcp::Socket>(e.handle).local_endpoint().is_some_and(|ep| ep.port == port));
        let udp_used = !tcp_used
            && udp_entries
                .iter()
                .any(|e| sockets.get::<udp::Socket>(e.handle).endpoint().port == port);
        if !tcp_used && !udp_used {
            return port;
        }
    }
    alloc_ephemeral_port()
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}

pub(crate) fn spawn_stack(
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    net_tx: mpsc::Sender<Vec<u8>>,
    mut net_rx: mpsc::Receiver<Vec<u8>>,
) -> StackGuard {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<StackCmd>(128);
    let dead = Arc::new(Notify::new());
    let dead_signal = dead.clone();
    let wake = Arc::new(Notify::new());
    let wake_loop = wake.clone();
    let task = tokio::spawn(async move {
        let _dead_guard = NotifyOnDrop(dead_signal);
        let mut device = VirtualDevice::new();
        let start = StdInstant::now();
        let now_fn = || {
            let ms = start.elapsed().as_millis() as i64;
            SmolInstant::from_millis(ms)
        };

        let cfg = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(cfg, &mut device, now_fn());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ipv4), 32));
            if let Some(v6) = ipv6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 128));
            }
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1));
        if ipv6.is_some() {
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
        }

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_entries: Vec<TcpEntry> = Vec::new();
        let mut udp_entries: Vec<UdpEntry> = Vec::new();

        'stack: loop {
            let now = now_fn();
            let _ = iface.poll(now, &mut device, &mut sockets);

            // Drain outgoing IP packets to MASQUE transport.
            while let Some(pkt) = device.pop_tx_front() {
                match net_tx.try_send(pkt) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(pkt)) => {
                        device.push_tx_front(pkt);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break 'stack,
                }
            }

            // Pump TCP sockets.
            let mut tcp_idx = 0;
            while tcp_idx < tcp_entries.len() {
                let entry = &mut tcp_entries[tcp_idx];
                let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
                let state = sock.state();

                if let Some(reply) = entry.connect_reply.take() {
                    match state {
                        TcpState::Established | TcpState::CloseWait => {
                            let _ = reply.send(Ok(()));
                        }
                        TcpState::Closed | TcpState::TimeWait => {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "tunnel TCP connection failed",
                            )));
                        }
                        _ if entry.created_at.elapsed() >= Duration::from_secs(10) => {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "tunnel TCP handshake timed out",
                            )));
                            sock.abort();
                            entry.app_closed = true;
                        }
                        _ => {
                            entry.connect_reply = Some(reply);
                        }
                    }
                }

                // Read from app -> smoltcp send buffer.
                if !entry.app_closed && entry.tx_to_app.as_ref().is_some_and(|tx| tx.is_closed()) {
                    entry.app_closed = true;
                    entry.closed_at.get_or_insert_with(StdInstant::now);
                    sock.close();
                }
                if !entry.app_closed && device.can_transmit() {
                    loop {
                        if entry.write_off < entry.pending_write.len() {
                            if !sock.can_send() {
                                break;
                            }
                            match sock.send_slice(&entry.pending_write[entry.write_off..]) {
                                Ok(n) if n > 0 => {
                                    entry.write_off += n;
                                    if entry.write_off >= entry.pending_write.len() {
                                        entry.pending_write.clear();
                                        entry.write_off = 0;
                                    }
                                }
                                _ => break,
                            }
                        } else {
                            match entry.rx_from_app.try_recv() {
                                Ok(chunk) => {
                                    entry.pending_write = chunk;
                                    entry.write_off = 0;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    entry.app_closed = true;
                                    entry.closed_at.get_or_insert_with(StdInstant::now);
                                    sock.close();
                                    break;
                                }
                            }
                        }
                    }
                }

                // Read from smoltcp recv buffer -> app.
                if let Some(tx) = entry.tx_to_app.as_ref() {
                    while sock.can_recv() && tx.capacity() > 0 {
                        let want = sock.recv_queue().clamp(1, 16 * 1024);
                        let mut chunk = vec![0u8; want];
                        match sock.recv_slice(&mut chunk) {
                            Ok(n) if n > 0 => {
                                chunk.truncate(n);
                                if tx.try_send(chunk).is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    // Deliver EOF to VirtualTcpStream once remote has sent FIN/RST and
                    // all buffered inbound bytes have been drained. Do not trigger during
                    // pre-established states (SynSent/SynReceived/Listen) where may_recv() is false.
                    if !sock.can_recv()
                        && matches!(
                            sock.state(),
                            TcpState::CloseWait
                                | TcpState::Closing
                                | TcpState::LastAck
                                | TcpState::TimeWait
                                | TcpState::Closed
                        )
                    {
                        entry.tx_to_app = None;
                    }
                }

                let timed_out_close = entry.app_closed
                    && entry
                        .closed_at
                        .is_some_and(|t| t.elapsed() >= Duration::from_secs(15));
                if timed_out_close {
                    sock.abort();
                }
                // Re-read state after any sock.close()/sock.abort() so we do not
                // prematurely remove a CloseWait socket before its FIN is transmitted.
                let state = sock.state();
                let remove = state == TcpState::Closed
                    || timed_out_close
                    || (entry.app_closed && matches!(state, TcpState::TimeWait | TcpState::Closed));
                if remove {
                    let e = tcp_entries.swap_remove(tcp_idx);
                    sockets.remove(e.handle);
                    continue;
                }
                tcp_idx += 1;
            }

            // Pump UDP sockets.
            let mut udp_idx = 0;
            while udp_idx < udp_entries.len() {
                let entry = &mut udp_entries[udp_idx];
                let sock = sockets.get_mut::<udp::Socket>(entry.handle);
                let mut disconnected = false;
                loop {
                    match entry.rx_from_app.try_recv() {
                        Ok((dst, data)) => {
                            if !device.can_transmit() || !sock.can_send() {
                                device.dropped_udp_packets =
                                    device.dropped_udp_packets.saturating_add(1);
                                if device.dropped_udp_packets == 1 {
                                    tracing::debug!(
                                        dropped = device.dropped_udp_packets,
                                        tx_packets = device.tx_queue.len(),
                                        tx_bytes = device.tx_bytes,
                                        "masque stack: dropped outgoing UDP datagram under backpressure"
                                    );
                                } else if device.dropped_udp_packets % 256 == 0 {
                                    tracing::warn!(
                                        dropped = device.dropped_udp_packets,
                                        tx_packets = device.tx_queue.len(),
                                        tx_bytes = device.tx_bytes,
                                        "masque stack: sustained outgoing UDP drops under backpressure"
                                    );
                                }
                                continue;
                            }
                            let meta = UdpMetadata::from(IpEndpoint::new(
                                to_smol_ip(dst.ip()),
                                dst.port(),
                            ));
                            let _ = sock.send_slice(&data, meta);
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    }
                }
                while sock.can_recv() && entry.tx_to_app.capacity() > 0 {
                    if let Ok((data, meta)) = sock.recv() {
                        let src = SocketAddr::new(from_smol_ip(meta.endpoint.addr), meta.endpoint.port);
                        let _ = entry.tx_to_app.try_send((src, data.to_vec()));
                    } else {
                        break;
                    }
                }
                if disconnected || entry.tx_to_app.is_closed() {
                    let e = udp_entries.swap_remove(udp_idx);
                    sockets.remove(e.handle);
                    continue;
                }
                udp_idx += 1;
            }

            // Re-poll once immediately if we pushed new outgoing data.
            let _ = iface.poll(now_fn(), &mut device, &mut sockets);
            while let Some(pkt) = device.pop_tx_front() {
                match net_tx.try_send(pkt) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(pkt)) => {
                        device.push_tx_front(pkt);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break 'stack,
                }
            }

            let delay = iface
                .poll_delay(now_fn(), &sockets)
                .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(25)))
                .unwrap_or_else(|| {
                    if tcp_entries.is_empty() && udp_entries.is_empty() {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_millis(5)
                    }
                });

            tokio::select! {
                pkt_opt = net_rx.recv(), if device.can_transmit() && device.rx_queue.len() < 128 => {
                    match pkt_opt {
                        Some(pkt) => {
                            device.rx_queue.push_back(pkt);
                            while device.rx_queue.len() < 128 {
                                let Ok(more) = net_rx.try_recv() else { break };
                                device.rx_queue.push_back(more);
                            }
                        }
                        None => break,
                    }
                }
                permit = net_tx.reserve(), if !device.tx_queue.is_empty() => {
                    match permit {
                        Ok(p) => {
                            if let Some(pkt) = device.pop_tx_front() {
                                p.send(pkt);
                            }
                        }
                        Err(_) => break,
                    }
                }
                _ = wake_loop.notified() => {}
                cmd_opt = cmd_rx.recv() => {
                    let Some(cmd) = cmd_opt else { break };
                    match cmd {
                        StackCmd::ConnectTcp { dst, reply } => {
                            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                            sock.set_nagle_enabled(false);
                            sock.set_ack_delay(None);
                            let local_port = alloc_free_ephemeral_port(&sockets, &tcp_entries, &udp_entries);
                            let remote = IpEndpoint::new(to_smol_ip(dst.ip()), dst.port());
                            if let Err(e) = sock.connect(iface.context(), remote, local_port) {
                                let _ = reply.send(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    format!("smoltcp connect: {e:?}"),
                                )));
                                continue;
                            }
                            let handle = sockets.add(sock);
                            let (app_tx, rx_from_app) = mpsc::channel(64);
                            let (tx_to_app, app_rx) = mpsc::channel(64);
                            let (conn_tx, conn_rx) = oneshot::channel();
                            tcp_entries.push(TcpEntry {
                                handle,
                                rx_from_app,
                                pending_write: Vec::new(),
                                write_off: 0,
                                tx_to_app: Some(tx_to_app),
                                connect_reply: Some(conn_tx),
                                created_at: StdInstant::now(),
                                closed_at: None,
                                app_closed: false,
                            });
                            let _ = reply.send(Ok(VirtualTcpStream {
                                tx: PollSender::new(app_tx),
                                rx: app_rx,
                                wake: wake_loop.clone(),
                                read_buf: Vec::new(),
                                read_pos: 0,
                                connect_rx: Some(conn_rx),
                            }));
                        }
                        StackCmd::BindUdp { reply } => {
                            let rx_buf = udp::PacketBuffer::new(
                                vec![PacketMetadata::EMPTY; UDP_META_CAP],
                                vec![0u8; UDP_BUF_SIZE],
                            );
                            let tx_buf = udp::PacketBuffer::new(
                                vec![PacketMetadata::EMPTY; UDP_META_CAP],
                                vec![0u8; UDP_BUF_SIZE],
                            );
                            let mut sock = udp::Socket::new(rx_buf, tx_buf);
                            let mut bind_err = None;
                            for _ in 0..8 {
                                let local_port = alloc_free_ephemeral_port(&sockets, &tcp_entries, &udp_entries);
                                match sock.bind(IpListenEndpoint { addr: None, port: local_port }) {
                                    Ok(()) => {
                                        bind_err = None;
                                        break;
                                    }
                                    Err(e) => {
                                        bind_err = Some(e);
                                    }
                                }
                            }
                            if let Some(e) = bind_err {
                                let _ = reply.send(Err(io::Error::new(
                                    io::ErrorKind::AddrInUse,
                                    format!("smoltcp udp bind: {e:?}"),
                                )));
                                continue;
                            }
                            let handle = sockets.add(sock);
                            let (app_tx, rx_from_app) = mpsc::channel(256);
                            let (tx_to_app, app_rx) = mpsc::channel(256);
                            udp_entries.push(UdpEntry {
                                handle,
                                rx_from_app,
                                tx_to_app,
                            });
                            let _ = reply.send(Ok(VirtualUdpSocket {
                                tx: app_tx,
                                rx: app_rx,
                                wake: wake_loop.clone(),
                            }));
                        }
                    }
                }
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });

    StackGuard {
        handle: StackHandle { cmd_tx },
        dead,
        task,
    }
}

impl StackHandle {
    pub(crate) async fn connect_tcp(&self, dst: SocketAddr) -> io::Result<VirtualTcpStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::ConnectTcp { dst, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "MASQUE stack closed"))?;
        let mut stream = rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "MASQUE stack dropped"))??;
        if let Some(conn_rx) = stream.connect_rx.take() {
            tokio::time::timeout(Duration::from_secs(6), conn_rx)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel TCP handshake timed out"))?
                .map_err(|_| io::Error::new(io::ErrorKind::ConnectionReset, "tunnel TCP aborted"))??;
        }
        Ok(stream)
    }

    pub(crate) async fn bind_udp(&self) -> io::Result<VirtualUdpSocket> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::BindUdp { reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "MASQUE stack closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "MASQUE stack dropped"))?
    }

    pub(crate) async fn resolve_dns(&self, host: &str) -> io::Result<IpAddr> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(ip);
        }
        let mut sock = self.bind_udp().await?;
        let txid: u16 = rand::random();
        let mut query = Vec::with_capacity(64);
        query.extend_from_slice(&txid.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in host.trim_end_matches('.').split('.') {
            let lb = label.as_bytes();
            if lb.is_empty() || lb.len() > 63 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid domain"));
            }
            query.push(lb.len() as u8);
            query.extend_from_slice(lb);
        }
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        let dns_addr: SocketAddr = "1.1.1.1:53".parse().unwrap();
        sock.send_to(dns_addr, query).await?;
        let (_, resp) = tokio::time::timeout(Duration::from_secs(4), sock.recv_from())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel DNS timed out"))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "tunnel DNS closed"))?;

        parse_dns_a_response(&resp, txid)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no DNS A record"))
    }
}

fn parse_dns_a_response(resp: &[u8], expected_txid: u16) -> Option<IpAddr> {
    if resp.len() < 12 || u16::from_be_bytes([resp[0], resp[1]]) != expected_txid {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos)?;
        pos = pos.checked_add(4)?;
    }
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            )));
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return Some(pos + 2);
        }
        pos = pos.checked_add(1 + (len as usize))?;
    }
}

pub(crate) struct VirtualTcpStream {
    tx: PollSender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    wake: Arc<Notify>,
    read_buf: Vec<u8>,
    read_pos: usize,
    connect_rx: Option<oneshot::Receiver<io::Result<()>>>,
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let max_chunk = 32 * 1024;
                let n = buf.len().min(max_chunk);
                match self.tx.send_item(buf[..n].to_vec()) {
                    Ok(()) => {
                        self.wake.notify_one();
                        Poll::Ready(Ok(n))
                    }
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tunnel TCP stream closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tunnel TCP stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.close();
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct VirtualUdpSocket {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    wake: Arc<Notify>,
}

impl VirtualUdpSocket {
    pub(crate) async fn send_to(&self, dst: SocketAddr, data: Vec<u8>) -> io::Result<()> {
        self.tx
            .send((dst, data))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tunnel UDP closed"))?;
        self.wake.notify_one();
        Ok(())
    }

    pub(crate) async fn recv_from(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.rx.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn alloc_ephemeral_port_stays_in_range_and_is_thread_safe() {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    (0..200).map(|_| alloc_ephemeral_port()).collect::<Vec<_>>()
                })
            })
            .collect();
        let mut seen = HashSet::new();
        for h in handles {
            for port in h.join().unwrap() {
                assert!((40000..=64000).contains(&port), "port out of range: {port}");
                assert!(seen.insert(port), "duplicate ephemeral port allocated: {port}");
            }
        }
        assert_eq!(seen.len(), 800);
    }

    #[test]
    fn virtual_device_enforces_tx_queue_bounds_and_resumes_after_drain() {
        let mut dev = VirtualDevice::new();
        let now = SmolInstant::from_millis(0);
        for _ in 0..MAX_TX_QUEUE_PACKETS {
            let tok = dev.transmit(now).expect("should allow packet before cap");
            tok.consume(100, |_| {});
        }
        assert!(!dev.can_transmit());
        assert!(dev.transmit(now).is_none(), "must reject transmit when packet cap reached");
        assert_eq!(dev.tx_queue.len(), MAX_TX_QUEUE_PACKETS);
        assert_eq!(dev.tx_bytes, MAX_TX_QUEUE_PACKETS * 100);

        let popped = dev.pop_tx_front().unwrap();
        assert_eq!(popped.len(), 100);
        assert!(dev.can_transmit());
        assert!(dev.transmit(now).is_some(), "must resume transmit after drain");
    }

    #[test]
    fn virtual_device_receive_pauses_under_tx_backpressure() {
        let mut dev = VirtualDevice::new();
        let now = SmolInstant::from_millis(0);
        dev.rx_queue.push_back(vec![1, 2, 3]);
        for _ in 0..MAX_TX_QUEUE_PACKETS {
            let tok = dev.transmit(now).expect("should allow packet before cap");
            tok.consume(64, |_| {});
        }
        assert!(!dev.can_transmit());
        assert!(
            dev.receive(now).is_none(),
            "receive must yield None while tx_queue is full"
        );
        assert_eq!(dev.rx_queue.len(), 1);
        let popped = dev.pop_tx_front().expect("tx_queue non-empty");
        assert_eq!(popped.len(), 64);
        assert_eq!(dev.tx_bytes, (MAX_TX_QUEUE_PACKETS - 1) * 64);
        assert!(dev.can_transmit());
        assert!(dev.receive(now).is_some(), "receive must resume after drain");
    }
}
