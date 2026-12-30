//! Listening sockets and the per-message loops.
//!
//! Sockets come from the service manager (`LISTEN_FDS`, the systemd socket
//! units) or are bound from `dns.listen`. UDP replies leave from the address
//! the query arrived on, so a client that asked one of several addresses of
//! the device gets the answer from that address. TCP follows RFC 7766:
//! two-byte length framing, several queries per connection, idle timeout.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ruddi_common::dnsconfig::unmap;
use ruddi_sys::net::{self, Received, SocketKind};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::engine::{Client, Engine};

/// Largest UDP query accepted; anything longer is cut and answered FORMERR.
const UDP_BUFFER: usize = 4096;
/// UDP queries being worked on at once; more are dropped (clients retry).
pub const MAX_UDP_IN_FLIGHT: usize = 1024;
/// Open TCP connections at once; more are closed straight away.
pub const MAX_TCP_CONNECTIONS: usize = 64;
/// A TCP connection with no new query for this long is closed (RFC 7766
/// suggests a few seconds for servers that are not under load).
const TCP_IDLE: Duration = Duration::from_secs(10);
/// Time allowed to receive the rest of a message or to send an answer.
const TCP_IO: Duration = Duration::from_secs(5);
/// TCP listen backlog.
const TCP_BACKLOG: i32 = 128;

/// The sockets the server answers on.
#[derive(Debug, Default)]
pub struct Sockets {
    pub udp: Vec<std::net::UdpSocket>,
    pub tcp: Vec<std::net::TcpListener>,
}

impl Sockets {
    pub fn is_empty(&self) -> bool {
        self.udp.is_empty() && self.tcp.is_empty()
    }

    /// Takes sockets passed by the service manager.
    pub fn from_fds(fds: Vec<OwnedFd>) -> io::Result<Self> {
        let mut out = Self::default();
        for fd in fds {
            match net::socket_kind(fd.as_fd())? {
                SocketKind::Datagram => {
                    let s = std::net::UdpSocket::from(fd);
                    s.set_nonblocking(true)?;
                    out.udp.push(s);
                }
                SocketKind::Stream => {
                    let s = std::net::TcpListener::from(fd);
                    s.set_nonblocking(true)?;
                    out.tcp.push(s);
                }
                SocketKind::Other => {
                    return Err(io::Error::other("LISTEN_FDS: not a UDP or TCP socket"));
                }
            }
        }
        Ok(out)
    }

    /// Binds UDP and TCP on each address. An IPv6 address that cannot be
    /// bound (IPv6 turned off) is only a warning; nothing bound at all is
    /// an error.
    pub fn bind(addrs: &[SocketAddr]) -> io::Result<Self> {
        let mut out = Self::default();
        let mut first_error = None;
        for &addr in addrs {
            match bind_udp(addr).and_then(|u| Ok((u, bind_tcp(addr)?))) {
                Ok((u, t)) => {
                    out.udp.push(u);
                    out.tcp.push(t);
                }
                Err(e) if addr.is_ipv6() => {
                    tracing::warn!(%addr, error = %e, "not listening on this IPv6 address");
                }
                Err(e) => {
                    tracing::error!(%addr, error = %e, "cannot listen");
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None if out.is_empty() => Err(io::Error::other("no address to listen on")),
            None => Ok(out),
        }
    }
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(s.into())
}

fn bind_tcp(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(TCP_BACKLOG)?;
    Ok(s.into())
}

/// Counters the server keeps besides the engine's.
#[derive(Debug, Default)]
pub struct ServerStats {
    /// UDP queries dropped because too many were in flight.
    pub udp_dropped: AtomicU64,
    /// TCP connections refused because too many were open.
    pub tcp_refused: AtomicU64,
}

/// Shared state of all the loops.
pub struct Server {
    pub engine: Arc<Engine>,
    pub stats: ServerStats,
    udp_slots: Arc<Semaphore>,
    tcp_slots: Arc<Semaphore>,
}

impl Server {
    pub fn new(engine: Arc<Engine>) -> Arc<Self> {
        Arc::new(Self {
            engine,
            stats: ServerStats::default(),
            udp_slots: Arc::new(Semaphore::new(MAX_UDP_IN_FLIGHT)),
            tcp_slots: Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS)),
        })
    }

    /// Starts one task per socket. Call inside the runtime.
    pub fn spawn(self: &Arc<Self>, sockets: Sockets) -> io::Result<()> {
        for s in sockets.udp {
            let sock = UdpSocket::from_std(s)?;
            tokio::spawn(Arc::clone(self).serve_udp(Arc::new(sock)));
        }
        for s in sockets.tcp {
            let l = TcpListener::from_std(s)?;
            tokio::spawn(Arc::clone(self).serve_tcp(l));
        }
        Ok(())
    }

    async fn serve_udp(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let local = sock.local_addr().ok();
        let v6 = local.is_some_and(|a| a.is_ipv6());
        // Packet info is only needed on wildcard sockets, but costs little.
        let pktinfo = match net::enable_pktinfo(sock.as_fd(), v6) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(addr = ?local, error = %e, "replies may leave from another address");
                false
            }
        };
        tracing::info!(addr = ?local, "listening (UDP)");
        let mut buf = vec![0u8; UDP_BUFFER];
        loop {
            let got = if pktinfo {
                sock.async_io(Interest::READABLE, || {
                    net::recv_with_dst(sock.as_fd(), &mut buf)
                })
                .await
            } else {
                sock.recv_from(&mut buf).await.map(|(len, src)| Received {
                    len,
                    src,
                    dst: None,
                    ifindex: 0,
                    truncated: false,
                })
            };
            let r = match got {
                Ok(r) => r,
                Err(e) => {
                    // ICMP errors from earlier sends surface here; keep going.
                    tracing::debug!(error = %e, "UDP receive");
                    continue;
                }
            };
            let Some(packet) = buf.get(..r.len) else {
                continue;
            };
            let Ok(permit) = Arc::clone(&self.udp_slots).try_acquire_owned() else {
                self.stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let packet = packet.to_vec();
            let server = Arc::clone(&self);
            let sock = Arc::clone(&sock);
            tokio::spawn(async move {
                let _permit = permit;
                let client = Client {
                    addr: unmap(r.src.ip()),
                    local: r.dst.map(unmap).or_else(|| local.map(|a| unmap(a.ip()))),
                    tcp: false,
                };
                let Some(resp) = server.engine.handle(&packet, &client).await else {
                    return;
                };
                let sent = if pktinfo {
                    sock.async_io(Interest::WRITABLE, || {
                        net::send_from(sock.as_fd(), &resp, r.src, r.dst, r.ifindex)
                    })
                    .await
                } else {
                    sock.send_to(&resp, r.src).await
                };
                if let Err(e) = sent {
                    tracing::debug!(client = %r.src, error = %e, "UDP send");
                }
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) {
        tracing::info!(addr = ?listener.local_addr().ok(), "listening (TCP)");
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    // Out of descriptors and similar: back off briefly.
                    tracing::warn!(error = %e, "TCP accept");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&self.tcp_slots).try_acquire_owned() else {
                self.stats.tcp_refused.fetch_add(1, Ordering::Relaxed);
                drop(stream);
                continue;
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = server.tcp_connection(stream, peer).await {
                    tracing::debug!(client = %peer, error = %e, "TCP connection");
                }
            });
        }
    }

    async fn tcp_connection(&self, mut stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let client = Client {
            addr: unmap(peer.ip()),
            local: stream.local_addr().ok().map(|a| unmap(a.ip())),
            tcp: true,
        };
        loop {
            let mut len = [0u8; 2];
            match timeout(TCP_IDLE, stream.read_exact(&mut len)).await {
                Err(_) => return Ok(()), // idle
                Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(r) => r.map(|_| ())?,
            }
            let n = usize::from(u16::from_be_bytes(len));
            let mut msg = vec![0u8; n];
            timeout(TCP_IO, stream.read_exact(&mut msg))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            let Some(resp) = self.engine.handle(&msg, &client).await else {
                // Not a query: the peer is confused or hostile.
                return Ok(());
            };
            let Ok(rlen) = u16::try_from(resp.len()) else {
                return Err(io::Error::other("answer larger than 65535 bytes"));
            };
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(&rlen.to_be_bytes());
            out.extend_from_slice(&resp);
            timeout(TCP_IO, stream.write_all(&out))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        }
    }
}

/// The addresses of this device with their prefix lengths, for answering
/// its own name and for the clients of its own networks.
pub fn own_networks() -> Vec<(IpAddr, u8)> {
    net::local_networks().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cannot read interface addresses");
        Vec::new()
    })
}
