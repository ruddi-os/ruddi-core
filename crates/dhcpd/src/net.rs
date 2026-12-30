//! Sockets of one scope and the tasks that read from them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ruddi_common::dhcpconfig::Mac;
use ruddi_sys::packet::{self, ETHERTYPE_ARP, ETHERTYPE_IPV4, Filter};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::engine::Dest;
use crate::frame::{self, Arp, CLIENT_PORT, SERVER_PORT};
use crate::guard::Up;
use crate::packet::{Kind, MAX_MESSAGE, Message, opt};

/// Client messages handled per second, and in one burst. A house full of
/// devices after a power cut stays far below; a flood is cut here.
const RATE: u32 = 100;
const BURST: u32 = 200;
/// Largest datagram: an unfragmented Ethernet frame carries 1500 bytes,
/// fragments are put together by the kernel (port 67 only).
const BUFFER: usize = MAX_MESSAGE + 1;

/// What the network said.
#[derive(Debug)]
pub enum Event {
    /// A message to the DHCP server port.
    Client(Message),
    /// Somebody answered an address probe.
    Arp { ip: Ipv4Addr, mac: Mac },
    /// An offer of a DHCP server to anybody, seen while looking for one.
    Offer(Ipv4Addr),
    /// Reading failed, for example because the interface went away.
    Broken(io::Error),
}

/// Events carry the number of the [`Port`] they belong to.
pub type Sender = mpsc::Sender<(u64, Event)>;

/// Ends the reading task when dropped.
#[derive(Debug)]
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The open sockets of a scope.
#[derive(Debug)]
pub struct Port {
    pub id: u64,
    up: Up,
    udp: Arc<UdpSocket>,
    raw: OwnedFd,
    events: Sender,
    _tasks: [Task; 2],
    offers: Option<Task>,
}

impl Port {
    pub fn open(id: u64, up: Up, events: Sender) -> io::Result<Self> {
        let raw = packet::socket(up.index, None)?;
        let arp = packet::socket(up.index, Some(Filter::ArpReply))?;
        let udp = Arc::new(server_socket(&up.device)?);
        let tasks = [
            Task(tokio::spawn(read_clients(
                id,
                Arc::clone(&udp),
                events.clone(),
            ))),
            read_packets(id, arp, events.clone(), arp_event)?,
        ];
        Ok(Self {
            id,
            up,
            udp,
            raw,
            events,
            _tasks: tasks,
            offers: None,
        })
    }

    pub fn up(&self) -> &Up {
        &self.up
    }

    /// Listens for offers of other servers, or stops that.
    pub fn watch_offers(&mut self, on: bool) -> io::Result<()> {
        if on && self.offers.is_none() {
            self.offers = Some(watch_offers(self.id, self.up.index, self.events.clone())?);
        } else if !on {
            self.offers = None;
        }
        Ok(())
    }

    pub fn probe(&self, ip: Ipv4Addr) -> io::Result<()> {
        packet::send(
            self.raw.as_fd(),
            self.up.index,
            ETHERTYPE_ARP,
            Mac::BROADCAST.0,
            &Arp::probe(self.up.mac, ip).encode(),
        )
    }

    /// Asks the network for DHCP servers.
    pub fn discover(&self) -> io::Result<()> {
        send_discover(&self.raw, &self.up)
    }

    pub fn reply(&self, message: &Message, to: Dest, max: usize) -> io::Result<()> {
        let bytes = message.encode(max);
        let (ip, mac) = match to {
            Dest::Address(ip) => {
                return ruddi_sys::net::send_from(
                    self.udp.as_fd(),
                    &bytes,
                    SocketAddr::from((ip, CLIENT_PORT)),
                    Some(IpAddr::V4(self.up.server_ip)),
                    self.up.index,
                )
                .map(drop);
            }
            Dest::Broadcast => (Ipv4Addr::BROADCAST, Mac::BROADCAST),
            Dest::Client { ip, mac } => (ip, mac),
        };
        let packet = frame::udp((self.up.server_ip, SERVER_PORT), (ip, CLIENT_PORT), &bytes)
            .ok_or_else(|| io::Error::other("reply too large"))?;
        packet::send(
            self.raw.as_fd(),
            self.up.index,
            ETHERTYPE_IPV4,
            mac.0,
            &packet,
        )
    }
}

fn send_discover(raw: &OwnedFd, up: &Up) -> io::Result<()> {
    let mut m = Message::request(Kind::Discover, up.mac, rand::random());
    // The answer must come as a broadcast: the kernel may drop a packet
    // to an address this device does not have before we see it.
    m.flags = crate::packet::FLAG_BROADCAST;
    m.set(
        opt::PARAMETERS,
        vec![opt::SUBNET_MASK, opt::ROUTER, opt::DNS, opt::DOMAIN],
    );
    let packet = frame::udp(
        (Ipv4Addr::UNSPECIFIED, CLIENT_PORT),
        (Ipv4Addr::BROADCAST, SERVER_PORT),
        &m.encode(crate::packet::SAFE_REPLY),
    )
    .ok_or_else(|| io::Error::other("message too large"))?;
    packet::send(
        raw.as_fd(),
        up.index,
        ETHERTYPE_IPV4,
        Mac::BROADCAST.0,
        &packet,
    )
}

/// UDP port 67 on one interface.
fn server_socket(device: &str) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_nonblocking(true)?;
    s.set_broadcast(true)?;
    s.bind_device(Some(device.as_bytes()))?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, SERVER_PORT)).into())?;
    UdpSocket::from_std(s.into())
}

/// Token bucket.
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self, now: Instant) -> bool {
        let gained = now.duration_since(self.last).as_secs_f64() * f64::from(RATE);
        self.tokens = (self.tokens + gained).min(f64::from(BURST));
        self.last = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

async fn read_clients(id: u64, udp: Arc<UdpSocket>, events: Sender) {
    let mut buf = vec![0u8; BUFFER];
    let mut bucket = Bucket {
        tokens: f64::from(BURST),
        last: Instant::now(),
    };
    let mut errors = 0;
    loop {
        let n = match udp.recv_from(&mut buf).await {
            Ok((n, _)) => n,
            Err(e) => {
                // A single error may belong to an earlier reply.
                errors += 1;
                if errors > 10 {
                    let _ = events.send((id, Event::Broken(e))).await;
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        errors = 0;
        if !bucket.take(Instant::now()) {
            continue;
        }
        match Message::parse(buf.get(..n).unwrap_or_default()) {
            Ok(m) => {
                if events.send((id, Event::Client(m))).await.is_err() {
                    return;
                }
            }
            Err(e) => tracing::debug!(error = ?e, "message ignored"),
        }
    }
}

/// Reads packets until that fails. `parse` picks what is of interest.
fn read_packets(
    id: u64,
    fd: OwnedFd,
    events: Sender,
    parse: fn(&[u8]) -> Option<Event>,
) -> io::Result<Task> {
    // The replacement is an `unsafe fn` that wants the descriptor to stay
    // open and the same. An `OwnedFd` that is never handed out is just that,
    // so this keeps `unsafe` out of this crate.
    #[allow(deprecated)]
    let fd = AsyncFd::with_interest(fd, Interest::READABLE)?;
    Ok(Task(tokio::spawn(async move {
        let mut buf = vec![0u8; BUFFER];
        let end = loop {
            let got = fd
                .async_io(Interest::READABLE, |s| packet::recv(s.as_fd(), &mut buf))
                .await;
            match got {
                Ok(r) if r.outgoing => {}
                Ok(r) => {
                    if let Some(event) = parse(buf.get(..r.len).unwrap_or_default())
                        && events.send((id, event)).await.is_err()
                    {
                        return;
                    }
                }
                Err(e) => break e,
            }
        };
        let _ = events.send((id, Event::Broken(end))).await;
    })))
}

fn arp_event(packet: &[u8]) -> Option<Event> {
    let a = Arp::parse(packet).filter(|a| a.reply)?;
    Some(Event::Arp {
        ip: a.sender_ip,
        mac: a.sender_mac,
    })
}

fn offer_event(packet: &[u8]) -> Option<Event> {
    let (src, payload) = frame::parse_udp(packet, CLIENT_PORT)?;
    let m = Message::parse(payload).ok()?;
    (m.op == crate::packet::BOOTREPLY && m.kind == Kind::Offer)
        .then(|| Event::Offer(m.ip(opt::SERVER_ID).unwrap_or(src)))
}

/// Starts reading offers of DHCP servers to clients on an interface.
fn watch_offers(id: u64, ifindex: u32, events: Sender) -> io::Result<Task> {
    let fd = packet::socket(ifindex, Some(Filter::UdpPort(CLIENT_PORT)))?;
    read_packets(id, fd, events, offer_event)
}

/// One look for DHCP servers on an interface, for the command line. Sends
/// nothing but DISCOVER messages.
pub async fn scan(up: &Up, time: Duration) -> io::Result<Vec<Ipv4Addr>> {
    let (tx, mut rx) = mpsc::channel(16);
    let raw = packet::socket(up.index, None)?;
    let _task = watch_offers(0, up.index, tx)?;
    let end = tokio::time::Instant::now() + time;
    let mut again = tokio::time::interval(Duration::from_secs(2));
    let mut found = Vec::new();
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(end) => break,
            _ = again.tick() => send_discover(&raw, up)?,
            Some((_, event)) = rx.recv() => match event {
                Event::Offer(server) if !found.contains(&server) => found.push(server),
                Event::Broken(e) => return Err(e),
                _ => {}
            },
        }
    }
    found.sort_unstable();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floods_are_cut() {
        let start = Instant::now();
        let mut b = Bucket {
            tokens: f64::from(BURST),
            last: start,
        };
        let passed = (0..10_000)
            .filter(|i| b.take(start + Duration::from_micros(i * 100)))
            .count();
        // One second: the burst, then the rate.
        assert!((290..=301).contains(&passed), "{passed}");
    }
}
