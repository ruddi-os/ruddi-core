//! `ruddi-sysd watch-ra`: notices when another device tells the network over
//! IPv6 to use its DNS servers (plan section 4.7).
//!
//! Routers send router advertisements that may name DNS servers (RDNSS,
//! RFC 8106). Clients prefer those over ours and go around the filter. This
//! watcher only listens. It reads packets from the network, so it is its own
//! unprivileged process (`ruddi-ra-watch.service`) and tells sysd through a
//! diagnostics file, like the other daemons.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use ruddi_common::diag::{DiagId, Diagnostic, Severity};
use ruddi_common::{fsutil, unix_now};
use socket2::{Domain, Protocol, Socket, Type};

const ROUTER_ADVERTISEMENT: u8 = 134;
const OPTION_RDNSS: u8 = 25;
/// Fixed part of a router advertisement.
const RA_HEADER: usize = 16;
/// Servers remembered; more than this is nonsense or an attack.
const MAX_SERVERS: usize = 16;
/// How often expired entries are dropped.
const TICK: Duration = Duration::from_secs(60);
/// Some routers announce a lifetime that is shorter than the pause to their
/// next advertisement; this keeps the message from flapping.
const MIN_KEEP: Duration = Duration::from_secs(900);

/// DNS servers in a router advertisement, with their lifetimes in seconds.
/// `None` if the packet is malformed (RFC 4861 6.1.2: then ignore all of it).
pub fn parse_rdnss(packet: &[u8]) -> Option<Vec<(Ipv6Addr, u32)>> {
    if packet.first() != Some(&ROUTER_ADVERTISEMENT) || packet.get(1) != Some(&0) {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = packet.get(RA_HEADER..)?;
    while !rest.is_empty() {
        // Type, length in units of 8 bytes; a zero length is malformed.
        let len = usize::from(*rest.get(1)?) * 8;
        let option = rest.get(..len).filter(|o| !o.is_empty())?;
        rest = rest.get(len..)?;
        if option.first() != Some(&OPTION_RDNSS) {
            continue;
        }
        let lifetime = u32::from_be_bytes(option.get(4..8)?.try_into().ok()?);
        for address in option.get(8..)?.as_chunks::<16>().0 {
            out.push((Ipv6Addr::from(*address), lifetime));
        }
    }
    Some(out)
}

/// The announced servers that are not this device, until they expire.
#[derive(Debug, Default)]
pub struct Watch {
    /// Server -> (router, when it expires).
    seen: BTreeMap<Ipv6Addr, (Ipv6Addr, Instant)>,
    since: Option<u64>,
}

impl Watch {
    pub fn heard(
        &mut self,
        router: Ipv6Addr,
        servers: &[(Ipv6Addr, u32)],
        own: &[IpAddr],
        now: Instant,
    ) {
        for (server, lifetime) in servers {
            if *lifetime == 0 || own.contains(&IpAddr::V6(*server)) {
                self.seen.remove(server);
            } else if self.seen.contains_key(server) || self.seen.len() < MAX_SERVERS {
                let keep = Duration::from_secs(u64::from(*lifetime)).max(MIN_KEEP);
                self.seen.insert(
                    *server,
                    (router, now + keep.min(Duration::from_secs(86_400))),
                );
            }
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.seen.retain(|_, (_, until)| *until > now);
    }

    pub fn diagnostics(&mut self, unix: u64) -> Vec<Diagnostic> {
        let Some((router, _)) = self.seen.values().next() else {
            self.since = None;
            return Vec::new();
        };
        let servers: Vec<String> = self.seen.keys().take(4).map(Ipv6Addr::to_string).collect();
        vec![Diagnostic {
            id: DiagId::RdnssBypass,
            severity: Severity::Warning,
            since: *self.since.get_or_insert(unix),
            message: format!(
                "The router {router} tells devices to use other DNS servers over IPv6 ({}), so they can go around this one. Turn off IPv6 DNS (RDNSS) in the router, or enter this device's IPv6 address there.",
                servers.join(", ")
            ),
        }]
    }
}

/// Listens forever.
pub fn run(file: &Path) -> io::Result<()> {
    let socket = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
    ruddi_sys::net::icmpv6_only(socket.as_fd(), ROUTER_ADVERTISEMENT)?;
    socket.set_read_timeout(Some(TICK))?;
    // std's receive call works on any datagram-like socket, and unlike the
    // raw one it takes an ordinary buffer.
    let socket = UdpSocket::from(OwnedFd::from(socket));
    let mut watch = Watch::default();
    let mut written: Option<Vec<Diagnostic>> = None;
    let mut buf = [0u8; 1500];
    tracing::info!("listening for router advertisements");
    loop {
        match receive(&socket, &mut buf) {
            Ok(Some((router, packet))) => {
                if let Some(servers) = parse_rdnss(packet) {
                    let own = ruddi_sys::net::local_addresses().unwrap_or_default();
                    watch.heard(router, &servers, &own, Instant::now());
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "receive failed");
                std::thread::sleep(Duration::from_secs(5));
            }
        }
        watch.expire(Instant::now());
        let now = watch.diagnostics(unix_now());
        if written.as_ref() != Some(&now) {
            let json = serde_json::to_vec(&now).map_err(io::Error::other)?;
            match fsutil::write_atomic(file, &json, 0o644) {
                Ok(()) => written = Some(now),
                Err(e) => tracing::warn!(error = %e, "could not write {}", file.display()),
            }
        }
    }
}

/// One advertisement from a router on this link, or `None` after a pause.
fn receive<'a>(socket: &UdpSocket, buf: &'a mut [u8]) -> io::Result<Option<(Ipv6Addr, &'a [u8])>> {
    let (n, from) = match socket.recv_from(buf) {
        Ok(r) => r,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    // Routers must use their link-local address (RFC 4861 4.2), which
    // cannot come from beyond this link.
    Ok(match (from, buf.get(..n)) {
        (SocketAddr::V6(a), Some(packet)) if a.ip().is_unicast_link_local() => {
            Some((*a.ip(), packet))
        }
        _ => None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn a(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn ra(options: &[&[u8]]) -> Vec<u8> {
        let mut p = vec![134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        for o in options {
            p.extend_from_slice(o);
        }
        p
    }

    fn rdnss(lifetime: u32, servers: &[&str]) -> Vec<u8> {
        let mut o = vec![25, u8::try_from(1 + 2 * servers.len()).unwrap(), 0, 0];
        o.extend_from_slice(&lifetime.to_be_bytes());
        for s in servers {
            o.extend_from_slice(&a(s).octets());
        }
        o
    }

    #[test]
    fn finds_dns_servers_among_other_options() {
        let mtu = [5, 1, 0, 0, 0, 0, 5, 220];
        let p = ra(&[
            &mtu,
            &rdnss(1800, &["fd00::1", "2001:db8::53"]),
            &rdnss(0, &["fd00::2"]),
        ]);
        assert_eq!(
            parse_rdnss(&p).unwrap(),
            [
                (a("fd00::1"), 1800),
                (a("2001:db8::53"), 1800),
                (a("fd00::2"), 0)
            ]
        );
        assert_eq!(parse_rdnss(&ra(&[])).unwrap(), []);
    }

    #[test]
    fn malformed_packets_are_ignored() {
        let good = ra(&[&rdnss(1800, &["fd00::1"])]);
        for n in 0..good.len() {
            let r = parse_rdnss(good.get(..n).unwrap());
            assert!(r.is_none() || n == RA_HEADER, "{n}");
        }
        assert!(parse_rdnss(&ra(&[&[25, 0, 0, 0, 0, 0, 0, 0]])).is_none());
        let mut other = good;
        *other.first_mut().unwrap() = 135;
        assert!(parse_rdnss(&other).is_none());
    }

    #[test]
    fn reports_others_not_ourselves_and_forgets() {
        let t = Instant::now();
        let mut w = Watch::default();
        let own = [IpAddr::V6(a("fd00::5"))];
        let router = a("fe80::1");
        w.heard(router, &[(a("fd00::5"), 1800)], &own, t);
        assert!(w.diagnostics(1).is_empty());
        w.heard(router, &[(a("fd00::1"), 1800)], &own, t);
        let d = w.diagnostics(5);
        assert_eq!(d.len(), 1);
        let d = d.first().unwrap();
        assert_eq!((d.id, d.since), (DiagId::RdnssBypass, 5));
        assert!(d.message.contains("fe80::1") && d.message.contains("fd00::1"));
        assert_eq!(w.diagnostics(9).first().unwrap().since, 5);
        w.expire(t + Duration::from_secs(1801));
        assert!(w.diagnostics(10).is_empty());
        // Taken back by the router.
        w.heard(router, &[(a("fd00::1"), 1800)], &own, t);
        w.heard(router, &[(a("fd00::1"), 0)], &own, t);
        assert!(w.diagnostics(11).is_empty());
        // A flood does not grow without end.
        for i in 0..100u16 {
            let s = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);
            w.heard(router, &[(s, 1800)], &own, t);
        }
        assert_eq!(w.seen.len(), MAX_SERVERS);
    }
}
