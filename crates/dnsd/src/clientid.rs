//! Telling clients apart (plan 5.1 step 2).
//!
//! - Directly connected clients: their source address, and their MAC from
//!   DHCP leases or the kernel's neighbour table ([`ruddi_common::neigh`]).
//!   That is read in the background; only the first query from an address
//!   that is not in it waits for one more reading.
//! - Clients behind a forwarding router listed in `dns.trusted_routers`:
//!   the EDNS Client Subnet option (RFC 7871, code 8) and the MAC option
//!   that routers add (code 65001, six raw bytes or the text form).
//!   Options from anyone else are ignored, so no device can claim to be
//!   another one.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use hickory_proto::op::Edns;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use ruddi_common::dnspolicy::parse_mac;
use ruddi_common::neigh::Neighbour;
use ruddi_common::querylog::Mac;
use ruddi_history::Nearby;

use crate::engine::Engine;

/// EDNS option code routers use for the client's MAC address.
pub const EDNS_MAC: u16 = 65001;
/// EDNS Client Subnet (RFC 7871).
pub const EDNS_ECS: u16 = 8;

/// What a trusted router told us about the real client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Forwarded {
    /// Address from ECS, and whether it is a whole address (/32, /128).
    pub ip: Option<(IpAddr, bool)>,
    pub mac: Option<[u8; 6]>,
}

/// Reads ECS and MAC options from a request's EDNS record.
pub fn forwarded(edns: &Edns) -> Forwarded {
    let mut out = Forwarded::default();
    for (code, opt) in edns.options().as_ref() {
        let raw = match opt {
            EdnsOption::Unknown(_, data) => data.as_slice(),
            _ => continue,
        };
        match u16::from(*code) {
            EDNS_ECS => out.ip = parse_ecs(raw),
            EDNS_MAC => out.mac = parse_mac_option(raw),
            _ => {}
        }
    }
    // hickory may decode ECS itself; fall back to its typed form.
    if out.ip.is_none()
        && let Some(EdnsOption::Subnet(s)) = edns.option(EdnsCode::Subnet)
    {
        let full = if s.addr().is_ipv4() { 32 } else { 128 };
        out.ip = Some((s.addr(), s.source_prefix() >= full));
    }
    out
}

/// RFC 7871 section 6: family, source prefix, scope prefix, address.
pub fn parse_ecs(raw: &[u8]) -> Option<(IpAddr, bool)> {
    let (&[f0, f1, source, _scope], addr) = raw.split_first_chunk::<4>()?;
    let family = u16::from_be_bytes([f0, f1]);
    let need = usize::from(source).div_ceil(8);
    if addr.len() != need {
        return None;
    }
    match family {
        1 if source <= 32 => {
            let mut b = [0u8; 4];
            b.get_mut(..need)?.copy_from_slice(addr);
            Some((IpAddr::V4(Ipv4Addr::from(b)), source == 32))
        }
        2 if source <= 128 => {
            let mut b = [0u8; 16];
            b.get_mut(..need)?.copy_from_slice(addr);
            Some((IpAddr::V6(Ipv6Addr::from(b)), source == 128))
        }
        _ => None,
    }
}

/// Six raw bytes, or the text form `aa:bb:cc:dd:ee:ff`.
pub fn parse_mac_option(raw: &[u8]) -> Option<[u8; 6]> {
    if let Ok(b) = <[u8; 6]>::try_from(raw) {
        return Some(b);
    }
    std::str::from_utf8(raw).ok().and_then(parse_mac)
}

/// How often the neighbour table is read, and how long at least between two
/// readings for a client that was not in it.
const POLL: Duration = Duration::from_secs(15);
const PAUSE: Duration = Duration::from_secs(1);
/// It takes less than a millisecond. A query does not wait longer than this.
const PATIENCE: Duration = Duration::from_millis(250);
/// How long a new client has to say its MAC address, and when we look.
const LOOKS: [Duration; 4] = [
    Duration::from_millis(5),
    Duration::from_millis(15),
    Duration::from_millis(40),
    Duration::from_millis(80),
];
/// One that did not (behind a router) is not asked again for this long.
const ASK_AGAIN: Duration = Duration::from_secs(30 * 60);
const MAX_ASKED: usize = 1024;
const MAX_STRANGERS: usize = 256;

/// Who is on the network, from the kernel's table.
#[derive(Debug, Clone, Default)]
pub struct Neighbours {
    macs: HashMap<IpAddr, Mac>,
    /// One address for each device, and when it was last heard of.
    devices: Vec<(IpAddr, Mac, i64)>,
}

impl Neighbours {
    /// `now` in Unix seconds.
    pub fn new(table: &[Neighbour], now: i64) -> Self {
        // IPv4 first: it is what people know a device by. Then addresses
        // that other networks can see too, the most recent one first.
        let rank = |n: &Neighbour| {
            let local = matches!(n.ip, IpAddr::V6(a) if a.is_unicast_link_local());
            (n.ip.is_ipv6(), local, n.age_secs)
        };
        let mut best: HashMap<Mac, &Neighbour> = HashMap::new();
        let mut age: HashMap<Mac, u32> = HashMap::new();
        for n in table {
            let b = best.entry(n.mac).or_insert(n);
            if rank(n) < rank(b) {
                *b = n;
            }
            let a = age.entry(n.mac).or_insert(n.age_secs);
            *a = n.age_secs.min(*a);
        }
        Self {
            macs: table.iter().map(|n| (n.ip, n.mac)).collect(),
            devices: best
                .into_values()
                .map(|n| {
                    let age = age.get(&n.mac).map_or(0, |a| i64::from(*a));
                    (n.ip, n.mac, now.saturating_sub(age))
                })
                .collect(),
        }
    }

    pub fn mac_of(&self, ip: IpAddr) -> Option<[u8; 6]> {
        self.macs.get(&ip).map(|m| m.0)
    }

    pub fn devices(&self) -> &[(IpAddr, Mac, i64)] {
        &self.devices
    }
}

/// The kernel's neighbours, read again and again.
#[derive(Debug)]
pub struct NeighbourTable {
    current: RwLock<Arc<Neighbours>>,
    /// Addresses that were not in it, since the last regular reading.
    strangers: Mutex<HashSet<IpAddr>>,
    last_read: Mutex<Option<Instant>>,
    /// Held while it is read.
    reading: tokio::sync::Mutex<()>,
    is_broken: AtomicBool,
    /// Clients that were asked for their MAC address.
    asked: Mutex<HashMap<IpAddr, Instant>>,
    source: fn() -> io::Result<Vec<Neighbour>>,
    ask: fn(IpAddr) -> io::Result<()>,
}

/// Makes the kernel ask the network for the MAC address of `ip`: it has to,
/// for this empty datagram to the discard port.
pub fn ask(ip: IpAddr) -> io::Result<()> {
    let any: IpAddr = match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = std::net::UdpSocket::bind((any, 0))?;
    socket.set_nonblocking(true)?;
    socket.send_to(&[], (ip, 9)).map(|_| ())
}

impl NeighbourTable {
    pub fn new(
        source: fn() -> io::Result<Vec<Neighbour>>,
        ask: fn(IpAddr) -> io::Result<()>,
    ) -> Self {
        Self {
            current: RwLock::default(),
            strangers: Mutex::default(),
            last_read: Mutex::default(),
            reading: tokio::sync::Mutex::default(),
            is_broken: AtomicBool::new(false),
            asked: Mutex::default(),
            source,
            ask,
        }
    }

    pub fn get(&self) -> Arc<Neighbours> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn set(&self, n: Neighbours) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(n);
    }

    /// Reads the table for a client that is not in it, so that its group
    /// counts from its first query on. True if the table is a new one.
    ///
    /// Most have told their MAC address when they asked the network for
    /// ours. One that knew ours, and now has another address, has not: if
    /// the policy depends on it (`must_know`), it is asked first.
    pub async fn look_for(&self, ip: IpAddr, must_know: bool) -> bool {
        if ip.is_loopback() {
            return false;
        }
        let is_new = {
            let mut seen = lock(&self.strangers);
            seen.len() < MAX_STRANGERS && seen.insert(ip)
        };
        let ask = must_know && is_new && self.may_ask(ip);
        // Its other queries at the same moment wait for the same answer.
        let wait = ask
            || must_know
                && lock(&self.asked)
                    .get(&ip)
                    .is_some_and(|t| t.elapsed() < PAUSE);
        // A client that is never in the table (behind a router) causes no
        // more than one reading per second.
        let is_old = || lock(&self.last_read).is_none_or(|t| t.elapsed() >= PAUSE);
        if !is_new && !wait && !is_old() {
            return false;
        }
        let read = async || tokio::time::timeout(PATIENCE, self.read()).await.is_ok();
        let is_known = || self.get().mac_of(ip).is_some();
        if !read().await {
            return false;
        }
        if is_known() && ask {
            lock(&self.asked).remove(&ip);
        }
        if is_known() || !wait {
            return true;
        }
        if ask && let Err(e) = (self.ask)(ip) {
            tracing::debug!(%ip, "cannot ask for a MAC address: {e}");
            return true;
        }
        for pause in LOOKS {
            tokio::time::sleep(pause).await;
            if !read().await || is_known() {
                break;
            }
        }
        true
    }

    fn may_ask(&self, ip: IpAddr) -> bool {
        // Without its interface, a link-local address leads nowhere.
        if matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local()) {
            return false;
        }
        let mut asked = lock(&self.asked);
        if asked.get(&ip).is_some_and(|t| t.elapsed() < ASK_AGAIN) {
            return false;
        }
        if asked.len() >= MAX_ASKED {
            asked.retain(|_, t| t.elapsed() < ASK_AGAIN);
        }
        if asked.len() >= MAX_ASKED {
            return false;
        }
        asked.insert(ip, Instant::now());
        true
    }

    async fn read(&self) {
        let asked = Instant::now();
        let _reading = self.reading.lock().await;
        if lock(&self.last_read).is_some_and(|started| started >= asked) {
            // Somebody else did, while this one waited.
            return;
        }
        let started = Instant::now();
        let table = tokio::task::spawn_blocking(self.source).await;
        match table.unwrap_or_else(|e| Err(io::Error::other(e))) {
            Ok(table) => {
                self.is_broken.store(false, Ordering::Relaxed);
                let now = i64::try_from(ruddi_common::unix_now()).unwrap_or(0);
                self.set(Neighbours::new(&table, now));
            }
            // The old one is better than none: groups may depend on it.
            Err(e) => {
                if !self.is_broken.swap(true, Ordering::Relaxed) {
                    tracing::warn!("the neighbour table cannot be read: {e}");
                }
            }
        }
        *lock(&self.last_read) = Some(started);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps the engine's neighbours up to date, forever, and notes them in
/// the query history.
pub async fn follow(engine: Arc<Engine>) {
    loop {
        let table = engine.neighbours();
        lock(&table.strangers).clear();
        table.read().await;
        if let Some(r) = engine.recorder() {
            let (names, now) = (engine.dhcp_names(), table.get());
            r.note_nearby(now.devices().iter().map(|&(addr, mac, last_seen)| Nearby {
                addr,
                mac,
                hostname: names.name_of_mac(mac.0).map(str::to_owned),
                last_seen,
            }));
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    #[test]
    fn ecs() {
        assert_eq!(
            parse_ecs(&[0, 1, 32, 0, 192, 168, 1, 20]),
            Some(("192.168.1.20".parse().unwrap(), true))
        );
        assert_eq!(
            parse_ecs(&[0, 1, 24, 0, 192, 168, 1]),
            Some(("192.168.1.0".parse().unwrap(), false))
        );
        let mut v6 = vec![0, 2, 56, 0];
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1, 2]);
        assert_eq!(
            parse_ecs(&v6),
            Some(("2001:db8:1:200::".parse().unwrap(), false))
        );
        assert_eq!(parse_ecs(&[0, 1, 24, 0, 192, 168]), None, "short address");
        assert_eq!(parse_ecs(&[0, 1, 33, 0, 1, 2, 3, 4, 5]), None);
        assert_eq!(parse_ecs(&[0, 3, 0, 0]), None);
        assert_eq!(parse_ecs(&[0, 1]), None);
    }

    #[test]
    fn mac_option() {
        assert_eq!(
            parse_mac_option(&[1, 2, 3, 4, 5, 6]),
            Some([1, 2, 3, 4, 5, 6])
        );
        assert_eq!(
            parse_mac_option(b"AA:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(parse_mac_option(b"nonsense"), None);
    }

    #[test]
    fn edns_options_are_read() {
        let mut e = Edns::new();
        e.options_mut()
            .insert(EdnsOption::Unknown(EDNS_MAC, vec![1, 2, 3, 4, 5, 6]));
        e.options_mut().insert(EdnsOption::Unknown(
            EDNS_ECS,
            vec![0, 1, 32, 0, 10, 0, 0, 7],
        ));
        let f = forwarded(&e);
        assert_eq!(f.mac, Some([1, 2, 3, 4, 5, 6]));
        assert_eq!(f.ip, Some(("10.0.0.7".parse().unwrap(), true)));
    }

    #[tokio::test]
    async fn a_stranger_is_looked_up_at_once() {
        static READ: AtomicU32 = AtomicU32::new(0);
        let read = || READ.load(Ordering::SeqCst);
        let source = || {
            std::thread::sleep(Duration::from_millis(20));
            if READ.fetch_add(1, Ordering::SeqCst) == 2 {
                return Err(io::Error::other("no answer"));
            }
            Ok(vec![Neighbour {
                ip: "192.168.1.9".parse().unwrap(),
                mac: Mac([2, 0, 0, 0, 0, 9]),
                age_secs: 0,
            }])
        };
        let t = NeighbourTable::new(source, |_| panic!("nobody must be asked"));
        let ip = |last: u8| IpAddr::from([192, 168, 1, last]);
        assert!(!t.look_for("::1".parse().unwrap(), true).await);
        assert!(t.look_for(ip(9), false).await);
        assert_eq!(t.get().mac_of(ip(9)), Some([2, 0, 0, 0, 0, 9]));
        // Not again within a second, unless it is another one.
        assert!(!t.look_for(ip(9), false).await);
        assert_eq!(read(), 1);
        assert!(t.look_for(ip(8), false).await);
        // An error keeps what is known.
        assert!(t.look_for(ip(7), false).await);
        assert_eq!(read(), 3);
        assert!(t.get().mac_of(ip(9)).is_some());
        *lock(&t.last_read) = Instant::now().checked_sub(PAUSE);
        assert!(t.look_for(ip(9), false).await);
        // Many at once share readings.
        let before = read();
        let t = Arc::new(t);
        let mut all = tokio::task::JoinSet::new();
        for n in 10..200 {
            let t = Arc::clone(&t);
            all.spawn(async move { t.look_for(ip(n), false).await });
        }
        assert!(all.join_all().await.into_iter().all(|read| read));
        assert!(read() - before < 100, "{}", read() - before);
        for n in 200..=255 {
            t.look_for(ip(n), false).await;
            t.look_for([10, 0, 0, n].into(), false).await;
        }
        assert_eq!(lock(&t.strangers).len(), MAX_STRANGERS);
    }

    #[tokio::test]
    async fn a_silent_client_is_asked_when_it_matters() {
        static ASKED: AtomicU32 = AtomicU32::new(0);
        let source = || {
            let known = ASKED.load(Ordering::SeqCst) > 0;
            Ok(known
                .then(|| Neighbour {
                    ip: "fd00::9".parse().unwrap(),
                    mac: Mac([2, 0, 0, 0, 0, 9]),
                    age_secs: 0,
                })
                .into_iter()
                .collect())
        };
        let t = NeighbourTable::new(source, |_| {
            ASKED.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let (ip, far) = ("fd00::9".parse().unwrap(), "fd77::1".parse().unwrap());
        assert!(t.look_for(ip, false).await);
        assert_eq!(t.get().mac_of(ip), None);
        lock(&t.strangers).clear();
        // Two queries at once: both know it afterwards.
        let one = async || {
            assert!(t.look_for(ip, true).await);
            t.get().mac_of(ip).is_some()
        };
        assert_eq!(tokio::join!(one(), one()), (true, true));
        // One behind a router is only asked once.
        for _ in 0..2 {
            lock(&t.strangers).clear();
            assert!(t.look_for(far, true).await);
        }
        assert!(t.look_for("fe80::9".parse().unwrap(), true).await);
        assert_eq!(ASKED.load(Ordering::SeqCst), 2);
        // What the real one does, to somebody who is always there.
        ask("127.0.0.1".parse().unwrap()).unwrap();
    }

    #[test]
    fn a_device_is_known_by_its_best_address() {
        let n = |ip: &str, last: u8, age_secs| Neighbour {
            ip: ip.parse().unwrap(),
            mac: Mac([2, 0, 0, 0, 0, last]),
            age_secs,
        };
        let t = Neighbours::new(
            &[
                n("fe80::1", 1, 5),
                n("2001:db8::1", 1, 50),
                n("192.168.1.1", 1, 500),
                n("fe80::2", 2, 1),
                n("2001:db8::2", 2, 90),
                n("2001:db8::22", 2, 30),
            ],
            1000,
        );
        assert_eq!(
            t.mac_of("fe80::1".parse().unwrap()),
            Some([2, 0, 0, 0, 0, 1])
        );
        assert_eq!(t.mac_of("192.168.1.9".parse().unwrap()), None);
        let mut devices = t.devices().to_vec();
        devices.sort_by_key(|d| d.1);
        let of = |ip: &str, last, seen| (ip.parse().unwrap(), Mac([2, 0, 0, 0, 0, last]), seen);
        assert_eq!(
            devices,
            [of("192.168.1.1", 1, 995), of("2001:db8::22", 2, 999)]
        );
    }
}
