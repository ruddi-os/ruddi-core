//! Forwarding to upstream resolvers, over DNS over TLS ([`crate::dot`]),
//! DNS over HTTPS ([`crate::doh`]) or plain DNS (UDP, TCP on truncation). Each plain attempt uses a fresh
//! socket (random source port) and a random query ID, and accepts only an
//! answer to exactly the question asked, which makes blind spoofing
//! expensive.
//!
//! Attempts are hedged: if the first upstream has not answered after a
//! while, the next one (or the same one again, when there is only one) is
//! asked as well, and the first good answer wins. Errors from one upstream
//! (SERVFAIL, REFUSED, network errors) move on to the next at once.
//!
//! Selection (`dns.upstream_selection`): `failover` asks in the configured
//! order and hedges after about half the timeout. `fastest` keeps a
//! smoothed answer time per upstream, asks the quickest first, and hedges
//! after about twice its usual answer time, so a slow answer brings in the
//! next upstream early. Every 32nd query starts with the second quickest,
//! so the times of the others stay current.
//!
//! Upstreams that refuse service, fail on the network or stay silent are
//! asked last for a while (30 s, doubling up to 10 min), so a provider
//! that stops serving a country or goes down costs one slow query, not
//! every query. They are never dropped: when every upstream is marked, all
//! are still asked, soonest-recovering first, and one good answer clears
//! the mark. SERVFAIL leaves the mark alone, because it is often about one
//! broken domain rather than the upstream.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{DNSClass, Name, RecordType};
use ruddi_common::dnsconfig::{Upstream, UpstreamSelection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::doh::DohClient;
use crate::dot::DotClient;
use crate::tls::{TlsLoader, server_name};

/// EDNS buffer size we advertise (DNS flag day 2020).
pub const EDNS_PAYLOAD: u16 = 1232;
/// Padding block size for encrypted queries (RFC 8467, section 4.1).
pub const PAD_BLOCK: usize = 128;
/// EDNS option code of the padding option (RFC 7830).
const EDNS_PADDING: u16 = 12;
/// Largest message read from an upstream.
const MAX_MESSAGE: usize = 65_535;
/// How long a failing upstream is asked last after its first failure;
/// doubles with each further failure up to `BACKOFF_MAX`.
const BACKOFF_BASE: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamError {
    /// No upstream is configured.
    NoUpstreams,
    /// No upstream answered in time.
    Timeout,
    /// The upstreams answered with an error code.
    Rcode(ResponseCode),
    /// Network or protocol error talking to the upstream.
    Network(String),
}

/// The question to forward.
#[derive(Debug, Clone)]
pub struct Question {
    pub name: Name,
    pub qtype: RecordType,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

/// How queries reach one upstream.
#[derive(Debug, Clone)]
enum Transport {
    Plain(SocketAddr),
    Tls(Arc<DotClient>),
    Https(Arc<DohClient>),
    /// Configured but unusable (no CA certificates); every attempt fails
    /// with this reason.
    Broken(String),
}

#[derive(Debug, Clone)]
pub struct Forwarder {
    /// As configured, in order.
    pub upstreams: Vec<Upstream>,
    transports: Arc<Vec<Transport>>,
    pub timeout: Duration,
    pub selection: UpstreamSelection,
    /// Shared by clones; kept across reloads that leave the upstreams
    /// unchanged.
    pub health: Arc<Health>,
}

/// One upstream's numbers, for the status report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamStats {
    pub healthy: bool,
    pub latency_ms: Option<u32>,
    pub answered: u64,
    pub failed: u64,
    pub last_error: Option<String>,
}

impl Forwarder {
    /// Plain DNS upstreams only.
    pub fn plain(upstreams: Vec<SocketAddr>, timeout: Duration) -> Self {
        let none = TlsLoader::new("", Arc::new(|| true));
        Self::new(
            upstreams.into_iter().map(Upstream::Plain).collect(),
            timeout,
            &none,
        )
    }

    /// `tls` is asked for the TLS settings only if an upstream needs them.
    pub fn new(upstreams: Vec<Upstream>, timeout: Duration, tls: &TlsLoader) -> Self {
        let transports = upstreams
            .iter()
            .map(|u| match u {
                Upstream::Plain(a) => Transport::Plain(*a),
                Upstream::Tls { addr, name } => {
                    match tls.get().and_then(|cfg| Ok((cfg, server_name(name)?))) {
                        Ok((cfg, sn)) => {
                            Transport::Tls(Arc::new(DotClient::new(*addr, sn, cfg, timeout)))
                        }
                        Err(e) => Transport::Broken(format!("{u}: {e}")),
                    }
                }
                Upstream::Https { addr, name, path } => {
                    let client = tls
                        .get()
                        .and_then(|cfg| DohClient::new(*addr, server_name(name)?, path, &cfg));
                    match client {
                        Ok(c) => Transport::Https(Arc::new(c)),
                        Err(e) => Transport::Broken(format!("{u}: {e}")),
                    }
                }
            })
            .collect();
        let health = Arc::new(Health::new(upstreams.len()));
        Self {
            upstreams,
            transports: Arc::new(transports),
            timeout,
            selection: UpstreamSelection::Failover,
            health,
        }
    }

    pub fn with_selection(mut self, selection: UpstreamSelection) -> Self {
        self.selection = selection;
        self
    }

    /// Per-upstream numbers, in configured order.
    pub fn stats(&self) -> Vec<UpstreamStats> {
        let now = Instant::now();
        (0..self.upstreams.len())
            .map(|i| self.health.stats(i, now))
            .collect()
    }

    /// True when every upstream is marked as failing (and there is one).
    pub fn all_failing(&self) -> bool {
        let now = Instant::now();
        !self.upstreams.is_empty()
            && (0..self.upstreams.len()).all(|i| self.health.is_marked(i, now))
    }

    /// Delay before the next upstream is asked as well.
    fn hedge_delay(&self, first: Option<usize>) -> Duration {
        let half = (self.timeout * 11 / 20).max(Duration::from_millis(150));
        match self.selection {
            UpstreamSelection::Failover => half,
            UpstreamSelection::Fastest => {
                first.and_then(|i| self.health.srtt(i)).map_or(half, |rtt| {
                    (rtt * 2 + Duration::from_millis(30)).clamp(Duration::from_millis(100), half)
                })
            }
        }
    }

    /// Keeps what can be kept from the forwarder this one replaces: the
    /// health marks when the upstreams are the same, and the open
    /// connections as well when the timeout is too.
    pub fn take_over(&mut self, old: &Forwarder) {
        if self.upstreams != old.upstreams {
            return;
        }
        self.health = Arc::clone(&old.health);
        if self.timeout == old.timeout {
            self.transports = Arc::clone(&old.transports);
        }
    }

    /// Asks the upstreams; returns the first usable answer (NOERROR or
    /// NXDOMAIN).
    pub async fn query(&self, q: &Question) -> Result<Message, UpstreamError> {
        self.query_from(q).await.map(|(m, _)| m)
    }

    /// Like [`Forwarder::query`], also saying which upstream (index into
    /// `upstreams`) answered.
    pub async fn query_from(&self, q: &Question) -> Result<(Message, usize), UpstreamError> {
        if self.upstreams.is_empty() {
            return Err(UpstreamError::NoUpstreams);
        }
        let start = Instant::now();
        let deadline = start + self.timeout;
        let order = self.health.order(start, self.selection);
        let hedge_delay = self.hedge_delay(order.first().copied());
        // One extra attempt so a single upstream is asked twice (UDP loss).
        let max_attempts = order.len().max(1) + 1;
        let mut tasks: JoinSet<(usize, Result<Message, UpstreamError>)> = JoinSet::new();
        // Attempts in flight: upstream index and start time.
        let mut pending: Vec<(usize, Instant)> = Vec::new();
        let mut started = 0usize;
        let mut last_err = UpstreamError::Timeout;

        let spawn = |tasks: &mut JoinSet<_>, pending: &mut Vec<(usize, Instant)>, n: usize| {
            let Some(&i) = order.get(n % order.len()) else {
                return;
            };
            let Some(t) = self.transports.get(i).cloned() else {
                return;
            };
            let q = q.clone();
            pending.push((i, Instant::now()));
            tasks.spawn(async move {
                let r = match t {
                    Transport::Plain(addr) => attempt(addr, &q, deadline).await,
                    Transport::Tls(c) => c.query(&q, deadline).await,
                    Transport::Https(c) => c.query(&q, deadline).await,
                    Transport::Broken(why) => Err(UpstreamError::Network(why)),
                };
                (i, r)
            });
        };
        spawn(&mut tasks, &mut pending, started);
        started += 1;
        let hedge = tokio::time::sleep(hedge_delay);
        tokio::pin!(hedge);
        let expire = tokio::time::sleep_until(deadline);
        tokio::pin!(expire);

        loop {
            tokio::select! {
                done = tasks.join_next(), if !tasks.is_empty() => {
                    match done {
                        Some(Ok((i, result))) => {
                            let began = pending
                                .iter()
                                .position(|&(j, _)| j == i)
                                .map(|p| pending.swap_remove(p).1);
                            match result {
                                Ok(msg) => {
                                    let took = began.map(|t| Instant::now().saturating_duration_since(t));
                                    self.health.success(i, self.upstreams.get(i), took);
                                    // Whoever was still silent after the
                                    // hedge delay lost to a slower start.
                                    let now = Instant::now();
                                    for &(j, t) in &pending {
                                        if j != i && now.saturating_duration_since(t) >= hedge_delay {
                                            self.health.failure(j, self.upstreams.get(j), now, "no answer");
                                        }
                                    }
                                    return Ok((msg, i));
                                }
                                Err(e) => {
                                    if counts_against(&e) {
                                        self.health.failure(i, self.upstreams.get(i), Instant::now(), &e.to_string());
                                    }
                                    last_err = e;
                                }
                            }
                        }
                        Some(Err(e)) => last_err = UpstreamError::Network(e.to_string()),
                        None => {}
                    }
                    if tasks.is_empty() {
                        if started < max_attempts {
                            spawn(&mut tasks, &mut pending, started);
                            started += 1;
                            hedge.as_mut().reset(Instant::now() + hedge_delay);
                        } else {
                            return Err(last_err);
                        }
                    }
                }
                () = &mut hedge, if started < max_attempts => {
                    spawn(&mut tasks, &mut pending, started);
                    started += 1;
                    hedge.as_mut().reset(Instant::now() + hedge_delay);
                }
                () = &mut expire => {
                    tasks.abort_all();
                    let now = Instant::now();
                    for &(j, _) in &pending {
                        self.health.failure(j, self.upstreams.get(j), now, "no answer");
                    }
                    return Err(match last_err {
                        UpstreamError::Rcode(_) => last_err,
                        _ => UpstreamError::Timeout,
                    });
                }
            }
        }
    }
}

/// Whether an error says something about the upstream itself (and not
/// about the name asked).
fn counts_against(e: &UpstreamError) -> bool {
    match e {
        UpstreamError::Network(_) | UpstreamError::Timeout => true,
        UpstreamError::Rcode(rc) => matches!(
            rc,
            ResponseCode::Refused | ResponseCode::NotImp | ResponseCode::FormErr
        ),
        UpstreamError::NoUpstreams => false,
    }
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoUpstreams => f.write_str("no upstreams"),
            Self::Timeout => f.write_str("no answer"),
            Self::Rcode(rc) => write!(f, "{rc}"),
            Self::Network(m) => f.write_str(m),
        }
    }
}

/// Per-upstream failure marks, lock-free (atomics only).
#[derive(Debug)]
pub struct Health {
    epoch: Instant,
    slots: Vec<Slot>,
    /// Queries ordered so far (for the occasional probe of the others).
    queries: AtomicU64,
}

/// Every this many queries, `fastest` starts with the second quickest.
const PROBE_EVERY: u64 = 32;

#[derive(Debug, Default)]
struct Slot {
    /// Failures in a row.
    failures: AtomicU32,
    /// Milliseconds after `epoch` until which this upstream is asked last
    /// (0: not marked).
    marked_until: AtomicU64,
    /// Smoothed answer time in microseconds (0: no answer yet).
    srtt_us: AtomicU32,
    answered: AtomicU64,
    failed: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl Health {
    pub fn new(n: usize) -> Self {
        Self {
            epoch: Instant::now(),
            slots: (0..n).map(|_| Slot::default()).collect(),
            queries: AtomicU64::new(0),
        }
    }

    fn millis(&self, t: Instant) -> u64 {
        // Never 0, so 0 can mean "not marked".
        u64::try_from(t.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    /// Upstream indexes in the order to ask them: unmarked ones first (in
    /// configured order, or quickest first for `fastest`), then marked
    /// ones, soonest-recovering first.
    pub fn order(&self, now: Instant, selection: UpstreamSelection) -> Vec<usize> {
        let t = self.millis(now);
        let mut v: Vec<(u64, u32, usize)> = self
            .slots
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let until = s.marked_until.load(Ordering::Relaxed);
                let until = if until > t { until } else { 0 };
                let speed = match selection {
                    // Untried upstreams count as quick, so they get tried.
                    UpstreamSelection::Fastest => s.srtt_us.load(Ordering::Relaxed),
                    UpstreamSelection::Failover => 0,
                };
                (until, if until == 0 { speed } else { 0 }, i)
            })
            .collect();
        v.sort_unstable();
        let mut order: Vec<usize> = v.into_iter().map(|(_, _, i)| i).collect();
        if selection == UpstreamSelection::Fastest {
            let n = self.queries.fetch_add(1, Ordering::Relaxed);
            let healthy = order.iter().filter(|&&i| !self.is_marked(i, now)).count();
            if n % PROBE_EVERY == PROBE_EVERY - 1 && healthy >= 2 {
                order.swap(0, 1);
            }
        }
        order
    }

    /// Smoothed answer time of upstream `i`, once it has answered.
    pub fn srtt(&self, i: usize) -> Option<Duration> {
        let us = self.slots.get(i)?.srtt_us.load(Ordering::Relaxed);
        (us > 0).then(|| Duration::from_micros(u64::from(us)))
    }

    pub fn stats(&self, i: usize, now: Instant) -> UpstreamStats {
        let Some(s) = self.slots.get(i) else {
            return UpstreamStats {
                healthy: false,
                latency_ms: None,
                answered: 0,
                failed: 0,
                last_error: None,
            };
        };
        UpstreamStats {
            healthy: !self.is_marked(i, now),
            latency_ms: self
                .srtt(i)
                .map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
            answered: s.answered.load(Ordering::Relaxed),
            failed: s.failed.load(Ordering::Relaxed),
            last_error: s
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    /// Whether every upstream failed recently and is waiting out its
    /// backoff: the "failure recheck timer" of RFC 8767, section 5.
    pub fn all_marked(&self, now: Instant) -> bool {
        !self.slots.is_empty() && (0..self.slots.len()).all(|i| self.is_marked(i, now))
    }

    /// Whether upstream `i` is currently asked last.
    pub fn is_marked(&self, i: usize, now: Instant) -> bool {
        self.slots
            .get(i)
            .is_some_and(|s| s.marked_until.load(Ordering::Relaxed) > self.millis(now))
    }

    fn success(&self, i: usize, addr: Option<&Upstream>, took: Option<Duration>) {
        let Some(s) = self.slots.get(i) else { return };
        s.answered.fetch_add(1, Ordering::Relaxed);
        if let Some(took) = took {
            let sample = u32::try_from(took.as_micros()).unwrap_or(u32::MAX).max(1);
            let old = s.srtt_us.load(Ordering::Relaxed);
            // Exponential average, weight 1/8 as for TCP's SRTT.
            let new = if old == 0 {
                sample
            } else {
                u32::try_from((u64::from(old) * 7 + u64::from(sample)) / 8).unwrap_or(u32::MAX)
            };
            s.srtt_us.store(new.max(1), Ordering::Relaxed);
        }
        if s.failures.swap(0, Ordering::Relaxed) > 0 {
            s.marked_until.store(0, Ordering::Relaxed);
            if let Some(a) = addr {
                tracing::info!(upstream = %a, "upstream answers again");
            }
        }
    }

    fn failure(&self, i: usize, addr: Option<&Upstream>, now: Instant, why: &str) {
        let Some(s) = self.slots.get(i) else { return };
        s.failed.fetch_add(1, Ordering::Relaxed);
        *s.last_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(why.to_string());
        let n = s.failures.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let backoff = BACKOFF_BASE
            .saturating_mul(1u32 << n.saturating_sub(1).min(5))
            .min(BACKOFF_MAX);
        let until = self.millis(now + backoff);
        let before = s.marked_until.swap(until, Ordering::Relaxed);
        if before <= self.millis(now)
            && let Some(a) = addr
        {
            tracing::warn!(
                upstream = %a,
                reason = why,
                secs = backoff.as_secs(),
                "upstream failing; asking it last for a while"
            );
        }
    }
}

/// The query message sent upstream: our own ID and EDNS, the client's DO
/// and CD bits, AD set to ask for the authenticated-data bit (RFC 6840).
/// Nothing else from the client (no ECS, no cookies) is passed on.
pub fn upstream_query(q: &Question, id: u16) -> Message {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.metadata.checking_disabled = q.checking_disabled;
    m.metadata.authentic_data = true;
    let mut query = Query::query(q.name.clone(), q.qtype);
    query.set_query_class(DNSClass::IN);
    m.add_query(query);
    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_PAYLOAD);
    edns.set_dnssec_ok(q.dnssec_ok);
    m.set_edns(edns);
    m
}

/// The query, ID 0, EDNS padded to a multiple of `PAD_BLOCK` bytes.
pub fn padded_query(q: &Question) -> Result<Vec<u8>, UpstreamError> {
    let encode = |m: &Message| {
        m.to_vec()
            .map_err(|e| UpstreamError::Network(format!("encode: {e}")))
    };
    let mut m = upstream_query(q, 0);
    let len = encode(&m)?.len();
    // The option itself takes 4 bytes (code and length).
    let pad = (PAD_BLOCK - (len + 4) % PAD_BLOCK) % PAD_BLOCK;
    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_PAYLOAD);
    edns.set_dnssec_ok(q.dnssec_ok);
    edns.options_mut()
        .insert(EdnsOption::Unknown(EDNS_PADDING, vec![0; pad]));
    m.set_edns(edns);
    encode(&m)
}

/// Checks that `resp` answers `q` with ID `id`.
pub(crate) fn matches(resp: &Message, q: &Question, id: u16) -> bool {
    resp.metadata.id == id
        && resp.metadata.message_type == MessageType::Response
        && resp.metadata.op_code == OpCode::Query
        && resp.queries.len() == 1
        && resp.queries.first().is_some_and(|rq| {
            rq.query_type() == q.qtype
                && rq.query_class() == DNSClass::IN
                && rq.name().to_lowercase() == q.name.to_lowercase()
        })
}

pub(crate) fn usable(resp: Message) -> Result<Message, UpstreamError> {
    match resp.metadata.response_code {
        ResponseCode::NoError | ResponseCode::NXDomain => Ok(resp),
        rc => Err(UpstreamError::Rcode(rc)),
    }
}

async fn attempt(
    addr: SocketAddr,
    q: &Question,
    deadline: Instant,
) -> Result<Message, UpstreamError> {
    let id: u16 = rand::random();
    let msg = upstream_query(q, id);
    let bytes = msg
        .to_vec()
        .map_err(|e| UpstreamError::Network(format!("encode: {e}")))?;
    let net = |e: std::io::Error| UpstreamError::Network(format!("{addr}: {e}"));

    let bind: SocketAddr = match addr.ip() {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let sock = UdpSocket::bind(bind).await.map_err(net)?;
    sock.connect(addr).await.map_err(net)?;
    sock.send(&bytes).await.map_err(net)?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(net)?;
        let Some(data) = buf.get(..n) else { continue };
        // Anything that is not a well-formed answer to our question is
        // ignored: it may be a stray or a spoofing attempt.
        let Ok(resp) = Message::from_vec(data) else {
            continue;
        };
        if !matches(&resp, q, id) {
            continue;
        }
        if resp.metadata.truncation {
            return tcp_attempt(addr, q, deadline).await;
        }
        return usable(resp);
    }
}

async fn tcp_attempt(
    addr: SocketAddr,
    q: &Question,
    deadline: Instant,
) -> Result<Message, UpstreamError> {
    let id: u16 = rand::random();
    let msg = upstream_query(q, id);
    let bytes = msg
        .to_vec()
        .map_err(|e| UpstreamError::Network(format!("encode: {e}")))?;
    let net = |e: std::io::Error| UpstreamError::Network(format!("{addr} (tcp): {e}"));
    let len =
        u16::try_from(bytes.len()).map_err(|_| UpstreamError::Network("query too long".into()))?;

    let work = async {
        let mut s = TcpStream::connect(addr).await.map_err(net)?;
        s.set_nodelay(true).map_err(net)?;
        let mut out = Vec::with_capacity(bytes.len() + 2);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes);
        s.write_all(&out).await.map_err(net)?;
        loop {
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).await.map_err(net)?;
            let n = usize::from(u16::from_be_bytes(lb));
            let mut buf = vec![0u8; n.min(MAX_MESSAGE)];
            s.read_exact(&mut buf).await.map_err(net)?;
            let resp = Message::from_vec(&buf)
                .map_err(|e| UpstreamError::Network(format!("{addr} (tcp): bad answer: {e}")))?;
            if matches(&resp, q, id) {
                return usable(resp);
            }
        }
    };
    tokio::time::timeout_at(deadline, work)
        .await
        .map_err(|_| UpstreamError::Timeout)?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy)]
    enum Behaviour {
        Answer,
        Drop,
        ServFail,
        WrongId,
        Slow(u64),
        Refused,
    }

    /// A tiny upstream on 127.0.0.1 that answers A 192.0.2.1.
    async fn fake_upstream(b: Behaviour, hits: Arc<AtomicUsize>) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.add_queries(req.queries.clone());
                match b {
                    Behaviour::Drop => continue,
                    Behaviour::ServFail => resp.metadata.response_code = ResponseCode::ServFail,
                    Behaviour::Refused => resp.metadata.response_code = ResponseCode::Refused,
                    Behaviour::WrongId => resp.metadata.id = req.metadata.id.wrapping_add(1),
                    Behaviour::Slow(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    Behaviour::Answer => {}
                }
                resp.add_answer(Record::from_rdata(
                    req.queries[0].name().clone(),
                    60,
                    RData::A(A("192.0.2.1".parse().unwrap())),
                ));
                let _ = sock.send_to(&resp.to_vec().unwrap(), from).await;
            }
        });
        addr
    }

    fn question() -> Question {
        Question {
            name: Name::from_ascii("www.example.").unwrap(),
            qtype: RecordType::A,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    fn fwd(upstreams: Vec<SocketAddr>, ms: u64) -> Forwarder {
        Forwarder::plain(upstreams, Duration::from_millis(ms))
    }

    #[tokio::test]
    async fn answers_come_back() {
        let hits = Arc::new(AtomicUsize::new(0));
        let up = fake_upstream(Behaviour::Answer, hits.clone()).await;
        let m = fwd(vec![up], 1000).query(&question()).await.unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fails_over_to_the_next_upstream() {
        let bad = fake_upstream(Behaviour::ServFail, Arc::default()).await;
        let good = fake_upstream(Behaviour::Answer, Arc::default()).await;
        let m = fwd(vec![bad, good], 1000).query(&question()).await.unwrap();
        assert_eq!(m.answers.len(), 1);
    }

    #[tokio::test]
    async fn servfail_everywhere_is_an_error() {
        let bad = fake_upstream(Behaviour::ServFail, Arc::default()).await;
        let e = fwd(vec![bad], 1000).query(&question()).await.unwrap_err();
        assert_eq!(e, UpstreamError::Rcode(ResponseCode::ServFail));
    }

    #[tokio::test]
    async fn silence_times_out_after_retrying() {
        let hits = Arc::new(AtomicUsize::new(0));
        let dead = fake_upstream(Behaviour::Drop, hits.clone()).await;
        let t = std::time::Instant::now();
        let e = fwd(vec![dead], 600).query(&question()).await.unwrap_err();
        assert_eq!(e, UpstreamError::Timeout);
        assert!(t.elapsed() < Duration::from_millis(1500));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "asked again after the hedge delay"
        );
    }

    #[tokio::test]
    async fn answers_with_the_wrong_id_are_ignored() {
        let spoof = fake_upstream(Behaviour::WrongId, Arc::default()).await;
        let e = fwd(vec![spoof], 400).query(&question()).await.unwrap_err();
        assert_eq!(e, UpstreamError::Timeout);
    }

    #[tokio::test]
    async fn slow_answers_arrive() {
        let slow = fake_upstream(Behaviour::Slow(300), Arc::default()).await;
        let m = fwd(vec![slow], 1800).query(&question()).await.unwrap();
        assert_eq!(m.answers.len(), 1);
    }

    #[tokio::test]
    async fn no_upstreams() {
        assert_eq!(
            fwd(vec![], 100).query(&question()).await.unwrap_err(),
            UpstreamError::NoUpstreams
        );
    }

    #[tokio::test]
    async fn a_refusing_upstream_is_asked_last_until_it_recovers() {
        let (refused, good) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let r = fake_upstream(Behaviour::Refused, refused.clone()).await;
        let g = fake_upstream(Behaviour::Answer, good.clone()).await;
        let f = fwd(vec![r, g], 1000);
        for _ in 0..3 {
            let m = f.query(&question()).await.unwrap();
            assert_eq!(m.answers.len(), 1);
        }
        assert_eq!(refused.load(Ordering::SeqCst), 1, "asked once, then last");
        assert_eq!(good.load(Ordering::SeqCst), 3);
        assert!(f.health.is_marked(0, Instant::now()));
        assert!(
            !f.health
                .is_marked(0, Instant::now() + BACKOFF_BASE + Duration::from_secs(1))
        );
        assert_eq!(
            f.health.order(Instant::now(), UpstreamSelection::Failover),
            vec![1, 0]
        );
    }

    #[tokio::test]
    async fn a_silent_upstream_stops_delaying_answers() {
        let silent = Arc::new(AtomicUsize::new(0));
        let s = fake_upstream(Behaviour::Drop, silent.clone()).await;
        let g = fake_upstream(Behaviour::Answer, Arc::default()).await;
        let f = fwd(vec![s, g], 1000);
        let t = std::time::Instant::now();
        f.query(&question()).await.unwrap();
        assert!(
            t.elapsed() >= Duration::from_millis(500),
            "first one waits for the hedge"
        );
        let t = std::time::Instant::now();
        f.query(&question()).await.unwrap();
        assert!(
            t.elapsed() < Duration::from_millis(400),
            "second one goes straight to the good one"
        );
        assert_eq!(silent.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn marked_upstreams_are_still_asked_when_nothing_else_is_left() {
        let hits = Arc::new(AtomicUsize::new(0));
        let r = fake_upstream(Behaviour::Refused, hits.clone()).await;
        let f = fwd(vec![r], 1000);
        for _ in 0..2 {
            let e = f.query(&question()).await.unwrap_err();
            assert_eq!(e, UpstreamError::Rcode(ResponseCode::Refused));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn health_marks_back_off_and_clear() {
        let h = Health::new(3);
        let now = Instant::now();
        let fo = UpstreamSelection::Failover;
        assert_eq!(h.order(now, fo), vec![0, 1, 2]);
        h.failure(0, None, now, "test");
        h.failure(1, None, now, "test");
        h.failure(1, None, now, "test");
        // 0 recovers after 30 s, 1 after 60 s; unmarked 2 goes first.
        assert_eq!(h.order(now, fo), vec![2, 0, 1]);
        assert_eq!(h.order(now + Duration::from_secs(45), fo), vec![0, 2, 1]);
        h.success(1, None, None);
        assert_eq!(h.order(now, fo), vec![1, 2, 0]);
        let st = h.stats(0, now);
        assert!(!st.healthy);
        assert_eq!(st.failed, 1);
        assert_eq!(st.last_error.as_deref(), Some("test"));
        assert_eq!(h.stats(1, now).answered, 1);
        for _ in 0..40 {
            h.failure(2, None, now, "test");
        }
        assert!(h.is_marked(2, now + BACKOFF_MAX - Duration::from_secs(1)));
        assert!(!h.is_marked(2, now + BACKOFF_MAX + Duration::from_secs(1)));
    }

    #[tokio::test]
    async fn servfail_does_not_mark() {
        let bad = fake_upstream(Behaviour::ServFail, Arc::default()).await;
        let f = fwd(vec![bad], 1000);
        let _ = f.query(&question()).await;
        assert!(!f.health.is_marked(0, Instant::now()));
    }

    #[test]
    fn fastest_orders_by_answer_time_and_probes_the_others() {
        let h = Health::new(3);
        let now = Instant::now();
        let fast = UpstreamSelection::Fastest;
        h.success(0, None, Some(Duration::from_millis(80)));
        h.success(1, None, Some(Duration::from_millis(20)));
        h.success(2, None, Some(Duration::from_millis(50)));
        let mut firsts = Vec::new();
        for _ in 0..PROBE_EVERY {
            firsts.push(h.order(now, fast)[0]);
        }
        assert_eq!(firsts.iter().filter(|&&i| i == 1).count(), 31);
        assert_eq!(firsts.iter().filter(|&&i| i == 2).count(), 1, "one probe");
        assert_eq!(h.srtt(1), Some(Duration::from_millis(20)));
        // A slow answer moves the average by an eighth.
        h.success(1, None, Some(Duration::from_millis(100)));
        assert_eq!(h.srtt(1), Some(Duration::from_millis(30)));
        // A failing upstream goes last whatever its speed.
        h.failure(1, None, now, "test");
        assert_eq!(h.order(now, fast), vec![2, 0, 1]);
    }

    #[tokio::test]
    async fn fastest_hedges_early_when_the_usual_upstream_is_slow() {
        let silent = Arc::new(AtomicUsize::new(0));
        let s = fake_upstream(Behaviour::Drop, silent.clone()).await;
        let g = fake_upstream(Behaviour::Answer, Arc::default()).await;
        let f = fwd(vec![s, g], 2000).with_selection(UpstreamSelection::Fastest);
        // The silent one has a history of quick answers.
        f.health.success(0, None, Some(Duration::from_millis(10)));
        f.health.success(1, None, Some(Duration::from_millis(40)));
        let t = std::time::Instant::now();
        f.query(&question()).await.unwrap();
        assert!(
            t.elapsed() < Duration::from_millis(600),
            "hedged after about 2 x 10 ms + 30 ms (floor 100 ms), not 1.1 s: {:?}",
            t.elapsed()
        );
        assert_eq!(silent.load(Ordering::SeqCst), 1);
    }
}
