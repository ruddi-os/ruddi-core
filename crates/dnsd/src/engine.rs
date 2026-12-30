//! The query pipeline (plan section 5.1), independent of sockets:
//! ACL, rate limit, client identification, special and local names,
//! conditional forwarding, policy (pause, rules, lists by group), cache
//! with serve-stale and prefetch, upstream, CNAME inspection, rebinding
//! protection, and the response.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::rdata::{A, AAAA, CNAME, HINFO, HTTPS, MX, PTR, SOA, SRV, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use ruddi_common::config::Config;
use ruddi_common::dnsconfig::{
    DnsConfig, Prefix, RecordData, ResponseMode, SpecialDomains, Toggle, Upstream, canonical_name,
    in_zone, parse_upstream, unmap,
};
use ruddi_common::dnspolicy::{ForwardZone, RuleReply};
use ruddi_listc::{Blocklist, Verdict};

use ruddi_common::querylog::{
    Dnssec, Mac, QueryRecord, QueryStatus, Reason as QReason, ReasonKind as QKind,
};
use ruddi_history::Recorder;

use crate::cache::{Answer, Cache, Key, Limits};
use crate::clientid::{self, NeighbourTable, Neighbours};
use crate::dhcpnames::DhcpNames;
use crate::local::{LocalZone, Lookup, QType};
use crate::names::{self, Special};
use crate::policy::{ClientId, Pauses, Policy, Reason, RuleVerdict};
use crate::ratelimit::RateLimiter;
use crate::tls::TlsLoader;
use crate::upstream::{EDNS_PAYLOAD, Forwarder, Question, UpstreamError};

/// Extended DNS Error codes used here (RFC 8914).
pub mod ede {
    pub const STALE_ANSWER: u16 = 3;
    pub const BLOCKED: u16 = 15;
    pub const FILTERED: u16 = 17;
    pub const PROHIBITED: u16 = 18;
    pub const NO_REACHABLE_AUTHORITY: u16 = 22;
    pub const NETWORK_ERROR: u16 = 23;
}

/// A domain or reverse zone with its own servers.
#[derive(Debug)]
pub struct CondForwarder {
    pub zone: ForwardZone,
    /// As written in the config.
    pub label: String,
    pub forwarder: Forwarder,
}

/// Settings derived from the config; replaced as a whole on reload.
#[derive(Debug)]
pub struct Settings {
    pub hostname: String,
    pub dns: DnsConfig,
    pub acl: Vec<Prefix>,
    pub trusted_routers: Vec<Prefix>,
    pub zone: LocalZone,
    pub forwarder: Forwarder,
    pub forwarders: Vec<CondForwarder>,
    pub rebinding_allow: Vec<String>,
    /// `dns.cache_exclude`, canonical.
    pub cache_exclude: Vec<String>,
    pub policy: Policy,
    /// Save and load the cache snapshot.
    pub snapshot: bool,
    /// The special domains answered here.
    pub special: SpecialDomains,
}

impl Settings {
    pub fn from_config(c: &Config, tls: &TlsLoader) -> Self {
        let dns = c.dns.clone();
        let timeout = Duration::from_millis(u64::from(dns.upstream_timeout_ms));
        let forwarders = dns
            .forwarders
            .iter()
            .filter_map(|f| {
                Some(CondForwarder {
                    zone: f.zone()?,
                    label: f.zone.clone(),
                    forwarder: Forwarder::new(f.server_list(), timeout, tls),
                })
            })
            .collect();
        let snapshot = match dns.cache_snapshot {
            Toggle::On => true,
            Toggle::Off => false,
            Toggle::Auto => profile(c) != ruddi_common::config::Profile::Lite,
        };
        Self {
            hostname: c.system.hostname.clone(),
            acl: dns.allow_prefixes(),
            trusted_routers: dns.trusted_router_prefixes(),
            zone: LocalZone::from_config(&dns),
            forwarder: Forwarder::new(dns.upstream_list(), timeout, tls)
                .with_selection(dns.upstream_selection),
            forwarders,
            rebinding_allow: dns
                .rebinding_allow
                .iter()
                .map(|n| canonical_name(n))
                .collect(),
            cache_exclude: dns
                .cache_exclude
                .iter()
                .map(|n| canonical_name(n))
                .collect(),
            policy: Policy::from_config(&dns),
            snapshot,
            special: dns.special_in_force(),
            dns,
        }
    }

    /// Answers for `name` are never cached (`dns.cache_exclude`).
    pub fn never_cached(&self, name: &str) -> bool {
        self.cache_exclude.iter().any(|z| in_zone(name, z))
    }

    fn own_names(&self) -> [String; 2] {
        [
            self.hostname.clone(),
            format!("{}.{}", self.hostname, self.zone.domain()),
        ]
    }

    /// How a special-use name is answered here, if it is one. `local` and
    /// `test` names covered by the local domain or a forwarder zone are
    /// not special: the configuration says what they are.
    pub fn special_name(&self, name: &str) -> Option<Special> {
        match names::special(name, self.special) {
            Some(Special::NeverExists)
                if names::is_configurable(name)
                    && (in_zone(name, self.zone.domain())
                        || self.forwarder_for(name).is_some()) =>
            {
                None
            }
            other => other,
        }
    }

    /// The conditional forwarder for a name: the longest matching zone.
    pub fn forwarder_for(&self, name: &str) -> Option<&CondForwarder> {
        let rev = names::reverse_address(name);
        self.forwarders
            .iter()
            .filter_map(|f| match &f.zone {
                ForwardZone::Domain(z) => {
                    in_zone(name, z).then(|| (u16::try_from(z.len()).unwrap_or(0), f))
                }
                ForwardZone::Reverse(p) => rev
                    .filter(|ip| p.contains(*ip))
                    .map(|_| (u16::from(p.len_as_v6()) + 1000, f)),
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, f)| f)
    }

    /// Whether two configs send the same names to the same servers.
    fn same_forwarding(&self, other: &Settings) -> bool {
        self.forwarder.upstreams == other.forwarder.upstreams
            && self.forwarders.len() == other.forwarders.len()
            && self
                .forwarders
                .iter()
                .zip(&other.forwarders)
                .all(|(a, b)| a.zone == b.zone && a.forwarder.upstreams == b.forwarder.upstreams)
    }
}

/// RAM of the device in bytes.
// `totalram` is 32 bits wide on 32-bit ARM and 64 bits elsewhere.
#[allow(clippy::useless_conversion)]
pub fn mem_total() -> u64 {
    let info = rustix::system::sysinfo();
    u64::try_from(info.totalram)
        .unwrap_or(0)
        .saturating_mul(u64::from(info.mem_unit).max(1))
}

/// The profile in effect (`auto` resolved by RAM).
pub fn profile(c: &Config) -> ruddi_common::config::Profile {
    c.system.profile.resolve(mem_total())
}

/// A compiled list file with list policies per group mask.
pub struct Lists {
    pub file: Arc<Blocklist>,
    policies: Mutex<HashMap<u64, Arc<ruddi_listc::matcher::Policy>>>,
}

impl Lists {
    fn new(file: Arc<Blocklist>) -> Self {
        Self {
            file,
            policies: Mutex::new(HashMap::new()),
        }
    }

    /// The list policy for the enabled lists of a group mask.
    fn policy(&self, policy: &Policy, mask: u64) -> Arc<ruddi_listc::matcher::Policy> {
        let mut map = lock(&self.policies);
        if let Some(p) = map.get(&mask) {
            return Arc::clone(p);
        }
        let p = Arc::new(self.file.policy(policy.subscriptions(mask)));
        // Bounded by the number of distinct group combinations in use.
        if map.len() < 4096 {
            map.insert(mask, Arc::clone(&p));
        }
        p
    }

    pub fn verdict(&self, policy: &Policy, name: &str, mask: u64) -> Verdict {
        if mask == 0 {
            return Verdict::NotListed;
        }
        self.file.verdict(name, &self.policy(policy, mask))
    }
}

/// Where a query came from.
#[derive(Debug, Clone, Copy)]
pub struct Client {
    pub addr: IpAddr,
    /// The local address the query was sent to, when known.
    pub local: Option<IpAddr>,
    pub tcp: bool,
}

/// Counters since start.
#[derive(Debug, Default)]
pub struct Stats {
    pub queries: AtomicU64,
    pub forwarded: AtomicU64,
    pub cached: AtomicU64,
    pub stale: AtomicU64,
    pub local: AtomicU64,
    pub blocked: AtomicU64,
    pub refused: AtomicU64,
    pub rate_limited: AtomicU64,
    pub servfail: AtomicU64,
    pub prefetched: AtomicU64,
}

impl Stats {
    fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn summary(&self) -> String {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        format!(
            "queries={} forwarded={} cached={} stale={} local={} blocked={} refused={} rate_limited={} servfail={} prefetched={}",
            g(&self.queries),
            g(&self.forwarded),
            g(&self.cached),
            g(&self.stale),
            g(&self.local),
            g(&self.blocked),
            g(&self.refused),
            g(&self.rate_limited),
            g(&self.servfail),
            g(&self.prefetched),
        )
    }

    pub fn counters(&self) -> ruddi_common::dnsctl::Counters {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        ruddi_common::dnsctl::Counters {
            queries: g(&self.queries),
            forwarded: g(&self.forwarded),
            cached: g(&self.cached),
            stale: g(&self.stale),
            local: g(&self.local),
            blocked: g(&self.blocked),
            refused: g(&self.refused),
            rate_limited: g(&self.rate_limited),
            servfail: g(&self.servfail),
            prefetched: g(&self.prefetched),
        }
    }
}

/// How a query was answered, for the query log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogVerdict {
    #[default]
    Forwarded,
    Cached,
    Stale,
    Local,
    Blocked,
    Special,
    Refused,
    RateLimited,
    Failed,
}

/// Accumulated while a query passes the pipeline.
#[derive(Debug, Default)]
struct Outcome {
    verdict: LogVerdict,
    reason: Option<QReason>,
    upstream: Option<String>,
}

impl Outcome {
    fn verdict(v: LogVerdict) -> Self {
        Self {
            verdict: v,
            ..Self::default()
        }
    }

    fn blocked(reason: &Reason) -> Self {
        Self {
            verdict: LogVerdict::Blocked,
            reason: Some(log_reason(reason, false)),
            ..Self::default()
        }
    }
}

/// A policy reason in query-log terms.
fn log_reason(r: &Reason, allowed: bool) -> QReason {
    match (r, allowed) {
        (Reason::List(l), false) => QReason::from_source(QKind::List, l.clone()),
        (Reason::List(l), true) => QReason::from_source(QKind::AllowList, l.clone()),
        (Reason::Rule { id, .. }, false) => QReason::from_source(QKind::Rule, id.to_string()),
        (Reason::Regex { id, .. }, false) => QReason::from_source(QKind::Regex, id.to_string()),
        (Reason::Rule { id, .. } | Reason::Regex { id, .. }, true) => {
            QReason::from_source(QKind::AllowRule, id.to_string())
        }
    }
}

/// A background refresh of a cache entry.
#[derive(Debug, Clone)]
pub struct PrefetchJob {
    key: Key,
    question: Question,
}

/// Result of the policy checks for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    /// Not blocked. `allowed`: an allow rule or allow list matched (stops
    /// CNAME inspection). `paused`: blocking is paused for this client.
    Pass {
        allowed: Option<Reason>,
        paused: bool,
    },
    Block {
        reason: Reason,
        reply: RuleReply,
    },
}

pub struct Engine {
    settings: RwLock<Arc<Settings>>,
    blocklist: RwLock<Option<Arc<Blocklist>>>,
    lists: RwLock<Option<Arc<Lists>>>,
    cache: Mutex<Cache>,
    limiter: Mutex<RateLimiter>,
    own_addrs: RwLock<Arc<Vec<IpAddr>>>,
    /// Networks of the device's own interfaces that may query
    /// (`dns.allow_local_networks`).
    own_nets: RwLock<Arc<Vec<Prefix>>>,
    /// The list file was dropped as damaged.
    lists_damaged: AtomicBool,
    neighbours: NeighbourTable,
    dhcp: RwLock<Arc<DhcpNames>>,
    pauses: RwLock<Pauses>,
    rate_limited: Mutex<HashMap<IpAddr, Instant>>,
    prefetch_tx: Mutex<Option<tokio::sync::mpsc::Sender<PrefetchJob>>>,
    prefetching: Mutex<HashSet<Key>>,
    recorder: RwLock<Option<Arc<Recorder>>>,
    tls: TlsLoader,
    /// Unix seconds at start.
    pub started: u64,
    /// Entries loaded from the snapshot.
    pub restored: AtomicU64,
    pub stats: Stats,
}

/// What the pipeline decided, before it becomes a message.
#[derive(Debug, Clone)]
struct Reply {
    rcode: ResponseCode,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
    authoritative: bool,
    authentic: bool,
    ede: Option<(u16, String)>,
}

impl Reply {
    fn rcode(rcode: ResponseCode) -> Self {
        Self {
            rcode,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            authoritative: false,
            authentic: false,
            ede: None,
        }
    }

    fn with_ede(mut self, code: u16, text: impl Into<String>) -> Self {
        self.ede = Some((code, text.into()));
        self
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read<T: Clone>(l: &RwLock<T>) -> T {
    l.read().unwrap_or_else(PoisonError::into_inner).clone()
}

fn write<T>(l: &RwLock<T>, v: T) {
    *l.write().unwrap_or_else(PoisonError::into_inner) = v;
}

/// The target of a local answer that ends in an alias (CNAME) to a name
/// that is not answered here: not in the local domain, not this device,
/// not a special-use name.
fn foreign_alias(r: &Reply, s: &Settings) -> Option<Name> {
    if r.rcode != ResponseCode::NoError {
        return None;
    }
    let RData::CNAME(CNAME(target)) = &r.answers.last()?.data else {
        return None;
    };
    let t = canonical_name(&target.to_ascii());
    let local = in_zone(&t, s.zone.domain())
        || s.own_names().contains(&t)
        || s.special_name(&t).is_some()
        || names::is_dotless(&t);
    (!local).then(|| target.clone())
}

/// How long a rate-limited client is listed in the status.
const RATE_LIMITED_SHOWN: Duration = Duration::from_secs(600);
/// Prefetch jobs waiting at most; more are dropped.
pub const PREFETCH_QUEUE: usize = 64;

impl Engine {
    /// TLS settings from the system CA bundle.
    pub fn new(config: &Config) -> Self {
        Self::with_tls(config, TlsLoader::system())
    }

    pub fn with_tls(config: &Config, tls: TlsLoader) -> Self {
        let s = Settings::from_config(config, &tls);
        let mut cache = Cache::new(usize::try_from(s.dns.cache_entries).unwrap_or(0));
        cache.set_keep_stale(s.dns.serve_stale);
        cache.set_limits(Limits::from_config(&s.dns));
        let limiter = RateLimiter::new(s.dns.rate_limit_per_minute);
        Self {
            settings: RwLock::new(Arc::new(s)),
            blocklist: RwLock::new(None),
            lists: RwLock::new(None),
            cache: Mutex::new(cache),
            limiter: Mutex::new(limiter),
            own_addrs: RwLock::new(Arc::new(Vec::new())),
            own_nets: RwLock::new(Arc::new(Vec::new())),
            lists_damaged: AtomicBool::new(false),
            neighbours: NeighbourTable::new(ruddi_common::neigh::table, clientid::ask),
            dhcp: RwLock::new(Arc::default()),
            pauses: RwLock::new(Pauses::default()),
            rate_limited: Mutex::new(HashMap::new()),
            prefetch_tx: Mutex::new(None),
            prefetching: Mutex::new(HashSet::new()),
            recorder: RwLock::new(None),
            tls,
            started: ruddi_common::unix_now(),
            restored: AtomicU64::new(0),
            stats: Stats::default(),
        }
    }

    pub fn settings(&self) -> Arc<Settings> {
        read(&self.settings)
    }

    /// Applies a new config. The cache is flushed when names would go to
    /// other servers, or would be kept for other times or not at all.
    pub fn reload_config(&self, config: &Config) {
        let mut new = Settings::from_config(config, &self.tls);
        let old = self.settings();
        let limits = Limits::from_config(&new.dns);
        if !new.same_forwarding(&old)
            || !limits.same_ttls(&Limits::from_config(&old.dns))
            || new.cache_exclude != old.cache_exclude
        {
            lock(&self.cache).clear();
        }
        new.forwarder.take_over(&old.forwarder);
        for f in &mut new.forwarders {
            if let Some(o) = old.forwarders.iter().find(|o| o.zone == f.zone) {
                f.forwarder.take_over(&o.forwarder);
            }
        }
        {
            let mut cache = lock(&self.cache);
            if usize::try_from(new.dns.cache_entries).unwrap_or(0) != cache.capacity() {
                *cache = Cache::new(usize::try_from(new.dns.cache_entries).unwrap_or(0));
            }
            cache.set_keep_stale(new.dns.serve_stale);
            cache.set_limits(limits);
        }
        lock(&self.limiter).set_limit(new.dns.rate_limit_per_minute);
        write(&self.settings, Arc::new(new));
        self.rebuild_lists();
    }

    /// Replaces the compiled list file (`None`: no lists).
    pub fn set_blocklist(&self, list: Option<Blocklist>) {
        write(&self.blocklist, list.map(Arc::new));
        self.lists_damaged.store(false, Ordering::Relaxed);
        self.rebuild_lists();
    }

    /// Drops the list file if a lookup found it damaged (see
    /// `Blocklist::is_damaged`). True when it did. Filtering by list is
    /// off until the updater writes a new file.
    pub fn drop_damaged_lists(&self) -> bool {
        if !read(&self.blocklist).is_some_and(|b| b.is_damaged()) {
            return false;
        }
        write(&self.blocklist, None);
        self.lists_damaged.store(true, Ordering::Relaxed);
        self.rebuild_lists();
        true
    }

    pub fn blocklist(&self) -> Option<Arc<Blocklist>> {
        read(&self.blocklist)
    }

    fn rebuild_lists(&self) {
        let lists = read(&self.blocklist).map(|file| Arc::new(Lists::new(file)));
        write(&self.lists, lists);
    }

    pub fn set_own_addresses(&self, addrs: Vec<IpAddr>) {
        write(&self.own_addrs, Arc::new(addrs));
    }

    /// The device's interface addresses with their prefix lengths. Networks
    /// shorter than /16 (IPv4) or /48 (IPv6) are left out, so a device on a
    /// large shared network never answers all of it; loopback and
    /// link-local are covered by `dns.allow_clients` anyway.
    pub fn set_own_networks(&self, nets: &[(IpAddr, u8)]) {
        let nets = ruddi_common::dnsconfig::local_networks(nets);
        write(&self.own_nets, Arc::new(nets));
    }

    /// Whether a client may query: `dns.allow_clients`, or one of the
    /// device's own networks.
    fn client_allowed(&self, s: &Settings, addr: IpAddr) -> bool {
        s.acl.iter().any(|p| p.contains(addr))
            || (s.dns.allow_local_networks && read(&self.own_nets).iter().any(|p| p.contains(addr)))
    }

    /// Replaces the names of DHCP devices.
    pub fn set_dhcp_names(&self, names: DhcpNames) {
        write(&self.dhcp, Arc::new(names));
    }

    pub fn dhcp_names(&self) -> Arc<DhcpNames> {
        read(&self.dhcp)
    }

    /// The kernel's neighbours (MAC addresses of LAN clients).
    pub fn set_neighbours(&self, n: Neighbours) {
        self.neighbours.set(n);
    }

    pub fn neighbours(&self) -> &NeighbourTable {
        &self.neighbours
    }

    /// Where answered queries go (the query history).
    pub fn set_recorder(&self, recorder: Option<Arc<Recorder>>) {
        write(&self.recorder, recorder);
    }

    pub fn recorder(&self) -> Option<Arc<Recorder>> {
        read(&self.recorder)
    }

    /// Where prefetch jobs go; see [`Engine::run_prefetch`].
    pub fn set_prefetch(&self, tx: Option<tokio::sync::mpsc::Sender<PrefetchJob>>) {
        *lock(&self.prefetch_tx) = tx;
    }

    pub fn cache_len(&self) -> usize {
        lock(&self.cache).len()
    }

    pub fn cache_capacity(&self) -> usize {
        lock(&self.cache).capacity()
    }

    /// Empties the cache; returns how many entries there were.
    pub fn flush_cache(&self) -> usize {
        let mut c = lock(&self.cache);
        let n = c.len();
        c.clear();
        n
    }

    /// Cache entries for the snapshot.
    pub fn cache_saved(&self) -> Vec<crate::cache::Saved> {
        lock(&self.cache).saved(Instant::now())
    }

    /// Loads snapshot entries; returns how many were kept.
    pub fn cache_restore(&self, mut loaded: crate::snapshot::Loaded) -> usize {
        let s = self.settings();
        loaded.entries.retain(|e| !s.never_cached(&e.key.name));
        let n = crate::snapshot::restore(
            &mut lock(&self.cache),
            loaded,
            ruddi_common::unix_now(),
            Instant::now(),
        );
        self.restored
            .store(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
        n
    }

    /// Pauses blocking. Fails for a group that is not configured.
    pub fn pause(&self, group: Option<&str>, secs: Option<u32>) -> Result<(), String> {
        if let Some(g) = group
            && self.settings().policy.group_bit(g).is_none()
        {
            return Err(format!("no group {g:?}"));
        }
        self.pauses
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .pause(group, secs, Instant::now());
        Ok(())
    }

    pub fn resume(&self, group: Option<&str>) {
        self.pauses
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .resume(group);
    }

    pub fn pause_state(&self) -> ruddi_common::dnsctl::PauseState {
        self.pauses
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .report(Instant::now())
    }

    /// Clients refused by the rate limit recently.
    pub fn rate_limited_clients(&self) -> Vec<IpAddr> {
        let now = Instant::now();
        let mut m = lock(&self.rate_limited);
        m.retain(|_, t| now.saturating_duration_since(*t) < RATE_LIMITED_SHOWN);
        let mut v: Vec<IpAddr> = m.keys().copied().collect();
        v.sort();
        v
    }

    /// Takes every lock once; for the service watchdog, so a deadlock ends
    /// in a restart instead of a silent DNS outage.
    pub fn self_check(&self) {
        drop(self.settings());
        drop(read(&self.lists));
        drop(read(&self.own_addrs));
        drop(self.neighbours.get());
        drop(self.dhcp_names());
        drop(lock(&self.cache));
        drop(lock(&self.limiter));
        drop(lock(&self.rate_limited));
        drop(self.pauses.read().unwrap_or_else(PoisonError::into_inner));
    }

    /// Who the client is: ECS and MAC options from trusted routers, else
    /// the source address with its MAC and host name when known.
    pub fn identify(&self, s: &Settings, client: &Client, edns: Option<&Edns>) -> ClientId {
        let peer = unmap(client.addr);
        let mut id = ClientId {
            ip: Some(peer),
            ip_exact: true,
            mac: None,
            name: None,
        };
        if let Some(e) = edns
            && s.trusted_routers.iter().any(|p| p.contains(peer))
        {
            let f = clientid::forwarded(e);
            if let Some((ip, exact)) = f.ip {
                id.ip = Some(unmap(ip));
                id.ip_exact = exact;
            }
            id.mac = f.mac;
            if f.ip.is_some() || f.mac.is_some() {
                return self.add_name(s, id);
            }
        }
        id.mac = self
            .neighbours
            .get()
            .mac_of(peer)
            .or_else(|| self.dhcp_names().mac_of(peer));
        self.add_name(s, id)
    }

    fn add_name(&self, s: &Settings, mut id: ClientId) -> ClientId {
        if id.ip_exact
            && let Some(ip) = id.ip
        {
            id.name = s
                .zone
                .ptr(&names::reverse_name(ip))
                .map(str::to_string)
                .or_else(|| self.dhcp_name(s, ip, id.mac));
        }
        id
    }

    /// Full name of a DHCP device, unless the config gives that name to
    /// something else.
    fn dhcp_name(&self, s: &Settings, ip: IpAddr, mac: Option<[u8; 6]>) -> Option<String> {
        let dhcp = self.dhcp_names();
        let label = dhcp
            .name_of(ip)
            // DHCP knows no IPv6 addresses, but the device is the same.
            .or_else(|| dhcp.name_of_mac(mac?))
            .filter(|n| *n != s.hostname)?;
        Some(format!("{label}.{}", s.zone.domain())).filter(|n| !s.zone.has_records(n))
    }

    /// Handles one query message; returns the response bytes, or `None`
    /// when the input must be dropped (not a query at all).
    pub async fn handle(&self, bytes: &[u8], client: &Client) -> Option<Vec<u8>> {
        let started = Instant::now();
        let arrived = SystemTime::now();
        Stats::bump(&self.stats.queries);
        // Responses and runts are dropped silently: answering them could
        // be used for loops or reflection.
        let flags = *bytes.get(2)?;
        if bytes.len() < 12 || flags & 0x80 != 0 {
            return None;
        }
        let Ok(req) = Message::from_vec(bytes) else {
            return header_only(bytes, ResponseCode::FormErr);
        };
        let s = self.settings();
        let peer = unmap(client.addr);
        let is_allowed = self.client_allowed(&s, client.addr);
        let mut id = self.identify(&s, client, req.edns.as_ref());
        if id.mac.is_none()
            && id.ip == Some(peer)
            && is_allowed
            && self.neighbours.look_for(peer, s.policy.needs_mac()).await
        {
            id = self.identify(&s, client, req.edns.as_ref());
        }
        let (groups, _) = s.policy.classify(&id);

        let (reply, outcome) = if !is_allowed {
            Stats::bump(&self.stats.refused);
            (
                Reply::rcode(ResponseCode::Refused).with_ede(ede::PROHIBITED, "client not allowed"),
                Outcome::verdict(LogVerdict::Refused),
            )
        } else if !lock(&self.limiter).allow(peer, Instant::now()) {
            Stats::bump(&self.stats.rate_limited);
            lock(&self.rate_limited).insert(peer, Instant::now());
            (
                Reply::rcode(ResponseCode::Refused).with_ede(ede::PROHIBITED, "rate limited"),
                Outcome {
                    verdict: LogVerdict::RateLimited,
                    reason: Some(QReason::new(QKind::RateLimit)),
                    upstream: None,
                },
            )
        } else if req.metadata.op_code != OpCode::Query {
            (
                Reply::rcode(ResponseCode::NotImp),
                Outcome::verdict(LogVerdict::Local),
            )
        } else if req.queries.len() != 1 {
            (
                Reply::rcode(ResponseCode::FormErr),
                Outcome::verdict(LogVerdict::Local),
            )
        } else if req.edns.as_ref().is_some_and(|e| e.version() != 0) {
            (
                Reply::rcode(ResponseCode::BADVERS),
                Outcome::verdict(LogVerdict::Local),
            )
        } else {
            self.resolve(&s, &req, client, groups).await
        };
        if reply.rcode == ResponseCode::ServFail {
            Stats::bump(&self.stats.servfail);
        }
        let authentic = reply.authentic;
        let resp = build_response(&req, reply);
        let out = encode(&req, &resp, client.tcp);
        self.log(
            &s, &req, id, groups, outcome, &resp, authentic, started, arrived,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn log(
        &self,
        s: &Settings,
        req: &Message,
        client: ClientId,
        groups: u64,
        o: Outcome,
        resp: &Message,
        authentic: bool,
        started: Instant,
        arrived: SystemTime,
    ) {
        let Some(rec) = read(&self.recorder) else {
            return;
        };
        let Some(q) = req.queries.first() else { return };
        let status = match o.verdict {
            LogVerdict::Forwarded | LogVerdict::Failed => QueryStatus::Forwarded,
            LogVerdict::Cached | LogVerdict::Stale => QueryStatus::Cached,
            LogVerdict::Local => QueryStatus::Local,
            LogVerdict::Blocked | LogVerdict::Special => QueryStatus::Blocked,
            LogVerdict::RateLimited => QueryStatus::RateLimited,
            // Clients outside the ACL are not on the LAN: not logged.
            LogVerdict::Refused => return,
        };
        let time_ms = arrived
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let group = s
            .policy
            .group_ids(groups & !crate::policy::DEFAULT_MASK)
            .into_iter()
            .next();
        rec.record(QueryRecord {
            time_ms,
            client: client.ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            mac: client.mac.map(Mac),
            group,
            qname: canonical_name(&q.name().to_ascii()),
            qtype: u16::from(q.query_type()),
            status,
            reason: o.reason,
            upstream: o.upstream,
            latency_us: Some(u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX)),
            rcode: u16::from(resp.metadata.response_code),
            dnssec: if authentic {
                Dnssec::Secure
            } else {
                Dnssec::Unknown
            },
        });
    }

    /// The policy checks for `name` (plan 5.1 step 4).
    fn decide(
        &self,
        s: &Settings,
        lists: Option<&Lists>,
        name: &str,
        qtype: u16,
        groups: u64,
    ) -> Decision {
        let pauses = self.pauses.read().unwrap_or_else(PoisonError::into_inner);
        let (global, paused) = if pauses.is_empty() {
            (false, 0)
        } else {
            pauses.state(&s.policy, Instant::now())
        };
        drop(pauses);
        let mask = groups & !paused;
        if global || (groups != 0 && mask == 0) {
            return Decision::Pass {
                allowed: None,
                paused: true,
            };
        }
        // Allow rules and lists of a paused group still apply: a pause
        // never blocks more than before.
        if let Some(r) = s.policy.allow_rule(name, qtype, groups) {
            return Decision::Pass {
                allowed: Some(r),
                paused: false,
            };
        }
        if let Some(RuleVerdict::Deny { reason, reply }) = s.policy.deny_rule(name, qtype, mask) {
            return Decision::Block { reason, reply };
        }
        if let Some(l) = lists {
            match l.verdict(&s.policy, name, mask) {
                Verdict::Blocked { list } => {
                    if mask != groups
                        && let Verdict::Allowed { list } = l.verdict(&s.policy, name, groups)
                    {
                        return Decision::Pass {
                            allowed: Some(Reason::List(list_name(l, list))),
                            paused: false,
                        };
                    }
                    return Decision::Block {
                        reason: Reason::List(list_name(l, list)),
                        reply: RuleReply::Default,
                    };
                }
                Verdict::Allowed { list } => {
                    return Decision::Pass {
                        allowed: Some(Reason::List(list_name(l, list))),
                        paused: false,
                    };
                }
                Verdict::NotListed => {}
            }
        }
        if let Some(RuleVerdict::Deny { reason, reply }) = s.policy.deny_regex(name, qtype, mask) {
            return Decision::Block { reason, reply };
        }
        Decision::Pass {
            allowed: None,
            paused: false,
        }
    }

    fn block_reply(
        s: &Settings,
        q: &Query,
        groups: u64,
        reason: &Reason,
        reply: RuleReply,
        cname: Option<&str>,
    ) -> Reply {
        let mode = s
            .policy
            .response_mode(groups)
            .unwrap_or(s.dns.response_mode);
        let (mode, ip) = match reply {
            RuleReply::Default => (mode, None),
            RuleReply::Mode(m) => (m, None),
            RuleReply::Ip(ip) => (mode, Some(ip)),
        };
        let why = match cname {
            Some(t) => format!("CNAME {t} blocked by {reason}"),
            None => format!("blocked by {reason}"),
        };
        blocked_as(s, q, mode, ip, ede::BLOCKED, why)
    }

    async fn resolve(
        &self,
        s: &Settings,
        req: &Message,
        client: &Client,
        groups: u64,
    ) -> (Reply, Outcome) {
        self.resolve_chasing(s, req, client, groups, true).await
    }

    /// `chase`: a local alias (CNAME) that points outside the local names
    /// is followed once, as if the device had asked for its target, so the
    /// answer carries the target's addresses (and the target's lists and
    /// rules apply to it).
    async fn resolve_chasing(
        &self,
        s: &Settings,
        req: &Message,
        client: &Client,
        groups: u64,
        chase: bool,
    ) -> (Reply, Outcome) {
        let Some(q) = req.queries.first() else {
            return (
                Reply::rcode(ResponseCode::FormErr),
                Outcome::verdict(LogVerdict::Local),
            );
        };
        let local = |r| (r, Outcome::verdict(LogVerdict::Local));
        if q.query_class() != DNSClass::IN {
            return local(Reply::rcode(ResponseCode::Refused));
        }
        match q.query_type() {
            RecordType::AXFR | RecordType::IXFR => {
                return local(Reply::rcode(ResponseCode::Refused));
            }
            RecordType::OPT => return local(Reply::rcode(ResponseCode::FormErr)),
            RecordType::ANY => {
                // RFC 8482: a minimal answer instead of everything.
                let mut r = Reply::rcode(ResponseCode::NoError);
                r.answers.push(Record::from_rdata(
                    q.name().clone(),
                    s.dns.local_ttl,
                    RData::HINFO(HINFO::new("RFC8482".into(), String::new())),
                ));
                return local(r);
            }
            _ => {}
        }
        let name = canonical_name(&q.name().to_ascii());
        let qtype = u16::from(q.query_type());
        let dnssec_ok = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);

        let cond = s.forwarder_for(&name);
        if let Some((r, special)) = self.local_answer(s, q, &name, client, cond.is_some()) {
            Stats::bump(&self.stats.local);
            tracing::debug!(client = %client.addr, %name, qtype = %q.query_type(), rcode = %r.rcode, "local");
            let o = if special {
                Outcome {
                    verdict: LogVerdict::Special,
                    reason: Some(QReason::from_source(QKind::Special, name.clone())),
                    upstream: None,
                }
            } else {
                Outcome::verdict(LogVerdict::Local)
            };
            if chase
                && !special
                && q.query_type() != RecordType::CNAME
                && let Some(target) = foreign_alias(&r, s)
            {
                let mut next = Message::new(req.metadata.id, MessageType::Query, OpCode::Query);
                next.metadata.recursion_desired = req.metadata.recursion_desired;
                next.metadata.checking_disabled = req.metadata.checking_disabled;
                next.add_query(Query::query(target, q.query_type()));
                if let Some(e) = &req.edns {
                    next.set_edns(e.clone());
                }
                let (there, how) =
                    Box::pin(self.resolve_chasing(s, &next, client, groups, false)).await;
                let mut answers = r.answers;
                answers.extend(there.answers);
                let reply = Reply {
                    rcode: there.rcode,
                    answers,
                    authorities: there.authorities,
                    additionals: there.additionals,
                    authoritative: false,
                    authentic: false,
                    ede: there.ede,
                };
                return (reply, how);
            }
            return (r, o);
        }

        let lists = read(&self.lists);
        let decision = self.decide(s, lists.as_deref(), &name, qtype, groups);
        let mut outcome = Outcome::default();
        let allowlisted = match &decision {
            Decision::Block { reason, reply } => {
                Stats::bump(&self.stats.blocked);
                tracing::debug!(client = %client.addr, %name, %reason, "blocked");
                return (
                    Self::block_reply(s, q, groups, reason, *reply, None),
                    Outcome::blocked(reason),
                );
            }
            Decision::Pass { allowed, paused } => {
                if let Some(r) = allowed {
                    outcome.reason = Some(log_reason(r, true));
                }
                *paused || allowed.is_some()
            }
        };

        let question = Question {
            name: q.name().clone(),
            qtype: q.query_type(),
            dnssec_ok,
            checking_disabled: req.metadata.checking_disabled,
        };
        let forwarder = cond.map_or(&s.forwarder, |c| &c.forwarder);
        let (answer, how) = match self.forward(s, forwarder, &name, &question).await {
            Ok(a) => a,
            Err(e) => {
                tracing::debug!(client = %client.addr, %name, error = ?e, "upstream failed");
                outcome.verdict = LogVerdict::Failed;
                return (upstream_failure(&e), outcome);
            }
        };
        outcome.verdict = how.verdict;
        outcome.upstream = how.upstream;

        if let Some((r, o)) = self.inspect(
            s,
            lists.as_deref(),
            q,
            &name,
            &answer,
            allowlisted,
            groups,
            cond.is_some(),
        ) {
            Stats::bump(&self.stats.blocked);
            return (r, o);
        }
        let mut reply = Reply {
            rcode: answer.rcode,
            answers: answer.answers,
            authorities: answer.authorities,
            additionals: answer.additionals,
            authoritative: false,
            authentic: answer.authentic,
            ede: None,
        };
        if how.verdict == LogVerdict::Stale {
            reply.ede = Some((ede::STALE_ANSWER, "no upstream answered".into()));
        }
        (reply, outcome)
    }

    /// Special-use names, the device's own name, the local zone, private
    /// reverse names and dotless names. None of these is ever forwarded,
    /// except private reverse names covered by a conditional forwarder.
    /// The flag says whether a special-domain setting answered (a
    /// browser or relay canary), which the log shows as blocked.
    fn local_answer(
        &self,
        s: &Settings,
        q: &Query,
        name: &str,
        client: &Client,
        conditional: bool,
    ) -> Option<(Reply, bool)> {
        let ttl = s.dns.local_ttl;
        let qtype = q.query_type();
        match s.special_name(name) {
            Some(Special::Localhost) => {
                let rdata = match qtype {
                    RecordType::A => Some(RData::A(A(Ipv4Addr::LOCALHOST))),
                    RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
                    _ => None,
                };
                let mut r = Reply::rcode(ResponseCode::NoError);
                r.authoritative = true;
                match rdata {
                    Some(d) => r.answers.push(Record::from_rdata(q.name().clone(), ttl, d)),
                    None => r.authorities.push(soa(&zone_name("localhost"), ttl)),
                }
                return Some((r, false));
            }
            Some(Special::NeverExists) => {
                let mut r = Reply::rcode(ResponseCode::NXDomain);
                r.authorities.push(soa(q.name(), ttl));
                return Some((r, false));
            }
            Some(Special::Canary) => {
                let mut r = Reply::rcode(ResponseCode::NXDomain);
                r.authorities.push(soa(q.name(), ttl));
                return Some((r, true));
            }
            Some(Special::ResolverArpa) => {
                let mut r = Reply::rcode(ResponseCode::NoError);
                r.authorities.push(soa(&zone_name("resolver.arpa"), ttl));
                return Some((r, false));
            }
            None => {}
        }

        if s.own_names().iter().any(|n| n == name) {
            let own = read(&self.own_addrs);
            let pick = |v6: bool| {
                client
                    .local
                    .filter(|a| a.is_ipv6() == v6 && !a.is_unspecified() && !a.is_loopback())
                    .or_else(|| {
                        own.iter()
                            .copied()
                            .find(|a| a.is_ipv6() == v6 && !a.is_loopback() && !is_link_local(*a))
                    })
            };
            let mut r = Reply::rcode(ResponseCode::NoError);
            r.authoritative = true;
            let data = match qtype {
                RecordType::A => pick(false),
                RecordType::AAAA => pick(true),
                _ => None,
            };
            match data {
                Some(IpAddr::V4(a)) => {
                    r.answers
                        .push(Record::from_rdata(q.name().clone(), ttl, RData::A(A(a))))
                }
                Some(IpAddr::V6(a)) => r.answers.push(Record::from_rdata(
                    q.name().clone(),
                    ttl,
                    RData::AAAA(AAAA(a)),
                )),
                None => r.authorities.push(soa(&zone_name(s.zone.domain()), ttl)),
            }
            return Some((r, false));
        }

        let qt = match qtype {
            RecordType::A => QType::A,
            RecordType::AAAA => QType::Aaaa,
            RecordType::CNAME => QType::Cname,
            RecordType::PTR => QType::Ptr,
            RecordType::MX => QType::Mx,
            RecordType::SRV => QType::Srv,
            RecordType::TXT => QType::Txt,
            _ => QType::Other,
        };
        // DHCP devices, unless the config has records for the name.
        let dhcp = self.dhcp_names();
        let device = |n: &str| dhcp.addresses(n, s.zone.domain());
        if !s.zone.has_records(name) && !device(name).is_empty() {
            let mut r = Reply::rcode(ResponseCode::NoError);
            r.authoritative = true;
            if qt == QType::A {
                r.answers = device_records(q.name(), ttl, device(name));
            } else {
                r.authorities.push(soa(&zone_name(s.zone.domain()), ttl));
            }
            return Some((r, false));
        }
        match s.zone.lookup(name, qt) {
            Lookup::Records(rs) => {
                // An alias in the config may point to a DHCP device.
                let alias = match rs.last() {
                    Some((_, RecordData::Cname(t), _)) if qt == QType::A => Some(t.clone()),
                    _ => None,
                };
                let mut r = Reply::rcode(ResponseCode::NoError);
                r.authoritative = true;
                for (i, (owner, d, rttl)) in rs.into_iter().enumerate() {
                    let owner_name = if i == 0 {
                        q.name().clone()
                    } else {
                        fqdn(&owner)?
                    };
                    r.answers
                        .push(Record::from_rdata(owner_name, rttl, rdata(&d)?));
                }
                if let Some(t) = alias {
                    r.answers
                        .extend(device_records(&fqdn(&t)?, ttl, device(&t)));
                }
                return Some((r, false));
            }
            Lookup::NoData => {
                let mut r = Reply::rcode(ResponseCode::NoError);
                r.authoritative = true;
                r.authorities.push(soa(&zone_name(s.zone.domain()), ttl));
                return Some((r, false));
            }
            Lookup::NxDomain => {
                let mut r = Reply::rcode(ResponseCode::NXDomain);
                r.authoritative = true;
                r.authorities.push(soa(&zone_name(s.zone.domain()), ttl));
                return Some((r, false));
            }
            Lookup::NotLocal => {}
        }

        if let Some(ip) = names::reverse_address(name) {
            let own = read(&self.own_addrs);
            let target = s.zone.ptr(name).map(str::to_string).or_else(|| {
                own.iter()
                    .any(|a| *a == ip && !a.is_loopback())
                    .then(|| format!("{}.{}", s.hostname, s.zone.domain()))
            });
            if let Some(t) = target.or_else(|| self.dhcp_name(s, ip, None)) {
                let mut r = Reply::rcode(ResponseCode::NoError);
                r.authoritative = true;
                if qtype == RecordType::PTR {
                    r.answers.push(Record::from_rdata(
                        q.name().clone(),
                        ttl,
                        RData::PTR(PTR(fqdn(&t)?)),
                    ));
                }
                return Some((r, false));
            }
        }
        if conditional {
            return None;
        }
        if names::is_private_reverse(name) {
            let mut r = Reply::rcode(ResponseCode::NXDomain);
            r.authorities.push(soa(q.name(), ttl));
            return Some((r, false));
        }
        if names::is_dotless(name) && !names::is_zone_question(qtype) {
            let mut r = Reply::rcode(ResponseCode::NXDomain);
            r.authorities.push(soa(q.name(), ttl));
            return Some((r, false));
        }
        None
    }

    async fn forward(
        &self,
        s: &Settings,
        forwarder: &Forwarder,
        name: &str,
        q: &Question,
    ) -> Result<(Answer, Served), UpstreamError> {
        let key = Key {
            name: name.to_string(),
            qtype: u16::from(q.qtype),
            dnssec_ok: q.dnssec_ok,
            checking_disabled: q.checking_disabled,
        };
        let cached = !s.never_cached(name);
        let hit = if cached {
            lock(&self.cache).get(&key, Instant::now())
        } else {
            None
        };
        if let Some(h) = hit {
            Stats::bump(&self.stats.cached);
            if h.prefetch && s.dns.prefetch {
                self.queue_prefetch(&key, q);
            }
            return Ok((
                h.answer,
                Served {
                    verdict: LogVerdict::Cached,
                    upstream: None,
                },
            ));
        }
        let stale = |e: &UpstreamError| {
            if !(s.dns.serve_stale && cached) || matches!(e, UpstreamError::NoUpstreams) {
                return None;
            }
            let a = lock(&self.cache).get_stale(&key, Instant::now())?;
            Stats::bump(&self.stats.stale);
            Some((
                a,
                Served {
                    verdict: LogVerdict::Stale,
                    upstream: None,
                },
            ))
        };
        // While every upstream is known to be down, an expired answer is
        // given at once instead of after the upstream timeout. Once the
        // first upstream's backoff ends, questions go out again.
        if forwarder.health.all_marked(tokio::time::Instant::now())
            && let Some(old) = stale(&UpstreamError::Timeout)
        {
            return Ok(old);
        }
        match forwarder.query_from(q).await {
            Ok((msg, i)) => {
                Stats::bump(&self.stats.forwarded);
                let mut answer = Answer {
                    rcode: msg.metadata.response_code,
                    answers: msg.answers,
                    authorities: msg.authorities,
                    additionals: msg.additionals,
                    authentic: msg.metadata.authentic_data,
                };
                if cached {
                    // The device asking now is told the same TTLs as the
                    // ones that get it from the cache later.
                    Limits::from_config(&s.dns).apply(&mut answer);
                    lock(&self.cache).insert(key, answer.clone(), Instant::now());
                }
                Ok((
                    answer,
                    Served {
                        verdict: LogVerdict::Forwarded,
                        upstream: forwarder.upstreams.get(i).map(Upstream::to_string),
                    },
                ))
            }
            Err(e) => stale(&e).ok_or(e),
        }
    }

    fn queue_prefetch(&self, key: &Key, q: &Question) {
        let Some(tx) = lock(&self.prefetch_tx).clone() else {
            return;
        };
        if !lock(&self.prefetching).insert(key.clone()) {
            return;
        }
        let job = PrefetchJob {
            key: key.clone(),
            question: q.clone(),
        };
        if tx.try_send(job).is_err() {
            lock(&self.prefetching).remove(key);
        }
    }

    /// Runs prefetch jobs until the sender is dropped. At most a few at a
    /// time, so prefetching never competes with client queries.
    pub async fn run_prefetch(self: Arc<Self>, mut rx: tokio::sync::mpsc::Receiver<PrefetchJob>) {
        let gate = Arc::new(tokio::sync::Semaphore::new(4));
        while let Some(job) = rx.recv().await {
            let Ok(permit) = Arc::clone(&gate).acquire_owned().await else {
                break;
            };
            let engine = Arc::clone(&self);
            tokio::spawn(async move {
                let s = engine.settings();
                if s.never_cached(&job.key.name) {
                    lock(&engine.prefetching).remove(&job.key);
                    drop(permit);
                    return;
                }
                let fwd = s
                    .forwarder_for(&job.key.name)
                    .map_or(&s.forwarder, |c| &c.forwarder);
                if let Ok((msg, _)) = fwd.query_from(&job.question).await {
                    let answer = Answer {
                        rcode: msg.metadata.response_code,
                        answers: msg.answers,
                        authorities: msg.authorities,
                        additionals: msg.additionals,
                        authentic: msg.metadata.authentic_data,
                    };
                    lock(&engine.cache).insert(job.key.clone(), answer, Instant::now());
                    Stats::bump(&engine.stats.prefetched);
                }
                lock(&engine.prefetching).remove(&job.key);
                drop(permit);
            });
        }
    }

    /// CNAME inspection and rebinding protection on an upstream answer.
    #[allow(clippy::too_many_arguments)]
    fn inspect(
        &self,
        s: &Settings,
        lists: Option<&Lists>,
        q: &Query,
        name: &str,
        answer: &Answer,
        allowlisted: bool,
        groups: u64,
        conditional: bool,
    ) -> Option<(Reply, Outcome)> {
        if s.dns.cname_inspection && !allowlisted {
            let qtype = u16::from(q.query_type());
            for target in alias_targets(&answer.answers) {
                let t = canonical_name(&target.to_ascii());
                match self.decide(s, lists, &t, qtype, groups) {
                    Decision::Block { reason, reply } => {
                        tracing::debug!(%name, target = %t, %reason, "blocked by alias target");
                        let mut o = Outcome::blocked(&reason);
                        o.reason = o.reason.map(|r| r.via_cname(t.clone()));
                        return Some((
                            Self::block_reply(s, q, groups, &reason, reply, Some(&t)),
                            o,
                        ));
                    }
                    // An allowed target stops the inspection.
                    Decision::Pass {
                        allowed: Some(_), ..
                    } => break,
                    Decision::Pass { .. } => {}
                }
            }
        }
        if s.dns.rebinding_protection
            && !conditional
            && !s.rebinding_allow.iter().any(|z| in_zone(name, z))
        {
            let private = answer.answers.iter().any(|r| match &r.data {
                RData::A(A(a)) => names::is_private(IpAddr::V4(*a)),
                RData::AAAA(AAAA(a)) => names::is_private(IpAddr::V6(*a)),
                _ => false,
            });
            if private {
                tracing::debug!(%name, "private address in a public answer");
                return Some((
                    blocked(
                        s,
                        q,
                        ede::FILTERED,
                        "private address for a public name (rebinding protection)",
                    ),
                    Outcome {
                        verdict: LogVerdict::Blocked,
                        reason: Some(QReason::new(QKind::Rebinding)),
                        upstream: None,
                    },
                ));
            }
        }
        None
    }
}

/// Names an answer points to: CNAME targets, and the target names of HTTPS
/// and SVCB records (RFC 9460), which can hide a tracker behind a
/// first-party name the same way (with address hints, a client may never
/// look the target up itself). "." (the owner itself, or "no service") is
/// skipped. At most 16 names (plan 5.1 step 9: depth cap 16).
fn alias_targets(answers: &[Record]) -> impl Iterator<Item = &Name> {
    answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::CNAME(CNAME(t)) => Some(t),
            RData::HTTPS(HTTPS(svcb)) | RData::SVCB(svcb) => {
                (!svcb.target_name.is_root()).then_some(&svcb.target_name)
            }
            _ => None,
        })
        .take(16)
}

/// For the status report and diagnostics: list health from the updater.
pub type ListHealth = ruddi_listc::update::HealthFile;

/// A diagnostic for `/run/ruddi-dnsd/diag.json`, before `since` is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagItem {
    pub id: &'static str,
    pub severity: &'static str,
    pub message: String,
}

impl Engine {
    /// The control socket's `status`.
    pub fn status(&self, health: &ListHealth) -> ruddi_common::dnsctl::Status {
        use ruddi_common::dnsctl::{CacheStatus, ListStatus, Status, UpstreamStatus};
        let s = self.settings();
        let mut upstreams = Vec::new();
        let mut push = |f: &Forwarder, zone: Option<&str>| {
            for (u, st) in f.upstreams.iter().zip(f.stats()) {
                upstreams.push(UpstreamStatus {
                    upstream: u.to_string(),
                    zone: zone.map(str::to_string),
                    healthy: st.healthy,
                    latency_ms: st.latency_ms,
                    answered: st.answered,
                    failed: st.failed,
                    last_error: st.last_error,
                });
            }
        };
        push(&s.forwarder, None);
        for c in &s.forwarders {
            push(&c.forwarder, Some(&c.label));
        }
        let file = self.blocklist();
        let lists = s
            .dns
            .lists
            .iter()
            .map(|l| {
                let entries = file.as_ref().map_or(0, |f| {
                    f.lists()
                        .iter()
                        .filter(|m| m.name == l.name)
                        .map(|m| m.stats.entries)
                        .sum()
                });
                let invalid = file.as_ref().map_or(0, |f| {
                    f.lists()
                        .iter()
                        .filter(|m| m.name == l.name)
                        .map(|m| m.stats.invalid)
                        .sum()
                });
                let h = health.lists.get(&l.name);
                ListStatus {
                    name: l.name.clone(),
                    kind: match l.kind {
                        ruddi_common::dnsconfig::SubscriptionKind::Block => "block".into(),
                        ruddi_common::dnsconfig::SubscriptionKind::Allow => "allow".into(),
                    },
                    enabled: l.enabled,
                    groups: l.groups.clone(),
                    entries,
                    last_success: h.and_then(|h| h.last_success),
                    last_error: h.and_then(|h| h.last_error.clone()),
                    invalid_lines: invalid,
                }
            })
            .collect();
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            started: self.started,
            counters: self.stats.counters(),
            pause: self.pause_state(),
            cache: CacheStatus {
                entries: u64::try_from(self.cache_len()).unwrap_or(0),
                capacity: u64::try_from(self.cache_capacity()).unwrap_or(0),
                restored: self.restored.load(Ordering::Relaxed),
            },
            upstreams,
            lists,
            lists_error: health.compile_error.clone(),
            rate_limited_clients: self.rate_limited_clients(),
        }
    }

    /// Conditions for `/run/ruddi-dnsd/diag.json`.
    pub fn diagnostics(&self, health: &ListHealth) -> Vec<DiagItem> {
        let s = self.settings();
        let mut out = Vec::new();
        if s.forwarder.all_failing() {
            out.push(DiagItem {
                id: "upstream_unreachable",
                severity: "warning",
                message: format!(
                    "None of the {} upstream DNS servers answers; names are answered from the cache only.",
                    s.forwarder.upstreams.len()
                ),
            });
        }
        let limited = self.rate_limited_clients();
        if !limited.is_empty() {
            let shown: Vec<String> = limited.iter().take(3).map(IpAddr::to_string).collect();
            let more = limited.len().saturating_sub(3);
            out.push(DiagItem {
                id: "clients_rate_limited",
                severity: "warning",
                message: if more > 0 {
                    format!(
                        "These devices sent too many queries and were refused for a while: {} and {more} more.",
                        shown.join(", ")
                    )
                } else {
                    format!(
                        "These devices sent too many queries and were refused for a while: {}.",
                        shown.join(", ")
                    )
                },
            });
        }
        if let Some(h) = self.recorder().map(|r| r.health()) {
            use ruddi_common::querylog::HistoryState;
            if h.state == HistoryState::MemoryOnly {
                out.push(DiagItem {
                    id: "history_not_stored",
                    severity: "warning",
                    message: format!(
                        "The query history cannot be saved and is kept in memory only{}.",
                        h.error.map(|e| format!(" ({e})")).unwrap_or_default()
                    ),
                });
            }
            if let Some(a) = h.set_aside {
                out.push(DiagItem {
                    id: "history_was_damaged",
                    severity: "info",
                    message: format!(
                        "The query history file could not be used and was set aside as {}; a new one was started.",
                        a.file
                    ),
                });
            }
        }
        let failed: Vec<String> = s
            .dns
            .lists
            .iter()
            .filter(|l| l.enabled)
            .filter_map(|l| {
                let e = health.lists.get(&l.name)?.last_error.as_ref()?;
                Some(format!("{} ({e})", l.name))
            })
            .collect();
        if self.lists_damaged.load(Ordering::Relaxed) {
            out.push(DiagItem {
                id: "lists_damaged",
                severity: "warning",
                message: "The compiled block lists could not be read and are not used until the next list update rebuilds them.".into(),
            });
        }
        if let Some(e) = &health.compile_error {
            out.push(DiagItem {
                id: "lists_too_large",
                severity: "warning",
                message: format!(
                    "The block lists are too large for this device's memory and were not updated ({e}). The last compiled lists are still used."
                ),
            });
        }
        if !failed.is_empty() {
            out.push(DiagItem {
                id: "list_update_failed",
                severity: "warning",
                message: format!(
                    "Block list download failed: {}. The last good copy is still used.",
                    failed.join("; ")
                ),
            });
        }
        out
    }

    /// The control socket's `explain`: which lists and rules match a name,
    /// and the verdict for a group or a client.
    pub fn explain(
        &self,
        name: &str,
        group: Option<&str>,
        client: Option<IpAddr>,
    ) -> Result<ruddi_common::dnsctl::Explanation, String> {
        use ruddi_common::dnsctl::{ExplainMatch, Explanation};
        if !ruddi_common::config::is_domain_name(name) {
            return Err(format!("{name:?} is not a domain name"));
        }
        let name = canonical_name(name);
        let s = self.settings();
        let mask = match (group, client) {
            (Some(g), _) => s
                .policy
                .group_bit(g)
                .ok_or_else(|| format!("no group {g:?}"))?,
            (None, Some(ip)) => {
                let c = Client {
                    addr: ip,
                    local: None,
                    tcp: false,
                };
                s.policy.classify(&self.identify(&s, &c, None)).0
            }
            (None, None) => crate::policy::DEFAULT_MASK,
        };
        let lists = read(&self.lists);
        let local = !matches!(s.zone.lookup(&name, QType::A), Lookup::NotLocal)
            || s.own_names().contains(&name)
            || !self
                .dhcp_names()
                .addresses(&name, s.zone.domain())
                .is_empty()
            || s.special_name(&name).is_some();
        let (verdict, decided_by) = if local {
            ("local".to_string(), None)
        } else {
            match self.decide(&s, lists.as_deref(), &name, 1, mask) {
                Decision::Block { reason, .. } => ("blocked".into(), Some(reason.to_string())),
                Decision::Pass { paused: true, .. } => ("paused".into(), None),
                Decision::Pass {
                    allowed: Some(r), ..
                } => ("allowed".into(), Some(r.to_string())),
                Decision::Pass { .. } => ("not_listed".into(), None),
            }
        };
        let mut matches = Vec::new();
        if let Some(l) = &lists {
            for m in l.file.explain(&name) {
                let Some(meta) = l.file.lists().get(usize::from(m.list)) else {
                    continue;
                };
                let lmask = s
                    .policy
                    .lists
                    .iter()
                    .find(|(n, _)| *n == meta.name)
                    .map_or(0, |(_, m)| *m);
                matches.push(ExplainMatch {
                    source: "list".into(),
                    list: Some(meta.name.clone()),
                    rule_id: None,
                    pattern: m.rule,
                    action: match meta.kind {
                        ruddi_listc::ListKind::Block => "deny".into(),
                        ruddi_listc::ListKind::Allow => "allow".into(),
                    },
                    subtree: m.subtree,
                    groups: s.policy.group_ids(lmask),
                    applies: lmask & mask != 0,
                });
            }
        }
        for r in s.policy.matching_rules(&name) {
            matches.push(ExplainMatch {
                source: "rule".into(),
                list: None,
                rule_id: Some(r.id),
                pattern: r.pattern.clone(),
                action: match r.action {
                    ruddi_common::dnspolicy::RuleAction::Deny => "deny".into(),
                    ruddi_common::dnspolicy::RuleAction::Allow => "allow".into(),
                },
                subtree: Policy::is_subtree_match(&r, &name),
                groups: s.policy.group_ids(r.mask),
                applies: r.mask & mask != 0,
            });
        }
        Ok(Explanation {
            name,
            groups: s.policy.group_ids(mask),
            verdict,
            decided_by,
            matches,
        })
    }

    /// The control socket's `lookup`.
    pub async fn lookup(
        &self,
        name: &str,
        qtype: &str,
        via: Option<&str>,
    ) -> Result<ruddi_common::dnsctl::LookupResult, String> {
        let t = ruddi_common::dnspolicy::qtype_number(qtype)
            .ok_or_else(|| format!("{qtype:?} is not a query type"))?;
        if !ruddi_common::config::is_domain_name(name) {
            return Err(format!("{name:?} is not a domain name"));
        }
        let qname = Name::from_ascii(format!("{}.", canonical_name(name)))
            .map_err(|e| format!("{name:?}: {e}"))?;
        let started = Instant::now();
        let ms = |t: Instant| u32::try_from(t.elapsed().as_millis()).unwrap_or(u32::MAX);
        // Answer records only: the SOA of a negative answer is not one.
        let render = |m: &Message| {
            m.answers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        match via {
            None => {
                let mut m = Message::new(rand::random(), MessageType::Query, OpCode::Query);
                m.metadata.recursion_desired = true;
                m.add_query(Query::query(qname, RecordType::from(t)));
                let mut e = Edns::new();
                e.set_max_payload(EDNS_PAYLOAD);
                m.set_edns(e);
                let bytes = m.to_vec().map_err(|e| e.to_string())?;
                let client = Client {
                    addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    local: None,
                    tcp: true,
                };
                let out = self.handle(&bytes, &client).await.ok_or("no answer")?;
                let resp = Message::from_vec(&out).map_err(|e| e.to_string())?;
                let ede = resp.edns.as_ref().and_then(|e| {
                    match e.option(hickory_proto::rr::rdata::opt::EdnsCode::Unknown(15)) {
                        Some(EdnsOption::Unknown(15, d)) => {
                            d.get(2..).map(|t| String::from_utf8_lossy(t).into_owned())
                        }
                        _ => None,
                    }
                });
                Ok(ruddi_common::dnsctl::LookupResult {
                    rcode: resp.metadata.response_code.to_string(),
                    answers: render(&resp),
                    via: "pipeline".into(),
                    latency_ms: ms(started),
                    ede,
                })
            }
            Some(v) => {
                let s = self.settings();
                let up = std::iter::once(&s.forwarder)
                    .chain(s.forwarders.iter().map(|c| &c.forwarder))
                    .flat_map(|f| f.upstreams.iter())
                    .find(|u| u.to_string() == v)
                    .cloned();
                // One that is not in the config is asked once, to find out
                // whether it works before it is saved.
                let up = match up {
                    Some(up) => up,
                    None => parse_upstream(v)?,
                };
                let f = Forwarder::new(
                    vec![up],
                    Duration::from_millis(u64::from(s.dns.upstream_timeout_ms)),
                    &self.tls,
                );
                let q = Question {
                    name: qname,
                    qtype: RecordType::from(t),
                    dnssec_ok: false,
                    checking_disabled: false,
                };
                match f.query(&q).await {
                    Ok(m) => Ok(ruddi_common::dnsctl::LookupResult {
                        rcode: m.metadata.response_code.to_string(),
                        answers: render(&m),
                        via: v.to_string(),
                        latency_ms: ms(started),
                        ede: None,
                    }),
                    Err(e) => Ok(ruddi_common::dnsctl::LookupResult {
                        rcode: "SERVFAIL".into(),
                        answers: Vec::new(),
                        via: v.to_string(),
                        latency_ms: ms(started),
                        ede: Some(e.to_string()),
                    }),
                }
            }
        }
    }
}

/// How an answer was obtained.
#[derive(Debug, Clone)]
struct Served {
    verdict: LogVerdict,
    upstream: Option<String>,
}

fn list_name(l: &Lists, id: u16) -> String {
    l.file
        .lists()
        .get(usize::from(id))
        .map_or_else(|| format!("#{id}"), |m| m.name.clone())
}

fn is_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80),
    }
}

/// The answer for a blocked or filtered name, per `response_mode`.
fn blocked(s: &Settings, q: &Query, code: u16, why: impl Into<String>) -> Reply {
    blocked_as(s, q, s.dns.response_mode, None, code, why)
}

/// The answer for a blocked name in `mode`; `ip` (a rule's custom reply)
/// replaces the configured addresses.
fn blocked_as(
    s: &Settings,
    q: &Query,
    mode: ResponseMode,
    ip: Option<IpAddr>,
    code: u16,
    why: impl Into<String>,
) -> Reply {
    let ttl = s.dns.block_ttl;
    let addrs = |ip: Option<IpAddr>| match ip {
        Some(IpAddr::V4(a)) => (Some(a), None),
        Some(IpAddr::V6(a)) => (None, Some(a)),
        None => {
            let (v4, v6) = s.dns.response_addrs();
            (
                (!v4.is_unspecified()).then_some(v4),
                (!v6.is_unspecified()).then_some(v6),
            )
        }
    };
    let mut r = match (mode, ip) {
        (ResponseMode::Ip, _) | (_, Some(_)) => {
            let (v4, v6) = addrs(ip);
            let mut r = Reply::rcode(ResponseCode::NoError);
            match (q.query_type(), v4, v6) {
                (RecordType::A, Some(a), _) => {
                    r.answers
                        .push(Record::from_rdata(q.name().clone(), ttl, RData::A(A(a))))
                }
                (RecordType::AAAA, _, Some(a)) => r.answers.push(Record::from_rdata(
                    q.name().clone(),
                    ttl,
                    RData::AAAA(AAAA(a)),
                )),
                _ => r.authorities.push(soa(q.name(), ttl)),
            }
            r
        }
        (ResponseMode::Null, None) => {
            let mut r = Reply::rcode(ResponseCode::NoError);
            match q.query_type() {
                RecordType::A => r.answers.push(Record::from_rdata(
                    q.name().clone(),
                    ttl,
                    RData::A(A(Ipv4Addr::UNSPECIFIED)),
                )),
                RecordType::AAAA => r.answers.push(Record::from_rdata(
                    q.name().clone(),
                    ttl,
                    RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                )),
                _ => r.authorities.push(soa(q.name(), ttl)),
            }
            r
        }
        (ResponseMode::Nxdomain, None) => {
            let mut r = Reply::rcode(ResponseCode::NXDomain);
            r.authorities.push(soa(q.name(), ttl));
            r
        }
        (ResponseMode::Nodata, None) => {
            let mut r = Reply::rcode(ResponseCode::NoError);
            r.authorities.push(soa(q.name(), ttl));
            r
        }
        (ResponseMode::Refused, None) => Reply::rcode(ResponseCode::Refused),
    };
    r.ede = Some((code, why.into()));
    r
}

fn upstream_failure(e: &UpstreamError) -> Reply {
    let r = Reply::rcode(ResponseCode::ServFail);
    match e {
        UpstreamError::NoUpstreams => r.with_ede(
            ede::NO_REACHABLE_AUTHORITY,
            "no upstream resolver configured",
        ),
        UpstreamError::Timeout => {
            r.with_ede(ede::NO_REACHABLE_AUTHORITY, "upstream did not answer")
        }
        UpstreamError::Rcode(rc) => r.with_ede(
            ede::NO_REACHABLE_AUTHORITY,
            format!("upstream answered {rc}"),
        ),
        UpstreamError::Network(_) => {
            r.with_ede(ede::NETWORK_ERROR, "network error reaching upstream")
        }
    }
}

/// A synthetic SOA for negative answers; MINIMUM and TTL bound how long
/// clients cache them.
fn soa(owner: &Name, ttl: u32) -> Record {
    let mname = Name::from_ascii("ruddi.invalid.").unwrap_or_else(|_| Name::root());
    let rname = Name::from_ascii("hostmaster.ruddi.invalid.").unwrap_or_else(|_| Name::root());
    Record::from_rdata(
        owner.clone(),
        ttl,
        RData::SOA(SOA::new(mname, rname, 1, 3600, 600, 86400, ttl)),
    )
}

fn fqdn(name: &str) -> Option<Name> {
    Name::from_ascii(format!("{name}.")).ok()
}

fn zone_name(name: &str) -> Name {
    fqdn(name).unwrap_or_else(Name::root)
}

fn rdata(d: &RecordData) -> Option<RData> {
    Some(match d {
        RecordData::A(a) => RData::A(A(*a)),
        RecordData::Aaaa(a) => RData::AAAA(AAAA(*a)),
        RecordData::Cname(t) => RData::CNAME(CNAME(fqdn(t)?)),
        RecordData::Ptr(t) => RData::PTR(PTR(fqdn(t)?)),
        RecordData::Mx {
            preference,
            exchange,
        } => RData::MX(MX::new(*preference, fqdn(exchange)?)),
        RecordData::Srv {
            priority,
            weight,
            port,
            target,
        } => RData::SRV(SRV::new(*priority, *weight, *port, fqdn(target)?)),
        RecordData::Txt(t) => {
            let chunks: Vec<Box<[u8]>> = t.as_bytes().chunks(255).map(Box::from).collect();
            RData::TXT(TXT::try_new(chunks.into_iter()).ok()?)
        }
    })
}

fn build_response(req: &Message, reply: Reply) -> Message {
    let mut m = Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
    m.metadata.recursion_desired = req.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    m.metadata.checking_disabled = req.metadata.checking_disabled;
    m.metadata.authoritative = reply.authoritative;
    let client_do = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    // AD only for clients that show they understand it (DO or AD set).
    m.metadata.authentic_data = reply.authentic && (client_do || req.metadata.authentic_data);
    m.metadata.response_code = reply.rcode;
    if req.queries.len() == 1 {
        m.add_queries(req.queries.iter().cloned());
    }
    m.insert_answers(reply.answers);
    m.insert_authorities(reply.authorities);
    m.insert_additionals(reply.additionals);
    if req.edns.is_some() {
        let mut e = Edns::new();
        e.set_max_payload(EDNS_PAYLOAD);
        e.set_dnssec_ok(client_do);
        if let Some((code, text)) = reply.ede {
            let mut data = code.to_be_bytes().to_vec();
            data.extend_from_slice(text.as_bytes());
            e.options_mut().insert(EdnsOption::Unknown(15, data));
        }
        m.set_edns(e);
    }
    m
}

/// Encodes the response; over UDP, replaces it with a truncated one (TC)
/// when it exceeds what the client can receive.
fn encode(req: &Message, resp: &Message, tcp: bool) -> Option<Vec<u8>> {
    let bytes = resp.to_vec().ok()?;
    if tcp {
        return Some(bytes);
    }
    let limit = match &req.edns {
        Some(e) => usize::from(e.max_payload().clamp(512, EDNS_PAYLOAD)),
        None => 512,
    };
    if bytes.len() <= limit {
        return Some(bytes);
    }
    let mut t = resp.truncate();
    if let Some(e) = t.edns.as_mut() {
        // An EDE text could push even the truncated answer over 512.
        e.options_mut()
            .remove(hickory_proto::rr::rdata::opt::EdnsCode::Unknown(15));
    }
    t.to_vec().ok()
}

/// A minimal error for requests too broken to parse: the header with
/// QR set and no sections.
fn header_only(bytes: &[u8], rcode: ResponseCode) -> Option<Vec<u8>> {
    let header = bytes.get(..12)?;
    let mut out = header.to_vec();
    let b2 = *out.get(2)?;
    // QR=1, keep opcode and RD, clear AA/TC.
    *out.get_mut(2)? = 0x80 | (b2 & 0x79);
    *out.get_mut(3)? = 0x80 | (rcode.low() & 0x0f);
    for b in out.get_mut(4..12)? {
        *b = 0;
    }
    Some(out)
}

/// Address records of a DHCP device. Addresses change, so they are kept
/// for a minute at most.
fn device_records(owner: &Name, ttl: u32, ips: &[Ipv4Addr]) -> Vec<Record> {
    ips.iter()
        .map(|ip| Record::from_rdata(owner.clone(), ttl.min(60), RData::A(A(*ip))))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ruddi_common::dnsconfig::LocalRecord;

    fn config() -> Config {
        let mut c = Config::default();
        // Tests never reach the network.
        c.dns.upstreams = Vec::new();
        c.dns.records = vec![LocalRecord {
            name: "nas".into(),
            rtype: "A".into(),
            value: "192.168.1.10".into(),
            ..LocalRecord::default()
        }];
        c
    }

    fn client() -> Client {
        Client {
            addr: "192.168.1.50".parse().unwrap(),
            local: Some("192.168.1.2".parse().unwrap()),
            tcp: false,
        }
    }

    async fn ask(e: &Engine, name: &str, qtype: RecordType, c: &Client) -> Message {
        let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        m.set_edns(edns);
        let out = e.handle(&m.to_vec().unwrap(), c).await.unwrap();
        Message::from_vec(&out).unwrap()
    }

    fn ede_code(m: &Message) -> Option<u16> {
        let opt = m
            .edns
            .as_ref()?
            .option(hickory_proto::rr::rdata::opt::EdnsCode::Unknown(15))?;
        match opt {
            EdnsOption::Unknown(15, d) => Some(u16::from_be_bytes([d[0], d[1]])),
            _ => None,
        }
    }

    #[tokio::test]
    async fn local_records_and_own_name() {
        let e = Engine::new(&config());
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.metadata.authoritative);
        assert_eq!(
            m.answers[0].data,
            RData::A(A("192.168.1.10".parse().unwrap()))
        );
        let m = ask(&e, "ruddi.", RecordType::A, &client()).await;
        assert_eq!(
            m.answers[0].data,
            RData::A(A("192.168.1.2".parse().unwrap()))
        );
        let m = ask(&e, "10.1.168.192.in-addr.arpa.", RecordType::PTR, &client()).await;
        assert_eq!(
            m.answers[0].data,
            RData::PTR(PTR(Name::from_ascii("nas.home.arpa.").unwrap()))
        );
        let m = ask(&e, "missing.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    }

    /// A local domain under `local` or `test` is answered from the records,
    /// not as a special-use name.
    #[tokio::test]
    async fn a_local_domain_under_local_works() {
        for domain in ["local", "lab.test"] {
            let mut c = config();
            c.dns.local_domain = domain.into();
            let e = Engine::new(&c);
            let m = ask(&e, &format!("nas.{domain}."), RecordType::A, &client()).await;
            assert_eq!(
                m.answers.first().map(|r| r.data.clone()),
                Some(RData::A(A("192.168.1.10".parse().unwrap()))),
                "{domain}"
            );
            let m = ask(&e, "nas.invalid.", RecordType::A, &client()).await;
            assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        }
    }

    #[tokio::test]
    async fn special_and_private_names_stay_local() {
        let e = Engine::new(&config()); // no upstreams: forwarding would SERVFAIL
        for (n, rc) in [
            ("use-application-dns.net.", ResponseCode::NXDomain),
            ("mask.icloud.com.", ResponseCode::NXDomain),
            ("_dns.resolver.arpa.", ResponseCode::NoError),
            ("printer.", ResponseCode::NXDomain),
            ("50.1.168.192.in-addr.arpa.", ResponseCode::NXDomain),
            ("www.example.test.", ResponseCode::NXDomain),
            ("www.example.com.", ResponseCode::ServFail),
        ] {
            let m = ask(&e, n, RecordType::A, &client()).await;
            assert_eq!(m.metadata.response_code, rc, "{n}");
        }
        let m = ask(&e, "localhost.", RecordType::AAAA, &client()).await;
        assert_eq!(m.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)));
    }

    #[tokio::test]
    async fn special_domains_can_be_turned_off_one_by_one() {
        // Without upstreams a forwarded name gets SERVFAIL, so SERVFAIL
        // here means "not answered locally".
        let mut c = config();
        c.dns.special.private_relay = false;
        let e = Engine::new(&c);
        for (n, rc) in [
            ("mask.icloud.com.", ResponseCode::ServFail),
            ("mask-h2.icloud.com.", ResponseCode::ServFail),
            ("use-application-dns.net.", ResponseCode::NXDomain),
            ("_dns.resolver.arpa.", ResponseCode::NoError),
        ] {
            let m = ask(&e, n, RecordType::A, &client()).await;
            assert_eq!(m.metadata.response_code, rc, "{n}");
        }
        let mut c = config();
        c.dns.special_domains = false;
        let e = Engine::new(&c);
        for (n, rc) in [
            ("mask.icloud.com.", ResponseCode::ServFail),
            ("use-application-dns.net.", ResponseCode::ServFail),
            ("_dns.resolver.arpa.", ResponseCode::ServFail),
            ("www.example.test.", ResponseCode::NXDomain),
        ] {
            let m = ask(&e, n, RecordType::A, &client()).await;
            assert_eq!(m.metadata.response_code, rc, "{n}");
        }
    }

    #[test]
    fn list_problems_become_diagnostics() {
        let mut c = config();
        c.dns.lists = vec![ruddi_common::dnsconfig::ListSubscription {
            name: "ads".into(),
            url: "https://example.org/ads.txt".into(),
            ..Default::default()
        }];
        let e = Engine::new(&c);
        let mut h = ListHealth::default();
        assert!(e.diagnostics(&h).is_empty());
        h.lists.insert(
            "ads".into(),
            ruddi_listc::update::ListHealth {
                last_error: Some("HTTP 404".into()),
                ..Default::default()
            },
        );
        h.compile_error = Some("too many rules".into());
        let ids: Vec<_> = e.diagnostics(&h).iter().map(|d| d.id).collect();
        assert_eq!(ids, ["lists_too_large", "list_update_failed"]);
        assert_eq!(e.status(&h).lists_error.as_deref(), Some("too many rules"));
    }

    /// A list file whose checksum is right but whose FST makes a lookup
    /// fail, found by changing bytes until one does.
    fn damaged_list() -> Blocklist {
        use ruddi_listc::format::{HEADER_LEN, Header};
        let mut c = ruddi_listc::Compiler::new();
        let text: String = (0..200).map(|i| format!("||t{i}.ads.example^\n")).collect();
        c.add_list("ads", ruddi_listc::ListKind::Block, text.as_bytes())
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.rbl");
        c.write(&path, 0).unwrap();
        let good = std::fs::read(&path).unwrap();
        let h = Header::decode(&good).unwrap();
        let start = usize::try_from(h.fst.0).unwrap();
        let len = usize::try_from(h.fst.1).unwrap();
        for at in start..start + len {
            for v in [0x00, 0xff, 0x7f] {
                let mut b = good.clone();
                b[at] = v;
                let mut h = h;
                h.crc32 = crc32fast::hash(&b[HEADER_LEN..]);
                b[..HEADER_LEN].copy_from_slice(&h.encode());
                let Ok(bl) = Blocklist::from_bytes(b.clone()) else {
                    continue;
                };
                let _ = bl.verdict("x.t7.ads.example", &bl.policy_all());
                if bl.is_damaged() {
                    return Blocklist::from_bytes(b).unwrap();
                }
            }
        }
        panic!("no damaging change found");
    }

    #[tokio::test]
    async fn a_damaged_list_file_is_dropped_not_fatal() {
        let mut c = config();
        c.dns.lists = vec![ruddi_common::dnsconfig::ListSubscription {
            name: "ads".into(),
            url: "https://example.org/ads.txt".into(),
            ..Default::default()
        }];
        let e = Engine::new(&c);
        e.set_blocklist(Some(damaged_list()));
        assert!(!e.drop_damaged_lists(), "nothing found yet");
        // The query that meets the damage is answered (local zone here).
        let m = ask(&e, "x.t7.ads.example.", RecordType::A, &client()).await;
        assert_ne!(m.metadata.response_code, ResponseCode::Refused);
        assert!(e.drop_damaged_lists());
        assert!(e.blocklist().is_none());
        let ids: Vec<_> = e
            .diagnostics(&ListHealth::default())
            .iter()
            .map(|d| d.id)
            .collect();
        assert!(ids.contains(&"lists_damaged"), "{ids:?}");
        // A new file clears it.
        e.set_blocklist(None);
        assert!(e.diagnostics(&ListHealth::default()).is_empty());
    }

    #[tokio::test]
    async fn clients_outside_the_acl_are_refused() {
        let e = Engine::new(&config());
        let outsider = Client {
            addr: "8.8.8.8".parse().unwrap(),
            ..client()
        };
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &outsider).await;
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
        assert_eq!(ede_code(&m), Some(ede::PROHIBITED));
    }

    #[tokio::test]
    async fn clients_in_the_devices_own_networks_are_allowed() {
        let e = Engine::new(&config());
        let public_v6 = Client {
            addr: "2001:db8:1:2::42".parse().unwrap(),
            ..client()
        };
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &public_v6).await;
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
        e.set_own_networks(&[
            ("2001:db8:1:2::5".parse().unwrap(), 64),
            ("203.0.113.7".parse().unwrap(), 8), // too large: left out
            ("127.0.0.1".parse().unwrap(), 8),
        ]);
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &public_v6).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        let wide = Client {
            addr: "203.9.9.9".parse().unwrap(),
            ..client()
        };
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &wide).await;
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
        // Off: only dns.allow_clients counts.
        let mut c = config();
        c.dns.allow_local_networks = false;
        let e = Engine::new(&c);
        e.set_own_networks(&[("2001:db8:1:2::5".parse().unwrap(), 64)]);
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &public_v6).await;
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
    }

    #[tokio::test]
    async fn rate_limit_refuses() {
        let mut c = config();
        c.dns.rate_limit_per_minute = 3;
        let e = Engine::new(&c);
        for _ in 0..3 {
            let m = ask(&e, "nas.home.arpa.", RecordType::A, &client()).await;
            assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        }
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
    }

    #[tokio::test]
    async fn garbage_gets_formerr_and_responses_are_dropped() {
        let e = Engine::new(&config());
        let mut junk = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        junk.extend_from_slice(&[0xff; 7]);
        let out = e.handle(&junk, &client()).await.unwrap();
        assert_eq!(&out[..2], &[0x12, 0x34]);
        assert_eq!(out[2] & 0x80, 0x80);
        assert_eq!(out[3] & 0x0f, 1);
        let mut response = junk.clone();
        response[2] |= 0x80;
        assert!(e.handle(&response, &client()).await.is_none());
        assert!(e.handle(&[1, 2, 3], &client()).await.is_none());
    }

    #[tokio::test]
    async fn no_upstream_is_servfail_with_ede() {
        let e = Engine::new(&config());
        let m = ask(&e, "www.example.com.", RecordType::A, &client()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(ede_code(&m), Some(ede::NO_REACHABLE_AUTHORITY));
        assert!(m.metadata.recursion_available);
    }

    #[tokio::test]
    async fn dhcp_devices() {
        use ruddi_common::dhcpconfig::Mac;
        use ruddi_common::dhcpproto::{DeviceName, DeviceNames};
        let mut c = config();
        c.dns.local_ttl = 3600;
        c.dns.records.push(LocalRecord {
            name: "screen".into(),
            rtype: "CNAME".into(),
            value: "tv".into(),
            ..LocalRecord::default()
        });
        c.dns.records.push(LocalRecord {
            name: "_x._tcp.tv".into(),
            rtype: "TXT".into(),
            value: "1".into(),
            ..LocalRecord::default()
        });
        let e = Engine::new(&c);
        let device = |last: u8, name: &str| DeviceName {
            ip: Ipv4Addr::new(192, 168, 1, last),
            mac: Mac([2, 0, 0, 0, 0, last]),
            name: Some(name.into()),
        };
        e.set_dhcp_names(DhcpNames::new(DeviceNames {
            devices: vec![
                device(60, "tv"),
                // Neither a config record nor the own name can be taken.
                device(61, "nas"),
                device(62, "ruddi"),
            ],
        }));
        let a = |s: &str| RData::A(A(s.parse().unwrap()));

        // Hardware address and name of a client, for groups and the log.
        let who = |last: u8| {
            let c = Client {
                addr: Ipv4Addr::new(192, 168, 1, last).into(),
                local: None,
                tcp: false,
            };
            e.identify(&e.settings(), &c, None)
        };
        assert_eq!(who(60).mac, Some([2, 0, 0, 0, 0, 60]));
        assert_eq!(who(60).name.as_deref(), Some("tv.home.arpa"));
        assert_eq!(who(61).mac, Some([2, 0, 0, 0, 0, 61]));
        assert_eq!(who(61).name, None);

        // The same device over IPv6: known by its hardware address.
        let v6: IpAddr = "2001:db8::60".parse().unwrap();
        let who6 = || {
            let c = Client {
                addr: v6,
                local: None,
                tcp: false,
            };
            e.identify(&e.settings(), &c, None)
        };
        assert_eq!((who6().mac, who6().name), (None, None));
        let n = ruddi_common::neigh::Neighbour {
            ip: v6,
            mac: ruddi_common::querylog::Mac([2, 0, 0, 0, 0, 60]),
            age_secs: 0,
        };
        e.set_neighbours(Neighbours::new(&[n], 0));
        assert_eq!(who6().mac, Some([2, 0, 0, 0, 0, 60]));
        assert_eq!(who6().name.as_deref(), Some("tv.home.arpa"));

        let m = ask(&e, "TV.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.answers[0].data, a("192.168.1.60"));
        assert_eq!(m.answers[0].ttl, 60);
        assert!(m.metadata.authoritative);
        let m = ask(&e, "tv.home.arpa.", RecordType::AAAA, &client()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.answers.is_empty());
        let m = ask(&e, "screen.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.answers[1].data, a("192.168.1.60"));
        let m = ask(&e, "nas.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.answers[0].data, a("192.168.1.10"));
        let m = ask(&e, "ruddi.home.arpa.", RecordType::A, &client()).await;
        assert_eq!(m.answers[0].data, a("192.168.1.2"));

        let m = ask(&e, "60.1.168.192.in-addr.arpa.", RecordType::PTR, &client()).await;
        assert_eq!(
            m.answers[0].data,
            RData::PTR(PTR(Name::from_ascii("tv.home.arpa.").unwrap()))
        );
        for taken in ["61", "62"] {
            let n = format!("{taken}.1.168.192.in-addr.arpa.");
            let m = ask(&e, &n, RecordType::PTR, &client()).await;
            assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        }
        e.set_dhcp_names(DhcpNames::default());
        let m = ask(&e, "60.1.168.192.in-addr.arpa.", RecordType::PTR, &client()).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    }
}
