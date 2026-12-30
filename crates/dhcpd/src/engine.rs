//! What to answer to which client. Owns the leases; does no I/O: messages
//! and the time go in, packets to send come out.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use ruddi_common::config::Config;
use ruddi_common::dhcpconfig::{Mac, ScopeSpec, Subnet};
use ruddi_common::dhcpproto::{DeviceNames, LeaseInfo, LeaseState, UnknownDevice};

use crate::leases::{ClientKey, Lease, LeaseTable, Ms, Now, hex};
use crate::names;
use crate::packet::{BOOTREQUEST, FLAG_BROADCAST, Kind, Message, SAFE_REPLY, encode_search, opt};

/// How long an offered address waits for the client's request.
const OFFER_HOLD: Ms = 60_000;
/// How long an address is left alone after another device was seen on it.
const CONFLICT_HOLD: Ms = 10 * 60_000;
/// Address probe before an offer: the second question, and the time after
/// which nobody has the address. Phones in power saving answer a broadcast
/// after up to 300 ms.
const PROBE_AGAIN: Ms = 200;
const PROBE_WAIT: Ms = 500;
/// Addresses tried for one request before waiting for the client to repeat.
const MAX_TRIES: u32 = 5;
/// Probes in progress. Above this, addresses are offered unprobed.
const MAX_PENDING: usize = 64;
/// Unknown devices remembered (known devices only).
const MAX_UNKNOWN: usize = 64;
/// Shortest lease a client can ask for.
const MIN_LEASE_SECS: u32 = 120;

/// A known device, from `dhcp.hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub mac: Mac,
    pub name: Option<String>,
    pub ip: Option<Ipv4Addr>,
}

/// Settings of the engine, replaced as a whole on reload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    pub scopes: Vec<ScopeSpec>,
    pub hosts: Vec<Host>,
    pub hostname: String,
    pub local_domain: String,
    pub serve_ntp: bool,
    pub ignore_other_servers: bool,
}

impl Settings {
    /// From a validated config; anything invalid is left out.
    pub fn from_config(c: &Config) -> Self {
        Self {
            scopes: c.dhcp.scopes.iter().filter_map(|s| s.spec().ok()).collect(),
            hosts: c
                .dhcp
                .hosts
                .iter()
                .filter_map(|h| {
                    Some(Host {
                        mac: h.mac.parse().ok()?,
                        name: h.name.clone(),
                        ip: h.ip,
                    })
                })
                .collect(),
            hostname: c.system.hostname.clone(),
            local_domain: c.dns.local_domain(),
            serve_ntp: c.time.serve_lan,
            ignore_other_servers: c.dhcp.ignore_other_servers,
        }
    }
}

/// Facts about a scope that is being served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Live {
    /// This device's address in the subnet.
    pub server_ip: Ipv4Addr,
    /// Whether to turn down clients whose address we know nothing about.
    /// Off in the first minutes, when another server may still show up.
    pub authoritative: bool,
    /// This device answers NTP with a synchronised clock.
    pub ntp: bool,
}

/// Where a reply goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    /// To everybody, for clients that cannot receive anything else yet.
    Broadcast,
    /// To a client that does not have `ip` yet: addressed by `mac`.
    Client { ip: Ipv4Addr, mac: Mac },
    /// To a client that already uses `ip`.
    Address(Ipv4Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send {
        scope: usize,
        message: Message,
        to: Dest,
        /// Largest message the client takes.
        max: usize,
    },
    /// Ask the network whether somebody has this address.
    Probe { scope: usize, ip: Ipv4Addr },
    /// A client talks to another DHCP server on this network.
    OtherServer { scope: usize, ip: Ipv4Addr },
}

#[derive(Debug)]
struct Scope {
    spec: ScopeSpec,
    live: Option<Live>,
    /// Addresses given out automatically, sorted.
    pool: Vec<Ipv4Addr>,
    fixed: HashMap<Mac, Ipv4Addr>,
    pool_full: bool,
}

impl Scope {
    fn new(spec: ScopeSpec, hosts: &[Host]) -> Self {
        let fixed = hosts
            .iter()
            .filter_map(|h| Some((h.mac, h.ip?)))
            .filter(|(_, ip)| spec.subnet.is_host(*ip))
            .collect();
        Self {
            spec,
            live: None,
            pool: Vec::new(),
            fixed,
            pool_full: false,
        }
    }

    /// The pool: the range without excluded and fixed addresses, and
    /// without those that belong to servers named in the settings.
    fn fill_pool(&mut self) {
        let mut used: HashSet<Ipv4Addr> = self.fixed.values().copied().collect();
        used.extend(self.live.map(|l| l.server_ip));
        used.extend(self.spec.router);
        used.extend(&self.spec.dns_servers);
        used.extend(&self.spec.ntp_servers);
        let (a, b) = self.spec.range;
        self.pool = (u32::from(a)..=u32::from(b))
            .map(Ipv4Addr::from)
            .filter(|ip| self.spec.in_range(*ip) && !used.contains(ip))
            .collect();
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        self.pool.binary_search(&ip).is_ok()
    }

    /// The fixed address of a device. This device's own address is never
    /// given away, even if the settings say so.
    fn fixed_ip(&self, mac: Mac) -> Option<Ipv4Addr> {
        self.fixed
            .get(&mac)
            .copied()
            .filter(|ip| self.live.is_none_or(|l| l.server_ip != *ip))
    }
}

#[derive(Debug)]
struct Offer {
    key: ClientKey,
    until: Ms,
}

/// A DISCOVER that waits for its address probe.
#[derive(Debug)]
struct Pending {
    scope: usize,
    ip: Ipv4Addr,
    request: Message,
    again: Option<Ms>,
    deadline: Ms,
    tries: u32,
}

/// Numbers for the status report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStatus {
    pub size: u32,
    pub used: u32,
    pub fixed_used: u32,
    pub full: bool,
}

#[derive(Debug)]
pub struct Engine {
    settings: Settings,
    known: HashSet<Mac>,
    scopes: Vec<Scope>,
    leases: LeaseTable,
    offers: HashMap<Ipv4Addr, Offer>,
    pending: HashMap<ClientKey, Pending>,
    unknown: Vec<UnknownDevice>,
    /// A device got or lost an address, or changed its name.
    names_changed: bool,
    /// The lease file misses a new or ended lease.
    leases_changed: bool,
    /// The lease file misses a renewal.
    renewals_changed: bool,
    last_sweep: Ms,
}

impl Engine {
    pub fn new(settings: Settings, leases: LeaseTable) -> Self {
        let mut e = Self {
            settings: Settings::default(),
            known: HashSet::new(),
            scopes: Vec::new(),
            leases,
            offers: HashMap::new(),
            pending: HashMap::new(),
            unknown: Vec::new(),
            names_changed: true,
            leases_changed: false,
            renewals_changed: false,
            last_sweep: Ms::MIN,
        };
        e.reload(settings);
        e
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Applies new settings. Leases stay: one that no longer fits is turned
    /// down when the client renews it. Every scope must be set live again.
    pub fn reload(&mut self, settings: Settings) {
        self.known = settings.hosts.iter().map(|h| h.mac).collect();
        self.scopes = settings
            .scopes
            .iter()
            .map(|s| Scope::new(s.clone(), &settings.hosts))
            .collect();
        for s in &mut self.scopes {
            s.fill_pool();
        }
        self.settings = settings;
        self.offers.clear();
        self.pending.clear();
        self.unknown.retain(|u| !self.known.contains(&u.mac));
        self.names_changed = true;
    }

    /// Starts (`Some`) or stops (`None`) serving a scope.
    pub fn set_live(&mut self, scope: usize, live: Option<Live>) {
        let Some(s) = self.scopes.get_mut(scope) else {
            return;
        };
        if s.live == live {
            return;
        }
        let was = s.live;
        s.live = live;
        if was.map(|l| l.server_ip) != live.map(|l| l.server_ip) {
            s.fill_pool();
            s.pool_full = false;
            self.pending.retain(|_, p| p.scope != scope);
            self.names_changed = true;
        }
    }

    pub fn live(&self, scope: usize) -> Option<Live> {
        self.scopes.get(scope)?.live
    }

    /// The name of a device in `dhcp.hosts`. The same device may be listed
    /// once per scope, with the name on only one of the entries.
    fn host_name(&self, mac: Mac) -> Option<&str> {
        self.settings
            .hosts
            .iter()
            .filter(|h| h.mac == mac)
            .find_map(|h| h.name.as_deref())
    }

    /// The client's lease in a subnet, whether or not it has ended.
    fn lease_of(&self, key: &ClientKey, mac: Mac, subnet: Subnet) -> Option<&Lease> {
        self.leases.of_client(key, subnet).or_else(|| {
            self.leases
                .iter()
                .find(|l| subnet.contains(l.ip) && owns(l, key, mac))
        })
    }

    // ----- messages -----

    /// Handles a message that arrived on the interface of `scope`.
    pub fn on_message(&mut self, now: Now, scope: usize, m: &Message) -> Vec<Output> {
        let mut out = Vec::new();
        let Some(s) = self.scopes.get(scope) else {
            return out;
        };
        let Some(live) = s.live else { return out };
        // Requests through a relay agent (another network) are not served.
        if m.op != BOOTREQUEST || !m.giaddr.is_unspecified() {
            return out;
        }
        let key = client_key(s, m);
        let allowed = !s.spec.known_clients_only || self.known.contains(&m.mac);
        if !allowed {
            self.turn_away(now, scope, live, &key, m, &mut out);
            return out;
        }
        match m.kind {
            Kind::Discover => self.discover(now, scope, key, m, 0, &mut out),
            Kind::Request => self.request(now, scope, live, &key, m, &mut out),
            Kind::Decline => self.decline(now, &key, m),
            Kind::Release => self.release(now, &key, m),
            Kind::Inform => self.inform(scope, live, m, &mut out),
            Kind::Offer | Kind::Ack | Kind::Nak => {}
        }
        out
    }

    /// Known devices only: remember who asked, and answer nothing. A
    /// device that still has a lease from before is told that it ended.
    fn turn_away(
        &mut self,
        now: Now,
        scope: usize,
        live: Live,
        key: &ClientKey,
        m: &Message,
        out: &mut Vec<Output>,
    ) {
        let Some(s) = self.scopes.get(scope) else {
            return;
        };
        if m.kind == Kind::Request
            && let Some(ip) = self.lease_of(key, m.mac, s.spec.subnet).map(|l| l.ip)
        {
            self.leases.remove(ip);
            self.leases_changed = true;
            self.names_changed = true;
            out.push(nak(
                scope,
                live,
                m,
                "this network serves known devices only",
            ));
        }
        let old = self
            .unknown
            .iter()
            .position(|u| u.mac == m.mac && u.scope == s.spec.name)
            .map(|i| self.unknown.remove(i));
        if old.is_none() {
            tracing::info!(scope = s.spec.name, mac = %m.mac, "unknown device ignored");
        }
        let entry = UnknownDevice {
            mac: m.mac,
            hostname: m
                .hostname()
                .or_else(|| old.as_ref().and_then(|o| o.hostname.clone())),
            vendor_class: m
                .vendor_class()
                .or_else(|| old.as_ref().and_then(|o| o.vendor_class.clone())),
            scope: s.spec.name.clone(),
            first_seen: old.map_or(now.unix, |o| o.first_seen),
            last_seen: now.unix,
        };
        self.unknown.insert(0, entry);
        self.unknown.truncate(MAX_UNKNOWN);
    }

    fn discover(
        &mut self,
        now: Now,
        scope: usize,
        key: ClientKey,
        m: &Message,
        tries: u32,
        out: &mut Vec<Output>,
    ) {
        if let Some(p) = self.pending.get_mut(&key)
            && p.scope == scope
        {
            // Repeated while the probe runs: answer the newest one.
            p.request = m.clone();
            return;
        }
        let Some((ip, probe)) = self.choose(now, scope, &key, m) else {
            if let Some(s) = self.scopes.get_mut(scope)
                && !s.pool_full
            {
                s.pool_full = true;
                tracing::warn!(scope = s.spec.name, mac = %m.mac, "no free address left");
            }
            return;
        };
        if probe && tries < MAX_TRIES && self.pending.len() < MAX_PENDING {
            // Reserved, so that a second client is not offered the same.
            self.offers.insert(
                ip,
                Offer {
                    key: key.clone(),
                    until: now.mono + OFFER_HOLD,
                },
            );
            self.pending.insert(
                key,
                Pending {
                    scope,
                    ip,
                    request: m.clone(),
                    again: Some(now.mono + PROBE_AGAIN),
                    deadline: now.mono + PROBE_WAIT,
                    tries: tries + 1,
                },
            );
            out.push(Output::Probe { scope, ip });
        } else if !probe || tries < MAX_TRIES {
            self.offer(now, scope, key, m, ip, out);
        }
    }

    /// Sends the offer, or with Rapid Commit the lease itself.
    fn offer(
        &mut self,
        now: Now,
        scope: usize,
        key: ClientKey,
        m: &Message,
        ip: Ipv4Addr,
        out: &mut Vec<Output>,
    ) {
        let Some(s) = self.scopes.get(scope) else {
            return;
        };
        let Some(live) = s.live else { return };
        if m.has(opt::RAPID_COMMIT) && s.spec.rapid_commit {
            let secs = self.commit(now, scope, &key, m, ip);
            let mut r = self.reply(scope, live, m, Kind::Ack, Some(secs), true);
            r.yiaddr = ip;
            out.push(send(scope, m, r, ip));
            return;
        }
        let secs = lease_secs(&s.spec, m);
        self.offers.insert(
            ip,
            Offer {
                key,
                until: now.mono + OFFER_HOLD,
            },
        );
        let mut r = self.reply(scope, live, m, Kind::Offer, Some(secs), false);
        r.yiaddr = ip;
        tracing::debug!(mac = %m.mac, %ip, "offer");
        out.push(send(scope, m, r, ip));
    }

    fn request(
        &mut self,
        now: Now,
        scope: usize,
        live: Live,
        key: &ClientKey,
        m: &Message,
        out: &mut Vec<Output>,
    ) {
        let wanted = m.ip(opt::REQUESTED_IP);
        let selecting = match m.ip(opt::SERVER_ID) {
            Some(server) if server != live.server_ip => {
                // The client took another server's offer.
                self.offers.retain(|_, o| o.key != *key);
                self.pending.remove(key);
                let ours = self
                    .scopes
                    .iter()
                    .any(|s| s.live.is_some_and(|l| l.server_ip == server));
                if !ours && !server.is_unspecified() {
                    out.push(Output::OtherServer { scope, ip: server });
                }
                return;
            }
            sid => sid.is_some(),
        };
        // After an offer or a restart the address is in option 50, when
        // renewing it is the client's own.
        let ip = if m.ciaddr.is_unspecified() {
            match wanted {
                Some(ip) => ip,
                None => return,
            }
        } else {
            m.ciaddr
        };
        if self.may_have(now, scope, key, m.mac, ip) {
            let secs = self.commit(now, scope, key, m, ip);
            let mut r = self.reply(scope, live, m, Kind::Ack, Some(secs), false);
            r.yiaddr = ip;
            r.ciaddr = m.ciaddr;
            out.push(send(scope, m, r, ip));
            return;
        }
        let Some(s) = self.scopes.get(scope) else {
            return;
        };
        let known_lease = self.lease_of(key, m.mac, s.spec.subnet).is_some();
        if selecting || known_lease || live.authoritative {
            tracing::info!(mac = %m.mac, %ip, "address refused, the device will ask for a new one");
            out.push(nak(scope, live, m, "address not available"));
        }
    }

    /// The client found somebody else on its address.
    fn decline(&mut self, now: Now, key: &ClientKey, m: &Message) {
        let Some(ip) = m.ip(opt::REQUESTED_IP) else {
            return;
        };
        let offered = self.offers.get(&ip).is_some_and(|o| o.key == *key);
        let leased = self.leases.get(ip).is_some_and(|l| owns(l, key, m.mac));
        if !offered && !leased {
            return;
        }
        tracing::warn!(%ip, mac = %m.mac, "another device already uses this address (reported by the client)");
        self.offers.remove(&ip);
        self.set_conflict(now, ip, m.mac);
    }

    fn set_conflict(&mut self, now: Now, ip: Ipv4Addr, mac: Mac) {
        self.leases.insert(Lease {
            ip,
            key: ClientKey::Mac(mac),
            mac,
            hostname: None,
            vendor_class: None,
            expires: now.mono + CONFLICT_HOLD,
            conflict: true,
            first_seen: now.unix,
            last_seen: now.unix,
        });
        self.leases_changed = true;
        self.names_changed = true;
    }

    fn release(&mut self, now: Now, key: &ClientKey, m: &Message) {
        let ip = m.ciaddr;
        if self
            .leases
            .get(ip)
            .is_some_and(|l| owns(l, key, m.mac) && l.is_active(now))
        {
            tracing::info!(%ip, mac = %m.mac, "released");
            self.leases.set_expires(ip, now.mono);
            self.leases_changed = true;
            self.names_changed = true;
        }
    }

    /// A device with its own address asks for the other settings.
    fn inform(&self, scope: usize, live: Live, m: &Message, out: &mut Vec<Output>) {
        let Some(s) = self.scopes.get(scope) else {
            return;
        };
        if !s.spec.subnet.is_host(m.ciaddr) {
            return;
        }
        let mut r = self.reply(scope, live, m, Kind::Ack, None, false);
        r.ciaddr = m.ciaddr;
        out.push(Output::Send {
            scope,
            message: r,
            to: Dest::Address(m.ciaddr),
            max: max_reply(m),
        });
    }

    // ----- addresses -----

    /// Picks the address for a client, and whether to probe it first.
    fn choose(
        &self,
        now: Now,
        scope: usize,
        key: &ClientKey,
        m: &Message,
    ) -> Option<(Ipv4Addr, bool)> {
        let s = self.scopes.get(scope)?;
        let probe = |ip: Ipv4Addr| {
            // No need when the client has it already, or was just offered it.
            let leased = self
                .leases
                .get(ip)
                .is_some_and(|l| owns(l, key, m.mac) && l.is_active(now));
            let offered = self
                .offers
                .get(&ip)
                .is_some_and(|o| o.key == *key && o.until > now.mono);
            !leased && !offered
        };
        if let Some(ip) = s.fixed_ip(m.mac)
            && self.is_free(now, ip, key, m.mac)
        {
            return Some((ip, probe(ip)));
        }
        let usable = |ip: Ipv4Addr| s.in_pool(ip) && self.is_free(now, ip, key, m.mac);
        if let Some(l) = self.lease_of(key, m.mac, s.spec.subnet)
            && usable(l.ip)
        {
            return Some((l.ip, probe(l.ip)));
        }
        if let Some((ip, _)) = self
            .offers
            .iter()
            .find(|(ip, o)| o.key == *key && o.until > now.mono && usable(**ip))
        {
            return Some((*ip, false));
        }
        if let Some(ip) = m.ip(opt::REQUESTED_IP)
            && usable(ip)
        {
            return Some((ip, true));
        }
        // A never used address, starting at a place that depends only on
        // the client: it gets the same one again even if the lease file is
        // lost. Then the one whose lease ended first.
        let start = usize::try_from(hash(key)).unwrap_or(0) % s.pool.len().max(1);
        let (before, from) = s.pool.split_at_checked(start)?;
        from.iter()
            .chain(before)
            .copied()
            .find(|ip| self.leases.get(*ip).is_none() && usable(*ip))
            .or_else(|| {
                s.pool
                    .iter()
                    .filter_map(|ip| self.leases.get(*ip))
                    .filter(|l| usable(l.ip))
                    .min_by_key(|l| l.expires)
                    .map(|l| l.ip)
            })
            .map(|ip| (ip, true))
    }

    /// Whether nobody else holds or was offered the address.
    fn is_free(&self, now: Now, ip: Ipv4Addr, key: &ClientKey, mac: Mac) -> bool {
        let lease_ok = self.leases.get(ip).is_none_or(|l| {
            // Or the device seen on the address asks for it itself.
            !l.is_held(now) || owns(l, key, mac) || (l.conflict && l.mac == mac)
        });
        lease_ok
            && self
                .offers
                .get(&ip)
                .is_none_or(|o| o.key == *key || o.until <= now.mono)
    }

    /// Whether the client may use the address it asks for.
    fn may_have(&self, now: Now, scope: usize, key: &ClientKey, mac: Mac, ip: Ipv4Addr) -> bool {
        let Some(s) = self.scopes.get(scope) else {
            return false;
        };
        if !self.is_free(now, ip, key, mac) {
            return false;
        }
        match s.fixed_ip(mac) {
            Some(f) if f == ip => true,
            // It has a fixed address and must move there, once that is free.
            Some(f) if self.is_free(now, f, key, mac) => false,
            _ => s.in_pool(ip),
        }
    }

    /// Records the lease. Returns its length in seconds.
    fn commit(
        &mut self,
        now: Now,
        scope: usize,
        key: &ClientKey,
        m: &Message,
        ip: Ipv4Addr,
    ) -> u32 {
        let Some(s) = self.scopes.get_mut(scope) else {
            return 0;
        };
        let secs = lease_secs(&s.spec, m);
        s.pool_full = false;
        let subnet = s.spec.subnet;
        let name = s.spec.name.clone();
        // A client has one address per scope.
        let old = self.leases.remove(ip).filter(|l| owns(l, key, m.mac));
        while let Some(other) = self.lease_of(key, m.mac, subnet).map(|l| l.ip) {
            self.leases.remove(other);
        }
        self.offers.retain(|_, o| o.key != *key);
        let renewed = old.as_ref().is_some_and(|l| l.is_active(now));
        let hostname = m
            .hostname()
            .or_else(|| old.as_ref().and_then(|o| o.hostname.clone()));
        let same_name = old.as_ref().is_some_and(|o| o.hostname == hostname);
        let lease = Lease {
            ip,
            key: key.clone(),
            mac: m.mac,
            hostname,
            vendor_class: m
                .vendor_class()
                .or_else(|| old.as_ref().and_then(|o| o.vendor_class.clone())),
            expires: now.mono + Ms::from(secs) * 1000,
            conflict: false,
            first_seen: old.map_or(now.unix, |o| o.first_seen),
            last_seen: now.unix,
        };
        if renewed {
            tracing::debug!(scope = name, %ip, mac = %m.mac, "lease renewed");
            self.renewals_changed = true;
        } else {
            tracing::info!(scope = name, %ip, mac = %m.mac, hostname = lease.hostname, "lease");
            self.leases_changed = true;
        }
        if !renewed || !same_name {
            self.names_changed = true;
        }
        self.leases.insert(lease);
        secs
    }

    // ----- probes and timers -----

    /// Somebody at `mac` uses `ip` (seen in ARP traffic).
    pub fn on_arp(&mut self, now: Now, scope: usize, ip: Ipv4Addr, mac: Mac) -> Vec<Output> {
        let mut out = Vec::new();
        let hit = self
            .pending
            .iter()
            .find(|(_, p)| p.scope == scope && p.ip == ip && p.request.mac != mac)
            .map(|(k, _)| k.clone());
        let Some(key) = hit else { return out };
        let Some(p) = self.pending.remove(&key) else {
            return out;
        };
        self.offers.remove(&ip);
        if self.leases.get(ip).is_some_and(|l| l.mac == mac) {
            // A former client that went on using its address.
            tracing::info!(%ip, %mac, "device still uses the address of its ended lease");
            self.leases.set_expires(ip, now.mono + CONFLICT_HOLD);
            self.names_changed = true;
        } else {
            tracing::warn!(%ip, %mac, "address is in use by a device that did not get it from here");
            self.set_conflict(now, ip, mac);
        }
        self.discover(now, scope, key, &p.request, p.tries, &mut out);
        out
    }

    /// When [`Self::on_timer`] has something to do.
    pub fn next_timer(&self) -> Option<Ms> {
        self.pending
            .values()
            .map(|p| p.again.unwrap_or(p.deadline).min(p.deadline))
            .min()
    }

    pub fn on_timer(&mut self, now: Now) -> Vec<Output> {
        let mut out = Vec::new();
        for p in self.pending.values_mut() {
            if p.deadline > now.mono && p.again.is_some_and(|t| t <= now.mono) {
                p.again = None;
                out.push(Output::Probe {
                    scope: p.scope,
                    ip: p.ip,
                });
            }
        }
        let done: Vec<ClientKey> = self
            .pending
            .iter()
            .filter(|(_, p)| p.deadline <= now.mono)
            .map(|(k, _)| k.clone())
            .collect();
        for key in done {
            if let Some(p) = self.pending.remove(&key) {
                self.offer(now, p.scope, key, &p.request, p.ip, &mut out);
            }
        }
        out
    }

    /// Housekeeping, every few seconds: notices leases that ended.
    pub fn sweep(&mut self, now: Now) {
        let since = self.last_sweep;
        if self
            .leases
            .iter()
            .any(|l| l.expires > since && l.expires <= now.mono)
        {
            self.names_changed = true;
            self.leases_changed = true;
        }
        self.last_sweep = now.mono;
        self.offers.retain(|_, o| o.until > now.mono);
        self.leases.prune(now);
        for s in &mut self.scopes {
            if s.pool_full {
                s.pool_full = s
                    .pool
                    .iter()
                    .all(|ip| self.leases.get(*ip).is_some_and(|l| l.is_held(now)));
            }
        }
    }

    // ----- replies -----

    /// A reply with the settings of the scope. Important options first, in
    /// case the client takes only small messages.
    fn reply(
        &self,
        scope: usize,
        live: Live,
        m: &Message,
        kind: Kind,
        lease: Option<u32>,
        rapid: bool,
    ) -> Message {
        let mut r = Message::reply_to(m, kind);
        r.set_ip(opt::SERVER_ID, live.server_ip);
        if rapid {
            r.set_flag(opt::RAPID_COMMIT);
        }
        let Some(s) = self.scopes.get(scope) else {
            return r;
        };
        let spec = &s.spec;
        if let Some(secs) = lease {
            r.set_u32(opt::LEASE_TIME, secs);
            r.set_u32(opt::RENEWAL, secs / 2);
            r.set_u32(opt::REBINDING, secs / 8 * 7);
        }
        r.set_ip(opt::SUBNET_MASK, spec.subnet.mask());
        if let Some(ip) = spec.router {
            r.set_ip(opt::ROUTER, ip);
        }
        if spec.dns_servers.is_empty() {
            r.set_ip(opt::DNS, live.server_ip);
        } else {
            r.set_ips(opt::DNS, &spec.dns_servers);
        }
        let domain = if spec.domain.is_empty() {
            &self.settings.local_domain
        } else {
            &spec.domain
        };
        r.set(opt::DOMAIN, domain.as_str());
        // RFC 6842: tell clients behind one address apart.
        if let Some(id) = m.option(opt::CLIENT_ID) {
            r.set(opt::CLIENT_ID, id);
        }
        let asked = m.option(opt::PARAMETERS);
        let wants = |code: u8| asked.is_none_or(|l| l.contains(&code));
        if wants(opt::BROADCAST) {
            r.set_ip(opt::BROADCAST, spec.subnet.broadcast());
        }
        if wants(opt::NTP) {
            if !spec.ntp_servers.is_empty() {
                r.set_ips(opt::NTP, &spec.ntp_servers);
            } else if live.ntp && self.settings.serve_ntp {
                r.set_ip(opt::NTP, live.server_ip);
            }
        }
        if wants(opt::HOSTNAME)
            && let Some(name) = self.host_name(m.mac)
        {
            r.set(opt::HOSTNAME, name);
        }
        for (code, data) in &spec.options {
            r.set(*code, data.as_slice());
        }
        if wants(opt::DOMAIN_SEARCH) && !spec.search.is_empty() {
            let mut all = vec![domain.clone()];
            all.extend(spec.search.iter().filter(|d| *d != domain).cloned());
            r.set(opt::DOMAIN_SEARCH, encode_search(&all));
        }
        r
    }

    // ----- views -----

    /// Whether names changed since the last call.
    pub fn take_names_changed(&mut self) -> bool {
        std::mem::take(&mut self.names_changed)
    }

    /// Whether leases started or ended, or were only renewed, since the
    /// last call.
    pub fn take_leases_changed(&mut self) -> (bool, bool) {
        (
            std::mem::take(&mut self.leases_changed),
            std::mem::take(&mut self.renewals_changed),
        )
    }

    pub fn leases(&self) -> &LeaseTable {
        &self.leases
    }

    pub fn unknown_devices(&self) -> &[UnknownDevice] {
        &self.unknown
    }

    pub fn forget(&mut self, ip: Ipv4Addr) -> bool {
        self.offers.remove(&ip);
        let found = self.leases.remove(ip).is_some();
        if found {
            tracing::info!(%ip, "lease dropped by the administrator");
            self.leases_changed = true;
            self.names_changed = true;
        }
        found
    }

    pub fn pool_status(&self, now: Now, scope: usize) -> PoolStatus {
        let Some(s) = self.scopes.get(scope) else {
            return PoolStatus::default();
        };
        let (mut used, mut fixed_used) = (0, 0);
        for l in self.leases.iter().filter(|l| l.is_held(now)) {
            if s.in_pool(l.ip) {
                used += 1;
            } else if s.fixed.get(&l.mac) == Some(&l.ip) && !l.conflict {
                fixed_used += 1;
            }
        }
        PoolStatus {
            size: u32::try_from(s.pool.len()).unwrap_or(u32::MAX),
            used,
            fixed_used,
            full: s.pool_full,
        }
    }

    fn scope_of(&self, ip: Ipv4Addr) -> Option<&Scope> {
        self.scopes.iter().find(|s| s.spec.subnet.contains(ip))
    }

    /// Names of devices in the scopes that are being served.
    pub fn names(&self, now: Now) -> DeviceNames {
        let mut host_names: HashMap<Mac, &str> = HashMap::new();
        for h in &self.settings.hosts {
            if let Some(n) = &h.name {
                host_names.entry(h.mac).or_insert(n);
            }
        }
        let live = |ip| self.scope_of(ip).filter(|s| s.live.is_some());
        let mut devices: Vec<names::Candidate<'_>> = self
            .leases
            .iter()
            .filter(|l| l.is_active(now) && live(l.ip).is_some())
            .map(|l| names::Candidate {
                ip: l.ip,
                mac: l.mac,
                configured: host_names.get(&l.mac).copied(),
                sent: l.hostname.as_deref(),
                first_seen: l.first_seen,
            })
            .collect();
        // Fixed addresses have their name even while the device is off.
        let present: HashSet<Ipv4Addr> = devices.iter().map(|d| d.ip).collect();
        for h in &self.settings.hosts {
            if let (Some(ip), Some(name)) = (h.ip, host_names.get(&h.mac))
                && !present.contains(&ip)
                && live(ip).is_some()
            {
                devices.push(names::Candidate {
                    ip,
                    mac: h.mac,
                    configured: Some(name),
                    sent: None,
                    first_seen: 0,
                });
            }
        }
        let configured: HashSet<&str> = host_names.values().copied().collect();
        names::assign(&self.settings.hostname, &configured, &devices)
    }

    pub fn lease_list(&self, now: Now) -> Vec<LeaseInfo> {
        let names: HashMap<Ipv4Addr, String> = self
            .names(now)
            .devices
            .into_iter()
            .filter_map(|d| Some((d.ip, d.name?)))
            .collect();
        self.leases
            .iter()
            .map(|l| {
                let scope = self.scope_of(l.ip);
                LeaseInfo {
                    ip: l.ip,
                    mac: l.mac,
                    client_id: match &l.key {
                        ClientKey::Id(id) => Some(hex(id)),
                        ClientKey::Mac(_) => None,
                    },
                    hostname: l.hostname.clone(),
                    name: names.get(&l.ip).filter(|_| l.is_active(now)).cloned(),
                    scope: scope.map(|s| s.spec.name.clone()),
                    fixed: scope.is_some_and(|s| s.fixed.get(&l.mac) == Some(&l.ip)),
                    state: if !l.is_held(now) {
                        LeaseState::Expired
                    } else if l.conflict {
                        LeaseState::Conflict
                    } else {
                        LeaseState::Active
                    },
                    expires: now.unix_at(l.expires),
                    first_seen: l.first_seen,
                    last_seen: l.last_seen,
                    vendor_class: l.vendor_class.clone(),
                }
            })
            .collect()
    }
}

/// Whether the entry belongs to the client. Entries and clients without a
/// client identifier are matched by hardware address: a device that gets or
/// loses a fixed address keeps its lease.
fn owns(l: &Lease, key: &ClientKey, mac: Mac) -> bool {
    let by_mac = matches!(l.key, ClientKey::Mac(_)) || matches!(key, ClientKey::Mac(_));
    !l.conflict && (l.key == *key || (by_mac && l.mac == mac))
}

fn client_key(s: &Scope, m: &Message) -> ClientKey {
    match m.option(opt::CLIENT_ID) {
        Some(id) if !id.is_empty() && id.len() <= 255 && !s.fixed.contains_key(&m.mac) => {
            ClientKey::Id(id.to_vec())
        }
        _ => ClientKey::Mac(m.mac),
    }
}

/// The scope's lease time, or less if the client asks for less.
fn lease_secs(spec: &ScopeSpec, m: &Message) -> u32 {
    m.u32(opt::LEASE_TIME).map_or(spec.lease_secs, |t| {
        t.max(MIN_LEASE_SECS).min(spec.lease_secs)
    })
}

/// Largest DHCP message the client takes (option 57 counts the IP and UDP
/// headers), at most what fits an Ethernet frame.
fn max_reply(m: &Message) -> usize {
    m.u16(opt::MAX_SIZE)
        .map_or(SAFE_REPLY, |n| usize::from(n.clamp(576, 1500)) - 28)
}

/// FNV-1a.
fn hash(key: &ClientKey) -> u32 {
    let bytes: &[u8] = match key {
        ClientKey::Id(id) => id,
        ClientKey::Mac(m) => &m.0,
    };
    bytes.iter().fold(0x811c_9dc5, |h, b| {
        (h ^ u32::from(*b)).wrapping_mul(0x0100_0193)
    })
}

/// Addresses a reply that gives the client `ip` (RFC 2131 section 4.1).
fn send(scope: usize, req: &Message, message: Message, ip: Ipv4Addr) -> Output {
    let to = if !req.ciaddr.is_unspecified() {
        Dest::Address(req.ciaddr)
    } else if req.flags & FLAG_BROADCAST != 0 {
        Dest::Broadcast
    } else {
        Dest::Client { ip, mac: req.mac }
    };
    Output::Send {
        scope,
        message,
        to,
        max: max_reply(req),
    }
}

fn nak(scope: usize, live: Live, req: &Message, why: &str) -> Output {
    let mut r = Message::reply_to(req, Kind::Nak);
    r.set_ip(opt::SERVER_ID, live.server_ip);
    if let Some(id) = req.option(opt::CLIENT_ID) {
        r.set(opt::CLIENT_ID, id);
    }
    r.set(opt::MESSAGE, why);
    Output::Send {
        scope,
        message: r,
        to: Dest::Broadcast,
        max: max_reply(req),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
    const LIVE: Live = Live {
        server_ip: SERVER,
        authoritative: true,
        ntp: true,
    };

    fn at(ms: Ms) -> Now {
        Now {
            mono: ms,
            unix: 1_800_000_000 + u64::try_from(ms / 1000).unwrap(),
        }
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    fn mac(last: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, last])
    }

    fn settings(extra: &str) -> Settings {
        let text = format!(
            r#"
            schema = 1
            [system]
            hostname = "ruddi"
            [time]
            serve_lan = true
            [dhcp]
            enabled = true
            [[dhcp.scopes]]
            name = "lan"
            interface = "ethernet"
            subnet = "192.168.1.0/24"
            range_start = "192.168.1.100"
            range_end = "192.168.1.103"
            router = "192.168.1.1"
            {extra}
            "#
        );
        let c: Config = toml::from_str(&text).unwrap();
        let mut problems = Vec::new();
        ruddi_common::dhcpconfig::validate(&c.dhcp, &mut |k, m| problems.push(format!("{k}: {m}")));
        assert!(problems.is_empty(), "{problems:?}");
        Settings::from_config(&c)
    }

    fn engine(extra: &str) -> Engine {
        let mut e = Engine::new(settings(extra), LeaseTable::default());
        e.set_live(0, Some(LIVE));
        e
    }

    fn discover(m: u8) -> Message {
        Message::request(Kind::Discover, mac(m), u32::from(m))
    }

    /// REQUEST in reply to an offer.
    fn select(m: u8, want: Ipv4Addr) -> Message {
        let mut r = Message::request(Kind::Request, mac(m), u32::from(m));
        r.set_ip(opt::SERVER_ID, SERVER);
        r.set_ip(opt::REQUESTED_IP, want);
        r
    }

    /// REQUEST after a restart of the client.
    fn reboot(m: u8, want: Ipv4Addr) -> Message {
        let mut r = Message::request(Kind::Request, mac(m), u32::from(m));
        r.set_ip(opt::REQUESTED_IP, want);
        r
    }

    fn renew(m: u8, own: Ipv4Addr) -> Message {
        let mut r = Message::request(Kind::Request, mac(m), u32::from(m));
        r.ciaddr = own;
        r
    }

    fn sent(out: &[Output]) -> (&Message, Dest) {
        match out {
            [Output::Send { message, to, .. }] => (message, *to),
            other => panic!("expected one reply, got {other:?}"),
        }
    }

    /// Runs DISCOVER with a silent address probe; returns the reply.
    fn offer(e: &mut Engine, t: &mut Ms, d: &Message) -> Option<Message> {
        let mut out = e.on_message(at(*t), 0, d);
        while let Some(next) = e.next_timer() {
            *t = next;
            out.extend(e.on_timer(at(*t)));
        }
        out.into_iter().find_map(|o| match o {
            Output::Send { message, .. } => Some(message),
            _ => None,
        })
    }

    /// The whole exchange; returns the address.
    fn lease(e: &mut Engine, t: &mut Ms, m: u8) -> Option<Ipv4Addr> {
        let o = offer(e, t, &discover(m))?;
        let out = e.on_message(at(*t), 0, &select(m, o.yiaddr));
        let (ack, _) = sent(&out);
        assert_eq!(ack.kind, Kind::Ack);
        assert_eq!(ack.yiaddr, o.yiaddr);
        Some(ack.yiaddr)
    }

    #[test]
    fn four_messages_with_a_probe() {
        let mut e = engine("lease_secs = 3600");
        let out = e.on_message(at(0), 0, &discover(1));
        let [Output::Probe { scope: 0, ip: got }] = out[..] else {
            panic!("{out:?}");
        };
        assert!((100..=103).contains(&got.octets()[3]));
        assert_eq!(e.next_timer(), Some(200));
        assert_eq!(e.on_timer(at(200)), [Output::Probe { scope: 0, ip: got }]);
        assert_eq!(e.next_timer(), Some(500));
        let out = e.on_timer(at(500));
        let (o, to) = sent(&out);
        assert_eq!((o.kind, o.yiaddr, o.xid), (Kind::Offer, got, 1));
        assert_eq!(
            to,
            Dest::Client {
                ip: got,
                mac: mac(1)
            }
        );
        assert_eq!(o.ip(opt::SERVER_ID), Some(SERVER));
        assert_eq!(o.u32(opt::LEASE_TIME), Some(3600));
        assert_eq!(o.u32(opt::RENEWAL), Some(1800));
        assert_eq!(o.u32(opt::REBINDING), Some(3150));
        assert_eq!(
            o.ip(opt::SUBNET_MASK),
            Some(Ipv4Addr::new(255, 255, 255, 0))
        );
        assert_eq!(o.ip(opt::ROUTER), Some(ip(1)));
        assert_eq!(o.ip(opt::DNS), Some(SERVER));
        assert_eq!(o.ip(opt::NTP), Some(SERVER));
        assert!(e.leases().is_empty());

        let out = e.on_message(at(600), 0, &select(1, got));
        let (a, _) = sent(&out);
        assert_eq!((a.kind, a.yiaddr), (Kind::Ack, got));
        assert_eq!(e.leases().get(got).unwrap().expires, 600 + 3_600_000);
        assert_eq!(e.take_leases_changed(), (true, false));

        // Renewal goes straight to the client and counts as one.
        let out = e.on_message(at(1_800_000), 0, &renew(1, got));
        let (a, to) = sent(&out);
        assert_eq!((a.kind, a.ciaddr), (Kind::Ack, got));
        assert_eq!(to, Dest::Address(got));
        assert_eq!(e.take_leases_changed(), (false, true));
    }

    #[test]
    fn every_address_once_then_pool_full() {
        let mut e = engine("");
        let mut t = 0;
        let got: HashSet<Ipv4Addr> = (1..=4).map(|m| lease(&mut e, &mut t, m).unwrap()).collect();
        assert_eq!(got.len(), 4);
        assert_eq!(lease(&mut e, &mut t, 5), None);
        assert!(e.pool_status(at(t), 0).full);
        // A device that has a lease is still served.
        assert!(got.contains(&lease(&mut e, &mut t, 1).unwrap()));
        // One leaves: its address goes to the next one.
        let gone = lease(&mut e, &mut t, 2).unwrap();
        let mut r = Message::request(Kind::Release, mac(2), 9);
        r.ciaddr = gone;
        assert!(e.on_message(at(t), 0, &r).is_empty());
        e.sweep(at(t));
        assert!(!e.pool_status(at(t), 0).full);
        assert_eq!(lease(&mut e, &mut t, 5), Some(gone));
    }

    #[test]
    fn a_device_that_comes_back_gets_its_old_address() {
        let mut e = engine("lease_secs = 120");
        let mut t = 0;
        let a = lease(&mut e, &mut t, 1).unwrap();
        t += 10 * 24 * 3600 * 1000;
        e.sweep(at(t));
        for m in 2..=4 {
            assert_ne!(
                lease(&mut e, &mut t, m),
                Some(a),
                "never used ones go first"
            );
        }
        assert_eq!(lease(&mut e, &mut t, 1), Some(a));
    }

    #[test]
    fn address_in_use_is_skipped() {
        let mut e = engine("");
        let out = e.on_message(at(0), 0, &discover(1));
        let [Output::Probe { ip: first, .. }] = out[..] else {
            panic!("{out:?}");
        };
        // The client itself answering does not count.
        assert!(e.on_arp(at(50), 0, first, mac(1)).is_empty());
        let out = e.on_arp(at(60), 0, first, mac(99));
        let [Output::Probe { ip: second, .. }] = out[..] else {
            panic!("{out:?}");
        };
        assert_ne!(first, second);
        let out = e.on_timer(at(600));
        assert_eq!(sent(&out).0.yiaddr, second);
        assert!(e.leases().get(first).unwrap().conflict);
        // The device seen there may have it when it asks.
        let out = e.on_message(at(700), 0, &reboot(99, first));
        assert_eq!(sent(&out).0.kind, Kind::Ack);
    }

    #[test]
    fn declined_address_is_left_alone() {
        let mut e = engine("");
        let mut t = 0;
        let a = lease(&mut e, &mut t, 1).unwrap();
        let mut d = Message::request(Kind::Decline, mac(1), 1);
        d.set_ip(opt::REQUESTED_IP, a);
        // Somebody else's decline is ignored.
        let mut foreign = d.clone();
        foreign.mac = mac(7);
        e.on_message(at(t), 0, &foreign);
        assert!(!e.leases().get(a).unwrap().conflict);
        e.on_message(at(t), 0, &d);
        assert!(e.leases().get(a).unwrap().conflict);
        assert_ne!(lease(&mut e, &mut t, 1), Some(a));
    }

    #[test]
    fn fixed_addresses_and_exclusions() {
        let mut e = engine(
            r#"
            exclude = ["192.168.1.101"]
            [[dhcp.hosts]]
            mac = "02:00:00:00:00:01"
            name = "nas"
            ip = "192.168.1.10"
            [[dhcp.hosts]]
            mac = "02:00:00:00:00:02"
            ip = "192.168.1.102"
            "#,
        );
        let mut t = 0;
        assert_eq!(lease(&mut e, &mut t, 1), Some(ip(10)));
        let others: HashSet<_> = (3..=4).map(|m| lease(&mut e, &mut t, m).unwrap()).collect();
        assert_eq!(others, HashSet::from([ip(100), ip(103)]));
        assert_eq!(lease(&mut e, &mut t, 5), None);
        assert_eq!(lease(&mut e, &mut t, 2), Some(ip(102)));
        let s = e.pool_status(at(t), 0);
        assert_eq!((s.size, s.used, s.fixed_used), (2, 2, 2));
        // The configured name is sent along.
        let out = e.on_message(at(t), 0, &renew(1, ip(10)));
        assert_eq!(sent(&out).0.hostname().as_deref(), Some("nas"));
        // Nobody else can take a fixed address.
        let out = e.on_message(at(t), 0, &reboot(9, ip(102)));
        assert_eq!(sent(&out).0.kind, Kind::Nak);
    }

    #[test]
    fn a_new_fixed_address_takes_effect_at_the_next_renewal() {
        let mut e = engine("");
        let mut t = 0;
        let mut d = discover(1);
        d.set(opt::CLIENT_ID, vec![1, 2, 0, 0, 0, 0, 1]);
        let old = offer(&mut e, &mut t, &d).unwrap().yiaddr;
        let mut s = select(1, old);
        s.set(opt::CLIENT_ID, vec![1, 2, 0, 0, 0, 0, 1]);
        e.on_message(at(t), 0, &s);
        assert!(e.leases().get(old).is_some());

        e.reload(settings(
            "[[dhcp.hosts]]\nmac = \"02:00:00:00:00:01\"\nip = \"192.168.1.10\"\n",
        ));
        assert!(e.on_message(at(t), 0, &d).is_empty(), "not live yet");
        e.set_live(
            0,
            Some(Live {
                authoritative: false,
                ..LIVE
            }),
        );
        let mut r = renew(1, old);
        r.set(opt::CLIENT_ID, vec![1, 2, 0, 0, 0, 0, 1]);
        assert_eq!(sent(&e.on_message(at(t), 0, &r)).0.kind, Kind::Nak);
        assert_eq!(lease(&mut e, &mut t, 1), Some(ip(10)));
        assert!(e.leases().get(old).is_none(), "one address per device");
    }

    #[test]
    fn known_devices_only() {
        let mut e = engine(
            r#"
            known_clients_only = true
            [[dhcp.hosts]]
            mac = "02:00:00:00:00:01"
            name = "tv"
            "#,
        );
        let mut t = 0;
        assert!(lease(&mut e, &mut t, 1).is_some());
        let mut d = discover(2);
        d.set(opt::HOSTNAME, "stranger");
        for _ in 0..2 {
            t += 5000;
            assert!(e.on_message(at(t), 0, &d).is_empty());
        }
        assert!(e.on_message(at(t), 0, &reboot(2, ip(100))).is_empty());
        let [u] = e.unknown_devices() else {
            panic!("{:?}", e.unknown_devices());
        };
        assert_eq!(u.hostname.as_deref(), Some("stranger"));
        assert!(u.last_seen > u.first_seen);
        // Once added to the settings it is served and no longer listed.
        e.reload(settings(
            "known_clients_only = true\n[[dhcp.hosts]]\nmac = \"02:00:00:00:00:02\"\nname = \"x\"\n",
        ));
        e.set_live(0, Some(LIVE));
        assert!(e.unknown_devices().is_empty());
        assert!(lease(&mut e, &mut t, 2).is_some());
        // The one that was removed is told at its next renewal.
        let old = e.leases().iter().find(|l| l.mac == mac(1)).unwrap().ip;
        let out = e.on_message(at(t), 0, &renew(1, old));
        assert_eq!(sent(&out).0.kind, Kind::Nak);
        for m in 0..200 {
            e.on_message(at(t), 0, &discover(m));
        }
        assert_eq!(e.unknown_devices().len(), MAX_UNKNOWN);
    }

    #[test]
    fn rapid_commit() {
        let mut e = engine("rapid_commit = true");
        let mut t = 0;
        let mut d = discover(1);
        d.set_flag(opt::RAPID_COMMIT);
        let a = offer(&mut e, &mut t, &d).unwrap();
        assert_eq!(a.kind, Kind::Ack);
        assert!(a.has(opt::RAPID_COMMIT));
        assert!(e.leases().get(a.yiaddr).unwrap().is_active(at(t)));
        let mut e = engine("rapid_commit = false");
        assert_eq!(offer(&mut e, &mut t, &d).unwrap().kind, Kind::Offer);
    }

    #[test]
    fn clients_from_before() {
        // Not sure yet that this is the only server: unknown addresses are
        // neither confirmed when wrong nor turned down.
        let mut e = engine("");
        e.set_live(
            0,
            Some(Live {
                authoritative: false,
                ..LIVE
            }),
        );
        assert!(e.on_message(at(0), 0, &reboot(1, ip(50))).is_empty());
        // An address that fits is taken over as it is.
        let out = e.on_message(at(0), 0, &renew(2, ip(101)));
        assert_eq!(sent(&out).0.kind, Kind::Ack);
        // Later, a wrong address is turned down.
        e.set_live(0, Some(LIVE));
        let out = e.on_message(at(0), 0, &reboot(1, ip(50)));
        let (n, to) = sent(&out);
        assert_eq!((n.kind, to), (Kind::Nak, Dest::Broadcast));
        assert!(n.yiaddr.is_unspecified());
    }

    #[test]
    fn a_client_that_chose_another_server() {
        let mut e = engine("");
        let mut t = 0;
        let o = offer(&mut e, &mut t, &discover(1)).unwrap();
        let mut r = select(1, o.yiaddr);
        r.set_ip(opt::SERVER_ID, ip(1));
        assert_eq!(
            e.on_message(at(t), 0, &r),
            [Output::OtherServer {
                scope: 0,
                ip: ip(1)
            }]
        );
        assert!(e.offers.is_empty());
    }

    #[test]
    fn who_gets_no_answer() {
        let mut e = engine("");
        let mut relayed = discover(1);
        relayed.giaddr = ip(1);
        assert!(e.on_message(at(0), 0, &relayed).is_empty());
        let mut reply = discover(1);
        reply.op = 2;
        assert!(e.on_message(at(0), 0, &reply).is_empty());
        assert!(
            e.on_message(at(0), 0, &Message::request(Kind::Offer, mac(1), 1))
                .is_empty()
        );
        assert!(e.on_message(at(0), 3, &discover(1)).is_empty());
        e.set_live(0, None);
        assert!(e.on_message(at(0), 0, &discover(1)).is_empty());
    }

    #[test]
    fn inform_gets_settings_but_no_lease() {
        let mut e = engine("");
        let mut m = Message::request(Kind::Inform, mac(1), 1);
        m.ciaddr = ip(77);
        let out = e.on_message(at(0), 0, &m);
        let (a, to) = sent(&out);
        assert_eq!((a.kind, to), (Kind::Ack, Dest::Address(ip(77))));
        assert!(a.yiaddr.is_unspecified() && !a.has(opt::LEASE_TIME));
        assert!(a.has(opt::DNS) && e.leases().is_empty());
        m.ciaddr = Ipv4Addr::new(10, 0, 0, 1);
        assert!(e.on_message(at(0), 0, &m).is_empty());
    }

    #[test]
    fn options_follow_the_scope_and_the_request() {
        let mut e = engine(
            r#"
            dns_servers = ["192.168.1.2", "192.168.1.3"]
            domain = "home.example"
            search = ["corp.example"]
            ntp_servers = ["192.168.1.4"]
            options = [{ code = 26, type = "u16", value = "1400" }]
            "#,
        );
        let mut t = 0;
        let mut d = discover(1);
        d.set(opt::PARAMETERS, vec![1, 3, 6, 42, 119]);
        d.set(opt::CLIENT_ID, vec![0, 9, 9]);
        d.set_u32(opt::LEASE_TIME, 1);
        d.flags = FLAG_BROADCAST;
        let o = offer(&mut e, &mut t, &d).unwrap();
        assert_eq!(
            o.option(opt::DNS),
            Some([192, 168, 1, 2, 192, 168, 1, 3].as_slice())
        );
        assert_eq!(o.option(opt::DOMAIN), Some(b"home.example".as_slice()));
        assert!(o.has(opt::DOMAIN_SEARCH));
        assert_eq!(o.ip(opt::NTP), Some(ip(4)));
        assert_eq!(o.u16(26), Some(1400));
        assert_eq!(o.option(opt::CLIENT_ID), Some([0, 9, 9].as_slice()));
        assert_eq!(o.u32(opt::LEASE_TIME), Some(MIN_LEASE_SECS));
        assert!(!o.has(opt::BROADCAST));
        assert_eq!(o.flags, FLAG_BROADCAST);
    }

    #[test]
    fn own_address_is_never_given_away() {
        let mut e = engine(
            r#"
            [[dhcp.hosts]]
            mac = "02:00:00:00:00:01"
            ip = "192.168.1.101"
            "#,
        );
        e.set_live(
            0,
            Some(Live {
                server_ip: ip(101),
                ..LIVE
            }),
        );
        let mut t = 0;
        let mut got = Vec::new();
        for m in 1..=3 {
            let o = offer(&mut e, &mut t, &discover(m)).unwrap();
            got.push(o.yiaddr);
        }
        assert!(!got.contains(&ip(101)), "{got:?}");
        assert!(offer(&mut e, &mut t, &discover(4)).is_none());
    }

    #[test]
    fn names_and_lists() {
        let mut e = engine(
            r#"
            [[dhcp.hosts]]
            mac = "02:00:00:00:00:01"
            name = "nas"
            ip = "192.168.1.10"
            "#,
        );
        let mut t = 0;
        assert!(e.take_names_changed());
        // A fixed address has its name before the device ever shows up.
        let n = e.names(at(t));
        assert_eq!(n.devices[0].name.as_deref(), Some("nas"));
        let mut d = discover(2);
        d.set(opt::HOSTNAME, "Kitchen TV");
        let a = offer(&mut e, &mut t, &d).unwrap().yiaddr;
        assert!(!e.take_names_changed());
        let mut s = select(2, a);
        s.set(opt::HOSTNAME, "Kitchen TV");
        e.on_message(at(t), 0, &s);
        assert!(e.take_names_changed());
        assert_eq!(e.names(at(t)).devices.len(), 2);
        let list = e.lease_list(at(t));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name.as_deref(), Some("kitchen-tv"));
        assert_eq!(list[0].scope.as_deref(), Some("lan"));
        assert_eq!(list[0].state, LeaseState::Active);
        // Ends: the name goes away.
        e.sweep(at(t));
        t += 366 * 24 * 3600 * 1000;
        e.take_names_changed();
        e.sweep(at(t - 335 * 24 * 3600 * 1000));
        assert!(e.take_names_changed());
        assert_eq!(e.names(at(t)).devices.len(), 1);
        // Not serving: no names at all.
        e.set_live(0, None);
        assert!(e.names(at(t)).devices.is_empty());
    }

    proptest::proptest! {
        /// Any sequence of messages from a few clients: no address is ever
        /// held by two of them, none outside the pool is given out.
        #[test]
        fn no_address_twice(steps in proptest::collection::vec(
            (0u8..8, 0u8..6, 95u8..108, 0i64..200_000, proptest::bool::ANY), 1..200)) {
            let mut e = engine("lease_secs = 300\nexclude = [\"192.168.1.102\"]\n\
                [[dhcp.hosts]]\nmac = \"02:00:00:00:00:01\"\nip = \"192.168.1.10\"\n");
            let mut t = 0;
            let mut held: HashMap<Ipv4Addr, (Mac, Ms)> = HashMap::new();
            for (what, who, last, wait, id) in steps {
                t += wait;
                let (who, target) = (who + 1, ip(last));
                let mut m = match what {
                    0 | 1 => discover(who),
                    2 | 3 => select(who, target),
                    4 => reboot(who, target),
                    5 => renew(who, target),
                    6 => { let mut m = Message::request(Kind::Release, mac(who), 1); m.ciaddr = target; m }
                    _ => { let mut m = Message::request(Kind::Decline, mac(who), 1); m.set_ip(opt::REQUESTED_IP, target); m }
                };
                if id { m.set(opt::CLIENT_ID, vec![1, who]); }
                let mut out = e.on_message(at(t), 0, &m);
                while let Some(next) = e.next_timer() { t = next; out.extend(e.on_timer(at(t))); }
                for o in out {
                    let Output::Send { message: r, .. } = o else { continue };
                    if r.kind != Kind::Ack { continue }
                    let a = r.yiaddr;
                    let ok = [100, 101, 103].map(ip).contains(&a) || (a == ip(10) && r.mac == mac(1));
                    proptest::prop_assert!(ok, "{a}");
                    if let Some((other, until)) = held.get(&a) {
                        proptest::prop_assert!(*other == r.mac || *until <= t, "{a} twice");
                    }
                    // Taking a new address gives up the old one.
                    held.retain(|_, h| h.0 != r.mac);
                    held.insert(a, (r.mac, t + 300_000));
                }
                if what == 6 && held.get(&target).is_some_and(|h| h.0 == mac(who)) { held.remove(&target); }
                if what == 7 && held.get(&target).is_some_and(|h| h.0 == mac(who)) { held.remove(&target); }
                e.sweep(at(t));
            }
        }
    }
}
