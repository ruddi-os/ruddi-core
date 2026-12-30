//! The main loop: one task owns the leases and all decisions. Socket tasks
//! and control clients send it messages, and it sends the replies.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use ruddi_common::config::{self, Config};
use ruddi_common::dhcpconfig::{Mac, ScopeSpec};
use ruddi_common::dhcpproto::{
    DeviceNames, DhcpCommand, DhcpReply, DhcpStatus, PROTOCOL_VERSION, ScopeStatus,
};
use ruddi_common::{VERSION, fsutil, paths};
use ruddi_sys::notify::{notify, watchdog_timeout};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::control::{self, Access, Ask};
use crate::diag::{self, Reporter};
use crate::engine::{Engine, Live, Output, Settings};
use crate::guard::{Guard, Up};
use crate::iface;
use crate::leases::{self, LeaseTable, Ms, Now};
use crate::net::{Event, Port};
use crate::ntp;

/// How often interfaces, cables and addresses are looked at.
const LINK_POLL: Duration = Duration::from_secs(2);
/// How often ended leases are noticed.
const SWEEP: Duration = Duration::from_secs(5);
/// How often the own NTP server is checked.
const NTP_POLL: Duration = Duration::from_secs(60);
/// The lease file is written this long after a new or ended lease, so that
/// a burst of them makes one write.
const FLUSH_NEW: Ms = 10_000;
/// The same for renewals. Kept rare to spare the SD card: after a power cut
/// a lease then looks shorter than it is, and the address probe covers that.
const FLUSH_RENEWED: Ms = 15 * 60_000;
/// After a failed write.
const FLUSH_RETRY: Ms = 60_000;

/// File locations.
#[derive(Debug, Clone)]
pub struct Options {
    pub config: PathBuf,
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
    /// `/sys/class/net`, or a copy for tests.
    pub sys_net: PathBuf,
}

pub fn load_config(path: &Path) -> Result<Config> {
    let bytes = fsutil::read_limited(path, config::MAX_CONFIG_BYTES)
        .with_context(|| format!("reading {}", path.display()))?;
    let text = String::from_utf8(bytes).context("config is not UTF-8")?;
    let parsed = config::parse(&text).with_context(|| format!("in {}", path.display()))?;
    Ok(parsed.config)
}

#[derive(Debug, Clone, Copy)]
struct Clock(Instant);

impl Clock {
    fn now(self) -> Now {
        Now {
            mono: Ms::try_from(self.0.elapsed().as_millis()).unwrap_or(Ms::MAX),
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        }
    }

    fn instant(self, t: Ms) -> tokio::time::Instant {
        let ms = u64::try_from(t).unwrap_or(0);
        (self.0 + Duration::from_millis(ms)).into()
    }
}

/// A scope while the daemon runs; same order as the engine's scopes.
#[derive(Debug)]
struct Run {
    spec: ScopeSpec,
    guard: Guard,
    port: Option<Port>,
    /// The own NTP server answered.
    ntp: bool,
    serving: bool,
    /// An error of the port was logged.
    complained: bool,
}

/// The lease file.
#[derive(Debug)]
struct Store {
    path: PathBuf,
    due: Option<Ms>,
    writing: Option<JoinHandle<std::io::Result<()>>>,
    failed: bool,
}

impl Store {
    fn load(path: PathBuf, now: Now) -> (Self, LeaseTable) {
        let table = match fsutil::read_limited(&path, leases::MAX_FILE) {
            Ok(bytes) => match LeaseTable::from_json(&bytes, now) {
                Ok((t, skipped)) => {
                    tracing::info!(leases = t.len(), skipped, "lease file loaded");
                    t
                }
                Err(e) => {
                    tracing::error!(file = %path.display(), error = %e,
                        "lease file is damaged; starting without it");
                    LeaseTable::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => LeaseTable::default(),
            Err(e) => {
                tracing::error!(file = %path.display(), error = %e, "lease file not read");
                LeaseTable::default()
            }
        };
        let store = Self {
            path,
            due: None,
            writing: None,
            failed: false,
        };
        (store, table)
    }

    fn want(&mut self, at: Ms) {
        self.due = Some(self.due.map_or(at, |d| d.min(at)));
    }

    fn start(&mut self, table: &LeaseTable, now: Now) {
        self.due = None;
        let (path, json) = (self.path.clone(), table.to_json(now));
        self.writing = Some(tokio::task::spawn_blocking(move || {
            fsutil::write_atomic(&path, &json, 0o640)
        }));
    }

    fn finished(&mut self, now: Now, result: Result<std::io::Result<()>, tokio::task::JoinError>) {
        self.writing = None;
        match result.map_err(std::io::Error::other).flatten() {
            Ok(()) => self.failed = false,
            Err(e) => {
                if !self.failed {
                    tracing::error!(file = %self.path.display(), error = %e,
                        "leases not saved; trying again every minute");
                }
                self.failed = true;
                self.want(now.mono + FLUSH_RETRY);
            }
        }
    }
}

struct Daemon {
    options: Options,
    clock: Clock,
    started: u64,
    engine: Engine,
    runs: Vec<Run>,
    events: crate::net::Sender,
    next_port: u64,
    ntp_results: mpsc::Sender<(u64, bool)>,
    names: watch::Sender<Arc<DeviceNames>>,
    store: Store,
    reporter: Reporter,
}

impl Daemon {
    /// Takes over new settings. A scope whose network did not change keeps
    /// serving without a new check.
    fn apply(&mut self, settings: Settings) {
        let now = self.clock.now();
        let mut old = std::mem::take(&mut self.runs);
        self.runs = settings
            .scopes
            .iter()
            .map(|spec| {
                let same = old.iter().position(|r| {
                    r.spec.name == spec.name
                        && r.spec.interface == spec.interface
                        && r.spec.subnet == spec.subnet
                });
                match same.map(|i| old.swap_remove(i)) {
                    Some(mut r) => {
                        r.spec = spec.clone();
                        r.guard
                            .set_ignore_others(now, settings.ignore_other_servers);
                        r
                    }
                    None => Run {
                        spec: spec.clone(),
                        guard: Guard::new(settings.ignore_other_servers, now),
                        port: None,
                        ntp: false,
                        serving: false,
                        complained: false,
                    },
                }
            })
            .collect();
        // Close the ports of scopes that are gone before opening new ones.
        drop(old);
        self.engine.reload(settings);
        self.poll_links();
    }

    fn poll_links(&mut self) {
        let now = self.clock.now();
        let ports = match iface::ports(&self.options.sys_net) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "network interfaces not read");
                return;
            }
        };
        let mut taken = HashSet::new();
        for i in 0..self.runs.len() {
            if let Some(r) = self.runs.get_mut(i) {
                let link = iface::resolve(&r.spec, &ports, &mut taken);
                r.guard.on_link(now, link);
            }
            self.settle(i);
        }
    }

    /// Makes sockets and engine follow the guard's decision.
    fn settle(&mut self, i: usize) {
        let now = self.clock.now();
        let Some(r) = self.runs.get_mut(i) else {
            return;
        };
        if r.port.as_ref().map(Port::up) != r.guard.up() {
            // Close first: two sockets cannot share the port.
            r.port = None;
            r.ntp = false;
            if let Some(up) = r.guard.up().cloned() {
                self.next_port += 1;
                match Port::open(self.next_port, up, self.events.clone()) {
                    Ok(p) => {
                        r.port = Some(p);
                        r.complained = false;
                    }
                    Err(e) => fail(r, now, &e),
                }
            }
        }
        if let Some(p) = &mut r.port
            && let Err(e) = p.watch_offers(r.guard.is_checking())
        {
            fail(r, now, &e);
            r.port = None;
        }
        let live = match (r.guard.serving(), &r.port) {
            (Some(authoritative), Some(p)) => Some(Live {
                server_ip: p.up().server_ip,
                authoritative,
                ntp: r.ntp,
            }),
            _ => None,
        };
        if live.is_some() != r.serving {
            r.serving = live.is_some();
            let name = &r.spec.name;
            match (&r.port, live) {
                (Some(p), Some(l)) => tracing::info!(scope = name, interface = p.up().device,
                    address = %l.server_ip, "serving"),
                _ => tracing::info!(scope = name, state = ?r.guard.state(), "not serving"),
            }
        }
        let starts = live.is_some() && self.engine.live(i).is_none();
        self.engine.set_live(i, live);
        if starts {
            self.ask_ntp(i);
        }
    }

    fn on_event(&mut self, port: u64, event: Event) {
        let now = self.clock.now();
        // Late events of a closed port are dropped.
        let Some(i) = self
            .runs
            .iter()
            .position(|r| r.port.as_ref().is_some_and(|p| p.id == port))
        else {
            return;
        };
        match event {
            Event::Client(m) => {
                let out = self.engine.on_message(now, i, &m);
                self.send(out);
            }
            Event::Arp { ip, mac } => {
                let out = self.engine.on_arp(now, i, ip, mac);
                self.send(out);
            }
            Event::Offer(server) => {
                if let Some(r) = self.runs.get_mut(i)
                    && r.guard.up().is_some_and(|u| u.server_ip != server)
                {
                    r.guard.on_offer(server);
                }
            }
            Event::Broken(e) => {
                if let Some(r) = self.runs.get_mut(i) {
                    fail(r, now, &e);
                }
                self.settle(i);
                // Most likely the link went away; say so at once.
                self.poll_links();
            }
        }
    }

    fn send(&mut self, out: Vec<Output>) {
        let now = self.clock.now();
        for o in out {
            let (scope, result) = match o {
                Output::Send {
                    scope,
                    message,
                    to,
                    max,
                } => {
                    let port = self.runs.get(scope).and_then(|r| r.port.as_ref());
                    (scope, port.map(|p| p.reply(&message, to, max)))
                }
                Output::Probe { scope, ip } => {
                    let port = self.runs.get(scope).and_then(|r| r.port.as_ref());
                    (scope, port.map(|p| p.probe(ip)))
                }
                Output::OtherServer { scope, ip } => {
                    tracing::debug!(server = %ip, "a client uses another DHCP server");
                    if let Some(r) = self.runs.get_mut(scope) {
                        r.guard.on_sighting(now);
                    }
                    self.settle(scope);
                    continue;
                }
            };
            if let Some(Err(e)) = result {
                tracing::debug!(scope, error = %e, "packet not sent");
            }
        }
    }

    fn next_timer(&self) -> Option<Ms> {
        let flush = self.store.due.filter(|_| self.store.writing.is_none());
        self.runs
            .iter()
            .filter_map(|r| r.guard.next_timer())
            .chain(self.engine.next_timer())
            .chain(flush)
            .min()
    }

    fn on_timer(&mut self) {
        let now = self.clock.now();
        let out = self.engine.on_timer(now);
        self.send(out);
        for i in 0..self.runs.len() {
            let Some(r) = self
                .runs
                .get_mut(i)
                .filter(|r| r.guard.next_timer().is_some_and(|t| t <= now.mono))
            else {
                continue;
            };
            let discover = r.guard.on_timer(now);
            self.settle(i);
            if let Some(p) = self.runs.get(i).and_then(|r| r.port.as_ref())
                && discover
                && let Err(e) = p.discover()
            {
                tracing::debug!(error = %e, "DISCOVER not sent");
            }
        }
        if self.store.writing.is_none() && self.store.due.is_some_and(|t| t <= now.mono) {
            self.store.start(self.engine.leases(), now);
        }
    }

    /// Asks the own NTP server, if clients of the scope would be sent to it.
    fn ask_ntp(&mut self, i: usize) {
        let serve = self.engine.settings().serve_ntp;
        let Some(r) = self.runs.get_mut(i) else {
            return;
        };
        match &r.port {
            Some(p) if serve && r.spec.ntp_servers.is_empty() => {
                let (id, ip, tx) = (p.id, p.up().server_ip, self.ntp_results.clone());
                tokio::spawn(async move {
                    let ok = ntp::answers(ip).await;
                    let _ = tx.send((id, ok)).await;
                });
            }
            _ if r.ntp => {
                r.ntp = false;
                self.settle(i);
            }
            _ => {}
        }
    }

    fn poll_ntp(&mut self) {
        for i in 0..self.runs.len() {
            self.ask_ntp(i);
        }
    }

    fn on_ntp(&mut self, port: u64, ok: bool) {
        for i in 0..self.runs.len() {
            if let Some(r) = self.runs.get_mut(i)
                && r.port.as_ref().is_some_and(|p| p.id == port)
            {
                r.ntp = ok;
                self.settle(i);
            }
        }
    }

    /// After every step: saves, publishes and reports what changed.
    fn publish(&mut self) {
        let now = self.clock.now();
        match self.engine.take_leases_changed() {
            (true, _) => self.store.want(now.mono + FLUSH_NEW),
            (false, true) => self.store.want(now.mono + FLUSH_RENEWED),
            (false, false) => {}
        }
        if self.engine.take_names_changed() {
            let new = self.engine.names(now);
            self.names.send_if_modified(|old| {
                let changed = **old != new;
                if changed {
                    *old = Arc::new(new);
                }
                changed
            });
        }
    }

    fn report(&mut self) {
        let now = self.clock.now();
        let ignore_others = self.engine.settings().ignore_other_servers;
        let texts: Vec<(String, String)> = self
            .runs
            .iter()
            .map(|r| (r.spec.subnet.to_string(), join(r.guard.others())))
            .collect();
        let scopes: Vec<diag::Scope<'_>> = self
            .runs
            .iter()
            .zip(&texts)
            .enumerate()
            .map(|(i, (r, (subnet, others)))| {
                let pool = self.engine.pool_status(now, i);
                diag::Scope {
                    name: &r.spec.name,
                    interface: &r.spec.interface,
                    subnet,
                    state: r.guard.state(),
                    since: r.guard.since(),
                    others,
                    ignore_others,
                    pool_size: pool.size,
                    pool_full: pool.full,
                }
            })
            .collect();
        self.reporter.update(&scopes, now.unix);
    }

    fn status(&self) -> DhcpStatus {
        let now = self.clock.now();
        DhcpStatus {
            version: VERSION.into(),
            protocol: PROTOCOL_VERSION,
            started: self.started,
            scopes: self
                .runs
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let pool = self.engine.pool_status(now, i);
                    let up = r.port.as_ref().map(Port::up);
                    ScopeStatus {
                        name: r.spec.name.clone(),
                        interface: r.spec.interface.clone(),
                        device: up.map(|u| u.device.clone()),
                        subnet: r.spec.subnet.to_string(),
                        state: r.guard.state(),
                        since: r.guard.since(),
                        server_ip: up.map(|u| u.server_ip),
                        pool_size: pool.size,
                        pool_used: pool.used,
                        fixed_used: pool.fixed_used,
                        pool_full: pool.full,
                        other_servers: r.guard.others().to_vec(),
                        last_check: r.guard.last_check(),
                        ntp: r.ntp || !r.spec.ntp_servers.is_empty(),
                    }
                })
                .collect(),
            unknown_devices: self.engine.unknown_devices().to_vec(),
        }
    }

    fn command(&mut self, cmd: &DhcpCommand) -> DhcpReply {
        let now = self.clock.now();
        match cmd {
            DhcpCommand::Status {} => DhcpReply::Status(self.status()),
            DhcpCommand::Leases {} => DhcpReply::Leases {
                leases: self.engine.lease_list(now),
            },
            // Answered by the control task itself.
            DhcpCommand::WatchNames {} => DhcpReply::Names(self.engine.names(now)),
            DhcpCommand::ForgetLease { ip } => DhcpReply::LeaseForgotten {
                found: self.engine.forget(*ip),
            },
            DhcpCommand::CheckServers {} => {
                for i in 0..self.runs.len() {
                    if let Some(r) = self.runs.get_mut(i) {
                        r.guard.check_now(now);
                    }
                    self.settle(i);
                }
                DhcpReply::CheckStarted
            }
        }
    }
}

fn fail(r: &mut Run, now: Now, e: &std::io::Error) {
    if !r.complained {
        r.complained = true;
        tracing::warn!(scope = r.spec.name, error = %e, "network port failed; trying again");
    }
    r.guard.on_failure(now);
}

fn join(ips: &[Ipv4Addr]) -> String {
    let texts: Vec<String> = ips.iter().map(Ipv4Addr::to_string).collect();
    texts.join(", ")
}

/// Runs until a signal ends it, or a reload finds DHCP turned off.
pub async fn run(options: Options) -> Result<()> {
    let config = load_config(&options.config)?;
    if !config.dhcp.enabled {
        tracing::info!("DHCP is turned off in the config");
        let _ = notify("READY=1");
        return Ok(());
    }
    let clock = Clock(Instant::now());
    let now = clock.now();
    let _ = fsutil::clean_stale_temps(&options.state_dir);
    let (store, table) = Store::load(options.state_dir.join(paths::LEASES_FILE), now);

    let (events, mut event_rx) = mpsc::channel(256);
    let (ntp_results, mut ntp_rx) = mpsc::channel(16);
    let (ask_tx, mut asks) = mpsc::channel::<Ask>(16);
    let (names, names_rx) = watch::channel(Arc::default());
    let access = Access::from_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
    let socket = options.run_dir.join(paths::DHCPD_SOCKET_FILE);
    tokio::spawn(control::serve(
        control::bind(&socket)?,
        access,
        ask_tx,
        names_rx,
    ));

    let mut d = Daemon {
        clock,
        started: now.unix,
        engine: Engine::new(Settings::default(), table),
        runs: Vec::new(),
        events,
        next_port: 0,
        ntp_results,
        names,
        store,
        reporter: Reporter::new(options.run_dir.join(diag::FILE)),
        options,
    };
    d.apply(Settings::from_config(&config));
    d.publish();
    d.report();

    let mut hup = signal(SignalKind::hangup())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let watchdog = watchdog_timeout().map(|t| t / 2);
    let every = |d: Duration| {
        let mut t = tokio::time::interval_at(tokio::time::Instant::now() + d, d);
        t.set_missed_tick_behavior(MissedTickBehavior::Delay);
        t
    };
    let mut watchdog_tick = every(watchdog.unwrap_or(Duration::from_secs(3600)));
    let mut link_tick = every(LINK_POLL);
    let mut sweep_tick = every(SWEEP);
    let mut ntp_tick = every(NTP_POLL);
    let _ = notify("READY=1");
    tracing::info!(version = VERSION, scopes = d.runs.len(), "started");

    loop {
        let timer = d.next_timer().map(|t| clock.instant(t));
        tokio::select! {
            Some((port, event)) = event_rx.recv() => d.on_event(port, event),
            () = async {
                match timer {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => d.on_timer(),
            Some(ask) = asks.recv() => {
                let reply = d.command(&ask.cmd);
                let _ = ask.reply.send(reply);
            }
            result = async {
                match &mut d.store.writing {
                    Some(w) => w.await,
                    None => std::future::pending().await,
                }
            } => d.store.finished(clock.now(), result),
            Some((port, ok)) = ntp_rx.recv() => d.on_ntp(port, ok),
            _ = link_tick.tick() => {
                d.poll_links();
                d.report();
            }
            _ = sweep_tick.tick() => d.engine.sweep(clock.now()),
            _ = ntp_tick.tick() => d.poll_ntp(),
            _ = watchdog_tick.tick(), if watchdog.is_some() => {
                let _ = notify("WATCHDOG=1");
            }
            _ = hup.recv() => {
                let _ = notify("RELOADING=1");
                match load_config(&d.options.config) {
                    Ok(c) if !c.dhcp.enabled => {
                        tracing::info!("DHCP was turned off");
                        break;
                    }
                    Ok(c) => {
                        d.apply(Settings::from_config(&c));
                        d.report();
                        tracing::info!("config reloaded");
                    }
                    Err(e) => tracing::error!("config not reloaded, keeping the old one: {e:#}"),
                }
                let _ = notify("READY=1");
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
        d.publish();
    }

    let _ = notify("STOPPING=1");
    d.runs.clear();
    if let Some(w) = d.store.writing.take() {
        let _ = w.await;
    }
    d.store.start(d.engine.leases(), clock.now());
    match d.store.writing.take() {
        Some(w) => w.await?.context("saving the leases"),
        None => Ok(()),
    }
}

/// The link of an interface for the command line scan.
pub fn link_of(sys_net: &Path, device: &str) -> Result<Up> {
    let port = iface::ports(sys_net)?
        .into_iter()
        .find(|p| p.iface.name == device)
        .with_context(|| format!("no network interface {device:?}"))?;
    anyhow::ensure!(port.carrier, "{device} is not connected");
    Ok(Up {
        device: port.iface.name,
        index: port.iface.index,
        mac: Mac(port.iface.mac.unwrap_or_default()),
        server_ip: Ipv4Addr::UNSPECIFIED,
        carrier_changes: port.carrier_changes,
    })
}
