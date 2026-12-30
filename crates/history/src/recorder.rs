//! Takes queries from the DNS hot path and writes them in batches.
//!
//! [`Recorder::record`] only puts the query into a bounded ring in RAM; a
//! low-priority thread owns the store and writes the ring out every
//! minute or so. A slow card, a full card or a damaged file therefore
//! never delays an answer. When the ring is full the oldest queries that
//! are not being written are dropped and counted.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ruddi_common::config::Profile;
use ruddi_common::dnsconfig::{Prefix, canonical_name, in_zone, unmap};
use ruddi_common::historyconfig::{HistoryConfig, Limits, Privacy};
use ruddi_common::querylog::{
    HistoryHealth, HistoryState, HistoryTail, LoggedQuery, Mac, QueryRecord, QueryStatus,
    ReasonKind,
};

use crate::schema::HIDDEN_NAME;
use crate::{
    HOUR_MS, HistoryError, HistoryReader, HistoryStore, Nearby, Result, Retention, SqliteStore,
    Totals,
};

/// Refused queries of one client that are kept one by one per flush. The
/// rest only count in the hourly totals, so a device gone wild cannot wear
/// out the card.
const RATE_LIMITED_ROWS: u32 = 5;
/// Devices on the network that are remembered.
const MAX_NEARBY: usize = 4096;
/// How often the same one is written, for the sake of the card.
const NEARBY_EVERY: i64 = 3600;
/// Pruning steps per flush, with a pause in between.
const PRUNE_STEPS: usize = 32;
const PRUNE_PAUSE: Duration = Duration::from_millis(20);
/// Wait before another try after the store failed to open.
const REOPEN_AFTER: Duration = Duration::from_secs(60);

/// Settings of the recording side, derived from the config.
struct Policy {
    privacy: Privacy,
    exclude_clients: Vec<Prefix>,
    exclude_domains: Vec<String>,
}

impl Policy {
    fn new(c: &HistoryConfig) -> Self {
        Self {
            privacy: c.privacy,
            exclude_clients: c
                .exclude_clients
                .iter()
                .filter_map(|p| p.parse().ok())
                .collect(),
            exclude_domains: c
                .exclude_domains
                .iter()
                .map(|d| canonical_name(d))
                .collect(),
        }
    }

    fn excludes(&self, q: &QueryRecord) -> bool {
        self.exclude_clients.iter().any(|p| p.contains(q.client))
            || self.exclude_domains.iter().any(|d| in_zone(&q.qname, d))
    }

    /// Removes what the owner does not want kept, before it is kept
    /// anywhere, RAM included.
    fn hide(&self, q: &mut QueryRecord) {
        if !self.privacy.keeps_clients() {
            q.client = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            q.mac = None;
            q.group = None;
        }
        if !self.privacy.keeps_domains() {
            q.qname = HIDDEN_NAME.into();
            if let Some(r) = &mut q.reason {
                r.cname = None;
                // A rule is usually about one name.
                if matches!(
                    r.kind,
                    ReasonKind::Rule | ReasonKind::Regex | ReasonKind::AllowRule
                ) {
                    r.source = None;
                }
            }
        }
    }
}

/// Sizes that follow the resource profile.
#[derive(Debug, Clone, Copy)]
struct Sizes {
    ring: usize,
    cache_kib: u32,
}

impl Sizes {
    fn new(p: Profile) -> Self {
        match p {
            Profile::Lite => Self {
                ring: 2_000,
                cache_kib: 512,
            },
            Profile::Standard => Self {
                ring: 8_000,
                cache_kib: 2_048,
            },
        }
    }
}

struct Ring {
    /// Queries not in the store yet, oldest first.
    pending: VecDeque<Arc<LoggedQuery>>,
    capacity: usize,
    /// How many at the front the writer is storing right now.
    in_flight: usize,
    next_id: u64,
    flushed_id: u64,
    /// The store has told where its ids end.
    ready: bool,
    /// Counts without a row of their own, per hour.
    totals: HashMap<i64, Totals>,
    refused: HashMap<IpAddr, u32>,
    nearby: Vec<Nearby>,
    /// When each of them was last written, by its own time.
    nearby_noted: HashMap<Mac, i64>,
    limits: Limits,
    clear: bool,
    stop: bool,
    flush: bool,
    health: HistoryHealth,
}

struct Shared {
    ring: Mutex<Ring>,
    wake: Condvar,
    policy: RwLock<Arc<Policy>>,
}

impl Shared {
    fn ring(&self) -> MutexGuard<'_, Ring> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn policy(&self) -> Arc<Policy> {
        self.policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Handle for `ruddi-dnsd`. Cheap to share behind an `Arc`.
pub struct Recorder {
    shared: Arc<Shared>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl Recorder {
    /// Starts the writer thread. Never fails and never waits for the file:
    /// whatever is wrong with it shows in [`HistoryHealth`].
    pub fn start(path: &Path, config: &HistoryConfig, profile: Profile) -> Self {
        let sizes = Sizes::new(profile);
        let shared = Arc::new(Shared {
            ring: Mutex::new(Ring {
                pending: VecDeque::new(),
                capacity: sizes.ring,
                in_flight: 0,
                next_id: 1,
                flushed_id: 0,
                ready: false,
                totals: HashMap::new(),
                refused: HashMap::new(),
                nearby: Vec::new(),
                nearby_noted: HashMap::new(),
                limits: config.limits(profile),
                clear: false,
                stop: false,
                flush: false,
                health: HistoryHealth::default(),
            }),
            wake: Condvar::new(),
            policy: RwLock::new(Arc::new(Policy::new(config))),
        });
        let mut writer = Writer {
            shared: Arc::clone(&shared),
            path: path.to_owned(),
            cache_kib: sizes.cache_kib,
            store: None,
            checked: false,
        };
        let thread = std::thread::Builder::new()
            .name("history".into())
            .spawn(move || writer.run());
        let writer = match thread {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::error!(error = %e, "no history: the writer thread did not start");
                let mut ring = shared.ring();
                ring.health.state = HistoryState::MemoryOnly;
                ring.health.error = Some(e.to_string());
                drop(ring);
                None
            }
        };
        Self {
            shared,
            writer: Mutex::new(writer),
        }
    }

    /// Applies changed settings. What is already stored stays, except for
    /// what the new retention no longer covers.
    pub fn configure(&self, config: &HistoryConfig, profile: Profile) {
        *self
            .shared
            .policy
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(Policy::new(config));
        self.shared.ring().limits = config.limits(profile);
        self.shared.wake.notify_one();
    }

    /// Takes one query. Returns at once; never touches the disk.
    pub fn record(&self, mut q: QueryRecord) {
        let policy = self.shared.policy();
        if policy.privacy == Privacy::Off {
            return;
        }
        q.client = unmap(q.client);
        if policy.excludes(&q) {
            return;
        }
        policy.hide(&mut q);
        let mut ring = self.shared.ring();
        let own_row = policy.privacy != Privacy::Totals
            && (q.status != QueryStatus::RateLimited || {
                let n = ring.refused.entry(q.client).or_default();
                *n += 1;
                *n <= RATE_LIMITED_ROWS
            });
        if !own_row {
            let hour = q.time_ms.div_euclid(HOUR_MS);
            ring.totals.entry(hour).or_default().add(q.status, 1);
            return;
        }
        if ring.pending.len() >= ring.capacity {
            let oldest = ring.in_flight;
            if ring.pending.remove(oldest).is_none() {
                // Everything is being written; this one is lost instead.
                ring.health.dropped += 1;
                return;
            }
            ring.health.dropped += 1;
        }
        let id = ring.next_id;
        ring.next_id += 1;
        ring.pending
            .push_back(Arc::new(LoggedQuery { id, record: q }));
        if ring.pending.len() * 2 == ring.capacity {
            drop(ring);
            self.shared.wake.notify_one();
        }
    }

    /// Remembers devices on the network, asking or not. Each one is written
    /// about once an hour, together with the next queries.
    pub fn note_nearby(&self, devices: impl IntoIterator<Item = Nearby>) {
        let policy = self.shared.policy();
        if !policy.privacy.keeps_clients() {
            return;
        }
        let mut ring = self.shared.ring();
        for d in devices {
            let last = ring.nearby_noted.get(&d.mac).copied();
            // A clock that was wrong for a while must not stop this.
            if last.is_some_and(|t| (0..NEARBY_EVERY).contains(&d.last_seen.saturating_sub(t)))
                || (last.is_none() && ring.nearby_noted.len() >= MAX_NEARBY)
                || ring.nearby.len() >= MAX_NEARBY
                || policy.exclude_clients.iter().any(|p| p.contains(d.addr))
            {
                continue;
            }
            ring.nearby_noted.insert(d.mac, d.last_seen);
            ring.nearby.push(d);
        }
    }

    /// Queries after id `after` that are not in the file yet.
    pub fn tail(&self, after: u64, limit: usize) -> HistoryTail {
        let ring = self.shared.ring();
        let mut tail = HistoryTail {
            flushed_id: ring.flushed_id,
            health: ring.health.clone(),
            ..HistoryTail::default()
        };
        if ring.ready || ring.health.state == HistoryState::MemoryOnly {
            let mut it = ring.pending.iter().filter(|q| q.id > after);
            tail.queries = it.by_ref().take(limit).map(|q| (**q).clone()).collect();
            tail.more = it.next().is_some();
            tail.last_id = ring.next_id - 1;
        }
        tail
    }

    pub fn health(&self) -> HistoryHealth {
        self.shared.ring().health.clone()
    }

    /// Deletes the whole history, in RAM now and on disk shortly after.
    pub fn clear(&self) {
        let mut ring = self.shared.ring();
        let keep = ring.in_flight;
        ring.pending.truncate(keep);
        ring.totals.clear();
        ring.nearby.clear();
        ring.nearby_noted.clear();
        ring.clear = true;
        drop(ring);
        self.shared.wake.notify_one();
    }

    /// Writes the ring out soon, without waiting for it.
    pub fn flush(&self) {
        self.shared.ring().flush = true;
        self.shared.wake.notify_one();
    }

    /// Stores what is left and closes the file. Call at a clean stop.
    pub fn shutdown(&self) {
        self.shared.ring().stop = true;
        self.shared.wake.notify_one();
        let t = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = t
            && t.join().is_err()
        {
            tracing::error!("the history writer failed");
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// The thread that owns the store.
struct Writer {
    shared: Arc<Shared>,
    path: PathBuf,
    cache_kib: u32,
    store: Option<SqliteStore>,
    /// The integrity check after an unclean stop is done or not needed.
    checked: bool,
}

/// What the writer picked up in one round.
struct Work {
    batch: Vec<Arc<LoggedQuery>>,
    totals: HashMap<i64, Totals>,
    nearby: Vec<Nearby>,
    limits: Limits,
    clear: bool,
    stop: bool,
}

impl Writer {
    fn run(&mut self) {
        // DNS first: on a one-core board this thread only gets what is left.
        if let Err(e) = rustix::process::setpriority_process(Some(rustix::thread::gettid()), 10) {
            tracing::debug!(error = %e, "history writer keeps its priority");
        }
        self.open();
        loop {
            self.wait();
            if self.store.is_none() {
                self.open();
            }
            let work = self.take();
            let stop = work.stop;
            if let Err(e) = self.store_round(&work) {
                self.failed(work, e);
            }
            if stop {
                break;
            }
        }
        if let Some(s) = self.store.take()
            && let Err(e) = s.close()
        {
            tracing::warn!(error = %e, "history file not closed cleanly");
        }
    }

    /// Sleeps until the next flush is due or something needs attention.
    fn wait(&self) {
        let started = Instant::now();
        let mut ring = self.shared.ring();
        loop {
            let every = if self.store.is_some() {
                Duration::from_secs(u64::from(ring.limits.flush_secs))
            } else {
                REOPEN_AFTER
            };
            let half_full = self.store.is_some() && ring.pending.len() * 2 >= ring.capacity;
            if ring.stop || ring.clear || ring.flush || half_full {
                ring.flush = false;
                return;
            }
            let Some(left) = every.checked_sub(started.elapsed()) else {
                return;
            };
            ring = self
                .shared
                .wake
                .wait_timeout(ring, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn open(&mut self) {
        let now = ruddi_common::unix_now();
        match SqliteStore::open(&self.path, self.cache_kib, now) {
            Ok((mut store, report)) => {
                let last = store.last_id().unwrap_or(0);
                self.checked = !report.unclean;
                self.store = Some(store);
                let mut ring = self.shared.ring();
                if !ring.ready {
                    // Queries that came in before the file was open.
                    for q in &mut ring.pending {
                        Arc::make_mut(q).id += last;
                    }
                    ring.next_id += last;
                    ring.flushed_id = last;
                    ring.ready = true;
                }
                ring.health.state = HistoryState::Ok;
                ring.health.error = None;
                if report.set_aside.is_some() {
                    ring.health.set_aside = report.set_aside;
                }
            }
            Err(e) => self.broken(&e),
        }
    }

    fn broken(&mut self, e: &HistoryError) {
        self.store = None;
        let text = e.to_string();
        let mut ring = self.shared.ring();
        if ring.health.error.as_ref() != Some(&text) {
            tracing::warn!(error = %text, "history is kept in RAM only");
        }
        ring.health.state = HistoryState::MemoryOnly;
        ring.health.error = Some(text);
    }

    /// Queries stay visible in the ring until they are in the file.
    fn take(&self) -> Work {
        let mut ring = self.shared.ring();
        let batch: Vec<_> = if self.store.is_some() && !ring.clear {
            ring.pending.iter().cloned().collect()
        } else {
            Vec::new()
        };
        ring.in_flight = batch.len();
        ring.refused.clear();
        Work {
            batch,
            totals: std::mem::take(&mut ring.totals),
            nearby: if self.store.is_some() {
                std::mem::take(&mut ring.nearby)
            } else {
                Vec::new()
            },
            limits: ring.limits,
            clear: std::mem::take(&mut ring.clear),
            stop: ring.stop,
        }
    }

    fn store_round(&mut self, work: &Work) -> Result<()> {
        let off = self.shared.policy().privacy == Privacy::Off;
        let Some(store) = &mut self.store else {
            return Ok(());
        };
        if work.clear {
            store.clear()?;
            self.checked = true;
        }
        // Not at a stop: that has to be quick. The next start does it.
        if !self.checked && !work.stop {
            let t = Instant::now();
            store.quick_check()?;
            self.checked = true;
            tracing::info!(took = ?t.elapsed(), "history file checked after an unclean stop");
        }
        let batch: Vec<&LoggedQuery> = work.batch.iter().map(|q| &**q).collect();
        store.append_batch(&batch)?;
        if let Some(last) = batch.last() {
            let mut ring = self.shared.ring();
            let n = std::mem::take(&mut ring.in_flight);
            ring.pending.drain(..n);
            ring.flushed_id = last.id;
        }
        for (hour, t) in &work.totals {
            store.append_totals(*hour, t)?;
        }
        if !work.nearby.is_empty() {
            store.note_nearby(&work.nearby)?;
        }
        if !work.stop {
            for _ in 0..PRUNE_STEPS {
                let keep = Retention {
                    query_days: work.limits.query_days,
                    stats_days: work.limits.stats_days,
                    max_bytes: room(&self.path, store.size()?, work.limits.max_bytes),
                };
                if !store.prune(keep, unix_ms())? {
                    break;
                }
                std::thread::sleep(PRUNE_PAUSE);
            }
        }
        store.checkpoint(false)?;
        let bytes = store.size()?;
        let mut ring = self.shared.ring();
        ring.health.bytes = bytes;
        ring.health.state = if off {
            HistoryState::Off
        } else {
            HistoryState::Ok
        };
        ring.health.error = None;
        Ok(())
    }

    fn failed(&mut self, work: Work, e: HistoryError) {
        {
            let mut ring = self.shared.ring();
            ring.in_flight = 0;
            // The devices come again.
            ring.nearby_noted.clear();
            // Counts go back; queries never left the ring.
            for (hour, t) in work.totals {
                ring.totals.entry(hour).or_default().merge(&t);
            }
            ring.clear |= work.clear;
        }
        let damaged = matches!(e, HistoryError::Damaged(_));
        if damaged && let Some(store) = self.store.take() {
            tracing::warn!(error = %e, "history file is damaged; starting a new one");
            match store.replace(&e, ruddi_common::unix_now()) {
                Ok((store, aside)) => {
                    self.store = Some(store);
                    self.checked = true;
                    let mut ring = self.shared.ring();
                    ring.health.set_aside = Some(aside);
                    // Store what is waiting right away.
                    ring.flush = true;
                }
                Err(e) => self.broken(&e),
            }
        } else {
            self.broken(&e);
        }
    }
}

/// Size limit for the file: the configured one, or less when the partition
/// runs full. Settings must always find room to be written.
fn room(path: &Path, size: u64, max: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    let Some(fs) = path.parent().and_then(|d| rustix::fs::statvfs(d).ok()) else {
        return max;
    };
    let total = fs.f_blocks.saturating_mul(fs.f_frsize);
    let free = fs.f_bavail.saturating_mul(fs.f_frsize);
    let reserve = (total / 20).clamp(8 * MIB, 64 * MIB);
    max.min((size + free).saturating_sub(reserve))
}
