//! Query history and statistics (plan sections 6 to 6.2).
//!
//! History is **disposable**: nothing needed to boot, apply settings or
//! answer DNS reads or writes it. A file that is damaged or written by a
//! newer release is set aside and a fresh one is started.
//!
//! * [`HistoryStore`] and [`HistoryReader`] are all the rest of the code
//!   sees; the SQL stays in this crate.
//! * [`SqliteStore`] is the one writer (inside `ruddi-dnsd`),
//!   [`SqliteReader`] opens the same file read-only (inside `ruddi-apid`,
//!   under another user).
//! * [`Recorder`] takes queries from the DNS hot path without ever waiting
//!   for the disk.
//!
//! See `docs/history.md` for the file layout and the numbers behind the
//! defaults.

mod reader;
mod recorder;
mod schema;
mod store;

use std::net::IpAddr;
use std::time::Duration;

use ruddi_common::querylog::{LoggedQuery, Mac, QueryStatus, ReasonKind};

pub use reader::SqliteReader;
pub use recorder::Recorder;
pub use store::{OpenReport, SqliteStore};

/// Milliseconds per hour, the resolution of the statistics.
pub const HOUR_MS: i64 = 3_600_000;
/// Hours per day; days are UTC days.
pub const DAY_HOURS: i64 = 24;

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    /// The file is damaged or not a history file.
    #[error("history file is damaged: {0}")]
    Damaged(String),
    /// Written by a newer release.
    #[error("history file has format {found}, this release reads {known}")]
    Newer { found: i64, known: i64 },
    /// There is no history file yet.
    #[error("no history file")]
    Missing,
    /// The card is full.
    #[error("no space left for history")]
    Full,
    #[error("history: {0}")]
    Sqlite(rusqlite::Error),
    #[error("history: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for HistoryError {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                HistoryError::Damaged(e.to_string())
            }
            Some(ErrorCode::DiskFull) => HistoryError::Full,
            _ => HistoryError::Sqlite(e),
        }
    }
}

pub type Result<T, E = HistoryError> = std::result::Result<T, E>;

/// Which queries a page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusFilter {
    #[default]
    All,
    Allowed,
    /// Blocked and rate limited.
    Blocked,
}

impl StatusFilter {
    pub fn matches(self, s: QueryStatus) -> bool {
        match self {
            StatusFilter::All => true,
            StatusFilter::Allowed => !s.is_blocked(),
            StatusFilter::Blocked => s.is_blocked(),
        }
    }
}

/// Reasons that name a list.
const LIST_KINDS: [ReasonKind; 2] = [ReasonKind::List, ReasonKind::AllowList];

/// A typed filter: it never becomes SQL text, only bound parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryFilter {
    /// Any of these addresses. `None`: every client.
    pub clients: Option<Vec<IpAddr>>,
    /// Part of the queried name, any case.
    pub domain: Option<String>,
    pub status: StatusFilter,
    pub qtype: Option<u16>,
    /// Decided by this list, which blocked it or let it through.
    pub list: Option<String>,
    /// Only queries with a higher id.
    pub after: u64,
    /// Unix milliseconds: not before `from`, and before `to`.
    pub from: Option<i64>,
    pub to: Option<i64>,
}

impl QueryFilter {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn has_time(&self, ms: i64) -> bool {
        self.from.is_none_or(|t| ms >= t) && self.to.is_none_or(|t| ms < t)
    }

    /// The same test the store applies, for queries still in RAM.
    pub fn matches(&self, q: &LoggedQuery) -> bool {
        let (id, q) = (q.id, &q.record);
        let reason = q.reason.as_ref();
        let list = reason.filter(|r| LIST_KINDS.contains(&r.kind));
        let list = list.and_then(|r| r.source.as_ref());
        id > self.after
            && self.status.matches(q.status)
            && self.has_time(q.time_ms)
            && (self.list.is_none() || self.list.as_ref() == list)
            && self.qtype.is_none_or(|t| t == q.qtype)
            && self.clients.as_ref().is_none_or(|c| c.contains(&q.client))
            && self
                .domain
                .as_ref()
                .is_none_or(|d| q.qname.contains(&d.to_ascii_lowercase()))
    }
}

/// One page of the query log, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    pub queries: Vec<LoggedQuery>,
    /// Pass as `before` to go on; `None` at the end of the log. A page can
    /// be short, or empty, and still have a next one: the time budget ran
    /// out while looking for matches.
    pub next: Option<u64>,
}

/// Counts for one hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    pub forwarded: u64,
    pub cached: u64,
    pub local: u64,
    pub blocked: u64,
    pub rate_limited: u64,
}

impl Totals {
    pub fn add(&mut self, status: QueryStatus, n: u64) {
        *match status {
            QueryStatus::Forwarded => &mut self.forwarded,
            QueryStatus::Cached => &mut self.cached,
            QueryStatus::Local => &mut self.local,
            QueryStatus::Blocked => &mut self.blocked,
            QueryStatus::RateLimited => &mut self.rate_limited,
        } += n;
    }

    pub fn merge(&mut self, o: &Totals) {
        self.forwarded += o.forwarded;
        self.cached += o.cached;
        self.local += o.local;
        self.blocked += o.blocked;
        self.rate_limited += o.rate_limited;
    }

    pub fn all(&self) -> u64 {
        self.forwarded + self.cached + self.local + self.blocked + self.rate_limited
    }

    /// Blocked and rate limited.
    pub fn stopped(&self) -> u64 {
        self.blocked + self.rate_limited
    }
}

/// Totals of the hour that starts at `hour * 3600` unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HourTotals {
    pub hour: i64,
    pub totals: Totals,
}

/// What a top list ranks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopKind {
    /// Names, by queries that were answered.
    AllowedNames,
    /// Names, by blocked queries.
    BlockedNames,
    /// Clients, by all queries.
    Clients,
}

/// Count for one name, client or reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Count {
    pub total: u64,
    pub blocked: u64,
}

/// A client address seen in the history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSeen {
    pub addr: IpAddr,
    pub mac: Option<Mac>,
    /// Host name last learned for the device.
    pub hostname: Option<String>,
    /// Unix seconds.
    pub first_seen: i64,
    pub last_seen: i64,
    /// Queries since the requested hour.
    pub count: Count,
}

/// A device on the network, whether it asks for names or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nearby {
    pub addr: IpAddr,
    pub mac: Mac,
    /// From DHCP. `None`: not known now, an older name stays.
    pub hostname: Option<String>,
    /// Unix seconds.
    pub last_seen: i64,
}

/// Reading side. Every call is one short read transaction.
pub trait HistoryReader {
    /// The highest query id in the store, 0 when empty.
    fn last_id(&mut self) -> Result<u64>;
    /// Queries older than `before` (`None`: from the newest), newest first.
    /// Stops at `limit` matches or when `budget` is used up.
    fn query_page(
        &mut self,
        filter: &QueryFilter,
        before: Option<u64>,
        limit: usize,
        budget: Duration,
    ) -> Result<Page>;
    /// Hourly totals from hour `from` on, oldest first; hours without
    /// queries are left out.
    fn rollup(&mut self, from: i64) -> Result<Vec<HourTotals>>;
    /// The top `limit` names or clients since hour `from`.
    fn top_n(&mut self, kind: TopKind, from: i64, limit: usize) -> Result<Vec<(String, u64)>>;
    /// Every client seen since hour `from`, with its counts, which are 0
    /// for a device that was only near.
    fn clients(&mut self, from: i64) -> Result<Vec<ClientSeen>>;
    /// Queries decided by each list or rule since hour `from`:
    /// `(kind, source, count)`.
    fn reasons(
        &mut self,
        from: i64,
    ) -> Result<Vec<(ruddi_common::querylog::ReasonKind, String, u64)>>;
}

/// How long and how much to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub query_days: u16,
    pub stats_days: u16,
    pub max_bytes: u64,
}

/// Writing side; there is exactly one writer.
pub trait HistoryStore: HistoryReader {
    /// Stores a batch and its statistics in one transaction. Ids must grow.
    fn append_batch(&mut self, batch: &[&LoggedQuery]) -> Result<()>;
    /// Adds hourly totals without names or clients.
    fn append_totals(&mut self, hour: i64, totals: &Totals) -> Result<()>;
    /// Remembers devices as clients, without a query.
    fn note_nearby(&mut self, devices: &[Nearby]) -> Result<()>;
    /// Deletes one bounded piece of what `keep` no longer covers. Returns
    /// `true` when there is more to delete.
    fn prune(&mut self, keep: Retention, now_ms: i64) -> Result<bool>;
    /// Moves the write-ahead log into the file when it has grown.
    fn checkpoint(&mut self, force: bool) -> Result<()>;
    /// Deletes everything.
    fn clear(&mut self) -> Result<()>;
    /// Bytes used on disk.
    fn size(&mut self) -> Result<u64>;
}
