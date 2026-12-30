//! Queries over the history file, shared by the writer and the read-only
//! reader. All SQL here is fixed text with bound parameters.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ruddi_common::querylog::{LoggedQuery, QueryRecord, Reason, ReasonKind};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::schema::{self, HIDDEN_CLIENT, HIDDEN_NAME, label};
use crate::{
    ClientSeen, Count, DAY_HOURS, HOUR_MS, HistoryError, HistoryReader, HourTotals, LIST_KINDS,
    Page, QueryFilter, Result, StatusFilter, TopKind, Totals,
};

/// How many scanned rows pass between two looks at the clock.
const BUDGET_ROWS: u32 = 512;

/// A set of row numbers. They are small and dense, so a bit per number is
/// far smaller than a hash set when a search matches half of all names.
#[derive(Debug, Default)]
struct IdSet {
    words: Vec<u64>,
    len: usize,
}

impl IdSet {
    fn insert(&mut self, id: i64) {
        let Ok(id) = usize::try_from(id) else { return };
        let (word, bit) = (id / 64, 1u64 << (id % 64));
        if self.words.len() <= word {
            self.words.resize(word + 1, 0);
        }
        if let Some(w) = self.words.get_mut(word)
            && *w & bit == 0
        {
            *w |= bit;
            self.len += 1;
        }
    }

    fn contains(&self, id: i64) -> bool {
        usize::try_from(id)
            .ok()
            .and_then(|id| self.words.get(id / 64).map(|w| w & (1 << (id % 64)) != 0))
            .unwrap_or(false)
    }
}

/// The numbers a filter stands for in this file.
struct Resolved {
    clients: Option<IdSet>,
    names: Option<IdSet>,
    /// Labels of the reasons.
    reasons: Option<IdSet>,
    status: StatusFilter,
    qtype: Option<i64>,
    after: i64,
    /// First and last millisecond.
    time: (i64, i64),
}

impl Resolved {
    fn new(conn: &Connection, f: &QueryFilter) -> Result<Self> {
        let clients = match &f.clients {
            None => None,
            Some(list) => {
                let mut set = IdSet::default();
                let mut st = conn.prepare_cached("SELECT id FROM clients WHERE addr = ?1")?;
                for a in list {
                    if let Some(id) = st.query_row([a.to_string()], |r| r.get(0)).optional()? {
                        set.insert(id);
                    }
                }
                Some(set)
            }
        };
        let names = match f.domain.as_deref().filter(|d| !d.is_empty()) {
            None => None,
            Some(part) => {
                let mut set = IdSet::default();
                let mut st = conn.prepare_cached(
                    "SELECT id FROM names WHERE instr(name, ?1) > 0 AND name <> ?2",
                )?;
                let mut rows = st.query(params![part.to_ascii_lowercase(), HIDDEN_NAME])?;
                while let Some(r) = rows.next()? {
                    set.insert(r.get(0)?);
                }
                Some(set)
            }
        };
        let reasons = match &f.list {
            None => None,
            Some(list) => {
                let mut set = IdSet::default();
                let mut st =
                    conn.prepare_cached("SELECT id FROM labels WHERE kind = ?1 AND text = ?2")?;
                for kind in LIST_KINDS {
                    let kind = label::REASON + schema::reason_code(kind);
                    let id = st.query_row(params![kind, list], |r| r.get(0)).optional()?;
                    if let Some(id) = id {
                        set.insert(id);
                    }
                }
                Some(set)
            }
        };
        Ok(Self {
            clients,
            names,
            reasons,
            status: f.status,
            qtype: f.qtype.map(i64::from),
            after: sql_id(f.after),
            time: (
                f.from.unwrap_or(i64::MIN),
                f.to.map_or(i64::MAX, |t| t.saturating_sub(1)),
            ),
        })
    }

    fn matches_nothing(&self) -> bool {
        [&self.clients, &self.names, &self.reasons]
            .into_iter()
            .flatten()
            .any(|s| s.len == 0)
    }

    /// Whether the hour can contain a match, from the hourly tables.
    fn hour_may_match(&self, conn: &Connection, hour: i64) -> Result<bool> {
        for (set, sql) in [
            (
                &self.clients,
                "SELECT item, total, blocked FROM client_hours WHERE hour = ?1",
            ),
            (
                &self.names,
                "SELECT item, total, blocked FROM name_hours WHERE hour = ?1",
            ),
            (
                &self.reasons,
                "SELECT item, total, blocked FROM reason_hours WHERE hour = ?1",
            ),
        ] {
            let Some(set) = set else { continue };
            let mut st = conn.prepare_cached(sql)?;
            let mut rows = st.query([hour])?;
            let mut found = false;
            while let Some(r) = rows.next()? {
                let (item, total, blocked): (i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
                if set.contains(item)
                    && match self.status {
                        StatusFilter::All => true,
                        StatusFilter::Allowed => total > blocked,
                        StatusFilter::Blocked => blocked > 0,
                    }
                {
                    found = true;
                    break;
                }
            }
            if !found {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn matches(&self, r: &rusqlite::Row<'_>) -> Result<bool> {
        let (time, client, name): (i64, i64, i64) = (r.get(1)?, r.get(2)?, r.get(3)?);
        let (qtype, status): (i64, i64) = (r.get(4)?, r.get(5)?);
        let reason: Option<i64> = r.get(11)?;
        Ok(self.status.matches(schema::status(status))
            && (self.time.0..=self.time.1).contains(&time)
            && self.qtype.is_none_or(|t| t == qtype)
            && self.clients.as_ref().is_none_or(|s| s.contains(client))
            && self.names.as_ref().is_none_or(|s| s.contains(name))
            && self
                .reasons
                .as_ref()
                .is_none_or(|s| reason.is_some_and(|r| s.contains(r))))
    }
}

/// Texts already looked up for this page.
#[derive(Default)]
struct Texts {
    names: HashMap<i64, String>,
    labels: HashMap<i64, (i64, String)>,
    clients: HashMap<i64, IpAddr>,
}

impl Texts {
    fn name(&mut self, conn: &Connection, id: i64) -> Result<String> {
        if let Some(n) = self.names.get(&id) {
            return Ok(n.clone());
        }
        let n: String = conn
            .prepare_cached("SELECT name FROM names WHERE id = ?1")?
            .query_row([id], |r| r.get(0))
            .optional()?
            .unwrap_or_default();
        self.names.insert(id, n.clone());
        Ok(n)
    }

    fn label(&mut self, conn: &Connection, id: Option<i64>) -> Result<Option<(i64, String)>> {
        let Some(id) = id else { return Ok(None) };
        if let Some(l) = self.labels.get(&id) {
            return Ok(Some(l.clone()));
        }
        let l: Option<(i64, String)> = conn
            .prepare_cached("SELECT kind, text FROM labels WHERE id = ?1")?
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some(l) = &l {
            self.labels.insert(id, l.clone());
        }
        Ok(l)
    }

    fn client(&mut self, conn: &Connection, id: i64) -> Result<IpAddr> {
        if let Some(a) = self.clients.get(&id) {
            return Ok(*a);
        }
        let text: Option<String> = conn
            .prepare_cached("SELECT addr FROM clients WHERE id = ?1")?
            .query_row([id], |r| r.get(0))
            .optional()?;
        let a = parse_addr(text.as_deref());
        self.clients.insert(id, a);
        Ok(a)
    }
}

fn parse_addr(s: Option<&str>) -> IpAddr {
    s.and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Counters come from our own sums, but the file may be damaged.
fn count(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// SQL numbers from ids and back; ids stay far below `i64::MAX`.
pub(crate) fn sql_id(id: u64) -> i64 {
    i64::try_from(id).unwrap_or(i64::MAX)
}

/// The reading half, over any open connection.
pub(crate) struct Core<'a>(pub(crate) &'a Connection);

impl Core<'_> {
    pub(crate) fn last_id(&self) -> Result<u64> {
        let id: Option<i64> = self
            .0
            .prepare_cached("SELECT last_id FROM segments ORDER BY first_id DESC LIMIT 1")?
            .query_row([], |r| r.get(0))
            .optional()?;
        Ok(count(id.unwrap_or(0)))
    }

    /// Walks the log backwards, one segment (one hour) at a time. Segments
    /// that cannot match are skipped using the hourly tables.
    pub(crate) fn query_page(
        &self,
        filter: &QueryFilter,
        before: Option<u64>,
        limit: usize,
        budget: Duration,
    ) -> Result<Page> {
        let conn = self.0;
        let started = Instant::now();
        let filter = Resolved::new(conn, filter)?;
        let mut page = Page::default();
        if limit == 0 || filter.matches_nothing() {
            return Ok(page);
        }
        let mut texts = Texts::default();
        let mut before = before.map_or(i64::MAX, sql_id);
        let mut scanned = 0u32;
        let mut segment = conn.prepare_cached(
            // The clock may have been corrected, so an hour can come again.
            "SELECT first_id, last_id, hour FROM segments
             WHERE first_id < ?1 AND last_id > ?4 AND hour BETWEEN ?2 AND ?3
             ORDER BY first_id DESC LIMIT 1",
        )?;
        let hours = (
            filter.time.0.div_euclid(HOUR_MS),
            filter.time.1.div_euclid(HOUR_MS),
        );
        let mut scan = conn.prepare_cached(
            "SELECT id, time, client, name, qtype, status, rcode, dnssec, latency, upstream,
                    grp, reason, cname
             FROM queries WHERE id < ?1 AND id >= ?2 ORDER BY id DESC",
        )?;
        loop {
            let Some((first, last, hour)) = segment
                .query_row([before, hours.0, hours.1, filter.after], |r| {
                    Ok((r.get(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                })
                .optional()?
            else {
                return Ok(page);
            };
            if !filter.hour_may_match(conn, hour)? {
                before = first;
                if started.elapsed() >= budget {
                    page.next = Some(count(before));
                    return Ok(page);
                }
                continue;
            }
            // Hours that were left out may lie in between.
            let mut rows = scan.query([
                before.min(last.saturating_add(1)),
                first.max(filter.after.saturating_add(1)),
            ])?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                scanned += 1;
                if filter.matches(r)? {
                    page.queries.push(LoggedQuery {
                        id: count(id),
                        record: record(conn, &mut texts, r)?,
                    });
                }
                if page.queries.len() >= limit
                    || (scanned.is_multiple_of(BUDGET_ROWS) && started.elapsed() >= budget)
                {
                    page.next = Some(count(id));
                    break;
                }
            }
            drop(rows);
            if let Some(next) = page.next {
                // Nothing older: this was the end.
                let more: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM segments
                         WHERE first_id < ?1 AND last_id > ?4 AND hour BETWEEN ?2 AND ?3)",
                    )?
                    .query_row([sql_id(next), hours.0, hours.1, filter.after], |r| r.get(0))?;
                if !more {
                    page.next = None;
                }
                return Ok(page);
            }
            before = first;
        }
    }

    pub(crate) fn rollup(&self, from: i64) -> Result<Vec<HourTotals>> {
        let mut st = self.0.prepare_cached(
            "SELECT hour, forwarded, cached, local, blocked, rate_limited FROM hours
             WHERE hour >= ?1 ORDER BY hour",
        )?;
        let rows = st.query_map([from], |r| {
            Ok(HourTotals {
                hour: r.get(0)?,
                totals: Totals {
                    forwarded: count(r.get(1)?),
                    cached: count(r.get(2)?),
                    local: count(r.get(3)?),
                    blocked: count(r.get(4)?),
                    rate_limited: count(r.get(5)?),
                },
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Splits "since hour `from`" into whole days served from the daily
    /// tables and the rest served from the hourly ones: `(first_day,
    /// first_hour)`, days before `first_hour / 24` come from the daily
    /// tables.
    fn split(&self, from: i64) -> Result<(i64, i64)> {
        let oldest: Option<i64> = self
            .0
            .prepare_cached("SELECT min(hour) FROM name_hours")?
            .query_row([], |r| r.get(0))?;
        let days_from = from.div_euclid(DAY_HOURS) + i64::from(from.rem_euclid(DAY_HOURS) != 0);
        // Hourly rows are pruned in whole days, so the oldest day is whole.
        let hours_from = match oldest {
            Some(h) if h > from => h.div_euclid(DAY_HOURS) * DAY_HOURS,
            Some(_) => from,
            None => i64::MAX,
        };
        Ok((days_from, hours_from.max(from)))
    }

    pub(crate) fn top_n(
        &self,
        kind: TopKind,
        from: i64,
        limit: usize,
    ) -> Result<Vec<(String, u64)>> {
        let (days_from, hours_from) = self.split(from)?;
        let sql = match kind {
            TopKind::AllowedNames => {
                "SELECT n.name, s.v FROM (
                   SELECT item, sum(v) AS v FROM (
                     SELECT item, total - blocked AS v FROM name_hours WHERE hour >= ?1
                     UNION ALL
                     SELECT item, total - blocked FROM name_days WHERE day >= ?2 AND day < ?3
                   ) GROUP BY item HAVING sum(v) > 0
                 ) s JOIN names n ON n.id = s.item WHERE n.name <> ?4
                 ORDER BY s.v DESC, n.name LIMIT ?5"
            }
            TopKind::BlockedNames => {
                "SELECT n.name, s.v FROM (
                   SELECT item, sum(v) AS v FROM (
                     SELECT item, blocked AS v FROM name_hours WHERE hour >= ?1 AND blocked > 0
                     UNION ALL
                     SELECT item, blocked FROM name_days
                       WHERE day >= ?2 AND day < ?3 AND blocked > 0
                   ) GROUP BY item
                 ) s JOIN names n ON n.id = s.item WHERE n.name <> ?4
                 ORDER BY s.v DESC, n.name LIMIT ?5"
            }
            TopKind::Clients => {
                "SELECT c.addr, s.v FROM (
                   SELECT item, sum(v) AS v FROM (
                     SELECT item, total AS v FROM client_hours WHERE hour >= ?1
                     UNION ALL
                     SELECT item, total FROM client_days WHERE day >= ?2 AND day < ?3
                   ) GROUP BY item
                 ) s JOIN clients c ON c.id = s.item WHERE c.addr <> ?4
                 ORDER BY s.v DESC, c.addr LIMIT ?5"
            }
        };
        let hidden = match kind {
            TopKind::Clients => HIDDEN_CLIENT,
            _ => HIDDEN_NAME,
        };
        let mut st = self.0.prepare_cached(sql)?;
        let rows = st.query_map(
            params![
                hours_from,
                days_from,
                hours_from.div_euclid(DAY_HOURS),
                hidden,
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |r| Ok((r.get(0)?, count(r.get(1)?))),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn clients(&self, from: i64) -> Result<Vec<ClientSeen>> {
        let (days_from, hours_from) = self.split(from)?;
        let mut st = self.0.prepare_cached(
            "SELECT c.addr, c.mac, d.hostname, c.first_seen, c.last_seen,
                    coalesce(s.t, 0), coalesce(s.b, 0)
             FROM clients c
             LEFT JOIN devices d ON d.mac = c.mac
             LEFT JOIN (
               SELECT item, sum(total) AS t, sum(blocked) AS b FROM (
                 SELECT item, total, blocked FROM client_hours WHERE hour >= ?1
                 UNION ALL
                 SELECT item, total, blocked FROM client_days WHERE day >= ?2 AND day < ?3
               ) GROUP BY item
             ) s ON s.item = c.id
             WHERE c.last_seen >= ?4 AND c.addr <> ?5
             ORDER BY c.last_seen DESC, c.addr",
        )?;
        let rows = st.query_map(
            params![
                hours_from,
                days_from,
                hours_from.div_euclid(DAY_HOURS),
                from.saturating_mul(3600),
                HIDDEN_CLIENT
            ],
            |r| {
                Ok(ClientSeen {
                    addr: parse_addr(r.get_ref(0)?.as_str().ok()),
                    mac: r.get_ref(1)?.as_str_or_null()?.and_then(|m| m.parse().ok()),
                    hostname: r.get(2)?,
                    first_seen: r.get(3)?,
                    last_seen: r.get(4)?,
                    count: Count {
                        total: count(r.get(5)?),
                        blocked: count(r.get(6)?),
                    },
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn reasons(&self, from: i64) -> Result<Vec<(ReasonKind, String, u64)>> {
        let (days_from, hours_from) = self.split(from)?;
        let mut st = self.0.prepare_cached(
            "SELECT l.kind, l.text, sum(s.total) FROM (
               SELECT item, total FROM reason_hours WHERE hour >= ?1
               UNION ALL
               SELECT item, total FROM reason_days WHERE day >= ?2 AND day < ?3
             ) s JOIN labels l ON l.id = s.item
             GROUP BY l.id ORDER BY 3 DESC, 1, 2",
        )?;
        let rows = st.query_map(
            params![hours_from, days_from, hours_from.div_euclid(DAY_HOURS)],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    count(r.get(2)?),
                ))
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            let (kind, text, n) = r?;
            if let Some(k) = schema::reason(kind - label::REASON) {
                out.push((k, text, n));
            }
        }
        Ok(out)
    }
}

/// Builds one record from a row of the scan in [`Core::query_page`].
fn record(conn: &Connection, texts: &mut Texts, r: &rusqlite::Row<'_>) -> Result<QueryRecord> {
    let small = |v: i64| u16::try_from(v).unwrap_or(0);
    let cname = match r.get::<_, Option<i64>>(12)? {
        Some(id) => texts.label(conn, Some(id))?.map(|(_, t)| t),
        None => None,
    };
    let reason = texts.label(conn, r.get(11)?)?.and_then(|(kind, text)| {
        Some(Reason {
            kind: schema::reason(kind - label::REASON)?,
            source: Some(text).filter(|t| !t.is_empty()),
            cname,
        })
    });
    Ok(QueryRecord {
        time_ms: r.get(1)?,
        client: texts.client(conn, r.get(2)?)?,
        mac: None,
        group: texts.label(conn, r.get(10)?)?.map(|(_, t)| t),
        qname: texts.name(conn, r.get(3)?)?,
        qtype: small(r.get(4)?),
        status: schema::status(r.get(5)?),
        reason,
        upstream: texts.label(conn, r.get(9)?)?.map(|(_, t)| t),
        latency_us: r
            .get::<_, Option<i64>>(8)?
            .and_then(|v| u32::try_from(v).ok()),
        rcode: small(r.get(6)?),
        dnssec: schema::dnssec(r.get(7)?),
    })
}

/// Settings both sides use. The file may have been damaged or written by a
/// compromised process, so nothing in it is trusted to run code.
pub(crate) fn harden(conn: &Connection, cache_kib: i64) -> Result<()> {
    use rusqlite::config::DbConfig;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    conn.pragma_update(None, "cell_size_check", true)?;
    conn.pragma_update(None, "mmap_size", 0)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "cache_size", -cache_kib)?;
    conn.set_prepared_statement_cache_capacity(48);
    Ok(())
}

/// Which file a connection belongs to, to notice when the writer replaced it.
type FileId = (u64, u64);

fn file_id(path: &Path) -> Option<FileId> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

/// Read-only access from another process and another user. The file is
/// opened on first use and again whenever the writer has replaced it.
pub struct SqliteReader {
    path: PathBuf,
    cache_kib: u32,
    open: Option<Open>,
}

struct Open {
    conn: Connection,
    file: FileId,
    /// Opened while no writer was running: does not see later writes, so
    /// it serves one call only.
    frozen: bool,
}

impl SqliteReader {
    pub fn new(path: impl Into<PathBuf>, cache_kib: u32) -> Self {
        Self {
            path: path.into(),
            cache_kib,
            open: None,
        }
    }

    fn open(&self, file: FileId) -> Result<Open> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let check = |conn: Connection| -> Result<Connection> {
            conn.busy_timeout(Duration::from_secs(2))?;
            harden(&conn, i64::from(self.cache_kib))?;
            match schema::version(&conn)? {
                0 => Err(HistoryError::Missing),
                schema::VERSION => Ok(conn),
                found => Err(HistoryError::Newer {
                    found,
                    known: schema::VERSION,
                }),
            }
        };
        let r = Connection::open_with_flags(&self.path, flags)
            .map_err(HistoryError::from)
            .and_then(check);
        let (conn, frozen) = match r {
            // After a clean stop of the writer there is no log file, and a
            // reader may not create one. Nobody writes then, so the file
            // can be read as it is.
            Err(HistoryError::Sqlite(e)) if cannot_open(&e) && !self.log_path().exists() => {
                let uri = frozen_uri(&self.path);
                let flags = flags | OpenFlags::SQLITE_OPEN_URI;
                (check(Connection::open_with_flags(uri, flags)?)?, true)
            }
            r => (r?, false),
        };
        Ok(Open { conn, file, frozen })
    }

    fn log_path(&self) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push("-wal");
        p.into()
    }

    /// Runs one read in one transaction, so all its parts see the same
    /// state.
    fn with<T>(&mut self, f: impl Fn(&Core<'_>) -> Result<T>) -> Result<T> {
        let file = file_id(&self.path).ok_or(HistoryError::Missing)?;
        let open = match self.open.take() {
            Some(o) if o.file == file && !o.frozen => o,
            _ => self.open(file)?,
        };
        let r = open
            .conn
            .unchecked_transaction()
            .map_err(HistoryError::from)
            .and_then(|tx| f(&Core(&tx)));
        // After an error the next call starts with a new connection.
        if r.is_ok() {
            self.open = Some(open);
        }
        r
    }
}

fn frozen_uri(path: &Path) -> String {
    let mut uri = String::from("file:");
    for b in path.as_os_str().as_encoded_bytes() {
        if b.is_ascii_alphanumeric() || b"/._-".contains(b) {
            uri.push(char::from(*b));
        } else {
            uri.push_str(&format!("%{b:02x}"));
        }
    }
    uri.push_str("?immutable=1");
    uri
}

fn cannot_open(e: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode;
    matches!(
        e.sqlite_error_code(),
        Some(ErrorCode::CannotOpen | ErrorCode::ReadOnly)
    )
}

impl HistoryReader for SqliteReader {
    fn last_id(&mut self) -> Result<u64> {
        self.with(|c| c.last_id())
    }

    fn query_page(
        &mut self,
        filter: &QueryFilter,
        before: Option<u64>,
        limit: usize,
        budget: Duration,
    ) -> Result<Page> {
        self.with(|c| c.query_page(filter, before, limit, budget))
    }

    fn rollup(&mut self, from: i64) -> Result<Vec<HourTotals>> {
        self.with(|c| c.rollup(from))
    }

    fn top_n(&mut self, kind: TopKind, from: i64, limit: usize) -> Result<Vec<(String, u64)>> {
        self.with(|c| c.top_n(kind, from, limit))
    }

    fn clients(&mut self, from: i64) -> Result<Vec<ClientSeen>> {
        self.with(|c| c.clients(from))
    }

    fn reasons(&mut self, from: i64) -> Result<Vec<(ReasonKind, String, u64)>> {
        self.with(|c| c.reasons(from))
    }
}
