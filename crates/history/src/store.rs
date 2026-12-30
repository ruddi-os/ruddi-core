//! The one writer of the history file.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ruddi_common::querylog::{LoggedQuery, Mac, ReasonKind, SetAside, SetAsideReason};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};

use crate::reader::{Core, harden, sql_id};
use crate::schema::{self, label};
use crate::{
    ClientSeen, Count, DAY_HOURS, HOUR_MS, HistoryError, HistoryReader, HistoryStore, HourTotals,
    Nearby, Page, QueryFilter, Result, Retention, TopKind, Totals,
};

/// Rows deleted per step, so pruning never holds the card for long.
const PRUNE_ROWS: i64 = 4000;
/// Names kept per finished day: this many by count and as many by blocked
/// count.
const DAY_TOP: i64 = 200;
/// The write-ahead log is moved into the file when it is this big. Pages
/// that many batches touch (the current hour) then reach the file once.
const WAL_BYTES: u64 = 4 * 1024 * 1024;
/// Free pages given back to the file system per step.
const VACUUM_PAGES: u64 = 256;
/// Set-aside damaged files are deleted after this many seconds.
const DAMAGED_KEEP_SECS: u64 = 7 * 86_400;

/// What opening found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenReport {
    /// The previous file could not be used and was renamed.
    pub set_aside: Option<SetAside>,
    /// A file set aside after a rollback is in use again.
    pub restored: bool,
    /// The last writer did not close the file (power cut or crash): run
    /// [`SqliteStore::quick_check`].
    pub unclean: bool,
}

pub struct SqliteStore {
    path: PathBuf,
    conn: Connection,
    cache_kib: u32,
    /// Pruning for size goes on until the file is a little below the
    /// limit, so it does not run on every batch.
    over_size: bool,
    /// UTC day for which finished days were last summed up.
    days_checked: Option<i64>,
    /// Pruning may have left names nothing refers to.
    names_dirty: bool,
    /// UTC day of the last name clean-up.
    names_cleaned: Option<i64>,
}

impl SqliteStore {
    /// Opens or creates the file. A damaged or newer file is set aside and
    /// a fresh one is started; only a problem with the directory itself is
    /// an error. `now` is unix seconds.
    pub fn open(path: &Path, cache_kib: u32, now: u64) -> Result<(Self, OpenReport)> {
        remove_old_damaged(path, now);
        let mut report = OpenReport {
            restored: restore_set_aside(path, schema::VERSION)?,
            ..OpenReport::default()
        };
        let (conn, unclean) = match open_file(path, cache_kib) {
            Ok(c) => c,
            Err(e @ (HistoryError::Damaged(_) | HistoryError::Newer { .. })) => {
                tracing::warn!(error = %e, "history file set aside");
                report.set_aside = Some(set_aside(path, &e, now)?);
                open_file(path, cache_kib)?
            }
            Err(e) => return Err(e),
        };
        report.unclean = unclean;
        Ok((
            Self {
                path: path.to_owned(),
                conn,
                cache_kib,
                over_size: false,
                days_checked: None,
                names_dirty: false,
                names_cleaned: None,
            },
            report,
        ))
    }

    /// Reads every page and checks it. Slow on a big file, so it runs in
    /// the writer thread and never before DNS starts.
    pub fn quick_check(&self) -> Result<()> {
        let r: String = self
            .conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        if r == "ok" {
            Ok(())
        } else {
            Err(HistoryError::Damaged(r))
        }
    }

    /// Sets the damaged file in use aside and starts a fresh one.
    pub fn replace(self, why: &HistoryError, now: u64) -> Result<(Self, SetAside)> {
        let Self {
            path,
            conn,
            cache_kib,
            ..
        } = self;
        drop(conn);
        let aside = set_aside(&path, why, now)?;
        Ok((Self::open(&path, cache_kib, now)?.0, aside))
    }

    /// Writes everything out and marks the file as cleanly closed.
    pub fn close(mut self) -> Result<()> {
        self.conn
            .execute("INSERT OR REPLACE INTO meta VALUES('clean', 1)", [])?;
        self.checkpoint(true)?;
        self.conn.close().map_err(|(_, e)| e.into())
    }

    fn pragma(&self, name: &str) -> Result<u64> {
        let v: i64 = self.conn.pragma_query_value(None, name, |r| r.get(0))?;
        Ok(u64::try_from(v).unwrap_or(0))
    }

    /// Bytes of the file that hold data, and bytes that are free inside it.
    fn usage(&self) -> Result<(u64, u64)> {
        let size = self.pragma("page_size")?;
        let free = self.pragma("freelist_count")?;
        let pages = self.pragma("page_count")?;
        Ok((pages.saturating_sub(free) * size, free * size))
    }

    /// Sums up finished days from their hours.
    fn finish_days(&mut self, today: i64) -> Result<()> {
        if self.days_checked == Some(today) {
            return Ok(());
        }
        let days: Vec<i64> = self
            .conn
            .prepare(
                "SELECT DISTINCT hour / 24 FROM hours WHERE hour >= 0 AND hour < ?1
                   AND hour / 24 NOT IN (SELECT day FROM days) ORDER BY 1",
            )?
            .query_map([today * DAY_HOURS], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for day in days {
            let tx = self.conn.transaction()?;
            // A day has hundreds to thousands of names, most asked for
            // once. The long-term lists only need the top of it.
            tx.execute(
                "INSERT OR REPLACE INTO name_days(day, item, total, blocked)
                 SELECT ?1, item, t, b FROM (
                   SELECT item, t, b,
                          row_number() OVER (ORDER BY t - b DESC, item) AS by_total,
                          row_number() OVER (ORDER BY b DESC, item) AS by_blocked
                   FROM (SELECT item, sum(total) AS t, sum(blocked) AS b FROM name_hours
                         WHERE hour >= ?1 * 24 AND hour < (?1 + 1) * 24 GROUP BY item)
                 ) WHERE by_total <= ?2 OR (by_blocked <= ?2 AND b > 0)",
                params![day, DAY_TOP],
            )?;
            for sql in [
                "INSERT OR REPLACE INTO client_days(day, item, total, blocked)
                 SELECT ?1, item, sum(total), sum(blocked) FROM client_hours
                 WHERE hour >= ?1 * 24 AND hour < (?1 + 1) * 24 GROUP BY item",
                "INSERT OR REPLACE INTO reason_days(day, item, total, blocked)
                 SELECT ?1, item, sum(total), sum(blocked) FROM reason_hours
                 WHERE hour >= ?1 * 24 AND hour < (?1 + 1) * 24 GROUP BY item",
                "INSERT OR IGNORE INTO days(day) VALUES(?1)",
            ] {
                tx.execute(sql, [day])?;
            }
            tx.commit()?;
        }
        self.days_checked = Some(today);
        Ok(())
    }

    /// Deletes up to [`PRUNE_ROWS`] of the oldest queries, but none from
    /// `before_hour` on.
    fn prune_queries(&mut self, before_hour: i64) -> Result<()> {
        let tx = self.conn.transaction()?;
        let mut left = PRUNE_ROWS;
        while left > 0 {
            let Some((first, last, hour)) = oldest_segment(&tx)? else {
                break;
            };
            if hour >= before_hour {
                break;
            }
            let end = last.min(first.saturating_add(left - 1));
            left -= end - first + 1;
            tx.prepare_cached("DELETE FROM queries WHERE id >= ?1 AND id <= ?2")?
                .execute([first, end])?;
            if end < last {
                tx.prepare_cached("UPDATE segments SET first_id = ?2 WHERE first_id = ?1")?
                    .execute([first, end + 1])?;
            } else {
                tx.prepare_cached("DELETE FROM segments WHERE first_id = ?1")?
                    .execute([first])?;
            }
        }
        tx.commit()?;
        self.names_dirty = true;
        Ok(())
    }

    /// Runs deletes in one transaction; `true` if they removed anything.
    fn delete(&mut self, statements: &[&str], limit: i64) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let mut n = 0;
        for sql in statements {
            n += tx.prepare_cached(sql)?.execute([limit])?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Deletes names nothing refers to any more.
    fn clean_names(&mut self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM names WHERE id IN (
               SELECT id FROM names
               EXCEPT SELECT item FROM name_hours
               EXCEPT SELECT item FROM name_days)",
            [],
        )?;
        Ok(())
    }
}

/// `(first_id, last_id, hour)` of the oldest segment.
fn oldest_segment(conn: &Connection) -> Result<Option<(i64, i64, i64)>> {
    Ok(conn
        .prepare_cached("SELECT first_id, last_id, hour FROM segments ORDER BY first_id LIMIT 1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?)
}

/// The counts one batch adds to the hourly tables.
#[derive(Default)]
struct Sums {
    hours: HashMap<i64, Totals>,
    names: HashMap<(i64, i64), Count>,
    clients: HashMap<(i64, i64), Count>,
    reasons: HashMap<(i64, i64), Count>,
}

impl Sums {
    fn add(map: &mut HashMap<(i64, i64), Count>, key: (i64, i64), blocked: bool) {
        let c = map.entry(key).or_default();
        c.total += 1;
        c.blocked += u64::from(blocked);
    }

    fn write(self, tx: &Transaction<'_>) -> Result<()> {
        for (hour, t) in self.hours {
            add_totals(tx, hour, &t)?;
        }
        for (sql, map) in [
            (
                "INSERT INTO name_hours VALUES(?1, ?2, ?3, ?4) ON CONFLICT DO UPDATE
                 SET total = total + excluded.total, blocked = blocked + excluded.blocked",
                self.names,
            ),
            (
                "INSERT INTO client_hours VALUES(?1, ?2, ?3, ?4) ON CONFLICT DO UPDATE
                 SET total = total + excluded.total, blocked = blocked + excluded.blocked",
                self.clients,
            ),
            (
                "INSERT INTO reason_hours VALUES(?1, ?2, ?3, ?4) ON CONFLICT DO UPDATE
                 SET total = total + excluded.total, blocked = blocked + excluded.blocked",
                self.reasons,
            ),
        ] {
            let mut st = tx.prepare_cached(sql)?;
            for ((hour, item), c) in map {
                st.execute(params![hour, item, sql_id(c.total), sql_id(c.blocked)])?;
            }
        }
        Ok(())
    }
}

fn add_totals(tx: &Transaction<'_>, hour: i64, t: &Totals) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO hours VALUES(?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO UPDATE
         SET forwarded = forwarded + excluded.forwarded, cached = cached + excluded.cached,
             local = local + excluded.local, blocked = blocked + excluded.blocked,
             rate_limited = rate_limited + excluded.rate_limited",
    )?
    .execute(params![
        hour,
        sql_id(t.forwarded),
        sql_id(t.cached),
        sql_id(t.local),
        sql_id(t.blocked),
        sql_id(t.rate_limited)
    ])?;
    Ok(())
}

/// A client in one batch.
struct Seen {
    id: i64,
    mac: Option<Mac>,
    last: i64,
    /// The batch has something newer than what is in the table.
    changed: bool,
}

/// Numbers for the texts in one batch.
#[derive(Default)]
struct Ids {
    names: HashMap<String, i64>,
    clients: HashMap<IpAddr, Seen>,
    labels: HashMap<(i64, String), i64>,
}

impl Ids {
    fn name(&mut self, tx: &Transaction<'_>, name: &str) -> Result<i64> {
        if let Some(id) = self.names.get(name) {
            return Ok(*id);
        }
        let known = tx
            .prepare_cached("SELECT id FROM names WHERE name = ?1")?
            .query_row([name], |r| r.get(0))
            .optional()?;
        let id = match known {
            Some(id) => id,
            None => {
                tx.prepare_cached("INSERT INTO names(name) VALUES(?1)")?
                    .execute([name])?;
                tx.last_insert_rowid()
            }
        };
        self.names.insert(name.to_owned(), id);
        Ok(id)
    }

    fn client(
        &mut self,
        tx: &Transaction<'_>,
        addr: IpAddr,
        mac: Option<Mac>,
        secs: i64,
    ) -> Result<i64> {
        if let Some(seen) = self.clients.get_mut(&addr) {
            if secs > seen.last {
                seen.last = secs;
                seen.changed = true;
            }
            if mac.is_some() && mac != seen.mac {
                seen.mac = mac;
                seen.changed = true;
            }
            return Ok(seen.id);
        }
        let id = Self::write_client(tx, addr, mac, secs)?;
        self.clients.insert(
            addr,
            Seen {
                id,
                mac,
                last: secs,
                changed: false,
            },
        );
        Ok(id)
    }

    fn write_client(
        tx: &Transaction<'_>,
        addr: IpAddr,
        mac: Option<Mac>,
        secs: i64,
    ) -> Result<i64> {
        // A time in the future was written while the clock was wrong. It
        // would stay until then, so it is replaced.
        let times = "last_seen = CASE WHEN last_seen > unixepoch() + 86400
               THEN excluded.last_seen ELSE max(last_seen, excluded.last_seen) END,
             first_seen = CASE WHEN first_seen > unixepoch() + 86400
               THEN excluded.first_seen ELSE first_seen END";
        let mac = mac.map(|m| m.to_string());
        let id = tx
            .prepare_cached(&format!(
                "INSERT INTO clients(addr, mac, first_seen, last_seen) VALUES(?1, ?2, ?3, ?3)
                 ON CONFLICT(addr) DO UPDATE SET {times}, mac = coalesce(excluded.mac, mac)
                 RETURNING id"
            ))?
            .query_row(params![addr.to_string(), mac, secs], |r| r.get(0))?;
        if let Some(mac) = mac {
            tx.prepare_cached(&format!(
                "INSERT INTO devices(mac, first_seen, last_seen) VALUES(?1, ?2, ?2)
                 ON CONFLICT DO UPDATE SET {times}"
            ))?
            .execute(params![mac, secs])?;
        }
        Ok(id)
    }

    /// Writes what the rest of the batch said about its clients.
    fn finish_clients(&self, tx: &Transaction<'_>) -> Result<()> {
        for (addr, seen) in self.clients.iter().filter(|(_, s)| s.changed) {
            Self::write_client(tx, *addr, seen.mac, seen.last)?;
        }
        Ok(())
    }

    fn label(&mut self, tx: &Transaction<'_>, kind: i64, text: &str, day: i64) -> Result<i64> {
        let key = (kind, text.to_owned());
        if let Some(id) = self.labels.get(&key) {
            return Ok(*id);
        }
        let known: Option<(i64, i64)> = tx
            .prepare_cached("SELECT id, last_day FROM labels WHERE kind = ?1 AND text = ?2")?
            .query_row(params![kind, text], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let id = match known {
            Some((id, last)) => {
                if last < day {
                    tx.prepare_cached("UPDATE labels SET last_day = ?2 WHERE id = ?1")?
                        .execute([id, day])?;
                }
                id
            }
            None => {
                tx.prepare_cached("INSERT INTO labels(kind, text, last_day) VALUES(?1, ?2, ?3)")?
                    .execute(params![kind, text, day])?;
                tx.last_insert_rowid()
            }
        };
        self.labels.insert(key, id);
        Ok(id)
    }
}

impl HistoryStore for SqliteStore {
    fn append_batch(&mut self, batch: &[&LoggedQuery]) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        let mut ids = Ids::default();
        let mut sums = Sums::default();
        let mut segment: Option<(i64, i64, i64)> = tx
            .prepare_cached(
                "SELECT first_id, last_id, hour FROM segments ORDER BY first_id DESC LIMIT 1",
            )?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let save = |s: (i64, i64, i64)| -> Result<()> {
            tx.prepare_cached("INSERT OR REPLACE INTO segments VALUES(?1, ?2, ?3)")?
                .execute([s.0, s.1, s.2])?;
            Ok(())
        };
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO queries VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;
            for q in batch {
                let r = &q.record;
                let id = sql_id(q.id);
                let secs = r.time_ms.div_euclid(1000);
                let hour = r.time_ms.div_euclid(HOUR_MS);
                let day = hour.div_euclid(DAY_HOURS);
                let name = ids.name(&tx, &r.qname)?;
                let client = ids.client(&tx, r.client, r.mac, secs)?;
                let mut text = |kind: i64, t: Option<&str>| {
                    t.map(|t| ids.label(&tx, kind, t, day)).transpose()
                };
                let upstream = text(label::UPSTREAM, r.upstream.as_deref())?;
                let group = text(label::GROUP, r.group.as_deref())?;
                let why = r.reason.as_ref();
                let reason = match why {
                    None => None,
                    Some(w) => text(
                        label::REASON + schema::reason_code(w.kind),
                        Some(w.source.as_deref().unwrap_or_default()),
                    )?,
                };
                let cname = text(label::CNAME, why.and_then(|w| w.cname.as_deref()))?;
                insert.execute(params![
                    id,
                    r.time_ms,
                    client,
                    name,
                    r.qtype,
                    schema::status_code(r.status),
                    r.rcode,
                    schema::dnssec_code(r.dnssec),
                    r.latency_us,
                    upstream,
                    group,
                    reason,
                    cname
                ])?;

                segment = Some(match segment {
                    Some((first, last, h)) if h == hour && last < id => (first, id, h),
                    Some(old) => {
                        save(old)?;
                        (id, id, hour)
                    }
                    None => (id, id, hour),
                });
                let stopped = r.status.is_blocked();
                sums.hours.entry(hour).or_default().add(r.status, 1);
                Sums::add(&mut sums.names, (hour, name), stopped);
                Sums::add(&mut sums.clients, (hour, client), stopped);
                if let Some(reason) = reason {
                    Sums::add(&mut sums.reasons, (hour, reason), stopped);
                }
            }
        }
        if let Some(s) = segment {
            save(s)?;
        }
        ids.finish_clients(&tx)?;
        sums.write(&tx)?;
        tx.commit()?;
        Ok(())
    }

    fn append_totals(&mut self, hour: i64, totals: &Totals) -> Result<()> {
        let tx = self.conn.transaction()?;
        add_totals(&tx, hour, totals)?;
        tx.commit()?;
        Ok(())
    }

    fn note_nearby(&mut self, devices: &[Nearby]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for d in devices {
            Ids::write_client(&tx, d.addr, Some(d.mac), d.last_seen)?;
            if let Some(name) = &d.hostname {
                tx.prepare_cached(
                    "UPDATE devices SET hostname = ?2 WHERE mac = ?1 AND hostname IS NOT ?2",
                )?
                .execute(params![d.mac.to_string(), name])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn prune(&mut self, keep: Retention, now_ms: i64) -> Result<bool> {
        let today = now_ms.div_euclid(HOUR_MS * DAY_HOURS);
        self.finish_days(today)?;

        let (used, free) = self.usage()?;
        self.over_size = if self.over_size {
            used > keep.max_bytes - keep.max_bytes / 20
        } else {
            used > keep.max_bytes
        };
        let oldest = oldest_segment(&self.conn)?;
        let query_day = today - i64::from(keep.query_days);
        let before_hour = if self.over_size {
            i64::MAX
        } else {
            query_day * DAY_HOURS
        };
        if oldest.is_some_and(|(_, _, hour)| hour < before_hour) {
            self.prune_queries(before_hour)?;
            return Ok(true);
        }

        // Hourly tables go in whole days, once no query of that day is
        // left and the day has been summed up.
        let oldest_day = match oldest {
            Some((_, _, hour)) => hour.div_euclid(DAY_HOURS),
            None => today,
        };
        let day_limit = oldest_day.max(query_day).min(today);
        if self.delete(
            &[
                "DELETE FROM name_hours WHERE hour < ?1 * 24",
                "DELETE FROM client_hours WHERE hour < ?1 * 24",
                "DELETE FROM reason_hours WHERE hour < ?1 * 24",
            ],
            day_limit,
        )? {
            self.names_dirty = true;
            return Ok(true);
        }
        let stats_day = today - i64::from(keep.stats_days);
        if self.delete(
            &[
                "DELETE FROM hours WHERE hour < ?1 * 24",
                "DELETE FROM name_days WHERE day < ?1",
                "DELETE FROM client_days WHERE day < ?1",
                "DELETE FROM reason_days WHERE day < ?1",
                "DELETE FROM days WHERE day < ?1",
                "DELETE FROM labels WHERE last_day < ?1",
                "DELETE FROM clients WHERE last_seen < ?1 * 86400",
                "DELETE FROM devices WHERE last_seen < ?1 * 86400",
            ],
            stats_day,
        )? {
            self.names_dirty = true;
            return Ok(true);
        }
        if self.names_dirty && self.names_cleaned != Some(today) {
            self.clean_names()?;
            self.names_dirty = false;
            self.names_cleaned = Some(today);
            return Ok(true);
        }
        // Free pages are reused by the next batches. They only go back to
        // the file system when the file is over its limit.
        if free > 0 && used + free > keep.max_bytes {
            let mut st = self
                .conn
                .prepare(&format!("PRAGMA incremental_vacuum({VACUUM_PAGES})"))?;
            let mut rows = st.query([])?;
            while rows.next()?.is_some() {}
            return Ok(free > VACUUM_PAGES * 4096);
        }
        Ok(false)
    }

    fn checkpoint(&mut self, force: bool) -> Result<()> {
        let wal = with_suffix(&self.path, "-wal");
        let size = fs::metadata(&wal).map_or(0, |m| m.len());
        if force || size >= WAL_BYTES {
            // Waits at most the busy timeout for a reader; what does not
            // fit now is moved next time.
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        Ok(())
    }

    fn clear(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        for table in [
            "queries",
            "segments",
            "hours",
            "name_hours",
            "client_hours",
            "reason_hours",
            "days",
            "name_days",
            "client_days",
            "reason_days",
            "names",
            "clients",
            "devices",
            "labels",
        ] {
            // `table` is one of the fixed names above.
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.commit()?;
        // Overwrites the freed pages in the file and the log, as far as
        // flash storage allows.
        self.conn.execute_batch("VACUUM")?;
        self.checkpoint(true)?;
        self.days_checked = None;
        self.names_dirty = false;
        self.over_size = false;
        Ok(())
    }

    fn size(&mut self) -> Result<u64> {
        let (used, free) = self.usage()?;
        let wal = fs::metadata(with_suffix(&self.path, "-wal")).map_or(0, |m| m.len());
        Ok(used + free + wal)
    }
}

impl HistoryReader for SqliteStore {
    fn last_id(&mut self) -> Result<u64> {
        Core(&self.conn).last_id()
    }

    fn query_page(
        &mut self,
        filter: &QueryFilter,
        before: Option<u64>,
        limit: usize,
        budget: Duration,
    ) -> Result<Page> {
        Core(&self.conn).query_page(filter, before, limit, budget)
    }

    fn rollup(&mut self, from: i64) -> Result<Vec<HourTotals>> {
        Core(&self.conn).rollup(from)
    }

    fn top_n(&mut self, kind: TopKind, from: i64, limit: usize) -> Result<Vec<(String, u64)>> {
        Core(&self.conn).top_n(kind, from, limit)
    }

    fn clients(&mut self, from: i64) -> Result<Vec<ClientSeen>> {
        Core(&self.conn).clients(from)
    }

    fn reasons(&mut self, from: i64) -> Result<Vec<(ReasonKind, String, u64)>> {
        Core(&self.conn).reasons(from)
    }
}

/// Opens the file and marks it as in use. Also returns whether the last
/// writer left without closing it.
fn open_file(path: &Path, cache_kib: u32) -> Result<(Connection, bool)> {
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    harden(&conn, i64::from(cache_kib))?;
    if schema::version(&conn)? == 0 {
        // Both must be set before the first table exists.
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "application_id", schema::APPLICATION_ID)?;
    }
    conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
    // Consistent after a power cut; the last batches may be missing.
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    // The store decides when to checkpoint.
    conn.query_row("PRAGMA wal_autocheckpoint = 0", [], |_| Ok(()))?;
    schema::prepare(&mut conn)?;
    let clean: Option<i64> = conn
        .query_row("SELECT value FROM meta WHERE key = 'clean'", [], |r| {
            r.get(0)
        })
        .optional()?;
    conn.execute("INSERT OR REPLACE INTO meta VALUES('clean', 0)", [])?;
    // No marker: the file was just created.
    Ok((conn, clean == Some(0)))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    p.into()
}

/// `history.db.v2` for a file written by format 2.
fn newer_name(path: &Path, version: i64) -> PathBuf {
    with_suffix(path, &format!(".v{version}"))
}

fn damaged_name(path: &Path) -> PathBuf {
    with_suffix(path, ".damaged")
}

/// Renames the file together with its log. An earlier file under the same
/// name is replaced, so the card holds at most one of each.
fn rename_all(from: &Path, to: &Path) -> std::io::Result<()> {
    for suffix in ["-wal", ""] {
        let (f, t) = (with_suffix(from, suffix), with_suffix(to, suffix));
        match fs::rename(&f, &t) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                remove_if_exists(&t)?;
            }
            r => r?,
        }
    }
    remove_if_exists(&with_suffix(from, "-shm"))
}

fn remove_all(path: &Path) -> std::io::Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        remove_if_exists(&with_suffix(path, suffix))?;
    }
    Ok(())
}

fn remove_if_exists(p: &Path) -> std::io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

fn set_aside(path: &Path, why: &HistoryError, now: u64) -> Result<SetAside> {
    let (to, why) = match why {
        HistoryError::Newer { found, .. } => (newer_name(path, *found), SetAsideReason::Newer),
        _ => (damaged_name(path), SetAsideReason::Damaged),
    };
    rename_all(path, &to)?;
    // The age of a damaged file counts from now.
    let _ = fs::File::open(&to).and_then(|f| f.set_modified(std::time::SystemTime::now()));
    if let Some(dir) = path.parent() {
        ruddi_common::fsutil::sync_dir(dir)?;
    }
    Ok(SetAside {
        at: now,
        why,
        file: to
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    })
}

/// After a rollback and a new update, the file that was too new then can
/// be read again. It is used if it holds more hours than the one written
/// in between; the other one is deleted.
fn restore_set_aside(path: &Path, known: i64) -> Result<bool> {
    let aside = (2..=known)
        .rev()
        .map(|version| newer_name(path, version))
        .find(|p| p.exists());
    let Some(aside) = aside else { return Ok(false) };
    let hours = |p: &Path| -> Option<i64> {
        let conn = Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_WRITE).ok()?;
        conn.query_row("SELECT count(*) FROM hours", [], |r| r.get(0))
            .ok()
    };
    if hours(&aside) > hours(path) {
        rename_all(&aside, path)?;
        tracing::info!(file = %aside.display(), "history from before the rollback restored");
        Ok(true)
    } else {
        remove_all(&aside)?;
        Ok(false)
    }
}

fn remove_old_damaged(path: &Path, now: u64) {
    let p = damaged_name(path);
    let Ok(m) = fs::metadata(&p) else { return };
    let age = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| now.saturating_sub(d.as_secs()));
    if age.is_some_and(|a| a > DAMAGED_KEEP_SECS) {
        let _ = remove_all(&p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_hours(p: &Path, hours: i64) {
        let (mut s, _) = SqliteStore::open(p, 256, 0).unwrap();
        for h in 0..hours {
            s.append_totals(h, &Totals::default()).unwrap();
        }
        s.close().unwrap();
    }

    /// Update, rollback, update again: the longer history wins.
    #[test]
    fn a_newer_file_comes_back_after_the_next_update() {
        for (aside_hours, current_hours, restored) in [(5, 2, true), (2, 5, false)] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("history.db");
            with_hours(&p, aside_hours);
            let v3 = newer_name(&p, 3);
            rename_all(&p, &v3).unwrap();
            with_hours(&p, current_hours);
            // Not readable yet for this release.
            assert!(!restore_set_aside(&p, 2).unwrap());
            assert!(v3.exists());
            assert_eq!(restore_set_aside(&p, 3).unwrap(), restored);
            assert!(!v3.exists());
            let (mut s, _) = SqliteStore::open(&p, 256, 0).unwrap();
            assert_eq!(s.rollup(0).unwrap().len(), 5);
        }
    }

    #[test]
    fn it_comes_back_without_a_current_file_too() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("history.db");
        with_hours(&p, 3);
        rename_all(&p, &newer_name(&p, 2)).unwrap();
        assert!(restore_set_aside(&p, 2).unwrap());
        assert!(p.exists());
    }
}
