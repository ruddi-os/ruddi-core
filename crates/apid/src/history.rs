//! The query history as the API shows it: what is on the card, plus the
//! queries `dnsd` has not written yet, so pages are up to date.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ruddi_common::dnsctl;
use ruddi_common::querylog::{HistoryHealth, LoggedQuery, QueryStatus, ReasonKind};
use ruddi_history::{
    ClientSeen, Count, HOUR_MS, HistoryError, HistoryReader, Page, QueryFilter, SqliteReader,
    TopKind, Totals,
};

use crate::backend::Dnsd;
use crate::clock;
use crate::problem::Result;

/// Longest search in the log per request. The page then says where to go on.
const SEARCH_BUDGET: Duration = Duration::from_millis(1500);
/// Queries kept from `dnsd`, more than it holds itself.
const MAX_LIVE: usize = 10_000;
const TAIL_PAGE: u32 = dnsctl::MAX_TAIL;
/// Requests of one page share an answer from `dnsd`.
const FRESH: Duration = Duration::from_millis(900);

#[derive(Default)]
struct Live {
    queries: VecDeque<LoggedQuery>,
    flushed_id: u64,
    last_id: u64,
    health: Option<HistoryHealth>,
    at: Option<Instant>,
}

struct Shared {
    /// For dashboards, so that a long search does not hold them up.
    stats: Mutex<SqliteReader>,
    log: Mutex<SqliteReader>,
}

#[derive(Clone)]
pub struct History {
    readers: Arc<Shared>,
    dnsd: Dnsd,
    live: Arc<tokio::sync::Mutex<Live>>,
}

/// The queries after a certain one.
#[derive(Debug, Default)]
pub struct Fresh {
    /// Oldest first.
    pub queries: Vec<LoggedQuery>,
    /// Where to go on.
    pub last_id: u64,
}

/// A client of the last hours, from both sources.
pub type Clients = HashMap<IpAddr, ClientSeen>;

/// The hour a time belongs to.
pub fn hour_of(ms: i64) -> i64 {
    ms.div_euclid(HOUR_MS)
}

/// No history yet, or no usable one, is an empty one: the pages still work
/// and the health tells why.
fn or_empty<T: Default>(r: ruddi_history::Result<T>) -> T {
    r.unwrap_or_else(|e| {
        if !matches!(e, HistoryError::Missing) {
            tracing::warn!("query history: {e}");
        }
        T::default()
    })
}

impl History {
    pub fn new(path: &Path, cache_kib: u32, dnsd: Dnsd) -> Self {
        Self {
            readers: Arc::new(Shared {
                stats: Mutex::new(SqliteReader::new(path, cache_kib)),
                log: Mutex::new(SqliteReader::new(path, cache_kib)),
            }),
            dnsd,
            live: Arc::default(),
        }
    }

    /// Queries `dnsd` still has in RAM (some may be stored by now), and the
    /// state of its store. Empty when `dnsd` does not answer.
    async fn live(&self) -> (Vec<LoggedQuery>, Option<HistoryHealth>) {
        let live = self.refreshed().await;
        (live.queries.iter().cloned().collect(), live.health.clone())
    }

    async fn refreshed(&self) -> tokio::sync::MutexGuard<'_, Live> {
        let mut live = self.live.lock().await;
        if live.at.is_none_or(|t| t.elapsed() >= FRESH) {
            let mut after = live.queries.back().map_or(0, |q| q.id);
            loop {
                let cmd = dnsctl::Command::HistoryTail {
                    after,
                    limit: TAIL_PAGE,
                };
                let tail = match self.dnsd.call(cmd).await {
                    Ok(dnsctl::Reply::HistoryTail(t)) => t,
                    Ok(_) => break,
                    Err(e) => {
                        tracing::debug!("live queries: {e}");
                        live.health = None;
                        break;
                    }
                };
                live.health = Some(tail.health);
                live.flushed_id = tail.flushed_id;
                live.last_id = tail.last_id;
                if (1..after).contains(&tail.last_id) {
                    // It started again without the last ones, and gives
                    // their numbers to others.
                    live.queries.clear();
                    after = 0;
                    continue;
                }
                while live
                    .queries
                    .front()
                    .is_some_and(|q| q.id <= tail.flushed_id)
                {
                    live.queries.pop_front();
                }
                let Some(last) = tail.queries.last().map(|q| q.id) else {
                    break;
                };
                if last <= after {
                    break;
                }
                after = last;
                live.queries.extend(tail.queries);
                let extra = live.queries.len().saturating_sub(MAX_LIVE);
                live.queries.drain(..extra);
                if !tail.more {
                    break;
                }
            }
            live.at = Some(Instant::now());
        }
        live
    }

    /// The newest `limit` queries after id `after` that match; for `None`
    /// only where to go on.
    pub async fn since(
        &self,
        mut filter: QueryFilter,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Fresh> {
        let (mut newest, last_id, first) = {
            let live = self.refreshed().await;
            let last_id = live.last_id;
            let Some(after) = after.filter(|_| last_id > 0) else {
                return Ok(Fresh {
                    queries: Vec::new(),
                    last_id: after.unwrap_or(last_id),
                });
            };
            filter.after = if after > last_id {
                live.flushed_id
            } else {
                after
            };
            if filter.after == last_id {
                return Ok(Fresh {
                    queries: Vec::new(),
                    last_id,
                });
            }
            let from = live.queries.partition_point(|q| q.id <= filter.after);
            let first = live.queries.get(from).map_or(last_id + 1, |q| q.id);
            let newest: Vec<LoggedQuery> = live
                .queries
                .range(from..)
                .rev()
                .filter(|q| filter.matches(q))
                .take(limit)
                .cloned()
                .collect();
            (newest, last_id, first)
        };
        // Written since the last look, before they were seen here.
        if first > filter.after + 1 && newest.len() < limit {
            let readers = Arc::clone(&self.readers);
            let left = limit - newest.len();
            let stored = tokio::task::spawn_blocking(move || {
                let mut reader = readers.log.lock().unwrap_or_else(PoisonError::into_inner);
                or_empty(reader.query_page(&filter, Some(first), left, SEARCH_BUDGET))
            });
            newest.extend(stored.await?.queries);
        }
        newest.reverse();
        Ok(Fresh {
            queries: newest,
            last_id,
        })
    }

    /// Runs `f` with the stored history and the queries that are not in it.
    ///
    /// The live part is taken first. What gets stored in the meantime is
    /// then in both, and is left out here by its number; if the store grows
    /// while `f` reads it, `f` runs again.
    async fn with<T: Send + 'static>(
        &self,
        log: bool,
        mut f: impl FnMut(&mut SqliteReader, &[LoggedQuery]) -> T + Send + 'static,
    ) -> Result<T> {
        let (live, _) = self.live().await;
        let readers = Arc::clone(&self.readers);
        tokio::task::spawn_blocking(move || {
            let reader = if log { &readers.log } else { &readers.stats };
            let mut reader = reader.lock().unwrap_or_else(PoisonError::into_inner);
            for _ in 0..3 {
                let stored = or_empty(reader.last_id());
                let from = live.partition_point(|q| q.id <= stored);
                let out = f(&mut reader, live.get(from..).unwrap_or_default());
                if or_empty(reader.last_id()) == stored {
                    return Ok(out);
                }
            }
            Ok(f(&mut reader, &[]))
        })
        .await?
    }

    pub async fn health(&self) -> Option<HistoryHealth> {
        self.live().await.1
    }

    /// Totals per hour from hour `from` on.
    pub async fn hours(&self, from: i64) -> Result<HashMap<i64, Totals>> {
        self.with(false, move |r, live| {
            let mut out: HashMap<i64, Totals> = or_empty(r.rollup(from))
                .into_iter()
                .map(|h| (h.hour, h.totals))
                .collect();
            for q in live {
                let hour = hour_of(q.record.time_ms);
                if hour >= from {
                    out.entry(hour).or_default().add(q.record.status, 1);
                }
            }
            out
        })
        .await
    }

    /// The most frequent names or clients since hour `from`.
    pub async fn top(&self, kind: TopKind, from: i64, limit: usize) -> Result<Vec<(String, u64)>> {
        self.with(false, move |r, live| {
            // Some more than asked for, because live counts may lift them.
            let stored = or_empty(r.top_n(kind, from, limit.saturating_mul(2) + 20));
            let mut counts: HashMap<String, u64> = stored.into_iter().collect();
            for q in live.iter().map(|q| &q.record) {
                if hour_of(q.time_ms) < from {
                    continue;
                }
                let key = match (kind, q.status) {
                    (TopKind::Clients, _) => q.client.to_string(),
                    (TopKind::BlockedNames, QueryStatus::Blocked) => q.qname.clone(),
                    (
                        TopKind::AllowedNames,
                        QueryStatus::Forwarded | QueryStatus::Cached | QueryStatus::Local,
                    ) => q.qname.clone(),
                    _ => continue,
                };
                *counts.entry(key).or_default() += 1;
            }
            let mut out: Vec<_> = counts.into_iter().collect();
            out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            out.truncate(limit);
            out
        })
        .await
    }

    /// Every client seen, with its counts since hour `from`.
    pub async fn clients(&self, from: i64) -> Result<Clients> {
        self.with(false, move |r, live| {
            let mut out: Clients = or_empty(r.clients(from))
                .into_iter()
                .map(|c| (c.addr, c))
                .collect();
            for q in live.iter().map(|q| &q.record) {
                let at = q.time_ms.div_euclid(1000);
                let c = out.entry(q.client).or_insert_with(|| ClientSeen {
                    addr: q.client,
                    mac: None,
                    hostname: None,
                    first_seen: at,
                    last_seen: at,
                    count: Count::default(),
                });
                c.mac = q.mac.or(c.mac);
                c.last_seen = c.last_seen.max(at);
                if hour_of(q.time_ms) >= from {
                    c.count.total += 1;
                    c.count.blocked += u64::from(q.status == QueryStatus::Blocked);
                }
            }
            out
        })
        .await
    }

    /// Queries decided by each list or rule since hour `from`.
    pub async fn reasons(&self, from: i64) -> Result<HashMap<(ReasonKind, String), u64>> {
        self.with(false, move |r, live| {
            let mut out: HashMap<_, u64> = or_empty(r.reasons(from))
                .into_iter()
                .map(|(kind, source, n)| ((kind, source), n))
                .collect();
            for q in live.iter().map(|q| &q.record) {
                if let Some(reason) = &q.reason
                    && hour_of(q.time_ms) >= from
                {
                    let source = reason.source.clone().unwrap_or_default();
                    *out.entry((reason.kind, source)).or_default() += 1;
                }
            }
            out
        })
        .await
    }

    /// A page of the log, newest first.
    pub async fn page(
        &self,
        filter: QueryFilter,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Page> {
        self.with(true, move |r, live| {
            let mut queries: Vec<LoggedQuery> = live
                .iter()
                .rev()
                .filter(|q| before.is_none_or(|b| q.id < b) && filter.matches(q))
                .take(limit)
                .cloned()
                .collect();
            if queries.len() >= limit {
                // Stored ones may start right after this page.
                queries.truncate(limit);
                let next = queries.last().map(|q| q.id);
                return Page { queries, next };
            }
            let left = limit - queries.len();
            let page = or_empty(r.query_page(&filter, before, left, SEARCH_BUDGET));
            queries.extend(page.queries);
            Page {
                queries,
                next: page.next,
            }
        })
        .await
    }

    /// Deletes everything, here and in `dnsd`.
    pub async fn clear(&self) -> Result<()> {
        self.dnsd
            .call(dnsctl::Command::HistoryClear {})
            .await
            .map_err(|e| e.problem("DNS service"))?;
        *self.live.lock().await = Live::default();
        Ok(())
    }
}

/// The hour 23 hours ago: with the running one, a day.
pub fn a_day_ago() -> i64 {
    hour_of(clock::now_ms()) - 23
}
