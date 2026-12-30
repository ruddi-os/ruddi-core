//! Spike S6: what the history costs on a board.
//!
//! ```sh
//! history-bench /data/history-test [days] [queries per day] [flush seconds]
//! ```
//!
//! Replays that many days of made-up household traffic, batch by batch as
//! the recorder would write it, then times the reads the web UI makes.
//! Point it at the card, not at a RAM disk. `history-bench DIR read` lists
//! the newest queries through the read-only reader and writes nothing.

use std::error::Error;
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ruddi_common::querylog::{Dnssec, LoggedQuery, QueryRecord, QueryStatus, Reason, ReasonKind};
use ruddi_history::{
    HOUR_MS, HistoryReader, HistoryStore, QueryFilter, Retention, SqliteReader, SqliteStore,
    StatusFilter, TopKind,
};

/// Small deterministic generator (xorshift), so runs can be compared.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn self_status(key: &str) -> String {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim_start_matches(':').trim().to_owned())
        .unwrap_or_default()
}

fn cpu_time() -> Duration {
    let ns = std::fs::read_to_string("/proc/self/schedstat").unwrap_or_default();
    let ns = ns.split(' ').next().and_then(|v| v.parse().ok());
    Duration::from_nanos(ns.unwrap_or(0))
}

fn read_only(dir: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let mut reader = SqliteReader::new(dir.join("history.db"), 512);
    let page = reader.query_page(
        &QueryFilter::default(),
        None,
        3,
        std::time::Duration::from_secs(5),
    )?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "last id {}", reader.last_id()?)?;
    for q in page.queries {
        writeln!(out, "{} {}", q.id, q.record.qname)?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(
        args.next()
            .ok_or("usage: history-bench DIR [days] [per day] [flush]")?,
    );
    let days = args.next().unwrap_or_else(|| "2".into());
    if days == "read" {
        return read_only(&dir);
    }
    let days: i64 = days.parse()?;
    let mut number = |default: i64| -> Result<i64, Box<dyn Error>> {
        Ok(args.next().map_or(Ok(default), |v| v.parse())?)
    };
    let (per_day, flush) = (number(50_000)?, number(60)?);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("history.db");
    let mut out = std::io::stdout().lock();
    let start = 1_800_000_000_000i64 / HOUR_MS * HOUR_MS;
    let (mut store, _) = SqliteStore::open(&path, 512, 0)?;
    let keep = Retention {
        query_days: 30,
        stats_days: 365,
        max_bytes: 64 << 20,
    };

    let mut rng = Rng(0x5eed);
    let mut id = store.last_id()?;
    let (mut batches, mut slowest) = (0u32, Duration::ZERO);
    let (began, cpu) = (Instant::now(), cpu_time());
    for step in 0..days * 86_400 / flush {
        let t = start + step * flush * 1000;
        // Quiet nights, busy evenings: 0.2 to 1.8 times the average.
        let hour = (t / HOUR_MS).rem_euclid(24);
        let level = 2 + (hour - 4).rem_euclid(24).min(16);
        let n = u64::try_from(per_day * flush * level / (86_400 * 10))?;
        let batch: Vec<LoggedQuery> = (0..n)
            .map(|i| {
                id += 1;
                // A few hundred names make most of the traffic, with a long
                // tail of rare ones.
                let r = rng.below(100);
                let name = match r {
                    0..=69 => rng.below(20) * rng.below(20),
                    70..=94 => rng.below(4_000),
                    _ => 4_000 + rng.below(400_000),
                };
                let status = match rng.below(100) {
                    0..=17 => QueryStatus::Blocked,
                    18..=49 => QueryStatus::Forwarded,
                    50..=95 => QueryStatus::Cached,
                    _ => QueryStatus::Local,
                };
                LoggedQuery {
                    id,
                    record: QueryRecord {
                        time_ms: t + i64::try_from(i).unwrap_or(0),
                        client: IpAddr::from([
                            192,
                            168,
                            1,
                            u8::try_from(rng.below(25)).unwrap_or(0),
                        ]),
                        mac: None,
                        group: None,
                        qname: format!("host{name}.service{}.example", name % 97),
                        qtype: if rng.below(3) == 0 { 28 } else { 1 },
                        status,
                        reason: (status == QueryStatus::Blocked)
                            .then(|| Reason::from_source(ReasonKind::List, "ads")),
                        upstream: (status == QueryStatus::Forwarded)
                            .then(|| "tls://9.9.9.9#dns.quad9.net".into()),
                        latency_us: Some(1200),
                        rcode: 0,
                        dnssec: Dnssec::Unknown,
                    },
                }
            })
            .collect();
        let t0 = Instant::now();
        store.append_batch(&batch.iter().collect::<Vec<_>>())?;
        store.prune(keep, t)?;
        store.checkpoint(false)?;
        slowest = slowest.max(t0.elapsed());
        batches += 1;
    }
    let size = store.size()?;
    writeln!(
        out,
        "wrote {id} queries in {batches} batches: {:?} CPU, {:?} in all, slowest batch {slowest:?}",
        cpu_time().saturating_sub(cpu),
        began.elapsed(),
    )?;
    writeln!(
        out,
        "file: {} KiB, {} bytes per query",
        size / 1024,
        size / id.max(1)
    )?;
    let t0 = Instant::now();
    store.quick_check()?;
    writeln!(out, "integrity check: {:?}", t0.elapsed())?;

    let now = (start + days * 24 * HOUR_MS) / HOUR_MS;
    let mut r = SqliteReader::new(&path, 512);
    let budget = Duration::from_secs(30);
    let filter = |domain: Option<&str>, client: Option<u8>, status| QueryFilter {
        clients: client.map(|c| vec![IpAddr::from([192, 168, 1, c])]),
        domain: domain.map(str::to_owned),
        status,
        ..QueryFilter::default()
    };
    let mut time =
        |what: &str, f: &mut dyn FnMut(&mut SqliteReader) -> ruddi_history::Result<usize>| {
            let t0 = Instant::now();
            let n = f(&mut r)?;
            writeln!(out, "{what}: {:?} ({n} rows)", t0.elapsed())?;
            Ok::<_, Box<dyn Error>>(())
        };
    time("open and newest 100", &mut |r| {
        Ok(r.query_page(&QueryFilter::default(), None, 100, budget)?
            .queries
            .len())
    })?;
    for (what, f) in [
        (
            "next 100 blocked of one client",
            filter(None, Some(7), StatusFilter::Blocked),
        ),
        (
            "a common name",
            filter(Some("host4."), None, StatusFilter::All),
        ),
        (
            "a rare name",
            filter(Some("host399."), None, StatusFilter::All),
        ),
        (
            "a name nobody asked for",
            filter(Some("nowhere"), None, StatusFilter::All),
        ),
        (
            "a client nobody knows",
            filter(None, Some(200), StatusFilter::All),
        ),
    ] {
        time(what, &mut |r| {
            Ok(r.query_page(&f, None, 100, budget)?.queries.len())
        })?;
    }
    time("24 h totals", &mut |r| Ok(r.rollup(now - 24)?.len()))?;
    for (what, kind) in [
        ("24 h top names", TopKind::AllowedNames),
        ("24 h top blocked", TopKind::BlockedNames),
        ("24 h top clients", TopKind::Clients),
    ] {
        time(what, &mut |r| Ok(r.top_n(kind, now - 24, 10)?.len()))?;
    }
    time("clients", &mut |r| Ok(r.clients(now - 24 * 30)?.len()))?;
    writeln!(
        out,
        "memory: {} now, {} at most",
        self_status("VmRSS"),
        self_status("VmHWM")
    )?;
    drop(store);
    Ok(())
}
