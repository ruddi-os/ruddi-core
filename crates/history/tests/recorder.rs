//! The recorder: what it keeps, what it hides, and what happens when the
//! disk does not cooperate.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::type_complexity
)]

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ruddi_common::config::Profile;
use ruddi_common::historyconfig::{HistoryConfig, Privacy};
use ruddi_common::querylog::{
    Dnssec, HistoryState, LoggedQuery, Mac, QueryRecord, QueryStatus, Reason, ReasonKind,
};
use ruddi_history::{HistoryReader, Nearby, QueryFilter, Recorder, SqliteReader, TopKind};

fn now_ms() -> i64 {
    i64::try_from(ruddi_common::unix_now()).unwrap() * 1000
}

fn query(client: &str, name: &str, status: QueryStatus) -> QueryRecord {
    QueryRecord {
        time_ms: now_ms(),
        client: client.parse().unwrap(),
        mac: Some(Mac([2, 0, 0, 0, 0, 9])),
        group: Some("kids".into()),
        qname: name.into(),
        qtype: 28,
        status,
        reason: status
            .is_blocked()
            .then(|| Reason::from_source(ReasonKind::Rule, "7").via_cname("cloak.example")),
        upstream: None,
        latency_us: Some(10),
        rcode: 0,
        dnssec: Dnssec::Unknown,
    }
}

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < Duration::from_secs(20), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn start(p: &Path, c: &HistoryConfig) -> Recorder {
    let r = Recorder::start(p, c, Profile::Lite);
    wait("store open", || r.health().state != HistoryState::Starting);
    r
}

fn stored(p: &Path) -> Vec<LoggedQuery> {
    SqliteReader::new(p, 256)
        .query_page(
            &QueryFilter::default(),
            None,
            10_000,
            Duration::from_secs(5),
        )
        .unwrap()
        .queries
}

fn file(d: &tempfile::TempDir) -> PathBuf {
    d.path().join("history.db")
}

#[test]
fn queries_are_visible_at_once_and_stored_later() {
    let d = tempfile::tempdir().unwrap();
    let p = file(&d);
    let r = start(&p, &HistoryConfig::default());
    for n in 0..5 {
        r.record(query(
            "192.168.1.5",
            &format!("n{n}.example"),
            QueryStatus::Cached,
        ));
    }
    let t = r.tail(0, 3);
    assert_eq!((t.flushed_id, t.queries.len(), t.more), (0, 3, true));
    let t = r.tail(3, 100);
    assert_eq!(t.queries.iter().map(|q| q.id).collect::<Vec<_>>(), [4, 5]);
    assert!(!t.more);
    r.flush();
    wait("flush", || r.tail(0, 100).flushed_id == 5);
    assert!(r.tail(0, 100).queries.is_empty());
    assert_eq!(stored(&p).len(), 5);
    let near = |last: u8, last_seen| Nearby {
        addr: IpAddr::from([192, 168, 1, last]),
        mac: Mac([2, 0, 0, 0, 0, last]),
        hostname: (last == 5).then(|| "laptop".into()),
        last_seen,
    };
    // Every one of them once an hour, and also after the clock went back.
    r.note_nearby([near(5, 1000), near(77, 1000), near(77, 4500)]);
    r.note_nearby([near(77, 4700), near(78, 9000), near(78, 100)]);
    r.record(query("192.168.1.5", "last.example", QueryStatus::Cached));
    r.shutdown();
    // A clean stop stores the rest; the next start goes on counting.
    assert_eq!(stored(&p).first().unwrap().id, 6);
    let c = SqliteReader::new(&p, 256).clients(0).unwrap();
    let of = |last| {
        let c = c.iter().find(|c| c.addr == near(last, 0).addr).unwrap();
        (c.first_seen, c.last_seen, c.count.total)
    };
    assert_eq!(c[0].hostname.as_deref(), Some("laptop"));
    assert_eq!(
        (of(5).2, of(77), of(78)),
        (6, (1000, 4700, 0), (9000, 9000, 0))
    );
    let r = start(&p, &HistoryConfig::default());
    r.record(query("192.168.1.5", "next.example", QueryStatus::Cached));
    assert_eq!(r.tail(0, 100).queries[0].id, 7);
}

#[test]
fn privacy_levels_hide_before_anything_is_kept() {
    for (privacy, client, name, rows, total) in [
        (Privacy::Full, "192.168.1.5", "secret.example", 1, 1),
        (Privacy::HideClients, "0.0.0.0", "secret.example", 1, 1),
        (Privacy::HideDomains, "192.168.1.5", "*", 1, 1),
        (Privacy::Totals, "", "", 0, 1),
        (Privacy::Off, "", "", 0, 0),
    ] {
        let d = tempfile::tempdir().unwrap();
        let p = file(&d);
        let r = start(
            &p,
            &HistoryConfig {
                privacy,
                ..HistoryConfig::default()
            },
        );
        // An IPv4 client on an IPv6 socket is the same client.
        r.record(query(
            "::ffff:192.168.1.5",
            "secret.example",
            QueryStatus::Blocked,
        ));
        let tail = r.tail(0, 10).queries;
        assert_eq!(tail.len(), rows, "{privacy:?}");
        r.shutdown();
        let got = stored(&p);
        assert_eq!(got.len(), rows, "{privacy:?}");
        for q in tail.iter().chain(&got) {
            assert_eq!(q.record.client, client.parse::<IpAddr>().unwrap());
            assert_eq!(q.record.qname, name);
            let reason = q.record.reason.as_ref().unwrap();
            assert_eq!(reason.kind, ReasonKind::Rule);
            assert_eq!(reason.cname.is_some(), privacy.keeps_domains());
            assert_eq!(reason.source.is_some(), privacy.keeps_domains());
            assert_eq!(q.record.group.is_some(), privacy.keeps_clients());
        }
        let mut reader = SqliteReader::new(&p, 256);
        let sum: u64 = reader
            .rollup(0)
            .unwrap()
            .iter()
            .map(|h| h.totals.stopped())
            .sum();
        assert_eq!(sum, total, "{privacy:?}");
        let names = reader.top_n(TopKind::BlockedNames, 0, 5).unwrap();
        assert_eq!(names.len(), usize::from(privacy.keeps_domains()));
        assert_eq!(
            reader.clients(0).unwrap().len(),
            usize::from(privacy.keeps_clients())
        );
        // Not even in the raw bytes.
        let raw = std::fs::read(&p).unwrap();
        if !privacy.keeps_domains() {
            assert!(!raw.windows(6).any(|w| w == b"secret" || w == b"cloak."));
        }
        if !privacy.keeps_clients() {
            assert!(!raw.windows(11).any(|w| w == b"192.168.1.5"));
            assert!(!raw.windows(8).any(|w| w == b"02:00:00"));
        }
    }
}

#[test]
fn excluded_clients_and_domains_are_never_counted() {
    let d = tempfile::tempdir().unwrap();
    let p = file(&d);
    let r = start(
        &p,
        &HistoryConfig {
            exclude_clients: vec!["192.168.9.0/24".into()],
            exclude_domains: vec!["Bank.example.".into()],
            ..HistoryConfig::default()
        },
    );
    r.record(query("192.168.9.7", "a.example", QueryStatus::Cached));
    r.record(query(
        "192.168.1.7",
        "www.bank.example",
        QueryStatus::Cached,
    ));
    r.record(query("192.168.1.7", "bank.example", QueryStatus::Cached));
    r.record(query("192.168.1.7", "notbank.example", QueryStatus::Cached));
    // New settings work from the next query on.
    r.configure(
        &HistoryConfig {
            exclude_clients: vec!["192.168.1.7".into()],
            ..HistoryConfig::default()
        },
        Profile::Lite,
    );
    r.record(query("192.168.1.7", "b.example", QueryStatus::Cached));
    r.shutdown();
    let names: Vec<_> = stored(&p).into_iter().map(|q| q.record.qname).collect();
    assert_eq!(names, ["notbank.example"]);
    let sum: u64 = SqliteReader::new(&p, 256)
        .rollup(0)
        .unwrap()
        .iter()
        .map(|h| h.totals.all())
        .sum();
    assert_eq!(sum, 1);
}

#[test]
fn a_flood_of_refused_queries_is_counted_not_listed() {
    let d = tempfile::tempdir().unwrap();
    let p = file(&d);
    let r = start(&p, &HistoryConfig::default());
    for _ in 0..50_000 {
        r.record(query(
            "192.168.1.66",
            "flood.example",
            QueryStatus::RateLimited,
        ));
    }
    r.record(query("192.168.1.5", "normal.example", QueryStatus::Cached));
    r.shutdown();
    let rows = stored(&p).len();
    assert!(rows < 100, "{rows} rows");
    let hours = SqliteReader::new(&p, 256).rollup(0).unwrap();
    assert_eq!(
        hours.iter().map(|h| h.totals.rate_limited).sum::<u64>(),
        50_000
    );
}

/// Without a usable directory the newest queries still show in the UI.
#[test]
fn a_broken_disk_leaves_the_ring() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("no/such/dir/history.db");
    let r = start(&p, &HistoryConfig::default());
    for n in 0..2_500 {
        r.record(query(
            "192.168.1.5",
            &format!("n{n}.example"),
            QueryStatus::Cached,
        ));
    }
    let t = r.tail(0, 5_000);
    assert_eq!(t.health.state, HistoryState::MemoryOnly);
    assert!(t.health.error.is_some());
    assert_eq!(t.queries.len(), 2_000);
    assert_eq!(t.health.dropped, 500);
    assert_eq!(t.queries.last().unwrap().record.qname, "n2499.example");
    // The directory comes back (for example a late mount).
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    r.shutdown();
    assert_eq!(stored(&p).len(), 2_000);
}

#[test]
fn a_file_damaged_while_in_use_is_replaced() {
    let d = tempfile::tempdir().unwrap();
    let p = file(&d);
    let r = start(&p, &HistoryConfig::default());
    for n in 0..900 {
        r.record(query(
            "192.168.1.5",
            &format!("n{n}.example"),
            QueryStatus::Cached,
        ));
    }
    r.shutdown();
    let mut bytes = std::fs::read(&p).unwrap();
    for b in bytes.iter_mut().skip(4096 * 3) {
        *b ^= 0x5a;
    }
    std::fs::write(&p, bytes).unwrap();
    let r = start(&p, &HistoryConfig::default());
    r.record(query("192.168.1.5", "after.example", QueryStatus::Cached));
    r.flush();
    wait("a new file", || {
        let t = r.tail(0, 10);
        t.health.set_aside.is_some() && t.queries.is_empty() && t.health.state == HistoryState::Ok
    });
    let names: Vec<_> = stored(&p).into_iter().map(|q| q.record.qname).collect();
    assert_eq!(names, ["after.example"]);
    assert!(d.path().join("history.db.damaged").exists());
}

#[test]
fn clear_empties_ring_and_file() {
    let d = tempfile::tempdir().unwrap();
    let p = file(&d);
    let r = start(&p, &HistoryConfig::default());
    r.record(query("192.168.1.5", "one.example", QueryStatus::Cached));
    r.flush();
    wait("flush", || r.tail(0, 10).flushed_id == 1);
    r.record(query("192.168.1.5", "two.example", QueryStatus::Cached));
    r.clear();
    assert!(r.tail(0, 10).queries.is_empty());
    wait("clear", || stored(&p).is_empty());
    r.record(query("192.168.1.5", "three.example", QueryStatus::Cached));
    r.shutdown();
    let q = stored(&p);
    assert_eq!((q.len(), q[0].id), (1, 3));
}

/// Eight threads record as fast as they can; nothing is lost or doubled as
/// long as the writer keeps up, and recording never waits for the disk.
#[test]
fn many_threads_record_at_once() {
    let d = tempfile::tempdir().unwrap();
    let p = file(&d);
    let r = Recorder::start(&p, &HistoryConfig::default(), Profile::Standard);
    let slowest = std::thread::scope(|s| {
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let r = &r;
                s.spawn(move || {
                    let mut slowest = Duration::ZERO;
                    for n in 0..5_000 {
                        let q = query(
                            "192.168.1.5",
                            &format!("t{t}-{}.example", n % 400),
                            QueryStatus::Cached,
                        );
                        let t = Instant::now();
                        r.record(q);
                        slowest = slowest.max(t.elapsed());
                    }
                    slowest
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .max()
            .unwrap()
    });
    r.shutdown();
    let dropped = r.health().dropped;
    let sum: u64 = SqliteReader::new(&p, 256)
        .rollup(0)
        .unwrap()
        .iter()
        .map(|h| h.totals.all())
        .sum();
    assert_eq!(sum + dropped, 40_000);
    assert!(
        slowest < Duration::from_millis(500),
        "record() took {slowest:?}"
    );
}
