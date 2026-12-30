//! The store against a simple in-memory model, plus everything that can go
//! wrong with the file.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::type_complexity
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use proptest::prelude::*;
use ruddi_common::querylog::{
    Dnssec, LoggedQuery, Mac, QueryRecord, QueryStatus, Reason, ReasonKind, SetAsideReason,
};
use ruddi_history::{
    HOUR_MS, HistoryError, HistoryReader, HistoryStore, Nearby, QueryFilter, Retention,
    SqliteReader, SqliteStore, StatusFilter, TopKind,
};

const T0: i64 = 1_750_000_000_000 - 1_750_000_000_000 % (24 * HOUR_MS);
const NOW: u64 = 1_750_000_000;
const LONG: Duration = Duration::from_secs(60);
const KEEP: Retention = Retention {
    query_days: 30,
    stats_days: 365,
    max_bytes: 256 << 20,
};

fn query(id: u64, time_ms: i64, client: u8, name: &str, status: QueryStatus) -> LoggedQuery {
    let reason = status
        .is_blocked()
        .then(|| Reason::from_source(ReasonKind::List, "ads"));
    LoggedQuery {
        id,
        record: QueryRecord {
            time_ms,
            client: IpAddr::from([192, 168, 1, client]),
            mac: None,
            group: None,
            qname: name.into(),
            qtype: 1,
            status,
            reason,
            upstream: (status == QueryStatus::Forwarded)
                .then(|| "tls://9.9.9.9#dns.quad9.net".into()),
            latency_us: Some(1500),
            rcode: 0,
            dnssec: Dnssec::Unknown,
        },
    }
}

fn open(p: &Path) -> SqliteStore {
    let (s, r) = SqliteStore::open(p, 512, NOW).unwrap();
    assert_eq!(r.set_aside, None);
    s
}

fn append(s: &mut SqliteStore, q: &[LoggedQuery]) {
    s.append_batch(&q.iter().collect::<Vec<_>>()).unwrap();
}

fn all_pages(r: &mut impl HistoryReader, f: &QueryFilter, limit: usize) -> Vec<LoggedQuery> {
    let mut out = Vec::new();
    let mut before = None;
    loop {
        let p = r.query_page(f, before, limit, LONG).unwrap();
        assert!(p.queries.len() <= limit);
        out.extend(p.queries);
        match p.next {
            Some(n) => before = Some(n),
            None => return out,
        }
    }
}

#[test]
fn a_record_comes_back_as_it_went_in() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    let mut s = open(&p);
    let full = LoggedQuery {
        id: 7,
        record: QueryRecord {
            time_ms: T0 + 123,
            client: "2001:db8::5".parse().unwrap(),
            mac: Some(Mac([2, 1, 2, 3, 4, 5])),
            group: Some("kids".into()),
            qname: "shop.example".into(),
            qtype: 65,
            status: QueryStatus::Blocked,
            reason: Some(Reason::from_source(ReasonKind::Rule, "12").via_cname("t.example")),
            upstream: Some("https://1.1.1.2/dns-query#x.example".into()),
            latency_us: Some(4_000_000_000),
            rcode: 4095,
            dnssec: Dnssec::Secure,
        },
    };
    let mut bare = query(8, T0 + 124, 1, "", QueryStatus::Local);
    bare.record.latency_us = None;
    bare.record.reason = Some(Reason::new(ReasonKind::Special));
    append(&mut s, &[full.clone(), bare.clone()]);
    let got = all_pages(&mut s, &QueryFilter::default(), 10);
    // The MAC is kept per client, not per query.
    let mut want = full;
    want.record.mac = None;
    assert_eq!(got, vec![bare, want]);
    let c = s.clients(0).unwrap();
    assert_eq!(c.len(), 2);
    let v6 = c.iter().find(|c| c.addr.is_ipv6()).unwrap();
    assert_eq!(v6.mac, Some(Mac([2, 1, 2, 3, 4, 5])));
    assert_eq!(
        (v6.first_seen, v6.count.total, v6.count.blocked),
        (T0 / 1000, 1, 1)
    );
    // The same device under another address, later.
    let near = |last_seen, hostname: Option<&str>| Nearby {
        addr: IpAddr::from([192, 168, 1, 77]),
        mac: Mac([2, 1, 2, 3, 4, 5]),
        hostname: hostname.map(str::to_owned),
        last_seen: T0 / 1000 + last_seen,
    };
    s.note_nearby(&[near(60, Some("tablet")), near(90, None)])
        .unwrap();
    let c = s.clients(0).unwrap();
    let v4 = c.iter().find(|c| c.addr == near(0, None).addr).unwrap();
    assert_eq!(
        (v4.first_seen, v4.last_seen, v4.count.total),
        (T0 / 1000 + 60, T0 / 1000 + 90, 0)
    );
    let v6 = c.iter().find(|c| c.addr.is_ipv6()).unwrap();
    assert_eq!(v6.hostname.as_deref(), Some("tablet"));
    assert_eq!(
        s.reasons(0).unwrap(),
        vec![
            (ReasonKind::Rule, "12".to_string(), 1),
            (ReasonKind::Special, String::new(), 1)
        ]
    );
}

#[test]
fn a_time_from_a_wrong_clock_does_not_stay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("h.db");
    let (mut store, _) = SqliteStore::open(&path, 512, 0).unwrap();
    let seen = |at: i64| Nearby {
        addr: "10.0.0.2".parse().unwrap(),
        mac: "aa:bb:cc:dd:ee:02".parse().unwrap(),
        hostname: None,
        last_seen: at,
    };
    let now = i64::try_from(ruddi_common::unix_now()).unwrap();
    let year = 365 * 86_400;
    let mut times = |at: &[i64]| {
        store
            .note_nearby(&at.iter().map(|t| seen(*t)).collect::<Vec<_>>())
            .unwrap();
        let c = store.clients(0).unwrap();
        (c[0].first_seen, c[0].last_seen)
    };
    // The clock was a year ahead, then somebody set it right.
    assert_eq!(times(&[now + year]), (now + year, now + year));
    assert_eq!(times(&[now]), (now, now));
    // It is not lost because an older note comes later.
    assert_eq!(times(&[now + 100, now - 3 * 86_400]), (now, now + 100));
}

#[test]
fn a_client_was_last_seen_at_its_last_query() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("h.db");
    let mut s = open(&path);
    let mac = "aa:bb:cc:dd:ee:01".parse().unwrap();
    let mut batch: Vec<_> = (0..3)
        .map(|i| {
            query(
                i + 1,
                T0 + i64::try_from(i).unwrap() * 60_000,
                7,
                "a.example",
                QueryStatus::Cached,
            )
        })
        .collect();
    // The neighbour table learnt the address after the first query.
    batch[1].record.mac = Some(mac);
    append(&mut s, &batch);
    let clients = s.clients(0).unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].first_seen, T0 / 1000);
    assert_eq!(clients[0].last_seen, T0 / 1000 + 120);
    assert_eq!(clients[0].mac, Some(mac));
}

fn status_strategy() -> impl Strategy<Value = QueryStatus> {
    prop_oneof![
        4 => Just(QueryStatus::Forwarded),
        4 => Just(QueryStatus::Cached),
        1 => Just(QueryStatus::Local),
        3 => Just(QueryStatus::Blocked),
        1 => Just(QueryStatus::RateLimited),
    ]
}

const NAMES: [&str; 8] = [
    "example.com",
    "www.example.com",
    "ads.example.net",
    "track.ads.example.net",
    "a_b%c.example.org",
    "nas.home.arpa",
    "x",
    "",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Paging with any filter gives exactly what a full scan would, and the
    /// statistics match a recount. Time mostly moves on, but jumps back
    /// sometimes (clock corrections).
    #[test]
    fn store_matches_model(
        rows in prop::collection::vec(
            (-1_800_000i64..7_200_000, 1u8..5, 0usize..NAMES.len(), status_strategy(), 0u16..3), 1..160),
        batch in 1usize..40,
        limit in 1usize..12,
        part in prop::option::of(prop_oneof![
            Just("example"), Just("ADS"), Just("%"), Just("_b"), Just("nothing"), Just("")]),
        clients in prop::option::of(prop::collection::vec(1u8..7, 0..3)),
        status in prop_oneof![
            Just(StatusFilter::All), Just(StatusFilter::Allowed), Just(StatusFilter::Blocked)],
        qtype in prop::option::of(0u16..3),
        list in prop::option::of(prop_oneof![Just("ads"), Just("more"), Just("1")]),
        time in prop::option::of((-1_800_000i64..160_000_000, 0i64..40_000_000)),
        half_open in any::<bool>(),
        after in prop_oneof![3 => Just(0u64), 1 => 0u64..160],
        from_hour in 0i64..80,
    ) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("history.db");
        let mut s = open(&p);
        let mut t = T0 + HOUR_MS;
        let log: Vec<LoggedQuery> = rows.iter().zip(1u64..).map(|((dt, c, n, st, qt), id)| {
            t += dt;
            let mut q = query(id, t, *c, NAMES[*n], *st);
            q.record.qtype = *qt;
            // Lists and rules, also for names that were let through.
            let kinds = [ReasonKind::List, ReasonKind::AllowList, ReasonKind::Rule];
            q.record.reason = match id % 7 {
                0..3 => Some(Reason::from_source(kinds[id as usize % 7], "ads")),
                3 => Some(Reason::from_source(ReasonKind::List, "more").via_cname("x")),
                4 => Some(Reason::from_source(ReasonKind::Rule, "1")),
                _ => None,
            };
            q
        }).collect();
        for b in log.chunks(batch) {
            append(&mut s, b);
        }
        let f = QueryFilter {
            clients: clients.map(|c| c.iter().map(|c| IpAddr::from([192, 168, 1, *c])).collect()),
            domain: part.map(str::to_owned),
            status,
            qtype,
            list: list.map(str::to_owned),
            after,
            from: time.map(|(from, _)| T0 + from),
            to: time.filter(|_| !half_open).map(|(from, len)| T0 + from + len),
        };
        let want: Vec<LoggedQuery> = log.iter().rev().filter(|q| f.matches(q)).cloned().collect();
        prop_assert_eq!(&all_pages(&mut s, &f, limit), &want);
        let mut reader = SqliteReader::new(&p, 256);
        prop_assert_eq!(&all_pages(&mut reader, &f, limit), &want);
        // No time at all still gets to the end, just in more pages.
        let mut before = None;
        let mut got = Vec::new();
        loop {
            let pg = reader.query_page(&f, before, limit, Duration::ZERO).unwrap();
            got.extend(pg.queries);
            match pg.next { Some(n) => before = Some(n), None => break }
        }
        prop_assert_eq!(&got, &want);
        prop_assert_eq!(reader.last_id().unwrap(), log.len() as u64);

        // Statistics, before and after the days are summed up.
        for pass in 0..2 {
            let from = T0 / HOUR_MS + from_hour;
            let since: Vec<&LoggedQuery> =
                log.iter().filter(|q| q.record.time_ms.div_euclid(HOUR_MS) >= from).collect();
            let sum: u64 = s.rollup(from).unwrap().iter().map(|h| h.totals.all()).sum();
            prop_assert_eq!(sum, since.len() as u64);
            let stopped: u64 = s.rollup(from).unwrap().iter().map(|h| h.totals.stopped()).sum();
            for (kind, pick) in [
                (TopKind::AllowedNames, StatusFilter::Allowed),
                (TopKind::BlockedNames, StatusFilter::Blocked),
                (TopKind::Clients, StatusFilter::All),
            ] {
                let mut m: HashMap<String, u64> = HashMap::new();
                for q in &since {
                    if pick.matches(q.record.status) {
                        let key = if kind == TopKind::Clients { q.record.client.to_string() }
                            else { q.record.qname.clone() };
                        *m.entry(key).or_default() += 1;
                    }
                }
                let mut want: Vec<_> = m.into_iter().collect();
                want.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                if kind == TopKind::BlockedNames {
                    prop_assert_eq!(stopped, want.iter().map(|w| w.1).sum::<u64>());
                }
                want.truncate(5);
                prop_assert_eq!(s.top_n(kind, from, 5).unwrap(), want, "{:?} pass {}", kind, pass);
            }
            while s.prune(KEEP, T0 + 20 * 24 * HOUR_MS).unwrap() {}
        }
    }
}

#[test]
fn statistics_outlive_the_queries() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    let mut s = open(&p);
    let mut id = 0;
    let mut want: BTreeMap<i64, u64> = BTreeMap::new();
    for day in 0..60i64 {
        let mut batch = Vec::new();
        for n in 0..50 {
            id += 1;
            let t = T0 + (day * 24 + n % 24) * HOUR_MS + n;
            *want.entry(t / HOUR_MS).or_default() += 1;
            let name = if n < 20 {
                "big.example".into()
            } else {
                format!("n{day}-{n}.example")
            };
            let st = if n % 5 == 0 {
                QueryStatus::Blocked
            } else {
                QueryStatus::Cached
            };
            batch.push(query(id, t, (n % 3) as u8 + 1, &name, st));
        }
        append(&mut s, &batch);
    }
    let now = T0 + 60 * 24 * HOUR_MS;
    let keep = Retention {
        query_days: 7,
        stats_days: 40,
        max_bytes: 64 << 20,
    };
    let mut steps = 0;
    while s.prune(keep, now).unwrap() {
        steps += 1;
        assert!(steps < 100, "pruning does not end");
    }
    let raw = all_pages(&mut s, &QueryFilter::default(), 200);
    let oldest = raw.last().unwrap().record.time_ms;
    assert!(oldest >= now - 7 * 24 * HOUR_MS && oldest < now - 6 * 24 * HOUR_MS);
    assert_eq!(raw.len(), 7 * 50);
    let first = (now - 40 * 24 * HOUR_MS) / HOUR_MS;
    let hours = s.rollup(0).unwrap();
    assert_eq!(hours.first().unwrap().hour, first);
    let sum: u64 = hours.iter().map(|h| h.totals.all()).sum();
    assert_eq!(sum, want.range(first..).map(|(_, n)| n).sum::<u64>());
    // 16 of the 20 daily queries for this name were answered, 4 blocked.
    let top = s.top_n(TopKind::AllowedNames, 0, 1).unwrap();
    assert_eq!(top, vec![("big.example".to_string(), 40 * 16)]);
    assert_eq!(s.top_n(TopKind::BlockedNames, 0, 1).unwrap()[0].1, 40 * 4);
    let from = (now - 3 * 24 * HOUR_MS) / HOUR_MS;
    assert_eq!(
        s.top_n(TopKind::AllowedNames, from, 1).unwrap()[0].1,
        3 * 16
    );
    let clients: u64 = s.clients(0).unwrap().iter().map(|c| c.count.total).sum();
    assert_eq!(clients, 40 * 50);
    // Names only the deleted days used are gone.
    let f = QueryFilter {
        domain: Some("n0-".into()),
        ..QueryFilter::default()
    };
    assert!(all_pages(&mut s, &f, 10).is_empty());
    s.quick_check().unwrap();
}

#[test]
fn the_size_limit_holds() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    let mut s = open(&p);
    let keep = Retention {
        query_days: 3000,
        stats_days: 3000,
        max_bytes: 2 << 20,
    };
    let mut id = 0;
    for hour in 0..120i64 {
        let batch: Vec<_> = (0..1500)
            .map(|n| {
                id += 1;
                query(
                    id,
                    T0 + hour * HOUR_MS + n,
                    1,
                    &format!("n{}.example", n % 300),
                    QueryStatus::Cached,
                )
            })
            .collect();
        append(&mut s, &batch);
        while s.prune(keep, T0 + hour * HOUR_MS).unwrap() {}
        s.checkpoint(true).unwrap();
        let on_disk = fs::metadata(&p).unwrap().len();
        // One batch comes in before pruning can answer it.
        assert!(
            on_disk < (2 << 20) + 256 * 1024,
            "hour {hour}: {on_disk} bytes"
        );
    }
    let left = all_pages(&mut s, &QueryFilter::default(), 5000);
    assert_eq!(left.first().unwrap().id, id);
    assert!(left.len() > 20_000, "only {} left", left.len());
    // The totals still know everything.
    let total: u64 = s.rollup(0).unwrap().iter().map(|h| h.totals.all()).sum();
    assert_eq!(total, id);
    s.quick_check().unwrap();
}

#[test]
fn ids_go_on_after_a_restart() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    let mut s = open(&p);
    append(&mut s, &[query(1, T0, 1, "a.example", QueryStatus::Cached)]);
    s.close().unwrap();
    let (mut s, r) = SqliteStore::open(&p, 512, NOW).unwrap();
    assert!(!r.unclean);
    assert_eq!(s.last_id().unwrap(), 1);
    append(&mut s, &[query(2, T0, 1, "a.example", QueryStatus::Cached)]);
    drop(s); // as after a crash
    let (mut s, r) = SqliteStore::open(&p, 512, NOW).unwrap();
    assert!(r.unclean);
    assert_eq!(s.last_id().unwrap(), 2);
    s.quick_check().unwrap();
}

#[test]
fn garbage_and_foreign_files_are_set_aside() {
    let make: [(&str, fn(&Path)); 3] = [
        ("garbage", |p| {
            fs::write(p, b"this is not a database at all, really not").unwrap()
        }),
        ("zeros", |p| {
            let mut v = b"SQLite format 3\0".to_vec();
            v.resize(8192, 0);
            fs::write(p, v).unwrap();
        }),
        ("another database", |p| {
            let c = rusqlite::Connection::open(p).unwrap();
            c.execute_batch("CREATE TABLE x(y); PRAGMA user_version = 1;")
                .unwrap();
        }),
    ];
    for (what, make) in make {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("history.db");
        make(&p);
        let before = fs::read(&p).unwrap();
        let (mut s, r) = SqliteStore::open(&p, 512, NOW).unwrap();
        let aside = r.set_aside.unwrap_or_else(|| panic!("{what} was accepted"));
        assert_eq!((aside.why, aside.at), (SetAsideReason::Damaged, NOW));
        assert_eq!(
            fs::read(d.path().join(&aside.file)).unwrap(),
            before,
            "{what}"
        );
        append(&mut s, &[query(1, T0, 1, "a.example", QueryStatus::Cached)]);
        assert_eq!(s.last_id().unwrap(), 1);
    }
}

#[test]
fn a_newer_file_is_kept_for_the_release_that_wrote_it() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    let mut s = open(&p);
    append(&mut s, &[query(1, T0, 1, "a.example", QueryStatus::Cached)]);
    s.close().unwrap();
    rusqlite::Connection::open(&p)
        .unwrap()
        .execute_batch("PRAGMA user_version = 9")
        .unwrap();
    assert!(matches!(
        SqliteReader::new(&p, 256).last_id(),
        Err(HistoryError::Newer { found: 9, .. })
    ));
    let before = fs::read(&p).unwrap();
    let (mut s, r) = SqliteStore::open(&p, 512, NOW).unwrap();
    let aside = r.set_aside.unwrap();
    assert_eq!(
        (aside.why, aside.file.as_str()),
        (SetAsideReason::Newer, "history.db.v9")
    );
    assert_eq!(s.last_id().unwrap(), 0);
    s.close().unwrap();
    // Untouched, also by later starts.
    let (_s, r) = SqliteStore::open(&p, 512, NOW + 86_400 * 400).unwrap();
    assert_eq!(r.set_aside, None);
    assert_eq!(fs::read(d.path().join("history.db.v9")).unwrap(), before);
}

/// Fills a store and returns the paths of file and log, both in use.
fn filled(dir: &Path) -> (SqliteStore, std::path::PathBuf, std::path::PathBuf) {
    let p = dir.join("history.db");
    let mut s = open(&p);
    let mut id = 0;
    for b in 0..40i64 {
        let batch: Vec<_> = (0..200)
            .map(|n| {
                id += 1;
                query(
                    id,
                    T0 + b * 600_000 + n,
                    (n % 9) as u8,
                    &format!("n{}.example", (n * b) % 700),
                    QueryStatus::Cached,
                )
            })
            .collect();
        append(&mut s, &batch);
        if b == 20 {
            s.checkpoint(true).unwrap();
        }
    }
    (s, p, dir.join("history.db-wal"))
}

/// A power cut loses the end of the log. Whatever is left must open, pass
/// the check, and hold a prefix of the batches.
#[test]
fn a_cut_off_log_loses_only_the_last_batches() {
    let d = tempfile::tempdir().unwrap();
    let (s, p, wal) = filled(d.path());
    let (db, log) = (fs::read(&p).unwrap(), fs::read(&wal).unwrap());
    assert!(log.len() > 100_000);
    drop(s);
    let mut last = 0;
    for step in 0..=60usize {
        let cut = log.len() * step / 60;
        let e = tempfile::tempdir().unwrap();
        let q = e.path().join("history.db");
        fs::write(&q, &db).unwrap();
        // The end of the log may be there as garbage, not only missing.
        let mut l = log[..cut].to_vec();
        if step % 2 == 1 {
            l.extend(std::iter::repeat_n(0xa5u8, 5000));
        }
        fs::write(e.path().join("history.db-wal"), l).unwrap();
        let (mut s, r) = SqliteStore::open(&q, 512, NOW).unwrap();
        assert_eq!(r.set_aside, None, "cut at {cut}");
        assert!(r.unclean);
        s.quick_check().unwrap();
        let id = s.last_id().unwrap();
        assert!(
            id.is_multiple_of(200) && id >= 21 * 200 && id >= last,
            "{id} after {last}"
        );
        last = id;
        assert_eq!(
            all_pages(&mut s, &QueryFilter::default(), 1000).len() as u64,
            id
        );
        let total: u64 = s.rollup(0).unwrap().iter().map(|h| h.totals.all()).sum();
        assert_eq!(total, id);
    }
    assert_eq!(last, 40 * 200);
}

/// A power cut while the log is copied into the file: any mix of old and
/// new pages plus the complete log is repaired from the log.
#[test]
fn a_cut_during_a_checkpoint_loses_nothing() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, p, wal) = filled(d.path());
    let (old, log) = (fs::read(&p).unwrap(), fs::read(&wal).unwrap());
    s.checkpoint(true).unwrap();
    let new = fs::read(&p).unwrap();
    drop(s);
    for seed in 0..40u64 {
        let mut mixed = new.clone();
        for (i, page) in mixed.chunks_mut(4096).enumerate() {
            // A cheap mix of the seed and the page number.
            if (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ (i as u64).wrapping_mul(0xd1b5_4a32_d192_ed03))
                >> 62
                != 0
                && let Some(o) = old.get(i * 4096..(i + 1) * 4096)
            {
                page.copy_from_slice(o);
            }
        }
        let e = tempfile::tempdir().unwrap();
        let q = e.path().join("history.db");
        fs::write(&q, &mixed).unwrap();
        fs::write(e.path().join("history.db-wal"), &log).unwrap();
        let (mut s, r) = SqliteStore::open(&q, 512, NOW).unwrap();
        assert_eq!(r.set_aside, None);
        s.quick_check().unwrap();
        assert_eq!(s.last_id().unwrap(), 40 * 200);
    }
}

/// Damage in the middle of the file is found by the check or by a read;
/// never a panic, and a fresh file takes over.
#[test]
fn damaged_pages_are_found_and_replaced() {
    let d = tempfile::tempdir().unwrap();
    let (s, p, _) = filled(d.path());
    s.close().unwrap();
    let good = fs::read(&p).unwrap();
    let pages = good.len() / 4096;
    let mut found = 0;
    for page in 1..pages.min(60) {
        let mut bad = good.clone();
        for (i, b) in bad[page * 4096..(page + 1) * 4096].iter_mut().enumerate() {
            *b = b.wrapping_add((i % 251) as u8 + 1);
        }
        let e = tempfile::tempdir().unwrap();
        let q = e.path().join("history.db");
        fs::write(&q, &bad).unwrap();
        let (s, r) = SqliteStore::open(&q, 512, NOW).unwrap();
        if r.set_aside.is_some() {
            found += 1;
            continue;
        }
        if let Err(why) = s.quick_check() {
            found += 1;
            let (mut s, aside) = s.replace(&why, NOW).unwrap();
            assert_eq!(aside.why, SetAsideReason::Damaged);
            append(&mut s, &[query(1, T0, 1, "a.example", QueryStatus::Cached)]);
            s.quick_check().unwrap();
        }
    }
    assert!(found >= pages.min(60) - 2, "only {found} of {pages} found");
}

#[test]
fn old_damaged_files_do_not_stay_forever() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    fs::write(&p, b"garbage garbage garbage").unwrap();
    let now = ruddi_common::unix_now();
    let (_, r) = SqliteStore::open(&p, 512, now).unwrap();
    let aside = d.path().join(r.set_aside.unwrap().file);
    drop(SqliteStore::open(&p, 512, now + 86_400).unwrap());
    assert!(aside.exists());
    drop(SqliteStore::open(&p, 512, now + 8 * 86_400).unwrap());
    assert!(!aside.exists());
}

#[test]
fn clear_leaves_nothing_behind() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, p, _) = filled(d.path());
    s.checkpoint(true).unwrap();
    assert!(
        fs::read(&p)
            .unwrap()
            .windows(12)
            .any(|w| w == b"n123.example")
    );
    s.clear().unwrap();
    assert_eq!(s.last_id().unwrap(), 0);
    assert!(s.rollup(0).unwrap().is_empty());
    for entry in fs::read_dir(d.path()).unwrap() {
        let f = entry.unwrap().path();
        if f.extension().is_some_and(|e| e == "db-shm") {
            continue;
        }
        let bytes = fs::read(&f).unwrap();
        assert!(
            !bytes.windows(8).any(|w| w == b".example"),
            "{}",
            f.display()
        );
    }
}

#[test]
fn the_reader_follows_the_writer() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("history.db");
    let mut r = SqliteReader::new(&p, 256);
    assert!(matches!(r.last_id(), Err(HistoryError::Missing)));
    let mut s = open(&p);
    append(&mut s, &[query(1, T0, 1, "a.example", QueryStatus::Cached)]);
    assert_eq!(r.last_id().unwrap(), 1);
    append(&mut s, &[query(2, T0, 1, "a.example", QueryStatus::Cached)]);
    assert_eq!(r.last_id().unwrap(), 2);
    // Set aside and replaced: the reader moves to the new file.
    let (mut s, _) = s
        .replace(&HistoryError::Damaged("test".into()), NOW)
        .unwrap();
    assert_eq!(r.last_id().unwrap(), 0);
    append(&mut s, &[query(1, T0, 1, "b.example", QueryStatus::Cached)]);
    assert_eq!(r.last_id().unwrap(), 1);
    // Writer stopped, then back.
    s.close().unwrap();
    drop(r);
    let mut r = SqliteReader::new(&p, 256);
    assert_eq!(r.last_id().unwrap(), 1);
    let mut s = open(&p);
    append(&mut s, &[query(2, T0, 1, "b.example", QueryStatus::Cached)]);
    assert_eq!(r.last_id().unwrap(), 2);
}
