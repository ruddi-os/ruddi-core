//! The query log's filter from a URL, as `GET /api/v1/queries` takes it:
//! reading it must never panic, and whatever is accepted must be a search
//! that the history can run.
#![no_main]

use std::cell::RefCell;
use std::net::IpAddr;
use std::time::Duration;

use axum::extract::Query;
use libfuzzer_sys::fuzz_target;
use ruddi_apid::api::queries::{QueryParams, parse_filter};
use ruddi_common::querylog::{Dnssec, LoggedQuery, QueryRecord, QueryStatus};
use ruddi_history::{HistoryReader as _, HistoryStore as _, SqliteStore};

fn store() -> SqliteStore {
    let path = std::env::temp_dir().join(format!("ruddi-fuzz-{}.db", std::process::id()));
    let (mut store, _) = SqliteStore::open(&path, 256, 1_800_000_000).expect("open");
    let all: Vec<LoggedQuery> = (1..=50_u16)
        .map(|n| LoggedQuery {
            id: n.into(),
            record: QueryRecord {
                time_ms: 1_800_000_000_000 + i64::from(n),
                client: IpAddr::from([192, 168, 1, 2]),
                mac: None,
                group: None,
                qname: format!("n{n}.exa%mple_\\"),
                qtype: n,
                status: QueryStatus::Cached,
                reason: None,
                upstream: None,
                latency_us: None,
                rcode: 0,
                dnssec: Dnssec::Unknown,
            },
        })
        .collect();
    store
        .append_batch(&all.iter().collect::<Vec<_>>())
        .expect("append");
    store
}

thread_local! {
    static STORE: RefCell<SqliteStore> = RefCell::new(store());
}

fuzz_target!(|data: &[u8]| {
    let Ok(uri) = axum::http::Uri::builder()
        .path_and_query([b"/api/v1/queries?", data].concat())
        .build()
    else {
        return;
    };
    let Ok(Query(params)) = Query::<QueryParams>::try_from_uri(&uri) else {
        return;
    };
    let Ok((filter, cursor)) = parse_filter(&params, |_| vec![IpAddr::from([192, 168, 1, 2])])
    else {
        return;
    };
    STORE.with_borrow_mut(|s| {
        let page = s
            .query_page(&filter, cursor, 20, Duration::from_secs(5))
            .expect("search");
        assert!(page.queries.len() <= 20);
        assert!(page.queries.iter().all(|q| cursor.is_none_or(|c| q.id < c)));
    });
});
