//! The live query log over a real connection.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    dead_code,
    unreachable_pub
)]

mod common;

use std::time::Duration;

use common::{Device, Who, query};
use ruddi_common::querylog::{LoggedQuery, QueryStatus};
use ruddi_history::{HistoryStore as _, SqliteStore};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

struct Stream {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    text: String,
}

impl Stream {
    /// The answer to the request, up to the end of the headers.
    async fn open(d: &Device, who: &Who, query: &str, header: &str) -> Self {
        let mut tls = d.connect(&[]).await;
        let head = format!(
            "GET /api/v1/queries/live?{query} HTTP/1.1\r\nhost: ruddi\r\ncookie: {}\r\n{header}\r\n",
            who.cookie.as_deref().unwrap()
        );
        tls.write_all(head.as_bytes()).await.unwrap();
        let mut s = Self {
            tls,
            text: String::new(),
        };
        while !s.text.contains("\r\n\r\n") {
            assert!(s.read().await, "{}", s.text);
        }
        s
    }

    async fn read(&mut self) -> bool {
        let mut buf = [0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), self.tls.read(&mut buf))
            .await
            .expect("nothing for 5 seconds");
        let n = n.unwrap_or(0);
        self.text += std::str::from_utf8(&buf[..n]).unwrap();
        n > 0
    }

    /// Names of the next events.
    async fn names(&mut self, count: usize) -> Vec<String> {
        while self.text.matches("}\n\n").count() < count {
            assert!(self.read().await, "ended: {}", self.text);
        }
        let mut out = Vec::new();
        for event in std::mem::take(&mut self.text).split("\n\n") {
            let Some(data) = event.lines().find_map(|l| l.strip_prefix("data: ")) else {
                continue;
            };
            let v: Value = serde_json::from_str(data).unwrap();
            let id = event.lines().find_map(|l| l.strip_prefix("id: ")).unwrap();
            assert!(event.contains("event: query\n"));
            assert!(id == v["id"].as_str().unwrap() || id.ends_with(v["id"].as_str().unwrap()));
            out.push(v["qname"].as_str().unwrap().to_owned());
        }
        out
    }

    /// The last chunk comes; the connection can be used again.
    async fn ends(&mut self) {
        while !self.text.ends_with("0\r\n\r\n") {
            assert!(self.read().await);
        }
    }
}

fn some(ids: std::ops::RangeInclusive<u64>, name: &str) -> Vec<LoggedQuery> {
    let now = ruddi_apid::clock::now_ms();
    ids.map(|i| {
        let status = if i % 10 == 0 {
            QueryStatus::Blocked
        } else {
            QueryStatus::Cached
        };
        query(i, now, "10.0.0.2", &format!("{name}{i}"), status)
    })
    .collect()
}

#[tokio::test]
async fn new_queries_arrive_once_and_in_order() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let store = |q: Vec<LoggedQuery>| {
        let path = d.dir.path().join("history.db");
        let (mut s, _) = SqliteStore::open(&path, 512, ruddi_common::unix_now()).unwrap();
        s.append_batch(&q.iter().collect::<Vec<_>>()).unwrap();
        s.close().unwrap();
    };
    store(some(1..=10, "q"));
    let set = |flushed: u64, live: Vec<LoggedQuery>| {
        let mut w = d.world();
        w.flushed_id = flushed;
        w.live = live;
    };
    set(10, some(11..=12, "q"));

    // From now on, and after something that was seen already.
    let mut new = Stream::open(&d, &jo, "", "").await;
    assert!(new.text.contains("content-type: text/event-stream\r\n"));
    assert!(new.text.contains("cache-control: no-store\r\n"));
    let mut old = Stream::open(&d, &jo, "after=1", "last-event-id: 0000009\r\n").await;
    let mut blocked = Stream::open(&d, &jo, "after=0&status=blocked", "").await;
    assert_eq!(old.names(3).await, ["q10", "q11", "q12"]);
    assert_eq!(blocked.names(1).await, ["q10"]);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    d.world().live.extend(some(13..=13, "q"));
    assert_eq!(new.names(1).await, ["q13"]);
    assert_eq!(old.names(1).await, ["q13"]);

    // Two are written before anybody asked for them.
    store(some(11..=21, "q"));
    set(21, some(22..=22, "q"));
    let more: Vec<String> = (14..=22).map(|i| format!("q{i}")).collect();
    assert_eq!(new.names(9).await, more);
    assert_eq!(old.names(9).await, more);
    assert_eq!(blocked.names(1).await, ["q20"]);

    // dnsd crashed: 22 is gone, and another one has its number.
    set(21, vec![]);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    set(21, some(22..=23, "again"));
    assert_eq!(new.names(2).await, ["again22", "again23"]);

    // Signing out ends them.
    let a = d.call(&jo, "POST", "/auth/logout", None).await;
    assert_eq!(a.status, 204);
    for s in [&mut new, &mut old, &mut blocked] {
        s.ends().await;
    }
}

#[tokio::test]
async fn there_is_a_limit() {
    let d = Device::start().await;
    let jo = d.claim().await;
    let live = async |query: &str| {
        d.call(&jo, "GET", &format!("/queries/live?{query}"), None)
            .await
    };
    assert_eq!(live("after=x").await.fields(), ["/after"]);
    assert_eq!(live("qtype=-").await.fields(), ["/qtype"]);
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(Stream::open(&d, &jo, "", "").await);
    }
    let a = live("").await;
    assert_eq!(
        (a.status.as_u16(), &a.headers["retry-after"]),
        (429, &"30".into())
    );
    // Closing one makes room.
    drop(open.pop());
    let mut last = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let s = Stream::open(&d, &jo, "", "").await;
        if s.text.starts_with("HTTP/1.1 200") {
            last = Some(s);
            break;
        }
    }
    assert!(last.is_some());
    let page = d.get(&jo, "/queries").await;
    assert_eq!(page["items"], json!([]));
}
