//! A stand-in device for work on the web UI: the real API daemon with a
//! week of made-up history, and other daemons that only pretend.
//!
//! `cargo run -p ruddi-apid --example dev_device -- ../ruddi-webui/dist`
//! then open <https://127.0.0.1:8443>. Setup code: 7KQ4-M2XP-9HDA.

#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    dead_code,
    unreachable_pub
)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::path::Path;

use ruddi_apid::clock;
use ruddi_common::dnsctl::ListStatus;
use ruddi_common::querylog::{Dnssec, LoggedQuery, QueryRecord, QueryStatus, Reason, ReasonKind};
use ruddi_history::{HistoryStore as _, SqliteStore};

const CONFIG: &str = r#"schema = 1

[[dns.groups]]
id = "kids"
name = "Kids"
description = "Tablets and the console"

[[dns.lists]]
name = "ads"
title = "Ads and trackers"
url = "https://lists.example/ads.txt"

[[dns.lists]]
name = "malware"
title = "Malware"
url = "https://lists.example/malware.txt"
groups = ["default", "kids"]

[[dns.rules]]
id = 1
match = "subtree"
value = "games.example"
groups = ["kids"]
comment = "School nights"
created = 1790000000

[[dns.rules]]
id = 2
action = "allow"
value = "shop.example"

[[dns.clients]]
match = "aa:bb:cc:dd:ee:03"
name = "Tablet"
groups = ["kids"]

[[dns.records]]
name = "nas"
type = "A"
value = "192.168.1.10"
comment = "Backups"

[[dns.forwarders]]
zone = "192.168.1.0/24"
servers = ["192.168.1.1"]
"#;

/// One query every four minutes for a week.
fn history(now: i64) -> Vec<LoggedQuery> {
    let names = [
        "www", "news", "mail", "video", "cdn", "ads", "games", "shop",
    ];
    (1..=2520_u64)
        .map(|id| {
            let n = usize::try_from(id * 7919 % 101).unwrap();
            let name = names[n % names.len()];
            let client = u8::try_from(n % 5).unwrap();
            let (status, reason) = match name {
                "ads" => (
                    QueryStatus::Blocked,
                    Some(Reason::from_source(ReasonKind::List, "ads")),
                ),
                "games" if client == 3 => (
                    QueryStatus::Blocked,
                    Some(Reason::from_source(ReasonKind::Rule, "1")),
                ),
                _ if n % 3 == 0 => (QueryStatus::Cached, None),
                _ => (QueryStatus::Forwarded, None),
            };
            let is_forwarded = status == QueryStatus::Forwarded;
            LoggedQuery {
                id,
                record: QueryRecord {
                    time_ms: now - i64::try_from(2520 - id).unwrap() * 240_000,
                    client: [192, 168, 1, 20 + client].into(),
                    mac: format!("aa:bb:cc:dd:ee:{client:02x}").parse().ok(),
                    group: None,
                    qname: format!("{name}.example"),
                    qtype: if n % 2 == 0 { 1 } else { 28 },
                    status,
                    reason,
                    upstream: is_forwarded.then(|| "tls://9.9.9.9#dns.quad9.net".into()),
                    latency_us: Some(if is_forwarded { 18_400 } else { 90 }),
                    rcode: 0,
                    dnssec: Dnssec::Unknown,
                },
            }
        })
        .collect()
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().map(Result::unwrap) {
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ui = std::env::args()
        .nth(1)
        .unwrap_or_else(|| panic!("which folder has the web UI?"));
    let all = history(clock::now_ms());
    let (stored, live) = all.split_at(2510);
    let device = common::Device::start_at(["127.0.0.1:8443", "127.0.0.1:8080"], |dir| {
        copy(Path::new(&ui), &dir.join("ui"));
        let now = ruddi_common::unix_now();
        let (mut store, _) = SqliteStore::open(&dir.join("history.db"), 512, now).unwrap();
        store
            .append_batch(&stored.iter().collect::<Vec<_>>())
            .unwrap();
        store.close().unwrap();
    })
    .await;
    {
        let list = |name: &str, entries, last_error: Option<&str>| ListStatus {
            name: name.into(),
            kind: "block".into(),
            enabled: true,
            groups: vec![],
            entries,
            last_success: Some(ruddi_common::unix_now() - 7000),
            last_error: last_error.map(Into::into),
            invalid_lines: 3,
        };
        let mut world = device.world();
        world.config = CONFIG.into();
        world.live = live.to_vec();
        world.flushed_id = 2510;
        world.lists = vec![
            list("ads", 81_234, None),
            list("malware", 402_118, Some("HTTP status 503")),
        ];
    }
    println!("https://{} is ready", device.https);
    std::future::pending::<()>().await;
}
