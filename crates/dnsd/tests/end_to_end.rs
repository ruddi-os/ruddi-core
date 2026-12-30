//! End-to-end: real sockets, a fake upstream on loopback, a compiled list
//! file, and queries over UDP and TCP.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::rdata::svcb::{IpHint, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, CNAME, HTTPS, NULL, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ruddi_dnsd::clientid::Neighbours;
use ruddi_dnsd::engine::Engine;
use ruddi_dnsd::server::{Server, Sockets};
use ruddi_listc::{Blocklist, Compiler, ListKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// What the fake upstream saw.
#[derive(Default)]
struct Seen {
    /// Queries per lower-case name.
    hits: HashMap<String, usize>,
    /// EDNS option codes in any query.
    options: Vec<u16>,
    /// Stop answering (an unreachable upstream).
    down: bool,
}

fn upstream_answer(req: &Message) -> Message {
    let q = &req.queries[0];
    let name = q.name().clone();
    let lower = name.to_lowercase().to_ascii();
    let mut resp = Message::response(req.metadata.id, OpCode::Query);
    resp.metadata.recursion_desired = true;
    resp.metadata.recursion_available = true;
    resp.add_queries(req.queries.clone());
    let a =
        |n: &Name, ip: &str| Record::from_rdata(n.clone(), 300, RData::A(A(ip.parse().unwrap())));
    let txt = |n: usize| {
        (0..n)
            .map(|i| {
                Record::from_rdata(
                    name.clone(),
                    300,
                    RData::TXT(
                        TXT::try_new(
                            [format!("{i:02}-{}", "x".repeat(57)).into_bytes()].into_iter(),
                        )
                        .unwrap(),
                    ),
                )
            })
            .collect::<Vec<_>>()
    };
    match (lower.as_str(), q.query_type()) {
        ("example.fixture.", RecordType::A) | ("ready.harness.fixture.", RecordType::A) => {
            resp.add_answer(a(&name, "11.53.0.1"));
        }
        ("secure.fixture.", RecordType::A) => {
            resp.add_answer(a(&name, "11.53.0.3"));
            resp.metadata.authentic_data = true;
        }
        ("tracker.fixture.", RecordType::A) => {
            let t = Name::from_ascii("ads.blocked.fixture.").unwrap();
            resp.add_answer(Record::from_rdata(
                name.clone(),
                300,
                RData::CNAME(CNAME(t.clone())),
            ));
            resp.add_answer(a(&t, "11.53.0.2"));
        }
        // HTTPS records whose target is a blocked name (with an address
        // hint, so a client would not look the target up) or the owner.
        ("svc.fixture.", RecordType::HTTPS) | ("plainsvc.fixture.", RecordType::HTTPS) => {
            let target = if lower == "svc.fixture." {
                Name::from_ascii("cdn.blocked.fixture.").unwrap()
            } else {
                Name::root()
            };
            let hint = SvcParamValue::Ipv4Hint(IpHint(vec![A("11.53.0.5".parse().unwrap())]));
            resp.add_answer(Record::from_rdata(
                name.clone(),
                300,
                RData::HTTPS(HTTPS(SVCB::new(
                    1,
                    target,
                    vec![(SvcParamKey::Ipv4Hint, hint)],
                ))),
            ));
        }
        // A signed zone: with DO, the answer carries its RRSIG (left as
        // opaque data, as dnsd sees it), and the AD bit.
        ("signed.fixture.", RecordType::A)
        | ("signed.fixture.", RecordType::DS)
        | ("fixture.", RecordType::DS)
        | ("fixture.", RecordType::DNSKEY) => {
            let rdata = if q.query_type() == RecordType::A {
                RData::A(A("11.53.0.6".parse().unwrap()))
            } else {
                RData::Unknown {
                    code: q.query_type(),
                    rdata: NULL::with(vec![0x12, 0x34, 13, 2, 0xab, 0xcd]),
                }
            };
            resp.add_answer(Record::from_rdata(name.clone(), 300, rdata));
            if req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok) {
                resp.add_answer(Record::from_rdata(
                    name.clone(),
                    300,
                    RData::Unknown {
                        code: RecordType::RRSIG,
                        rdata: NULL::with(vec![
                            0,
                            u8::from(q.query_type() == RecordType::DS) + 1,
                            13,
                            2,
                            0,
                            0,
                            1,
                            44,
                        ]),
                    },
                ));
            }
        }
        ("short.fixture.", RecordType::A) => {
            resp.add_answer(Record::from_rdata(
                name.clone(),
                1,
                RData::A(A("11.53.0.4".parse().unwrap())),
            ));
        }
        ("brief.fixture.", RecordType::A) => {
            resp.add_answer(Record::from_rdata(
                name.clone(),
                1,
                RData::A(A("11.53.0.5".parse().unwrap())),
            ));
        }
        ("rebind.fixture.", RecordType::A) => {
            resp.add_answer(a(&name, "192.168.1.5"));
        }
        ("big.fixture.", RecordType::TXT) => {
            resp.add_answers(txt(12));
        }
        ("huge.fixture.", RecordType::TXT) => {
            resp.add_answers(txt(40));
        }
        _ => {
            resp.metadata.response_code = ResponseCode::NXDomain;
            let soa = SOA::new(
                Name::from_ascii("ns.fixture.").unwrap(),
                Name::from_ascii("host.fixture.").unwrap(),
                1,
                3600,
                600,
                86400,
                60,
            );
            resp.add_authority(Record::from_rdata(
                Name::from_ascii("fixture.").unwrap(),
                300,
                RData::SOA(soa),
            ));
        }
    }
    resp
}

/// Notes the query; false when the upstream is down.
fn note(seen: &Mutex<Seen>, req: &Message) -> bool {
    let mut s = seen.lock().unwrap();
    if s.down {
        return false;
    }
    let name = req.queries[0].name().to_lowercase().to_ascii();
    *s.hits.entry(name).or_default() += 1;
    if let Some(e) = &req.edns {
        for (code, _) in e.options().as_ref() {
            s.options.push(u16::from(*code));
        }
    }
    true
}

/// UDP and TCP on the same loopback port. UDP answers that do not fit in
/// 1232 bytes come back truncated, as a real server's would.
async fn fake_upstream() -> (SocketAddr, Arc<Mutex<Seen>>) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (udp, tcp) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
            break (udp, tcp);
        }
    };
    let addr = udp.local_addr().unwrap();
    let s = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                return;
            };
            let req = Message::from_vec(&buf[..n]).unwrap();
            if !note(&s, &req) {
                continue;
            }
            let mut resp = upstream_answer(&req);
            let mut bytes = resp.to_vec().unwrap();
            if bytes.len() > 1232 {
                resp.answers.clear();
                resp.metadata.truncation = true;
                bytes = resp.to_vec().unwrap();
            }
            let _ = udp.send_to(&bytes, from).await;
        }
    });
    let s = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = tcp.accept().await else {
                return;
            };
            let s = Arc::clone(&s);
            tokio::spawn(async move {
                let mut lb = [0u8; 2];
                while c.read_exact(&mut lb).await.is_ok() {
                    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(lb))];
                    c.read_exact(&mut msg).await.unwrap();
                    let req = Message::from_vec(&msg).unwrap();
                    if !note(&s, &req) {
                        return;
                    }
                    let bytes = upstream_answer(&req).to_vec().unwrap();
                    let mut out = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                    out.extend(bytes);
                    c.write_all(&out).await.unwrap();
                }
            });
        }
    });
    (addr, seen)
}

fn list_file(dir: &std::path::Path, block: &str, allow: &str) -> Blocklist {
    let path = dir.join("lists.rbl");
    let mut c = Compiler::new();
    c.add_list("ads", ListKind::Block, Cursor::new(block.to_string()))
        .unwrap();
    c.add_list("mine", ListKind::Allow, Cursor::new(allow.to_string()))
        .unwrap();
    c.write(&path, 1_700_000_000).unwrap();
    Blocklist::open(&path, true).unwrap()
}

struct Dnsd {
    addr: SocketAddr,
    engine: Arc<Engine>,
    seen: Arc<Mutex<Seen>>,
    _dir: tempfile::TempDir,
}

/// Starts the engine on loopback. `listen_any` binds 0.0.0.0 instead of
/// 127.0.0.1 (to check the reply's source address).
async fn start(listen_any: bool) -> Dnsd {
    start_with(listen_any, "").await
}

/// Like `start`, with more `[dns]` keys.
async fn start_with(listen_any: bool, extra: &str) -> Dnsd {
    let (up, seen) = fake_upstream().await;
    let toml = format!(
        r#"
[system]
hostname = "ruddi"

[dns]
upstreams = ["{up}"]
upstream_timeout_ms = 1500
lists = [
  {{ name = "ads", url = "http://lists.invalid/ads.txt" }},
  {{ name = "mine", url = "http://lists.invalid/mine.txt", kind = "allow" }},
]
records = [
  {{ name = "nas", type = "A", value = "192.168.1.10" }},
  {{ name = "files", type = "CNAME", value = "nas" }},
  {{ name = "shop", type = "CNAME", value = "example.fixture" }},
  {{ name = "tracking", type = "CNAME", value = "x.blocked.fixture" }},
]
{extra}
"#
    );
    let config = ruddi_common::config::parse(&toml).unwrap().config;
    let engine = Arc::new(Engine::new(&config));
    let dir = tempfile::tempdir().unwrap();
    engine.set_blocklist(Some(list_file(
        dir.path(),
        "||blocked.fixture^\nads.example\n",
        "allowed.blocked.fixture\n",
    )));
    let ip = if listen_any { "0.0.0.0" } else { "127.0.0.1" };
    let (udp, tcp) = loop {
        let udp = std::net::UdpSocket::bind((ip, 0)).unwrap();
        if let Ok(tcp) = std::net::TcpListener::bind(udp.local_addr().unwrap()) {
            break (udp, tcp);
        }
    };
    udp.set_nonblocking(true).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let port = udp.local_addr().unwrap().port();
    Server::new(Arc::clone(&engine))
        .spawn(Sockets {
            udp: vec![udp],
            tcp: vec![tcp],
        })
        .unwrap();
    Dnsd {
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        engine,
        seen,
        _dir: dir,
    }
}

fn query(name: &str, qtype: RecordType, edns: Option<Edns>) -> Message {
    let mut m = Message::new(rand_id(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    if let Some(e) = edns {
        m.set_edns(e);
    }
    m
}

fn rand_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static N: AtomicU16 = AtomicU16::new(4000);
    N.fetch_add(1, Ordering::Relaxed)
}

fn edns(payload: u16) -> Edns {
    let mut e = Edns::new();
    e.set_max_payload(payload);
    e
}

async fn udp_to(to: SocketAddr, m: &Message) -> Message {
    udp_from("127.0.0.1", to, m).await
}

/// Asks from another loopback address (a different client).
async fn udp_from(from: &str, to: SocketAddr, m: &Message) -> Message {
    let s = UdpSocket::bind((from, 0)).await.unwrap();
    // A connected socket only accepts datagrams from `to`.
    s.connect(to).await.unwrap();
    s.send(&m.to_vec().unwrap()).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(Duration::from_secs(3), s.recv(&mut buf))
        .await
        .expect("no answer")
        .unwrap();
    let r = Message::from_vec(&buf[..n]).unwrap();
    assert_eq!(r.metadata.id, m.metadata.id);
    r
}

async fn tcp_to(to: SocketAddr, msgs: &[Message]) -> Vec<Message> {
    let mut c = TcpStream::connect(to).await.unwrap();
    let mut out = Vec::new();
    for m in msgs {
        let bytes = m.to_vec().unwrap();
        out.extend(u16::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend(bytes);
    }
    // Pipelined: all queries first, then the answers in order.
    c.write_all(&out).await.unwrap();
    let mut res = Vec::new();
    for m in msgs {
        let mut lb = [0u8; 2];
        c.read_exact(&mut lb).await.unwrap();
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(lb))];
        c.read_exact(&mut buf).await.unwrap();
        let r = Message::from_vec(&buf).unwrap();
        assert_eq!(r.metadata.id, m.metadata.id);
        res.push(r);
    }
    res
}

fn ede(m: &Message) -> Option<u16> {
    m.edns
        .as_ref()?
        .options()
        .as_ref()
        .iter()
        .find_map(|(code, opt)| match opt {
            EdnsOption::Unknown(15, data) if u16::from(*code) == 15 => {
                Some(u16::from_be_bytes([*data.first()?, *data.get(1)?]))
            }
            _ => None,
        })
}

fn first_a(m: &Message) -> Option<IpAddr> {
    m.answers.iter().find_map(|r| match &r.data {
        RData::A(A(a)) => Some(IpAddr::V4(*a)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    })
}

fn hits(d: &Dnsd, name: &str) -> usize {
    d.seen.lock().unwrap().hits.get(name).copied().unwrap_or(0)
}

#[tokio::test]
async fn forwards_and_caches() {
    let d = start(false).await;
    let r1 = udp_to(
        d.addr,
        &query("example.fixture.", RecordType::A, Some(edns(1232))),
    )
    .await;
    assert_eq!(r1.metadata.response_code, ResponseCode::NoError);
    assert_eq!(first_a(&r1), Some("11.53.0.1".parse().unwrap()));
    assert!(r1.metadata.recursion_available);
    let r2 = udp_to(d.addr, &query("EXAMPLE.fixture.", RecordType::A, None)).await;
    assert_eq!(first_a(&r2), Some("11.53.0.1".parse().unwrap()));
    // The question keeps the client's spelling.
    assert_eq!(r2.queries[0].name().to_ascii(), "EXAMPLE.fixture.");
    assert_eq!(
        hits(&d, "example.fixture."),
        1,
        "second answer came from the cache"
    );
    assert!(r2.answers[0].ttl <= 300);

    let nx = udp_to(d.addr, &query("nothing.fixture.", RecordType::A, None)).await;
    assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);
    let _ = udp_to(d.addr, &query("nothing.fixture.", RecordType::A, None)).await;
    assert_eq!(
        hits(&d, "nothing.fixture."),
        1,
        "negative answers are cached too"
    );
}

#[tokio::test]
async fn cache_times_and_excluded_domains() {
    let d = start_with(
        false,
        "cache_min_ttl = 120\ncache_max_negative_ttl = 0\ncache_exclude = [\"Example.Fixture.\"]\n",
    )
    .await;
    let ask = |name: &'static str| {
        let addr = d.addr;
        async move { udp_to(addr, &query(name, RecordType::A, None)).await }
    };
    // Kept at least 120 seconds, and the device is told so at once.
    for _ in 0..2 {
        let r = ask("short.fixture.").await;
        assert!(
            (119..=120).contains(&r.answers[0].ttl),
            "{}",
            r.answers[0].ttl
        );
    }
    assert_eq!(hits(&d, "short.fixture."), 1);
    // An excluded domain goes upstream every time, with its own TTLs.
    for _ in 0..3 {
        let r = ask("example.fixture.").await;
        assert_eq!(r.answers[0].ttl, 300);
    }
    assert_eq!(hits(&d, "example.fixture."), 3);
    // "No such name" is not kept at all.
    for _ in 0..2 {
        let r = ask("nothing.fixture.").await;
        assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    }
    assert_eq!(hits(&d, "nothing.fixture."), 2);
}

#[tokio::test]
async fn local_zone_and_automatic_ptr() {
    let d = start(false).await;
    let r = udp_to(d.addr, &query("files.home.arpa.", RecordType::A, None)).await;
    assert!(r.metadata.authoritative);
    assert_eq!(r.answers.len(), 2);
    assert_eq!(first_a(&r), Some("192.168.1.10".parse().unwrap()));
    let p = udp_to(
        d.addr,
        &query("10.1.168.192.in-addr.arpa.", RecordType::PTR, None),
    )
    .await;
    assert_eq!(p.answers.len(), 1);
    match &p.answers[0].data {
        RData::PTR(t) => assert_eq!(t.0.to_ascii(), "nas.home.arpa."),
        other => panic!("{other:?}"),
    }
    // Private reverse names that are not local never leave the device.
    let n = udp_to(
        d.addr,
        &query("99.1.168.192.in-addr.arpa.", RecordType::PTR, None),
    )
    .await;
    assert_eq!(n.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        d.seen.lock().unwrap().hits.is_empty(),
        "nothing was forwarded"
    );
}

#[tokio::test]
async fn listed_names_are_blocked_without_asking_upstream() {
    let d = start(false).await;
    let r = udp_to(
        d.addr,
        &query("ads.blocked.fixture.", RecordType::A, Some(edns(1232))),
    )
    .await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    assert_eq!(r.answers[0].ttl, 2);
    assert_eq!(ede(&r), Some(15));
    let r6 = udp_to(
        d.addr,
        &query("x.ads.blocked.fixture.", RecordType::AAAA, Some(edns(1232))),
    )
    .await;
    assert_eq!(first_a(&r6), Some("::".parse().unwrap()));
    assert_eq!(hits(&d, "ads.blocked.fixture."), 0);

    // The allow list wins.
    let a = udp_to(
        d.addr,
        &query("allowed.blocked.fixture.", RecordType::A, None),
    )
    .await;
    assert_eq!(a.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(hits(&d, "allowed.blocked.fixture."), 1);
}

#[tokio::test]
async fn cname_targets_and_private_answers_are_filtered() {
    let d = start(false).await;
    let r = udp_to(
        d.addr,
        &query("tracker.fixture.", RecordType::A, Some(edns(1232))),
    )
    .await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    assert_eq!(ede(&r), Some(15));
    let r = udp_to(
        d.addr,
        &query("rebind.fixture.", RecordType::A, Some(edns(1232))),
    )
    .await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    assert_eq!(ede(&r), Some(17));
}

#[tokio::test]
async fn https_record_targets_are_inspected_like_cnames() {
    let d = start(false).await;
    let r = udp_to(
        d.addr,
        &query("svc.fixture.", RecordType::HTTPS, Some(edns(1232))),
    )
    .await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty(), "blocked HTTPS answer has no data");
    assert_eq!(ede(&r), Some(15));
    let r = udp_to(
        d.addr,
        &query("plainsvc.fixture.", RecordType::HTTPS, Some(edns(1232))),
    )
    .await;
    assert_eq!(r.answers.len(), 1);
    assert_eq!(ede(&r), None);
}

#[tokio::test]
async fn list_changes_apply_to_cached_answers() {
    let d = start(false).await;
    let r = udp_to(d.addr, &query("example.fixture.", RecordType::A, None)).await;
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    let dir = tempfile::tempdir().unwrap();
    d.engine
        .set_blocklist(Some(list_file(dir.path(), "example.fixture\n", "")));
    let r = udp_to(d.addr, &query("example.fixture.", RecordType::A, None)).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    d.engine.set_blocklist(None);
    let r = udp_to(d.addr, &query("example.fixture.", RecordType::A, None)).await;
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    assert_eq!(hits(&d, "example.fixture."), 1);
}

#[tokio::test]
async fn large_answers_truncate_on_udp_and_fit_on_tcp() {
    let d = start(false).await;
    // No EDNS: 512 bytes, so the 12 TXT records do not fit.
    let r = udp_to(d.addr, &query("big.fixture.", RecordType::TXT, None)).await;
    assert!(r.metadata.truncation);
    assert!(r.to_vec().unwrap().len() <= 512);
    let r = udp_to(
        d.addr,
        &query("big.fixture.", RecordType::TXT, Some(edns(1232))),
    )
    .await;
    assert!(!r.metadata.truncation);
    assert_eq!(r.answers.len(), 12);

    // 40 records: the upstream truncates over UDP, dnsd asks again over TCP.
    let res = tcp_to(
        d.addr,
        &[
            query("huge.fixture.", RecordType::TXT, None),
            query("files.home.arpa.", RecordType::A, None),
        ],
    )
    .await;
    assert_eq!(res[0].answers.len(), 40);
    assert_eq!(res[1].answers.len(), 2);
}

#[tokio::test]
async fn signatures_reach_clients_that_ask_for_them() {
    let d = start(false).await;
    let mut with_do = edns(1232);
    with_do.set_dnssec_ok(true);
    for qtype in [RecordType::A, RecordType::DS] {
        // Twice: from the upstream, then from the cache.
        for _ in 0..2 {
            let r = udp_to(
                d.addr,
                &query("signed.fixture.", qtype, Some(with_do.clone())),
            )
            .await;
            let types: Vec<_> = r.answers.iter().map(Record::record_type).collect();
            assert_eq!(types, [qtype, RecordType::RRSIG], "{qtype}");
            assert!(r.edns.as_ref().unwrap().flags().dnssec_ok);
        }
        let r = udp_to(d.addr, &query("signed.fixture.", qtype, Some(edns(1232)))).await;
        let types: Vec<_> = r.answers.iter().map(Record::record_type).collect();
        assert_eq!(types, [qtype], "{qtype} without DO");
    }
}

/// A validating client walks down from the root and asks a top-level
/// domain for its DS and DNSKEY records. Those come from upstream, signed,
/// though the name has no dot; other questions for a dotless name do not.
#[tokio::test]
async fn top_level_zone_questions_are_forwarded() {
    let d = start(false).await;
    let mut with_do = edns(1232);
    with_do.set_dnssec_ok(true);
    for qtype in [RecordType::DS, RecordType::DNSKEY] {
        let r = udp_to(d.addr, &query("fixture.", qtype, Some(with_do.clone()))).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NoError, "{qtype}");
        let types: Vec<_> = r.answers.iter().map(Record::record_type).collect();
        assert_eq!(types, [qtype, RecordType::RRSIG], "{qtype}");
    }
    assert_eq!(d.seen.lock().unwrap().hits.get("fixture."), Some(&2));
    for qtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
        let r = udp_to(d.addr, &query("fixture.", qtype, Some(with_do.clone()))).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NXDomain, "{qtype}");
    }
    assert_eq!(d.seen.lock().unwrap().hits.get("fixture."), Some(&2));
}

#[tokio::test]
async fn client_options_are_not_forwarded_and_ad_passes() {
    let d = start(false).await;
    let mut e = edns(1232);
    // EDNS Client Subnet 192.0.2.0/24.
    e.options_mut()
        .insert(EdnsOption::Unknown(8, vec![0, 1, 24, 0, 192, 0, 2]));
    let mut q = query("secure.fixture.", RecordType::A, Some(e));
    q.metadata.authentic_data = true;
    let r = udp_to(d.addr, &q).await;
    assert!(r.metadata.authentic_data);
    // Without AD or DO the client did not ask for it (RFC 6840 5.8).
    let r = udp_to(d.addr, &query("secure.fixture.", RecordType::A, None)).await;
    assert!(!r.metadata.authentic_data);
    assert!(
        !d.seen.lock().unwrap().options.contains(&8),
        "ECS went upstream"
    );
}

#[tokio::test]
async fn udp_replies_leave_from_the_address_that_was_asked() {
    let d = start(true).await;
    // Loopback has all of 127/8. Without packet info the reply would come
    // from 127.0.0.1 and the connected client socket would never see it.
    let to = SocketAddr::from(([127, 0, 0, 2], d.addr.port()));
    let r = udp_to(to, &query("nas.home.arpa.", RecordType::A, None)).await;
    assert_eq!(first_a(&r), Some("192.168.1.10".parse().unwrap()));
}

#[tokio::test]
async fn own_name_answers_with_the_address_that_was_asked() {
    let d = start(true).await;
    let to = SocketAddr::from(([127, 0, 0, 3], d.addr.port()));
    let r = udp_to(to, &query("ruddi.home.arpa.", RecordType::A, None)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    // Loopback is skipped; with no other address known the answer is empty.
    assert!(first_a(&r).is_none_or(|a| !a.is_loopback()));
}

/// Groups, clients and rules shared by the policy tests.
const POLICY: &str = r#"
groups = [{ id = "kids", name = "Kids" }]
clients = [
  { match = "127.0.0.2", groups = ["default", "kids"] },
  { match = "127.0.0.3", groups = ["kids"] },
  { match = "aa:bb:cc:dd:ee:01", groups = ["kids"] },
  { match = "192.0.2.7", groups = ["kids"] },
]
rules = [
  { id = 1, action = "deny", match = "exact", value = "example.fixture", groups = ["kids"] },
  { id = 2, action = "allow", match = "exact", value = "ads.example", groups = ["kids"] },
  { id = 3, action = "deny", match = "regex", value = '^track\d+\.fixture$', groups = ["default"] },
  { id = 4, action = "deny", match = "exact", value = "secure.fixture", qtypes = ["AAAA"], reply = "nodata", groups = ["default"] },
]
"#;

fn a_query(name: &str) -> Message {
    query(name, RecordType::A, Some(edns(1232)))
}

#[tokio::test]
async fn rules_apply_to_the_groups_of_each_client() {
    let d = start_with(false, POLICY).await;
    // The default client gets the upstream's answer; the kids client is
    // blocked by rule 1, and the list block does not reach a kids-only
    // client but rule 2 lets ads.example through for a client in both.
    let r = udp_to(d.addr, &a_query("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    let r = udp_from("127.0.0.2", d.addr, &a_query("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    assert_eq!(ede(&r), Some(15));
    let r = udp_to(d.addr, &a_query("ads.example.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    let r = udp_from("127.0.0.2", d.addr, &a_query("ads.example.")).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(hits(&d, "ads.example."), 1);

    // Regex rule for the default group only.
    let r = udp_to(d.addr, &a_query("track7.fixture.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    let r = udp_from("127.0.0.3", d.addr, &a_query("track7.fixture.")).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);

    // A rule for one record type, answered with no data.
    let r = udp_to(
        d.addr,
        &query("secure.fixture.", RecordType::AAAA, Some(edns(1232))),
    )
    .await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty());
    let r = udp_to(d.addr, &a_query("secure.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.3".parse().unwrap()));
}

#[tokio::test]
async fn pause_lets_names_through_until_resumed() {
    let d = start_with(false, POLICY).await;
    d.engine.pause(None, Some(60)).unwrap();
    let r = udp_to(d.addr, &a_query("ads.example.")).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    d.engine.resume(None);
    let r = udp_to(d.addr, &a_query("ads.example.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));

    // A group pause covers clients whose groups are all paused.
    d.engine.pause(Some("kids"), Some(60)).unwrap();
    let r = udp_from("127.0.0.3", d.addr, &a_query("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    let r = udp_from("127.0.0.2", d.addr, &a_query("ads.example.")).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    let r = udp_to(d.addr, &a_query("track7.fixture.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    assert!(d.engine.pause(Some("nobody"), Some(60)).is_err());
}

#[tokio::test]
async fn clients_are_known_by_mac_and_by_options_from_trusted_routers() {
    let d = start_with(
        false,
        &format!("{POLICY}\ntrusted_routers = [\"127.0.0.4/32\"]\n"),
    )
    .await;
    // MAC from the neighbour table.
    let tablet = ruddi_common::neigh::Neighbour {
        ip: "127.0.0.5".parse().unwrap(),
        mac: "aa:bb:cc:dd:ee:01".parse().unwrap(),
        age_secs: 0,
    };
    d.engine.set_neighbours(Neighbours::new(&[tablet], 0));
    let r = udp_from("127.0.0.5", d.addr, &a_query("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));

    let ecs = |q: &str| {
        let mut e = edns(1232);
        e.options_mut()
            .insert(EdnsOption::Unknown(8, vec![0, 1, 32, 0, 192, 0, 2, 7]));
        query(q, RecordType::A, Some(e))
    };
    // ECS from a trusted router names the client behind it.
    let r = udp_from("127.0.0.4", d.addr, &ecs("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    // From anyone else it is ignored.
    let r = udp_from("127.0.0.6", d.addr, &ecs("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    // The MAC option (65001) from a trusted router.
    let mut e = edns(1232);
    e.options_mut().insert(EdnsOption::Unknown(
        65001,
        vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
    ));
    let r = udp_from(
        "127.0.0.4",
        d.addr,
        &query("example.fixture.", RecordType::A, Some(e)),
    )
    .await;
    assert_eq!(first_a(&r), Some("0.0.0.0".parse().unwrap()));
    let seen = d.seen.lock().unwrap();
    assert!(
        !seen.options.contains(&8) && !seen.options.contains(&65001),
        "client options went upstream"
    );
}

#[tokio::test]
async fn conditional_zones_go_to_their_own_servers() {
    let (router, router_seen) = fake_upstream().await;
    let d = start_with(
        false,
        &format!(
            r#"forwarders = [
  {{ zone = "corp.fixture", servers = ["{router}"] }},
  {{ zone = "10.0.0.0/8", servers = ["{router}"] }},
  {{ zone = "corp.local", servers = ["{router}"] }},
]"#
        ),
    )
    .await;
    let _ = udp_to(d.addr, &a_query("host.corp.fixture.")).await;
    let _ = udp_to(
        d.addr,
        &query("1.0.0.10.in-addr.arpa.", RecordType::PTR, None),
    )
    .await;
    let _ = udp_to(d.addr, &a_query("example.fixture.")).await;
    {
        let rs = router_seen.lock().unwrap();
        assert_eq!(rs.hits.get("host.corp.fixture.").copied(), Some(1));
        assert_eq!(rs.hits.get("1.0.0.10.in-addr.arpa.").copied(), Some(1));
        assert_eq!(rs.hits.get("example.fixture."), None);
    }
    assert_eq!(hits(&d, "host.corp.fixture."), 0);
    assert_eq!(hits(&d, "example.fixture."), 1);
    // Other private reverse names still stay local.
    let n = udp_to(
        d.addr,
        &query("9.1.168.192.in-addr.arpa.", RecordType::PTR, None),
    )
    .await;
    assert_eq!(n.metadata.response_code, ResponseCode::NXDomain);
    // A company's .local zone goes to its servers; other .local names
    // stay "no such name" without asking anyone.
    let _ = udp_to(d.addr, &a_query("dc1.corp.local.")).await;
    let other = udp_to(d.addr, &a_query("printer.local.")).await;
    assert_eq!(other.metadata.response_code, ResponseCode::NXDomain);
    let rs = router_seen.lock().unwrap();
    assert_eq!(rs.hits.get("dc1.corp.local.").copied(), Some(1));
    assert_eq!(rs.hits.get("printer.local."), None);
    assert_eq!(hits(&d, "printer.local."), 0);
}

/// A local alias for an internet name gets that name's addresses, and the
/// lists apply to the target.
#[tokio::test]
async fn local_aliases_to_internet_names_are_followed() {
    let d = start(false).await;
    let r = udp_to(d.addr, &a_query("shop.home.arpa.")).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    let types: Vec<_> = r.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    assert_eq!(hits(&d, "example.fixture."), 1);
    // Asking for the alias itself does not follow it.
    let c = udp_to(d.addr, &query("shop.home.arpa.", RecordType::CNAME, None)).await;
    assert_eq!(c.answers.len(), 1);
    // A target on a list is blocked like the name itself.
    let b = udp_to(d.addr, &a_query("tracking.home.arpa.")).await;
    assert_eq!(first_a(&b), Some("0.0.0.0".parse().unwrap()));
    assert_eq!(hits(&d, "x.blocked.fixture."), 0);
    // Aliases between local names are answered as before.
    let f = udp_to(d.addr, &a_query("files.home.arpa.")).await;
    assert_eq!(first_a(&f), Some("192.168.1.10".parse().unwrap()));
}

#[tokio::test]
async fn a_server_can_be_tried_before_it_is_configured() {
    let d = start(false).await;
    let (other, seen) = fake_upstream().await;
    let lookup = async |via: &str| d.engine.lookup("example.fixture", "A", Some(via)).await;
    let r = lookup(&other.to_string()).await.unwrap();
    assert_eq!(r.answers.len(), 1, "{r:?}");
    assert_eq!(seen.lock().unwrap().hits["example.fixture."], 1);
    assert_eq!(hits(&d, "example.fixture."), 0);
    let e = lookup("dns.example.org").await.unwrap_err();
    assert!(e.contains("not an IP address"), "{e}");
}

#[tokio::test]
async fn expired_answers_are_served_when_upstreams_fail() {
    let d = start(false).await;
    let r = udp_to(d.addr, &a_query("short.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.4".parse().unwrap()));
    let _ = udp_to(d.addr, &a_query("brief.fixture.")).await;
    d.seen.lock().unwrap().down = true;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r = udp_to(d.addr, &a_query("short.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.4".parse().unwrap()));
    assert_eq!(r.answers[0].ttl, 30);
    assert_eq!(ede(&r), Some(3));
    // The upstream is now known to be down: the next expired answer comes
    // at once, without waiting for the upstream timeout (1.5 s) again.
    let t = std::time::Instant::now();
    let r = udp_to(d.addr, &a_query("brief.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.5".parse().unwrap()));
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    // Never seen before: no stale copy, so SERVFAIL.
    let r = udp_to(d.addr, &a_query("example.fixture.")).await;
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn cache_snapshot_survives_a_restart() {
    let d = start(false).await;
    let _ = udp_to(d.addr, &a_query("example.fixture.")).await;
    let saved = d.engine.cache_saved();
    assert!(!saved.is_empty());
    let bytes = ruddi_dnsd::snapshot::encode(&saved, ruddi_common::unix_now());

    let d2 = start(false).await;
    let loaded = ruddi_dnsd::snapshot::decode(&bytes).unwrap();
    assert!(d2.engine.cache_restore(loaded) >= 1);
    let r = udp_to(d2.addr, &a_query("example.fixture.")).await;
    assert_eq!(first_a(&r), Some("11.53.0.1".parse().unwrap()));
    assert!(r.answers[0].ttl <= 300);
    assert_eq!(
        hits(&d2, "example.fixture."),
        0,
        "answered from the snapshot"
    );
}
