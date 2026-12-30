//! What a DNS server on the internet, or somebody who pretends to be one,
//! answers. The engine asks a server on this machine that sends the
//! fuzzer's bytes with the right ID and question. The answer for the client
//! must be a well-formed message, whatever came.
#![no_main]

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use libfuzzer_sys::fuzz_target;
use ruddi_dnsd::engine::{Client, Engine};
use tokio::net::UdpSocket;

const CONFIG: &str = r#"
[dns]
upstreams = ["127.0.0.1:@PORT@"]
rate_limit_per_minute = 0
groups = [{ id = "kids", name = "Kids", response_mode = "nxdomain" }]
rules = [
  { id = 1, action = "deny", match = "subtree", value = "ads.example", groups = ["default"] },
  { id = 2, action = "deny", match = "regex", value = '^(ad|track)[0-9]*\.', groups = ["default"] },
]
"#;

const TYPES: [RecordType; 8] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::MX,
    RecordType::TXT,
    RecordType::HTTPS,
    RecordType::SRV,
    RecordType::PTR,
];

struct Setup {
    rt: tokio::runtime::Runtime,
    tasks: tokio::task::LocalSet,
    engine: Arc<Engine>,
    answer: Rc<RefCell<Vec<u8>>>,
    asked: u64,
}

/// Header with the question's ID, the question, the fuzzer's bytes; then an
/// ordinary failure, so that nobody waits if the first one was ignored.
async fn serve(sock: UdpSocket, answer: Rc<RefCell<Vec<u8>>>) {
    let mut buf = [0u8; 2048];
    while let Ok((n, from)) = sock.recv_from(&mut buf).await {
        let query = &buf[..n];
        // One question, no compression: name, type, class.
        let mut end = 12;
        while query[end] != 0 {
            end += 1 + usize::from(query[end]);
        }
        end += 5;
        let bytes = answer.borrow().clone();
        let mut out = query[..2].to_vec();
        if let Some((counts, rest)) = bytes.split_first_chunk::<5>() {
            // Flags (never truncated, which would mean TCP) and small counts.
            out.extend([counts[0] | 0x80, counts[1] & 0xf3, 0, 1]);
            for c in &counts[2..5] {
                out.extend([0, c % 8]);
            }
            out[2] &= !0x02;
            out.extend(&query[12..end]);
            out.extend(rest);
            out.truncate(4096);
            let _ = sock.send_to(&out, from).await;
        }
        let mut failed = query[..2].to_vec();
        failed.extend([0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0]);
        failed.extend(&query[12..end]);
        let _ = sock.send_to(&failed, from).await;
    }
}

thread_local! {
    static SETUP: RefCell<Setup> = RefCell::new({
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let tasks = tokio::task::LocalSet::new();
        let answer = Rc::new(RefCell::new(Vec::new()));
        let sock = rt.block_on(UdpSocket::bind("127.0.0.1:0")).expect("bind");
        let port = sock.local_addr().expect("address").port().to_string();
        tasks.spawn_local(serve(sock, Rc::clone(&answer)));
        let config = ruddi_common::config::parse(&CONFIG.replace("@PORT@", &port))
            .expect("config")
            .config;
        Setup { rt, tasks, engine: Arc::new(Engine::new(&config)), answer, asked: 0 }
    });
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, data)) = data.split_first() else { return };
    SETUP.with_borrow_mut(|s| {
        s.answer.replace(data.to_vec());
        s.asked += 1;
        // A new name each time: nothing comes from the cache.
        let name = Name::from_ascii(format!("n{}.example.", s.asked)).expect("name");
        let id = 0x1234;
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name, TYPES[usize::from(first) % TYPES.len()]));
        let query = query.to_vec().expect("query");
        for tcp in [false, true] {
            let client = Client {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                local: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))),
                tcp,
            };
            let answer = s
                .tasks
                .block_on(&s.rt, s.engine.handle(&query, &client))
                .expect("every question gets an answer");
            assert!(tcp || answer.len() <= 1232, "UDP answer of {} bytes", answer.len());
            let m = Message::from_vec(&answer).expect("answer does not parse");
            assert_eq!(m.metadata.id, id);
            assert_eq!(m.queries.len(), 1);
        }
    });
});
