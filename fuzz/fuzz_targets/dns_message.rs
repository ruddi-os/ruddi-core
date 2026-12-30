//! A DNS message from the network: the engine must never panic, and every
//! answer must be a well-formed message with the query's ID that fits the
//! UDP size limit. `upstreams = []` (the default is public resolvers), so
//! nothing leaves the process. The client is a trusted router, so ECS and
//! MAC options are parsed and go through groups, clients and rules.
#![no_main]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use hickory_proto::op::Message;
use libfuzzer_sys::fuzz_target;
use ruddi_dnsd::engine::{Client, Engine};

const CONFIG: &str = r#"
[dns]
upstreams = []
rate_limit_per_minute = 0
records = [
  { name = "nas", type = "A", value = "192.168.1.10" },
  { name = "files", type = "CNAME", value = "nas" },
  { name = "mail", type = "MX", value = "10 nas" },
  { name = "note", type = "TXT", value = "hello" },
  { name = "_ipp._tcp.home.arpa", type = "SRV", value = "0 0 631 nas" },
]
trusted_routers = ["192.168.1.50/32"]
groups = [{ id = "kids", name = "Kids", response_mode = "nxdomain" }]
clients = [
  { match = "aa:bb:cc:dd:ee:ff", groups = ["kids"] },
  { match = "10.0.0.0/8", groups = ["default", "kids"] },
  { match = "nas", groups = ["kids"] },
]
rules = [
  { id = 1, action = "deny", match = "subtree", value = "example", groups = ["kids"] },
  { id = 2, action = "allow", match = "exact", value = "ok.example", groups = ["kids"] },
  { id = 3, action = "deny", match = "regex", value = '^(ad|track)[0-9]*\.', groups = ["default", "kids"] },
  { id = 4, action = "deny", match = "regex", value = '\.(com|net)$', invert = true, groups = ["kids"] },
  { id = 5, action = "deny", match = "exact", value = "v6.test.example", qtypes = ["AAAA"], reply = "192.0.2.1", groups = ["default"] },
]
"#;

fn setup() -> &'static (tokio::runtime::Runtime, Arc<Engine>) {
    static S: OnceLock<(tokio::runtime::Runtime, Arc<Engine>)> = OnceLock::new();
    S.get_or_init(|| {
        let config = ruddi_common::config::parse(CONFIG).expect("config").config;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        (rt, Arc::new(Engine::new(&config)))
    })
}

fuzz_target!(|data: &[u8]| {
    let (rt, engine) = setup();
    for tcp in [false, true] {
        let client = Client {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            local: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))),
            tcp,
        };
        if let Some(resp) = rt.block_on(engine.handle(data, &client)) {
            assert!(tcp || resp.len() <= 1232, "UDP answer of {} bytes", resp.len());
            assert!(resp.len() <= 65535);
            let m = Message::from_vec(&resp).expect("answer does not parse");
            assert_eq!(&resp[..2], &data[..2], "answer has another ID");
            assert!(m.metadata.message_type == hickory_proto::op::MessageType::Response);
        }
    }
});
