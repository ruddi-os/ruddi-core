//! Packets from any device on the network: headers, ARP, DHCP messages and
//! what the server does with them must never panic.
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use ruddi_dhcpd::engine::{Engine, Live, Output, Settings};
use ruddi_dhcpd::frame::{Arp, parse_udp};
use ruddi_dhcpd::leases::{LeaseTable, Now};
use ruddi_dhcpd::packet::Message;

const CONFIG: &str = r#"
[dhcp]
enabled = true
[[dhcp.scopes]]
name = "lan"
interface = "ethernet"
subnet = "192.168.1.0/24"
range_start = "192.168.1.100"
range_end = "192.168.1.103"
router = "192.168.1.1"
rapid_commit = true
search = ["example.org"]
[[dhcp.hosts]]
mac = "02:00:00:00:00:01"
name = "nas"
ip = "192.168.1.10"
"#;

fn engine() -> Engine {
    let config = ruddi_common::config::parse(CONFIG).unwrap().config;
    let mut e = Engine::new(Settings::from_config(&config), LeaseTable::default());
    e.set_live(
        0,
        Some(Live {
            server_ip: "192.168.1.2".parse().unwrap(),
            authoritative: true,
            ntp: true,
        }),
    );
    e
}

thread_local! {
    // One server for the whole run, so that leases build up.
    static SERVER: RefCell<(Engine, i64)> = RefCell::new((engine(), 0));
}

fuzz_target!(|data: &[u8]| {
    let _ = Arp::parse(data);
    let _ = parse_udp(data, 68);
    let Ok(m) = Message::parse(data) else { return };
    // Encoding is the inverse of parsing (with room for everything).
    let again = Message::parse(&m.encode(65535));
    if let Ok(again) = again {
        assert_eq!(again, m);
    }
    SERVER.with_borrow_mut(|(e, t)| {
        *t += 10_000;
        let now = |ms: i64| Now {
            mono: ms,
            unix: 1_800_000_000 + ms.unsigned_abs() / 1000,
        };
        let mut out = e.on_message(now(*t), 0, &m);
        while let Some(next) = e.next_timer() {
            *t = next;
            out.extend(e.on_timer(now(next)));
        }
        for o in out {
            if let Output::Send { message, max, .. } = o {
                let bytes = message.encode(max);
                assert!(bytes.len() <= max);
                assert!(Message::parse(&bytes).is_ok());
            }
        }
        e.sweep(now(*t));
        let _ = e.lease_list(now(*t));
    });
});
