//! ICMPv6 router advertisements, as anybody on the link can send them.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(servers) = ruddi_sysd::ra::parse_rdnss(data) {
        // Every server takes 16 bytes of the packet.
        assert!(servers.len() * 16 <= data.len());
    }
});
