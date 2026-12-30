//! Config text from the web UI or a restored backup: parsing and
//! validation must never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(parsed) = ruddi_common::config::parse(text) {
            // Whatever was accepted must survive a round trip.
            assert!(ruddi_common::config::parse(&parsed.text()).is_ok());
        }
    }
});
