//! The lease file after a power cut, a failing card or another release:
//! it must load without a panic, and what was read must survive being
//! written and read again.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ruddi_dhcpd::leases::{LeaseTable, Now};

const NOW: Now = Now {
    mono: 5_000_000,
    unix: 1_800_000_000,
};

fuzz_target!(|data: &[u8]| {
    let Ok((table, _)) = LeaseTable::from_json(data, NOW) else { return };
    let text = table.to_json(NOW);
    let (again, skipped) = LeaseTable::from_json(&text, NOW).expect("own file");
    assert_eq!((again.len(), skipped), (table.len(), 0));
});
