//! Any line of any downloaded list must parse without panicking, and
//! every accepted rule must be a normalised name.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ruddi_listc::parse::{ListStats, normalize, parse_line};

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else { return };
    let mut stats = ListStats::default();
    parse_line(line, &mut stats, &mut |e| {
        assert_eq!(normalize(&e.domain).as_deref(), Ok(e.domain.as_str()));
    });
    assert_eq!(stats.lines, 1);
});
