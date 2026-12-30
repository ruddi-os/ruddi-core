//! The saved DNS cache. The checksum finds damage; behind it nothing may
//! panic either, whatever the file says.
#![no_main]

use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use ruddi_dnsd::cache::Cache;
use ruddi_dnsd::snapshot;

fuzz_target!(|data: &[u8]| {
    let _ = snapshot::decode(data);
    // With the header and the checksum it needs to get further.
    let mut file = b"RUDDICS\0\0\0\0\x01".to_vec();
    file.extend_from_slice(data);
    let sum = file.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    });
    file.extend_from_slice(&sum.to_be_bytes());
    if let Ok(loaded) = snapshot::decode(&file) {
        let mut cache = Cache::new(100);
        snapshot::restore(&mut cache, loaded, 1_800_000_000, Instant::now());
        assert!(cache.len() <= 100);
    }
});
