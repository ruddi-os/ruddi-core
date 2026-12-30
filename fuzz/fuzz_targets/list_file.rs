//! The header and tables of a compiled list file. Its checksum is made
//! right here, so that the checks behind it get something to do. The
//! compiled names themselves (the `fst` crate) are trusted once the checksum
//! fits: only `ruddi-listc` writes them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ruddi_listc::Blocklist;
use ruddi_listc::format::HEADER_LEN;

fuzz_target!(|data: &[u8]| {
    let mut file = b"RUDDIBL\0\x01\0\0\0".to_vec();
    file.extend_from_slice(data);
    if let Some(body) = file.get(HEADER_LEN..) {
        let sum = crc32fast::hash(body);
        file[28..32].copy_from_slice(&sum.to_le_bytes());
    }
    if let Ok(lists) = Blocklist::from_bytes(file) {
        let _ = lists.policy_all();
        let _ = lists.policy(["a"]);
    }
});
