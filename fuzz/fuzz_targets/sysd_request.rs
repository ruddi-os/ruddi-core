//! Bytes from a socket client: decoding must never panic, and anything
//! accepted must re-encode to an equal request.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ruddi_common::proto::Request;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = serde_json::from_slice::<Request>(data) {
        let again = serde_json::to_vec(&req).expect("encode");
        let back: Request = serde_json::from_slice(&again).expect("decode");
        assert_eq!(back, req);
    }
});
