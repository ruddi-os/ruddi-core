//! The files from the update server. The signature is checked first; a key
//! that got into the wrong hands must still not be able to make sysd (root)
//! panic, or hand it an address or a version that it did not check.
#![no_main]

use libfuzzer_sys::fuzz_target;
use minisign_verify::Signature;
use ruddi_common::updateconfig::is_update_url;
use ruddi_common::updatemanifest as manifest;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = manifest::parse_key(text);
        let _ = Signature::decode(text);
    }
    let Ok(m) = manifest::parse(data) else { return };
    if let Some(r) = &m.release {
        assert!(is_update_url(&r.bundle) && r.manifest_hash.len() == 64);
        let _ = manifest::is_newer((&r.version, r.build.as_deref()), ("0.7.0", Some("1")));
        let _ = manifest::step_allowed(r, "0.7.0");
    }
    let text = serde_json::to_vec(&m).expect("a manifest is JSON");
    assert_eq!(manifest::parse(&text).expect("own manifest"), m);
});
