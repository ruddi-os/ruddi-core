//! `provision.toml` from the card's first partition, written by hand or by a
//! tool on a PC. Reading it must never panic, and what it makes of the
//! settings must be TOML that the config parser can judge.
#![no_main]

use libfuzzer_sys::fuzz_target;
use toml_edit::DocumentMut;

const CURRENT: &str = r#"
[system]
hostname = "ruddi"
[network]
wifi = { enabled = false }
[dns]
upstreams = ["9.9.9.9"]
groups = [{ id = "kids", name = "Kids" }]
"#;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let current: DocumentMut = CURRENT.parse().expect("the settings here");
    if let Ok(merged) = ruddi_sysd::provision::settings(&current, text) {
        if let Err(e) = merged.parse::<DocumentMut>() {
            panic!("not TOML any more: {e}\n{merged}");
        }
        let _ = ruddi_common::config::parse(&merged);
    }
});
