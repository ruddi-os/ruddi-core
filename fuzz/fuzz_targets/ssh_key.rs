//! SSH public key lines from the config must never panic the checker, and
//! anything it accepts must survive a round trip through `to_line`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data)
        && let Ok(key) = ruddi_common::sshkey::parse(line)
    {
        let again = ruddi_common::sshkey::parse(&key.to_line()).expect("canonical line parses");
        assert_eq!(again, key);
    }
});
