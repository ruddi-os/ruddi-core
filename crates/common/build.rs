//! Records the build time used as the clock floor at boot (plan section 4.4).
//! Reproducible builds (Buildroot BR2_REPRODUCIBLE, release CI) set
//! SOURCE_DATE_EPOCH; developer builds fall back to the current time.

use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    println!("cargo:rustc-env=RUDDI_BUILD_EPOCH={epoch}");
}
