//! Downloads every list in the default catalog (`data/lists.toml`) and
//! compiles it, to check before a release that the URLs still work and
//! the lists still parse. Prints the rule counts for the catalog.
//!
//! cargo run -p ruddi-listc --example check_catalog [-- --curl /usr/bin/curl]

use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;
use std::time::Duration;

use ruddi_common::catalog::catalog;
use ruddi_common::dnsconfig::SubscriptionKind;
use ruddi_listc::fetch::{Limits, fetch};
use ruddi_listc::{Compiler, ListKind};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut curl = "/usr/bin/curl".to_string();
    while let Some(a) = args.next() {
        if a == "--curl" {
            curl = args.next().unwrap_or(curl);
        }
    }
    let limits = Limits {
        max_bytes: 64 << 20,
        timeout: Duration::from_secs(120),
        curl: curl.into(),
    };
    let Ok(dir) = tempfile::tempdir() else {
        eprintln!("cannot make a temporary directory");
        return ExitCode::FAILURE;
    };
    let mut failed = 0;
    let mut total = 0u64;
    for l in &catalog().lists {
        let path = dir.path().join(&l.id);
        let result = fetch(&l.url, &path, &limits)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                let kind = match l.kind {
                    SubscriptionKind::Block => ListKind::Block,
                    SubscriptionKind::Allow => ListKind::Allow,
                };
                let f = File::open(&path).map_err(|e| e.to_string())?;
                let stats = Compiler::new()
                    .add_list(&l.id, kind, BufReader::new(f))
                    .map_err(|e| e.to_string())?;
                Ok((bytes, stats))
            });
        match result {
            Ok((bytes, s)) if s.entries > 0 => {
                total += s.entries;
                let change = s.entries.abs_diff(l.rules) * 100 / l.rules.max(1);
                println!(
                    "{:<22} ok   {:>9} rules (catalog {:>9}, {change:>3}% apart), {} invalid, {} unsupported, {bytes} bytes",
                    l.id, s.entries, l.rules, s.invalid, s.unsupported
                );
            }
            Ok(_) => {
                failed += 1;
                println!("{:<22} FAIL no rules", l.id);
            }
            Err(e) => {
                failed += 1;
                println!("{:<22} FAIL {e}", l.id);
            }
        }
    }
    println!("{total} rules in all; {failed} failed");
    if failed > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
