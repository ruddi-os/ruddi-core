//! Makes the MAC vendor table (see `ruddi_common::oui`).
//!
//! ```sh
//! # 1. From the IEEE registry (https://standards-oui.ieee.org/: oui/oui.csv,
//! #    oui28/mam.csv, oui36/oui36.csv) to the text form kept in git:
//! cargo run -p ruddi-common --example oui -- from-ieee --date 2026-12-28 \
//!     oui.csv mam.csv oui36.csv > data/oui.tsv
//! # 2. At packaging, the text form to the file the image installs:
//! cargo run -p ruddi-common --example oui -- build data/oui.tsv share/oui.bin
//! ```

use std::process::ExitCode;

use ruddi_common::oui::{self, Assignment};

/// Splits CSV text (RFC 4180: quoted fields may hold commas, quotes and
/// line breaks) into records.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            (true, '"') => quoted = false,
            (true, c) => field.push(c),
            (false, '"') => quoted = true,
            (false, ',') => record.push(std::mem::take(&mut field)),
            (false, '\r') => {}
            (false, '\n') => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            (false, c) => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

fn from_ieee(date: &str, files: &[String]) -> Result<String, String> {
    let mut list = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut n = 0;
        for r in csv_records(&text).iter().skip(1) {
            let (Some(registry), Some(hex), Some(org)) = (r.first(), r.get(1), r.get(2)) else {
                continue;
            };
            let bits = match (registry.as_str(), hex.len()) {
                ("MA-L", 6) => 24,
                ("MA-M", 7) => 28,
                ("MA-S", 9) => 36,
                _ => continue,
            };
            let org = org.trim();
            // Blocks the registry subdivides, and owners who asked to stay
            // unnamed, say nothing about the device.
            if org.is_empty() || org == "IEEE Registration Authority" || org == "Private" {
                continue;
            }
            let v =
                u64::from_str_radix(hex, 16).map_err(|_| format!("{path}: bad prefix {hex}"))?;
            let mut name = oui::short_name(org);
            while name.len() > 255 {
                name.pop();
            }
            list.push(Assignment {
                prefix: v << (40 - bits),
                bits: u8::try_from(bits).unwrap_or(24),
                name,
            });
            n += 1;
        }
        eprintln!("{path}: {n} assignments");
    }
    let header = format!(
        "MAC vendor names from the IEEE registry (MA-L, MA-M, MA-S), downloaded {date}.\n\
         Made by: cargo run -p ruddi-common --example oui -- from-ieee"
    );
    Ok(oui::to_tsv(&list, &header))
}

fn build(tsv: &str, out: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(tsv).map_err(|e| format!("{tsv}: {e}"))?;
    let date = text
        .lines()
        .take(5)
        .find_map(|l| l.split("downloaded ").nth(1))
        .map(|d| d.trim_end_matches('.').replace('-', ""))
        .and_then(|d| d.parse::<u32>().ok())
        .unwrap_or(0);
    let list = oui::parse_tsv(&text)?;
    let bin = oui::build(&list, date)?;
    std::fs::write(out, &bin).map_err(|e| format!("{out}: {e}"))?;
    eprintln!("{out}: {} assignments, {} bytes", list.len(), bin.len());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("from-ieee") => {
            let (date, files) = match args.get(1).map(String::as_str) {
                Some("--date") => (
                    args.get(2).cloned().unwrap_or_default(),
                    args.get(3..).unwrap_or(&[]),
                ),
                _ => (String::from("unknown"), args.get(1..).unwrap_or(&[])),
            };
            from_ieee(&date, files).map(|t| print!("{t}"))
        }
        Some("build") => match (args.get(1), args.get(2)) {
            (Some(tsv), Some(out)) => build(tsv, out),
            _ => Err("usage: build <oui.tsv> <oui.bin>".into()),
        },
        _ => {
            Err("usage: oui from-ieee [--date YYYY-MM-DD] <csv>... | oui build <tsv> <bin>".into())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oui: {e}");
            ExitCode::FAILURE
        }
    }
}
