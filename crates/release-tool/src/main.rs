//! `ruddi-release`: the files on the update server (`docs/releasing.md`).
//!
//! ```text
//! new-keys   once, on the offline computer: the release keys
//! add        on the build computer: a finished build into the server's files
//! sign       on the offline computer: bundles, checksums and manifests
//! check      anywhere: what a device would say to it
//! sbom       used by tools/package.sh
//! ```
//!
//! It runs `rauc`, `minisign`, `openssl` and `sha256sum` for everything that
//! touches a key or a bundle, and checks each result with the code that
//! devices use.

mod keys;
mod sbom;
mod tools;
mod tree;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use ruddi_common::unix_now;
use ruddi_common::updateconfig::is_update_url;
use time::OffsetDateTime;

#[derive(Parser)]
#[command(
    name = "ruddi-release",
    version,
    about = "Builds, signs and checks RuDDI OS releases"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the release keys. Do this once, on a computer without network
    NewKeys {
        /// New directory for them, for example on a USB stick
        dir: PathBuf,
    },
    /// Put a finished build into the server's files, not signed yet
    Add {
        /// The server's files (made if missing)
        tree: PathBuf,
        /// Bundles, card images and other files of one version
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// The server's address, https://...
        #[arg(long)]
        url: String,
        /// It fixes a security problem: also offer it on the security channel
        #[arg(long)]
        security: bool,
        /// One sentence for the Updates page
        #[arg(long, default_value = "")]
        summary: String,
        /// Address of the release notes
        #[arg(long)]
        notes: Option<String>,
        /// Oldest version that can go straight to this one
        #[arg(long)]
        min_version: Option<String>,
    },
    /// Sign what is new and give every manifest a new date
    Sign {
        tree: PathBuf,
        /// Directory made by new-keys
        #[arg(long)]
        keys: PathBuf,
        /// Today's date (YYYY-MM-DD), to catch a clock that is wrong: devices
        /// never go back behind the date of a manifest
        #[arg(long, value_parser = parse_date)]
        today: time::Date,
        /// How long devices accept the manifests
        #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u16).range(1..=400))]
        days: u16,
    },
    /// Check signatures, dates and bundles as a device does
    Check {
        tree: PathBuf,
        /// The `public` directory made by new-keys
        #[arg(long)]
        public: PathBuf,
    },
    /// List what the binaries consist of (CycloneDX), from the source tree
    Sbom {
        /// Rust target the binaries are for
        #[arg(long)]
        target: String,
        /// Packages whose binaries are shipped
        #[arg(required = true)]
        packages: Vec<String>,
    },
}

fn parse_date(s: &str) -> Result<time::Date, String> {
    let read = || {
        let mut parts = s.splitn(3, '-');
        let year: i32 = parts.next()?.parse().ok()?;
        let month: u8 = parts.next()?.parse().ok()?;
        let day: u8 = parts.next()?.parse().ok()?;
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()
    };
    read().ok_or_else(|| "not a date like 2027-01-31".into())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::NewKeys { dir } => keys::create(&dir),
        Cmd::Add {
            tree,
            files,
            url,
            security,
            summary,
            notes,
            min_version,
        } => {
            if !is_update_url(&url) {
                bail!("{url:?} is not an https:// address");
            }
            tree::add(
                &tree,
                &files,
                &tree::About {
                    url: url.trim_end_matches('/').to_owned(),
                    security,
                    summary,
                    notes,
                    min_version,
                },
                unix_now(),
            )
        }
        Cmd::Sign {
            tree,
            keys,
            today,
            days,
        } => {
            let clock = OffsetDateTime::now_utc().date();
            if (clock - today).whole_days().abs() > 1 {
                bail!("the clock of this computer says {clock}, you say {today}: set the clock");
            }
            let keys = keys::Keys::open(&keys)?;
            tree::sign(&tree, &keys, unix_now(), days)?;
            tree::check(&tree, keys.public(), unix_now())
        }
        Cmd::Check { tree, public } => {
            tree::check(&tree, &keys::Public::open(&public)?, unix_now())
        }
        Cmd::Sbom { target, packages } => {
            let epoch = std::env::var("SOURCE_DATE_EPOCH")
                .ok()
                .and_then(|t| t.parse().ok())
                .unwrap_or_else(unix_now);
            sbom::print(&target, &packages, epoch)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        <Cli as clap::CommandFactory>::command().debug_assert();
        assert_eq!(parse_date("2027-02-28").unwrap().to_string(), "2027-02-28");
        for bad in [
            "",
            "2027-02-29",
            "2027-13-01",
            "28.2.2027",
            "2027-02",
            "x-1-1",
        ] {
            assert!(parse_date(bad).is_err(), "{bad}");
        }
    }
}
