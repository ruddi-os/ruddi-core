//! `ruddi-listc`: compile and inspect blocklists. Also the tool for spike
//! S4 (compile time and peak RAM with ~400k domains on a Pi 1/Zero).

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ruddi_listc::{Blocklist, Compiler, ListKind, Verdict};
use ruddi_sandbox::{Protection, Sandbox};

#[derive(Debug, Parser)]
#[command(
    name = "ruddi-listc",
    version,
    about = "Compile and inspect RuDDI blocklists"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Compile source lists into one .rbl file.
    Compile {
        /// Output file (replaced atomically).
        #[arg(short, long)]
        output: PathBuf,
        /// Block list as NAME=PATH (hosts, domains or ABP subset). Repeatable.
        #[arg(long = "block", value_name = "NAME=PATH")]
        block: Vec<String>,
        /// Allow list as NAME=PATH. Repeatable.
        #[arg(long = "allow", value_name = "NAME=PATH")]
        allow: Vec<String>,
    },
    /// Download the subscribed lists ([dns].lists in the config) and
    /// compile them into <DIR>/lists.rbl. A failed download keeps the last
    /// good copy.
    Update {
        /// Config file with a [dns] section.
        #[arg(long, default_value = ruddi_common::paths::DNSD_CONFIG)]
        config: PathBuf,
        /// Lists directory.
        #[arg(long, default_value = "/data/lists")]
        dir: PathBuf,
        /// Only recompile the copies that are already there.
        #[arg(long)]
        no_download: bool,
        /// Largest download, in MiB.
        #[arg(long, default_value_t = 64)]
        max_mib: u64,
        /// Time allowed per download, in seconds.
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        /// curl binary for https URLs.
        #[arg(long, default_value = "/usr/bin/curl")]
        curl: PathBuf,
        /// Most rules to compile. Default: what fits in the memory limit
        /// of this service's cgroup (systemd `MemoryMax=`), if it has one.
        #[arg(long)]
        max_rules: Option<usize>,
    },
    /// Show which lists and rules match each name.
    Query { file: PathBuf, names: Vec<String> },
    /// Show the lists in a compiled file and their health.
    Info { file: PathBuf },
    /// Measure lookups per second (names from a file, one per line).
    Bench {
        file: PathBuf,
        #[arg(long)]
        names: PathBuf,
        /// Passes over the name file.
        #[arg(long, default_value_t = 5)]
        rounds: u32,
    },
    /// Write a synthetic domain list for benchmarks (deterministic).
    Synth {
        #[arg(long, default_value_t = 400_000)]
        count: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ruddi-listc: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Peak resident memory of this process (VmHWM), in KiB.
fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|l| {
        l.strip_prefix("VmHWM:")?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

/// What an update may use from here on, with the `curl` it runs
/// (`docs/sandbox.md`): other people's text is parsed here.
fn limit(config: &Path, dir: &Path) {
    let done = Sandbox::new()
        .read_replaced(config)
        .read("/proc")
        // curl, its libraries and what they read: certificates, name servers.
        .execute("/usr")
        .read("/etc")
        .read("/run/systemd/resolve")
        .read("/dev/urandom")
        .write("/dev/null")
        .write(dir)
        .connect_tcp()
        .try_enter();
    match done {
        Ok(Protection::None) => eprintln!("not sandboxed: the kernel has no Landlock"),
        Ok(_) => {}
        Err(e) => eprintln!("not sandboxed: {e}"),
    }
}

fn split_spec(spec: &str) -> Result<(&str, &str)> {
    match spec.split_once('=') {
        Some((n, p)) if !n.is_empty() && !p.is_empty() => Ok((n, p)),
        _ => bail!("expected NAME=PATH, got {spec:?}"),
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Cmd::Compile {
            output,
            block,
            allow,
        } => {
            let started = Instant::now();
            let mut c = Compiler::new();
            let specs = block
                .iter()
                .map(|s| (s, ListKind::Block))
                .chain(allow.iter().map(|s| (s, ListKind::Allow)));
            for (spec, kind) in specs {
                let (name, path) = split_spec(spec)?;
                let f = File::open(path).with_context(|| format!("opening {path}"))?;
                let s = c.add_list(name, kind, BufReader::with_capacity(1 << 16, f))?;
                println!(
                    "{name:<24} {kind:?}: {} rules ({} allow), {} comments, {} invalid, {} unsupported, {} lines",
                    s.entries, s.allow_entries, s.comments, s.invalid, s.unsupported, s.lines
                );
            }
            let summary = c.write(&output, ruddi_common::unix_now())?;
            println!(
                "wrote {}: {} rules, {} unique keys, {} lists, {} masks, {} bytes in {:.2?}; peak RSS {} KiB",
                output.display(),
                summary.rules,
                summary.keys,
                summary.lists,
                summary.masks,
                summary.bytes,
                started.elapsed(),
                peak_rss_kib().unwrap_or(0)
            );
        }
        Cmd::Update {
            config,
            dir,
            no_download,
            max_mib,
            timeout_secs,
            curl,
            max_rules,
        } => {
            use ruddi_listc::update::Outcome;
            let bytes =
                ruddi_common::fsutil::read_limited(&config, ruddi_common::config::MAX_CONFIG_BYTES)
                    .with_context(|| format!("reading {}", config.display()))?;
            let text = String::from_utf8(bytes).context("config is not UTF-8")?;
            let cfg = ruddi_common::config::parse(&text)
                .with_context(|| format!("in {}", config.display()))?
                .config;
            // Reads `/sys/fs/cgroup`, which is out of reach after `limit`.
            let max_rules = max_rules.unwrap_or_else(|| {
                ruddi_listc::memlimit::cgroup_memory_max().map_or(
                    ruddi_listc::compile::MAX_ENTRIES,
                    ruddi_listc::compile::rules_for_memory,
                )
            });
            limit(&config, &dir);
            let limits = ruddi_listc::fetch::Limits {
                max_bytes: max_mib.saturating_mul(1 << 20),
                timeout: std::time::Duration::from_secs(timeout_secs),
                curl,
            };
            let started = Instant::now();
            let report =
                ruddi_listc::update::update_with(&cfg.dns, &dir, &limits, !no_download, max_rules)?;
            for (name, outcome) in &report.lists {
                match outcome {
                    Outcome::Updated { bytes, rules } => {
                        println!("{name}: updated, {rules} rules, {bytes} bytes")
                    }
                    Outcome::Failed { error, kept_old } => {
                        let kept = if *kept_old {
                            "keeping the previous copy"
                        } else {
                            "no copy yet"
                        };
                        println!("{name}: download failed ({error}); {kept}");
                    }
                    Outcome::Skipped => println!("{name}: not downloaded"),
                }
            }
            if report.compiled {
                println!(
                    "compiled {} rules into {} in {:.2?}; peak RSS {} KiB",
                    report.rules,
                    dir.join(ruddi_common::paths::LISTS_FILE).display(),
                    started.elapsed(),
                    peak_rss_kib().unwrap_or(0)
                );
            } else if let Some(e) = &report.too_large {
                println!("lists not compiled ({e}); the previous compiled lists stay");
            } else {
                println!("nothing changed");
            }
            if report.dropped_disabled {
                println!("copies of disabled lists were left out so the rest fit in memory");
            }
            if report.all_failed() {
                bail!("every download failed");
            }
        }
        Cmd::Query { file, names } => {
            let bl = Blocklist::open(&file, true)?;
            let all = bl.policy_all();
            for name in &names {
                let verdict = match bl.verdict(name, &all) {
                    Verdict::NotListed => "not listed",
                    Verdict::Blocked { .. } => "BLOCKED",
                    Verdict::Allowed { .. } => "allowed",
                };
                println!("{name}: {verdict}");
                for m in bl.explain(name) {
                    let list = bl.lists().get(usize::from(m.list));
                    let (lname, kind) =
                        list.map_or(("?", ListKind::Block), |l| (l.name.as_str(), l.kind));
                    let rule = if m.subtree {
                        format!("||{}^", m.rule)
                    } else {
                        m.rule.clone()
                    };
                    println!("  {kind:?} {lname}: {rule}");
                }
            }
        }
        Cmd::Info { file } => {
            let started = Instant::now();
            let bl = Blocklist::open(&file, true)?;
            let h = bl.header();
            println!(
                "{}: format {}, {} keys, {} lists, {} masks, created {} (opened and verified in {:.2?})",
                file.display(),
                h.version,
                h.keys,
                h.lists,
                h.masks,
                h.created,
                started.elapsed()
            );
            for l in bl.lists() {
                let s = l.stats;
                println!(
                    "  {:<24} {:?}: {} rules, {} invalid, {} unsupported",
                    l.name, l.kind, s.entries, s.invalid, s.unsupported
                );
            }
        }
        Cmd::Bench {
            file,
            names,
            rounds,
        } => {
            let bl = Blocklist::open(&file, true)?;
            let all = bl.policy_all();
            let names: Vec<String> = BufReader::new(File::open(&names)?)
                .lines()
                .map_while(Result::ok)
                .filter(|l| !l.trim().is_empty())
                .collect();
            if names.is_empty() {
                bail!("no names to look up");
            }
            let started = Instant::now();
            let mut blocked = 0u64;
            for _ in 0..rounds {
                for n in &names {
                    if matches!(bl.verdict(n, &all), Verdict::Blocked { .. }) {
                        blocked += 1;
                    }
                }
            }
            let total = names.len() as u64 * u64::from(rounds);
            let secs = started.elapsed().as_secs_f64();
            #[allow(clippy::cast_precision_loss)]
            let rate = total as f64 / secs.max(1e-9);
            println!(
                "{total} lookups in {secs:.3} s: {rate:.0} lookups/s, {blocked} blocked; peak RSS {} KiB",
                peak_rss_kib().unwrap_or(0)
            );
        }
        Cmd::Synth { count, seed } => {
            let mut rng = seed.max(1);
            let mut next = || {
                // xorshift64: fast, deterministic, good enough for test data.
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            const TLDS: [&str; 8] = ["com", "net", "org", "io", "de", "fi", "info", "xyz"];
            const WORDS: [&str; 16] = [
                "ads",
                "track",
                "metrics",
                "cdn",
                "pixel",
                "stats",
                "beacon",
                "telemetry",
                "click",
                "media",
                "static",
                "analytics",
                "srv",
                "edge",
                "data",
                "img",
            ];
            let mut out = BufWriter::new(std::io::stdout().lock());
            writeln!(out, "# synthetic list: {count} domains, seed {seed}")?;
            for _ in 0..count {
                let r = next();
                let word = WORDS.get((r % 16) as usize).copied().unwrap_or("x");
                let tld = TLDS.get(((r >> 8) % 8) as usize).copied().unwrap_or("com");
                let id = (r >> 16) % 1_000_000_000;
                if (r >> 60) % 4 == 0 {
                    writeln!(out, "0.0.0.0 {word}{}.site{id:x}.{tld}", (r >> 12) % 100)?;
                } else {
                    writeln!(out, "{word}.site{id:x}.{tld}")?;
                }
            }
            out.flush()?;
        }
    }
    Ok(())
}
