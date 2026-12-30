//! `ruddi-listc update`: download the subscribed lists and compile them.
//!
//! Layout under the lists directory (`/data/lists`):
//!
//! - `src/<name>.list`: the last good download of each subscription. A
//!   failed or suspicious download (an error page, an empty file) never
//!   replaces it, so a list server outage keeps yesterday's rules.
//! - `lists.rbl`: every subscription in one compiled file, replaced by
//!   rename. `ruddi-dnsd` notices the new file within seconds.
//! - `status.json`: health of each subscription (last attempt, last
//!   success, last error), kept across runs, read by `ruddi-dnsd` for its
//!   status report and the `list_update_failed` diagnostic.
//!
//! Disabled subscriptions are not downloaded, but a copy that is already
//! there stays in the compiled file: `ruddi-dnsd` applies only the enabled
//! ones, so turning a list off or on again needs no download.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ruddi_common::dnsconfig::{DnsConfig, SubscriptionKind};

use crate::fetch::{self, Limits};
use crate::{Blocklist, Compiler, ListKind, ListStats};

/// What happened to one subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Downloaded and kept.
    Updated { bytes: u64, rules: u64 },
    /// Download failed; the previous copy (if any) stays.
    Failed { error: String, kept_old: bool },
    /// Not downloaded (disabled, or `--no-download`).
    Skipped,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub lists: Vec<(String, Outcome)>,
    /// The compiled file was rewritten.
    pub compiled: bool,
    pub rules: usize,
    /// The lists did not fit the device's memory: the previous compiled
    /// file stays. Also in `status.json` as `compile_error`.
    pub too_large: Option<String>,
    /// Copies of disabled subscriptions were left out to make the rest
    /// fit.
    pub dropped_disabled: bool,
}

impl Report {
    /// True when every enabled subscription that was attempted failed.
    pub fn all_failed(&self) -> bool {
        let attempted = self
            .lists
            .iter()
            .filter(|(_, o)| !matches!(o, Outcome::Skipped));
        let mut any = false;
        for (_, o) in attempted {
            if !matches!(o, Outcome::Failed { .. }) {
                return false;
            }
            any = true;
        }
        any
    }
}

/// Health of one subscription, as kept in `status.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ListHealth {
    /// Unix seconds of the last download attempt.
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    /// Set while the last attempt failed.
    pub last_error: Option<String>,
    /// Rules in the last good download.
    pub rules: u64,
}

/// `status.json`: subscription name to health.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct HealthFile {
    pub lists: BTreeMap<String, ListHealth>,
    /// Set while the subscribed lists are too large to compile on this
    /// device (the previous compiled file is still used).
    pub compile_error: Option<String>,
}

/// File name of the health file inside the lists directory.
pub const HEALTH_FILE: &str = "status.json";
const MAX_HEALTH_BYTES: u64 = 1024 * 1024;

/// Reads `status.json`; missing or unreadable means no history.
pub fn read_health(dir: &Path) -> HealthFile {
    ruddi_common::fsutil::read_limited(&dir.join(HEALTH_FILE), MAX_HEALTH_BYTES)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Merges this run's outcomes into the health file and writes it.
fn write_health(dir: &Path, dns: &DnsConfig, lists: &[(String, Outcome)], now: u64) {
    let mut h = read_health(dir);
    h.lists
        .retain(|name, _| dns.lists.iter().any(|l| &l.name == name));
    for (name, o) in lists {
        let e = h.lists.entry(name.clone()).or_default();
        match o {
            Outcome::Updated { rules, .. } => {
                e.last_attempt = Some(now);
                e.last_success = Some(now);
                e.last_error = None;
                e.rules = *rules;
            }
            Outcome::Failed { error, .. } => {
                e.last_attempt = Some(now);
                e.last_error = Some(error.chars().take(300).collect());
            }
            Outcome::Skipped => {}
        }
    }
    if let Ok(text) = serde_json::to_vec_pretty(&h)
        && let Err(e) = ruddi_common::fsutil::write_atomic(&dir.join(HEALTH_FILE), &text, 0o644)
    {
        eprintln!("ruddi-listc: cannot write {HEALTH_FILE}: {e}");
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("compiling: {0}")]
    Compile(#[from] crate::compile::CompileError),
}

fn kind(k: SubscriptionKind) -> ListKind {
    match k {
        SubscriptionKind::Block => ListKind::Block,
        SubscriptionKind::Allow => ListKind::Allow,
    }
}

pub fn source_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(ruddi_common::paths::LIST_SOURCES_SUBDIR)
        .join(format!("{name}.list"))
}

/// Parses a list file without keeping anything, for the sanity check.
fn count_rules(path: &Path) -> std::io::Result<ListStats> {
    use std::io::BufRead;
    let mut stats = ListStats::default();
    let mut reader = BufReader::with_capacity(1 << 16, File::open(path)?);
    let mut line = Vec::with_capacity(256);
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        match std::str::from_utf8(&line) {
            Ok(text) => crate::parse::parse_line(text, &mut stats, &mut |_| {}),
            Err(_) => {
                stats.lines += 1;
                stats.invalid += 1;
            }
        }
    }
    Ok(stats)
}

/// Records whether the last compile fitted in memory.
fn write_compile_error(dir: &Path, error: Option<String>) {
    let mut h = read_health(dir);
    if h.compile_error == error {
        return;
    }
    h.compile_error = error;
    if let Ok(text) = serde_json::to_vec_pretty(&h)
        && let Err(e) = ruddi_common::fsutil::write_atomic(&dir.join(HEALTH_FILE), &text, 0o644)
    {
        eprintln!("ruddi-listc: cannot write {HEALTH_FILE}: {e}");
    }
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Runs an update. `download: false` only recompiles what is there.
pub fn update(
    dns: &DnsConfig,
    dir: &Path,
    limits: &Limits,
    download: bool,
) -> Result<Report, UpdateError> {
    update_with(dns, dir, limits, download, crate::compile::MAX_ENTRIES)
}

/// [`update`] with a budget of `max_rules` for the compile (see
/// [`crate::compile::rules_for_memory`]). When all copies do not fit,
/// the copies of disabled subscriptions are left out; when the enabled
/// ones alone do not fit either, the previous compiled file stays and
/// the reason goes to `status.json`.
pub fn update_with(
    dns: &DnsConfig,
    dir: &Path,
    limits: &Limits,
    download: bool,
    max_rules: usize,
) -> Result<Report, UpdateError> {
    let src_dir = dir.join(ruddi_common::paths::LIST_SOURCES_SUBDIR);
    std::fs::create_dir_all(&src_dir).map_err(|e| UpdateError::Io(src_dir.clone(), e))?;
    let mut lists = Vec::new();

    for sub in &dns.lists {
        if !download || !sub.enabled {
            lists.push((sub.name.clone(), Outcome::Skipped));
            continue;
        }
        let dest = source_path(dir, &sub.name);
        let tmp = src_dir.join(format!(".{}.download", sub.name));
        let result = fetch::fetch(&sub.url, &tmp, limits)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                let stats = count_rules(&tmp).map_err(|e| e.to_string())?;
                let rules = stats.entries;
                if rules == 0 {
                    // An HTML error page or an empty file: not a list.
                    return Err(format!(
                        "no rules in {bytes} bytes ({} lines, {} invalid)",
                        stats.lines, stats.invalid
                    ));
                }
                std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
                Ok(Outcome::Updated { bytes, rules })
            });
        let outcome = result.unwrap_or_else(|error| {
            let _ = std::fs::remove_file(&tmp);
            Outcome::Failed {
                error,
                kept_old: dest.exists(),
            }
        });
        lists.push((sub.name.clone(), outcome));
    }

    if download {
        write_health(dir, dns, &lists, ruddi_common::unix_now());
    }

    // Drop copies of lists that are no longer subscribed.
    let names: BTreeSet<String> = dns
        .lists
        .iter()
        .map(|l| format!("{}.list", l.name))
        .collect();
    if let Ok(rd) = std::fs::read_dir(&src_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with(".list") && !names.contains(&n) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    // Recompile when a source changed or the set of lists differs.
    let present: Vec<_> = dns
        .lists
        .iter()
        .filter(|l| source_path(dir, &l.name).exists())
        .collect();
    let out = dir.join(ruddi_common::paths::LISTS_FILE);
    let out_time = mtime(&out);
    // A file whose FST does not decode is rebuilt, whatever it holds.
    let opened = Blocklist::open(&out, true)
        .ok()
        .filter(Blocklist::check_structure);
    let current: Option<BTreeSet<(String, bool)>> = opened.map(|b| {
        b.lists()
            .iter()
            .filter(|m| {
                // `@@` companions of block lists are an artefact of the file.
                !(m.kind == ListKind::Allow
                    && dns
                        .lists
                        .iter()
                        .any(|l| l.name == m.name && l.kind == SubscriptionKind::Block))
            })
            .map(|m| (m.name.clone(), m.kind == ListKind::Allow))
            .collect()
    });
    let wanted: BTreeSet<(String, bool)> = present
        .iter()
        .map(|l| (l.name.clone(), l.kind == SubscriptionKind::Allow))
        .collect();
    let stale = present
        .iter()
        .any(|l| match (mtime(&source_path(dir, &l.name)), out_time) {
            (Some(s), Some(o)) => s > o,
            _ => true,
        });
    let enabled_only = || -> BTreeSet<(String, bool)> {
        present
            .iter()
            .filter(|l| l.enabled)
            .map(|l| (l.name.clone(), l.kind == SubscriptionKind::Allow))
            .collect()
    };
    // After a compile that did not fit, try again whatever the file times
    // say: the lists may fit now, and the error must not stay.
    let retry = read_health(dir).compile_error.is_some();
    if !stale && !retry && (current.as_ref() == Some(&wanted) || current == Some(enabled_only())) {
        return Ok(Report {
            lists,
            compiled: false,
            rules: 0,
            too_large: None,
            dropped_disabled: false,
        });
    }

    let compile = |only_enabled: bool| -> Result<crate::compile::Summary, UpdateError> {
        let mut c = Compiler::with_max_rules(max_rules);
        for l in present.iter().filter(|l| l.enabled || !only_enabled) {
            let p = source_path(dir, &l.name);
            let f = File::open(&p).map_err(|e| UpdateError::Io(p.clone(), e))?;
            c.add_list(&l.name, kind(l.kind), BufReader::with_capacity(1 << 16, f))?;
        }
        Ok(c.write(&out, ruddi_common::unix_now())?)
    };
    let too_many = |e: &UpdateError| {
        matches!(
            e,
            UpdateError::Compile(crate::compile::CompileError::TooManyEntries(_))
        )
    };
    let mut dropped_disabled = false;
    let result = match compile(false) {
        Err(e) if too_many(&e) && present.iter().any(|l| !l.enabled) => {
            dropped_disabled = true;
            compile(true)
        }
        r => r,
    };
    match result {
        Ok(summary) => {
            write_compile_error(dir, None);
            Ok(Report {
                lists,
                compiled: true,
                rules: summary.rules,
                too_large: None,
                dropped_disabled,
            })
        }
        Err(e) if too_many(&e) => {
            let msg = format!("{e}; turn off or remove a list");
            write_compile_error(dir, Some(msg.clone()));
            Ok(Report {
                lists,
                compiled: false,
                rules: 0,
                too_large: Some(msg),
                dropped_disabled,
            })
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::Verdict;
    use ruddi_common::dnsconfig::ListSubscription;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    /// Serves files by path, forever.
    fn server(files: Vec<(&'static str, &'static str)>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split(' ').nth(1).unwrap_or("/").to_string();
                let resp = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    ),
                    None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
                };
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn sub(name: &str, url: String, k: SubscriptionKind) -> ListSubscription {
        ListSubscription {
            name: name.into(),
            url,
            kind: k,
            ..ListSubscription::default()
        }
    }

    fn limits() -> Limits {
        Limits {
            max_bytes: 1 << 20,
            timeout: Duration::from_secs(5),
            curl: "/nonexistent".into(),
        }
    }

    #[test]
    fn lists_too_large_for_memory_keep_the_previous_file() {
        let base = server(vec![
            ("/small.txt", "a.example\nb.example\n"),
            ("/big.txt", "c.example\nd.example\ne.example\nf.example\n"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let mut dns = DnsConfig {
            lists: vec![
                sub(
                    "small",
                    format!("{base}/small.txt"),
                    SubscriptionKind::Block,
                ),
                sub("big", format!("{base}/big.txt"), SubscriptionKind::Block),
            ],
            ..DnsConfig::default()
        };
        dns.lists[1].enabled = false;
        // Only "small" is downloaded; it fits.
        let r = update_with(&dns, dir.path(), &limits(), true, 3).unwrap();
        assert!(r.compiled && r.too_large.is_none());
        let rbl = dir.path().join("lists.rbl");
        let before = std::fs::read(&rbl).unwrap();

        // Both enabled and downloaded: 6 rules do not fit in 3.
        dns.lists[1].enabled = true;
        let r = update_with(&dns, dir.path(), &limits(), true, 3).unwrap();
        assert!(!r.compiled);
        let e = r.too_large.unwrap();
        assert!(e.contains("more than 3"), "{e}");
        assert_eq!(std::fs::read(&rbl).unwrap(), before, "previous file stays");
        assert_eq!(read_health(dir.path()).compile_error, Some(e));

        // "big" turned off again: its copy is left out so "small" fits,
        // and the error is cleared.
        dns.lists[1].enabled = false;
        let r = update_with(&dns, dir.path(), &limits(), false, 3).unwrap();
        assert!(r.compiled && r.dropped_disabled);
        assert_eq!(read_health(dir.path()).compile_error, None);
        let b = Blocklist::open(&rbl, true).unwrap();
        assert_eq!(b.lists().len(), 1);
        // And that result counts as current: no recompile next time.
        let r = update_with(&dns, dir.path(), &limits(), false, 3).unwrap();
        assert!(!r.compiled);
    }

    #[test]
    fn downloads_compiles_and_keeps_the_last_good_copy() {
        let base = server(vec![
            (
                "/ads.txt",
                "ads.example\n||tracker.example^\n@@||ok.tracker.example^\n",
            ),
            ("/allow.txt", "fine.ads.example\n"),
            ("/html.txt", "<html><body>Sorry</body></html>\n"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let mut dns = DnsConfig {
            lists: vec![
                sub("ads", format!("{base}/ads.txt"), SubscriptionKind::Block),
                sub("mine", format!("{base}/allow.txt"), SubscriptionKind::Allow),
            ],
            ..DnsConfig::default()
        };
        let r = update(&dns, dir.path(), &limits(), true).unwrap();
        assert!(r.compiled);
        assert!(
            matches!(r.lists[0].1, Outcome::Updated { rules: 3, .. }),
            "{:?}",
            r.lists
        );
        let b = Blocklist::open(&dir.path().join("lists.rbl"), true).unwrap();
        let p = b.policy_all();
        assert!(matches!(
            b.verdict("x.tracker.example", &p),
            Verdict::Blocked { .. }
        ));
        assert!(matches!(
            b.verdict("ok.tracker.example", &p),
            Verdict::Allowed { .. }
        ));

        // Nothing changed: no recompile.
        let r = update(&dns, dir.path(), &limits(), false).unwrap();
        assert!(!r.compiled);

        // The server now returns an error page for "ads": the old copy stays.
        dns.lists[0].url = format!("{base}/html.txt");
        let r = update(&dns, dir.path(), &limits(), true).unwrap();
        assert!(
            matches!(&r.lists[0].1, Outcome::Failed { kept_old: true, error } if error.contains("no rules"))
        );
        assert!(source_path(dir.path(), "ads").exists());
        dns.lists[0].url = format!("{base}/missing.txt");
        let r = update(&dns, dir.path(), &limits(), true).unwrap();
        assert!(matches!(&r.lists[0].1, Outcome::Failed { error, .. } if error.contains("404")));
        assert!(!r.all_failed());

        // Unsubscribing removes the copy and recompiles without it.
        dns.lists.remove(0);
        let r = update(&dns, dir.path(), &limits(), true).unwrap();
        assert!(r.compiled);
        assert!(!source_path(dir.path(), "ads").exists());
        let b = Blocklist::open(&dir.path().join("lists.rbl"), true).unwrap();
        assert_eq!(b.lists().len(), 1);
    }

    #[test]
    fn disabled_lists_are_not_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = sub(
            "ads",
            "http://127.0.0.1:9/ads.txt".into(),
            SubscriptionKind::Block,
        );
        s.enabled = false;
        let dns = DnsConfig {
            lists: vec![s],
            ..DnsConfig::default()
        };
        let r = update(&dns, dir.path(), &limits(), true).unwrap();
        assert_eq!(r.lists[0].1, Outcome::Skipped);
        assert!(!r.all_failed());
    }

    #[test]
    fn health_is_kept_across_runs() {
        let dir = tempfile::tempdir().unwrap();
        let mut dns = DnsConfig {
            lists: vec![sub("a", "http://x".into(), SubscriptionKind::Block)],
            ..DnsConfig::default()
        };
        write_health(
            dir.path(),
            &dns,
            &[(
                "a".into(),
                Outcome::Updated {
                    bytes: 10,
                    rules: 3,
                },
            )],
            100,
        );
        write_health(
            dir.path(),
            &dns,
            &[(
                "a".into(),
                Outcome::Failed {
                    error: "boom".into(),
                    kept_old: true,
                },
            )],
            200,
        );
        let h = read_health(dir.path());
        let a = &h.lists["a"];
        assert_eq!(a.last_success, Some(100));
        assert_eq!(a.last_attempt, Some(200));
        assert_eq!(a.last_error.as_deref(), Some("boom"));
        assert_eq!(a.rules, 3);
        dns.lists.clear();
        write_health(dir.path(), &dns, &[], 300);
        assert!(
            read_health(dir.path()).lists.is_empty(),
            "unsubscribed lists go"
        );
    }
}
