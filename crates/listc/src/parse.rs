//! Blocklist line parser.
//!
//! Supported formats, detected per line so mixed files work:
//!
//! | Format | Example | Meaning |
//! |---|---|---|
//! | hosts | `0.0.0.0 ads.example.com tracker.example.net` | each name, exact match |
//! | domains | `ads.example.com` | exact match |
//! | ABP subset | `\|\|example.com^` | the name and every name below it |
//! | ABP exception | `@@\|\|example.com^` | allow the name and every name below it |
//!
//! Everything else that looks like a rule (paths, wildcards, regexes,
//! cosmetic rules, `$` modifiers) is counted as *unsupported* and skipped,
//! never guessed at.

use std::net::IpAddr;

/// One parsed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Normalised name: lowercase, no trailing dot.
    pub domain: String,
    /// Matches the name and every name below it (ABP `||name^`).
    pub subtree: bool,
    /// Exception rule (ABP `@@`): allows instead of blocks.
    pub allow: bool,
}

/// Why a token was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Not a valid domain name.
    Invalid,
    /// A rule type this compiler does not implement.
    Unsupported,
}

/// Per-list counters, shown as subscription health in the UI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ListStats {
    pub lines: u64,
    pub entries: u64,
    pub allow_entries: u64,
    pub comments: u64,
    pub invalid: u64,
    pub unsupported: u64,
}

/// Names that hosts files list for the local machine, not for blocking.
const LOCAL_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

/// Normalises and validates a domain name from a list.
pub fn normalize(raw: &str) -> Result<String, Reject> {
    let s = raw.strip_suffix('.').unwrap_or(raw);
    if s.is_empty() || s.len() > 253 {
        return Err(Reject::Invalid);
    }
    if s.contains('*') {
        return Err(Reject::Unsupported);
    }
    if !s.is_ascii() {
        // Lists should carry IDNs as punycode (xn--...).
        return Err(Reject::Invalid);
    }
    if s.parse::<IpAddr>().is_ok() {
        return Err(Reject::Invalid);
    }
    let lower = s.to_ascii_lowercase();
    let labels_ok = lower.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    });
    if labels_ok {
        Ok(lower)
    } else {
        Err(Reject::Invalid)
    }
}

/// Parses one line, calling `emit` for each rule and updating `stats`.
pub fn parse_line(line: &str, stats: &mut ListStats, emit: &mut impl FnMut(Entry)) {
    stats.lines += 1;
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
        stats.comments += 1;
        return;
    }
    let mut accept = |r: Result<Entry, Reject>, stats: &mut ListStats| match r {
        Ok(e) => {
            stats.entries += 1;
            if e.allow {
                stats.allow_entries += 1;
            }
            emit(e);
        }
        Err(Reject::Invalid) => stats.invalid += 1,
        Err(Reject::Unsupported) => stats.unsupported += 1,
    };

    // Cosmetic (element hiding) rules from browser lists.
    if line.contains("##") || line.contains("#@#") || line.contains("#?#") || line.contains("#$#") {
        stats.unsupported += 1;
        return;
    }
    if line.starts_with("@@") || line.starts_with('|') || line.starts_with('/') {
        accept(parse_abp(line), stats);
        return;
    }

    // Strip an inline comment.
    let body = line
        .split_once(" #")
        .or_else(|| line.split_once("\t#"))
        .map_or(line, |(b, _)| b);
    let mut tokens = body.split_whitespace();
    let Some(first) = tokens.next() else {
        stats.comments += 1;
        return;
    };
    if first.parse::<IpAddr>().is_ok() {
        // hosts format: address followed by one or more names.
        let mut any = false;
        for name in tokens {
            any = true;
            if LOCAL_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
                stats.comments += 1;
                continue;
            }
            accept(
                normalize(name).map(|d| Entry {
                    domain: d,
                    subtree: false,
                    allow: false,
                }),
                stats,
            );
        }
        if !any {
            stats.invalid += 1;
        }
        return;
    }
    if tokens.next().is_some() {
        stats.invalid += 1;
        return;
    }
    if first.contains('/') || first.contains('$') || first.contains('^') || first.contains('|') {
        stats.unsupported += 1;
        return;
    }
    if LOCAL_NAMES.contains(&first.to_ascii_lowercase().as_str()) {
        stats.comments += 1;
        return;
    }
    accept(
        normalize(first).map(|d| Entry {
            domain: d,
            subtree: false,
            allow: false,
        }),
        stats,
    );
}

/// `||name^`, `@@||name^`, optionally followed by `|`. No modifiers.
fn parse_abp(line: &str) -> Result<Entry, Reject> {
    let (allow, rest) = match line.strip_prefix("@@") {
        Some(r) => (true, r),
        None => (false, line),
    };
    let rest = rest.strip_prefix("||").ok_or(Reject::Unsupported)?;
    let rest = rest.strip_suffix('|').unwrap_or(rest);
    let name = rest.strip_suffix('^').ok_or(Reject::Unsupported)?;
    if name.is_empty() {
        return Err(Reject::Invalid);
    }
    if name.contains(['/', '$', '^', '|', ':', '?', '=']) {
        return Err(Reject::Unsupported);
    }
    let domain = normalize(name)?;
    Ok(Entry {
        domain,
        subtree: true,
        allow,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(text: &str) -> (Vec<Entry>, ListStats) {
        let mut out = Vec::new();
        let mut stats = ListStats::default();
        for line in text.lines() {
            parse_line(line, &mut stats, &mut |e| out.push(e));
        }
        (out, stats)
    }

    fn exact(d: &str) -> Entry {
        Entry {
            domain: d.into(),
            subtree: false,
            allow: false,
        }
    }

    #[test]
    fn hosts_format() {
        let (e, s) = parse_all(
            "\u{feff}# StevenBlack-style hosts\n127.0.0.1 localhost\n::1 ip6-localhost\n0.0.0.0 0.0.0.0\n0.0.0.0 Ads.Example.COM. tracker.example.net # inline\n0.0.0.0\n",
        );
        assert_eq!(
            e,
            vec![exact("ads.example.com"), exact("tracker.example.net")]
        );
        assert_eq!((s.lines, s.entries, s.comments, s.invalid), (6, 2, 4, 1));
    }

    #[test]
    fn domain_format() {
        let (e, s) = parse_all(
            "ads.example.com\n  telemetry.example.org  \nnot a domain\nbad_label-.ok\n-x.example\n",
        );
        assert_eq!(e.len(), 4);
        assert_eq!(e[0], exact("ads.example.com"));
        assert_eq!(s.invalid, 1);
    }

    #[test]
    fn abp_subset() {
        let (e, s) = parse_all(
            "[Adblock Plus 2.0]\n! comment\n||doubleclick.net^\n@@||safe.doubleclick.net^\n||example.org^|\n||example.com/ads^\n||ads.*.com^\n||x.com^$important\n/^ad[0-9]+\\./\nexample.com##.banner\n|https://x.com\n",
        );
        assert_eq!(
            e,
            vec![
                Entry {
                    domain: "doubleclick.net".into(),
                    subtree: true,
                    allow: false
                },
                Entry {
                    domain: "safe.doubleclick.net".into(),
                    subtree: true,
                    allow: true
                },
                Entry {
                    domain: "example.org".into(),
                    subtree: true,
                    allow: false
                },
            ]
        );
        assert_eq!(s.unsupported, 6);
        assert_eq!(s.allow_entries, 1);
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize("Example.COM."), Ok("example.com".into()));
        assert_eq!(
            normalize("_dmarc.example.com"),
            Ok("_dmarc.example.com".into())
        );
        assert_eq!(normalize("1.2.3.4"), Err(Reject::Invalid));
        assert_eq!(normalize("a..b"), Err(Reject::Invalid));
        assert_eq!(normalize("ä.example"), Err(Reject::Invalid));
        assert_eq!(normalize("*.example.com"), Err(Reject::Unsupported));
        assert_eq!(normalize(&"a".repeat(64)), Err(Reject::Invalid));
        let long = ["a".repeat(63).as_str(); 4].join(".");
        assert_eq!(long.len(), 255);
        assert_eq!(normalize(&long), Err(Reject::Invalid));
    }
}
