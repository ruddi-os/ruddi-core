//! Text for people: times, sizes, safe output.

/// Without control characters. Names from the network and messages from
/// other programs must not send escape codes to a root terminal.
pub(crate) fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

pub(crate) fn mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

/// `2026-12-27 19:41 UTC`.
pub(crate) fn when(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    let (y, m, d) = date(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60
    )
}

/// Days since 1970-01-01 to a Gregorian date, counted in 400-year eras that
/// begin on 1 March.
fn date(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        yoe + era * 400 + u64::from(m <= 2),
        m,
        doy - (153 * mp + 2) / 5 + 1,
    )
}

/// `45 s`, `5 min`, `2 h 5 min`, `3 days 4 h`.
pub(crate) fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs} s"),
        (0, 0, m) => format!("{m} min"),
        (0, h, 0) => format!("{h} h"),
        (0, h, m) => format!("{h} h {m} min"),
        (1, h, _) => format!("1 day {h} h"),
        (d, h, _) => format!("{d} days {h} h"),
    }
}

/// A pause length as people type it: `30`, `90s`, `5m`, `2h`, `1d`.
pub(crate) fn parse_secs(s: &str) -> Result<u32, String> {
    let bad = || format!("{s:?} is not a time; use for example 30s, 5m, 2h or 1d");
    let digits = s.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let n: u32 = digits.parse().map_err(|_| bad())?;
    let unit = match s.strip_prefix(digits).unwrap_or_default() {
        "" | "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(bad()),
    };
    n.checked_mul(unit).filter(|n| *n > 0).ok_or_else(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(when(0), "1970-01-01 00:00 UTC");
        assert_eq!(when(951_782_399), "2000-02-28 23:59 UTC");
        assert_eq!(when(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(when(1_798_400_460), "2026-12-27 19:41 UTC");
        assert_eq!(when(4_107_542_400), "2100-03-01 00:00 UTC");
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(7500), "2 h 5 min");
        assert_eq!(duration(90_000), "1 day 1 h");
    }

    #[test]
    fn pause_lengths() {
        assert_eq!(parse_secs("30"), Ok(30));
        assert_eq!(parse_secs("5m"), Ok(300));
        assert_eq!(parse_secs("2h"), Ok(7200));
        for bad in ["", "0", "m", "5x", "-5", "99999999d", "1h30m"] {
            assert!(parse_secs(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn no_escape_codes() {
        assert_eq!(clean("a\x1b[31mb\r\nc\u{9b}d"), "a[31mb\ncd");
    }
}
