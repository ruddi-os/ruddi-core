//! When the nightly run is due, in the device's own time zone.

use std::path::Path;

use ruddi_common::fsutil;
use tz::TimeZone;

/// The run may start this long after its time (the device was off, the
/// network was down). Later than that, it waits for the next night: an
/// update restarts the device.
pub const WINDOW_SECS: u64 = 3 * 3600;
/// Devices spread over this many seconds after the configured time.
pub const SPREAD_SECS: u32 = 1800;
const DAY: i64 = 86_400;

/// Loads a zone from the tz database; UTC if it is missing or unreadable.
pub fn load_zone(zoneinfo: &Path, name: &str) -> TimeZone {
    if name == "UTC" || !ruddi_common::config::is_timezone_name(name) {
        return TimeZone::utc();
    }
    fsutil::read_limited(&zoneinfo.join(name), 64 * 1024)
        .ok()
        .and_then(|b| TimeZone::from_tz_data(&b).ok())
        .unwrap_or_else(|| {
            tracing::warn!(zone = name, "unreadable time zone data; using UTC");
            TimeZone::utc()
        })
}

fn offset(zone: &TimeZone, unix: i64) -> i64 {
    zone.find_local_time_type(unix)
        .map_or(0, |t| i64::from(t.ut_offset()))
}

/// The run at `(hour, minute)` local time plus `delay` seconds that is
/// current or comes next: the result is later than `now - WINDOW_SECS`.
pub fn run_time(zone: &TimeZone, now: u64, (hour, minute): (u8, u8), delay: u32) -> u64 {
    let now = i64::try_from(now).unwrap_or(0);
    let time = i64::from(hour) * 3600 + i64::from(minute) * 60;
    let local_day = (now + offset(zone, now)).div_euclid(DAY);
    let window = i64::try_from(WINDOW_SECS).unwrap_or(0);
    for day in (local_day - 1)..(local_day + 3) {
        let local = day * DAY + time;
        // Local to UTC: the offset at the result, found in two steps. In
        // the hour that a clock change skips or repeats, either answer is fine.
        let guess = local - offset(zone, local);
        let at = local - offset(zone, guess) + i64::from(delay);
        if at + window > now {
            return u64::try_from(at).unwrap_or(0);
        }
    }
    // Not reached: three days ahead is always later than now.
    u64::try_from(now + DAY).unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const T0430: (u8, u8) = (4, 30);

    fn helsinki() -> Option<TimeZone> {
        let dir = Path::new("/usr/share/zoneinfo");
        dir.join("Europe/Helsinki")
            .is_file()
            .then(|| load_zone(dir, "Europe/Helsinki"))
    }

    #[test]
    fn utc() {
        let z = TimeZone::utc();
        let midnight = 1_800_000_000 / 86_400 * 86_400;
        let run = midnight + 4 * 3600 + 1800;
        assert_eq!(run_time(&z, midnight, T0430, 0), run);
        assert_eq!(run_time(&z, run, T0430, 0), run);
        assert_eq!(run_time(&z, run + WINDOW_SECS - 1, T0430, 0), run);
        assert_eq!(run_time(&z, run + WINDOW_SECS, T0430, 0), run + 86_400);
        assert_eq!(run_time(&z, midnight, T0430, 600), run + 600);
        // Late in the evening: the window reaches into the next day.
        let late = midnight + 23 * 3600 + 1800;
        assert_eq!(run_time(&z, late + 3600, (23, 30), 0), late);
    }

    #[test]
    fn follows_the_time_zone_and_clock_changes() {
        let Some(z) = helsinki() else { return };
        // 2026-12-27 00:00 UTC is 02:00 in Helsinki (UTC+2).
        let t = 1_798_329_600;
        assert_eq!(run_time(&z, t, T0430, 0), t + 2 * 3600 + 1800);
        // 2026-07-01 00:00 UTC is 03:00 (UTC+3).
        let t = 1_782_864_000;
        assert_eq!(run_time(&z, t, T0430, 0), t + 3600 + 1800);
        // Clocks go from 03:00 to 04:00 on 2026-03-29 at 01:00 UTC: 03:30
        // does not exist that night. Any time within the hour is fine.
        let midnight = 1_774_742_400;
        let run = run_time(&z, midnight, (3, 30), 0);
        assert!((midnight..=midnight + 2 * 3600).contains(&run), "{run}");
    }

    #[test]
    fn unknown_zone_is_utc() {
        let z = load_zone(Path::new("/nonexistent"), "Europe/Helsinki");
        assert_eq!(offset(&z, 1_800_000_000), 0);
        let z = load_zone(Path::new("/"), "../etc/passwd");
        assert_eq!(offset(&z, 1_800_000_000), 0);
    }
}
