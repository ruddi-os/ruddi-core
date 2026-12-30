//! Saved wall-clock time for boards without an RTC (plan section 4.4).
//!
//! `ruddi-sysd` saves the time hourly and at shutdown. At boot the clock is
//! moved forward to the saved time (or the build time) if it is behind, so
//! TLS certificates validate and logs are ordered even before NTP syncs.

use std::io;
use std::path::Path;

use crate::fsutil;

/// A saved time further than this past the build time is treated as
/// corrupt: jumping decades ahead would expire every certificate.
pub const MAX_AHEAD_OF_BUILD_SECS: u64 = 15 * 365 * 24 * 3600;

/// Reads the saved time. Missing or unreadable content returns `None`
/// (never an error that could stop boot), except real I/O failures.
pub fn read(path: &Path) -> io::Result<Option<u64>> {
    match fsutil::read_limited(path, 64) {
        Ok(bytes) => Ok(std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.trim().parse().ok())),
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::InvalidData => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Saves `unix` seconds atomically.
pub fn write(path: &Path, unix: u64) -> io::Result<()> {
    fsutil::write_atomic(path, format!("{unix}\n").as_bytes(), 0o644)
}

/// Decides the time to set at boot, if any.
///
/// `floor` is the build time of the image. Returns the time to set when the
/// current clock is behind the best known lower bound; never moves the
/// clock backwards.
pub fn restore_target(now: u64, saved: Option<u64>, floor: u64) -> Option<u64> {
    let saved = saved.filter(|&s| s <= floor.saturating_add(MAX_AHEAD_OF_BUILD_SECS));
    let candidate = saved.unwrap_or(0).max(floor);
    (now < candidate).then_some(candidate)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const BUILD: u64 = 1_800_000_000;

    #[test]
    fn behind_clock_moves_to_saved_time() {
        assert_eq!(
            restore_target(0, Some(BUILD + 500), BUILD),
            Some(BUILD + 500)
        );
    }

    #[test]
    fn behind_clock_without_saved_time_uses_build_time() {
        assert_eq!(restore_target(0, None, BUILD), Some(BUILD));
        assert_eq!(restore_target(0, Some(BUILD - 10), BUILD), Some(BUILD));
    }

    #[test]
    fn never_moves_backwards() {
        assert_eq!(restore_target(BUILD + 1000, Some(BUILD + 500), BUILD), None);
        assert_eq!(restore_target(BUILD, None, BUILD), None);
    }

    #[test]
    fn absurd_saved_time_is_ignored() {
        let absurd = BUILD + MAX_AHEAD_OF_BUILD_SECS + 1;
        assert_eq!(restore_target(0, Some(absurd), BUILD), Some(BUILD));
    }

    #[test]
    fn roundtrip_and_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("last-time");
        assert_eq!(read(&p).unwrap(), None);
        write(&p, 1234).unwrap();
        assert_eq!(read(&p).unwrap(), Some(1234));
        std::fs::write(&p, "not a number").unwrap();
        assert_eq!(read(&p).unwrap(), None);
        std::fs::write(&p, vec![b'9'; 1000]).unwrap();
        assert_eq!(read(&p).unwrap(), None);
    }
}
