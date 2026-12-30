//! Clock restore at boot and periodic save (plan section 4.4).

use std::io;
use std::path::Path;

use ruddi_common::{build_epoch, timefile, unix_now};

/// The lowest plausible time: the later of this binary's build time and the
/// image build time (modification time of systemd's clock-epoch file).
pub fn clock_floor(clock_epoch_file: &Path) -> u64 {
    let image = std::fs::metadata(clock_epoch_file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    build_epoch().max(image)
}

/// What `restore-time` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Restored {
    /// The clock was already at or past the best known time.
    Unchanged { now: u64 },
    /// The clock was moved forward.
    SetTo {
        from: u64,
        to: u64,
        saved: Option<u64>,
    },
}

/// Moves the clock forward to the saved time or the floor if it is behind.
/// Needs `CAP_SYS_TIME`. Never moves the clock backwards.
pub fn restore(last_time: &Path, floor: u64) -> io::Result<Restored> {
    let now = unix_now();
    let saved = timefile::read(last_time)?;
    let Some(target) = timefile::restore_target(now, saved, floor) else {
        return Ok(Restored::Unchanged { now });
    };
    let secs = i64::try_from(target).map_err(|_| io::Error::other("time out of range"))?;
    rustix::time::clock_settime(
        rustix::time::ClockId::Realtime,
        rustix::time::Timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
    )?;
    Ok(Restored::SetTo {
        from: now,
        to: target,
        saved,
    })
}

/// Why [`set`] did not set the clock.
#[derive(Debug)]
pub enum NotSet {
    /// NTP keeps the clock right.
    Synced,
    /// Before this software was made, or decades later.
    Implausible,
    Io(io::Error),
}

/// Sets the clock to a time a person typed. Needs `CAP_SYS_TIME`.
pub fn set(unix_ms: u64, floor: u64) -> Result<(), NotSet> {
    let secs = unix_ms / 1000;
    let latest = floor.saturating_add(timefile::MAX_AHEAD_OF_BUILD_SECS);
    if !(floor..=latest).contains(&secs) {
        return Err(NotSet::Implausible);
    }
    let time = rustix::time::Timespec {
        tv_sec: i64::try_from(secs).map_err(|_| NotSet::Implausible)?,
        // Below a second, so it always fits.
        tv_nsec: i32::try_from(unix_ms % 1000 * 1_000_000)
            .unwrap_or(0)
            .into(),
    };
    rustix::time::clock_settime(rustix::time::ClockId::Realtime, time)
        .map_err(|e| NotSet::Io(e.into()))
}

/// Saves the current time, unless the clock is below the floor (an
/// unrestored clock must never overwrite a good saved time).
pub fn save(last_time: &Path, floor: u64) -> io::Result<Option<u64>> {
    let now = unix_now();
    if now < floor {
        return Ok(None);
    }
    timefile::write(last_time, now)?;
    Ok(Some(now))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn save_refuses_insane_clock() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("last-time");
        assert_eq!(save(&p, u64::MAX).unwrap(), None);
        assert!(!p.exists());
        let saved = save(&p, 0).unwrap().unwrap();
        assert_eq!(timefile::read(&p).unwrap(), Some(saved));
    }

    #[test]
    fn restore_is_a_no_op_when_clock_is_ahead() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("last-time");
        timefile::write(&p, 1000).unwrap();
        // The test machine's clock is far past 1000, so nothing is set
        // (and no CAP_SYS_TIME is needed).
        assert!(matches!(
            restore(&p, 0).unwrap(),
            Restored::Unchanged { .. }
        ));
    }

    #[test]
    fn implausible_times_are_not_set() {
        let floor = 1_800_000_000;
        for secs in [0, floor - 1, floor + 20 * 365 * 86_400, u64::MAX / 1000] {
            assert!(matches!(set(secs * 1000, floor), Err(NotSet::Implausible)));
        }
    }

    #[test]
    fn floor_uses_file_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("clock-epoch");
        std::fs::write(&p, "").unwrap();
        assert!(clock_floor(&p) >= unix_now() - 5);
        assert_eq!(clock_floor(&dir.path().join("missing")), build_epoch());
    }
}
