//! Low-level system glue for RuDDI daemons.
//!
//! This is the only crate in the workspace where `unsafe` is permitted. Every
//! unsafe block is a single operation with a `SAFETY:` comment, and the safe
//! wrappers here are the only way the rest of the code reaches it. Keep this
//! crate small: anything that can be done with `std` or `rustix` belongs
//! elsewhere.

use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub use memmap2::Mmap;

pub mod gpio;
pub mod net;
pub mod notify;
pub mod packet;

/// First file descriptor passed by the service manager (`SD_LISTEN_FDS_START`).
const LISTEN_FDS_START: RawFd = 3;

/// Upper bound on inherited sockets we accept, to reject garbage environments.
const LISTEN_FDS_MAX: usize = 64;

/// Takes ownership of sockets passed by the service manager using the
/// portable `LISTEN_FDS` / `LISTEN_PID` protocol (systemd socket activation;
/// s6 and others can speak it too).
///
/// Returns an empty vector when the process was not socket-activated. The
/// returned descriptors are marked close-on-exec so they never leak into
/// child processes. Call this once, early in `main`, before any other code
/// opens files: a second call would create duplicate owners of the same
/// descriptors.
pub fn listen_fds() -> io::Result<Vec<OwnedFd>> {
    let pid = std::env::var("LISTEN_PID").ok();
    let fds = std::env::var("LISTEN_FDS").ok();
    let count = match parse_listen_env(pid.as_deref(), fds.as_deref(), std::process::id())? {
        Some(n) => n,
        None => return Ok(Vec::new()),
    };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let raw = LISTEN_FDS_START
            + RawFd::try_from(i).map_err(|_| io::Error::other("LISTEN_FDS index overflow"))?;
        // Check the descriptor is open before taking ownership; this turns a
        // lying environment into an error instead of a double close later.
        if !fd_is_open(raw) {
            return Err(io::Error::other(format!(
                "LISTEN_FDS: fd {raw} is not open"
            )));
        }
        #[allow(unsafe_code)]
        // SAFETY: the service manager passed `raw` to this process (LISTEN_PID
        // matched our pid), we checked it is open, and this function is the
        // single place that converts these numbers into owners. Nothing else
        // in the process refers to fds 3.. before this call (documented
        // contract above).
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC)?;
        out.push(owned);
    }
    Ok(out)
}

fn fd_is_open(raw: RawFd) -> bool {
    #[allow(unsafe_code)]
    // SAFETY: F_GETFD only reads descriptor flags and has no memory effects;
    // an invalid descriptor makes it return -1 with EBADF.
    let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    rc >= 0
}

/// Pure part of [`listen_fds`]: decides how many descriptors were passed.
fn parse_listen_env(
    pid: Option<&str>,
    fds: Option<&str>,
    our_pid: u32,
) -> io::Result<Option<usize>> {
    let (Some(pid), Some(fds)) = (pid, fds) else {
        return Ok(None);
    };
    let pid: u32 = pid
        .trim()
        .parse()
        .map_err(|_| io::Error::other("LISTEN_PID is not a number"))?;
    if pid != our_pid {
        // Meant for another process (e.g. inherited by a child). Ignore.
        return Ok(None);
    }
    let n: usize = fds
        .trim()
        .parse()
        .map_err(|_| io::Error::other("LISTEN_FDS is not a number"))?;
    if n > LISTEN_FDS_MAX {
        return Err(io::Error::other(format!("LISTEN_FDS={n} is too large")));
    }
    Ok(if n == 0 { None } else { Some(n) })
}

/// Maps a file read-only.
///
/// Callers must only map files that are never modified in place. RuDDI's
/// rule for derived data (compiled blocklists, snapshots) is "write a new
/// file, fsync, rename over the old one", so a mapping always refers to an
/// immutable inode, even after a newer file replaces it by name.
pub fn map_readonly(file: &File) -> io::Result<Mmap> {
    #[allow(unsafe_code)]
    // SAFETY: memmap2 requires that the underlying file is not truncated or
    // modified while mapped. Our callers only map immutable files (replaced
    // by rename, never written in place), as documented above. A file
    // truncated by an attacker with write access to /data could raise SIGBUS;
    // /data is owned by the daemon users and validated on load.
    unsafe {
        Mmap::map(file)
    }
}

/// Kernel clock discipline status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockStatus {
    /// Kernel's maximum error estimate in microseconds.
    pub max_error_us: i64,
    /// `true` when the kernel considers the clock synchronised by NTP.
    pub synced: bool,
}

/// Reads the kernel's NTP discipline state with `adjtimex(2)` (read-only:
/// `modes = 0`). Uses the same rule as systemd: the clock counts as synced
/// when the maximum error is below 16 s.
pub fn clock_status() -> io::Result<ClockStatus> {
    #[allow(unsafe_code)]
    // SAFETY: `timex` is a plain C struct of integers; all-zero is a valid
    // value and means "query only" (modes = 0).
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    #[allow(unsafe_code)]
    // SAFETY: we pass a valid, exclusively borrowed pointer to a properly
    // sized `timex`. With modes = 0 the kernel only writes into it.
    let rc = unsafe { libc::adjtimex(&mut tx) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // `c_long` is 32 bits on ARMv6/ARMv7 and 64 bits on aarch64.
    #[allow(clippy::useless_conversion)]
    let max_error_us = i64::from(tx.maxerror);
    Ok(ClockStatus {
        max_error_us,
        synced: max_error_us < 16_000_000,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn listen_env_absent() {
        assert_eq!(parse_listen_env(None, None, 1).ok().flatten(), None);
        assert_eq!(parse_listen_env(Some("1"), None, 1).ok().flatten(), None);
    }

    #[test]
    fn listen_env_other_pid_is_ignored() {
        assert_eq!(
            parse_listen_env(Some("42"), Some("2"), 7).ok().flatten(),
            None
        );
    }

    #[test]
    fn listen_env_ours() {
        assert_eq!(
            parse_listen_env(Some("7"), Some("2"), 7).ok().flatten(),
            Some(2)
        );
        assert_eq!(
            parse_listen_env(Some("7"), Some("0"), 7).ok().flatten(),
            None
        );
    }

    #[test]
    fn listen_env_garbage() {
        assert!(parse_listen_env(Some("x"), Some("1"), 7).is_err());
        assert!(parse_listen_env(Some("7"), Some("-1"), 7).is_err());
        assert!(parse_listen_env(Some("7"), Some("100000"), 7).is_err());
    }

    #[test]
    fn not_activated_returns_empty() {
        // The test harness is not socket-activated.
        assert!(listen_fds().map(|v| v.is_empty()).unwrap_or(false));
    }

    #[test]
    fn map_reads_file() -> io::Result<()> {
        let mut f = tempfile::tempfile()?;
        f.write_all(b"ruddi")?;
        let m = map_readonly(&f)?;
        assert_eq!(&m[..], b"ruddi");
        Ok(())
    }

    #[test]
    fn clock_status_works() {
        // Must not fail on any Linux system; the value itself varies.
        assert!(clock_status().is_ok());
    }
}
