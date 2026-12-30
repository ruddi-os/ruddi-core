//! Service-manager readiness and watchdog notifications (`sd_notify`
//! protocol). Plain datagrams on `$NOTIFY_SOCKET`; no libsystemd needed.

use std::io;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

fn notify_addr(path: &str) -> io::Result<SocketAddr> {
    if let Some(name) = path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        SocketAddr::from_abstract_name(name.as_bytes())
    } else if path.starts_with('/') {
        SocketAddr::from_pathname(path)
    } else {
        Err(io::Error::other(format!(
            "unsupported NOTIFY_SOCKET {path:?}"
        )))
    }
}

/// Sends a state string such as `"READY=1"` or `"WATCHDOG=1"`.
/// Returns `Ok(false)` when not running under a service manager.
pub fn notify(state: &str) -> io::Result<bool> {
    let Ok(path) = std::env::var("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    let addr = notify_addr(&path)?;
    let sock = UnixDatagram::unbound()?;
    sock.send_to_addr(state.as_bytes(), &addr)?;
    Ok(true)
}

/// The watchdog timeout requested by the service manager for this process,
/// if any (`WATCHDOG_USEC`, checked against `WATCHDOG_PID`). Ping at half
/// this interval.
pub fn watchdog_timeout() -> Option<Duration> {
    let usec = std::env::var("WATCHDOG_USEC").ok();
    let pid = std::env::var("WATCHDOG_PID").ok();
    parse_watchdog(usec.as_deref(), pid.as_deref(), std::process::id())
}

fn parse_watchdog(usec: Option<&str>, pid: Option<&str>, our_pid: u32) -> Option<Duration> {
    if let Some(pid) = pid
        && pid.trim().parse::<u32>().ok()? != our_pid
    {
        return None;
    }
    let usec: u64 = usec?.trim().parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_env() {
        assert_eq!(
            parse_watchdog(Some("30000000"), None, 5),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_watchdog(Some("30000000"), Some("5"), 5),
            Some(Duration::from_secs(30))
        );
        assert_eq!(parse_watchdog(Some("30000000"), Some("6"), 5), None);
        assert_eq!(parse_watchdog(Some("0"), None, 5), None);
        assert_eq!(parse_watchdog(None, None, 5), None);
        assert_eq!(parse_watchdog(Some("x"), None, 5), None);
    }

    #[test]
    fn notify_reaches_socket() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("notify");
        let server = UnixDatagram::bind(&path)?;
        let addr = notify_addr(path.to_str().ok_or_else(|| io::Error::other("path"))?)?;
        UnixDatagram::unbound()?.send_to_addr(b"READY=1", &addr)?;
        let mut buf = [0u8; 16];
        let n = server.recv(&mut buf)?;
        assert_eq!(buf.get(..n), Some(&b"READY=1"[..]));
        Ok(())
    }

    #[test]
    fn abstract_and_bad_addresses() {
        assert!(notify_addr("@/org/freedesktop/systemd1/notify").is_ok());
        assert!(notify_addr("relative").is_err());
    }
}
