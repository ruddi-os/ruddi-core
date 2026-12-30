//! The health check of a release on trial (plan section 4.3, step 4).
//!
//! It asks the running system the way a user of it would: a DNS question to
//! `ruddi-dnsd`, an HTTP request to `ruddi-apid`, a write to `/data`. Every
//! check must pass without a break for a minute before the release becomes
//! the default.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Everything the check looks at. `Err` holds one plain sentence.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub problems: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    pub fn add(&mut self, result: Result<(), String>) {
        self.problems.extend(result.err());
    }

    pub fn text(&self) -> String {
        self.problems.join("; ")
    }
}

/// A question for `localhost`, which `ruddi-dnsd` answers itself (RFC 6761),
/// so the check does not depend on the internet connection.
fn question(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(27);
    q.extend_from_slice(&id.to_be_bytes());
    // RD; one question.
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.push(9);
    q.extend_from_slice(b"localhost");
    // Root label, type A, class IN.
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// A response with this id, no error and at least one answer.
fn answered(id: u16, r: &[u8]) -> bool {
    match r {
        [a, b, flags, rcode, _, _, an_hi, an_lo, ..] => {
            [*a, *b] == id.to_be_bytes()
                && flags & 0x80 != 0
                && rcode & 0x0f == 0
                && (*an_hi, *an_lo) != (0, 0)
        }
        _ => false,
    }
}

fn ask_dns(server: SocketAddr) -> io::Result<bool> {
    let any: IpAddr = if server.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(PROBE_TIMEOUT))?;
    // The id only tells answers apart; the socket is connected to loopback.
    let id = 0x5244;
    socket.send(&question(id))?;
    let mut buf = [0u8; 1500];
    let n = socket.recv(&mut buf)?;
    Ok(buf.get(..n).is_some_and(|r| answered(id, r)))
}

/// Does the DNS server answer?
pub fn dns(server: SocketAddr) -> Result<(), String> {
    match ask_dns(server) {
        Ok(true) => Ok(()),
        Ok(false) => Err("the DNS server gave a wrong answer to a test question".into()),
        Err(_) => Err("the DNS server does not answer".into()),
    }
}

/// Does the web server answer `GET /healthz` with 200?
pub fn http(server: SocketAddr) -> Result<(), String> {
    let get = || -> io::Result<bool> {
        let mut s = TcpStream::connect_timeout(&server, PROBE_TIMEOUT)?;
        s.set_read_timeout(Some(PROBE_TIMEOUT))?;
        s.set_write_timeout(Some(PROBE_TIMEOUT))?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut head = Vec::new();
        s.take(64).read_to_end(&mut head)?;
        let head = String::from_utf8_lossy(&head);
        Ok(head.starts_with("HTTP/1.") && head.split(' ').nth(1) == Some("200"))
    };
    match get() {
        Ok(true) => Ok(()),
        Ok(false) => Err("the web interface reports a problem".into()),
        Err(_) => Err("the web interface does not answer".into()),
    }
}

/// Can a file be written to `/data` and read back?
pub fn data(state_dir: &Path) -> Result<(), String> {
    let path = state_dir.join("health-check");
    let probe = || -> io::Result<bool> {
        ruddi_common::fsutil::write_atomic(&path, b"ok\n", 0o600)?;
        let back = std::fs::read(&path)?;
        std::fs::remove_file(&path)?;
        Ok(back == b"ok\n")
    };
    match probe() {
        Ok(true) => Ok(()),
        _ => Err("the data partition cannot be written".into()),
    }
}

/// Does the device have an address that others can reach?
pub fn has_network() -> bool {
    ruddi_sys::net::local_addresses().is_ok_and(|all| all.iter().any(reachable))
}

fn reachable(a: &IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local() && !a.is_unspecified(),
        IpAddr::V6(a) => {
            !a.is_loopback() && !a.is_unspecified() && (a.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn dns_probe() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            // First a good answer, then a SERVFAIL.
            for rcode in [0u8, 2] {
                let mut buf = [0u8; 512];
                let (n, from) = server.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[12..22], b"\x09localhost");
                buf[2] |= 0x80;
                buf[3] = rcode;
                buf[7] = 1;
                server.send_to(&buf[..n], from).unwrap();
            }
        });
        assert_eq!(dns(addr), Ok(()));
        assert!(dns(addr).unwrap_err().contains("wrong answer"));
        t.join().unwrap();
        // Nobody listens there any more.
        assert!(dns(addr).unwrap_err().contains("does not answer"));
    }

    #[test]
    fn http_probe() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            for reply in ["HTTP/1.1 200 OK\r\n\r\nok", "HTTP/1.1 503 No\r\n\r\n"] {
                let (mut s, _) = server.accept().unwrap();
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).unwrap();
                assert!(buf[..n].starts_with(b"GET /healthz HTTP/1.1\r\n"));
                s.write_all(reply.as_bytes()).unwrap();
            }
        });
        assert_eq!(http(addr), Ok(()));
        assert!(http(addr).unwrap_err().contains("problem"));
        t.join().unwrap();
        assert!(http(addr).unwrap_err().contains("does not answer"));
    }

    #[test]
    fn data_probe_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(data(dir.path()), Ok(()));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(data(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn reachable_addresses() {
        for (a, want) in [
            ("127.0.0.1", false),
            ("169.254.3.4", false),
            ("192.168.1.5", true),
            ("::1", false),
            ("fe80::1", false),
            ("fd00::1", true),
        ] {
            assert_eq!(reachable(&a.parse().unwrap()), want, "{a}");
        }
    }
}
