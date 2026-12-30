//! Downloads list sources.
//!
//! `http://` uses the small HTTP/1.1 client below (no dependencies, no
//! `unsafe`). `https://` runs `curl` from the image, with a fixed argument
//! list and no shell, until a TLS stack is built in (that needs a cross C
//! compiler for its crypto, see `docs/building.md`). Both stop at a size
//! limit and a deadline, and both write to a file the caller renames into
//! place only once it looks like a list.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Download limits.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_bytes: u64,
    pub timeout: Duration,
    /// `curl` binary for `https://` URLs.
    pub curl: std::path::PathBuf,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 64 << 20,
            timeout: Duration::from_secs(120),
            curl: "/usr/bin/curl".into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("unsupported URL {0:?}")]
    BadUrl(String),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("bad HTTP response: {0}")]
    Protocol(String),
    #[error("larger than {0} bytes")]
    TooLarge(u64),
    #[error("took longer than {0:?}")]
    Timeout(Duration),
    #[error("too many redirects")]
    Redirects,
    #[error("https needs {0} (not found)")]
    NoCurl(String),
    #[error("curl failed: {0}")]
    Curl(String),
}

const USER_AGENT: &str = concat!("ruddi-listc/", env!("CARGO_PKG_VERSION"));
const MAX_REDIRECTS: usize = 5;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// A parsed `http://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub target: String,
}

impl HttpUrl {
    pub fn parse(url: &str) -> Result<Self, FetchError> {
        let bad = || FetchError::BadUrl(url.to_string());
        let rest = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("HTTP://"))
            .ok_or_else(bad)?;
        let rest = rest.split('#').next().unwrap_or_default();
        let (authority, target) = match rest.find(['/', '?']) {
            Some(i) => {
                let (a, t) = rest.split_at(i);
                let t = if t.starts_with('?') {
                    format!("/{t}")
                } else {
                    t.to_string()
                };
                (a, t)
            }
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(bad());
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or_else(bad)?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| bad())?,
                None if after.is_empty() => 80,
                None => return Err(bad()),
            };
            (h.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().map_err(|_| bad())?),
                None => (authority.to_string(), 80),
            }
        };
        let printable = |s: &str| s.bytes().all(|b| b.is_ascii_graphic());
        if host.is_empty() || port == 0 || !printable(&host) || !printable(&target) {
            return Err(bad());
        }
        Ok(Self { host, port, target })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Downloads `url` into `out` (created or truncated). Returns the bytes
/// written.
pub fn fetch(url: &str, out: &Path, limits: &Limits) -> Result<u64, FetchError> {
    let deadline = Instant::now() + limits.timeout;
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if url.starts_with("https://") {
            return fetch_curl(&url, out, limits);
        }
        let u = HttpUrl::parse(&url)?;
        match http_get(&u, out, limits, deadline)? {
            Fetched::Done(n) => return Ok(n),
            Fetched::Redirect(loc) => url = resolve_location(&u, &loc),
        }
    }
    Err(FetchError::Redirects)
}

enum Fetched {
    Done(u64),
    Redirect(String),
}

fn resolve_location(base: &HttpUrl, loc: &str) -> String {
    if loc.contains("://") {
        loc.to_string()
    } else if loc.starts_with('/') {
        format!("http://{}{loc}", base.host_header())
    } else {
        let dir = base.target.rsplit_once('/').map_or("", |(d, _)| d);
        format!("http://{}{dir}/{loc}", base.host_header())
    }
}

fn remaining(deadline: Instant, total: Duration) -> Result<Duration, FetchError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(FetchError::Timeout(total))
}

fn connect(u: &HttpUrl, deadline: Instant, total: Duration) -> Result<TcpStream, FetchError> {
    let addrs: Vec<SocketAddr> = (u.host.as_str(), u.port).to_socket_addrs()?.collect();
    let mut last = io::Error::other(format!("{} has no address", u.host));
    for a in addrs {
        let t = remaining(deadline, total)?.min(Duration::from_secs(15));
        match TcpStream::connect_timeout(&a, t) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last.into())
}

fn http_get(
    u: &HttpUrl,
    out: &Path,
    limits: &Limits,
    deadline: Instant,
) -> Result<Fetched, FetchError> {
    let total = limits.timeout;
    let mut stream = connect(u, deadline, total)?;
    stream.set_write_timeout(Some(remaining(deadline, total)?))?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: text/plain, */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        u.target,
        u.host_header()
    );
    stream.write_all(req.as_bytes())?;
    let mut r = Deadline {
        inner: BufReader::with_capacity(1 << 16, stream),
        deadline,
        total,
    };

    let mut header_bytes = 0usize;
    let status_line = read_line(&mut r, &mut header_bytes)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|_| version.starts_with("HTTP/1."))
        .ok_or_else(|| FetchError::Protocol(format!("status line {status_line:?}")))?;
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut location = None;
    loop {
        let line = read_line(&mut r, &mut header_bytes)?;
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(FetchError::Protocol(format!("header {line:?}")));
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let n = v
                    .parse()
                    .map_err(|_| FetchError::Protocol("Content-Length".into()))?;
                if length.is_some_and(|l| l != n) {
                    return Err(FetchError::Protocol("two Content-Length values".into()));
                }
                length = Some(n);
            }
            "transfer-encoding" => {
                if v.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err(FetchError::Protocol(format!("Transfer-Encoding {v}")));
                }
            }
            "content-encoding" if !v.eq_ignore_ascii_case("identity") => {
                return Err(FetchError::Protocol(format!("Content-Encoding {v}")));
            }
            "location" => location = Some(v.to_string()),
            _ => {}
        }
    }
    match status {
        200 => {}
        301 | 302 | 303 | 307 | 308 => {
            return location
                .map(Fetched::Redirect)
                .ok_or_else(|| FetchError::Protocol("redirect without Location".into()));
        }
        s => return Err(FetchError::Status(s)),
    }
    if length.is_some_and(|l| l > limits.max_bytes) {
        return Err(FetchError::TooLarge(limits.max_bytes));
    }

    let mut file = std::fs::File::create(out)?;
    let n = if chunked {
        copy_chunked(&mut r, &mut file, limits.max_bytes)?
    } else {
        copy_limited(&mut r, &mut file, length, limits.max_bytes)?
    };
    file.sync_all()?;
    Ok(Fetched::Done(n))
}

/// A reader that gives up at the deadline.
struct Deadline<R> {
    inner: BufReader<R>,
    deadline: Instant,
    total: Duration,
}

impl Deadline<TcpStream> {
    fn arm(&mut self) -> io::Result<()> {
        let left = remaining(self.deadline, self.total)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "download deadline"))?;
        self.inner.get_ref().set_read_timeout(Some(left))
    }
}

impl Read for Deadline<TcpStream> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.inner.read(buf)
    }
}

impl BufRead for Deadline<TcpStream> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.arm()?;
        self.inner.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        self.inner.consume(n);
    }
}

fn read_line(r: &mut impl BufRead, budget: &mut usize) -> Result<String, FetchError> {
    let mut line = Vec::new();
    let limit = MAX_HEADER_BYTES.saturating_sub(*budget);
    let n = r.take(limit as u64 + 1).read_until(b'\n', &mut line)?;
    *budget += n;
    if n == 0 {
        return Err(FetchError::Protocol("connection closed in headers".into()));
    }
    if n > limit || !line.ends_with(b"\n") {
        return Err(FetchError::Protocol("headers too long".into()));
    }
    while line.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| FetchError::Protocol("header is not UTF-8".into()))
}

fn copy_limited(
    r: &mut impl Read,
    w: &mut impl Write,
    length: Option<u64>,
    max: u64,
) -> Result<u64, FetchError> {
    let cap = length.unwrap_or(max).min(max);
    let n = io::copy(&mut r.take(cap + 1), w)?;
    if n > max {
        return Err(FetchError::TooLarge(max));
    }
    if length.is_some_and(|l| n != l) {
        return Err(FetchError::Protocol(format!("body ended after {n} bytes")));
    }
    Ok(n)
}

fn copy_chunked(r: &mut impl BufRead, w: &mut impl Write, max: u64) -> Result<u64, FetchError> {
    let mut total = 0u64;
    let mut budget = 0usize;
    loop {
        let line = read_line(r, &mut budget)?;
        let size_hex = line.split(';').next().unwrap_or_default().trim();
        let size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| FetchError::Protocol(format!("chunk size {size_hex:?}")))?;
        if size == 0 {
            // Trailers until the empty line.
            while !read_line(r, &mut budget)?.is_empty() {}
            return Ok(total);
        }
        total = total
            .checked_add(size)
            .filter(|t| *t <= max)
            .ok_or(FetchError::TooLarge(max))?;
        let n = io::copy(&mut r.take(size), w)?;
        if n != size {
            return Err(FetchError::Protocol("chunk cut short".into()));
        }
        // Chunk size lines count against the header budget only per chunk.
        budget = 0;
        if !read_line(r, &mut budget)?.is_empty() {
            return Err(FetchError::Protocol("missing CRLF after chunk".into()));
        }
        budget = 0;
    }
}

/// curl tries again this many times after a short failure: a name that
/// could not be looked up, a refused connection, a timeout, or HTTP 408,
/// 429 and 5xx. Not after 404 or a bad certificate.
const CURL_RETRIES: &str = "3";
/// Seconds between tries.
const CURL_RETRY_DELAY: &str = "5";

fn fetch_curl(url: &str, out: &Path, limits: &Limits) -> Result<u64, FetchError> {
    if !limits.curl.exists() {
        return Err(FetchError::NoCurl(limits.curl.display().to_string()));
    }
    let timeout = limits.timeout.as_secs().max(1).to_string();
    let output = Command::new(&limits.curl)
        .args(["--fail", "--silent", "--show-error", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"])
        .args(["--max-redirs", &MAX_REDIRECTS.to_string()])
        .args(["--max-filesize", &limits.max_bytes.to_string()])
        .args(["--max-time", &timeout])
        .args(["--retry", CURL_RETRIES, "--retry-delay", CURL_RETRY_DELAY])
        .args(["--retry-connrefused", "--retry-max-time", &timeout])
        .args(["--user-agent", USER_AGENT])
        .arg("--output")
        .arg(out)
        .arg("--")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env_clear()
        .output()?;
    if !output.status.success() {
        // One line per try; the last one says how it ended.
        let msg = String::from_utf8_lossy(&output.stderr);
        let last = msg.lines().rev().find(|l| !l.trim().is_empty());
        let last = last.unwrap_or_default().trim().chars().take(300).collect();
        return Err(FetchError::Curl(last));
    }
    let n = std::fs::metadata(out)?.len();
    if n > limits.max_bytes {
        return Err(FetchError::TooLarge(limits.max_bytes));
    }
    Ok(n)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_urls() {
        let u = HttpUrl::parse("http://10.53.0.2/domains.txt").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.target.as_str()),
            ("10.53.0.2", 80, "/domains.txt")
        );
        let u = HttpUrl::parse("http://lists.example:8080").unwrap();
        assert_eq!((u.port, u.target.as_str()), (8080, "/"));
        let u = HttpUrl::parse("http://[2001:db8::1]:81/a?b=c#frag").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.target.as_str()),
            ("2001:db8::1", 81, "/a?b=c")
        );
        assert_eq!(u.host_header(), "[2001:db8::1]:81");
        let u = HttpUrl::parse("http://h?x").unwrap();
        assert_eq!(u.target, "/?x");
        for bad in [
            "https://x/",
            "http://",
            "http://u:p@h/",
            "http://h:0/",
            "http://h/a b",
            "ftp://h/",
        ] {
            assert!(HttpUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn relative_redirects() {
        let base = HttpUrl::parse("http://h:8080/lists/a.txt").unwrap();
        assert_eq!(resolve_location(&base, "/b.txt"), "http://h:8080/b.txt");
        assert_eq!(
            resolve_location(&base, "c.txt"),
            "http://h:8080/lists/c.txt"
        );
        assert_eq!(resolve_location(&base, "https://x/y"), "https://x/y");
    }

    /// A stand-in for curl: notes its arguments, then writes the output
    /// file and exits 0, or prints `errors` (one line per try) and exits 6.
    fn fake_curl(dir: &Path, errors: &[&str]) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("curl");
        let args = dir.join("args");
        let end = if errors.is_empty() {
            "while [ $# -gt 0 ]; do [ \"$1\" = --output ] && echo ads.example > \"$2\"; shift; done"
                .to_string()
        } else {
            let lines: Vec<_> = errors.iter().map(|e| format!("echo '{e}' >&2")).collect();
            format!("{}\nexit 6", lines.join("\n"))
        };
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{end}\n",
            args.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn https_goes_to_curl_which_retries_short_failures() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_bytes: 1000,
            timeout: Duration::from_secs(60),
            curl: fake_curl(dir.path(), &[]),
        };
        let out = dir.path().join("out");
        assert_eq!(
            fetch("https://lists.example/a.txt", &out, &limits).unwrap(),
            12
        );
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        let args: Vec<_> = args.lines().collect();
        for (flag, value) in [
            ("--retry", "3"),
            ("--retry-delay", "5"),
            ("--retry-max-time", "60"),
            ("--max-time", "60"),
        ] {
            let i = args.iter().position(|a| *a == flag).unwrap();
            assert_eq!(args[i + 1], value, "{flag}");
        }
        assert!(args.contains(&"--retry-connrefused"));
        assert_eq!(args.last(), Some(&"https://lists.example/a.txt"));
    }

    #[test]
    fn a_curl_failure_reports_its_last_try() {
        let dir = tempfile::tempdir().unwrap();
        let tries = ["curl: (6) Could not resolve host: a.example"; 3];
        let limits = Limits {
            max_bytes: 1000,
            timeout: Duration::from_secs(60),
            curl: fake_curl(dir.path(), &[tries[0], tries[1], "curl: (28) timed out"]),
        };
        let out = dir.path().join("out");
        let err = fetch("https://a.example/", &out, &limits).unwrap_err();
        assert_eq!(err.to_string(), "curl failed: curl: (28) timed out");
    }

    /// Serves one canned response per connection, in order.
    fn serve(responses: Vec<Vec<u8>>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for resp in responses {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let _ = s.write_all(&resp);
            }
        });
        format!("http://{addr}")
    }

    fn get(url: &str, max: u64) -> Result<String, FetchError> {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let limits = Limits {
            max_bytes: max,
            timeout: Duration::from_secs(5),
            curl: "/nonexistent/curl".into(),
        };
        fetch(url, &out, &limits)?;
        Ok(std::fs::read_to_string(out).unwrap())
    }

    #[test]
    fn content_length_body() {
        let base = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nads.example\n".to_vec(),
        ]);
        assert_eq!(
            get(&format!("{base}/l.txt"), 1000).unwrap(),
            "ads.example\n"
        );
    }

    #[test]
    fn chunked_body_and_redirect() {
        let base = serve(vec![
            b"HTTP/1.1 302 Found\r\nLocation: /real.txt\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nads.\r\n8\r\nexample\n\r\n0\r\nX-T: 1\r\n\r\n".to_vec(),
        ]);
        assert_eq!(
            get(&format!("{base}/l.txt"), 1000).unwrap(),
            "ads.example\n"
        );
    }

    #[test]
    fn body_until_close() {
        let base = serve(vec![
            b"HTTP/1.0 200 OK\r\n\r\na.example\nb.example\n".to_vec(),
        ]);
        assert_eq!(get(&base, 1000).unwrap(), "a.example\nb.example\n");
    }

    #[test]
    fn limits_and_errors() {
        let base = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\n\r\n0123456789".to_vec(),
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nxx".to_vec(),
        ]);
        assert!(matches!(get(&base, 100), Err(FetchError::TooLarge(100))));
        assert!(matches!(get(&base, 5), Err(FetchError::TooLarge(5))));
        assert!(matches!(get(&base, 100), Err(FetchError::Status(404))));
        assert!(matches!(get(&base, 100), Err(FetchError::Protocol(_))));
        assert!(matches!(get(&base, 100), Err(FetchError::Protocol(_))));
        assert!(matches!(
            get("https://x.example/", 100),
            Err(FetchError::NoCurl(_))
        ));
    }

    #[test]
    fn redirect_loops_stop() {
        let r = b"HTTP/1.1 301 Moved\r\nLocation: /again\r\n\r\n".to_vec();
        let base = serve(vec![r; MAX_REDIRECTS + 1]);
        assert!(matches!(get(&base, 100), Err(FetchError::Redirects)));
    }
}
