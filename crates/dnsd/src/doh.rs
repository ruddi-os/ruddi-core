//! DNS over HTTPS upstream (RFC 8484) over HTTP/2.
//!
//! DNS over HTTPS uses port 443 like any web traffic, so it still works on
//! networks that block DNS over TLS (port 853).
//!
//! One HTTP/2 connection per upstream, opened on first use; every query is
//! its own stream on it (`POST`, `application/dns-message`, message ID 0
//! as RFC 8484 recommends, padded like DNS over TLS). The request carries
//! nothing that identifies the device: no user agent, no cookies. The
//! connection is closed after 20 s without queries, and dropped at once
//! when a query times out without anything having arrived on it since the
//! query was sent. A query that finds a reused connection gone is retried
//! once on a new one.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use hickory_proto::op::Message;
use http::{Method, Request, StatusCode, header};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::connslot::Slot;
use crate::upstream::{Question, UpstreamError, matches, padded_query, usable};

/// Close a connection after this long without queries.
const IDLE: Duration = Duration::from_secs(20);
/// How often a connection checks for idleness.
const TICK: Duration = Duration::from_millis(250);
/// Largest answer body accepted.
const MAX_BODY: usize = 65_535;
const DNS_MESSAGE: &str = "application/dns-message";

/// The connection to one DNS over HTTPS upstream.
pub struct DohClient {
    label: Arc<str>,
    addr: SocketAddr,
    name: ServerName<'static>,
    uri: http::Uri,
    connector: TlsConnector,
    conn: Slot<Conn>,
}

impl fmt::Debug for DohClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

#[derive(Clone)]
struct Conn {
    send: SendRequest<Bytes>,
    shared: Arc<Shared>,
}

/// State shared between the callers and the connection task.
struct Shared {
    epoch: Instant,
    /// Milliseconds after `epoch`, plus one, of the last answer and the
    /// last query (0: never).
    last_answer: AtomicU64,
    last_use: AtomicU64,
    in_flight: AtomicUsize,
    dead: AtomicBool,
    kill: Notify,
}

impl Shared {
    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    fn close(&self) {
        self.dead.store(true, Ordering::Relaxed);
        self.kill.notify_one();
    }
}

/// Counts a query in flight for as long as it lives.
struct InFlight<'a>(&'a Shared);

impl<'a> InFlight<'a> {
    fn new(s: &'a Shared) -> Self {
        s.in_flight.fetch_add(1, Ordering::Relaxed);
        s.last_use.store(s.now(), Ordering::Relaxed);
        Self(s)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.last_use.store(self.0.now(), Ordering::Relaxed);
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

enum ExchangeError {
    /// The connection went away; a new one may work.
    Closed,
    Failed(UpstreamError),
}

impl DohClient {
    /// `config` must not offer ALPN protocols; "h2" is set here.
    pub fn new(
        addr: SocketAddr,
        name: ServerName<'static>,
        path: &str,
        config: &ClientConfig,
    ) -> Result<Self, String> {
        let host = match name.to_str().parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => name.to_str().into_owned(),
        };
        let authority = if addr.port() == 443 {
            host
        } else {
            format!("{host}:{}", addr.port())
        };
        let uri = http::Uri::builder()
            .scheme("https")
            .authority(authority.as_str())
            .path_and_query(path)
            .build()
            .map_err(|e| format!("https://{authority}{path}: {e}"))?;
        let mut cfg = config.clone();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Self {
            label: Arc::from(format!("https://{addr}{path}#{}", name.to_str())),
            addr,
            name,
            uri,
            connector: TlsConnector::from(Arc::new(cfg)),
            conn: Slot::default(),
        })
    }

    /// Asks the upstream; returns a usable answer (NOERROR or NXDOMAIN).
    pub async fn query(&self, q: &Question, deadline: Instant) -> Result<Message, UpstreamError> {
        let msg = Bytes::from(padded_query(q)?);
        for _ in 0..2 {
            let (conn, fresh) = self.connection(deadline).await?;
            let sent = conn.shared.now();
            match tokio::time::timeout_at(deadline, self.exchange(&conn, msg.clone())).await {
                Err(_) => {
                    if conn.shared.last_answer.load(Ordering::Relaxed) < sent {
                        tracing::debug!(upstream = %self.label, "connection stopped answering; closing it");
                        conn.shared.close();
                    }
                    return Err(UpstreamError::Timeout);
                }
                Ok(Ok(body)) => return self.check(&body, q),
                Ok(Err(ExchangeError::Closed)) if !fresh => self.forget(&conn),
                Ok(Err(ExchangeError::Closed)) => break,
                Ok(Err(ExchangeError::Failed(e))) => return Err(e),
            }
        }
        Err(UpstreamError::Network(format!(
            "{}: connection closed before the answer",
            self.label
        )))
    }

    fn check(&self, body: &[u8], q: &Question) -> Result<Message, UpstreamError> {
        let resp = Message::from_vec(body)
            .map_err(|e| UpstreamError::Network(format!("{}: bad answer: {e}", self.label)))?;
        // One stream per query: the answer belongs to it; the ID is 0.
        if !matches(&resp, q, resp.metadata.id) {
            return Err(UpstreamError::Network(format!(
                "{}: answer does not match the question",
                self.label
            )));
        }
        usable(resp)
    }

    async fn exchange(&self, conn: &Conn, msg: Bytes) -> Result<Vec<u8>, ExchangeError> {
        let shared = &conn.shared;
        if shared.dead.load(Ordering::Relaxed) {
            return Err(ExchangeError::Closed);
        }
        let _guard = InFlight::new(shared);
        let fail = |m: String| {
            ExchangeError::Failed(UpstreamError::Network(format!("{}: {m}", self.label)))
        };
        let mut send = conn
            .send
            .clone()
            .ready()
            .await
            .map_err(|_| ExchangeError::Closed)?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(self.uri.clone())
            .header(header::CONTENT_TYPE, DNS_MESSAGE)
            .header(header::ACCEPT, DNS_MESSAGE)
            .header(header::CONTENT_LENGTH, msg.len())
            .body(())
            .map_err(|e| fail(format!("request: {e}")))?;
        let (response, mut body) = send
            .send_request(req, false)
            .map_err(|_| ExchangeError::Closed)?;
        body.send_data(msg, true).map_err(|e| classify(e, &fail))?;
        let resp = response.await.map_err(|e| classify(e, &fail))?;
        shared.last_answer.store(shared.now(), Ordering::Relaxed);
        if resp.status() != StatusCode::OK {
            return Err(fail(format!("HTTP status {}", resp.status())));
        }
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::trim);
        if !ctype.is_some_and(|t| t.eq_ignore_ascii_case(DNS_MESSAGE)) {
            return Err(fail(format!("answer is not {DNS_MESSAGE}")));
        }
        let mut stream = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk.map_err(|e| classify(e, &fail))?;
            let _ = stream.flow_control().release_capacity(chunk.len());
            if out.len() + chunk.len() > MAX_BODY {
                return Err(fail("answer too long".into()));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// The open connection, or a new one. `true` when it is new. The
    /// handshake goes on when the query gives up (`connslot`).
    async fn connection(&self, deadline: Instant) -> Result<(Conn, bool), UpstreamError> {
        let (label, addr, name) = (Arc::clone(&self.label), self.addr, self.name.clone());
        let connector = self.connector.clone();
        self.conn
            .get(
                deadline,
                |c| !c.shared.dead.load(Ordering::Relaxed),
                move || async move {
                    let c = connect(&label, addr, name, &connector).await?;
                    tracing::debug!(upstream = %label, "connected");
                    Ok(c)
                },
            )
            .await
    }

    /// Drops the cached connection if it is still `conn`.
    fn forget(&self, conn: &Conn) {
        conn.shared.close();
        self.conn.forget(|c| Arc::ptr_eq(&c.shared, &conn.shared));
    }
}

async fn connect(
    label: &str,
    addr: SocketAddr,
    name: ServerName<'static>,
    connector: &TlsConnector,
) -> Result<Conn, UpstreamError> {
    let net = |e: String| UpstreamError::Network(format!("{label}: {e}"));
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| net(e.to_string()))?;
    tcp.set_nodelay(true).map_err(|e| net(e.to_string()))?;
    let tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| net(format!("TLS: {e}")))?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(net("the server does not offer HTTP/2".into()));
    }
    let (send, connection) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(16 * 1024)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|e| net(format!("HTTP/2: {e}")))?;
    let shared = Arc::new(Shared {
        epoch: Instant::now(),
        last_answer: AtomicU64::new(0),
        last_use: AtomicU64::new(0),
        in_flight: AtomicUsize::new(0),
        dead: AtomicBool::new(false),
        kill: Notify::new(),
    });
    let s = Arc::clone(&shared);
    tokio::spawn(async move {
        let watch = async {
            let mut tick = tokio::time::interval_at(Instant::now() + TICK, TICK);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    () = s.kill.notified() => return,
                }
                if s.dead.load(Ordering::Relaxed) {
                    return;
                }
                let idle = s.now().saturating_sub(s.last_use.load(Ordering::Relaxed));
                if s.in_flight.load(Ordering::Relaxed) == 0
                    && idle > u64::try_from(IDLE.as_millis()).unwrap_or(u64::MAX)
                {
                    return;
                }
            }
        };
        // Dropping the connection closes it; streams still open fail
        // and their callers try a new connection.
        tokio::select! {
            _ = connection => {}
            () = watch => {}
        }
        s.dead.store(true, Ordering::Relaxed);
    });
    Ok(Conn { send, shared })
}

/// Errors that mean the connection is gone are worth a retry on a new one.
fn classify(e: h2::Error, fail: &impl Fn(String) -> ExchangeError) -> ExchangeError {
    if e.is_io() || e.is_go_away() || e.reason() == Some(h2::Reason::REFUSED_STREAM) {
        ExchangeError::Closed
    } else {
        fail(format!("HTTP/2: {e}"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::dot::tests::question;
    use crate::tls::config_with_roots;
    use crate::tls::testpki::{Leaf, Pki};
    use crate::upstream::PAD_BLOCK;
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Answer,
        /// Answers the first request on a connection, drops the
        /// connection on the second.
        OnePerConnection,
        Status500,
        TextPlain,
        /// The server does not offer HTTP/2 in ALPN.
        NoH2,
        Silent,
    }

    #[derive(Default)]
    struct Seen {
        connections: AtomicUsize,
        requests: AtomicUsize,
        /// Requests that were not exactly what RFC 8484 asks for.
        bad: AtomicUsize,
    }

    async fn fake_server(leaf: Leaf, mode: Mode) -> (SocketAddr, Arc<Seen>) {
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)
        .unwrap();
        if mode != Mode::NoH2 {
            cfg.alpn_protocols = vec![b"h2".to_vec()];
        }
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Seen::default());
        let s = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, seen) = (acceptor.clone(), Arc::clone(&s));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    seen.connections.fetch_add(1, Ordering::SeqCst);
                    let Ok(mut h2) = h2::server::handshake(tls).await else {
                        return;
                    };
                    let mut n = 0;
                    while let Some(Ok((req, respond))) = h2.accept().await {
                        n += 1;
                        if mode == Mode::OnePerConnection && n > 1 {
                            return; // drops the connection
                        }
                        tokio::spawn(answer(req, respond, mode, Arc::clone(&seen)));
                    }
                });
            }
        });
        (addr, seen)
    }

    async fn answer(
        req: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        mode: Mode,
        seen: Arc<Seen>,
    ) {
        seen.requests.fetch_add(1, Ordering::SeqCst);
        let ok_headers = req.method() == Method::POST
            && req.uri().path() == "/dns-query"
            && req.uri().authority().map(|a| a.as_str()) == Some("dns.test")
            && req
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v == DNS_MESSAGE)
            && req.headers().get(header::USER_AGENT).is_none();
        let mut body = req.into_body();
        let mut buf = Vec::new();
        while let Some(Ok(c)) = body.data().await {
            let _ = body.flow_control().release_capacity(c.len());
            buf.extend_from_slice(&c);
        }
        let q = Message::from_vec(&buf).unwrap();
        if !ok_headers || q.metadata.id != 0 || buf.len() % PAD_BLOCK != 0 {
            seen.bad.fetch_add(1, Ordering::SeqCst);
        }
        if mode == Mode::Silent {
            tokio::time::sleep(Duration::from_secs(30)).await;
            return;
        }
        let mut m = Message::response(q.metadata.id, OpCode::Query);
        m.add_queries(q.queries.clone());
        m.add_answer(Record::from_rdata(
            q.queries[0].name().clone(),
            60,
            RData::A(A("192.0.2.1".parse().unwrap())),
        ));
        let (status, ctype) = match mode {
            Mode::Status500 => (500, DNS_MESSAGE),
            Mode::TextPlain => (200, "text/plain"),
            _ => (200, DNS_MESSAGE),
        };
        let resp = http::Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, ctype)
            .body(())
            .unwrap();
        let ms = rand::random::<u64>() % 20;
        tokio::time::sleep(Duration::from_millis(ms)).await;
        let Ok(mut stream) = respond.send_response(resp, false) else {
            return;
        };
        let _ = stream.send_data(Bytes::from(m.to_vec().unwrap()), true);
    }

    fn client(pki: &Pki, addr: SocketAddr, name: &str, synced: bool) -> DohClient {
        let cfg = config_with_roots(pki.roots(), Arc::new(move || synced)).unwrap();
        DohClient::new(
            addr,
            crate::tls::server_name(name).unwrap(),
            "/dns-query",
            &cfg,
        )
        .unwrap()
    }

    /// The fake server listens on a random port, so the authority would
    /// carry it; point the client's URI at the plain name for the checks.
    fn without_port(mut c: DohClient) -> DohClient {
        c.uri = "https://dns.test/dns-query".parse().unwrap();
        c
    }

    fn soon(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    #[tokio::test]
    async fn answers_come_back_over_one_connection() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Answer).await;
        let c = Arc::new(without_port(client(&pki, addr, "dns.test", true)));
        let mut set = tokio::task::JoinSet::new();
        for i in 0..30 {
            let c = Arc::clone(&c);
            set.spawn(async move {
                let q = question(&format!("n{i}.example."));
                let m = c.query(&q, soon(3000)).await.unwrap();
                assert_eq!(m.queries[0].name(), &q.name);
                assert_eq!(m.answers.len(), 1);
            });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        c.query(&question("again.example."), soon(2000))
            .await
            .unwrap();
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
        assert_eq!(seen.requests.load(Ordering::SeqCst), 31);
        assert_eq!(seen.bad.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn authority_and_path() {
        let cfg = config_with_roots(Pki::new().roots(), Arc::new(|| true)).unwrap();
        let mk = |addr: &str, name: &str, path: &str| {
            DohClient::new(
                addr.parse().unwrap(),
                crate::tls::server_name(name).unwrap(),
                path,
                &cfg,
            )
            .unwrap()
            .uri
            .to_string()
        };
        assert_eq!(
            mk("9.9.9.9:443", "dns.quad9.net", "/dns-query"),
            "https://dns.quad9.net/dns-query"
        );
        assert_eq!(
            mk("[2606:4700:4700::1111]:8443", "2606:4700:4700::1111", "/q"),
            "https://[2606:4700:4700::1111]:8443/q"
        );
    }

    #[tokio::test]
    async fn a_dropped_connection_is_replaced() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::OnePerConnection).await;
        let c = without_port(client(&pki, addr, "dns.test", true));
        for _ in 0..3 {
            c.query(&question("www.example."), soon(10_000))
                .await
                .unwrap();
        }
        assert_eq!(seen.connections.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn http_errors_and_wrong_content_types_fail() {
        let pki = Pki::new();
        for (mode, text) in [
            (Mode::Status500, "500"),
            (Mode::TextPlain, "application/dns-message"),
            (Mode::NoH2, "HTTP/2"),
        ] {
            let (addr, _) = fake_server(pki.leaf("dns.test", -1, 90), mode).await;
            let e = without_port(client(&pki, addr, "dns.test", true))
                .query(&question("www.example."), soon(2000))
                .await
                .unwrap_err();
            assert!(
                matches!(&e, UpstreamError::Network(m) if m.contains(text)),
                "{e}"
            );
        }
    }

    #[tokio::test]
    async fn certificates_are_checked() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Answer).await;
        assert!(
            client(&pki, addr, "other.test", false)
                .query(&question("www.example."), soon(2000))
                .await
                .is_err()
        );
        let (addr2, _) = fake_server(pki.leaf("dns.test", 10, 90), Mode::Answer).await;
        assert!(
            without_port(client(&pki, addr2, "dns.test", true))
                .query(&question("www.example."), soon(2000))
                .await
                .is_err()
        );
        without_port(client(&pki, addr2, "dns.test", false))
            .query(&question("www.example."), soon(2000))
            .await
            .unwrap();
        assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_silent_connection_is_dropped_after_a_timeout() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Silent).await;
        let c = without_port(client(&pki, addr, "dns.test", true));
        // Long enough for a handshake under CPU emulation.
        let e = c
            .query(&question("www.example."), soon(1500))
            .await
            .unwrap_err();
        assert_eq!(e, UpstreamError::Timeout);
        let _ = c.query(&question("www.example."), soon(1500)).await;
        assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    }
}
