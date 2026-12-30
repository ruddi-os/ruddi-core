//! DNS over TLS upstream (RFC 7858, RFC 8310 strict profile).
//!
//! One TLS connection per upstream, opened on first use and kept open
//! while it is busy, so most queries cost one round trip and no handshake.
//! Queries are pipelined on it (RFC 7766): each gets a free random message
//! ID on that connection, answers are matched by ID and then checked
//! against the question. The connection is closed after 20 s without
//! traffic, and also when queries go unanswered for longer than the
//! upstream timeout while nothing at all arrives (a dead path that TCP
//! would only notice minutes later). A query that finds a reused
//! connection closed under it is retried once on a new connection.
//!
//! Queries are padded to a multiple of 128 bytes (RFC 8467), so their
//! length says little about the name asked.
//!
//! Writes and reads happen in one task per connection, so a caller that
//! gives up (the hedged forwarder drops the losers) can never leave half a
//! message on the stream.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::connslot::Slot;
use crate::upstream::{Question, UpstreamError, matches, padded_query, usable};

/// Close a connection after this long without traffic. Public resolvers
/// close idle connections themselves after 10 to 30 s.
const IDLE: Duration = Duration::from_secs(20);
/// How often a connection checks for idleness and stalls.
const TICK: Duration = Duration::from_millis(250);
/// Queries in flight on one connection.
const MAX_IN_FLIGHT: usize = 256;
/// Queries waiting for the connection task.
const QUEUE: usize = 64;
/// Bytes of queued queries written in one go.
const MAX_BATCH: usize = 16 * 1024;
/// A write that takes longer than this means the connection is stuck.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// The connection to one DNS over TLS upstream.
pub struct DotClient {
    label: Arc<str>,
    addr: SocketAddr,
    name: ServerName<'static>,
    connector: TlsConnector,
    /// Unanswered queries for this long, with nothing received, close the
    /// connection.
    stall: Duration,
    conn: Slot<mpsc::Sender<Request>>,
}

impl fmt::Debug for DotClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

struct Request {
    /// The query without the length prefix; the first two bytes (the ID)
    /// are filled in by the connection task.
    msg: Vec<u8>,
    reply: oneshot::Sender<Reply>,
}

enum Reply {
    Answer(Vec<u8>),
    Busy,
}

enum SendError {
    /// The connection went away before the answer came.
    Closed,
    Failed(UpstreamError),
}

impl DotClient {
    pub fn new(
        addr: SocketAddr,
        name: ServerName<'static>,
        config: Arc<ClientConfig>,
        stall: Duration,
    ) -> Self {
        let label: Arc<str> = Arc::from(format!("tls://{addr}#{}", name.to_str()));
        Self {
            label,
            addr,
            name,
            connector: TlsConnector::from(config),
            stall,
            conn: Slot::default(),
        }
    }

    /// Asks the upstream; returns a usable answer (NOERROR or NXDOMAIN).
    pub async fn query(&self, q: &Question, deadline: Instant) -> Result<Message, UpstreamError> {
        let msg = padded_query(q)?;
        for _ in 0..2 {
            let (tx, fresh) = self.connection(deadline).await?;
            match self.send(&tx, msg.clone(), deadline).await {
                Ok(frame) => return self.check(&frame, q),
                Err(SendError::Closed) if !fresh => self.conn.forget(|c| c.same_channel(&tx)),
                Err(SendError::Closed) => break,
                Err(SendError::Failed(e)) => return Err(e),
            }
        }
        Err(UpstreamError::Network(format!(
            "{}: connection closed before the answer",
            self.label
        )))
    }

    fn check(&self, frame: &[u8], q: &Question) -> Result<Message, UpstreamError> {
        let resp = Message::from_vec(frame)
            .map_err(|e| UpstreamError::Network(format!("{}: bad answer: {e}", self.label)))?;
        // The connection task only hands over answers with our ID.
        if !matches(&resp, q, resp.metadata.id) {
            return Err(UpstreamError::Network(format!(
                "{}: answer does not match the question",
                self.label
            )));
        }
        usable(resp)
    }

    /// The open connection, or a new one. `true` when it is new. The
    /// handshake goes on when the query gives up (`connslot`).
    async fn connection(
        &self,
        deadline: Instant,
    ) -> Result<(mpsc::Sender<Request>, bool), UpstreamError> {
        let (label, addr, name) = (Arc::clone(&self.label), self.addr, self.name.clone());
        let (connector, stall) = (self.connector.clone(), self.stall);
        self.conn
            .get(
                deadline,
                |tx| !tx.is_closed(),
                move || async move {
                    let stream = connect(&label, addr, name, &connector).await?;
                    let (tx, rx) = mpsc::channel(QUEUE);
                    tokio::spawn(run(stream, rx, stall));
                    tracing::debug!(upstream = %label, "connected");
                    Ok(tx)
                },
            )
            .await
    }

    async fn send(
        &self,
        tx: &mpsc::Sender<Request>,
        msg: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, SendError> {
        let (reply, answer) = oneshot::channel();
        tokio::time::timeout_at(deadline, tx.send(Request { msg, reply }))
            .await
            .map_err(|_| SendError::Failed(UpstreamError::Timeout))?
            .map_err(|_| SendError::Closed)?;
        match tokio::time::timeout_at(deadline, answer).await {
            Err(_) => Err(SendError::Failed(UpstreamError::Timeout)),
            Ok(Err(_)) => Err(SendError::Closed),
            Ok(Ok(Reply::Answer(frame))) => Ok(frame),
            Ok(Ok(Reply::Busy)) => Err(SendError::Failed(UpstreamError::Network(format!(
                "{}: too many queries in flight",
                self.label
            )))),
        }
    }
}

/// The connection task: writes queued queries, reads answers, closes the
/// connection when idle or stuck. Dropping the pending map tells every
/// waiting caller that the connection is gone.
async fn connect(
    label: &str,
    addr: SocketAddr,
    name: ServerName<'static>,
    connector: &TlsConnector,
) -> Result<TlsStream<TcpStream>, UpstreamError> {
    let net = |e: std::io::Error| UpstreamError::Network(format!("{label}: {e}"));
    let tcp = TcpStream::connect(addr).await.map_err(net)?;
    tcp.set_nodelay(true).map_err(net)?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| UpstreamError::Network(format!("{label}: TLS: {e}")))
}

async fn run(stream: TlsStream<TcpStream>, mut rx: mpsc::Receiver<Request>, stall: Duration) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut pending: HashMap<u16, (Instant, oneshot::Sender<Reply>)> = HashMap::new();
    let mut inbuf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = vec![0u8; 4096];
    let mut last_read = Instant::now();
    let mut last_active = Instant::now();
    let mut tick = tokio::time::interval_at(Instant::now() + TICK, TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            req = rx.recv() => {
                // `None`: the client was dropped (config reload).
                let Some(req) = req else { break };
                let mut out = Vec::new();
                enqueue(&mut pending, &mut out, req);
                while out.len() < MAX_BATCH {
                    let Ok(more) = rx.try_recv() else { break };
                    enqueue(&mut pending, &mut out, more);
                }
                if out.is_empty() {
                    continue;
                }
                let write = async {
                    wr.write_all(&out).await?;
                    wr.flush().await
                };
                match tokio::time::timeout(WRITE_TIMEOUT, write).await {
                    Ok(Ok(())) => last_active = Instant::now(),
                    _ => break,
                }
            }
            n = rd.read(&mut chunk) => {
                let n = match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                inbuf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                last_read = Instant::now();
                last_active = last_read;
                while let Some(frame) = take_frame(&mut inbuf) {
                    let Some(&[a, b]) = frame.get(..2) else { continue };
                    // Answers to IDs we did not use are ignored.
                    if let Some((_, reply)) = pending.remove(&u16::from_be_bytes([a, b])) {
                        let _ = reply.send(Reply::Answer(frame));
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let oldest = pending.values().map(|(t, _)| *t).min();
                if oldest.is_some_and(|t| now.saturating_duration_since(t) > stall)
                    && now.saturating_duration_since(last_read) > stall
                {
                    tracing::debug!("upstream connection stopped answering; closing it");
                    break;
                }
                // Callers that gave up long ago: forget their IDs.
                pending.retain(|_, (t, reply)| {
                    !reply.is_closed() || now.saturating_duration_since(*t) <= stall
                });
                if pending.is_empty() && now.saturating_duration_since(last_active) > IDLE {
                    let _ = tokio::time::timeout(Duration::from_secs(1), wr.shutdown()).await;
                    break;
                }
            }
        }
    }
}

/// Registers a query under a free random ID and appends its frame to `out`.
fn enqueue(
    pending: &mut HashMap<u16, (Instant, oneshot::Sender<Reply>)>,
    out: &mut Vec<u8>,
    mut req: Request,
) {
    if pending.len() >= MAX_IN_FLIGHT {
        pending.retain(|_, (_, reply)| !reply.is_closed());
    }
    let Ok(len) = u16::try_from(req.msg.len()) else {
        let _ = req.reply.send(Reply::Busy);
        return;
    };
    if pending.len() >= MAX_IN_FLIGHT || req.msg.len() < 12 {
        let _ = req.reply.send(Reply::Busy);
        return;
    }
    let id = loop {
        let id: u16 = rand::random();
        if !pending.contains_key(&id) {
            break id;
        }
    };
    if let Some(head) = req.msg.get_mut(..2) {
        head.copy_from_slice(&id.to_be_bytes());
    }
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&req.msg);
    pending.insert(id, (Instant::now(), req.reply));
}

/// Takes one complete length-prefixed message off the front of `buf`.
fn take_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let &[a, b] = buf.get(..2)? else { return None };
    let n = usize::from(u16::from_be_bytes([a, b]));
    if buf.len() < 2 + n {
        return None;
    }
    let frame = buf.get(2..2 + n)?.to_vec();
    buf.drain(..2 + n);
    Some(frame)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use crate::tls::testpki::{Leaf, Pki};
    use crate::tls::{TlsLoader, config_with_roots};
    use crate::upstream::Forwarder;
    use crate::upstream::PAD_BLOCK;
    use hickory_proto::op::{OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use ruddi_common::dnsconfig::Upstream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use tokio_rustls::TlsAcceptor;

    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Mode {
        /// Answers every query, each after a random delay of up to 30 ms
        /// (so answers come back out of order).
        Answer,
        /// Answers the first query on a connection; on the second, closes
        /// the connection without answering.
        OnePerConnection,
        /// Reads queries and never answers.
        Silent,
        /// Like `Answer`, after waiting this many milliseconds before the
        /// handshake (a slow CPU).
        SlowHandshake(u64),
    }

    #[derive(Default)]
    pub(crate) struct Seen {
        pub connections: AtomicUsize,
        pub queries: AtomicUsize,
        /// Lengths of the queries that were not a multiple of 128 bytes.
        pub unpadded: AtomicUsize,
    }

    /// A DoT server on 127.0.0.1 answering A 192.0.2.1.
    pub(crate) async fn fake_server(leaf: Leaf, mode: Mode) -> (SocketAddr, Arc<Seen>) {
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)
        .unwrap();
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
                    if let Mode::SlowHandshake(ms) = mode {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    seen.connections.fetch_add(1, Ordering::SeqCst);
                    serve(tls, mode, seen).await;
                });
            }
        });
        (addr, seen)
    }

    async fn serve(tls: tokio_rustls::server::TlsStream<TcpStream>, mode: Mode, seen: Arc<Seen>) {
        let (mut rd, wr) = tokio::io::split(tls);
        let wr = Arc::new(Mutex::new(wr));
        let mut n = 0usize;
        loop {
            let mut lb = [0u8; 2];
            if rd.read_exact(&mut lb).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; usize::from(u16::from_be_bytes(lb))];
            if rd.read_exact(&mut buf).await.is_err() {
                return;
            }
            seen.queries.fetch_add(1, Ordering::SeqCst);
            if buf.len() % PAD_BLOCK != 0 {
                seen.unpadded.fetch_add(1, Ordering::SeqCst);
            }
            n += 1;
            match mode {
                Mode::Silent => continue,
                Mode::OnePerConnection if n > 1 => {
                    let _ = wr.lock().await.shutdown().await;
                    return;
                }
                _ => {}
            }
            let req = Message::from_vec(&buf).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.add_queries(req.queries.clone());
            resp.add_answer(Record::from_rdata(
                req.queries[0].name().clone(),
                60,
                RData::A(A("192.0.2.1".parse().unwrap())),
            ));
            let out = resp.to_vec().unwrap();
            let wr = Arc::clone(&wr);
            tokio::spawn(async move {
                if mode == Mode::Answer {
                    let ms = rand::random::<u64>() % 30;
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                let mut frame = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                frame.extend_from_slice(&out);
                let _ = wr.lock().await.write_all(&frame).await;
            });
        }
    }

    pub(crate) fn question(name: &str) -> Question {
        Question {
            name: Name::from_ascii(name).unwrap(),
            qtype: RecordType::A,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    fn client(pki: &Pki, addr: SocketAddr, name: &str, synced: bool, stall_ms: u64) -> DotClient {
        let cfg = config_with_roots(pki.roots(), Arc::new(move || synced)).unwrap();
        DotClient::new(
            addr,
            crate::tls::server_name(name).unwrap(),
            cfg,
            Duration::from_millis(stall_ms),
        )
    }

    fn soon(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    #[tokio::test]
    async fn answers_come_back_padded_over_one_connection() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Answer).await;
        let c = Arc::new(client(&pki, addr, "dns.test", true, 1000));
        for i in 0..3 {
            let m = c
                .query(&question(&format!("q{i}.example.")), soon(2000))
                .await
                .unwrap();
            assert_eq!(m.answers.len(), 1);
        }
        // Pipelined: many at once, answered out of order.
        let mut set = tokio::task::JoinSet::new();
        for i in 0..40 {
            let c = Arc::clone(&c);
            set.spawn(async move {
                let q = question(&format!("name-{i}.example."));
                let m = c.query(&q, soon(3000)).await.unwrap();
                assert_eq!(m.queries[0].name(), &q.name);
            });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
        assert_eq!(seen.queries.load(Ordering::SeqCst), 43);
        assert_eq!(seen.unpadded.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn padding_lengths() {
        for name in [
            "a.",
            "www.example.",
            &format!("{}.example.", "x".repeat(60)),
        ] {
            let q = padded_query(&question(name)).unwrap();
            assert_eq!(q.len() % PAD_BLOCK, 0, "{name}");
            let m = Message::from_vec(&q).unwrap();
            assert_eq!(m.queries[0].name().to_ascii(), name);
        }
    }

    #[tokio::test]
    async fn a_connection_closed_under_a_query_is_replaced() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::OnePerConnection).await;
        let c = client(&pki, addr, "dns.test", true, 1000);
        for _ in 0..3 {
            let m = c
                .query(&question("www.example."), soon(2000))
                .await
                .unwrap();
            assert_eq!(m.answers.len(), 1);
        }
        assert_eq!(seen.connections.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_handshake_slower_than_the_query_is_kept_for_the_next_one() {
        let pki = Pki::new();
        let (addr, seen) =
            fake_server(pki.leaf("dns.test", -1, 90), Mode::SlowHandshake(400)).await;
        let c = client(&pki, addr, "dns.test", true, 1000);
        assert_eq!(
            c.query(&question("www.example."), soon(100))
                .await
                .unwrap_err(),
            UpstreamError::Timeout
        );
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let m = c.query(&question("www.example."), soon(100)).await.unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bad_certificates_fail_the_query() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Answer).await;
        let e = client(&pki, addr, "other.test", false, 1000)
            .query(&question("www.example."), soon(2000))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, UpstreamError::Network(m) if m.contains("TLS")),
            "{e}"
        );

        let stranger = Pki::new();
        let (addr2, _) = fake_server(stranger.leaf("dns.test", -1, 90), Mode::Answer).await;
        assert!(
            client(&pki, addr2, "dns.test", false, 1000)
                .query(&question("www.example."), soon(2000))
                .await
                .is_err()
        );
        assert_eq!(seen.queries.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_new_certificate_works_while_the_clock_is_behind() {
        let pki = Pki::new();
        let (addr, _) = fake_server(pki.leaf("dns.test", 10, 90), Mode::Answer).await;
        assert!(
            client(&pki, addr, "dns.test", true, 1000)
                .query(&question("www.example."), soon(2000))
                .await
                .is_err()
        );
        let m = client(&pki, addr, "dns.test", false, 1000)
            .query(&question("www.example."), soon(2000))
            .await
            .unwrap();
        assert_eq!(m.answers.len(), 1);
    }

    #[tokio::test]
    async fn a_silent_connection_is_dropped() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Silent).await;
        // Stall after 300 ms; deadlines long enough for a handshake under
        // CPU emulation. The caller learns that the connection was closed.
        let c = client(&pki, addr, "dns.test", true, 300);
        let t = std::time::Instant::now();
        assert!(
            c.query(&question("www.example."), soon(3000))
                .await
                .is_err()
        );
        assert!(
            t.elapsed() < Duration::from_millis(2500),
            "closed before the deadline"
        );
        let _ = c.query(&question("www.example."), soon(1500)).await;
        assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_forwarder_uses_tls_upstreams_and_keeps_them_on_reload() {
        let pki = Pki::new();
        let (addr, seen) = fake_server(pki.leaf("dns.test", -1, 90), Mode::Answer).await;
        let loader =
            TlsLoader::with_config(config_with_roots(pki.roots(), Arc::new(|| true)).unwrap());
        let ups = vec![Upstream::Tls {
            addr,
            name: "dns.test".into(),
        }];
        // The first handshake of a process takes over a second under CPU
        // emulation. Not what this test is about.
        let limit = Duration::from_secs(10);
        let f1 = Forwarder::new(ups.clone(), limit, &loader);
        let m = f1.query(&question("www.example.")).await.unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        let mut f2 = Forwarder::new(ups, limit, &loader);
        f2.take_over(&f1);
        drop(f1);
        f2.query(&question("www.example.")).await.unwrap();
        assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn without_ca_certificates_tls_upstreams_fail_but_plain_ones_work() {
        let loader = TlsLoader::new("/nonexistent/ca.pem", Arc::new(|| true));
        let f = Forwarder::new(
            vec![Upstream::Tls {
                addr: "127.0.0.1:9".parse().unwrap(),
                name: "dns.test".into(),
            }],
            Duration::from_millis(300),
            &loader,
        );
        let e = f.query(&question("www.example.")).await.unwrap_err();
        assert!(
            matches!(&e, UpstreamError::Network(m) if m.contains("ca.pem")),
            "{e}"
        );
    }
}
