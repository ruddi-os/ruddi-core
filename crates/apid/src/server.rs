//! Connections: TLS on 443, a redirect and the health check on 80.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderName, HeaderValue, Method, StatusCode, header};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use ruddi_common::dnsconfig::unmap;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::api;
use crate::auth::{Local, Peer};
use crate::backend;
use crate::problem::Problem;
use crate::state::App;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time to send a request's headers, also the longest pause between two
/// requests on an HTTP/1.1 connection.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for running requests at a stop.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
/// Bodies are small JSON documents; a rule with a comment is the usual one.
const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_STREAMS: u32 = 64;

/// Open connections, in all and per address.
#[derive(Clone)]
pub struct Limits {
    pub total: usize,
    pub per_client: usize,
}

struct Guard {
    limits: Limits,
    total: AtomicUsize,
    clients: Mutex<HashMap<IpAddr, usize>>,
}

struct Permit {
    guard: Arc<Guard>,
    client: IpAddr,
}

impl Guard {
    fn enter(self: &Arc<Self>, client: IpAddr) -> Option<Permit> {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let own = clients.entry(client).or_default();
        if *own >= self.limits.per_client {
            return None;
        }
        if self.total.load(Ordering::Relaxed) >= self.limits.total {
            if *own == 0 {
                clients.remove(&client);
            }
            return None;
        }
        *own += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(Permit {
            guard: Arc::clone(self),
            client,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut clients = self
            .guard
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = clients.get_mut(&self.client) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                clients.remove(&self.client);
            }
        }
        self.guard.total.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Everything behind HTTPS.
pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .nest("/api/v1", api::routes())
        // Everything else under /api: no web UI page.
        .route("/api", axum::routing::any(api::no_such_endpoint))
        .route("/api/{*rest}", axum::routing::any(api::no_such_endpoint))
        .fallback(ui)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn(around))
        .with_state(app)
}

async fn ui(State(app): State<Arc<App>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    app.ui
        .serve(&parts.method, parts.uri.path(), &parts.headers)
        .await
}

/// What the UI needs and nothing more: its own scripts, styles, pictures
/// and API.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; \
                   form-action 'self'; frame-ancestors 'none'";

/// Time limit and security headers for every answer.
async fn around(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api");
    let limit = match request.uri().path() {
        "/api/v1/diagnostics/bundle" => backend::BUNDLE_TIMEOUT + REQUEST_TIMEOUT,
        _ => REQUEST_TIMEOUT,
    };
    let mut response = tokio::time::timeout(limit, next.run(request))
        .await
        .unwrap_or_else(|_| {
            Problem::new(StatusCode::GATEWAY_TIMEOUT, "The device took too long").into_response()
        });
    let h = response.headers_mut();
    // No Strict-Transport-Security: with the device's own certificate a
    // browser would then refuse to open the page at all.
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        ),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    if is_api {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Runs until `stop` turns true, then lets running requests finish.
pub async fn serve(
    app: Arc<App>,
    tls: Arc<ServerConfig>,
    https: Vec<TcpListener>,
    http: Vec<TcpListener>,
    limits: Limits,
    mut stop: watch::Receiver<bool>,
) {
    let https_port = https
        .first()
        .and_then(|l| l.local_addr().ok())
        .map_or(443, |a| a.port());
    let guard = Arc::new(Guard {
        limits,
        total: AtomicUsize::new(0),
        clients: Mutex::new(HashMap::new()),
    });
    let graceful = Arc::new(GracefulShutdown::new());
    let server = Arc::new(Server {
        router: router(Arc::clone(&app)),
        app,
        acceptor: TlsAcceptor::from(tls),
        https_port,
    });
    let mut accepting = tokio::task::JoinSet::new();
    for (listener, secure) in https
        .into_iter()
        .map(|l| (l, true))
        .chain(http.into_iter().map(|l| (l, false)))
    {
        accepting.spawn(accept(
            listener,
            secure,
            Arc::clone(&server),
            Arc::clone(&guard),
            Arc::clone(&graceful),
        ));
    }
    let _ = stop.wait_for(|stop| *stop).await;
    accepting.shutdown().await;
    if let Some(graceful) = Arc::into_inner(graceful) {
        let _ = tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown()).await;
    }
}

struct Server {
    app: Arc<App>,
    router: Router,
    acceptor: TlsAcceptor,
    https_port: u16,
}

async fn accept(
    listener: TcpListener,
    secure: bool,
    server: Arc<Server>,
    guard: Arc<Guard>,
    graceful: Arc<GracefulShutdown>,
) {
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of descriptors, or the connection is gone already.
                tracing::debug!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let client = unmap(from.ip());
        let Some(permit) = guard.enter(client) else {
            tracing::debug!(%client, "too many connections");
            continue;
        };
        let _ = stream.set_nodelay(true);
        let watcher = graceful.watcher();
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let done = if secure {
                server.https(stream, client, watcher).await
            } else {
                server.http(stream, client, watcher).await
            };
            if let Err(e) = done {
                tracing::debug!(%client, "connection: {e}");
            }
            drop(permit);
        });
    }
}

type ConnError = Box<dyn std::error::Error + Send + Sync>;

impl Server {
    async fn https(
        &self,
        stream: TcpStream,
        client: IpAddr,
        watcher: hyper_util::server::graceful::Watcher,
    ) -> Result<(), ConnError> {
        let local = unmap(stream.local_addr()?.ip());
        let stream =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(stream)).await??;
        let mut builder = auto::Builder::new(TokioExecutor::new());
        // No `Date` header: when the clock was ahead and is corrected, hyper
        // goes on with the wrong time. Browsers use their own clock then.
        builder
            .http1()
            .auto_date_header(false)
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(MAX_HEADERS.max(8192));
        builder
            .http2()
            .auto_date_header(false)
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_STREAMS)
            .max_header_list_size(u32::try_from(MAX_HEADERS).unwrap_or(u32::MAX))
            .keep_alive_interval(HEADER_TIMEOUT)
            .keep_alive_timeout(HANDSHAKE_TIMEOUT);
        let router = self.router.clone();
        let service = service_fn(move |request: http::Request<Incoming>| {
            let mut router = router.clone();
            async move {
                let mut request = request.map(Body::new);
                request.extensions_mut().insert(Peer(client));
                request.extensions_mut().insert(Local(local));
                tower_service::Service::call(&mut router, request).await
            }
        });
        let conn = builder.serve_connection(TokioIo::new(stream), service);
        watcher.watch(conn.into_owned()).await
    }

    async fn http(
        &self,
        stream: TcpStream,
        client: IpAddr,
        watcher: hyper_util::server::graceful::Watcher,
    ) -> Result<(), ConnError> {
        let local = stream.local_addr()?;
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .auto_date_header(false)
            .timer(TokioTimer::new())
            .header_read_timeout(HANDSHAKE_TIMEOUT)
            .max_buf_size(MAX_HEADERS.max(8192))
            .keep_alive(false);
        let app = Arc::clone(&self.app);
        let port = self.https_port;
        let service = service_fn(move |request: http::Request<Incoming>| {
            let answer = plain(&app, &request, client, local, port);
            async move { Ok::<_, Infallible>(answer) }
        });
        let conn = builder.serve_connection(TokioIo::new(stream), service);
        Ok(watcher.watch(conn).await?)
    }
}

/// Port 80: the health check for the device itself, and the way to HTTPS
/// for everybody.
fn plain<B>(
    app: &App,
    request: &http::Request<B>,
    client: IpAddr,
    local: SocketAddr,
    https_port: u16,
) -> Response {
    if request.uri().path() == "/healthz" && client.is_loopback() {
        // HTTPS is bound: both ports open in one step at start.
        return match app.is_healthy() {
            Ok(()) => (StatusCode::OK, "ok\n").into_response(),
            Err(what) => (StatusCode::SERVICE_UNAVAILABLE, format!("no {what}\n")).into_response(),
        };
    }
    if request.method() != Method::GET && request.method() != Method::HEAD {
        // Never invite a client to send a password twice.
        return (StatusCode::FORBIDDEN, "Use https://\n").into_response();
    }
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(host_name)
        .unwrap_or_else(|| match unmap(local.ip()) {
            IpAddr::V6(a) => format!("[{a}]"),
            a => a.to_string(),
        });
    let port = match https_port {
        443 => String::new(),
        p => format!(":{p}"),
    };
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    match HeaderValue::from_str(&format!("https://{host}{port}{path}")) {
        // Not permanent: browsers would remember it for the address, also
        // after another device got it.
        Ok(to) => (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// The name in a `Host` header without its port, if it can be one.
fn host_name(host: &str) -> Option<String> {
    let name = if host.starts_with('[') {
        host.split_inclusive(']').next()?
    } else {
        host.split(':').next()?
    };
    let ok = !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:[]".contains(&b));
    ok.then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        for (host, name) in [
            ("ruddi.home.arpa", Some("ruddi.home.arpa")),
            ("192.168.1.2:80", Some("192.168.1.2")),
            ("[fd00::2]:80", Some("[fd00::2]")),
            ("", None),
            ("a b", None),
            ("evil/..", None),
        ] {
            assert_eq!(host_name(host).as_deref(), name, "{host}");
        }
    }

    #[test]
    fn connections_are_counted() {
        let guard = Arc::new(Guard {
            limits: Limits {
                total: 3,
                per_client: 2,
            },
            total: AtomicUsize::new(0),
            clients: Mutex::new(HashMap::new()),
        });
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let a = guard.enter(ip(1)).unwrap();
        let _b = guard.enter(ip(1)).unwrap();
        assert!(guard.enter(ip(1)).is_none());
        let _c = guard.enter(ip(2)).unwrap();
        assert!(guard.enter(ip(3)).is_none());
        drop(a);
        assert!(guard.enter(ip(3)).is_some());
        assert_eq!(guard.clients.lock().unwrap().len(), 2);
    }
}
