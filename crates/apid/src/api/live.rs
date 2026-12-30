//! The query log as it goes on: server-sent events.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, header};
use hyper::body::Frame;
use ruddi_history::QueryFilter;
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use utoipa::IntoParams;

use super::Query;
use super::clients::Directory;
use super::queries::{QueryLogEntry, QueryParams, Reasons, StatusFilter, entry, parse_filter};
use crate::auth::{Reader, is_still_in};
use crate::config::Snapshot;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// Streams at a time, for all who are signed in together.
pub const MAX_WATCHERS: usize = 8;
const TICK: Duration = Duration::from_secs(1);
/// More than this per tick is too fast to read; the log has the rest.
const MAX_PER_TICK: usize = 200;
/// Ends then, and the browser asks again: a page somebody forgot does not
/// hold a place for ever.
const LONGEST: Duration = Duration::from_secs(600);
/// Something is sent at least this often, to notice who is gone.
const QUIET: Duration = Duration::from_secs(15);
/// The other side has to read within this time.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// How old names of clients, and of lists and rules, may get.
const NAMES_AGE: Duration = Duration::from_secs(60);
const CONFIG_AGE: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LiveParams {
    /// Id of the newest entry you have; without it only what comes from now
    /// on. A browser that connects again sends it as Last-Event-ID
    pub after: Option<String>,
    /// IP address, or part of a name
    #[param(max_length = 255)]
    pub client: Option<String>,
    /// Part of the queried name
    #[param(max_length = 255)]
    pub domain: Option<String>,
    #[serde(default)]
    #[param(inline)]
    pub status: StatusFilter,
    /// A, AAAA, HTTPS, TYPE65, ...
    #[param(max_length = 16)]
    pub qtype: Option<String>,
    /// Id of a list that blocked the query or let it through
    #[param(max_length = 64)]
    pub list: Option<String>,
}

/// The receiving end as a body.
struct Events(mpsc::Receiver<Bytes>);

impl hyper::body::Body for Events {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Infallible>>> {
        let next = self.get_mut().0.poll_recv(cx);
        next.map(|b| b.map(|b| Ok(Frame::data(b))))
    }
}

/// What entries are made with.
struct View {
    names: Directory,
    names_at: Instant,
    config: Arc<Snapshot>,
    config_at: Instant,
    filter: QueryFilter,
}

impl View {
    async fn load(app: &App, params: &QueryParams) -> Result<Self> {
        let names = Directory::load(app).await?;
        // Also finds addresses that a device got since.
        let (filter, _) = parse_filter(params, |name| names.find(name))?;
        Ok(Self {
            names_at: Instant::now(),
            config: app.config.get().await?,
            config_at: Instant::now(),
            names,
            filter,
        })
    }
}

/// New queries as they come
///
/// Server-sent events of the type `query`, oldest first, about once a
/// second. The stream ends after ten minutes or with the session; an
/// `EventSource` connects again and goes on where it was. Of more than 200
/// queries in a second only the newest are sent.
#[utoipa::path(get, path = "/queries/live", tag = "queries", operation_id = "watchQueries",
    params(LiveParams),
    responses((status = 200, description = "The data of each event is one entry",
            body = QueryLogEntry, content_type = "text/event-stream"),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many of them are open", body = Problem,
            content_type = "application/problem+json")))]
pub async fn watch_queries(
    State(app): State<Arc<App>>,
    _: Reader,
    headers: HeaderMap,
    Query(p): Query<LiveParams>,
) -> Result<Response> {
    let place = Arc::clone(&app.watchers)
        .try_acquire_owned()
        .map_err(|_| Problem::too_many("Too many live logs are open", 30))?;
    let last = headers.get("last-event-id").map(HeaderValue::to_str);
    let after = match last.transpose().ok().flatten().or(p.after.as_deref()) {
        None => None,
        Some(id) => Some(
            id.parse()
                .map_err(|_| Invalid::one("/after", "This id is not valid."))?,
        ),
    };
    let params = QueryParams {
        cursor: None,
        limit: None,
        client: p.client,
        domain: p.domain,
        status: p.status,
        qtype: p.qtype,
        list: p.list,
        from: None,
        to: None,
    };
    let view = View::load(&app, &params).await?;
    let (send, receive) = mpsc::channel(1);
    tokio::spawn(async move {
        let _place = place;
        let watch = watch(&app, &headers, &params, view, after, &send);
        if let Ok(Err(e)) = tokio::time::timeout(LONGEST, watch).await {
            tracing::debug!("live log: {}", e.title);
        }
    });
    let kind = HeaderValue::from_static("text/event-stream");
    Ok(([(header::CONTENT_TYPE, kind)], Body::new(Events(receive))).into_response())
}

async fn watch(
    app: &App,
    headers: &HeaderMap,
    params: &QueryParams,
    mut view: View,
    mut after: Option<u64>,
    send: &mpsc::Sender<Bytes>,
) -> Result<()> {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // The browser knows by this that it is connected.
    let mut text = String::from("retry: 2000\n\n");
    let mut sent = Instant::now();
    loop {
        if !text.is_empty() {
            let bytes = Bytes::from(std::mem::take(&mut text));
            if send.send_timeout(bytes, SEND_TIMEOUT).await.is_err() {
                return Ok(());
            }
            sent = Instant::now();
        }
        tokio::select! {
            () = send.closed() => return Ok(()),
            _ = tick.tick() => {}
        }
        if !is_still_in(headers, app) {
            return Ok(());
        }
        if view.names_at.elapsed() > NAMES_AGE {
            view = View::load(app, params).await?;
        }
        let fresh = app
            .history
            .since(view.filter.clone(), after, MAX_PER_TICK)
            .await?;
        if fresh.last_id > 0 {
            after = Some(fresh.last_id);
        }
        if !fresh.queries.is_empty() {
            if view.config_at.elapsed() > CONFIG_AGE {
                view.config = app.config.get().await?;
                view.config_at = Instant::now();
            }
            let reasons = Reasons::new(&view.config.config);
            for q in fresh.queries {
                let e = entry(q, &view.names, &reasons);
                write_event(&mut text, &e)?;
            }
        } else if sent.elapsed() >= QUIET {
            text.push_str(":\n\n");
        }
    }
}

fn write_event(out: &mut String, e: &QueryLogEntry) -> Result<()> {
    // JSON on one line: line breaks in texts are escaped.
    let data = serde_json::to_string(e).map_err(Problem::internal)?;
    write!(out, "id: {}\nevent: query\ndata: {data}\n\n", e.id).map_err(Problem::internal)
}
