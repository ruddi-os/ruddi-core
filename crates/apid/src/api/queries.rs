//! The query log.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::Config;
use ruddi_common::dnspolicy::qtype_number;
use ruddi_common::querylog::{self, LoggedQuery, Reason, ReasonKind};
use ruddi_history as store;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::Query;
use super::clients::Directory;
use crate::auth::{Admin, Reader};
use crate::clock::Time;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryStatus {
    Forwarded,
    Cached,
    Local,
    Blocked,
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum StatusFilter {
    #[default]
    All,
    Allowed,
    Blocked,
}

/// v1 reports the upstream AD bit
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Dnssec {
    Secure,
    Insecure,
    Bogus,
    Unknown,
}

/// denylist: an exact or subtree rule. cname: a list or rule matched a CNAME
/// target of the answer. rebinding: a public name answered with a private
/// address. allowlist: an allow list or rule let it through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockReasonKind {
    Denylist,
    List,
    Regex,
    Cname,
    Special,
    RateLimit,
    Rebinding,
    Allowlist,
}

/// What decided a query, other than "nothing matched"
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlockReason {
    pub kind: BlockReasonKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub list_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub list_name: Option<String>,
    /// Matching regex or denylist entry
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rule_id: Option<String>,
    /// CNAME target that matched, for CNAME-cloaking blocks
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub cname_target: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct QueryClient {
    pub ip: String,
    #[schema(required = true)]
    pub name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QueryLogEntry {
    /// Opaque, sortable id
    pub id: String,
    pub time: Time,
    #[schema(inline)]
    pub client: QueryClient,
    pub qname: String,
    pub qtype: String,
    pub status: QueryStatus,
    #[schema(required = true)]
    pub reason: Option<BlockReason>,
    #[schema(required = true)]
    pub upstream: Option<String>,
    #[schema(required = true, minimum = 0)]
    pub latency_ms: Option<f64>,
    pub rcode: String,
    pub dnssec: Dnssec,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QueryLogPage {
    pub items: Vec<QueryLogEntry>,
    /// Pass as cursor to get older entries; null at the end. A page can be
    /// short, or empty, and still have a next one: the search takes a break.
    #[schema(required = true)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct QueryParams {
    pub cursor: Option<String>,
    #[param(minimum = 1, maximum = 200, default = 100)]
    pub limit: Option<usize>,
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
    /// Not older than this
    #[param(format = "date-time")]
    pub from: Option<String>,
    /// Older than this
    #[param(format = "date-time")]
    pub to: Option<String>,
}

const MAX_FILTER: usize = 255;
/// Digits of an id, so that ids sort as text.
const ID_DIGITS: usize = 20;

fn cursor_of(id: u64) -> String {
    format!("{id:0ID_DIGITS$}")
}

/// Turns the texts of a request into a typed filter; the only place where
/// they are read. `clients` is the answer for a client's name.
pub fn parse_filter(
    p: &QueryParams,
    clients: impl FnOnce(&str) -> Vec<IpAddr>,
) -> Result<(store::QueryFilter, Option<u64>)> {
    let mut errors = Invalid::new();
    let mut text = |value: &Option<String>, pointer: &str| {
        let v = value.as_deref().unwrap_or("").trim().to_lowercase();
        if v.len() > MAX_FILTER || v.chars().any(char::is_control) {
            errors.push(pointer, "Use at most 255 characters.");
            return None;
        }
        (!v.is_empty()).then_some(v)
    };
    let client = text(&p.client, "/client");
    let domain = text(&p.domain, "/domain").map(|d| d.trim_end_matches('.').to_owned());
    let qtype = text(&p.qtype, "/qtype");
    let cursor = text(&p.cursor, "/cursor");
    let qtype = qtype.and_then(|t| {
        let n = qtype_number(&t);
        if n.is_none() {
            errors.push("/qtype", "Use a query type such as A, AAAA or HTTPS.");
        }
        n
    });
    // Ids are lowercase when they are made here, but not in every config.
    let list = p.list.as_deref().map(str::trim).filter(|l| !l.is_empty());
    if list.is_some_and(|l| l.len() > MAX_FILTER) {
        errors.push("/list", "There is no such list.");
    }
    let mut time = |value: &Option<String>, pointer: &str| {
        let v = value.as_deref().map(str::trim).filter(|v| !v.is_empty())?;
        let time = Time::parse(v);
        if time.is_none() {
            errors.push(pointer, "Use a time such as 2027-01-31T18:00:00Z.");
        }
        time.map(Time::as_ms)
    };
    let (from, to) = (time(&p.from, "/from"), time(&p.to, "/to"));
    let cursor = cursor.and_then(|c| {
        let n = c.parse().ok();
        if n.is_none() {
            errors.push("/cursor", "This cursor is not valid.");
        }
        n
    });
    errors.finish()?;
    let filter = store::QueryFilter {
        clients: client.map(|c| match c.parse::<IpAddr>() {
            Ok(ip) => vec![ruddi_common::dnsconfig::unmap(ip)],
            Err(_) => clients(&c),
        }),
        domain: domain.filter(|d| !d.is_empty()),
        status: match p.status {
            StatusFilter::All => store::StatusFilter::All,
            StatusFilter::Allowed => store::StatusFilter::Allowed,
            StatusFilter::Blocked => store::StatusFilter::Blocked,
        },
        qtype,
        list: list.map(str::to_owned),
        from,
        to,
        after: 0,
    };
    Ok((filter, cursor))
}

/// Titles of lists and texts of rules, to explain reasons.
pub struct Reasons<'a> {
    lists: HashMap<&'a str, &'a str>,
    rules: HashMap<String, &'a str>,
}

impl<'a> Reasons<'a> {
    pub fn new(config: &'a Config) -> Self {
        Self {
            lists: config
                .dns
                .lists
                .iter()
                .map(|l| (l.name.as_str(), super::lists::title(l)))
                .collect(),
            rules: config
                .dns
                .rules
                .iter()
                .map(|r| (r.id.to_string(), r.value.as_str()))
                .collect(),
        }
    }

    pub fn view(&self, r: &Reason) -> BlockReason {
        let source = r.source.as_deref();
        let is_list = matches!(r.kind, ReasonKind::List | ReasonKind::AllowList);
        let is_rule = matches!(
            r.kind,
            ReasonKind::Rule | ReasonKind::Regex | ReasonKind::AllowRule
        );
        let rule = match r.kind {
            ReasonKind::Special => source.map(str::to_owned),
            _ if is_rule => source.map(|id| {
                self.rules
                    .get(id)
                    .map_or_else(|| format!("rule {id} (removed)"), |v| (*v).to_owned())
            }),
            _ => None,
        };
        BlockReason {
            kind: match r.kind {
                ReasonKind::AllowList | ReasonKind::AllowRule => BlockReasonKind::Allowlist,
                _ if r.cname.is_some() => BlockReasonKind::Cname,
                ReasonKind::List => BlockReasonKind::List,
                ReasonKind::Rule => BlockReasonKind::Denylist,
                ReasonKind::Regex => BlockReasonKind::Regex,
                ReasonKind::Special => BlockReasonKind::Special,
                ReasonKind::RateLimit => BlockReasonKind::RateLimit,
                ReasonKind::Rebinding => BlockReasonKind::Rebinding,
            },
            list_id: source.filter(|_| is_list).map(str::to_owned),
            list_name: source
                .filter(|_| is_list)
                .map(|id| (*self.lists.get(id).unwrap_or(&id)).to_owned()),
            rule_id: source.filter(|_| is_rule).map(str::to_owned),
            rule,
            cname_target: r.cname.clone(),
        }
    }
}

/// `A`, or `TYPE123` for the ones without a name.
pub fn qtype_text(qtype: u16) -> String {
    const NAMES: &[(u16, &str)] = &[
        (1, "A"),
        (2, "NS"),
        (5, "CNAME"),
        (6, "SOA"),
        (12, "PTR"),
        (15, "MX"),
        (16, "TXT"),
        (28, "AAAA"),
        (33, "SRV"),
        (35, "NAPTR"),
        (43, "DS"),
        (48, "DNSKEY"),
        (64, "SVCB"),
        (65, "HTTPS"),
        (255, "ANY"),
        (257, "CAA"),
    ];
    NAMES
        .iter()
        .find(|(n, _)| *n == qtype)
        .map_or_else(|| format!("TYPE{qtype}"), |(_, t)| (*t).to_owned())
}

fn rcode_text(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        16 => "BADVERS",
        n => return format!("RCODE{n}"),
    }
    .to_owned()
}

pub fn entry(q: LoggedQuery, names: &Directory, reasons: &Reasons<'_>) -> QueryLogEntry {
    let r = q.record;
    QueryLogEntry {
        id: cursor_of(q.id),
        time: Time::from_ms(r.time_ms),
        client: QueryClient {
            ip: r.client.to_string(),
            name: names.name(r.client, r.mac),
        },
        qname: if r.qname.is_empty() {
            ".".into()
        } else {
            r.qname
        },
        qtype: qtype_text(r.qtype),
        status: match r.status {
            querylog::QueryStatus::Forwarded => QueryStatus::Forwarded,
            querylog::QueryStatus::Cached => QueryStatus::Cached,
            querylog::QueryStatus::Local => QueryStatus::Local,
            querylog::QueryStatus::Blocked => QueryStatus::Blocked,
            querylog::QueryStatus::RateLimited => QueryStatus::RateLimited,
        },
        reason: r.reason.as_ref().map(|x| reasons.view(x)),
        upstream: r.upstream,
        latency_ms: r.latency_us.map(|us| f64::from(us) / 1000.0),
        rcode: rcode_text(r.rcode),
        dnssec: match r.dnssec {
            querylog::Dnssec::Secure => Dnssec::Secure,
            querylog::Dnssec::Insecure => Dnssec::Insecure,
            querylog::Dnssec::Bogus => Dnssec::Bogus,
            querylog::Dnssec::Unknown => Dnssec::Unknown,
        },
    }
}

/// The query log, newest first
#[utoipa::path(get, path = "/queries", tag = "queries", operation_id = "listQueries",
    params(QueryParams),
    responses((status = 200, body = QueryLogPage),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn list_queries(
    State(app): State<Arc<App>>,
    _: Reader,
    Query(params): Query<QueryParams>,
) -> Result<axum::Json<QueryLogPage>> {
    let names = Directory::load(&app).await?;
    let (filter, before) = parse_filter(&params, |name| names.find(name))?;
    let limit = params.limit.unwrap_or(100).clamp(1, 200);
    let page = app.history.page(filter, before, limit).await?;
    let config = app.config.get().await?;
    let reasons = Reasons::new(&config.config);
    Ok(axum::Json(QueryLogPage {
        next_cursor: page.next.map(cursor_of),
        items: page
            .queries
            .into_iter()
            .map(|q| entry(q, &names, &reasons))
            .collect(),
    }))
}

/// Delete the whole query history and its statistics
#[utoipa::path(delete, path = "/queries", tag = "queries", operation_id = "clearQueries",
    responses((status = 204, description = "Done")))]
pub async fn clear_queries(State(app): State<Arc<App>>, Admin(me): Admin) -> Result<StatusCode> {
    tracing::info!(by = %me.user.name, "deleting the query history");
    app.history.clear().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(f: impl FnOnce(&mut QueryParams)) -> QueryParams {
        let mut p = QueryParams {
            cursor: None,
            limit: None,
            client: None,
            domain: None,
            status: StatusFilter::All,
            qtype: None,
            list: None,
            from: None,
            to: None,
        };
        f(&mut p);
        p
    }

    #[test]
    fn filters_are_typed_before_they_reach_the_store() {
        let nas: IpAddr = "10.0.0.2".parse().unwrap();
        let find = |name: &str| if name == "nas" { vec![nas] } else { vec![] };
        let (f, c) = parse_filter(
            &params(|p| {
                p.client = Some(" NAS ".into());
                p.domain = Some("Example.COM.".into());
                p.qtype = Some("aaaa".into());
                p.cursor = Some(cursor_of(42));
            }),
            find,
        )
        .unwrap();
        assert_eq!(
            (f.clients, f.qtype, c),
            (Some(vec![nas]), Some(28), Some(42))
        );
        assert_eq!(f.domain.as_deref(), Some("example.com"));
        let (f, _) =
            parse_filter(&params(|p| p.client = Some("::ffff:10.0.0.9".into())), find).unwrap();
        assert_eq!(f.clients, Some(vec!["10.0.0.9".parse().unwrap()]));
        // Nobody has this name: no client, not every client.
        let (f, _) = parse_filter(&params(|p| p.client = Some("x".into())), find).unwrap();
        assert_eq!(f.clients, Some(vec![]));
        let (f, _) = parse_filter(&params(|p| p.client = Some(" ".into())), find).unwrap();
        assert_eq!(f, store::QueryFilter::default());
        let (f, _) = parse_filter(
            &params(|p| {
                p.list = Some("Ads".into());
                p.from = Some("2027-01-31T18:00:00Z".into());
                p.to = Some("2027-01-31T20:00:00+02:00".into());
            }),
            find,
        )
        .unwrap();
        assert_eq!((f.list.as_deref(), f.to), (Some("Ads"), f.from));
        assert_eq!(f.from, Some(1_801_418_400_000));
        let bad = params(|p| {
            p.from = Some("yesterday".into());
            p.qtype = Some("' OR 1=1".into());
            p.cursor = Some("-1".into());
            p.domain = Some("x".repeat(256));
        });
        let e = parse_filter(&bad, find).unwrap_err();
        assert_eq!((e.status, e.errors.len()), (400, 4));
    }

    #[test]
    fn reasons_name_lists_and_rules() {
        let text = "schema = 1\n[[dns.lists]]\nname = \"ads\"\ntitle = \"Ad servers\"\n\
                    url = \"https://example.org/a\"\n[[dns.rules]]\nid = 7\nmatch = \"regex\"\n\
                    value = \"^ad\"\n";
        let c = ruddi_common::config::parse(text).unwrap().config;
        let r = Reasons::new(&c);
        let list = r.view(&Reason::from_source(ReasonKind::List, "ads"));
        assert_eq!(list.kind, BlockReasonKind::List);
        assert_eq!(list.list_name.as_deref(), Some("Ad servers"));
        let gone = r.view(&Reason::from_source(ReasonKind::List, "old").via_cname("x.example"));
        assert_eq!(gone.kind, BlockReasonKind::Cname);
        assert_eq!(gone.list_name.as_deref(), Some("old"));
        assert_eq!(gone.cname_target.as_deref(), Some("x.example"));
        let rule = r.view(&Reason::from_source(ReasonKind::Regex, "7"));
        assert_eq!(
            (rule.rule.as_deref(), rule.rule_id.as_deref()),
            (Some("^ad"), Some("7"))
        );
    }

    #[test]
    fn ids_sort_as_text() {
        assert!(cursor_of(9) < cursor_of(10) && cursor_of(u64::MAX).len() == ID_DIGITS);
    }
}
