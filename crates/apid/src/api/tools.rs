//! Looking names up and explaining why one is blocked.

use std::sync::Arc;

use axum::extract::State;
use ruddi_common::config::is_domain_name;
use ruddi_common::dnsctl;
use ruddi_common::dnspolicy::{DEFAULT_GROUP, qtype_number};
use ruddi_common::querylog::{Reason, ReasonKind};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::queries::{BlockReason, Dnssec, Reasons, qtype_text};
use super::rules::RuleAction;
use super::{Json, Query, lists, upstreams};
use crate::accounts::TokenScope;
use crate::auth::Reader;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum LookupVia {
    Ruddi,
    Upstreams,
    Server,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LookupRequest {
    #[schema(min_length = 1, max_length = 253)]
    pub name: String,
    #[serde(rename = "type", default = "type_a")]
    #[schema(max_length = 16)]
    pub qtype: String,
    /// ruddi: through the filter, as a client in the default group sees it.
    /// upstreams: straight to an upstream, no filtering. server: straight
    /// to the one in `server`.
    pub via: LookupVia,
    /// An upstream as in `GET /upstreams`. Only an admin may name one that
    /// is not in the settings
    #[schema(nullable = false, examples("tls://9.9.9.9#dns.quad9.net"))]
    pub server: Option<String>,
}

fn type_a() -> String {
    "A".into()
}

#[derive(Debug, PartialEq, Serialize, ToSchema)]
pub struct LookupAnswer {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    #[schema(examples("NOERROR", "NXDOMAIN"))]
    pub rcode: String,
    pub answers: Vec<LookupAnswer>,
    pub latency_ms: u32,
    /// Who answered
    pub server: String,
    #[schema(required = true)]
    pub blocked: Option<BlockReason>,
    pub dnssec: Dnssec,
    /// What the server says about the answer (extended DNS error)
    #[schema(required = true)]
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExplainParams {
    #[param(min_length = 1, max_length = 253)]
    pub domain: String,
    /// Group id; defaults to the default group
    pub group: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allowed,
    Blocked,
}

/// allowed: an allow list or rule matches. not_listed: nothing matches.
/// local: this device answers itself. paused: blocking is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerdictWhy {
    Blocked,
    Allowed,
    NotListed,
    Local,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum MatchSource {
    List,
    Rule,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExplainMatch {
    pub source: MatchSource,
    pub id: String,
    /// List name or rule value
    pub name: String,
    pub action: RuleAction,
    /// The line or rule that matched
    pub entry: String,
    pub groups: Vec<String>,
}

/// Every list and rule that matches, for the given group. An allow rule
/// beats everything; an exact or subtree block rule beats allow lists; an
/// allow list beats block lists and regex block rules.
#[derive(Debug, Serialize, ToSchema)]
pub struct Explanation {
    pub domain: String,
    pub verdict: Verdict,
    pub why: VerdictWhy,
    pub matches: Vec<ExplainMatch>,
}

/// The name to look up, without what people paste around it.
fn name_of(pointer: &str, text: &str) -> Result<String> {
    let name = text.trim().trim_end_matches('.').to_ascii_lowercase();
    if is_domain_name(&name) {
        Ok(name)
    } else {
        Err(Invalid::one(
            pointer,
            "Use a domain name such as example.org.",
        ))
    }
}

/// `example.org. 300 IN A 192.0.2.1`, as `dnsd` writes a record.
fn answer(line: &str) -> Option<LookupAnswer> {
    let mut parts = line.splitn(5, ' ');
    let name = parts.next()?;
    let ttl = parts.next()?.parse().ok()?;
    let _class = parts.next()?;
    Some(LookupAnswer {
        name: name.trim_end_matches('.').to_owned(),
        ttl,
        rtype: parts.next()?.to_owned(),
        data: parts.next().unwrap_or("").to_owned(),
    })
}

/// The usual short names; `dnsd` sends the long ones.
pub fn rcode(text: &str) -> String {
    match text {
        "No Error" => "NOERROR",
        "Form Error" => "FORMERR",
        "Server Failure" => "SERVFAIL",
        "Non-Existent Domain" => "NXDOMAIN",
        "Not Implemented" => "NOTIMP",
        "Query Refused" => "REFUSED",
        other => other,
    }
    .to_owned()
}

/// Reads `blocked by list ads`, or `CNAME x.example blocked by rule 7
/// (example)`, the text of a blocked answer.
fn blocked_by(note: &str) -> Option<Reason> {
    let (cname, why) = match note.strip_prefix("CNAME ") {
        Some(rest) => {
            let (target, why) = rest.split_once(' ')?;
            (Some(target), why)
        }
        None => (None, note),
    };
    let why = why.strip_prefix("blocked by ")?;
    let first = |s: &str| s.split(' ').next().unwrap_or(s).to_owned();
    let reason = if let Some(list) = why.strip_prefix("list ") {
        Reason::from_source(ReasonKind::List, list)
    } else if let Some(rule) = why.strip_prefix("regex rule ") {
        Reason::from_source(ReasonKind::Regex, first(rule))
    } else {
        Reason::from_source(ReasonKind::Rule, first(why.strip_prefix("rule ")?))
    };
    Some(match cname {
        Some(target) => reason.via_cname(target),
        None => reason,
    })
}

/// Look a name up
#[utoipa::path(post, path = "/tools/lookup", tag = "tools", operation_id = "lookup",
    request_body = LookupRequest,
    responses((status = 200, body = LookupResult),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn lookup(
    State(app): State<Arc<App>>,
    Reader(me): Reader,
    Json(body): Json<LookupRequest>,
) -> Result<axum::Json<LookupResult>> {
    let name = name_of("/name", &body.name)?;
    let qtype = qtype_number(&body.qtype)
        .map(qtype_text)
        .ok_or_else(|| Invalid::one("/type", "Use a record type such as A, AAAA or MX."))?;
    let via = match body.via {
        LookupVia::Ruddi => None,
        LookupVia::Upstreams => {
            let status = app
                .dnsd
                .status()
                .await
                .map_err(|e| e.problem("DNS service"))?;
            let best = status
                .upstreams
                .into_iter()
                .filter(|u| u.zone.is_none())
                .min_by_key(|u| (!u.healthy, u.latency_ms.unwrap_or(u32::MAX)))
                .ok_or_else(|| Problem::conflict("There are no upstream servers"))?;
            Some(best.upstream)
        }
        LookupVia::Server => {
            let server = upstreams::address(body.server.as_deref().unwrap_or(""))
                .map_err(|e| Invalid::one("/server", e))?;
            let known = app.config.get().await?.config.dns.upstream_list();
            if !known.contains(&server) && !me.may(TokenScope::Admin) {
                return Err(Problem::forbidden(
                    "Only an admin can ask a server that is not in the settings",
                ));
            }
            Some(server.to_string())
        }
    };
    // One at a time: this device is no tool to flood others with.
    let _one = match body.via {
        LookupVia::Server => Some(app.testing.lock().await),
        _ => None,
    };
    let wants_soa = qtype == "SOA";
    let cmd = dnsctl::Command::Lookup { name, qtype, via };
    let r = match app.dnsd.call(cmd).await {
        Ok(dnsctl::Reply::Looked(r)) => r,
        Ok(other) => return Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(e) => return Err(e.problem("DNS service")),
    };
    let config = app.config.get().await?;
    let blocked = r.ede.as_deref().and_then(blocked_by);
    Ok(axum::Json(LookupResult {
        rcode: rcode(&r.rcode),
        // `dnsd` adds the zone's SOA to an empty answer.
        answers: r
            .answers
            .iter()
            .filter_map(|l| answer(l))
            .filter(|a| wants_soa || a.rtype != "SOA")
            .collect(),
        latency_ms: r.latency_ms,
        server: if r.via == "pipeline" {
            "RuDDI OS".into()
        } else {
            r.via
        },
        blocked: blocked.map(|b| Reasons::new(&config.config).view(&b)),
        dnssec: Dnssec::Unknown,
        note: r.ede,
    }))
}

/// Why is a name blocked, or not?
#[utoipa::path(get, path = "/tools/explain", tag = "tools", operation_id = "explainDomain",
    params(ExplainParams),
    responses((status = 200, body = Explanation),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn explain_domain(
    State(app): State<Arc<App>>,
    _: Reader,
    Query(params): Query<ExplainParams>,
) -> Result<axum::Json<Explanation>> {
    let name = name_of("/domain", &params.domain)?;
    let config = app.config.get().await?;
    let dns = &config.config.dns;
    let group = params.group.filter(|g| g != DEFAULT_GROUP);
    if let Some(id) = &group
        && !dns.groups.iter().any(|g| g.id == *id)
    {
        return Err(Invalid::one("/group", "There is no such group."));
    }
    let cmd = dnsctl::Command::Explain {
        name,
        group: Some(group.unwrap_or_else(|| DEFAULT_GROUP.into())),
        client: None,
    };
    let e = match app.dnsd.call(cmd).await {
        Ok(dnsctl::Reply::Explained(e)) => e,
        Ok(other) => return Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(e) => return Err(e.problem("DNS service")),
    };
    let why = match e.verdict.as_str() {
        "blocked" => VerdictWhy::Blocked,
        "allowed" => VerdictWhy::Allowed,
        "local" => VerdictWhy::Local,
        "paused" => VerdictWhy::Paused,
        _ => VerdictWhy::NotListed,
    };
    let matches = e.matches.into_iter().filter(|m| m.applies).map(|m| {
        let (source, id, name) = if let Some(rule) = m.rule_id {
            (MatchSource::Rule, rule.to_string(), m.pattern.clone())
        } else {
            let id = m.list.unwrap_or_default();
            let list = dns.lists.iter().find(|l| l.name == id);
            let name = list.map_or(id.as_str(), lists::title).to_owned();
            (MatchSource::List, id, name)
        };
        ExplainMatch {
            source,
            id,
            name,
            action: if m.action == "allow" {
                RuleAction::Allow
            } else {
                RuleAction::Block
            },
            entry: m.pattern,
            groups: m.groups,
        }
    });
    Ok(axum::Json(Explanation {
        domain: e.name,
        verdict: if why == VerdictWhy::Blocked {
            Verdict::Blocked
        } else {
            Verdict::Allowed
        },
        why,
        matches: matches.collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_taken_apart() {
        let a = answer("example.org. 300 IN TXT \"a b\" \"c\"").unwrap();
        assert_eq!((a.name.as_str(), a.ttl), ("example.org", 300));
        assert_eq!(
            (a.rtype.as_str(), a.data.as_str()),
            ("TXT", "\"a b\" \"c\"")
        );
        assert_eq!(answer("nonsense"), None);
    }

    #[test]
    fn blocked_answers_say_why() {
        let r = |s| blocked_by(s);
        assert_eq!(
            r("blocked by list ads"),
            Some(Reason::from_source(ReasonKind::List, "ads"))
        );
        assert_eq!(
            r("CNAME t.example blocked by regex rule 7 (^t (x))"),
            Some(Reason::from_source(ReasonKind::Regex, "7").via_cname("t.example"))
        );
        assert_eq!(
            r("blocked by rule 12 (example.org)"),
            Some(Reason::from_source(ReasonKind::Rule, "12"))
        );
        assert_eq!(r("no upstream answered"), None);
        assert_eq!(r("blocked by the weather"), None);
    }
}
