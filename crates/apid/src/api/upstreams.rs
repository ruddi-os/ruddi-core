//! The DNS servers this device asks.

use std::sync::Arc;

use axum::extract::State;
use ruddi_common::dnsconfig::{
    self, DEFAULT_UPSTREAMS, DnsConfig, Upstream as Address, parse_upstream,
};
use ruddi_common::dnsctl;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Json, same_variants};
use crate::auth::{Admin, Reader};
use crate::config::{Edited, Snapshot, section, set, strings};
use crate::problem::{Invalid, Problem, Result, sentence};
use crate::state::App;

/// fastest: the one with the lowest recent latency first. failover: in the
/// order of the list
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamSelection {
    Fastest,
    Failover,
}

same_variants!(dnsconfig::UpstreamSelection, UpstreamSelection: Fastest Failover);

/// udp: plain DNS, not encrypted. tls: DNS over TLS. https: DNS over HTTPS
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    Udp,
    Tls,
    Https,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamHealth {
    pub healthy: bool,
    /// Smoothed answer time; null before the first answer
    #[schema(required = true)]
    pub latency_ms: Option<u32>,
    /// Since the DNS service started or the server was added
    pub answered: u64,
    pub failed: u64,
    #[schema(required = true)]
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Upstream {
    /// As it is stored, and as `servers` in a change takes it
    #[schema(examples("tls://9.9.9.9#dns.quad9.net"))]
    pub server: String,
    pub protocol: UpstreamProtocol,
    pub ip: String,
    pub port: u16,
    /// What the server's certificate must be valid for; null for udp
    #[schema(required = true)]
    pub tls_name: Option<String>,
    /// Only for https
    #[schema(required = true)]
    pub path: Option<String>,
    /// Null right after a change, and while the DNS service does not answer
    #[schema(required = true)]
    pub status: Option<UpstreamHealth>,
}

/// What a public service leaves out of its answers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ServiceBlocks {
    Nothing,
    /// Known harmful sites
    Malware,
    /// Harmful and adult sites
    Family,
}

/// A public DNS service, ready to use
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub blocks: ServiceBlocks,
    pub servers: Vec<&'static str>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Upstreams {
    pub selection: UpstreamSelection,
    /// Time to wait for any server before a lookup fails
    pub timeout_ms: u32,
    /// The servers are the ones a new device has
    pub is_default: bool,
    pub servers: Vec<Upstream>,
    pub presets: Vec<UpstreamPreset>,
}

/// What is left out stays as it is.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamsChange {
    /// `IP`, `IP:port`, `tls://IP[:port]#name` or
    /// `https://IP[:port]/path#name`
    #[schema(nullable = false, min_items = 1, max_items = 16)]
    pub servers: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub selection: Option<UpstreamSelection>,
    #[schema(nullable = false, minimum = 300, maximum = 10_000)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTest {
    pub server: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamTestResult {
    pub works: bool,
    /// With the time to connect, so more than in daily use
    pub latency_ms: u32,
    #[schema(required = true)]
    pub error: Option<String>,
}

/// A name that exists for as long as DNS does (RFC 6761), to test a server
/// with.
const TEST_NAME: &str = "example.com";

/// Public services, each over TLS and HTTPS, IPv4 first. The first is what a
/// new device has. Addresses as on the providers' own pages on 2026-12-28.
fn presets() -> Vec<UpstreamPreset> {
    use ServiceBlocks::{Family, Malware, Nothing};
    let one = |id, name, blocks, servers: &[&'static str]| UpstreamPreset {
        id,
        name,
        blocks,
        servers: servers.to_vec(),
    };
    vec![
        one("default", "Quad9 + Cloudflare", Malware, DEFAULT_UPSTREAMS),
        one(
            "quad9",
            "Quad9",
            Malware,
            &[
                "tls://9.9.9.9#dns.quad9.net",
                "https://149.112.112.112/dns-query#dns.quad9.net",
                "tls://[2620:fe::fe]#dns.quad9.net",
                "https://[2620:fe::9]/dns-query#dns.quad9.net",
            ],
        ),
        one(
            "cloudflare",
            "Cloudflare",
            Nothing,
            &[
                "tls://1.1.1.1#cloudflare-dns.com",
                "https://1.0.0.1/dns-query#cloudflare-dns.com",
                "tls://[2606:4700:4700::1111]#cloudflare-dns.com",
                "https://[2606:4700:4700::1001]/dns-query#cloudflare-dns.com",
            ],
        ),
        one(
            "cloudflare-family",
            "Cloudflare for Families",
            Family,
            &[
                "tls://1.1.1.3#family.cloudflare-dns.com",
                "https://1.0.0.3/dns-query#family.cloudflare-dns.com",
                "tls://[2606:4700:4700::1113]#family.cloudflare-dns.com",
                "https://[2606:4700:4700::1003]/dns-query#family.cloudflare-dns.com",
            ],
        ),
        one(
            "dns4eu",
            "DNS4EU",
            Malware,
            &[
                "tls://86.54.11.1#protective.joindns4.eu",
                "https://86.54.11.201/dns-query#protective.joindns4.eu",
                "tls://[2a13:1001::86:54:11:1]#protective.joindns4.eu",
                "https://[2a13:1001::86:54:11:201]/dns-query#protective.joindns4.eu",
            ],
        ),
        one(
            "dns4eu-child",
            "DNS4EU child protection",
            Family,
            &[
                "tls://86.54.11.12#child.joindns4.eu",
                "https://86.54.11.212/dns-query#child.joindns4.eu",
                "tls://[2a13:1001::86:54:11:12]#child.joindns4.eu",
                "https://[2a13:1001::86:54:11:212]/dns-query#child.joindns4.eu",
            ],
        ),
        one(
            "dns4eu-unfiltered",
            "DNS4EU unfiltered",
            Nothing,
            &[
                "tls://86.54.11.100#unfiltered.joindns4.eu",
                "https://86.54.11.200/dns-query#unfiltered.joindns4.eu",
                "tls://[2a13:1001::86:54:11:100]#unfiltered.joindns4.eu",
                "https://[2a13:1001::86:54:11:200]/dns-query#unfiltered.joindns4.eu",
            ],
        ),
    ]
}

fn view(server: &str, status: Option<&dnsctl::Status>) -> Option<Upstream> {
    // `sysd` never stores one that does not parse.
    let address = parse_upstream(server).ok()?;
    let (protocol, tls_name, path) = match &address {
        Address::Plain(_) => (UpstreamProtocol::Udp, None, None),
        Address::Tls { name, .. } => (UpstreamProtocol::Tls, Some(name.clone()), None),
        Address::Https { name, path, .. } => (
            UpstreamProtocol::Https,
            Some(name.clone()),
            Some(path.clone()),
        ),
    };
    let same = |other: &str| other == server || parse_upstream(other).is_ok_and(|o| o == address);
    let health = status.and_then(|s| {
        s.upstreams
            .iter()
            .find(|u| u.zone.is_none() && same(&u.upstream))
    });
    Some(Upstream {
        server: server.to_owned(),
        protocol,
        ip: address.addr().ip().to_string(),
        port: address.addr().port(),
        tls_name,
        path,
        status: health.map(|u| UpstreamHealth {
            healthy: u.healthy,
            latency_ms: u.latency_ms,
            answered: u.answered,
            failed: u.failed,
            last_error: u.last_error.clone(),
        }),
    })
}

fn answer(config: &Snapshot, status: Option<&dnsctl::Status>) -> Upstreams {
    let dns = &config.config.dns;
    Upstreams {
        selection: dns.upstream_selection.into(),
        timeout_ms: dns.upstream_timeout_ms,
        is_default: dns.upstreams == DEFAULT_UPSTREAMS,
        servers: dns
            .upstreams
            .iter()
            .filter_map(|s| view(s, status))
            .collect(),
        presets: presets(),
    }
}

async fn now(app: &App) -> Result<Upstreams> {
    let config = app.config.get().await?;
    let status = app
        .dnsd
        .status()
        .await
        .inspect_err(|e| tracing::warn!("no upstream health: {e}"))
        .ok();
    Ok(answer(&config, status.as_ref()))
}

/// The servers from a form, and what is wrong with them.
fn check(errors: &mut Invalid, servers: &[String]) -> Vec<String> {
    let servers: Vec<_> = servers.iter().map(|s| s.trim().to_owned()).collect();
    if servers.is_empty() {
        errors.push("/servers", "Add at least one server.");
    }
    if servers.len() > DnsConfig::MAX_UPSTREAMS {
        let max = DnsConfig::MAX_UPSTREAMS;
        errors.push("/servers", format!("Use at most {max} servers."));
    }
    let mut known: Vec<Address> = Vec::new();
    for (i, s) in servers.iter().enumerate() {
        let at = format!("/servers/{i}");
        match address(s) {
            Err(e) => errors.push(&at, e),
            Ok(a) if known.contains(&a) => errors.push(&at, "This server is in the list already."),
            Ok(a) => known.push(a),
        }
    }
    servers
}

/// Reads the address of a server that is not this device itself.
pub fn address(server: &str) -> std::result::Result<Address, String> {
    let address = parse_upstream(server).map_err(|e| sentence(&e))?;
    let ip = address.addr().ip();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || address.addr().port() == 0 {
        return Err("This is not the address of another server.".into());
    }
    Ok(address)
}

/// The DNS servers this device asks, and how they are doing
#[utoipa::path(get, path = "/upstreams", tag = "upstreams", operation_id = "getUpstreams",
    responses((status = 200, body = Upstreams)))]
pub async fn get_upstreams(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<Upstreams>> {
    Ok(axum::Json(now(&app).await?))
}

/// Choose the DNS servers this device asks
#[utoipa::path(patch, path = "/upstreams", tag = "upstreams", operation_id = "updateUpstreams",
    request_body = UpstreamsChange,
    responses((status = 200, body = Upstreams),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_upstreams(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<UpstreamsChange>,
) -> Result<axum::Json<Upstreams>> {
    let mut errors = Invalid::new();
    let servers = change.servers.map(|s| check(&mut errors, &s));
    let range = DnsConfig::UPSTREAM_TIMEOUT_MS;
    if change.timeout_ms.is_some_and(|t| !range.contains(&t)) {
        errors.push("/timeoutMs", "Use 300 to 10000 milliseconds.");
    }
    errors.finish()?;
    app.config
        .edit(|doc, _| {
            let dns = section(doc, "dns")?;
            if let Some(servers) = &servers {
                set(dns, "upstreams", strings(servers));
            }
            if let Some(ms) = change.timeout_ms {
                set(dns, "upstream_timeout_ms", i64::from(ms));
            }
            if let Some(selection) = change.selection {
                let value = match selection {
                    UpstreamSelection::Fastest => "fastest",
                    UpstreamSelection::Failover => "failover",
                };
                set(dns, "upstream_selection", value);
            }
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(by = %me.user.name, "upstream servers changed");
    Ok(axum::Json(now(&app).await?))
}

/// Ask a server once, saved or not
#[utoipa::path(post, path = "/upstreams/test", tag = "upstreams", operation_id = "testUpstream",
    request_body = UpstreamTest,
    responses((status = 200, body = UpstreamTestResult),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn test_upstream(
    State(app): State<Arc<App>>,
    _: Admin,
    Json(body): Json<UpstreamTest>,
) -> Result<axum::Json<UpstreamTestResult>> {
    let server = address(&body.server).map_err(|e| Invalid::one("/server", e))?;
    // One at a time: this device is no tool to flood others with.
    let _one = app
        .testing
        .try_lock()
        .map_err(|_| Problem::too_many("Another test is running", 2))?;
    let cmd = dnsctl::Command::Lookup {
        name: TEST_NAME.into(),
        qtype: "A".into(),
        via: Some(server.to_string()),
    };
    match app.dnsd.call(cmd).await {
        Ok(dnsctl::Reply::Looked(r)) => {
            let works = !r.answers.is_empty();
            let refused = || format!("The server answered {}.", super::tools::rcode(&r.rcode));
            Ok(axum::Json(UpstreamTestResult {
                works,
                latency_ms: r.latency_ms,
                error: (!works).then(|| {
                    r.ede
                        .as_deref()
                        .filter(|e| !e.is_empty())
                        .map_or_else(refused, sentence)
                }),
            }))
        }
        Ok(other) => Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(e) => Err(e.problem("DNS service")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_encrypted_and_correct() {
        for p in presets() {
            let mut errors = Invalid::new();
            let servers: Vec<_> = p.servers.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(check(&mut errors, &servers), servers);
            assert!(errors.is_empty(), "{}: {errors:?}", p.id);
            for s in &servers {
                assert!(parse_upstream(s).unwrap().is_encrypted(), "{s}");
            }
        }
    }

    #[test]
    fn servers_are_taken_apart() {
        let v = view("https://[2620:fe::9]/dns-query#dns.quad9.net", None).unwrap();
        assert_eq!((v.ip.as_str(), v.port), ("2620:fe::9", 443));
        assert_eq!(v.path.as_deref(), Some("/dns-query"));
        assert_eq!(v.tls_name.as_deref(), Some("dns.quad9.net"));
        let v = view("192.0.2.1", None).unwrap();
        assert_eq!((v.protocol, v.port), (UpstreamProtocol::Udp, 53));
    }

    #[test]
    fn health_belongs_to_the_same_server_however_it_is_written() {
        let status = dnsctl::Status {
            upstreams: ["10.0.0.1:53", "tls://9.9.9.9:853#dns.quad9.net"]
                .iter()
                .zip([Some("lan".to_owned()), None])
                .map(|(s, zone)| dnsctl::UpstreamStatus {
                    upstream: (*s).into(),
                    zone,
                    healthy: true,
                    latency_ms: Some(9),
                    answered: 4,
                    failed: 0,
                    last_error: None,
                })
                .collect(),
            ..dnsctl::Status::default()
        };
        let quad9 = view("tls://9.9.9.9#dns.quad9.net", Some(&status)).unwrap();
        assert_eq!(quad9.status.unwrap().latency_ms, Some(9));
        // The same address, but only for one domain.
        assert!(view("10.0.0.1", Some(&status)).unwrap().status.is_none());
    }

    #[test]
    fn wrong_servers_are_refused_one_by_one() {
        let list = |s: &[&str]| s.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let mut errors = Invalid::new();
        check(
            &mut errors,
            &list(&[" 9.9.9.9 ", "dns.example.org", "9.9.9.9:53", "127.0.0.1"]),
        );
        let p = errors.problem();
        let at: Vec<_> = p.errors.iter().map(|e| e.pointer.as_str()).collect();
        assert_eq!(at, ["/servers/1", "/servers/2", "/servers/3"]);
        let mut errors = Invalid::new();
        check(&mut errors, &[]);
        assert_eq!(errors.problem().errors[0].pointer, "/servers");
    }
}
