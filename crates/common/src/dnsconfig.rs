//! The `[dns]` section of `config.toml`: settings of `ruddi-dnsd` and of
//! the list updater (`ruddi-listc update`). Parsed values (addresses,
//! prefixes, records) are checked here so `sysd` refuses a bad config
//! before `dnsd` ever sees it.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config::is_domain_name;
use crate::dnspolicy::{self, ClientEntry, ConditionalForwarder, Group, Rule};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct DnsConfig {
    /// Addresses to bind when systemd does not pass sockets in.
    pub listen: Vec<SocketAddr>,
    /// Upstream resolvers: plain DNS (`9.9.9.9`, `9.9.9.9:53`,
    /// `[2620:fe::fe]:53`) or DNS over TLS (`tls://9.9.9.9#dns.quad9.net`).
    /// Left out of `config.toml`, it is [`DEFAULT_UPSTREAMS`]; an empty
    /// list means only local names are answered.
    pub upstreams: Vec<String>,
    /// Time to wait for any upstream before answering SERVFAIL.
    pub upstream_timeout_ms: u32,
    /// Clients allowed to query, as prefixes. Everything else is REFUSED,
    /// so the device can never become an open resolver.
    pub allow_clients: Vec<String>,
    /// Clients in the networks of the device's own interfaces may query
    /// too, for example from the home's public IPv6 prefix. Only networks
    /// of at least /16 (IPv4) or /48 (IPv6) count.
    pub allow_local_networks: bool,
    /// Upper bound on cached answers (0 turns the cache off).
    pub cache_entries: u32,
    /// Seconds an answer is kept at least, even when its TTL is shorter
    /// (0: as long as the TTL says). Devices are given the longer TTL too.
    pub cache_min_ttl: u32,
    /// Seconds an answer is kept at most, whatever its TTL says.
    pub cache_max_ttl: u32,
    /// Seconds a "no such name" or "no such record" answer is kept at most
    /// (RFC 2308; 0: not kept).
    pub cache_max_negative_ttl: u32,
    /// Domains (and their subdomains) whose answers are never cached: every
    /// question goes to the upstreams, and no old answer stands in.
    pub cache_exclude: Vec<String>,
    /// What a blocked name gets.
    pub response_mode: ResponseMode,
    /// TTL of blocked answers, short so unblocking works at once.
    pub block_ttl: u32,
    /// Check every CNAME target in an answer against the lists.
    pub cname_inspection: bool,
    /// Drop private addresses in answers for public names.
    pub rebinding_protection: bool,
    /// Domains (and their subdomains) allowed to answer private addresses.
    pub rebinding_allow: Vec<String>,
    /// Master switch for the special domains in `special`: off turns all
    /// of them off. Names that never exist (`localhost`, `invalid`, `test`,
    /// `local`, `onion`, `alt`) are always answered locally.
    pub special_domains: bool,
    /// One switch per special domain (plan 5.1 step 3).
    pub special: SpecialDomains,
    /// Queries per minute per client (0 = no limit). Over the limit the
    /// client gets REFUSED.
    pub rate_limit_per_minute: u32,
    /// Local domain; names under it are answered from `records` only.
    pub local_domain: String,
    /// TTL of local records and of the device's own name.
    pub local_ttl: u32,
    /// For `response_mode = "ip"`: at most one IPv4 and one IPv6 address
    /// that blocked names resolve to (for example a local block page).
    pub response_ip: Vec<String>,
    /// `fastest`: ask the upstream with the lowest recent latency first;
    /// `failover`: ask them in the order given.
    pub upstream_selection: UpstreamSelection,
    /// Answer from expired cache entries when no upstream answers
    /// (RFC 8767).
    pub serve_stale: bool,
    /// How long after it expired an answer may still stand in, in seconds.
    pub serve_stale_max_seconds: u32,
    /// Refresh popular cache entries shortly before they expire.
    pub prefetch: bool,
    /// Save the cache to `/data/state` on a clean stop and load it at
    /// start; `auto` is off on the lite profile.
    pub cache_snapshot: Toggle,
    /// Forwarding routers whose EDNS Client Subnet and MAC options name the
    /// real client (plan 5.1 step 2). Options from anyone else are ignored,
    /// so no device can claim another one's policy.
    pub trusted_routers: Vec<String>,
    pub lists: Vec<ListSubscription>,
    pub records: Vec<LocalRecord>,
    pub groups: Vec<Group>,
    pub clients: Vec<ClientEntry>,
    pub rules: Vec<Rule>,
    pub forwarders: Vec<ConditionalForwarder>,
    /// What the query history keeps.
    pub history: crate::historyconfig::HistoryConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 53),
            ],
            upstreams: DEFAULT_UPSTREAMS.iter().map(|s| (*s).into()).collect(),
            upstream_timeout_ms: 1800,
            allow_clients: DEFAULT_ALLOW_CLIENTS.iter().map(|s| (*s).into()).collect(),
            allow_local_networks: true,
            cache_entries: 10_000,
            cache_min_ttl: 0,
            cache_max_ttl: 86_400,
            cache_max_negative_ttl: 3_600,
            cache_exclude: Vec::new(),
            response_mode: ResponseMode::Null,
            block_ttl: 2,
            cname_inspection: true,
            rebinding_protection: true,
            rebinding_allow: Vec::new(),
            special_domains: true,
            special: SpecialDomains::default(),
            rate_limit_per_minute: 1000,
            local_domain: "home.arpa".into(),
            local_ttl: 60,
            response_ip: Vec::new(),
            upstream_selection: UpstreamSelection::Fastest,
            serve_stale: true,
            serve_stale_max_seconds: 86_400,
            prefetch: true,
            cache_snapshot: Toggle::Auto,
            trusted_routers: Vec::new(),
            lists: Vec::new(),
            records: Vec::new(),
            groups: Vec::new(),
            clients: Vec::new(),
            rules: Vec::new(),
            forwarders: Vec::new(),
            history: crate::historyconfig::HistoryConfig::default(),
        }
    }
}

/// Upstreams until the owner picks others: two independent providers, so
/// one that stops serving a country (Quad9 refuses all of France since
/// 2026-11-24) or goes down leaves the other. Quad9 (non-profit, blocks
/// malware, validates DNSSEC, no EDNS Client Subnet) and Cloudflare's
/// malware-blocking service (1.1.1.1 for Families), so both filter the
/// same kind of thing.
///
/// Encrypted only (plan: plain DNS only when the owner chooses it), and
/// both DNS over TLS and DNS over HTTPS, so a network that blocks port 853
/// still works over 443. Interleaved by provider and transport, IPv4
/// first, so the second attempt already goes to the other provider over
/// the other transport, and a network without IPv6 answers at once. The
/// addresses are given, so no lookup is needed to reach them. Fixed
/// servers rather than the DHCP-provided ones, because those often lead
/// back to this device (a router that forwards to it) and make a loop.
pub const DEFAULT_UPSTREAMS: &[&str] = &[
    "tls://9.9.9.9#dns.quad9.net",
    "https://1.1.1.2/dns-query#security.cloudflare-dns.com",
    "https://149.112.112.112/dns-query#dns.quad9.net",
    "tls://1.0.0.2#security.cloudflare-dns.com",
    "tls://[2620:fe::fe]#dns.quad9.net",
    "https://[2606:4700:4700::1112]/dns-query#security.cloudflare-dns.com",
    "https://[2620:fe::9]/dns-query#dns.quad9.net",
    "tls://[2606:4700:4700::1002]#security.cloudflare-dns.com",
];

/// Private, loopback, link-local and shared (CGNAT) ranges.
pub const DEFAULT_ALLOW_CLIENTS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

impl DnsConfig {
    pub const UPSTREAM_TIMEOUT_MS: std::ops::RangeInclusive<u32> = 300..=10_000;
    pub const MAX_UPSTREAMS: usize = 16;
    pub const MAX_CACHE_ENTRIES: u32 = 1_000_000;
    /// `cache_min_ttl`: up to an hour, so a moved service is found again.
    pub const CACHE_MIN_TTL: std::ops::RangeInclusive<u32> = 0..=3_600;
    /// `cache_max_ttl`: a minute to a week.
    pub const CACHE_MAX_TTL: std::ops::RangeInclusive<u32> = 60..=604_800;
    /// `cache_max_negative_ttl`: up to a day.
    pub const CACHE_MAX_NEGATIVE_TTL: std::ops::RangeInclusive<u32> = 0..=86_400;
    /// `serve_stale_max_seconds`: a minute to a week (RFC 8767 suggests one
    /// to three days).
    pub const SERVE_STALE_MAX: std::ops::RangeInclusive<u32> = 60..=604_800;
    pub const MAX_CACHE_EXCLUDE: usize = 256;
    pub const MAX_LISTS: usize = 256;
    pub const MAX_RECORDS: usize = 4096;

    /// Parsed upstreams (invalid entries skipped; `validate` reports
    /// them).
    pub fn upstream_list(&self) -> Vec<Upstream> {
        self.upstreams
            .iter()
            .filter_map(|u| parse_upstream(u).ok())
            .collect()
    }

    /// Parsed client prefixes (invalid entries skipped).
    pub fn allow_prefixes(&self) -> Vec<Prefix> {
        self.allow_clients
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect()
    }

    /// The local domain in canonical form (lowercase, no trailing dot).
    pub fn local_domain(&self) -> String {
        canonical_name(&self.local_domain)
    }

    /// Parsed trusted routers (invalid entries skipped).
    pub fn trusted_router_prefixes(&self) -> Vec<Prefix> {
        self.trusted_routers
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect()
    }

    /// The addresses for `response_mode = "ip"`; unspecified when not set.
    pub fn response_addrs(&self) -> (Ipv4Addr, Ipv6Addr) {
        let mut v4 = Ipv4Addr::UNSPECIFIED;
        let mut v6 = Ipv6Addr::UNSPECIFIED;
        for a in self
            .response_ip
            .iter()
            .filter_map(|a| a.parse::<IpAddr>().ok())
        {
            match a {
                IpAddr::V4(a) => v4 = a,
                IpAddr::V6(a) => v6 = a,
            }
        }
        (v4, v6)
    }
}

/// Names answered here so devices keep using this resolver and its
/// filtering instead of quietly switching to another one. Each is on by
/// default; `DnsConfig::special_domains = false` turns all of them off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct SpecialDomains {
    /// `use-application-dns.net` gets NXDOMAIN, so Firefox does not turn
    /// on its own DNS over HTTPS.
    pub doh_canary: bool,
    /// `mask.icloud.com` and `mask-h2.icloud.com` get NXDOMAIN, so Apple
    /// devices tell their user that iCloud Private Relay is off on this
    /// network instead of sending names around the filter. Off lets
    /// Private Relay work.
    pub private_relay: bool,
    /// `resolver.arpa` (RFC 9462, discovery of designated resolvers) is
    /// answered here with no data, so devices are not pointed to another
    /// encrypted resolver.
    pub resolver_arpa: bool,
}

impl Default for SpecialDomains {
    fn default() -> Self {
        Self {
            doh_canary: true,
            private_relay: true,
            resolver_arpa: true,
        }
    }
}

impl SpecialDomains {
    pub const NONE: Self = Self {
        doh_canary: false,
        private_relay: false,
        resolver_arpa: false,
    };
}

impl DnsConfig {
    /// The special domains in force: `special`, unless the master switch
    /// is off.
    pub fn special_in_force(&self) -> SpecialDomains {
        if self.special_domains {
            self.special
        } else {
            SpecialDomains::NONE
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpstreamSelection {
    #[default]
    Fastest,
    Failover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Toggle {
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// `0.0.0.0` for A, `::` for AAAA, no data for other types.
    #[default]
    Null,
    Nxdomain,
    Nodata,
    Refused,
    /// The addresses in `response_ip` (no data for the family without one).
    Ip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionKind {
    #[default]
    Block,
    Allow,
}

/// A list downloaded by `ruddi-listc update`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct ListSubscription {
    /// Short unique name, shown as the block reason.
    pub name: String,
    pub url: String,
    pub kind: SubscriptionKind,
    pub enabled: bool,
    /// Shown in the UI; free text.
    pub title: String,
    /// Groups the list applies to.
    pub groups: Vec<String>,
}

impl Default for ListSubscription {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            kind: SubscriptionKind::Block,
            enabled: true,
            title: String::new(),
            groups: vec![dnspolicy::DEFAULT_GROUP.into()],
        }
    }
}

/// A record of the local zone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct LocalRecord {
    /// `nas` (under the local domain) or a full name `nas.home.arpa`.
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    /// `A` address, `AAAA` address, `CNAME`/`PTR` target name,
    /// `MX` "preference host", `SRV` "priority weight port target",
    /// `TXT` text.
    pub value: String,
    /// 0 = `local_ttl`.
    pub ttl: u32,
    pub comment: String,
}

/// A local record after parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ptr(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Txt(String),
}

impl LocalRecord {
    /// The owner name in canonical form, with relative names placed
    /// under `local_domain`.
    pub fn owner(&self, local_domain: &str) -> String {
        qualify(&self.name, local_domain)
    }

    pub fn data(&self, local_domain: &str) -> Result<RecordData, String> {
        let v = self.value.trim();
        let name = |s: &str| -> Result<String, String> {
            if is_domain_name(s) {
                Ok(qualify(s, local_domain))
            } else {
                Err(format!("{s:?} is not a domain name"))
            }
        };
        match self.rtype.to_ascii_uppercase().as_str() {
            "A" => v
                .parse()
                .map(RecordData::A)
                .map_err(|_| format!("{v:?} is not an IPv4 address")),
            "AAAA" => v
                .parse()
                .map(RecordData::Aaaa)
                .map_err(|_| format!("{v:?} is not an IPv6 address")),
            "CNAME" => name(v).map(RecordData::Cname),
            "PTR" => name(v).map(RecordData::Ptr),
            "MX" => {
                let mut it = v.split_whitespace();
                let (Some(p), Some(h), None) = (it.next(), it.next(), it.next()) else {
                    return Err("MX needs \"preference host\"".into());
                };
                Ok(RecordData::Mx {
                    preference: p.parse().map_err(|_| "bad MX preference".to_string())?,
                    exchange: name(h)?,
                })
            }
            "SRV" => {
                let mut it = v.split_whitespace();
                let (Some(p), Some(w), Some(port), Some(t), None) =
                    (it.next(), it.next(), it.next(), it.next(), it.next())
                else {
                    return Err("SRV needs \"priority weight port target\"".into());
                };
                Ok(RecordData::Srv {
                    priority: p.parse().map_err(|_| "bad SRV priority".to_string())?,
                    weight: w.parse().map_err(|_| "bad SRV weight".to_string())?,
                    port: port.parse().map_err(|_| "bad SRV port".to_string())?,
                    target: name(t)?,
                })
            }
            "TXT" => {
                if v.len() > 1024 || v.chars().any(char::is_control) {
                    Err("TXT must be at most 1024 characters without control characters".into())
                } else {
                    Ok(RecordData::Txt(self.value.clone()))
                }
            }
            other => Err(format!(
                "type {other:?} is not supported (A, AAAA, CNAME, MX, PTR, SRV, TXT)"
            )),
        }
    }
}

/// Lowercase, no trailing dot. The root is the empty string.
pub fn canonical_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A name without a dot is relative to `local_domain`.
pub fn qualify(name: &str, local_domain: &str) -> String {
    let n = canonical_name(name);
    if n.contains('.') || local_domain.is_empty() {
        n
    } else {
        format!("{n}.{}", canonical_name(local_domain))
    }
}

/// Special-use domains that never go to any DNS server, so they can be
/// neither a forwarder zone nor the local domain: `localhost` (RFC 6761),
/// `invalid` (RFC 6761), `onion` (RFC 7686) and `alt` (RFC 9476).
pub const NEVER_FORWARDED: &[&str] = &["localhost", "invalid", "onion", "alt"];

/// Special-use domains that get "no such name" unless the local domain or
/// a forwarder zone covers them: `local` (mDNS, RFC 6762; also the domain
/// of many company networks) and `test` (RFC 6761).
pub const LOCAL_UNLESS_CONFIGURED: &[&str] = &["local", "test"];

/// `name` (canonical) is in one of [`NEVER_FORWARDED`].
pub fn is_never_forwarded(name: &str) -> bool {
    NEVER_FORWARDED.iter().any(|z| in_zone(name, z))
}

/// `true` when `name` equals `zone` or lies below it (both canonical).
pub fn in_zone(name: &str, zone: &str) -> bool {
    zone.is_empty()
        || name == zone
        || (name.len() > zone.len()
            && name.ends_with(zone)
            && name.as_bytes().get(name.len() - zone.len() - 1) == Some(&b'.'))
}

/// One upstream resolver from `dns.upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Upstream {
    /// Plain DNS over UDP, TCP when the answer is truncated:
    /// `9.9.9.9`, `9.9.9.9:53`, `[2620:fe::fe]:53`.
    Plain(SocketAddr),
    /// DNS over TLS (RFC 7858): `tls://9.9.9.9#dns.quad9.net`, port 853
    /// unless given. The address is used as is (no lookup, so it works
    /// before any name resolves); the name after `#` is what the server's
    /// certificate must be valid for.
    Tls { addr: SocketAddr, name: String },
    /// DNS over HTTPS (RFC 8484, HTTP/2):
    /// `https://9.9.9.9/dns-query#dns.quad9.net`, port 443 unless given.
    /// The URL that is asked is `https://<name>[:port]<path>`, at `addr`.
    Https {
        addr: SocketAddr,
        name: String,
        path: String,
    },
}

impl Upstream {
    pub const DOT_PORT: u16 = 853;
    pub const DOH_PORT: u16 = 443;
    pub const DOH_PATH: &str = "/dns-query";

    pub fn addr(&self) -> SocketAddr {
        match self {
            Self::Plain(a) | Self::Tls { addr: a, .. } | Self::Https { addr: a, .. } => *a,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(a) => write!(f, "{a}"),
            Self::Tls { addr, name } => write!(f, "tls://{addr}#{name}"),
            Self::Https { addr, name, path } => write!(f, "https://{addr}{path}#{name}"),
        }
    }
}

/// Parses one `dns.upstreams` entry.
pub fn parse_upstream(s: &str) -> Result<Upstream, String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("tls://") {
        let (host, name) = split_name(s, rest, "tls://9.9.9.9#dns.quad9.net")?;
        let addr = parse_addr(host, Upstream::DOT_PORT)
            .map_err(|_| format!("{s:?}: {host:?} is not an IP address or address:port"))?;
        return Ok(Upstream::Tls { addr, name });
    }
    if let Some(rest) = s.strip_prefix("https://") {
        let (url, name) = split_name(s, rest, "https://9.9.9.9/dns-query#dns.quad9.net")?;
        let (host, path) = match url.find('/') {
            Some(i) => url.split_at(i),
            None => (url, Upstream::DOH_PATH),
        };
        let addr = parse_addr(host, Upstream::DOH_PORT)
            .map_err(|_| format!("{s:?}: {host:?} is not an IP address or address:port"))?;
        if path.len() > 256
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~/%!$&'()*+,;=:@".contains(&b))
        {
            return Err(format!("{s:?}: {path:?} is not a valid URL path"));
        }
        return Ok(Upstream::Https {
            addr,
            name,
            path: path.to_string(),
        });
    }
    if s.contains("://") {
        return Err(format!(
            "{s:?}: use an IP address (plain DNS), tls://address#name (DNS over TLS) \
             or https://address/path#name (DNS over HTTPS)"
        ));
    }
    parse_addr(s, 53)
        .map(Upstream::Plain)
        .map_err(|_| format!("{s:?} is not an IP address or address:port"))
}

/// Splits `rest` at '#' into the address part and the TLS server name.
fn split_name<'a>(s: &str, rest: &'a str, example: &str) -> Result<(&'a str, String), String> {
    let Some((host, name)) = rest.split_once('#') else {
        return Err(format!(
            "{s:?} needs the server's TLS name after '#', e.g. {example}"
        ));
    };
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if !(is_domain_name(&name) && name.contains('.')) && name.parse::<IpAddr>().is_err() {
        return Err(format!("{s:?}: {name:?} is not a valid TLS server name"));
    }
    Ok((host, name))
}

/// `1.2.3.4`, `1.2.3.4:53`, `2620:fe::fe`, `[2620:fe::fe]:53`.
fn parse_addr(s: &str, default_port: u16) -> Result<SocketAddr, ()> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<Ipv6Addr>()
    {
        return Ok(SocketAddr::new(IpAddr::V6(ip), default_port));
    }
    s.parse::<SocketAddr>().map_err(|_| ())
}

/// The networks of the device's own interfaces (address, prefix length)
/// that count for `dns.allow_local_networks`: at least /16 for IPv4 and /48
/// for IPv6, so a wrong netmask never opens a large part of the internet,
/// and never loopback or the unspecified address. Host bits cleared,
/// sorted, without repeats.
pub fn local_networks(nets: &[(IpAddr, u8)]) -> Vec<Prefix> {
    let mut out: Vec<Prefix> = nets
        .iter()
        .filter(|(a, len)| {
            !a.is_loopback() && !a.is_unspecified() && *len >= if a.is_ipv4() { 16 } else { 48 }
        })
        .filter_map(|(a, len)| Prefix::new(*a, *len).map(|p| p.network()))
        .collect();
    out.sort_by_key(|p| (p.addr, p.len));
    out.dedup();
    out
}

/// An IP prefix such as `192.168.0.0/16`. A bare address is a host prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    /// `addr/len`; `None` when `len` is too long for the family.
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (len <= max).then_some(Self { addr, len })
    }

    /// A single address (`/32` or `/128`).
    pub fn is_host(&self) -> bool {
        self.len == if self.addr.is_ipv4() { 32 } else { 128 }
    }

    /// The length counted as if IPv4 were mapped into IPv6.
    pub fn len_as_v6(&self) -> u8 {
        if self.addr.is_ipv4() {
            self.len.saturating_add(96)
        } else {
            self.len
        }
    }

    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix with host bits cleared.
    pub fn network(&self) -> Prefix {
        let addr = match self.addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
            }
        };
        Prefix {
            addr,
            len: self.len,
        }
    }

    /// Whether every address of `other` is in this prefix.
    pub fn covers(&self, other: &Prefix) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4()
            && self.len <= other.len
            && self.contains(other.addr)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                u32::from(net) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .trim()
            .parse()
            .map_err(|_| format!("{a:?} is not an IP address"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match l {
            None => max,
            Some(l) => l
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|l| *l <= max)
                .ok_or_else(|| format!("{l:?} is not a prefix length (0-{max})"))?,
        };
        Ok(Self { addr, len })
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) as IPv4.
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn is_list_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

/// Checks the `[dns]` section; problems are reported through `bad`.
pub fn validate(d: &DnsConfig, bad: &mut impl FnMut(&str, String)) {
    crate::historyconfig::validate(&d.history, bad);
    if d.listen.is_empty() || d.listen.len() > 8 {
        bad("dns.listen", "must list 1 to 8 addresses".into());
    }
    if d.upstreams.len() > DnsConfig::MAX_UPSTREAMS {
        bad(
            "dns.upstreams",
            format!("at most {} upstreams", DnsConfig::MAX_UPSTREAMS),
        );
    }
    for (i, u) in d.upstreams.iter().enumerate() {
        match parse_upstream(u) {
            Ok(a) if a.addr().ip().is_unspecified() || a.addr().port() == 0 => bad(
                &format!("dns.upstreams[{i}]"),
                format!("{u:?} cannot be an upstream"),
            ),
            Ok(_) => {}
            Err(m) => bad(&format!("dns.upstreams[{i}]"), m),
        }
    }
    if !DnsConfig::UPSTREAM_TIMEOUT_MS.contains(&d.upstream_timeout_ms) {
        bad("dns.upstream_timeout_ms", "must be 300-10000".into());
    }
    if d.allow_clients.len() > 64 {
        bad("dns.allow_clients", "at most 64 prefixes".into());
    }
    for (i, p) in d.allow_clients.iter().enumerate() {
        if let Err(m) = p.parse::<Prefix>() {
            bad(&format!("dns.allow_clients[{i}]"), m);
        }
    }
    if d.cache_entries > DnsConfig::MAX_CACHE_ENTRIES {
        bad(
            "dns.cache_entries",
            format!("at most {}", DnsConfig::MAX_CACHE_ENTRIES),
        );
    }
    for (key, value, range) in [
        (
            "dns.cache_min_ttl",
            d.cache_min_ttl,
            DnsConfig::CACHE_MIN_TTL,
        ),
        (
            "dns.cache_max_ttl",
            d.cache_max_ttl,
            DnsConfig::CACHE_MAX_TTL,
        ),
        (
            "dns.cache_max_negative_ttl",
            d.cache_max_negative_ttl,
            DnsConfig::CACHE_MAX_NEGATIVE_TTL,
        ),
        (
            "dns.serve_stale_max_seconds",
            d.serve_stale_max_seconds,
            DnsConfig::SERVE_STALE_MAX,
        ),
    ] {
        if !range.contains(&value) {
            bad(key, format!("must be {}-{}", range.start(), range.end()));
        }
    }
    if d.cache_min_ttl > d.cache_max_ttl {
        bad(
            "dns.cache_min_ttl",
            "must not be more than dns.cache_max_ttl".into(),
        );
    }
    if d.cache_exclude.len() > DnsConfig::MAX_CACHE_EXCLUDE {
        bad(
            "dns.cache_exclude",
            format!("at most {} domains", DnsConfig::MAX_CACHE_EXCLUDE),
        );
    }
    for (i, n) in d.cache_exclude.iter().enumerate() {
        if !is_domain_name(n) {
            bad(
                &format!("dns.cache_exclude[{i}]"),
                format!("{n:?} is not a domain name"),
            );
        }
    }
    if d.block_ttl > 86_400 {
        bad("dns.block_ttl", "at most 86400".into());
    }
    if d.local_ttl > 86_400 {
        bad("dns.local_ttl", "at most 86400".into());
    }
    if d.rebinding_allow.len() > 256 {
        bad("dns.rebinding_allow", "at most 256 domains".into());
    }
    for (i, n) in d.rebinding_allow.iter().enumerate() {
        if !is_domain_name(n) {
            bad(
                &format!("dns.rebinding_allow[{i}]"),
                format!("{n:?} is not a domain name"),
            );
        }
    }
    if !is_domain_name(&d.local_domain) {
        bad(
            "dns.local_domain",
            format!("{:?} is not a domain name", d.local_domain),
        );
    } else if is_never_forwarded(&canonical_name(&d.local_domain)) {
        bad(
            "dns.local_domain",
            format!(
                "{:?} is a special-use name that devices never ask DNS for",
                d.local_domain
            ),
        );
    }
    let mut v4 = 0;
    let mut v6 = 0;
    for (i, a) in d.response_ip.iter().enumerate() {
        match a.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => v4 += 1,
            Ok(IpAddr::V6(_)) => v6 += 1,
            Err(_) => bad(
                &format!("dns.response_ip[{i}]"),
                format!("{a:?} is not an IP address"),
            ),
        }
    }
    if v4 > 1 || v6 > 1 {
        bad(
            "dns.response_ip",
            "at most one IPv4 and one IPv6 address".into(),
        );
    }
    let uses_ip = d.response_mode == ResponseMode::Ip
        || d.groups
            .iter()
            .any(|g| g.response_mode == Some(ResponseMode::Ip));
    if uses_ip && v4 + v6 == 0 {
        bad(
            "dns.response_ip",
            "response mode \"ip\" needs at least one address here".into(),
        );
    }
    if d.trusted_routers.len() > 16 {
        bad("dns.trusted_routers", "at most 16 prefixes".into());
    }
    for (i, p) in d.trusted_routers.iter().enumerate() {
        if let Err(m) = p.parse::<Prefix>() {
            bad(&format!("dns.trusted_routers[{i}]"), m);
        }
    }
    let groups = dnspolicy::validate(&d.groups, &d.clients, &d.rules, &d.forwarders, bad);

    if d.lists.len() > DnsConfig::MAX_LISTS {
        bad(
            "dns.lists",
            format!("at most {} lists", DnsConfig::MAX_LISTS),
        );
    }
    let mut names = std::collections::HashSet::new();
    for (i, l) in d.lists.iter().enumerate() {
        if !is_list_name(&l.name) {
            bad(
                &format!("dns.lists[{i}].name"),
                "1-64 characters of a-z, 0-9, '-', '_' and '.'".into(),
            );
        } else if !names.insert(l.name.as_str()) {
            bad(
                &format!("dns.lists[{i}].name"),
                format!("{:?} is used twice", l.name),
            );
        }
        let url_ok = (l.url.starts_with("http://") || l.url.starts_with("https://"))
            && l.url.len() <= 2048
            && !l.url.bytes().any(|b| b.is_ascii_control() || b == b' ')
            && !l
                .url
                .split_once("://")
                .is_some_and(|(_, rest)| rest.split('/').next().is_some_and(|h| h.contains('@')));
        if !url_ok {
            bad(
                &format!("dns.lists[{i}].url"),
                "must be an http:// or https:// URL without spaces or user name".into(),
            );
        }
        if l.title.len() > 128 || l.title.chars().any(char::is_control) {
            bad(
                &format!("dns.lists[{i}].title"),
                "at most 128 characters".into(),
            );
        }
        for (j, g) in l.groups.iter().enumerate() {
            if !groups.contains(g) {
                bad(
                    &format!("dns.lists[{i}].groups[{j}]"),
                    format!("no group {g:?}"),
                );
            }
        }
    }

    if d.records.len() > DnsConfig::MAX_RECORDS {
        bad(
            "dns.records",
            format!("at most {} records", DnsConfig::MAX_RECORDS),
        );
    }
    let local = d.local_domain();
    let mut cname_owners = std::collections::HashSet::new();
    let mut other_owners = std::collections::HashSet::new();
    for (i, r) in d.records.iter().enumerate() {
        if !is_domain_name(&r.name) {
            bad(
                &format!("dns.records[{i}].name"),
                format!("{:?} is not a domain name", r.name),
            );
            continue;
        }
        if r.ttl > 86_400 {
            bad(&format!("dns.records[{i}].ttl"), "at most 86400".into());
        }
        if r.comment.len() > dnspolicy::MAX_COMMENT || r.comment.chars().any(char::is_control) {
            bad(
                &format!("dns.records[{i}].comment"),
                format!("at most {} characters", dnspolicy::MAX_COMMENT),
            );
        }
        let owner = r.owner(&local);
        match r.data(&local) {
            Ok(RecordData::Cname(_)) => {
                if other_owners.contains(&owner) || !cname_owners.insert(owner.clone()) {
                    bad(
                        &format!("dns.records[{i}]"),
                        format!("{owner} has a CNAME and other records"),
                    );
                }
            }
            Ok(_) => {
                if cname_owners.contains(&owner) {
                    bad(
                        &format!("dns.records[{i}]"),
                        format!("{owner} has a CNAME and other records"),
                    );
                }
                other_owners.insert(owner);
            }
            Err(m) => bad(&format!("dns.records[{i}].value"), m),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn problems(d: &DnsConfig) -> Vec<String> {
        let mut out = Vec::new();
        validate(d, &mut |p: &str, m: String| out.push(format!("{p}: {m}")));
        out
    }

    #[test]
    fn defaults_are_valid() {
        assert!(problems(&DnsConfig::default()).is_empty());
        assert_eq!(
            DnsConfig::default().upstream_list().len(),
            DEFAULT_UPSTREAMS.len()
        );
    }

    #[test]
    fn special_use_local_domains() {
        for (domain, ok) in [
            ("local", true),
            ("lab.test", true),
            ("home.arpa", true),
            ("onion", false),
            ("x.Localhost.", false),
            ("alt", false),
            ("invalid", false),
        ] {
            let d = DnsConfig {
                local_domain: domain.into(),
                ..DnsConfig::default()
            };
            assert_eq!(problems(&d).is_empty(), ok, "{domain}: {:?}", problems(&d));
        }
    }

    #[test]
    fn missing_upstreams_mean_the_defaults_and_empty_means_none() {
        let missing: DnsConfig = toml::from_str("cache_entries = 5\n").unwrap();
        assert_eq!(missing.upstreams, DnsConfig::default().upstreams);
        let empty: DnsConfig = toml::from_str("upstreams = []\n").unwrap();
        assert!(empty.upstreams.is_empty());
        assert!(problems(&empty).is_empty());
    }

    #[test]
    fn prefixes() {
        let p: Prefix = "192.168.0.0/16".parse().unwrap();
        assert!(p.contains("192.168.4.5".parse().unwrap()));
        assert!(p.contains("::ffff:192.168.4.5".parse().unwrap()));
        assert!(!p.contains("192.169.0.1".parse().unwrap()));
        assert!(!p.contains("fe80::1".parse().unwrap()));
        let all: Prefix = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        let host: Prefix = "fd00::1".parse().unwrap();
        assert!(host.contains("fd00::1".parse().unwrap()));
        assert!(!host.contains("fd00::2".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Prefix>().is_err());
        assert!("nonsense".parse::<Prefix>().is_err());
    }

    #[test]
    fn upstreams() {
        let plain = |s: &str| Upstream::Plain(s.parse().unwrap());
        assert_eq!(parse_upstream("9.9.9.9").unwrap(), plain("9.9.9.9:53"));
        assert_eq!(
            parse_upstream("[2620:fe::fe]:5353").unwrap(),
            plain("[2620:fe::fe]:5353")
        );
        assert_eq!(
            parse_upstream("2620:fe::fe").unwrap(),
            plain("[2620:fe::fe]:53")
        );
        let tls = parse_upstream("tls://9.9.9.9#dns.quad9.net").unwrap();
        assert_eq!(
            tls,
            Upstream::Tls {
                addr: "9.9.9.9:853".parse().unwrap(),
                name: "dns.quad9.net".into()
            }
        );
        assert_eq!(tls.to_string(), "tls://9.9.9.9:853#dns.quad9.net");
        assert_eq!(parse_upstream(&tls.to_string()).unwrap(), tls);
        assert_eq!(
            parse_upstream("tls://[2620:fe::fe]#DNS.Quad9.net.").unwrap(),
            Upstream::Tls {
                addr: "[2620:fe::fe]:853".parse().unwrap(),
                name: "dns.quad9.net".into()
            }
        );
        assert_eq!(
            parse_upstream("tls://[2620:fe::fe]:8853#1.1.1.1")
                .unwrap()
                .addr(),
            "[2620:fe::fe]:8853".parse().unwrap()
        );
        let doh = parse_upstream("https://9.9.9.9/dns-query#dns.quad9.net").unwrap();
        assert_eq!(
            doh,
            Upstream::Https {
                addr: "9.9.9.9:443".parse().unwrap(),
                name: "dns.quad9.net".into(),
                path: "/dns-query".into()
            }
        );
        assert_eq!(
            doh.to_string(),
            "https://9.9.9.9:443/dns-query#dns.quad9.net"
        );
        assert_eq!(parse_upstream(&doh.to_string()).unwrap(), doh);
        assert_eq!(
            parse_upstream("https://[2606:4700:4700::1112]:8443#security.cloudflare-dns.com")
                .unwrap(),
            Upstream::Https {
                addr: "[2606:4700:4700::1112]:8443".parse().unwrap(),
                name: "security.cloudflare-dns.com".into(),
                path: "/dns-query".into()
            }
        );
        assert!(parse_upstream("https://1.1.1.1/resolve#1.1.1.1").is_ok());
        for bad in [
            "tls://dns.quad9.net",
            "tls://9.9.9.9",
            "tls://9.9.9.9#",
            "tls://9.9.9.9#bad name",
            "tls://9.9.9.9#localhost",
            "https://dns.quad9.net/dns-query",
            "https://9.9.9.9/dns-query",
            "https://9.9.9.9/dns query#dns.quad9.net",
            "https://9.9.9.9/dns-query?x=1#dns.quad9.net",
            "quic://9.9.9.9",
            "dns.example",
        ] {
            assert!(parse_upstream(bad).is_err(), "{bad}");
        }
        let d = DnsConfig {
            upstreams: vec![
                "0.0.0.0".into(),
                "dns.example".into(),
                "tls://0.0.0.0#dns.example.net".into(),
            ],
            ..DnsConfig::default()
        };
        assert_eq!(problems(&d).len(), 3);
    }

    #[test]
    fn records() {
        let rec = |name: &str, t: &str, v: &str| LocalRecord {
            name: name.into(),
            rtype: t.into(),
            value: v.into(),
            ..LocalRecord::default()
        };
        let local = "home.arpa";
        assert_eq!(rec("nas", "A", "x").owner(local), "nas.home.arpa");
        assert_eq!(
            rec("NAS.Home.Arpa.", "A", "x").owner(local),
            "nas.home.arpa"
        );
        assert_eq!(
            rec("files", "cname", "nas").data(local).unwrap(),
            RecordData::Cname("nas.home.arpa".into())
        );
        assert_eq!(
            rec("_sip._udp", "SRV", "10 60 5060 sip")
                .data(local)
                .unwrap(),
            RecordData::Srv {
                priority: 10,
                weight: 60,
                port: 5060,
                target: "sip.home.arpa".into()
            }
        );
        assert!(rec("x", "A", "::1").data(local).is_err());
        assert!(rec("x", "NS", "y").data(local).is_err());

        let d = DnsConfig {
            records: vec![
                rec("nas", "A", "192.168.1.10"),
                rec("files", "CNAME", "nas"),
                rec("files", "A", "192.168.1.11"),
            ],
            ..DnsConfig::default()
        };
        let p = problems(&d);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("CNAME and other records"));
    }

    #[test]
    fn lists() {
        let sub = |name: &str, url: &str| ListSubscription {
            name: name.into(),
            url: url.into(),
            ..ListSubscription::default()
        };
        let d = DnsConfig {
            lists: vec![
                sub("ads", "https://lists.example/ads.txt"),
                sub("ads", "http://lists.example/b.txt"),
                sub("Bad Name", "ftp://x"),
                sub("creds", "https://user:pw@lists.example/x"),
            ],
            ..DnsConfig::default()
        };
        let p = problems(&d);
        assert_eq!(p.len(), 4, "{p:?}");
    }

    #[test]
    fn zones() {
        assert!(in_zone("nas.home.arpa", "home.arpa"));
        assert!(in_zone("home.arpa", "home.arpa"));
        assert!(!in_zone("xhome.arpa", "home.arpa"));
        assert!(in_zone("anything", ""));
    }

    #[test]
    fn policy_settings() {
        let text = r#"
            response_mode = "ip"
            response_ip = ["192.168.1.2"]
            trusted_routers = ["192.168.1.1"]
            [[groups]]
            id = "kids"
            response_mode = "nxdomain"
            [[clients]]
            match = "aa:bb:cc:dd:ee:ff"
            groups = ["kids"]
            [[lists]]
            name = "ads"
            url = "https://example.org/hosts.txt"
            groups = ["kids", "default"]
            [[records]]
            name = "nas"
            type = "A"
            value = "192.168.1.10"
            ttl = 300
            comment = "storage"
        "#;
        let d: DnsConfig = toml::from_str(text).unwrap();
        assert_eq!(problems(&d), Vec::<String>::new());
        assert_eq!(d.groups[0].response_mode, Some(ResponseMode::Nxdomain));
        assert_eq!(d.response_addrs().0, Ipv4Addr::new(192, 168, 1, 2));
        assert_eq!(d.trusted_router_prefixes().len(), 1);
        assert_eq!(d.records[0].ttl, 300);

        let mut bad = d.clone();
        bad.response_ip = vec!["1.1.1.1".into(), "2.2.2.2".into(), "x".into()];
        bad.lists[0].groups = vec!["nope".into()];
        bad.trusted_routers = vec!["10.0.0.0/40".into()];
        bad.records[0].ttl = 100_000;
        let p = problems(&bad).join("\n");
        for want in [
            "dns.response_ip[2]",
            "dns.response_ip: at most one IPv4",
            "dns.lists[0].groups[0]",
            "dns.trusted_routers[0]",
            "dns.records[0].ttl",
        ] {
            assert!(p.contains(want), "missing {want:?} in:\n{p}");
        }
        let mut none = d;
        none.response_ip.clear();
        assert!(
            problems(&none)
                .join("\n")
                .contains("needs at least one address")
        );
    }
}
