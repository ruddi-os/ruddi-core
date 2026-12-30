//! Per-client policy in the `[dns]` section: groups, clients, allow and
//! deny rules, and conditional forwarders (plan 5.1 steps 2, 4 and 6).
//!
//! Every list and rule belongs to one or more groups. A client gets the
//! groups of the first matching `[[dns.clients]]` entry (MAC, then exact
//! address, then host name, then the narrowest prefix), or only
//! `"default"` when nothing matches.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config::is_domain_name;
use crate::dnsconfig::{
    Prefix, ResponseMode, Upstream, canonical_name, is_never_forwarded, parse_upstream,
};

/// The group every client is in unless a client entry says otherwise.
pub const DEFAULT_GROUP: &str = "default";

/// Groups including `default` (one bit each in a 64-bit mask).
pub const MAX_GROUPS: usize = 64;
pub const MAX_CLIENTS: usize = 1024;
pub const MAX_RULES: usize = 10_000;
pub const MAX_REGEX_RULES: usize = 1000;
pub const MAX_REGEX_LEN: usize = 256;
pub const MAX_FORWARDERS: usize = 64;
pub const MAX_FORWARDER_SERVERS: usize = 4;
pub const MAX_COMMENT: usize = 256;

/// A policy group. `default` needs no entry; one may name it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct Group {
    /// Stable id: 1-32 characters of `a-z`, `0-9` and `-`.
    pub id: String,
    pub name: String,
    pub description: String,
    /// What this group's blocked names get; left out, `dns.response_mode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<ResponseMode>,
}

/// A device or network and its groups.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct ClientEntry {
    /// `aa:bb:cc:dd:ee:ff`, `192.168.1.20`, `192.168.1.0/24`, or a host
    /// name known from DHCP or the local records (`tablet`).
    #[serde(rename = "match")]
    pub match_: String,
    pub name: String,
    /// Replaces `default`; list `"default"` to keep it. Empty: no
    /// filtering at all for this client.
    pub groups: Vec<String>,
}

impl Default for ClientEntry {
    fn default() -> Self {
        Self {
            match_: String::new(),
            name: String::new(),
            groups: vec![DEFAULT_GROUP.into()],
        }
    }
}

/// How a client entry is matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMatch {
    Mac([u8; 6]),
    /// A bare address is a host prefix.
    Prefix(Prefix),
    /// A single DNS label or a full name, canonical.
    Host(String),
}

impl ClientMatch {
    /// Order in which kinds are tried: MAC first, a narrower prefix
    /// before a wider one, host names between hosts and networks.
    pub fn rank(&self) -> u16 {
        match self {
            ClientMatch::Mac(_) => 0,
            ClientMatch::Prefix(p) if p.is_host() => 1,
            ClientMatch::Host(_) => 2,
            // 3 + (128 - len): /24 before /16; IPv4 lengths are scaled
            // to IPv6 so mixed lists still sort by width.
            ClientMatch::Prefix(p) => 3 + (128 - u16::from(p.len_as_v6())),
        }
    }
}

impl FromStr for ClientMatch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Some(mac) = parse_mac(s) {
            return Ok(ClientMatch::Mac(mac));
        }
        if s.parse::<IpAddr>().is_ok() || s.contains('/') {
            return s.parse::<Prefix>().map(ClientMatch::Prefix);
        }
        if is_domain_name(s) {
            return Ok(ClientMatch::Host(canonical_name(s)));
        }
        Err(format!(
            "{s:?} is not a MAC address, IP address, prefix or host name"
        ))
    }
}

impl fmt::Display for ClientMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientMatch::Mac(m) => f.write_str(&format_mac(m)),
            ClientMatch::Prefix(p) => p.fmt(f),
            ClientMatch::Host(h) => f.write_str(h),
        }
    }
}

/// `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`, any case.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let sep = if s.contains(':') { ':' } else { '-' };
    let mut out = [0u8; 6];
    let mut parts = s.split(sep);
    for b in &mut out {
        let p = parts.next()?;
        // from_str_radix would also take a sign ("+f").
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Lowercase with colons.
pub fn format_mac(m: &[u8; 6]) -> String {
    let [a, b, c, d, e, g] = *m;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuleMatch {
    /// The name itself.
    #[default]
    Exact,
    /// The name and everything below it.
    Subtree,
    /// A regular expression searched in the name (lowercase, no trailing
    /// dot). Linear-time engine, so no pattern can stall the resolver.
    Regex,
}

/// An allow or deny rule entered by the owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct Rule {
    /// Unique, never reused (the API hands out the next number).
    pub id: u32,
    pub action: RuleAction,
    #[serde(rename = "match")]
    pub match_: RuleMatch,
    pub value: String,
    pub comment: String,
    pub enabled: bool,
    pub groups: Vec<String>,
    /// Unix seconds; 0 = unknown.
    pub created: u64,
    /// Query types the rule applies to (`["A", "AAAA"]`); empty = all.
    pub qtypes: Vec<String>,
    /// Regex only: the rule applies to names that do NOT match.
    pub invert: bool,
    /// Deny only: `nxdomain`, `null`, `nodata`, `refused` or an IP
    /// address; empty = the group's response mode.
    pub reply: String,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            id: 0,
            action: RuleAction::Deny,
            match_: RuleMatch::Exact,
            value: String::new(),
            comment: String::new(),
            enabled: true,
            groups: vec![DEFAULT_GROUP.into()],
            created: 0,
            qtypes: Vec::new(),
            invert: false,
            reply: String::new(),
        }
    }
}

/// A rule's `reply`, parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleReply {
    /// The group's response mode.
    Default,
    Mode(ResponseMode),
    /// This address for A or AAAA of the same family; no data otherwise.
    Ip(IpAddr),
}

impl FromStr for RuleReply {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s.trim() {
            "" => RuleReply::Default,
            "nxdomain" => RuleReply::Mode(ResponseMode::Nxdomain),
            "null" => RuleReply::Mode(ResponseMode::Null),
            "nodata" => RuleReply::Mode(ResponseMode::Nodata),
            "refused" => RuleReply::Mode(ResponseMode::Refused),
            other => RuleReply::Ip(other.parse().map_err(|_| {
                format!("{other:?} is not nxdomain, null, nodata, refused or an IP address")
            })?),
        })
    }
}

/// Query type names a rule may list.
const QTYPES: &[(&str, u16)] = &[
    ("A", 1),
    ("NS", 2),
    ("CNAME", 5),
    ("SOA", 6),
    ("PTR", 12),
    ("MX", 15),
    ("TXT", 16),
    ("AAAA", 28),
    ("SRV", 33),
    ("NAPTR", 35),
    ("DS", 43),
    ("DNSKEY", 48),
    ("SVCB", 64),
    ("HTTPS", 65),
    ("ANY", 255),
    ("CAA", 257),
];

/// `A`, `aaaa`, `HTTPS` or `TYPE65` to the type number.
pub fn qtype_number(s: &str) -> Option<u16> {
    let up = s.trim().to_ascii_uppercase();
    if let Some(n) = up.strip_prefix("TYPE") {
        return n.parse().ok().filter(|n| *n != 0);
    }
    QTYPES.iter().find(|(n, _)| *n == up).map(|(_, v)| *v)
}

/// A domain or reverse zone sent to its own servers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct ConditionalForwarder {
    /// `lan`, `corp.example`, or a prefix (`192.168.1.0/24`) for the
    /// reverse names of its addresses.
    pub zone: String,
    /// Same syntax as `dns.upstreams`; plain DNS is normal here (routers).
    pub servers: Vec<String>,
    pub comment: String,
}

/// A forwarder's zone, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardZone {
    Domain(String),
    Reverse(Prefix),
}

impl FromStr for ForwardZone {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.contains('/') || s.parse::<IpAddr>().is_ok() {
            return s.parse::<Prefix>().map(ForwardZone::Reverse);
        }
        if is_domain_name(s) {
            Ok(ForwardZone::Domain(canonical_name(s)))
        } else {
            Err(format!("{s:?} is not a domain name or prefix"))
        }
    }
}

impl ConditionalForwarder {
    pub fn zone(&self) -> Option<ForwardZone> {
        self.zone.parse().ok()
    }
    pub fn server_list(&self) -> Vec<Upstream> {
        self.servers
            .iter()
            .filter_map(|s| parse_upstream(s).ok())
            .collect()
    }
}

pub fn is_group_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_free_text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(char::is_control)
}

/// Compiles a rule's regex with the limits dnsd uses.
pub fn compile_regex(pattern: &str) -> Result<regex_lite::Regex, String> {
    if pattern.len() > MAX_REGEX_LEN {
        return Err(format!("at most {MAX_REGEX_LEN} characters"));
    }
    regex_lite::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(256 * 1024)
        .nest_limit(32)
        .build()
        .map_err(|e| format!("not a valid regular expression: {e}"))
}

/// Checks groups, clients, rules and forwarders.
pub fn validate(
    groups: &[Group],
    clients: &[ClientEntry],
    rules: &[Rule],
    forwarders: &[ConditionalForwarder],
    bad: &mut impl FnMut(&str, String),
) -> Vec<String> {
    let mut ids: Vec<String> = vec![DEFAULT_GROUP.into()];
    for (i, g) in groups.iter().enumerate() {
        let at = format!("dns.groups[{i}]");
        if !is_group_id(&g.id) {
            bad(
                &format!("{at}.id"),
                "1-32 characters of a-z, 0-9 and '-'".into(),
            );
        } else if g.id == DEFAULT_GROUP {
            if groups.iter().filter(|o| o.id == DEFAULT_GROUP).count() > 1 {
                bad(&format!("{at}.id"), "\"default\" is used twice".into());
            }
        } else if ids.contains(&g.id) {
            bad(&format!("{at}.id"), format!("{:?} is used twice", g.id));
        } else {
            ids.push(g.id.clone());
        }
        if !is_free_text(&g.name, 64) {
            bad(&format!("{at}.name"), "at most 64 characters".into());
        }
        if !is_free_text(&g.description, MAX_COMMENT) {
            bad(
                &format!("{at}.description"),
                format!("at most {MAX_COMMENT} characters"),
            );
        }
    }
    if ids.len() > MAX_GROUPS {
        bad(
            "dns.groups",
            format!("at most {} groups besides default", MAX_GROUPS - 1),
        );
    }
    let known = |g: &String| ids.contains(g);

    if clients.len() > MAX_CLIENTS {
        bad("dns.clients", format!("at most {MAX_CLIENTS} clients"));
    }
    let mut seen = std::collections::HashSet::new();
    for (i, c) in clients.iter().enumerate() {
        let at = format!("dns.clients[{i}]");
        match c.match_.parse::<ClientMatch>() {
            Ok(m) => {
                if !seen.insert(m.to_string()) {
                    bad(&format!("{at}.match"), format!("{m} is listed twice"));
                }
            }
            Err(e) => bad(&format!("{at}.match"), e),
        }
        if !is_free_text(&c.name, 64) {
            bad(&format!("{at}.name"), "at most 64 characters".into());
        }
        for (j, g) in c.groups.iter().enumerate() {
            if !known(g) {
                bad(&format!("{at}.groups[{j}]"), format!("no group {g:?}"));
            }
        }
    }

    if rules.len() > MAX_RULES {
        bad("dns.rules", format!("at most {MAX_RULES} rules"));
    }
    let mut rule_ids = std::collections::HashSet::new();
    let mut regexes = 0usize;
    for (i, r) in rules.iter().enumerate() {
        let at = format!("dns.rules[{i}]");
        if r.id == 0 {
            bad(&format!("{at}.id"), "must be 1 or more".into());
        } else if !rule_ids.insert(r.id) {
            bad(&format!("{at}.id"), format!("{} is used twice", r.id));
        }
        match r.match_ {
            RuleMatch::Exact | RuleMatch::Subtree => {
                if !is_domain_name(&r.value) {
                    bad(
                        &format!("{at}.value"),
                        format!("{:?} is not a domain name", r.value),
                    );
                }
                if r.invert {
                    bad(&format!("{at}.invert"), "only for regex rules".into());
                }
            }
            RuleMatch::Regex => {
                regexes += 1;
                if let Err(e) = compile_regex(&r.value) {
                    bad(&format!("{at}.value"), e);
                }
            }
        }
        if !is_free_text(&r.comment, MAX_COMMENT) {
            bad(
                &format!("{at}.comment"),
                format!("at most {MAX_COMMENT} characters"),
            );
        }
        for (j, g) in r.groups.iter().enumerate() {
            if !known(g) {
                bad(&format!("{at}.groups[{j}]"), format!("no group {g:?}"));
            }
        }
        if r.qtypes.len() > 16 {
            bad(&format!("{at}.qtypes"), "at most 16 types".into());
        }
        for (j, t) in r.qtypes.iter().enumerate() {
            if qtype_number(t).is_none() {
                bad(
                    &format!("{at}.qtypes[{j}]"),
                    format!("{t:?} is not a query type"),
                );
            }
        }
        match r.reply.parse::<RuleReply>() {
            Ok(RuleReply::Default) => {}
            Ok(_) if r.action == RuleAction::Allow => {
                bad(&format!("{at}.reply"), "only for deny rules".into());
            }
            Ok(_) => {}
            Err(e) => bad(&format!("{at}.reply"), e),
        }
    }
    if regexes > MAX_REGEX_RULES {
        bad(
            "dns.rules",
            format!("at most {MAX_REGEX_RULES} regex rules"),
        );
    }

    if forwarders.len() > MAX_FORWARDERS {
        bad(
            "dns.forwarders",
            format!("at most {MAX_FORWARDERS} forwarders"),
        );
    }
    let mut zones = std::collections::HashSet::new();
    for (i, f) in forwarders.iter().enumerate() {
        let at = format!("dns.forwarders[{i}]");
        match f.zone.parse::<ForwardZone>() {
            Ok(ForwardZone::Domain(d)) if is_never_forwarded(&d) => bad(
                &format!("{at}.zone"),
                format!("{:?} is a special-use name that is never forwarded", f.zone),
            ),
            Ok(z) => {
                let key = match &z {
                    ForwardZone::Domain(d) => d.clone(),
                    ForwardZone::Reverse(p) => p.network().to_string(),
                };
                if !zones.insert(key) {
                    bad(
                        &format!("{at}.zone"),
                        format!("{:?} is listed twice", f.zone),
                    );
                }
            }
            Err(e) => bad(&format!("{at}.zone"), e),
        }
        if f.servers.is_empty() || f.servers.len() > MAX_FORWARDER_SERVERS {
            bad(
                &format!("{at}.servers"),
                format!("must list 1 to {MAX_FORWARDER_SERVERS} servers"),
            );
        }
        for (j, s) in f.servers.iter().enumerate() {
            match parse_upstream(s) {
                Ok(u) if u.addr().ip().is_unspecified() || u.addr().port() == 0 => bad(
                    &format!("{at}.servers[{j}]"),
                    format!("{s:?} cannot be a server"),
                ),
                Ok(_) => {}
                Err(e) => bad(&format!("{at}.servers[{j}]"), e),
            }
        }
        if !is_free_text(&f.comment, MAX_COMMENT) {
            bad(
                &format!("{at}.comment"),
                format!("at most {MAX_COMMENT} characters"),
            );
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problems(
        groups: &[Group],
        clients: &[ClientEntry],
        rules: &[Rule],
        fwd: &[ConditionalForwarder],
    ) -> Vec<String> {
        let mut out = Vec::new();
        validate(groups, clients, rules, fwd, &mut |at, m| {
            out.push(format!("{at}: {m}"))
        });
        out
    }

    fn group(id: &str) -> Group {
        Group {
            id: id.into(),
            ..Group::default()
        }
    }

    #[test]
    fn client_matches() {
        assert_eq!(
            "AA-bb-cc-dd-ee-0F".parse::<ClientMatch>().unwrap(),
            ClientMatch::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])
        );
        assert_eq!(
            "aa:bb:cc:dd:ee:0f"
                .parse::<ClientMatch>()
                .unwrap()
                .to_string(),
            "aa:bb:cc:dd:ee:0f"
        );
        assert!(matches!(
            "192.168.1.20".parse::<ClientMatch>().unwrap(),
            ClientMatch::Prefix(p) if p.is_host()
        ));
        assert!(matches!(
            "192.168.1.0/24".parse::<ClientMatch>().unwrap(),
            ClientMatch::Prefix(p) if !p.is_host()
        ));
        assert_eq!(
            "Tablet".parse::<ClientMatch>().unwrap(),
            ClientMatch::Host("tablet".into())
        );
        assert!("192.168.1.0/33".parse::<ClientMatch>().is_err());
        assert!("not a name!".parse::<ClientMatch>().is_err());
        assert!("aa:bb:cc:dd:ee".parse::<ClientMatch>().is_err());

        let rank = |s: &str| s.parse::<ClientMatch>().unwrap().rank();
        assert!(rank("aa:bb:cc:dd:ee:ff") < rank("10.0.0.1"));
        assert!(rank("10.0.0.1") < rank("tablet"));
        assert!(rank("tablet") < rank("10.0.0.0/24"));
        assert!(rank("10.0.0.0/24") < rank("10.0.0.0/16"));
        assert!(rank("10.0.0.0/8") < rank("fd00::/64"));
    }

    #[test]
    fn rule_parts() {
        assert_eq!(qtype_number("aaaa"), Some(28));
        assert_eq!(qtype_number("TYPE65"), Some(65));
        assert_eq!(qtype_number("TYPE0"), None);
        assert_eq!(qtype_number("BOGUS"), None);
        assert_eq!("".parse::<RuleReply>(), Ok(RuleReply::Default));
        assert_eq!(
            "nodata".parse::<RuleReply>(),
            Ok(RuleReply::Mode(ResponseMode::Nodata))
        );
        assert_eq!(
            "192.168.1.2".parse::<RuleReply>(),
            Ok(RuleReply::Ip("192.168.1.2".parse().unwrap()))
        );
        assert!("teapot".parse::<RuleReply>().is_err());
        let re = compile_regex(r"(^|\.)ads?\d*\.").unwrap();
        assert!(re.is_match("ad1.example.com"));
        assert!(re.is_match("x.ADS.example.com"));
        assert!(!re.is_match("bads.example.com"));
        assert!(compile_regex("(unclosed").is_err());
        assert!(compile_regex(&"a".repeat(MAX_REGEX_LEN + 1)).is_err());
    }

    #[test]
    fn forward_zones() {
        assert_eq!(
            "LAN.".parse::<ForwardZone>(),
            Ok(ForwardZone::Domain("lan".into()))
        );
        assert!(matches!(
            "192.168.1.0/24".parse::<ForwardZone>(),
            Ok(ForwardZone::Reverse(_))
        ));
        assert!("bad zone".parse::<ForwardZone>().is_err());
    }

    #[test]
    fn valid_policy_passes() {
        let groups = [group("kids"), group("default")];
        let clients = [ClientEntry {
            match_: "aa:bb:cc:dd:ee:ff".into(),
            name: "Tablet".into(),
            groups: vec!["kids".into()],
        }];
        let rules = [
            Rule {
                id: 1,
                value: "example.com".into(),
                groups: vec!["kids".into(), "default".into()],
                qtypes: vec!["A".into()],
                reply: "nxdomain".into(),
                ..Rule::default()
            },
            Rule {
                id: 2,
                match_: RuleMatch::Regex,
                value: r"^ads?\.".into(),
                invert: true,
                ..Rule::default()
            },
        ];
        let fwd = [ConditionalForwarder {
            zone: "lan".into(),
            servers: vec!["192.168.1.1".into()],
            comment: String::new(),
        }];
        assert_eq!(
            problems(&groups, &clients, &rules, &fwd),
            Vec::<String>::new()
        );
    }

    #[test]
    fn bad_policy_is_reported() {
        let groups = [group("Kids"), group("a"), group("a")];
        let clients = [
            ClientEntry {
                match_: "10.0.0.1".into(),
                groups: vec!["nope".into()],
                ..ClientEntry::default()
            },
            ClientEntry {
                match_: "10.0.0.1/32".into(),
                ..ClientEntry::default()
            },
        ];
        let rules = [
            Rule {
                id: 0,
                value: "x y".into(),
                invert: true,
                ..Rule::default()
            },
            Rule {
                id: 3,
                action: RuleAction::Allow,
                match_: RuleMatch::Regex,
                value: "(".into(),
                reply: "nxdomain".into(),
                qtypes: vec!["NOPE".into()],
                ..Rule::default()
            },
            Rule {
                id: 3,
                value: "ok.example".into(),
                ..Rule::default()
            },
        ];
        let fwd = [
            ConditionalForwarder {
                zone: "192.168.1.0/24".into(),
                servers: vec![],
                comment: String::new(),
            },
            ConditionalForwarder {
                zone: "192.168.1.7/24".into(),
                servers: vec!["0.0.0.0".into()],
                comment: String::new(),
            },
            ConditionalForwarder {
                zone: "hidden.Onion.".into(),
                servers: vec!["10.0.0.1".into()],
                comment: String::new(),
            },
            ConditionalForwarder {
                zone: "corp.local".into(),
                servers: vec!["10.0.0.1".into()],
                comment: String::new(),
            },
        ];
        let p = problems(&groups, &clients, &rules, &fwd).join("\n");
        for want in [
            "dns.groups[0].id",
            "dns.groups[2].id: \"a\" is used twice",
            "dns.clients[0].groups[0]: no group \"nope\"",
            "dns.clients[1].match: 10.0.0.1/32 is listed twice",
            "dns.rules[0].id",
            "dns.rules[0].value",
            "dns.rules[0].invert",
            "dns.rules[1].value",
            "dns.rules[1].reply: only for deny rules",
            "dns.rules[1].qtypes[0]",
            "dns.rules[2].id: 3 is used twice",
            "dns.forwarders[0].servers",
            "dns.forwarders[1].zone",
            "dns.forwarders[1].servers[0]",
            "dns.forwarders[2].zone: \"hidden.Onion.\" is a special-use name",
        ] {
            assert!(p.contains(want), "missing {want:?} in:\n{p}");
        }
        assert!(
            !p.contains("dns.forwarders[3]"),
            "corp.local may be forwarded:\n{p}"
        );
    }
}
