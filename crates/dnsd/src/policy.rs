//! Per-client policy (plan 5.1 steps 2 and 4): which groups a client is
//! in, the owner's allow and deny rules, and timed pauses.
//!
//! Order of checks for a name, for a client's groups:
//! 1. a pause (global, or of every group the client is in) lets it pass;
//! 2. allow rules (exact, subtree, regex) let it pass, and stop CNAME
//!    inspection;
//! 3. exact and subtree deny rules block it;
//! 4. the compiled lists of the client's groups (allow lists win there);
//! 5. regex deny rules block it.
//!
//! Groups are bits in a `u64`; bit 0 is `default`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use regex_lite::Regex;
use ruddi_common::dnsconfig::{DnsConfig, Prefix, ResponseMode, in_zone, unmap};
use ruddi_common::dnspolicy::{
    ClientMatch, DEFAULT_GROUP, RuleAction, RuleMatch, RuleReply, compile_regex, qtype_number,
};

/// Group mask with only `default`.
pub const DEFAULT_MASK: u64 = 1;

/// Who is asking, as far as policy is concerned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientId {
    /// The client's address (from EDNS Client Subnet when a trusted router
    /// sent one).
    pub ip: Option<IpAddr>,
    /// False when `ip` is a network from a shorter ECS prefix, so host
    /// entries must not match it.
    pub ip_exact: bool,
    pub mac: Option<[u8; 6]>,
    /// Host name from DHCP or the local zone (canonical).
    pub name: Option<String>,
}

#[derive(Debug)]
struct ClientRule {
    name: String,
    mask: u64,
}

/// A rule ready for matching.
#[derive(Debug, Clone)]
pub struct RuleRef {
    pub id: u32,
    pub action: RuleAction,
    pub kind: RuleMatch,
    pub pattern: String,
    pub mask: u64,
    qtypes: Vec<u16>,
    invert: bool,
    pub reply: RuleReply,
}

impl RuleRef {
    fn applies(&self, qtype: u16, mask: u64) -> bool {
        self.mask & mask != 0 && (self.qtypes.is_empty() || self.qtypes.contains(&qtype))
    }
}

#[derive(Debug)]
struct RegexRule {
    re: Regex,
    rule: RuleRef,
}

/// Why a name was blocked or let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    List(String),
    Rule { id: u32, pattern: String },
    Regex { id: u32, pattern: String },
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reason::List(l) => write!(f, "list {l}"),
            Reason::Rule { id, pattern } => write!(f, "rule {id} ({pattern})"),
            Reason::Regex { id, pattern } => write!(f, "regex rule {id} ({pattern})"),
        }
    }
}

/// The rule part of a decision (lists are checked by the engine between
/// [`Policy::allow_rule`]/[`Policy::deny_rule`] and [`Policy::deny_regex`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleVerdict {
    Allow(Reason),
    Deny { reason: Reason, reply: RuleReply },
}

/// Compiled groups, clients and rules of one config.
#[derive(Debug)]
pub struct Policy {
    /// Group ids by bit; `default` is bit 0.
    groups: Vec<String>,
    response_modes: Vec<Option<ResponseMode>>,
    by_mac: HashMap<[u8; 6], ClientRule>,
    by_ip: HashMap<IpAddr, ClientRule>,
    by_host: HashMap<String, ClientRule>,
    /// Narrowest first.
    prefixes: Vec<(Prefix, ClientRule)>,
    exact: HashMap<String, Vec<RuleRef>>,
    subtree: HashMap<String, Vec<RuleRef>>,
    regex_allow: Vec<RegexRule>,
    regex_deny: Vec<RegexRule>,
    /// Enabled list subscriptions and their group masks.
    pub lists: Vec<(String, u64)>,
}

impl Default for Policy {
    fn default() -> Self {
        Self::from_config(&DnsConfig {
            lists: Vec::new(),
            ..DnsConfig::default()
        })
    }
}

impl Policy {
    pub fn from_config(d: &DnsConfig) -> Self {
        let mut groups = vec![DEFAULT_GROUP.to_string()];
        let mut response_modes = vec![None];
        for g in &d.groups {
            if g.id == DEFAULT_GROUP {
                if let Some(m) = response_modes.first_mut() {
                    *m = g.response_mode;
                }
            } else if !groups.contains(&g.id) && groups.len() < 64 {
                groups.push(g.id.clone());
                response_modes.push(g.response_mode);
            }
        }
        let mask_of = |names: &[String]| -> u64 {
            names
                .iter()
                .filter_map(|n| groups.iter().position(|g| g == n))
                .fold(0u64, |m, i| m | (1u64 << i))
        };

        let mut by_mac = HashMap::new();
        let mut by_ip = HashMap::new();
        let mut by_host = HashMap::new();
        let mut prefixes = Vec::new();
        for c in &d.clients {
            let Ok(m) = c.match_.parse::<ClientMatch>() else {
                continue;
            };
            let rule = ClientRule {
                name: c.name.clone(),
                mask: mask_of(&c.groups),
            };
            match m {
                ClientMatch::Mac(mac) => {
                    by_mac.entry(mac).or_insert(rule);
                }
                ClientMatch::Prefix(p) if p.is_host() => {
                    by_ip.entry(unmap(p.addr())).or_insert(rule);
                }
                ClientMatch::Prefix(p) => prefixes.push((p.network(), rule)),
                ClientMatch::Host(h) => {
                    by_host.entry(h).or_insert(rule);
                }
            }
        }
        prefixes.sort_by_key(|(p, _)| std::cmp::Reverse(p.len_as_v6()));

        let mut exact: HashMap<String, Vec<RuleRef>> = HashMap::new();
        let mut subtree: HashMap<String, Vec<RuleRef>> = HashMap::new();
        let mut regex_allow = Vec::new();
        let mut regex_deny = Vec::new();
        for r in d.rules.iter().filter(|r| r.enabled) {
            let rule = RuleRef {
                id: r.id,
                action: r.action,
                kind: r.match_,
                pattern: r.value.clone(),
                mask: mask_of(&r.groups),
                qtypes: r.qtypes.iter().filter_map(|t| qtype_number(t)).collect(),
                invert: r.invert,
                reply: r.reply.parse().unwrap_or(RuleReply::Default),
            };
            match r.match_ {
                RuleMatch::Exact => exact
                    .entry(ruddi_common::dnsconfig::canonical_name(&r.value))
                    .or_default()
                    .push(rule),
                RuleMatch::Subtree => subtree
                    .entry(ruddi_common::dnsconfig::canonical_name(&r.value))
                    .or_default()
                    .push(rule),
                RuleMatch::Regex => {
                    let Ok(re) = compile_regex(&r.value) else {
                        continue;
                    };
                    let rr = RegexRule { re, rule };
                    match r.action {
                        RuleAction::Allow => regex_allow.push(rr),
                        RuleAction::Deny => regex_deny.push(rr),
                    }
                }
            }
        }
        let lists = d
            .lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| (l.name.clone(), mask_of(&l.groups)))
            .collect();
        Self {
            groups,
            response_modes,
            by_mac,
            by_ip,
            by_host,
            prefixes,
            exact,
            subtree,
            regex_allow,
            regex_deny,
            lists,
        }
    }

    /// Whether anything depends on the MAC address of a client. Its host
    /// name often comes from DHCP, by that address.
    pub fn needs_mac(&self) -> bool {
        !self.by_mac.is_empty() || !self.by_host.is_empty()
    }

    /// The group mask and client entry name for a client.
    pub fn classify(&self, id: &ClientId) -> (u64, Option<&str>) {
        fn pick(r: &ClientRule) -> (u64, Option<&str>) {
            (r.mask, (!r.name.is_empty()).then_some(r.name.as_str()))
        }
        if let Some(r) = id.mac.and_then(|m| self.by_mac.get(&m)) {
            return pick(r);
        }
        let ip = id.ip.map(unmap);
        if id.ip_exact
            && let Some(r) = ip.and_then(|ip| self.by_ip.get(&ip))
        {
            return pick(r);
        }
        if let Some(name) = &id.name {
            let label = name.split('.').next().unwrap_or(name);
            if let Some(r) = self.by_host.get(name).or_else(|| self.by_host.get(label)) {
                return pick(r);
            }
        }
        if let Some(ip) = ip
            && let Some((_, r)) = self.prefixes.iter().find(|(p, _)| p.contains(ip))
        {
            return pick(r);
        }
        (DEFAULT_MASK, None)
    }

    pub fn group_bit(&self, id: &str) -> Option<u64> {
        self.groups.iter().position(|g| g == id).map(|i| 1u64 << i)
    }

    pub fn group_ids(&self, mask: u64) -> Vec<String> {
        self.groups
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1u64 << i) != 0)
            .map(|(_, g)| g.clone())
            .collect()
    }

    /// The first group in the mask (lowest bit) with its own response mode.
    pub fn response_mode(&self, mask: u64) -> Option<ResponseMode> {
        self.response_modes
            .iter()
            .enumerate()
            .find_map(|(i, m)| (mask & (1u64 << i) != 0).then_some(*m).flatten())
    }

    /// Names of the enabled lists that apply to a group mask.
    pub fn subscriptions(&self, mask: u64) -> impl Iterator<Item = &str> {
        self.lists
            .iter()
            .filter(move |(_, m)| m & mask != 0)
            .map(|(n, _)| n.as_str())
    }

    fn exact_and_subtree(&self, name: &str) -> impl Iterator<Item = &RuleRef> {
        let exact = self.exact.get(name).into_iter().flatten();
        let subtree = std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, r)| r))
            .filter_map(|z| self.subtree.get(z))
            .flatten();
        exact.chain(subtree)
    }

    /// Step 2: an allow rule for this name.
    pub fn allow_rule(&self, name: &str, qtype: u16, mask: u64) -> Option<Reason> {
        if let Some(r) = self
            .exact_and_subtree(name)
            .find(|r| r.action == RuleAction::Allow && r.applies(qtype, mask))
        {
            return Some(Reason::Rule {
                id: r.id,
                pattern: r.pattern.clone(),
            });
        }
        self.regex_allow
            .iter()
            .find(|r| r.rule.applies(qtype, mask) && r.re.is_match(name) != r.rule.invert)
            .map(|r| Reason::Regex {
                id: r.rule.id,
                pattern: r.rule.pattern.clone(),
            })
    }

    /// Step 3: an exact or subtree deny rule for this name.
    pub fn deny_rule(&self, name: &str, qtype: u16, mask: u64) -> Option<RuleVerdict> {
        self.exact_and_subtree(name)
            .find(|r| r.action == RuleAction::Deny && r.applies(qtype, mask))
            .map(|r| RuleVerdict::Deny {
                reason: Reason::Rule {
                    id: r.id,
                    pattern: r.pattern.clone(),
                },
                reply: r.reply,
            })
    }

    /// Step 5: a regex deny rule for this name.
    pub fn deny_regex(&self, name: &str, qtype: u16, mask: u64) -> Option<RuleVerdict> {
        self.regex_deny
            .iter()
            .find(|r| r.rule.applies(qtype, mask) && r.re.is_match(name) != r.rule.invert)
            .map(|r| RuleVerdict::Deny {
                reason: Reason::Regex {
                    id: r.rule.id,
                    pattern: r.rule.pattern.clone(),
                },
                reply: r.rule.reply,
            })
    }

    /// Every rule matching `name` (any group, any query type), for explain.
    pub fn matching_rules(&self, name: &str) -> Vec<RuleRef> {
        let mut out: Vec<RuleRef> = self.exact_and_subtree(name).cloned().collect();
        out.extend(
            self.regex_allow
                .iter()
                .chain(&self.regex_deny)
                .filter(|r| r.re.is_match(name) != r.rule.invert)
                .map(|r| r.rule.clone()),
        );
        out
    }

    /// True when a subtree rule covers `name` (for explain output).
    pub fn is_subtree_match(rule: &RuleRef, name: &str) -> bool {
        rule.kind == RuleMatch::Subtree && in_zone(name, &rule.pattern)
    }
}

/// A running pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Running {
    /// None: until resumed.
    until: Option<Instant>,
    /// Wall clock when it ends, for display.
    until_unix: Option<u64>,
}

impl Running {
    fn active(&self, now: Instant) -> bool {
        self.until.is_none_or(|u| now < u)
    }
}

/// Timed pauses of blocking: global and per group id. In RAM only, so a
/// restart resumes blocking (the safe side).
#[derive(Debug, Default)]
pub struct Pauses {
    global: Option<Running>,
    groups: HashMap<String, Running>,
}

impl Pauses {
    pub fn pause(&mut self, group: Option<&str>, secs: Option<u32>, now: Instant) {
        let r = Running {
            until: secs.map(|s| now + Duration::from_secs(u64::from(s))),
            until_unix: secs.map(|s| ruddi_common::unix_now().saturating_add(u64::from(s))),
        };
        match group {
            None => self.global = Some(r),
            Some(g) => {
                self.groups.insert(g.to_string(), r);
            }
        }
    }

    pub fn resume(&mut self, group: Option<&str>) {
        match group {
            None => self.global = None,
            Some(g) => {
                self.groups.remove(g);
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        if self.global.is_some_and(|r| !r.active(now)) {
            self.global = None;
        }
        self.groups.retain(|_, r| r.active(now));
    }

    /// (global pause active, mask of paused groups) for a policy.
    pub fn state(&self, policy: &Policy, now: Instant) -> (bool, u64) {
        let global = self.global.is_some_and(|r| r.active(now));
        let mask = self
            .groups
            .iter()
            .filter(|(_, r)| r.active(now))
            .filter_map(|(g, _)| policy.group_bit(g))
            .fold(0, |m, b| m | b);
        (global, mask)
    }

    /// Nothing is paused (cheap check for the hot path).
    pub fn is_empty(&self) -> bool {
        self.global.is_none() && self.groups.is_empty()
    }

    /// For the status report; drops expired entries first.
    pub fn report(&mut self, now: Instant) -> ruddi_common::dnsctl::PauseState {
        use ruddi_common::dnsctl::{GroupPause, Pause, PauseState};
        self.expire(now);
        let show = |r: &Running| Pause {
            until: r.until_unix,
            remaining_secs: r.until.map(|u| {
                u32::try_from(u.saturating_duration_since(now).as_secs()).unwrap_or(u32::MAX)
            }),
        };
        let mut groups: Vec<GroupPause> = self
            .groups
            .iter()
            .map(|(g, r)| GroupPause {
                group: g.clone(),
                pause: show(r),
            })
            .collect();
        groups.sort_by(|a, b| a.group.cmp(&b.group));
        PauseState {
            global: self.global.as_ref().map(show),
            groups,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ruddi_common::dnspolicy::{ClientEntry, Group, Rule};

    fn config() -> DnsConfig {
        let groups = vec![
            Group {
                id: "kids".into(),
                response_mode: Some(ResponseMode::Nxdomain),
                ..Group::default()
            },
            Group {
                id: "iot".into(),
                ..Group::default()
            },
        ];
        let clients = vec![
            ClientEntry {
                match_: "aa:bb:cc:dd:ee:ff".into(),
                name: "Tablet".into(),
                groups: vec!["kids".into()],
            },
            ClientEntry {
                match_: "192.168.1.0/24".into(),
                name: "LAN".into(),
                groups: vec!["default".into(), "iot".into()],
            },
            ClientEntry {
                match_: "192.168.1.0/28".into(),
                name: "Servers".into(),
                groups: vec![],
            },
            ClientEntry {
                match_: "192.168.1.50".into(),
                name: "TV".into(),
                groups: vec!["iot".into()],
            },
            ClientEntry {
                match_: "laptop".into(),
                name: "Laptop".into(),
                groups: vec!["kids".into(), "default".into()],
            },
        ];
        let rule = |id, action, m, v: &str, groups: &[&str]| Rule {
            id,
            action,
            match_: m,
            value: v.into(),
            groups: groups.iter().map(|g| (*g).to_string()).collect(),
            ..Rule::default()
        };
        let rules = vec![
            rule(
                1,
                RuleAction::Deny,
                RuleMatch::Subtree,
                "games.example",
                &["kids"],
            ),
            rule(
                2,
                RuleAction::Allow,
                RuleMatch::Exact,
                "edu.games.example",
                &["kids"],
            ),
            rule(
                3,
                RuleAction::Deny,
                RuleMatch::Regex,
                r"(^|\.)track(er)?\d*\.",
                &["default"],
            ),
            Rule {
                qtypes: vec!["AAAA".into()],
                reply: "nodata".into(),
                ..rule(
                    4,
                    RuleAction::Deny,
                    RuleMatch::Exact,
                    "v6only.example",
                    &["default"],
                )
            },
            Rule {
                enabled: false,
                ..rule(
                    5,
                    RuleAction::Deny,
                    RuleMatch::Exact,
                    "off.example",
                    &["default"],
                )
            },
        ];
        DnsConfig {
            groups,
            clients,
            rules,
            ..DnsConfig::default()
        }
    }

    fn id(ip: &str, mac: Option<[u8; 6]>, name: Option<&str>) -> ClientId {
        ClientId {
            ip: ip.parse().ok(),
            ip_exact: true,
            mac,
            name: name.map(str::to_string),
        }
    }

    #[test]
    fn clients_get_their_groups() {
        let p = Policy::from_config(&config());
        let (kids, iot) = (p.group_bit("kids").unwrap(), p.group_bit("iot").unwrap());
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        // MAC wins over the address.
        assert_eq!(p.classify(&id("192.168.1.50", Some(mac), None)).0, kids);
        assert_eq!(
            p.classify(&id("192.168.1.50", None, None)),
            (iot, Some("TV"))
        );
        // Narrowest prefix.
        assert_eq!(p.classify(&id("192.168.1.3", None, None)).0, 0);
        assert_eq!(p.classify(&id("192.168.1.99", None, None)).0, 1 | iot);
        // Host name, label or full name, before prefixes.
        assert_eq!(
            p.classify(&id("192.168.1.99", None, Some("laptop.home.arpa")))
                .0,
            kids | 1
        );
        assert_eq!(
            p.classify(&id("10.0.0.1", None, None)),
            (DEFAULT_MASK, None)
        );
        // A network from a short ECS prefix never matches a host entry.
        let mut net = id("192.168.1.50", None, None);
        net.ip_exact = false;
        assert_eq!(p.classify(&net).0, 1 | iot);
        // IPv4-mapped IPv6 is the IPv4 client.
        assert_eq!(p.classify(&id("::ffff:192.168.1.50", None, None)).0, iot);
        assert_eq!(p.group_ids(kids | 1), vec!["default", "kids"]);
        assert_eq!(p.response_mode(kids | 1), Some(ResponseMode::Nxdomain));
        assert_eq!(p.response_mode(iot), None);
    }

    #[test]
    fn rules() {
        let p = Policy::from_config(&config());
        let kids = p.group_bit("kids").unwrap();
        let a = 1;
        let aaaa = 28;
        assert!(matches!(
            p.deny_rule("x.games.example", a, kids),
            Some(RuleVerdict::Deny {
                reason: Reason::Rule { id: 1, .. },
                ..
            })
        ));
        assert_eq!(p.deny_rule("x.games.example", a, DEFAULT_MASK), None);
        assert!(p.allow_rule("edu.games.example", a, kids).is_some());
        assert_eq!(p.allow_rule("edu.games.example", a, DEFAULT_MASK), None);
        assert!(
            p.deny_regex("tracker7.example.com", a, DEFAULT_MASK)
                .is_some()
        );
        assert!(
            p.deny_regex("x.track.example.com", a, DEFAULT_MASK)
                .is_some()
        );
        assert_eq!(p.deny_regex("racetrack.example.com", a, DEFAULT_MASK), None);
        assert_eq!(p.deny_regex("tracker.example.com", a, kids), None);
        assert_eq!(p.deny_rule("v6only.example", a, DEFAULT_MASK), None);
        assert_eq!(
            p.deny_rule("v6only.example", aaaa, DEFAULT_MASK),
            Some(RuleVerdict::Deny {
                reason: Reason::Rule {
                    id: 4,
                    pattern: "v6only.example".into()
                },
                reply: RuleReply::Mode(ResponseMode::Nodata)
            })
        );
        assert_eq!(p.deny_rule("off.example", a, DEFAULT_MASK), None);
        let ids: Vec<u32> = p
            .matching_rules("edu.games.example")
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids, vec![2, 1]);
    }

    #[test]
    fn lists_follow_groups() {
        let mut d = config();
        d.lists = vec![
            ruddi_common::dnsconfig::ListSubscription {
                name: "ads".into(),
                ..Default::default()
            },
            ruddi_common::dnsconfig::ListSubscription {
                name: "adult".into(),
                groups: vec!["kids".into()],
                ..Default::default()
            },
            ruddi_common::dnsconfig::ListSubscription {
                name: "off".into(),
                enabled: false,
                ..Default::default()
            },
        ];
        let p = Policy::from_config(&d);
        let kids = p.group_bit("kids").unwrap();
        assert_eq!(
            p.subscriptions(DEFAULT_MASK).collect::<Vec<_>>(),
            vec!["ads"]
        );
        assert_eq!(p.subscriptions(kids).collect::<Vec<_>>(), vec!["adult"]);
        assert_eq!(p.subscriptions(kids | 1).count(), 2);
        assert_eq!(p.subscriptions(0).count(), 0);
    }

    #[test]
    fn pauses_expire() {
        let p = Policy::from_config(&config());
        let kids = p.group_bit("kids").unwrap();
        let now = Instant::now();
        let mut ps = Pauses::default();
        assert!(ps.is_empty());
        ps.pause(Some("kids"), Some(60), now);
        assert_eq!(ps.state(&p, now), (false, kids));
        assert_eq!(ps.state(&p, now + Duration::from_secs(61)), (false, 0));
        ps.pause(None, None, now);
        assert!(ps.state(&p, now + Duration::from_secs(10_000)).0);
        let r = ps.report(now + Duration::from_secs(30));
        assert_eq!(r.global.unwrap().remaining_secs, None);
        assert_eq!(r.groups[0].pause.remaining_secs, Some(30));
        ps.resume(None);
        ps.resume(Some("kids"));
        assert!(ps.is_empty());
        // A pause of an unknown group has no effect on the mask.
        ps.pause(Some("gone"), None, now);
        assert_eq!(ps.state(&p, now), (false, 0));
    }
}
