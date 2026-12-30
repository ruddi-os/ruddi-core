//! One answered DNS query, as `ruddi-dnsd` hands it to the history store
//! (`ruddi-history`) and as the control socket returns the newest ones
//! that are not on disk yet.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// What happened to a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryStatus {
    /// Answered by an upstream.
    Forwarded,
    /// Answered from the cache (serve-stale answers too).
    Cached,
    /// Answered from local data: records, DHCP names, the device's own
    /// name, special-use names, private reverse zones.
    Local,
    /// Blocked by a list, a rule, CNAME inspection, rebinding protection
    /// or a special-domain setting.
    Blocked,
    /// Refused because the client is over its rate limit.
    RateLimited,
}

impl QueryStatus {
    pub const ALL: [QueryStatus; 5] = [
        QueryStatus::Forwarded,
        QueryStatus::Cached,
        QueryStatus::Local,
        QueryStatus::Blocked,
        QueryStatus::RateLimited,
    ];

    /// `true` when the client did not get the real answer.
    pub fn is_blocked(self) -> bool {
        matches!(self, QueryStatus::Blocked | QueryStatus::RateLimited)
    }
}

/// Which part of the policy decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonKind {
    /// A block list; `source` is the list name.
    List,
    /// An exact or subtree rule; `source` is the rule id.
    Rule,
    /// A regex rule; `source` is the rule id.
    Regex,
    /// A special-domain setting (browser and relay canaries).
    Special,
    /// The client's rate limit.
    RateLimit,
    /// A private address in the answer for a public name.
    Rebinding,
    /// Let through by an allow list (`source` is the list name) although a
    /// block list or rule matched.
    AllowList,
    /// Let through by an allow rule (`source` is the rule id).
    AllowRule,
}

/// Why a query was blocked, or explicitly allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub kind: ReasonKind,
    /// List name or rule id, see [`ReasonKind`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Set when the match was on a CNAME target in the answer and not on
    /// the queried name itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<String>,
}

impl Reason {
    pub fn new(kind: ReasonKind) -> Self {
        Self {
            kind,
            source: None,
            cname: None,
        }
    }

    pub fn from_source(kind: ReasonKind, source: impl Into<String>) -> Self {
        Self {
            source: Some(source.into()),
            ..Self::new(kind)
        }
    }

    #[must_use]
    pub fn via_cname(mut self, target: impl Into<String>) -> Self {
        self.cname = Some(target.into());
        self
    }
}

/// DNSSEC state of the answer. Without own validation this is the
/// upstream's AD bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Dnssec {
    #[default]
    Unknown,
    Secure,
    Insecure,
    Bogus,
}

/// A MAC address, written `aa:bb:cc:dd:ee:ff`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for Mac {
    type Err = String;

    /// Six hex bytes separated by `:` or `-`.
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not a MAC address");
        let mut out = [0u8; 6];
        let mut parts = s.trim().split([':', '-']);
        for b in &mut out {
            let p = parts.next().ok_or_else(bad)?;
            if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(bad());
            }
            *b = u8::from_str_radix(p, 16).map_err(|_| bad())?;
        }
        match parts.next() {
            None => Ok(Self(out)),
            Some(_) => Err(bad()),
        }
    }
}

impl Serialize for Mac {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// One query. `ruddi-dnsd` fills in everything it knows; the recorder
/// applies the privacy settings before anything is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryRecord {
    /// Arrival time, unix milliseconds.
    pub time_ms: i64,
    /// Client address (IPv4-mapped IPv6 is stored as IPv4).
    pub client: IpAddr,
    /// The client's MAC address, if known (neighbour table or DHCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    /// Policy group that decided, if not the default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Queried name, lowercase, without the trailing dot; the root is `""`.
    pub qname: String,
    /// Query type number (RFC 1035 and later).
    pub qtype: u16,
    pub status: QueryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    /// The upstream that answered, as written in `dns.upstreams`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Time from arrival to answer, microseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_us: Option<u32>,
    /// Response code number, extended codes included.
    pub rcode: u16,
    #[serde(default)]
    pub dnssec: Dnssec,
}

/// A [`QueryRecord`] with its position in the log. Ids grow by one per
/// query and continue across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggedQuery {
    pub id: u64,
    #[serde(flatten)]
    pub record: QueryRecord,
}

/// The newest queries that are still in RAM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HistoryTail {
    /// Every query up to this id is in the history file (or was dropped).
    pub flushed_id: u64,
    /// The newest id there is; 0 while that is not known. Below an id seen
    /// before: dnsd crashed, and the queries it had not written are gone.
    #[serde(default)]
    pub last_id: u64,
    /// Queries after the requested id, oldest first.
    pub queries: Vec<LoggedQuery>,
    /// More queries are waiting; ask again after the last id.
    #[serde(default)]
    pub more: bool,
    pub health: HistoryHealth,
}

/// State of the history store, for the UI notice and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HistoryHealth {
    pub state: HistoryState,
    /// The last store error, if the state is not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The last file that was set aside, for example after an unclean
    /// shutdown damaged it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_aside: Option<SetAside>,
    /// Queries lost since start because the store could not keep up.
    #[serde(default)]
    pub dropped: u64,
    /// Size of the history file.
    #[serde(default)]
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HistoryState {
    /// Not opened yet.
    #[default]
    Starting,
    Ok,
    /// Turned off in the settings.
    Off,
    /// The file cannot be written; recent queries are kept in RAM only.
    MemoryOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAside {
    /// Unix seconds.
    pub at: u64,
    pub why: SetAsideReason,
    /// File name inside the history directory.
    pub file: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetAsideReason {
    /// Failed the integrity check or is not a database.
    Damaged,
    /// Written by a newer release (after a rollback). Used again by a
    /// release that understands it.
    Newer,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_text_form() {
        let m: Mac = "AA-bb:0c:DD:ee:01".parse().unwrap();
        assert_eq!(m.to_string(), "aa:bb:0c:dd:ee:01");
        for bad in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "a:b:c:d:e:f",
            "aa:bb:cc:dd:ee:+f",
            "gg:bb:cc:dd:ee:ff",
        ] {
            assert!(bad.parse::<Mac>().is_err(), "{bad}");
        }
    }

    #[test]
    fn wire_format_is_compact_and_tolerant() {
        let q = LoggedQuery {
            id: 9,
            record: QueryRecord {
                time_ms: 1_800_000_000_123,
                client: "192.168.1.5".parse().unwrap(),
                mac: Some(Mac([2, 0, 0, 0, 0, 1])),
                group: None,
                qname: "ads.example".into(),
                qtype: 1,
                status: QueryStatus::Blocked,
                reason: Some(Reason::from_source(ReasonKind::List, "ads").via_cname("t.example")),
                upstream: None,
                latency_us: Some(120),
                rcode: 0,
                dnssec: Dnssec::Unknown,
            },
        };
        let j = serde_json::to_string(&q).unwrap();
        assert_eq!(
            j,
            r#"{"id":9,"time_ms":1800000000123,"client":"192.168.1.5","mac":"02:00:00:00:00:01","qname":"ads.example","qtype":1,"status":"blocked","reason":{"kind":"list","source":"ads","cname":"t.example"},"latency_us":120,"rcode":0,"dnssec":"unknown"}"#
        );
        assert_eq!(serde_json::from_str::<LoggedQuery>(&j).unwrap(), q);
    }
}
