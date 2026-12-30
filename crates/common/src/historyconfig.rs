//! `[dns.history]` in `config.toml`: what the query history keeps, for how
//! long, and what it never sees.

use serde::{Deserialize, Serialize};

use crate::config::{Profile, is_domain_name};
use crate::dnsconfig::Prefix;

/// How much of each query is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Privacy {
    /// Names and clients.
    #[default]
    Full,
    /// Names, but not who asked.
    HideClients,
    /// Clients, but not what they asked for.
    HideDomains,
    /// Only totals per hour: neither names nor clients.
    Totals,
    /// Nothing at all.
    Off,
}

impl Privacy {
    pub fn keeps_domains(self) -> bool {
        matches!(self, Privacy::Full | Privacy::HideClients)
    }

    pub fn keeps_clients(self) -> bool {
        matches!(self, Privacy::Full | Privacy::HideDomains)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct HistoryConfig {
    pub privacy: Privacy,
    /// Days to keep single queries. 0: automatic (30, or 7 on `lite`).
    pub query_days: u16,
    /// Days to keep statistics (totals, top names and clients).
    pub stats_days: u16,
    /// Largest size of the history file in MiB. The oldest queries go
    /// first. 0: automatic (256, or 64 on `lite`).
    pub max_mib: u32,
    /// Seconds between writes to the card. Queries in between are in RAM
    /// (and already visible); a power cut loses them. 0: automatic
    /// (60, or 180 on `lite`).
    pub flush_secs: u16,
    /// Clients (address or prefix) that are never recorded or counted.
    pub exclude_clients: Vec<String>,
    /// Domains, with everything under them, that are never recorded or
    /// counted.
    pub exclude_domains: Vec<String>,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            privacy: Privacy::Full,
            query_days: 0,
            stats_days: 365,
            max_mib: 0,
            flush_secs: 0,
            exclude_clients: Vec::new(),
            exclude_domains: Vec::new(),
        }
    }
}

/// [`HistoryConfig`] with the automatic values filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub query_days: u16,
    pub stats_days: u16,
    pub max_bytes: u64,
    pub flush_secs: u16,
}

impl HistoryConfig {
    pub const MAX_EXCLUDES: usize = 256;

    pub fn limits(&self, profile: Profile) -> Limits {
        let lite = profile == Profile::Lite;
        let auto = |v: u16, standard: u16, small: u16| match v {
            0 if lite => small,
            0 => standard,
            v => v,
        };
        let mib = match self.max_mib {
            0 if lite => 64,
            0 => 256,
            v => v,
        };
        let query_days = auto(self.query_days, 30, 7);
        Limits {
            query_days,
            stats_days: self.stats_days.max(query_days),
            max_bytes: u64::from(mib) * 1024 * 1024,
            flush_secs: auto(self.flush_secs, 60, 180),
        }
    }
}

pub(crate) fn validate(h: &HistoryConfig, bad: &mut impl FnMut(&str, String)) {
    if h.query_days > 3650 {
        bad("dns.history.query_days", "at most 3650".into());
    }
    if h.stats_days == 0 || h.stats_days > 3650 {
        bad("dns.history.stats_days", "must be 1-3650".into());
    }
    if h.max_mib != 0 && !(8..=65_536).contains(&h.max_mib) {
        bad(
            "dns.history.max_mib",
            "must be 8-65536, or 0 for automatic".into(),
        );
    }
    if h.flush_secs != 0 && !(5..=3600).contains(&h.flush_secs) {
        bad(
            "dns.history.flush_secs",
            "must be 5-3600, or 0 for automatic".into(),
        );
    }
    for (key, list) in [
        ("exclude_clients", &h.exclude_clients),
        ("exclude_domains", &h.exclude_domains),
    ] {
        if list.len() > HistoryConfig::MAX_EXCLUDES {
            bad(
                &format!("dns.history.{key}"),
                format!("at most {} entries", HistoryConfig::MAX_EXCLUDES),
            );
        }
    }
    for (i, c) in h.exclude_clients.iter().enumerate() {
        if let Err(m) = c.parse::<Prefix>() {
            bad(&format!("dns.history.exclude_clients[{i}]"), m);
        }
    }
    for (i, d) in h.exclude_domains.iter().enumerate() {
        if !is_domain_name(d) {
            bad(
                &format!("dns.history.exclude_domains[{i}]"),
                format!("{d:?} is not a domain name"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    #[test]
    fn automatic_values_follow_the_profile() {
        let h = HistoryConfig::default();
        let l = h.limits(Profile::Lite);
        assert_eq!(
            (l.query_days, l.max_bytes >> 20, l.flush_secs),
            (7, 64, 180)
        );
        let s = h.limits(Profile::Standard);
        assert_eq!(
            (s.query_days, s.max_bytes >> 20, s.flush_secs),
            (30, 256, 60)
        );
        let own = HistoryConfig {
            query_days: 90,
            stats_days: 10,
            ..HistoryConfig::default()
        };
        // Statistics never go before the queries they were made from.
        assert_eq!(own.limits(Profile::Lite).stats_days, 90);
    }

    #[test]
    fn settings_are_checked() {
        let ok = "schema = 1\n[dns.history]\nprivacy = \"hide_clients\"\nquery_days = 3\n\
                  exclude_clients = [\"192.168.1.0/28\"]\nexclude_domains = [\"example.org\"]\n";
        let c = config::parse(ok).unwrap().config;
        assert_eq!(c.dns.history.privacy, Privacy::HideClients);
        let bad = "schema = 1\n[dns.history]\nstats_days = 0\nmax_mib = 1\nflush_secs = 1\n\
                   exclude_clients = [\"nas\"]\nexclude_domains = [\"a b\"]\n";
        let config::ConfigError::Invalid(p) = config::parse(bad).unwrap_err() else {
            panic!("expected validation problems");
        };
        let paths: Vec<_> = p.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "dns.history.stats_days",
                "dns.history.max_mib",
                "dns.history.flush_secs",
                "dns.history.exclude_clients[0]",
                "dns.history.exclude_domains[0]",
            ]
        );
    }
}
