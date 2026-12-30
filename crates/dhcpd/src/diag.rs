//! Problems for the diagnostics page: a small file that `ruddi-sysd` reads.
//! Written only when something changed; an empty list means all is well.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ruddi_common::dhcpproto::ScopeState;
use ruddi_common::diag::Severity;
use ruddi_common::fsutil;
use serde::Serialize;

/// The file in the daemon's runtime directory.
pub const FILE: &str = "diag.json";

/// How long a missing cable or address is normal (start-up, replugging).
const GRACE_SECS: u64 = 30;

/// What matters of a scope.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    pub name: &'a str,
    pub interface: &'a str,
    pub subnet: &'a str,
    pub state: ScopeState,
    /// Unix seconds.
    pub since: u64,
    /// Other servers, as text.
    pub others: &'a str,
    pub ignore_others: bool,
    pub pool_size: u32,
    pub pool_full: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub id: &'static str,
    pub severity: Severity,
    pub since: u64,
    pub message: String,
}

/// The problems of a scope, as id, severity and message.
fn of_scope(s: &Scope<'_>, now: u64) -> Vec<(&'static str, Severity, String)> {
    let mut out = Vec::new();
    let Scope {
        name,
        interface,
        others,
        ..
    } = s;
    if s.state == ScopeState::OtherServer {
        out.push((
            "dhcp_other_server",
            Severity::Warning,
            format!(
                "DHCP is not handing out addresses on \"{name}\" because another DHCP server \
                 answers there ({others}). Turn that one off first, usually in the router's \
                 settings."
            ),
        ));
    } else if !others.is_empty() && !s.ignore_others {
        out.push((
            "dhcp_other_server",
            Severity::Error,
            format!(
                "Another DHCP server ({others}) has appeared on \"{name}\". Devices may get \
                 wrong settings until one of the two is turned off."
            ),
        ));
    }
    let late = now.saturating_sub(s.since) >= GRACE_SECS;
    let down = match s.state {
        ScopeState::NoInterface => Some(format!(
            "DHCP cannot serve \"{name}\": there is no network interface \"{interface}\"."
        )),
        ScopeState::NoLink => Some(format!(
            "DHCP cannot serve \"{name}\": the network interface \"{interface}\" is not connected."
        )),
        ScopeState::NoAddress => Some(format!(
            "DHCP cannot serve \"{name}\": this device has no address in {}. Give it a fixed \
             address there.",
            s.subnet
        )),
        ScopeState::Failed => Some(format!(
            "DHCP cannot serve \"{name}\": the network port could not be opened."
        )),
        ScopeState::Active | ScopeState::Checking | ScopeState::OtherServer => None,
    };
    if let Some(text) = down
        && late
    {
        out.push(("dhcp_not_serving", Severity::Error, text));
    }
    if s.pool_full {
        out.push((
            "dhcp_pool_full",
            Severity::Warning,
            format!(
                "All {} addresses of \"{name}\" are in use, so new devices get none. Make the \
                 range larger or the lease time shorter.",
                s.pool_size
            ),
        ));
    }
    out
}

/// Writes the file when the problems change.
#[derive(Debug)]
pub struct Reporter {
    path: PathBuf,
    current: Vec<Problem>,
    written: bool,
}

impl Reporter {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            current: Vec::new(),
            written: false,
        }
    }

    pub fn update(&mut self, scopes: &[Scope<'_>], now: u64) {
        let mut all: BTreeMap<&'static str, Problem> = BTreeMap::new();
        for (id, severity, message) in scopes.iter().flat_map(|s| of_scope(s, now)) {
            match all.get_mut(id) {
                // The same problem in several scopes is one entry.
                Some(p) => {
                    p.severity = p.severity.max(severity);
                    p.message.push(' ');
                    p.message.push_str(&message);
                }
                None => {
                    let since = self
                        .current
                        .iter()
                        .find(|p| p.id == id)
                        .map_or(now, |p| p.since);
                    all.insert(
                        id,
                        Problem {
                            id,
                            severity,
                            since,
                            message,
                        },
                    );
                }
            }
        }
        let new: Vec<Problem> = all.into_values().collect();
        if self.written && new == self.current {
            return;
        }
        let json = serde_json::to_vec(&new).unwrap_or_else(|_| b"[]".to_vec());
        match fsutil::write_atomic(&self.path, &json, 0o644) {
            Ok(()) => self.written = true,
            Err(e) => {
                // Said once; retried on the next change or tick.
                if self.written || new != self.current {
                    tracing::warn!(file = %self.path.display(), error = %e, "not written");
                }
                self.written = false;
            }
        }
        self.current = new;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn file_follows_the_problems() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("diag.json");
        let read = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
        };
        let mut r = Reporter::new(path.clone());
        let ok = Scope {
            name: "lan",
            interface: "ethernet",
            subnet: "192.168.1.0/24",
            state: ScopeState::Active,
            since: 1000,
            others: "",
            ignore_others: false,
            pool_size: 100,
            pool_full: false,
        };
        r.update(&[ok], 1000);
        assert_eq!(read(), serde_json::json!([]));

        let silent = Scope {
            state: ScopeState::OtherServer,
            others: "192.168.1.1",
            ..ok
        };
        r.update(&[silent], 1005);
        r.update(&[silent], 1010);
        let v = read();
        assert_eq!(v[0]["id"], "dhcp_other_server");
        assert_eq!(v[0]["severity"], "warning");
        assert_eq!(v[0]["since"], 1005);
        assert!(v[0]["message"].as_str().unwrap().contains("192.168.1.1"));

        // Two servers on purpose are no problem.
        let shared = Scope {
            others: "192.168.1.1",
            ignore_others: true,
            ..ok
        };
        r.update(&[shared], 1010);
        assert_eq!(read(), serde_json::json!([]));

        // A cable that is out for a moment is none either.
        let unplugged = Scope {
            state: ScopeState::NoLink,
            ..ok
        };
        r.update(&[unplugged], 1029);
        assert_eq!(read(), serde_json::json!([]));
        let full = Scope {
            name: "guests",
            pool_full: true,
            ..ok
        };
        r.update(&[unplugged, full], 1030);
        let v = read();
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert_eq!(v[0]["id"], "dhcp_not_serving");
        assert_eq!(v[1]["id"], "dhcp_pool_full");
    }
}
