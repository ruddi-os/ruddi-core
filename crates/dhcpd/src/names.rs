//! Device names for the local domain. A name comes from `dhcp.hosts`, else
//! from what the device calls itself, cleaned up to one DNS label.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use ruddi_common::dhcpconfig::Mac;
use ruddi_common::dhcpproto::{DeviceName, DeviceNames};

/// Names no device may give itself. Computers look up `wpad` and `isatap`
/// by themselves and trust the answer (proxy, tunnel), so a device with such
/// a name could redirect others' traffic.
const REFUSED: &[&str] = &["localhost", "wpad", "isatap", "local", "localdomain"];

/// What a device calls itself, as a DNS label: the part before the first
/// dot, lowercase, spaces and `_` as `-`, other characters dropped.
pub fn clean(raw: &str) -> Option<String> {
    let mut out = String::new();
    for c in raw.split('.').next().unwrap_or("").trim().chars() {
        match c {
            'a'..='z' | '0'..='9' => out.push(c),
            'A'..='Z' => out.push(c.to_ascii_lowercase()),
            ' ' | '_' | '-' if !out.is_empty() && !out.ends_with('-') => out.push('-'),
            _ => {}
        }
        if out.len() == 63 {
            break;
        }
    }
    let out = out.trim_end_matches('-');
    (!out.is_empty() && !REFUSED.contains(&out)).then(|| out.to_string())
}

/// A device that may get a name.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    /// Name from `dhcp.hosts`.
    pub configured: Option<&'a str>,
    /// Name the device sent.
    pub sent: Option<&'a str>,
    /// Older devices keep a name that a newer one asks for too.
    pub first_seen: u64,
}

/// Gives each name out once. Configured names always win, and a device can
/// take neither those nor `own`, this device's host name.
pub fn assign(own: &str, configured: &HashSet<&str>, devices: &[Candidate<'_>]) -> DeviceNames {
    let mut order: Vec<&Candidate<'_>> = devices.iter().collect();
    order.sort_by_key(|d| (d.first_seen, d.ip));
    let mut taken: HashMap<String, Mac> = HashMap::new();
    let mut out: Vec<DeviceName> = Vec::with_capacity(devices.len());
    for d in order {
        let name = match d.configured {
            Some(n) => Some(n.to_string()),
            None => d.sent.and_then(clean).filter(|n| {
                n != own
                    && !configured.contains(n.as_str())
                    && *taken.entry(n.clone()).or_insert(d.mac) == d.mac
            }),
        };
        out.push(DeviceName {
            ip: d.ip,
            mac: d.mac,
            name,
        });
    }
    out.sort_by_key(|d| d.ip);
    DeviceNames { devices: out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaning() {
        for (raw, want) in [
            ("Jane's iPhone", Some("janes-iphone")),
            ("DESKTOP-7AB", Some("desktop-7ab")),
            ("nas.local", Some("nas")),
            ("my_tv  2", Some("my-tv-2")),
            ("--x--", Some("x")),
            ("WPAD", None),
            ("wpad.example", None),
            ("localhost", None),
            ("...", None),
            ("", None),
            ("***", None),
        ] {
            assert_eq!(clean(raw).as_deref(), want, "{raw}");
        }
        assert_eq!(clean(&"a".repeat(100)).map(|s| s.len()), Some(63));
        let cut = clean(&format!("{}-b", "a".repeat(62)));
        assert_eq!(cut.map(|s| s.len()), Some(62));
    }

    #[test]
    fn each_name_has_one_owner() {
        let c = |last: u8, configured, sent, first_seen| Candidate {
            ip: Ipv4Addr::new(10, 0, 0, last),
            mac: Mac([2, 0, 0, 0, 0, last]),
            configured,
            sent,
            first_seen,
        };
        let devices = [
            c(1, None, Some("phone"), 20),
            c(2, None, Some("Phone"), 10),
            c(3, Some("nas"), Some("synology"), 30),
            c(4, None, Some("nas"), 1),
            c(5, None, Some("ruddi"), 1),
            c(6, None, None, 1),
        ];
        let n = assign("ruddi", &HashSet::from(["nas"]), &devices);
        let names: Vec<_> = n.devices.iter().map(|d| d.name.as_deref()).collect();
        assert_eq!(names, [None, Some("phone"), Some("nas"), None, None, None]);
    }
}
