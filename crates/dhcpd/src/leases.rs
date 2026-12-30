//! The lease table and its file.
//!
//! In memory, end times are monotonic, so a clock that jumps forward when
//! NTP syncs (a Pi has no battery-backed clock) ends no lease early. The
//! file holds Unix times. After a power cut the clock starts behind, which
//! only keeps leases a little longer.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use ruddi_common::dhcpconfig::{DhcpConfig, Mac, Subnet};
use serde::{Deserialize, Serialize};

/// Milliseconds on the monotonic clock (any fixed starting point).
pub type Ms = i64;

/// The current time on both clocks.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub mono: Ms,
    /// Unix seconds.
    pub unix: u64,
}

impl Now {
    /// The Unix time of a monotonic time.
    pub fn unix_at(self, t: Ms) -> u64 {
        let delta = (t - self.mono).div_euclid(1000);
        self.unix.saturating_add_signed(delta)
    }

    fn mono_at(self, unix: u64) -> Ms {
        let delta = i64::try_from(unix)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(self.unix).unwrap_or(i64::MAX));
        self.mono.saturating_add(delta.saturating_mul(1000))
    }
}

/// Who a lease belongs to: the client identifier if the client sends one,
/// else its hardware address (RFC 2131 section 4.2). Devices with a fixed
/// address always count by hardware address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ClientKey {
    Id(Vec<u8>),
    Mac(Mac),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub key: ClientKey,
    pub mac: Mac,
    /// As sent by the client.
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
    pub expires: Ms,
    /// Not a lease: another device was seen using the address. It is left
    /// alone until `expires`.
    pub conflict: bool,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
}

impl Lease {
    pub fn is_active(&self, now: Now) -> bool {
        !self.conflict && self.expires > now.mono
    }

    /// The address cannot be given to anybody else.
    pub fn is_held(&self, now: Now) -> bool {
        self.expires > now.mono
    }
}

/// Ended leases are remembered this long, so a device that comes back gets
/// its old address.
const REMEMBER: Ms = 30 * 24 * 3600 * 1000;

#[derive(Debug, Default)]
pub struct LeaseTable {
    by_ip: BTreeMap<Ipv4Addr, Lease>,
    by_key: HashMap<ClientKey, Vec<Ipv4Addr>>,
}

impl LeaseTable {
    pub fn get(&self, ip: Ipv4Addr) -> Option<&Lease> {
        self.by_ip.get(&ip)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Lease> {
        self.by_ip.values()
    }

    pub fn len(&self) -> usize {
        self.by_ip.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ip.is_empty()
    }

    /// The client's address in a subnet, whether or not it has ended.
    pub fn of_client(&self, key: &ClientKey, subnet: Subnet) -> Option<&Lease> {
        self.by_key
            .get(key)?
            .iter()
            .filter(|ip| subnet.contains(**ip))
            .find_map(|ip| self.by_ip.get(ip))
            .filter(|l| !l.conflict)
    }

    /// Adds or replaces the entry of `lease.ip`.
    pub fn insert(&mut self, lease: Lease) {
        self.remove(lease.ip);
        self.by_key
            .entry(lease.key.clone())
            .or_default()
            .push(lease.ip);
        self.by_ip.insert(lease.ip, lease);
    }

    pub fn remove(&mut self, ip: Ipv4Addr) -> Option<Lease> {
        let old = self.by_ip.remove(&ip)?;
        if let Some(ips) = self.by_key.get_mut(&old.key) {
            ips.retain(|i| *i != ip);
            if ips.is_empty() {
                self.by_key.remove(&old.key);
            }
        }
        Some(old)
    }

    pub fn set_expires(&mut self, ip: Ipv4Addr, at: Ms) {
        if let Some(l) = self.by_ip.get_mut(&ip) {
            l.expires = at;
        }
    }

    /// Drops entries that ended long ago.
    pub fn prune(&mut self, now: Now) {
        let old: Vec<Ipv4Addr> = self
            .iter()
            .filter(|l| l.expires < now.mono - REMEMBER)
            .map(|l| l.ip)
            .collect();
        for ip in old {
            self.remove(ip);
        }
    }

    /// The file's content.
    pub fn to_json(&self, now: Now) -> Vec<u8> {
        let file = File {
            version: FILE_VERSION,
            saved: now.unix,
            leases: self
                .iter()
                .map(|l| FileLease {
                    ip: l.ip,
                    mac: l.mac,
                    client_id: match &l.key {
                        ClientKey::Id(id) => Some(hex(id)),
                        ClientKey::Mac(_) => None,
                    },
                    hostname: l.hostname.clone(),
                    vendor_class: l.vendor_class.clone(),
                    expires: now.unix_at(l.expires),
                    conflict: l.conflict,
                    first_seen: l.first_seen,
                    last_seen: l.last_seen,
                })
                .collect(),
        };
        // Plain structs of strings and numbers: cannot fail.
        serde_json::to_vec_pretty(&file).unwrap_or_default()
    }

    /// Reads the file. Entries that make no sense are skipped, unknown
    /// fields ignored, so a file from a newer or older release still loads.
    /// Returns the table and the number of skipped entries.
    pub fn from_json(bytes: &[u8], now: Now) -> Result<(Self, usize), serde_json::Error> {
        let file: LooseFile = serde_json::from_slice(bytes)?;
        let mut table = Self::default();
        let mut skipped = 0;
        // No lease can last longer than this, whatever the clock said when
        // it was written.
        let latest = now.mono + Ms::from(*DhcpConfig::LEASE_SECS.end()) * 1000;
        for v in file.leases {
            let entry = serde_json::from_value::<FileLease>(v).ok().and_then(|f| {
                let key = match &f.client_id {
                    Some(h) => ClientKey::Id(unhex(h)?),
                    None => ClientKey::Mac(f.mac),
                };
                (f.mac.is_unicast() && !f.ip.is_unspecified()).then(|| Lease {
                    ip: f.ip,
                    key,
                    mac: f.mac,
                    hostname: f.hostname,
                    vendor_class: f.vendor_class,
                    expires: now.mono_at(f.expires).min(latest),
                    conflict: f.conflict,
                    first_seen: f.first_seen,
                    last_seen: f.last_seen,
                })
            });
            match entry {
                Some(l) if table.len() < MAX_ENTRIES => table.insert(l),
                _ => skipped += 1,
            }
        }
        Ok((table, skipped))
    }
}

/// Automatic and fixed addresses together.
const MAX_ENTRIES: usize = DhcpConfig::MAX_ADDRESSES as usize + DhcpConfig::MAX_HOSTS;
/// Largest lease file read back.
pub const MAX_FILE: u64 = 16 * 1024 * 1024;
const FILE_VERSION: u32 = 1;

#[derive(Serialize)]
struct File {
    version: u32,
    saved: u64,
    leases: Vec<FileLease>,
}

#[derive(Deserialize)]
struct LooseFile {
    #[serde(default)]
    leases: Vec<serde_json::Value>,
}

#[derive(Serialize, Deserialize)]
struct FileLease {
    ip: Ipv4Addr,
    mac: Mac,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vendor_class: Option<String>,
    /// Unix seconds.
    expires: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    conflict: bool,
    #[serde(default)]
    first_seen: u64,
    #[serde(default)]
    last_seen: u64,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const NOW: Now = Now {
        mono: 5_000,
        unix: 1_800_000_000,
    };

    fn lease(last: u8, key: ClientKey, expires: Ms) -> Lease {
        Lease {
            ip: Ipv4Addr::new(192, 168, 1, last),
            key,
            mac: Mac([2, 0, 0, 0, 0, last]),
            hostname: Some("pc".into()),
            vendor_class: None,
            expires,
            conflict: false,
            first_seen: 1,
            last_seen: 2,
        }
    }

    #[test]
    fn file_round_trip_over_a_restart() {
        let mut t = LeaseTable::default();
        t.insert(lease(10, ClientKey::Id(vec![1, 0xab]), 5_000 + 60_000));
        t.insert(lease(11, ClientKey::Mac(Mac([2, 0, 0, 0, 0, 11])), 1_000));
        let json = t.to_json(NOW);
        // The daemon restarts 20 s later; its monotonic clock starts over.
        let later = Now {
            mono: 0,
            unix: NOW.unix + 20,
        };
        let (t2, skipped) = LeaseTable::from_json(&json, later).unwrap();
        assert_eq!(skipped, 0);
        let l = t2.get(Ipv4Addr::new(192, 168, 1, 10)).unwrap();
        assert_eq!(l.key, ClientKey::Id(vec![1, 0xab]));
        assert_eq!(l.expires, 40_000);
        assert!(l.is_active(later));
        assert!(
            !t2.get(Ipv4Addr::new(192, 168, 1, 11))
                .unwrap()
                .is_active(later)
        );
    }

    #[test]
    fn bad_entries_are_skipped() {
        let json = br#"{"version":9,"new":true,"leases":[
            {"ip":"192.168.1.5","mac":"02:00:00:00:00:01","expires":1800000100,"later":1},
            {"ip":"nonsense","mac":"02:00:00:00:00:01","expires":1},
            {"ip":"192.168.1.6","mac":"ff:ff:ff:ff:ff:ff","expires":1},
            {"ip":"192.168.1.7","mac":"02:00:00:00:00:02","client_id":"x","expires":1},
            {"ip":"192.168.1.8","mac":"02:00:00:00:00:03","expires":99999999999999}
        ]}"#;
        let (t, skipped) = LeaseTable::from_json(json, NOW).unwrap();
        assert_eq!((t.len(), skipped), (2, 3));
        let far = t.get(Ipv4Addr::new(192, 168, 1, 8)).unwrap();
        assert_eq!(far.expires, 5_000 + 31_536_000_000);
        assert!(LeaseTable::from_json(b"{\"leases\":[", NOW).is_err());
    }

    #[test]
    fn index_follows_changes() {
        let net = Subnet::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let k = ClientKey::Id(vec![7]);
        let mut t = LeaseTable::default();
        t.insert(lease(10, k.clone(), 1));
        assert!(t.of_client(&k, net).is_some());
        // Another client takes the address.
        t.insert(lease(10, ClientKey::Id(vec![8]), 1));
        assert!(t.of_client(&k, net).is_none());
        assert!(t.by_key.len() == 1);
        t.prune(Now {
            mono: REMEMBER + 2,
            unix: 0,
        });
        assert!(t.is_empty() && t.by_key.is_empty());
    }
}
