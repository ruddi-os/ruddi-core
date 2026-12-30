//! The local zone: records from `[[dns.records]]`, automatic PTR records
//! for local A/AAAA records, and the device's own name.

use std::collections::HashMap;
use std::net::IpAddr;

use ruddi_common::dnsconfig::{DnsConfig, RecordData, in_zone};

use crate::names;

/// Lookup result in local data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Records for the name with their TTLs (a CNAME chain followed
    /// inside local data comes first, in order).
    Records(Vec<(String, RecordData, u32)>),
    /// The name exists locally but has no record of the type.
    NoData,
    /// The name is in the local domain but does not exist.
    NxDomain,
    /// Not local data: continue with policy and forwarding.
    NotLocal,
}

/// Record types the local zone answers (matching `RecordData`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QType {
    A,
    Aaaa,
    Cname,
    Ptr,
    Mx,
    Srv,
    Txt,
    Other,
}

impl QType {
    fn matches(self, d: &RecordData) -> bool {
        matches!(
            (self, d),
            (QType::A, RecordData::A(_))
                | (QType::Aaaa, RecordData::Aaaa(_))
                | (QType::Cname, RecordData::Cname(_))
                | (QType::Ptr, RecordData::Ptr(_))
                | (QType::Mx, RecordData::Mx { .. })
                | (QType::Srv, RecordData::Srv { .. })
                | (QType::Txt, RecordData::Txt(_))
        )
    }
}

/// Maximum CNAME hops followed inside local data.
const MAX_CHAIN: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct LocalZone {
    domain: String,
    records: HashMap<String, Vec<(RecordData, u32)>>,
    /// Reverse name -> target, from local A/AAAA and explicit PTR records.
    ptr: HashMap<String, String>,
}

impl LocalZone {
    pub fn from_config(d: &DnsConfig) -> Self {
        let domain = d.local_domain();
        let mut records: HashMap<String, Vec<(RecordData, u32)>> = HashMap::new();
        let mut ptr = HashMap::new();
        for r in &d.records {
            let Ok(data) = r.data(&domain) else { continue };
            let owner = r.owner(&domain);
            match &data {
                RecordData::A(a) => {
                    ptr.entry(names::reverse_name(IpAddr::V4(*a)))
                        .or_insert_with(|| owner.clone());
                }
                RecordData::Aaaa(a) => {
                    ptr.entry(names::reverse_name(IpAddr::V6(*a)))
                        .or_insert_with(|| owner.clone());
                }
                _ => {}
            }
            let ttl = if r.ttl == 0 { d.local_ttl } else { r.ttl };
            records.entry(owner).or_default().push((data, ttl));
        }
        // Explicit PTR records win over automatic ones.
        for (owner, data) in &records {
            for (d, _) in data {
                if let RecordData::Ptr(t) = d {
                    ptr.insert(owner.clone(), t.clone());
                }
            }
        }
        Self {
            domain,
            records,
            ptr,
        }
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The PTR target for a reverse name, if local data has one.
    pub fn ptr(&self, reverse: &str) -> Option<&str> {
        self.ptr.get(reverse).map(String::as_str)
    }

    /// Whether there are records at exactly this name.
    pub fn has_records(&self, name: &str) -> bool {
        self.records.contains_key(name)
    }

    pub fn lookup(&self, name: &str, qtype: QType) -> Lookup {
        let mut out = Vec::new();
        let mut cur = name.to_string();
        for _ in 0..MAX_CHAIN {
            let Some(data) = self.records.get(&cur) else {
                break;
            };
            let hits: Vec<_> = data.iter().filter(|(d, _)| qtype.matches(d)).collect();
            if !hits.is_empty() {
                out.extend(
                    hits.into_iter()
                        .map(|(d, ttl)| (cur.clone(), d.clone(), *ttl)),
                );
                return Lookup::Records(out);
            }
            let cname = data.iter().find_map(|(d, ttl)| match d {
                RecordData::Cname(t) => Some((t.clone(), *ttl)),
                _ => None,
            });
            match cname {
                Some((t, ttl)) => {
                    out.push((cur.clone(), RecordData::Cname(t.clone()), ttl));
                    cur = t;
                }
                None => return Lookup::NoData,
            }
        }
        if !out.is_empty() {
            // A chain that leaves local data: answer what we have; the
            // client resolves the rest of the chain itself.
            return Lookup::Records(out);
        }
        if in_zone(name, &self.domain) {
            // The apex and names with children exist without records.
            let has_children = self.records.keys().any(|k| k != name && in_zone(k, name));
            if name == self.domain || has_children {
                return Lookup::NoData;
            }
            return Lookup::NxDomain;
        }
        Lookup::NotLocal
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ruddi_common::dnsconfig::LocalRecord;

    fn zone() -> LocalZone {
        let rec = |n: &str, t: &str, v: &str| LocalRecord {
            name: n.into(),
            rtype: t.into(),
            value: v.into(),
            ..LocalRecord::default()
        };
        LocalZone::from_config(&DnsConfig {
            records: vec![
                rec("nas.home.arpa", "A", "192.168.1.10"),
                LocalRecord {
                    ttl: 300,
                    ..rec("printer", "A", "192.168.1.20")
                },
                rec("files", "CNAME", "nas"),
                rec("www", "CNAME", "www.example.com"),
                rec("router.lan", "A", "192.168.1.1"),
                rec("_ipp._tcp.printer.home.arpa", "SRV", "0 0 631 printer"),
            ],
            ..DnsConfig::default()
        })
    }

    #[test]
    fn answers_local_names() {
        let z = zone();
        assert_eq!(
            z.lookup("nas.home.arpa", QType::A),
            Lookup::Records(vec![(
                "nas.home.arpa".into(),
                RecordData::A("192.168.1.10".parse().unwrap()),
                60
            )])
        );
        assert_eq!(z.lookup("nas.home.arpa", QType::Aaaa), Lookup::NoData);
        assert_eq!(z.lookup("nothing.home.arpa", QType::A), Lookup::NxDomain);
        assert_eq!(z.lookup("home.arpa", QType::A), Lookup::NoData);
        assert_eq!(z.lookup("_tcp.printer.home.arpa", QType::A), Lookup::NoData);
        assert_eq!(z.lookup("www.example.com", QType::A), Lookup::NotLocal);
        assert!(matches!(
            z.lookup("router.lan", QType::A),
            Lookup::Records(_)
        ));
    }

    #[test]
    fn follows_cname_chains() {
        let z = zone();
        let Lookup::Records(r) = z.lookup("files.home.arpa", QType::A) else {
            panic!()
        };
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].1, RecordData::Cname("nas.home.arpa".into()));
        assert_eq!(r[1].0, "nas.home.arpa");
        // A chain that leaves the local data stops at the CNAME.
        let Lookup::Records(r) = z.lookup("www.home.arpa", QType::A) else {
            panic!()
        };
        assert_eq!(
            r,
            vec![(
                "www.home.arpa".into(),
                RecordData::Cname("www.example.com".into()),
                60
            )]
        );
    }

    #[test]
    fn automatic_ptr() {
        let z = zone();
        assert_eq!(z.ptr("10.1.168.192.in-addr.arpa"), Some("nas.home.arpa"));
        assert_eq!(
            z.ptr("20.1.168.192.in-addr.arpa"),
            Some("printer.home.arpa")
        );
        assert_eq!(z.ptr("99.1.168.192.in-addr.arpa"), None);
        let Lookup::Records(r) = z.lookup("printer.home.arpa", QType::A) else {
            panic!()
        };
        assert_eq!(r[0].2, 300, "own TTL");
    }
}
