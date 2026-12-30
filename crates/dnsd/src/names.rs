//! Name and address classification: special-use names that are never
//! forwarded, private reverse zones, and private addresses for rebinding
//! protection. Names here are canonical: lowercase, no trailing dot.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::rr::RecordType;

use ruddi_common::dnsconfig::{SpecialDomains, in_zone};

/// How a name must be handled before any policy or forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Special {
    /// `localhost` and below (RFC 6761 6.3): loopback addresses.
    Localhost,
    /// Never exists: `invalid`, `test`, `local` (mDNS), `onion` (RFC 6761,
    /// 6762, 7686) and similar. Answered NXDOMAIN without forwarding.
    NeverExists,
    /// Firefox's DoH canary and iCloud Private Relay names: NXDOMAIN, so
    /// devices keep using this resolver (and its filtering).
    Canary,
    /// `resolver.arpa` (RFC 9462, DDR): never forwarded; no encrypted
    /// DNS is offered, so there is no data.
    ResolverArpa,
}

/// TLDs that never resolve on the public DNS. `local` and `test` only by
/// default: see [`is_configurable`].
const NEVER_EXISTS: &[&str] = &["invalid", "test", "local", "onion", "alt"];

/// A special-use name that the local domain or a forwarder zone may cover
/// (`dnsconfig::LOCAL_UNLESS_CONFIGURED`), so that it is answered as
/// configured instead of "no such name".
pub fn is_configurable(name: &str) -> bool {
    ruddi_common::dnsconfig::LOCAL_UNLESS_CONFIGURED
        .iter()
        .any(|z| in_zone(name, z))
}

/// Firefox's DoH canary (matched exactly).
const DOH_CANARY: &str = "use-application-dns.net";

/// iCloud Private Relay's names (matched exactly).
const PRIVATE_RELAY: &[&str] = &["mask.icloud.com", "mask-h2.icloud.com"];

pub fn special(name: &str, on: SpecialDomains) -> Option<Special> {
    if in_zone(name, "localhost") {
        return Some(Special::Localhost);
    }
    let tld = name.rsplit('.').next().unwrap_or(name);
    if NEVER_EXISTS.contains(&tld) {
        return Some(Special::NeverExists);
    }
    if (on.doh_canary && name == DOH_CANARY) || (on.private_relay && PRIVATE_RELAY.contains(&name))
    {
        return Some(Special::Canary);
    }
    if on.resolver_arpa && in_zone(name, "resolver.arpa") {
        return Some(Special::ResolverArpa);
    }
    None
}

/// A single label (and not the root). Such names are short names of the
/// local network and are not forwarded, except for `zone_question`s.
pub fn is_dotless(name: &str) -> bool {
    !name.is_empty() && !name.contains('.')
}

/// The record types a validating or iterating resolver asks of a zone on
/// its way down from the root (`com DS`, `com DNSKEY`, `org NS`). For these
/// a dotless name is a top-level domain, not a local short name, and the
/// question is forwarded: a local answer has no signatures, and validating
/// clients would then reject every name below it.
pub fn is_zone_question(qtype: RecordType) -> bool {
    matches!(
        qtype,
        RecordType::NS
            | RecordType::SOA
            | RecordType::DS
            | RecordType::DNSKEY
            | RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
            | RecordType::CDS
            | RecordType::CDNSKEY
    )
}

/// The address a reverse name (`in-addr.arpa` / `ip6.arpa`) stands for.
/// Partial reverse names (whole zones) give `None`.
pub fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let mut octets = [0u8; 4];
        let mut n = 0;
        for (i, label) in rest.rsplit('.').enumerate() {
            let slot = octets.get_mut(i)?;
            if label.is_empty() || label.len() > 3 || !label.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = label.parse().ok()?;
            n += 1;
        }
        return (n == 4).then(|| IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Some(rest) = name.strip_suffix(".ip6.arpa") {
        let mut v: u128 = 0;
        let mut n = 0;
        for label in rest.rsplit('.') {
            let mut b = label.bytes();
            let (Some(c), None) = (b.next(), b.next()) else {
                return None;
            };
            let d = char::from(c).to_digit(16)?;
            v = (v << 4) | u128::from(d);
            n += 1;
            if n > 32 {
                return None;
            }
        }
        return (n == 32).then(|| IpAddr::V6(Ipv6Addr::from(v)));
    }
    None
}

/// The reverse name of an address (canonical form).
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                for nibble in [byte & 0x0f, byte >> 4] {
                    s.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
                    s.push('.');
                }
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// Reverse zones of private address space (RFC 6303): their PTR queries
/// are answered locally and never leak to the public DNS.
pub fn is_private_reverse(name: &str) -> bool {
    if let Some(ip) = reverse_address(name) {
        return is_private(ip);
    }
    // Zone-level names, e.g. `168.192.in-addr.arpa` or `d.f.ip6.arpa`.
    const ZONES: &[&str] = &[
        "10.in-addr.arpa",
        "168.192.in-addr.arpa",
        "127.in-addr.arpa",
        "254.169.in-addr.arpa",
        "0.in-addr.arpa",
        "d.f.ip6.arpa",
        "c.f.ip6.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
    ];
    if ZONES.iter().any(|z| in_zone(name, z)) {
        return true;
    }
    (16..=31).any(|n| in_zone(name, &format!("{n}.172.in-addr.arpa")))
}

/// Addresses that must not appear in answers for public names (DNS
/// rebinding protection), and whose reverse names stay local.
pub fn is_private(ip: IpAddr) -> bool {
    match ruddi_common::dnsconfig::unmap(ip) {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.octets().first() == Some(&0)
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || (a.segments().first().is_some_and(|s| s & 0xfe00 == 0xfc00))
                || (a.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn special_names() {
        let all = SpecialDomains::default();
        let none = SpecialDomains::NONE;
        assert_eq!(special("localhost", all), Some(Special::Localhost));
        assert_eq!(special("a.b.localhost", none), Some(Special::Localhost));
        assert_eq!(special("www.example.test", all), Some(Special::NeverExists));
        assert_eq!(special("printer.local", all), Some(Special::NeverExists));
        assert_eq!(special("x.onion", none), Some(Special::NeverExists));
        assert_eq!(
            special("use-application-dns.net", all),
            Some(Special::Canary)
        );
        assert_eq!(special("use-application-dns.net", none), None);
        assert_eq!(special("mask.icloud.com", all), Some(Special::Canary));
        assert_eq!(special("mask-h2.icloud.com", all), Some(Special::Canary));
        assert_eq!(special("www.icloud.com", all), None);
        assert_eq!(
            special("_dns.resolver.arpa", all),
            Some(Special::ResolverArpa)
        );
        assert_eq!(special("_dns.resolver.arpa", none), None);
        assert_eq!(special("www.example.com", all), None);
        assert_eq!(special("notlocalhost", all), None);
    }

    #[test]
    fn each_special_domain_has_its_own_switch() {
        let relay_off = SpecialDomains {
            private_relay: false,
            ..SpecialDomains::default()
        };
        assert_eq!(special("mask.icloud.com", relay_off), None);
        assert_eq!(
            special("use-application-dns.net", relay_off),
            Some(Special::Canary)
        );
        assert_eq!(
            special("_dns.resolver.arpa", relay_off),
            Some(Special::ResolverArpa)
        );
        let canary_off = SpecialDomains {
            doh_canary: false,
            ..SpecialDomains::default()
        };
        assert_eq!(special("use-application-dns.net", canary_off), None);
        assert_eq!(
            special("mask-h2.icloud.com", canary_off),
            Some(Special::Canary)
        );
        let ddr_off = SpecialDomains {
            resolver_arpa: false,
            ..SpecialDomains::default()
        };
        assert_eq!(special("resolver.arpa", ddr_off), None);
        assert_eq!(special("mask.icloud.com", ddr_off), Some(Special::Canary));
    }

    #[test]
    fn reverse_names_round_trip() {
        for ip in [
            "192.168.1.10",
            "11.53.0.10",
            "fd00::1",
            "2a0f:53::10",
            "::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(reverse_address(&reverse_name(ip)), Some(ip), "{ip}");
        }
        assert_eq!(
            reverse_name("192.168.1.10".parse().unwrap()),
            "10.1.168.192.in-addr.arpa"
        );
        assert_eq!(reverse_address("1.168.192.in-addr.arpa"), None);
        assert_eq!(reverse_address("256.1.168.192.in-addr.arpa"), None);
        assert_eq!(reverse_address("x.1.168.192.in-addr.arpa"), None);
    }

    #[test]
    fn private_reverse_zones() {
        assert!(is_private_reverse("50.1.168.192.in-addr.arpa"));
        assert!(is_private_reverse("5.0.0.10.in-addr.arpa"));
        assert!(is_private_reverse("1.0.20.172.in-addr.arpa"));
        assert!(is_private_reverse("168.192.in-addr.arpa"));
        assert!(!is_private_reverse("1.0.32.172.in-addr.arpa"));
        assert!(!is_private_reverse("10.0.53.11.in-addr.arpa"));
        assert!(is_private_reverse(&reverse_name(
            "fd12::1".parse().unwrap()
        )));
        assert!(!is_private_reverse(&reverse_name(
            "2a0f:53::1".parse().unwrap()
        )));
    }

    #[test]
    fn private_addresses() {
        for ip in [
            "10.1.2.3",
            "192.168.0.1",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["11.53.0.10", "100.64.0.1", "2a0f:53::10", "8.8.8.8"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn dotless() {
        assert!(is_dotless("printer"));
        assert!(!is_dotless("printer.lan"));
        assert!(!is_dotless(""));
        for t in [
            RecordType::DS,
            RecordType::DNSKEY,
            RecordType::NS,
            RecordType::SOA,
        ] {
            assert!(is_zone_question(t), "{t}");
        }
        for t in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::ANY,
            RecordType::HTTPS,
            RecordType::PTR,
        ] {
            assert!(!is_zone_question(t), "{t}");
        }
    }
}
