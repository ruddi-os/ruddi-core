//! The `[dhcp]` section of `config.toml`: settings of `ruddi-dhcpd`.
//! Off by default: a second DHCP server disturbs a network that already
//! has one (usually the router). Everything is parsed and checked here, so
//! `sysd` refuses a bad config before `dhcpd` ever sees it.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config::{is_domain_name, is_hostname_label};
use crate::dnspolicy;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct DhcpConfig {
    pub enabled: bool,
    /// Serve although another DHCP server answers on the same network. Only
    /// for setups that split one range between two servers on purpose.
    pub ignore_other_servers: bool,
    /// One per network interface.
    pub scopes: Vec<DhcpScope>,
    /// Known devices: a fixed address, a name, or both.
    pub hosts: Vec<DhcpHost>,
}

/// The network served on one interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct DhcpScope {
    /// Short unique name, shown in the UI and the logs.
    pub name: String,
    /// `ethernet` (the wired port), `wifi`, or an interface name such as
    /// `eth0.20`.
    pub interface: String,
    /// The network with its prefix, for example `192.168.1.0/24`. The
    /// device needs a fixed address in it.
    pub subnet: String,
    /// First and last address given out automatically.
    pub range_start: Option<Ipv4Addr>,
    pub range_end: Option<Ipv4Addr>,
    /// Addresses in the range that are never given out automatically:
    /// `192.168.1.150` or `192.168.1.150-192.168.1.160`.
    pub exclude: Vec<String>,
    /// The router (default gateway) clients use. `0.0.0.0` sends none, for
    /// a network without internet access.
    pub router: Option<Ipv4Addr>,
    /// DNS servers for clients. Empty: this device.
    pub dns_servers: Vec<Ipv4Addr>,
    /// Domain name for clients. Empty: `dns.local_domain`.
    pub domain: String,
    /// Further domains clients try for short names.
    pub search: Vec<String>,
    /// NTP servers for clients. Empty: this device, when `time.serve_lan`
    /// is on and it really answers NTP with a synchronised clock.
    pub ntp_servers: Vec<Ipv4Addr>,
    pub lease_secs: u32,
    /// Serve only the devices in `dhcp.hosts`.
    pub known_clients_only: bool,
    /// Two-message exchange for clients that ask for it (RFC 4039).
    pub rapid_commit: bool,
    /// Extra DHCP options.
    pub options: Vec<DhcpOption>,
}

impl Default for DhcpScope {
    fn default() -> Self {
        Self {
            name: "lan".into(),
            interface: ETHERNET.into(),
            subnet: String::new(),
            range_start: None,
            range_end: None,
            exclude: Vec::new(),
            router: None,
            dns_servers: Vec::new(),
            domain: String::new(),
            search: Vec::new(),
            ntp_servers: Vec::new(),
            lease_secs: 86_400,
            known_clients_only: false,
            rapid_commit: true,
            options: Vec::new(),
        }
    }
}

/// A known device.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct DhcpHost {
    pub mac: String,
    /// Name in the local domain. Wins over the name the device sends.
    pub name: Option<String>,
    /// Fixed address, inside or outside the automatic range. Without one
    /// the device gets an address from the range.
    pub ip: Option<Ipv4Addr>,
}

/// An extra option sent to every client of a scope.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct DhcpOption {
    pub code: u8,
    #[serde(rename = "type")]
    pub kind: OptionKind,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OptionKind {
    #[default]
    Text,
    /// One or more IPv4 addresses, separated by commas.
    Ip,
    /// Raw bytes as hex digits, `:` and spaces allowed.
    Hex,
    /// `true` or `false`.
    Bool,
    U8,
    U16,
    U32,
}

/// `dhcp.scopes.interface` for the wired port, whatever the board calls it.
pub const ETHERNET: &str = "ethernet";
/// `dhcp.scopes.interface` for the Wi-Fi client interface.
pub const WIFI: &str = "wifi";

/// Options with their own setting, or that belong to the protocol. They
/// cannot be set with `dhcp.scopes.options`.
const RESERVED_OPTIONS: &[u8] = &[
    0, 1, 3, 6, 12, 15, 28, 42, 50, 51, 52, 53, 54, 55, 57, 58, 59, 61, 80, 81, 82, 90, 118, 119,
    255,
];

impl DhcpConfig {
    pub const MAX_SCOPES: usize = 16;
    pub const MAX_HOSTS: usize = 2048;
    /// Automatic addresses in one scope.
    pub const MAX_RANGE: u32 = 4096;
    /// Automatic addresses in all scopes together.
    pub const MAX_ADDRESSES: u32 = 16_384;
    pub const MAX_EXCLUDE: usize = 64;
    pub const MAX_OPTIONS: usize = 16;
    pub const LEASE_SECS: std::ops::RangeInclusive<u32> = 120..=31_536_000;
}

/// An Ethernet address. Written `aa:bb:cc:dd:ee:ff`; `-` is accepted too.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Mac = Mac([0xff; 6]);

    /// Whether this can be the address of one device.
    pub fn is_unicast(self) -> bool {
        let [first, ..] = self.0;
        first & 1 == 0 && self.0 != [0; 6]
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&dnspolicy::format_mac(&self.0))
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Mac {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        dnspolicy::parse_mac(s.trim())
            .map(Mac)
            .ok_or_else(|| format!("{s:?} is not a MAC address such as \"aa:bb:cc:dd:ee:ff\""))
    }
}

impl TryFrom<String> for Mac {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Mac> for String {
    fn from(m: Mac) -> String {
        m.to_string()
    }
}

/// An IPv4 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subnet {
    network: u32,
    prefix: u8,
}

impl Subnet {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        let prefix = prefix.min(32);
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        Self {
            network: u32::from(addr) & mask,
            prefix,
        }
    }
    pub fn prefix(self) -> u8 {
        self.prefix
    }
    pub fn mask(self) -> Ipv4Addr {
        Ipv4Addr::from(
            u32::MAX
                .checked_shl(32 - u32::from(self.prefix))
                .unwrap_or(0),
        )
    }
    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }
    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network | !u32::from(self.mask()))
    }
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & u32::from(self.mask()) == self.network
    }
    /// An address a device can have: not the network or broadcast address.
    pub fn is_host(self, ip: Ipv4Addr) -> bool {
        self.contains(ip) && ip != self.network() && ip != self.broadcast()
    }
    fn overlaps(self, other: Subnet) -> bool {
        self.contains(other.network()) || other.contains(self.network())
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

impl FromStr for Subnet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let err = || format!("{s:?} is not a network such as \"192.168.1.0/24\"");
        let (a, p) = s.trim().split_once('/').ok_or_else(err)?;
        let addr: Ipv4Addr = a.parse().map_err(|_| err())?;
        let prefix: u8 = p.parse().map_err(|_| err())?;
        if !(8..=30).contains(&prefix) {
            return Err("prefix length must be 8-30".into());
        }
        let net = Subnet::new(addr, prefix);
        if net.network() != addr {
            return Err(format!(
                "{addr} is an address inside the network; write \"{net}\""
            ));
        }
        if addr.is_loopback()
            || addr.is_multicast()
            || addr.is_link_local()
            || addr.octets()[0] == 0
        {
            return Err(format!("{net} cannot be used for devices"));
        }
        Ok(net)
    }
}

/// A scope after parsing: what the daemon works with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSpec {
    pub name: String,
    pub interface: String,
    pub subnet: Subnet,
    /// First and last automatic address.
    pub range: (Ipv4Addr, Ipv4Addr),
    /// Inclusive excluded ranges.
    pub exclude: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// `None`: clients get no router.
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    /// Empty when the scope uses `dns.local_domain`.
    pub domain: String,
    pub search: Vec<String>,
    pub ntp_servers: Vec<Ipv4Addr>,
    pub lease_secs: u32,
    pub known_clients_only: bool,
    pub rapid_commit: bool,
    /// Encoded extra options.
    pub options: Vec<(u8, Vec<u8>)>,
}

impl ScopeSpec {
    /// In the automatic range and not excluded.
    pub fn in_range(&self, ip: Ipv4Addr) -> bool {
        (self.range.0..=self.range.1).contains(&ip)
            && !self.exclude.iter().any(|(a, b)| (*a..=*b).contains(&ip))
    }
}

impl DhcpOption {
    /// The option's bytes on the wire (1-255 of them).
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let v = self.value.trim();
        let bytes = match self.kind {
            OptionKind::Text => {
                if v.chars().any(char::is_control) {
                    return Err("text must not contain control characters".into());
                }
                v.as_bytes().to_vec()
            }
            OptionKind::Ip => {
                let mut out = Vec::new();
                for part in v.split(',') {
                    let ip: Ipv4Addr = part
                        .trim()
                        .parse()
                        .map_err(|_| format!("{:?} is not an IPv4 address", part.trim()))?;
                    out.extend_from_slice(&ip.octets());
                }
                out
            }
            OptionKind::Hex => {
                let digits: Vec<u8> = v
                    .bytes()
                    .filter(|b| *b != b':' && !b.is_ascii_whitespace())
                    .collect();
                if !digits.len().is_multiple_of(2) || !digits.iter().all(u8::is_ascii_hexdigit) {
                    return Err("must be pairs of hex digits".into());
                }
                digits
                    .chunks(2)
                    .filter_map(|p| std::str::from_utf8(p).ok())
                    .filter_map(|p| u8::from_str_radix(p, 16).ok())
                    .collect()
            }
            OptionKind::Bool => match v {
                "true" => vec![1],
                "false" => vec![0],
                _ => return Err("must be \"true\" or \"false\"".into()),
            },
            OptionKind::U8 => vec![v.parse::<u8>().map_err(|_| "must be a number 0-255")?],
            OptionKind::U16 => v
                .parse::<u16>()
                .map_err(|_| "must be a number 0-65535")?
                .to_be_bytes()
                .to_vec(),
            OptionKind::U32 => v
                .parse::<u32>()
                .map_err(|_| "must be a number 0-4294967295")?
                .to_be_bytes()
                .to_vec(),
        };
        if bytes.is_empty() || bytes.len() > 255 {
            return Err("must be 1-255 bytes".into());
        }
        Ok(bytes)
    }
}

fn parse_span(s: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let one = |p: &str| {
        p.trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("{:?} is not an IPv4 address", p.trim()))
    };
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (one(a)?, one(b)?),
        None => (one(s)?, one(s)?),
    };
    if a > b {
        return Err(format!("{a} comes after {b}"));
    }
    Ok((a, b))
}

/// Linux interface names: up to 15 bytes, no '/', whitespace or ':'.
fn is_interface(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
}

fn is_scope_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

impl DhcpScope {
    /// Parses the scope. Problems carry the key they belong to.
    pub fn spec(&self) -> Result<ScopeSpec, Vec<(String, String)>> {
        let mut p: Vec<(String, String)> = Vec::new();
        let mut bad = |k: &str, m: String| p.push((k.into(), m));

        if !is_scope_name(&self.name) {
            bad("name", "1-32 characters of a-z, 0-9, '-' and '_'".into());
        }
        if !is_interface(&self.interface) {
            bad(
                "interface",
                "must be \"ethernet\", \"wifi\" or an interface name".into(),
            );
        }
        let subnet = self.subnet.parse::<Subnet>();
        if let Err(m) = &subnet {
            bad("subnet", m.clone());
        }
        // Checks below use the subnet when there is one.
        let host = |ip: Ipv4Addr| subnet.as_ref().map_or(true, |s| s.is_host(ip));
        let mut end = |key: &str, v: Option<Ipv4Addr>| match v {
            None => {
                bad(key, "required".into());
                None
            }
            Some(ip) if !host(ip) => {
                bad(key, format!("{ip} is not a device address in the subnet"));
                None
            }
            ok => ok,
        };
        let start = end("range_start", self.range_start);
        let stop = end("range_end", self.range_end);
        if let (Some(a), Some(b)) = (start, stop) {
            if a > b {
                bad("range_end", "comes before range_start".into());
            } else if u32::from(b) - u32::from(a) >= DhcpConfig::MAX_RANGE {
                bad(
                    "range_end",
                    format!("at most {} addresses in the range", DhcpConfig::MAX_RANGE),
                );
            }
        }
        if self.exclude.len() > DhcpConfig::MAX_EXCLUDE {
            bad(
                "exclude",
                format!("at most {} entries", DhcpConfig::MAX_EXCLUDE),
            );
        }
        let mut exclude = Vec::new();
        for (i, e) in self.exclude.iter().enumerate() {
            match parse_span(e) {
                Ok(s) => exclude.push(s),
                Err(m) => bad(&format!("exclude[{i}]"), m),
            }
        }
        let router = match self.router {
            None => {
                bad(
                    "router",
                    "required: the address of your router (\"0.0.0.0\" for a network without one)"
                        .into(),
                );
                None
            }
            Some(ip) if ip.is_unspecified() => None,
            Some(ip) => {
                if !host(ip) {
                    bad(
                        "router",
                        format!("{ip} is not a device address in the subnet"),
                    );
                }
                Some(ip)
            }
        };
        for (key, list) in [
            ("dns_servers", &self.dns_servers),
            ("ntp_servers", &self.ntp_servers),
        ] {
            if list.len() > 4 {
                bad(key, "at most 4 servers".into());
            }
            for (i, ip) in list.iter().enumerate() {
                if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_loopback()
                {
                    bad(&format!("{key}[{i}]"), format!("{ip} cannot be a server"));
                }
            }
        }
        if !self.domain.is_empty() && !is_domain_name(&self.domain) {
            bad("domain", format!("{:?} is not a domain name", self.domain));
        }
        if self.search.len() > 6 {
            bad("search", "at most 6 domains".into());
        }
        for (i, d) in self.search.iter().enumerate() {
            if !is_domain_name(d) {
                bad(
                    &format!("search[{i}]"),
                    format!("{d:?} is not a domain name"),
                );
            }
        }
        if !DhcpConfig::LEASE_SECS.contains(&self.lease_secs) {
            bad("lease_secs", "must be 120-31536000".into());
        }
        if self.options.len() > DhcpConfig::MAX_OPTIONS {
            bad(
                "options",
                format!("at most {} options", DhcpConfig::MAX_OPTIONS),
            );
        }
        let mut options = Vec::new();
        let mut seen = HashSet::new();
        for (i, o) in self.options.iter().enumerate() {
            if RESERVED_OPTIONS.contains(&o.code) {
                bad(
                    &format!("options[{i}].code"),
                    format!(
                        "option {} has its own setting or belongs to the protocol",
                        o.code
                    ),
                );
            } else if !seen.insert(o.code) {
                bad(
                    &format!("options[{i}].code"),
                    format!("option {} is set twice", o.code),
                );
            }
            match o.encode() {
                Ok(b) => options.push((o.code, b)),
                Err(m) => bad(&format!("options[{i}].value"), m),
            }
        }

        match (subnet, start, stop) {
            (Ok(subnet), Some(a), Some(b)) if p.is_empty() => Ok(ScopeSpec {
                name: self.name.clone(),
                interface: self.interface.clone(),
                subnet,
                range: (a, b),
                exclude,
                router,
                dns_servers: self.dns_servers.clone(),
                domain: crate::dnsconfig::canonical_name(&self.domain),
                search: self
                    .search
                    .iter()
                    .map(|d| crate::dnsconfig::canonical_name(d))
                    .collect(),
                ntp_servers: self.ntp_servers.clone(),
                lease_secs: self.lease_secs,
                known_clients_only: self.known_clients_only,
                rapid_commit: self.rapid_commit,
                options,
            }),
            _ => Err(p),
        }
    }
}

/// Semantic checks beyond what the types enforce.
///
/// The rules here never look at `[network]`: undoing an unconfirmed network
/// change must always give a valid config. Whether the device has a fixed
/// address in the subnet is checked by `ruddi-dhcpd` while it runs.
pub fn validate(d: &DhcpConfig, bad: &mut impl FnMut(&str, String)) {
    if d.enabled && d.scopes.is_empty() {
        bad(
            "dhcp.scopes",
            "add a scope (the network and address range to serve) to turn DHCP on".into(),
        );
    }
    if d.scopes.len() > DhcpConfig::MAX_SCOPES {
        bad(
            "dhcp.scopes",
            format!("at most {} scopes", DhcpConfig::MAX_SCOPES),
        );
    }
    let mut specs: Vec<ScopeSpec> = Vec::new();
    let mut total = 0u32;
    let mut all_ok = true;
    for (i, s) in d.scopes.iter().enumerate() {
        match s.spec() {
            Ok(spec) => {
                let at = |k: &str| format!("dhcp.scopes[{i}].{k}");
                if specs.iter().any(|o| o.name == spec.name) {
                    bad(&at("name"), format!("{:?} is used twice", spec.name));
                }
                if specs.iter().any(|o| o.interface == spec.interface) {
                    bad(
                        &at("interface"),
                        format!("{:?} already has a scope", spec.interface),
                    );
                }
                if let Some(o) = specs.iter().find(|o| o.subnet.overlaps(spec.subnet)) {
                    bad(
                        &at("subnet"),
                        format!("overlaps {} of scope {:?}", o.subnet, o.name),
                    );
                }
                total = total
                    .saturating_add(u32::from(spec.range.1) - u32::from(spec.range.0))
                    .saturating_add(1);
                specs.push(spec);
            }
            Err(problems) => {
                all_ok = false;
                for (k, m) in problems {
                    bad(&format!("dhcp.scopes[{i}].{k}"), m);
                }
            }
        }
    }
    if total > DhcpConfig::MAX_ADDRESSES {
        bad(
            "dhcp.scopes",
            format!(
                "at most {} automatic addresses in all scopes together",
                DhcpConfig::MAX_ADDRESSES
            ),
        );
    }

    if d.hosts.len() > DhcpConfig::MAX_HOSTS {
        bad(
            "dhcp.hosts",
            format!("at most {} devices", DhcpConfig::MAX_HOSTS),
        );
        return;
    }
    let mut ips: HashMap<Ipv4Addr, usize> = HashMap::new();
    // The same device may have an address in each scope, but not two in one.
    let mut macs: HashSet<(Mac, Option<Subnet>)> = HashSet::new();
    for (i, h) in d.hosts.iter().enumerate() {
        let at = |k: &str| format!("dhcp.hosts[{i}].{k}");
        if let Some(n) = &h.name
            && !is_hostname_label(n)
        {
            bad(
                &at("name"),
                "must be 1-63 characters of a-z, 0-9 and '-', not starting or ending with '-'"
                    .into(),
            );
        }
        let subnet =
            h.ip.and_then(|ip| specs.iter().map(|s| s.subnet).find(|s| s.contains(ip)));
        match h.mac.parse::<Mac>() {
            Err(m) => bad(&at("mac"), m),
            Ok(m) if !m.is_unicast() => {
                bad(&at("mac"), format!("{m} is not the address of one device"));
            }
            Ok(m) if !macs.insert((m, subnet)) => {
                bad(&at("mac"), format!("{m} is listed twice"));
            }
            Ok(_) => {}
        }
        let Some(ip) = h.ip else { continue };
        if let Some(first) = ips.insert(ip, i) {
            bad(
                &at("ip"),
                format!("{ip} is already the address of dhcp.hosts[{first}]"),
            );
        }
        match specs.iter().find(|s| s.subnet.contains(ip)) {
            // With a broken scope the subnet is unknown; that problem is
            // already reported.
            None if all_ok => bad(&at("ip"), format!("{ip} is not in the subnet of any scope")),
            None => {}
            Some(s) if !s.subnet.is_host(ip) => bad(
                &at("ip"),
                format!("{ip} is the network or broadcast address of {}", s.subnet),
            ),
            Some(s) if s.router == Some(ip) => {
                bad(&at("ip"), format!("{ip} is the router's address"));
            }
            Some(_) => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::config::{ConfigError, parse};

    const GOOD: &str = r#"
[dhcp]
enabled = true

[[dhcp.scopes]]
name = "lan"
interface = "ethernet"
subnet = "192.168.1.0/24"
range_start = "192.168.1.100"
range_end = "192.168.1.199"
exclude = ["192.168.1.150", "192.168.1.160-192.168.1.169"]
router = "192.168.1.1"
options = [{ code = 66, value = "boot.home.arpa" }, { code = 150, type = "ip", value = "192.168.1.5, 192.168.1.6" }]

[[dhcp.scopes]]
name = "iot"
interface = "eth0.20"
subnet = "10.20.0.0/22"
range_start = "10.20.0.50"
range_end = "10.20.3.200"
router = "0.0.0.0"
known_clients_only = true

[[dhcp.hosts]]
mac = "AA-BB-CC-00-11-22"
name = "nas"
ip = "192.168.1.10"

[[dhcp.hosts]]
mac = "aa:bb:cc:00:11:22"
ip = "10.20.0.10"

[[dhcp.hosts]]
mac = "aa:bb:cc:00:11:33"
name = "phone"
"#;

    fn problems(text: &str) -> Vec<String> {
        match parse(text) {
            Ok(_) => Vec::new(),
            Err(ConfigError::Invalid(p)) => p.into_iter().map(|p| p.path).collect(),
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn off_by_default() {
        let c = parse("").unwrap().config;
        assert!(!c.dhcp.enabled);
        assert!(c.dhcp.scopes.is_empty());
    }

    #[test]
    fn a_full_config_parses() {
        let c = parse(GOOD).unwrap().config.dhcp;
        let s = c.scopes[0].spec().unwrap();
        assert_eq!(s.subnet.to_string(), "192.168.1.0/24");
        assert_eq!(s.router, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(s.in_range(Ipv4Addr::new(192, 168, 1, 100)));
        assert!(!s.in_range(Ipv4Addr::new(192, 168, 1, 150)));
        assert!(!s.in_range(Ipv4Addr::new(192, 168, 1, 165)));
        assert!(!s.in_range(Ipv4Addr::new(192, 168, 1, 200)));
        assert_eq!(s.options[0], (66, b"boot.home.arpa".to_vec()));
        assert_eq!(s.options[1].1, [192, 168, 1, 5, 192, 168, 1, 6]);
        assert!(s.rapid_commit && !s.known_clients_only);
        assert_eq!(s.lease_secs, 86_400);
        let iot = c.scopes[1].spec().unwrap();
        assert_eq!(iot.router, None);
        assert_eq!(iot.subnet.broadcast(), Ipv4Addr::new(10, 20, 3, 255));
        assert_eq!(iot.subnet.mask(), Ipv4Addr::new(255, 255, 252, 0));
    }

    #[test]
    fn problems_name_the_key() {
        assert_eq!(problems("[dhcp]\nenabled = true\n"), ["dhcp.scopes"]);
        let one = |from: &str, to: &str| {
            assert!(GOOD.contains(from), "{from}");
            problems(&GOOD.replacen(from, to, 1))
        };
        for (from, to, path) in [
            ("\"lan\"", "\"LAN net\"", "dhcp.scopes[0].name"),
            ("\"lan\"", "\"iot\"", "dhcp.scopes[1].name"),
            ("\"ethernet\"", "\"a b\"", "dhcp.scopes[0].interface"),
            ("\"ethernet\"", "\"eth0.20\"", "dhcp.scopes[1].interface"),
            ("192.168.1.0/24", "192.168.1.5/24", "dhcp.scopes[0].subnet"),
            (
                "192.168.1.100",
                "192.168.2.100",
                "dhcp.scopes[0].range_start",
            ),
            ("192.168.1.199", "192.168.1.255", "dhcp.scopes[0].range_end"),
            ("192.168.1.199", "192.168.1.99", "dhcp.scopes[0].range_end"),
            (
                "192.168.1.160-",
                "192.168.1.170-",
                "dhcp.scopes[0].exclude[1]",
            ),
            ("router = \"192.168.1.1\"", "", "dhcp.scopes[0].router"),
            ("code = 66", "code = 54", "dhcp.scopes[0].options[0].code"),
            ("code = 150", "code = 66", "dhcp.scopes[0].options[1].code"),
            (", 192.168.1.6", ", x", "dhcp.scopes[0].options[1].value"),
            ("AA-BB-CC-00-11-22", "AA-BB", "dhcp.hosts[0].mac"),
            (
                "AA-BB-CC-00-11-22",
                "01-BB-CC-00-11-22",
                "dhcp.hosts[0].mac",
            ),
            ("\"nas\"", "\"my nas\"", "dhcp.hosts[0].name"),
            ("\"192.168.1.10\"", "\"192.168.1.1\"", "dhcp.hosts[0].ip"),
            ("\"192.168.1.10\"", "\"192.168.1.255\"", "dhcp.hosts[0].ip"),
            ("\"192.168.1.10\"", "\"172.16.0.1\"", "dhcp.hosts[0].ip"),
            ("\"10.20.0.10\"", "\"192.168.1.10\"", "dhcp.hosts[1].ip"),
        ] {
            let p = one(from, to);
            assert!(p.iter().any(|p| p == path), "{from} -> {to}: {p:?}");
        }
    }

    #[test]
    fn scopes_must_not_overlap() {
        let p = problems(
            &GOOD
                .replace("10.20.0.0/22", "192.168.0.0/16")
                .replace("10.20.", "192.168."),
        );
        assert_eq!(p, ["dhcp.scopes[1].subnet"]);
    }

    #[test]
    fn one_device_cannot_have_two_addresses_in_a_scope() {
        let p = problems(&GOOD.replace("\"10.20.0.10\"", "\"192.168.1.11\""));
        assert_eq!(p, ["dhcp.hosts[1].mac"]);
    }

    #[test]
    fn too_many_addresses() {
        let big = GOOD
            .replace("10.20.0.0/22", "10.20.0.0/16")
            .replace("10.20.3.200", "10.20.200.200");
        assert_eq!(problems(&big), ["dhcp.scopes[1].range_end"]);
    }

    #[test]
    fn option_values() {
        let o = |kind, value: &str| {
            DhcpOption {
                code: 200,
                kind,
                value: value.into(),
            }
            .encode()
        };
        assert_eq!(o(OptionKind::Hex, "01:0a ff").unwrap(), [1, 10, 255]);
        assert!(o(OptionKind::Hex, "123").is_err());
        assert_eq!(o(OptionKind::Bool, "true").unwrap(), [1]);
        assert_eq!(o(OptionKind::U16, "258").unwrap(), [1, 2]);
        assert_eq!(o(OptionKind::U32, "1").unwrap(), [0, 0, 0, 1]);
        assert!(o(OptionKind::U8, "256").is_err());
        assert!(o(OptionKind::Text, "").is_err());
        assert!(o(OptionKind::Text, "a\nb").is_err());
    }

    #[test]
    fn macs() {
        let m: Mac = "AA:bb:0C:00:00:01".parse().unwrap();
        assert_eq!(m.to_string(), "aa:bb:0c:00:00:01");
        assert!("aa:bb:cc:dd:ee".parse::<Mac>().is_err());
        assert!("aa:bb:cc:dd:ee:ff:00".parse::<Mac>().is_err());
        assert!("aa:bb:cc:dd:ee:+f".parse::<Mac>().is_err());
        assert!(!Mac::BROADCAST.is_unicast());
        assert!(!Mac([0; 6]).is_unicast());
    }
}
