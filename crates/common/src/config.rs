//! The device configuration: one versioned TOML file (plan section 6).
//!
//! The TOML text is the source of truth and is edited with `toml_edit`, so
//! comments, ordering and **unknown keys are preserved**. That makes A/B
//! rollback safe: a config written by a newer release still loads in an
//! older one, which ignores (but keeps) the fields it does not know.
//! [`Config`] is a typed, validated *view* of that text.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::fsutil;

/// Config schema understood by this release. Bumped only for non-additive
/// changes, which are applied only after an update is confirmed good.
pub const SCHEMA_VERSION: u32 = 1;

/// Largest config file accepted, from disk or over the socket.
pub const MAX_CONFIG_BYTES: u64 = 512 * 1024;

/// File mode for `config.toml`: owner `ruddi-sysd` (root), readable by the
/// group so unprivileged daemons can read their settings.
pub const CONFIG_MODE: u32 = 0o640;

/// The config written on first boot. Every value equals [`Config::default`].
pub const DEFAULT_CONFIG_TOML: &str = r#"# RuDDI OS configuration.
# Managed by ruddi-sysd: edit through the web UI or `ruddictl config apply`.
# Unknown keys are kept, so a config from a newer release survives a rollback.
schema = 1
generation = 0

[system]
hostname = "ruddi"
timezone = "UTC"
# "auto" picks "lite" on boards with less than 768 MiB of RAM.
profile = "auto"
# Status LED: "status" shows problems, updates and setup by blinking and
# otherwise leaves the LED alone; "off" keeps it dark.
status_led = "status"
# Factory reset button: a GPIO number (BCM), wired to ground. Holding it for
# 10 seconds and letting go erases every setting. 0 = no button.
reset_button_gpio = 0

[time]
# IP literals, so getting the time never depends on DNS.
ntp_servers = ["162.159.200.1", "162.159.200.123", "216.239.35.0", "216.239.35.4"]
# Serve NTP, once the clock is synced, to the clients that may ask for names
# ([dns] allow_clients and allow_local_networks).
serve_lan = true

[network]
# After a network change the device waits this many seconds for a
# confirmation (web UI or `ruddictl network confirm`). Without one it goes
# back to the previous network settings, so a typo cannot lock you out.
confirm_secs = 120

[network.ethernet]
# "dhcp" or "static". A DNS server should have a fixed address, e.g.:
#   mode = "static"
#   address = "192.168.1.2/24"
#   gateway = "192.168.1.1"
mode = "dhcp"
ipv6_slaac = true

[network.wifi]
# Wi-Fi client. Needs country and ssid; the passphrase is kept separately
# in /data/secrets and never appears in this file.
enabled = false
# "wpa2" works with WPA2 and WPA2/WPA3 networks and is the most reliable
# on Raspberry Pi Wi-Fi chips. Others: "wpa2-wpa3", "wpa3", "open".
security = "wpa2"
hidden = false
mode = "dhcp"
ipv6_slaac = true

[ssh]
# SSH, off by default. "enabled" lets in whoever has one of the keys, as
# root. "password_login" lets in administrators, with the user name and the
# password (and the two-factor code) of the web interface. Either one turns
# SSH on.
enabled = false
authorized_keys = []
password_login = false

[dns]
# Upstream resolvers. DNS over TLS: "tls://IP[:port]#name"; DNS over
# HTTPS: "https://IP[:port]/path#name" (name: what the server's certificate
# must be valid for); plain DNS, only if you choose it: "IP" or "IP:port".
# The default is Quad9 and Cloudflare (malware blocking), each over TLS and
# HTTPS, so one provider or one blocked port leaves the others.
# [] answers only local names.
upstreams = [
  "tls://9.9.9.9#dns.quad9.net",
  "https://1.1.1.2/dns-query#security.cloudflare-dns.com",
  "https://149.112.112.112/dns-query#dns.quad9.net",
  "tls://1.0.0.2#security.cloudflare-dns.com",
  "tls://[2620:fe::fe]#dns.quad9.net",
  "https://[2606:4700:4700::1112]/dns-query#security.cloudflare-dns.com",
  "https://[2620:fe::9]/dns-query#dns.quad9.net",
  "tls://[2606:4700:4700::1002]#security.cloudflare-dns.com",
]
upstream_timeout_ms = 1800
# Only these clients may query, so the device is never an open resolver.
allow_clients = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"]
# Also the networks of the device's own interfaces (such as the home's
# public IPv6 /64), so every device on the same wire can ask.
allow_local_networks = true
cache_entries = 10000
# Seconds an answer is kept: at least (0 = as its TTL says) and at most.
# Devices are told the same.
cache_min_ttl = 0
cache_max_ttl = 86400
# Seconds a "no such name" answer is kept at most (0 = not kept).
cache_max_negative_ttl = 3600
# Domains (and their subdomains) that are never cached.
cache_exclude = []
# Blocked names get: "null" (0.0.0.0 / ::), "nxdomain", "nodata", "refused"
# or "ip" (the addresses in response_ip, e.g. a local block page).
response_mode = "null"
response_ip = []
# Short TTL on blocked answers, so unblocking works at once.
block_ttl = 2
cname_inspection = true
rebinding_protection = true
rebinding_allow = []
# Names answered here so devices keep using this resolver: false turns
# all of them off (each has its own switch in [dns.special] below).
special_domains = true
# Queries per minute per client; 0 = no limit.
rate_limit_per_minute = 1000
local_domain = "home.arpa"
local_ttl = 60
# "fastest": the upstream with the lowest recent latency first;
# "failover": in the order given.
upstream_selection = "fastest"
# Answer from expired cache entries when no upstream answers (RFC 8767).
serve_stale = true
# How long after expiry an old answer may stand in, in seconds.
serve_stale_max_seconds = 86400
# Refresh popular entries shortly before they expire.
prefetch = true
# Keep the cache over a restart or update: "auto" (off on lite), "on", "off".
cache_snapshot = "auto"
# Forwarding routers whose EDNS client subnet / MAC options are believed.
trusted_routers = []
# Lists, e.g.:
#   [[dns.lists]]
#   name = "ads"
#   url = "https://example.org/hosts.txt"
#   kind = "block"   # or "allow"
lists = []
# Local records, e.g.:
#   [[dns.records]]
#   name = "nas"     # nas.home.arpa
#   type = "A"
#   value = "192.168.1.10"
records = []
# Groups (every list and rule names its groups; "default" always exists):
#   [[dns.groups]]
#   id = "kids"
#   name = "Kids"
groups = []
# Clients and their groups (MAC, IP, prefix or host name):
#   [[dns.clients]]
#   match = "aa:bb:cc:dd:ee:ff"
#   name = "Tablet"
#   groups = ["kids"]
clients = []
# Allow and deny rules:
#   [[dns.rules]]
#   id = 1
#   action = "deny"      # or "allow"
#   match = "subtree"    # "exact", "subtree" or "regex"
#   value = "example.com"
#   groups = ["default"]
rules = []
# Conditional forwarding (a domain, or a prefix for its reverse names):
#   [[dns.forwarders]]
#   zone = "lan"
#   servers = ["192.168.1.1"]
forwarders = []

[dns.special]
# Firefox's canary: Firefox keeps using this resolver.
doh_canary = true
# iCloud Private Relay's canary: Apple devices say Private Relay is off on
# this network. false lets Private Relay go around the filter.
private_relay = true
# resolver.arpa: devices are not sent to another encrypted resolver.
resolver_arpa = true

[dns.history]
# Query log and statistics. "full", "hide_clients", "hide_domains",
# "totals" (hourly counts only) or "off".
privacy = "full"
# 0 = automatic: 30 days, 256 MiB, a write every 60 s; on small boards
# 7 days, 64 MiB, 180 s.
query_days = 0
max_mib = 0
flush_secs = 0
stats_days = 365
# Never recorded or counted.
exclude_clients = []
exclude_domains = []

[dhcp]
# DHCP server for IPv4. Off by default: turn DHCP off on your router first.
# RuDDI looks for another DHCP server before it starts to serve, and waits
# while one answers. The device needs a fixed address (see
# [network.ethernet]).
enabled = false
# The network to serve, e.g.:
#   [[dhcp.scopes]]
#   name = "lan"
#   interface = "ethernet"       # or "wifi", or a name such as "eth0.20"
#   subnet = "192.168.1.0/24"
#   range_start = "192.168.1.100"
#   range_end = "192.168.1.199"
#   router = "192.168.1.1"
scopes = []
# Known devices with a fixed address, a name, or both, e.g.:
#   [[dhcp.hosts]]
#   mac = "aa:bb:cc:dd:ee:ff"
#   name = "nas"                 # nas.home.arpa
#   ip = "192.168.1.10"
hosts = []

[update]
# At night: "install" installs new releases, restarts into them and goes back
# if they do not work; "check" only looks for them; "off" does neither.
mode = "install"
# "stable", "security" (only security fixes) or "beta" (test releases).
channel = "stable"
# Local time of the nightly run.
time = "04:30"
# Update server (https://...). Empty: the one built into the image.
url = ""

[diagnostics]
data_free_min_percent = 10
swap_high_percent = 25
memory_pressure_high = 10.0
temperature_high_c = 80
load_high_per_cpu = 2.0
# A condition must hold this long before a diagnostic is raised or cleared.
hold_secs = 300
clock_unsynced_grace_secs = 900
"#;

/// Typed view of `config.toml`. Missing sections take their defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct Config {
    pub schema: u32,
    pub generation: u64,
    pub system: SystemConfig,
    pub time: TimeConfig,
    pub network: NetworkConfig,
    pub ssh: SshConfig,
    pub dns: crate::dnsconfig::DnsConfig,
    pub dhcp: crate::dhcpconfig::DhcpConfig,
    pub update: crate::updateconfig::UpdateConfig,
    pub diagnostics: DiagnosticsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            generation: 0,
            system: SystemConfig::default(),
            time: TimeConfig::default(),
            network: NetworkConfig::default(),
            ssh: SshConfig::default(),
            dns: crate::dnsconfig::DnsConfig::default(),
            dhcp: crate::dhcpconfig::DhcpConfig::default(),
            update: crate::updateconfig::UpdateConfig::default(),
            diagnostics: DiagnosticsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct SystemConfig {
    pub hostname: String,
    pub timezone: String,
    pub profile: ProfileSetting,
    pub status_led: StatusLed,
    /// BCM number of the factory reset button's GPIO line; 0 = no button.
    pub reset_button_gpio: u8,
}

impl SystemConfig {
    /// GPIO lines on the 26- and 40-pin headers that a button may use.
    pub const BUTTON_GPIOS: std::ops::RangeInclusive<u8> = 2..=27;
}

/// What the board's status LED shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StatusLed {
    /// Blink patterns for problems, updates and setup; otherwise the LED
    /// keeps its normal job (card activity).
    #[default]
    Status,
    /// Always dark.
    Off,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: "ruddi".into(),
            timezone: "UTC".into(),
            profile: ProfileSetting::Auto,
            status_led: StatusLed::Status,
            reset_button_gpio: 0,
        }
    }
}

/// Resource profile: sets defaults, never removes features (plan 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProfileSetting {
    #[default]
    Auto,
    Lite,
    Standard,
}

/// The profile in effect after resolving [`ProfileSetting::Auto`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Lite,
    Standard,
}

impl ProfileSetting {
    /// RAM below which `auto` means `lite` (covers Pi 1, Zero, Zero W,
    /// Zero 2 W and Pi 3 A+; a 1 GB Pi 2 reports about 900 MiB).
    pub const LITE_BELOW_BYTES: u64 = 768 * 1024 * 1024;

    pub fn resolve(self, mem_total_bytes: u64) -> Profile {
        match self {
            ProfileSetting::Lite => Profile::Lite,
            ProfileSetting::Standard => Profile::Standard,
            ProfileSetting::Auto if mem_total_bytes < Self::LITE_BELOW_BYTES => Profile::Lite,
            ProfileSetting::Auto => Profile::Standard,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct TimeConfig {
    pub ntp_servers: Vec<String>,
    pub serve_lan: bool,
}

impl Default for TimeConfig {
    fn default() -> Self {
        Self {
            ntp_servers: [
                "162.159.200.1",
                "162.159.200.123",
                "216.239.35.0",
                "216.239.35.4",
            ]
            .map(String::from)
            .to_vec(),
            serve_lan: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct NetworkConfig {
    /// Seconds to wait for a confirmation before a network change is undone.
    pub confirm_secs: u32,
    pub ethernet: Addressing,
    pub wifi: WifiConfig,
}

impl NetworkConfig {
    pub const CONFIRM_SECS: std::ops::RangeInclusive<u32> = 30..=900;
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            confirm_secs: 120,
            ethernet: Addressing::default(),
            wifi: WifiConfig::default(),
        }
    }
}

/// IPv4 addressing and IPv6 autoconfiguration of one interface. The device
/// itself always resolves names through its own DNS engine, so there is no
/// per-interface DNS server setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct Addressing {
    pub mode: AddressMode,
    /// IPv4 address with prefix, e.g. `192.168.1.2/24` (static mode).
    pub address: Option<String>,
    /// Default gateway (static mode).
    pub gateway: Option<IpAddr>,
    /// Take IPv6 addresses from router advertisements.
    pub ipv6_slaac: bool,
}

impl Default for Addressing {
    fn default() -> Self {
        Self {
            mode: AddressMode::Dhcp,
            address: None,
            gateway: None,
            ipv6_slaac: true,
        }
    }
}

impl Addressing {
    /// The static address and prefix, if this is a valid static setup.
    pub fn static_v4(&self) -> Option<(std::net::Ipv4Addr, u8)> {
        match self.mode {
            AddressMode::Static => self
                .address
                .as_deref()
                .and_then(|a| parse_ipv4_cidr(a).ok()),
            AddressMode::Dhcp => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AddressMode {
    #[default]
    Dhcp,
    Static,
}

/// Wi-Fi client mode. The passphrase is a secret and lives in
/// `/data/secrets/wifi.psk`, never in this file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct WifiConfig {
    pub enabled: bool,
    /// Regulatory country, ISO 3166-1 alpha-2 (required when enabled).
    pub country: Option<String>,
    pub ssid: Option<String>,
    /// The network does not broadcast its name (probe for it by name).
    pub hidden: bool,
    pub security: WifiSecurity,
    #[serde(flatten)]
    pub ip: Addressing,
}

/// Which handshakes the Wi-Fi client offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WifiSecurity {
    /// No encryption.
    #[serde(rename = "open")]
    Open,
    /// WPA2-Personal (PSK). Also joins WPA2/WPA3 transition networks.
    #[default]
    #[serde(rename = "wpa2")]
    Wpa2,
    /// WPA2 or WPA3-Personal (SAE), whichever the network offers.
    #[serde(rename = "wpa2-wpa3")]
    Wpa2Wpa3,
    /// WPA3-Personal (SAE) only.
    #[serde(rename = "wpa3")]
    Wpa3,
}

impl WifiSecurity {
    pub fn needs_passphrase(self) -> bool {
        self != WifiSecurity::Open
    }
}

/// Checks a Wi-Fi passphrase: 8-63 printable ASCII characters, or a raw
/// 64-digit hex key (WPA2 only, it cannot be used for WPA3).
pub fn check_wifi_passphrase(p: &str, security: WifiSecurity) -> Result<(), String> {
    let hex_key = p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit());
    if hex_key {
        return match security {
            WifiSecurity::Wpa2 => Ok(()),
            _ => Err("a 64-digit hex key only works with security = \"wpa2\"".into()),
        };
    }
    if !(8..=63).contains(&p.len()) {
        return Err("must be 8-63 characters".into());
    }
    if !p.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err("may only contain printable ASCII characters".into());
    }
    Ok(())
}

/// SSH (Dropbear): with keys, with the administrators' passwords, or both.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct SshConfig {
    /// The keys may sign in. Stays false without a key: releases before
    /// `password_login` refuse the whole file otherwise, and an update can
    /// go back to one of them.
    pub enabled: bool,
    /// Public keys in `authorized_keys` format, one per entry.
    pub authorized_keys: Vec<String>,
    /// Administrators may sign in with their user name and password.
    pub password_login: bool,
}

impl SshConfig {
    pub const MAX_KEYS: usize = 16;

    /// Whether the SSH server runs.
    pub fn is_on(&self) -> bool {
        self.enabled || self.password_login
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct DiagnosticsConfig {
    pub data_free_min_percent: u8,
    pub swap_high_percent: u8,
    /// PSI memory "some" avg60 percentage that counts as high pressure.
    pub memory_pressure_high: f32,
    pub temperature_high_c: u16,
    pub load_high_per_cpu: f32,
    pub hold_secs: u64,
    pub clock_unsynced_grace_secs: u64,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self {
            data_free_min_percent: 10,
            swap_high_percent: 25,
            memory_pressure_high: 10.0,
            temperature_high_c: 80,
            load_high_per_cpu: 2.0,
            hold_secs: 300,
            clock_unsynced_grace_secs: 900,
        }
    }
}

/// One validation problem, with a dotted path to the offending key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub path: String,
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config is {0} bytes, limit is {MAX_CONFIG_BYTES}")]
    TooLarge(usize),
    #[error("TOML syntax: {0}")]
    Syntax(String),
    #[error("schema {found} is newer than this release understands ({SCHEMA_VERSION})")]
    NewerSchema { found: u32 },
    #[error("invalid config: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Invalid(Vec<Problem>),
    #[error("config changed since generation {expected} (now {actual})")]
    Conflict { expected: u64, actual: u64 },
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// A parsed and validated config: the exact text plus its typed view.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub doc: DocumentMut,
    pub config: Config,
}

impl Parsed {
    pub fn text(&self) -> String {
        self.doc.to_string()
    }
}

/// Parses and validates config text without touching the disk.
pub fn parse(text: &str) -> Result<Parsed, ConfigError> {
    parse_with_checks(text, |_| Vec::new())
}

/// "line 12: ", for messages about a place in the text.
fn line(text: &str, at: Option<std::ops::Range<usize>>) -> String {
    match at.and_then(|at| text.get(..at.start)) {
        Some(before) => format!("line {}: ", before.matches('\n').count() + 1),
        None => String::new(),
    }
}

/// Like [`parse`], with extra checks that need the running system (for
/// example "does this time zone exist"). All problems are reported together.
pub fn parse_with_checks(
    text: &str,
    extra: impl Fn(&Config) -> Vec<Problem>,
) -> Result<Parsed, ConfigError> {
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge(text.len()));
    }
    let doc: DocumentMut = text.parse().map_err(|e: toml_edit::TomlError| {
        ConfigError::Syntax(format!("{}{}", line(text, e.span()), e.message()))
    })?;
    let config: Config = toml::from_str(text).map_err(|e| {
        ConfigError::Invalid(vec![Problem {
            path: "(document)".into(),
            message: format!("{}{}", line(text, e.span()), e.message()),
        }])
    })?;
    if config.schema > SCHEMA_VERSION {
        return Err(ConfigError::NewerSchema {
            found: config.schema,
        });
    }
    let mut problems = validate(&config);
    problems.extend(extra(&config));
    if !problems.is_empty() {
        return Err(ConfigError::Invalid(problems));
    }
    Ok(Parsed { doc, config })
}

/// Semantic checks beyond what the types enforce.
pub fn validate(c: &Config) -> Vec<Problem> {
    let mut p = Vec::new();
    let mut bad = |path: &str, message: String| {
        p.push(Problem {
            path: path.into(),
            message,
        })
    };

    if c.schema == 0 {
        bad("schema", "must be at least 1".into());
    }
    if !is_hostname_label(&c.system.hostname) {
        bad(
            "system.hostname",
            "must be 1-63 characters of a-z, 0-9 and '-', not starting or ending with '-'".into(),
        );
    }
    if !is_timezone_name(&c.system.timezone) {
        bad(
            "system.timezone",
            "must be a tz database name such as \"Europe/Helsinki\"".into(),
        );
    }

    let button = c.system.reset_button_gpio;
    if button != 0 && !SystemConfig::BUTTON_GPIOS.contains(&button) {
        bad(
            "system.reset_button_gpio",
            "must be 0 (no button) or a GPIO number from 2 to 27".into(),
        );
    }

    if c.time.ntp_servers.is_empty() || c.time.ntp_servers.len() > 8 {
        bad("time.ntp_servers", "must list 1 to 8 servers".into());
    }
    for (i, s) in c.time.ntp_servers.iter().enumerate() {
        if s.parse::<IpAddr>().is_err() && !is_domain_name(s) {
            bad(
                &format!("time.ntp_servers[{i}]"),
                format!("{s:?} is not an IP address or host name"),
            );
        }
    }

    if !NetworkConfig::CONFIRM_SECS.contains(&c.network.confirm_secs) {
        bad("network.confirm_secs", "must be 30-900".into());
    }
    check_addressing("network.ethernet", &c.network.ethernet, &mut bad);

    let wifi = &c.network.wifi;
    check_addressing("network.wifi", &wifi.ip, &mut bad);
    if wifi.enabled {
        match wifi.country.as_deref() {
            Some(cc) if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()) => {}
            _ => bad(
                "network.wifi.country",
                "required when Wi-Fi is enabled: two capital letters, e.g. \"FI\"".into(),
            ),
        }
        match wifi.ssid.as_deref() {
            Some(s) if !s.is_empty() && s.len() <= 32 && !s.chars().any(char::is_control) => {}
            _ => bad(
                "network.wifi.ssid",
                "required when Wi-Fi is enabled: 1-32 bytes, no control characters".into(),
            ),
        }
        if let (Some((a, _)), Some((b, _))) = (c.network.ethernet.static_v4(), wifi.ip.static_v4())
            && a == b
        {
            bad(
                "network.wifi.address",
                "must differ from the Ethernet address".into(),
            );
        }
    }

    if c.ssh.authorized_keys.len() > SshConfig::MAX_KEYS {
        bad(
            "ssh.authorized_keys",
            format!("at most {} keys", SshConfig::MAX_KEYS),
        );
    }
    for (i, key) in c.ssh.authorized_keys.iter().enumerate() {
        if let Err(m) = crate::sshkey::check(key) {
            bad(&format!("ssh.authorized_keys[{i}]"), m);
        }
    }
    if c.ssh.enabled && c.ssh.authorized_keys.is_empty() {
        bad(
            "ssh.authorized_keys",
            "add at least one public key, or use ssh.password_login instead".into(),
        );
    }

    crate::dnsconfig::validate(&c.dns, &mut bad);
    crate::dhcpconfig::validate(&c.dhcp, &mut bad);
    crate::updateconfig::validate(&c.update, &mut bad);

    let d = &c.diagnostics;
    if d.data_free_min_percent > 90 {
        bad("diagnostics.data_free_min_percent", "must be 0-90".into());
    }
    if d.swap_high_percent == 0 || d.swap_high_percent > 100 {
        bad("diagnostics.swap_high_percent", "must be 1-100".into());
    }
    if !(d.memory_pressure_high > 0.0 && d.memory_pressure_high <= 100.0) {
        bad(
            "diagnostics.memory_pressure_high",
            "must be above 0 and at most 100".into(),
        );
    }
    if !(40..=110).contains(&d.temperature_high_c) {
        bad("diagnostics.temperature_high_c", "must be 40-110".into());
    }
    if !(d.load_high_per_cpu > 0.0 && d.load_high_per_cpu <= 64.0) {
        bad(
            "diagnostics.load_high_per_cpu",
            "must be above 0 and at most 64".into(),
        );
    }
    if d.hold_secs > 86_400 {
        bad("diagnostics.hold_secs", "at most 86400".into());
    }
    p
}

fn check_addressing(at: &str, a: &Addressing, bad: &mut impl FnMut(&str, String)) {
    match a.mode {
        AddressMode::Dhcp => {
            for (key, set) in [
                ("address", a.address.is_some()),
                ("gateway", a.gateway.is_some()),
            ] {
                if set {
                    bad(
                        &format!("{at}.{key}"),
                        "only allowed with mode = \"static\"".into(),
                    );
                }
            }
        }
        AddressMode::Static => match a.address.as_deref().map(parse_ipv4_cidr) {
            None => bad(
                &format!("{at}.address"),
                "required with mode = \"static\"".into(),
            ),
            Some(Err(m)) => bad(&format!("{at}.address"), m),
            Some(Ok((addr, prefix))) => match a.gateway {
                Some(IpAddr::V4(gw)) if same_subnet(addr, gw, prefix) && gw != addr => {}
                Some(IpAddr::V4(_)) => bad(
                    &format!("{at}.gateway"),
                    "must be another address in the same subnet".into(),
                ),
                Some(IpAddr::V6(_)) => bad(&format!("{at}.gateway"), "must be IPv4".into()),
                None => bad(
                    &format!("{at}.gateway"),
                    "required with mode = \"static\" (the device needs it to reach the internet)"
                        .into(),
                ),
            },
        },
    }
}

/// RFC 1123 host name label, lowercase only.
pub fn is_hostname_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Dotted host name (letters, digits, '-', '_'), up to 253 characters.
pub fn is_domain_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Shape check for tz database names; existence is checked by `sysd`.
pub fn is_timezone_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('/')
        && !s.ends_with('/')
        && !s
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b))
}

fn parse_ipv4_cidr(s: &str) -> Result<(std::net::Ipv4Addr, u8), String> {
    let (a, p) = s
        .split_once('/')
        .ok_or_else(|| format!("{s:?} needs a prefix, e.g. /24"))?;
    let addr: std::net::Ipv4Addr = a
        .parse()
        .map_err(|_| format!("{a:?} is not an IPv4 address"))?;
    let prefix: u8 = p
        .parse()
        .map_err(|_| format!("{p:?} is not a prefix length"))?;
    if !(8..=30).contains(&prefix) {
        return Err("prefix length must be 8-30".into());
    }
    if addr.is_unspecified() || addr.is_broadcast() || addr.is_multicast() || addr.is_loopback() {
        return Err(format!("{addr} cannot be a host address"));
    }
    let host = u32::from(addr) & !netmask(prefix);
    if host == 0 || host == !netmask(prefix) {
        return Err(format!(
            "{addr} is the network or broadcast address of /{prefix}"
        ));
    }
    Ok((addr, prefix))
}

fn netmask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

fn same_subnet(a: std::net::Ipv4Addr, b: std::net::Ipv4Addr, prefix: u8) -> bool {
    let mask = netmask(prefix);
    let host = u32::from(b) & !mask;
    (u32::from(a) & mask) == (u32::from(b) & mask) && host != 0 && host != !mask
}

/// Where a loaded config came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// `config.toml`.
    Current,
    /// `config.toml` was missing or broken; `config.toml.prev` was used.
    Previous,
    /// No usable file; built-in defaults are in effect (recovery banner).
    Defaults,
}

/// Result of [`Store::load`]. Loading never fails: the device always boots.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub parsed: Parsed,
    pub source: Source,
    /// Human-readable reasons for falling back, if any.
    pub problems: Vec<String>,
}

/// The config file pair in a directory (normally `/data/config`).
#[derive(Debug, Clone)]
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(crate::paths::CONFIG_FILE),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_and_parse(path: &Path) -> Result<Parsed, ConfigError> {
        let bytes = fsutil::read_limited(path, MAX_CONFIG_BYTES)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| ConfigError::Syntax("file is not valid UTF-8".into()))?;
        parse(&text)
    }

    /// Loads `config.toml`, falling back to `.prev`, then to defaults.
    pub fn load(&self) -> Loaded {
        let mut problems = Vec::new();
        match Self::read_and_parse(&self.path) {
            Ok(parsed) => {
                return Loaded {
                    parsed,
                    source: Source::Current,
                    problems,
                };
            }
            Err(ConfigError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                problems.push(format!("{} does not exist", self.path.display()));
            }
            Err(e) => problems.push(format!("{}: {e}", self.path.display())),
        }
        let prev = fsutil::prev_path(&self.path);
        match Self::read_and_parse(&prev) {
            Ok(parsed) => {
                return Loaded {
                    parsed,
                    source: Source::Previous,
                    problems,
                };
            }
            Err(ConfigError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{}: {e}", prev.display())),
        }
        Loaded {
            parsed: defaults(),
            source: Source::Defaults,
            problems,
        }
    }

    /// Validates `text` and stores it as the next generation.
    ///
    /// If `base_generation` is given, the write is refused unless the
    /// current generation still equals it (optimistic concurrency between
    /// the web UI and `ruddictl`). The caller must serialise calls.
    pub fn apply(
        &self,
        current: &Parsed,
        text: &str,
        base_generation: Option<u64>,
    ) -> Result<Parsed, ConfigError> {
        let actual = current.config.generation;
        if let Some(expected) = base_generation
            && expected != actual
        {
            return Err(ConfigError::Conflict { expected, actual });
        }
        let mut next = parse(text)?;
        let generation = actual.saturating_add(1);
        let as_toml = i64::try_from(generation).unwrap_or(i64::MAX);
        next.doc.insert("generation", toml_edit::value(as_toml));
        next.config.generation = generation;
        fsutil::write_atomic_keep_prev(&self.path, next.text().as_bytes(), CONFIG_MODE)?;
        Ok(next)
    }

    /// Writes the default config if no config file exists yet (first boot).
    pub fn ensure_exists(&self) -> Result<bool, ConfigError> {
        if self.path.exists() || fsutil::prev_path(&self.path).exists() {
            return Ok(false);
        }
        fsutil::write_atomic(&self.path, DEFAULT_CONFIG_TOML.as_bytes(), CONFIG_MODE)?;
        Ok(true)
    }
}

/// The built-in default config.
pub fn defaults() -> Parsed {
    match parse(DEFAULT_CONFIG_TOML) {
        Ok(p) => p,
        // Covered by the `default_text_matches_default_struct` test.
        Err(_) => Parsed {
            doc: DocumentMut::new(),
            config: Config::default(),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn default_text_matches_default_struct() {
        let p = parse(DEFAULT_CONFIG_TOML).expect("default config must parse");
        assert_eq!(p.config, Config::default());
        assert!(validate(&Config::default()).is_empty());
    }

    #[test]
    fn empty_file_means_defaults() {
        let p = parse("").unwrap();
        assert_eq!(p.config, Config::default());
    }

    #[test]
    fn unknown_keys_and_comments_survive_apply() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let current = store.load().parsed;
        let text = "# keep me\nschema = 1\nfuture_key = \"x\"\n\n[system]\nhostname = \"dns1\"\nnew_in_v2 = 3\n";
        let next = store.apply(&current, text, Some(0)).unwrap();
        assert_eq!(next.config.generation, 1);
        let on_disk = std::fs::read_to_string(store.path()).unwrap();
        assert!(on_disk.contains("# keep me"));
        assert!(on_disk.contains("future_key = \"x\""));
        assert!(on_disk.contains("new_in_v2 = 3"));
        assert!(on_disk.contains("generation = 1"));
        assert_eq!(store.load().parsed.config.system.hostname, "dns1");
    }

    #[test]
    fn generation_conflict_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let g0 = store.load().parsed;
        let g1 = store.apply(&g0, "", Some(0)).unwrap();
        assert!(matches!(
            store.apply(&g1, "", Some(0)),
            Err(ConfigError::Conflict {
                expected: 0,
                actual: 1
            })
        ));
        let g2 = store.apply(&g1, "", None).unwrap();
        assert_eq!(g2.config.generation, 2);
    }

    #[test]
    fn load_falls_back_to_prev_then_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.load().source, Source::Defaults);
        let g0 = store.load().parsed;
        let g1 = store
            .apply(&g0, "[system]\nhostname = \"one\"\n", None)
            .unwrap();
        let _g2 = store
            .apply(&g1, "[system]\nhostname = \"two\"\n", None)
            .unwrap();
        // Corrupt the current file: the previous generation is used.
        std::fs::write(store.path(), "[system\nbroken").unwrap();
        let l = store.load();
        assert_eq!(l.source, Source::Previous);
        assert_eq!(l.parsed.config.system.hostname, "one");
        assert_eq!(l.problems.len(), 1);
        // Corrupt both: defaults.
        std::fs::write(fsutil::prev_path(store.path()), [0xff, 0xfe]).unwrap();
        let l = store.load();
        assert_eq!(l.source, Source::Defaults);
        assert_eq!(l.problems.len(), 2);
    }

    #[test]
    fn newer_schema_is_refused() {
        assert!(matches!(
            parse("schema = 2\n"),
            Err(ConfigError::NewerSchema { found: 2 })
        ));
    }

    #[test]
    fn type_errors_are_reported() {
        assert!(matches!(
            parse("[system]\nhostname = 5\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(parse("[system\n"), Err(ConfigError::Syntax(_))));
    }

    #[test]
    fn validation_catches_bad_values() {
        let text = r#"
[system]
hostname = "-Bad"
timezone = "../etc/passwd"
[time]
ntp_servers = []
[network.ethernet]
mode = "static"
address = "192.168.1.10/24"
gateway = "10.0.0.1"
[network.wifi]
enabled = true
country = "fi"
[diagnostics]
temperature_high_c = 500
"#;
        let Err(ConfigError::Invalid(problems)) = parse(text) else {
            panic!("expected Invalid")
        };
        let paths: Vec<_> = problems.iter().map(|p| p.path.as_str()).collect();
        for expected in [
            "system.hostname",
            "system.timezone",
            "time.ntp_servers",
            "network.ethernet.gateway",
            "network.wifi.country",
            "network.wifi.ssid",
            "diagnostics.temperature_high_c",
        ] {
            assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
        }
    }

    #[test]
    fn static_network_ok() {
        let text = "[network.ethernet]\nmode = \"static\"\naddress = \"192.168.1.2/24\"\ngateway = \"192.168.1.1\"\n";
        let p = parse(text).unwrap();
        assert_eq!(p.config.network.ethernet.mode, AddressMode::Static);
        assert_eq!(
            p.config.network.ethernet.static_v4(),
            Some(("192.168.1.2".parse().unwrap(), 24))
        );
        for bad in [
            "mode = \"static\"\n",
            "mode = \"static\"\naddress = \"192.168.1.2\"\ngateway = \"192.168.1.1\"\n",
            "mode = \"static\"\naddress = \"192.168.1.2/24\"\n",
            "mode = \"static\"\naddress = \"192.168.1.0/24\"\ngateway = \"192.168.1.1\"\n",
            "mode = \"static\"\naddress = \"192.168.1.2/24\"\ngateway = \"192.168.1.255\"\n",
            "mode = \"dhcp\"\ngateway = \"192.168.1.1\"\n",
        ] {
            assert!(
                parse(&format!("[network.ethernet]\n{bad}")).is_err(),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn wifi_settings() {
        let text = "[network.wifi]\nenabled = true\ncountry = \"FI\"\nssid = \"Koti 5G\"\nsecurity = \"wpa2-wpa3\"\nmode = \"static\"\naddress = \"10.0.0.5/24\"\ngateway = \"10.0.0.1\"\n";
        let w = parse(text).unwrap().config.network.wifi;
        assert_eq!(w.security, WifiSecurity::Wpa2Wpa3);
        assert_eq!(w.ip.static_v4(), Some(("10.0.0.5".parse().unwrap(), 24)));
        // The same static address on both interfaces is refused.
        let both = "[network.ethernet]\nmode = \"static\"\naddress = \"10.0.0.5/24\"\ngateway = \"10.0.0.1\"\n";
        let Err(ConfigError::Invalid(p)) = parse(&format!("{both}{text}")) else {
            panic!("expected Invalid")
        };
        assert_eq!(p[0].path, "network.wifi.address");
        assert!(parse("[network.wifi]\nsecurity = \"wep\"\n").is_err());
    }

    #[test]
    fn wifi_passphrases() {
        use WifiSecurity::*;
        assert!(check_wifi_passphrase("correct horse", Wpa2).is_ok());
        assert!(check_wifi_passphrase("with \"quotes\" # and hash", Wpa3).is_ok());
        assert!(check_wifi_passphrase("short", Wpa2).is_err());
        assert!(check_wifi_passphrase(&"x".repeat(64), Wpa2).is_err());
        assert!(check_wifi_passphrase("line\nbreak!", Wpa2).is_err());
        assert!(check_wifi_passphrase("ääääääää", Wpa2).is_err());
        let hex = "a".repeat(64);
        assert!(check_wifi_passphrase(&hex, Wpa2).is_ok());
        assert!(check_wifi_passphrase(&hex, Wpa2Wpa3).is_err());
    }

    #[test]
    fn ssh_needs_a_valid_key() {
        assert!(parse("[ssh]\nenabled = true\n").is_err());
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb3a7mhRzoBm7SV9nZCx4/Rr4jqWuP2MRSCpyLzcPb3 admin@laptop";
        let ok = format!("[ssh]\nenabled = true\nauthorized_keys = [\"{key}\"]\n");
        assert!(parse(&ok).unwrap().config.ssh.enabled);
        let Err(ConfigError::Invalid(p)) =
            parse("[ssh]\nauthorized_keys = [\"ssh-ed25519 AAAA\"]\n")
        else {
            panic!("expected Invalid")
        };
        assert_eq!(p[0].path, "ssh.authorized_keys[0]");
    }

    #[test]
    fn ssh_with_passwords_needs_no_key() {
        let ssh = parse("[ssh]\npassword_login = true\n").unwrap().config.ssh;
        assert!(ssh.is_on() && !ssh.enabled);
        assert!(!SshConfig::default().is_on());
    }

    #[test]
    fn profile_resolution() {
        let mib = 1024 * 1024;
        assert_eq!(ProfileSetting::Auto.resolve(427 * mib), Profile::Lite); // Pi Zero
        assert_eq!(ProfileSetting::Auto.resolve(921 * mib), Profile::Standard); // Pi 2/3
        assert_eq!(ProfileSetting::Lite.resolve(8192 * mib), Profile::Lite);
        assert_eq!(
            ProfileSetting::Standard.resolve(400 * mib),
            Profile::Standard
        );
    }

    #[test]
    fn ensure_exists_writes_defaults_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert!(store.ensure_exists().unwrap());
        assert!(!store.ensure_exists().unwrap());
        assert_eq!(store.load().source, Source::Current);
    }

    #[test]
    fn oversized_config_is_refused() {
        let big = format!("x = \"{}\"\n", "a".repeat(512 * 1024));
        assert!(matches!(parse(&big), Err(ConfigError::TooLarge(_))));
    }
}
