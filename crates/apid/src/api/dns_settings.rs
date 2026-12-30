//! How this device answers: blocked names, protection, cache, who may ask.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::is_domain_name;
use ruddi_common::dnsconfig::{self, DnsConfig, Prefix};
use ruddi_common::dnsctl;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Json, same_variants};
use crate::auth::{Admin, Reader};
use crate::config::{Edited, Snapshot, section, set, strings};
use crate::problem::{Invalid, Problem, Result, sentence};
use crate::state::App;

/// null: the addresses 0.0.0.0 and ::. ip: the addresses in responseIps
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ResponseMode {
    Null,
    Nxdomain,
    Nodata,
    Refused,
    Ip,
}

same_variants!(dnsconfig::ResponseMode, ResponseMode: Null Nxdomain Nodata Refused Ip);

/// auto: on, but off on boards with little memory
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum KeepCache {
    Auto,
    On,
    Off,
}

same_variants!(dnsconfig::Toggle, KeepCache: Auto On Off);

/// Names that browsers and phones ask to find out whether they may go around
/// this device; true: they are told to keep using it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SpecialNames {
    /// use-application-dns.net: Firefox and its own DNS over HTTPS
    pub doh_canary: bool,
    /// Apple's iCloud Private Relay
    pub private_relay: bool,
    /// resolver.arpa: how devices look for encrypted DNS
    pub resolver_arpa: bool,
}

/// What is left out stays as it is.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpecialNamesChange {
    #[schema(nullable = false)]
    pub doh_canary: Option<bool>,
    #[schema(nullable = false)]
    pub private_relay: Option<bool>,
    #[schema(nullable = false)]
    pub resolver_arpa: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DnsSettings {
    /// What a blocked name gets
    pub response_mode: ResponseMode,
    /// At most one IPv4 and one IPv6 address
    pub response_ips: Vec<String>,
    /// How long devices may remember that a name is blocked
    pub block_ttl_seconds: u32,
    /// Also check the names that an answer points to
    pub cname_inspection: bool,
    /// Drop answers that send a public name to an address in this network
    pub rebinding_protection: bool,
    /// Domains that may have addresses in this network
    pub rebinding_allow: Vec<String>,
    pub special_domains: SpecialNames,
    /// Queries per minute from one device; 0: no limit
    pub rate_limit_per_minute: u32,
    /// Answer from old cache entries when no server answers
    pub serve_stale: bool,
    /// Refresh popular names before they expire
    pub prefetch: bool,
    /// Largest number of answers to remember; 0: no cache
    pub cache_entries: u32,
    /// Remember an answer at least this long, even when its server says
    /// less; devices are told the same. 0: as long as the server says
    pub cache_min_ttl_seconds: u32,
    /// Remember an answer at most this long, whatever its server says
    pub cache_max_ttl_seconds: u32,
    /// Remember that a name does not exist at most this long; 0: never
    pub cache_max_negative_ttl_seconds: u32,
    /// How long after it ran out an old answer may still be used when no
    /// server answers (with serveStale)
    pub serve_stale_max_seconds: u32,
    /// Domains, with everything below them, that are never remembered
    pub cache_exclude: Vec<String>,
    /// Keep the cache over a restart
    pub keep_cache: KeepCache,
    /// The domain of local names
    pub local_domain: String,
    /// Networks that may ask this device
    pub allow_clients: Vec<String>,
    /// Devices in this device's own networks may ask too, for example
    /// from the home's public IPv6 network. Only networks of at least /16
    /// (IPv4) or /48 (IPv6) count
    pub allow_local_networks: bool,
    /// Routers that pass queries on and may say which device asked
    pub trusted_routers: Vec<String>,
}

/// What is left out stays as it is.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsSettingsChange {
    #[schema(nullable = false)]
    pub response_mode: Option<ResponseMode>,
    #[schema(nullable = false, max_items = 2)]
    pub response_ips: Option<Vec<String>>,
    #[schema(nullable = false, maximum = 86_400)]
    pub block_ttl_seconds: Option<u32>,
    #[schema(nullable = false)]
    pub cname_inspection: Option<bool>,
    #[schema(nullable = false)]
    pub rebinding_protection: Option<bool>,
    #[schema(nullable = false, max_items = 256)]
    pub rebinding_allow: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub special_domains: Option<SpecialNamesChange>,
    #[schema(nullable = false, maximum = 1_000_000)]
    pub rate_limit_per_minute: Option<u32>,
    #[schema(nullable = false)]
    pub serve_stale: Option<bool>,
    #[schema(nullable = false)]
    pub prefetch: Option<bool>,
    #[schema(nullable = false, maximum = 1_000_000)]
    pub cache_entries: Option<u32>,
    /// At most cacheMaxTtlSeconds
    #[schema(nullable = false, maximum = 3_600)]
    pub cache_min_ttl_seconds: Option<u32>,
    #[schema(nullable = false, minimum = 60, maximum = 604_800)]
    pub cache_max_ttl_seconds: Option<u32>,
    #[schema(nullable = false, maximum = 86_400)]
    pub cache_max_negative_ttl_seconds: Option<u32>,
    #[schema(nullable = false, minimum = 60, maximum = 604_800)]
    pub serve_stale_max_seconds: Option<u32>,
    #[schema(nullable = false, max_items = 256)]
    pub cache_exclude: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub keep_cache: Option<KeepCache>,
    #[schema(nullable = false, min_length = 1, max_length = 253)]
    pub local_domain: Option<String>,
    #[schema(nullable = false, min_items = 1, max_items = 64)]
    pub allow_clients: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub allow_local_networks: Option<bool>,
    #[schema(nullable = false, max_items = 16)]
    pub trusted_routers: Option<Vec<String>>,
}

const MAX_RATE: u32 = 1_000_000;

/// Checks one entry and writes it the usual way.
type Check = fn(&str) -> std::result::Result<String, String>;

/// A list from a form: trimmed, each entry checked and only once. Errors
/// point at the entry.
pub fn list(
    errors: &mut Invalid,
    pointer: &str,
    items: &[String],
    max: usize,
    check: impl Fn(&str) -> std::result::Result<String, String>,
) -> Vec<String> {
    if items.len() > max {
        errors.push(pointer, format!("Use at most {max} entries."));
        return Vec::new();
    }
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        match check(item.trim()) {
            Ok(v) if out.contains(&v) => {}
            Ok(v) => out.push(v),
            Err(e) => errors.push(&format!("{pointer}/{i}"), sentence(&e)),
        }
    }
    out
}

/// An address, or a network such as 192.168.1.0/24, written the usual way.
pub fn network(text: &str) -> std::result::Result<String, String> {
    let prefix: Prefix = text.parse()?;
    Ok(if prefix.is_host() {
        prefix.addr().to_string()
    } else {
        prefix.network().to_string()
    })
}

pub fn domain(text: &str) -> std::result::Result<String, String> {
    let name = text.trim_end_matches('.').to_ascii_lowercase();
    if is_domain_name(&name) {
        Ok(name)
    } else {
        Err(format!("{text:?} is not a domain name"))
    }
}

fn address(text: &str) -> std::result::Result<String, String> {
    text.parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| format!("{text:?} is not an IP address"))
}

fn view(config: &Snapshot) -> DnsSettings {
    let d = config.config.dns.clone();
    let special = d.special_in_force();
    DnsSettings {
        response_mode: d.response_mode.into(),
        response_ips: d.response_ip,
        block_ttl_seconds: d.block_ttl,
        cname_inspection: d.cname_inspection,
        rebinding_protection: d.rebinding_protection,
        rebinding_allow: d.rebinding_allow,
        special_domains: SpecialNames {
            doh_canary: special.doh_canary,
            private_relay: special.private_relay,
            resolver_arpa: special.resolver_arpa,
        },
        rate_limit_per_minute: d.rate_limit_per_minute,
        serve_stale: d.serve_stale,
        prefetch: d.prefetch,
        cache_entries: d.cache_entries,
        cache_min_ttl_seconds: d.cache_min_ttl,
        cache_max_ttl_seconds: d.cache_max_ttl,
        cache_max_negative_ttl_seconds: d.cache_max_negative_ttl,
        serve_stale_max_seconds: d.serve_stale_max_seconds,
        cache_exclude: d.cache_exclude,
        keep_cache: d.cache_snapshot.into(),
        local_domain: d.local_domain,
        allow_clients: d.allow_clients,
        allow_local_networks: d.allow_local_networks,
        trusted_routers: d.trusted_routers,
    }
}

/// How this device answers
#[utoipa::path(get, path = "/dns/settings", tag = "dns", operation_id = "getDnsSettings",
    responses((status = 200, body = DnsSettings)))]
pub async fn get_dns_settings(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<DnsSettings>> {
    Ok(axum::Json(view(&*app.config.get().await?)))
}

impl DnsSettingsChange {
    /// Checks everything and writes it in the usual form.
    fn normal(mut self) -> Result<Self> {
        let mut errors = Invalid::new();
        let e = &mut errors;
        for (value, range, pointer) in [
            (self.block_ttl_seconds, 0..=86_400, "/blockTtlSeconds"),
            (
                self.rate_limit_per_minute,
                0..=MAX_RATE,
                "/rateLimitPerMinute",
            ),
            (
                self.cache_entries,
                0..=DnsConfig::MAX_CACHE_ENTRIES,
                "/cacheEntries",
            ),
            (
                self.cache_min_ttl_seconds,
                DnsConfig::CACHE_MIN_TTL,
                "/cacheMinTtlSeconds",
            ),
            (
                self.cache_max_ttl_seconds,
                DnsConfig::CACHE_MAX_TTL,
                "/cacheMaxTtlSeconds",
            ),
            (
                self.cache_max_negative_ttl_seconds,
                DnsConfig::CACHE_MAX_NEGATIVE_TTL,
                "/cacheMaxNegativeTtlSeconds",
            ),
            (
                self.serve_stale_max_seconds,
                DnsConfig::SERVE_STALE_MAX,
                "/serveStaleMaxSeconds",
            ),
        ] {
            match value {
                Some(v) if v > *range.end() => {
                    e.push(pointer, format!("Use at most {}.", range.end()));
                }
                Some(v) if v < *range.start() => {
                    e.push(pointer, format!("Use at least {}.", range.start()));
                }
                _ => {}
            }
        }
        if let Some(d) = &mut self.local_domain {
            match domain(d.trim()) {
                Ok(name) => *d = name,
                Err(m) => e.push("/localDomain", sentence(&m)),
            }
        }
        let lists: [(_, _, _, Check); 5] = [
            (&mut self.response_ips, "/responseIps", 2, address),
            (&mut self.rebinding_allow, "/rebindingAllow", 256, domain),
            (
                &mut self.cache_exclude,
                "/cacheExclude",
                DnsConfig::MAX_CACHE_EXCLUDE,
                domain,
            ),
            (&mut self.allow_clients, "/allowClients", 64, network),
            (&mut self.trusted_routers, "/trustedRouters", 16, network),
        ];
        for (items, pointer, max, check) in lists {
            if let Some(items) = items {
                *items = list(e, pointer, items, max, check);
            }
        }
        if errors.is_empty() && self.allow_clients.as_ref().is_some_and(Vec::is_empty) {
            errors.push("/allowClients", "Then no device could ask. Add a network.");
        }
        errors.finish()?;
        Ok(self)
    }
}

/// Change how this device answers
#[utoipa::path(patch, path = "/dns/settings", tag = "dns", operation_id = "updateDnsSettings",
    request_body = DnsSettingsChange,
    responses((status = 200, body = DnsSettings),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_dns_settings(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<DnsSettingsChange>,
) -> Result<axum::Json<DnsSettings>> {
    let c = change.normal()?;
    app.config
        .edit(|doc, config| {
            let mode = c
                .response_mode
                .unwrap_or_else(|| config.dns.response_mode.into());
            let ips = c.response_ips.as_ref().unwrap_or(&config.dns.response_ip);
            if mode == ResponseMode::Ip && ips.is_empty() {
                return Err(Invalid::one(
                    "/responseIps",
                    "Add the address that blocked names get.",
                ));
            }
            let min = c.cache_min_ttl_seconds.unwrap_or(config.dns.cache_min_ttl);
            let max = c.cache_max_ttl_seconds.unwrap_or(config.dns.cache_max_ttl);
            if min > max {
                let pointer = if c.cache_min_ttl_seconds.is_some() {
                    "/cacheMinTtlSeconds"
                } else {
                    "/cacheMaxTtlSeconds"
                };
                return Err(Invalid::one(
                    pointer,
                    "The shortest time can't be longer than the longest.",
                ));
            }
            let dns = section(doc, "dns")?;
            for (key, value) in [
                ("cname_inspection", c.cname_inspection),
                ("rebinding_protection", c.rebinding_protection),
                ("serve_stale", c.serve_stale),
                ("prefetch", c.prefetch),
                ("allow_local_networks", c.allow_local_networks),
            ] {
                if let Some(v) = value {
                    set(dns, key, v);
                }
            }
            for (key, value) in [
                ("block_ttl", c.block_ttl_seconds),
                ("rate_limit_per_minute", c.rate_limit_per_minute),
                ("cache_entries", c.cache_entries),
                ("cache_min_ttl", c.cache_min_ttl_seconds),
                ("cache_max_ttl", c.cache_max_ttl_seconds),
                ("cache_max_negative_ttl", c.cache_max_negative_ttl_seconds),
                ("serve_stale_max_seconds", c.serve_stale_max_seconds),
            ] {
                if let Some(v) = value {
                    set(dns, key, i64::from(v));
                }
            }
            for (key, value) in [
                ("response_ip", &c.response_ips),
                ("rebinding_allow", &c.rebinding_allow),
                ("cache_exclude", &c.cache_exclude),
                ("allow_clients", &c.allow_clients),
                ("trusted_routers", &c.trusted_routers),
            ] {
                if let Some(v) = value {
                    set(dns, key, strings(v));
                }
            }
            if let Some(mode) = c.response_mode {
                let value = match mode {
                    ResponseMode::Null => "null",
                    ResponseMode::Nxdomain => "nxdomain",
                    ResponseMode::Nodata => "nodata",
                    ResponseMode::Refused => "refused",
                    ResponseMode::Ip => "ip",
                };
                set(dns, "response_mode", value);
            }
            if let Some(keep) = c.keep_cache {
                let value = match keep {
                    KeepCache::Auto => "auto",
                    KeepCache::On => "on",
                    KeepCache::Off => "off",
                };
                set(dns, "cache_snapshot", value);
            }
            if let Some(name) = &c.local_domain {
                set(dns, "local_domain", name.as_str());
            }
            if let Some(new) = &c.special_domains {
                // With the switch for all of them off, the others say
                // nothing: from here on each one counts.
                set(dns, "special_domains", true);
                let now = config.dns.special_in_force();
                let special = section(doc, "dns.special")?;
                for (key, value) in [
                    ("doh_canary", new.doh_canary.unwrap_or(now.doh_canary)),
                    (
                        "private_relay",
                        new.private_relay.unwrap_or(now.private_relay),
                    ),
                    (
                        "resolver_arpa",
                        new.resolver_arpa.unwrap_or(now.resolver_arpa),
                    ),
                ] {
                    set(special, key, value);
                }
            }
            // Where the names here and in the config are the same.
            Ok(Edited::within((), "dns"))
        })
        .await?;
    tracing::info!(by = %me.user.name, "DNS settings changed");
    Ok(axum::Json(view(&*app.config.get().await?)))
}

/// Forget all remembered answers
#[utoipa::path(post, path = "/dns/flush-cache", tag = "dns", operation_id = "flushDnsCache",
    responses((status = 204, description = "Done")))]
pub async fn flush_dns_cache(State(app): State<Arc<App>>, _: Admin) -> Result<StatusCode> {
    app.dnsd
        .call(dnsctl::Command::FlushCache {})
        .await
        .map_err(|e| e.problem("DNS service"))?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normal(v: serde_json::Value) -> Result<DnsSettingsChange> {
        serde_json::from_value::<DnsSettingsChange>(v)
            .unwrap()
            .normal()
    }

    #[test]
    fn entries_are_written_the_usual_way() {
        let c = normal(serde_json::json!({
            "allowClients": [" 192.168.1.7/24", "192.168.1.0/24", "FD00::1"],
            "rebindingAllow": ["Example.ORG."],
            "responseIps": ["fd00:0::9"],
        }))
        .unwrap();
        assert_eq!(c.allow_clients.unwrap(), ["192.168.1.0/24", "fd00::1"]);
        assert_eq!(c.rebinding_allow.unwrap(), ["example.org"]);
        assert_eq!(c.response_ips.unwrap(), ["fd00::9"]);
    }

    #[test]
    fn errors_point_at_the_entry() {
        let e = normal(serde_json::json!({
            "trustedRouters": ["10.0.0.1", "router"], "cacheEntries": 2_000_000,
            "localDomain": "a b",
        }))
        .unwrap_err();
        let at: Vec<_> = e.errors.iter().map(|e| e.pointer.as_str()).collect();
        assert_eq!(at, ["/cacheEntries", "/localDomain", "/trustedRouters/1"]);
        let e = normal(serde_json::json!({ "allowClients": [] })).unwrap_err();
        assert_eq!(e.errors[0].pointer, "/allowClients");
    }

    #[test]
    fn cache_times_stay_in_range() {
        let c = normal(serde_json::json!({
            "cacheMinTtlSeconds": 60, "cacheMaxTtlSeconds": 3600,
            "cacheMaxNegativeTtlSeconds": 0, "serveStaleMaxSeconds": 7200,
            "cacheExclude": ["Bank.Example.", "bank.example"],
        }))
        .unwrap();
        assert_eq!(c.cache_exclude.unwrap(), ["bank.example"]);
        let e = normal(serde_json::json!({
            "cacheMinTtlSeconds": 3601, "cacheMaxTtlSeconds": 10,
            "serveStaleMaxSeconds": 700_000, "cacheExclude": ["not a name"],
        }))
        .unwrap_err();
        let at: Vec<_> = e.errors.iter().map(|e| e.pointer.as_str()).collect();
        assert_eq!(
            at,
            [
                "/cacheMinTtlSeconds",
                "/cacheMaxTtlSeconds",
                "/serveStaleMaxSeconds",
                "/cacheExclude/0"
            ]
        );
    }
}
