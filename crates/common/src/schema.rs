//! JSON Schema of `config.toml`, for editors and for other programs that
//! write such a file. Made from the types of the config, so it cannot say
//! anything else than what the device reads; the limits come from the same
//! constants that the checks use.
//!
//! The device itself does not use it: [`crate::config::parse`] checks more
//! than a schema can say.

use schemars::generate::SchemaSettings;
use serde_json::{Map, Value, json};

use crate::config::{Config, NetworkConfig, SCHEMA_VERSION, SshConfig, SystemConfig};
use crate::dhcpconfig::DhcpConfig;
use crate::dnsconfig::DnsConfig;
use crate::historyconfig::HistoryConfig;
use crate::{dnspolicy, sshkey};

/// What the types do not say: limits, and which keys an entry needs.
fn limits() -> Vec<(&'static str, Value)> {
    let range =
        |r: &std::ops::RangeInclusive<u32>| json!({ "minimum": r.start(), "maximum": r.end() });
    let groups = json!({ "items": { "pattern": "^[a-z0-9][a-z0-9-]*$", "maxLength": 32 } });
    let comment = json!({ "maxLength": dnspolicy::MAX_COMMENT });
    let gpio = &SystemConfig::BUTTON_GPIOS;
    vec![
        ("/properties/schema", json!({ "const": SCHEMA_VERSION })),
        (
            "/$defs/SystemConfig/properties/hostname",
            json!({ "pattern": "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" }),
        ),
        (
            "/$defs/SystemConfig/properties/reset_button_gpio",
            json!({ "enum": std::iter::once(0).chain(gpio.clone()).collect::<Vec<u8>>() }),
        ),
        (
            "/$defs/TimeConfig/properties/ntp_servers",
            json!({ "minItems": 1, "maxItems": 8 }),
        ),
        (
            "/$defs/NetworkConfig/properties/confirm_secs",
            range(&NetworkConfig::CONFIRM_SECS),
        ),
        (
            "/$defs/WifiConfig/properties/country",
            json!({ "pattern": "^[A-Z]{2}$" }),
        ),
        (
            "/$defs/SshConfig/properties/authorized_keys",
            json!({ "maxItems": SshConfig::MAX_KEYS, "items": { "maxLength": sshkey::MAX_LINE } }),
        ),
        (
            "/$defs/DnsConfig/properties/upstreams",
            json!({ "maxItems": DnsConfig::MAX_UPSTREAMS }),
        ),
        (
            "/$defs/DnsConfig/properties/upstream_timeout_ms",
            range(&DnsConfig::UPSTREAM_TIMEOUT_MS),
        ),
        (
            "/$defs/DnsConfig/properties/cache_entries",
            json!({ "maximum": DnsConfig::MAX_CACHE_ENTRIES }),
        ),
        (
            "/$defs/DnsConfig/properties/response_ip",
            json!({ "maxItems": 2 }),
        ),
        (
            "/$defs/DnsConfig/properties/lists",
            json!({ "maxItems": DnsConfig::MAX_LISTS }),
        ),
        (
            "/$defs/DnsConfig/properties/records",
            json!({ "maxItems": DnsConfig::MAX_RECORDS }),
        ),
        (
            "/$defs/DnsConfig/properties/groups",
            json!({ "maxItems": dnspolicy::MAX_GROUPS }),
        ),
        (
            "/$defs/DnsConfig/properties/clients",
            json!({ "maxItems": dnspolicy::MAX_CLIENTS }),
        ),
        (
            "/$defs/DnsConfig/properties/rules",
            json!({ "maxItems": dnspolicy::MAX_RULES }),
        ),
        (
            "/$defs/DnsConfig/properties/forwarders",
            json!({ "maxItems": dnspolicy::MAX_FORWARDERS }),
        ),
        (
            "/$defs/ListSubscription",
            json!({ "required": ["name", "url"] }),
        ),
        (
            "/$defs/ListSubscription/properties/url",
            json!({ "pattern": "^https?://" }),
        ),
        ("/$defs/ListSubscription/properties/groups", groups.clone()),
        (
            "/$defs/LocalRecord",
            json!({ "required": ["name", "type", "value"] }),
        ),
        (
            "/$defs/LocalRecord/properties/type",
            json!({ "examples": ["A", "AAAA", "CNAME", "MX", "PTR", "SRV", "TXT"] }),
        ),
        ("/$defs/LocalRecord/properties/comment", comment.clone()),
        ("/$defs/Group", json!({ "required": ["id"] })),
        (
            "/$defs/Group/properties/id",
            json!({ "pattern": "^[a-z0-9][a-z0-9-]*$", "maxLength": 32 }),
        ),
        ("/$defs/Group/properties/description", comment.clone()),
        ("/$defs/ClientEntry", json!({ "required": ["match"] })),
        ("/$defs/ClientEntry/properties/groups", groups.clone()),
        ("/$defs/Rule", json!({ "required": ["id", "value"] })),
        ("/$defs/Rule/properties/comment", comment.clone()),
        ("/$defs/Rule/properties/groups", groups),
        (
            "/$defs/ConditionalForwarder",
            json!({ "required": ["zone", "servers"] }),
        ),
        (
            "/$defs/ConditionalForwarder/properties/servers",
            json!({ "minItems": 1, "maxItems": dnspolicy::MAX_FORWARDER_SERVERS }),
        ),
        ("/$defs/ConditionalForwarder/properties/comment", comment),
        (
            "/$defs/HistoryConfig/properties/exclude_clients",
            json!({ "maxItems": HistoryConfig::MAX_EXCLUDES }),
        ),
        (
            "/$defs/HistoryConfig/properties/exclude_domains",
            json!({ "maxItems": HistoryConfig::MAX_EXCLUDES }),
        ),
        (
            "/$defs/DhcpConfig/properties/scopes",
            json!({ "maxItems": DhcpConfig::MAX_SCOPES }),
        ),
        (
            "/$defs/DhcpConfig/properties/hosts",
            json!({ "maxItems": DhcpConfig::MAX_HOSTS }),
        ),
        (
            "/$defs/DhcpScope",
            json!({ "required": ["name", "interface", "subnet", "range_start", "range_end"] }),
        ),
        (
            "/$defs/DhcpScope/properties/lease_secs",
            range(&DhcpConfig::LEASE_SECS),
        ),
        ("/$defs/DhcpHost", json!({ "required": ["mac"] })),
        (
            "/$defs/DhcpOption",
            json!({ "required": ["code", "value"] }),
        ),
        (
            "/$defs/UpdateConfig/properties/time",
            json!({ "pattern": "^([01][0-9]|2[0-3]):[0-5][0-9]$" }),
        ),
    ]
}

/// Adds `extra` to `to`, into objects that are there already.
fn merge(to: &mut Map<String, Value>, extra: Value) {
    let Value::Object(extra) = extra else { return };
    for (key, value) in extra {
        match to.get_mut(&key) {
            Some(Value::Object(old)) if value.is_object() => merge(old, value),
            _ => {
                to.insert(key, value);
            }
        }
    }
}

/// TOML has no null, and links between Rust types mean nothing here.
fn tidy(v: &mut Value) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(tidy),
        Value::Object(o) => {
            if o.get("default").is_some_and(Value::is_null) {
                o.remove("default");
            }
            if let Some(Value::Array(types)) = o.get_mut("type") {
                types.retain(|t| t != "null");
                if let [one] = types.as_slice() {
                    let one = one.clone();
                    o.insert("type".into(), one);
                }
            }
            if let Some(Value::Array(any)) = o.get_mut("anyOf") {
                any.retain(|t| t.get("type").is_none_or(|t| t != "null"));
                if let [Value::Object(one)] = any.as_slice() {
                    let one = one.clone();
                    o.remove("anyOf");
                    for (k, v) in one {
                        o.entry(k).or_insert(v);
                    }
                }
            }
            if let Some(Value::String(d)) = o.get_mut("description") {
                *d = d.replace("[`", "`").replace("`]", "`");
            }
            o.values_mut().for_each(tidy);
        }
        _ => {}
    }
}

/// The schema as a JSON document (draft 2020-12).
pub fn document() -> Value {
    let generator = SchemaSettings::draft2020_12().into_generator();
    let mut doc = generator.into_root_schema_for::<Config>().to_value();
    tidy(&mut doc);
    for (at, extra) in limits() {
        let Some(Value::Object(target)) = doc.pointer_mut(at) else {
            // Caught by a test: a type or a key has another name now.
            continue;
        };
        merge(target, extra);
        // A key that is needed has no default.
        let needed = target.get("required").cloned();
        let needed = needed.as_ref().and_then(Value::as_array);
        if let (Some(needed), Some(Value::Object(properties))) =
            (needed, target.get_mut("properties"))
        {
            for name in needed.iter().filter_map(Value::as_str) {
                if let Some(Value::Object(p)) = properties.get_mut(name) {
                    p.remove("default");
                }
            }
        }
    }
    if let Value::Object(root) = &mut doc {
        root.insert("title".into(), "RuDDI OS settings".into());
        root.insert(
            "description".into(),
            "config.toml of RuDDI OS, and a backup of it. What is left out has its default. \
             Keys that a release does not know are kept."
                .into(),
        );
    }
    doc
}

/// `schemas/config.schema.json`.
pub fn text() -> String {
    let mut text = serde_json::to_string_pretty(&document()).unwrap_or_default();
    text.push('\n');
    text
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_current() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/config.schema.json"
        );
        assert!(
            std::fs::read_to_string(path).unwrap_or_default() == text(),
            "run: cargo run -p ruddi-common --features schema --example config_schema"
        );
    }

    #[test]
    fn every_limit_has_its_key() {
        let doc = document();
        for (at, extra) in limits() {
            let target = doc.pointer(at).unwrap_or_else(|| panic!("{at}"));
            for (key, value) in extra.as_object().unwrap() {
                assert!(target.get(key).is_some(), "{at}: {key} {value}");
                if key == "required" {
                    for name in value.as_array().unwrap() {
                        let name = name.as_str().unwrap();
                        assert!(target["properties"].get(name).is_some(), "{at}: {name}");
                    }
                }
            }
        }
    }

    /// Every key of the default config, with its comments a kind of manual,
    /// is in the schema.
    #[test]
    fn has_the_keys_of_the_default_config() {
        fn check(doc: &Value, schema: &Value, value: &Value, at: &str) {
            let schema = match schema.get("$ref").and_then(Value::as_str) {
                Some(r) => doc.pointer(r.strip_prefix('#').unwrap()).unwrap(),
                None => schema,
            };
            let Value::Object(value) = value else { return };
            for (key, v) in value {
                let at = format!("{at}.{key}");
                let s = schema["properties"].get(key);
                check(doc, s.unwrap_or_else(|| panic!("{at}")), v, &at);
            }
        }
        let config: Value = toml::from_str(crate::config::DEFAULT_CONFIG_TOML).unwrap();
        let doc = document();
        check(&doc, &doc, &config, "");
        assert!(!text().contains("\"null\"") || text().contains("\"const\": \"null\""));
    }
}
