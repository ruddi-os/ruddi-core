//! Reading and changing `config.toml` through `sysd`.
//!
//! Changes are made on the TOML document itself, so comments and settings
//! the API does not know stay as the owner wrote them. `sysd` checks every
//! change again and refuses it if somebody else changed the config in
//! between; then the change is made once more on the new text.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use ruddi_common::config::{self, Config, Problem as ConfigProblem};
use ruddi_common::dnsconfig::{RecordData, qualify};
use ruddi_common::proto::Secret;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, Value};

use crate::backend::{BackendError, Sysd};
use crate::problem::{Invalid, Problem, Result, sentence};

const ATTEMPTS: u32 = 4;

/// One generation of the config.
#[derive(Debug)]
pub struct Snapshot {
    text: String,
    pub generation: u64,
    pub config: Config,
    names: OnceLock<LocalNames>,
}

/// Names from `[[dns.records]]`, as `dnsd` uses them for clients.
#[derive(Debug, Default)]
pub struct LocalNames {
    pub domain: String,
    pub by_ip: HashMap<IpAddr, String>,
    /// All of them, and the device's own: DHCP cannot take these.
    pub all: HashSet<String>,
}

pub struct ConfigCache {
    sysd: Sysd,
    last: Mutex<Option<Arc<Snapshot>>>,
    /// One change at a time.
    editing: tokio::sync::Mutex<()>,
}

/// What an edit made, and where, to point at fields that `sysd` refuses.
pub struct Edited<T> {
    pub value: T,
    /// For example `dns.rules[3]`; `None` if no field of the request can be
    /// wrong.
    pub at: Option<String>,
}

impl Snapshot {
    pub fn new(text: String, generation: u64, config: Config) -> Self {
        Self {
            text,
            generation,
            config,
            names: OnceLock::new(),
        }
    }

    pub fn local_names(&self) -> &LocalNames {
        self.names.get_or_init(|| {
            let domain = self.config.dns.local_domain();
            let mut out = LocalNames::default();
            out.all
                .insert(qualify(&self.config.system.hostname, &domain));
            for r in &self.config.dns.records {
                let name = r.owner(&domain);
                let ip = match r.data(&domain) {
                    Ok(RecordData::A(a)) => Some(IpAddr::V4(a)),
                    Ok(RecordData::Aaaa(a)) => Some(IpAddr::V6(a)),
                    Ok(_) => None,
                    Err(_) => continue,
                };
                if let Some(ip) = ip {
                    out.by_ip.entry(ip).or_insert_with(|| name.clone());
                }
                out.all.insert(name);
            }
            out.domain = domain;
            out
        })
    }

    /// The file as it is.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl<T> Edited<T> {
    pub fn new(value: T) -> Self {
        Self { value, at: None }
    }

    pub fn at(value: T, section: &str, index: usize) -> Self {
        Self {
            value,
            at: Some(format!("{section}[{index}]")),
        }
    }

    /// For settings that are not in a list, such as `network.wifi`.
    pub fn within(value: T, section: &str) -> Self {
        Self {
            value,
            at: Some(section.to_owned()),
        }
    }
}

impl ConfigCache {
    pub fn new(sysd: Sysd) -> Self {
        Self {
            sysd,
            last: Mutex::new(None),
            editing: tokio::sync::Mutex::new(()),
        }
    }

    /// The config as `sysd` has it now. Only parsed again when it changed.
    pub async fn get(&self) -> Result<Arc<Snapshot>> {
        let reply = self
            .sysd
            .config()
            .await
            .map_err(|e| e.problem("system service"))?;
        {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(s) = last.as_ref().filter(|s| s.text == reply.text) {
                if s.generation == reply.generation {
                    return Ok(Arc::clone(s));
                }
                let config = s.config.clone();
                let s = Arc::new(Snapshot::new(reply.text, reply.generation, config));
                *last = Some(Arc::clone(&s));
                return Ok(s);
            }
        }
        let snapshot = tokio::task::spawn_blocking(move || {
            config::parse(&reply.text)
                .map(|p| Snapshot::new(reply.text, reply.generation, p.config))
        })
        .await?
        .map_err(Problem::internal)?;
        let snapshot = Arc::new(snapshot);
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }

    /// Changes the config. `f` runs again when somebody else was faster.
    pub async fn edit<T>(
        &self,
        f: impl Fn(&mut DocumentMut, &Config) -> Result<Edited<T>>,
    ) -> Result<T> {
        self.edit_with(None, f).await
    }

    /// The same, with a new Wi-Fi passphrase, which `sysd` keeps outside
    /// the config.
    pub async fn edit_with<T>(
        &self,
        passphrase: Option<&Secret>,
        f: impl Fn(&mut DocumentMut, &Config) -> Result<Edited<T>>,
    ) -> Result<T> {
        let _one = self.editing.lock().await;
        for _ in 0..ATTEMPTS {
            let now = self.get().await?;
            let mut doc: DocumentMut = now.text.parse().map_err(Problem::internal)?;
            let edited = f(&mut doc, &now.config)?;
            let text = doc.to_string();
            if text == now.text && passphrase.is_none() {
                return Ok(edited.value);
            }
            let applied = self
                .sysd
                .apply_config(text, now.generation, passphrase.cloned());
            match applied.await {
                Ok(_) => return Ok(edited.value),
                Err(BackendError::Refused(r)) if r.code == "conflict" => {}
                Err(BackendError::Refused(r)) if r.code == "invalid" => {
                    return Err(refused(&r.problems, edited.at.as_deref()));
                }
                Err(e) => return Err(e.problem("system service")),
            }
        }
        Err(Problem::conflict(
            "The settings are being changed somewhere else",
        ))
    }
}

/// Problems that `sysd` found, as field errors where they belong to the
/// request.
pub fn refused(problems: &[ConfigProblem], at: Option<&str>) -> Problem {
    let mut errors = Invalid::new();
    let mut other = Vec::new();
    for p in problems {
        let field = if p.path == "wifi_passphrase" {
            Some("passphrase")
        } else {
            at.and_then(|at| p.path.strip_prefix(at))
                .and_then(|rest| rest.strip_prefix('.'))
        };
        match field {
            Some(field) => {
                let top = field.split(['.', '[']).next().unwrap_or(field);
                errors.push(&format!("/{}", api_name(top)), sentence(&p.message));
            }
            None => other.push(format!("{}: {}", p.path, p.message)),
        }
    }
    if errors.is_empty() {
        Problem::bad_request("The device refused this change").detail(other.join("; "))
    } else {
        errors.problem()
    }
}

/// What the API calls a field of the config: `response_mode` is
/// `responseMode`, and some have another name.
fn api_name(name: &str) -> String {
    match name {
        "title" => return "name".into(),
        "qtypes" => return "queryTypes".into(),
        "lease_secs" => return "leaseSeconds".into(),
        "block_ttl" => return "blockTtlSeconds".into(),
        "response_ip" => return "responseIps".into(),
        "cache_snapshot" => return "keepCache".into(),
        _ => {}
    }
    let mut out = String::with_capacity(name.len());
    let mut up = false;
    for c in name.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// The table `[name]`, or `[outer.name]`, for settings that are not a list.
pub fn section<'a>(doc: &'a mut DocumentMut, path: &str) -> Result<&'a mut Table> {
    let mut table = doc.as_table_mut();
    for name in path.split('.') {
        // No header of its own, unless it has settings too.
        if table.is_empty() {
            table.set_implicit(true);
        }
        table = table_in(table, name)?;
    }
    Ok(table)
}

fn table_in<'a>(parent: &'a mut Table, name: &str) -> Result<&'a mut Table> {
    if parent.get(name).is_some_and(Item::is_inline_table)
        && let Some(mut key) = parent.key_mut(name)
    {
        // The space in front of the `=`.
        key.leaf_decor_mut().set_suffix("");
    }
    let item = parent.entry(name).or_insert_with(toml_edit::table);
    if item.is_inline_table() {
        *item = std::mem::take(item)
            .into_table()
            .map_or(Item::None, Item::Table);
    }
    item.as_table_mut()
        .ok_or_else(|| Problem::internal(format!("{name} is not a table")))
}

/// The tables `[[section.name]]`, also when the file has them as an inline
/// array, or not at all. For an inline one, also the lines above it: the
/// first table must take them over, or they are lost.
fn tables<'a>(
    doc: &'a mut DocumentMut,
    section: &str,
    name: &str,
) -> Result<(&'a mut ArrayOfTables, Option<String>)> {
    let wrong = || Problem::internal(format!("{section}.{name} is not a list of tables"));
    let parent = doc
        .entry(section)
        .or_insert_with(|| {
            let mut t = Table::new();
            t.set_implicit(true);
            Item::Table(t)
        })
        .as_table_like_mut()
        .ok_or_else(wrong)?;
    let mut above = None;
    if parent.get(name).is_some_and(|i| !i.is_array_of_tables())
        && let Some(mut key) = parent.key_mut(name)
    {
        let decor = key.leaf_decor_mut();
        above = decor
            .prefix()
            .and_then(|p| p.as_str())
            .filter(|p| !p.trim().is_empty())
            .map(|p| format!("\n{}", p.trim_start()));
        decor.clear();
    }
    let item = parent
        .entry(name)
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
    if !item.is_array_of_tables() {
        *item = Item::ArrayOfTables(match std::mem::take(item) {
            Item::Value(Value::Array(a)) if a.is_empty() => ArrayOfTables::new(),
            other => other.into_array_of_tables().map_err(|_| wrong())?,
        });
    }
    Ok((item.as_array_of_tables_mut().ok_or_else(wrong)?, above))
}

/// The tables `[[section.name]]`, to change or remove some.
pub fn entries<'a>(
    doc: &'a mut DocumentMut,
    section: &str,
    name: &str,
) -> Result<&'a mut ArrayOfTables> {
    let (tables, above) = tables(doc, section, name)?;
    if let (Some(first), Some(above)) = (tables.get_mut(0), above) {
        first.decor_mut().set_prefix(above);
    }
    Ok(tables)
}

/// Adds a table to the end of `[[section.name]]`; the result is its place.
pub fn add(doc: &mut DocumentMut, section: &str, name: &str, table: Table) -> Result<usize> {
    let (tables, above) = tables(doc, section, name)?;
    tables.push(table);
    if let (Some(first), Some(above)) = (tables.get_mut(0), above) {
        first.decor_mut().set_prefix(above);
    }
    Ok(tables.len() - 1)
}

/// Sets a key, keeping its place and comments.
pub fn set(table: &mut Table, key: &str, value: impl Into<Value>) {
    let mut value: Value = value.into();
    match table.get_mut(key) {
        Some(Item::Value(old)) => {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        }
        Some(other) => *other = Item::Value(value),
        None => {
            table.insert(key, Item::Value(value));
        }
    }
}

/// Sets a key, or removes it when the value is the default one, so the
/// file only says what the owner chose.
pub fn set_or_clear(table: &mut Table, key: &str, value: impl Into<Value>, is_default: bool) {
    if is_default {
        table.remove(key);
    } else {
        set(table, key, value);
    }
}

pub fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(String::as_str).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_and_unknown_order_survive() {
        let text = "schema = 1\n\n# mine\n[dns]\nrecords = [{ name = \"nas\", type = \"A\", \
                    value = \"10.0.0.2\" }] # inline\n\n[diagnostics]\nhold_secs = 5 # short\n";
        let mut doc: DocumentMut = text.parse().unwrap();
        let records = entries(&mut doc, "dns", "records").unwrap();
        assert_eq!(records.len(), 1);
        let mut t = Table::new();
        set(&mut t, "name", "tv");
        set(&mut t, "type", "A");
        set(&mut t, "value", "10.0.0.3");
        records.push(t);
        set(records.get_mut(0).unwrap(), "value", "10.0.0.9");
        let rules = entries(&mut doc, "dns", "rules").unwrap();
        let mut t = Table::new();
        set(&mut t, "id", 1);
        set(&mut t, "value", "example.org");
        rules.push(t);
        let out = doc.to_string();
        assert!(out.contains("# mine") && out.contains("# short"), "{out}");
        let c = config::parse(&out).unwrap().config;
        let values: Vec<_> = c.dns.records.iter().map(|r| r.value.as_str()).collect();
        assert_eq!(values, ["10.0.0.9", "10.0.0.3"]);
        assert_eq!(c.dns.rules.len(), 1);
        assert_eq!(c.diagnostics.hold_secs, 5);
    }

    #[test]
    fn the_default_config_can_be_changed() {
        let mut doc: DocumentMut = config::DEFAULT_CONFIG_TOML.parse().unwrap();
        let table = |pairs: &[(&str, &str)]| {
            let mut t = Table::new();
            for (k, v) in pairs {
                set(&mut t, k, *v);
            }
            t
        };
        let nas = [("name", "nas"), ("type", "A"), ("value", "10.0.0.2")];
        let tv = [("name", "tv"), ("type", "A"), ("value", "10.0.0.3")];
        assert_eq!(add(&mut doc, "dns", "records", table(&nas)).unwrap(), 0);
        assert_eq!(add(&mut doc, "dns", "records", table(&tv)).unwrap(), 1);
        let ads = [("name", "ads"), ("url", "https://lists.example/ads.txt")];
        assert_eq!(add(&mut doc, "dns", "lists", table(&ads)).unwrap(), 0);
        let out = doc.to_string();
        let c = config::parse(&out).unwrap().config;
        assert_eq!((c.dns.records.len(), c.dns.lists.len()), (2, 1), "{out}");
        assert_eq!(c.dns.history, Config::default().dns.history);
        // Every comment is still there, in front of what it is about.
        for line in config::DEFAULT_CONFIG_TOML.lines() {
            let times = config::DEFAULT_CONFIG_TOML.matches(line).count();
            assert!(
                !line.starts_with('#') || out.matches(line).count() == times,
                "{line}: {out}"
            );
        }
        let at = |text: &str| out.find(text).unwrap_or_else(|| panic!("{text}: {out}"));
        assert!(at("# Local records, e.g.") < at("name = \"nas\""));
        assert!(at("name = \"tv\"") < at("[dns.history]"));

        // An entry later, with the file read again.
        let mut doc: DocumentMut = out.parse().unwrap();
        add(&mut doc, "dns", "records", table(&tv)).unwrap();
        let again = doc.to_string();
        assert_eq!(again.matches("# Local records, e.g.").count(), 1, "{again}");
        entries(&mut doc, "dns", "lists").unwrap().remove(0);
        entries(&mut doc, "dns", "records").unwrap().clear();
        let c = config::parse(&doc.to_string()).unwrap().config;
        assert!(c.dns.lists.is_empty() && c.dns.records.is_empty());
    }

    #[test]
    fn sections_are_made_when_missing() {
        let mut doc: DocumentMut = "schema = 1\n".parse().unwrap();
        let mut t = Table::new();
        set(&mut t, "id", "kids");
        entries(&mut doc, "dns", "groups").unwrap().push(t);
        let c = config::parse(&doc.to_string()).unwrap().config;
        assert_eq!(c.dns.groups.len(), 1, "{doc}");
    }

    #[test]
    fn settings_of_a_section_change_in_place() {
        for (before, after) in [
            (
                "[dhcp]\nenabled = false # off\n",
                "[dhcp]\nenabled = true # off\n",
            ),
            ("a = 1\n", "a = 1\n\n[dhcp]\nenabled = true\n"),
            ("dhcp = { enabled = false }\n", "[dhcp]\nenabled = true\n"),
        ] {
            let mut doc: DocumentMut = before.parse().unwrap();
            set(section(&mut doc, "dhcp").unwrap(), "enabled", true);
            assert_eq!(doc.to_string(), after);
        }
        let mut doc: DocumentMut = "dhcp = 1\n".parse().unwrap();
        assert!(section(&mut doc, "dhcp").is_err());
    }

    #[test]
    fn values_keep_their_comments() {
        let mut doc: DocumentMut = "[[x.y]]\na = 1 # one\nb = 2\n".parse().unwrap();
        let t = entries(&mut doc, "x", "y").unwrap().get_mut(0).unwrap();
        set(t, "a", 3);
        set_or_clear(t, "b", "", true);
        assert_eq!(doc.to_string(), "[[x.y]]\na = 3 # one\n");
    }

    #[test]
    fn refusals_point_at_the_field() {
        let problem = |path: &str| ConfigProblem {
            path: path.into(),
            message: "must be short".into(),
        };
        let p = refused(
            &[problem("dns.rules[3].response_mode[1]"), problem("dns.x")],
            Some("dns.rules[3]"),
        );
        assert_eq!(p.errors.len(), 1);
        assert_eq!(p.errors[0].pointer, "/responseMode");
        assert_eq!(p.errors[0].detail, "Must be short.");
        let p = refused(&[problem("dns.rules[30].value")], Some("dns.rules[3]"));
        assert!(p.errors.is_empty() && p.detail.unwrap().contains("dns.rules[30]"));
    }
}
