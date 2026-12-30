//! Backup files: the settings as TOML, in the form of `config.toml`, with a
//! `[backup]` table that says where it is from.
//!
//! A restore takes over whole tables of the file. What the file does not
//! have stays as it is on the device. Accounts, passwords, API tokens, the
//! Wi-Fi password and the certificate are not in the config, so they are
//! never in a backup.

use ruddi_common::config::{self, Config, ConfigError, DEFAULT_CONFIG_TOML, Parsed};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use toml_edit::{DocumentMut, Item, Table, value};
use utoipa::ToSchema;

use crate::clock::Time;
use crate::problem::{Invalid, Problem, Result, sentence};

const INFO: &str = "backup";
/// Mistakes that are shown; a wrong file can have thousands.
const MAX_ERRORS: usize = 10;

/// dns: with lists, rules, groups, devices, local names and privacy.
/// system: name, light, button and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Part {
    Dns,
    Dhcp,
    Network,
    System,
    Updates,
    Ssh,
}

impl Part {
    const ALL: [Self; 6] = [
        Self::Dns,
        Self::Dhcp,
        Self::Network,
        Self::System,
        Self::Updates,
        Self::Ssh,
    ];

    fn tables(self) -> &'static [&'static str] {
        match self {
            Self::Dns => &["dns"],
            Self::Dhcp => &["dhcp"],
            Self::Network => &["network"],
            Self::System => &["system", "time", "diagnostics"],
            Self::Updates => &["update"],
            Self::Ssh => &["ssh"],
        }
    }
}

/// A setting that a restore would change. For a list, how many entries are
/// new, gone or different; for anything else, its value before and after
#[derive(Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct BackupChange {
    /// Its name in the file, such as dns.block_ttl
    pub setting: String,
    #[schema(required = true)]
    pub before: Option<String>,
    #[schema(required = true)]
    pub after: Option<String>,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

/// A backup file, checked.
pub struct File {
    doc: DocumentMut,
    pub saved_at: Option<Time>,
    pub hostname: Option<String>,
    pub version: Option<String>,
}

/// The backup of a device.
pub fn write(text: &str, hostname: &str, version: &str, now: Time) -> Result<String> {
    let mut doc: DocumentMut = text.parse().map_err(Problem::internal)?;
    // What the file does not say is the default, and a restore should bring
    // that back too.
    let defaults: DocumentMut = DEFAULT_CONFIG_TOML.parse().map_err(Problem::internal)?;
    for table in Part::ALL.into_iter().flat_map(Part::tables) {
        if !doc.contains_key(table)
            && let Some(item) = defaults.get(table)
        {
            doc.insert(table, item.clone());
        }
    }
    doc.remove("generation");
    if let Some(mut key) = doc.key_mut("schema") {
        // The comments of the device's own file.
        key.leaf_decor_mut().clear();
    }
    let mut info = Table::new();
    info.insert("saved_at", value(now.to_string()));
    info.insert("hostname", value(hostname));
    info.insert("version", value(version));
    doc.insert(INFO, Item::Table(info));
    in_order(doc.as_table_mut());
    Ok(format!(
        "# Settings of the RuDDI OS device {hostname}, saved {now}.\n\
         # Bring them back in the web interface, under Backup.\n\
         # Not in here: accounts, API tokens, the Wi-Fi password, the history.\n\
         {doc}"
    ))
}

/// Tables come out as they stand in the document, not where they stood in
/// the file that they are from.
fn in_order(table: &mut Table) {
    table.set_position(None);
    for (_, item) in table.iter_mut() {
        match item {
            Item::Table(t) => in_order(t),
            Item::ArrayOfTables(a) => a.iter_mut().for_each(in_order),
            Item::None | Item::Value(_) => {}
        }
    }
}

impl File {
    /// Reads a file and checks every setting in it.
    pub fn read(text: &str) -> Result<Self> {
        let wrong = |detail: String| Invalid::one("/file", sentence(&detail));
        // As some editors on Windows save it.
        let text = text.trim_start_matches('\u{feff}');
        let mut doc: DocumentMut =
            text.parse()
                .map_err(|_: toml_edit::TomlError| match config::parse(text) {
                    Err(ConfigError::Syntax(e)) => wrong(format!("not a backup file ({e})")),
                    _ => wrong("not a backup file".into()),
                })?;
        let info = doc.remove(INFO);
        let info = |key: &str| {
            let v = info.as_ref()?.get(key)?.as_str()?;
            Some(v.chars().filter(|c| !c.is_control()).take(80).collect())
        };
        let saved_at = info("saved_at").and_then(|t: String| Time::parse(&t));
        let (hostname, version) = (info("hostname"), info("version"));
        match config::parse(text) {
            Ok(_) => {}
            Err(ConfigError::Invalid(problems)) => {
                let mut errors = Invalid::new();
                for p in problems.iter().take(MAX_ERRORS) {
                    let text = match p.path.as_str() {
                        "(document)" => sentence(&p.message),
                        path => format!("{path}: {}", sentence(&p.message)),
                    };
                    errors.push("/file", text);
                }
                return Err(errors.problem());
            }
            Err(ConfigError::NewerSchema { .. }) => {
                return Err(wrong(
                    "this backup is from a newer release; update this device first".into(),
                ));
            }
            Err(e) => return Err(wrong(e.to_string())),
        }
        let file = Self {
            doc,
            saved_at,
            hostname,
            version,
        };
        if file.parts().next().is_none() {
            return Err(wrong("there are no RuDDI settings in this file".into()));
        }
        Ok(file)
    }

    /// The parts that the file has.
    pub fn parts(&self) -> impl Iterator<Item = Part> {
        Part::ALL.into_iter().filter(|p| self.has(*p))
    }

    pub fn has(&self, part: Part) -> bool {
        part.tables().iter().any(|t| self.doc.contains_key(t))
    }

    /// Tables that this release does not know. They are not taken over.
    pub fn unknown(&self) -> Vec<String> {
        let known = |k: &str| {
            k == "schema" || k == "generation" || Part::ALL.iter().any(|p| p.tables().contains(&k))
        };
        self.doc
            .iter()
            .map(|(k, _)| k.to_owned())
            .filter(|k| !known(k))
            .collect()
    }

    /// Puts the parts into the config of the device.
    pub fn restore(&self, doc: &mut DocumentMut, parts: &[Part]) {
        for table in parts.iter().flat_map(|p| p.tables()) {
            if let Some(item) = self.doc.get(table) {
                doc.insert(table, item.clone());
            }
        }
        in_order(doc.as_table_mut());
    }

    /// The config of the device after a restore of these parts.
    pub fn result(&self, current: &str, parts: &[Part]) -> Result<Parsed> {
        let mut doc: DocumentMut = current.parse().map_err(Problem::internal)?;
        self.restore(&mut doc, parts);
        config::parse(&doc.to_string()).map_err(Problem::internal)
    }
}

/// What differs in one part.
pub fn changes(part: Part, before: &Config, after: &Config) -> Result<Vec<BackupChange>> {
    let before = serde_json::to_value(before).map_err(Problem::internal)?;
    let after = serde_json::to_value(after).map_err(Problem::internal)?;
    let mut out = Vec::new();
    for table in part.tables() {
        compare(table, before.get(table), after.get(table), &mut out);
    }
    Ok(out)
}

fn compare(at: &str, before: Option<&Value>, after: Option<&Value>, out: &mut Vec<BackupChange>) {
    if before == after {
        return;
    }
    let (b, a) = (
        before.unwrap_or(&Value::Null),
        after.unwrap_or(&Value::Null),
    );
    if b.is_object() || a.is_object() {
        let empty = Map::new();
        let (b, a) = (
            b.as_object().unwrap_or(&empty),
            a.as_object().unwrap_or(&empty),
        );
        let mut keys: Vec<&String> = b.keys().chain(a.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            compare(&format!("{at}.{key}"), b.get(key), a.get(key), out);
        }
    } else if b.is_array() || a.is_array() {
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        out.extend(compare_lists(at, list(b), list(a)));
    } else {
        out.push(BackupChange {
            setting: at.to_owned(),
            before: shown(b),
            after: shown(a),
            ..BackupChange::default()
        });
    }
}

fn shown(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// What makes two entries the same one, although they differ.
fn identity<'a>(at: &str, entry: &'a Value) -> Vec<Option<&'a Value>> {
    let keys: &[&str] = match at {
        "dns.lists" | "dhcp.scopes" => &["name"],
        "dns.records" => &["name", "type"],
        "dns.groups" => &["id"],
        "dns.clients" => &["match"],
        "dns.rules" => &["match", "value"],
        "dns.forwarders" => &["zone"],
        "dhcp.hosts" => &["mac"],
        // Plain values: another value is another entry.
        _ => return vec![Some(entry)],
    };
    keys.iter().map(|k| entry.get(k)).collect()
}

fn compare_lists(at: &str, mut before: Vec<Value>, mut after: Vec<Value>) -> Option<BackupChange> {
    if at == "dns.rules" {
        // Numbers that nobody sees.
        for rule in before.iter_mut().chain(&mut after) {
            if let Some(rule) = rule.as_object_mut() {
                rule.remove("id");
                rule.remove("created");
            }
        }
        if before == after {
            return None;
        }
    }
    // The longest lists have thousands of entries: compare by hash.
    let mut left: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for entry in &before {
        *left.entry(entry.to_string()).or_default() += 1;
    }
    let mut new = Vec::new();
    for entry in &after {
        match left.get_mut(&entry.to_string()) {
            Some(n) if *n > 0 => *n -= 1,
            _ => new.push(entry),
        }
    }
    let mut gone: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut removed = 0;
    for entry in &before {
        if let Some(n) = left.get_mut(&entry.to_string())
            && *n > 0
        {
            *n -= 1;
            removed += 1;
            *gone
                .entry(format!("{:?}", identity(at, entry)))
                .or_default() += 1;
        }
    }
    let mut changed = 0;
    for entry in &new {
        if let Some(n) = gone.get_mut(&format!("{:?}", identity(at, entry)))
            && *n > 0
        {
            *n -= 1;
            changed += 1;
        }
    }
    let (added, removed) = (new.len() - changed, removed - changed);
    // Only the order is another one.
    let moved = added + removed + changed == 0;
    Some(BackupChange {
        setting: at.to_owned(),
        added,
        removed,
        changed: if moved { after.len() } else { changed },
        ..BackupChange::default()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MINE: &str = "# mine\nschema = 1\ngeneration = 7\n\n[system]\nhostname = \"one\"\n\n\
        [dns]\nblock_ttl = 5 # short\n\n[[dns.lists]]\nname = \"ads\"\nurl = \"https://a.example/x\"\n\n\
        [[dns.rules]]\nid = 1\nvalue = \"a.example\"\n\n[[dns.rules]]\nid = 2\nvalue = \"b.example\"\n\n\
        [future]\nkey = 1\n";

    fn backup() -> String {
        write(MINE, "one", "2027.01", Time::from_secs(1_800_000_000)).unwrap()
    }

    #[test]
    fn a_backup_is_a_config_and_can_be_read_again() {
        let text = backup();
        assert!(text.starts_with("# Settings of the RuDDI OS device one, saved 2027-"));
        assert!(
            !text.contains("# mine") && !text.contains("generation"),
            "{text}"
        );
        // The device reads it as it is.
        assert_eq!(config::parse(&text).unwrap().config.dns.block_ttl, 5);
        // Complete, so that nothing of the next device stays by accident.
        for table in Part::ALL.into_iter().flat_map(Part::tables) {
            assert!(text.contains(&format!("[{table}")), "{table}: {text}");
        }
        let file = File::read(&format!("\u{feff}{}", text.replace('\n', "\r\n"))).unwrap();
        assert_eq!(file.hostname.as_deref(), Some("one"));
        assert_eq!(file.version.as_deref(), Some("2027.01"));
        assert_eq!(file.saved_at, Some(Time::from_secs(1_800_000_000)));
        assert_eq!(file.parts().collect::<Vec<_>>(), Part::ALL);
        assert_eq!(file.unknown(), ["future"]);
    }

    #[test]
    fn only_the_chosen_parts_come_back() {
        let now = "schema = 1\ngeneration = 40\n[system]\nhostname = \"two\"\n[ssh]\n\
                   enabled = false\n[other]\nkeep = true\n[dns]\nlocal_ttl = 9\n";
        let file = File::read(&backup()).unwrap();
        let after = file.result(now, &[Part::Dns]).unwrap();
        let c = &after.config;
        assert_eq!((c.generation, c.system.hostname.as_str()), (40, "two"));
        assert_eq!((c.dns.block_ttl, c.dns.local_ttl), (5, 60));
        assert_eq!((c.dns.lists.len(), c.dns.rules.len()), (1, 2));
        let text = after.text();
        assert!(
            text.contains("keep = true") && text.contains("# short"),
            "{text}"
        );
        assert!(
            !text.contains("[backup]") && !text.contains("future"),
            "{text}"
        );
        // Tables are together, as somebody would write them.
        let headers: Vec<&str> = text.lines().filter(|l| l.starts_with('[')).collect();
        let first = headers.iter().position(|h| h.contains("dns")).unwrap();
        assert!(
            headers.iter().skip(first).all(|h| h.contains("dns")),
            "{headers:?}"
        );
        let before = config::parse(now).unwrap().config;
        assert!(changes(Part::System, &before, c).unwrap().is_empty());
        let all = changes(Part::Dns, &before, c).unwrap();
        let of = |name: &str| all.iter().find(|c| c.setting == name).unwrap();
        assert_eq!(of("dns.block_ttl").before.as_deref(), Some("2"));
        assert_eq!(of("dns.block_ttl").after.as_deref(), Some("5"));
        assert_eq!((of("dns.rules").added, of("dns.lists").added), (2, 1));
        assert_eq!(all.len(), 4, "{all:?}");
    }

    #[test]
    fn a_file_with_one_part_leaves_the_rest() {
        let file = File::read("[dhcp]\nenabled = false\n").unwrap();
        assert_eq!(file.parts().collect::<Vec<_>>(), [Part::Dhcp]);
        let after = file.result(MINE, &Part::ALL).unwrap();
        assert_eq!(after.config.system.hostname, "one");
        assert_eq!(after.config.dns.rules.len(), 2);
    }

    #[test]
    fn files_that_are_no_backup() {
        for (text, says) in [
            ("hello", "Not a backup file (line 1: "),
            ("", "no RuDDI settings"),
            ("[package]\nname = \"x\"", "no RuDDI settings"),
            ("schema = 9\n[dns]\n", "newer release"),
            ("[system]\nhostname = \"no dots.\"", "system.hostname: "),
            ("[dns]\nblock_ttl = \"x\"", "Line 2: invalid type"),
        ] {
            let p = File::read(text).err().unwrap();
            assert_eq!(p.errors.first().unwrap().pointer, "/file");
            assert!(p.detail.as_ref().unwrap().contains(says), "{text}: {p:?}");
        }
    }

    #[test]
    fn entries_are_counted_by_what_they_are() {
        let rules = |items: &[(&str, &str)]| -> Config {
            let mut text = String::from("schema = 1\n");
            for (i, (value, action)) in items.iter().enumerate() {
                text += &format!(
                    "[[dns.rules]]\nid = {}\nvalue = \"{value}\"\naction = \"{action}\"\n",
                    i + 1
                );
            }
            config::parse(&text).unwrap().config
        };
        let count = |before: &[_], after: &[_]| {
            let c = changes(Part::Dns, &rules(before), &rules(after)).unwrap();
            c.first().map(|c| (c.added, c.removed, c.changed))
        };
        let (a, b, c) = (
            ("a.example", "deny"),
            ("b.example", "deny"),
            ("c.example", "deny"),
        );
        let a_allowed = ("a.example", "allow");
        assert_eq!(count(&[a, b], &[a, b]), None);
        assert_eq!(count(&[a, b], &[b, c]), Some((1, 1, 0)));
        assert_eq!(count(&[a, b], &[b, a_allowed]), Some((0, 0, 1)));
        assert_eq!(count(&[a, b], &[b, a]), Some((0, 0, 2)));
        assert_eq!(count(&[], &[a, a_allowed]), Some((2, 0, 0)));
    }
}
