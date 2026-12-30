//! The default list catalog (`data/lists.toml`, plan 9.2): well-known
//! lists the web UI and the setup wizard offer, with their licenses.
//! Metadata only; the lists are downloaded on the device when subscribed.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::config::Profile;
use crate::dnsconfig::{ListSubscription, SubscriptionKind};

/// The catalog text, built into the binaries that use it.
pub const CATALOG_TOML: &str = include_str!("../../../data/lists.toml");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    pub schema: u32,
    /// Date (YYYY-MM-DD) the entries were last downloaded and compiled.
    pub checked: String,
    #[serde(rename = "list")]
    pub lists: Vec<CatalogList>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Ads,
    Trackers,
    Security,
    Bypass,
    Adult,
    Gambling,
    Social,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogList {
    /// Used as the subscription name.
    pub id: String,
    pub title: String,
    pub description: String,
    pub url: String,
    pub homepage: String,
    /// SPDX identifier of the list's own license.
    pub license: String,
    pub kind: SubscriptionKind,
    pub category: Category,
    /// Rules found when the catalog was checked (lists change daily).
    pub rules: u64,
    /// Profiles for which the setup wizard preselects the list.
    #[serde(default)]
    pub recommended: Vec<Profile>,
}

impl CatalogList {
    /// A subscription to this list for the default group.
    pub fn subscription(&self) -> ListSubscription {
        ListSubscription {
            name: self.id.clone(),
            url: self.url.clone(),
            kind: self.kind,
            title: self.title.clone(),
            ..ListSubscription::default()
        }
    }
}

impl Catalog {
    /// Parses a catalog text.
    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    pub fn get(&self, id: &str) -> Option<&CatalogList> {
        self.lists.iter().find(|l| l.id == id)
    }

    /// The lists the setup wizard preselects for a profile.
    pub fn recommended(&self, profile: Profile) -> impl Iterator<Item = &CatalogList> {
        self.lists
            .iter()
            .filter(move |l| l.recommended.contains(&profile))
    }
}

/// The built-in catalog. Its text is checked by the tests, so parsing
/// cannot fail in a release; an empty catalog is returned if it ever did.
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        Catalog::parse(CATALOG_TOML).unwrap_or_else(|_| Catalog {
            schema: 1,
            checked: String::new(),
            lists: Vec::new(),
        })
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::dnsconfig::DnsConfig;

    #[test]
    fn built_in_catalog_is_valid() {
        let c = Catalog::parse(CATALOG_TOML).unwrap();
        assert_eq!(c.schema, 1);
        assert_eq!(c.checked.len(), 10);
        assert!(c.lists.len() >= 10);
        // Every entry becomes a valid subscription, and all of them fit in
        // one config together (unique names, allowed URLs).
        let dns = DnsConfig {
            lists: c.lists.iter().map(CatalogList::subscription).collect(),
            ..DnsConfig::default()
        };
        let mut problems = Vec::new();
        crate::dnsconfig::validate(&dns, &mut |k, m| problems.push(format!("{k}: {m}")));
        assert!(problems.is_empty(), "{problems:?}");
        for l in &c.lists {
            assert!(l.url.starts_with("https://"), "{}: https only", l.id);
            assert!(l.homepage.starts_with("https://"), "{}", l.id);
            assert!(
                !l.license.is_empty() && !l.license.contains(' '),
                "{}",
                l.id
            );
            assert!(l.rules > 0, "{}", l.id);
            assert!(l.description.len() <= 300, "{}", l.id);
            assert_eq!(
                l.kind == SubscriptionKind::Allow,
                l.category == Category::Allow,
                "{}",
                l.id
            );
        }
        assert_eq!(catalog(), &c);
    }

    #[test]
    fn wizard_has_a_choice_for_each_profile() {
        let c = catalog();
        for p in [Profile::Lite, Profile::Standard] {
            let picks: Vec<_> = c.recommended(p).collect();
            assert!(!picks.is_empty(), "{p:?}");
            // The preselected lists compile on the smallest board with
            // plenty to spare (budget about 2.9 million rules).
            let rules: u64 = picks.iter().map(|l| l.rules).sum();
            assert!(rules < 1_000_000, "{p:?}: {rules}");
        }
        assert!(c.get("cname-trackers").is_some());
        assert_eq!(c.get("nope"), None);
    }
}
