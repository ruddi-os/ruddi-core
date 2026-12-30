//! Block lists and allow lists that are downloaded.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::catalog::{self, Category};
use ruddi_common::config::Config;
use ruddi_common::dnsconfig::{self, DnsConfig, SubscriptionKind, canonical_name, in_zone};
use ruddi_common::{dnsctl, proto};
use serde::{Deserialize, Serialize};
use toml_edit::Table;
use utoipa::ToSchema;

use super::clients::check_groups;
use super::{Id, Json, line, slug};
use crate::auth::{Admin, Reader};
use crate::clock::{self, Time};
use crate::config::{Edited, add, entries, set, strings};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

const MAX_NAME: usize = 100;
const MAX_ID: usize = 64;
/// These have another meaning below `/lists/`.
const PATHS: [&str; 2] = ["catalog", "refresh"];
/// Lists are fetched every day; after this long something is wrong even
/// without an error.
const STALE_SECS: u64 = 3 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    Block,
    Allow,
}

/// pending: not downloaded yet. stale: an older copy is in use because the
/// download fails. error: there is no usable copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListState {
    Ok,
    Stale,
    Error,
    Pending,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListHealth {
    pub state: ListState,
    #[schema(required = true)]
    pub last_success: Option<Time>,
    pub entries: u64,
    pub invalid_lines: u64,
    #[schema(required = true)]
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListSubscription {
    pub id: String,
    pub name: String,
    #[schema(format = "uri")]
    pub url: String,
    pub kind: ListKind,
    pub enabled: bool,
    /// Group ids
    pub groups: Vec<String>,
    pub health: ListHealth,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListSubscriptions {
    pub items: Vec<ListSubscription>,
    /// Why the lists together do not fit in the memory of the device. The
    /// ones from before are still in use, until some are turned off
    #[schema(required = true)]
    pub too_large: Option<String>,
}

/// What a well-known list is about
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListCategory {
    Ads,
    Trackers,
    /// Malware and phishing
    Security,
    /// Ways around the DNS server of the network
    Bypass,
    Adult,
    Gambling,
    Social,
    /// Names that other lists block by mistake
    Allow,
}

/// A well-known list, to add with createList
#[derive(Debug, Serialize, ToSchema)]
pub struct CatalogList {
    pub id: String,
    pub name: String,
    pub description: String,
    #[schema(format = "uri")]
    pub url: String,
    #[schema(format = "uri")]
    pub homepage: String,
    /// SPDX identifier of the list's own license
    pub license: String,
    pub kind: ListKind,
    pub category: ListCategory,
    /// How long it was when the catalog was checked
    pub entries: u64,
    /// A good start for this board
    pub recommended: bool,
    /// The device has it already
    pub subscribed: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListCatalog {
    /// Day on which all of them were downloaded and tried
    #[schema(format = "date")]
    pub checked: String,
    pub items: Vec<CatalogList>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListCreate {
    /// https, or http for an address on the LAN
    #[schema(format = "uri", max_length = 2048)]
    pub url: String,
    /// Defaults to the host name of the URL
    #[schema(nullable = false, max_length = 100)]
    pub name: Option<String>,
    pub kind: ListKind,
    #[schema(min_items = 1)]
    pub groups: Vec<String>,
    #[serde(default = "super::yes")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListUpdate {
    #[schema(nullable = false, min_length = 1, max_length = 100)]
    pub name: Option<String>,
    #[schema(nullable = false)]
    pub kind: Option<ListKind>,
    #[schema(nullable = false, min_items = 1)]
    pub groups: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RefreshStarted {
    pub started_at: Time,
}

impl From<SubscriptionKind> for ListKind {
    fn from(k: SubscriptionKind) -> Self {
        match k {
            SubscriptionKind::Block => Self::Block,
            SubscriptionKind::Allow => Self::Allow,
        }
    }
}

impl From<Category> for ListCategory {
    fn from(c: Category) -> Self {
        match c {
            Category::Ads => Self::Ads,
            Category::Trackers => Self::Trackers,
            Category::Security => Self::Security,
            Category::Bypass => Self::Bypass,
            Category::Adult => Self::Adult,
            Category::Gambling => Self::Gambling,
            Category::Social => Self::Social,
            Category::Allow => Self::Allow,
        }
    }
}

impl ListKind {
    fn text(self) -> &'static str {
        match self {
            ListKind::Block => "block",
            ListKind::Allow => "allow",
        }
    }
}

/// What to call a list.
pub fn title(l: &dnsconfig::ListSubscription) -> &str {
    if l.title.is_empty() {
        &l.name
    } else {
        &l.title
    }
}

fn health(status: Option<&dnsctl::ListStatus>, now: u64) -> ListHealth {
    let Some(s) = status else {
        return ListHealth {
            state: ListState::Pending,
            last_success: None,
            entries: 0,
            invalid_lines: 0,
            last_error: None,
        };
    };
    let old = |t: u64| now.saturating_sub(t) > STALE_SECS;
    ListHealth {
        state: match (s.last_success, &s.last_error) {
            (None, Some(_)) => ListState::Error,
            (None, None) => ListState::Pending,
            (Some(_), Some(_)) => ListState::Stale,
            (Some(t), None) if s.enabled && old(t) => ListState::Stale,
            (Some(_), None) => ListState::Ok,
        },
        last_success: s.last_success.map(Time::from_unix),
        entries: s.entries,
        invalid_lines: s.invalid_lines,
        last_error: s.last_error.clone(),
    }
}

fn view(l: &dnsconfig::ListSubscription, all: &[dnsctl::ListStatus]) -> ListSubscription {
    let now = u64::try_from(clock::now()).unwrap_or(0);
    ListSubscription {
        id: l.name.clone(),
        name: title(l).to_owned(),
        url: l.url.clone(),
        kind: l.kind.into(),
        enabled: l.enabled,
        groups: l.groups.clone(),
        health: health(all.iter().find(|s| s.name == l.name), now),
    }
}

/// How the lists are doing; not knowing is no reason to hide them.
async fn statuses(app: &App) -> (Vec<dnsctl::ListStatus>, Option<String>) {
    match app.dnsd.status().await {
        Ok(s) => (s.lists, s.lists_error),
        Err(e) => {
            tracing::warn!("list health: {e}");
            (Vec::new(), None)
        }
    }
}

async fn one(app: &App, id: &str) -> Result<ListSubscription> {
    let config = app.config.get().await?;
    let list = config.config.dns.lists.iter().find(|l| l.name == id);
    Ok(view(list.ok_or_else(no_such_list)?, &statuses(app).await.0))
}

fn no_such_list() -> Problem {
    Problem::not_found("No such list")
}

/// The host of a list's URL. Plain HTTP is only for the home network:
/// anybody on the way could change the list.
fn check_url(url: &str, local_domain: &str) -> std::result::Result<String, &'static str> {
    const WRONG: &str = "Use a web address that starts with https://.";
    let uri: http::Uri = url.parse().map_err(|_| WRONG)?;
    let host = uri.host().filter(|h| !h.is_empty()).ok_or(WRONG)?;
    let host = canonical_name(host.trim_matches(['[', ']']));
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("Leave out the user name.");
    }
    match uri.scheme_str() {
        Some("https") => Ok(host),
        Some("http") => {
            let is_near = match host.parse() {
                Ok(std::net::IpAddr::V4(a)) => a.is_private() || a.is_link_local(),
                Ok(std::net::IpAddr::V6(a)) => a.is_unique_local() || a.is_unicast_link_local(),
                Err(_) => {
                    !host.contains('.')
                        || ["home.arpa", "internal", "lan", "local", local_domain]
                            .iter()
                            .any(|zone| in_zone(&host, zone))
                }
            };
            if is_near {
                Ok(host)
            } else {
                Err("Use https://. Plain http:// is only for addresses on your own network.")
            }
        }
        _ => Err(WRONG),
    }
}

/// All lists and their state
#[utoipa::path(get, path = "/lists", tag = "lists", operation_id = "listSubscriptions",
    responses((status = 200, body = ListSubscriptions)))]
pub async fn list_subscriptions(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<ListSubscriptions>> {
    let config = app.config.get().await?;
    let (statuses, too_large) = statuses(&app).await;
    Ok(axum::Json(ListSubscriptions {
        too_large,
        items: config
            .config
            .dns
            .lists
            .iter()
            .map(|l| view(l, &statuses))
            .collect(),
    }))
}

/// Well-known lists to pick from
#[utoipa::path(get, path = "/lists/catalog", tag = "lists", operation_id = "getListCatalog",
    responses((status = 200, body = ListCatalog)))]
pub async fn get_list_catalog(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<ListCatalog>> {
    let config = app.config.get().await?;
    let status = app.sysd.status().await;
    let profile = status.map_err(|e| e.problem("system service"))?.profile;
    let catalog = catalog::catalog();
    let here = |url: &str| config.config.dns.lists.iter().any(|l| l.url == url);
    Ok(axum::Json(ListCatalog {
        checked: catalog.checked.clone(),
        items: catalog
            .lists
            .iter()
            .map(|l| CatalogList {
                id: l.id.clone(),
                name: l.title.clone(),
                description: l.description.clone(),
                url: l.url.clone(),
                homepage: l.homepage.clone(),
                license: l.license.clone(),
                kind: l.kind.into(),
                category: l.category.into(),
                entries: l.rules,
                recommended: l.recommended.contains(&profile),
                subscribed: here(&l.url),
            })
            .collect(),
    }))
}

/// Subscribe to a list. It is downloaded right away.
#[utoipa::path(post, path = "/lists", tag = "lists", operation_id = "createList",
    request_body = ListCreate,
    responses((status = 201, body = ListSubscription),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_list(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<ListCreate>,
) -> Result<(StatusCode, axum::Json<ListSubscription>)> {
    let url = body.url.trim();
    let mut errors = Invalid::new();
    let name = body.name.as_deref().unwrap_or("");
    let name = line(&mut errors, "/name", name, 0, MAX_NAME);
    let id = app
        .config
        .edit(|doc, config| {
            let mut errors = errors.clone();
            let host = check_url(url, &config.dns.local_domain()).unwrap_or_else(|e| {
                errors.push("/url", e);
                String::new()
            });
            check_groups(&mut errors, config, &body.groups);
            errors.finish()?;
            let lists = &config.dns.lists;
            if lists.iter().any(|l| l.url == url) {
                return Err(Problem::conflict("This list is already here"));
            }
            if lists.len() >= DnsConfig::MAX_LISTS {
                return Err(Problem::conflict("There are too many lists"));
            }
            let name = if name.is_empty() { &host } else { &name };
            let id = slug(name, "list", MAX_ID, |id| {
                PATHS.contains(&id) || lists.iter().any(|l| l.name == id)
            });
            let mut table = Table::new();
            set(&mut table, "name", id.as_str());
            set(&mut table, "title", name.as_str());
            set(&mut table, "url", url);
            set(&mut table, "kind", body.kind.text());
            set(&mut table, "enabled", body.enabled);
            set(&mut table, "groups", strings(&body.groups));
            let at = add(doc, "dns", "lists", table)?;
            Ok(Edited::at(id, "dns.lists", at))
        })
        .await?;
    tracing::info!(list = %id, by = %me.user.name, "list added");
    Ok((StatusCode::CREATED, axum::Json(one(&app, &id).await?)))
}

fn place(config: &Config, id: &str) -> Result<usize> {
    let lists = &config.dns.lists;
    lists
        .iter()
        .position(|l| l.name == id)
        .ok_or_else(no_such_list)
}

/// Change a list
#[utoipa::path(patch, path = "/lists/{id}", tag = "lists", operation_id = "updateList",
    params(("id" = String, Path)), request_body = ListUpdate,
    responses((status = 200, body = ListSubscription),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn update_list(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
    Json(body): Json<ListUpdate>,
) -> Result<axum::Json<ListSubscription>> {
    let mut errors = Invalid::new();
    let name = body
        .name
        .map(|n| line(&mut errors, "/name", &n, 1, MAX_NAME));
    app.config
        .edit(|doc, config| {
            let at = place(config, &id)?;
            let mut errors = errors.clone();
            if let Some(groups) = &body.groups {
                check_groups(&mut errors, config, groups);
            }
            errors.finish()?;
            let table = entries(doc, "dns", "lists")?
                .get_mut(at)
                .ok_or_else(no_such_list)?;
            if let Some(name) = &name {
                set(table, "title", name.as_str());
            }
            if let Some(kind) = body.kind {
                set(table, "kind", kind.text());
            }
            if let Some(enabled) = body.enabled {
                set(table, "enabled", enabled);
            }
            if let Some(groups) = &body.groups {
                set(table, "groups", strings(groups));
            }
            Ok(Edited::at((), "dns.lists", at))
        })
        .await?;
    tracing::info!(list = %id, by = %me.user.name, "list changed");
    Ok(axum::Json(one(&app, &id).await?))
}

/// Remove a list
#[utoipa::path(delete, path = "/lists/{id}", tag = "lists", operation_id = "deleteList",
    params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_list(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            entries(doc, "dns", "lists")?.remove(place(config, &id)?);
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(list = %id, by = %me.user.name, "list removed");
    Ok(StatusCode::NO_CONTENT)
}

/// Download all lists now
#[utoipa::path(post, path = "/lists/refresh", tag = "lists", operation_id = "refreshLists",
    responses((status = 202, body = RefreshStarted)))]
pub async fn refresh_lists(
    State(app): State<Arc<App>>,
    _: Admin,
) -> Result<(StatusCode, axum::Json<RefreshStarted>)> {
    app.sysd
        .call::<proto::Reply>(proto::Command::RefreshLists {})
        .await
        .map_err(|e| e.problem("system service"))?;
    let started_at = Time::from_secs(clock::now());
    Ok((
        StatusCode::ACCEPTED,
        axum::Json(RefreshStarted { started_at }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_only_at_home() {
        let ok = |u: &str| check_url(u, "home.example").ok();
        assert_eq!(
            ok("https://Lists.Example/a?b=1").as_deref(),
            Some("lists.example")
        );
        assert_eq!(
            ok("http://192.168.1.4:8080/x").as_deref(),
            Some("192.168.1.4")
        );
        assert_eq!(ok("http://[fd00::4]/x").as_deref(), Some("fd00::4"));
        assert_eq!(ok("http://nas/x").as_deref(), Some("nas"));
        assert_eq!(
            ok("http://nas.home.example/x").as_deref(),
            Some("nas.home.example")
        );
        for bad in [
            "http://lists.example/a",
            "http://9.9.9.9/a",
            "ftp://nas/a",
            "https://me:pw@lists.example/a",
            "https://",
            "lists.example/a",
            "",
        ] {
            assert_eq!(ok(bad), None, "{bad}");
        }
    }

    #[test]
    fn health_says_what_is_in_use() {
        let now = 1_000_000;
        let state = |last_success, last_error: Option<&str>| {
            let s = dnsctl::ListStatus {
                name: "a".into(),
                kind: "block".into(),
                enabled: true,
                groups: vec![],
                entries: 5,
                last_success,
                last_error: last_error.map(Into::into),
                invalid_lines: 0,
            };
            health(Some(&s), now).state
        };
        assert_eq!(health(None, now).state, ListState::Pending);
        assert_eq!(state(None, None), ListState::Pending);
        assert_eq!(state(None, Some("404")), ListState::Error);
        assert_eq!(state(Some(now - 60), None), ListState::Ok);
        assert_eq!(state(Some(now - 60), Some("404")), ListState::Stale);
        assert_eq!(state(Some(now - STALE_SECS - 1), None), ListState::Stale);
    }
}
