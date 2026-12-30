//! What the query history keeps, and for how long.

use std::sync::Arc;

use axum::extract::State;
use ruddi_common::config::Profile;
use ruddi_common::historyconfig::{self, HistoryConfig};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::dns_settings::{domain, list, network};
use super::{Json, same_variants};
use crate::auth::{Admin, Reader};
use crate::config::{Edited, section, set, strings};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// full: names and devices. totals: only counts per hour. off: nothing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyLevel {
    Full,
    HideClients,
    HideDomains,
    Totals,
    Off,
}

same_variants!(historyconfig::Privacy, PrivacyLevel:
    Full HideClients HideDomains Totals Off);

/// With the automatic values filled in
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HistoryLimits {
    pub query_days: u16,
    pub stats_days: u16,
    pub max_mib: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrivacySettings {
    pub level: PrivacyLevel,
    /// Days to keep single queries; 0: automatic
    pub query_days: u16,
    /// Days to keep statistics
    pub stats_days: u16,
    /// Largest size of the history; 0: automatic
    pub max_mib: u32,
    /// Addresses and networks that are never recorded or counted
    pub exclude_clients: Vec<String>,
    /// Domains, with everything under them, that are never recorded or
    /// counted
    pub exclude_domains: Vec<String>,
    #[schema(inline)]
    pub in_use: HistoryLimits,
}

/// What is left out stays as it is. Nothing here changes what is stored
/// already.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivacyChange {
    #[schema(nullable = false)]
    pub level: Option<PrivacyLevel>,
    #[schema(nullable = false, maximum = 3650)]
    pub query_days: Option<u16>,
    #[schema(nullable = false, minimum = 1, maximum = 3650)]
    pub stats_days: Option<u16>,
    /// 0, or 8 to 65536
    #[schema(nullable = false, maximum = 65_536)]
    pub max_mib: Option<u32>,
    #[schema(nullable = false, max_items = 256)]
    pub exclude_clients: Option<Vec<String>>,
    #[schema(nullable = false, max_items = 256)]
    pub exclude_domains: Option<Vec<String>>,
}

async fn now(app: &App) -> Result<PrivacySettings> {
    let config = app.config.get().await?;
    // Only the size of the board decides, and it is not worth an error.
    let profile = app
        .sysd
        .status()
        .await
        .map_or(Profile::Standard, |s| s.profile);
    let h = config.config.dns.history.clone();
    let limits = h.limits(profile);
    Ok(PrivacySettings {
        level: h.privacy.into(),
        query_days: h.query_days,
        stats_days: h.stats_days,
        max_mib: h.max_mib,
        exclude_clients: h.exclude_clients,
        exclude_domains: h.exclude_domains,
        in_use: HistoryLimits {
            query_days: limits.query_days,
            stats_days: limits.stats_days,
            max_mib: limits.max_bytes / (1024 * 1024),
        },
    })
}

/// What the query history keeps
#[utoipa::path(get, path = "/privacy", tag = "queries", operation_id = "getPrivacySettings",
    responses((status = 200, body = PrivacySettings)))]
pub async fn get_privacy_settings(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<PrivacySettings>> {
    Ok(axum::Json(now(&app).await?))
}

/// Choose what the query history keeps
#[utoipa::path(patch, path = "/privacy", tag = "queries", operation_id = "updatePrivacySettings",
    request_body = PrivacyChange,
    responses((status = 200, body = PrivacySettings),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_privacy_settings(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<PrivacyChange>,
) -> Result<axum::Json<PrivacySettings>> {
    let max = HistoryConfig::MAX_EXCLUDES;
    let mut errors = Invalid::new();
    let clients = change
        .exclude_clients
        .map(|c| list(&mut errors, "/excludeClients", &c, max, network));
    let domains = change
        .exclude_domains
        .map(|d| list(&mut errors, "/excludeDomains", &d, max, domain));
    errors.finish()?;
    app.config
        .edit(|doc, _| {
            let history = section(doc, "dns.history")?;
            for (key, value) in [
                ("query_days", change.query_days.map(i64::from)),
                ("stats_days", change.stats_days.map(i64::from)),
                ("max_mib", change.max_mib.map(i64::from)),
            ] {
                if let Some(v) = value {
                    set(history, key, v);
                }
            }
            if let Some(clients) = &clients {
                set(history, "exclude_clients", strings(clients));
            }
            if let Some(domains) = &domains {
                set(history, "exclude_domains", strings(domains));
            }
            if let Some(level) = change.level {
                let value = match level {
                    PrivacyLevel::Full => "full",
                    PrivacyLevel::HideClients => "hide_clients",
                    PrivacyLevel::HideDomains => "hide_domains",
                    PrivacyLevel::Totals => "totals",
                    PrivacyLevel::Off => "off",
                };
                set(history, "privacy", value);
            }
            Ok(Edited::within((), "dns.history"))
        })
        .await?;
    tracing::info!(by = %me.user.name, "privacy settings changed");
    Ok(axum::Json(now(&app).await?))
}
