//! Numbers for the dashboard.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::State;
use ruddi_history::{HOUR_MS, TopKind as Kind, Totals};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::Query;
use super::clients::Directory;
use crate::auth::Reader;
use crate::clock::{self, Time};
use crate::history::{a_day_ago, hour_of};
use crate::problem::{Problem, Result};
use crate::state::App;

/// Counters for the last 24 hours
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatsSummary {
    pub since: Time,
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub forwarded: u64,
    #[schema(minimum = 0, maximum = 100)]
    pub blocked_percent: f64,
    pub active_clients: usize,
    pub domains_on_lists: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
pub enum HistoryRange {
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HistoryBucket {
    pub start: Time,
    pub allowed: u64,
    pub blocked: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatsHistory {
    pub range: HistoryRange,
    #[schema(minimum = 60)]
    pub bucket_seconds: u32,
    pub buckets: Vec<HistoryBucket>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TopKind {
    Domains,
    BlockedDomains,
    Clients,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TopItem {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TopList {
    pub kind: TopKind,
    pub items: Vec<TopItem>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HistoryParams {
    #[serde(default)]
    #[param(inline)]
    pub range: HistoryRange,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopParams {
    #[param(inline)]
    pub kind: TopKind,
    #[param(minimum = 1, maximum = 50, default = 10)]
    pub limit: Option<usize>,
}

fn allowed(t: &Totals) -> u64 {
    t.forwarded + t.cached + t.local
}

fn start_of(hour: i64) -> Time {
    Time::from_ms(hour.saturating_mul(HOUR_MS))
}

/// The last 24 hours in numbers
#[utoipa::path(get, path = "/stats/summary", tag = "stats", operation_id = "getStatsSummary",
    responses((status = 200, body = StatsSummary)))]
pub async fn get_stats_summary(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<StatsSummary>> {
    let from = a_day_ago();
    let mut all = Totals::default();
    for t in app.history.hours(from).await?.values() {
        all.merge(t);
    }
    let clients = app.history.clients(from).await?;
    let lists = app.dnsd.status().await.map(|s| s.lists).unwrap_or_default();
    let queries = all.all();
    Ok(axum::Json(StatsSummary {
        since: start_of(from),
        queries,
        blocked: all.blocked,
        cached: all.cached,
        forwarded: all.forwarded,
        blocked_percent: percent(all.blocked, queries),
        // Some were only seen on the network.
        active_clients: clients.values().filter(|c| c.count.total > 0).count(),
        domains_on_lists: lists
            .iter()
            .filter(|l| l.enabled && l.kind == "block")
            .map(|l| l.entries)
            .sum(),
    }))
}

/// Percent with one decimal.
#[allow(clippy::cast_precision_loss)]
fn percent(part: u64, of: u64) -> f64 {
    if of == 0 {
        return 0.0;
    }
    (part as f64 / of as f64 * 1000.0).round() / 10.0
}

/// Queries over time
#[utoipa::path(get, path = "/stats/history", tag = "stats", operation_id = "getStatsHistory",
    params(HistoryParams), responses((status = 200, body = StatsHistory)))]
pub async fn get_stats_history(
    State(app): State<Arc<App>>,
    _: Reader,
    Query(params): Query<HistoryParams>,
) -> Result<axum::Json<StatsHistory>> {
    let now = hour_of(clock::now_ms());
    let (width, count) = match params.range {
        HistoryRange::Day => (1, 24),
        HistoryRange::Week => (6, 28),
    };
    let last = now.div_euclid(width);
    let first = last - (count - 1);
    let hours = app.history.hours(first * width).await?;
    Ok(axum::Json(StatsHistory {
        range: params.range,
        bucket_seconds: if width == 1 { 3600 } else { 21_600 },
        buckets: buckets(&hours, first, last, width),
    }))
}

fn buckets(hours: &HashMap<i64, Totals>, first: i64, last: i64, width: i64) -> Vec<HistoryBucket> {
    (first..=last)
        .map(|b| {
            let mut bucket = HistoryBucket {
                start: start_of(b * width),
                allowed: 0,
                blocked: 0,
            };
            for t in (b * width..(b + 1) * width).filter_map(|h| hours.get(&h)) {
                bucket.allowed += allowed(t);
                bucket.blocked += t.blocked;
            }
            bucket
        })
        .collect()
}

/// The most frequent domains or clients of the last 24 hours
#[utoipa::path(get, path = "/stats/top", tag = "stats", operation_id = "getStatsTop",
    params(TopParams),
    responses((status = 200, body = TopList),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn get_stats_top(
    State(app): State<Arc<App>>,
    _: Reader,
    Query(params): Query<TopParams>,
) -> Result<axum::Json<TopList>> {
    let kind = match params.kind {
        TopKind::Domains => Kind::AllowedNames,
        TopKind::BlockedDomains => Kind::BlockedNames,
        TopKind::Clients => Kind::Clients,
    };
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let from = a_day_ago();
    let mut items: Vec<TopItem> = app
        .history
        .top(kind, from, limit)
        .await?
        .into_iter()
        .map(|(name, count)| TopItem { name, count })
        .collect();
    if params.kind == TopKind::Clients {
        let names = Directory::load(&app).await?;
        for item in &mut items {
            if let Some(name) = item.name.parse().ok().and_then(|ip| names.name(ip, None)) {
                item.name = name;
            }
        }
    }
    Ok(axum::Json(TopList {
        kind: params.kind,
        items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_fall_into_their_buckets() {
        let t = |forwarded, blocked| Totals {
            forwarded,
            blocked,
            ..Totals::default()
        };
        let hours = HashMap::from([(12, t(1, 2)), (17, t(3, 0)), (18, t(5, 1)), (30, t(9, 9))]);
        let b = buckets(&hours, 1, 3, 6);
        let counts: Vec<_> = b.iter().map(|b| (b.allowed, b.blocked)).collect();
        assert_eq!(counts, [(0, 0), (4, 2), (5, 1)]);
        assert_eq!(b[1].start.to_string(), "1970-01-01T12:00:00Z");
        assert_eq!((percent(1, 3), percent(0, 0)), (33.3, 0.0));
    }
}
