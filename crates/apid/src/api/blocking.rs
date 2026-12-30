//! Pausing and resuming the block lists.

use std::sync::Arc;

use axum::extract::State;
use ruddi_common::dnsctl;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Json;
use crate::auth::{Blocker, Reader};
use crate::clock::Time;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BlockingState {
    Enabled,
    Paused,
}

/// pausedUntil is null when blocking is enabled or paused until resumed
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlockingStatus {
    pub state: BlockingState,
    #[schema(required = true)]
    pub paused_until: Option<Time>,
    /// Groups that are paused on their own
    pub paused_groups: Vec<PausedGroup>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PausedGroup {
    /// Group id
    pub group: String,
    /// Null when paused until resumed
    #[schema(required = true)]
    pub paused_until: Option<Time>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockingChange {
    pub state: BlockingState,
    /// Omit or null to pause until resumed
    #[schema(minimum = 1, maximum = 604_800)]
    pub duration_seconds: Option<u32>,
    /// Group id; omit or null for everybody
    pub group: Option<String>,
}

fn view(p: dnsctl::PauseState) -> BlockingStatus {
    let until = |p: &dnsctl::Pause| p.until.map(Time::from_unix);
    BlockingStatus {
        state: if p.global.is_some() {
            BlockingState::Paused
        } else {
            BlockingState::Enabled
        },
        paused_until: p.global.as_ref().and_then(until),
        paused_groups: p
            .groups
            .into_iter()
            .map(|g| PausedGroup {
                paused_until: until(&g.pause),
                group: g.group,
            })
            .collect(),
    }
}

/// Is blocking on?
#[utoipa::path(get, path = "/blocking", tag = "blocking", operation_id = "getBlocking",
    responses((status = 200, body = BlockingStatus)))]
pub async fn get_blocking(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<BlockingStatus>> {
    let status = app
        .dnsd
        .status()
        .await
        .map_err(|e| e.problem("DNS service"))?;
    Ok(axum::Json(view(status.pause)))
}

/// Pause or resume blocking
#[utoipa::path(put, path = "/blocking", tag = "blocking", operation_id = "setBlocking",
    request_body = BlockingChange,
    responses((status = 200, body = BlockingStatus),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn set_blocking(
    State(app): State<Arc<App>>,
    Blocker(me): Blocker,
    Json(change): Json<BlockingChange>,
) -> Result<axum::Json<BlockingStatus>> {
    let secs = change.duration_seconds;
    if secs.is_some_and(|s| s == 0 || s > dnsctl::MAX_PAUSE_SECS) {
        return Err(Invalid::one("/durationSeconds", "Use 1 second to 7 days."));
    }
    let group = change.group;
    tracing::info!(by = %me.user.name, state = ?change.state, ?secs, ?group, "blocking");
    let cmd = match change.state {
        BlockingState::Enabled => dnsctl::Command::Resume { group },
        BlockingState::Paused => dnsctl::Command::Pause { group, secs },
    };
    match app.dnsd.call(cmd).await {
        Ok(dnsctl::Reply::Paused(p)) => Ok(axum::Json(view(p))),
        Ok(other) => Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(e) => Err(e.problem("DNS service")),
    }
}
