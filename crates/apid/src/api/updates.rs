//! Releases of RuDDI OS. `sysd` does the work; this shows its state.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::proto;
use ruddi_common::sysreq::{self, UpdateStatusReport};
use ruddi_common::updateconfig;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Json;
use crate::auth::{Admin, Reader};
use crate::backend::BackendError;
use crate::clock::Time;
use crate::config::{Edited, section, set};
use crate::problem::{Problem, Result, sentence};
use crate::state::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}

/// security: only releases that fix security problems. beta: test releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    Stable,
    Security,
    Beta,
}

/// Automatic (install: new releases install at night), manual (check: they
/// are shown, the owner installs them), or off (the device does not look)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMode {
    Install,
    Check,
    Off,
}

/// ready: installed, starts with the next restart. verifying: running on
/// trial, goes back by itself if it does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpdatePhase {
    Idle,
    Checking,
    Installing,
    Ready,
    Rebooting,
    Verifying,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSettings {
    #[schema(nullable = false)]
    pub mode: Option<UpdateMode>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CurrentSlot {
    pub slot: Slot,
    pub version: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OtherSlot {
    pub slot: Slot,
    #[schema(required = true)]
    pub version: Option<String>,
    pub bootable: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AvailableUpdate {
    pub version: String,
    /// Fixes a security problem
    pub security: bool,
    pub summary: String,
    #[schema(required = true)]
    pub notes_url: Option<String>,
    #[schema(required = true)]
    pub size_bytes: Option<u64>,
    /// It was tried here and did not work, so it is not installed by itself
    pub failed_before: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateResult {
    Committed,
    RolledBack,
    Failed,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRecord {
    pub version: String,
    pub from_version: String,
    pub installed_at: Time,
    pub result: UpdateResult,
    /// Why, unless it simply worked
    #[schema(required = true)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    pub channel: UpdateChannel,
    pub mode: UpdateMode,
    pub phase: UpdatePhase,
    /// Progress of the install
    #[schema(required = true, maximum = 100)]
    pub percent: Option<u8>,
    /// One plain sentence about the phase or the last problem
    #[schema(required = true)]
    pub message: Option<String>,
    /// False when no update server is set
    pub configured: bool,
    pub current: CurrentSlot,
    pub other: OtherSlot,
    #[schema(required = true)]
    pub available: Option<AvailableUpdate>,
    #[schema(required = true)]
    pub last_check: Option<Time>,
    /// Why the last check failed; null if it worked
    #[schema(required = true)]
    pub last_check_error: Option<String>,
    #[schema(required = true)]
    pub next_check: Option<Time>,
    /// Newest first
    pub history: Vec<UpdateRecord>,
}

fn slot(name: &str) -> Option<Slot> {
    match name {
        "A" | "a" => Some(Slot::A),
        "B" | "b" => Some(Slot::B),
        _ => None,
    }
}

fn view(app: &App, s: UpdateStatusReport) -> UpdateStatus {
    let current = slot(&s.current.slot).unwrap_or(Slot::A);
    let other = s.other.unwrap_or_default();
    UpdateStatus {
        channel: match s.channel {
            updateconfig::Channel::Stable => UpdateChannel::Stable,
            updateconfig::Channel::Security => UpdateChannel::Security,
            updateconfig::Channel::Beta => UpdateChannel::Beta,
        },
        mode: match s.mode {
            updateconfig::UpdateMode::Install => UpdateMode::Install,
            updateconfig::UpdateMode::Check => UpdateMode::Check,
            updateconfig::UpdateMode::Off => UpdateMode::Off,
        },
        phase: match s.phase {
            sysreq::UpdatePhase::Idle => UpdatePhase::Idle,
            sysreq::UpdatePhase::Checking => UpdatePhase::Checking,
            sysreq::UpdatePhase::Installing => UpdatePhase::Installing,
            sysreq::UpdatePhase::Ready => UpdatePhase::Ready,
            sysreq::UpdatePhase::Rebooting => UpdatePhase::Rebooting,
            sysreq::UpdatePhase::Verifying => UpdatePhase::Verifying,
        },
        percent: s.percent,
        message: s.message,
        configured: s.configured,
        current: CurrentSlot {
            slot: current,
            version: s.current.version.unwrap_or_else(|| app.os.version.clone()),
        },
        other: OtherSlot {
            slot: slot(&other.slot).unwrap_or(match current {
                Slot::A => Slot::B,
                Slot::B => Slot::A,
            }),
            version: other.version,
            bootable: other.bootable,
        },
        available: s.available.map(|a| AvailableUpdate {
            version: a.version,
            security: a.security,
            summary: a.summary,
            // The UI makes a link of it.
            notes_url: a.notes_url.filter(|u| u.starts_with("https://")),
            size_bytes: a.size_bytes,
            failed_before: a.failed_before,
        }),
        last_check_error: s
            .last_check
            .as_ref()
            .filter(|c| !c.ok)
            .map(|c| c.message.clone()),
        last_check: s.last_check.map(|c| Time::from_unix(c.at)),
        next_check: s.next_check_at.map(Time::from_unix),
        history: s
            .history
            .into_iter()
            .map(|h| UpdateRecord {
                version: h.version,
                from_version: h.from_version,
                installed_at: Time::from_unix(h.at),
                result: match h.outcome {
                    sysreq::UpdateOutcome::Committed => UpdateResult::Committed,
                    sysreq::UpdateOutcome::RolledBack => UpdateResult::RolledBack,
                    sysreq::UpdateOutcome::Failed => UpdateResult::Failed,
                },
                reason: h.reason,
            })
            .collect(),
    }
}

/// Installed releases, a new one, and what is going on
#[utoipa::path(get, path = "/updates", tag = "updates", operation_id = "getUpdateStatus",
    responses((status = 200, body = UpdateStatus)))]
pub async fn get_update_status(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<UpdateStatus>> {
    Ok(axum::Json(status(&app).await?))
}

/// Make updates automatic or manual
#[utoipa::path(patch, path = "/updates", tag = "updates", operation_id = "changeUpdateSettings",
    request_body = UpdateSettings,
    responses((status = 200, body = UpdateStatus),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn change_update_settings(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<UpdateSettings>,
) -> Result<axum::Json<UpdateStatus>> {
    if let Some(mode) = change.mode {
        let value = match mode {
            UpdateMode::Install => "install",
            UpdateMode::Check => "check",
            UpdateMode::Off => "off",
        };
        app.config
            .edit(|doc, _| {
                set(section(doc, "update")?, "mode", value);
                Ok(Edited::new(()))
            })
            .await?;
        tracing::info!(mode = value, by = %me.user.name, "update mode set");
    }
    Ok(axum::Json(status(&app).await?))
}

async fn status(app: &App) -> Result<UpdateStatus> {
    match app.sysd.call(proto::Command::UpdateStatus {}).await {
        Ok(proto::Reply::UpdateStatus(s)) => Ok(view(app, *s)),
        Ok(other) => Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(e) => Err(e.problem("system service")),
    }
}

/// Starts a job in `sysd`; its progress is in the status.
pub async fn start(app: &App, cmd: proto::Command) -> Result<StatusCode> {
    match app.sysd.call::<proto::Reply>(cmd).await {
        Ok(_) => Ok(StatusCode::ACCEPTED),
        Err(BackendError::Refused(r)) if r.code == "conflict" => {
            Err(Problem::conflict(sentence(&r.message)))
        }
        Err(e) => Err(e.problem("system service")),
    }
}

/// Look for a new release now
#[utoipa::path(post, path = "/updates/check", tag = "updates", operation_id = "checkForUpdates",
    responses((status = 202, description = "Started; see the status"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn check_for_updates(State(app): State<Arc<App>>, _: Admin) -> Result<StatusCode> {
    start(&app, proto::Command::UpdateCheck {}).await
}

/// Install the available release and restart into it
#[utoipa::path(post, path = "/updates/install", tag = "updates", operation_id = "installUpdate",
    responses((status = 202, description = "Started; see the status"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn install_update(State(app): State<Arc<App>>, Admin(me): Admin) -> Result<StatusCode> {
    let cmd = proto::Command::UpdateInstall {
        bundle: None,
        allow_downgrade: false,
    };
    let started = start(&app, cmd).await?;
    tracing::info!(by = %me.user.name, "installing the update");
    Ok(started)
}

/// Restart into the release in the other slot
#[utoipa::path(post, path = "/updates/go-back", tag = "updates", operation_id = "goBack",
    responses((status = 202, description = "Started; see the status"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn go_back(State(app): State<Arc<App>>, Admin(me): Admin) -> Result<StatusCode> {
    let started = start(&app, proto::Command::UpdateGoBack {}).await?;
    tracing::info!(by = %me.user.name, "going back to the other release");
    Ok(started)
}

/// Hide the notice about a failed update
#[utoipa::path(post, path = "/updates/dismiss", tag = "updates",
    operation_id = "dismissUpdateNotice",
    responses((status = 204, description = "Done")))]
pub async fn dismiss_update_notice(State(app): State<Arc<App>>, _: Admin) -> Result<StatusCode> {
    start(&app, proto::Command::UpdateDismiss {}).await?;
    Ok(StatusCode::NO_CONTENT)
}
