//! The first start: whoever holds the device makes the first admin.

use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use ruddi_common::proto;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::sign_in::{Session, check_throttle, start_session};
use super::{Json, blocking};
use crate::accounts;
use crate::auth::Peer;
use crate::password;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClaimState {
    Unclaimed,
    Claimed,
}

/// Unauthenticated. Says only whether the device still needs its first
/// admin.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetupState {
    pub state: ClaimState,
    pub hostname: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetupClaim {
    /// From the screen or console of the device. Spaces, hyphens and case
    /// are ignored.
    #[schema(min_length = 8, max_length = 32)]
    pub setup_code: String,
    /// Lowercase letters, digits, _ - and .
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z][a-z0-9._-]{0,63}$")]
    pub username: String,
    /// At least 12 characters
    #[schema(min_length = 12, max_length = 256)]
    pub password: String,
}

pub const NAME_RULE: &str = "Use lowercase letters, digits, _, - or a dot, starting with a letter.";

/// Does the device need its first admin?
#[utoipa::path(get, path = "/setup", tag = "setup", operation_id = "getSetup", security(()),
    responses((status = 200, body = SetupState)))]
pub async fn get_setup(State(app): State<Arc<App>>) -> Result<axum::Json<SetupState>> {
    let state = if app.accounts.is_claimed()? {
        ClaimState::Claimed
    } else {
        ClaimState::Unclaimed
    };
    Ok(axum::Json(SetupState {
        state,
        hostname: hostname(),
    }))
}

/// The host name `sysd` set.
pub fn hostname() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned()
}

/// Make the first admin with the setup code
#[utoipa::path(post, path = "/setup/claim", tag = "setup", operation_id = "claimDevice",
    security(()), request_body = SetupClaim,
    responses(
        (status = 201, body = Session),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json"),
        (status = 429, body = Problem, content_type = "application/problem+json"),
    ))]
pub async fn claim_device(
    State(app): State<Arc<App>>,
    peer: Peer,
    Json(claim): Json<SetupClaim>,
) -> Result<Response> {
    if app.accounts.is_claimed()? {
        return Err(accounts::AccountError::Claimed.into());
    }
    check_throttle(&app, peer, "")?;
    let mut errors = Invalid::new();
    if !accounts::is_user_name(&claim.username) {
        errors.push("/username", NAME_RULE);
    }
    errors.check("/password", password::check_new(&claim.password));
    errors.finish()?;

    let code = proto::Secret(claim.setup_code);
    let reply = app
        .sysd
        .call(proto::Command::CheckSetupCode { code })
        .await
        .map_err(|e| e.problem("system service"))?;
    match reply {
        proto::Reply::SetupCode { valid: true } => {}
        proto::Reply::SetupCode { valid: false } => {
            app.throttle.failed(peer.0, "");
            tracing::warn!(from = %peer.0, "wrong setup code");
            return Err(Problem::unauthorized("Wrong setup code"));
        }
        other => return Err(Problem::internal(format!("unexpected reply {other:?}"))),
    }
    let hash = app.passwords.hash(claim.password).await?;
    let user = {
        let app = Arc::clone(&app);
        blocking(move || app.accounts.update(|f| f.claim(&claim.username, hash))).await?
    };
    tracing::info!(user = %user.name, "the device has its first admin");
    setup_done(&app).await;
    start_session(&app, peer, &user, StatusCode::CREATED)
}

/// Tells `sysd` that the setup code is spent. If it does not hear it now,
/// it does at the next start.
pub async fn setup_done(app: &App) -> bool {
    match app.sysd.call(proto::Command::SetupDone {}).await {
        Ok(proto::Reply::SetupDone { .. }) => return true,
        Ok(other) => tracing::warn!("setup_done: unexpected reply {other:?}"),
        Err(e) => tracing::warn!("setup_done: {e}"),
    }
    false
}
