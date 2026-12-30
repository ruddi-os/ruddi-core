//! Signing in: password, then a code when two-factor sign-in is on.

use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Json, blocking};
use crate::accounts::{Role, User};
use crate::auth::{self, Peer, Person, Via};
use crate::clock::{self, Time};
use crate::crypto;
use crate::problem::{CLOCK_UNSYNCED, LOGIN_CHALLENGE_EXPIRED, Problem, Result};
use crate::session;
use crate::state::App;
use crate::totp;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = User)]
pub struct Me {
    pub name: String,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub user: Me,
    /// Send as X-CSRF-Token on every non-GET request
    pub csrf_token: String,
    pub expires_at: Time,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginRequest {
    #[schema(min_length = 1, max_length = 64)]
    pub username: String,
    #[schema(min_length = 1, max_length = 256)]
    pub password: String,
}

/// The password was right and the account has two-factor sign-in on. No
/// session exists yet.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpChallenge {
    /// Opaque and single use. Valid for 5 minutes and 5 wrong codes. Keep it
    /// in memory only.
    #[schema(min_length = 16, max_length = 256)]
    pub challenge: String,
    pub expires_at: Time,
}

/// Send the app code, or a recovery code when the app or the device clock
/// can't be used.
#[derive(Deserialize, ToSchema)]
#[serde(untagged)]
pub enum TotpRequest {
    Code(AppCode),
    Recovery(RecoveryCode),
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppCode {
    #[schema(min_length = 16, max_length = 256)]
    pub challenge: String,
    #[schema(pattern = "^[0-9]{6}$")]
    pub code: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryCode {
    #[schema(min_length = 16, max_length = 256)]
    pub challenge: String,
    #[schema(min_length = 8, max_length = 32)]
    pub recovery_code: String,
}

impl Session {
    pub fn new(user: &User, s: &session::Session) -> Self {
        Self {
            user: Me {
                name: user.name.clone(),
                role: user.role,
            },
            csrf_token: s.csrf.clone(),
            expires_at: Time::from_secs(s.expires_at),
        }
    }
}

/// Starts a session for a user who has shown everything needed.
pub fn start_session(app: &App, peer: Peer, user: &User, status: StatusCode) -> Result<Response> {
    let (id, session) = app.sessions.start(&user.name, user.epoch)?;
    app.throttle.succeeded(peer.0, &user.name);
    tracing::info!(user = %user.name, from = %peer.0, "signed in");
    let mut r = (status, axum::Json(Session::new(user, &session))).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, auth::set_cookie(&id)?);
    Ok(r)
}

/// Refuses a source that has to wait.
pub fn check_throttle(app: &App, peer: Peer, name: &str) -> Result<()> {
    app.throttle
        .check(peer.0, name)
        .map_err(|secs| Problem::too_many("Too many sign-in attempts", secs))
}

/// The current session
#[utoipa::path(get, path = "/auth/session", tag = "auth", operation_id = "getSession",
    responses((status = 200, body = Session)))]
pub async fn get_session(Person(me): Person) -> Result<axum::Json<Session>> {
    match &me.via {
        Via::Session { session, .. } => Ok(axum::Json(Session::new(&me.user, session))),
        Via::Token(_) => Err(Problem::unauthorized("Not signed in")),
    }
}

/// Sign in with name and password
///
/// Sets the session cookie, or asks for a code first.
#[utoipa::path(post, path = "/auth/login", tag = "auth", operation_id = "login", security(()),
    request_body = LoginRequest,
    responses(
        (status = 200, body = Session),
        (status = 202, body = TotpChallenge),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 429, body = Problem, content_type = "application/problem+json"),
    ))]
pub async fn login(
    State(app): State<Arc<App>>,
    peer: Peer,
    Json(request): Json<LoginRequest>,
) -> Result<Response> {
    let name = request.username.trim().to_ascii_lowercase();
    check_throttle(&app, peer, &name)?;
    let user = app.accounts.user(&name)?;
    let hash = user.as_ref().map(|u| u.password_hash.clone());
    let right = app.passwords.verify(request.password, hash).await?;
    let (true, Some(user)) = (right, user) else {
        app.throttle.failed(peer.0, &name);
        tracing::warn!(from = %peer.0, "wrong name or password");
        return Err(Problem::unauthorized("Wrong username or password"));
    };
    if user.totp.is_some() {
        let (challenge, expires) = app.sessions.challenge(&user.name, user.epoch)?;
        let body = TotpChallenge {
            challenge,
            expires_at: Time::from_secs(expires),
        };
        return Ok((StatusCode::ACCEPTED, axum::Json(body)).into_response());
    }
    let user = signed_in(&app, user, |_| {}).await?;
    start_session(&app, peer, &user, StatusCode::OK)
}

/// Stores a sign-in and whatever it used up. The user may have changed
/// since the password was checked; then it does not count.
async fn signed_in(
    app: &Arc<App>,
    user: User,
    change: impl FnOnce(&mut User) + Send + 'static,
) -> Result<User> {
    let app = Arc::clone(app);
    blocking(move || {
        app.accounts.update(|f| {
            let now = f.user_mut(&user.name)?;
            if now.epoch != user.epoch {
                return Err(crate::accounts::AccountError::NotFound);
            }
            now.last_sign_in = Some(clock::now());
            change(now);
            Ok(now.clone())
        })
    })
    .await
}

/// Finish signing in with a two-factor code
#[utoipa::path(post, path = "/auth/login/totp", tag = "auth", operation_id = "loginTotp",
    security(()), request_body = TotpRequest,
    responses(
        (status = 200, body = Session),
        (status = 401, body = Problem, content_type = "application/problem+json",
            description = "Wrong code, or type /problems/login-challenge-expired or \
                           /problems/clock-unsynced"),
        (status = 429, body = Problem, content_type = "application/problem+json"),
    ))]
pub async fn login_totp(
    State(app): State<Arc<App>>,
    peer: Peer,
    Json(request): Json<TotpRequest>,
) -> Result<Response> {
    let challenge = match &request {
        TotpRequest::Code(AppCode { challenge, .. })
        | TotpRequest::Recovery(RecoveryCode { challenge, .. }) => challenge,
    };
    let expired =
        || Problem::unauthorized("Sign-in challenge expired").kind(LOGIN_CHALLENGE_EXPIRED);
    // Before the try is taken: waiting costs none.
    check_throttle(&app, peer, "")?;
    let (name, epoch) = app.sessions.try_challenge(challenge).ok_or_else(expired)?;
    let user = app
        .accounts
        .user(&name)?
        .filter(|u| u.epoch == epoch)
        .ok_or_else(expired)?;
    let Some(factor) = user.totp.clone() else {
        return Err(expired());
    };
    let wrong = |title: &str| {
        app.throttle.failed(peer.0, &name);
        tracing::warn!(user = %name, from = %peer.0, "wrong two-factor code");
        Problem::unauthorized(title)
    };
    let user = match &request {
        TotpRequest::Code(AppCode { code, .. }) => {
            let Some(step) = totp::check(&factor.secret, code, clock::now(), factor.last_step)
            else {
                // A code can't be right while the clock is wrong. Only said
                // after the password was, so it tells strangers nothing.
                if !clock_synced(&app).await {
                    return Err(wrong("Device clock not set").kind(CLOCK_UNSYNCED));
                }
                return Err(wrong("Wrong code"));
            };
            signed_in(&app, user, move |u| {
                if let Some(t) = &mut u.totp {
                    t.last_step = t.last_step.max(step);
                }
            })
            .await?
        }
        TotpRequest::Recovery(RecoveryCode { recovery_code, .. }) => {
            let hash = crypto::fingerprint(&totp::normal_recovery_code(recovery_code));
            if !factor.recovery.contains(&hash) {
                return Err(wrong("Wrong or used recovery code"));
            }
            signed_in(&app, user, move |u| {
                if let Some(t) = &mut u.totp {
                    t.recovery.retain(|h| *h != hash);
                }
            })
            .await?
        }
    };
    app.sessions.end_challenge(challenge);
    start_session(&app, peer, &user, StatusCode::OK)
}

/// Is the clock right? Unknown counts as yes: then the code was wrong.
async fn clock_synced(app: &App) -> bool {
    app.sysd
        .status()
        .await
        .is_ok_and(|s| s.clock == ruddi_common::proto::ClockState::Synced)
        || ruddi_sys::clock_status().is_ok_and(|c| c.synced)
}

/// Sign out
#[utoipa::path(post, path = "/auth/logout", tag = "auth", operation_id = "logout",
    responses((status = 204, description = "Signed out")))]
pub async fn logout(State(app): State<Arc<App>>, Person(me): Person) -> Response {
    if let Via::Session { id, .. } = &me.via {
        app.sessions.end(id);
    }
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, auth::clear_cookie())],
    )
        .into_response()
}
