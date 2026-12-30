//! Your own account: password and two-factor sign-in.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::setup::hostname;
use super::sign_in::{Me, check_throttle};
use super::{Json, blocking};
use crate::accounts::{Totp, User};
use crate::auth::{Peer, Person, Via};
use crate::clock::{self, Time};
use crate::crypto;
use crate::password;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;
use crate::totp;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub user: Me,
    pub totp_enabled: bool,
    #[schema(maximum = 10)]
    pub recovery_codes_left: usize,
    #[schema(required = true)]
    pub password_changed_at: Option<Time>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordChange {
    #[schema(min_length = 1, max_length = 256)]
    pub current_password: String,
    /// At least 12 characters
    #[schema(min_length = 12, max_length = 256)]
    pub new_password: String,
}

/// Asked again before security changes
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordCheck {
    #[schema(min_length = 1, max_length = 256)]
    pub password: String,
}

/// Not active until confirmed with a code from the app
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetup {
    /// Base32 secret, for typing in by hand
    pub secret: String,
    /// otpauth://totp/ URI for the QR code
    pub otpauth_uri: String,
    pub expires_at: Time,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TotpConfirm {
    #[schema(pattern = "^[0-9]{6}$")]
    pub code: String,
}

/// Shown once. The device stores only hashes. Any older codes stop working.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodes {
    #[schema(max_items = 10)]
    pub codes: Vec<String>,
}

/// Your account
#[utoipa::path(get, path = "/account", tag = "account", operation_id = "getAccount",
    responses((status = 200, body = Account)))]
pub async fn get_account(Person(me): Person) -> axum::Json<Account> {
    let u = me.user;
    axum::Json(Account {
        totp_enabled: u.totp.is_some(),
        recovery_codes_left: u.totp.as_ref().map_or(0, |t| t.recovery.len()),
        password_changed_at: u.password_changed.map(Time::from_secs),
        user: Me {
            name: u.name,
            role: u.role,
        },
    })
}

/// Checks the password again; a wrong one counts like a failed sign-in, so
/// an open browser is no place to guess it.
pub async fn verify(app: &App, peer: Peer, user: &User, given: String, field: &str) -> Result<()> {
    check_throttle(app, peer, &user.name)?;
    if app
        .passwords
        .verify(given, Some(user.password_hash.clone()))
        .await?
    {
        return Ok(());
    }
    app.throttle.failed(peer.0, &user.name);
    Err(Invalid::one(field, "This password is wrong."))
}

/// Changes a user and lets only this session go on: whoever else was
/// signed in may be the reason for the change.
async fn change(
    app: &Arc<App>,
    me: &crate::auth::Caller,
    f: impl FnOnce(&mut User) + Send + 'static,
) -> Result<()> {
    let name = me.user.name.clone();
    let shared = Arc::clone(app);
    let epoch = blocking(move || {
        shared.accounts.update(|file| {
            let epoch = crate::accounts::new_epoch()?;
            let user = file.user_mut(&name)?;
            f(user);
            user.epoch = epoch;
            Ok(epoch)
        })
    })
    .await?;
    if let Via::Session { id, .. } = &me.via {
        app.sessions.renew(id, epoch);
    }
    Ok(())
}

/// Change your password
///
/// Signs you out everywhere else.
#[utoipa::path(post, path = "/account/password", tag = "account",
    operation_id = "changePassword", request_body = PasswordChange,
    responses((status = 204, description = "Done"),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn change_password(
    State(app): State<Arc<App>>,
    Person(me): Person,
    peer: Peer,
    Json(body): Json<PasswordChange>,
) -> Result<StatusCode> {
    let mut errors = Invalid::new();
    errors.check("/newPassword", password::check_new(&body.new_password));
    errors.finish()?;
    verify(
        &app,
        peer,
        &me.user,
        body.current_password,
        "/currentPassword",
    )
    .await?;
    let hash = app.passwords.hash(body.new_password).await?;
    change(&app, &me, |u| {
        u.password_hash = hash;
        u.password_changed = Some(clock::now());
    })
    .await?;
    tracing::info!(user = %me.user.name, "password changed");
    Ok(StatusCode::NO_CONTENT)
}

/// Start turning on two-factor sign-in
#[utoipa::path(post, path = "/account/totp", tag = "account", operation_id = "startTotp",
    request_body = PasswordCheck,
    responses((status = 200, body = TotpSetup),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn start_totp(
    State(app): State<Arc<App>>,
    Person(me): Person,
    peer: Peer,
    Json(body): Json<PasswordCheck>,
) -> Result<axum::Json<TotpSetup>> {
    if me.user.totp.is_some() {
        return Err(Problem::conflict("Two-factor sign-in is already on"));
    }
    verify(&app, peer, &me.user, body.password, "/password").await?;
    let secret = totp::new_secret()?;
    let expires = app
        .sessions
        .begin_totp(&me.user.name, me.user.epoch, &secret);
    Ok(axum::Json(TotpSetup {
        otpauth_uri: totp::uri(&secret, &hostname(), &me.user.name),
        secret,
        expires_at: Time::from_secs(expires),
    }))
}

fn hashes(codes: &[String]) -> Vec<String> {
    codes
        .iter()
        .map(|c| crypto::fingerprint(&totp::normal_recovery_code(c)))
        .collect()
}

/// Turn on two-factor sign-in with the first code
#[utoipa::path(post, path = "/account/totp/confirm", tag = "account",
    operation_id = "confirmTotp", request_body = TotpConfirm,
    responses((status = 200, body = RecoveryCodes),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn confirm_totp(
    State(app): State<Arc<App>>,
    Person(me): Person,
    Json(body): Json<TotpConfirm>,
) -> Result<axum::Json<RecoveryCodes>> {
    let secret = app
        .sessions
        .pending_totp(&me.user.name, me.user.epoch)
        .ok_or_else(|| Invalid::one("/code", "Start again: the setup expired."))?;
    let step = totp::check(&secret, &body.code, clock::now(), 0)
        .ok_or_else(|| Invalid::one("/code", "Wrong code."))?;
    let codes = totp::recovery_codes()?;
    let factor = Totp {
        secret,
        last_step: step,
        recovery: hashes(&codes),
    };
    change(&app, &me, |u| u.totp = Some(factor)).await?;
    app.sessions.end_totp(&me.user.name);
    tracing::info!(user = %me.user.name, "two-factor sign-in turned on");
    Ok(axum::Json(RecoveryCodes { codes }))
}

/// Turn off two-factor sign-in
#[utoipa::path(post, path = "/account/totp/disable", tag = "account",
    operation_id = "disableTotp", request_body = PasswordCheck,
    responses((status = 204, description = "Done"),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn disable_totp(
    State(app): State<Arc<App>>,
    Person(me): Person,
    peer: Peer,
    Json(body): Json<PasswordCheck>,
) -> Result<StatusCode> {
    verify(&app, peer, &me.user, body.password, "/password").await?;
    change(&app, &me, |u| u.totp = None).await?;
    tracing::info!(user = %me.user.name, "two-factor sign-in turned off");
    Ok(StatusCode::NO_CONTENT)
}

/// Get ten new recovery codes
#[utoipa::path(post, path = "/account/recovery-codes", tag = "account",
    operation_id = "newRecoveryCodes", request_body = PasswordCheck,
    responses((status = 200, body = RecoveryCodes),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn new_recovery_codes(
    State(app): State<Arc<App>>,
    Person(me): Person,
    peer: Peer,
    Json(body): Json<PasswordCheck>,
) -> Result<axum::Json<RecoveryCodes>> {
    if me.user.totp.is_none() {
        return Err(Problem::conflict("Two-factor sign-in is off"));
    }
    verify(&app, peer, &me.user, body.password, "/password").await?;
    let codes = totp::recovery_codes()?;
    let new = hashes(&codes);
    change(&app, &me, |u| {
        if let Some(t) = &mut u.totp {
            t.recovery = new;
        }
    })
    .await?;
    Ok(axum::Json(RecoveryCodes { codes }))
}
