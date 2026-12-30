//! Everybody's accounts, for admins.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::setup::NAME_RULE;
use super::{Id, Json, blocking};
use crate::accounts::{self, Role, User};
use crate::auth::Owner;
use crate::clock::Time;
use crate::password;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserAccount {
    pub name: String,
    pub role: Role,
    pub totp_enabled: bool,
    pub created_at: Time,
    #[schema(required = true)]
    pub last_sign_in: Option<Time>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserAccounts {
    pub items: Vec<UserAccount>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserCreate {
    /// Lowercase letters, digits, _ - and .
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z][a-z0-9._-]{0,63}$")]
    pub name: String,
    pub role: Role,
    /// At least 12 characters
    #[schema(min_length = 12, max_length = 256)]
    pub password: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserUpdate {
    #[schema(nullable = false)]
    pub role: Option<Role>,
    /// At least 12 characters
    #[schema(nullable = false, min_length = 12, max_length = 256)]
    pub password: Option<String>,
    /// Turn off two-factor sign-in, for example after a lost phone
    #[serde(default)]
    pub reset_totp: bool,
}

impl From<User> for UserAccount {
    fn from(u: User) -> Self {
        Self {
            totp_enabled: u.totp.is_some(),
            created_at: Time::from_secs(u.created),
            last_sign_in: u.last_sign_in.map(Time::from_secs),
            name: u.name,
            role: u.role,
        }
    }
}

/// All users
#[utoipa::path(get, path = "/users", tag = "users", operation_id = "listUsers",
    responses((status = 200, body = UserAccounts)))]
pub async fn list_users(State(app): State<Arc<App>>, _: Owner) -> Result<axum::Json<UserAccounts>> {
    let users = app.accounts.read(|f| f.users.clone())?;
    Ok(axum::Json(UserAccounts {
        items: users.into_iter().map(Into::into).collect(),
    }))
}

/// Add a user
#[utoipa::path(post, path = "/users", tag = "users", operation_id = "createUser",
    request_body = UserCreate,
    responses((status = 201, body = UserAccount),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_user(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    Json(body): Json<UserCreate>,
) -> Result<(StatusCode, axum::Json<UserAccount>)> {
    let mut errors = Invalid::new();
    if !accounts::is_user_name(&body.name) {
        errors.push("/name", NAME_RULE);
    }
    errors.check("/password", password::check_new(&body.password));
    errors.finish()?;
    if app.accounts.user(&body.name)?.is_some() {
        return Err(accounts::AccountError::NameTaken.into());
    }
    let hash = app.passwords.hash(body.password).await?;
    let user = blocking(move || {
        app.accounts
            .update(|f| f.add_user(&body.name, body.role, hash))
    })
    .await?;
    tracing::info!(user = %user.name, by = %me.user.name, "user added");
    Ok((StatusCode::CREATED, axum::Json(user.into())))
}

/// Change a user's role or password, or turn off their two-factor sign-in
#[utoipa::path(patch, path = "/users/{name}", tag = "users", operation_id = "updateUser",
    params(("name" = String, Path)), request_body = UserUpdate,
    responses((status = 200, body = UserAccount),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_user(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    Id(name): Id,
    Json(body): Json<UserUpdate>,
) -> Result<axum::Json<UserAccount>> {
    if app.accounts.user(&name)?.is_none() {
        return Err(Problem::not_found("No such user"));
    }
    if name == me.user.name && (body.password.is_some() || body.reset_totp) {
        // Those ask for the current password first.
        return Err(Problem::conflict(
            "Change your own password and two-factor sign-in on your account page",
        ));
    }
    let hash = match body.password {
        Some(password) => {
            let mut errors = Invalid::new();
            errors.check("/password", password::check_new(&password));
            errors.finish()?;
            Some(app.passwords.hash(password).await?)
        }
        None => None,
    };
    tracing::info!(user = %name, by = %me.user.name, "user changed");
    let user = blocking(move || {
        app.accounts.update(|f| {
            if let Some(role) = body.role {
                f.set_role(&name, role)?;
            }
            if let Some(hash) = hash {
                f.set_password(&name, hash)?;
            }
            if body.reset_totp {
                let epoch = accounts::new_epoch()?;
                let user = f.user_mut(&name)?;
                user.totp = None;
                user.epoch = epoch;
            }
            Ok(f.user_mut(&name)?.clone())
        })
    })
    .await?;
    Ok(axum::Json(user.into()))
}

/// Remove a user and their API tokens
#[utoipa::path(delete, path = "/users/{name}", tag = "users", operation_id = "deleteUser",
    params(("name" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_user(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    Id(name): Id,
) -> Result<StatusCode> {
    if name == me.user.name {
        return Err(Problem::conflict("You can’t remove yourself"));
    }
    tracing::info!(user = %name, by = %me.user.name, "removing user");
    blocking(move || app.accounts.update(|f| f.remove_user(&name))).await?;
    Ok(StatusCode::NO_CONTENT)
}
