//! API tokens for scripts and home automation.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Id, Json, blocking};
use crate::accounts::{AccountError, Token, TokenScope};
use crate::auth::Owner;
use crate::clock::{self, Time};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    pub scope: TokenScope,
    pub owner: String,
    pub created_at: Time,
    #[schema(required = true)]
    pub last_used_at: Option<Time>,
    #[schema(required = true)]
    pub expires_at: Option<Time>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiTokens {
    pub items: Vec<ApiToken>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenCreate {
    #[schema(min_length = 1, max_length = 64)]
    pub name: String,
    pub scope: TokenScope,
    /// Null for no expiry
    #[schema(minimum = 1, maximum = 3650)]
    pub expires_in_days: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct TokenCreated {
    pub token: ApiToken,
    /// Shown once. Send as Authorization: Bearer <secret>. Only a hash is
    /// stored.
    pub secret: String,
}

fn view(app: &App, t: Token) -> ApiToken {
    ApiToken {
        last_used_at: app.accounts.last_used(&t).map(Time::from_secs),
        id: t.id,
        name: t.name,
        scope: t.scope,
        owner: t.owner,
        created_at: Time::from_secs(t.created),
        expires_at: t.expires.map(Time::from_secs),
    }
}

/// All API tokens
#[utoipa::path(get, path = "/tokens", tag = "tokens", operation_id = "listTokens",
    responses((status = 200, body = ApiTokens)))]
pub async fn list_tokens(State(app): State<Arc<App>>, _: Owner) -> Result<axum::Json<ApiTokens>> {
    let tokens = app.accounts.read(|f| f.tokens.clone())?;
    Ok(axum::Json(ApiTokens {
        items: tokens.into_iter().map(|t| view(&app, t)).collect(),
    }))
}

/// Make an API token
#[utoipa::path(post, path = "/tokens", tag = "tokens", operation_id = "createToken",
    request_body = TokenCreate,
    responses((status = 201, body = TokenCreated),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_token(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    Json(body): Json<TokenCreate>,
) -> Result<(StatusCode, axum::Json<TokenCreated>)> {
    let mut errors = Invalid::new();
    let name = body.name.trim().to_owned();
    if name.is_empty() {
        errors.push("/name", "Give the token a name.");
    } else if name.chars().count() > 64 || name.chars().any(char::is_control) {
        errors.push("/name", "Use at most 64 characters.");
    }
    if body
        .expires_in_days
        .is_some_and(|d| !(1..=3650).contains(&d))
    {
        errors.push("/expiresInDays", "Use 1 to 3650 days.");
    }
    errors.finish()?;
    let expires = body
        .expires_in_days
        .map(|d| clock::now() + i64::from(d) * 86_400);
    let owner = me.user.name;
    tracing::info!(token = %name, by = %owner, "API token made");
    let shared = Arc::clone(&app);
    let (token, secret) = blocking(move || {
        shared
            .accounts
            .update(|f| f.add_token(&name, body.scope, &owner, expires))
    })
    .await?;
    let body = TokenCreated {
        token: view(&app, token),
        secret,
    };
    Ok((StatusCode::CREATED, axum::Json(body)))
}

/// Revoke an API token
#[utoipa::path(delete, path = "/tokens/{id}", tag = "tokens", operation_id = "deleteToken",
    params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_token(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    Id(id): Id,
) -> Result<StatusCode> {
    tracing::info!(token = %id, by = %me.user.name, "revoking API token");
    blocking(move || {
        app.accounts.update(|f| {
            let before = f.tokens.len();
            f.tokens.retain(|t| t.id != id);
            if f.tokens.len() == before {
                return Err(AccountError::NotFound);
            }
            Ok(())
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
