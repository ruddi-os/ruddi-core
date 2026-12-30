//! Who is asking, and may they?
//!
//! Handlers take one of the extractors here as an argument; without one a
//! handler is open to everybody.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, header};

use crate::accounts::{Role, TokenScope, User};
use crate::crypto;
use crate::problem::{Problem, Result};
use crate::session::Session;
use crate::state::App;

/// `__Host-`: browsers only take it over HTTPS, from this host, for `/`.
pub const COOKIE: &str = "__Host-ruddi_session";
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Client address of the connection, added by the server.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub IpAddr);

/// The address of this device that the client connected to.
#[derive(Debug, Clone, Copy)]
pub struct Local(pub IpAddr);

#[derive(Debug, Clone)]
pub enum Via {
    /// Signed in with a browser; the cookie value.
    Session {
        id: String,
        session: Session,
    },
    Token(TokenScope),
}

/// A signed-in caller.
#[derive(Debug, Clone)]
pub struct Caller {
    pub user: User,
    pub via: Via,
}

impl Caller {
    pub fn may(&self, need: TokenScope) -> bool {
        let role = match self.user.role {
            Role::Admin => TokenScope::Admin,
            Role::ReadOnly => TokenScope::Read,
        };
        let scope = match &self.via {
            Via::Session { .. } => TokenScope::Admin,
            Via::Token(scope) => *scope,
        };
        role.min(scope) >= need
    }
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// `Set-Cookie` for a new session.
pub fn set_cookie(id: &str) -> Result<HeaderValue> {
    // No Max-Age: gone when the browser closes, and the server ends it.
    HeaderValue::from_str(&format!(
        "{COOKIE}={id}; Path=/; Secure; HttpOnly; SameSite=Strict"
    ))
    .map_err(Problem::internal)
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ruddi_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// The caller, whatever the role. Sessions need the CSRF token for
/// everything but reading.
fn caller(parts: &Parts, app: &App) -> Result<Caller> {
    if let Some(secret) = bearer(&parts.headers) {
        let Some((token, user)) = app.accounts.token(secret)? else {
            return Err(Problem::unauthorized("The API token is not valid"));
        };
        return Ok(Caller {
            user,
            via: Via::Token(token.scope),
        });
    }
    let not_signed_in = || Problem::unauthorized("Not signed in");
    let id = cookie(&parts.headers).ok_or_else(not_signed_in)?;
    let session = app.sessions.get(id).ok_or_else(not_signed_in)?;
    let user = match app.accounts.user(&session.user)? {
        Some(user) if user.epoch == session.epoch => user,
        _ => {
            app.sessions.end(id);
            return Err(not_signed_in());
        }
    };
    if parts.method != Method::GET && parts.method != Method::HEAD {
        let sent = parts
            .headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !crypto::same(sent, &session.csrf) {
            return Err(Problem::forbidden("Missing or wrong CSRF token"));
        }
    }
    Ok(Caller {
        user,
        via: Via::Session {
            id: id.to_owned(),
            session,
        },
    })
}

/// Whether the caller of a long request is still signed in. That the
/// request goes on does not keep the session alive.
pub fn is_still_in(headers: &HeaderMap, app: &App) -> bool {
    if let Some(secret) = bearer(headers) {
        return matches!(app.accounts.token(secret), Ok(Some(_)));
    }
    let Some(session) = cookie(headers).and_then(|id| app.sessions.peek(id)) else {
        return false;
    };
    matches!(app.accounts.user(&session.user), Ok(Some(u)) if u.epoch == session.epoch)
}

macro_rules! extractor {
    ($(#[$doc:meta])* $name:ident, $check:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name(pub Caller);

        impl FromRequestParts<Arc<App>> for $name {
            type Rejection = Problem;

            async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self> {
                let caller = caller(parts, app)?;
                let check: fn(&Caller) -> bool = $check;
                if check(&caller) {
                    Ok(Self(caller))
                } else {
                    Err(Problem::forbidden(
                        "Your role or the token's scope does not allow this",
                    ))
                }
            }
        }
    };
}

extractor!(
    /// Everybody who is signed in, and every token.
    Reader,
    |c| c.may(TokenScope::Read)
);
extractor!(
    /// May pause and resume blocking.
    Blocker,
    |c| c.may(TokenScope::Blocking)
);
extractor!(
    /// May change settings.
    Admin,
    |c| c.may(TokenScope::Admin)
);
extractor!(
    /// A person in a browser, for their own account.
    Person,
    |c| matches!(c.via, Via::Session { .. })
);
extractor!(
    /// An admin in a browser: users and tokens. A token can never make
    /// another token or account.
    Owner,
    |c| matches!(c.via, Via::Session { .. }) && c.may(TokenScope::Admin)
);

macro_rules! from_connection {
    ($name:ident) => {
        impl<S: Send + Sync> FromRequestParts<S> for $name {
            type Rejection = Problem;

            async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self> {
                parts
                    .extensions
                    .get::<$name>()
                    .copied()
                    .ok_or_else(|| Problem::internal("the connection has no address"))
            }
        }
    };
}

from_connection!(Peer);
from_connection!(Local);
