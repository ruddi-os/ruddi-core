//! `ruddi-apid`: the REST API, sign-in and the web UI over HTTPS (plan
//! section 5.5). Runs as the unprivileged user `ruddi-api`.
//!
//! It holds accounts, sessions and API tokens itself, reads the query
//! history file, and asks the other daemons for everything else: `sysd`
//! for the config and the device, `dnsd` for live DNS state. Design and
//! rules: `docs/apid.md`.

pub mod accounts;
pub mod api;
pub mod auth;
pub mod backend;
pub mod backup;
pub mod cli;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod diag;
pub mod history;
pub mod links;
pub mod openapi;
pub mod password;
pub mod problem;
pub mod provision;
pub mod server;
pub mod session;
pub mod state;
pub mod throttle;
pub mod tls;
pub mod totp;
pub mod ui;
