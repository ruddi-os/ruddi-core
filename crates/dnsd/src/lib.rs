//! `ruddi-dnsd`: the RuDDI DNS engine.
//!
//! The query pipeline lives in [`engine`]; [`server`] owns the sockets and
//! hands every message to the engine. Everything here is safe Rust: the one
//! piece of socket code that needs `unsafe` (replying from the address a
//! UDP query arrived on) is in `ruddi-sys`.

pub mod cache;
pub mod clientid;
pub mod connslot;
pub mod control;
pub mod dhcpnames;
pub mod diagfile;
pub mod doh;
pub mod dot;
pub mod engine;
pub mod local;
pub mod names;
pub mod policy;
pub mod ratelimit;
pub mod server;
pub mod snapshot;
pub mod tls;
pub mod upstream;
