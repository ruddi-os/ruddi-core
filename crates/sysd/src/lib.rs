//! `ruddi-sysd`: the only privileged RuDDI daemon (plan section 5.4).
//!
//! It never parses untrusted network input. It accepts a fixed set of typed
//! commands on a unix socket from local clients (`ruddi-apid`, `ruddictl`)
//! and owns the config store, the clock, diagnostics and (from M2) the
//! update state machine.

pub mod bootsel;
pub mod bundle;
pub mod clock;
pub mod collect;
pub mod datapart;
pub mod dhcp;
pub mod dns;
pub mod engine;
pub mod exec;
pub mod indicator;
pub mod kmsg;
pub mod network;
pub mod ntp;
pub mod provision;
pub mod ra;
pub mod reset;
pub mod server;
pub mod services;
pub mod setup;
pub mod state;
pub mod system;
pub mod update;
