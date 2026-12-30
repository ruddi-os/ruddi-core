//! Types and helpers shared by all RuDDI daemons and tools.
//!
//! * [`paths`]: the filesystem layout contract with the `ruddi-os` image.
//! * [`fsutil`]: power-cut-safe writes (temp file, fsync, rename, fsync dir).
//! * [`config`]: the versioned TOML config, its validation and its store;
//!   [`dnsconfig`] is its `[dns]` section, [`dnspolicy`] its groups,
//!   clients, rules and conditional forwarders, [`historyconfig`] its
//!   `[dns.history]` part; [`dhcpconfig`] is the `[dhcp]` section.
//! * [`ipc`] and [`proto`]: framing and messages on the `sysd` socket;
//!   [`dnsctl`]: messages on the `dnsd` control socket; [`dhcpproto`]:
//!   messages on the `ruddi-dhcpd` socket.
//! * [`querylog`]: one answered query, shared by `ruddi-dnsd`, the history
//!   store and the control socket.
//! * [`updateconfig`]: the `[update]` section. [`updatemanifest`]: the signed
//!   file on the update server. [`sysreq`]: update and setup types of the
//!   `sysd` protocol.
//! * [`timefile`]: saved-clock handling for boards without an RTC.
//! * `schema` (a feature of its own): the JSON Schema of the config file.
//! * [`diag`]: diagnostic messages shown in the UI and by `ruddictl`.

pub mod catalog;
pub mod client;
pub mod config;
pub mod dhcpconfig;
pub mod dhcpproto;
pub mod diag;
pub mod dnsconfig;
pub mod dnsctl;
pub mod dnspolicy;
pub mod fsutil;
pub mod historyconfig;
pub mod ipc;
pub mod neigh;
pub mod oui;
pub mod passwd;
#[cfg(feature = "password")]
pub mod password;
pub mod paths;
pub mod proto;
pub mod querylog;
#[cfg(feature = "schema")]
pub mod schema;
pub mod sshkey;
pub mod sysreq;
pub mod timefile;
pub mod updateconfig;
pub mod updatemanifest;

/// Version of the `ruddi-core` release this binary was built from.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build time in seconds since the Unix epoch (`SOURCE_DATE_EPOCH` when set).
/// Used as the lowest plausible wall-clock time at boot.
pub fn build_epoch() -> u64 {
    env!("RUDDI_BUILD_EPOCH").parse().unwrap_or(0)
}

/// Current wall-clock time as Unix seconds (0 if the clock is before 1970).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
