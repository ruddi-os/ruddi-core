//! Diagnostic messages (plan section 5.4), shown as a list in the UI and by
//! `ruddictl diag`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

/// Stable identifiers: the UI and scripts key on these, so never rename one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagId {
    /// Config could not be loaded and a fallback is in use.
    ConfigFallback,
    /// `/data` is not mounted or is read-only: nothing can be saved.
    DataUnavailable,
    /// The clock has not been synchronised by NTP for a while after boot.
    ClockNotSynced,
    /// The power supply voltage dropped too low (from `raspberrypi-hwmon`).
    UnderVoltage,
    /// SoC temperature is high (the firmware throttles at 80-85 °C).
    HighTemperature,
    /// Little free space on `/data`.
    DataSpaceLow,
    /// Swap (ZRAM) use stayed high.
    SwapHigh,
    /// Memory pressure (PSI) stayed high.
    MemoryPressure,
    /// Load average stayed high.
    HighLoad,
    /// The kernel logged storage I/O errors (SD card, USB disk).
    StorageErrors,
    /// A network change was not confirmed in time and was undone.
    NetworkReverted,
    /// The firmware slowed the processor down (heat or low voltage).
    Throttled,
    /// A new release can be installed (only when updates are not automatic).
    UpdateAvailable,
    /// Looking for or installing an update failed.
    UpdateFailed,
    /// An update did not work and the previous release is back.
    UpdateRolledBack,
    /// `/data` was damaged and had to be created again.
    DataRecreated,
    /// A RuDDI service is not running.
    ServiceDown,
    /// Another device announces itself as DNS server over IPv6 (RDNSS), so
    /// clients can go around the filter.
    RdnssBypass,
    /// `ruddi-dnsd`: no upstream resolver answers.
    UpstreamUnreachable,
    /// `ruddi-dnsd`: a client asked too often and is being refused.
    ClientsRateLimited,
    /// `ruddi-dnsd`: a subscribed list could not be downloaded.
    ListUpdateFailed,
    /// `ruddi-dnsd`: queries are answered but not recorded.
    HistoryNotStored,
    /// `ruddi-dnsd`: the query history was damaged and began again.
    HistoryWasDamaged,
    /// `ruddi-dnsd`: the enabled lists have more rules than fit in memory,
    /// so the previous list file stays in use.
    ListsTooLarge,
    /// `ruddi-dnsd`: the list file was damaged and dropped; filtering by
    /// list is off until it is built again.
    ListsDamaged,
    /// `ruddi-dhcpd`: another DHCP server answers on the network.
    DhcpOtherServer,
    /// `ruddi-dhcpd`: DHCP is on but not serving.
    DhcpNotServing,
    /// `ruddi-dhcpd`: every address of a scope is in use.
    DhcpPoolFull,
    /// `ruddi-apid`: the accounts cannot be read, so nobody can sign in.
    AccountsDamaged,
    /// `ruddi-apid`: the image has no web UI files.
    WebUiMissing,
}

/// Largest `diag.json` a daemon may write.
pub const DAEMON_FILE_MAX: u64 = 16 * 1024;

/// The file in which a daemon reports its own diagnostics to `ruddi-sysd`:
/// a JSON array of [`Diagnostic`], replaced atomically, only on change. An
/// empty array clears them. `daemon` is `dnsd`, `dhcpd` or `apid`; the
/// directory is the unit's `RuntimeDirectory=`.
pub fn daemon_file(daemon: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/run/ruddi-{daemon}/diag.json"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub id: DiagId,
    pub severity: Severity,
    /// Unix seconds when the condition was first raised.
    pub since: u64,
    /// One plain-language sentence for the UI.
    pub message: String,
}
