//! Messages on the `ruddi-sysd` socket (`/run/ruddi/sysd.sock`).
//!
//! `sysd` runs as root, so it accepts only this fixed set of typed commands
//! (no "run this command"). Unknown commands and unknown fields are refused.
//! The wire format is documented in `docs/sysd-protocol.md`.

use serde::{Deserialize, Serialize};

use crate::config::{Problem, Profile, Source};
use crate::diag::Diagnostic;
use crate::sysreq::UpdateStatusReport;

/// Bumped when a request or reply changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Echoed in the reply so clients can match them.
    pub id: u64,
    pub cmd: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Every variant is a struct variant (even `Ping {}`): serde only enforces
// `deny_unknown_fields` on struct variants of an internally tagged enum.
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    /// Protocol handshake; always allowed.
    Ping {},
    /// Device and service summary.
    Status {},
    /// Active diagnostics and the latest raw readings.
    Diagnostics {},
    /// The current config text and generation.
    GetConfig {},
    /// Validates config text without storing it.
    CheckConfig { text: String },
    /// Validates and stores config text as the next generation. A change
    /// to the network settings must be confirmed with `ConfirmNetwork`
    /// within `network.confirm_secs`, or it is undone.
    ApplyConfig {
        text: String,
        /// Refuse if the stored generation has moved on (optimistic lock).
        #[serde(default)]
        base_generation: Option<u64>,
        /// New Wi-Fi passphrase, stored in `/data/secrets`, never in the
        /// config. `None` keeps the current one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wifi_passphrase: Option<Secret>,
    },
    /// Keeps the network settings applied last; stops the undo timer.
    ConfirmNetwork {},
    /// Saves the current time to `/data/state/last-time` now.
    SaveTime {},
    /// What the time daemon knows: its servers and how far off the clock is.
    TimeStatus {},
    /// Sets the clock by hand. Refused while it is synchronised.
    SetTime { unix_ms: u64 },
    /// Clean reboot through the service manager.
    Reboot {},
    /// Shuts down; the device stays off until its power is cut and back.
    PowerOff {},
    /// Downloads the subscribed block lists now.
    RefreshLists {},
    /// Whether the device still waits for its first setup.
    SetupStatus {},
    /// Compares a setup code with the one shown on the console. Wrong codes
    /// are rate limited.
    CheckSetupCode { code: Secret },
    /// An administrator exists now: forget the setup code. Idempotent.
    SetupDone {},
    /// Update state, available release and history.
    UpdateStatus {},
    /// Asks the update server now.
    UpdateCheck {},
    /// Installs the available release and restarts into it on trial.
    UpdateInstall {
        /// Root only: install this local bundle file instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle: Option<String>,
        /// Root only: accept a release that is not newer than this one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_downgrade: bool,
    },
    /// Restarts into the other slot's release on trial.
    UpdateGoBack {},
    /// Hides the notice about a failed or rolled back update.
    UpdateDismiss {},
    /// Erases every setting and restarts the device as new.
    FactoryReset {
        /// Keep the network settings and the Wi-Fi passphrase, so that the
        /// device can still be reached.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        keep_network: bool,
    },
    /// Logs and state as text, for a support request.
    DiagnosticsBundle {},
}

impl Command {
    /// Commands that change state (or reveal logs) need the admin role.
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Command::ApplyConfig { .. }
                | Command::ConfirmNetwork {}
                | Command::SaveTime {}
                | Command::SetTime { .. }
                | Command::Reboot {}
                | Command::PowerOff {}
                | Command::RefreshLists {}
                | Command::CheckSetupCode { .. }
                | Command::SetupDone {}
                | Command::UpdateCheck {}
                | Command::UpdateInstall { .. }
                | Command::UpdateGoBack {}
                | Command::UpdateDismiss {}
                | Command::FactoryReset { .. }
                // Not a change, but the logs are not for every client.
                | Command::DiagnosticsBundle {}
        )
    }
}

/// A secret string. Its `Debug` output is redacted, so it cannot end up in
/// a log line by accident.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok(Reply),
    Error(ErrorReply),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Pong {
        protocol: u32,
        version: String,
    },
    Status(Box<StatusReport>),
    Diagnostics(Box<DiagnosticsReport>),
    Config(ConfigReply),
    ConfigCheck {
        ok: bool,
        problems: Vec<Problem>,
    },
    ConfigApplied {
        generation: u64,
        /// Set when the network settings changed: confirm within this many
        /// seconds or they are undone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_within_secs: Option<u32>,
    },
    NetworkConfirmed {
        /// False if no change was waiting for a confirmation.
        was_pending: bool,
    },
    TimeSaved {
        unix: u64,
    },
    TimeStatus(Box<TimeReport>),
    /// The command was started; its progress shows in the status.
    Accepted,
    SetupStatus {
        /// The first administrator must be created with the setup code.
        code_required: bool,
    },
    SetupCode {
        valid: bool,
    },
    SetupDone {
        /// False if the setup was finished already.
        was_pending: bool,
    },
    UpdateStatus(Box<UpdateStatusReport>),
    DiagnosticsBundle {
        text: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Malformed or unknown request.
    BadRequest,
    /// Caller lacks the role for this command.
    Forbidden,
    /// Config failed validation; see `problems`.
    Invalid,
    /// Optimistic-lock failure: reload and retry.
    Conflict,
    /// Too many concurrent clients.
    Busy,
    /// Too many wrong tries; see `retry_after_secs`.
    RateLimited,
    /// Something failed inside sysd; details are in the journal.
    Internal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorReply {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<Problem>,
    /// Seconds to wait, with `rate_limited`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl ErrorReply {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            problems: Vec::new(),
            retry_after_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigReply {
    pub text: String,
    pub generation: u64,
    pub source: Source,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockState {
    /// Set from the saved time, RTC or build time; not yet confirmed by NTP.
    Restored,
    /// Synchronised by NTP.
    Synced,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeReport {
    pub clock: ClockState,
    /// `None` when the time daemon does not answer.
    pub ntp: Option<NtpState>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NtpState {
    /// Distance from a reference clock; 16 means not synchronised.
    pub stratum: u8,
    /// Whether it answers other devices.
    pub serving: bool,
    pub sources: Vec<NtpSource>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NtpSource {
    /// As in the settings: a name or an address.
    pub name: String,
    pub address: String,
    pub answering: bool,
    /// How far the clock is behind this server (negative: ahead).
    pub offset_ms: Option<f64>,
    /// Round trip to it.
    pub delay_ms: Option<f64>,
    /// Unix seconds.
    pub last_answer: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    pub version: String,
    pub protocol: u32,
    pub build_epoch: u64,
    /// Board model from the device tree, e.g. "Raspberry Pi 4 Model B Rev 1.4".
    pub model: Option<String>,
    pub profile: Profile,
    /// Booted RAUC slot (`rauc.slot=` on the kernel command line).
    pub boot_slot: Option<String>,
    pub uptime_secs: u64,
    pub unix_time: u64,
    pub clock: ClockState,
    pub config_generation: u64,
    pub config_source: Source,
    pub memory: Option<MemoryReading>,
    pub data: Option<DiskReading>,
    pub active_diagnostics: usize,
    /// A network change waiting for `ConfirmNetwork`.
    #[serde(default)]
    pub network_pending: Option<NetworkPending>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPending {
    /// Seconds left before the previous network settings come back.
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub active: Vec<Diagnostic>,
    pub readings: Readings,
}

/// Raw values from the last sample. `None` means "not available on this
/// board or kernel", which is never itself an error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Readings {
    /// Unix seconds of the sample.
    pub at: u64,
    pub memory: Option<MemoryReading>,
    pub zram: Option<ZramReading>,
    pub pressure: Option<PressureReading>,
    pub load: Option<LoadReading>,
    pub data: Option<DiskReading>,
    pub temperature_c: Option<f32>,
    pub under_voltage: Option<bool>,
    /// The firmware slows the processor down now (heat or low voltage).
    #[serde(default)]
    pub throttled: Option<bool>,
    pub storage_errors: StorageErrors,
    pub clock_synced: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryReading {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZramReading {
    /// Uncompressed size of the data stored in ZRAM.
    pub orig_bytes: u64,
    /// Compressed size.
    pub compr_bytes: u64,
    /// RAM actually used, including allocator overhead.
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PressureReading {
    pub some_avg10: f32,
    pub some_avg60: f32,
    pub some_avg300: f32,
    pub full_avg60: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LoadReading {
    pub avg1: f32,
    pub avg5: f32,
    pub avg15: f32,
    pub cpus: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskReading {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StorageErrors {
    /// Kernel log lines that matched a storage error since boot.
    pub count: u64,
    /// The most recent matching line, trimmed.
    pub last: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        let r = Request {
            id: 7,
            cmd: Command::ApplyConfig {
                text: "x".into(),
                base_generation: Some(3),
                wifi_passphrase: None,
            },
        };
        let j = serde_json::to_string(&r).unwrap();
        assert_eq!(
            j,
            r#"{"id":7,"cmd":{"type":"apply_config","text":"x","base_generation":3}}"#
        );
        assert_eq!(serde_json::from_str::<Request>(&j).unwrap(), r);
        let ping: Request = serde_json::from_str(r#"{"id":1,"cmd":{"type":"ping"}}"#).unwrap();
        assert_eq!(ping.cmd, Command::Ping {});
    }

    #[test]
    fn unknown_commands_and_fields_are_refused() {
        for bad in [
            r#"{"id":1,"cmd":{"type":"run_shell","cmd":"rm -rf /"}}"#,
            r#"{"id":1,"cmd":{"type":"reboot","now":true}}"#,
            r#"{"id":1,"cmd":{"type":"ping"},"extra":1}"#,
            r#"{"id":1}"#,
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn response_wire_format() {
        let ok = Response {
            id: 1,
            outcome: Outcome::Ok(Reply::ConfigApplied {
                generation: 4,
                confirm_within_secs: None,
            }),
        };
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#"{"id":1,"ok":{"type":"config_applied","generation":4}}"#
        );
        let err = Response {
            id: 2,
            outcome: Outcome::Error(ErrorReply::new(ErrorCode::Forbidden, "no")),
        };
        let j = serde_json::to_string(&err).unwrap();
        assert_eq!(j, r#"{"id":2,"error":{"code":"forbidden","message":"no"}}"#);
        assert_eq!(serde_json::from_str::<Response>(&j).unwrap(), err);
    }

    #[test]
    fn mutating_classification() {
        assert!(!Command::Status {}.is_mutating());
        assert!(
            !Command::CheckConfig {
                text: String::new()
            }
            .is_mutating()
        );
        assert!(Command::Reboot {}.is_mutating());
        assert!(
            Command::ApplyConfig {
                text: String::new(),
                base_generation: None,
                wifi_passphrase: None,
            }
            .is_mutating()
        );
    }

    #[test]
    fn update_and_setup_wire_format() {
        let json = |c: Command| serde_json::to_string(&c).unwrap();
        assert_eq!(
            json(Command::UpdateInstall {
                bundle: None,
                allow_downgrade: false
            }),
            r#"{"type":"update_install"}"#
        );
        let c: Command = serde_json::from_str(r#"{"type":"update_install"}"#).unwrap();
        assert!(c.is_mutating());
        assert_eq!(
            json(Command::CheckSetupCode {
                code: Secret("ABCD-EFGH".into())
            }),
            r#"{"type":"check_setup_code","code":"ABCD-EFGH"}"#
        );
        assert!(!Command::UpdateStatus {}.is_mutating());
        assert!(!Command::SetupStatus {}.is_mutating());
        assert!(Command::DiagnosticsBundle {}.is_mutating());
        let mut e = ErrorReply::new(ErrorCode::RateLimited, "wait");
        e.retry_after_secs = Some(60);
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"code":"rate_limited","message":"wait","retry_after_secs":60}"#
        );
    }

    #[test]
    fn secrets_are_redacted_in_debug_output() {
        let cmd = Command::ApplyConfig {
            text: String::new(),
            base_generation: None,
            wifi_passphrase: Some(Secret("hunter2hunter2".into())),
        };
        let dbg = format!("{cmd:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        let j = serde_json::to_string(&cmd).unwrap();
        assert!(j.contains(r#""wifi_passphrase":"hunter2hunter2""#), "{j}");
        assert!(Command::ConfirmNetwork {}.is_mutating());
    }
}
