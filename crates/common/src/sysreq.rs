//! Types of the `ruddi-sysd` commands for updates, first setup and recovery
//! (plan sections 4.3 to 4.5). The commands themselves are in [`crate::proto`].

use serde::{Deserialize, Serialize};

use crate::updateconfig::{Channel, UpdateMode};

/// What the updater is doing now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    #[default]
    Idle,
    /// Asking the update server.
    Checking,
    /// Writing the new release into the other slot.
    Installing,
    /// Installed; the restart into it comes at the next nightly run, or
    /// with `update_install`.
    Ready,
    /// About to restart into the new release.
    Rebooting,
    /// Running the new release on trial: checking that it works before it
    /// becomes the default.
    Verifying,
}

/// Reply to `update_status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdateStatusReport {
    pub phase: UpdatePhase,
    /// Progress of the install, 0 to 100.
    pub percent: Option<u8>,
    /// One plain sentence about the current phase or the last problem.
    pub message: Option<String>,
    pub mode: UpdateMode,
    pub channel: Channel,
    /// False when the image has no update server or no key to check its
    /// answers, and none is set. Local bundles still work.
    pub configured: bool,
    pub current: SlotInfo,
    /// The other slot: the previous release, or an update on its way.
    pub other: Option<SlotInfo>,
    /// The newest release on the channel, when it is newer than this one.
    pub available: Option<AvailableRelease>,
    pub last_check: Option<LastCheck>,
    /// Unix time of the next nightly run.
    pub next_check_at: Option<u64>,
    /// Newest first.
    pub history: Vec<UpdateRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SlotInfo {
    /// `A` or `B`; empty when the system has no slots (development).
    pub slot: String,
    pub version: Option<String>,
    pub build: Option<String>,
    /// The slot can be started: it holds a complete release that was not
    /// marked bad.
    pub bootable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AvailableRelease {
    pub version: String,
    pub build: Option<String>,
    /// Fixes a security problem.
    pub security: bool,
    pub summary: String,
    pub notes_url: Option<String>,
    pub size_bytes: Option<u64>,
    /// This release was tried and did not work, so the nightly run skips it.
    pub failed_before: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCheck {
    pub at: u64,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateOutcome {
    /// The release passed its health check and is the default now.
    Committed,
    /// The release was started but did not work; the previous one is back.
    RolledBack,
    /// The release was never started (download or install failed).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRecord {
    pub at: u64,
    pub version: String,
    pub from_version: String,
    pub outcome: UpdateOutcome,
    /// Why, for anything but a plain success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_report_from_another_version_still_loads() {
        let r: UpdateStatusReport = serde_json::from_str(
            r#"{"phase":"installing","percent":40,"new_field":true,
                "current":{"slot":"A","version":"0.5.0","bootable":true},
                "history":[{"at":5,"version":"0.5.0","from_version":"0.4.0","outcome":"committed"}]}"#,
        )
        .unwrap();
        assert_eq!(r.phase, UpdatePhase::Installing);
        assert_eq!(r.percent, Some(40));
        assert_eq!(r.current.slot, "A");
        assert_eq!(r.history.len(), 1);
        assert_eq!(r.mode, UpdateMode::Install);
    }
}
