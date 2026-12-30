//! What the updater remembers across restarts: `/data/state/update.json`.
//!
//! It survives a factory reset and is read by the previous release after a
//! rollback, so every field has a default and unknown fields are ignored.
//! If it is lost, the slots themselves are still safe: only the image's
//! `autoboot.txt` decides what boots.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use ruddi_common::fsutil;
use ruddi_common::sysreq::{LastCheck, UpdateOutcome, UpdateRecord};
use ruddi_common::updatemanifest::Release;
use serde::{Deserialize, Serialize};

/// File name in the state directory.
pub const FILE: &str = "update.json";
const FORMAT: u32 = 1;
const MAX_FILE: u64 = 256 * 1024;
/// Entries kept in the history shown to the user.
pub const HISTORY: usize = 20;
/// Releases remembered as not working.
const BLOCKED: usize = 20;
/// Trial starts allowed for one install. The second one covers a power cut
/// during the first.
pub const MAX_ATTEMPTS: u32 = 2;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Record {
    pub format: u32,
    /// An install or a switch back that is not finished.
    pub pending: Option<Pending>,
    /// Releases the nightly run skips.
    pub blocked: Vec<Blocked>,
    /// Channel -> `created` of the newest manifest accepted from it.
    pub newest_seen: BTreeMap<String, u64>,
    pub offer: Option<Offer>,
    pub last_check: Option<LastCheck>,
    /// First of the failed checks since the last one that worked.
    pub failing_since: Option<u64>,
    /// Newest first.
    pub history: Vec<UpdateRecord>,
    /// The last failure, until it is dismissed or a later update works.
    pub notice: Option<UpdateRecord>,
    /// Seconds this device adds to the nightly time; drawn once.
    pub delay_secs: Option<u32>,
}

/// The release a channel offered at the last check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub channel: String,
    /// When this device first saw it.
    #[serde(default)]
    pub seen_at: u64,
    pub release: Release,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    pub version: String,
    #[serde(default)]
    pub build: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Written into the other slot, not started yet.
    #[default]
    Installed,
    /// The restart into it was asked for.
    Trial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Pending {
    pub version: String,
    pub build: Option<String>,
    pub from_version: String,
    pub from_build: Option<String>,
    /// Boot name of the slot it is in.
    pub to_slot: String,
    pub stage: Stage,
    /// Trial starts so far.
    pub attempts: u32,
    /// Boot in which the last trial start was asked for.
    pub boot_id: String,
    /// Why the release was given up, written on the trial boot itself.
    pub failure: Option<String>,
    /// A switch to the previous release, not a new one.
    pub going_back: bool,
    /// State of the old release before the restart: what was already broken
    /// there is not held against the new one.
    pub had_config: bool,
    pub had_network: bool,
}

/// What to do with a pending update when sysd starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resume {
    /// Nothing is pending.
    Idle,
    /// This is the trial: check whether the release works.
    Verify,
    /// Installed; wait for the nightly run or the user.
    Ready,
    /// It was made the default, only the record is missing.
    Committed,
    /// The old release is back.
    RolledBack(String),
}

/// Decides from the record and the slots. `trial`: the running slot is not
/// the default one.
pub fn resume(pending: Option<&Pending>, booted: &str, trial: bool, boot_id: &str) -> Resume {
    if trial {
        return Resume::Verify;
    }
    let Some(p) = pending else {
        return Resume::Idle;
    };
    if p.stage == Stage::Installed {
        return Resume::Ready;
    }
    if p.to_slot == booted {
        return Resume::Committed;
    }
    if let Some(why) = &p.failure {
        return Resume::RolledBack(why.clone());
    }
    if p.boot_id == boot_id {
        // sysd restarted, or the restart of the device did not happen.
        return Resume::Ready;
    }
    if p.attempts < MAX_ATTEMPTS {
        return Resume::Ready;
    }
    Resume::RolledBack("it stopped or restarted before it could be checked".into())
}

impl Record {
    /// Never fails: a missing or unreadable file is an empty record.
    pub fn load(path: &Path) -> Self {
        let bytes = match fsutil::read_limited(path, MAX_FILE) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(e) => {
                tracing::warn!(error = %e, "could not read the update record");
                return Self::default();
            }
        };
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "the update record is damaged; starting a new one");
            Self::default()
        })
    }

    pub fn save(&mut self, path: &Path) -> io::Result<()> {
        self.format = FORMAT;
        let json = serde_json::to_vec(self).map_err(io::Error::other)?;
        fsutil::write_atomic(path, &json, 0o600)
    }

    /// The build is not always known (a slot still as on the card image);
    /// then the version alone decides.
    pub fn is_blocked(&self, version: &str, build: Option<&str>) -> bool {
        self.blocked.iter().any(|b| {
            b.version == version
                && (b.build.is_none() || build.is_none() || b.build.as_deref() == build)
        })
    }

    pub fn block(&mut self, version: &str, build: Option<&str>) {
        if !self.is_blocked(version, build) {
            self.blocked.insert(
                0,
                Blocked {
                    version: version.into(),
                    build: build.map(str::to_owned),
                },
            );
            self.blocked.truncate(BLOCKED);
        }
    }

    pub fn unblock(&mut self, version: &str, build: Option<&str>) {
        self.blocked.retain(|b| {
            b.version != version
                || (b.build.is_some() && build.is_some() && b.build.as_deref() != build)
        });
    }

    /// Finishes whatever was pending and writes the history entry.
    pub fn finish(&mut self, entry: UpdateRecord) {
        self.pending = None;
        self.notice = (entry.outcome != UpdateOutcome::Committed).then(|| entry.clone());
        self.history.insert(0, entry);
        self.history.truncate(HISTORY);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn trial(attempts: u32) -> Pending {
        Pending {
            version: "0.6.0".into(),
            to_slot: "B".into(),
            stage: Stage::Trial,
            attempts,
            boot_id: "boot-1".into(),
            ..Pending::default()
        }
    }

    #[test]
    fn resume_decisions() {
        assert_eq!(resume(None, "A", false, "boot-1"), Resume::Idle);
        // A trial that sysd did not start itself is still checked.
        assert_eq!(resume(None, "B", true, "boot-2"), Resume::Verify);
        assert_eq!(resume(Some(&trial(1)), "B", true, "boot-2"), Resume::Verify);
        // Power cut between the commit and the record.
        assert_eq!(
            resume(Some(&trial(1)), "B", false, "boot-3"),
            Resume::Committed
        );
        let installed = Pending {
            stage: Stage::Installed,
            ..trial(0)
        };
        assert_eq!(
            resume(Some(&installed), "A", false, "boot-9"),
            Resume::Ready
        );
        // The restart was asked for but this is still the same boot.
        assert_eq!(resume(Some(&trial(2)), "A", false, "boot-1"), Resume::Ready);
        // The old release is back and nobody knows why: once more, then stop.
        assert_eq!(resume(Some(&trial(1)), "A", false, "boot-3"), Resume::Ready);
        assert!(matches!(
            resume(Some(&trial(2)), "A", false, "boot-3"),
            Resume::RolledBack(_)
        ));
        // A known failure is final at once.
        let failed = Pending {
            failure: Some("DNS did not answer".into()),
            ..trial(1)
        };
        assert_eq!(
            resume(Some(&failed), "A", false, "boot-3"),
            Resume::RolledBack("DNS did not answer".into())
        );
    }

    #[test]
    fn save_load_and_damage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        assert_eq!(Record::load(&path), Record::default());
        let mut r = Record {
            pending: Some(trial(1)),
            ..Record::default()
        };
        r.block("0.5.0", Some("7"));
        r.save(&path).unwrap();
        assert_eq!(Record::load(&path), r);
        std::fs::write(
            &path,
            r#"{"format":9,"new":1,"pending":{"version":"1.0.0","x":2}}"#,
        )
        .unwrap();
        let newer = Record::load(&path);
        assert_eq!(newer.pending.unwrap().version, "1.0.0");
        std::fs::write(&path, "{").unwrap();
        assert_eq!(Record::load(&path), Record::default());
    }

    #[test]
    fn blocking_and_history() {
        let mut r = Record::default();
        r.block("0.6.0", None);
        r.block("0.6.0", None);
        assert_eq!(r.blocked.len(), 1);
        assert!(r.is_blocked("0.6.0", None));
        assert!(r.is_blocked("0.6.0", Some("2")), "which build is not known");
        r.unblock("0.6.0", None);
        assert!(r.blocked.is_empty());
        r.block("0.6.0", Some("1"));
        assert!(r.is_blocked("0.6.0", Some("1")) && r.is_blocked("0.6.0", None));
        assert!(
            !r.is_blocked("0.6.0", Some("2")),
            "a rebuilt release is new"
        );
        r.unblock("0.6.0", Some("2"));
        assert_eq!(r.blocked.len(), 1);
        r.unblock("0.6.0", Some("1"));
        assert!(r.blocked.is_empty());
        let entry = |at, outcome| UpdateRecord {
            at,
            version: "0.6.0".into(),
            from_version: "0.5.0".into(),
            outcome,
            reason: None,
        };
        r.pending = Some(trial(1));
        r.finish(entry(1, UpdateOutcome::RolledBack));
        assert!(r.pending.is_none());
        assert_eq!(r.notice.as_ref().unwrap().at, 1);
        for at in 2..40 {
            r.finish(entry(at, UpdateOutcome::Committed));
        }
        assert!(r.notice.is_none());
        assert_eq!(r.history.len(), HISTORY);
        assert_eq!(r.history.first().unwrap().at, 39);
    }
}
