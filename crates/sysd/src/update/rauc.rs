//! The RAUC command line, which writes and switches the system slots.
//!
//! sysd never edits the boot partitions itself. The image's tryboot backend
//! (ruddi-os `docs/boot-and-update.md`) does that behind these commands:
//!
//! - `rauc install`: writes the other slot and *arms* it: the slot is noted
//!   in `/run/ruddi/tryboot-pending`, which any restart clears.
//! - restart with `0 tryboot`: boots the armed slot once.
//! - `rauc status mark-good` on that boot: makes it the default (commit).
//! - `rauc status mark-active other`: arms the other slot without an install.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::exec;

/// Status calls run the backend, which may wait for its lock.
const SHORT: Duration = Duration::from_secs(60);
/// A large bundle over a slow line, written to a slow card.
const INSTALL: Duration = Duration::from_secs(2 * 3600);

#[derive(Debug, Clone)]
pub struct Rauc {
    program: PathBuf,
}

/// One root slot together with the boot slot that belongs to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Slot {
    /// `rootfs.0`
    pub name: String,
    /// `A`
    pub bootname: String,
    /// From the bundle that was written into it; `None` when the slot still
    /// holds what was on the card image.
    pub version: Option<String>,
    pub build: Option<String>,
    /// Every part was written completely and nobody marked the slot bad.
    pub bootable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub compatible: String,
    /// Boot name of the running slot.
    pub booted: String,
    /// Boot name of the slot that RAUC calls primary: the armed one, if an
    /// install or `mark-active` armed one, else the default.
    pub primary: Option<String>,
    pub slots: Vec<Slot>,
}

impl Status {
    pub fn current(&self) -> Option<&Slot> {
        self.slots.iter().find(|s| s.bootname == self.booted)
    }

    pub fn other(&self) -> Option<&Slot> {
        self.slots.iter().find(|s| s.bootname != self.booted)
    }

    /// The other slot is being overwritten: nothing in it can be trusted
    /// until RAUC has been asked again.
    pub fn forget_other(&mut self) {
        let booted = &self.booted;
        if let Some(o) = self.slots.iter_mut().find(|s| s.bootname != *booted) {
            o.version = None;
            o.build = None;
            o.bootable = false;
        }
    }

    /// The running slot is not the default one. `armed` tells whether a slot
    /// is armed for a trial: then `primary` is that slot and says nothing
    /// about the default.
    pub fn on_trial(&self, armed: bool) -> bool {
        !armed && self.primary.as_ref().is_some_and(|p| *p != self.booted)
    }
}

/// What `rauc info` tells about a bundle whose signature is valid.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BundleInfo {
    pub compatible: String,
    pub version: String,
    #[serde(default)]
    pub build: Option<String>,
}

#[derive(Deserialize)]
struct RawStatus {
    compatible: String,
    booted: Option<String>,
    boot_primary: Option<String>,
    slots: Vec<std::collections::BTreeMap<String, RawSlot>>,
}

#[derive(Deserialize)]
struct RawSlot {
    bootname: Option<String>,
    parent: Option<String>,
    boot_status: Option<String>,
    #[serde(default)]
    slot_status: RawSlotStatus,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawSlotStatus {
    bundle: RawBundle,
    /// `ok`, `pending` or `failed`; missing if RAUC never wrote the slot.
    status: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawBundle {
    version: Option<String>,
    build: Option<String>,
}

/// Parses `rauc status --detailed --output-format=json`.
pub fn parse_status(json: &str) -> Result<Status, String> {
    let raw: RawStatus =
        serde_json::from_str(json).map_err(|e| format!("unexpected rauc status: {e}"))?;
    let all: Vec<(&String, &RawSlot)> = raw.slots.iter().flatten().collect();
    let written = |s: &RawSlot| s.slot_status.status.as_deref().is_none_or(|v| v == "ok");
    let slots: Vec<Slot> = all
        .iter()
        .filter_map(|(name, s)| {
            let bootname = s.bootname.clone()?;
            let parts_ok = all
                .iter()
                .filter(|(_, p)| p.parent.as_deref() == Some(name))
                .all(|(_, p)| written(p));
            Some(Slot {
                name: (*name).clone(),
                bootname,
                version: s.slot_status.bundle.version.clone(),
                build: s.slot_status.bundle.build.clone(),
                bootable: written(s) && parts_ok && s.boot_status.as_deref() != Some("bad"),
            })
        })
        .collect();
    let booted = raw
        .booted
        .filter(|b| slots.iter().any(|s| s.bootname == *b))
        .ok_or("rauc does not know the running slot")?;
    let primary = raw
        .boot_primary
        .and_then(|p| slots.iter().find(|s| s.name == p))
        .map(|s| s.bootname.clone());
    Ok(Status {
        compatible: raw.compatible,
        booted,
        primary,
        slots,
    })
}

/// A line of `rauc install --progress`, like ` 40% Updating slots`.
pub fn parse_progress(line: &str) -> Option<(u8, &str)> {
    let (percent, message) = line.trim().split_once('%')?;
    let percent: u8 = percent.trim().parse().ok()?;
    (percent <= 100).then(|| (percent, message.trim()))
}

/// The reason in the output of a failed install.
pub fn install_error(out: &exec::Output) -> String {
    out.stdout
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("LastError: "))
        .map_or_else(
            || out.last_line(),
            |e| e.chars().filter(|c| !c.is_control()).take(300).collect(),
        )
}

impl Rauc {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    pub fn status(&self) -> io::Result<Status> {
        let args = ["status", "--detailed", "--output-format=json"];
        let out = exec::run(&self.program, &args, SHORT)?.ok("rauc status")?;
        parse_status(&out.stdout).map_err(io::Error::other)
    }

    /// Checks the signature of a local bundle and reads its manifest.
    pub fn info(&self, bundle: &str) -> io::Result<BundleInfo> {
        let args = ["info", "--output-format=json", bundle];
        let out = exec::run(&self.program, &args, SHORT)?.ok("rauc info")?;
        serde_json::from_str(&out.stdout)
            .map_err(|e| io::Error::other(format!("unexpected rauc info: {e}")))
    }

    /// Writes a bundle (a local path or an `https://` address) into the other
    /// slot and arms it. `hash` is the bundle's manifest hash from the signed
    /// update manifest; RAUC refuses any other bundle.
    pub fn install(
        &self,
        source: &str,
        hash: Option<&str>,
        mut progress: impl FnMut(u8, &str),
    ) -> Result<(), String> {
        let hash = hash.map(|h| format!("--require-manifest-hash={h}"));
        let mut args = vec!["install", "--progress"];
        args.extend(hash.as_deref());
        args.push(source);
        let out = exec::run_with_progress(&self.program, &args, INSTALL, |line| {
            if let Some((percent, message)) = parse_progress(line) {
                progress(percent, message);
            }
        })
        .map_err(|e| e.to_string())?;
        if out.success {
            Ok(())
        } else {
            Err(install_error(&out))
        }
    }

    fn mark(&self, state: &str, slot: &str) -> io::Result<()> {
        let what = format!("rauc status {state}");
        exec::run(&self.program, &["status", state, slot], SHORT)?
            .ok(&what)
            .map(|_| ())
    }

    /// Makes the running slot the default.
    pub fn mark_good(&self) -> io::Result<()> {
        self.mark("mark-good", "booted")
    }

    pub fn mark_bad(&self) -> io::Result<()> {
        self.mark("mark-bad", "booted")
    }

    /// Arms the other slot for a trial start.
    pub fn arm_other(&self) -> io::Result<()> {
        self.mark("mark-active", "other")
    }

    /// Takes the armed mark back.
    pub fn disarm(&self) -> io::Result<()> {
        self.mark("mark-active", "booted")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Real output of RAUC 1.15.2 (shortened) after a failed boot slot.
    fn sample(boot_status: &str, boot1: &str, primary: &str) -> String {
        format!(
            r#"{{"compatible":"ruddi-test","variant":"","booted":"A","boot_primary":{primary},"slots":[
            {{"rootfs.1":{{"class":"rootfs","device":"/dev/p6","type":"raw","bootname":"B","state":"inactive","parent":null,"mountpoint":null,"boot_status":"{boot_status}","slot_status":{{"bundle":{{"compatible":"ruddi-test","version":"0.6.0","build":"202612271901","hash":"34741d"}},"checksum":{{"sha256":"05","size":6000640}},"installed":{{"timestamp":"2026-12-27T19:24:35Z","count":1}},"status":"ok"}}}}}},
            {{"boot.0":{{"class":"boot","device":"/dev/p2","type":"vfat","bootname":null,"state":"active","parent":"rootfs.0","mountpoint":null,"boot_status":null,"slot_status":{{"bundle":{{"compatible":null}}}}}}}},
            {{"rootfs.0":{{"class":"rootfs","device":"/dev/p5","type":"raw","bootname":"A","state":"booted","parent":null,"mountpoint":null,"boot_status":"good","slot_status":{{"bundle":{{"compatible":null}}}}}}}},
            {{"boot.1":{{"class":"boot","device":"/dev/p3","type":"vfat","bootname":null,"state":"inactive","parent":"rootfs.1","mountpoint":null,"boot_status":null,"slot_status":{{"bundle":{{"compatible":"ruddi-test","version":"0.6.0"}},"status":"{boot1}"}}}}}}
            ],"artifact-repositories":[]}}"#
        )
    }

    #[test]
    fn reads_the_status() {
        let s = parse_status(&sample("good", "ok", "\"rootfs.0\"")).unwrap();
        assert_eq!(s.compatible, "ruddi-test");
        assert_eq!(s.booted, "A");
        assert_eq!(s.primary.as_deref(), Some("A"));
        assert_eq!(s.slots.len(), 2);
        assert_eq!(s.current().unwrap().version, None);
        let other = s.other().unwrap();
        assert_eq!(other.bootname, "B");
        assert_eq!(other.version.as_deref(), Some("0.6.0"));
        assert!(other.bootable);
        assert!(!s.on_trial(false));
    }

    #[test]
    fn a_half_written_or_bad_slot_is_not_bootable() {
        for (boot, part) in [("bad", "ok"), ("good", "failed"), ("good", "pending")] {
            let s = parse_status(&sample(boot, part, "\"rootfs.0\"")).unwrap();
            assert!(!s.other().unwrap().bootable, "{boot} {part}");
        }
    }

    #[test]
    fn an_armed_slot_is_not_a_trial() {
        let s = parse_status(&sample("good", "ok", "\"rootfs.1\"")).unwrap();
        assert!(!s.on_trial(true), "installed, not restarted yet");
        assert!(s.on_trial(false), "running the slot that is not default");
        let s = parse_status(&sample("good", "ok", "null")).unwrap();
        assert!(!s.on_trial(false));
    }

    #[test]
    fn refuses_nonsense() {
        assert!(parse_status("").is_err());
        assert!(
            parse_status(r#"{"compatible":"x","booted":null,"boot_primary":null,"slots":[]}"#)
                .is_err()
        );
    }

    #[test]
    fn progress_and_errors() {
        assert_eq!(
            parse_progress(" 40% Updating slots"),
            Some((40, "Updating slots"))
        );
        assert_eq!(
            parse_progress("100% Installing failed."),
            Some((100, "Installing failed."))
        );
        for bad in ["installing", "LastError: 5% x", "300% x", ""] {
            assert_eq!(parse_progress(bad), None, "{bad}");
        }
        let out = exec::Output {
            success: false,
            code: Some(1),
            stdout: "installing\n100% Installing failed.\nLastError: signature verification failed\nInstalling `x` failed\n".into(),
            stderr: String::new(),
        };
        assert_eq!(install_error(&out), "signature verification failed");
    }
}
