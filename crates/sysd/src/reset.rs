//! Factory reset (plan section 4.5): everything a person set or that the
//! device collected is erased, and the device starts as new.
//!
//! The erasing happens early in the next start (`ruddi-sysd provision`),
//! before any service has a file open in `/data`. A request only leaves a
//! marker, so a power cut in between or halfway changes nothing: the next
//! start does it again from the beginning.
//!
//! The network settings can be kept, so that a device without a screen or a
//! cable can still be reached. They wait in the marker itself.

use std::io;
use std::path::{Path, PathBuf};

use ruddi_common::config::{self, ConfigError, Store};
use ruddi_common::proto::Secret;
use ruddi_common::{fsutil, paths};
use serde::Deserialize;
use toml_edit::{DocumentMut, value};

use crate::network::{self, NetPaths, PskBackup};

/// In the state directory.
const MARKER: &str = "factory-reset";
/// Empty file on the boot selection partition that asks for a reset.
/// (Windows hides extensions, so the second name is easily made by mistake.)
pub const BOOTSEL_FLAGS: [&str; 2] = ["factory-reset", "factory-reset.txt"];

/// What stays in `/data`: the slots' state (it belongs to the installed
/// system, not to its settings) and ext4's own directory.
const KEEP: [&str; 2] = ["rauc", "lost+found"];
/// What stays in `/data/state`: the clock, and what the updater knows about
/// releases that did not work here.
const KEEP_STATE: [&str; 3] = [paths::LAST_TIME_FILE, crate::update::record::FILE, MARKER];

fn marker(data_dir: &Path) -> PathBuf {
    data_dir.join(paths::STATE_SUBDIR).join(MARKER)
}

/// Network settings that come back after the reset.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Kept {
    /// TOML with only the `[network]` table.
    network: String,
    wifi_passphrase: Option<Secret>,
}

impl Kept {
    /// The settings that were confirmed last: a change that still waits for
    /// that would be undone at the restart too.
    pub fn collect(doc: &DocumentMut, net: &NetPaths) -> io::Result<Self> {
        let (network, passphrase) = match network::read_rollback(net)? {
            None => (network::network_table(doc), network::read_passphrase(net)?),
            Some(point) => {
                let passphrase = match point.psk {
                    PskBackup::Unchanged => network::read_passphrase(net)?,
                    PskBackup::Absent => None,
                    PskBackup::Saved => network::read_passphrase(&NetPaths {
                        psk: net.psk_rollback.clone(),
                        ..net.clone()
                    })?,
                };
                (point.previous_network, passphrase)
            }
        };
        Ok(Self {
            network,
            wifi_passphrase: passphrase.map(Secret),
        })
    }

    fn to_text(&self) -> String {
        let mut doc = DocumentMut::new();
        doc.insert("network", value(self.network.as_str()));
        if let Some(p) = &self.wifi_passphrase {
            doc.insert("wifi_passphrase", value(p.expose()));
        }
        doc.to_string()
    }

    /// What the marker holds, if anything.
    pub fn read(data_dir: &Path) -> Option<Self> {
        let bytes = fsutil::read_limited(&marker(data_dir), config::MAX_CONFIG_BYTES).ok()?;
        if bytes.is_empty() {
            return None;
        }
        let kept = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|t| toml::from_str(t).ok());
        if kept.is_none() {
            tracing::error!("the network settings to keep are unreadable");
        }
        kept
    }

    /// Makes a new config with these settings in it.
    pub fn restore(&self, data_dir: &Path) -> Result<(), ConfigError> {
        let unreadable = |e: toml_edit::TomlError| ConfigError::Syntax(e.to_string());
        let network: DocumentMut = self.network.parse().map_err(unreadable)?;
        let dir = data_dir.join(paths::CONFIG_SUBDIR);
        crate::state::create_dir(&dir, 0o750)?;
        let store = Store::new(&dir);
        store.ensure_exists()?;
        let current = store.load().parsed;
        let mut doc = current.doc.clone();
        if let Some(table) = network.get("network") {
            doc.insert("network", table.clone());
        }
        store.apply(&current, &doc.to_string(), None)?;
        if let Some(p) = &self.wifi_passphrase {
            // Nothing of the runtime directory is used here.
            let net = NetPaths::new(data_dir, Path::new(""));
            network::write_passphrase(&net, p.expose())?;
        }
        Ok(())
    }
}

/// Asks for a reset at the next start.
pub fn request(data_dir: &Path, keep: Option<&Kept>) -> io::Result<()> {
    std::fs::create_dir_all(data_dir.join(paths::STATE_SUBDIR))?;
    let text = keep.map(Kept::to_text).unwrap_or_default();
    fsutil::write_atomic(&marker(data_dir), text.as_bytes(), 0o600)
}

pub fn requested(data_dir: &Path) -> bool {
    marker(data_dir).exists()
}

/// Takes a request back.
pub fn cancel(data_dir: &Path) -> io::Result<()> {
    remove(&marker(data_dir))?;
    fsutil::sync_dir(&data_dir.join(paths::STATE_SUBDIR))
}

fn remove(path: &Path) -> io::Result<()> {
    let result = match std::fs::symlink_metadata(path) {
        // Never follows a link: only the link itself goes.
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) => Err(e),
    };
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

fn clear(dir: &Path, keep: &[&str]) -> io::Result<()> {
    let mut first_error = None;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| keep.contains(&n))
        {
            continue;
        }
        if let Err(e) = remove(&entry.path()) {
            tracing::error!(path = %entry.path().display(), error = %e, "could not erase");
            first_error.get_or_insert(e);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Erases the settings and data, but for what the marker says to keep. The
/// marker goes last. An error means that something is still there; the marker
/// stays then.
pub fn erase(data_dir: &Path) -> io::Result<()> {
    let kept = Kept::read(data_dir);
    let state = data_dir.join(paths::STATE_SUBDIR);
    let mut keep = KEEP.to_vec();
    keep.push(paths::STATE_SUBDIR);
    let top = clear(data_dir, &keep);
    let inner = clear(&state, &KEEP_STATE);
    top.and(inner)?;
    if let Some(kept) = kept {
        match kept.restore(data_dir) {
            Ok(()) => tracing::info!("kept the network settings"),
            Err(e) => tracing::error!(error = %e, "could not keep the network settings"),
        }
    }
    rustix::fs::syncfs(std::fs::File::open(data_dir)?)?;
    cancel(data_dir)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn tree(dir: &Path) {
        for f in [
            "config/config.toml",
            "config/config.toml.prev",
            "secrets/wifi.psk",
            "api/accounts.json",
            "history/history.db",
            "ssh/authorized_keys",
            "lists/src/a.list",
            "rauc/central.raucs",
            "state/last-time",
            "state/update.json",
            "state/setup-done",
            "state/network-rollback.toml",
        ] {
            let p = dir.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "x").unwrap();
        }
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() && !p.is_symlink() {
                    todo.push(p);
                } else {
                    out.push(p.strip_prefix(dir).unwrap().to_str().unwrap().to_owned());
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn erases_all_but_the_system_state() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("precious"), "x").unwrap();
        let dir = tempfile::tempdir().unwrap();
        tree(dir.path());
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        assert!(!requested(dir.path()));
        request(dir.path(), None).unwrap();
        assert!(requested(dir.path()));
        erase(dir.path()).unwrap();
        assert_eq!(
            files(dir.path()),
            ["rauc/central.raucs", "state/last-time", "state/update.json"]
        );
        assert!(!requested(dir.path()));
        assert!(outside.path().join("precious").exists());
    }

    const WIFI: &str = "schema = 1\n[system]\nhostname = \"mine\"\n[network.wifi]\n\
        enabled = true\nssid = \"home\"\ncountry = \"FI\"\nsecurity = \"wpa2\"\n";

    #[test]
    fn the_network_can_be_kept() {
        let dir = tempfile::tempdir().unwrap();
        tree(dir.path());
        let net = NetPaths::new(dir.path(), Path::new("/none"));
        std::fs::remove_file(&net.rollback).unwrap();
        network::write_passphrase(&net, "correct horse").unwrap();
        let doc: DocumentMut = WIFI.parse().unwrap();
        let kept = Kept::collect(&doc, &net).unwrap();
        request(dir.path(), Some(&kept)).unwrap();
        // A power cut halfway: the next start begins again.
        kept.restore(dir.path()).unwrap();
        erase(dir.path()).unwrap();
        let config = Store::new(&dir.path().join("config")).load();
        assert_eq!(config.source, config::Source::Current);
        let c = config.parsed.config;
        assert_eq!(c.network.wifi.ssid.as_deref(), Some("home"));
        assert_eq!(c.system.hostname, "ruddi");
        assert_eq!(
            network::read_passphrase(&net).unwrap().as_deref(),
            Some("correct horse")
        );
        let left = files(dir.path());
        assert!(!left.iter().any(|f| f.starts_with("api/")), "{left:?}");
        assert!(!requested(dir.path()));
    }

    #[test]
    fn a_change_that_was_not_confirmed_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let net = NetPaths::new(dir.path(), Path::new("/none"));
        network::write_passphrase(&net, "the old one").unwrap();
        let old: DocumentMut = WIFI.parse().unwrap();
        network::begin_change(&net, &old, true, "boot", u64::MAX).unwrap();
        network::write_passphrase(&net, "a new typo").unwrap();
        let new: DocumentMut = WIFI.replace("home", "hoem").parse().unwrap();
        let kept = Kept::collect(&new, &net).unwrap();
        assert!(kept.network.contains("\"home\""), "{}", kept.network);
        assert_eq!(kept.wifi_passphrase.unwrap().expose(), "the old one");
    }

    #[test]
    fn a_damaged_marker_still_erases() {
        let dir = tempfile::tempdir().unwrap();
        tree(dir.path());
        std::fs::write(marker(dir.path()), "network = 1").unwrap();
        erase(dir.path()).unwrap();
        assert!(!dir.path().join("config").exists());
        assert!(!requested(dir.path()));
    }

    #[test]
    fn request_can_be_taken_back() {
        let dir = tempfile::tempdir().unwrap();
        request(dir.path(), None).unwrap();
        cancel(dir.path()).unwrap();
        assert!(!requested(dir.path()));
    }
}
