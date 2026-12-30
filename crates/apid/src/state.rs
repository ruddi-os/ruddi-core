//! Everything the request handlers share.

use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use ruddi_common::neigh::Neighbour;
use ruddi_common::querylog::Mac;
use ruddi_common::{fsutil, oui};

use crate::accounts::Accounts;
use crate::backend::{Dhcpd, Dnsd, Sysd};
use crate::config::ConfigCache;
use crate::history::History;
use crate::password::Passwords;
use crate::session::Sessions;
use crate::throttle::Throttle;
use crate::ui::Ui;

/// Where things are; tests point them elsewhere.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `/data/api`: accounts and the certificate.
    pub api_dir: PathBuf,
    pub history_file: PathBuf,
    pub ui_dir: PathBuf,
    pub sysd_socket: PathBuf,
    pub dnsd_socket: PathBuf,
    pub dhcpd_socket: PathBuf,
    pub os_release: PathBuf,
    /// `/usr/share/zoneinfo`.
    pub zoneinfo: PathBuf,
    /// Makers of network hardware, see [`ruddi_common::oui`].
    pub vendors: PathBuf,
    /// The kernel's table.
    pub neighbours: fn() -> std::io::Result<Vec<Neighbour>>,
}

/// The image this runs on, from `/etc/os-release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsInfo {
    pub version: String,
    /// `rpi1`, `rpi2`, `rpi3-5`, or `qemu-<cpu>` for an emulator image.
    pub build: String,
}

impl OsInfo {
    fn read(path: &std::path::Path) -> Self {
        let bytes = fsutil::read_limited(path, 64 * 1024).unwrap_or_default();
        Self::parse(&String::from_utf8_lossy(&bytes))
    }

    fn parse(text: &str) -> Self {
        let get = |key: &str| {
            text.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_owned())
                .filter(|v| !v.is_empty())
        };
        Self {
            version: get("IMAGE_VERSION")
                .or_else(|| get("VERSION_ID"))
                .unwrap_or_else(|| "unknown".into()),
            build: get("VARIANT_ID").unwrap_or_else(|| "unknown".into()),
        }
    }
}

pub struct App {
    pub accounts: Accounts,
    /// Held while the file for support is made.
    pub bundling: tokio::sync::Mutex<()>,
    pub config: ConfigCache,
    pub dhcpd: Dhcpd,
    pub dnsd: Dnsd,
    pub history: History,
    /// Blocking.
    pub neighbours: fn() -> std::io::Result<Vec<Neighbour>>,
    pub os: OsInfo,
    pub passwords: Passwords,
    pub sessions: Sessions,
    pub sysd: Sysd,
    /// Held while a server that may not be in the config is asked.
    pub testing: tokio::sync::Mutex<()>,
    pub throttle: Throttle,
    pub ui: Ui,
    /// One for each open live log.
    pub watchers: Arc<tokio::sync::Semaphore>,
    zoneinfo: PathBuf,
    zones: OnceLock<Vec<String>>,
    vendor_file: PathBuf,
    vendors: OnceLock<Option<oui::Table<File>>>,
}

impl App {
    /// The time zones in the image. Reads the card the first time.
    pub fn zones(&self) -> &[String] {
        self.zones
            .get_or_init(|| crate::api::time::zones_in(&self.zoneinfo))
    }

    /// Who made the devices with these MAC addresses. Blocking.
    pub fn vendors(&self, macs: Vec<Mac>) -> HashMap<Mac, String> {
        let table = self.vendors.get_or_init(|| {
            oui::Table::open(&self.vendor_file)
                .inspect_err(|e| tracing::warn!("no names of makers: {e}"))
                .ok()
        });
        let of = |mac: &Mac| table.as_ref()?.vendor(mac).ok()?;
        macs.into_iter()
            .filter_map(|mac| Some((mac, of(&mac)?)))
            .collect()
    }

    /// Opens everything. Nothing here fails for good: what is missing or
    /// broken is reported by the request that needs it.
    pub fn open(paths: &Paths, history_cache_kib: u32) -> std::io::Result<Self> {
        let sysd = Sysd::new(&paths.sysd_socket);
        let dnsd = Dnsd::new(&paths.dnsd_socket);
        let ui = Ui::load(&paths.ui_dir).unwrap_or_else(|e| {
            tracing::error!(dir = %paths.ui_dir.display(), "the web UI is missing: {e}");
            Ui::default()
        });
        Ok(Self {
            accounts: Accounts::open(&paths.api_dir),
            bundling: tokio::sync::Mutex::new(()),
            config: ConfigCache::new(sysd.clone()),
            dhcpd: Dhcpd::new(&paths.dhcpd_socket),
            history: History::new(&paths.history_file, history_cache_kib, dnsd.clone()),
            dnsd,
            neighbours: paths.neighbours,
            os: OsInfo::read(&paths.os_release),
            passwords: Passwords::start()?,
            sessions: Sessions::default(),
            sysd,
            testing: tokio::sync::Mutex::new(()),
            throttle: Throttle::default(),
            ui,
            watchers: Arc::new(tokio::sync::Semaphore::new(crate::api::live::MAX_WATCHERS)),
            zoneinfo: paths.zoneinfo.clone(),
            zones: OnceLock::new(),
            vendor_file: paths.vendors.clone(),
            vendors: OnceLock::new(),
        })
    }

    /// For the health check of an update: could the owner sign in?
    pub fn is_healthy(&self) -> Result<(), &'static str> {
        if self.accounts.read(|_| ()).is_err() {
            return Err("accounts");
        }
        if !self.ui.is_ready() {
            return Err("web UI files");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release() {
        let os = OsInfo::parse(
            "NAME=\"RuDDI OS\"\nVERSION_ID=\"2027.01.1\"\nVARIANT_ID=rpi1\nIMAGE_VERSION=\n",
        );
        assert_eq!(
            (os.version.as_str(), os.build.as_str()),
            ("2027.01.1", "rpi1")
        );
        assert_eq!(OsInfo::parse("").version, "unknown");
    }
}
