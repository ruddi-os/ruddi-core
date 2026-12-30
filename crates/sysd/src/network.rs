//! Network settings: systemd-networkd files, the Wi-Fi client config, SSH
//! keys, and the confirm-or-undo window for network changes.
//!
//! Files sysd writes (all derived from `config.toml`, rewritten only when
//! their content changes, so a normal boot costs no flash writes):
//!
//! - `/run/systemd/network/10-ruddi-{wired,wireless}.network`. They sort
//!   before the image's `20-wired.network` / `30-wireless.network`, which stay
//!   as the DHCP fallback when `/data` is unusable.
//! - `/data/network/wpa_supplicant-wlan0.conf` (0600), read by
//!   `ruddi-wifi.service`. Removed when Wi-Fi is off.
//! - `/data/ssh/authorized_keys` (0600) and the empty files `/data/ssh/enabled`
//!   and `/data/ssh/password` (administrators may use their password), read by
//!   `ruddi-ssh.service`.
//!
//! A change of the network settings (or the Wi-Fi passphrase) opens an undo
//! window: the previous `[network]` table is saved in
//! `/data/state/network-rollback.toml` before the new settings are stored.
//! If `ConfirmNetwork` does not arrive within `network.confirm_secs`, or the
//! device restarts first, the previous table is put back. A wrong static
//! address or Wi-Fi password therefore cannot make the device unreachable
//! for good.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ruddi_common::config::{
    AddressMode, Addressing, Config, ConfigError, Loaded, Source, Store, WifiConfig, WifiSecurity,
};
use ruddi_common::{fsutil, paths};
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

pub const WIRED_FILE: &str = "10-ruddi-wired.network";
pub const WIRELESS_FILE: &str = "10-ruddi-wireless.network";
pub const WIFI_UNIT: &str = "ruddi-wifi.service";
pub const SSH_UNIT: &str = "ruddi-ssh.service";
/// The Wi-Fi interface `ruddi-wifi.service` is bound to.
pub const WLAN: &str = "wlan0";

/// Largest secret or generated file sysd reads back.
const MAX_SMALL_FILE: u64 = 64 * 1024;

/// Where the network files live.
#[derive(Debug, Clone)]
pub struct NetPaths {
    pub networkd_dir: PathBuf,
    pub wpa_conf: PathBuf,
    pub secrets_dir: PathBuf,
    pub psk: PathBuf,
    pub psk_rollback: PathBuf,
    pub rollback: PathBuf,
    pub reverted: PathBuf,
    pub ssh_dir: PathBuf,
}

impl NetPaths {
    pub fn new(data_dir: &Path, networkd_dir: &Path) -> Self {
        let secrets = data_dir.join("secrets");
        let state = data_dir.join(ruddi_common::paths::STATE_SUBDIR);
        Self {
            networkd_dir: networkd_dir.to_path_buf(),
            wpa_conf: data_dir.join("network").join("wpa_supplicant-wlan0.conf"),
            psk: secrets.join("wifi.psk"),
            psk_rollback: secrets.join("wifi.psk.rollback"),
            secrets_dir: secrets,
            rollback: state.join("network-rollback.toml"),
            reverted: state.join("network-reverted"),
            ssh_dir: data_dir.join(paths::SSH_SUBDIR),
        }
    }

    pub fn authorized_keys(&self) -> PathBuf {
        self.ssh_dir.join("authorized_keys")
    }

    pub fn ssh_enabled(&self) -> PathBuf {
        self.ssh_dir.join(paths::SSH_ENABLED_FILE)
    }
    pub fn ssh_password(&self) -> PathBuf {
        self.ssh_dir.join(paths::SSH_PASSWORD_FILE)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Wired,
    Wireless,
}

const HEADER: &str = "# Written by ruddi-sysd from /data/config/config.toml. Do not edit:\n\
                      # change the settings in the web UI or with `ruddictl config apply`.\n";

/// Puts a network into the image's firewall as part of the home network
/// (sets `onlink4` and `onlink6`, `docs/os-contract.md`). That matters for
/// public addresses; private ones are always in. Without a firewall
/// systemd-networkd carries on.
const FIREWALL_V4: &str = "NFTSet=prefix:inet:ruddi:onlink4\n";
const FIREWALL_V6: &str = "NFTSet=prefix:inet:ruddi:onlink6\n";

/// A systemd-networkd `.network` file for one kind of link.
pub fn render_link(link: Link, a: &Addressing) -> String {
    let mut s = String::from(HEADER);
    s.push_str("[Match]\n");
    match link {
        Link::Wired => s.push_str("Type=ether\nKind=!*\n"),
        Link::Wireless => s.push_str("Type=wlan\n"),
    }
    s.push_str("\n[Network]\n");
    match (a.mode, a.address.as_deref(), a.gateway) {
        (AddressMode::Static, Some(_), gateway) => {
            if let Some(gw) = gateway {
                s.push_str(&format!("Gateway={gw}\n"));
            }
        }
        _ => s.push_str("DHCP=ipv4\n"),
    }
    let ra = if a.ipv6_slaac { "yes" } else { "no" };
    s.push_str(&format!("IPv6AcceptRA={ra}\n"));
    // The device answers as <hostname>.local, and resolves everything else
    // through its own DNS engine, never the router's.
    s.push_str("MulticastDNS=yes\nLLMNR=no\n");
    if let (AddressMode::Static, Some(addr)) = (a.mode, a.address.as_deref()) {
        s.push_str(&format!("\n[Address]\nAddress={addr}\n{FIREWALL_V4}"));
    }
    if a.mode == AddressMode::Dhcp {
        // ClientIdentifier=mac: routers reserve addresses by MAC address.
        // UseHostname=no: the hostname is RuDDI's own setting; a router must
        // not rename the device behind sysd's back.
        s.push_str("\n[DHCPv4]\nClientIdentifier=mac\nUseDNS=no\nUseDomains=no\nUseHostname=no\n");
        s.push_str(FIREWALL_V4);
    }
    if a.ipv6_slaac {
        s.push_str("\n[IPv6AcceptRA]\nUseDNS=no\nUseDomains=no\n");
        s.push_str(FIREWALL_V6);
        s.push_str("\n[DHCPv6]\nUseDNS=no\nUseDomains=no\n");
    }
    s
}

/// The SSID in the unquoted hex form wpa_supplicant accepts, so any bytes
/// (quotes, spaces, UTF-8) are safe.
pub fn ssid_hex(ssid: &str) -> String {
    ssid.bytes().map(|b| format!("{b:02x}")).collect()
}

/// The wpa_supplicant config, or `None` if Wi-Fi is off or incomplete.
pub fn render_wpa(w: &WifiConfig, passphrase: Option<&str>) -> Option<String> {
    if !w.enabled {
        return None;
    }
    let country = w.country.as_deref()?;
    let ssid = w.ssid.as_deref()?;
    let mut s = String::from(HEADER);
    s.push_str("ctrl_interface=/run/wpa_supplicant\nupdate_config=0\n");
    s.push_str(&format!(
        "country={country}\n\nnetwork={{\n\tssid={}\n",
        ssid_hex(ssid)
    ));
    if w.hidden {
        s.push_str("\tscan_ssid=1\n");
    }
    let (key_mgmt, pmf) = match w.security {
        WifiSecurity::Open => ("NONE", None),
        WifiSecurity::Wpa2 => ("WPA-PSK", None),
        WifiSecurity::Wpa2Wpa3 => ("WPA-PSK SAE", Some(1)),
        WifiSecurity::Wpa3 => ("SAE", Some(2)),
    };
    s.push_str(&format!("\tkey_mgmt={key_mgmt}\n"));
    if w.security.needs_passphrase() {
        let p = passphrase?;
        // Checked by config::check_wifi_passphrase: printable ASCII (a
        // quoted string; wpa_supplicant ends it at the last quote, so quotes
        // and '#' inside are fine) or 64 hex digits (the raw key).
        if p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()) {
            s.push_str(&format!("\tpsk={p}\n"));
        } else {
            s.push_str(&format!("\tpsk=\"{p}\"\n"));
        }
    }
    if let Some(level) = pmf {
        s.push_str(&format!("\tieee80211w={level}\n"));
    }
    s.push_str("}\n");
    Some(s)
}

/// Reads the stored Wi-Fi passphrase, if any.
pub fn read_passphrase(p: &NetPaths) -> io::Result<Option<String>> {
    match fsutil::read_limited(&p.psk, MAX_SMALL_FILE) {
        Ok(bytes) => Ok(String::from_utf8(bytes)
            .ok()
            .map(|s| s.trim_end_matches('\n').to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn write_passphrase(p: &NetPaths, passphrase: &str) -> io::Result<()> {
    create_dir(&p.secrets_dir, 0o700)?;
    fsutil::write_atomic(&p.psk, passphrase.as_bytes(), 0o600)
}

/// Which groups of files changed on disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Changes {
    pub networkd: bool,
    pub wifi: bool,
    pub ssh: bool,
    /// Passwords were turned on or off for SSH; the server only looks at
    /// its start.
    pub ssh_password: bool,
}

/// Makes the files on disk match the config. Each file is written only if
/// its content differs. A failure in one group is logged and does not stop
/// the others (for example `/run/systemd/network` missing in a sandbox).
pub fn write_files(cfg: &Config, p: &NetPaths) -> Changes {
    let log = |what: &str, r: io::Result<bool>| {
        r.unwrap_or_else(|e| {
            tracing::error!(error = %e, "could not write the {what} settings");
            false
        })
    };
    Changes {
        networkd: log("network", write_networkd(cfg, p)),
        wifi: log("Wi-Fi", write_wifi(cfg, p)),
        ssh_password: log("SSH password", write_ssh_password(cfg, p)),
        ssh: log("SSH", write_ssh(cfg, p)),
    }
}

fn write_networkd(cfg: &Config, p: &NetPaths) -> io::Result<bool> {
    create_dir(&p.networkd_dir, 0o755)?;
    let mut changed = false;
    for (link, name, a) in [
        (Link::Wired, WIRED_FILE, &cfg.network.ethernet),
        (Link::Wireless, WIRELESS_FILE, &cfg.network.wifi.ip),
    ] {
        changed |= write_if_changed(&p.networkd_dir.join(name), &render_link(link, a), 0o644)?;
    }
    Ok(changed)
}

fn write_wifi(cfg: &Config, p: &NetPaths) -> io::Result<bool> {
    let passphrase = read_passphrase(p)?;
    match render_wpa(&cfg.network.wifi, passphrase.as_deref()) {
        Some(text) => {
            if let Some(dir) = p.wpa_conf.parent() {
                create_dir(dir, 0o700)?;
            }
            write_if_changed(&p.wpa_conf, &text, 0o600)
        }
        None => {
            if cfg.network.wifi.enabled {
                tracing::warn!("Wi-Fi is enabled but its passphrase is missing; Wi-Fi stays off");
            }
            remove_if_present(&p.wpa_conf)
        }
    }
}

fn write_ssh(cfg: &Config, p: &NetPaths) -> io::Result<bool> {
    create_dir(&p.ssh_dir, 0o700)?;
    let keys: Vec<String> = cfg
        .ssh
        .authorized_keys
        .iter()
        .filter_map(|k| ruddi_common::sshkey::parse(k).ok())
        .map(|k| k.to_line() + "\n")
        .collect();
    let mut changed = if keys.is_empty() {
        remove_if_present(&p.authorized_keys())?
    } else {
        write_if_changed(&p.authorized_keys(), &keys.concat(), 0o600)?
    };
    let on = (cfg.ssh.enabled && !keys.is_empty()) || cfg.ssh.password_login;
    changed |= write_flag(&p.ssh_enabled(), on)?;
    Ok(changed)
}

fn write_ssh_password(cfg: &Config, p: &NetPaths) -> io::Result<bool> {
    create_dir(&p.ssh_dir, 0o700)?;
    write_flag(&p.ssh_password(), cfg.ssh.password_login)
}

/// An empty file that is there or not.
fn write_flag(path: &Path, on: bool) -> io::Result<bool> {
    if on {
        write_if_changed(path, "", 0o600)
    } else {
        remove_if_present(path)
    }
}

/// Tells the services about changed files. Never fails: problems are
/// logged, the files are already in place for the next boot.
pub fn activate(ch: Changes, cfg: &Config, actions: &Actions, wlan_present: bool) {
    if ch.networkd {
        actions.run(&["/usr/bin/networkctl", "reload"]);
    }
    if ch.wifi {
        if cfg.network.wifi.enabled && wlan_present {
            actions.run(&["/usr/bin/systemctl", "--no-block", "restart", WIFI_UNIT]);
        } else if !cfg.network.wifi.enabled {
            actions.run(&["/usr/bin/systemctl", "--no-block", "stop", WIFI_UNIT]);
        }
    }
    if ch.ssh || ch.ssh_password {
        // `start` is a no-op when it already runs, so adding a key does not
        // cut the admin's open session.
        let verb = match cfg.ssh.is_on() {
            false => "stop",
            true if ch.ssh_password => "restart",
            true => "start",
        };
        actions.run(&["/usr/bin/systemctl", "--no-block", verb, SSH_UNIT]);
    }
}

/// How sysd changes the running system. Tests record instead.
#[derive(Debug, Clone)]
pub enum Actions {
    /// Run the commands and set the host name.
    System,
    /// Only record what would be done.
    Record(Arc<Mutex<Vec<String>>>),
    /// Only log what would be done (development machines).
    LogOnly,
}

/// Longest a helper command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

impl Actions {
    pub fn recorder() -> (Self, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (Actions::Record(log.clone()), log)
    }

    fn record(log: &Mutex<Vec<String>>, line: String) {
        log.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }

    /// Runs a helper with a clean environment and a time limit.
    pub fn run(&self, argv: &[&str]) {
        let Some((program, args)) = argv.split_first() else {
            return;
        };
        match self {
            Actions::Record(log) => Self::record(log, argv.join(" ")),
            Actions::LogOnly => tracing::info!(command = argv.join(" "), "would run"),
            Actions::System => {
                if let Err(e) = run_with_timeout(program, args) {
                    tracing::warn!(command = argv.join(" "), error = %e, "command failed");
                }
            }
        }
    }

    /// Sets the kernel host name (used for DHCP and `<name>.local`).
    pub fn set_hostname(&self, name: &str) {
        match self {
            Actions::Record(log) => Self::record(log, format!("hostname {name}")),
            Actions::LogOnly => tracing::info!(hostname = name, "would set the host name"),
            Actions::System => {
                let current = rustix::system::uname();
                if current.nodename().to_bytes() == name.as_bytes() {
                    return;
                }
                match rustix::system::sethostname(name.as_bytes()) {
                    Ok(()) => tracing::info!(hostname = name, "host name set"),
                    Err(e) => tracing::warn!(error = %e, "could not set the host name"),
                }
            }
        }
    }
}

fn run_with_timeout(program: &str, args: &[&str]) -> io::Result<()> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let started = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("exited with {status}")))
            };
        }
        if started.elapsed() > COMMAND_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What happens to the Wi-Fi passphrase if the change is undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PskBackup {
    /// The passphrase was not changed.
    Unchanged,
    /// There was none before: remove it.
    Absent,
    /// The old one is in `wifi.psk.rollback`: move it back.
    Saved,
}

/// The state to return to if a network change is not confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPoint {
    /// Undo at the next start if the device rebooted meanwhile.
    pub boot_id: String,
    /// Unix time after which the change is undone.
    pub deadline_unix: u64,
    /// TOML with only the previous `[network]` table (empty if there was none).
    pub previous_network: String,
    pub psk: PskBackup,
}

pub fn read_rollback(p: &NetPaths) -> io::Result<Option<RollbackPoint>> {
    let bytes = match fsutil::read_limited(&p.rollback, MAX_SMALL_FILE) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "rollback file is not UTF-8"))?;
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message().to_owned()))
}

fn write_rollback(p: &NetPaths, point: &RollbackPoint) -> io::Result<()> {
    let mut doc = DocumentMut::new();
    let deadline = i64::try_from(point.deadline_unix).unwrap_or(i64::MAX);
    let psk = match point.psk {
        PskBackup::Unchanged => "unchanged",
        PskBackup::Absent => "absent",
        PskBackup::Saved => "saved",
    };
    doc.insert("boot_id", toml_edit::value(point.boot_id.as_str()));
    doc.insert("deadline_unix", toml_edit::value(deadline));
    doc.insert(
        "previous_network",
        toml_edit::value(point.previous_network.as_str()),
    );
    doc.insert("psk", toml_edit::value(psk));
    let text = format!(
        "# ruddi-sysd: network settings to restore if the last change is not confirmed.\n{doc}"
    );
    if let Some(dir) = p.rollback.parent() {
        create_dir(dir, 0o755)?;
    }
    fsutil::write_atomic(&p.rollback, text.as_bytes(), 0o600)
}

/// The `[network]` table of a config document as its own TOML text.
pub fn network_table(doc: &DocumentMut) -> String {
    let mut only = DocumentMut::new();
    if let Some(item) = doc.get("network") {
        only.insert("network", item.clone());
    }
    only.to_string()
}

/// Records the state to go back to, before a network change is stored.
/// While a change is already waiting, the oldest state is kept (it is the
/// one known to work) and only the deadline moves.
pub fn begin_change(
    p: &NetPaths,
    current: &DocumentMut,
    psk_changes: bool,
    boot_id: &str,
    deadline_unix: u64,
) -> io::Result<()> {
    let mut point = match read_rollback(p) {
        Ok(Some(existing)) => existing,
        Ok(None) | Err(_) => RollbackPoint {
            boot_id: boot_id.to_owned(),
            deadline_unix,
            previous_network: network_table(current),
            psk: PskBackup::Unchanged,
        },
    };
    if psk_changes && point.psk == PskBackup::Unchanged {
        point.psk = match fsutil::read_limited(&p.psk, MAX_SMALL_FILE) {
            Ok(old) => {
                create_dir(&p.secrets_dir, 0o700)?;
                fsutil::write_atomic(&p.psk_rollback, &old, 0o600)?;
                PskBackup::Saved
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => PskBackup::Absent,
            Err(e) => return Err(e),
        };
    }
    point.boot_id = boot_id.to_owned();
    point.deadline_unix = deadline_unix;
    write_rollback(p, &point)
}

/// Accepts the waiting change. Returns whether one was waiting.
pub fn confirm(p: &NetPaths) -> io::Result<bool> {
    let pending = p.rollback.exists();
    remove_if_present(&p.psk_rollback)?;
    remove_if_present(&p.rollback)?;
    remove_if_present(&p.reverted)?;
    Ok(pending)
}

/// `current` with its `[network]` table replaced by the saved one.
pub fn reverted_text(current: &DocumentMut, point: &RollbackPoint) -> io::Result<String> {
    let previous: DocumentMut =
        point
            .previous_network
            .parse()
            .map_err(|e: toml_edit::TomlError| {
                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
            })?;
    let mut doc = current.clone();
    match previous.get("network") {
        Some(item) => {
            doc.insert("network", item.clone());
        }
        None => {
            doc.remove("network");
        }
    }
    Ok(doc.to_string())
}

/// After the previous config is stored again: puts the old passphrase back,
/// drops the rollback point and remembers when this happened.
pub fn finish_revert(p: &NetPaths, point: &RollbackPoint, now: u64) -> io::Result<()> {
    match point.psk {
        PskBackup::Unchanged => {}
        PskBackup::Absent => {
            remove_if_present(&p.psk)?;
        }
        PskBackup::Saved => {
            std::fs::rename(&p.psk_rollback, &p.psk)?;
            fsutil::sync_dir(&p.secrets_dir)?;
        }
    }
    fsutil::write_atomic(&p.reverted, now.to_string().as_bytes(), 0o644)?;
    remove_if_present(&p.rollback)?;
    Ok(())
}

/// Puts the saved `[network]` table back as a new config generation, then
/// restores the passphrase and drops the rollback point.
pub fn revert_config(
    store: &Store,
    current: &mut Loaded,
    p: &NetPaths,
    point: &RollbackPoint,
    now: u64,
) -> Result<u64, ConfigError> {
    let text = reverted_text(&current.parsed.doc, point)?;
    let next = store.apply(&current.parsed, &text, None)?;
    let generation = next.config.generation;
    *current = Loaded {
        parsed: next,
        source: Source::Current,
        problems: Vec::new(),
    };
    finish_revert(p, point, now)?;
    Ok(generation)
}

/// When the last unconfirmed change was undone, if that is still news.
pub fn reverted_at(p: &NetPaths) -> Option<u64> {
    let text = std::fs::read_to_string(&p.reverted).ok()?;
    text.trim().parse().ok()
}

fn write_if_changed(path: &Path, content: &str, mode: u32) -> io::Result<bool> {
    match fsutil::read_limited(path, MAX_SMALL_FILE) {
        Ok(old) if old == content.as_bytes() => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {}
        Err(e) => return Err(e),
    }
    fsutil::write_atomic(path, content.as_bytes(), mode)?;
    Ok(true)
}

fn remove_if_present(path: &Path) -> io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            if let Some(dir) = path.parent() {
                fsutil::sync_dir(dir)?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn create_dir(dir: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ruddi_common::config;

    fn cfg(text: &str) -> Config {
        config::parse(text).unwrap().config
    }

    #[test]
    fn dhcp_and_static_files() {
        let dhcp = render_link(Link::Wired, &Addressing::default());
        assert!(dhcp.contains("Type=ether\nKind=!*\n"));
        assert!(dhcp.contains("DHCP=ipv4\n"));
        assert!(dhcp.contains("ClientIdentifier=mac\n"));
        assert!(dhcp.contains("UseHostname=no\n"));
        assert!(dhcp.contains("IPv6AcceptRA=yes\n"));
        assert!(!dhcp.contains("Address="));
        assert_eq!(dhcp.matches("NFTSet=prefix:inet:ruddi:onlink4").count(), 1);
        assert_eq!(dhcp.matches("NFTSet=prefix:inet:ruddi:onlink6").count(), 1);

        let c = cfg(
            "[network.wifi]\nmode = \"static\"\naddress = \"10.1.2.3/16\"\ngateway = \"10.1.0.1\"\nipv6_slaac = false\n",
        );
        let st = render_link(Link::Wireless, &c.network.wifi.ip);
        assert!(st.contains("Type=wlan\n"));
        assert!(st.contains("[Network]\nGateway=10.1.0.1\n"));
        assert!(
            st.contains("\n[Address]\nAddress=10.1.2.3/16\nNFTSet=prefix:inet:ruddi:onlink4\n")
        );
        assert!(st.contains("IPv6AcceptRA=no\n"));
        assert!(!st.contains("DHCP"));
        assert!(!st.contains("[IPv6AcceptRA]"));
    }

    #[test]
    fn wpa_config() {
        let c = cfg(
            "[network.wifi]\nenabled = true\ncountry = \"FI\"\nssid = \"Koti \\\"5G\\\"\"\nhidden = true\nsecurity = \"wpa2-wpa3\"\n",
        );
        let w = &c.network.wifi;
        assert_eq!(render_wpa(w, None), None, "no passphrase, no config");
        let text = render_wpa(w, Some("pa\"ss # word")).unwrap();
        assert!(text.contains("country=FI\n"));
        assert!(text.contains(&format!("\tssid={}\n", ssid_hex("Koti \"5G\""))));
        assert!(text.contains("\tscan_ssid=1\n"));
        assert!(text.contains("\tkey_mgmt=WPA-PSK SAE\n"));
        assert!(text.contains("\tpsk=\"pa\"ss # word\"\n"));
        assert!(text.contains("\tieee80211w=1\n"));
        assert_eq!(ssid_hex("Ab"), "4162");

        let open = cfg(
            "[network.wifi]\nenabled = true\ncountry = \"SE\"\nssid = \"cafe\"\nsecurity = \"open\"\n",
        );
        let text = render_wpa(&open.network.wifi, None).unwrap();
        assert!(text.contains("key_mgmt=NONE"));
        assert!(!text.contains("psk"));

        let hex = "0123456789abcdef".repeat(4);
        let wpa2 = cfg("[network.wifi]\nenabled = true\ncountry = \"SE\"\nssid = \"x\"\n");
        let text = render_wpa(&wpa2.network.wifi, Some(&hex)).unwrap();
        assert!(text.contains(&format!("\tpsk={hex}\n")));
        assert!(!text.contains("ieee80211w"));
        assert_eq!(
            render_wpa(&Config::default().network.wifi, Some("whatever1")),
            None
        );
    }

    #[test]
    fn files_follow_the_config_and_are_written_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = NetPaths::new(&dir.path().join("data"), &dir.path().join("run/network"));
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMicGC8sTPRMVnun5QFZFwypxx+EkZ6X84hVGndU1Fqc  me";
        let on = cfg(&format!(
            "[network.wifi]\nenabled = true\ncountry = \"FI\"\nssid = \"n\"\n[ssh]\nenabled = true\nauthorized_keys = [\"{key}\"]\n"
        ));
        write_passphrase(&p, "secret-pass").unwrap();
        let ch = write_files(&on, &p);
        assert_eq!(
            ch,
            Changes {
                networkd: true,
                wifi: true,
                ssh: true,
                ssh_password: false
            }
        );
        assert_eq!(
            write_files(&on, &p),
            Changes::default(),
            "second run writes nothing"
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&p.wpa_conf).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(p.authorized_keys()).unwrap(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMicGC8sTPRMVnun5QFZFwypxx+EkZ6X84hVGndU1Fqc me\n"
        );
        assert!(p.ssh_enabled().exists());

        let off = Config::default();
        let ch = write_files(&off, &p);
        assert_eq!(
            ch,
            Changes {
                networkd: false,
                wifi: true,
                ssh: true,
                ssh_password: false
            }
        );
        assert!(!p.wpa_conf.exists());
        assert!(!p.ssh_enabled().exists());
        assert!(!p.authorized_keys().exists());

        let (actions, log) = Actions::recorder();
        activate(ch, &off, &actions, true);
        assert_eq!(
            *log.lock().unwrap(),
            [
                "/usr/bin/systemctl --no-block stop ruddi-wifi.service",
                "/usr/bin/systemctl --no-block stop ruddi-ssh.service",
            ]
        );
    }

    #[test]
    fn ssh_runs_with_keys_or_passwords() {
        const KEY: &str = "authorized_keys = [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMicGC8sTPRMVnun5QFZFwypxx+EkZ6X84hVGndU1Fqc me\"]\n";
        let dir = tempfile::tempdir().unwrap();
        let p = NetPaths::new(&dir.path().join("data"), &dir.path().join("run/network"));
        write_files(&Config::default(), &p);
        let step = |ssh: &str| {
            let c = cfg(&format!("[ssh]\n{ssh}"));
            let ch = write_files(&c, &p);
            let (actions, log) = Actions::recorder();
            activate(ch, &c, &actions, true);
            let done = log.lock().unwrap().join(" ");
            let verb = done
                .strip_prefix("/usr/bin/systemctl --no-block ")
                .and_then(|d| d.strip_suffix(" ruddi-ssh.service"))
                .unwrap_or(&done)
                .to_owned();
            (verb, p.ssh_enabled().exists(), p.ssh_password().exists())
        };
        let is = |verb: &str, on, password| (verb.to_owned(), on, password);
        assert_eq!(step("password_login = true\n"), is("restart", true, true));
        // A key more does not end anybody's session.
        let both = format!("password_login = true\nenabled = true\n{KEY}");
        assert_eq!(step(&both), is("start", true, true));
        assert_eq!(step(&both), is("", true, true));
        let keys = format!("enabled = true\n{KEY}");
        assert_eq!(step(&keys), is("restart", true, false));
        assert_eq!(step(KEY), is("stop", false, false));
        assert_eq!(step("password_login = true\n"), is("restart", true, true));
        assert_eq!(step(""), is("stop", false, false));
    }

    #[test]
    fn rollback_keeps_the_oldest_state_and_the_old_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let p = NetPaths::new(dir.path(), &dir.path().join("networkd"));
        let v1: DocumentMut = "[system]\nhostname = \"a\"\n\n[network.ethernet]\nmode = \"dhcp\"\n"
            .parse()
            .unwrap();
        write_passphrase(&p, "first-pass").unwrap();
        begin_change(&p, &v1, true, "boot1", 100).unwrap();
        write_passphrase(&p, "second-pass").unwrap();

        // A second change while waiting keeps the v1 table and first passphrase.
        let v2: DocumentMut = "[system]\nhostname = \"b\"\n\n[network.ethernet]\nmode = \"static\"\naddress = \"10.0.0.2/24\"\ngateway = \"10.0.0.1\"\n"
            .parse()
            .unwrap();
        begin_change(&p, &v2, true, "boot1", 200).unwrap();
        write_passphrase(&p, "third-pass").unwrap();
        let point = read_rollback(&p).unwrap().unwrap();
        assert_eq!(point.deadline_unix, 200);
        assert_eq!(point.psk, PskBackup::Saved);

        let text = reverted_text(&v2, &point).unwrap();
        let back = config::parse(&text).unwrap().config;
        assert_eq!(back.system.hostname, "b", "only [network] goes back");
        assert_eq!(back.network.ethernet.mode, AddressMode::Dhcp);

        finish_revert(&p, &point, 300).unwrap();
        assert_eq!(read_passphrase(&p).unwrap().as_deref(), Some("first-pass"));
        assert_eq!(read_rollback(&p).unwrap(), None);
        assert_eq!(reverted_at(&p), Some(300));
        assert!(!confirm(&p).unwrap(), "nothing pending any more");
        assert_eq!(reverted_at(&p), None);
    }

    #[test]
    fn rollback_without_a_network_table_removes_it() {
        let dir = tempfile::tempdir().unwrap();
        let p = NetPaths::new(dir.path(), &dir.path().join("networkd"));
        let empty: DocumentMut = "schema = 1\n".parse().unwrap();
        begin_change(&p, &empty, true, "b", 1).unwrap();
        write_passphrase(&p, "new-pass-1").unwrap();
        let point = read_rollback(&p).unwrap().unwrap();
        assert_eq!(point.psk, PskBackup::Absent);
        let changed: DocumentMut = "schema = 1\n[network.wifi]\nenabled = false\n"
            .parse()
            .unwrap();
        let text = reverted_text(&changed, &point).unwrap();
        assert!(!text.contains("network"), "{text}");
        finish_revert(&p, &point, 2).unwrap();
        assert_eq!(read_passphrase(&p).unwrap(), None);
    }
}
