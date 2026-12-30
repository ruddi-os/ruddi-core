//! Shared daemon state: config, latest readings and diagnostics.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ruddi_common::config::{self, ConfigError, Problem, Store};
use ruddi_common::diag::{DiagId, Diagnostic};
use ruddi_common::dnsconfig::Prefix;
use ruddi_common::paths;
use ruddi_common::proto::{
    ClockState, ConfigReply, DiagnosticsReport, NetworkPending, NtpState, PROTOCOL_VERSION,
    Readings, Secret, StatusReport, TimeReport,
};
use ruddi_common::sysreq::UpdateStatusReport;
use ruddi_common::updateconfig::UpdateConfig;
use ruddi_common::{VERSION, build_epoch, unix_now};

use crate::bootsel::Bootsel;
use crate::collect::{self, SysRoot};
use crate::engine::{Context, Engine};
use crate::indicator::{self, Signal};
use crate::network::{self, Actions, NetPaths};
use crate::setup::Setup;
use crate::update::{self, Updater};
use crate::{kmsg, services};

/// Default location of runtime systemd-networkd files.
pub const NETWORKD_DIR: &str = "/run/systemd/network";
/// Longest a question to the service manager may take.
const HELPER_TIMEOUT: Duration = Duration::from_secs(20);
/// Services are not looked at before the device has been up this long.
const SERVICES_GRACE_SECS: u64 = 180;
/// A service may be down this long (a restart) before it is reported.
const SERVICES_HOLD_SECS: u64 = 90;
/// New network settings wait this long, so that the answer still reaches a
/// client whose connection they cut (a browser, an SSH session).
pub const NETWORK_DELAY: Duration = Duration::from_secs(1);
/// Wait before retrying a failed undo of a network change.
const REVERT_RETRY: Duration = Duration::from_secs(60);

/// Where `sysd` reads and writes. Defaults match the image layout.
#[derive(Debug, Clone)]
pub struct Paths {
    pub data_dir: PathBuf,
    pub socket: PathBuf,
    pub clock_epoch_file: PathBuf,
    pub kmsg: PathBuf,
    pub networkd_dir: PathBuf,
    /// Settings file for `ruddi-dnsd`.
    pub dnsd_config: PathBuf,
    /// Settings file for `ruddi-dhcpd`; exists only while DHCP is on.
    pub dhcpd_config: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(paths::DATA_DIR),
            socket: PathBuf::from(paths::SYSD_SOCKET),
            clock_epoch_file: PathBuf::from(paths::CLOCK_EPOCH_FILE),
            kmsg: PathBuf::from("/dev/kmsg"),
            networkd_dir: PathBuf::from(NETWORKD_DIR),
            dnsd_config: PathBuf::from(paths::DNSD_CONFIG),
            dhcpd_config: PathBuf::from(paths::DHCPD_CONFIG),
        }
    }
}

impl Paths {
    pub fn config_dir(&self) -> PathBuf {
        self.data_dir.join(paths::CONFIG_SUBDIR)
    }
    pub fn state_dir(&self) -> PathBuf {
        self.data_dir.join(paths::STATE_SUBDIR)
    }
    pub fn last_time(&self) -> PathBuf {
        self.state_dir().join(paths::LAST_TIME_FILE)
    }
    pub fn net(&self) -> NetPaths {
        NetPaths::new(&self.data_dir, &self.networkd_dir)
    }
}

/// The helper programs sysd runs and reads answers from. Tests replace them
/// with scripts.
#[derive(Debug, Clone)]
pub struct Tools {
    pub rauc: PathBuf,
    pub systemctl: PathBuf,
    pub journalctl: PathBuf,
    pub networkctl: PathBuf,
    pub agetty: PathBuf,
    pub e2fsck: PathBuf,
    pub mkfs_ext4: PathBuf,
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            rauc: "/usr/bin/rauc".into(),
            systemctl: "/usr/bin/systemctl".into(),
            journalctl: "/usr/bin/journalctl".into(),
            networkctl: "/usr/bin/networkctl".into(),
            agetty: "/sbin/agetty".into(),
            e2fsck: "/sbin/e2fsck".into(),
            mkfs_ext4: "/sbin/mkfs.ext4".into(),
        }
    }
}

impl Tools {
    /// Every helper by its own name in one directory.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            rauc: dir.join("rauc"),
            systemctl: dir.join("systemctl"),
            journalctl: dir.join("journalctl"),
            networkctl: dir.join("networkctl"),
            agetty: dir.join("agetty"),
            e2fsck: dir.join("e2fsck"),
            mkfs_ext4: dir.join("mkfs.ext4"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub paths: Paths,
    pub sysroot: SysRoot,
    pub tools: Tools,
    pub update_policy: update::Policy,
    pub bootsel: Bootsel,
    /// Peers with these uids may run mutating commands.
    pub admin_uids: Vec<u32>,
    /// Program and arguments for a clean reboot. Empty disables rebooting.
    pub reboot_command: Vec<String>,
    /// Whether to really run helper commands and set the host name.
    pub actions: Actions,
}

/// Result of a successful [`State::apply_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub generation: u64,
    /// Set when the network settings changed and must be confirmed.
    pub confirm_within_secs: Option<u32>,
}

/// What came of [`State::confirm_network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmed {
    Yes,
    /// No change was waiting.
    NothingPending,
    /// The new settings are not in use yet, so nobody can know that they
    /// work.
    TooEarly,
}

/// Locks a mutex, recovering the data if a panicking thread poisoned it.
/// Every value guarded here stays consistent between statements.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
pub struct State {
    pub settings: Settings,
    pub updates: Updater,
    pub setup: Setup,
    store: Store,
    config: Mutex<config::Loaded>,
    readings: Mutex<Readings>,
    engine: Mutex<Engine>,
    /// Diagnostics that other daemons reported at the last sample.
    reported: Mutex<Vec<Diagnostic>>,
    storage: kmsg::Shared,
    started: Instant,
    /// Seconds from `started` to the last sample. Not the time of day, which
    /// jumps when the clock is set.
    last_sample: AtomicU64,
    floor: u64,
    /// When an unconfirmed network change is undone.
    net_deadline: Mutex<Option<Instant>>,
    /// When stored network settings are put to use; see [`NETWORK_DELAY`].
    net_start: Mutex<Option<Instant>>,
    /// Held while the system is made to follow the config, so that the
    /// newest config is always the last one written.
    applying: Mutex<()>,
}

impl State {
    /// Loads (or on first boot creates) the config. Never fails: with a
    /// missing or read-only `/data` the daemon still runs on default
    /// settings and reports the problem, because it is the recovery path.
    pub fn open(settings: Settings, floor: u64) -> std::io::Result<Arc<Self>> {
        let p = &settings.paths;
        for (dir, mode) in [(p.config_dir(), 0o750), (p.state_dir(), 0o755)] {
            if let Err(e) = create_dir(&dir, mode) {
                tracing::error!(dir = %dir.display(), error = %e, "cannot create data directory");
                continue;
            }
            match ruddi_common::fsutil::clean_stale_temps(&dir) {
                Ok(0) => {}
                Ok(n) => {
                    tracing::info!(dir = %dir.display(), removed = n, "removed interrupted writes")
                }
                Err(e) => {
                    tracing::warn!(dir = %dir.display(), error = %e, "could not clean temp files")
                }
            }
        }
        let store = Store::new(&p.config_dir());
        match store.ensure_exists() {
            Ok(true) => {
                tracing::info!(path = %store.path().display(), "wrote default config (first boot)")
            }
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "could not write default config"),
        }
        let loaded = store.load();
        for problem in &loaded.problems {
            tracing::warn!(source = ?loaded.source, "{problem}");
        }
        tracing::info!(
            generation = loaded.parsed.config.generation,
            source = ?loaded.source,
            "config loaded"
        );
        let updates = Updater::new(p.state_dir().join(update::record::FILE), &settings.sysroot);
        let setup = Setup::new(&p.data_dir);
        Ok(Arc::new(Self {
            settings,
            updates,
            setup,
            store,
            config: Mutex::new(loaded),
            readings: Mutex::new(Readings::default()),
            engine: Mutex::new(Engine::new()),
            reported: Mutex::default(),
            storage: kmsg::Shared::default(),
            started: Instant::now(),
            last_sample: AtomicU64::new(0),
            floor,
            net_deadline: Mutex::new(None),
            net_start: Mutex::new(None),
            applying: Mutex::new(()),
        }))
    }

    /// This boot's id, to tell a restart of sysd from a reboot.
    pub fn boot_id(&self) -> String {
        self.settings
            .sysroot
            .read("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    }

    fn wlan_present(&self) -> bool {
        self.settings
            .sysroot
            .path(&format!("/sys/class/net/{}", network::WLAN))
            .exists()
    }

    /// At start: keeps waiting for a confirmation if sysd only restarted,
    /// undoes the change if the device rebooted or the time is up.
    pub fn resume_network_guard(&self) {
        let net = self.settings.paths.net();
        let point = match network::read_rollback(&net) {
            Ok(Some(p)) => p,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, "unreadable network rollback file; keeping the current settings");
                let _ = network::confirm(&net);
                return;
            }
        };
        let now = unix_now();
        if point.boot_id == self.boot_id() && point.deadline_unix > now {
            let left = (point.deadline_unix - now)
                .min(u64::from(*config::NetworkConfig::CONFIRM_SECS.end()));
            *lock(&self.net_deadline) = Some(Instant::now() + Duration::from_secs(left));
            tracing::info!(
                seconds = left,
                "a network change is waiting for confirmation"
            );
        } else {
            self.revert_network("the device restarted before the change was confirmed");
        }
    }

    /// Whether [`Self::network_tick`] has something to do. Cheap.
    pub fn network_due(&self) -> bool {
        let now = Instant::now();
        [&self.net_start, &self.net_deadline]
            .iter()
            .any(|at| lock(at).is_some_and(|at| now >= at))
    }

    /// Puts new network settings to use, and undoes an unconfirmed change
    /// whose time is up. Blocking (fsync).
    pub fn network_tick(&self) {
        let now = Instant::now();
        if lock(&self.net_start).take_if(|at| now >= *at).is_some() {
            let _one = lock(&self.applying);
            self.apply_network_settings();
        }
        if lock(&self.net_deadline).is_some_and(|at| now >= at) {
            self.revert_network("it was not confirmed in time");
        }
    }

    fn revert_network(&self, why: &str) {
        let net = self.settings.paths.net();
        let mut current = lock(&self.config);
        let point = match network::read_rollback(&net) {
            Ok(Some(p)) => p,
            Ok(None) => {
                *lock(&self.net_deadline) = None;
                return;
            }
            Err(e) => {
                tracing::error!(error = %e, "unreadable network rollback file; keeping the current settings");
                let _ = network::confirm(&net);
                *lock(&self.net_deadline) = None;
                return;
            }
        };
        match network::revert_config(&self.store, &mut current, &net, &point, unix_now()) {
            Ok(generation) => {
                drop(current);
                *lock(&self.net_deadline) = None;
                *lock(&self.net_start) = None;
                tracing::warn!(generation, "network change undone because {why}");
                self.apply_system_settings();
            }
            Err(e) => {
                drop(current);
                tracing::error!(error = %e, "could not undo the network change; retrying");
                *lock(&self.net_deadline) = Some(Instant::now() + REVERT_RETRY);
            }
        }
    }

    /// Keeps the network settings applied last.
    pub fn confirm_network(&self) -> std::io::Result<Confirmed> {
        let _serialise = lock(&self.config);
        if lock(&self.net_start).is_some() {
            return Ok(Confirmed::TooEarly);
        }
        let was_pending = network::confirm(&self.settings.paths.net())?;
        *lock(&self.net_deadline) = None;
        if !was_pending {
            return Ok(Confirmed::NothingPending);
        }
        tracing::info!("network change confirmed");
        Ok(Confirmed::Yes)
    }

    fn network_pending(&self) -> Option<NetworkPending> {
        lock(&self.net_deadline).map(|d| NetworkPending {
            remaining_secs: d.saturating_duration_since(Instant::now()).as_secs(),
        })
    }

    /// The `[system]` section.
    pub fn system_config(&self) -> config::SystemConfig {
        lock(&self.config).parsed.config.system.clone()
    }

    pub fn update_status(&self) -> UpdateStatusReport {
        self.updates.report(&self.update_config())
    }

    /// The config without what is private, for the diagnostics bundle.
    pub fn redacted_config(&self) -> String {
        crate::bundle::redacted_config(&lock(&self.config).parsed.doc)
    }

    /// What the status LED should show.
    pub fn led_signal(&self, setting: config::StatusLed) -> Signal {
        let active = self.active_diagnostics();
        indicator::signal(
            setting,
            self.updates.phase(),
            active.iter().map(|d| d.severity).max(),
            active.iter().any(|d| d.id == DiagId::UpdateRolledBack),
            self.waits_for_setup(),
        )
    }

    /// Nobody has set this device up yet (and it can be done on the web).
    fn waits_for_setup(&self) -> bool {
        crate::setup::has_web_setup(&self.settings.sysroot) && self.setup.code_required()
    }

    /// Brings the text above the login prompt up to date: the address of this
    /// device, and the setup code while one is needed. Blocking.
    pub fn show_on_console(&self, address: Option<Ipv4Addr>) {
        let code = if self.waits_for_setup() {
            self.setup.files().read_code()
        } else {
            None
        };
        match crate::setup::write_issue(&self.settings.sysroot, code.as_deref(), address) {
            Ok(false) => {}
            Ok(true) => {
                let agetty = self.settings.tools.agetty.to_string_lossy();
                self.settings.actions.run(&[&agetty, "--reload"]);
            }
            Err(e) => tracing::warn!(error = %e, "could not write the console text"),
        }
    }

    /// The first administrator exists: the setup code goes away everywhere.
    /// Blocking.
    pub fn finish_setup(&self) -> std::io::Result<bool> {
        let was_pending = self.setup.finish()?;
        if !was_pending {
            return Ok(false);
        }
        tracing::info!("setup finished");
        let root = &self.settings.sysroot;
        let addresses = ruddi_sys::net::local_addresses().unwrap_or_default();
        self.show_on_console(crate::setup::shown_address(&addresses));
        // If this fails, `ruddi-sysd provision` removes it at the next start.
        let removed = self
            .settings
            .bootsel
            .mount(root, true)
            .and_then(|m| m.remove(crate::setup::BOOTSEL_FILE));
        if let Err(e) = removed {
            tracing::warn!(error = %e, "could not remove {}", crate::setup::BOOTSEL_FILE);
        }
        Ok(true)
    }

    /// Asks for a factory reset; it happens early in the next start. The
    /// caller restarts the device. With `keep_network` it comes back with
    /// the network settings that were confirmed last.
    pub fn factory_reset(&self, keep_network: bool) -> std::io::Result<()> {
        let keep = if keep_network {
            let config = lock(&self.config);
            let net = self.settings.paths.net();
            Some(crate::reset::Kept::collect(&config.parsed.doc, &net)?)
        } else {
            None
        };
        crate::reset::request(&self.settings.paths.data_dir, keep.as_ref())?;
        tracing::warn!(
            keep_network,
            "factory reset asked for; it happens at the restart"
        );
        Ok(())
    }

    /// What the time daemon says. Blocking.
    pub fn time_report(&self) -> TimeReport {
        let socket = self.settings.sysroot.path(crate::ntp::OBSERVE_SOCKET);
        let ntp = crate::ntp::state(&socket)
            .inspect_err(|e| tracing::debug!(error = %e, "the time daemon does not answer"))
            .ok();
        TimeReport {
            clock: followed(clock_state(), ntp.as_ref()),
            ntp,
        }
    }

    /// Sets the clock by hand. Blocking (fsync).
    pub fn set_time(&self, unix_ms: u64) -> Result<(), crate::clock::NotSet> {
        use crate::clock::NotSet;
        if self.time_report().clock == ClockState::Synced {
            return Err(NotSet::Synced);
        }
        let from = unix_now();
        crate::clock::set(unix_ms, self.floor)?;
        tracing::warn!(from, to = unix_now(), "clock set by hand");
        // Measurements from before the jump are worth nothing now.
        crate::ntp::restart(&self.settings.actions);
        if let Err(e) = self.save_time() {
            tracing::warn!(error = %e, "could not save the time");
        }
        Ok(())
    }

    /// Shuts the device down through the service manager.
    pub fn power_off(&self) {
        if let Err(e) = self.save_time() {
            tracing::warn!(error = %e, "could not save time before the shutdown");
        }
        tracing::info!("shutting down");
        let actions = &self.settings.actions;
        actions.run(&["/usr/bin/systemctl", "--no-block", "poweroff"]);
    }

    /// Downloads the block lists now.
    pub fn refresh_lists(&self) {
        crate::dns::activate(
            crate::dns::DnsChanges {
                file: false,
                lists: true,
            },
            &self.settings.actions,
        );
    }

    /// Hides the notice about a failed update. Blocking (fsync).
    pub fn dismiss_update_notice(&self) -> std::io::Result<()> {
        self.updates.dismiss()?;
        self.look_at_updates();
        Ok(())
    }

    /// Tells the diagnostics how updates stand.
    pub fn look_at_updates(&self) {
        let now = unix_now();
        let found = self.updates.diagnostics(&self.update_config(), now);
        lock(&self.engine).report(now, &update::DIAGNOSTICS, found, 0);
    }

    /// Looks at the other services. Blocking (a helper process).
    pub fn look_at_services(&self) {
        // Services are still starting: a slow board needs a while.
        if self.uptime() < SERVICES_GRACE_SECS {
            return;
        }
        let down = services::down(&self.settings.sysroot, &self.settings.tools.systemctl);
        if let Some(down) = down {
            let now = unix_now();
            lock(&self.engine).report(
                now,
                &[DiagId::ServiceDown],
                services::finding(&down),
                SERVICES_HOLD_SECS,
            );
        }
    }

    /// Our own diagnostics and those of the other daemons, most severe first.
    fn active_diagnostics(&self) -> Vec<Diagnostic> {
        let mut all = lock(&self.engine).active();
        all.extend(lock(&self.reported).iter().cloned());
        all.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
        all
    }

    pub fn update_config(&self) -> UpdateConfig {
        lock(&self.config).parsed.config.update.clone()
    }

    pub fn timezone(&self) -> String {
        lock(&self.config).parsed.config.system.timezone.clone()
    }

    pub fn config_source(&self) -> config::Source {
        lock(&self.config).source
    }

    /// Whether the service manager calls a unit active.
    pub fn unit_active(&self, unit: &str) -> bool {
        let args = ["is-active", "--quiet", unit];
        crate::exec::run(&self.settings.tools.systemctl, &args, HELPER_TIMEOUT)
            .is_ok_and(|o| o.success)
    }

    pub fn floor(&self) -> u64 {
        self.floor
    }

    pub fn storage_counter(&self) -> kmsg::Shared {
        self.storage.clone()
    }

    pub fn uptime(&self) -> u64 {
        collect::uptime(&self.settings.sysroot).unwrap_or_else(|| self.started.elapsed().as_secs())
    }

    /// Takes a sample of every reading and re-evaluates diagnostics.
    pub fn sample(&self) {
        let root = &self.settings.sysroot;
        let readings = Readings {
            at: unix_now(),
            memory: collect::memory(root),
            zram: collect::zram(root),
            pressure: collect::pressure(root),
            load: collect::load(root, collect::cpu_count()),
            data: collect::disk(&self.settings.paths.data_dir),
            temperature_c: collect::temperature(root),
            under_voltage: collect::under_voltage(root),
            throttled: collect::throttled(root),
            storage_errors: lock(&self.storage).clone(),
            clock_synced: ruddi_sys::clock_status().ok().map(|s| s.synced),
        };
        let (diag_cfg, source) = {
            let c = lock(&self.config);
            (c.parsed.config.diagnostics.clone(), c.source)
        };
        let ctx = Context {
            uptime_secs: self.uptime(),
            config_source: source,
            data_writable: self.data_writable(),
            network_reverted_at: network::reverted_at(&self.settings.paths.net()),
            data_recreated_at: self.data_recreated_at(),
        };
        lock(&self.engine).evaluate(&diag_cfg, ctx, &readings);
        self.look_at_updates();
        *lock(&self.reported) = services::reported(root);
        *lock(&self.readings) = readings;
        self.last_sample
            .store(self.started.elapsed().as_secs(), Ordering::Relaxed);
    }

    fn data_recreated_at(&self) -> Option<u64> {
        let file = self
            .settings
            .paths
            .state_dir()
            .join(crate::datapart::RECREATED_FILE);
        let bytes = ruddi_common::fsutil::read_limited(&file, 32).ok()?;
        String::from_utf8(bytes).ok()?.trim().parse().ok()
    }

    fn data_writable(&self) -> bool {
        let p = &self.settings.paths;
        p.config_dir().is_dir()
            && rustix::fs::statvfs(&p.data_dir)
                .is_ok_and(|s| !s.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY))
    }

    /// Makes the running system follow the stored config. Failures are
    /// logged, never fatal: the config itself is already stored.
    ///
    /// Network settings that were just changed follow a moment later, with
    /// [`Self::network_tick`].
    pub fn apply_system_settings(&self) {
        let _one = lock(&self.applying);
        let parsed = lock(&self.config).parsed.clone();
        let cfg = &parsed.config;
        let tz = &cfg.system.timezone;
        let zoneinfo = self.settings.sysroot.path("/usr/share/zoneinfo");
        match crate::system::apply_timezone(&self.settings.paths.state_dir(), &zoneinfo, tz) {
            Ok(true) => tracing::info!(timezone = tz, "time zone set"),
            Ok(false) => {}
            Err(e) => tracing::warn!(timezone = tz, error = %e, "could not set the time zone"),
        }
        self.settings.actions.set_hostname(&cfg.system.hostname);
        if lock(&self.net_start).is_none() {
            self.apply_network_settings();
        }
        let gid = crate::dns::dns_gid(&self.settings.sysroot);
        match crate::dns::write_file(&parsed.doc, cfg, &self.settings.paths.dnsd_config, gid) {
            Ok(ch) => crate::dns::activate(ch, &self.settings.actions),
            Err(e) => tracing::error!(error = %e, "could not write the DNS settings"),
        }
        let gid = crate::dhcp::dhcp_gid(&self.settings.sysroot);
        match crate::dhcp::write_file(&parsed.doc, cfg, &self.settings.paths.dhcpd_config, gid) {
            Ok(ch) => crate::dhcp::activate(ch, &self.settings.actions),
            Err(e) => tracing::error!(error = %e, "could not write the DHCP settings"),
        }
        self.write_time_settings(cfg, &crate::ntp::local_networks());
    }

    /// Writes the settings of the time daemon, and starts it again when they
    /// changed. `local`: the device's own networks.
    pub fn write_time_settings(&self, cfg: &config::Config, local: &[Prefix]) {
        match crate::ntp::write_file(cfg, local, &self.settings.paths.data_dir) {
            Ok(true) => crate::ntp::restart(&self.settings.actions),
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "could not write the time settings"),
        }
    }

    /// The same, from the current settings.
    pub fn refresh_time_settings(&self, local: &[Prefix]) {
        let _one = lock(&self.applying);
        let cfg = lock(&self.config).parsed.config.clone();
        self.write_time_settings(&cfg, local);
    }

    /// Writes the network files and tells the services. The files are only
    /// written now, so a sysd that stops in between does it at its start.
    fn apply_network_settings(&self) {
        let cfg = lock(&self.config).parsed.config.clone();
        let changes = network::write_files(&cfg, &self.settings.paths.net());
        network::activate(changes, &cfg, &self.settings.actions, self.wlan_present());
    }

    /// Seconds since the last completed sample (for the watchdog).
    pub fn sample_age(&self) -> u64 {
        self.started
            .elapsed()
            .as_secs()
            .saturating_sub(self.last_sample.load(Ordering::Relaxed))
    }

    pub fn status(&self) -> StatusReport {
        let root = &self.settings.sysroot;
        let readings = lock(&self.readings).clone();
        let memory = readings.memory.or_else(|| collect::memory(root));
        let (generation, source, profile) = {
            let c = lock(&self.config);
            let total = memory.map_or(0, |m| m.total_bytes);
            (
                c.parsed.config.generation,
                c.source,
                c.parsed.config.system.profile.resolve(total),
            )
        };
        StatusReport {
            version: VERSION.into(),
            protocol: PROTOCOL_VERSION,
            build_epoch: build_epoch(),
            model: collect::model(root),
            profile,
            boot_slot: collect::boot_slot(root),
            uptime_secs: self.uptime(),
            unix_time: unix_now(),
            clock: clock_state(),
            config_generation: generation,
            config_source: source,
            memory,
            data: readings
                .data
                .or_else(|| collect::disk(&self.settings.paths.data_dir)),
            active_diagnostics: self.active_diagnostics().len(),
            network_pending: self.network_pending(),
        }
    }

    pub fn diagnostics(&self) -> DiagnosticsReport {
        DiagnosticsReport {
            active: self.active_diagnostics(),
            readings: lock(&self.readings).clone(),
        }
    }

    pub fn config_reply(&self) -> ConfigReply {
        let c = lock(&self.config);
        ConfigReply {
            text: c.parsed.text(),
            generation: c.parsed.config.generation,
            source: c.source,
            problems: c.problems.clone(),
        }
    }

    /// Full validation: the shared rules plus checks that need this system.
    pub fn check_config(&self, text: &str) -> Result<config::Parsed, ConfigError> {
        self.check_config_with(text, None)
    }

    /// [`Self::check_config`], with a Wi-Fi passphrase sent alongside.
    pub fn check_config_with(
        &self,
        text: &str,
        passphrase: Option<&str>,
    ) -> Result<config::Parsed, ConfigError> {
        let stored = network::read_passphrase(&self.settings.paths.net())
            .ok()
            .flatten();
        check_text(&self.settings.sysroot, stored.as_deref(), text, passphrase)
    }

    /// Validates and stores a new config generation. Blocking (fsync).
    ///
    /// If the network settings or the Wi-Fi passphrase change, the previous
    /// state is saved first and comes back unless [`Self::confirm_network`]
    /// is called within `network.confirm_secs`. The new network settings are
    /// used after [`NETWORK_DELAY`].
    pub fn apply_config(
        &self,
        text: &str,
        base: Option<u64>,
        passphrase: Option<&Secret>,
    ) -> Result<Applied, ConfigError> {
        let parsed = self.check_config_with(text, passphrase.map(Secret::expose))?;
        let net = self.settings.paths.net();
        let mut current = lock(&self.config);
        let actual = current.parsed.config.generation;
        if let Some(expected) = base
            && expected != actual
        {
            return Err(ConfigError::Conflict { expected, actual });
        }
        let old_psk = network::read_passphrase(&net)?;
        let psk_changes = passphrase.is_some_and(|p| old_psk.as_deref() != Some(p.expose()));
        let net_changes = psk_changes || parsed.config.network != current.parsed.config.network;
        let confirm_secs = parsed.config.network.confirm_secs;
        if net_changes {
            let deadline = unix_now().saturating_add(u64::from(confirm_secs));
            network::begin_change(
                &net,
                &current.parsed.doc,
                psk_changes,
                &self.boot_id(),
                deadline,
            )?;
        }
        let next = self.store.apply(&current.parsed, text, base)?;
        if let Some(p) = passphrase.filter(|_| psk_changes) {
            network::write_passphrase(&net, p.expose())?;
        }
        let generation = next.config.generation;
        *current = config::Loaded {
            parsed: next,
            source: config::Source::Current,
            problems: Vec::new(),
        };
        if net_changes {
            *lock(&self.net_start) = Some(Instant::now() + NETWORK_DELAY);
        }
        drop(current);
        if net_changes {
            *lock(&self.net_deadline) =
                Some(Instant::now() + Duration::from_secs(u64::from(confirm_secs)));
            if let Err(e) = std::fs::remove_file(&net.reverted)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %e, "could not clear the network revert notice");
            }
        }
        tracing::info!(generation, network_changed = net_changes, "config applied");
        self.apply_system_settings();
        Ok(Applied {
            generation,
            confirm_within_secs: net_changes.then_some(confirm_secs),
        })
    }

    /// Saves the clock. Blocking (fsync).
    pub fn save_time(&self) -> std::io::Result<Option<u64>> {
        crate::clock::save(&self.settings.paths.last_time(), self.floor)
    }

    /// Starts a clean reboot through the service manager.
    pub fn reboot(&self) {
        self.restart(None);
    }

    /// [`Self::reboot`], with an argument for the firmware (`0 tryboot`).
    pub fn restart(&self, argument: Option<&str>) {
        if let Err(e) = self.save_time() {
            tracing::warn!(error = %e, "could not save time before reboot");
        }
        let Some((program, args)) = self.settings.reboot_command.split_first() else {
            tracing::warn!("reboot requested but no reboot command is configured");
            return;
        };
        tracing::info!(command = ?self.settings.reboot_command, argument, "rebooting");
        let spawned = std::process::Command::new(program)
            .args(args)
            .args(argument.map(|a| format!("--reboot-argument={a}")))
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(std::process::Stdio::null())
            .spawn();
        match spawned {
            Ok(mut child) => {
                // Reap in the background so no zombie is left behind.
                std::thread::spawn(move || child.wait());
            }
            Err(e) => tracing::error!(error = %e, "reboot command failed to start"),
        }
    }
}

fn clock_state() -> ClockState {
    if ruddi_sys::clock_status().is_ok_and(|s| s.synced) {
        ClockState::Synced
    } else {
        ClockState::Restored
    }
}

/// The kernel calls the clock synced for hours after the time daemon has
/// given up, for example because servers it started with were far off and
/// it does not step back that far. It is not then: nobody corrects it.
fn followed(clock: ClockState, ntp: Option<&NtpState>) -> ClockState {
    match ntp {
        Some(n) if n.stratum < 16 => clock,
        _ => ClockState::Restored,
    }
}

/// Validates config text: the shared rules plus checks that need this
/// system. `stored` is the Wi-Fi passphrase in use, `passphrase` a new one
/// sent alongside.
pub fn check_text(
    root: &SysRoot,
    stored: Option<&str>,
    text: &str,
    passphrase: Option<&str>,
) -> Result<config::Parsed, ConfigError> {
    let zoneinfo = root.path("/usr/share/zoneinfo");
    config::parse_with_checks(text, |c| {
        let mut problems = Vec::new();
        let tz = &c.system.timezone;
        let known = tz == "UTC"
            || !zoneinfo.is_dir()
            || !config::is_timezone_name(tz)
            || zoneinfo.join(tz).is_file();
        if !known {
            problems.push(Problem {
                path: "system.timezone".into(),
                message: format!("unknown time zone {tz:?}"),
            });
        }
        let wifi = &c.network.wifi;
        let check = |path: &str, p: &str| {
            config::check_wifi_passphrase(p, wifi.security)
                .err()
                .map(|message| Problem {
                    path: path.into(),
                    message,
                })
        };
        match (passphrase, stored) {
            (Some(p), _) => problems.extend(check("wifi_passphrase", p)),
            (None, Some(p)) if wifi.enabled && wifi.security.needs_passphrase() => {
                problems.extend(check("network.wifi.security", p));
            }
            (None, None) if wifi.enabled && wifi.security.needs_passphrase() => {
                problems.push(Problem {
                    path: "wifi_passphrase".into(),
                    message: "no Wi-Fi passphrase is stored yet; send one with this change".into(),
                });
            }
            _ => {}
        }
        problems
    })
}

/// Creates a directory with its parents; an existing one is fine.
pub(crate) fn create_dir(dir: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_nobody_corrects_is_not_synced() {
        let ntp = |stratum| NtpState {
            stratum,
            serving: false,
            sources: vec![],
        };
        let kernel = ClockState::Synced;
        assert_eq!(followed(kernel, Some(&ntp(2))), ClockState::Synced);
        assert_eq!(followed(kernel, Some(&ntp(16))), ClockState::Restored);
        assert_eq!(followed(kernel, None), ClockState::Restored);
        let kernel = ClockState::Restored;
        assert_eq!(followed(kernel, Some(&ntp(2))), ClockState::Restored);
    }
}
